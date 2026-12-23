use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::Stream;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::question::QueryType;
use crate::stats::Transport;

const DRAIN: Duration = Duration::from_millis(200);

#[derive(Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    pub id: u64,
    /// The client process, then its ancestors, read while the client still
    /// waits for its answer: a short-lived child is gone by the time anyone
    /// else looks. Empty when Numa cannot identify the client.
    pub lineage: Vec<u32>,
    pub name: String,
    pub domain: String,
    pub query_type: String,
    /// Sent once on arrival without an outcome, then again with one, so a query
    /// that never gets an answer still shows.
    pub outcome: Option<String>,
    pub latency_ms: f64,
}

pub fn watch(pid: u32) -> Option<impl Fn() -> bool> {
    let started = os::start_time(pid)?;
    Some(move || os::start_time(pid) == Some(started))
}

fn inspect(pid: u32) -> Option<(Vec<u32>, String)> {
    let (mut parent, name) = os::parent_and_name(pid)?;
    let mut lineage = vec![pid];
    while parent != 0 && !lineage.contains(&parent) {
        lineage.push(parent);
        parent = os::parent_and_name(parent).map_or(0, |(next, _)| next);
    }
    Some((lineage, name))
}

/// Runs before resolution: a client that gives up frees its port for others.
pub fn begin(
    sender: &broadcast::Sender<TraceEvent>,
    src: SocketAddr,
    transport: Transport,
    domain: &str,
    query_type: QueryType,
) -> Option<TraceEvent> {
    let ip = src.ip().to_canonical();
    if sender.receiver_count() == 0 || !ip.is_loopback() {
        return None;
    }
    let (lineage, name) = os::socket_owner(ip, src.port(), transport)
        .and_then(inspect)
        .filter(|(_, name)| name != "mDNSResponder")
        .unwrap_or_default();
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let event = TraceEvent {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        lineage,
        name,
        domain: domain.to_string(),
        query_type: query_type.as_str().to_string(),
        outcome: None,
        latency_ms: 0.0,
    };
    let _ = sender.send(event.clone());
    Some(event)
}

/// Ends when the reader falls behind, so a gap never passes for silence. An
/// unidentified client may belong to the traced process, so it counts.
pub fn events(
    receiver: broadcast::Receiver<TraceEvent>,
    pid: u32,
    alive: impl Fn() -> bool,
) -> impl Stream<Item = std::io::Result<String>> {
    let tick = tokio::time::interval(Duration::from_millis(250));
    futures::stream::try_unfold(
        (receiver, tick, alive),
        move |(mut receiver, mut tick, alive)| async move {
            loop {
                tokio::select! {
                    _ = tick.tick() => if !alive() { return Ok(None); },
                    event = receiver.recv() => {
                        let event = event.map_err(std::io::Error::other)?;
                        if !event.lineage.is_empty() {
                            if !event.lineage.contains(&pid) { continue; }
                            if !alive() { return Ok(None); }
                        }
                        let line = serde_json::to_string(&event)?;
                        return Ok(Some((line + "\n", (receiver, tick, alive))));
                    }
                }
            }
        },
    )
}

pub async fn run(daemon: SocketAddr, pid: u32, command: &[String]) -> crate::Result<i32> {
    let mut response = crate::forward::numa_tls_builder()
        .no_proxy()
        .build()?
        .post(format!("http://{daemon}/trace"))
        .header("content-type", "application/json")
        .body(format!(r#"{{"pid":{pid}}}"#))
        .send()
        .await
        .map_err(|_| format!("daemon not reachable at {daemon}"))?;
    let status = response.status();
    if !status.is_success() {
        let reason = response.text().await?;
        return Err(format!(
            "the running daemon cannot trace (restart it after an upgrade): {status} {reason}"
        )
        .into());
    }

    let mut exit = match command {
        [] => None,
        [program, args @ ..] => {
            let mut child = std::process::Command::new(program)
                .args(args)
                .spawn()
                .map_err(|e| format!("cannot run {program}: {e}"))?;
            Some(tokio::task::spawn_blocking(move || child.wait()))
        }
    };
    let mut report = Report::default();
    let (code, drain) = loop {
        tokio::select! {
            biased;
            interrupt = tokio::signal::ctrl_c() => {
                interrupt?;
                if exit.is_none() {
                    break (0, true);
                }
            }
            status = async { exit.as_mut().unwrap().await }, if exit.is_some() => {
                break (status??.code().unwrap_or(1), true);
            }
            result = report.consume(&mut response), if !report.cut_short => {
                report.cut_short = result.is_err() || exit.is_some();
                if exit.is_none() {
                    break (i32::from(report.cut_short), false);
                }
            }
        }
    };
    if drain && !report.cut_short {
        if let Ok(result) = tokio::time::timeout(DRAIN, report.consume(&mut response)).await {
            report.cut_short = result.is_err() || exit.is_some();
        }
    }
    let _ = write!(std::io::stderr(), "\n{report}");
    Ok(code)
}

#[derive(Default)]
struct Report {
    partial: Vec<u8>,
    domains: BTreeMap<String, Domain>,
    unidentified: usize,
    cut_short: bool,
}

#[derive(Default)]
struct Domain {
    answered: usize,
    unanswered: HashSet<u64>,
    outcomes: BTreeSet<String>,
    processes: BTreeSet<String>,
}

impl Report {
    async fn consume(&mut self, response: &mut reqwest::Response) -> crate::Result<()> {
        while let Some(bytes) = response.chunk().await? {
            self.feed(&bytes)?;
        }
        if !self.partial.is_empty() {
            return Err("truncated trace event".into());
        }
        Ok(())
    }

    fn feed(&mut self, bytes: &[u8]) -> serde_json::Result<()> {
        self.partial.extend_from_slice(bytes);
        while let Some(end) = self.partial.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            self.add(serde_json::from_slice(&line)?);
        }
        Ok(())
    }

    fn add(&mut self, event: TraceEvent) {
        let Some(pid) = event.lineage.first() else {
            self.unidentified += usize::from(event.outcome.is_none());
            return;
        };
        let (name, kind, ms) = (event.name, event.query_type, event.latency_ms);
        let domain = self.domains.entry(event.domain.clone()).or_default();
        if let Some(outcome) = event.outcome {
            let line = format!("{name}[{pid}] {kind} {} {outcome} {ms:.1}ms", event.domain);
            let _ = writeln!(std::io::stderr(), "{line}");
            domain.answered += 1;
            domain.unanswered.remove(&event.id);
            domain.outcomes.insert(outcome);
        } else {
            domain.unanswered.insert(event.id);
        }
        domain.processes.insert(name);
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = |domain: &Domain| domain.answered + domain.unanswered.len();
        let total: usize = self.domains.values().map(count).sum();
        let (domains, missed) = (self.domains.len(), self.unidentified);
        writeln!(
            f,
            "reached Numa: {total} queries, {domains} domains, {missed} from unidentified processes"
        )?;
        let width = self.domains.keys().map(String::len).max().unwrap_or(0);
        for (name, domain) in &self.domains {
            let mut outcomes = Vec::from_iter(domain.outcomes.iter().cloned());
            if !domain.unanswered.is_empty() {
                outcomes.push(format!("{} UNANSWERED", domain.unanswered.len()));
            }
            let processes = Vec::from_iter(domain.processes.iter().cloned()).join(", ");
            let (queries, outcomes) = (count(domain), outcomes.join(", "));
            writeln!(f, "{queries:>5}  {name:<width$}  {outcomes}  ({processes})")?;
        }
        if self.cut_short {
            writeln!(
                f,
                "incomplete: numa ended the trace early or runs another version"
            )?;
        }
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
mod os {
    pub fn socket_owner(_: std::net::IpAddr, _: u16, _: crate::stats::Transport) -> Option<u32> {
        None
    }

    pub fn start_time(_: u32) -> Option<(u64, u64)> {
        None
    }

    pub fn parent_and_name(_: u32) -> Option<(u32, String)> {
        None
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::ffi::CStr;
    use std::net::IpAddr;
    use std::ptr::null_mut;

    use crate::stats::Transport;

    const XSO_SOCKET: u32 = 0x01;
    const XSO_INPCB: u32 = 0x10;
    const RECORD_LEN: usize = 104;
    const TRAILER_LEN: usize = 24;
    const LOCAL_PORT: usize = 18;
    const LOCAL_ADDR: usize = 64;
    const LAST_PID: usize = 68;
    const EFFECTIVE_PID: usize = 72;

    pub fn socket_owner(ip: IpAddr, port: u16, transport: Transport) -> Option<u32> {
        let name = match transport {
            Transport::Udp => c"net.inet.udp.pcblist_n",
            Transport::Tcp | Transport::Dot | Transport::Doh => c"net.inet.tcp.pcblist_n",
        };
        let sysctl = |buf: *mut libc::c_void, len: &mut usize| unsafe {
            libc::sysctlbyname(name.as_ptr(), buf, len, null_mut(), 0) == 0
        };
        let mut len = 0;
        if !sysctl(null_mut(), &mut len) {
            return None;
        }
        let mut table = vec![0u8; len];
        if !sysctl(table.as_mut_ptr().cast(), &mut len) {
            return None;
        }
        port_owner(table.get(..len)?, ip, port)
    }

    /// The layout is Apple's private `xinpcb_n`/`xsocket_n` pair, as printed by
    /// `netstat -v`. mDNSResponder sends queries for other processes and marks
    /// each socket with the effective PID. Any surprise yields no owner, since a
    /// wrong one is worse.
    fn port_owner(table: &[u8], ip: IpAddr, port: u16) -> Option<u32> {
        let u32_at = |at: usize| Some(u32::from_ne_bytes(table.get(at..at + 4)?.try_into().ok()?));
        let mut at = (u32_at(0)? as usize).next_multiple_of(8);
        let mut matches = false;
        let mut owner = None;
        loop {
            let (len, kind) = (u32_at(at)? as usize, u32_at(at + 4)?);
            if len <= TRAILER_LEN {
                return owner;
            }
            if matches!(kind, XSO_INPCB | XSO_SOCKET) && len != RECORD_LEN {
                return None;
            }
            if kind == XSO_INPCB {
                let record = table.get(at..at + len)?;
                matches = record[LOCAL_PORT..LOCAL_PORT + 2] == port.to_be_bytes()
                    && sends_from(&record[LOCAL_ADDR..LOCAL_ADDR + 16], ip);
            }
            if kind == XSO_SOCKET && matches {
                let pid = match u32_at(at + EFFECTIVE_PID)? {
                    0 => u32_at(at + LAST_PID)?,
                    effective => effective,
                };
                if owner.replace(pid).is_some_and(|other| other != pid) {
                    return None;
                }
            }
            at += len.next_multiple_of(8);
        }
    }

    /// IPv4 addresses fill the last 4 of the 16 bytes; all zeros is a wildcard.
    fn sends_from(bound: &[u8], ip: IpAddr) -> bool {
        let (bound, ip) = match ip {
            IpAddr::V4(ip) => (&bound[12..], ip.octets().to_vec()),
            IpAddr::V6(ip) => (bound, ip.octets().to_vec()),
        };
        bound == ip || bound.iter().all(|&byte| byte == 0)
    }

    fn process(pid: u32) -> Option<libc::proc_bsdinfo> {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        let buf = (&raw mut info).cast();
        let read = unsafe { libc::proc_pidinfo(pid as i32, libc::PROC_PIDTBSDINFO, 0, buf, size) };
        (read == size && info.pbi_status != libc::SZOMB).then_some(info)
    }

    pub fn start_time(pid: u32) -> Option<(u64, u64)> {
        let info = process(pid)?;
        Some((info.pbi_start_tvsec, info.pbi_start_tvusec))
    }

    pub fn parent_and_name(pid: u32) -> Option<(u32, String)> {
        let info = process(pid)?;
        let name = unsafe { CStr::from_ptr(info.pbi_name.as_ptr()) }.to_string_lossy();
        Some((info.pbi_ppid, name.escape_debug().to_string()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{Ipv4Addr, Ipv6Addr};

        const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

        fn table(record_len: usize, sockets: &[(&str, u16, u32, u32)]) -> Vec<u8> {
            let record = |len: usize, kind: u32| {
                let mut record = vec![0u8; len];
                record[..4].copy_from_slice(&(len as u32).to_ne_bytes());
                record[4..8].copy_from_slice(&kind.to_ne_bytes());
                record
            };
            let mut table = record(TRAILER_LEN, 0);
            for &(ip, port, last, effective) in sockets {
                let bound = match ip.parse().unwrap() {
                    IpAddr::V4(ip) => ip.to_ipv6_compatible().octets(),
                    IpAddr::V6(ip) => ip.octets(),
                };
                let mut inpcb = record(record_len, XSO_INPCB);
                inpcb[LOCAL_PORT..LOCAL_PORT + 2].copy_from_slice(&port.to_be_bytes());
                inpcb[LOCAL_ADDR..LOCAL_ADDR + 16].copy_from_slice(&bound);
                let mut socket = record(record_len, XSO_SOCKET);
                socket[LAST_PID..LAST_PID + 4].copy_from_slice(&last.to_ne_bytes());
                socket[EFFECTIVE_PID..EFFECTIVE_PID + 4].copy_from_slice(&effective.to_ne_bytes());
                table.extend(inpcb);
                table.extend(socket);
            }
            table.extend(record(TRAILER_LEN, 0));
            table
        }

        #[test]
        fn port_owner_is_the_effective_pid_of_the_sending_socket() {
            let table = table(
                RECORD_LEN,
                &[
                    ("0.0.0.0", 5000, 466, 17900),
                    ("127.0.0.1", 5001, 71, 0),
                    ("192.0.2.7", 5001, 99, 0),
                    ("192.0.2.7", 5002, 99, 0),
                    ("::1", 5003, 72, 0),
                ],
            );
            assert_eq!(port_owner(&table, HERE, 5000), Some(17900));
            assert_eq!(port_owner(&table, HERE, 5001), Some(71));
            assert_eq!(port_owner(&table, HERE, 5002), None);
            assert_eq!(port_owner(&table, HERE, 5003), None);
            let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
            assert_eq!(port_owner(&table, v6, 5003), Some(72));
        }

        #[test]
        fn port_owner_never_guesses() {
            let one = [("127.0.0.1", 5000, 1, 0)];
            let shared = table(RECORD_LEN, &[one[0], ("0.0.0.0", 5000, 2, 0)]);
            assert_eq!(port_owner(&shared, HERE, 5000), None);
            let resized = table(RECORD_LEN + 8, &one);
            assert_eq!(port_owner(&resized, HERE, 5000), None);
            let whole = table(RECORD_LEN, &one);
            let truncated = &whole[..whole.len() - TRAILER_LEN];
            assert_eq!(port_owner(truncated, HERE, 5000), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    fn event(name: &str, lineage: &[u32], domain: &str, outcome: Option<&str>) -> TraceEvent {
        TraceEvent {
            id: 1,
            lineage: lineage.to_vec(),
            name: name.into(),
            domain: domain.into(),
            query_type: "A".into(),
            outcome: outcome.map(String::from),
            latency_ms: 1.0,
        }
    }

    #[tokio::test]
    async fn malformed_event_ends_pid_trace_even_if_stream_stays_open() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/trace",
            axum::routing::post(|| async {
                let bad = futures::stream::iter([Ok::<_, std::io::Error>("{}\n")]);
                axum::body::Body::from_stream(bad.chain(futures::stream::pending()))
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let code = tokio::time::timeout(Duration::from_secs(2), run(addr, 20, &[]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn earlier_completion_does_not_cancel_a_new_query() {
        let mut report = Report::default();
        let mut pending = event("sh", &[20], "same.example", None);
        pending.id = 2;
        report.add(pending);
        report.add(event("sh", &[20], "same.example", Some("CACHED NOERROR")));
        assert!(report
            .to_string()
            .contains("2  same.example  CACHED NOERROR, 1 UNANSWERED"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn trace_stops_when_target_is_gone() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let alive = watch(child.id()).unwrap();
        assert!(alive());
        child.kill().unwrap();
        child.wait().unwrap();
        let (_sender, receiver) = broadcast::channel(1);
        let stream = events(receiver, child.id(), alive);
        futures::pin_mut!(stream);
        assert!(tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn report_covers_descendants_and_admits_what_it_missed() {
        let (sender, receiver) = broadcast::channel(16);
        for event in [
            event("node", &[30, 20, 1], "registry.example", None),
            event(
                "node",
                &[30, 20, 1],
                "registry.example",
                Some("UPSTREAM NOERROR"),
            ),
            event("sh", &[20, 1], "registry.example", None),
            event("sh", &[20, 1], "registry.example", Some("CACHED NOERROR")),
            event("sh", &[20, 1], "slow.example", None),
            event("sh", &[20, 1], "before.example", Some("BLOCKED NOERROR")),
            event("other", &[40, 1], "other.example", None),
            event("", &[], "lost.example", None),
            event("", &[], "lost.example", Some("CACHED NOERROR")),
        ] {
            assert!(sender.send(event).is_ok());
        }
        drop(sender);
        let mut report = Report::default();
        for line in events(receiver, 20, || true)
            .take(8)
            .collect::<Vec<_>>()
            .await
        {
            let line = line.unwrap();
            let (head, tail) = line.split_at(9);
            report.feed(head.as_bytes()).unwrap();
            report.feed(tail.as_bytes()).unwrap();
        }
        let complete = "\
            reached Numa: 4 queries, 3 domains, 1 from unidentified processes\n\
            \x20   1  before.example    BLOCKED NOERROR  (sh)\n\
            \x20   2  registry.example  CACHED NOERROR, UPSTREAM NOERROR  (node, sh)\n\
            \x20   1  slow.example      1 UNANSWERED  (sh)\n";
        assert_eq!(report.to_string(), complete);
        assert!(report.feed(b"{}\n").is_err());
        report.cut_short = true;
        assert_eq!(
            report.to_string(),
            format!("{complete}incomplete: numa ended the trace early or runs another version\n")
        );
    }
}
