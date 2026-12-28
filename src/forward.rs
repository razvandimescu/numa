use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use futures::stream::{FuturesUnordered, StreamExt};
use http_body_util::{BodyExt, Limited};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout, timeout_at};

use crate::buffer::BytePacketBuffer;
use crate::header::ResultCode;
use crate::odoh::{query_through_relay, OdohConfigCache};
use crate::packet::DnsPacket;
use crate::srtt::SrttCache;
use crate::stats::UpstreamTransport;
use crate::Result;

#[derive(Clone)]
pub enum Upstream {
    Udp(SocketAddr),
    /// Plain DNS over TCP (RFC 1035 §4.2.2). Used as a UDP-fallback transport
    /// on networks that block outbound UDP:53 to non-self resolvers — common
    /// at carriers running BCP 38-style amplification mitigation.
    Tcp(SocketAddr),
    Doh {
        url: String,
        client: reqwest::Client,
    },
    Dot {
        addr: SocketAddr,
        tls_name: Option<String>,
        connector: tokio_rustls::TlsConnector,
        idle: Arc<DotIdle>,
    },
    /// Oblivious DNS-over-HTTPS (RFC 9230). Queries are HPKE-sealed to the
    /// target and forwarded through an independent relay. Target host lives
    /// on `target_config` (single source of truth — the cache keys on it).
    Odoh {
        relay_url: String,
        target_path: String,
        client: reqwest::Client,
        target_config: Arc<OdohConfigCache>,
    },
}

impl Upstream {
    pub fn transport(&self) -> UpstreamTransport {
        match self {
            Upstream::Udp(_) => UpstreamTransport::Udp,
            Upstream::Tcp(_) => UpstreamTransport::Tcp,
            Upstream::Doh { .. } => UpstreamTransport::Doh,
            Upstream::Dot { .. } => UpstreamTransport::Dot,
            Upstream::Odoh { .. } => UpstreamTransport::Odoh,
        }
    }
}

impl PartialEq for Upstream {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Udp(a), Self::Udp(b)) => a == b,
            (Self::Tcp(a), Self::Tcp(b)) => a == b,
            (Self::Doh { url: a, .. }, Self::Doh { url: b, .. }) => a == b,
            (Self::Dot { addr: a, .. }, Self::Dot { addr: b, .. }) => a == b,
            (
                Self::Odoh {
                    relay_url: ra,
                    target_path: pa,
                    target_config: ca,
                    ..
                },
                Self::Odoh {
                    relay_url: rb,
                    target_path: pb,
                    target_config: cb,
                    ..
                },
            ) => ra == rb && pa == pb && ca.target_host() == cb.target_host(),
            _ => false,
        }
    }
}

impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Upstream::Udp(addr) => write!(f, "{}", addr),
            Upstream::Tcp(addr) => write!(f, "tcp://{}", addr),
            Upstream::Doh { url, .. } => f.write_str(url),
            Upstream::Dot { addr, tls_name, .. } => match tls_name {
                Some(name) => write!(f, "tls://{}#{}", addr, name),
                None => write!(f, "tls://{}", addr),
            },
            Upstream::Odoh {
                relay_url,
                target_path,
                target_config,
                ..
            } => write!(
                f,
                "odoh://{}{} via {}",
                target_config.target_host(),
                target_path,
                relay_url
            ),
        }
    }
}

pub fn parse_upstream_addr(s: &str, default_port: u16) -> std::result::Result<SocketAddr, String> {
    // Try full socket addr first: "1.2.3.4:5353" or "[::1]:5353"
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    // Bare IP: "1.2.3.4" or "::1"
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!("invalid upstream address: {}", s))
}

/// Parse a slice of upstream address strings into `Upstream` values, failing
/// on the first invalid entry. DoH entries use `resolver` (when provided) as
/// their hostname resolver.
pub fn parse_upstream_list(
    addrs: &[String],
    default_port: u16,
    resolver: Option<Arc<crate::bootstrap_resolver::BootstrapResolver>>,
) -> Result<Vec<Upstream>> {
    addrs
        .iter()
        .map(|s| parse_upstream(s, default_port, resolver.clone()))
        .collect()
}

pub fn parse_upstream(
    s: &str,
    default_port: u16,
    resolver: Option<Arc<crate::bootstrap_resolver::BootstrapResolver>>,
) -> Result<Upstream> {
    if s.starts_with("https://") {
        return Ok(Upstream::Doh {
            url: s.to_string(),
            client: build_https_client_with_resolver(1, resolver),
        });
    }
    // tls://IP:PORT#hostname  or  tls://IP#hostname  (default port 853)
    if let Some(rest) = s.strip_prefix("tls://") {
        let (addr_part, tls_name) = match rest.find('#') {
            Some(i) => (&rest[..i], Some(rest[i + 1..].to_string())),
            None => (rest, None),
        };
        let addr = parse_upstream_addr(addr_part, 853)?;
        let connector = build_dot_connector()?;
        return Ok(Upstream::Dot {
            addr,
            tls_name,
            connector,
            idle: Arc::default(),
        });
    }
    // tcp://IP:PORT  or  tcp://IP  (default port = `default_port`, typically 53)
    if let Some(rest) = s.strip_prefix("tcp://") {
        let addr = parse_upstream_addr(rest, default_port)?;
        return Ok(Upstream::Tcp(addr));
    }
    let addr = parse_upstream_addr(s.strip_prefix("udp://").unwrap_or(s), default_port)?;
    Ok(Upstream::Udp(addr))
}

/// HTTP/2 client tuned for DoH/ODoH: small windows for low latency, long-lived
/// keep-alive. Pool defaults to one idle conn per host — good for resolvers
/// that talk to a single upstream; relays that fan out to many targets
/// should use [`build_relay_client`].
///
/// Uses the system resolver. Callers running inside `serve::run` pass the
/// shared [`crate::bootstrap_resolver::BootstrapResolver`] via
/// [`build_https_client_with_resolver`] to avoid the self-loop (issue #122).
pub fn build_https_client() -> reqwest::Client {
    build_https_client_with_resolver(1, None)
}

/// Client for the ODoH relay's forward leg. Relay workloads hit many distinct
/// target hosts, so the caller picks a larger `pool_max_idle_per_host` to keep
/// warm connections through concurrent fan-out. Redirects are refused: the
/// relay must reach the host the client named and no other, or a target could
/// bounce it at addresses that never passed `is_valid_hostname`.
pub fn build_relay_client(pool_max_idle_per_host: usize) -> reqwest::Client {
    https_client_builder(pool_max_idle_per_host)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("ODoH relay client")
}

/// Redirects are refused: a relay that bounced the POST to the target would show
/// the target this machine's address.
pub fn build_odoh_client(
    resolver: Option<Arc<crate::bootstrap_resolver::BootstrapResolver>>,
) -> reqwest::Client {
    let mut builder = https_client_builder(1).redirect(reqwest::redirect::Policy::none());
    if let Some(r) = resolver {
        builder = builder.dns_resolver(r);
    }
    builder.build().expect("ODoH client")
}

/// [`build_https_client`] with an optional custom DNS resolver. Numa wires
/// [`crate::bootstrap_resolver::BootstrapResolver`] here.
pub fn build_https_client_with_resolver(
    pool_max_idle_per_host: usize,
    resolver: Option<Arc<crate::bootstrap_resolver::BootstrapResolver>>,
) -> reqwest::Client {
    let mut builder = https_client_builder(pool_max_idle_per_host);
    if let Some(r) = resolver {
        builder = builder.dns_resolver(r);
    }
    builder.build().unwrap_or_default()
}

/// The single place Numa configures reqwest TLS. Installs Numa's
/// `CryptoProvider` (reqwest 0.13's `rustls-no-provider` ships none, so a
/// `Client` built without it panics) and pins validation
/// to the bundled Mozilla roots, skipping
/// reqwest's default system-cert verifier (absent in the nix sandbox, a
/// liability for the static Pi binary; also restores Numa's 0.12 behaviour).
pub(crate) fn numa_tls_builder() -> reqwest::ClientBuilder {
    let _ = crate::tls::crypto_provider().install_default();
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|der| reqwest::Certificate::from_der(der).ok());
    reqwest::Client::builder()
        .use_rustls_tls()
        .tls_certs_only(roots)
}

/// `Client::new()` for tests, but with Numa's TLS setup so it builds regardless
/// of test order or a missing system cert store.
#[cfg(test)]
pub(crate) fn default_client() -> reqwest::Client {
    numa_tls_builder().build().unwrap_or_default()
}

/// Capped while streaming: an unbounded or gzip-inflated body never lands in
/// memory whole.
pub(crate) async fn read_capped(resp: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let limited = Limited::new(reqwest::Body::from(resp), max);
    Ok(limited.collect().await?.to_bytes().into())
}

fn https_client_builder(pool_max_idle_per_host: usize) -> reqwest::ClientBuilder {
    numa_tls_builder()
        .http2_initial_stream_window_size(65_535)
        .http2_initial_connection_window_size(65_535)
        .http2_keep_alive_interval(Duration::from_secs(15))
        .http2_keep_alive_while_idle(true)
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .pool_idle_timeout(Duration::from_secs(300))
        .pool_max_idle_per_host(pool_max_idle_per_host)
}

fn build_dot_connector() -> Result<tokio_rustls::TlsConnector> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    let config = crate::tls::client_builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(std::sync::Arc::new(
        config,
    )))
}

/// Upstreams in list order: primaries, then fallbacks. A timeout or an error
/// marks an upstream failed, and numa asks it last until a usable answer.
#[derive(Clone)]
pub struct UpstreamPool {
    primary: Vec<Upstream>,
    fallback: Vec<Upstream>,
    health: Arc<Health>,
}

/// Shared by the clones of a pool, so each query sees the same state.
struct Health {
    strikes: Vec<AtomicU32>,
    answers: Vec<Answers>,
    retesting: AtomicBool,
    racers: Vec<usize>,
    choice: AtomicUsize,
    race: Mutex<Race>,
}

impl Health {
    fn new(primary: &[Upstream], fallbacks: usize) -> Arc<Self> {
        let len = primary.len() + fallbacks;
        Arc::new(Self {
            strikes: (0..len).map(|_| AtomicU32::new(0)).collect(),
            answers: (0..len).map(|_| Answers::default()).collect(),
            retesting: AtomicBool::new(false),
            racers: racers(primary),
            choice: AtomicUsize::new(0),
            race: Mutex::default(),
        })
    }
}

#[derive(Default)]
struct Race {
    turn: usize,
    wins: u8,
    losses: u8,
    last: Option<Instant>,
}

/// UDP takes one round trip and a new DoT connection three, so a mixed group
/// would move to plaintext. A router listed first answers the local names.
fn racers(primary: &[Upstream]) -> Vec<usize> {
    let Some(first) = primary.first().map(Group::of) else {
        return Vec::new();
    };
    let racers: Vec<usize> = (0..primary.len())
        .filter(|&i| Group::of(&primary[i]) == first)
        .collect();
    if racers.len() > 1 {
        racers
    } else {
        Vec::new()
    }
}

#[derive(PartialEq)]
enum Group {
    Local,
    Plain,
    Encrypted,
}

impl Group {
    fn of(upstream: &Upstream) -> Self {
        let ip = match upstream {
            Upstream::Udp(addr) | Upstream::Tcp(addr) | Upstream::Dot { addr, .. } => {
                Some(addr.ip())
            }
            Upstream::Doh { url, .. } => reqwest::Url::parse(url)
                .ok()
                .and_then(|url| url.host_str()?.trim_matches(['[', ']']).parse().ok()),
            Upstream::Odoh { .. } => None,
        };
        if ip.is_some_and(crate::recursive::is_bogon) {
            Self::Local
        } else if matches!(upstream, Upstream::Udp(_) | Upstream::Tcp(_)) {
            Self::Plain
        } else {
            Self::Encrypted
        }
    }
}

/// Two operators, so one leaving a jurisdiction can't strand numa.
pub(crate) const DOH_FALLBACK: [&str; 2] =
    ["https://9.9.9.9/dns-query", "https://1.1.1.1/dns-query"];

pub(crate) fn companion(primary: &Upstream) -> Option<Upstream> {
    match primary {
        Upstream::Udp(addr) => Some(Upstream::Tcp(*addr)),
        Upstream::Doh { url, client } if url == DOH_FALLBACK[0] => Some(Upstream::Doh {
            url: DOH_FALLBACK[1].to_string(),
            client: client.clone(),
        }),
        _ => None,
    }
}

const RECENT_ANSWERS: usize = 256;

/// The answers of one upstream that went to clients.
#[derive(Default)]
struct Answers {
    count: AtomicU64,
    recent_ms: Mutex<VecDeque<u32>>,
}

impl Answers {
    fn record(&self, took: Duration) {
        self.count.fetch_add(1, Ordering::Relaxed);
        let mut recent = self.recent_ms.lock().unwrap();
        if recent.len() == RECENT_ANSWERS {
            recent.pop_front();
        }
        recent.push_back(u32::try_from(took.as_millis()).unwrap_or(u32::MAX));
    }

    fn median_ms(&self) -> Option<u32> {
        let mut ms: Vec<u32> = self.recent_ms.lock().unwrap().iter().copied().collect();
        ms.sort_unstable();
        ms.get(ms.len() / 2).copied()
    }
}

#[derive(Serialize)]
pub struct UpstreamReport {
    pub addr: String,
    pub kind: &'static str,
    pub asked_first: bool,
    pub failed: bool,
    pub answers: u64,
    pub p50_ms: Option<u32>,
}

/// Knot Resolver sends one query in 20 to a server other than its choice.
const RETEST_ONE_IN: u16 = 20;

/// Strikes that make an upstream failed. A timeout or an error is all of
/// them: staying costs each client the full timeout. A REFUSED answer is
/// one: it can be about a single name, and staying costs one round trip.
const FAILED_AT: u32 = 20;

/// On heavy traffic, two equal upstreams would otherwise trade places every few minutes.
const RACE_EVERY: Duration = Duration::from_secs(60);

impl UpstreamPool {
    pub fn new(primary: Vec<Upstream>, mut fallback: Vec<Upstream>) -> Self {
        fallback.retain(|u| !primary.contains(u));
        let health = Health::new(&primary, fallback.len());
        Self {
            primary,
            fallback,
            health,
        }
    }

    /// The upstream that the next query asks first.
    pub fn preferred(&self) -> Option<&Upstream> {
        self.order().first().map(|&i| self.upstream(i))
    }

    pub fn set_primary(&mut self, primary: Vec<Upstream>) {
        self.primary = primary;
        self.reset_health();
    }

    fn reset_health(&mut self) {
        self.health = Health::new(&self.primary, self.fallback.len());
    }

    /// A racer without an open connection loses each race by its TLS handshake.
    pub fn keepalive_targets(&self, racing: bool) -> Vec<&Upstream> {
        let mut targets: Vec<&Upstream> = self.preferred().into_iter().collect();
        if racing {
            for &i in &self.health.racers {
                let racer = self.upstream(i);
                if !targets.contains(&racer) {
                    targets.push(racer);
                }
            }
        }
        targets
    }

    fn challenger(&self, first: usize, draw: u16, now: Instant) -> Option<usize> {
        let racers = &self.health.racers;
        if !draw.is_multiple_of(RETEST_ONE_IN)
            || !racers.contains(&first)
            || self.retest_target(first, draw).is_some()
        {
            return None;
        }
        let mut race = self.health.race.lock().unwrap();
        if race
            .last
            .is_some_and(|last| now.duration_since(last) < RACE_EVERY)
        {
            return None;
        }
        race.last = Some(now);
        let others: Vec<usize> = racers.iter().copied().filter(|&i| i != first).collect();
        Some(others[race.turn % others.len()])
    }

    fn record_race(&self, racer: usize, won: bool) {
        let mut race = self.health.race.lock().unwrap();
        if won {
            race.wins += 1;
        } else {
            race.losses += 1;
        }
        match (race.wins, race.losses) {
            (7, _) => self.health.choice.store(racer, Ordering::Relaxed),
            (_, 2) => race.turn += 1,
            _ => return,
        }
        (race.wins, race.losses) = (0, 0);
    }

    fn upstream(&self, i: usize) -> &Upstream {
        self.primary
            .get(i)
            .unwrap_or_else(|| &self.fallback[i - self.primary.len()])
    }

    /// ODoH is never failed: asking the fallback first would leave the
    /// oblivious path.
    fn is_failed(&self, i: usize) -> bool {
        !matches!(self.upstream(i), Upstream::Odoh { .. })
            && self.health.strikes[i].load(Ordering::Relaxed) >= FAILED_AT
    }

    fn set_failed(&self, i: usize, failed: bool) {
        let strikes = if failed { FAILED_AT } else { 0 };
        self.health.strikes[i].store(strikes, Ordering::Relaxed);
    }

    fn add_strike(&self, i: usize) {
        self.health.strikes[i].fetch_add(1, Ordering::Relaxed);
    }

    /// A failed choice keeps its list place among the failed upstreams.
    fn order(&self) -> Vec<usize> {
        let choice = self.health.choice.load(Ordering::Relaxed);
        let mut order: Vec<usize> = (0..self.health.strikes.len()).collect();
        order.sort_by_key(|&i| {
            let failed = self.is_failed(i);
            (failed, !failed && i != choice)
        });
        order
    }

    /// When `draw` hits, a failed upstream listed before the answer, or any failed racer, gets a
    /// copy of the query, so no client waits to learn that it is back.
    fn retest_target(&self, answered: usize, draw: u16) -> Option<usize> {
        let failed: Vec<usize> = (0..self.health.strikes.len())
            .filter(|&i| (i < answered || self.health.racers.contains(&i)) && self.is_failed(i))
            .collect();
        if failed.is_empty() || !draw.is_multiple_of(RETEST_ONE_IN) {
            return None;
        }
        Some(failed[usize::from(draw / RETEST_ONE_IN) % failed.len()])
    }

    /// One copy at a time, so a dead upstream cannot collect tasks.
    async fn retest(self, i: usize, wire: Vec<u8>, timeout_duration: Duration) {
        if self.health.retesting.swap(true, Ordering::Relaxed) {
            return;
        }
        let answer = forward_query_raw(&wire, self.upstream(i), timeout_duration).await;
        if answer.is_ok_and(|resp| is_usable_answer(&resp)) {
            self.set_failed(i, false);
        }
        self.health.retesting.store(false, Ordering::Relaxed);
    }

    /// Replace the primaries with `new` if they differ. Returns `true` if the
    /// pool changed.
    ///
    /// Keeps the `companion` of the primary in step with it. Failover chains
    /// `fallback` *after* the primaries, so a companion left over from the
    /// previous network is retried before anything reachable (#169).
    pub fn maybe_replace_primary(&mut self, new: Vec<Upstream>) -> bool {
        if self.primary == new {
            return false;
        }
        if let Some(stale) = self.primary.first().and_then(companion) {
            self.fallback.retain(|u| *u != stale);
        }
        if let Some(fresh) = new.first().and_then(companion) {
            if !self.fallback.contains(&fresh) {
                self.fallback.push(fresh);
            }
        }
        self.primary = new;
        self.reset_health();
        true
    }

    /// Update the primary upstream if `new_addr` (parsed with `port`) differs
    /// from the current preferred upstream. Returns `true` if the pool changed.
    pub fn maybe_update_primary(&mut self, new_addr: &str, port: u16) -> bool {
        let Ok(new_sock) = format!("{}:{}", new_addr, port).parse::<SocketAddr>() else {
            return false;
        };
        self.maybe_replace_primary(vec![Upstream::Udp(new_sock)])
    }

    /// Each upstream in list order, with the answers it gave to clients.
    pub fn report(&self) -> Vec<UpstreamReport> {
        let first = self.order().first().copied();
        self.health
            .answers
            .iter()
            .enumerate()
            .map(|(i, answers)| UpstreamReport {
                addr: self.upstream(i).to_string(),
                kind: if i < self.primary.len() {
                    "primary"
                } else if self.is_tcp_copy(self.upstream(i)) {
                    "tcp_backup"
                } else {
                    "fallback"
                },
                asked_first: first == Some(i),
                failed: self.is_failed(i),
                answers: answers.count.load(Ordering::Relaxed),
                p50_ms: answers.median_ms(),
            })
            .collect()
    }

    pub fn label(&self) -> String {
        match self.preferred() {
            Some(u) => {
                let fallbacks = self.fallback.iter().filter(|f| !self.is_tcp_copy(f));
                let total = self.primary.len() + fallbacks.count();
                if total > 1 {
                    format!("{} (+{} more)", u, total - 1)
                } else {
                    u.to_string()
                }
            }
            None => "none".to_string(),
        }
    }

    fn is_tcp_copy(&self, fallback: &Upstream) -> bool {
        matches!(fallback, Upstream::Tcp(addr) if self.primary.contains(&Upstream::Udp(*addr)))
    }
}

pub async fn forward_query(
    query: &DnsPacket,
    upstream: &Upstream,
    timeout_duration: Duration,
) -> Result<DnsPacket> {
    let mut send_buffer = BytePacketBuffer::new();
    query.write(&mut send_buffer)?;
    let data = forward_query_raw(send_buffer.filled(), upstream, timeout_duration).await?;
    let mut recv_buffer = BytePacketBuffer::from_bytes(&data);
    DnsPacket::from_buffer(&mut recv_buffer)
}

pub(crate) async fn forward_udp(
    query: &DnsPacket,
    upstream: SocketAddr,
    timeout_duration: Duration,
) -> Result<DnsPacket> {
    let mut send_buffer = BytePacketBuffer::new();
    query.write(&mut send_buffer)?;

    let socket = connected_udp(upstream).await?;
    socket.send(send_buffer.filled()).await?;

    // Loop until a datagram answers the exact question we asked, or the deadline
    // lapses. A spoof that raced the real reply onto our ephemeral port (SAD DNS
    // infers it) fails the match and must not end the wait — a single recv would
    // let the first forged packet win (§ RFC 5452 acceptance check). The txid is
    // the first two wire bytes, so reject the flood cheaply before a full parse.
    let want_id = query.header.id.to_be_bytes();
    let deadline = tokio::time::Instant::now() + timeout_duration;
    let mut recv_buf = vec![0u8; crate::wire::MAX_UPSTREAM_PAYLOAD as usize + 1];
    loop {
        let size = timeout_at(deadline, socket.recv(&mut recv_buf)).await??;
        // Over the cap: the kernel cut an oversized datagram to fit, and a cut
        // wire is indistinguishable from a full one. Under 12: no DNS header.
        if !(12..=crate::wire::MAX_UPSTREAM_PAYLOAD as usize).contains(&size)
            || recv_buf[..2] != want_id
        {
            continue;
        }
        let mut recv_buffer = BytePacketBuffer::from_bytes(&recv_buf[..size]);
        if let Ok(resp) = DnsPacket::from_buffer(&mut recv_buffer) {
            if response_matches(query, &resp) {
                return Ok(resp);
            }
        }
    }
}

/// A connected UDP socket to `upstream`: the kernel then drops datagrams from
/// anyone but it, leaving source-spoofed off-path injection as the only path in.
async fn connected_udp(upstream: SocketAddr) -> Result<UdpSocket> {
    let bind_addr = if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(upstream).await?;
    Ok(socket)
}

/// A UDP reply we'll act on: QR=1, our transaction ID, and the same question we
/// asked (case-insensitive name, same type). The connected socket already drops
/// off-source datagrams; this rejects a source-spoofing off-path injection that
/// forged the upstream's address to race the real answer.
fn response_matches(query: &DnsPacket, resp: &DnsPacket) -> bool {
    if !resp.header.response || resp.header.id != query.header.id {
        return false;
    }
    match resp.questions.first() {
        Some(got) => query.questions.first().is_some_and(|asked| {
            asked.qtype == got.qtype && asked.name.eq_ignore_ascii_case(&got.name)
        }),
        // Some servers drop the question on errors (FORMERR/REFUSED). Accept
        // one only when it carries nothing to cache — a bare failure — so a
        // forged answer can't ride in without naming the question it answers.
        None => resp.answers.is_empty() && resp.authorities.is_empty(),
    }
}

/// DNS over TCP (RFC 1035 §4.2.2): 2-byte length prefix, then the DNS message.
pub(crate) async fn forward_tcp(
    query: &DnsPacket,
    upstream: SocketAddr,
    timeout_duration: Duration,
) -> Result<DnsPacket> {
    let mut send_buffer = BytePacketBuffer::new();
    query.write(&mut send_buffer)?;
    let data = forward_tcp_raw(send_buffer.filled(), upstream, timeout_duration).await?;
    let mut recv_buffer = BytePacketBuffer::from_bytes(&data);
    DnsPacket::from_buffer(&mut recv_buffer)
}

async fn forward_tcp_raw(
    wire: &[u8],
    upstream: SocketAddr,
    timeout_duration: Duration,
) -> Result<Vec<u8>> {
    let mut stream = timeout(timeout_duration, TcpStream::connect(upstream)).await??;
    exchange_framed(&mut stream, wire, timeout_duration).await
}

type DotStream = tokio_rustls::client::TlsStream<TcpStream>;

/// Cloudflare and Quad9 close an idle DoT connection after about 10 s.
const DOT_IDLE: Duration = Duration::from_secs(10);
const DOT_MAX_IDLE: usize = 8;

/// Open connections to one DoT upstream that wait for the next query. The
/// clones of the upstream share them.
#[derive(Default)]
pub struct DotIdle(Mutex<Vec<(DotStream, SystemTime)>>);

impl DotIdle {
    /// The connection used last. Its age is wall-clock time: `Instant` stops
    /// while the machine sleeps, and the server closes the connection anyway.
    fn take(&self, now: SystemTime) -> Option<DotStream> {
        let mut idle = self.0.lock().unwrap();
        let (stream, since) = idle.pop()?;
        if now.duration_since(since).is_ok_and(|age| age < DOT_IDLE) {
            return Some(stream);
        }
        // The newest is too old, so the others are too.
        idle.clear();
        None
    }

    fn put(&self, stream: DotStream, now: SystemTime) {
        let mut idle = self.0.lock().unwrap();
        if idle.len() < DOT_MAX_IDLE {
            idle.push((stream, now));
        }
    }
}

async fn forward_dot_raw(
    wire: &[u8],
    addr: SocketAddr,
    tls_name: &Option<String>,
    connector: &tokio_rustls::TlsConnector,
    idle: &DotIdle,
    timeout_duration: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout_duration;
    // The server can close an idle connection at any time (RFC 7858 §3.4), and
    // a connection can die with no close at all. An idle connection gets half
    // of the time, so that a new one can still answer.
    if let Some(mut tls) = idle.take(SystemTime::now()) {
        let reused = timeout(timeout_duration / 2, async {
            let resp = exchange_framed(&mut tls, wire, timeout_duration).await?;
            usable_reply(wire, resp)
        })
        .await;
        if let Ok(Ok(resp)) = reused {
            idle.put(tls, SystemTime::now());
            return Ok(resp);
        }
    }
    let left = deadline.saturating_duration_since(Instant::now());

    let mut tls = dot_connect(addr, tls_name, connector, left).await?;
    let resp = exchange_framed(&mut tls, wire, left).await?;
    idle.put(tls, SystemTime::now());
    Ok(resp)
}

async fn dot_connect(
    addr: SocketAddr,
    tls_name: &Option<String>,
    connector: &tokio_rustls::TlsConnector,
    timeout_duration: Duration,
) -> Result<DotStream> {
    use rustls::pki_types::ServerName;

    let server_name = match tls_name {
        Some(name) => ServerName::try_from(name.clone())?,
        None => ServerName::try_from(addr.ip().to_string())?,
    };

    let tcp = connect_nodelay(addr, timeout_duration).await?;
    Ok(timeout(timeout_duration, connector.connect(server_name, tcp)).await??)
}

/// A TLS handshake ends with a small write. With Nagle on, the kernel then
/// holds the query until the server acknowledges that write.
async fn connect_nodelay(addr: SocketAddr, timeout_duration: Duration) -> Result<TcpStream> {
    let tcp = timeout(timeout_duration, TcpStream::connect(addr)).await??;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

async fn exchange_framed<S>(
    stream: &mut S,
    wire: &[u8],
    timeout_duration: Duration,
) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Single write: Microsoft/Azure DNS servers close TCP connections on split segments
    let mut outbuf = Vec::with_capacity(2 + wire.len());
    outbuf.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    outbuf.extend_from_slice(wire);
    timeout(timeout_duration, stream.write_all(&outbuf)).await??;

    let mut len_buf = [0u8; 2];
    timeout(timeout_duration, stream.read_exact(&mut len_buf)).await??;
    let mut data = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    timeout(timeout_duration, stream.read_exact(&mut data)).await??;
    Ok(data)
}

fn query_without_edns(wire: &[u8]) -> Option<Vec<u8>> {
    let mut query = DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(wire)).ok()?;
    query.edns.take()?;
    let mut out = BytePacketBuffer::new();
    query.write(&mut out).ok()?;
    Some(out.filled().to_vec())
}

fn upstream_query(wire: &[u8], transport: UpstreamTransport) -> Vec<u8> {
    use UpstreamTransport::*;
    let mut sent = match transport {
        Udp => return wire.to_vec(),
        _ => crate::wire::maximize_payload(wire).into_owned(),
    };
    if matches!(transport, Doh | Dot | Odoh) {
        crate::wire::pad_query(&mut sent);
    }
    sent
}

/// One reply path for every transport: dispatch, validate, and resolve TC=1.
/// A truncated reply never leaves this function — it is uncacheable, and our
/// own clients' TCP retries re-enter this same path. UDP keeps the datagram
/// budget and escalates to TCP (RFC 1035 §4.2.1) within what remains of the
/// timeout; a stream transport already asked for our full ceiling, so its TC
/// means an answer past what we could parse — that, like a failed or unusable
/// retry, counts as a failed upstream and the caller's failover moves on.
///
/// Upstream sees a fresh random ID, not `wire`'s: an off-path spoofer that
/// learns our source port (SAD DNS, a local app probing `bind()`) must still
/// guess it. The reply gets `wire`'s ID back.
pub async fn forward_query_raw(
    wire: &[u8],
    upstream: &Upstream,
    timeout_duration: Duration,
) -> Result<Vec<u8>> {
    if wire.len() < 12 {
        return Err("query shorter than a DNS header".into());
    }
    let start = Instant::now();
    let mut sent = upstream_query(wire, upstream.transport());
    crate::wire::patch_id(&mut sent, crate::packet::random_id());
    let resp = match upstream {
        Upstream::Udp(addr) => forward_udp_raw(&sent, *addr, timeout_duration).await,
        Upstream::Tcp(addr) => forward_tcp_raw(&sent, *addr, timeout_duration).await,
        Upstream::Doh { url, client } => {
            forward_doh_raw(&sent, url, client, timeout_duration).await
        }
        Upstream::Dot {
            addr,
            tls_name,
            connector,
            idle,
        } => forward_dot_raw(&sent, *addr, tls_name, connector, idle, timeout_duration).await,
        Upstream::Odoh {
            relay_url,
            target_path,
            client,
            target_config,
        } => {
            query_through_relay(
                &sent,
                relay_url,
                target_path,
                client,
                target_config,
                timeout_duration,
            )
            .await
        }
    }?;

    let mut resp = usable_reply(&sent, resp)?;
    if matches!(upstream, Upstream::Udp(_)) && !udp_reply_answers_question(&sent, &resp) {
        return Err("plain-UDP upstream answered a different question".into());
    }
    let plain = matches!(upstream, Upstream::Udp(_) | Upstream::Tcp(_));
    if plain && crate::wire::rejects_edns(&resp) {
        if let Some(bare) = query_without_edns(wire) {
            let budget = timeout_duration.saturating_sub(start.elapsed());
            let retry = Box::pin(forward_query_raw(&bare, upstream, budget));
            if let Ok(Ok(answer)) = timeout(budget, retry).await {
                return Ok(answer);
            }
        }
    }
    if crate::wire::is_truncated(&resp) {
        let Upstream::Udp(addr) = upstream else {
            return Err("upstream truncated a stream-transport reply".into());
        };
        let budget = timeout_duration.saturating_sub(start.elapsed());
        let tcp = Upstream::Tcp(*addr);
        return timeout(budget, Box::pin(forward_query_raw(wire, &tcp, budget))).await?;
    }
    resp[..2].copy_from_slice(&wire[..2]);
    Ok(resp)
}

/// Plain-UDP forwarding shares the recursive path's off-path exposure, so it
/// gets the same RFC 5452 check: `usable_reply` gates id + QR, this adds the
/// question match. The TLS/HTTPS transports authenticate the peer, so they skip
/// it. Byte-level because `forward_query_raw` trades in wire, not packets.
fn udp_reply_answers_question(query_wire: &[u8], resp: &[u8]) -> bool {
    let parse = |b: &[u8]| {
        let mut buf = BytePacketBuffer::from_bytes(b);
        DnsPacket::from_buffer(&mut buf).ok()
    };
    matches!((parse(query_wire), parse(resp)), (Some(q), Some(r)) if response_matches(&q, &r))
}

/// A reply the pipeline can act on: the ID we sent, QR=1, and within
/// `BytePacketBuffer`'s capacity — `from_bytes` silently cuts a larger wire
/// into one that parses as garbage, becoming SERVFAIL plus a cache entry that
/// never parses until TTL expiry.
fn usable_reply(wire: &[u8], mut resp: Vec<u8>) -> Result<Vec<u8>> {
    crate::wire::strip_padding(&mut resp);
    let usable = resp.len() <= crate::wire::MAX_UPSTREAM_PAYLOAD as usize
        && resp.len() >= 12
        && resp.get(..2) == wire.get(..2)
        && crate::wire::is_response(&resp);
    if !usable {
        return Err("unusable upstream reply".into());
    }
    Ok(resp)
}

pub async fn forward_with_failover_raw(
    wire: &[u8],
    pool: &UpstreamPool,
    srtt: &RwLock<SrttCache>,
    timeout_duration: Duration,
    hedge_delay: Duration,
) -> Result<(Vec<u8>, UpstreamTransport)> {
    let draw = crate::packet::random_id();
    let (resp, answered, retest) =
        forward_in_order(wire, pool, srtt, timeout_duration, hedge_delay, draw).await?;
    if let Some((target, copy)) = retest {
        tokio::spawn(pool.clone().retest(target, copy, timeout_duration));
    }
    Ok((resp, pool.upstream(answered).transport()))
}

/// `srtt = false` turns off the failed state, so each query follows list order.
/// A re-test that `draw` selects comes back as its target and the query as it
/// went upstream, so the copy tests what a client query needs.
///
/// While no answer is in, the next upstream gets the query after each
/// `hedge_delay`, as RFC 8305 staggers connection attempts.
async fn forward_in_order(
    wire: &[u8],
    pool: &UpstreamPool,
    srtt: &RwLock<SrttCache>,
    timeout_duration: Duration,
    hedge_delay: Duration,
    draw: u16,
) -> Result<(Vec<u8>, usize, Option<(usize, Vec<u8>)>)> {
    let wire = &crate::wire::ensure_do_bit(wire)[..];
    let track = srtt.read().unwrap().is_enabled();
    let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    let mut refused = None;

    let ask = move |i: usize| async move {
        let start = Instant::now();
        let result = forward_query_raw(wire, pool.upstream(i), timeout_duration).await;
        (i, result, start.elapsed())
    };
    let mut open = FuturesUnordered::new();
    let mut open_since: Vec<(usize, Instant)> = Vec::new();
    let mut queue = pool.order();
    let mut race = match queue.first() {
        Some(&first) if track => pool
            .challenger(first, draw, Instant::now())
            .map(|racer| (first, racer)),
        _ => None,
    };
    if let Some((_, racer)) = race {
        queue.retain(|&i| i != racer);
        open_since.push((racer, Instant::now()));
        open.push(ask(racer));
    }
    let mut queue = queue.into_iter();
    let mut last_ask = Instant::now();
    let mut next = queue.next();

    loop {
        if let Some(i) = next.take() {
            last_ask = Instant::now();
            open_since.push((i, last_ask));
            open.push(ask(i));
        }
        let hedge = !hedge_delay.is_zero() && queue.len() > 0;
        let (i, result, took) = tokio::select! {
            biased;
            Some(done) = open.next() => done,
            _ = tokio::time::sleep(hedge_delay.saturating_sub(last_ask.elapsed())), if hedge => {
                next = queue.next();
                continue;
            }
            else => break,
        };
        open_since.retain(|&(j, _)| j != i);
        let raced = race.take_if(|&mut (first, racer)| i == first || i == racer);
        let upstream = pool.upstream(i);
        match result {
            Ok(resp) if is_refused(&resp) => {
                if track {
                    pool.add_strike(i);
                }
                log::debug!("upstream {} refused the query", upstream);
                refused.get_or_insert((resp, i, took));
            }
            Ok(resp) => {
                if is_usable_answer(&resp) {
                    pool.set_failed(i, false);
                    if let Some((_, racer)) = raced {
                        pool.record_race(racer, i == racer);
                    }
                    // Silent for a full delay while another upstream answered:
                    // one strike, so an upstream that drops every query becomes
                    // failed and no client waits for its timeout.
                    for &(j, since) in &open_since {
                        if track && since.elapsed() >= hedge_delay {
                            pool.add_strike(j);
                        }
                    }
                }
                pool.health.answers[i].record(took);
                let retest = pool
                    .retest_target(i, draw)
                    .map(|target| (target, wire.to_vec()));
                return Ok((resp, i, retest));
            }
            Err(e) => {
                if track {
                    pool.set_failed(i, true);
                }
                log::debug!("upstream {} failed: {}", upstream, e);
                last_err = Some(e);
            }
        }
        if open.is_empty() {
            next = queue.next();
        }
    }

    match refused {
        Some((resp, i, took)) => {
            pool.health.answers[i].record(took);
            Ok((resp, i, None))
        }
        None => Err(last_err.unwrap_or_else(|| "no upstream configured".into())),
    }
}

/// NOERROR or NXDOMAIN. SERVFAIL reaches the client and REFUSED moves the
/// query to the next upstream, but neither shows that the upstream resolves.
fn is_usable_answer(resp: &[u8]) -> bool {
    matches!(crate::wire::full_rcode(resp), 0 | 3)
}

fn is_refused(resp: &[u8]) -> bool {
    crate::wire::full_rcode(resp) == ResultCode::REFUSED as u16
}

async fn forward_udp_raw(
    wire: &[u8],
    upstream: SocketAddr,
    timeout_duration: Duration,
) -> Result<Vec<u8>> {
    let socket = connected_udp(upstream).await?;
    socket.send(wire).await?;

    // One byte of headroom: a datagram sized exactly to the buffer cannot be
    // told from one the kernel cut to fit, and a cut wire parses as garbage.
    let mut recv_buf = vec![0u8; crate::wire::MAX_UPSTREAM_PAYLOAD as usize + 1];
    let size = timeout(timeout_duration, socket.recv(&mut recv_buf)).await??;
    if size > crate::wire::MAX_UPSTREAM_PAYLOAD as usize {
        return Err("upstream reply exceeds the maximum payload".into());
    }
    recv_buf.truncate(size);
    Ok(recv_buf)
}

async fn forward_doh_raw(
    wire: &[u8],
    url: &str,
    client: &reqwest::Client,
    timeout_duration: Duration,
) -> Result<Vec<u8>> {
    let body = timeout(timeout_duration, async {
        let resp = client
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(wire.to_vec())
            .send()
            .await?
            .error_for_status()?;
        read_capped(resp, usize::from(u16::MAX)).await
    })
    .await??;
    log::debug!("DoH response: {} bytes", body.len());
    Ok(body)
}

/// Send a lightweight keepalive query to a DoH upstream to prevent
/// the HTTP/2 + TLS connection from going idle and being torn down.
/// The first call doubles as a startup warm-up: bootstrap-resolver failures
/// (unreachable Quad9/Cloudflare defaults, misconfigured hostname upstream)
/// surface here rather than on the first client query.
pub async fn keepalive_doh(upstream: &Upstream) {
    if let Upstream::Doh { url, client } = upstream {
        // Query for . NS — minimal, always succeeds, response is small
        let wire: &[u8] = &[
            0x00, 0x00, // ID
            0x01, 0x00, // flags: RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN=0, NS=0, AR=0
            0x00, // root name (.)
            0x00, 0x02, // type NS
            0x00, 0x01, // class IN
        ];
        if let Err(e) = forward_doh_raw(wire, url, client, Duration::from_secs(5)).await {
            log::warn!("DoH keepalive to {} failed: {}", url, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::packet::EdnsOpt;
    use crate::question::QueryType;
    use crate::record::DnsRecord;
    use crate::testutil::to_wire;

    #[test]
    fn tls_offers_post_quantum_first_and_no_p384() {
        use rustls::NamedGroup::{secp256r1, X25519, X25519MLKEM768};
        let _ = numa_tls_builder();
        let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, [X25519MLKEM768, X25519, secp256r1]);
    }

    #[tokio::test]
    async fn odoh_clients_do_not_follow_a_redirect() {
        let bounce = || async { axum::response::Redirect::temporary("/dns-query") };
        let app = axum::Router::new().route("/relay", axum::routing::post(bounce));
        let url = format!("http://{}/relay", crate::testutil::serve(app).await);
        for client in [build_relay_client(1), build_odoh_client(None)] {
            let resp = client.post(&url).body("sealed query").send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        }
    }

    #[tokio::test]
    async fn a_dot_connection_has_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = connect_nodelay(listener.local_addr().unwrap(), Duration::from_secs(2))
            .await
            .unwrap();
        assert!(tcp.nodelay().unwrap(), "Nagle holds the first query");
    }

    #[tokio::test]
    async fn dot_queries_reuse_a_connection() {
        let query = make_query();
        let reply = to_wire(&make_response(&query));
        let (upstream, connections) = crate::testutil::dot_upstream_raw(reply, usize::MAX).await;

        for _ in 0..3 {
            let resp = forward_query_raw(&to_wire(&query), &upstream, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(crate::wire::full_rcode(&resp), 0);
        }
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_dot_connection_that_the_server_closed_is_replaced() {
        let query = make_query();
        let reply = to_wire(&make_response(&query));
        let (upstream, connections) = crate::testutil::dot_upstream_raw(reply, 1).await;

        for _ in 0..3 {
            forward_query_raw(&to_wire(&query), &upstream, Duration::from_secs(2))
                .await
                .expect("a closed idle connection is not a failed upstream");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn an_idle_dot_connection_expires() {
        let (upstream, _) = crate::testutil::dot_upstream_raw(Vec::new(), usize::MAX).await;
        let Upstream::Dot {
            addr,
            tls_name,
            connector,
            idle,
        } = &upstream
        else {
            unreachable!()
        };
        let connect = || dot_connect(*addr, tls_name, connector, Duration::from_secs(2));
        let now = SystemTime::now();

        idle.put(connect().await.unwrap(), now);
        assert!(idle.take(now + DOT_IDLE - Duration::from_secs(1)).is_some());

        idle.put(connect().await.unwrap(), now);
        idle.put(connect().await.unwrap(), now);
        assert!(idle.take(now + DOT_IDLE).is_none(), "used when too old");
        assert!(idle.take(now).is_none(), "an older connection stayed");

        idle.put(connect().await.unwrap(), now);
        assert!(
            idle.take(now - Duration::from_secs(1)).is_none(),
            "used after the clock went back"
        );

        for _ in 0..=DOT_MAX_IDLE {
            idle.put(connect().await.unwrap(), now);
        }
        assert_eq!(std::iter::from_fn(|| idle.take(now)).count(), DOT_MAX_IDLE);
    }

    /// Asks a query while the pool holds a connection on which `sent` went
    /// out and nothing was read. The answer must come on a new connection.
    async fn ask_with_idle_dot_connection(sent: &[u8], timeout_duration: Duration) {
        let mut wire = to_wire(&make_query());
        crate::wire::patch_id(&mut wire, 2);
        let reply = to_wire(&make_response(&make_query()));
        let (upstream, connections) = crate::testutil::dot_upstream_raw(reply, usize::MAX).await;
        let Upstream::Dot {
            addr,
            tls_name,
            connector,
            idle,
        } = &upstream
        else {
            unreachable!()
        };

        let mut tls = dot_connect(*addr, tls_name, connector, timeout_duration)
            .await
            .unwrap();
        tls.write_all(sent).await.unwrap();
        idle.put(tls, SystemTime::now());

        let resp = forward_dot_raw(&wire, *addr, tls_name, connector, idle, timeout_duration)
            .await
            .expect("no answer on a new connection");
        assert_eq!(resp[..2], wire[..2]);
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_answer_to_an_older_query_is_not_used() {
        let mut older = to_wire(&make_query());
        crate::wire::patch_id(&mut older, 1);
        let framed = [&(older.len() as u16).to_be_bytes()[..], &older].concat();

        ask_with_idle_dot_connection(&framed, Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn a_silent_idle_dot_connection_leaves_time_for_a_new_one() {
        // The stub waits for the rest of this frame, so it answers nothing.
        ask_with_idle_dot_connection(&u16::MAX.to_be_bytes(), Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn exchange_framed_times_out_when_peer_stops_reading() {
        let (mut client, _peer) = tokio::io::duplex(64);
        let wire = vec![0u8; 4096];
        let result = timeout(
            Duration::from_secs(2),
            exchange_framed(&mut client, &wire, Duration::from_millis(100)),
        )
        .await
        .expect("exchange must give up on its own");
        assert!(result.is_err());
    }

    #[test]
    fn upstream_display_udp() {
        let u = Upstream::Udp("9.9.9.9:53".parse().unwrap());
        assert_eq!(u.to_string(), "9.9.9.9:53");
    }

    #[test]
    fn upstream_display_doh() {
        let u = Upstream::Doh {
            url: "https://dns.quad9.net/dns-query".to_string(),
            client: crate::forward::default_client(),
        };
        assert_eq!(u.to_string(), "https://dns.quad9.net/dns-query");
    }

    #[test]
    fn upstream_display_tcp() {
        let u = Upstream::Tcp("9.9.9.9:53".parse().unwrap());
        assert_eq!(u.to_string(), "tcp://9.9.9.9:53");
    }

    fn make_query() -> DnsPacket {
        DnsPacket::query(0xABCD, "example.com", QueryType::A)
    }

    fn make_response(query: &DnsPacket) -> DnsPacket {
        let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
        resp.answers.push(DnsRecord::A {
            domain: "example.com".to_string(),
            addr: "93.184.216.34".parse().unwrap(),
            ttl: 300,
        });
        resp
    }

    /// A DoH upstream answering `response`, plus the queries it received.
    async fn doh_upstream(
        response: Vec<u8>,
    ) -> (Upstream, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        slow_doh(response, Duration::ZERO).await
    }

    async fn slow_doh(
        response: Vec<u8>,
        delay: Duration,
    ) -> (Upstream, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        let (url, rx) = crate::testutil::doh_upstream_raw(response, delay).await;
        let upstream = Upstream::Doh {
            url,
            client: crate::forward::default_client(),
        };
        (upstream, rx)
    }

    #[tokio::test]
    async fn doh_mock_server_resolves() {
        let query = make_query();
        let (upstream, _rx) = doh_upstream(to_wire(&make_response(&query))).await;

        let result = forward_query(&query, &upstream, Duration::from_secs(2))
            .await
            .expect("DoH forward should succeed");

        assert_eq!(result.header.id, 0xABCD);
        assert!(result.header.response);
        assert_eq!(result.header.rescode, ResultCode::NOERROR);
        assert_eq!(result.answers.len(), 1);
        match &result.answers[0] {
            DnsRecord::A { domain, addr, ttl } => {
                assert_eq!(domain, "example.com");
                assert_eq!(
                    *addr,
                    "93.184.216.34".parse::<std::net::Ipv4Addr>().unwrap()
                );
                assert_eq!(*ttl, 300);
            }
            other => panic!("expected A record, got {:?}", other),
        }
    }

    async fn serve_doh(app: axum::Router) -> Upstream {
        Upstream::Doh {
            url: format!("http://{}/dns-query", crate::testutil::serve(app).await),
            client: crate::forward::default_client(),
        }
    }

    #[tokio::test]
    async fn doh_http_error_propagates() {
        let app = axum::Router::new().route(
            "/dns-query",
            axum::routing::post(|| async {
                (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "bad")
            }),
        );
        let upstream = serve_doh(app).await;

        let result = forward_query(&make_query(), &upstream, Duration::from_secs(2)).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn doh_timeout() {
        let app = axum::Router::new().route(
            "/dns-query",
            axum::routing::post(|| async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                "never"
            }),
        );
        let upstream = serve_doh(app).await;

        let result = forward_query(&make_query(), &upstream, Duration::from_millis(100)).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn doh_timeout_covers_a_stalled_body() {
        let app = axum::Router::new().route(
            "/dns-query",
            axum::routing::post(|| async { crate::testutil::body_then_stall(1) }),
        );
        let upstream = serve_doh(app).await;

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            forward_query(&make_query(), &upstream, Duration::from_millis(100)),
        )
        .await
        .expect("query outlived its timeout waiting for the body");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn doh_body_over_the_cap_fails_before_it_ends() {
        let app = axum::Router::new().route(
            "/dns-query",
            axum::routing::post(|| async {
                crate::testutil::body_then_stall(usize::from(u16::MAX) + 1)
            }),
        );
        let upstream = serve_doh(app).await;

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            forward_query(&make_query(), &upstream, Duration::from_secs(5)),
        )
        .await
        .expect("an over-cap body was read until the query timeout");
        assert!(result.unwrap_err().to_string().contains("length limit"));
    }

    #[test]
    fn parse_addr_ip_only() {
        let addr = parse_upstream_addr("1.2.3.4", 53).unwrap();
        assert_eq!(addr, "1.2.3.4:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_addr_ip_port() {
        let addr = parse_upstream_addr("1.2.3.4:5353", 53).unwrap();
        assert_eq!(addr, "1.2.3.4:5353".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_addr_ipv6_bracketed() {
        let addr = parse_upstream_addr("[::1]:5553", 53).unwrap();
        assert_eq!(addr, "[::1]:5553".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_addr_ipv6_bare() {
        let addr = parse_upstream_addr("::1", 53).unwrap();
        assert_eq!(addr, "[::1]:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parse_tcp_scheme_default_port() {
        let u = parse_upstream("tcp://1.2.3.4", 53, None).unwrap();
        assert_eq!(u, Upstream::Tcp("1.2.3.4:53".parse().unwrap()));
    }

    #[test]
    fn parse_tcp_scheme_explicit_port() {
        let u = parse_upstream("tcp://1.2.3.4:5353", 53, None).unwrap();
        assert_eq!(u, Upstream::Tcp("1.2.3.4:5353".parse().unwrap()));
    }

    #[test]
    fn parse_udp_scheme() {
        let u = parse_upstream("udp://1.2.3.4", 53, None).unwrap();
        assert_eq!(u, Upstream::Udp("1.2.3.4:53".parse().unwrap()));
        let u = parse_upstream("udp://[::1]:5353", 53, None).unwrap();
        assert_eq!(u, Upstream::Udp("[::1]:5353".parse().unwrap()));
    }

    #[test]
    fn pool_drops_a_fallback_that_is_also_a_primary() {
        let addr = "10.0.0.1:53".parse().unwrap();
        let pool = UpstreamPool::new(
            vec![Upstream::Udp(addr), Upstream::Tcp(addr)],
            vec![Upstream::Tcp(addr)],
        );
        assert!(pool.fallback.is_empty());
    }

    #[test]
    fn pool_label_single() {
        let pool = UpstreamPool::new(vec![Upstream::Udp("1.2.3.4:53".parse().unwrap())], vec![]);
        assert_eq!(pool.label(), "1.2.3.4:53");
    }

    #[test]
    fn pool_label_multi() {
        let pool = UpstreamPool::new(
            vec![Upstream::Udp("1.2.3.4:53".parse().unwrap())],
            vec![Upstream::Udp("8.8.8.8:53".parse().unwrap())],
        );
        assert_eq!(pool.label(), "1.2.3.4:53 (+1 more)");
    }

    #[test]
    fn pool_label_leaves_out_the_tcp_copy() {
        let pool = UpstreamPool::new(vec![udp("1.2.3.4:53")], vec![tcp("1.2.3.4:53")]);
        assert_eq!(pool.label(), "1.2.3.4:53");

        let pool = UpstreamPool::new(
            vec![udp("1.2.3.4:53")],
            vec![udp("8.8.8.8:53"), tcp("1.2.3.4:53")],
        );
        assert_eq!(pool.label(), "1.2.3.4:53 (+1 more)");
    }

    #[test]
    fn report_tags_only_the_tcp_copy_of_a_primary() {
        let pool = UpstreamPool::new(
            vec![udp("10.0.0.1:53"), tcp("10.0.0.1:53"), udp("10.0.0.2:53")],
            vec![udp("8.8.8.8:53"), tcp("10.0.0.2:53")],
        );
        let kinds: Vec<_> = pool.report().iter().map(|u| u.kind).collect();
        assert_eq!(
            kinds,
            ["primary", "primary", "primary", "fallback", "tcp_backup"]
        );
    }

    fn udp(addr: &str) -> Upstream {
        Upstream::Udp(addr.parse().unwrap())
    }

    fn tcp(addr: &str) -> Upstream {
        Upstream::Tcp(addr.parse().unwrap())
    }

    const RETEST: u16 = 0;

    #[test]
    fn failed_upstreams_go_last_in_list_order() {
        let pool = UpstreamPool::new(
            vec![udp("10.0.0.1:53"), udp("10.0.0.2:53")],
            vec![udp("10.0.0.3:53")],
        );
        assert_eq!(pool.order(), [0, 1, 2]);
        pool.set_failed(0, true);
        assert_eq!(pool.order(), [1, 2, 0]);
        pool.set_failed(1, true);
        pool.set_failed(2, true);
        assert_eq!(
            pool.order(),
            [0, 1, 2],
            "all failed: start again at the first"
        );
    }

    #[test]
    fn preferred_is_the_upstream_asked_first() {
        let pool = UpstreamPool::new(vec![udp("10.0.0.1:53")], vec![udp("10.0.0.2:53")]);
        assert_eq!(pool.preferred().unwrap().to_string(), "10.0.0.1:53");

        pool.set_failed(0, true);
        assert_eq!(pool.preferred().unwrap().to_string(), "10.0.0.2:53");
    }

    #[test]
    fn retest_targets_a_failed_upstream_listed_before_the_answer() {
        // No racers: the first primary is local, the others are not.
        let pool = UpstreamPool::new(
            vec![udp("10.0.0.1:53"), udp("8.8.8.8:53"), udp("9.9.9.9:53")],
            vec![],
        );
        pool.set_failed(0, true);
        pool.set_failed(2, true);

        assert_eq!(pool.retest_target(1, RETEST), Some(0), "2 is listed after");
        assert_eq!(pool.retest_target(1, RETEST + 1), None, "not drawn");
        assert_eq!(pool.retest_target(0, RETEST), None);
    }

    #[tokio::test]
    async fn a_retest_brings_back_a_primary_that_answers_again() {
        let query = make_query();
        let response = to_wire(&make_response(&query));
        let (first, mut first_rx) = doh_upstream(response.clone()).await;
        let (second, mut second_rx) = doh_upstream(response).await;
        let pool = UpstreamPool::new(vec![first, second], vec![]);
        pool.set_failed(0, true);
        let srtt = RwLock::new(SrttCache::new(true));
        let (wire, timeout) = (to_wire(&query), Duration::from_secs(2));
        let ask = || forward_in_order(&wire, &pool, &srtt, timeout, Duration::ZERO, RETEST);

        let (_, _, retest) = ask().await.unwrap();
        let client = second_rx.try_recv().expect("the second primary answered");
        assert!(first_rx.try_recv().is_err(), "a client query went to it");

        let (target, copy) = retest.expect("drawn");
        pool.clone().retest(target, copy, timeout).await;
        let copy = first_rx.try_recv().expect("the copy");
        assert_eq!(copy[2..], client[2..], "the copy is not the client's query");

        ask().await.unwrap();
        assert!(first_rx.try_recv().is_ok(), "queries did not go back to it");
    }

    #[tokio::test]
    async fn only_noerror_or_nxdomain_ends_the_failed_state() {
        let query = make_query();
        let reply = |rescode| DnsPacket::response_from(&query, rescode);
        let mut badvers = reply(ResultCode::NOERROR);
        badvers.edns = Some(EdnsOpt {
            extended_rcode: 1,
            ..Default::default()
        });

        for (reply, stays_failed) in [
            (reply(ResultCode::NXDOMAIN), false),
            (reply(ResultCode::REFUSED), true),
            (badvers, true),
        ] {
            let (first, _rx) = doh_upstream(to_wire(&reply)).await;
            let pool = UpstreamPool::new(vec![first], vec![]);
            pool.set_failed(0, true);

            pool.clone()
                .retest(0, to_wire(&query), Duration::from_secs(2))
                .await;

            assert_eq!(pool.is_failed(0), stays_failed, "{:?}", reply.edns);
        }
    }

    #[tokio::test]
    async fn a_refused_query_goes_to_the_next_upstream() {
        let query = make_query();
        let refused = to_wire(&DnsPacket::response_from(&query, ResultCode::REFUSED));
        let srtt = RwLock::new(SrttCache::new(true));

        for (second, rescode) in [
            (to_wire(&make_response(&query)), ResultCode::NOERROR),
            (refused.clone(), ResultCode::REFUSED),
        ] {
            let (first, _rx) = doh_upstream(refused.clone()).await;
            let (second, _rx) = doh_upstream(second).await;
            let pool = UpstreamPool::new(vec![first, second], vec![]);

            let start = Instant::now();
            let (resp, _, _) = forward_in_order(
                &to_wire(&query),
                &pool,
                &srtt,
                Duration::from_secs(2),
                Duration::from_secs(1),
                RETEST + 1,
            )
            .await
            .expect("refused by all is still an answer");

            assert_eq!(crate::wire::full_rcode(&resp), rescode as u16);
            assert_eq!(pool.order(), [0, 1], "one refusal moved the upstream");
            assert!(
                start.elapsed() < Duration::from_millis(500),
                "a refusal waited for the hedge delay"
            );
        }
    }

    #[tokio::test]
    async fn refusals_in_a_row_make_an_upstream_failed() {
        let query = make_query();
        let refused = to_wire(&DnsPacket::response_from(&query, ResultCode::REFUSED));
        let (first, _rx) = doh_upstream(refused).await;
        let (second, _rx) = doh_upstream(to_wire(&make_response(&query))).await;
        let pool = UpstreamPool::new(vec![first, second], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));
        let (wire, timeout) = (to_wire(&query), Duration::from_secs(2));
        let ask = || forward_in_order(&wire, &pool, &srtt, timeout, Duration::ZERO, RETEST + 1);

        for _ in 1..FAILED_AT {
            ask().await.unwrap();
        }
        // What a usable answer from the first upstream does.
        pool.set_failed(0, false);
        for _ in 1..FAILED_AT {
            ask().await.unwrap();
        }
        assert_eq!(
            pool.order(),
            [0, 1],
            "a usable answer did not reset the count"
        );

        ask().await.unwrap();
        assert_eq!(pool.order(), [1, 0]);
    }

    const HEDGE: Duration = Duration::from_millis(50);

    #[tokio::test]
    async fn the_report_counts_only_the_answers_that_reach_the_client() {
        let query = make_query();
        let response = to_wire(&make_response(&query));
        let (slow, _rx) = slow_doh(response.clone(), Duration::from_secs(1)).await;
        let (fallback, _fallback_rx) = doh_upstream(response).await;
        let pool = UpstreamPool::new(vec![slow], vec![fallback]);
        let srtt = RwLock::new(SrttCache::new(true));

        forward_with_failover_raw(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            HEDGE,
        )
        .await
        .expect("the fallback answers");

        let report: Vec<_> = pool
            .report()
            .iter()
            .map(|u| (u.kind, u.asked_first, u.answers, u.p50_ms.is_some()))
            .collect();
        assert_eq!(
            report,
            [("primary", true, 0, false), ("fallback", false, 1, true)]
        );
    }

    #[test]
    fn the_median_covers_only_the_recent_answers() {
        let answers = Answers::default();
        for _ in 0..RECENT_ANSWERS {
            answers.record(Duration::from_secs(1));
        }
        assert_eq!(answers.median_ms(), Some(1000));
        for _ in 0..=RECENT_ANSWERS / 2 {
            answers.record(Duration::from_millis(1));
        }
        assert_eq!(answers.median_ms(), Some(1));
    }

    #[tokio::test]
    async fn a_silent_upstream_hands_the_query_to_the_next_one() {
        let query = make_query();
        let response = to_wire(&make_response(&query));
        let (slow, _rx) = slow_doh(response.clone(), Duration::from_secs(1)).await;
        let (fallback, mut fallback_rx) = doh_upstream(response).await;
        let pool = UpstreamPool::new(vec![slow, dead_doh().await], vec![fallback]);
        let srtt = RwLock::new(SrttCache::new(true));

        let start = Instant::now();
        forward_in_order(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            HEDGE,
            RETEST + 1,
        )
        .await
        .expect("the fallback answers");

        assert!(fallback_rx.try_recv().is_ok(), "the fallback got no query");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "waited for the slow upstream: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn a_servfail_goes_to_the_client_at_once() {
        let query = make_query();
        let servfail = to_wire(&DnsPacket::response_from(&query, ResultCode::SERVFAIL));
        let (first, _rx) = slow_doh(servfail, Duration::from_millis(150)).await;
        let pool = UpstreamPool::new(vec![first, dead_doh().await], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));

        let start = Instant::now();
        let (resp, _, _) = forward_in_order(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            HEDGE,
            RETEST + 1,
        )
        .await
        .unwrap();

        assert_eq!(crate::wire::full_rcode(&resp), ResultCode::SERVFAIL as u16);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn an_upstream_that_stays_silent_becomes_failed() {
        let query = make_query();
        let (live, _rx) = doh_upstream(to_wire(&make_response(&query))).await;
        let pool = UpstreamPool::new(vec![dead_doh().await, live], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));
        let (wire, timeout) = (to_wire(&query), Duration::from_secs(3));
        let hedge = Duration::from_millis(10);
        let ask = || forward_in_order(&wire, &pool, &srtt, timeout, hedge, RETEST + 1);

        let start = Instant::now();
        for _ in 1..FAILED_AT {
            ask().await.unwrap();
        }
        // What a usable answer from the first upstream does.
        pool.set_failed(0, false);
        for _ in 1..FAILED_AT {
            ask().await.unwrap();
        }
        assert_eq!(
            pool.order(),
            [0, 1],
            "a usable answer did not reset the count"
        );

        ask().await.unwrap();
        assert_eq!(pool.order(), [1, 0]);
        assert!(
            start.elapsed() < timeout,
            "a query waited for the timeout: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn an_upstream_asked_second_gets_no_strike_when_the_first_answers() {
        let query = make_query();
        let (first, _rx) =
            slow_doh(to_wire(&make_response(&query)), Duration::from_millis(250)).await;
        let pool = UpstreamPool::new(vec![first, dead_doh().await], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));

        forward_in_order(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            Duration::from_millis(200),
            RETEST + 1,
        )
        .await
        .expect("the first upstream answers");

        assert_eq!(pool.health.strikes[1].load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn one_upstream_gets_no_second_query() {
        let query = make_query();
        let (only, mut rx) =
            slow_doh(to_wire(&make_response(&query)), Duration::from_millis(200)).await;
        let pool = UpstreamPool::new(vec![only], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));

        forward_in_order(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            HEDGE,
            RETEST + 1,
        )
        .await
        .unwrap();

        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err(), "a second query");
    }

    #[tokio::test]
    async fn one_retest_runs_at_a_time() {
        let (dead, seen) = crate::testutil::counting_blackhole_upstream().await;
        let pool = UpstreamPool::new(vec![Upstream::Udp(dead)], vec![]);
        let wire = to_wire(&make_query());
        let timeout = Duration::from_millis(100);

        tokio::join!(
            pool.clone().retest(0, wire.clone(), timeout),
            pool.clone().retest(0, wire.clone(), timeout),
        );

        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    fn doh(url: &str) -> Upstream {
        Upstream::Doh {
            url: url.to_string(),
            client: default_client(),
        }
    }

    fn record(pool: &UpstreamPool, racer: usize, races: &str) {
        for race in races.chars() {
            pool.record_race(racer, race == 'W');
        }
    }

    fn results(pool: &UpstreamPool) -> (u8, u8) {
        let race = pool.health.race.lock().unwrap();
        (race.wins, race.losses)
    }

    #[test]
    fn racers_are_the_primaries_in_the_group_of_the_first() {
        for (primary, racers) in [
            (
                vec![
                    doh("https://9.9.9.9/dns-query"),
                    udp("8.8.8.8:53"),
                    doh("https://[2606:4700::1111]/dns-query"),
                ],
                vec![0, 2],
            ),
            (
                vec![
                    udp("8.8.8.8:53"),
                    udp("9.9.9.9:53"),
                    doh("https://1.1.1.1/dns-query"),
                ],
                vec![0, 1],
            ),
            (
                vec![
                    udp("192.168.1.1:53"),
                    doh("https://192.168.1.2/dns-query"),
                    udp("9.9.9.9:53"),
                    udp("1.1.1.1:53"),
                ],
                vec![0, 1],
            ),
            (
                vec![udp("192.168.1.1:53"), udp("9.9.9.9:53"), udp("1.1.1.1:53")],
                vec![],
            ),
        ] {
            let label = format!("{primary:?}");
            let pool = UpstreamPool::new(primary, vec![udp("8.8.4.4:53")]);
            assert_eq!(pool.health.racers, racers, "{label}");
        }
    }

    #[test]
    fn seven_wins_before_a_second_loss_make_the_choice() {
        let pool = UpstreamPool::new(
            vec![udp("10.0.0.1:53"), udp("10.0.0.2:53"), udp("10.0.0.3:53")],
            vec![],
        );
        record(&pool, 1, "WWWLWWW");
        assert_eq!(pool.order(), [0, 1, 2], "6 wins");
        record(&pool, 1, "W");
        assert_eq!(pool.order(), [1, 0, 2], "7 wins and 1 loss");
        record(&pool, 0, "W");
        assert_eq!(
            pool.order(),
            [1, 0, 2],
            "the new choice kept the old results"
        );
    }

    #[test]
    fn a_second_loss_passes_the_turn() {
        let pool = UpstreamPool::new(
            vec![udp("10.0.0.1:53"), udp("10.0.0.2:53"), udp("10.0.0.3:53")],
            vec![],
        );
        let start = Instant::now();
        let challenger = |n| pool.challenger(0, RETEST, start + RACE_EVERY * n);

        assert_eq!(challenger(0), Some(1));
        record(&pool, 1, "WWWWWWL");
        assert_eq!(challenger(1), Some(1), "one loss");
        record(&pool, 1, "L");
        assert_eq!(challenger(2), Some(2), "the second loss");
        record(&pool, 2, "W");
        assert_eq!(
            pool.order(),
            [0, 1, 2],
            "the wins of the last turn carried over"
        );
    }

    #[tokio::test]
    async fn a_race_answers_with_the_first_reply_and_counts_only_a_usable_one() {
        use ResultCode::*;
        let query = make_query();
        let reply = |rescode| to_wire(&DnsPacket::response_from(&query, rescode));
        let answer = || to_wire(&make_response(&query));
        let srtt = RwLock::new(SrttCache::new(true));

        for ((first, first_ms), (second, second_ms), rcode, second_results) in [
            ((answer(), 500), (reply(NXDOMAIN), 0), NXDOMAIN, (1, 0)),
            ((answer(), 0), (reply(NXDOMAIN), 500), NOERROR, (0, 1)),
            ((reply(REFUSED), 0), (answer(), 100), NOERROR, (0, 0)),
            ((answer(), 300), (reply(SERVFAIL), 0), SERVFAIL, (0, 0)),
        ] {
            let (first, _rx) = slow_doh(first, Duration::from_millis(first_ms)).await;
            let (second, _rx) = slow_doh(second, Duration::from_millis(second_ms)).await;
            let pool = UpstreamPool::new(vec![first, second], vec![]);

            let start = Instant::now();
            let (resp, _, _) = forward_in_order(
                &to_wire(&query),
                &pool,
                &srtt,
                Duration::from_secs(2),
                Duration::from_secs(1),
                RETEST,
            )
            .await
            .unwrap();

            assert_eq!(crate::wire::full_rcode(&resp), rcode as u16);
            assert!(start.elapsed() < Duration::from_millis(400));
            assert_eq!(results(&pool), second_results);
        }
    }

    #[test]
    fn a_race_waits_a_minute_after_the_last() {
        let pool = UpstreamPool::new(vec![udp("10.0.0.1:53"), udp("10.0.0.2:53")], vec![]);
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);

        assert_eq!(pool.challenger(0, RETEST, at(0)), Some(1));
        assert_eq!(pool.challenger(0, RETEST, at(59)), None);
        assert_eq!(pool.challenger(0, RETEST + 1, at(60)), None, "not drawn");
        assert_eq!(pool.challenger(0, RETEST, at(60)), Some(1));
    }

    #[test]
    fn the_other_racers_take_turns() {
        let pool = UpstreamPool::new(
            vec![
                udp("10.0.0.1:53"),
                udp("10.0.0.2:53"),
                udp("8.8.8.8:53"),
                udp("10.0.0.3:53"),
            ],
            vec![udp("10.0.0.4:53")],
        );
        let start = Instant::now();

        let picks: Vec<_> = (0..3)
            .map(|n| {
                let pick = pool.challenger(0, RETEST, start + RACE_EVERY * n);
                record(&pool, pick.unwrap(), "LL");
                pick
            })
            .collect();

        assert_eq!(picks, [Some(1), Some(3), Some(1)]);
    }

    #[test]
    fn a_failed_racer_gets_the_copy_and_no_race_starts() {
        let pool = UpstreamPool::new(
            vec![udp("10.0.0.1:53"), udp("10.0.0.2:53"), udp("10.0.0.3:53")],
            vec![],
        );
        pool.set_failed(2, true);

        assert_eq!(
            pool.retest_target(0, RETEST),
            Some(2),
            "a racer listed after the answer"
        );
        assert_eq!(pool.challenger(0, RETEST, Instant::now()), None);
    }

    #[tokio::test]
    async fn a_failed_choice_is_the_choice_again_after_a_usable_copy() {
        let query = make_query();
        let response = to_wire(&make_response(&query));
        let (first, _rx) = doh_upstream(response.clone()).await;
        let (second, _rx) = doh_upstream(response).await;
        let pool = UpstreamPool::new(vec![first, second], vec![]);
        record(&pool, 1, "WWWWWWW");
        pool.set_failed(1, true);
        assert_eq!(pool.order(), [0, 1]);

        pool.clone()
            .retest(1, to_wire(&query), Duration::from_secs(2))
            .await;

        assert_eq!(pool.order(), [1, 0]);
    }

    #[tokio::test]
    async fn without_srtt_no_race_starts() {
        let query = make_query();
        let response = to_wire(&make_response(&query));
        let (first, _rx) = slow_doh(response.clone(), Duration::from_millis(100)).await;
        let (second, mut second_rx) = doh_upstream(response).await;
        let pool = UpstreamPool::new(vec![first, second], vec![]);
        let srtt = RwLock::new(SrttCache::new(false));

        forward_in_order(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            Duration::from_secs(1),
            RETEST,
        )
        .await
        .unwrap();

        assert!(second_rx.try_recv().is_err());
    }

    #[test]
    fn each_racer_gets_the_keepalive_and_a_fallback_none() {
        let pool = UpstreamPool::new(
            vec![
                doh("https://9.9.9.9/dns-query"),
                doh("https://8.8.8.8/dns-query"),
            ],
            vec![doh("https://1.1.1.1/dns-query")],
        );
        let targets = |racing| -> Vec<String> {
            pool.keepalive_targets(racing)
                .iter()
                .map(|u| u.to_string())
                .collect()
        };

        assert_eq!(
            targets(true),
            ["https://9.9.9.9/dns-query", "https://8.8.8.8/dns-query"]
        );
        assert_eq!(
            targets(false),
            ["https://9.9.9.9/dns-query"],
            "no race without srtt"
        );
    }

    #[test]
    fn a_new_list_drops_the_choice_and_the_results() {
        let list = || vec![udp("10.0.0.1:53"), udp("10.0.0.2:53"), udp("10.0.0.3:53")];
        let mut pool = UpstreamPool::new(list(), vec![]);
        record(&pool, 1, "WWWWWWW");
        record(&pool, 0, "WWW");
        assert_eq!(pool.order(), [1, 0, 2]);

        pool.set_primary(list());
        assert_eq!(pool.order(), [0, 1, 2]);
        assert_eq!(results(&pool), (0, 0));
    }

    #[tokio::test]
    async fn without_srtt_a_failure_changes_nothing() {
        let query = make_query();
        let (live, _rx) = doh_upstream(to_wire(&make_response(&query))).await;
        let pool = UpstreamPool::new(vec![dead_doh().await, live], vec![]);
        let srtt = RwLock::new(SrttCache::new(false));

        forward_in_order(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_millis(300),
            Duration::ZERO,
            RETEST,
        )
        .await
        .expect("second primary answers");
        assert_eq!(pool.order(), [0, 1]);

        for _ in 0..FAILED_AT {
            forward_in_order(
                &to_wire(&query),
                &pool,
                &srtt,
                Duration::from_secs(3),
                Duration::from_millis(10),
                RETEST + 1,
            )
            .await
            .expect("second primary answers");
        }
        assert_eq!(pool.order(), [0, 1], "a strike without srtt");
    }

    #[tokio::test]
    async fn failover_tries_next_on_failure() {
        // First upstream is unreachable, second responds
        let query = make_query();
        let (good, _rx) = doh_upstream(to_wire(&make_response(&query))).await;

        let pool = UpstreamPool::new(
            vec![Upstream::Udp("127.0.0.1:1".parse().unwrap()), good],
            vec![],
        );

        let srtt = RwLock::new(SrttCache::new(true));
        let wire = to_wire(&query);
        let (resp_wire, _) = forward_with_failover_raw(
            &wire,
            &pool,
            &srtt,
            Duration::from_millis(500),
            Duration::ZERO,
        )
        .await
        .expect("should fail over to second upstream");

        let mut buf = BytePacketBuffer::from_bytes(&resp_wire);
        let result = DnsPacket::from_buffer(&mut buf).unwrap();
        assert_eq!(result.header.id, 0xABCD);
        assert_eq!(result.answers.len(), 1);
    }

    /// A TC=1 reply with no records — the shape of a signed response that
    /// outgrows the UDP budget.
    fn truncated_response(query: &DnsPacket) -> Vec<u8> {
        let mut tc = make_response(query);
        tc.answers.clear();
        tc.header.truncated_message = true;
        to_wire(&tc)
    }

    #[tokio::test]
    async fn failover_retries_truncated_udp_over_tcp() {
        // UDP and TCP share the port: UDP always answers TC=1, TCP has the
        // full answer. Without the TCP retry the TC reply is final: the
        // client's own TCP retry re-enters this same UDP path and loops
        // forever.
        let query = make_query();
        let addr = crate::testutil::udp_tcp_upstream_raw(
            truncated_response(&query),
            to_wire(&make_response(&query)),
        )
        .await;

        let pool = UpstreamPool::new(vec![Upstream::Udp(addr)], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));
        let (resp_wire, _) = forward_with_failover_raw(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_millis(500),
            Duration::ZERO,
        )
        .await
        .expect("truncated UDP answer must resolve over TCP");

        assert!(!crate::wire::is_truncated(&resp_wire));
        let mut buf = BytePacketBuffer::from_bytes(&resp_wire);
        let result = DnsPacket::from_buffer(&mut buf).unwrap();
        assert_eq!(result.answers.len(), 1);
    }

    #[tokio::test]
    async fn failover_moves_on_when_the_tcp_retry_fails() {
        // Upstream A truncates and has no TCP listener (asymmetric port-53
        // filtering); upstream B holds the answer. The truncated reply must
        // not count as pool success, or B never fires.
        let query = make_query();
        let tc_addr = crate::testutil::mock_upstream_raw(truncated_response(&query)).await;
        let good_addr = crate::testutil::mock_upstream(make_response(&query)).await;

        let pool = UpstreamPool::new(
            vec![Upstream::Udp(tc_addr), Upstream::Udp(good_addr)],
            vec![],
        );
        let srtt = RwLock::new(SrttCache::new(true));
        let (resp_wire, _) = forward_with_failover_raw(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_millis(500),
            Duration::ZERO,
        )
        .await
        .expect("failed TCP retry must fail over to the next upstream");

        assert!(!crate::wire::is_truncated(&resp_wire));
        let mut buf = BytePacketBuffer::from_bytes(&resp_wire);
        let result = DnsPacket::from_buffer(&mut buf).unwrap();
        assert_eq!(result.answers.len(), 1);
    }

    #[tokio::test]
    async fn failover_moves_on_when_a_stream_transport_truncates() {
        // TC over DoH has nothing bigger to escalate to — the upstream must
        // count as failed, not answer the pool with an uncacheable TC wire.
        let query = make_query();
        let (truncating, _rx) = doh_upstream(truncated_response(&query)).await;
        let good_addr = crate::testutil::mock_upstream(make_response(&query)).await;

        let pool = UpstreamPool::new(vec![truncating, Upstream::Udp(good_addr)], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));
        let (resp_wire, _) = forward_with_failover_raw(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_millis(500),
            Duration::ZERO,
        )
        .await
        .expect("truncating DoH upstream must fail over");

        assert!(!crate::wire::is_truncated(&resp_wire));
        let mut buf = BytePacketBuffer::from_bytes(&resp_wire);
        let result = DnsPacket::from_buffer(&mut buf).unwrap();
        assert_eq!(result.answers.len(), 1);
    }

    #[tokio::test]
    async fn tc_retry_refuses_a_reply_the_parse_buffer_would_cut() {
        // A TCP answer past BytePacketBuffer's capacity would be silently
        // cut into a parse error and a poisoned cache slot — refusing it
        // turns that into a plain upstream failure.
        let query = make_query();
        let addr = crate::testutil::udp_tcp_upstream_raw(
            truncated_response(&query),
            oversized_response(&query),
        )
        .await;

        let result = forward_query_raw(
            &to_wire(&query),
            &Upstream::Udp(addr),
            Duration::from_millis(500),
        )
        .await;

        assert!(result.is_err(), "oversized TCP retry must not be returned");
    }

    /// A well-formed answer one byte past the ceiling we can receive.
    fn oversized_response(query: &DnsPacket) -> Vec<u8> {
        let mut big = to_wire(&make_response(query));
        big.resize(crate::wire::MAX_UPSTREAM_PAYLOAD as usize + 1, 0);
        big
    }

    #[tokio::test]
    async fn a_stream_upstream_is_asked_for_the_full_ceiling() {
        // The 1232 default is a datagram-fragmentation budget. Passing it to a
        // DoH server that honors it (RFC 8484 §5.1) earns a TC=1 the stream
        // path cannot escalate past, and the whole pool SERVFAILs.
        let query = make_query();
        let (upstream, mut rx) = doh_upstream(to_wire(&make_response(&query))).await;
        let wire = crate::wire::ensure_do_bit(&to_wire(&query)).into_owned();
        forward_query_raw(&wire, &upstream, Duration::from_secs(2))
            .await
            .expect("DoH forward should succeed");

        let sent = rx.recv().await.expect("upstream recorded the query");
        let mut buf = BytePacketBuffer::from_bytes(&sent);
        let asked = DnsPacket::from_buffer(&mut buf).unwrap();
        let edns = asked.edns.expect("OPT present");
        assert_eq!(edns.udp_payload_size, crate::wire::MAX_UPSTREAM_PAYLOAD);
        assert!(edns.do_bit, "DO survives the payload patch");
    }

    #[test]
    fn only_encrypted_transports_pad_the_query() {
        use UpstreamTransport::*;
        for name in ["a.test", "a-considerably-longer-name.example.test"] {
            let query = to_wire(&DnsPacket::query(1, name, QueryType::A));
            let wire = crate::wire::ensure_do_bit(&query);
            assert_eq!(upstream_query(&wire, Udp), wire.to_vec());
            assert_eq!(
                upstream_query(&wire, Tcp),
                crate::wire::maximize_payload(&wire).into_owned()
            );
            for transport in [Doh, Dot, Odoh] {
                assert_eq!(upstream_query(&wire, transport).len(), 128);
            }
        }
    }

    #[tokio::test]
    async fn doh_strips_upstream_padding() {
        let mut query = make_query();
        let mut reply = make_response(&query);
        reply.edns = Some(EdnsOpt::default());
        let mut reply = to_wire(&reply);
        let cookie = [0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let options = [&[0, 12, 16, 0][..], &[0; 4096], &cookie].concat();
        let rdlength = reply.len() - 2;
        reply[rdlength..].copy_from_slice(&(options.len() as u16).to_be_bytes());
        reply.extend_from_slice(&options);
        let (upstream, mut rx) = doh_upstream(reply).await;
        let padded = [&[0, 12, 0, 1, 0][..], &cookie].concat();
        for options in [cookie.to_vec(), padded] {
            query.edns = Some(EdnsOpt {
                options,
                ..Default::default()
            });
            let resp = forward_query_raw(&to_wire(&query), &upstream, Duration::from_secs(2))
                .await
                .unwrap();
            let sent = rx.recv().await.unwrap();
            assert_eq!(sent.len(), 128);
            let parse = |w: &[u8]| {
                DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(w))
                    .unwrap()
                    .edns
                    .unwrap()
                    .options
            };
            let upstream_options = parse(&sent);
            assert_eq!(&upstream_options[..cookie.len()], &cookie);
            let padding = &upstream_options[cookie.len()..];
            assert_eq!(&padding[..4], &[0, 12, 0, (padding.len() - 4) as u8]);
            assert!(padding[4..].iter().all(|b| *b == 0));
            assert_eq!(parse(&resp), cookie);
        }
    }

    fn query_with_opt() -> Vec<u8> {
        crate::wire::ensure_do_bit(&to_wire(&make_query())).into_owned()
    }

    #[tokio::test]
    async fn udp_formerr_with_edns_retries_without_edns() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            for _ in 0..2 {
                let (n, src) = sock.recv_from(&mut buf).await.unwrap();
                let query =
                    DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(&buf[..n])).unwrap();
                let had_edns = query.edns.is_some();
                seen_tx.send(had_edns).unwrap();
                let rcode = if had_edns {
                    ResultCode::FORMERR
                } else {
                    ResultCode::NOERROR
                };
                let response = DnsPacket::response_from(&query, rcode);
                let reply = to_wire(&response);
                sock.send_to(&reply, src).await.unwrap();
            }
        });

        let query = make_query();
        let wire = crate::wire::ensure_do_bit(&to_wire(&query)).into_owned();
        let response = forward_query_raw(&wire, &Upstream::Udp(addr), Duration::from_secs(2))
            .await
            .expect("EDNS-free retry should return the successful reply");

        assert_eq!(crate::wire::full_rcode(&response), 0);
        assert_eq!(seen_rx.recv().await, Some(true));
        assert_eq!(seen_rx.recv().await, Some(false));
    }

    #[tokio::test]
    async fn tcp_formerr_with_edns_retries_without_edns() {
        let query = make_query();
        let rejection = to_wire(&DnsPacket::response_from(&query, ResultCode::FORMERR));
        let answer = to_wire(&make_response(&query));
        let addr = crate::testutil::udp_tcp_upstream(truncated_response(&query), move |query| {
            let has_opt = query[11] > 0;
            if has_opt { &rejection } else { &answer }.clone()
        })
        .await;

        for upstream in [Upstream::Udp(addr), Upstream::Tcp(addr)] {
            let resp = forward_query_raw(&query_with_opt(), &upstream, Duration::from_secs(2))
                .await
                .unwrap();
            assert_eq!(
                crate::wire::rcode(&resp),
                ResultCode::NOERROR as u8,
                "{upstream}"
            );
        }
    }

    #[tokio::test]
    async fn only_a_plain_reply_to_our_question_causes_a_retry() {
        let mut formerr = DnsPacket::response_from(&make_query(), ResultCode::FORMERR);
        let encrypted = doh_upstream(to_wire(&formerr)).await;
        formerr.questions[0].name = "other.example".to_string();
        let (addr, asked) = crate::testutil::recording_upstream(formerr).await;

        for (upstream, mut asked) in [encrypted, (Upstream::Udp(addr), asked)] {
            let _ = forward_query_raw(&query_with_opt(), &upstream, Duration::from_secs(2)).await;
            asked.recv().await.expect("upstream recorded the query");
            assert!(asked.is_empty(), "{upstream} was asked again");
        }
    }

    #[tokio::test]
    async fn a_failed_retry_returns_the_rejection() {
        let rejection = DnsPacket::response_from(&make_query(), ResultCode::FORMERR);
        let addr = crate::testutil::udp_tcp_upstream(vec![], move |query| {
            let has_opt = query[11] > 0;
            if has_opt {
                to_wire(&rejection)
            } else {
                vec![0; 12]
            }
        })
        .await;

        let upstream = Upstream::Tcp(addr);
        let resp = forward_query_raw(&query_with_opt(), &upstream, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(crate::wire::rcode(&resp), ResultCode::FORMERR as u8);
    }

    #[tokio::test]
    async fn upstream_never_sees_the_client_txid() {
        let query = make_query();
        let (addr, mut rx) = crate::testutil::recording_upstream(make_response(&query)).await;
        let upstream = Upstream::Udp(addr);

        let mut upstream_ids = Vec::new();
        for _ in 0..2 {
            let resp = forward_query_raw(&to_wire(&query), &upstream, Duration::from_secs(2))
                .await
                .expect("forward should succeed");
            assert_eq!(
                resp[..2],
                query.header.id.to_be_bytes(),
                "client id restored"
            );
            let sent = rx.recv().await.expect("upstream recorded the query");
            upstream_ids.push(u16::from_be_bytes([sent[0], sent[1]]));
        }

        // A fresh id per query: both matching the client's by chance is 2^-32.
        assert!(
            upstream_ids.iter().any(|&id| id != query.header.id),
            "client txid {:#06x} went upstream: {upstream_ids:x?}",
            query.header.id
        );
    }

    #[tokio::test]
    async fn forward_udp_refuses_a_reply_for_a_different_question() {
        // Right id (the stub patches it), well-formed, but its question names
        // another host — the off-path "answer for a name we didn't ask" shape.
        let query = make_query();
        let mut evil = DnsPacket::response_from(&query, ResultCode::NOERROR);
        evil.questions[0].name = "evil.example".to_string();
        evil.answers.push(DnsRecord::A {
            domain: "evil.example".to_string(),
            addr: "6.6.6.6".parse().unwrap(),
            ttl: 300,
        });
        let addr = crate::testutil::mock_upstream_raw(to_wire(&evil)).await;

        let result = forward_query_raw(
            &to_wire(&query),
            &Upstream::Udp(addr),
            Duration::from_millis(300),
        )
        .await;

        assert!(
            result.is_err(),
            "a reply for another question must be refused"
        );
    }

    #[tokio::test]
    async fn udp_ignores_a_reply_from_another_source() {
        // The stub reads the query on the addressed port but answers from a
        // different one — the shape of an off-path injection. A connected
        // socket never sees it.
        let query = make_query();
        let mut reply = to_wire(&make_response(&query));
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, src) = sock.recv_from(&mut buf).await.unwrap();
            crate::wire::patch_id(&mut reply, u16::from_be_bytes([buf[0], buf[1]]));
            let off_path = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let _ = off_path.send_to(&reply, src).await;
        });

        let result = forward_query_raw(
            &to_wire(&query),
            &Upstream::Udp(addr),
            Duration::from_millis(300),
        )
        .await;

        assert!(result.is_err(), "an off-path reply must not answer");
    }

    #[test]
    fn response_matches_accepts_the_echoed_question() {
        let query = make_query();
        assert!(response_matches(&query, &make_response(&query)));
    }

    #[test]
    fn response_matches_rejects_wrong_id_name_type_or_query() {
        let query = make_query();

        let mut wrong_id = make_response(&query);
        wrong_id.header.id ^= 0xFFFF;
        assert!(!response_matches(&query, &wrong_id), "id must match");

        let mut wrong_name = make_response(&query);
        wrong_name.questions[0].name = "evil.example".to_string();
        assert!(!response_matches(&query, &wrong_name), "qname must match");

        let mut wrong_type = make_response(&query);
        wrong_type.questions[0].qtype = QueryType::AAAA;
        assert!(!response_matches(&query, &wrong_type), "qtype must match");

        let mut not_a_response = make_response(&query);
        not_a_response.header.response = false;
        assert!(!response_matches(&query, &not_a_response), "QR must be set");
    }

    #[test]
    fn response_matches_handles_a_question_less_reply_by_cacheability() {
        let query = make_query();

        // A bare error that omitted the question is accepted so the caller can
        // fail fast instead of blocking to the deadline.
        let mut bare_error = make_response(&query);
        bare_error.questions.clear();
        bare_error.answers.clear();
        bare_error.header.rescode = ResultCode::SERVFAIL;
        assert!(
            response_matches(&query, &bare_error),
            "bare error is a match"
        );

        // The same reply carrying an answer must not ride in unnamed.
        let mut smuggled_answer = make_response(&query);
        smuggled_answer.questions.clear();
        assert!(
            !response_matches(&query, &smuggled_answer),
            "a question-less reply may not carry records"
        );
    }

    #[test]
    fn response_matches_is_case_insensitive_on_name() {
        let query = make_query();
        let mut mixed_case = make_response(&query);
        mixed_case.questions[0].name = "ExAmPlE.CoM".to_string();
        assert!(
            response_matches(&query, &mixed_case),
            "0x20 case must not reject"
        );
    }

    #[tokio::test]
    async fn forward_udp_discards_a_spoof_and_takes_the_match() {
        // The upstream sends a wrong-id spoof first, then the real reply, both
        // from the connected source. The recv loop must skip the spoof and
        // return the answer that matches the question we asked.
        let query = make_query();
        let good = to_wire(&make_response(&query));
        let mut spoof = good.clone();
        crate::wire::patch_id(&mut spoof, query.header.id ^ 0xFFFF);

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, src) = sock.recv_from(&mut buf).await.unwrap();
            let _ = sock.send_to(&spoof, src).await;
            let _ = sock.send_to(&good, src).await;
        });

        let resp = forward_udp(&query, addr, Duration::from_millis(500))
            .await
            .expect("the matching reply must win the race");
        assert_eq!(resp.header.id, query.header.id);
        assert_eq!(resp.answers.len(), 1);
    }

    #[tokio::test]
    async fn udp_reaches_an_ipv6_upstream() {
        let query = make_query();
        let reply = to_wire(&make_response(&query));
        let sock = match UdpSocket::bind("[::1]:0").await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("skipping: IPv6 loopback not available ({e})");
                return;
            }
        };
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, src) = sock.recv_from(&mut buf).await.unwrap();
            sock.send_to(&reply, src).await.unwrap();
        });

        let resp = forward_udp(&query, addr, Duration::from_millis(500))
            .await
            .expect("an IPv6 upstream must be reachable over UDP");
        assert_eq!(resp.answers.len(), 1);
    }

    #[tokio::test]
    async fn forward_udp_times_out_on_a_wrong_id_only_reply() {
        let query = make_query();
        let mut spoof = to_wire(&make_response(&query));
        crate::wire::patch_id(&mut spoof, query.header.id ^ 0xFFFF);

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, src) = sock.recv_from(&mut buf).await.unwrap();
            let _ = sock.send_to(&spoof, src).await;
        });

        let result = forward_udp(&query, addr, Duration::from_millis(200)).await;
        assert!(
            result.is_err(),
            "a reply that never matches must not be accepted"
        );
    }

    #[tokio::test]
    async fn udp_refuses_a_datagram_the_kernel_had_to_cut() {
        // The kernel cuts an oversized datagram to whatever the receive buffer
        // holds, so a cut wire and a legitimately full one are the same length
        // — only headroom past the cap tells them apart.
        let query = make_query();
        let addr = crate::testutil::mock_upstream_raw(oversized_response(&query)).await;

        let result = forward_query_raw(
            &to_wire(&query),
            &Upstream::Udp(addr),
            Duration::from_millis(500),
        )
        .await;

        assert!(result.is_err(), "cut UDP datagram must not be returned");
    }

    #[test]
    fn maybe_update_primary_swaps_when_different() {
        let mut pool = UpstreamPool::new(
            vec![Upstream::Udp("1.2.3.4:53".parse().unwrap())],
            vec![Upstream::Udp("8.8.8.8:53".parse().unwrap())],
        );
        assert!(pool.maybe_update_primary("5.6.7.8", 53));
        assert_eq!(pool.preferred().unwrap().to_string(), "5.6.7.8:53");
    }

    #[test]
    fn maybe_update_primary_noop_when_same() {
        let mut pool =
            UpstreamPool::new(vec![Upstream::Udp("1.2.3.4:53".parse().unwrap())], vec![]);
        assert!(!pool.maybe_update_primary("1.2.3.4", 53));
    }

    #[test]
    fn maybe_update_primary_rejects_invalid_addr() {
        let mut pool =
            UpstreamPool::new(vec![Upstream::Udp("1.2.3.4:53".parse().unwrap())], vec![]);
        assert!(!pool.maybe_update_primary("not-an-ip", 53));
        assert_eq!(pool.preferred().unwrap().to_string(), "1.2.3.4:53");
    }

    // #169: on undetectable system DNS the rescan adopts the same Quad9 DoH
    // startup uses, instead of a bare UDP Quad9 that dies wherever outbound
    // UDP:53 is blocked.
    #[test]
    fn maybe_replace_primary_adopts_doh_over_udp() {
        let mut pool = UpstreamPool::new(
            vec![Upstream::Udp("192.168.1.1:53".parse().unwrap())],
            vec![],
        );
        let doh = Upstream::Doh {
            url: "https://9.9.9.9/dns-query".to_string(),
            client: crate::forward::default_client(),
        };
        assert!(pool.maybe_replace_primary(vec![doh.clone()]));
        assert_eq!(
            pool.preferred().unwrap().to_string(),
            "https://9.9.9.9/dns-query"
        );
        assert!(
            !pool.maybe_replace_primary(vec![doh]),
            "already on the fallback"
        );
    }

    #[test]
    fn maybe_replace_primary_brings_cloudflare_as_the_fallback_of_quad9() {
        let router = "192.168.1.1:53".parse().unwrap();
        let mut pool = UpstreamPool::new(vec![Upstream::Udp(router)], vec![Upstream::Tcp(router)]);
        let quad9 = vec![doh(DOH_FALLBACK[0])];

        assert!(pool.maybe_replace_primary(quad9.clone()));
        assert_eq!(pool.primary, quad9);
        assert_eq!(pool.fallback, [doh(DOH_FALLBACK[1])]);
        assert!(!pool.maybe_replace_primary(quad9), "already on the pair");

        assert!(pool.maybe_update_primary("192.168.1.1", 53));
        assert_eq!(pool.fallback, [Upstream::Tcp(router)]);
    }

    #[tokio::test]
    async fn a_fallback_stays_idle_while_the_primary_answers() {
        let query = make_query();
        let response = to_wire(&make_response(&query));
        let (first, mut first_rx) = doh_upstream(response.clone()).await;
        let (second, mut second_rx) = doh_upstream(response).await;
        let pool = UpstreamPool::new(vec![first], vec![second]);
        let srtt = RwLock::new(SrttCache::new(true));

        forward_with_failover_raw(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            HEDGE,
        )
        .await
        .expect("first DoH primary answers");

        assert!(first_rx.try_recv().is_ok());
        assert!(second_rx.try_recv().is_err());
    }

    async fn dead_doh() -> Upstream {
        let never = axum::routing::post(|| std::future::pending::<&str>());
        serve_doh(axum::Router::new().route("/dns-query", never)).await
    }

    #[tokio::test]
    async fn a_dead_doh_primary_costs_one_timeout() {
        let query = make_query();
        let (live, _rx) = doh_upstream(to_wire(&make_response(&query))).await;
        let pool = UpstreamPool::new(vec![dead_doh().await, live], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));
        let wire = to_wire(&query);
        let timeout = Duration::from_millis(500);
        let ask = || forward_in_order(&wire, &pool, &srtt, timeout, Duration::ZERO, RETEST + 1);

        ask().await.expect("second primary answers");
        let start = Instant::now();
        ask().await.expect("second primary answers");

        assert!(
            start.elapsed() < Duration::from_millis(200),
            "waited for the dead primary again: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn a_plain_primary_listed_before_doh_gets_the_query() {
        let query = make_query();
        let response = to_wire(&make_response(&query));
        let plain = crate::testutil::mock_upstream_raw(response.clone()).await;
        let (doh, mut doh_rx) = doh_upstream(response).await;
        let pool = UpstreamPool::new(vec![Upstream::Udp(plain), doh], vec![]);
        let srtt = RwLock::new(SrttCache::new(true));

        forward_in_order(
            &to_wire(&query),
            &pool,
            &srtt,
            Duration::from_secs(2),
            Duration::ZERO,
            RETEST + 1,
        )
        .await
        .expect("plain primary answers");

        assert!(
            doh_rx.try_recv().is_err(),
            "the DoH primary jumped the list"
        );
    }

    // Failover chains fallback after the primaries, so a sibling left behind by
    // the previous network would be retried before the reachable one (#169).
    #[test]
    fn maybe_update_primary_retargets_the_tcp_sibling() {
        let mut pool = UpstreamPool::new(
            vec![Upstream::Udp("1.2.3.4:53".parse().unwrap())],
            vec![Upstream::Tcp("1.2.3.4:53".parse().unwrap())],
        );
        assert!(pool.maybe_update_primary("5.6.7.8", 53));
        assert_eq!(
            pool.fallback,
            vec![Upstream::Tcp("5.6.7.8:53".parse().unwrap())]
        );
    }

    // Swapping away from DoH leaves no UDP sibling to strip.
    #[test]
    fn maybe_replace_primary_from_doh_keeps_fallback_clean() {
        let mut pool = UpstreamPool::new(
            vec![Upstream::Doh {
                url: "https://9.9.9.9/dns-query".to_string(),
                client: crate::forward::default_client(),
            }],
            vec![],
        );
        assert!(pool.maybe_update_primary("192.168.1.1", 53));
        assert_eq!(
            pool.fallback,
            vec![Upstream::Tcp("192.168.1.1:53".parse().unwrap())]
        );
    }
}
