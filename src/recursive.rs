use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

use futures::stream::{FuturesUnordered, StreamExt};
use log::{debug, info};
use tokio::time::timeout;

use crate::acl::CidrMatcher;
use crate::cache::DnsCache;
use crate::forward::forward_udp;
use crate::header::ResultCode;
use crate::packet::DnsPacket;
use crate::question::QueryType;
use crate::record::DnsRecord;
use crate::srtt::SrttCache;
use crate::stats::UpstreamTransport;

const MAX_REFERRAL_DEPTH: u8 = 10;
const MAX_CNAME_DEPTH: u8 = 8;
// Depth bounds each branch; these bound the whole resolution against NXNS /
// NRDelegation fan-out. 48 total upstream queries (~hickory 24, <BIND 100), and
// MaxFetch(k) caps glue-less NS names chased per referral (only balloons on failure).
pub(crate) const MAX_TOTAL_QUERIES: usize = 48;
const MAX_NS_FETCH: usize = 10;
const NS_QUERY_TIMEOUT: Duration = Duration::from_millis(400);
/// Longer than `NS_QUERY_TIMEOUT`, since a far server can need more than that.
const RETRY_TIMEOUT: Duration = Duration::from_millis(800);
const MIN_HEAD_START: Duration = Duration::from_millis(50);
const UDP_FAIL_THRESHOLD: u32 = 3;

static UDP_FAILURES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static UDP_REPLIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(crate) static UDP_DISABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// Shared by reference across the whole recursion, so every branch draws from one
// pool. Charged per packet sent, so hedges and TCP retries count.
// `fetch_update` is deprecated for `try_update`, stable only since Rust 1.99.
#[allow(deprecated)]
fn charge_query(spent: &AtomicUsize) -> crate::Result<()> {
    spent
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < MAX_TOTAL_QUERIES).then_some(n + 1)
        })
        .map(|_| ())
        .map_err(|_| "query budget exhausted".into())
}

fn dns_addr(ip: impl Into<IpAddr>) -> SocketAddr {
    SocketAddr::new(ip.into(), 53)
}

fn record_to_addr(rec: &DnsRecord) -> Option<SocketAddr> {
    let addr = match rec {
        #[cfg(test)]
        DnsRecord::A { addr, .. } if addr.octets().starts_with(&[198, 18]) => {
            let [_, _, port @ ..] = addr.octets();
            return Some(([127, 0, 0, 1], u16::from_be_bytes(port)).into());
        }
        DnsRecord::A { addr, .. } => dns_addr(*addr),
        DnsRecord::AAAA { addr, .. } => dns_addr(*addr),
        _ => return None,
    };
    is_public(addr.ip()).then_some(addr)
}

/// A public authoritative server is only ever reachable at a globally-routable
/// address, so refuse glue/NS addresses that point inward before we query them.
/// Without this a malicious server can glue an NS at `127.0.0.1` or an RFC1918
/// host and turn recursion into an internal-network probe (bounded to :53 by
/// `dns_addr`, but a probe all the same). Shares the rebind filter's
/// private-range list; `CidrMatcher` unmaps v4-mapped v6 before matching. Root
/// priming funnels through here too, but real root/TLD glue is public and passes.
static BOGON_RANGES: LazyLock<CidrMatcher> = LazyLock::new(|| {
    let ranges: Vec<String> = crate::acl::PRIVATE_RANGES
        .iter()
        .map(|s| s.to_string())
        .collect();
    CidrMatcher::from_entries(&ranges, &[], "bogon nameserver filter")
        .expect("built-in private ranges are valid CIDRs")
});

pub(crate) fn is_bogon(ip: IpAddr) -> bool {
    BOGON_RANGES.matches(ip)
}

/// Not private, but no public server lives here either.
static SPECIAL_RANGES: LazyLock<CidrMatcher> = LazyLock::new(|| {
    let ranges = [
        "192.0.0.0/24",   // RFC 6890 protocol assignments
        "198.18.0.0/15",  // RFC 2544 benchmarking
        "224.0.0.0/4",    // RFC 5771 multicast
        "240.0.0.0/4",    // RFC 1112 reserved, with the broadcast address
        "::/96",          // RFC 4291 IPv4-compatible
        "64:ff9b:1::/48", // RFC 8215 local NAT64
        "2002::/16",      // RFC 3056 6to4, routes to the embedded v4
        "fec0::/10",      // RFC 3879 site-local
        "ff00::/8",       // RFC 4291 multicast
    ]
    .map(String::from);
    CidrMatcher::from_entries(&ranges, &[], "special-use ranges")
        .expect("built-in special ranges are valid CIDRs")
});

pub(crate) fn is_public(ip: IpAddr) -> bool {
    !is_bogon(ip) && !SPECIAL_RANGES.matches(ip)
}

pub fn reset_udp_state() {
    UDP_DISABLED.store(false, Ordering::Release);
    UDP_FAILURES.store(0, Ordering::Release);
}

fn udp_failing() -> bool {
    UDP_FAILURES.load(Ordering::Acquire) >= UDP_FAIL_THRESHOLD
}

fn udp_replied() {
    UDP_FAILURES.store(0, Ordering::Release);
    UDP_REPLIED.store(true, Ordering::Release);
}

/// Called from the network watch loop. A run of UDP timeouts can be a few dead
/// servers or a lossy link, so it switches to TCP-first only when a root server
/// is silent over UDP too and no other UDP reply arrived meanwhile.
pub async fn probe_udp(root_hints: &[SocketAddr], recovery_due: bool) {
    let disabled = UDP_DISABLED.load(Ordering::Acquire);
    let due = if disabled {
        recovery_due
    } else {
        udp_failing()
    };
    let (true, Some(&hint)) = (due, root_hints.iter().find(|h| h.is_ipv4())) else {
        return;
    };
    let mut probe = DnsPacket::query(crate::packet::random_id(), ".", QueryType::NS);
    probe.header.recursion_desired = false;
    UDP_REPLIED.store(false, Ordering::Release);
    if forward_udp(&probe, hint, Duration::from_millis(1500))
        .await
        .is_ok()
    {
        if disabled {
            info!("UDP probe succeeded, re-enabling UDP");
        }
        reset_udp_state();
    } else if !disabled && udp_failing() && !UDP_REPLIED.load(Ordering::Acquire) {
        UDP_DISABLED.store(true, Ordering::Release);
        info!("recursive: UDP to the root fails too, switching to TCP-first");
    }
}

/// Probe whether recursive resolution works by querying root servers.
/// Tries up to 3 hints before declaring failure.
pub async fn probe_recursive(root_hints: &[SocketAddr]) -> bool {
    let mut probe = DnsPacket::query(crate::packet::random_id(), ".", QueryType::NS);
    probe.header.recursion_desired = false;
    for hint in root_hints.iter().take(3) {
        if let Ok(resp) = forward_udp(&probe, *hint, Duration::from_secs(3)).await {
            if !resp.answers.is_empty() || !resp.authorities.is_empty() {
                return true;
            }
        }
    }
    false
}

pub async fn prime_tld_cache(
    cache: &RwLock<DnsCache>,
    root_hints: &[SocketAddr],
    tlds: &[String],
    srtt: &RwLock<SrttCache>,
) {
    if root_hints.is_empty() || tlds.is_empty() {
        return;
    }

    let mut root_addr = root_hints[0];
    for hint in root_hints {
        info!("prime: probing root {}", hint);
        match send_query(".", QueryType::NS, *hint, srtt, &AtomicUsize::new(0)).await {
            Ok(_) => {
                info!("prime: root {} reachable", hint);
                root_addr = *hint;
                break;
            }
            Err(e) => {
                info!("prime: root {} failed: {}, trying next", hint, e);
            }
        }
    }

    // Fetch root DNSKEY (needed for DNSSEC chain-of-trust terminus)
    if let Ok(root_dnskey) = send_query(
        ".",
        QueryType::DNSKEY,
        root_addr,
        srtt,
        &AtomicUsize::new(0),
    )
    .await
    {
        cache
            .write()
            .unwrap()
            .insert_for_walk(".", QueryType::DNSKEY, &root_dnskey);
        debug!("prime: cached root DNSKEY");
    }

    let mut primed = 0u16;

    for tld in tlds {
        // Fetch NS referral (includes DS in authority section from root)
        let response =
            match send_query(tld, QueryType::NS, root_addr, srtt, &AtomicUsize::new(0)).await {
                Ok(r) => r,
                Err(e) => {
                    debug!("prime: failed to query NS for .{}: {}", tld, e);
                    continue;
                }
            };

        let ns_names = extract_ns_names(&response, tld);
        if ns_names.is_empty() {
            continue;
        }

        {
            let mut cache_w = cache.write().unwrap();
            cache_w.insert_for_walk(tld, QueryType::NS, &response);
            cache_glue(&mut cache_w, &response, &ns_names);
            cache_ds_from_authority(&mut cache_w, &response, ".");
        }

        // Fetch DNSKEY for this TLD (needed for DNSSEC chain validation)
        let first_ns_name = ns_names.first().map(|s| s.as_str()).unwrap_or("");
        let first_ns = glue_addrs_for(&response, first_ns_name);
        if let Some(ns_addr) = first_ns.first() {
            if let Ok(dnskey_resp) =
                send_query(tld, QueryType::DNSKEY, *ns_addr, srtt, &AtomicUsize::new(0)).await
            {
                cache
                    .write()
                    .unwrap()
                    .insert_for_walk(tld, QueryType::DNSKEY, &dnskey_resp);
            }
        }

        primed += 1;
    }

    info!(
        "primed {}/{} TLD caches (NS + glue + DS + DNSKEY)",
        primed,
        tlds.len()
    );
}

pub async fn resolve_recursive(
    qname: &str,
    qtype: QueryType,
    cache: &RwLock<DnsCache>,
    original_query: &DnsPacket,
    root_hints: &[SocketAddr],
    srtt: &RwLock<SrttCache>,
) -> crate::Result<DnsPacket> {
    // `budget` caps the total upstream queries this one client resolution may spend.
    let budget = AtomicUsize::new(0);
    // Neither reads nor writes the cache for qname: a refresh must get a new
    // answer, and the caller caches it only once it is validated.
    let mut resp = walk(qname, qtype, cache, root_hints, srtt, 0, 0, &budget).await?;

    resp.header.recursion_available = true;
    resp.questions = original_query.questions.clone();
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_iterative<'a>(
    qname: &'a str,
    qtype: QueryType,
    cache: &'a RwLock<DnsCache>,
    root_hints: &'a [SocketAddr],
    srtt: &'a RwLock<SrttCache>,
    referral_depth: u8,
    cname_depth: u8,
    budget: &'a AtomicUsize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::Result<DnsPacket>> + Send + 'a>> {
    Box::pin(async move {
        if referral_depth > MAX_REFERRAL_DEPTH {
            return Err("max referral depth exceeded".into());
        }

        if let Some(cached) = cache.read().unwrap().lookup_for_walk(qname, qtype) {
            return Ok(cached);
        }

        let response = walk(
            qname,
            qtype,
            cache,
            root_hints,
            srtt,
            referral_depth,
            cname_depth,
            budget,
        )
        .await
        .inspect_err(|_| {
            if budget.load(Ordering::Relaxed) < MAX_TOTAL_QUERIES {
                cache
                    .write()
                    .unwrap()
                    .remember_failure_for_walk(qname, qtype);
            }
        })?;
        if is_cacheable(&response) {
            cache
                .write()
                .unwrap()
                .insert_for_walk(qname, qtype, &response);
        }
        Ok(response)
    })
}

/// An empty NOERROR counts only with an SOA: that is an authoritative NODATA,
/// which must replace a record that has since been removed.
pub(crate) fn is_cacheable(response: &DnsPacket) -> bool {
    !response.answers.is_empty()
        || response.header.rescode == ResultCode::NXDOMAIN
        || has_soa(response)
}

fn has_soa(response: &DnsPacket) -> bool {
    let soa = |r: &DnsRecord| matches!(r, DnsRecord::SOA { .. });
    response.authorities.iter().any(soa)
}

/// What a reply from a server of `zone` gives the walk.
enum Reply {
    Answer(DnsPacket),
    Referral(Delegation),
    /// Another server of `zone` may still send an address: the root has those of
    /// all TLD servers and a parent those of the servers inside its child (RFC 9471).
    Fallback(Delegation),
}

/// RFC 1034 §5.3.3: `None` drops a server that fails the query or whose NS records
/// do not lead closer to QNAME. Only the child can resolve a name inside it, so a
/// referral without an address leads on only through a server named outside the
/// child (Unbound's `iter_dp_is_useless`).
fn classify(reply: DnsPacket, zone: &str, qname: &str, cache: &RwLock<DnsCache>) -> Option<Reply> {
    use ResultCode::{FORMERR, NOTIMP, NXDOMAIN, REFUSED, SERVFAIL};
    if matches!(reply.header.rescode, FORMERR | SERVFAIL | NOTIMP | REFUSED) {
        return None;
    }
    let Some(child) = referral_zone(&reply, zone, qname) else {
        let stray_ns = !is_cacheable(&reply) && ns_records(&reply).next().is_some();
        let answered_a_shorter_name = is_minimized(qname, zone) && reply.header.rescode != NXDOMAIN;
        return (!stray_ns && !answered_a_shorter_name).then_some(Reply::Answer(reply));
    };
    let next = Delegation::new(reply, zone, child, cache);
    let inside = |ns_name: &String| zone_in_bailiwick(ns_name, &next.child);
    if !next.addrs.is_empty() {
        Some(Reply::Referral(next))
    } else if next.glueless.iter().all(inside) {
        None
    } else if zone == "." || next.glueless.iter().any(inside) {
        Some(Reply::Fallback(next))
    } else {
        Some(Reply::Referral(next))
    }
}

/// A glue-less NS name costs its own walk, so it waits until every server before
/// it has failed. A name inside the zone is skipped, as a rule only those servers
/// can answer for it. Its AAAA is asked only when its A lookup answered without
/// an address. Past the query budget a cycle of cached NS sets would branch
/// without sending a packet.
#[allow(clippy::too_many_arguments)]
async fn walk(
    qname: &str,
    qtype: QueryType,
    cache: &RwLock<DnsCache>,
    root_hints: &[SocketAddr],
    srtt: &RwLock<SrttCache>,
    referral_depth: u8,
    cname_depth: u8,
    budget: &AtomicUsize,
) -> crate::Result<DnsPacket> {
    if crate::ctx::is_local_name(qname, qtype) {
        let query = DnsPacket::query(0, qname, qtype);
        return Ok(DnsPacket::response_from(&query, ResultCode::NXDOMAIN));
    }
    let (mut zone, mut ns_addrs, mut glueless) = find_closest_ns(qname, qtype, cache, root_hints);

    for _ in 0..MAX_REFERRAL_DEPTH {
        let mut asked = Asked::default();
        let mut reply = send_query_hedged(
            &zone, qname, qtype, ns_addrs, &mut asked, cache, srtt, budget,
        )
        .await;

        let outside = |ns_name: &&String| !zone_in_bailiwick(ns_name, &zone);
        for ns_name in glueless.iter().filter(outside).take(MAX_NS_FETCH) {
            if reply.is_ok() || budget.load(Ordering::Relaxed) >= MAX_TOTAL_QUERIES {
                break;
            }
            debug!("recursive: resolving glue-less NS {}", ns_name);
            let mut addrs = Vec::new();
            for qt in [QueryType::A, QueryType::AAAA] {
                if addrs.is_empty() {
                    let resolved = resolve_iterative(
                        ns_name,
                        qt,
                        cache,
                        root_hints,
                        srtt,
                        referral_depth + 1,
                        cname_depth,
                        budget,
                    )
                    .await;
                    match resolved {
                        Ok(ns_resp) if ns_resp.header.rescode == ResultCode::NOERROR => {
                            addrs.extend(ns_resp.answers.iter().filter_map(record_to_addr))
                        }
                        _ => break,
                    }
                }
            }
            reply = send_query_hedged(&zone, qname, qtype, addrs, &mut asked, cache, srtt, budget)
                .await;
        }
        if reply.is_err() && !asked.timed_out.is_empty() {
            let mut retry = std::mem::take(&mut asked.timed_out);
            retry.sort_by_key(SocketAddr::is_ipv6);
            retry.truncate(2);
            debug!("recursive: no server of {zone} answered in time, asking {retry:?} again");
            asked = Asked {
                again: true,
                ..Asked::default()
            };
            reply = send_query_hedged(&zone, qname, qtype, retry, &mut asked, cache, srtt, budget)
                .await;
        }
        let response = match reply? {
            Reply::Answer(response) => response,
            Reply::Referral(next) | Reply::Fallback(next) => {
                next.remember(&mut cache.write().unwrap(), &zone);
                (zone, ns_addrs, glueless) = (next.child, next.addrs, next.glueless);
                continue;
            }
        };

        if answers_at_chain_end(&response, qname, qtype) || qtype == QueryType::CNAME {
            return Ok(response);
        }

        let mut visited = HashSet::from([qname.to_ascii_lowercase()]);
        if let Some(cname_target) = follow_cname_links(&response, qname, &mut visited)
            .map_err(|()| "CNAME loop in response")?
        {
            if cname_depth >= MAX_CNAME_DEPTH {
                return Err("max CNAME depth exceeded".into());
            }
            debug!("recursive: chasing CNAME {} -> {}", qname, cname_target);
            // Read the cache but never write the target: it is validated
            // only as part of the combined answer, so on its own it must
            // not reach clients.
            let cached = cache.read().unwrap().lookup(&cname_target, qtype);
            let final_resp = match cached {
                Some(resp) if resp.header.rescode == ResultCode::SERVFAIL => {
                    return Err(format!("{cname_target} has just failed").into());
                }
                Some(resp) => resp,
                None => {
                    Box::pin(walk(
                        &cname_target,
                        qtype,
                        cache,
                        root_hints,
                        srtt,
                        0,
                        cname_depth + 1,
                        budget,
                    ))
                    .await?
                }
            };

            return Ok(join_cname_target(
                response,
                &cname_target,
                final_resp,
                qtype,
            ));
        }

        return Ok(response);
    }

    Err(format!("recursive resolution exhausted for {}", qname).into())
}

/// Find the closest cached NS zone and its resolved addresses.
/// Returns (zone_name, ns_addresses, unresolved_ns_names). Falls back to (".", root_hints).
/// Glue in a cached reply is ignored, it would overwrite newer cached addresses.
fn find_closest_ns(
    qname: &str,
    qtype: QueryType,
    cache: &RwLock<DnsCache>,
    root_hints: &[SocketAddr],
) -> (String, Vec<SocketAddr>, Vec<String>) {
    // A DS RRset lives on the parent side of the zone cut (RFC 4035 §3.1.4.1);
    // the child's own servers answer NODATA, so start the search above qname.
    let mut zones = enclosing_names(qname);
    if qtype == QueryType::DS {
        zones.pop();
    }
    for zone in zones.into_iter().rev() {
        let cached = cache.read().unwrap().lookup_for_walk(zone, QueryType::NS);
        if let Some(mut cached) = cached {
            cached.resources.clear();
            let next = Delegation::new(cached, zone, zone.to_string(), cache);
            if !next.addrs.is_empty() {
                debug!("recursive: starting from cached NS for zone '{}'", zone);
                return (next.child, next.addrs, next.glueless);
            }
        }
    }

    debug!(
        "recursive: starting from root hints ({} servers)",
        root_hints.len()
    );
    (".".to_string(), root_hints.to_vec(), Vec::new())
}

/// A referral carries the NS records in its authority section. A server that
/// also serves the zone puts them in the answer, as the root does for `arpa`.
fn ns_records(response: &DnsPacket) -> impl Iterator<Item = &DnsRecord> {
    let records = response.answers.iter().chain(&response.authorities);
    records.filter(|r| matches!(r, DnsRecord::NS { .. }))
}

/// A referral to `child`, with the addresses known for its servers and the names
/// that still need one.
struct Delegation {
    child: String,
    response: DnsPacket,
    addrs: Vec<SocketAddr>,
    glueless: Vec<String>,
}

impl Delegation {
    /// RFC 1034/1035 bailiwick: glue whose owner is outside the zone of the server
    /// that sent it is dropped and never cached. Those names are resolved on their own.
    fn new(mut response: DnsPacket, from: &str, child: String, cache: &RwLock<DnsCache>) -> Self {
        response
            .resources
            .retain(|glue| zone_in_bailiwick(glue.domain(), from));
        let mut addrs = Vec::new();
        let mut glueless = extract_ns_names(&response, &child);
        glueless.retain(|ns_name| {
            let mut found = glue_addrs_for(&response, ns_name);
            if found.is_empty() {
                found = addrs_from_cache(cache, ns_name);
            }
            addrs.extend(&found);
            found.is_empty()
        });
        Self {
            child,
            response,
            addrs,
            glueless,
        }
    }

    fn remember(&self, cache: &mut DnsCache, server_zone: &str) {
        cache_ns_delegation(cache, &self.child, &self.response);
        cache_ds_from_authority(cache, &self.response, server_zone);
        let ns_names = extract_ns_names(&self.response, &self.child);
        cache_glue(cache, &self.response, &ns_names);
    }
}

/// RFC 5452 §6: a referral may only introduce a zone at or below the zone of
/// the server that sent it. Without this a nameserver reached while resolving
/// one domain can hand back a delegation for an unrelated zone (say `google.com`
/// while we walk under `attacker.com`) and poison its NS in cache. Names carry
/// no trailing dot; the root (`.`, or `` off the wire) is above everything.
pub(crate) fn zone_in_bailiwick(zone: &str, parent: &str) -> bool {
    matches!(parent, "." | "")
        || enclosing_names(zone)
            .iter()
            .any(|name| name.eq_ignore_ascii_case(parent))
}

fn referral_zone(response: &DnsPacket, zone: &str, qname: &str) -> Option<String> {
    let closer = |child: &&str| {
        response.header.rescode != ResultCode::NXDOMAIN
            && !has_soa(response)
            && (response.answers.is_empty() || is_minimized(qname, zone))
            && !child.eq_ignore_ascii_case(zone)
            && zone_in_bailiwick(child, zone)
            && zone_in_bailiwick(qname, child)
    };
    let children = ns_records(response).map(DnsRecord::domain).filter(closer);
    children.max_by_key(|child| child.len()).map(String::from)
}

/// `name` and its ancestors below the root, root side first; `\.` stays in its label.
pub(crate) fn enclosing_names(name: &str) -> Vec<&str> {
    let mut starts = vec![0];
    let mut escaped = false;
    for (i, b) in name.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'.' => starts.push(i + 1),
            _ => {}
        }
    }
    starts
        .iter()
        .rev()
        .map(|&start| &name[start..])
        .filter(|n| !n.is_empty() && *n != ".")
        .collect()
}

/// RFC 7816 query minimization (conservative): only minimize at root.
fn minimize_query<'a>(
    qname: &'a str,
    qtype: QueryType,
    current_zone: &str,
) -> (&'a str, QueryType) {
    if current_zone != "." {
        return (qname, qtype);
    }
    // At root: extract TLD (last label)
    match enclosing_names(qname).first() {
        Some(&tld) if tld.len() < qname.len() => (tld, QueryType::NS),
        _ => (qname, qtype),
    }
}

fn is_minimized(qname: &str, zone: &str) -> bool {
    minimize_query(qname, QueryType::NS, zone).0 != qname
}

fn addrs_from_cache(cache: &RwLock<DnsCache>, name: &str) -> Vec<SocketAddr> {
    let guard = cache.read().unwrap();
    let mut addrs = Vec::new();
    for qt in [QueryType::A, QueryType::AAAA] {
        if let Some(pkt) = guard.lookup_for_walk(name, qt) {
            addrs.extend(pkt.answers.iter().filter_map(record_to_addr));
        }
    }
    addrs
}

fn glue_addrs_for(response: &DnsPacket, ns_name: &str) -> Vec<SocketAddr> {
    response
        .resources
        .iter()
        .filter(|r| match r {
            DnsRecord::A { domain, .. } | DnsRecord::AAAA { domain, .. } => {
                domain.eq_ignore_ascii_case(ns_name)
            }
            _ => false,
        })
        .filter_map(record_to_addr)
        .collect()
}

/// Caches whatever `ns_names` it is handed with no bailiwick check — callers
/// must pre-filter to owners in-bailiwick of the sending server (see
/// `Delegation::new`). Prime is exempt: it sources glue from root.
fn cache_glue(cache: &mut DnsCache, response: &DnsPacket, ns_names: &[String]) {
    for ns_name in ns_names {
        let mut a_pkt: Option<DnsPacket> = None;
        let mut aaaa_pkt: Option<DnsPacket> = None;

        for r in &response.resources {
            match r {
                DnsRecord::A { domain, addr, ttl } if domain.eq_ignore_ascii_case(ns_name) => {
                    a_pkt
                        .get_or_insert_with(make_glue_packet)
                        .answers
                        .push(DnsRecord::A {
                            domain: ns_name.clone(),
                            addr: *addr,
                            ttl: *ttl,
                        });
                }
                DnsRecord::AAAA { domain, addr, ttl } if domain.eq_ignore_ascii_case(ns_name) => {
                    aaaa_pkt
                        .get_or_insert_with(make_glue_packet)
                        .answers
                        .push(DnsRecord::AAAA {
                            domain: ns_name.clone(),
                            addr: *addr,
                            ttl: *ttl,
                        });
                }
                _ => {}
            }
        }

        if let Some(pkt) = a_pkt {
            cache.insert_for_walk(ns_name, QueryType::A, &pkt);
        }
        if let Some(pkt) = aaaa_pkt {
            cache.insert_for_walk(ns_name, QueryType::AAAA, &pkt);
        }
    }
}

/// Cache DS + DS-covering RRSIG from referral authority sections, keyed by
/// owner. Owners outside `server_zone` are dropped: a poisoned DS makes the
/// victim's real DNSKEY fail validation (DNSSEC downgrade/DoS).
fn cache_ds_from_authority(cache: &mut DnsCache, response: &DnsPacket, server_zone: &str) {
    let mut ds_by_domain: Vec<(String, DnsPacket)> = Vec::new();

    for r in &response.authorities {
        match r {
            DnsRecord::DS { domain, .. } if zone_in_bailiwick(domain, server_zone) => {
                let key = domain.to_lowercase();
                let pkt = match ds_by_domain.iter_mut().find(|(d, _)| *d == key) {
                    Some((_, pkt)) => pkt,
                    None => {
                        ds_by_domain.push((key, make_glue_packet()));
                        &mut ds_by_domain.last_mut().unwrap().1
                    }
                };
                pkt.answers.push(r.clone());
            }
            DnsRecord::RRSIG {
                domain,
                type_covered,
                ..
            } if QueryType::from_num(*type_covered) == QueryType::DS
                && zone_in_bailiwick(domain, server_zone) =>
            {
                let key = domain.to_lowercase();
                let pkt = match ds_by_domain.iter_mut().find(|(d, _)| *d == key) {
                    Some((_, pkt)) => pkt,
                    None => {
                        ds_by_domain.push((key, make_glue_packet()));
                        &mut ds_by_domain.last_mut().unwrap().1
                    }
                };
                pkt.answers.push(r.clone());
            }
            _ => {}
        }
    }

    for (domain, pkt) in &ds_by_domain {
        if !pkt.answers.is_empty() {
            cache.insert_for_walk(domain, QueryType::DS, pkt);
        }
    }
}

/// Cache NS delegation records from a referral response so that
/// `find_closest_ns` can skip re-querying TLD servers on subsequent lookups.
fn cache_ns_delegation(cache: &mut DnsCache, zone: &str, response: &DnsPacket) {
    let mut pkt = make_glue_packet();
    let own = ns_records(response).filter(|r| r.domain().eq_ignore_ascii_case(zone));
    pkt.answers = own.cloned().collect();
    cache.insert_for_walk(zone, QueryType::NS, &pkt);
}

fn make_glue_packet() -> DnsPacket {
    let mut pkt = DnsPacket::new();
    pkt.header.response = true;
    pkt.header.rescode = ResultCode::NOERROR;
    pkt
}

async fn tcp_with_srtt(
    query: &DnsPacket,
    server: SocketAddr,
    srtt: &RwLock<SrttCache>,
    start: Instant,
    wait: Duration,
) -> crate::Result<DnsPacket> {
    match crate::forward::forward_tcp(query, server, wait).await {
        Ok(resp) => {
            srtt.write().unwrap().record_rtt(
                server.ip(),
                UpstreamTransport::Tcp,
                start.elapsed().as_millis() as u64,
            );
            Ok(resp)
        }
        Err(e) => {
            srtt.write()
                .unwrap()
                .record_failure(server.ip(), UpstreamTransport::Tcp);
            Err(e)
        }
    }
}

#[derive(Default)]
struct Asked {
    servers: HashSet<SocketAddr>,
    timed_out: Vec<SocketAddr>,
    again: bool,
}

/// Asks each server once and in pairs, fastest first: both at once when the first
/// is unknown or timed out, else the second once the first fails or takes three RTTs.
/// A referral that lacks glue is used only if no server sends a better reply.
#[allow(clippy::too_many_arguments)]
async fn send_query_hedged(
    zone: &str,
    qname: &str,
    qtype: QueryType,
    mut servers: Vec<SocketAddr>,
    asked: &mut Asked,
    cache: &RwLock<DnsCache>,
    srtt: &RwLock<SrttCache>,
    budget: &AtomicUsize,
) -> crate::Result<Reply> {
    let (q_name, q_type) = minimize_query(qname, qtype, zone);
    servers.retain(|&server| asked.servers.insert(server));
    srtt.read().unwrap().sort_by_udp_rtt(&mut servers);
    let again = asked.again;
    let ask = |server: SocketAddr| async move {
        debug!("recursive: querying {server} for {q_type:?} {q_name} (zone: {zone})");
        let reply = send_query_try(q_name, q_type, server, again, srtt, budget).await;
        (server, reply)
    };
    let mut open = FuturesUnordered::new();
    let mut second_best = None;
    for pair in servers.chunks(2) {
        for (i, &server) in pair.iter().enumerate() {
            open.push(ask(server));

            let ip = server.ip();
            let known = srtt.read().unwrap().is_known(ip, UpstreamTransport::Udp);
            let rtt = Duration::from_millis(srtt.read().unwrap().get(ip, UpstreamTransport::Udp));
            let head_start = match pair.get(i + 1) {
                None => Duration::MAX,
                Some(_) if known && rtt < NS_QUERY_TIMEOUT && !again => {
                    (rtt * 3).max(MIN_HEAD_START)
                }
                Some(_) => continue,
            };
            while let Ok(Some((server, reply))) = timeout(head_start, open.next()).await {
                match reply.map(|r| classify(r, zone, qname, cache)) {
                    Ok(Some(fallback @ Reply::Fallback(_))) => {
                        second_best.get_or_insert(fallback);
                    }
                    Ok(Some(usable)) => return Ok(usable),
                    Ok(None) => debug!("recursive: {server} lame for {zone}"),
                    Err(e) => {
                        if e.is::<tokio::time::error::Elapsed>() {
                            asked.timed_out.push(server);
                        }
                        debug!("recursive: {server} failed: {e}");
                    }
                }
            }
        }
    }
    second_best.ok_or_else(|| format!("no server of {zone} answered {q_name}").into())
}

async fn send_query(
    qname: &str,
    qtype: QueryType,
    server: SocketAddr,
    srtt: &RwLock<SrttCache>,
    budget: &AtomicUsize,
) -> crate::Result<DnsPacket> {
    send_query_try(qname, qtype, server, false, srtt, budget).await
}

/// Every nameserver reply comes through here. Its AD bit vouches for nothing:
/// only our own validation sets AD. A server without EDNS answers an OPT with
/// FORMERR or NOTIMP and no OPT (RFC 6891 §7).
async fn send_query_try(
    qname: &str,
    qtype: QueryType,
    server: SocketAddr,
    again: bool,
    srtt: &RwLock<SrttCache>,
    budget: &AtomicUsize,
) -> crate::Result<DnsPacket> {
    use ResultCode::{FORMERR, NOTIMP};
    let mut query = DnsPacket::query_with_do(crate::packet::random_id(), qname, qtype);
    query.header.recursion_desired = false;
    let mut resp = query_server(&query, server, again, srtt, budget).await?;
    if resp.edns.is_none() && matches!(resp.header.rescode, FORMERR | NOTIMP) {
        query.header.id = crate::packet::random_id();
        query.edns = None;
        resp = query_server(&query, server, again, srtt, budget).await?;
    }
    resp.header.authed_data = false;
    Ok(resp)
}

async fn query_server(
    query: &DnsPacket,
    server: SocketAddr,
    again: bool,
    srtt: &RwLock<SrttCache>,
    budget: &AtomicUsize,
) -> crate::Result<DnsPacket> {
    charge_query(budget)?;
    let wait = if again {
        RETRY_TIMEOUT
    } else {
        NS_QUERY_TIMEOUT
    };
    let start = Instant::now();

    // UDP detected as blocked — go TCP-first
    if UDP_DISABLED.load(Ordering::Acquire) {
        return tcp_with_srtt(query, server, srtt, start, wait).await;
    }

    let reply = forward_udp(query, server, wait).await;
    if server.is_ipv4() && reply.is_ok() {
        udp_replied();
    }
    match reply {
        Ok(resp) if resp.header.truncated_message => {
            debug!("send_query: truncated from {}, retrying TCP", server);
            charge_query(budget)?;
            tcp_with_srtt(query, server, srtt, start, wait).await
        }
        Ok(resp) => {
            srtt.write().unwrap().record_rtt(
                server.ip(),
                UpstreamTransport::Udp,
                start.elapsed().as_millis() as u64,
            );
            Ok(resp)
        }
        Err(e) => {
            srtt.write()
                .unwrap()
                .record_failure(server.ip(), UpstreamTransport::Udp);
            let try_tcp = !again
                && if server.is_ipv4() {
                    UDP_FAILURES.fetch_add(1, Ordering::AcqRel) + 1 >= UDP_FAIL_THRESHOLD
                } else {
                    e.is::<tokio::time::error::Elapsed>()
                };
            if try_tcp {
                charge_query(budget)?;
                if let Ok(resp) = tcp_with_srtt(query, server, srtt, Instant::now(), wait).await {
                    return Ok(resp);
                }
            }
            Err(e)
        }
    }
}

/// Follow every CNAME link for `start` present in `response`, recording each
/// hop in `visited`. Upstreams return multiple chain links per response;
/// re-querying an intermediate name would append those links a second time
/// (Chrome rejects responses with duplicate CNAMEs as malformed).
pub(crate) fn follow_cname_links(
    response: &DnsPacket,
    start: &str,
    visited: &mut HashSet<String>,
) -> Result<Option<String>, ()> {
    let mut current = None;
    while let Some(next) = extract_cname_target(response, current.as_deref().unwrap_or(start)) {
        if visited.len() > MAX_CNAME_DEPTH as usize || !visited.insert(next.to_ascii_lowercase()) {
            return Err(());
        }
        current = Some(next);
    }
    Ok(current)
}

/// The response holds `qtype` at the end of the CNAME chain from `qname`, or at
/// `qname` itself for a CNAME or RRSIG query. A record of that type anywhere
/// else answers nothing.
pub(crate) fn answers_at_chain_end(response: &DnsPacket, qname: &str, qtype: QueryType) -> bool {
    let mut chain = HashSet::from([qname.to_ascii_lowercase()]);
    let Ok(end) = follow_cname_links(response, qname, &mut chain) else {
        return false;
    };
    let owner = match qtype {
        QueryType::CNAME | QueryType::RRSIG => qname,
        _ => end.as_deref().unwrap_or(qname),
    };
    response.answers.iter().any(|r| {
        r.query_type().to_num() == qtype.to_num() && r.domain().eq_ignore_ascii_case(owner)
    })
}

pub(crate) fn join_cname_target(
    mut alias: DnsPacket,
    target_name: &str,
    target: DnsPacket,
    qtype: QueryType,
) -> DnsPacket {
    if !answers_at_chain_end(&target, target_name, qtype) {
        alias.authorities = target.authorities;
    }
    alias.answers.extend(target.answers);
    alias.header.rescode = target.header.rescode;
    alias
}

fn extract_cname_target(response: &DnsPacket, qname: &str) -> Option<String> {
    response.answers.iter().find_map(|r| match r {
        DnsRecord::CNAME { domain, host, .. } if domain.eq_ignore_ascii_case(qname) => {
            Some(host.clone())
        }
        _ => None,
    })
}

fn extract_ns_names(response: &DnsPacket, zone: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let hosts = ns_records(response).filter_map(|r| match r {
        DnsRecord::NS { domain, host, .. } if domain.eq_ignore_ascii_case(zone) => Some(host),
        _ => None,
    });
    hosts.filter(|host| seen.insert(*host)).cloned().collect()
}

pub fn parse_root_hints(hints: &[String]) -> Vec<SocketAddr> {
    hints
        .iter()
        .filter_map(|s| {
            s.parse::<std::net::IpAddr>()
                .map(|ip| SocketAddr::new(ip, 53))
                .map_err(|e| log::warn!("invalid root hint '{}': {}", s, e))
                .ok()
        })
        .collect()
}

/// Tests that mutate the global UDP_DISABLED / UDP_FAILURES flags, or need UDP
/// to reach a mock nameserver, must hold this lock under `cargo test` parallelism.
#[cfg(test)]
pub(crate) fn lock_udp_state() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|failed| failed.into_inner());
    reset_udp_state();
    guard
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn extract_ns_from_authority() {
        let mut pkt = DnsPacket::new();
        pkt.authorities.push(DnsRecord::NS {
            domain: "example.com".into(),
            host: "ns1.example.com".into(),
            ttl: 3600,
        });
        pkt.authorities.push(DnsRecord::NS {
            domain: "example.com".into(),
            host: "ns2.example.com".into(),
            ttl: 3600,
        });
        pkt.authorities.extend(pkt.authorities.clone());
        let names = extract_ns_names(&pkt, "example.com");
        assert_eq!(names, vec!["ns1.example.com", "ns2.example.com"]);
    }

    #[test]
    fn glue_extraction_a() {
        let mut pkt = DnsPacket::new();
        pkt.resources.push(DnsRecord::A {
            domain: "ns1.example.com".into(),
            addr: Ipv4Addr::new(1, 2, 3, 4),
            ttl: 3600,
        });
        let addrs = glue_addrs_for(&pkt, "ns1.example.com");
        assert_eq!(addrs, vec![dns_addr(Ipv4Addr::new(1, 2, 3, 4))]);
        assert!(glue_addrs_for(&pkt, "ns3.example.com").is_empty());
    }

    #[test]
    fn glue_extraction_aaaa() {
        let mut pkt = DnsPacket::new();
        pkt.resources.push(DnsRecord::AAAA {
            domain: "ns1.example.com".into(),
            addr: "2001:db8::1".parse().unwrap(),
            ttl: 3600,
        });
        pkt.resources.push(DnsRecord::A {
            domain: "ns1.example.com".into(),
            addr: Ipv4Addr::new(1, 2, 3, 4),
            ttl: 3600,
        });
        let addrs = glue_addrs_for(&pkt, "ns1.example.com");
        assert_eq!(addrs.len(), 2);
        // AAAA first (order matches resources), then A
        assert_eq!(
            addrs[0],
            dns_addr("2001:db8::1".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(addrs[1], dns_addr(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn bogon_filter_rejects_internal_addrs() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.0.1",
            "100.64.0.1",
            "0.0.0.0",
        ] {
            assert!(is_bogon(ip.parse().unwrap()), "{ip} should be a bogon");
        }
        for ip in [
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
        ] {
            assert!(is_bogon(ip.parse().unwrap()), "{ip} should be a bogon");
        }
        for ip in [
            "192.0.0.192",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.251",
            "240.0.0.1",
            "255.255.255.255",
            "::7f00:1",
            "64:ff9b:1::7f00:1",
            "2002:7f00:1::",
            "fec0::1",
            "ff02::1",
        ] {
            let ip = ip.parse().unwrap();
            assert!(!is_public(ip), "{ip} should be refused");
            assert!(!is_bogon(ip), "{ip} is special, not private");
        }
    }

    #[test]
    fn bogon_filter_accepts_public_addrs() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
            "64:ff9c::1",
            "2001:4860:4860::8888",
            "2003::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip} should be routable");
        }
    }

    #[test]
    fn glue_bogon_dropped_from_addrs() {
        let mut pkt = DnsPacket::new();
        for addr in [Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(240, 0, 0, 1)] {
            pkt.resources.push(DnsRecord::A {
                domain: "ns1.attacker.com".into(),
                addr,
                ttl: 3600,
            });
        }
        assert!(glue_addrs_for(&pkt, "ns1.attacker.com").is_empty());
    }

    #[test]
    fn query_budget_permits_exactly_max_then_denies() {
        let spent = AtomicUsize::new(0);
        for i in 0..MAX_TOTAL_QUERIES {
            assert!(charge_query(&spent).is_ok(), "query {i} within budget");
        }
        assert!(
            charge_query(&spent).is_err(),
            "one past the budget is denied"
        );
        assert!(charge_query(&spent).is_err(), "stays denied");
        assert_eq!(spent.into_inner(), MAX_TOTAL_QUERIES);
    }

    #[tokio::test]
    async fn tcp_retry_after_truncation_is_charged() {
        let _guard = lock_udp_state();
        UDP_DISABLED.store(false, Ordering::Release);
        let mut truncated = DnsPacket::new();
        truncated.header.response = true;
        truncated.header.truncated_message = true;
        let upstream = crate::testutil::mock_upstream(truncated).await;
        let spent = AtomicUsize::new(MAX_TOTAL_QUERIES - 1);
        let srtt = RwLock::new(SrttCache::new(true));
        let err = send_query("example.com", QueryType::A, upstream, &srtt, &spent)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "query budget exhausted");
    }

    #[test]
    fn cname_extraction() {
        let mut pkt = DnsPacket::new();
        pkt.answers.push(DnsRecord::CNAME {
            domain: "www.example.com".into(),
            host: "example.com".into(),
            ttl: 300,
        });
        assert_eq!(
            extract_cname_target(&pkt, "www.example.com"),
            Some("example.com".into())
        );
        assert_eq!(extract_cname_target(&pkt, "other.com"), None);
    }

    #[test]
    fn cname_links_keep_names_as_the_wire_reads_them() {
        use crate::testutil::{cname_record, noerror_response};
        let escaped_dot = noerror_response(vec![
            cname_record("q.example.com", "x.ab\\.", 300),
            cname_record("x.ab\\.", "y.test", 300),
        ]);
        let root = noerror_response(vec![cname_record("q.example.com", ".", 300)]);
        for (pkt, end) in [(escaped_dot, "y.test"), (root, ".")] {
            assert_eq!(
                follow_cname_links(&pkt, "q.example.com", &mut HashSet::new()),
                Ok(Some(end.to_string()))
            );
        }
    }

    #[test]
    fn parse_root_hints_valid() {
        let hints = vec!["198.41.0.4".into(), "199.9.14.201".into()];
        let addrs = parse_root_hints(&hints);
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0], dns_addr(Ipv4Addr::new(198, 41, 0, 4)));
    }

    #[test]
    fn parse_root_hints_skips_invalid() {
        let hints = vec![
            "198.41.0.4".into(),
            "not-an-ip".into(),
            "192.33.4.12".into(),
        ];
        let addrs = parse_root_hints(&hints);
        assert_eq!(addrs.len(), 2);
    }

    #[test]
    fn bailiwick_accepts_normal_descent() {
        // Every hop of a real recursive walk toward the query name: current_zone
        // and the referral zone are both suffixes of the qname, referral deeper.
        assert!(zone_in_bailiwick("com", "."));
        assert!(zone_in_bailiwick("amazon.com", "com"));
        assert!(zone_in_bailiwick("eu.amazon.com", "amazon.com"));
        assert!(zone_in_bailiwick(
            "s3.eu-west-1.amazonaws.com",
            "amazonaws.com"
        ));
        assert!(zone_in_bailiwick("amazon.com", "amazon.com")); // NODATA re-lists own NS
        assert!(zone_in_bailiwick("Amazon.COM", "com")); // case-insensitive
        assert!(zone_in_bailiwick("a\\.b.example.com", "example.com"));
        assert!(zone_in_bailiwick("a\\\\.b.example.com", "b.example.com"));
    }

    #[test]
    fn bailiwick_rejects_cross_zone_referral() {
        // The PoC: a server we reached under attacker.com refers us to an
        // unrelated zone. Also reject referrals up (sibling/parent/root).
        assert!(!zone_in_bailiwick("google.com", "attacker.com"));
        assert!(!zone_in_bailiwick("attacker.net", "com")); // different TLD
        assert!(!zone_in_bailiwick("com", "amazon.com")); // refer up
        assert!(!zone_in_bailiwick("evil.com", "com.evil.com")); // suffix-substring, not label boundary
        assert!(!zone_in_bailiwick("notamazon.com", "amazon.com")); // shares suffix, wrong label
        assert!(!zone_in_bailiwick("a\\.b.example.com", "b.example.com")); // `\.` is inside a label
    }

    #[test]
    fn glue_bailiwick_drops_out_of_zone_glue() {
        // attacker.com names a victim as its NS and glues it — the glue owner
        // is outside the server's zone, so it must not be used or cached.
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.authorities.push(DnsRecord::NS {
            domain: "sub.attacker.com".into(),
            host: "www.google.com".into(),
            ttl: 3600,
        });
        resp.resources.push(DnsRecord::A {
            domain: "www.google.com".into(),
            addr: Ipv4Addr::new(6, 6, 6, 6),
            ttl: 3600,
        });

        let next = Delegation::new(resp, "attacker.com", "sub.attacker.com".into(), &cache);
        next.remember(&mut cache.write().unwrap(), "attacker.com");
        assert!(
            next.addrs.is_empty(),
            "out-of-bailiwick glue must not be used"
        );
        let outside = ("ns.other", Some(Ipv4Addr::new(6, 6, 6, 6)));
        let reply = referral("a.zone", &[outside, ("ns.a.zone", None)]);
        let got = classify(reply, "zone", "www.a.zone", &cache);
        assert!(matches!(got, Some(Reply::Fallback(_))));
        assert!(
            cache
                .read()
                .unwrap()
                .lookup_for_walk("www.google.com", QueryType::A)
                .is_none(),
            "out-of-bailiwick glue must not be cached"
        );
    }

    #[test]
    fn glue_bailiwick_trusts_in_zone_glue() {
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.authorities.push(DnsRecord::NS {
            domain: "example.com".into(),
            host: "ns1.example.com".into(),
            ttl: 3600,
        });
        resp.resources.push(DnsRecord::A {
            domain: "ns1.example.com".into(),
            addr: Ipv4Addr::new(192, 0, 2, 1),
            ttl: 3600,
        });

        let addrs = Delegation::new(resp, "com", "example.com".into(), &cache).addrs;
        assert_eq!(addrs, vec![dns_addr(Ipv4Addr::new(192, 0, 2, 1))]);
    }

    #[test]
    fn ds_bailiwick_drops_out_of_zone_ds() {
        // A server for attacker.com injects a DS for a victim zone. Caching it
        // would make the victim's real DNSKEY fail validation (downgrade/DoS).
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.authorities.push(DnsRecord::DS {
            domain: "google.com".into(),
            key_tag: 1234,
            algorithm: 8,
            digest_type: 2,
            digest: vec![0xab; 32],
            ttl: 3600,
        });

        {
            let mut c = cache.write().unwrap();
            cache_ds_from_authority(&mut c, &resp, "attacker.com");
        }
        assert!(
            cache
                .read()
                .unwrap()
                .lookup_for_walk("google.com", QueryType::DS)
                .is_none(),
            "out-of-bailiwick DS must not be cached"
        );
    }

    #[test]
    fn ds_bailiwick_keeps_in_zone_ds() {
        // A com server delegating example.com legitimately carries its DS.
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.authorities.push(DnsRecord::DS {
            domain: "example.com".into(),
            key_tag: 1234,
            algorithm: 8,
            digest_type: 2,
            digest: vec![0xcd; 32],
            ttl: 3600,
        });

        {
            let mut c = cache.write().unwrap();
            cache_ds_from_authority(&mut c, &resp, "com");
        }
        assert!(
            cache
                .read()
                .unwrap()
                .lookup_for_walk("example.com", QueryType::DS)
                .is_some(),
            "in-bailiwick DS must be cached"
        );
    }

    #[test]
    fn glue_bailiwick_trusts_tld_glue_from_root() {
        // Regression guard: root delegates `com` with glue for gtld-servers.net,
        // which is out-of-bailiwick of `com` but in-bailiwick of the root that
        // sent it. Checking against the server zone (".") keeps it trusted.
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.authorities.push(DnsRecord::NS {
            domain: "com".into(),
            host: "a.gtld-servers.net".into(),
            ttl: 172800,
        });
        resp.resources.push(DnsRecord::A {
            domain: "a.gtld-servers.net".into(),
            addr: Ipv4Addr::new(192, 5, 6, 30),
            ttl: 172800,
        });

        let addrs = Delegation::new(resp, ".", "com".into(), &cache).addrs;
        assert_eq!(addrs, vec![dns_addr(Ipv4Addr::new(192, 5, 6, 30))]);
    }

    #[test]
    fn find_closest_ns_falls_back_to_hints() {
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let hints = vec![
            dns_addr(Ipv4Addr::new(198, 41, 0, 4)),
            dns_addr(Ipv4Addr::new(199, 9, 14, 201)),
        ];
        let (zone, addrs, _) = find_closest_ns("example.com", QueryType::A, &cache, &hints);
        assert_eq!(zone, ".");
        assert_eq!(addrs, hints);
    }

    #[test]
    fn find_closest_ns_uses_authority_ns_records() {
        // Simulate what TLD priming does: cache a referral response where
        // NS records are in authorities (not answers), with glue in resources.
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let hints = vec![dns_addr(Ipv4Addr::new(198, 41, 0, 4))];

        // Build a referral-style response (NS in authorities, glue in resources)
        let mut referral = DnsPacket::new();
        referral.header.response = true;
        referral.authorities.push(DnsRecord::NS {
            domain: "com".into(),
            host: "ns1.com".into(),
            ttl: 3600,
        });
        referral.resources.push(DnsRecord::A {
            domain: "ns1.com".into(),
            addr: Ipv4Addr::new(192, 5, 6, 29),
            ttl: 3600,
        });

        // Cache the referral under "com" NS (same as prime_tld_cache does)
        {
            let mut c = cache.write().unwrap();
            c.insert("com", QueryType::NS, &referral);
            // Cache glue separately (as prime_tld_cache does)
            let mut glue_pkt = DnsPacket::new();
            glue_pkt.header.response = true;
            glue_pkt.answers.push(DnsRecord::A {
                domain: "ns1.com".into(),
                addr: Ipv4Addr::new(192, 5, 6, 30),
                ttl: 3600,
            });
            c.insert("ns1.com", QueryType::A, &glue_pkt);
        }

        // find_closest_ns should find "com" zone from authority NS records
        let (zone, addrs, _) = find_closest_ns("www.example.com", QueryType::A, &cache, &hints);
        assert_eq!(zone, "com");
        assert_eq!(addrs, vec![dns_addr(Ipv4Addr::new(192, 5, 6, 30))]);
    }

    /// The reply to an NS query can name the servers of the parent as well, or
    /// follow an alias to another zone.
    #[test]
    fn a_delegation_holds_only_the_ns_records_of_its_own_zone() {
        let own = Ipv4Addr::new(198, 51, 100, 1);
        let mut reply = referral("child.zone", &[("a.host", Some(own))]);
        reply.answers = std::mem::take(&mut reply.authorities);
        let parent = referral("zone", &[("b.host", Some(Ipv4Addr::new(198, 51, 100, 2)))]);
        reply.authorities = parent.authorities;
        reply.resources.extend(parent.resources);
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        for name in ["child.zone", "alias"] {
            let mut cache = cache.write().unwrap();
            cache.insert_for_walk(name, QueryType::NS, &reply);
            cache_glue(&mut cache, &reply, &["a.host".into(), "b.host".into()]);
        }

        let closest = |qname| find_closest_ns(qname, QueryType::A, &cache, &[]);
        let (zone, addrs, _) = closest("www.child.zone");
        assert_eq!((zone.as_str(), addrs), ("child.zone", vec![dns_addr(own)]));
        assert_eq!(closest("www.alias").0, ".");

        cache_ns_delegation(&mut cache.write().unwrap(), "child.zone", &reply);
        let cached = cache
            .read()
            .unwrap()
            .lookup_for_walk("child.zone", QueryType::NS);
        assert_eq!(cached.unwrap().answers.len(), 1);
    }

    #[test]
    fn find_closest_ns_starts_ds_lookups_at_the_parent() {
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let hints = vec![dns_addr(Ipv4Addr::new(198, 41, 0, 4))];
        {
            let mut c = cache.write().unwrap();
            let mut ns = DnsPacket::new();
            ns.answers.push(DnsRecord::NS {
                domain: "ai".into(),
                host: "v0n0.nic.ai".into(),
                ttl: 3600,
            });
            c.insert("ai", QueryType::NS, &ns);
            let mut glue = DnsPacket::new();
            glue.answers.push(DnsRecord::A {
                domain: "v0n0.nic.ai".into(),
                addr: Ipv4Addr::new(199, 115, 152, 1),
                ttl: 3600,
            });
            c.insert("v0n0.nic.ai", QueryType::A, &glue);
        }

        let zone = |qname, qtype| find_closest_ns(qname, qtype, &cache, &hints).0;
        assert_eq!(zone("ai", QueryType::DS), ".");
        assert_eq!(zone("ai", QueryType::DNSKEY), "ai");
        assert_eq!(zone("nic.ai", QueryType::DS), "ai");
        assert_eq!(zone("x\\.ai", QueryType::A), "."); // one label, "x.ai"
    }

    #[test]
    fn minimize_query_from_root() {
        // At root, only reveal TLD
        let (name, qt) = minimize_query("www.example.com", QueryType::A, ".");
        assert_eq!(name, "com");
        assert_eq!(minimize_query("www.b\\.c", QueryType::A, ".").0, "b\\.c");
        assert_eq!(qt, QueryType::NS);
    }

    #[test]
    fn minimize_query_beyond_root_sends_full() {
        // Beyond root, send full query (conservative minimization)
        let (name, qt) = minimize_query("www.example.com", QueryType::A, "com");
        assert_eq!(name, "www.example.com");
        assert_eq!(qt, QueryType::A);

        let (name, qt) = minimize_query("www.example.com", QueryType::A, "example.com");
        assert_eq!(name, "www.example.com");
        assert_eq!(qt, QueryType::A);
    }

    #[test]
    fn minimize_query_single_label() {
        // Single label (e.g., "com") from root — send as-is
        let (name, qt) = minimize_query("com", QueryType::NS, ".");
        assert_eq!(name, "com");
        assert_eq!(qt, QueryType::NS);
    }

    // ---- Mock DNS server (TCP-only) for fallback tests ----

    use crate::buffer::BytePacketBuffer;
    use crate::header::ResultCode;
    use crate::testutil::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use ResultCode::*;

    /// Spawn a TCP-only DNS server on localhost. Returns the address.
    /// The handler receives each query and returns a response packet.
    async fn spawn_tcp_dns_server(
        bind: SocketAddr,
        handler: impl Fn(&DnsPacket) -> DnsPacket + Send + Sync + 'static,
    ) -> SocketAddr {
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = std::sync::Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(c) => c,
                    Err(_) => break,
                };
                let handler = handler.clone();
                tokio::spawn(async move {
                    let timeout = std::time::Duration::from_secs(5);
                    // Read length-prefixed DNS query
                    let mut len_buf = [0u8; 2];
                    if tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .is_none()
                    {
                        return;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut data = vec![0u8; len];
                    if tokio::time::timeout(timeout, stream.read_exact(&mut data))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .is_none()
                    {
                        return;
                    }

                    let mut buf = BytePacketBuffer::from_bytes(&data);
                    let query = match DnsPacket::from_buffer(&mut buf) {
                        Ok(q) => q,
                        Err(_) => return,
                    };

                    let response = handler(&query);

                    let mut resp_buf = BytePacketBuffer::new();
                    if response.write(&mut resp_buf).is_err() {
                        return;
                    }
                    let resp_bytes = resp_buf.filled();
                    let mut out = Vec::with_capacity(2 + resp_bytes.len());
                    out.extend_from_slice(&(resp_bytes.len() as u16).to_be_bytes());
                    out.extend_from_slice(resp_bytes);
                    let _ = stream.write_all(&out).await;
                });
            }
        });
        addr
    }

    /// TCP-only server returns authoritative answer directly.
    /// Verifies: when UDP is disabled, TCP-first resolves.
    #[tokio::test]
    async fn tcp_fallback_resolves_when_udp_blocked() {
        let _guard = lock_udp_state();
        UDP_DISABLED.store(true, Ordering::Relaxed);
        UDP_FAILURES.store(0, Ordering::Release);

        let server_addr = spawn_tcp_dns_server(LOOPBACK, |query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.header.authoritative_answer = true;
            if let Some(q) = query.questions.first() {
                if q.qtype == QueryType::A || q.qtype == QueryType::NS {
                    resp.answers.push(DnsRecord::A {
                        domain: q.name.clone(),
                        addr: Ipv4Addr::new(10, 0, 0, 1),
                        ttl: 300,
                    });
                }
            }
            resp
        })
        .await;

        let srtt = RwLock::new(SrttCache::new(true));
        let result = send_query(
            "test.example.com",
            QueryType::A,
            server_addr,
            &srtt,
            &AtomicUsize::new(0),
        )
        .await;

        let resp = result.expect("should resolve via TCP fallback");
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert!(!resp.answers.is_empty());
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(10, 0, 0, 1)),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    /// Spawn a UDP-only DNS server on localhost, the shape of a root server or
    /// rbldnsd. The handler receives each query and returns a response packet,
    /// or `None` to stay silent.
    async fn spawn_udp_dns_server<R: Into<Option<DnsPacket>>>(
        handler: impl Fn(&DnsPacket) -> R + Send + Sync + 'static,
    ) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1232];
            loop {
                let (n, src) = match sock.recv_from(&mut buf).await {
                    Ok(got) => got,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                let Ok(query) =
                    DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(&buf[..n]))
                else {
                    continue;
                };
                let Some(mut reply) = handler(&query).into() else {
                    continue;
                };
                let mut out = BytePacketBuffer::new();
                if reply.write(&mut out).is_ok() {
                    let _ = sock.send_to(out.filled(), src).await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn send_query_drops_the_servers_ad_bit() {
        let _guard = lock_udp_state();
        let server = spawn_udp_dns_server(|query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.header.authed_data = true;
            resp
        })
        .await;

        let srtt = RwLock::new(SrttCache::new(true));
        let resp = send_query("ad.test", QueryType::A, server, &srtt, &AtomicUsize::new(0))
            .await
            .unwrap();
        assert!(
            !resp.header.authed_data,
            "only our own validation may set AD"
        );
    }

    fn cache_ns_set(zone: &str, ns: &[(&str, Option<Ipv4Addr>)], cache: &RwLock<DnsCache>) {
        let set = referral(zone, ns);
        cache_ns_delegation(&mut cache.write().unwrap(), zone, &set);
        let names = extract_ns_names(&set, zone);
        cache_glue(&mut cache.write().unwrap(), &set, &names);
    }

    async fn resolve(
        qname: &str,
        cache: &RwLock<DnsCache>,
        roots: &[SocketAddr],
        usual_rtt: Option<u64>,
    ) -> (Option<ResultCode>, usize) {
        let mut srtt = SrttCache::new(true);
        if let Some(rtt) = usual_rtt {
            srtt.record_rtt(Ipv4Addr::LOCALHOST.into(), UpstreamTransport::Udp, rtt);
        }
        let (srtt, sent) = (RwLock::new(srtt), AtomicUsize::new(0));
        let resp = walk(qname, QueryType::A, cache, roots, &srtt, 0, 0, &sent).await;
        (resp.ok().map(|r| r.header.rescode), sent.into_inner())
    }

    /// A public alias of a name that only the local network knows.
    #[tokio::test]
    async fn a_cname_to_a_local_name_ends_the_walk() {
        let _guard = lock_udp_state();
        let alias = noerror_response(vec![cname_record("alias", "nas.home.arpa", 300)]);
        let root = mock_upstream(alias).await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));

        let got = resolve("alias", &cache, &[root], None).await;

        assert_eq!(got, (Some(NXDOMAIN), 1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_or_slow_nameserver_hands_the_query_to_the_next_one() {
        let _guard = lock_udp_state();
        let good = spawn_udp_dns_server(|q| {
            tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(20)));
            DnsPacket::response_from(q, NOERROR)
        })
        .await;
        let refused = rcode_server(REFUSED).await;
        let servfail = rcode_server(SERVFAIL).await;
        let notimp = rcode_server(NOTIMP).await;
        let formerr = rcode_server(FORMERR).await;
        let without_edns = spawn_udp_dns_server(|q| {
            let rcode = if q.edns.is_some() { FORMERR } else { NOERROR };
            DnsPacket::response_from(q, rcode)
        })
        .await;
        let silent = blackhole_upstream();
        let unmeasured = "[::1]:9".parse().unwrap();
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));

        for (servers, usual_rtt, want, at_least) in [
            (vec![without_edns], Some(300), (Some(NOERROR), 2), 0),
            (vec![refused, good], Some(300), (Some(NOERROR), 2), 0),
            (vec![servfail, good], Some(300), (Some(NOERROR), 2), 0),
            (vec![notimp, good], Some(300), (Some(NOERROR), 3), 0),
            (vec![formerr, good], Some(300), (Some(NOERROR), 3), 0),
            (vec![unmeasured, good], Some(100), (Some(NOERROR), 1), 0),
            (vec![good, refused], None, (Some(NOERROR), 2), 0),
            (vec![refused, notimp, good], None, (Some(NOERROR), 4), 0),
            (vec![silent, good, good], None, (Some(NOERROR), 2), 0),
            (vec![silent, good], Some(5000), (Some(NOERROR), 2), 0),
            (vec![silent, good], Some(1), (Some(NOERROR), 2), 50),
            (vec![silent, good], Some(30), (Some(NOERROR), 2), 90),
        ] {
            let start = Instant::now();
            let got = resolve("host", &cache, &servers, usual_rtt).await;
            let took = start.elapsed();
            assert_eq!(got, want, "{servers:?} with an RTT of {usual_rtt:?}");
            assert!((Duration::from_millis(at_least)..NS_QUERY_TIMEOUT).contains(&took));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_zone_whose_servers_all_time_out_gets_one_slower_retry() {
        let _guard = lock_udp_state();
        let answers = rcode_server(NXDOMAIN).await;
        let asked = AtomicUsize::new(0);
        let slow = spawn_udp_dns_server(move |q| {
            let is_retry = asked.fetch_add(1, Ordering::Relaxed) % 2 == 1;
            is_retry.then(|| {
                tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(500)));
                DnsPacket::response_from(q, NXDOMAIN)
            })
        })
        .await;
        let (silent, also_silent) = (blackhole_upstream(), blackhole_upstream());
        let closed = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let nx = Some(NXDOMAIN);

        let mut rows = vec![
            (vec![answers], (nx, 1)),
            (vec![slow], (nx, 2)),
            (vec![slow, slow], (nx, 2)),
            (vec![silent, also_silent, answers], (nx, 3)),
            (vec![silent, also_silent], (None, 4)),
            (vec![closed, slow], (nx, 3)),
            (vec![silent], (None, 2)),
        ];
        let v6 = [(); 2].map(|_| std::net::UdpSocket::bind("[::1]:0"));
        if let [Ok(a), Ok(b)] = &v6 {
            let [a, b] = [a, b].map(|sock| sock.local_addr().unwrap());
            rows.push((vec![a], (None, 3)));
            rows.push((vec![a, b, slow], (nx, 7)));
        } else {
            eprintln!("skipping the IPv6 rows: IPv6 loopback not available");
        }
        for (servers, want) in rows {
            reset_udp_state();
            let got = resolve("host", &cache, &servers, None).await;
            assert_eq!(got, want, "{servers:?}");
        }

        reset_udp_state();
        let spent = AtomicUsize::new(MAX_TOTAL_QUERIES - 1);
        let srtt = RwLock::new(SrttCache::new(true));
        let start = Instant::now();
        let got = walk("host", QueryType::A, &cache, &[silent], &srtt, 0, 0, &spent).await;
        assert!(got.is_err());
        assert!(start.elapsed() < NS_QUERY_TIMEOUT * 2);
        assert_eq!(spent.into_inner(), MAX_TOTAL_QUERIES);
    }

    #[tokio::test]
    async fn the_retry_asks_one_pair_at_once_and_keeps_tcp_first() {
        let _guard = lock_udp_state();
        UDP_DISABLED.store(true, Ordering::Release);
        let listeners: Vec<_> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let silent: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));

        let start = Instant::now();
        let got = resolve("host", &cache, &silent, Some(300)).await;
        let took = start.elapsed();
        reset_udp_state();

        assert_eq!(got, (None, 5));
        assert!(
            (NS_QUERY_TIMEOUT * 5..NS_QUERY_TIMEOUT * 6).contains(&took),
            "took {took:?}"
        );
    }

    /// The root also serves `arpa`, so it puts that NS set in the answer.
    #[tokio::test]
    async fn ns_names_are_resolved_one_by_one_until_a_server_answers() {
        let _guard = lock_udp_state();
        let lame = mock_ip(rcode_server(REFUSED).await);
        let good = mock_ip(rcode_server(NOERROR).await);
        let ok = Some(NOERROR);
        for (lame_names, want) in [(0, (ok, 3)), (10, (ok, 13)), (11, (None, 12))] {
            let names: Vec<_> = (0..lame_names).map(|i| format!("lame{i}")).collect();
            let mut ns: Vec<_> = names.iter().map(|n| (n.as_str(), None)).collect();
            ns.extend([("good", None), ("spare", None)]);
            let mut arpa = referral("arpa", &ns);
            arpa.answers = std::mem::take(&mut arpa.authorities);
            arpa.resources = vec![a_record("lame0", lame, 300)];
            let address = |n| a_record_response(n, if n == "good" { good } else { lame }, 300);
            let mut replies: Vec<_> = ns.iter().map(|&(n, _)| (n, address(n))).collect();
            replies.push(("arpa", arpa));
            let root = mock_upstream_by_qname(replies).await;
            let cache = RwLock::new(DnsCache::new(100, 60, 86400));
            assert_eq!(resolve("www.arpa", &cache, &[root], None).await, want);
        }
    }

    #[tokio::test]
    async fn a_cached_ns_set_leads_only_to_servers_that_can_answer_for_the_zone() {
        let _guard = lock_udp_state();
        let lame = mock_ip(rcode_server(REFUSED).await);
        let good = mock_ip(rcode_server(NOERROR).await);
        let out_of_zone = referral("victim", &[("c.zone", Some(good))]);
        let evil = mock_ip(mock_upstream(out_of_zone).await);
        let mut own_zone = referral("zone", &[("own.zone", None), ("good.zone", None)]);
        let own = mock_ip(mock_upstream(own_zone.clone()).await);
        own_zone.authorities.push(soa_record("zone"));
        let nodata = mock_ip(mock_upstream(own_zone).await);
        let root = mock_upstream(a_record_response("good", good, 300)).await;
        let silent = mock_ip(blackhole_upstream());

        for (ns, want) in [
            ([("lame", Some(lame)), ("good", None)], (Some(NOERROR), 3)),
            (
                [("silent", Some(silent)), ("good", None)],
                (Some(NOERROR), 3),
            ),
            ([("lame.zone", Some(lame)), ("b.zone", None)], (None, 1)),
            ([("evil.zone", Some(evil)), ("b.zone", None)], (None, 1)),
            ([("a.zone", Some(lame)), ("b.zone", Some(lame))], (None, 1)),
            (
                [("own.zone", Some(own)), ("good.zone", Some(good))],
                (Some(NOERROR), 2),
            ),
            (
                [("nodata.zone", Some(nodata)), ("b.zone", None)],
                (Some(NOERROR), 1),
            ),
        ] {
            let cache = RwLock::new(DnsCache::new(100, 60, 86400));
            cache_ns_set("zone", &ns, &cache);
            let got = resolve("www.zone", &cache, &[root], Some(300)).await;
            assert_eq!(got, want, "{ns:?}");
            let victim = cache
                .read()
                .unwrap()
                .lookup_for_walk("victim", QueryType::NS);
            assert!(victim.is_none(), "cached a referral out of the zone");
        }
    }

    /// Two servers of `parent` refer to `child`. `zone` and `other` name their
    /// servers in each other, so without glue the names lead round in circles.
    #[tokio::test]
    async fn a_referral_that_lacks_glue_is_the_second_choice() {
        let _guard = lock_udp_state();
        let good = Some(mock_ip(rcode_server(NOERROR).await));
        let lame = Some(mock_ip(rcode_server(REFUSED).await));
        let internal = Some(Ipv4Addr::LOCALHOST);
        let ok = Some(NOERROR);
        for (parent, first, second, want) in [
            (".", ("ns.zone", None), ("ns.zone", good), (ok, 3)),
            (".", ("ns.other", None), ("ns.zone", good), (ok, 3)),
            (".", ("ns.zone", None), ("host", None), (ok, 4)),
            (".", ("ns.zone", internal), ("ns.zone", good), (ok, 3)),
            (".", ("host", None), ("host", None), (ok, 4)),
            (".", ("ns.zone", None), ("ns.zone", None), (None, 2)),
            ("tld", ("ns.a.tld", None), ("ns.a.tld", good), (ok, 3)),
            ("tld", ("host", None), ("ns.a.tld", lame), (ok, 3)),
        ] {
            let child = if parent == "." { "zone" } else { "a.tld" };
            let name = format!("www.{child}");
            for ns_in_answer in [false, parent == "."] {
                let mut servers = Vec::new();
                for ns in [first, second] {
                    let mut reply = referral(child, &[ns]);
                    if ns_in_answer {
                        std::mem::swap(&mut reply.answers, &mut reply.authorities);
                    }
                    let replies = vec![
                        (minimize_query(&name, QueryType::A, parent).0, reply),
                        ("host", a_record_response("host", good.unwrap(), 300)),
                        ("other", referral("other", &[("ns.zone", None)])),
                    ];
                    servers.push(mock_upstream_by_qname(replies).await);
                }
                let cache = RwLock::new(DnsCache::new(100, 60, 86400));
                if parent != "." {
                    let known = |i: usize| Some(mock_ip(servers[i]));
                    cache_ns_set(parent, &[("x.tld", known(0)), ("y.tld", known(1))], &cache);
                }
                let got = resolve(&name, &cache, &servers, Some(300)).await;
                assert_eq!(got, want, "{parent} sends {first:?}, then {second:?}");
            }
        }
    }

    /// RFC 2308 §2.2: a NODATA reply may carry the NS set of its zone next to the
    /// SOA, here from a server of both `zone` and `sub.zone`.
    #[tokio::test]
    async fn a_reply_with_an_soa_is_no_referral() {
        let _guard = lock_udp_state();
        let lame = Some(mock_ip(rcode_server(REFUSED).await));
        let mut nodata = referral("sub.zone", &[("ns.sub.zone", lame)]);
        nodata.authorities.push(soa_record("sub.zone"));
        let auth = mock_upstream(nodata).await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        cache_ns_set("zone", &[("ns.zone", Some(mock_ip(auth)))], &cache);
        let got = resolve("www.sub.zone", &cache, &[], None).await;
        assert_eq!(got, (Some(NOERROR), 1));
    }

    /// A server that failed for its own name can still serve this zone.
    #[tokio::test]
    async fn a_cached_address_makes_up_for_missing_glue() {
        let _guard = lock_udp_state();
        let good = mock_ip(rcode_server(NOERROR).await);
        for glue in [None, Some(Ipv4Addr::LOCALHOST)] {
            let reply = referral("zone", &[("ns.zone", glue)]);
            let roots = [
                mock_upstream(reply.clone()).await,
                mock_upstream(reply).await,
            ];
            let cache = RwLock::new(DnsCache::new(100, 60, 86400));
            cache_ns_set("other", &[("ns.zone", Some(good))], &cache);
            let failed = |cache: &mut DnsCache| cache.remember_failure("ns.zone", QueryType::A);
            failed(&mut cache.write().unwrap());
            let got = resolve("www.zone", &cache, &roots, Some(300)).await;
            assert_eq!(got, (Some(NOERROR), 2), "{glue:?}");
        }
    }

    /// The servers of `site` are named in `old`, whose server refuses everything,
    /// as a hoster does once the zone is deleted.
    #[tokio::test]
    async fn a_nameserver_name_that_failed_is_asked_for_once() {
        let _guard = lock_udp_state();
        let lame = mock_ip(rcode_server(REFUSED).await);
        let root = mock_upstream_by_qname(vec![
            (
                "site",
                referral("site", &[("a.old", None), ("b.old", None)]),
            ),
            ("old", referral("old", &[("ns.old", Some(lame))])),
        ])
        .await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let first = resolve("www.site", &cache, &[root], None).await;
        let next = resolve("ftp.site", &cache, &[root], None).await;
        assert_eq!((first, next), ((None, 4), (None, 1)));
    }

    /// The servers of `a` are named in `b` and the other way round, so without
    /// the budget check each level of the chase costs four walks and no packet.
    #[tokio::test]
    async fn a_spent_budget_ends_the_chase_through_cached_ns_sets() {
        let known = Some(Ipv4Addr::new(198, 51, 100, 1));
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        cache_ns_set("a", &[("x.b", known), ("y.b", None), ("z.b", None)], &cache);
        cache_ns_set("b", &[("x.a", known), ("y.a", None), ("z.a", None)], &cache);
        let srtt = RwLock::new(SrttCache::new(true));
        let spent = AtomicUsize::new(MAX_TOTAL_QUERIES);
        let start = Instant::now();
        let resp = walk("www.a", QueryType::A, &cache, &[], &srtt, 0, 0, &spent).await;
        assert!(resp.is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn only_nxdomain_for_the_tld_answers_for_the_name_below_it() {
        let _guard = lock_udp_state();
        for (rcode, want) in [(NXDOMAIN, Some(NXDOMAIN)), (NOERROR, None)] {
            let root = rcode_server(rcode).await;
            let cache = RwLock::new(DnsCache::new(100, 60, 86400));
            assert_eq!(resolve("www.tld", &cache, &[root], None).await, (want, 1));
        }
    }

    #[test]
    fn a_foreign_ns_set_beside_a_final_reply_is_not_lame() {
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let lame =
            |reply: &DnsPacket| classify(reply.clone(), "zone", "www.zone", &cache).is_none();
        let mut reply = referral("other", &[("ns.other", None)]);
        assert!(lame(&reply));
        reply.header.rescode = NXDOMAIN;
        assert!(!lame(&reply));
        reply.header.rescode = NOERROR;
        reply.answers = vec![a_record("www.zone", Ipv4Addr::LOCALHOST, 300)];
        assert!(!lame(&reply));
    }

    #[test]
    fn a_referral_must_lead_closer_to_the_name() {
        for (child, closer) in [
            ("www.zone", true),
            ("Zone", false),
            ("other.zone", false),
            ("other", false),
            (".", false),
        ] {
            let reply = referral(child, &[("ns", None)]);
            let child = closer.then(|| child.to_string());
            assert_eq!(referral_zone(&reply, "zone", "a.www.zone"), child);
        }
    }

    /// The root answers the minimized question for `arpa` itself.
    #[test]
    fn a_denial_or_an_answer_to_the_full_question_is_no_referral() {
        let mut reply = referral("arpa", &[("ns.arpa", None)]);
        reply.header.rescode = NXDOMAIN;
        assert_eq!(referral_zone(&reply, ".", "www.arpa"), None);
        reply.header.rescode = NOERROR;
        std::mem::swap(&mut reply.answers, &mut reply.authorities);
        assert_eq!(referral_zone(&reply, ".", "arpa"), None);
        assert!(referral_zone(&reply, ".", "www.arpa").is_some());
    }

    /// A server of `test` that also serves `zone.test` puts the NS set of that
    /// zone in front of the referral.
    #[test]
    fn a_referral_leads_to_the_deepest_zone_it_names() {
        let mut reply = referral("zone.test", &[("ns.zone.test", None)]);
        let deeper = referral("sub.zone.test", &[("ns.sub.zone.test", None)]);
        reply.authorities.extend(deeper.authorities);
        let child = referral_zone(&reply, "test", "www.sub.zone.test");
        assert_eq!(child.as_deref(), Some("sub.zone.test"));
    }

    #[tokio::test]
    async fn resolve_recursive_walks_past_the_cache_and_leaves_it_alone() {
        let _guard = lock_udp_state();
        let a_record = |addr| DnsRecord::A {
            domain: "fresh".into(),
            addr,
            ttl: 300,
        };
        let server = spawn_udp_dns_server(move |query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.answers.push(a_record(Ipv4Addr::new(10, 0, 0, 2)));
            resp
        })
        .await;
        let query = DnsPacket::query(0x77, "fresh", QueryType::A);
        let mut old = DnsPacket::response_from(&query, ResultCode::NOERROR);
        old.answers.push(a_record(Ipv4Addr::new(10, 0, 0, 1)));
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        cache.write().unwrap().insert("fresh", QueryType::A, &old);
        let srtt = RwLock::new(SrttCache::new(true));

        let resp = resolve_recursive("fresh", QueryType::A, &cache, &query, &[server], &srtt)
            .await
            .unwrap();

        let cached = cache
            .read()
            .unwrap()
            .lookup_for_walk("fresh", QueryType::A)
            .unwrap();
        let addr = |pkt: &DnsPacket| match pkt.answers.first() {
            Some(DnsRecord::A { addr, .. }) => *addr,
            other => panic!("expected an A record, got {other:?}"),
        };
        assert_eq!(
            addr(&resp),
            Ipv4Addr::new(10, 0, 0, 2),
            "a refresh must not get its own cached answer back"
        );
        assert_eq!(
            addr(&cached),
            Ipv4Addr::new(10, 0, 0, 1),
            "the caller caches the answer once it is validated"
        );
    }

    // An RRSIG query is answered at the queried name, even when it holds a
    // CNAME: chasing on would trade the answer for the target's error.
    #[tokio::test]
    async fn rrsig_query_at_an_alias_is_not_chased() {
        let _guard = lock_udp_state();
        let server = spawn_udp_dns_server(|query| {
            if query.questions.first().map(|q| q.name.as_str()) != Some("alias") {
                return DnsPacket::response_from(query, ResultCode::SERVFAIL);
            }
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.answers.push(DnsRecord::CNAME {
                domain: "alias".into(),
                host: "target".into(),
                ttl: 300,
            });
            resp.answers.push(DnsRecord::RRSIG {
                domain: "alias".into(),
                type_covered: QueryType::CNAME.to_num(),
                algorithm: 13,
                labels: 1,
                original_ttl: 300,
                expiration: u32::MAX,
                inception: 0,
                key_tag: 1,
                signer_name: "alias".into(),
                signature: vec![0; 64],
                ttl: 300,
            });
            resp
        })
        .await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let srtt = RwLock::new(SrttCache::new(true));
        let query = DnsPacket::query(0x7a, "alias", QueryType::RRSIG);
        let resp = resolve_recursive("alias", QueryType::RRSIG, &cache, &query, &[server], &srtt)
            .await
            .unwrap();
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
    }

    // A stray record of the query type in the alias answer must not end the
    // chase early: validation would drop it and leave the alias without its
    // target.
    #[tokio::test]
    async fn cname_chase_leaves_the_target_out_of_the_cache() {
        let _guard = lock_udp_state();
        let server = spawn_udp_dns_server(|query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            match query.questions.first().map(|q| q.name.as_str()) {
                Some("alias") => resp.answers.extend([
                    DnsRecord::CNAME {
                        domain: "alias".into(),
                        host: "target".into(),
                        ttl: 300,
                    },
                    DnsRecord::A {
                        domain: "stray".into(),
                        addr: Ipv4Addr::new(10, 6, 6, 6),
                        ttl: 300,
                    },
                ]),
                Some("target") => resp.answers.push(DnsRecord::A {
                    domain: "target".into(),
                    addr: Ipv4Addr::new(10, 0, 0, 9),
                    ttl: 300,
                }),
                _ => {}
            }
            resp
        })
        .await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let srtt = RwLock::new(SrttCache::new(true));
        let query = DnsPacket::query(0x78, "alias", QueryType::A);

        let resp = resolve_recursive("alias", QueryType::A, &cache, &query, &[server], &srtt)
            .await
            .unwrap();

        let reached = resp
            .answers
            .iter()
            .any(|r| matches!(r, DnsRecord::A { domain, .. } if domain == "target"));
        assert!(
            reached,
            "the chase must still reach the target: {:?}",
            resp.answers
        );
        assert!(
            cache
                .read()
                .unwrap()
                .lookup_for_walk("target", QueryType::A)
                .is_none(),
            "the target is only validated as part of this answer"
        );
    }

    /// The glue for `ns.zone` is no answer, not even at the end of an alias.
    #[tokio::test]
    async fn an_alias_of_a_nameserver_gets_the_address_from_its_zone() {
        let _guard = lock_udp_state();
        let own = Ipv4Addr::new(192, 0, 2, 9);
        let alias = noerror_response(vec![cname_record("alias.zone", "ns.zone", 300)]);
        let auth = mock_upstream_by_qname(vec![
            ("alias.zone", alias),
            ("ns.zone", a_record_response("ns.zone", own, 300)),
        ])
        .await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        cache_ns_set("zone", &[("ns.zone", Some(mock_ip(auth)))], &cache);
        let srtt = RwLock::new(SrttCache::new(true));
        let query = DnsPacket::query(0, "alias.zone", QueryType::A);
        let resp = resolve_recursive("alias.zone", QueryType::A, &cache, &query, &[], &srtt)
            .await
            .unwrap();
        let addrs: Vec<_> = resp
            .answers
            .iter()
            .filter_map(|r| match r {
                DnsRecord::A { addr, .. } => Some(*addr),
                _ => None,
            })
            .collect();
        assert_eq!(addrs, [own]);
    }

    #[tokio::test]
    async fn the_walk_uses_the_address_a_client_got_for_a_nameserver() {
        let _guard = lock_udp_state();
        let good = mock_ip(rcode_server(NOERROR).await);
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        cache_ns_set("zone", &[("ns.other", None)], &cache);
        let answer = a_record_response("ns.other", good, 300);
        cache
            .write()
            .unwrap()
            .insert("ns.other", QueryType::A, &answer);
        assert_eq!(
            resolve("www.zone", &cache, &[], None).await,
            (Some(NOERROR), 1)
        );
    }

    #[tokio::test]
    async fn an_alias_fails_while_the_failure_of_its_target_is_cached() {
        let _guard = lock_udp_state();
        let alias = cname_record("alias", "target", 300);
        let server = mock_upstream(noerror_response(vec![alias])).await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let failure = DnsPacket::response_from(&DnsPacket::new(), SERVFAIL);
        cache
            .write()
            .unwrap()
            .insert("target", QueryType::A, &failure);
        assert_eq!(resolve("alias", &cache, &[server], None).await, (None, 1));
    }

    #[tokio::test]
    async fn cname_chase_takes_the_authority_of_a_denied_target_only() {
        let _guard = lock_udp_state();
        let nsec = |owner: &str| DnsRecord::NSEC {
            domain: owner.into(),
            next_domain: format!("z.{owner}"),
            type_bitmap: vec![],
            ttl: 300,
        };
        let (alias_proof, denial) = (nsec("alias"), nsec("gone"));
        let (served_proof, served_denial) = (alias_proof.clone(), denial.clone());
        let server = spawn_udp_dns_server(move |query| {
            let name = query.questions.first().map_or("", |q| q.name.as_str());
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            match name {
                "nx-alias" | "ok-alias" => {
                    let target = if name == "nx-alias" { "gone" } else { "here" };
                    resp.answers
                        .push(crate::testutil::cname_record(name, target, 300));
                    resp.authorities.push(served_proof.clone());
                }
                "gone" => {
                    resp.header.rescode = ResultCode::NXDOMAIN;
                    resp.authorities.push(served_denial.clone());
                }
                _ => resp.answers.push(crate::testutil::a_record(
                    name,
                    Ipv4Addr::new(10, 0, 0, 9),
                    300,
                )),
            }
            resp
        })
        .await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let srtt = RwLock::new(SrttCache::new(true));

        for (alias, want) in [("nx-alias", denial), ("ok-alias", alias_proof)] {
            let query = DnsPacket::query(0x79, alias, QueryType::A);
            let resp = resolve_recursive(alias, QueryType::A, &cache, &query, &[server], &srtt)
                .await
                .unwrap();
            assert_eq!(resp.authorities, vec![want], "{alias}");
        }
    }

    /// #386: priming asks the roots for `.` over UDP. If those replies are
    /// discarded, three deadline misses latch every upstream query onto
    /// TCP-first for the life of the process, and UDP-only authoritatives
    /// SERVFAIL from then on.
    #[tokio::test]
    async fn priming_over_udp_leaves_the_tcp_first_latch_off() {
        let _guard = lock_udp_state();

        // A root answers NS questions with a referral: NS in the authority section.
        let root = spawn_udp_dns_server(|query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            if let Some(q) = query.questions.first().filter(|q| q.qtype == QueryType::NS) {
                resp.authorities.push(DnsRecord::NS {
                    domain: q.name.clone(),
                    host: "ns.test".into(),
                    ttl: 300,
                });
            }
            resp
        })
        .await;

        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let srtt = RwLock::new(SrttCache::new(true));
        prime_tld_cache(&cache, &[root, root, root], &["com".to_string()], &srtt).await;

        assert!(
            !UDP_DISABLED.load(Ordering::Acquire),
            "priming must not latch TCP-first"
        );
        assert_eq!(UDP_FAILURES.load(Ordering::Relaxed), 0);
        assert!(cache
            .read()
            .unwrap()
            .lookup_for_walk("com", QueryType::NS)
            .is_some());
    }

    /// TCP round-trip through mock: query → authoritative answer via forward_tcp.
    /// Uses forward_tcp directly to avoid dependence on the global UDP_DISABLED flag
    /// which is shared across concurrent tests.
    #[tokio::test]
    async fn tcp_only_iterative_resolution() {
        let server_addr = spawn_tcp_dns_server(LOOPBACK, |query| {
            let q = match query.questions.first() {
                Some(q) => q,
                None => return DnsPacket::response_from(query, ResultCode::SERVFAIL),
            };

            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.header.authoritative_answer = true;
            resp.answers.push(DnsRecord::A {
                domain: q.name.clone(),
                addr: Ipv4Addr::new(10, 0, 0, 42),
                ttl: 300,
            });
            resp
        })
        .await;

        let query = DnsPacket::query(0x1234, "hello.example.com", QueryType::A);
        let resp = crate::forward::forward_tcp(&query, server_addr, NS_QUERY_TIMEOUT)
            .await
            .expect("TCP query should work");
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(10, 0, 0, 42)),
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn tcp_fallback_handles_nxdomain() {
        let _guard = lock_udp_state();
        UDP_DISABLED.store(true, Ordering::Relaxed);
        UDP_FAILURES.store(0, Ordering::Release);

        let server_addr = spawn_tcp_dns_server(LOOPBACK, |query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NXDOMAIN);
            resp.header.authoritative_answer = true;
            resp
        })
        .await;

        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let srtt = RwLock::new(SrttCache::new(true));
        let root_hints = vec![server_addr];

        let result = resolve_iterative(
            "nonexistent.test",
            QueryType::A,
            &cache,
            &root_hints,
            &srtt,
            0,
            0,
            &AtomicUsize::new(0),
        )
        .await;

        let resp = result.expect("NXDOMAIN should still return a response");
        assert_eq!(resp.header.rescode, ResultCode::NXDOMAIN);
        assert!(resp.answers.is_empty());
    }

    #[tokio::test]
    async fn udp_auto_disable_resets() {
        let _guard = lock_udp_state();
        UDP_DISABLED.store(true, Ordering::Release);
        UDP_FAILURES.store(5, Ordering::Relaxed);

        reset_udp_state();

        assert!(!UDP_DISABLED.load(Ordering::Acquire));
        assert_eq!(UDP_FAILURES.load(Ordering::Relaxed), 0);
    }

    async fn ask(server: SocketAddr) -> crate::Result<DnsPacket> {
        let srtt = RwLock::new(SrttCache::new(true));
        send_query("a.test", QueryType::A, server, &srtt, &AtomicUsize::new(0)).await
    }

    async fn after_probe(disabled: bool, recovery_due: bool, roots: &[SocketAddr]) -> (bool, u32) {
        UDP_DISABLED.store(disabled, Ordering::Release);
        UDP_FAILURES.store(UDP_FAIL_THRESHOLD, Ordering::Release);
        UDP_REPLIED.store(true, Ordering::Release);
        probe_udp(roots, recovery_due).await;
        (
            UDP_DISABLED.load(Ordering::Acquire),
            UDP_FAILURES.load(Ordering::Acquire),
        )
    }

    #[tokio::test]
    async fn the_third_udp_failure_retries_over_tcp_without_switching() {
        let _guard = lock_udp_state();
        UDP_FAILURES.store(UDP_FAIL_THRESHOLD - 1, Ordering::Release);
        let tcp_only = spawn_tcp_dns_server(LOOPBACK, |query| {
            DnsPacket::response_from(query, ResultCode::NOERROR)
        })
        .await;

        assert!(ask(tcp_only).await.is_ok());
        assert!(!UDP_DISABLED.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn the_root_decides_whether_udp_is_blocked() {
        let _guard = lock_udp_state();
        let answering =
            spawn_udp_dns_server(|query| DnsPacket::response_from(query, ResultCode::NOERROR))
                .await;
        let silent = crate::testutil::blackhole_upstream();
        let unreachable_v6: SocketAddr = "[2001:db8::53]:53".parse().unwrap();

        assert_eq!(after_probe(false, false, &[answering]).await, (false, 0));
        assert_eq!(
            after_probe(false, false, &[unreachable_v6, answering]).await,
            (false, 0)
        );
        assert!(after_probe(false, false, &[silent]).await.0);
        assert!(after_probe(true, false, &[answering]).await.0);
        assert_eq!(after_probe(true, true, &[answering]).await, (false, 0));
    }

    #[tokio::test]
    async fn a_truncated_reply_during_the_root_check_cancels_the_switch_for_good() {
        let _guard = lock_udp_state();
        UDP_FAILURES.store(UDP_FAIL_THRESHOLD, Ordering::Release);
        let truncating = spawn_udp_dns_server(|query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.header.truncated_message = true;
            resp
        })
        .await;
        let silent_root = [crate::testutil::blackhole_upstream()];
        let [a, b, c] = [(); 3].map(|_| crate::testutil::blackhole_upstream());
        let reply_then_fail_again = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = ask(truncating).await;
            let _ = tokio::join!(ask(a), ask(b), ask(c));
            assert!(udp_failing());
        };

        tokio::join!(probe_udp(&silent_root, false), reply_then_fail_again);

        assert!(!UDP_DISABLED.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn a_dead_ipv6_nameserver_drops_below_an_unknown_one() {
        let _guard = lock_udp_state();
        let dead_v6 = match std::net::UdpSocket::bind("[::1]:0") {
            Ok(sock) => sock.local_addr().unwrap(),
            Err(e) => {
                eprintln!("skipping: IPv6 loopback not available ({e})");
                return;
            }
        };
        let unknown_v4: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let srtt = RwLock::new(SrttCache::new(true));

        let _ = send_query("a.test", QueryType::A, dead_v6, &srtt, &AtomicUsize::new(0)).await;

        let mut order = [dead_v6, unknown_v4];
        srtt.read().unwrap().sort_by_udp_rtt(&mut order);
        assert_eq!(order[0], unknown_v4);
        assert_eq!(
            UDP_FAILURES.load(Ordering::Acquire),
            0,
            "an IPv6 failure says nothing about UDP over IPv4"
        );
    }

    #[tokio::test]
    async fn only_an_ipv4_reply_clears_the_udp_failure_count() {
        let _guard = lock_udp_state();
        for (bind, want) in [("127.0.0.1:0", 0), ("[::1]:0", 2)] {
            let Ok(sock) = tokio::net::UdpSocket::bind(bind).await else {
                eprintln!("skipping: {bind} not available");
                continue;
            };
            let server = sock.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let (n, src) = sock.recv_from(&mut buf).await.unwrap();
                buf[2] |= 0x80;
                sock.send_to(&buf[..n], src).await.unwrap();
            });
            reset_udp_state();
            UDP_FAILURES.store(2, Ordering::Release);

            ask(server).await.unwrap();

            assert_eq!(UDP_FAILURES.load(Ordering::Acquire), want, "{server}");
        }
        reset_udp_state();
    }

    const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    #[tokio::test]
    async fn an_ipv6_nameserver_silent_over_udp_is_asked_over_tcp() {
        let _guard = lock_udp_state();
        let Ok(silent_udp) = std::net::UdpSocket::bind("[::1]:0") else {
            eprintln!("skipping: IPv6 loopback not available");
            return;
        };
        let tcp_only = silent_udp.local_addr().unwrap();
        spawn_tcp_dns_server(tcp_only, |q| DnsPacket::response_from(q, NXDOMAIN)).await;
        let closed = std::net::UdpSocket::bind("[::1]:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));

        for (server, want) in [
            (tcp_only, (Some(NXDOMAIN), 2)),
            (closed, (None, 1)),
            (blackhole_upstream(), (None, 2)),
        ] {
            reset_udp_state();
            assert_eq!(resolve("host", &cache, &[server], None).await, want);
        }
    }

    /// Test forward_tcp directly — verifies the length-prefixed wire format.
    #[tokio::test]
    async fn forward_tcp_wire_format() {
        let server_addr = spawn_tcp_dns_server(LOOPBACK, |query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.header.authoritative_answer = true;
            if let Some(q) = query.questions.first() {
                resp.answers.push(DnsRecord::A {
                    domain: q.name.clone(),
                    addr: Ipv4Addr::new(1, 2, 3, 4),
                    ttl: 60,
                });
            }
            resp
        })
        .await;

        let query = DnsPacket::query(0xBEEF, "test.com", QueryType::A);

        let resp = crate::forward::forward_tcp(&query, server_addr, Duration::from_secs(2))
            .await
            .expect("forward_tcp should succeed");

        assert_eq!(resp.header.id, 0xBEEF);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert!(!resp.answers.is_empty());
    }

    /// Strict server: reads with a single read() call, rejecting split writes.
    /// Simulates Microsoft Azure DNS behavior that caused the early-eof bug.
    #[tokio::test]
    async fn forward_tcp_single_segment_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();

            // Single read — if length prefix arrives separately, this gets
            // only 2 bytes and the parse fails (simulating the Microsoft bug).
            let mut buf = vec![0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                .await
                .unwrap();

            assert!(
                n >= 2 + 12, // length prefix + DNS header minimum
                "got only {} bytes in first read — split write bug",
                n
            );

            let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            assert_eq!(msg_len, n - 2, "length prefix doesn't match payload");

            // Parse and respond
            let mut pkt_buf = BytePacketBuffer::from_bytes(&buf[2..n]);
            let query = DnsPacket::from_buffer(&mut pkt_buf).unwrap();

            let mut resp = DnsPacket::response_from(&query, ResultCode::NOERROR);
            resp.answers.push(DnsRecord::A {
                domain: query.questions[0].name.clone(),
                addr: Ipv4Addr::new(5, 6, 7, 8),
                ttl: 60,
            });

            let mut resp_buf = BytePacketBuffer::new();
            resp.write(&mut resp_buf).unwrap();
            let resp_bytes = resp_buf.filled();

            let mut out = Vec::with_capacity(2 + resp_bytes.len());
            out.extend_from_slice(&(resp_bytes.len() as u16).to_be_bytes());
            out.extend_from_slice(resp_bytes);
            tokio::io::AsyncWriteExt::write_all(&mut stream, &out)
                .await
                .unwrap();
        });

        let query = DnsPacket::query(0xCAFE, "strict.test", QueryType::A);

        let resp = crate::forward::forward_tcp(&query, addr, Duration::from_secs(2))
            .await
            .expect("forward_tcp must send length+message in single segment");

        assert_eq!(resp.header.id, 0xCAFE);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(5, 6, 7, 8)),
            other => panic!("expected A, got {:?}", other),
        }
    }
}
