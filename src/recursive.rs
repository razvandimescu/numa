use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

use log::{debug, info};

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
const TCP_TIMEOUT: Duration = Duration::from_millis(400);
const UDP_FAIL_THRESHOLD: u8 = 3;

static UDP_FAILURES: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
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
        DnsRecord::A { addr, .. } => dns_addr(*addr),
        DnsRecord::AAAA { addr, .. } => dns_addr(*addr),
        _ => return None,
    };
    (!is_bogon(addr.ip())).then_some(addr)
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

pub fn reset_udp_state() {
    UDP_DISABLED.store(false, Ordering::Release);
    UDP_FAILURES.store(0, Ordering::Release);
}

/// Probe whether UDP works again. Called periodically from the network watch loop.
pub async fn probe_udp(root_hints: &[SocketAddr]) {
    if !UDP_DISABLED.load(Ordering::Acquire) {
        return;
    }
    let hint = match root_hints.first() {
        Some(h) => *h,
        None => return,
    };
    let mut probe = DnsPacket::query(crate::packet::random_id(), ".", QueryType::NS);
    probe.header.recursion_desired = false;
    if forward_udp(&probe, hint, Duration::from_millis(1500))
        .await
        .is_ok()
    {
        info!("UDP probe succeeded — re-enabling UDP");
        reset_udp_state();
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
            .insert(".", QueryType::DNSKEY, &root_dnskey);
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

        let ns_names = extract_ns_names(&response);
        if ns_names.is_empty() {
            continue;
        }

        {
            let mut cache_w = cache.write().unwrap();
            cache_w.insert(tld, QueryType::NS, &response);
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
                    .insert(tld, QueryType::DNSKEY, &dnskey_resp);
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

        if let Some(cached) = cache.read().unwrap().lookup(qname, qtype) {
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
        .await?;
        if is_cacheable(&response) {
            cache.write().unwrap().insert(qname, qtype, &response);
        }
        Ok(response)
    })
}

/// An empty NOERROR counts only with an SOA: that is an authoritative NODATA,
/// which must replace a record that has since been removed.
pub(crate) fn is_cacheable(response: &DnsPacket) -> bool {
    !response.answers.is_empty()
        || response.header.rescode == ResultCode::NXDOMAIN
        || response
            .authorities
            .iter()
            .any(|r| matches!(r, DnsRecord::SOA { .. }))
}

/// RFC 1034 §5.3.3: drop a server that fails the query and ask the next one.
fn is_server_failure(rcode: ResultCode) -> bool {
    matches!(
        rcode,
        ResultCode::SERVFAIL | ResultCode::NOTIMP | ResultCode::REFUSED
    )
}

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
    let (mut current_zone, mut ns_addrs, mut unresolved) =
        find_closest_ns(qname, qtype, cache, root_hints);
    srtt.read().unwrap().sort_by_udp_rtt(&mut ns_addrs);
    let mut ns_idx = 0;

    for _ in 0..MAX_REFERRAL_DEPTH {
        if ns_idx >= ns_addrs.len() {
            unresolved.retain(|ns| !zone_in_bailiwick(ns, &current_zone));
            unresolved.truncate(MAX_NS_FETCH);
            let next = resolve_next_glueless_ns(
                &mut unresolved,
                cache,
                root_hints,
                srtt,
                referral_depth + 1,
                cname_depth,
                budget,
            )
            .await;
            if next.is_empty() {
                return Err("no nameserver available".into());
            }
            ns_addrs.extend(next);
        }

        let (q_name, q_type) = minimize_query(qname, qtype, &current_zone);

        debug!(
            "recursive: querying {} (+ hedge) for {:?} {} (zone: {}, depth {})",
            ns_addrs[ns_idx], q_type, q_name, current_zone, referral_depth
        );

        let response =
            match send_query_hedged(q_name, q_type, &ns_addrs[ns_idx..], srtt, budget).await {
                Ok(r) => r,
                Err(e) => {
                    debug!("recursive: NS query failed: {}", e);
                    let remaining = ns_addrs.len().saturating_sub(ns_idx);
                    ns_idx += remaining.min(2);
                    continue;
                }
            };

        // The zone we queried, captured before a referral moves current_zone
        // to the child: glue/DS trust is judged against the server's zone,
        // not the child's, so root-supplied gTLD glue stays valid.
        let server_zone = current_zone.clone();

        if (q_type != qtype || !q_name.eq_ignore_ascii_case(qname))
            && (!response.authorities.is_empty() || !response.answers.is_empty())
        {
            match referral_zone(&response) {
                Some(zone) if !zone_in_bailiwick(&zone, &current_zone) => {
                    debug!(
                        "recursive: rejecting out-of-bailiwick referral to {} from zone {}",
                        zone, current_zone
                    );
                    ns_idx += 1;
                    continue;
                }
                Some(zone) => {
                    current_zone = zone;
                    let mut cache_w = cache.write().unwrap();
                    cache_ns_delegation(&mut cache_w, &current_zone, &response);
                    drop(cache_w);
                }
                None => {}
            }
            let mut all_ns = extract_ns_from_records(&response.answers);
            if all_ns.is_empty() {
                all_ns = extract_ns_names(&response);
            }
            let (mut new_addrs, new_unresolved) =
                resolve_ns_addrs_from_glue(&response, &all_ns, &server_zone, cache);
            if !new_addrs.is_empty() {
                srtt.read().unwrap().sort_by_udp_rtt(&mut new_addrs);
                ns_addrs = new_addrs;
                unresolved = new_unresolved;
                ns_idx = 0;
                continue;
            }
            ns_idx += 1;
            continue;
        }

        if !response.answers.is_empty() {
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

        if response.header.rescode == ResultCode::NXDOMAIN {
            return Ok(response);
        }

        if let Some(zone) = referral_zone(&response) {
            if !zone_in_bailiwick(&zone, &current_zone) {
                debug!(
                    "recursive: rejecting out-of-bailiwick referral to {} from zone {}",
                    zone, current_zone
                );
                ns_idx += 1;
                continue;
            }
            current_zone = zone;
        }
        let ns_names = extract_ns_names(&response);
        if ns_names.is_empty() {
            return Ok(response);
        }

        {
            let mut cache_w = cache.write().unwrap();
            cache_ns_delegation(&mut cache_w, &current_zone, &response);
            cache_ds_from_authority(&mut cache_w, &response, &server_zone);
        }
        (ns_addrs, unresolved) =
            resolve_ns_addrs_from_glue(&response, &ns_names, &server_zone, cache);
        srtt.read().unwrap().sort_by_udp_rtt(&mut ns_addrs);
        ns_idx = 0;
    }

    Err(format!("recursive resolution exhausted for {}", qname).into())
}

async fn resolve_next_glueless_ns(
    unresolved: &mut VecDeque<String>,
    cache: &RwLock<DnsCache>,
    root_hints: &[SocketAddr],
    srtt: &RwLock<SrttCache>,
    referral_depth: u8,
    cname_depth: u8,
    budget: &AtomicUsize,
) -> Vec<SocketAddr> {
    while budget.load(Ordering::Relaxed) < MAX_TOTAL_QUERIES {
        let Some(ns_name) = unresolved.pop_front() else {
            break;
        };
        debug!("recursive: resolving glue-less NS {}", ns_name);
        for qt in [QueryType::A, QueryType::AAAA] {
            if let Ok(ns_resp) = resolve_iterative(
                &ns_name,
                qt,
                cache,
                root_hints,
                srtt,
                referral_depth,
                cname_depth,
                budget,
            )
            .await
            {
                let mut addrs: Vec<_> = ns_resp.answers.iter().filter_map(record_to_addr).collect();
                if !addrs.is_empty() {
                    srtt.read().unwrap().sort_by_udp_rtt(&mut addrs);
                    return addrs;
                }
            }
        }
    }
    Vec::new()
}

/// Find the closest cached NS zone and its resolved addresses.
/// Returns (zone_name, ns_addresses, ns_names_without_a_cached_address).
/// Falls back to (".", root_hints, none).
fn find_closest_ns(
    qname: &str,
    qtype: QueryType,
    cache: &RwLock<DnsCache>,
    root_hints: &[SocketAddr],
) -> (String, Vec<SocketAddr>, VecDeque<String>) {
    let guard = cache.read().unwrap();

    // A DS RRset lives on the parent side of the zone cut (RFC 4035 §3.1.4.1);
    // the child's own servers answer NODATA, so start the search above qname.
    let mut zones = enclosing_names(qname);
    if qtype == QueryType::DS {
        zones.pop();
    }
    for zone in zones.into_iter().rev() {
        if let Some(cached) = guard.lookup(zone, QueryType::NS) {
            let mut addrs = Vec::new();
            let mut unresolved = VecDeque::new();
            let ns_records = if cached
                .answers
                .iter()
                .any(|r| matches!(r, DnsRecord::NS { .. }))
            {
                &cached.answers
            } else {
                &cached.authorities
            };
            for ns_rec in ns_records {
                if let DnsRecord::NS { host, .. } = ns_rec {
                    let found = addrs.len();
                    for qt in [QueryType::A, QueryType::AAAA] {
                        if let Some(resp) = guard.lookup(host, qt) {
                            addrs.extend(resp.answers.iter().filter_map(record_to_addr));
                        }
                    }
                    if addrs.len() == found {
                        unresolved.push_back(host.clone());
                    }
                }
            }
            if !addrs.is_empty() {
                debug!("recursive: starting from cached NS for zone '{}'", zone);
                return (zone.to_string(), addrs, unresolved);
            }
        }
    }

    drop(guard);
    debug!(
        "recursive: starting from root hints ({} servers)",
        root_hints.len()
    );
    (".".to_string(), root_hints.to_vec(), VecDeque::new())
}

/// Extract NS hostnames from any record section (answers or authorities).
fn extract_ns_from_records(records: &[DnsRecord]) -> Vec<String> {
    records
        .iter()
        .filter_map(|r| match r {
            DnsRecord::NS { host, .. } => Some(host.clone()),
            _ => None,
        })
        .collect()
}

/// Addresses for each NS name from trusted glue, else from the cache and the
/// names that have neither.
fn resolve_ns_addrs_from_glue(
    response: &DnsPacket,
    ns_names: &[String],
    server_zone: &str,
    cache: &RwLock<DnsCache>,
) -> (Vec<SocketAddr>, VecDeque<String>) {
    // RFC 1034/1035 bailiwick: drop glue whose owner is outside the sending
    // server's zone (and never cache it); those names fall through to the
    // caller's glue-less re-resolution, which fetches their real address.
    let trusted: Vec<String> = ns_names
        .iter()
        .filter(|n| zone_in_bailiwick(n, server_zone))
        .cloned()
        .collect();
    {
        let mut cache_w = cache.write().unwrap();
        cache_glue(&mut cache_w, response, &trusted);
    }
    let mut addrs = Vec::new();
    let mut unresolved = VecDeque::new();
    for ns_name in ns_names {
        let mut found = if trusted.contains(ns_name) {
            glue_addrs_for(response, ns_name)
        } else {
            Vec::new()
        };
        if found.is_empty() {
            found = addrs_from_cache(cache, ns_name);
        }
        if found.is_empty() {
            unresolved.push_back(ns_name.clone());
        }
        addrs.extend(found);
    }
    (addrs, unresolved)
}

fn referral_zone(response: &DnsPacket) -> Option<String> {
    response.authorities.iter().find_map(|r| match r {
        DnsRecord::NS { domain, .. } => Some(domain.clone()),
        _ => None,
    })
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

fn addrs_from_cache(cache: &RwLock<DnsCache>, name: &str) -> Vec<SocketAddr> {
    let guard = cache.read().unwrap();
    let mut addrs = Vec::new();
    for qt in [QueryType::A, QueryType::AAAA] {
        if let Some(pkt) = guard.lookup(name, qt) {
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
/// `resolve_ns_addrs_from_glue`). Prime is exempt: it sources glue from root.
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
            cache.insert(ns_name, QueryType::A, &pkt);
        }
        if let Some(pkt) = aaaa_pkt {
            cache.insert(ns_name, QueryType::AAAA, &pkt);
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
            cache.insert(domain, QueryType::DS, pkt);
        }
    }
}

/// Cache NS delegation records from a referral response so that
/// `find_closest_ns` can skip re-querying TLD servers on subsequent lookups.
fn cache_ns_delegation(cache: &mut DnsCache, zone: &str, response: &DnsPacket) {
    let ns_records: Vec<_> = response
        .authorities
        .iter()
        .filter(|r| matches!(r, DnsRecord::NS { .. }))
        .cloned()
        .collect();
    if ns_records.is_empty() {
        return;
    }
    let mut pkt = make_glue_packet();
    pkt.answers = ns_records;
    cache.insert(zone, QueryType::NS, &pkt);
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
) -> crate::Result<DnsPacket> {
    match crate::forward::forward_tcp(query, dial_addr(server), TCP_TIMEOUT).await {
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

/// Smart NS query: fire to two servers simultaneously when SRTT is unknown
/// (cold queries), or to the best server with SRTT-based hedge when known.
async fn send_query_hedged(
    qname: &str,
    qtype: QueryType,
    servers: &[SocketAddr],
    srtt: &RwLock<SrttCache>,
    budget: &AtomicUsize,
) -> crate::Result<DnsPacket> {
    if servers.is_empty() {
        return Err("no nameserver available".into());
    }
    if servers.len() == 1 {
        return send_query(qname, qtype, servers[0], srtt, budget).await;
    }

    let primary = servers[0];
    let secondary = servers[1];
    let primary_known = srtt
        .read()
        .unwrap()
        .is_known(primary.ip(), UpstreamTransport::Udp);

    if !primary_known {
        // Cold: fire both simultaneously, first response wins
        debug!(
            "recursive: parallel query to {} and {} for {:?} {}",
            primary, secondary, qtype, qname
        );
        let fut_a = send_query(qname, qtype, primary, srtt, budget);
        let fut_b = send_query(qname, qtype, secondary, srtt, budget);
        tokio::pin!(fut_a);
        tokio::pin!(fut_b);

        // First Ok wins. If one errors, wait for the other.
        let mut a_done = false;
        let mut b_done = false;
        let mut a_err: Option<crate::Error> = None;
        let mut b_err: Option<crate::Error> = None;

        loop {
            tokio::select! {
                r = &mut fut_a, if !a_done => {
                    match r {
                        Ok(resp) => return Ok(resp),
                        Err(e) => { a_done = true; a_err = Some(e); }
                    }
                }
                r = &mut fut_b, if !b_done => {
                    match r {
                        Ok(resp) => return Ok(resp),
                        Err(e) => { b_done = true; b_err = Some(e); }
                    }
                }
            }
            match (a_err.take(), b_err.take()) {
                (Some(e), Some(_)) => return Err(e),
                (a, b) => {
                    a_err = a;
                    b_err = b;
                }
            }
        }
    } else {
        // Warm: send to best, hedge after SRTT × 3 if slow
        let hedge_ms = srtt
            .read()
            .unwrap()
            .get(primary.ip(), UpstreamTransport::Udp)
            * 3;
        let hedge_delay = Duration::from_millis(hedge_ms.max(50));

        let fut_a = send_query(qname, qtype, primary, srtt, budget);
        tokio::pin!(fut_a);
        let delay = tokio::time::sleep(hedge_delay);
        tokio::pin!(delay);

        tokio::select! {
            r = &mut fut_a => {
                return match r {
                    Ok(resp) => Ok(resp),
                    Err(_) => send_query(qname, qtype, secondary, srtt, budget).await,
                };
            }
            _ = &mut delay => {}
        }

        debug!(
            "recursive: hedging {} -> {} after {}ms for {:?} {}",
            primary, secondary, hedge_ms, qtype, qname
        );
        let fut_b = send_query(qname, qtype, secondary, srtt, budget);
        tokio::pin!(fut_b);

        // First Ok wins; if one errors, wait for the other.
        let mut a_err: Option<crate::Error> = None;
        let mut b_err: Option<crate::Error> = None;
        loop {
            tokio::select! {
                r = &mut fut_a, if a_err.is_none() => {
                    match r {
                        Ok(resp) => return Ok(resp),
                        Err(e) => {
                            if b_err.is_some() { return Err(e); }
                            a_err = Some(e);
                        }
                    }
                }
                r = &mut fut_b, if b_err.is_none() => {
                    match r {
                        Ok(resp) => return Ok(resp),
                        Err(e) => {
                            if let Some(ae) = a_err.take() { return Err(ae); }
                            b_err = Some(e);
                        }
                    }
                }
            }
        }
    }
}

/// Every nameserver reply comes through here. Its AD bit vouches for nothing:
/// only our own validation sets AD.
async fn send_query(
    qname: &str,
    qtype: QueryType,
    server: SocketAddr,
    srtt: &RwLock<SrttCache>,
    budget: &AtomicUsize,
) -> crate::Result<DnsPacket> {
    let mut resp = query_server(qname, qtype, server, srtt, budget).await?;
    if is_server_failure(resp.header.rescode) {
        return Err(format!("{:?} from {}", resp.header.rescode, server).into());
    }
    resp.header.authed_data = false;
    Ok(resp)
}

async fn query_server(
    qname: &str,
    qtype: QueryType,
    server: SocketAddr,
    srtt: &RwLock<SrttCache>,
    budget: &AtomicUsize,
) -> crate::Result<DnsPacket> {
    charge_query(budget)?;
    let mut query = DnsPacket::query(crate::packet::random_id(), qname, qtype);
    query.header.recursion_desired = false;
    query.edns = Some(crate::packet::EdnsOpt {
        do_bit: true,
        ..Default::default()
    });

    let start = Instant::now();

    // IPv6 forced to TCP — our UDP socket is bound to 0.0.0.0
    if server.is_ipv6() {
        return tcp_with_srtt(&query, server, srtt, start).await;
    }

    // UDP detected as blocked — go TCP-first
    if UDP_DISABLED.load(Ordering::Acquire) {
        return tcp_with_srtt(&query, server, srtt, start).await;
    }

    match forward_udp(&query, dial_addr(server), NS_QUERY_TIMEOUT).await {
        Ok(resp) if resp.header.truncated_message => {
            debug!("send_query: truncated from {}, retrying TCP", server);
            charge_query(budget)?;
            tcp_with_srtt(&query, server, srtt, start).await
        }
        Ok(resp) => {
            UDP_FAILURES.store(0, Ordering::Release);
            srtt.write().unwrap().record_rtt(
                server.ip(),
                UpstreamTransport::Udp,
                start.elapsed().as_millis() as u64,
            );
            Ok(resp)
        }
        Err(e) => {
            let fails = UDP_FAILURES.fetch_add(1, Ordering::AcqRel) + 1;
            if fails >= UDP_FAIL_THRESHOLD && !UDP_DISABLED.load(Ordering::Acquire) {
                UDP_DISABLED.store(true, Ordering::Release);
                info!(
                    "send_query: {} consecutive UDP failures — switching to TCP-first",
                    fails
                );
                // Now that UDP is disabled, retry this query via TCP
                charge_query(budget)?;
                return tcp_with_srtt(&query, server, srtt, start).await;
            }
            // UDP works in general (priming succeeded) but this server timed out.
            // Don't waste another 400ms on TCP — the server is unreachable.
            srtt.write()
                .unwrap()
                .record_failure(server.ip(), UpstreamTransport::Udp);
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

fn extract_ns_names(response: &DnsPacket) -> Vec<String> {
    response
        .authorities
        .iter()
        .filter_map(|r| match r {
            DnsRecord::NS { host, .. } => Some(host.clone()),
            _ => None,
        })
        .collect()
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
pub(crate) static UDP_STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
static MOCK_ROUTES: std::sync::Mutex<std::collections::BTreeMap<SocketAddr, SocketAddr>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn dial_addr(server: SocketAddr) -> SocketAddr {
    #[cfg(test)]
    if let Some(&local) = MOCK_ROUTES.lock().unwrap().get(&server) {
        return local;
    }
    server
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
        let names = extract_ns_names(&pkt);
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
    }

    #[test]
    fn bogon_filter_accepts_public_addrs() {
        for ip in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"] {
            assert!(!is_bogon(ip.parse().unwrap()), "{ip} should be routable");
        }
    }

    #[test]
    fn glue_bogon_dropped_from_addrs() {
        let mut pkt = DnsPacket::new();
        pkt.resources.push(DnsRecord::A {
            domain: "ns1.attacker.com".into(),
            addr: Ipv4Addr::new(127, 0, 0, 1),
            ttl: 3600,
        });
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
        let _guard = UDP_STATE_LOCK.lock().unwrap();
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

        let (addrs, _) = resolve_ns_addrs_from_glue(
            &resp,
            &["www.google.com".to_string()],
            "attacker.com",
            &cache,
        );
        assert!(addrs.is_empty(), "out-of-bailiwick glue must not be used");
        assert!(
            cache
                .read()
                .unwrap()
                .lookup("www.google.com", QueryType::A)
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

        let (addrs, _) =
            resolve_ns_addrs_from_glue(&resp, &["ns1.example.com".to_string()], "com", &cache);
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
                .lookup("google.com", QueryType::DS)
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
                .lookup("example.com", QueryType::DS)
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

        let (addrs, _) =
            resolve_ns_addrs_from_glue(&resp, &["a.gtld-servers.net".to_string()], ".", &cache);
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
            addr: Ipv4Addr::new(192, 5, 6, 30),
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Spawn a TCP-only DNS server on localhost. Returns the address.
    /// The handler receives each query and returns a response packet.
    async fn spawn_tcp_dns_server(
        handler: impl Fn(&DnsPacket) -> DnsPacket + Send + Sync + 'static,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        UDP_DISABLED.store(true, Ordering::Relaxed);
        UDP_FAILURES.store(0, Ordering::Release);

        let server_addr = spawn_tcp_dns_server(|query| {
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
    /// rbldnsd. The handler receives each query and returns a response packet.
    async fn spawn_udp_dns_server(
        handler: impl Fn(&DnsPacket) -> DnsPacket + Send + Sync + 'static,
    ) -> SocketAddr {
        spawn_udp_dns_server_after(Duration::ZERO, handler).await
    }

    async fn spawn_udp_dns_server_after(
        delay: Duration,
        handler: impl Fn(&DnsPacket) -> DnsPacket + Send + Sync + 'static,
    ) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1232];
            loop {
                let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(query) =
                    DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(&buf[..n]))
                else {
                    continue;
                };
                let mut out = BytePacketBuffer::new();
                if handler(&query).write(&mut out).is_ok() {
                    tokio::time::sleep(delay).await;
                    let _ = sock.send_to(out.filled(), src).await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn send_query_drops_the_servers_ad_bit() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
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

    #[tokio::test]
    async fn a_failing_nameserver_hands_the_query_to_the_next_one() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
        let good = spawn_udp_dns_server(|query| {
            let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
            resp.answers.push(DnsRecord::A {
                domain: "host".into(),
                addr: Ipv4Addr::new(10, 0, 0, 7),
                ttl: 300,
            });
            resp
        })
        .await;
        for rcode in [
            ResultCode::REFUSED,
            ResultCode::SERVFAIL,
            ResultCode::NOTIMP,
        ] {
            let lame =
                spawn_udp_dns_server(move |query| DnsPacket::response_from(query, rcode)).await;
            let srtt = RwLock::new(SrttCache::new(true));
            srtt.write()
                .unwrap()
                .record_rtt(lame.ip(), UpstreamTransport::Udp, 1);
            let cache = RwLock::new(DnsCache::new(100, 60, 86400));
            let query = DnsPacket::query(0x79, "host", QueryType::A);

            let resp =
                resolve_recursive("host", QueryType::A, &cache, &query, &[lame, good], &srtt)
                    .await
                    .unwrap();
            assert!(
                !resp.answers.is_empty(),
                "{rcode:?} from one nameserver must not end the walk"
            );

            let alone =
                resolve_recursive("host", QueryType::A, &cache, &query, &[lame], &srtt).await;
            assert!(
                alone.is_err(),
                "{rcode:?} from every nameserver is a resolution failure, got {alone:?}"
            );
        }
    }

    fn mock_ip(last_octet: u8) -> Ipv4Addr {
        Ipv4Addr::new(198, 51, 100, last_octet)
    }

    /// A mock nameserver the walk reaches at `198.51.100.<last_octet>:53`,
    /// the way it reaches a real one from a referral or a cached NS address.
    async fn spawn_mock_ns(
        last_octet: u8,
        handler: impl Fn(&DnsPacket) -> DnsPacket + Send + Sync + 'static,
    ) -> SocketAddr {
        let public = dns_addr(mock_ip(last_octet));
        let local = spawn_udp_dns_server(handler).await;
        MOCK_ROUTES.lock().unwrap().insert(public, local);
        public
    }

    fn referral(query: &DnsPacket, zone: &str, ns: &[(&str, Option<Ipv4Addr>)]) -> DnsPacket {
        let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
        for &(host, glue) in ns {
            resp.authorities.push(DnsRecord::NS {
                domain: zone.into(),
                host: host.into(),
                ttl: 300,
            });
            if let Some(addr) = glue {
                resp.resources
                    .push(crate::testutil::a_record(host, addr, 300));
            }
        }
        resp
    }

    /// `zone.test` is delegated without glue to `ns.lame.example`, which
    /// refuses and then to `ns.good.example`. Returns the root's address.
    async fn lame_first_glueless_delegation() -> SocketAddr {
        spawn_mock_ns(10, |q| DnsPacket::response_from(q, ResultCode::REFUSED)).await;
        spawn_mock_ns(11, |q| {
            let mut resp = DnsPacket::response_from(q, ResultCode::NOERROR);
            resp.answers.push(crate::testutil::a_record(
                "www.zone.test",
                Ipv4Addr::new(10, 0, 0, 7),
                300,
            ));
            resp
        })
        .await;
        spawn_mock_ns(2, |q| {
            let mut resp = DnsPacket::response_from(q, ResultCode::NOERROR);
            let question = &q.questions[0];
            let last_octet = match question.name.as_str() {
                "ns.lame.example" => 10,
                "ns.good.example" => 11,
                _ => return resp,
            };
            if question.qtype == QueryType::A {
                resp.answers.push(crate::testutil::a_record(
                    &question.name,
                    mock_ip(last_octet),
                    300,
                ));
            }
            resp
        })
        .await;
        spawn_mock_ns(3, |q| {
            referral(
                q,
                "zone.test",
                &[("ns.lame.example", None), ("ns.good.example", None)],
            )
        })
        .await;
        spawn_mock_ns(1, |q| match q.questions[0].name.ends_with("example") {
            true => referral(q, "example", &[("ns.example", Some(mock_ip(2)))]),
            false => referral(q, "test", &[("ns.test", Some(mock_ip(3)))]),
        })
        .await
    }

    async fn assert_resolves_www_zone_test(cache: &RwLock<DnsCache>, root: SocketAddr) {
        let srtt = RwLock::new(SrttCache::new(true));
        let query = DnsPacket::query(0x7b, "www.zone.test", QueryType::A);
        let resp =
            resolve_recursive("www.zone.test", QueryType::A, cache, &query, &[root], &srtt).await;
        assert!(
            matches!(&resp, Ok(r) if !r.answers.is_empty()),
            "the walk must reach ns.good.example, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn a_lame_glueless_nameserver_from_a_referral_hands_over_to_the_next_ns_name() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
        let root = lame_first_glueless_delegation().await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));

        assert_resolves_www_zone_test(&cache, root).await;
    }

    #[tokio::test]
    async fn a_lame_glueless_nameserver_from_the_cache_hands_over_to_the_next_ns_name() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
        let root = lame_first_glueless_delegation().await;
        let cache = cache_with_the_lame_address();
        let ns = |host: &str| DnsRecord::NS {
            domain: "zone.test".into(),
            host: host.into(),
            ttl: 300,
        };
        cache.write().unwrap().insert(
            "zone.test",
            QueryType::NS,
            &crate::testutil::noerror_response(vec![ns("ns.lame.example"), ns("ns.good.example")]),
        );

        assert_resolves_www_zone_test(&cache, root).await;
    }

    fn cache_with_the_lame_address() -> RwLock<DnsCache> {
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        cache.write().unwrap().insert(
            "ns.lame.example",
            QueryType::A,
            &crate::testutil::a_record_response("ns.lame.example", mock_ip(10), 300),
        );
        cache
    }

    #[tokio::test]
    async fn a_cached_address_for_one_glueless_ns_name_leaves_the_others_to_try() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
        let root = lame_first_glueless_delegation().await;

        assert_resolves_www_zone_test(&cache_with_the_lame_address(), root).await;
    }

    #[tokio::test]
    async fn a_refusal_that_wins_the_hedge_race_waits_for_the_other_server() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
        let slow_good = spawn_udp_dns_server_after(Duration::from_millis(100), |q| {
            let mut resp = DnsPacket::response_from(q, ResultCode::NOERROR);
            resp.answers.push(crate::testutil::a_record(
                "host",
                Ipv4Addr::new(10, 0, 0, 7),
                300,
            ));
            resp
        })
        .await;
        let fast_lame =
            spawn_udp_dns_server(|q| DnsPacket::response_from(q, ResultCode::REFUSED)).await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        let srtt = RwLock::new(SrttCache::new(true));
        let query = DnsPacket::query(0x7c, "host", QueryType::A);

        let resp = resolve_recursive(
            "host",
            QueryType::A,
            &cache,
            &query,
            &[slow_good, fast_lame],
            &srtt,
        )
        .await;

        assert!(
            matches!(&resp, Ok(r) if !r.answers.is_empty()),
            "the slower healthy server must still answer, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn a_glueless_ns_name_inside_its_own_zone_is_not_chased() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
        let lame_queries = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = lame_queries.clone();
        spawn_mock_ns(10, move |q| {
            counter.fetch_add(1, Ordering::Relaxed);
            DnsPacket::response_from(q, ResultCode::REFUSED)
        })
        .await;
        let cache = RwLock::new(DnsCache::new(100, 60, 86400));
        {
            let mut c = cache.write().unwrap();
            let delegation = referral(
                &DnsPacket::query(0, "zone.test", QueryType::NS),
                "zone.test",
                &[("ns1.zone.test", None), ("ns2.zone.test", None)],
            );
            c.insert("zone.test", QueryType::NS, &delegation);
            c.insert(
                "ns1.zone.test",
                QueryType::A,
                &crate::testutil::a_record_response("ns1.zone.test", mock_ip(10), 300),
            );
        }
        let srtt = RwLock::new(SrttCache::new(true));
        let query = DnsPacket::query(0x7d, "www.zone.test", QueryType::A);

        let resp =
            resolve_recursive("www.zone.test", QueryType::A, &cache, &query, &[], &srtt).await;

        assert!(resp.is_err(), "got {resp:?}");
        assert_eq!(
            lame_queries.load(Ordering::Relaxed),
            1,
            "ns2.zone.test resolves only through the zone's own refusing server"
        );
    }

    /// `a.test` and `b.test` each list a refusing server plus ten glue-less
    /// names in the other zone. Chasing them needs no packet once the budget
    /// is spent, so only the budget check keeps the walk from branching 20
    /// ways per level for ten levels without ever yielding.
    #[test]
    fn chasing_glueless_names_stops_once_the_budget_is_spent() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                reset_udp_state();
                spawn_mock_ns(10, |q| DnsPacket::response_from(q, ResultCode::REFUSED)).await;
                let cache = RwLock::new(DnsCache::new(1000, 60, 86400));
                for (zone, other) in [("a.test", "b.test"), ("b.test", "a.test")] {
                    let lame = format!("lame.{other}");
                    let names: Vec<String> = std::iter::once(lame.clone())
                        .chain((0..10).map(|i| format!("n{i}.{other}")))
                        .collect();
                    let hosts: Vec<(&str, Option<Ipv4Addr>)> =
                        names.iter().map(|n| (n.as_str(), None)).collect();
                    let delegation =
                        referral(&DnsPacket::query(0, zone, QueryType::NS), zone, &hosts);
                    let mut c = cache.write().unwrap();
                    c.insert(zone, QueryType::NS, &delegation);
                    c.insert(
                        &lame,
                        QueryType::A,
                        &crate::testutil::a_record_response(&lame, mock_ip(10), 300),
                    );
                }
                let srtt = RwLock::new(SrttCache::new(true));
                let query = DnsPacket::query(0x7e, "www.a.test", QueryType::A);
                let _ =
                    resolve_recursive("www.a.test", QueryType::A, &cache, &query, &[], &srtt).await;
            });
            let _ = done.send(());
        });

        assert!(
            finished.recv_timeout(Duration::from_secs(5)).is_ok(),
            "the chase must stop once the query budget is spent"
        );
    }

    #[tokio::test]
    async fn resolve_recursive_walks_past_the_cache_and_leaves_it_alone() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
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

        let cached = cache.read().unwrap().lookup("fresh", QueryType::A).unwrap();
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
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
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
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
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
                .lookup("target", QueryType::A)
                .is_none(),
            "the target is only validated as part of this answer"
        );
    }

    #[tokio::test]
    async fn cname_chase_takes_the_authority_of_a_denied_target_only() {
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();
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
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        reset_udp_state();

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
        assert!(cache.read().unwrap().lookup("com", QueryType::NS).is_some());
    }

    /// TCP round-trip through mock: query → authoritative answer via forward_tcp.
    /// Uses forward_tcp directly to avoid dependence on the global UDP_DISABLED flag
    /// which is shared across concurrent tests.
    #[tokio::test]
    async fn tcp_only_iterative_resolution() {
        let server_addr = spawn_tcp_dns_server(|query| {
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
        let resp = crate::forward::forward_tcp(&query, server_addr, TCP_TIMEOUT)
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
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        UDP_DISABLED.store(true, Ordering::Relaxed);
        UDP_FAILURES.store(0, Ordering::Release);

        let server_addr = spawn_tcp_dns_server(|query| {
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
        let _guard = UDP_STATE_LOCK.lock().unwrap();
        UDP_DISABLED.store(true, Ordering::Release);
        UDP_FAILURES.store(5, Ordering::Relaxed);

        reset_udp_state();

        assert!(!UDP_DISABLED.load(Ordering::Acquire));
        assert_eq!(UDP_FAILURES.load(Ordering::Relaxed), 0);
    }

    /// Test forward_tcp directly — verifies the length-prefixed wire format.
    #[tokio::test]
    async fn forward_tcp_wire_format() {
        let server_addr = spawn_tcp_dns_server(|query| {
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
