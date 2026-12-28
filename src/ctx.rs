use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use log::{debug, error, info, warn};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::ServerConfig;
use tokio::sync::broadcast;

use crate::udp_listener::UdpListener;

type InflightMap = HashMap<(String, QueryType), broadcast::Sender<Option<DnsPacket>>>;

use crate::admission::{QueryAdmission, ResolutionAdmission};
use crate::blocklist::BlocklistStore;
use crate::buffer::BytePacketBuffer;
use crate::cache::{DnsCache, DnssecStatus};
use crate::config::{UpstreamMode, ZoneMap};
#[cfg(test)]
use crate::forward::Upstream;
use crate::forward::{forward_with_failover_raw, UpstreamPool};
use crate::header::{ResultCode, OPCODE_QUERY};
use crate::health::HealthMeta;
use crate::lan::PeerStore;
use crate::override_store::OverrideStore;
use crate::packet::DnsPacket;
use crate::query_log::{QueryLog, QueryLogEntry};
use crate::question::{QueryType, CLASS_IN};
use crate::record::DnsRecord;
use crate::service_store::ServiceStore;
use crate::srtt::SrttCache;
use crate::stats::{QueryPath, ServerStats, Transport};
use crate::system_dns::ForwardingRule;

pub struct ServerCtx {
    pub zone_map: ZoneMap,
    /// std::sync::RwLock (not tokio) — locks must never be held across .await points.
    pub cache: RwLock<DnsCache>,
    /// Domains currently being refreshed in the background (dedup guard).
    pub refreshing: Mutex<HashSet<(String, QueryType)>>,
    pub stats: Mutex<ServerStats>,
    pub overrides: RwLock<OverrideStore>,
    pub blocklist: RwLock<BlocklistStore>,
    pub query_log: Mutex<QueryLog>,
    pub services: Mutex<ServiceStore>,
    pub lan_peers: Mutex<PeerStore>,
    pub forwarding_rules: Vec<ForwardingRule>,
    pub upstream_pool: Mutex<UpstreamPool>,
    pub upstream_auto: bool,
    pub upstream_port: u16,
    pub lan_ip: Mutex<std::net::Ipv4Addr>,
    pub timeout: Duration,
    pub hedge_delay: Duration,
    pub proxy_tld: String,
    pub proxy_tld_suffix: String, // pre-computed ".{tld}" to avoid per-query allocation
    pub proxy_authoritative: bool,
    pub(crate) trusted_proxies: crate::proxy::TrustedProxies,
    pub lan_enabled: bool,
    pub config_path: String,
    pub config_found: bool,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub tls_config: Option<ArcSwap<ServerConfig>>,
    /// Set when `tls_config` is a user-supplied cert; suppresses regeneration.
    pub tls_byo: bool,
    pub upstream_mode: UpstreamMode,
    pub root_hints: Vec<SocketAddr>,
    pub srtt: RwLock<SrttCache>,
    pub inflight: Mutex<InflightMap>,
    /// One ceiling on concurrent cache-miss resolutions, shared by every
    /// transport (issue #230).
    pub admission: crate::admission::ResolutionAdmission,
    pub dnssec_enabled: bool,
    pub dnssec_strict: bool,
    /// Cached health metadata (version, hostname, DoT config, CA
    /// fingerprint, features). Shared between the main and mobile
    /// API `/health` handlers. Built once at startup in `main.rs`.
    pub health_meta: HealthMeta,
    /// CA certificate in PEM form, cached at startup. `None` if no
    /// TLS-using feature is enabled and the CA hasn't been generated.
    /// Used by `/ca.pem`, `/mobileconfig`, and `/ca.mobileconfig`
    /// handlers to avoid per-request disk I/O on the hot path.
    pub ca_pem: Option<String>,
    pub mobile_enabled: bool,
    pub mobile_port: u16,
    /// When true, AAAA queries short-circuit with NODATA (NOERROR + empty
    /// answer) instead of hitting cache/forwarding/upstream. Local data
    /// (overrides, zones, .numa proxy, blocklist sinkhole) is unaffected.
    pub filter_aaaa: bool,
    pub allow_from: crate::acl::AllowFromAcl,
    pub client_policy: crate::client_policy::ClientPolicySet,
    pub(crate) blocking_exclude: crate::acl::CidrMatcher,
    pub rebind: RwLock<crate::rebind::RebindFilter>,
}

/// Transport-agnostic DNS resolution. Runs the full pipeline (overrides, blocklist,
/// cache, upstream, DNSSEC) and returns the serialized response in a buffer.
/// Callers use `.filled()` to get the response bytes without heap allocation.
/// Callers are responsible for parsing the incoming buffer into a `DnsPacket`
/// (and logging parse errors) before calling this function.
pub async fn resolve_query(
    query: &DnsPacket,
    src_addr: SocketAddr,
    ctx: &Arc<ServerCtx>,
    transport: Transport,
) -> crate::Result<(BytePacketBuffer, QueryPath)> {
    let start = Instant::now();

    let (qname, qtype) = match query.questions.first() {
        Some(q) => (q.name.clone(), q.qtype),
        None => return Err("empty question section".into()),
    };

    // One charge for the whole query: CNAME targets and DNSSEC validation
    // ride the permit the first cache miss took, held until we return.
    let mut charge = QueryAdmission::default();

    // Pipeline: overrides -> .localhost -> local zones -> .tld services
    //        -> .tld peers/NXDOMAIN (unless not authoritative) -> special-use (unless forwarded)
    //        -> blocklist -> cache -> forwarding -> recursive/upstream
    // Each lock is scoped to avoid holding MutexGuard across await points.
    let (mut response, path, dnssec, upstream_transport) =
        resolve_with_cname_chase(query, src_addr, &qname, qtype, ctx, &mut charge).await;

    // Runs after resolution cached the unfiltered answer (so the cache keeps
    // the true record), before shaping. UpstreamError carries no answers, so
    // it's a no-op.
    let rebind_stripped = !path.returns_trusted_local_data() && {
        let stripped = ctx.rebind.read().unwrap().apply(&qname, &mut response);
        if stripped > 0 {
            // A stripped Secure answer is no longer the validated one; don't
            // claim AD over a NODATA the validator never proved.
            response.header.authed_data = false;
            ctx.stats.lock().unwrap().record_rebind_stripped();
            info!(
                "REBIND | {} | stripped {} private RR(s) | {}",
                qname,
                stripped,
                path.as_str()
            );
        }
        stripped > 0
    };

    if !path.returns_trusted_local_data() {
        response.header.authoritative_answer = false;
    }

    let filter_aaaa = ctx
        .client_policy
        .effective_filter_aaaa(src_addr.ip(), ctx.filter_aaaa);
    shape_response_for_client(&mut response, query, filter_aaaa);

    let elapsed = start.elapsed();

    info!(
        "{} | {:?} {} | {} | {} | {}ms",
        src_addr,
        qtype,
        qname,
        path.as_str(),
        response.header.rescode.as_str(),
        elapsed.as_millis(),
    );

    debug!(
        "response: {} answers, {} authorities, {} resources",
        response.answers.len(),
        response.authorities.len(),
        response.resources.len(),
    );

    let resp_buffer =
        serialize_with_fallback(&mut response, query, &qname, filter_aaaa, transport)?;

    // Record stats and query log
    {
        let mut s = ctx.stats.lock().unwrap();
        let total = s.record(path, transport, upstream_transport);
        if total.is_multiple_of(1000) {
            s.log_summary();
        }
    }

    ctx.query_log.lock().unwrap().push(QueryLogEntry {
        seq: 0, // stamped by QueryLog::push
        timestamp: SystemTime::now(),
        src_addr,
        domain: qname,
        query_type: qtype,
        path,
        transport,
        rescode: response.header.rescode,
        latency_us: elapsed.as_micros() as u64,
        dnssec,
        rebind_stripped,
    });

    Ok((resp_buffer, path))
}

/// RFC 6891 §6.2.3: a UDP reply must fit the requestor's advertised payload
/// size, 512 when no OPT (RFC 1035 §4.2.1). Values below 512 are treated as 512.
fn client_udp_budget(query: &DnsPacket, transport: Transport) -> usize {
    const MIN: usize = 512;
    const MAX: usize = crate::packet::DEFAULT_EDNS_PAYLOAD as usize;
    match transport {
        Transport::Udp => query
            .edns
            .as_ref()
            .map_or(MIN, |e| usize::from(e.udp_payload_size).clamp(MIN, MAX)),
        _ => usize::MAX,
    }
}

/// Buffer-full or over the client's UDP budget → TC bit, serializer-rejected
/// → SERVFAIL (#142). Public so the fuzz oracle (`serialize_budget`) drives it
/// with adversarial responses.
/// TODO: once BytePacketBuffer supports >4096 bytes, skip the overflow
/// truncation for TCP/TLS (which can carry up to 65535).
pub fn serialize_with_fallback(
    response: &mut DnsPacket,
    query: &DnsPacket,
    qname: &str,
    filter_aaaa: bool,
    transport: Transport,
) -> crate::Result<BytePacketBuffer> {
    let truncated = |rescode| -> crate::Result<BytePacketBuffer> {
        debug!("response too large, setting TC bit for {}", qname);
        let mut tc = DnsPacket::response_from(query, rescode);
        tc.header.truncated_message = true;
        tc.header.authoritative_answer = response.header.authoritative_answer;
        shape_response_for_client(&mut tc, query, filter_aaaa);
        let mut out = BytePacketBuffer::new();
        tc.write(&mut out)?;
        Ok(out)
    };
    let mut buf = BytePacketBuffer::new();
    match response.write(&mut buf) {
        Ok(()) if buf.pos() > client_udp_budget(query, transport) => {
            truncated(response.header.rescode)
        }
        Ok(()) => Ok(buf),
        Err(_) if buf.overflowed() => truncated(response.header.rescode),
        Err(e) => {
            warn!("response serialize error for {}: {}", qname, e);
            // mirror to caller's rescode so the query log reflects SERVFAIL
            response.header.rescode = ResultCode::SERVFAIL;
            let mut servfail = DnsPacket::response_from(query, ResultCode::SERVFAIL);
            shape_response_for_client(&mut servfail, query, filter_aaaa);
            let mut out = BytePacketBuffer::new();
            servfail.write(&mut out)?;
            Ok(out)
        }
    }
}

/// RFC 1034 §3.6.2 CNAME chase across the local-or-remote pipeline. Bad
/// chains (loop, over `MAX_CNAME_DEPTH`) return SERVFAIL, never bare CNAME.
async fn resolve_with_cname_chase(
    query: &DnsPacket,
    src_addr: SocketAddr,
    qname: &str,
    qtype: QueryType,
    ctx: &Arc<ServerCtx>,
    charge: &mut QueryAdmission,
) -> (
    DnsPacket,
    QueryPath,
    DnssecStatus,
    Option<crate::stats::UpstreamTransport>,
) {
    let mut visited = HashSet::from([qname.to_ascii_lowercase()]);

    let (mut resp, path, dnssec, mut ut) = match resolve_local(query, src_addr, qname, qtype, ctx) {
        Some((r, p, d)) => (r, p, d, None),
        None => resolve_remote(query, src_addr, qname, qtype, ctx, charge).await,
    };
    let mut current_qname = qname.to_string();

    loop {
        if crate::recursive::answers_at_chain_end(&resp, qname, qtype)
            || resp.header.rescode != ResultCode::NOERROR
            || resp.header.authed_data
        {
            return (resp, path, dnssec, ut);
        }
        match crate::recursive::follow_cname_links(&resp, &current_qname, &mut visited) {
            Err(()) => break,
            Ok(None) => return (resp, path, dnssec, ut),
            Ok(Some(target)) => current_qname = target,
        }

        let sub_query = DnsPacket::query(query.header.id, &current_qname, qtype);
        let (sub_resp, sub_path, _, sub_ut) =
            match resolve_local(&sub_query, src_addr, &current_qname, qtype, ctx) {
                Some((r, p, d)) => (r, p, d, None),
                None => {
                    resolve_remote(&sub_query, src_addr, &current_qname, qtype, ctx, charge).await
                }
            };

        // A refusal mid-chain is a refusal for the whole query: merged under
        // the first hop's path it would answer a UDP query the ceiling means
        // to drop, and book the refusal as a cache hit. Only a chain whose
        // earlier hops were all local or coalesced can land here — anything
        // remote would have taken the charge this hop then rides — so the
        // refusal carries no upstream transport to book against `/stats`.
        if sub_path == QueryPath::Refused {
            return (
                DnsPacket::response_from(query, ResultCode::SERVFAIL),
                QueryPath::Refused,
                DnssecStatus::Indeterminate,
                None,
            );
        }

        resp = crate::recursive::join_cname_target(resp, &current_qname, sub_resp, qtype);
        ut = ut.or(sub_ut);
    }
    (
        DnsPacket::response_from(query, ResultCode::SERVFAIL),
        path,
        dnssec,
        ut,
    )
}

/// Local resolution pipeline: overrides, .localhost, zones, special-use, .numa
/// proxy TLD, blocklist, AAAA filter. Returns `None` to fall through to remote
/// resolution (cache/forwarding/recursive/upstream).
fn resolve_local(
    query: &DnsPacket,
    src_addr: SocketAddr,
    qname: &str,
    qtype: QueryType,
    ctx: &ServerCtx,
) -> Option<(DnsPacket, QueryPath, DnssecStatus)> {
    if query.header.opcode != OPCODE_QUERY || query.questions.iter().any(|q| q.qclass != CLASS_IN) {
        let resp = DnsPacket::response_from(query, ResultCode::NOTIMP);
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }
    // RFC 8482: ANY is answered with a minimal HINFO, never resolved. Kills
    // the amplification value of qtype 255 before any stage can act on it.
    if qtype == QueryType::ANY {
        let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
        resp.answers.push(DnsRecord::UNKNOWN {
            domain: qname.to_string(),
            qtype: 13, // HINFO
            data: b"\x07RFC8482\x00".to_vec(),
            ttl: 3600,
        });
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }
    if let Some(record) = ctx.overrides.read().unwrap().lookup(qname) {
        let mut resp = DnsPacket::authoritative_from(query, ResultCode::NOERROR);
        resp.answers.push(record);
        return Some((resp, QueryPath::Overridden, DnssecStatus::Indeterminate));
    }
    if qname == "localhost" || qname.ends_with(".localhost") {
        // RFC 6761: .localhost always resolves to loopback
        let mut resp = DnsPacket::authoritative_from(query, ResultCode::NOERROR);
        resp.answers.extend(answer_record(
            qname,
            qtype,
            Some(std::net::Ipv4Addr::LOCALHOST),
            Some(std::net::Ipv6Addr::LOCALHOST),
            300,
        ));
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }
    // RFC 4592 §2.2.1: empty answers (NODATA) still answer locally — don't leak upstream.
    if let Some(records) = ctx.zone_map.lookup(qname, qtype) {
        let mut resp = DnsPacket::authoritative_from(query, ResultCode::NOERROR);
        resp.answers = records;
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }
    if !ctx.proxy_tld_suffix.is_empty()
        && (qname.ends_with(&ctx.proxy_tld_suffix) || qname == ctx.proxy_tld)
    {
        if let Some(answer) = resolve_proxy_tld(query, src_addr, qname, qtype, ctx) {
            return Some(answer);
        }
    }
    let locally_served = is_locally_served(ctx, qname, qtype);
    if (locally_served || is_reverse_dns_sd(qname))
        && crate::system_dns::match_forwarding_rule(qname, &ctx.forwarding_rules).is_none()
    {
        // RFC 6761: answer locally unless a forwarding rule covers this zone.
        // RFC 9462 §4: NODATA tells clients there is no designated resolver.
        let rcode = if is_resolver_arpa(qname) {
            ResultCode::NOERROR
        } else {
            ResultCode::NXDOMAIN
        };
        let mut resp = DnsPacket::response_from(query, rcode);
        resp.header.authoritative_answer = locally_served;
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }
    let mut policy_allow = false;
    if ctx.client_policy.is_enabled() {
        match ctx.client_policy.evaluate(src_addr.ip(), qname) {
            crate::client_policy::Decision::Block => return Some(sinkhole(query, qname, qtype)),
            crate::client_policy::Decision::Allow => policy_allow = true,
            crate::client_policy::Decision::Passthrough => {}
        }
    }
    if !policy_allow
        && ctx.blocklist.read().unwrap().is_blocked(qname)
        && !ctx.blocking_exclude.matches(src_addr.ip())
    {
        return Some(sinkhole(query, qname, qtype));
    }
    if qtype == QueryType::AAAA
        && ctx
            .client_policy
            .effective_filter_aaaa(src_addr.ip(), ctx.filter_aaaa)
    {
        // RFC 2308 NODATA: NOERROR with empty answer section. Prevents
        // Happy Eyeballs clients from waiting on an AAAA they'll never use
        // on IPv4-only networks.
        let resp = DnsPacket::response_from(query, ResultCode::NOERROR);
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }
    None
}

/// Resolve `.numa` queries:
///   - locally-registered service → loopback locally, else the egress IP toward
///     the client (so LAN and tailnet peers each get a reachable proxy address)
///   - any other name when `[proxy] authoritative = false` → `None`, so it
///     resolves like any other and an mDNS peer can't shadow a public name
///   - LAN peer learned via discovery → that peer's actual IP (v4 or v6 native)
///   - unknown name → NXDOMAIN (never silently sinkhole to loopback)
fn resolve_proxy_tld(
    query: &DnsPacket,
    src_addr: SocketAddr,
    qname: &str,
    qtype: QueryType,
    ctx: &ServerCtx,
) -> Option<(DnsPacket, QueryPath, DnssecStatus)> {
    let service_name = qname.strip_suffix(&ctx.proxy_tld_suffix).unwrap_or(qname);
    let is_remote = !src_addr.ip().is_loopback();

    if ctx.services.lock().unwrap().lookup(service_name).is_some() {
        let v4 = if is_remote {
            crate::lan::local_ip_toward(src_addr.ip())
                .unwrap_or_else(|| *ctx.lan_ip.lock().unwrap())
        } else {
            std::net::Ipv4Addr::LOCALHOST
        };
        let v6 = if v4 == std::net::Ipv4Addr::LOCALHOST {
            std::net::Ipv6Addr::LOCALHOST
        } else {
            v4.to_ipv6_mapped()
        };
        let mut resp = DnsPacket::authoritative_from(query, ResultCode::NOERROR);
        resp.answers
            .extend(answer_record(qname, qtype, Some(v4), Some(v6), 300));
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }

    if !ctx.proxy_authoritative {
        return None;
    }

    if let Some((ip, _)) = ctx.lan_peers.lock().unwrap().lookup(service_name) {
        // A v6-only peer passes `v4 = None`, so an A query naturally yields NODATA.
        let (v4, v6) = match ip {
            std::net::IpAddr::V4(v4) => (Some(v4), Some(v4.to_ipv6_mapped())),
            std::net::IpAddr::V6(v6) => (None, Some(v6)),
        };
        let mut resp = DnsPacket::authoritative_from(query, ResultCode::NOERROR);
        resp.answers
            .extend(answer_record(qname, qtype, v4, v6, 300));
        return Some((resp, QueryPath::Local, DnssecStatus::Indeterminate));
    }

    let resp = DnsPacket::authoritative_from(query, ResultCode::NXDOMAIN);
    Some((resp, QueryPath::Local, DnssecStatus::Indeterminate))
}

/// Remote resolution: cache → conditional forwarding → recursive/upstream.
async fn resolve_remote(
    query: &DnsPacket,
    src_addr: SocketAddr,
    qname: &str,
    qtype: QueryType,
    ctx: &Arc<ServerCtx>,
    charge: &mut QueryAdmission,
) -> (
    DnsPacket,
    QueryPath,
    DnssecStatus,
    Option<crate::stats::UpstreamTransport>,
) {
    let cached = ctx.cache.read().unwrap().lookup_with_status(qname, qtype);
    if let Some((cached, cached_dnssec, freshness)) = cached {
        if freshness.needs_refresh() {
            let key = (qname.to_string(), qtype);
            let already = !ctx.refreshing.lock().unwrap().insert(key.clone());
            if !already {
                let ctx = Arc::clone(ctx);
                tokio::spawn(async move {
                    if refresh_entry(&ctx, &key.0, key.1).await.is_err() {
                        let failure_ttl = crate::cache::FAILURE_TTL.into();
                        tokio::time::sleep(Duration::from_secs(failure_ttl)).await;
                    }
                    ctx.refreshing.lock().unwrap().remove(&key);
                });
            }
        }
        let mut resp = cached;
        resp.header.recursion_available = true;
        resp.questions = query.questions.clone();
        if cached_dnssec == DnssecStatus::Secure {
            resp.header.authed_data = true;
        }
        return (resp, QueryPath::Cached, cached_dnssec, None);
    }

    if let Some(pool) = crate::system_dns::match_forwarding_rule(qname, &ctx.forwarding_rules) {
        // Conditional forwarding takes priority over recursive mode
        // (e.g. Tailscale .ts.net, VPC private zones)
        let key = (qname.to_string(), qtype);
        let mut answered_by = None;
        let leader_answered_by = &mut answered_by;
        let (resp, path, err) = resolve_coalesced(
            &ctx.inflight,
            &ctx.admission,
            charge,
            key,
            query,
            QueryPath::Forwarded,
            move || async move {
                let (resp, transport) = forward(ctx, pool, qname, qtype).await?;
                *leader_answered_by = Some(transport);
                Ok(resp)
            },
        )
        .await;
        log_coalesced_outcome(src_addr, qtype, qname, path, err.as_deref(), "FORWARD");
        let upstream_transport = answered_by.filter(|_| path == QueryPath::Forwarded);
        return (resp, path, DnssecStatus::Indeterminate, upstream_transport);
    }

    if ctx.upstream_mode == UpstreamMode::Recursive {
        // Recursive resolution makes UDP hops to roots/TLDs/auths;
        // tag as Udp so the dashboard can aggregate plaintext-wire
        // egress honestly. Only mark on success — errors stay None.
        let key = (qname.to_string(), qtype);
        let mut dnssec = DnssecStatus::Indeterminate;
        let leader_dnssec = &mut dnssec;
        let (resp, path, err) = resolve_coalesced(
            &ctx.inflight,
            &ctx.admission,
            charge,
            key,
            query,
            QueryPath::Recursive,
            move || async move {
                let (resp, status) = resolve_recursive_validated(ctx, query, qname, qtype)
                    .await
                    .inspect_err(|_| ctx.cache.write().unwrap().remember_failure(qname, qtype))?;
                *leader_dnssec = status;
                Ok(resp)
            },
        )
        .await;
        log_coalesced_outcome(src_addr, qtype, qname, path, err.as_deref(), "RECURSIVE");
        let upstream_transport =
            (path == QueryPath::Recursive).then_some(crate::stats::UpstreamTransport::Udp);
        return (resp, path, dnssec, upstream_transport);
    }

    let pool = ctx.upstream_pool.lock().unwrap().clone();
    let key = (qname.to_string(), qtype);
    let mut answered_by = None;
    let leader_answered_by = &mut answered_by;
    let (resp, path, err) = resolve_coalesced(
        &ctx.inflight,
        &ctx.admission,
        charge,
        key,
        query,
        QueryPath::Upstream,
        move || async move {
            let (resp, transport) = forward(ctx, &pool, qname, qtype).await?;
            *leader_answered_by = Some(transport);
            Ok(resp)
        },
    )
    .await;
    log_coalesced_outcome(src_addr, qtype, qname, path, err.as_deref(), "UPSTREAM");
    let upstream_transport = answered_by.filter(|_| path == QueryPath::Upstream);
    (resp, path, DnssecStatus::Indeterminate, upstream_transport)
}

/// Validates before anything else sees the answer: coalesced followers get
/// what this returns, and the cache gets it with its verdict. The DS and
/// DNSKEY walks ride the permit the resolution already took; refusing them
/// would discard the walk that paid for them and make the next query redo it,
/// which is the amplification the ceiling exists to prevent.
async fn resolve_recursive_validated(
    ctx: &ServerCtx,
    query: &DnsPacket,
    qname: &str,
    qtype: QueryType,
) -> crate::Result<(DnsPacket, DnssecStatus)> {
    let mut response = crate::recursive::resolve_recursive(
        qname,
        qtype,
        &ctx.cache,
        query,
        &ctx.root_hints,
        &ctx.srtt,
    )
    .await?;

    if !ctx.dnssec_enabled {
        if crate::recursive::is_cacheable(&response) {
            ctx.cache.write().unwrap().insert(qname, qtype, &response);
        }
        return Ok((response, DnssecStatus::Indeterminate));
    }

    crate::dnssec::retain_answer_chain(&mut response);
    let (status, vstats) =
        crate::dnssec::validate_response(&response, &ctx.cache, &ctx.root_hints, &ctx.srtt).await;
    debug!(
        "DNSSEC | {} | {:?} | {}ms | dnskey_hit={} dnskey_fetch={} ds_hit={} ds_fetch={} sig_checks={} upstream_q={}",
        qname,
        status,
        vstats.elapsed_ms,
        vstats.dnskey_cache_hits,
        vstats.dnskey_fetches,
        vstats.ds_cache_hits,
        vstats.ds_fetches,
        vstats.signature_checks,
        vstats.upstream_queries,
    );
    if status == DnssecStatus::Secure {
        crate::dnssec::retain_authenticated(&mut response);
        response.header.authed_data = true;
    }
    if status == DnssecStatus::Bogus && ctx.dnssec_strict {
        response = DnsPacket::response_from(query, ResultCode::SERVFAIL);
    }
    ctx.cache
        .write()
        .unwrap()
        .insert_with_status(qname, qtype, &response, status);
    Ok((response, status))
}

/// The reply is cached for every client, so the query is numa's own: nothing
/// one client put in its query may shape it.
async fn forward(
    ctx: &ServerCtx,
    pool: &UpstreamPool,
    qname: &str,
    qtype: QueryType,
) -> crate::Result<(DnsPacket, crate::stats::UpstreamTransport)> {
    let mut query = DnsPacket::query(0, qname, qtype);
    query.edns = Some(crate::packet::EdnsOpt {
        do_bit: true,
        ..Default::default()
    });
    let (wire, transport) =
        forward_with_failover_raw(&query, pool, &ctx.srtt, ctx.timeout, ctx.hedge_delay).await?;
    ctx.cache
        .write()
        .unwrap()
        .insert_wire(qname, qtype, &wire, DnssecStatus::Indeterminate);
    let resp = DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(&wire))?;
    Ok((resp, transport))
}

/// Resolves for numa's own connections. Skips the client stages (blocklist,
/// rebind filter, query log, stats): a blocked list host still refreshes.
async fn resolve_internal(
    ctx: &Arc<ServerCtx>,
    qname: &str,
    qtype: QueryType,
) -> crate::Result<DnsPacket> {
    let query = DnsPacket::query(0, qname, qtype);
    let (resp, ..) = resolve_remote(
        &query,
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        qname,
        qtype,
        ctx,
        &mut QueryAdmission::default(),
    )
    .await;
    Ok(resp)
}

/// For downloads that are not upstreams (blocklists): their names need no
/// bootstrap, and plain DNS would bypass an encrypted upstream (issue #507).
/// The handle is the runtime that owns the shared upstream connections.
pub struct PipelineResolver(pub Arc<ServerCtx>, pub tokio::runtime::Handle);

impl Resolve for PipelineResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let ctx = Arc::clone(&self.0);
        let lookup = self.1.spawn(async move {
            let host = name.as_str();
            let (a, aaaa) = tokio::try_join!(
                resolve_internal(&ctx, host, QueryType::A),
                resolve_internal(&ctx, host, QueryType::AAAA),
            )?;
            let mut addrs = Vec::new();
            crate::bootstrap_resolver::extract_addrs(&a, &mut addrs);
            crate::bootstrap_resolver::extract_addrs(&aaaa, &mut addrs);
            if addrs.is_empty() {
                let rcode = a.header.rescode.as_str();
                return Err(format!("no address for {host} ({rcode})").into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        });
        Box::pin(async move { lookup.await? })
    }
}

/// Re-resolve a single (domain, qtype) and update the cache.
/// Used for both stale-entry refresh and proactive cache warming.
pub async fn refresh_entry(ctx: &ServerCtx, qname: &str, qtype: QueryType) -> crate::Result<()> {
    // Opportunistic work: under pressure the still-cached entry is served as
    // is, rather than competing with client queries for the same ceiling.
    let mut charge = QueryAdmission::default();
    if !charge.admit(&ctx.admission) {
        debug!(
            "REFRESH | {:?} {} | skipped, at resolution capacity",
            qtype, qname
        );
        return Ok(());
    }

    // Forwarding rules must win here, mirroring `resolve_query` — otherwise
    // refresh re-resolves private zones through the default upstream and
    // poisons the cache with NXDOMAIN.
    let rule = crate::system_dns::match_forwarding_rule(qname, &ctx.forwarding_rules);
    if rule.is_none() && (is_locally_served(ctx, qname, qtype) || is_reverse_dns_sd(qname)) {
        return Ok(());
    }
    // On failure the cached entry stays and keeps being served stale.
    if rule.is_none() && ctx.upstream_mode == UpstreamMode::Recursive {
        let query = DnsPacket::query(0, qname, qtype);
        resolve_recursive_validated(ctx, &query, qname, qtype).await?;
    } else {
        let pool = rule
            .cloned()
            .unwrap_or_else(|| ctx.upstream_pool.lock().unwrap().clone());
        forward(ctx, &pool, qname, qtype).await?;
    }
    Ok(())
}

pub async fn handle_query(
    mut buffer: BytePacketBuffer,
    src_addr: SocketAddr,
    respond_to: SocketAddr,
    local_dst: Option<IpAddr>,
    ctx: &Arc<ServerCtx>,
    reply_socket: &Arc<UdpListener>,
    transport: Transport,
) -> crate::Result<()> {
    let query = match DnsPacket::from_query_buffer(&mut buffer) {
        Ok(packet) => packet,
        Err(e) => {
            warn!("{} | PARSE ERROR | {}", src_addr, e);
            return Ok(());
        }
    };
    match resolve_query(&query, src_addr, ctx, transport).await {
        // Refused over UDP stays silent: a reply is free reflection capacity
        // for a spoofed flood, and a legitimate client retries anyway.
        Ok((_, QueryPath::Refused)) => {}
        Ok((resp_buffer, _)) => {
            reply_socket
                .send_to(resp_buffer.filled(), respond_to, local_dst)
                .await?;
        }
        Err(e) => {
            warn!("{} | RESOLVE ERROR | {}", src_addr, e);
        }
    }
    Ok(())
}

fn is_dnssec_record(r: &DnsRecord) -> bool {
    matches!(
        r.query_type(),
        QueryType::RRSIG | QueryType::DNSKEY | QueryType::DS | QueryType::NSEC | QueryType::NSEC3
    )
}

fn strip_dnssec_records(pkt: &mut DnsPacket) {
    pkt.answers.retain(|r| !is_dnssec_record(r));
    pkt.authorities.retain(|r| !is_dnssec_record(r));
    pkt.resources.retain(|r| !is_dnssec_record(r));
}

fn strip_svcb_ipv6_hints(pkt: &mut DnsPacket) {
    let https_qtype = QueryType::HTTPS.to_num();
    let svcb_qtype = QueryType::SVCB.to_num();
    pkt.for_each_record_mut(|rec| {
        if let DnsRecord::UNKNOWN { qtype, data, .. } = rec {
            if *qtype == https_qtype || *qtype == svcb_qtype {
                if let Some(new_data) = crate::svcb::strip_ipv6hint(data) {
                    *data = new_data;
                }
            }
        }
    });
}

/// Final pass before serialization. Mirrors the client's OPT-or-absence
/// (RFC 6891 §6.1.1) preserving upstream options such as EDE and strips
/// DNSSEC + SVCB-ipv6hint for non-DO clients (RFC 4035 §3.2.1).
///
/// Call on every response built for a client: happy path, TC rebuild,
/// SERVFAIL/FORMERR. The pre-parse FORMERR is the exception — no parsed
/// query, no OPT to mirror.
pub(crate) fn shape_response_for_client(
    response: &mut DnsPacket,
    query: &DnsPacket,
    filter_aaaa: bool,
) {
    response.header.id = query.header.id;
    response.header.recursion_desired = query.header.recursion_desired;
    response.header.checking_disabled = query.header.checking_disabled;
    let client_do = query.edns.as_ref().is_some_and(|e| e.do_bit);

    // RFC 6840 §5.8: AD answers a question only DO or AD asks. Forward modes
    // pass upstream's claim through and recursive sets its own, so without
    // this both hand the verdict to clients that opted out of DNSSEC.
    if !client_do && !query.header.authed_data {
        response.header.authed_data = false;
    }

    if !client_do {
        strip_dnssec_records(response);
        if filter_aaaa {
            strip_svcb_ipv6_hints(response);
        }
    }

    response.edns = query.edns.as_ref().map(|_| {
        let mut e = response.edns.take().unwrap_or_default();
        e.do_bit = client_do;
        e
    });
}

fn is_special_use_domain(qname: &str) -> bool {
    if qname.ends_with(".in-addr.arpa") {
        // RFC 6303: private + loopback + link-local reverse DNS
        if qname.ends_with(".10.in-addr.arpa")
            || qname.ends_with(".168.192.in-addr.arpa")
            || qname.ends_with(".127.in-addr.arpa")
            || qname.ends_with(".254.169.in-addr.arpa")
            || qname.ends_with(".0.in-addr.arpa")
        {
            return true;
        }
        // 172.16-31.x.x (RFC 1918)
        return in_second_octets(qname, "172", 16..=31);
    }
    // DDR (RFC 9462)
    if is_resolver_arpa(qname) {
        return true;
    }
    // RFC 6762: .local is reserved for mDNS — never forward to upstream
    qname == "local" || qname.ends_with(".local")
}

fn is_locally_served(ctx: &ServerCtx, qname: &str, qtype: QueryType) -> bool {
    if ctx.upstream_mode == UpstreamMode::Forward {
        is_special_use_domain(qname)
    } else {
        is_local_name(qname, qtype)
    }
}

/// Names that recursion and ODoH answer themselves, also when the walk meets
/// them as a CNAME target or a nameserver name.
pub(crate) fn is_local_name(qname: &str, qtype: QueryType) -> bool {
    is_special_use_domain(qname) || is_local_network_name(qname, qtype)
}

/// Names of the local network that `is_special_use_domain` leaves to a forwarder,
/// which may know them (RFC 6303, RFC 7793, RFC 8375). The parent serves the DS
/// of a zone, so a DS question is matched by the parent's name.
fn is_local_network_name(qname: &str, qtype: QueryType) -> bool {
    const ZONES: [&str; 6] = [
        "d.f.ip6.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
        "home.arpa",
    ];
    let owner = match qtype {
        QueryType::DS => qname.split_once('.').map_or("", |(_, parent)| parent),
        _ => qname,
    };
    let at_or_below = |zone: &&str| {
        owner
            .strip_suffix(zone)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    in_second_octets(owner, "100", 64..=127) || ZONES.iter().any(at_or_below)
}

fn in_second_octets(qname: &str, first: &str, seconds: std::ops::RangeInclusive<u8>) -> bool {
    let rest = qname
        .strip_suffix(".in-addr.arpa")
        .and_then(|r| r.strip_suffix(first));
    let second = rest.and_then(|r| r.strip_suffix('.')?.rsplit('.').next()?.parse().ok());
    second.is_some_and(|octet| seconds.contains(&octet))
}

fn is_resolver_arpa(qname: &str) -> bool {
    qname == "resolver.arpa" || qname.ends_with(".resolver.arpa")
}

fn is_reverse_dns_sd(qname: &str) -> bool {
    qname.ends_with(".in-addr.arpa") && qname.contains("_dns-sd._udp")
}

/// Family-appropriate synthesized answer for a locally-handled name (sinkhole,
/// `.localhost`, `.numa`). Returns `None` (= NODATA) when the queried family is
/// absent or the qtype isn't an address type.
fn answer_record(
    domain: &str,
    qtype: QueryType,
    v4: Option<std::net::Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
    ttl: u32,
) -> Option<DnsRecord> {
    match qtype {
        QueryType::A => v4.map(|addr| DnsRecord::A {
            domain: domain.to_string(),
            addr,
            ttl,
        }),
        QueryType::AAAA => v6.map(|addr| DnsRecord::AAAA {
            domain: domain.to_string(),
            addr,
            ttl,
        }),
        _ => None,
    }
}

fn sinkhole(
    query: &DnsPacket,
    qname: &str,
    qtype: QueryType,
) -> (DnsPacket, QueryPath, DnssecStatus) {
    let mut resp = DnsPacket::response_from(query, ResultCode::NOERROR);
    resp.answers.extend(answer_record(
        qname,
        qtype,
        Some(std::net::Ipv4Addr::UNSPECIFIED),
        Some(std::net::Ipv6Addr::UNSPECIFIED),
        60,
    ));
    (resp, QueryPath::Blocked, DnssecStatus::Indeterminate)
}

enum Disposition {
    Leader(broadcast::Sender<Option<DnsPacket>>),
    Follower(broadcast::Receiver<Option<DnsPacket>>),
    Refused,
}

/// Leader election and admission share the map lock: a leader that cannot be
/// admitted must never become visible, or its followers inherit a refusal.
fn acquire_inflight(
    inflight: &Mutex<InflightMap>,
    admission: &ResolutionAdmission,
    charge: &mut QueryAdmission,
    key: (String, QueryType),
) -> Disposition {
    let mut map = inflight.lock().unwrap();
    if let Some(tx) = map.get(&key) {
        return Disposition::Follower(tx.subscribe());
    }
    // Charge the work, not the request: only the leader spends a socket and
    // a walk, and followers ride its answer for free.
    if !charge.admit(admission) {
        return Disposition::Refused;
    }
    let (tx, _) = broadcast::channel::<Option<DnsPacket>>(1);
    map.insert(key, tx.clone());
    Disposition::Leader(tx)
}

/// Run a resolve function with in-flight coalescing. Multiple concurrent calls
/// for the same key share a single resolution — the first caller (leader)
/// executes `resolve_fn`, and followers wait for the broadcast result. The
/// leader's successful path is tagged with `leader_path` so callers that
/// share this helper (recursive, forwarded-rule, forward-upstream) keep their
/// own observability without duplicating the inflight map.
async fn resolve_coalesced<F, Fut>(
    inflight: &Mutex<InflightMap>,
    admission: &ResolutionAdmission,
    charge: &mut QueryAdmission,
    key: (String, QueryType),
    query: &DnsPacket,
    leader_path: QueryPath,
    resolve_fn: F,
) -> (DnsPacket, QueryPath, Option<String>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = crate::Result<DnsPacket>>,
{
    let disposition = acquire_inflight(inflight, admission, charge, key.clone());

    match disposition {
        Disposition::Follower(mut rx) => match rx.recv().await {
            Ok(Some(resp)) => (resp, QueryPath::Coalesced, None),
            _ => (
                DnsPacket::response_from(query, ResultCode::SERVFAIL),
                QueryPath::UpstreamError,
                None,
            ),
        },
        Disposition::Refused => (
            DnsPacket::response_from(query, ResultCode::SERVFAIL),
            QueryPath::Refused,
            None,
        ),
        Disposition::Leader(tx) => {
            let guard = InflightGuard { inflight, key };
            let result = resolve_fn().await;
            drop(guard);

            match result {
                Ok(resp) => {
                    let _ = tx.send(Some(resp.clone()));
                    (resp, leader_path, None)
                }
                Err(e) => {
                    let _ = tx.send(None);
                    let err_msg = e.to_string();
                    (
                        DnsPacket::response_from(query, ResultCode::SERVFAIL),
                        QueryPath::UpstreamError,
                        Some(err_msg),
                    )
                }
            }
        }
    }
}

struct InflightGuard<'a> {
    inflight: &'a Mutex<InflightMap>,
    key: (String, QueryType),
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.inflight.lock().unwrap().remove(&self.key);
    }
}

/// Emit the log lines shared by the three upstream branches (Forwarded,
/// Recursive, Upstream) after `resolve_coalesced` returns. Leader-success
/// and transport-tagging stay at the call site since they diverge per
/// branch, but the Coalesced debug and UpstreamError error are identical
/// except for the label.
fn log_coalesced_outcome(
    src_addr: SocketAddr,
    qtype: QueryType,
    qname: &str,
    path: QueryPath,
    err: Option<&str>,
    label: &str,
) {
    match path {
        QueryPath::Coalesced => debug!("{} | {:?} {} | COALESCED", src_addr, qtype, qname),
        QueryPath::Refused => debug!(
            "{} | {:?} {} | REFUSED | {} at resolution capacity",
            src_addr, qtype, qname, label
        ),
        QueryPath::UpstreamError => error!(
            "{} | {:?} {} | {} ERROR | {}",
            src_addr,
            qtype,
            qname,
            label,
            err.unwrap_or("leader failed")
        ),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::override_store::OverrideEntry;
    use crate::testutil::{to_wire, zone};
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex, RwLock};
    use tokio::sync::broadcast;

    /// Coalescing tests exercise the map, not the ceiling. `&'static` so the
    /// spawned tasks below can share it.
    fn unlimited_admission() -> &'static crate::admission::ResolutionAdmission {
        static A: std::sync::OnceLock<crate::admission::ResolutionAdmission> =
            std::sync::OnceLock::new();
        A.get_or_init(|| crate::admission::ResolutionAdmission::new(usize::MAX))
    }

    // ---- InflightGuard unit tests ----

    #[test]
    fn inflight_guard_removes_key_on_drop() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key = ("example.com".to_string(), QueryType::A);
        let (tx, _) = broadcast::channel::<Option<DnsPacket>>(1);
        map.lock().unwrap().insert(key.clone(), tx);

        assert_eq!(map.lock().unwrap().len(), 1);
        {
            let _guard = InflightGuard {
                inflight: &map,
                key: key.clone(),
            };
        } // guard dropped here
        assert!(map.lock().unwrap().is_empty());
    }

    #[test]
    fn inflight_guard_only_removes_own_key() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key_a = ("a.com".to_string(), QueryType::A);
        let key_b = ("b.com".to_string(), QueryType::A);
        let (tx_a, _) = broadcast::channel::<Option<DnsPacket>>(1);
        let (tx_b, _) = broadcast::channel::<Option<DnsPacket>>(1);
        map.lock().unwrap().insert(key_a.clone(), tx_a);
        map.lock().unwrap().insert(key_b.clone(), tx_b);

        {
            let _guard = InflightGuard {
                inflight: &map,
                key: key_a,
            };
        }
        let m = map.lock().unwrap();
        assert_eq!(m.len(), 1);
        assert!(m.contains_key(&key_b));
    }

    #[test]
    fn inflight_guard_same_domain_different_qtype_independent() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key_a = ("example.com".to_string(), QueryType::A);
        let key_aaaa = ("example.com".to_string(), QueryType::AAAA);
        let (tx_a, _) = broadcast::channel::<Option<DnsPacket>>(1);
        let (tx_aaaa, _) = broadcast::channel::<Option<DnsPacket>>(1);
        map.lock().unwrap().insert(key_a.clone(), tx_a);
        map.lock().unwrap().insert(key_aaaa.clone(), tx_aaaa);

        {
            let _guard = InflightGuard {
                inflight: &map,
                key: key_a,
            };
        }
        let m = map.lock().unwrap();
        assert_eq!(m.len(), 1);
        assert!(m.contains_key(&key_aaaa));
    }

    // ---- Coalescing disposition tests (via acquire_inflight) ----

    #[test]
    fn first_caller_becomes_leader() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key = ("test.com".to_string(), QueryType::A);

        let d = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key.clone(),
        );
        assert!(matches!(d, Disposition::Leader(..)));
        assert_eq!(map.lock().unwrap().len(), 1);
    }

    #[test]
    fn second_caller_becomes_follower() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key = ("test.com".to_string(), QueryType::A);

        let _leader = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key.clone(),
        );
        let follower = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key,
        );
        assert!(matches!(follower, Disposition::Follower(_)));
        // Map still has exactly 1 entry — follower subscribes, doesn't insert
        assert_eq!(map.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn leader_broadcast_reaches_follower() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key = ("test.com".to_string(), QueryType::A);

        let leader = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key.clone(),
        );
        let follower = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key,
        );

        let tx = match leader {
            Disposition::Leader(tx) => tx,
            _ => panic!("expected leader"),
        };
        let mut rx = match follower {
            Disposition::Follower(rx) => rx,
            _ => panic!("expected follower"),
        };

        let mut resp = DnsPacket::new();
        resp.header.id = 42;
        resp.answers.push(DnsRecord::A {
            domain: "test.com".into(),
            addr: Ipv4Addr::new(1, 2, 3, 4),
            ttl: 300,
        });
        let _ = tx.send(Some(resp));

        let received = rx.recv().await.unwrap().unwrap();
        assert_eq!(received.header.id, 42);
        assert_eq!(received.answers.len(), 1);
    }

    #[tokio::test]
    async fn leader_none_signals_failure_to_follower() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key = ("test.com".to_string(), QueryType::A);

        let leader = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key.clone(),
        );
        let follower = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key,
        );

        let tx = match leader {
            Disposition::Leader(tx) => tx,
            _ => panic!("expected leader"),
        };
        let mut rx = match follower {
            Disposition::Follower(rx) => rx,
            _ => panic!("expected follower"),
        };

        let _ = tx.send(None);
        assert!(rx.recv().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn multiple_followers_all_receive_via_acquire() {
        let map: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let key = ("multi.com".to_string(), QueryType::A);

        let leader = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key.clone(),
        );
        let f1 = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key.clone(),
        );
        let f2 = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key.clone(),
        );
        let f3 = acquire_inflight(
            &map,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            key,
        );

        let tx = match leader {
            Disposition::Leader(tx) => tx,
            _ => panic!("expected leader"),
        };

        let mut resp = DnsPacket::new();
        resp.answers.push(DnsRecord::A {
            domain: "multi.com".into(),
            addr: Ipv4Addr::new(10, 0, 0, 1),
            ttl: 60,
        });
        let _ = tx.send(Some(resp));

        for f in [f1, f2, f3] {
            let mut rx = match f {
                Disposition::Follower(rx) => rx,
                _ => panic!("expected follower"),
            };
            let r = rx.recv().await.unwrap().unwrap();
            assert_eq!(r.answers.len(), 1);
        }
    }

    // ---- Integration: resolve_coalesced with mock futures ----

    fn mock_response(domain: &str) -> DnsPacket {
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.header.rescode = ResultCode::NOERROR;
        resp.answers.push(DnsRecord::A {
            domain: domain.to_string(),
            addr: Ipv4Addr::new(10, 0, 0, 1),
            ttl: 300,
        });
        resp
    }

    #[tokio::test]
    async fn concurrent_queries_coalesce_to_single_resolution() {
        let inflight = Arc::new(Mutex::new(HashMap::new()));
        let resolve_count = Arc::new(std::sync::atomic::AtomicU32::new(0));

        let mut handles = Vec::new();
        for i in 0..5u16 {
            let count = resolve_count.clone();
            let inf = inflight.clone();
            let key = ("coalesce.test".to_string(), QueryType::A);
            let query = DnsPacket::query(100 + i, "coalesce.test", QueryType::A);
            handles.push(tokio::spawn(async move {
                resolve_coalesced(
                    &inf,
                    unlimited_admission(),
                    &mut QueryAdmission::default(),
                    key,
                    &query,
                    QueryPath::Recursive,
                    || async {
                        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Ok(mock_response("coalesce.test"))
                    },
                )
                .await
            }));
        }

        let mut paths = Vec::new();
        for h in handles {
            let (_, path, _) = h.await.unwrap();
            paths.push(path);
        }

        let actual = resolve_count.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(actual, 1, "expected 1 resolution, got {}", actual);

        let recursive = paths.iter().filter(|p| **p == QueryPath::Recursive).count();
        let coalesced = paths.iter().filter(|p| **p == QueryPath::Coalesced).count();
        assert_eq!(recursive, 1, "expected 1 RECURSIVE, got {}", recursive);
        assert_eq!(coalesced, 4, "expected 4 COALESCED, got {}", coalesced);

        assert!(inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn different_qtypes_not_coalesced() {
        let inflight = Arc::new(Mutex::new(HashMap::new()));
        let resolve_count = Arc::new(std::sync::atomic::AtomicU32::new(0));

        let inf1 = inflight.clone();
        let inf2 = inflight.clone();
        let count1 = resolve_count.clone();
        let count2 = resolve_count.clone();

        let query_a = DnsPacket::query(200, "same.domain", QueryType::A);
        let query_aaaa = DnsPacket::query(201, "same.domain", QueryType::AAAA);

        let h1 = tokio::spawn(async move {
            resolve_coalesced(
                &inf1,
                unlimited_admission(),
                &mut QueryAdmission::default(),
                ("same.domain".to_string(), QueryType::A),
                &query_a,
                QueryPath::Recursive,
                || async {
                    count1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(mock_response("same.domain"))
                },
            )
            .await
        });
        let h2 = tokio::spawn(async move {
            resolve_coalesced(
                &inf2,
                unlimited_admission(),
                &mut QueryAdmission::default(),
                ("same.domain".to_string(), QueryType::AAAA),
                &query_aaaa,
                QueryPath::Recursive,
                || async {
                    count2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    Ok(mock_response("same.domain"))
                },
            )
            .await
        });

        let (_, path1, _) = h1.await.unwrap();
        let (_, path2, _) = h2.await.unwrap();

        let actual = resolve_count.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(actual, 2, "A and AAAA should each resolve, got {}", actual);
        assert_eq!(path1, QueryPath::Recursive);
        assert_eq!(path2, QueryPath::Recursive);

        assert!(inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn inflight_map_cleaned_after_error() {
        let inflight: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let query = DnsPacket::query(300, "will-fail.test", QueryType::A);

        let (_, path, _) = resolve_coalesced(
            &inflight,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            ("will-fail.test".to_string(), QueryType::A),
            &query,
            QueryPath::Recursive,
            || async { Err::<DnsPacket, _>("upstream timeout".into()) },
        )
        .await;

        assert_eq!(path, QueryPath::UpstreamError);
        assert!(inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn follower_gets_servfail_when_leader_fails() {
        let inflight = Arc::new(Mutex::new(HashMap::new()));

        let mut handles = Vec::new();
        for i in 0..3u16 {
            let inf = inflight.clone();
            let query = DnsPacket::query(400 + i, "fail.test", QueryType::A);
            handles.push(tokio::spawn(async move {
                resolve_coalesced(
                    &inf,
                    unlimited_admission(),
                    &mut QueryAdmission::default(),
                    ("fail.test".to_string(), QueryType::A),
                    &query,
                    QueryPath::Recursive,
                    || async {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Err::<DnsPacket, _>("upstream error".into())
                    },
                )
                .await
            }));
        }

        let mut paths = Vec::new();
        for h in handles {
            let (resp, path, _) = h.await.unwrap();
            assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
            assert_eq!(
                resp.questions.len(),
                1,
                "SERVFAIL must echo question section"
            );
            assert_eq!(resp.questions[0].name, "fail.test");
            paths.push(path);
        }

        let errors = paths
            .iter()
            .filter(|p| **p == QueryPath::UpstreamError)
            .count();
        assert_eq!(errors, 3, "all 3 should be UpstreamError, got {}", errors);

        assert!(inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn servfail_leader_includes_question_section() {
        let inflight: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let query = DnsPacket::query(500, "question.test", QueryType::A);

        let (resp, _, _) = resolve_coalesced(
            &inflight,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            ("question.test".to_string(), QueryType::A),
            &query,
            QueryPath::Recursive,
            || async { Err::<DnsPacket, _>("fail".into()) },
        )
        .await;

        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
        assert_eq!(
            resp.questions.len(),
            1,
            "SERVFAIL must echo question section"
        );
        assert_eq!(resp.questions[0].name, "question.test");
        assert_eq!(resp.questions[0].qtype, QueryType::A);
        assert_eq!(resp.header.id, 500);
    }

    #[tokio::test]
    async fn leader_error_preserves_message() {
        let inflight: Mutex<InflightMap> = Mutex::new(HashMap::new());
        let query = DnsPacket::query(700, "err-msg.test", QueryType::A);

        let (_, path, err) = resolve_coalesced(
            &inflight,
            unlimited_admission(),
            &mut QueryAdmission::default(),
            ("err-msg.test".to_string(), QueryType::A),
            &query,
            QueryPath::Recursive,
            || async { Err::<DnsPacket, _>("connection refused by upstream".into()) },
        )
        .await;

        assert_eq!(path, QueryPath::UpstreamError);
        assert_eq!(
            err.as_deref(),
            Some("connection refused by upstream"),
            "error message must be preserved for logging"
        );
    }

    // ---- Full-pipeline resolve_query tests ----

    /// Send a query through the full resolve_query pipeline and return
    /// the parsed response + query path.
    async fn resolve_in_test(
        ctx: &Arc<ServerCtx>,
        domain: &str,
        qtype: QueryType,
    ) -> (DnsPacket, QueryPath) {
        resolve_in_test_with_query(ctx, DnsPacket::query(0xBEEF, domain, qtype)).await
    }

    async fn resolve_in_test_with_query(
        ctx: &Arc<ServerCtx>,
        query: DnsPacket,
    ) -> (DnsPacket, QueryPath) {
        let src: SocketAddr = "127.0.0.1:1234".parse().unwrap();

        let (resp_buf, path) = resolve_query(&query, src, ctx, Transport::Udp)
            .await
            .unwrap();

        let mut resp_parse_buf = BytePacketBuffer::from_bytes(resp_buf.filled());
        let resp = DnsPacket::from_buffer(&mut resp_parse_buf).unwrap();
        (resp, path)
    }

    #[tokio::test]
    async fn special_use_private_ptr_returns_nxdomain() {
        let ctx = Arc::new(crate::testutil::test_ctx().await);
        let (resp, path) =
            resolve_in_test(&ctx, "153.188.168.192.in-addr.arpa", QueryType::PTR).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NXDOMAIN);
    }

    /// The shared range that Tailscale uses, ULA and link-local addresses and
    /// `home.arpa`. A forwarder may know them. The root servers and an ODoH target
    /// do not, so there they stay home, also when the cache is warmed or refreshed.
    #[tokio::test]
    async fn only_a_forwarder_is_asked_for_names_of_the_local_network() {
        let _guard = crate::recursive::lock_udp_state();
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        let (root, asked) = crate::testutil::counting_blackhole_upstream().await;
        ctx.root_hints = vec![root];
        let ctx = Arc::new(ctx);
        for (name, qtype) in [
            ("4.3.100.100.in-addr.arpa", QueryType::PTR),
            ("4.3.20.172.in-addr.arpa", QueryType::PTR),
            ("1.d.f.ip6.arpa", QueryType::PTR),
            ("1.8.e.f.ip6.arpa", QueryType::PTR),
            ("nas.home.arpa", QueryType::A),
            ("home.arpa", QueryType::NS),
            ("d.f.ip6.arpa", QueryType::NS),
            ("8.e.f.ip6.arpa", QueryType::NS),
            ("64.100.in-addr.arpa", QueryType::NS),
            ("nas.home.arpa", QueryType::DS),
        ] {
            let (resp, path) = resolve_in_test(&ctx, name, qtype).await;
            let got = (resp.header.rescode, path);
            assert_eq!(got, (ResultCode::NXDOMAIN, QueryPath::Local), "{name}");
            assert!(refresh_entry(&ctx, name, qtype).await.is_ok(), "{name}");
        }
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        let (_, path) = resolve_in_test(&ctx, "home.arpa", QueryType::DS).await;
        assert_ne!(
            path,
            QueryPath::Local,
            "the DS of a zone is served by its parent"
        );

        for (mode, want) in [
            (UpstreamMode::Forward, QueryPath::Upstream),
            (UpstreamMode::Odoh, QueryPath::Local),
        ] {
            let reply = crate::testutil::noerror_response(vec![]);
            let upstream = crate::testutil::mock_upstream(reply).await;
            let mut ctx = crate::testutil::test_ctx().await;
            ctx.upstream_mode = mode;
            *ctx.upstream_pool.lock().unwrap() =
                UpstreamPool::new(vec![Upstream::Udp(upstream)], vec![]);
            let name = "4.3.100.100.in-addr.arpa";
            let (_, path) = resolve_in_test(&Arc::new(ctx), name, QueryType::PTR).await;
            assert_eq!(path, want, "{}", mode.as_str());
        }
    }

    #[test]
    fn a_list_host_lookup_runs_on_the_given_runtime() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ctx = Arc::new(runtime.block_on(crate::testutil::test_ctx()));
        let resolver = PipelineResolver(ctx, runtime.handle().clone());
        drop(resolver.resolve("lists.test".parse().unwrap()));
        assert_eq!(runtime.metrics().num_alive_tasks(), 1);
    }

    #[tokio::test]
    async fn any_query_refused_with_rfc8482_hinfo() {
        // Upstream would gladly answer ANY; numa must never ask it (RFC 8482).
        let upstream_addr = crate::testutil::mock_upstream(crate::testutil::a_record_response(
            "example.com",
            Ipv4Addr::new(93, 184, 216, 34),
            300,
        ))
        .await;

        let ctx = crate::testutil::test_ctx().await;
        *ctx.upstream_pool.lock().unwrap() =
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "example.com", QueryType::ANY).await;

        assert_eq!(path, QueryPath::Local, "ANY must not reach an upstream");
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 1, "exactly one synthesized HINFO");
        match &resp.answers[0] {
            DnsRecord::UNKNOWN {
                domain,
                qtype: 13,
                data,
                ttl,
            } => {
                assert_eq!(domain, "example.com");
                assert_eq!(
                    data.as_slice(),
                    b"\x07RFC8482\x00",
                    "CPU=\"RFC8482\" OS=\"\""
                );
                assert!(*ttl >= 3600, "cacheable TTL so clients stop re-asking");
            }
            other => panic!("expected HINFO, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn forwarding_rule_overrides_special_use_domain() {
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.header.rescode = ResultCode::NOERROR;
        let upstream_addr = crate::testutil::mock_upstream(resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "168.192.in-addr.arpa".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, path) =
            resolve_in_test(&ctx, "153.188.168.192.in-addr.arpa", QueryType::PTR).await;

        assert_eq!(
            path,
            QueryPath::Forwarded,
            "forwarding rule must take precedence over special-use NXDOMAIN"
        );
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
    }

    #[tokio::test]
    async fn resolver_arpa_is_answered_locally_with_nodata() {
        let upstream_addr = crate::testutil::mock_upstream(crate::testutil::a_record_response(
            "resolver.arpa",
            Ipv4Addr::new(192, 0, 2, 1),
            60,
        ))
        .await;
        let ctx = crate::testutil::test_ctx().await;
        *ctx.upstream_pool.lock().unwrap() =
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]);
        let ctx = Arc::new(ctx);

        for (name, qtype) in [
            ("_dns.resolver.arpa", QueryType::SVCB),
            ("resolver.arpa", QueryType::SOA),
            ("foo.resolver.arpa", QueryType::A),
        ] {
            let (resp, path) = resolve_in_test(&ctx, name, qtype).await;
            assert_eq!(path, QueryPath::Local, "{name} {qtype:?}");
            assert_eq!(resp.header.rescode, ResultCode::NOERROR, "{name} {qtype:?}");
            assert!(resp.answers.is_empty(), "{name} {qtype:?}");
        }
    }

    #[tokio::test]
    async fn ipv4only_arpa_is_answered_by_the_upstream_dns64() {
        let synthesized = "2001:db8:64::c000:aa".parse().unwrap();
        let upstream_addr = crate::testutil::mock_upstream(crate::testutil::aaaa_record_response(
            "ipv4only.arpa",
            synthesized,
            60,
        ))
        .await;
        let ctx = crate::testutil::test_ctx().await;
        *ctx.upstream_pool.lock().unwrap() =
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "ipv4only.arpa", QueryType::AAAA).await;

        assert_eq!(path, QueryPath::Upstream);
        assert!(
            matches!(resp.answers.as_slice(), [DnsRecord::AAAA { addr, .. }] if *addr == synthesized),
            "got {:?}",
            resp.answers
        );
    }

    #[tokio::test]
    async fn pipeline_rebind_strips_private_from_forwarded() {
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.header.rescode = ResultCode::NOERROR;
        resp.answers.push(DnsRecord::A {
            domain: "intranet.evil.test".to_string(),
            addr: "192.168.1.1".parse().unwrap(),
            ttl: 60,
        });
        let upstream_addr = crate::testutil::mock_upstream(resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.rebind = RwLock::new(
            crate::rebind::RebindFilter::new(
                true,
                crate::domain_list::PersistedDomainList::unpersisted(),
                &[],
            )
            .unwrap(),
        );
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "evil.test".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "intranet.evil.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        assert_eq!(
            resp.header.rescode,
            ResultCode::NOERROR,
            "all-stripped is NODATA, not NXDOMAIN"
        );
        assert!(resp.answers.is_empty(), "private answer must be stripped");
    }

    #[tokio::test]
    async fn pipeline_rebind_stats_count_queries_not_records() {
        let mut resp = DnsPacket::new();
        resp.header.response = true;
        resp.header.rescode = ResultCode::NOERROR;
        for last_octet in [1, 2] {
            resp.answers.push(DnsRecord::A {
                domain: "intranet.evil.test".to_string(),
                addr: format!("192.168.1.{last_octet}").parse().unwrap(),
                ttl: 60,
            });
        }
        let upstream_addr = crate::testutil::mock_upstream(resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.rebind = RwLock::new(
            crate::rebind::RebindFilter::new(
                true,
                crate::domain_list::PersistedDomainList::unpersisted(),
                &[],
            )
            .unwrap(),
        );
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "evil.test".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, _) = resolve_in_test(&ctx, "intranet.evil.test", QueryType::A).await;
        assert!(resp.answers.is_empty(), "both private answers stripped");
        assert_eq!(
            ctx.stats.lock().unwrap().snapshot().rebind_stripped,
            1,
            "queries.rebind_stripped counts affected queries, not stripped RRs"
        );
    }

    #[tokio::test]
    async fn pipeline_rebind_leaves_local_override_untouched() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.rebind = RwLock::new(
            crate::rebind::RebindFilter::new(
                true,
                crate::domain_list::PersistedDomainList::unpersisted(),
                &[],
            )
            .unwrap(),
        );
        ctx.overrides
            .write()
            .unwrap()
            .insert_all([OverrideEntry::new("nas.local", "192.168.1.50", 60, None).unwrap()]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "nas.local", QueryType::A).await;
        assert_eq!(
            path,
            QueryPath::Overridden,
            "local path is exempt by gating"
        );
        assert_eq!(
            resp.answers.len(),
            1,
            "override's private IP must not be stripped"
        );
    }

    #[tokio::test]
    async fn pipeline_rebind_leaves_blocklist_sinkhole_untouched() {
        // The Blocked path returns 0.0.0.0, which IS in the default rebind
        // ranges — so the exclusion gate must exempt it, or rebind protection
        // would silently eat ad-blocking.
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.rebind = RwLock::new(
            crate::rebind::RebindFilter::new(
                true,
                crate::domain_list::PersistedDomainList::unpersisted(),
                &[],
            )
            .unwrap(),
        );
        let domains = crate::blocklist::parse_blocklist("ads.tracker.test");
        ctx.blocklist.write().unwrap().swap_domains(domains);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "ads.tracker.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Blocked);
        assert_eq!(resp.answers.len(), 1, "sinkhole answer must survive rebind");
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::UNSPECIFIED),
            other => panic!("expected sinkhole A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_manual_block_routes_through_blocked_path() {
        // #257: domains blocked from the UI must hit the same sinkhole as
        // list-blocked domains — NOT overrides (TTL auto-revert, wrong HTML).
        let ctx = crate::testutil::test_ctx().await;
        ctx.blocklist
            .write()
            .unwrap()
            .add_to_blocklist("manually.blocked.test");
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "manually.blocked.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Blocked);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::UNSPECIFIED),
            other => panic!("expected sinkhole A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_override_takes_precedence() {
        let ctx = crate::testutil::test_ctx().await;
        ctx.overrides
            .write()
            .unwrap()
            .insert_all([OverrideEntry::new("override.test", "1.2.3.4", 60, None).unwrap()]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "override.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Overridden);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 1);
    }

    #[tokio::test]
    async fn pipeline_localhost_resolves_to_loopback() {
        let ctx = Arc::new(crate::testutil::test_ctx().await);

        let (resp, path) = resolve_in_test(&ctx, "localhost", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::LOCALHOST),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_localhost_subdomain_resolves_to_loopback() {
        let ctx = Arc::new(crate::testutil::test_ctx().await);

        let (resp, path) = resolve_in_test(&ctx, "app.localhost", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::LOCALHOST),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_local_zone_returns_configured_record() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::ZoneMap::from_exact(vec![DnsRecord::A {
            domain: "myapp.test".to_string(),
            addr: Ipv4Addr::new(10, 0, 0, 42),
            ttl: 300,
        }]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "myapp.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(10, 0, 0, 42)),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_wildcard_zone_synthesizes_with_qname_owner() {
        use crate::config::build_zone_map;
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = build_zone_map(&[zone("*.pool.ntp.org", "A", "10.20.30.40")]).unwrap();
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "time2.pool.ntp.org", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { domain, addr, .. } => {
                assert_eq!(domain, "time2.pool.ntp.org", "owner must be QNAME");
                assert_eq!(*addr, Ipv4Addr::new(10, 20, 30, 40));
            }
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_wildcard_zone_nodata_does_not_fall_through() {
        // Wildcard parent matched but qtype absent → NOERROR/empty,
        // NOT an upstream lookup. Upstream points at a blackhole, so a
        // fall-through would SERVFAIL after timeout.
        use crate::config::build_zone_map;
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = build_zone_map(&[zone("*.foo", "A", "10.0.0.1")]).unwrap();
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "x.foo", QueryType::AAAA).await;
        assert_eq!(path, QueryPath::Local, "must answer locally, not upstream");
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert!(resp.answers.is_empty(), "NoData must return empty answers");
    }

    #[tokio::test]
    async fn pipeline_zone_txt_parses_in_hickory() {
        let long = "a".repeat(300);
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::build_zone_map(&[zone("home.lan", "TXT", &long)]).unwrap();
        let ctx = Arc::new(ctx);

        let query = DnsPacket::query(0xBEEF, "home.lan", QueryType::TXT);
        let src = "127.0.0.1:1234".parse().unwrap();
        let (wire, _) = resolve_query(&query, src, &ctx, Transport::Tcp)
            .await
            .unwrap();

        let msg = hickory_proto::op::Message::from_vec(wire.filled()).unwrap();
        let hickory_proto::rr::RData::TXT(txt) = &msg.answers[0].data else {
            panic!("expected TXT, got {:?}", msg.answers[0].data);
        };
        let strings: Vec<&[u8]> = txt.txt_data.iter().map(|s| &s[..]).collect();
        assert_eq!(strings, [&long.as_bytes()[..255], &long.as_bytes()[255..]]);
    }

    async fn resolve_hickory_query(
        op_code: hickory_proto::op::OpCode,
        class: hickory_proto::rr::DNSClass,
    ) -> hickory_proto::op::Message {
        use hickory_proto::op::{Message, MessageType, Query};
        use hickory_proto::rr::{Name, RecordType};

        let mut question = Query::query(Name::from_ascii("localhost.").unwrap(), RecordType::A);
        question.query_class = class;
        let mut query = Message::new(0xBEEF, MessageType::Query, op_code);
        query.add_query(question);
        let wire = query.to_vec().unwrap();

        let packet = DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(&wire)).unwrap();
        let ctx = Arc::new(crate::testutil::test_ctx().await);
        let src = "127.0.0.1:1234".parse().unwrap();
        let (reply, _) = resolve_query(&packet, src, &ctx, Transport::Udp)
            .await
            .unwrap();
        Message::from_vec(reply.filled()).unwrap()
    }

    #[tokio::test]
    async fn non_in_class_gets_notimp_with_its_class_echoed() {
        use hickory_proto::op::{OpCode, ResponseCode};
        use hickory_proto::rr::DNSClass;

        let reply = resolve_hickory_query(OpCode::Query, DNSClass::CH).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NotImp);
        assert_eq!(reply.queries[0].query_class, DNSClass::CH);
    }

    #[tokio::test]
    async fn non_query_opcode_gets_notimp_with_its_opcode_echoed() {
        use hickory_proto::op::{OpCode, ResponseCode};
        use hickory_proto::rr::DNSClass;

        let reply = resolve_hickory_query(OpCode::Notify, DNSClass::IN).await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NotImp);
        assert_eq!(reply.metadata.op_code, OpCode::Notify);
    }

    #[tokio::test]
    async fn pipeline_zone_srv_parses_in_hickory() {
        let srv = zone("_sip._tcp.home.lan", "SRV", "10 5 5060 sip.home.lan");
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::build_zone_map(&[srv]).unwrap();
        let ctx = Arc::new(ctx);

        let query = DnsPacket::query(0xBEEF, "_sip._tcp.home.lan", QueryType::SRV);
        let src = "127.0.0.1:1234".parse().unwrap();
        let (wire, _) = resolve_query(&query, src, &ctx, Transport::Udp)
            .await
            .unwrap();

        let msg = hickory_proto::op::Message::from_vec(wire.filled()).unwrap();
        let target = hickory_proto::rr::Name::from_ascii("sip.home.lan.").unwrap();
        assert_eq!(
            msg.answers[0].data,
            hickory_proto::rr::RData::SRV(hickory_proto::rr::rdata::SRV::new(10, 5, 5060, target))
        );
    }

    #[tokio::test]
    async fn pipeline_tld_proxy_resolves_service() {
        let ctx = crate::testutil::test_ctx().await;
        ctx.services.lock().unwrap().insert("grafana", 3000, None);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "grafana.numa", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::LOCALHOST),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    /// Unknown name in the proxy TLD must NXDOMAIN, not silently return
    /// loopback. Returning loopback for unknown `.numa` names is a footgun:
    /// typo'd hostnames and stale references end up routing to the resolver
    /// host instead of failing fast.
    #[tokio::test]
    async fn pipeline_tld_proxy_unknown_returns_nxdomain() {
        let ctx = Arc::new(crate::testutil::test_ctx().await);

        let (resp_a, path_a) = resolve_in_test(&ctx, "no-such-service.numa", QueryType::A).await;
        assert_eq!(path_a, QueryPath::Local);
        assert_eq!(resp_a.header.rescode, ResultCode::NXDOMAIN);
        assert!(resp_a.answers.is_empty());

        let (resp_aaaa, path_aaaa) =
            resolve_in_test(&ctx, "no-such-service.numa", QueryType::AAAA).await;
        assert_eq!(path_aaaa, QueryPath::Local);
        assert_eq!(resp_aaaa.header.rescode, ResultCode::NXDOMAIN);
        assert!(resp_aaaa.answers.is_empty());
    }

    /// `home.example` as the proxy TLD, with `rule_suffix` forwarded to an
    /// upstream that answers `tinyauth.home.example` with 203.0.113.7.
    async fn custom_tld_ctx(rule_suffix: &str) -> ServerCtx {
        let upstream_addr = crate::testutil::mock_upstream(crate::testutil::a_record_response(
            "tinyauth.home.example",
            Ipv4Addr::new(203, 0, 113, 7),
            300,
        ))
        .await;
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.proxy_tld = "home.example".to_string();
        ctx.proxy_tld_suffix = ".home.example".to_string();
        ctx.forwarding_rules = vec![ForwardingRule::new(
            rule_suffix.to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        ctx
    }

    /// Only the config can say a tld is a real domain: a made-up one like `lab`
    /// must not send typos upstream or get back a cacheable NXDOMAIN.
    #[tokio::test]
    async fn pipeline_custom_tld_is_authoritative_by_default() {
        let ctx = Arc::new(custom_tld_ctx("home.example").await);

        let (resp, path) = resolve_in_test(&ctx, "tinyauth.home.example", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NXDOMAIN);
    }

    /// A tld that is a real domain: registered services stay local, and a
    /// forwarding rule answers the rest ahead of the default upstream.
    #[tokio::test]
    async fn pipeline_tld_proxy_unknown_name_honors_forwarding_rule() {
        let mut ctx = custom_tld_ctx("home.example").await;
        ctx.proxy_authoritative = false;
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("grafana", 3000, None, Vec::new());
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "grafana.home.example", QueryType::A).await;
        assert_eq!(path, QueryPath::Local, "registered service must stay local");
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::LOCALHOST),
            other => panic!("expected A record, got {:?}", other),
        }

        let (resp, path) = resolve_in_test(&ctx, "tinyauth.home.example", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(203, 0, 113, 7)),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    /// A tld that is a real domain: numa answers only the names it registered,
    /// and the rest, apex included, resolves like any other name.
    #[tokio::test]
    async fn pipeline_non_authoritative_tld_unknown_name_resolves_upstream() {
        let upstream_addr = crate::testutil::mock_upstream_by_qname(vec![
            (
                "tinyauth.home.example",
                crate::testutil::a_record_response(
                    "tinyauth.home.example",
                    Ipv4Addr::new(203, 0, 113, 7),
                    300,
                ),
            ),
            (
                "home.example",
                crate::testutil::a_record_response(
                    "home.example",
                    Ipv4Addr::new(203, 0, 113, 8),
                    300,
                ),
            ),
        ])
        .await;
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.proxy_tld = "home.example".to_string();
        ctx.proxy_tld_suffix = ".home.example".to_string();
        ctx.proxy_authoritative = false;
        *ctx.upstream_pool.lock().unwrap() =
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]);
        let ctx = Arc::new(ctx);

        for (name, want) in [
            ("tinyauth.home.example", Ipv4Addr::new(203, 0, 113, 7)),
            ("home.example", Ipv4Addr::new(203, 0, 113, 8)),
        ] {
            let (resp, path) = resolve_in_test(&ctx, name, QueryType::A).await;
            assert_eq!(path, QueryPath::Upstream, "{name}");
            match resp.answers.first() {
                Some(DnsRecord::A { addr, .. }) => assert_eq!(*addr, want, "{name}"),
                other => panic!("{name}: expected A record, got {:?}", other),
            }
        }
    }

    /// A tld under a special-use name (`local`, an AD `corp.local`) answers its
    /// services with no forwarding rule; the rest stays special-use.
    #[tokio::test]
    async fn pipeline_special_use_tld_answers_registered_service() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.proxy_tld = "local".to_string();
        ctx.proxy_tld_suffix = ".local".to_string();
        ctx.proxy_authoritative = false;
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("grafana", 3000, None, Vec::new());
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "grafana.local", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        match resp.answers.first() {
            Some(DnsRecord::A { addr, .. }) => assert_eq!(*addr, Ipv4Addr::LOCALHOST),
            other => panic!("expected A record, got {:?}", other),
        }

        let (resp, path) = resolve_in_test(&ctx, "printer.local", QueryType::A).await;
        assert_eq!(
            path,
            QueryPath::Local,
            "unknown .local must not go upstream"
        );
        assert_eq!(resp.header.rescode, ResultCode::NXDOMAIN);
    }

    /// mDNS announcements are unauthenticated, so a LAN peer must not shadow a
    /// public name under a tld that is a real domain.
    #[tokio::test]
    async fn pipeline_non_authoritative_tld_skips_lan_peers() {
        let mut ctx = custom_tld_ctx("tinyauth.home.example").await;
        ctx.proxy_authoritative = false;
        ctx.lan_peers
            .lock()
            .unwrap()
            .update("10.0.0.5".parse().unwrap(), &[("tinyauth".into(), 443)]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "tinyauth.home.example", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(203, 0, 113, 7)),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    /// The API skips its token for `numa.<tld>` from loopback, so a LAN peer
    /// announcing `numa` must not take that name.
    #[tokio::test]
    async fn pipeline_tld_proxy_dashboard_name_beats_lan_peer() {
        let ctx = crate::testutil::test_ctx().await;
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("numa", 5380, None, Vec::new());
        ctx.lan_peers
            .lock()
            .unwrap()
            .update("10.0.0.5".parse().unwrap(), &[("numa".into(), 5380)]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "numa.numa", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::LOCALHOST),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    /// LAN peer with an IPv4 address: A → native v4, AAAA → v4-mapped v6.
    #[tokio::test]
    async fn pipeline_tld_proxy_v4_peer_returns_native_a_and_mapped_aaaa() {
        let ctx = crate::testutil::test_ctx().await;
        ctx.lan_peers
            .lock()
            .unwrap()
            .update("10.0.0.5".parse().unwrap(), &[("kiosk".into(), 8080)]);
        let ctx = Arc::new(ctx);

        let (resp_a, _) = resolve_in_test(&ctx, "kiosk.numa", QueryType::A).await;
        assert_eq!(resp_a.header.rescode, ResultCode::NOERROR);
        match &resp_a.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(10, 0, 0, 5)),
            other => panic!("expected A record, got {:?}", other),
        }

        let (resp_aaaa, _) = resolve_in_test(&ctx, "kiosk.numa", QueryType::AAAA).await;
        assert_eq!(resp_aaaa.header.rescode, ResultCode::NOERROR);
        match &resp_aaaa.answers[0] {
            DnsRecord::AAAA { addr, .. } => {
                assert_eq!(*addr, Ipv4Addr::new(10, 0, 0, 5).to_ipv6_mapped())
            }
            other => panic!("expected AAAA record, got {:?}", other),
        }
    }

    /// LAN peer with only an IPv6 address: AAAA → native v6, A → NODATA
    /// (NOERROR with empty answer section, *not* loopback).
    #[tokio::test]
    async fn pipeline_tld_proxy_v6_only_peer_native_aaaa_nodata_a() {
        let v6: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let ctx = crate::testutil::test_ctx().await;
        ctx.lan_peers
            .lock()
            .unwrap()
            .update(v6.into(), &[("ipv6host".into(), 22)]);
        let ctx = Arc::new(ctx);

        let (resp_aaaa, _) = resolve_in_test(&ctx, "ipv6host.numa", QueryType::AAAA).await;
        assert_eq!(resp_aaaa.header.rescode, ResultCode::NOERROR);
        match &resp_aaaa.answers[0] {
            DnsRecord::AAAA { addr, .. } => assert_eq!(*addr, v6),
            other => panic!("expected AAAA record, got {:?}", other),
        }

        let (resp_a, _) = resolve_in_test(&ctx, "ipv6host.numa", QueryType::A).await;
        assert_eq!(resp_a.header.rescode, ResultCode::NOERROR);
        assert!(
            resp_a.answers.is_empty(),
            "v6-only peer + A query must be NODATA, not loopback"
        );
    }

    #[tokio::test]
    async fn pipeline_filter_aaaa_returns_nodata() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.filter_aaaa = true;
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "example.com", QueryType::AAAA).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert!(resp.answers.is_empty(), "AAAA must be filtered to NODATA");
    }

    #[tokio::test]
    async fn pipeline_filter_aaaa_leaves_a_queries_alone() {
        let upstream_resp =
            crate::testutil::a_record_response("example.com", Ipv4Addr::new(93, 184, 216, 34), 300);
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.filter_aaaa = true;
        ctx.upstream_pool
            .lock()
            .unwrap()
            .set_primary(vec![Upstream::Udp(upstream_addr)]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "example.com", QueryType::A).await;
        assert_eq!(path, QueryPath::Upstream);
        assert_eq!(resp.answers.len(), 1);
    }

    #[tokio::test]
    async fn pipeline_filter_aaaa_respects_override() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.filter_aaaa = true;
        ctx.overrides
            .write()
            .unwrap()
            .insert_all([OverrideEntry::new("v6.test", "2001:db8::1", 60, None).unwrap()]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "v6.test", QueryType::AAAA).await;
        assert_eq!(path, QueryPath::Overridden);
        assert_eq!(resp.answers.len(), 1, "override must win over filter");
    }

    #[tokio::test]
    async fn pipeline_filter_aaaa_strips_ipv6hint_from_https_and_svcb() {
        let alpn = (1, vec![0x02, b'h', b'3']);
        let ech = (5, vec![0xfe, 0x0d, 0x00, 0x2a]);
        let ipv6hint = (
            6,
            vec![
                0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ],
        );
        let rdata = crate::svcb::build_rdata(1, &[], &[alpn.clone(), ech.clone(), ipv6hint]);
        let filtered = crate::svcb::build_rdata(1, &[], &[alpn, ech]);

        let mut pkt = DnsPacket::new();
        pkt.header.response = true;
        pkt.header.rescode = ResultCode::NOERROR;
        pkt.questions.push(crate::question::DnsQuestion::new(
            "hints.test".to_string(),
            QueryType::HTTPS,
        ));
        pkt.answers.push(DnsRecord::UNKNOWN {
            domain: "hints.test".to_string(),
            qtype: 65,
            data: rdata.clone(),
            ttl: 300,
        });

        let mut svcb_pkt = pkt.clone();
        svcb_pkt.questions[0].name = "svc.test".to_string();
        svcb_pkt.questions[0].qtype = QueryType::SVCB;
        if let DnsRecord::UNKNOWN { domain, qtype, .. } = &mut svcb_pkt.answers[0] {
            *domain = "svc.test".to_string();
            *qtype = 64;
        }

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.filter_aaaa = true;
        ctx.cache
            .write()
            .unwrap()
            .insert("hints.test", QueryType::HTTPS, &pkt);
        ctx.cache
            .write()
            .unwrap()
            .insert("svc.test", QueryType::SVCB, &svcb_pkt);
        let ctx = Arc::new(ctx);

        for (name, qtype, label) in [
            ("hints.test", QueryType::HTTPS, "HTTPS"),
            ("svc.test", QueryType::SVCB, "SVCB"),
        ] {
            let (resp, path) = resolve_in_test(&ctx, name, qtype).await;
            assert_eq!(path, QueryPath::Cached, "{label}");
            assert_eq!(resp.answers.len(), 1, "{label}");
            match &resp.answers[0] {
                DnsRecord::UNKNOWN { data, .. } => assert_eq!(data, &filtered, "{label}"),
                other => panic!("{label}: expected UNKNOWN record, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn pipeline_filter_aaaa_preserves_ipv6hint_for_dnssec_clients() {
        // Regression guard for the DO-bit gate in resolve_query: modifying
        // HTTPS rdata invalidates any accompanying RRSIG, so a DO=1 client
        // must receive the record untouched even when filter_aaaa is on.
        let rdata = crate::svcb::build_rdata(
            1,
            &[],
            &[(
                6,
                vec![
                    0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
                ],
            )],
        );

        let mut pkt = DnsPacket::new();
        pkt.header.response = true;
        pkt.header.rescode = ResultCode::NOERROR;
        pkt.questions.push(crate::question::DnsQuestion::new(
            "hints.test".to_string(),
            QueryType::HTTPS,
        ));
        pkt.answers.push(DnsRecord::UNKNOWN {
            domain: "hints.test".to_string(),
            qtype: 65,
            data: rdata.clone(),
            ttl: 300,
        });

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.filter_aaaa = true;
        ctx.cache
            .write()
            .unwrap()
            .insert("hints.test", QueryType::HTTPS, &pkt);
        let ctx = Arc::new(ctx);

        let mut query = DnsPacket::query(0xBEEF, "hints.test", QueryType::HTTPS);
        query.edns = Some(crate::packet::EdnsOpt {
            do_bit: true,
            ..Default::default()
        });
        let (resp, _) = resolve_in_test_with_query(&ctx, query).await;

        match &resp.answers[0] {
            DnsRecord::UNKNOWN { data, .. } => {
                assert_eq!(
                    data, &rdata,
                    "ipv6hint must be preserved for DO-bit clients"
                );
            }
            other => panic!("expected UNKNOWN record, got {:?}", other),
        }
    }

    async fn resolve_from_src(
        ctx: &Arc<ServerCtx>,
        src: SocketAddr,
        domain: &str,
        qtype: QueryType,
    ) -> (DnsPacket, QueryPath) {
        let query = DnsPacket::query(0xBEEF, domain, qtype);
        let (resp_buf, path) = resolve_query(&query, src, ctx, Transport::Udp)
            .await
            .unwrap();
        let mut resp_parse_buf = BytePacketBuffer::from_bytes(resp_buf.filled());
        let resp = DnsPacket::from_buffer(&mut resp_parse_buf).unwrap();
        (resp, path)
    }

    fn ctx_with_policy(
        from: &[&str],
        block: &[&str],
        allow: &[&str],
    ) -> crate::client_policy::ClientPolicySet {
        crate::client_policy::ClientPolicySet::from_configs(&[
            crate::client_policy::ClientPolicyConfig {
                from: from.iter().map(|s| s.to_string()).collect(),
                block: block.iter().map(|s| s.to_string()).collect(),
                allow: allow.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        ])
        .unwrap()
    }

    #[tokio::test]
    async fn pipeline_client_policy_blocks_matching_client() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.client_policy = ctx_with_policy(&["192.168.1.50/32"], &["youtube.com"], &[]);
        let ctx = Arc::new(ctx);

        let blocked_src: SocketAddr = "192.168.1.50:5000".parse().unwrap();
        let (resp, path) = resolve_from_src(&ctx, blocked_src, "m.youtube.com", QueryType::A).await;
        assert_eq!(path, QueryPath::Blocked);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::UNSPECIFIED),
            other => panic!("expected sinkhole A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_client_policy_skips_unmatched_client() {
        // Different client IP — policy must not apply. Falls through to
        // forwarding, so we set up an upstream that confirms the query escaped.
        let upstream_resp =
            crate::testutil::a_record_response("youtube.com", Ipv4Addr::new(8, 8, 8, 8), 60);
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.client_policy = ctx_with_policy(&["192.168.1.50/32"], &["youtube.com"], &[]);
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "youtube.com".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let other_src: SocketAddr = "192.168.1.99:5000".parse().unwrap();
        let (resp, path) = resolve_from_src(&ctx, other_src, "youtube.com", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(8, 8, 8, 8)),
            other => panic!("expected forwarded A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_client_policy_allow_bypasses_global_blocklist() {
        // Domain is in the global blocklist; client has an allow rule for it.
        let upstream_resp =
            crate::testutil::a_record_response("ads.example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        let domains = crate::blocklist::parse_blocklist("ads.example.com");
        ctx.blocklist.write().unwrap().swap_domains(domains);
        ctx.client_policy = ctx_with_policy(&["192.168.1.50"], &[], &["ads.example.com"]);
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "example.com".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let exempt_src: SocketAddr = "192.168.1.50:5000".parse().unwrap();
        let (resp, path) =
            resolve_from_src(&ctx, exempt_src, "ads.example.com", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(1, 2, 3, 4)),
            other => panic!(
                "expected forwarded A record (allow bypass), got {:?}",
                other
            ),
        }
    }

    #[tokio::test]
    async fn pipeline_client_policy_loopback_falls_through_to_global_blocklist() {
        // A policy that would block this domain for 127/8 must NOT trap the
        // local stub resolver — loopback is always passthrough. Global
        // blocklist still applies.
        let mut ctx = crate::testutil::test_ctx().await;
        let domains = crate::blocklist::parse_blocklist("ads.tracker.test");
        ctx.blocklist.write().unwrap().swap_domains(domains);
        ctx.client_policy = ctx_with_policy(&["127.0.0.0/8"], &["unrelated.test"], &[]);
        let ctx = Arc::new(ctx);

        let (_, path) = resolve_in_test(&ctx, "ads.tracker.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Blocked, "global blocklist still applies");
    }

    #[tokio::test]
    async fn pipeline_blocking_exclude_skips_only_the_global_blocklist() {
        let real = Ipv4Addr::new(1, 2, 3, 4);
        let upstream_resp = crate::testutil::a_record_response("ads.example.com", real, 60);
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.blocklist
            .write()
            .unwrap()
            .swap_domains(crate::blocklist::parse_blocklist("ads.example.com"));
        ctx.blocking_exclude = crate::acl::CidrMatcher::from_entries(
            &["192.168.1.0/24".to_string(), "127.0.0.1".to_string()],
            &[],
            "test",
        )
        .unwrap();
        ctx.client_policy = ctx_with_policy(&["192.168.1.0/24"], &["tiktok.example"], &[]);
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "example.com".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let sinkhole = Ipv4Addr::UNSPECIFIED;
        for (src, domain, want) in [
            ("192.168.1.50:5000", "ads.example.com", real),
            ("127.0.0.1:5000", "ads.example.com", real),
            ("10.0.0.5:5000", "ads.example.com", sinkhole),
            ("192.168.1.50:5000", "tiktok.example", sinkhole),
        ] {
            let (resp, _) =
                resolve_from_src(&ctx, src.parse().unwrap(), domain, QueryType::A).await;
            match &resp.answers[0] {
                DnsRecord::A { addr, .. } => assert_eq!(*addr, want, "{src} {domain}"),
                other => panic!("{src} {domain}: expected an A record, got {other:?}"),
            }
        }
    }

    fn ctx_with_aaaa_policy(
        from: &[&str],
        filter_aaaa: Option<bool>,
    ) -> crate::client_policy::ClientPolicySet {
        crate::client_policy::ClientPolicySet::from_configs(&[
            crate::client_policy::ClientPolicyConfig {
                from: from.iter().map(|s| s.to_string()).collect(),
                filter_aaaa,
                ..Default::default()
            },
        ])
        .unwrap()
    }

    #[tokio::test]
    async fn pipeline_per_client_filter_aaaa_strips_for_matched_peer() {
        // Global filter off, but the rule forces it on for this CIDR (#286).
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.filter_aaaa = false;
        ctx.client_policy = ctx_with_aaaa_policy(&["10.210.0.0/16"], Some(true));
        let ctx = Arc::new(ctx);

        let src: SocketAddr = "10.210.0.5:5000".parse().unwrap();
        let (resp, path) = resolve_from_src(&ctx, src, "example.com", QueryType::AAAA).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert!(resp.answers.is_empty(), "matched peer AAAA must be NODATA");
    }

    /// AAAA answers a peer receives when an upstream returns one record, under
    /// the given global flag and single `filter_aaaa` rule. 0 = stripped.
    async fn aaaa_answers(global: bool, rule: &[&str], ovr: Option<bool>, peer: &str) -> usize {
        let upstream_resp = crate::testutil::aaaa_record_response(
            "example.com",
            "2001:db8::1".parse().unwrap(),
            300,
        );
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.filter_aaaa = global;
        ctx.client_policy = ctx_with_aaaa_policy(rule, ovr);
        ctx.upstream_pool
            .lock()
            .unwrap()
            .set_primary(vec![Upstream::Udp(upstream_addr)]);
        let ctx = Arc::new(ctx);

        let src: SocketAddr = peer.parse().unwrap();
        resolve_from_src(&ctx, src, "example.com", QueryType::AAAA)
            .await
            .0
            .answers
            .len()
    }

    #[tokio::test]
    async fn pipeline_per_client_filter_aaaa_spares_unmatched_peer() {
        let n = aaaa_answers(false, &["10.210.0.0/16"], Some(true), "192.168.1.5:5000").await;
        assert_eq!(n, 1, "unmatched peer keeps its AAAA");
    }

    #[tokio::test]
    async fn pipeline_per_client_filter_aaaa_exempts_matched_peer_from_global() {
        // Global filter on, rule carves out a v6-capable subnet (the inverse).
        let n = aaaa_answers(
            true,
            &["2001:db8:cafe::/48"],
            Some(false),
            "[2001:db8:cafe::5]:5000",
        )
        .await;
        assert_eq!(n, 1, "exempt peer keeps its AAAA");
    }

    #[tokio::test]
    async fn pipeline_blocklist_sinkhole() {
        let ctx = crate::testutil::test_ctx().await;
        let domains = crate::blocklist::parse_blocklist("ads.tracker.test");
        ctx.blocklist.write().unwrap().swap_domains(domains);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "ads.tracker.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Blocked);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::UNSPECIFIED),
            other => panic!("expected sinkhole A record, got {:?}", other),
        }
    }

    #[test]
    fn answer_record_picks_family_or_nodata() {
        let v4 = Ipv4Addr::UNSPECIFIED;
        let v6 = Ipv6Addr::UNSPECIFIED;

        assert!(matches!(
            answer_record("x.test", QueryType::A, Some(v4), Some(v6), 60),
            Some(DnsRecord::A { .. })
        ));
        assert!(matches!(
            answer_record("x.test", QueryType::AAAA, Some(v4), Some(v6), 60),
            Some(DnsRecord::AAAA { .. })
        ));
        // Family absent → NODATA (v6-only peer answering an A query).
        assert!(answer_record("x.test", QueryType::A, None, Some(v6), 60).is_none());
        assert!(answer_record("x.test", QueryType::AAAA, Some(v4), None, 60).is_none());
        // Non-address qtype → NODATA regardless of available families.
        assert!(answer_record("x.test", QueryType::HTTPS, Some(v4), Some(v6), 60).is_none());
    }

    #[tokio::test]
    async fn pipeline_blocklist_nodata_for_non_address_qtype() {
        let ctx = crate::testutil::test_ctx().await;
        let domains = crate::blocklist::parse_blocklist("ads.tracker.test");
        ctx.blocklist.write().unwrap().swap_domains(domains);
        let ctx = Arc::new(ctx);

        // Blocked A → 0.0.0.0 sinkhole.
        let (a_resp, a_path) = resolve_in_test(&ctx, "ads.tracker.test", QueryType::A).await;
        assert_eq!(a_path, QueryPath::Blocked);
        match &a_resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::UNSPECIFIED),
            other => panic!("expected sinkhole A record, got {:?}", other),
        }

        // Blocked HTTPS → clean NODATA (NOERROR, empty), not a qtype-mismatched A.
        let (https_resp, https_path) =
            resolve_in_test(&ctx, "ads.tracker.test", QueryType::HTTPS).await;
        assert_eq!(https_path, QueryPath::Blocked);
        assert_eq!(https_resp.header.rescode, ResultCode::NOERROR);
        assert!(https_resp.answers.is_empty());
    }

    #[tokio::test]
    async fn pipeline_cache_hit() {
        let ctx = Arc::new(crate::testutil::test_ctx().await);

        // Pre-populate cache with a response
        let mut pkt = DnsPacket::new();
        pkt.header.response = true;
        pkt.header.rescode = ResultCode::NOERROR;
        pkt.questions.push(crate::question::DnsQuestion::new(
            "cached.test".to_string(),
            QueryType::A,
        ));
        pkt.answers.push(DnsRecord::A {
            domain: "cached.test".to_string(),
            addr: Ipv4Addr::new(5, 5, 5, 5),
            ttl: 3600,
        });
        ctx.cache
            .write()
            .unwrap()
            .insert("cached.test", QueryType::A, &pkt);

        let (resp, path) = resolve_in_test(&ctx, "cached.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Cached);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
    }

    #[tokio::test]
    async fn pipeline_forwarding_returns_upstream_answer() {
        let upstream_resp =
            crate::testutil::a_record_response("internal.corp", Ipv4Addr::new(10, 1, 2, 3), 600);
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "corp".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "internal.corp", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0] {
            DnsRecord::A { domain, addr, .. } => {
                assert_eq!(domain, "internal.corp");
                assert_eq!(*addr, Ipv4Addr::new(10, 1, 2, 3));
            }
            other => panic!("expected A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_forwarding_fails_over_to_second_upstream() {
        let dead = crate::testutil::blackhole_upstream();

        let live_resp =
            crate::testutil::a_record_response("internal.corp", Ipv4Addr::new(10, 9, 9, 9), 600);
        let live = crate::testutil::mock_upstream(live_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "corp".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(dead), Upstream::Udp(live)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "internal.corp", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(10, 9, 9, 9)),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn pipeline_forwarding_malformed_upstream_yields_servfail() {
        // #142: pre-fix, a label byte with reserved high bits 01 was treated
        // as a length and silently consumed up to 191 bytes of garbage. This
        // packet's authority NS record starts with 0x40 (64 + reserved bits) —
        // pre-fix parsed cleanly and returned a bogus NS to the client.
        // Post-fix the parser rejects, surfacing as SERVFAIL.
        let mut wire = vec![
            0x01, 0x00, 0x81, 0x80, // id (patched), flags
            0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // QD=1 NS=1
            0x01, b'x', 0x04, b't', b'e', b's', b't', 0x00, // qname x.test
            0x00, 0x01, 0x00, 0x01, // A IN
            0x40, // authority name length: 64 with reserved bits 01
        ];
        wire.extend(std::iter::repeat_n(b'a', 64)); // 64 bytes of filler label
        wire.extend_from_slice(&[
            0x00, // name terminator
            0x00, 0x02, 0x00, 0x01, // NS IN
            0x00, 0x00, 0x0e, 0x10, // TTL 3600
            0x00, 0x02, 0xc0, 0x0c, // RDLEN=2, rdata = pointer to qname
        ]);

        let upstream_addr = crate::testutil::mock_upstream_raw(wire).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "test".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "x.test", QueryType::A).await;
        assert_eq!(path, QueryPath::UpstreamError);
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
        assert!(resp.answers.is_empty());
    }

    #[tokio::test]
    async fn pipeline_default_pool_reports_upstream_path() {
        let upstream_resp =
            crate::testutil::a_record_response("example.com", Ipv4Addr::new(93, 184, 216, 34), 300);
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let ctx = crate::testutil::test_ctx().await;
        ctx.upstream_pool
            .lock()
            .unwrap()
            .set_primary(vec![Upstream::Udp(upstream_addr)]);
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "example.com", QueryType::A).await;
        assert_eq!(path, QueryPath::Upstream);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 1);
    }

    #[tokio::test]
    async fn refresh_entry_honors_forwarding_rule() {
        let rule_resp =
            crate::testutil::a_record_response("internal.corp", Ipv4Addr::new(10, 0, 0, 42), 300);
        let rule_upstream = crate::testutil::mock_upstream(rule_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "corp".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(rule_upstream)], vec![]),
        )];
        // Default pool points at a blackhole — if the refresh queries it
        // instead of the rule, the test fails because nothing is cached.
        ctx.upstream_pool
            .lock()
            .unwrap()
            .set_primary(vec![Upstream::Udp(crate::testutil::blackhole_upstream())]);
        let ctx = Arc::new(ctx);

        let _ = refresh_entry(&ctx, "internal.corp", QueryType::A).await;

        let cached = ctx
            .cache
            .read()
            .unwrap()
            .lookup("internal.corp", QueryType::A)
            .expect("refresh must populate cache via forwarding rule");
        match &cached.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(10, 0, 0, 42)),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn refresh_entry_prefers_forwarding_rule_over_recursive() {
        let rule_resp =
            crate::testutil::a_record_response("db.internal.corp", Ipv4Addr::new(10, 0, 0, 7), 300);
        let rule_upstream = crate::testutil::mock_upstream(rule_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "corp".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(rule_upstream)], vec![]),
        )];
        // No root_hints — recursion would fail immediately, proving that
        // the rule branch fired instead.
        let ctx = Arc::new(ctx);

        let _ = refresh_entry(&ctx, "db.internal.corp", QueryType::A).await;

        let cached = ctx
            .cache
            .read()
            .unwrap()
            .lookup("db.internal.corp", QueryType::A)
            .expect("recursive-mode refresh must still consult forwarding rules");
        match &cached.answers[0] {
            DnsRecord::A { addr, .. } => assert_eq!(*addr, Ipv4Addr::new(10, 0, 0, 7)),
            other => panic!("expected A record, got {:?}", other),
        }
    }

    /// Authoritative for the single-label name `bogus`, so the walk asks it
    /// directly. Its A answer carries a signature no key verifies; every other
    /// question (the validator's DNSKEY and DS fetches) gets an empty NOERROR.
    async fn bogus_authority(delay: Duration) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1232];
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                let Ok(query) =
                    DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(&buf[..n]))
                else {
                    continue;
                };
                let mut resp = DnsPacket::response_from(&query, ResultCode::NOERROR);
                let asks_for_the_answer = query.questions.first().is_some_and(|q| {
                    q.name.eq_ignore_ascii_case("bogus") && q.qtype == QueryType::A
                });
                if asks_for_the_answer {
                    tokio::time::sleep(delay).await;
                    resp.answers.push(DnsRecord::A {
                        domain: "bogus".into(),
                        addr: Ipv4Addr::new(10, 6, 6, 6),
                        ttl: 300,
                    });
                    resp.answers.push(DnsRecord::RRSIG {
                        domain: "bogus".into(),
                        type_covered: QueryType::A.to_num(),
                        algorithm: 13,
                        labels: 1,
                        original_ttl: 300,
                        expiration: u32::MAX,
                        inception: 0,
                        key_tag: 1,
                        signer_name: "bogus".into(),
                        signature: vec![0; 64],
                        ttl: 300,
                    });
                }
                let mut out = BytePacketBuffer::new();
                if resp.write(&mut out).is_ok() {
                    let _ = sock.send_to(out.filled(), src).await;
                }
            }
        });
        addr
    }

    async fn strict_recursive_ctx(authority: SocketAddr) -> ServerCtx {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        ctx.root_hints = vec![authority];
        ctx.dnssec_enabled = true;
        ctx.dnssec_strict = true;
        ctx
    }

    #[tokio::test]
    async fn validation_drops_answers_off_the_cname_chain() {
        let _guard = crate::recursive::lock_udp_state();
        let mut answer =
            crate::testutil::a_record_response("chain", Ipv4Addr::new(10, 0, 0, 1), 300);
        let junk = crate::testutil::a_record("junk", Ipv4Addr::new(10, 0, 0, 2), 300);
        answer.answers.push(junk);
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        ctx.root_hints = vec![crate::testutil::mock_upstream(answer).await];
        ctx.dnssec_enabled = true;
        let (resp, _) = resolve_in_test(&Arc::new(ctx), "chain", QueryType::A).await;
        let owners: Vec<&str> = resp.answers.iter().map(|r| r.domain()).collect();
        assert_eq!(owners, ["chain"]);
    }

    /// The TTL of a cached name has run out and its server no longer answers.
    #[tokio::test]
    async fn a_failed_refresh_is_not_repeated_for_the_next_client() {
        let _guard = crate::recursive::lock_udp_state();
        let (root, asked) = crate::testutil::counting_blackhole_upstream().await;
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        ctx.root_hints = vec![root];
        let earlier = crate::testutil::a_record_response("old", Ipv4Addr::LOCALHOST, 300);
        ctx.cache
            .get_mut()
            .unwrap()
            .insert("old", QueryType::A, &earlier);
        let stale = Duration::from_secs(301);
        ctx.cache
            .get_mut()
            .unwrap()
            .age_entry("old", QueryType::A, stale);
        let ctx = Arc::new(ctx);

        let mut seen = Vec::new();
        for _ in 0..2 {
            resolve_in_test(&ctx, "old", QueryType::A).await;
            let sent = || asked.load(std::sync::atomic::Ordering::SeqCst);
            seen.push(crate::testutil::wait_until_settled(sent, Duration::from_secs(5)).await);
        }
        assert_eq!(seen[1], seen[0]);
    }

    /// A short TTL runs out again soon after a refresh that worked.
    #[tokio::test]
    async fn a_refresh_that_worked_does_not_hold_back_the_next_one() {
        let answer = crate::testutil::a_record_response("short", Ipv4Addr::LOCALHOST, 300);
        let (upstream, mut asked) = crate::testutil::recording_upstream(answer.clone()).await;
        let ctx = Arc::new(crate::testutil::test_ctx().await);
        ctx.upstream_pool
            .lock()
            .unwrap()
            .set_primary(vec![Upstream::Udp(upstream)]);

        let (mut sent, mut seen) = (0, Vec::new());
        for _ in 0..2 {
            {
                let mut cache = ctx.cache.write().unwrap();
                cache.insert("short", QueryType::A, &answer);
                cache.age_entry("short", QueryType::A, Duration::from_secs(301));
            }
            resolve_in_test(&ctx, "short", QueryType::A).await;
            let count = || {
                while asked.try_recv().is_ok() {
                    sent += 1;
                }
                sent
            };
            seen.push(crate::testutil::wait_until_settled(count, Duration::from_secs(5)).await);
        }
        assert_eq!(seen, [1, 2]);
    }

    #[tokio::test]
    async fn a_refresh_skipped_at_capacity_is_no_failure() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.admission = crate::admission::ResolutionAdmission::new(1);
        let mut held = QueryAdmission::default();
        assert!(held.admit(&ctx.admission), "the only permit");

        assert!(refresh_entry(&ctx, "busy", QueryType::A).await.is_ok());
    }

    #[tokio::test]
    async fn a_failed_recursion_is_cached_for_the_client_but_not_by_a_refresh() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        let ctx = Arc::new(ctx);
        let earlier = crate::testutil::a_record_response("old", Ipv4Addr::LOCALHOST, 300);
        ctx.cache
            .write()
            .unwrap()
            .insert("old", QueryType::A, &earlier);

        refresh_entry(&ctx, "old", QueryType::A).await;
        let (resp, _) = resolve_in_test(&ctx, "new", QueryType::A).await;

        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
        for (name, want) in [("old", ResultCode::NOERROR), ("new", ResultCode::SERVFAIL)] {
            let cached = ctx.cache.read().unwrap().lookup(name, QueryType::A);
            assert_eq!(cached.unwrap().header.rescode, want, "{name}");
        }
    }

    /// On its way the walk caches the NS set of the zone and the glue.
    #[tokio::test]
    async fn a_failed_recursion_is_not_answered_from_the_referral_it_followed() {
        use crate::testutil::{mock_ip, mock_upstream, rcode_server, referral};
        let _guard = crate::recursive::lock_udp_state();
        let lame = mock_ip(rcode_server(ResultCode::REFUSED).await);
        let root = mock_upstream(referral("zone", &[("ns.zone", Some(lame))])).await;
        for (name, qtype) in [("zone", QueryType::NS), ("ns.zone", QueryType::A)] {
            let ctx = Arc::new(strict_recursive_ctx(root).await);
            resolve_in_test(&ctx, name, qtype).await;
            let (resp, path) = resolve_in_test(&ctx, name, qtype).await;
            let got = (resp.header.rescode, path);
            assert_eq!(got, (ResultCode::SERVFAIL, QueryPath::Cached), "{name}");
        }
    }

    /// A referral is no answer (RFC 2181 §5.4.1).
    #[tokio::test]
    async fn a_walk_through_a_zone_leaves_no_answer_for_a_client() {
        use crate::testutil::{mock_ip, mock_upstream, rcode_server, referral};
        let _guard = crate::recursive::lock_udp_state();
        let good = mock_ip(rcode_server(ResultCode::NOERROR).await);
        let root = mock_upstream(referral("zone", &[("ns.zone", Some(good))])).await;
        let ctx = Arc::new(strict_recursive_ctx(root).await);
        resolve_in_test(&ctx, "www.zone", QueryType::A).await;
        let walked = [
            ("zone", QueryType::NS),
            ("ns.zone", QueryType::A),
            (".", QueryType::DNSKEY),
        ];
        for (name, qtype) in walked {
            let (_, path) = resolve_in_test(&ctx, name, qtype).await;
            assert_ne!(path, QueryPath::Cached, "{name}");
        }
    }

    #[tokio::test]
    async fn coalesced_followers_get_the_validated_answer() {
        let _guard = crate::recursive::lock_udp_state();
        let authority = bogus_authority(Duration::from_millis(100)).await;
        let ctx = Arc::new(strict_recursive_ctx(authority).await);

        let queries = (0..4).map(|_| {
            let ctx = Arc::clone(&ctx);
            tokio::spawn(async move { resolve_in_test(&ctx, "bogus", QueryType::A).await })
        });
        let mut paths = Vec::new();
        for result in futures::future::join_all(queries).await {
            let (resp, path) = result.unwrap();
            assert_eq!(
                resp.header.rescode,
                ResultCode::SERVFAIL,
                "{path:?} served an answer strict validation rejects"
            );
            paths.push(path);
        }
        assert!(
            paths.contains(&QueryPath::Coalesced),
            "no query joined the leader: {paths:?}"
        );
    }

    #[tokio::test]
    async fn refresh_entry_lets_nodata_replace_a_removed_record() {
        let _guard = crate::recursive::lock_udp_state();
        let mut nodata = DnsPacket::response_from(
            &DnsPacket::query(0, "gone", QueryType::A),
            ResultCode::NOERROR,
        );
        nodata.authorities.push(DnsRecord::SOA {
            domain: "gone".into(),
            mname: "ns.gone".into(),
            rname: "admin.gone".into(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
            ttl: 300,
        });
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        ctx.root_hints = vec![crate::testutil::mock_upstream(nodata).await];
        let earlier = crate::testutil::a_record_response("gone", Ipv4Addr::new(10, 0, 0, 1), 300);
        ctx.cache
            .write()
            .unwrap()
            .insert("gone", QueryType::A, &earlier);
        let ctx = Arc::new(ctx);

        let _ = refresh_entry(&ctx, "gone", QueryType::A).await;

        let cached = ctx
            .cache
            .read()
            .unwrap()
            .lookup("gone", QueryType::A)
            .unwrap();
        assert!(
            cached.answers.is_empty(),
            "the removed record must not stay servable: {:?}",
            cached.answers
        );
    }

    #[tokio::test]
    async fn refresh_entry_resolves_again_and_validates() {
        let _guard = crate::recursive::lock_udp_state();
        let authority = bogus_authority(Duration::ZERO).await;
        let ctx = Arc::new(strict_recursive_ctx(authority).await);
        let earlier = crate::testutil::a_record_response("bogus", Ipv4Addr::new(10, 0, 0, 1), 300);
        ctx.cache.write().unwrap().insert_with_status(
            "bogus",
            QueryType::A,
            &earlier,
            DnssecStatus::Secure,
        );

        let _ = refresh_entry(&ctx, "bogus", QueryType::A).await;

        let (resp, status, _) = ctx
            .cache
            .read()
            .unwrap()
            .lookup_with_status("bogus", QueryType::A)
            .unwrap();
        assert_eq!(
            status,
            DnssecStatus::Bogus,
            "the refresh must walk again and validate what it gets"
        );
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
    }

    #[test]
    fn serialize_with_fallback_passes_through_valid_response() {
        let query = DnsPacket::query(0x1234, "example.com", QueryType::A);
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.answers.push(DnsRecord::A {
            domain: "example.com".into(),
            addr: Ipv4Addr::new(192, 0, 2, 1),
            ttl: 300,
        });
        let buf =
            serialize_with_fallback(&mut response, &query, "example.com", false, Transport::Udp)
                .unwrap();
        let parsed =
            DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(buf.filled())).unwrap();
        assert_eq!(parsed.header.rescode, ResultCode::NOERROR);
        assert!(!parsed.header.truncated_message);
        assert_eq!(parsed.answers.len(), 1);
    }

    #[test]
    fn serialize_with_fallback_sets_tc_on_buffer_overflow() {
        let query = DnsPacket::query(0x1234, "example.com", QueryType::TXT);
        let mut response = bulky_response(&query, 2 * crate::buffer::BUF_SIZE);
        let buf =
            serialize_with_fallback(&mut response, &query, "example.com", false, Transport::Udp)
                .unwrap();
        let parsed =
            DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(buf.filled())).unwrap();
        assert!(parsed.header.truncated_message, "TC bit must be set");
        assert_eq!(parsed.header.rescode, ResultCode::NOERROR);
    }

    #[test]
    fn serialize_with_fallback_returns_servfail_for_malformed_label() {
        // A >63-byte raw label reaches write_qname → reject as SERVFAIL,
        // not TC (TC would send the client to TCP for the same failure). #142.
        let query = DnsPacket::query(0x1234, "example.com", QueryType::A);
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.answers.push(DnsRecord::A {
            domain: format!("{}.example.com", "a".repeat(64)),
            addr: Ipv4Addr::new(192, 0, 2, 1),
            ttl: 300,
        });
        let buf =
            serialize_with_fallback(&mut response, &query, "example.com", false, Transport::Udp)
                .unwrap();
        let parsed =
            DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(buf.filled())).unwrap();
        assert_eq!(parsed.header.rescode, ResultCode::SERVFAIL);
        assert!(
            !parsed.header.truncated_message,
            "must not set TC for parse errors"
        );
        assert_eq!(
            response.header.rescode,
            ResultCode::SERVFAIL,
            "caller-visible rescode must reflect SERVFAIL for query logging"
        );
    }

    /// Owner pointer to the question, fixed fields, 32 bytes of data.
    const BULKY_RECORD_LEN: usize = 2 + 10 + 32;

    /// ~`bytes` of TXT-as-UNKNOWN answers.
    fn bulky_response(query: &DnsPacket, bytes: usize) -> DnsPacket {
        let mut response = DnsPacket::response_from(query, ResultCode::NOERROR);
        for _ in 0..bytes / BULKY_RECORD_LEN {
            response.answers.push(DnsRecord::UNKNOWN {
                domain: "example.com".into(),
                qtype: QueryType::TXT.to_num(),
                data: vec![0u8; 32],
                ttl: 300,
            });
        }
        response
    }

    fn serialize(query: &DnsPacket, bytes: usize, transport: Transport) -> DnsPacket {
        let mut response = bulky_response(query, bytes);
        let buf =
            serialize_with_fallback(&mut response, query, "example.com", false, transport).unwrap();
        assert!(buf.pos() <= client_udp_budget(query, transport));
        DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(buf.filled())).unwrap()
    }

    fn edns_query(payload: u16) -> DnsPacket {
        let mut query = DnsPacket::query(0x1234, "example.com", QueryType::TXT);
        query.edns = Some(crate::packet::EdnsOpt {
            udp_payload_size: payload,
            ..Default::default()
        });
        query
    }

    // #348: the reply path must honor the client's advertised UDP payload size.
    #[test]
    fn udp_reply_over_512_to_opt_less_client_is_truncated() {
        let query = DnsPacket::query(0x1234, "example.com", QueryType::TXT);
        let parsed = serialize(&query, 800, Transport::Udp);
        assert!(parsed.header.truncated_message);
        assert_eq!(parsed.header.rescode, ResultCode::NOERROR);
        assert!(parsed.answers.is_empty());
        assert!(parsed.edns.is_none(), "no OPT for an OPT-less client");
    }

    // #404: uncompressed, these 8 A records are 587 bytes and truncate for an
    // OPT-less client that cannot retry over TCP.
    #[test]
    fn udp_reply_compresses_repeated_owner_names_under_512() {
        let name = "ocfconnect-shard-eu02-euwest1.samsungiotcloud.com";
        let query = DnsPacket::query(0x1234, name, QueryType::A);
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        for i in 0..8 {
            response.answers.push(DnsRecord::A {
                domain: name.into(),
                addr: Ipv4Addr::new(52, 49, 100, i),
                ttl: 35,
            });
        }
        let buf =
            serialize_with_fallback(&mut response, &query, name, false, Transport::Udp).unwrap();
        assert_eq!(buf.pos(), 12 + 55 + 8 * 16);
        let parsed =
            DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(buf.filled())).unwrap();
        assert!(!parsed.header.truncated_message);
        assert_eq!(parsed.answers.len(), 8);
    }

    // the CNAME target is registered when its RDATA is written, so the A
    // owners that repeat it point back at it instead of at the question.
    #[test]
    fn udp_reply_compresses_owners_repeating_a_cname_target() {
        let target = "edge-shard-eu02-euwest1.akamaiedge-cdn.example.net";
        let query = DnsPacket::query(0x1234, "www.example.com", QueryType::A);
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.answers.push(DnsRecord::CNAME {
            domain: "www.example.com".into(),
            host: target.into(),
            ttl: 35,
        });
        for i in 0..8 {
            response.answers.push(DnsRecord::A {
                domain: target.into(),
                addr: Ipv4Addr::new(52, 49, 100, i),
                ttl: 35,
            });
        }
        let buf = serialize_with_fallback(
            &mut response,
            &query,
            "www.example.com",
            false,
            Transport::Udp,
        )
        .unwrap();
        assert_eq!(buf.pos(), 12 + 21 + (2 + 10 + 52) + 8 * 16);
        let parsed =
            DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(buf.filled())).unwrap();
        assert!(!parsed.header.truncated_message);
        assert_eq!(parsed.answers.len(), 9);
    }

    #[test]
    fn udp_reply_within_advertised_payload_passes() {
        let parsed = serialize(&edns_query(1232), 800, Transport::Udp);
        assert!(!parsed.header.truncated_message);
        assert_eq!(parsed.answers.len(), 800 / BULKY_RECORD_LEN);
    }

    #[test]
    fn udp_reply_over_advertised_payload_is_truncated_and_keeps_opt() {
        let parsed = serialize(&edns_query(512), 800, Transport::Udp);
        assert!(parsed.header.truncated_message);
        assert!(parsed.answers.is_empty());
        assert!(parsed.edns.is_some(), "EDNS client gets an OPT back");
    }

    #[test]
    fn advertised_payload_below_512_is_treated_as_512() {
        let parsed = serialize(&edns_query(100), 400, Transport::Udp);
        assert!(!parsed.header.truncated_message);
    }

    #[test]
    fn advertised_payload_above_1232_is_treated_as_1232() {
        let parsed = serialize(&edns_query(4096), 2000, Transport::Udp);
        assert!(parsed.header.truncated_message);
    }

    #[test]
    fn tcp_reply_ignores_udp_payload_budget() {
        let query = DnsPacket::query(0x1234, "example.com", QueryType::TXT);
        let parsed = serialize(&query, 3000, Transport::Tcp);
        assert!(!parsed.header.truncated_message);
        assert_eq!(parsed.answers.len(), 3000 / BULKY_RECORD_LEN);
    }

    /// #188: cache entries synthesized internally (e.g. NS delegation snapshots)
    /// have no question section and no rd/ra flags. The cache-hit serve path
    /// must restore these from the client query before returning to the wire.
    #[tokio::test]
    async fn cache_hit_restores_question_and_rd_ra_from_client_query() {
        let mut malformed = DnsPacket::new();
        malformed.header.response = true;
        malformed.header.rescode = ResultCode::NOERROR;
        malformed.answers.push(DnsRecord::NS {
            domain: "ikea.com".into(),
            host: "udns1.cscdns.net".into(),
            ttl: 86400,
        });

        let ctx = Arc::new(crate::testutil::test_ctx().await);
        ctx.cache
            .write()
            .unwrap()
            .insert("ikea.com", QueryType::NS, &malformed);

        let (resp, path) = resolve_in_test(&ctx, "ikea.com", QueryType::NS).await;

        assert_eq!(path, QueryPath::Cached);
        assert_eq!(resp.questions.len(), 1);
        assert_eq!(resp.questions[0].name, "ikea.com");
        assert_eq!(resp.questions[0].qtype, QueryType::NS);
        assert!(resp.header.recursion_desired);
        assert!(resp.header.recursion_available);
    }

    // ---- shape_response_for_client unit tests ----

    fn ede_opt_bytes(code: u16) -> Vec<u8> {
        // RFC 8914 OPT body: option-code=15 (EDE), option-length=2, INFO-CODE.
        let mut v = vec![0, 15, 0, 2];
        v.extend_from_slice(&code.to_be_bytes());
        v
    }

    #[test]
    fn shape_clears_ad_for_a_client_that_asked_for_neither_do_nor_ad() {
        // RFC 6840 §5.8: AD belongs only in replies to requestors that set DO
        // or AD. A client that opted out of DNSSEC has no way to act on it,
        // and in forward mode the bit is upstream's claim rather than ours.
        let query = DnsPacket::query(0x1, "example.com", QueryType::A);
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.header.authed_data = true;

        shape_response_for_client(&mut response, &query, false);

        assert!(
            !response.header.authed_data,
            "AD went to a client that asked for neither DO nor AD"
        );
    }

    #[test]
    fn shape_keeps_ad_for_a_client_that_set_only_the_ad_bit() {
        // RFC 6840 §5.7, the query side of the rule: AD=1 with DO=0 is how a
        // client asks for the verdict without wanting the RRSIGs that back it.
        let mut query = DnsPacket::query(0x1, "example.com", QueryType::A);
        query.header.authed_data = true;
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.header.authed_data = true;

        shape_response_for_client(&mut response, &query, false);

        assert!(
            response.header.authed_data,
            "a client that set AD asked for the verdict and must keep it"
        );
    }

    #[test]
    fn shape_keeps_ad_for_a_do_client() {
        let mut query = DnsPacket::query(0x1, "example.com", QueryType::A);
        query.edns = Some(crate::packet::EdnsOpt {
            do_bit: true,
            ..Default::default()
        });
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.header.authed_data = true;

        shape_response_for_client(&mut response, &query, false);

        assert!(response.header.authed_data);
    }

    #[test]
    fn shape_overrides_do_bit_to_match_client() {
        // RFC 4035 §3.2.1: response DO bit reflects the requestor's DO bit.
        let mut query = DnsPacket::query(0x1, "example.com", QueryType::A);
        query.edns = Some(crate::packet::EdnsOpt {
            do_bit: false,
            ..Default::default()
        });
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.edns = Some(crate::packet::EdnsOpt {
            do_bit: true,
            ..Default::default()
        });

        shape_response_for_client(&mut response, &query, false);

        assert!(!response.edns.unwrap().do_bit);
    }

    #[test]
    fn shape_synthesizes_minimal_opt_when_upstream_has_none() {
        // Client opted into EDNS but upstream omitted OPT (local zones,
        // synthesized responses) — emit a minimal OPT so the client sees
        // EDNS in the exchange.
        let mut query = DnsPacket::query(0x1, "example.com", QueryType::A);
        query.edns = Some(crate::packet::EdnsOpt::default());
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        assert!(response.edns.is_none());

        shape_response_for_client(&mut response, &query, false);

        assert!(response.edns.is_some());
    }

    #[test]
    fn shape_strips_dnssec_records_for_non_do_client() {
        let query = DnsPacket::query(0x1, "example.com", QueryType::A);
        let mut response = DnsPacket::response_from(&query, ResultCode::NOERROR);
        response.answers.push(DnsRecord::A {
            domain: "example.com".into(),
            addr: Ipv4Addr::new(192, 0, 2, 1),
            ttl: 300,
        });
        response.answers.push(DnsRecord::RRSIG {
            domain: "example.com".into(),
            type_covered: QueryType::A.to_num(),
            algorithm: 13,
            labels: 2,
            original_ttl: 300,
            expiration: 0,
            inception: 0,
            key_tag: 0,
            signer_name: "example.com".into(),
            signature: vec![],
            ttl: 300,
        });

        shape_response_for_client(&mut response, &query, false);

        assert_eq!(response.answers.len(), 1);
        assert!(matches!(response.answers[0], DnsRecord::A { .. }));
    }

    // ---- Wiring tests: shape_response_for_client must be called by resolve_query ----

    #[tokio::test]
    async fn pipeline_clears_aa_bit_from_forwarded_response() {
        // #192: even when upstream sets aa=1, the client must see aa=0.
        let mut upstream_resp =
            crate::testutil::a_record_response("aa.test", Ipv4Addr::new(1, 2, 3, 4), 60);
        upstream_resp.header.authoritative_answer = true;
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "aa.test".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, path) = resolve_in_test(&ctx, "aa.test", QueryType::A).await;
        assert_eq!(path, QueryPath::Forwarded);
        assert!(
            !resp.header.authoritative_answer,
            "aa bit must be cleared even when upstream set it"
        );
    }

    #[tokio::test]
    async fn pipeline_sets_aa_only_on_names_numa_holds() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::ZoneMap::from_exact(vec![crate::testutil::a_record(
            "git.lab.test",
            Ipv4Addr::new(10, 0, 0, 5),
            60,
        )]);
        ctx.overrides
            .write()
            .unwrap()
            .insert_all([OverrideEntry::new("dev.test", "10.0.0.7", 60, None).unwrap()]);
        ctx.services.lock().unwrap().insert("forgejo", 3000, None);
        ctx.lan_peers
            .lock()
            .unwrap()
            .update("10.0.0.6".parse().unwrap(), &[("peer".into(), 3000)]);
        ctx.blocklist
            .write()
            .unwrap()
            .swap_domains(crate::blocklist::parse_blocklist("ads.test"));
        ctx.filter_aaaa = true;
        let ctx = Arc::new(ctx);

        for (name, qtype, aa) in [
            ("git.lab.test", QueryType::A, true),
            ("git.lab.test", QueryType::AAAA, true),
            ("dev.test", QueryType::A, true),
            ("app.localhost", QueryType::A, true),
            ("forgejo.numa", QueryType::A, true),
            ("peer.numa", QueryType::A, true),
            ("nope.numa", QueryType::A, true),
            ("1.1.168.192.in-addr.arpa", QueryType::PTR, true),
            ("b._dns-sd._udp.8.8.8.8.in-addr.arpa", QueryType::PTR, false),
            ("ads.test", QueryType::A, false),
            ("git.lab.test", QueryType::ANY, false),
            ("v6.test", QueryType::AAAA, false),
        ] {
            let (resp, _) = resolve_in_test(&ctx, name, qtype).await;
            assert_eq!(resp.header.authoritative_answer, aa, "{name} {qtype:?}");
        }
    }

    #[tokio::test]
    async fn pipeline_drops_opt_when_client_sent_none() {
        // #193 / RFC 6891 §6.1.1: client sent no OPT -> response must have none,
        // even if upstream included one.
        let mut upstream_resp =
            crate::testutil::a_record_response("noedns.test", Ipv4Addr::new(1, 2, 3, 4), 60);
        upstream_resp.edns = Some(crate::packet::EdnsOpt::default());
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "noedns.test".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let (resp, _) = resolve_in_test(&ctx, "noedns.test", QueryType::A).await;
        assert!(
            resp.edns.is_none(),
            "client sent no OPT, response must omit OPT"
        );
    }

    #[tokio::test]
    async fn pipeline_preserves_upstream_ede_for_edns_client() {
        // #136 angle: when the client opts into EDNS, upstream's EDE option
        // must survive the full pipeline (serialize -> reparse) so debuggers
        // and validators see *why* a response is empty.
        let ede = ede_opt_bytes(22); // 22 = "No Reachable Authority"
        let mut upstream_resp = DnsPacket::new();
        upstream_resp.header.response = true;
        upstream_resp.header.rescode = ResultCode::NOERROR;
        upstream_resp.edns = Some(crate::packet::EdnsOpt {
            options: ede.clone(),
            ..Default::default()
        });
        let upstream_addr = crate::testutil::mock_upstream(upstream_resp).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "ede.test".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let mut query = DnsPacket::query(0xBEEF, "ede.test", QueryType::A);
        query.edns = Some(crate::packet::EdnsOpt::default());
        let (resp, _) = resolve_in_test_with_query(&ctx, query).await;

        let edns = resp.edns.expect("OPT must reach the client");
        assert_eq!(
            edns.options, ede,
            "EDE option bytes must survive serialize -> reparse"
        );
    }

    #[tokio::test]
    async fn the_upstream_query_does_not_depend_on_the_client() {
        async fn ask(query: DnsPacket) -> (Vec<u8>, DnsPacket) {
            let answer =
                crate::testutil::a_record_response("same.test", Ipv4Addr::new(1, 2, 3, 4), 60);
            let (addr, mut sent) = crate::testutil::recording_upstream(answer).await;
            let ctx = crate::testutil::test_ctx().await;
            *ctx.upstream_pool.lock().unwrap() =
                UpstreamPool::new(vec![Upstream::Udp(addr)], vec![]);
            let (reply, _) = resolve_in_test_with_query(&Arc::new(ctx), query).await;
            (sent.recv().await.unwrap().split_off(2), reply)
        }
        let plain = DnsPacket::query(1, "same.test", QueryType::A);
        let mut shaped = plain.clone();
        shaped.header.id = 2;
        shaped.header.recursion_desired = false;
        shaped.header.checking_disabled = true;
        shaped.edns = Some(crate::packet::EdnsOpt {
            version: 1,
            options: vec![0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8],
            ..Default::default()
        });

        let (plain_sent, _) = ask(plain).await;
        let (shaped_sent, reply) = ask(shaped).await;

        assert_eq!(shaped_sent, plain_sent);
        assert_eq!(reply.header.id, 2);
        assert!(!reply.header.recursion_desired);
        assert!(reply.header.checking_disabled);
    }

    #[tokio::test]
    async fn pipeline_truncated_response_mirrors_client_opt() {
        // RFC 6891 §6.1.1: the OPT-mirror invariant must hold even on the
        // TC-bit rebuild path, which throws the original (shaped) response
        // away and synthesizes a fresh one when serialization overflows.
        let mut ctx = crate::testutil::test_ctx().await;
        let big_record = DnsRecord::UNKNOWN {
            domain: "huge.test".into(),
            qtype: 99,
            data: vec![0u8; 5000], // exceeds the 4096-byte serialization buffer
            ttl: 60,
        };
        ctx.zone_map = crate::config::ZoneMap::from_exact(vec![big_record]);
        let ctx = Arc::new(ctx);

        let mut query = DnsPacket::query(0xBEEF, "huge.test", QueryType::UNKNOWN(99));
        query.edns = Some(crate::packet::EdnsOpt::default());
        let (resp, _) = resolve_in_test_with_query(&ctx, query).await;

        assert!(resp.header.truncated_message, "TC bit must be set");
        assert!(resp.edns.is_some(), "TC response must mirror client's OPT");
    }

    #[tokio::test]
    async fn pipeline_truncated_local_answer_keeps_aa() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::ZoneMap::from_exact(vec![DnsRecord::UNKNOWN {
            domain: "big.test".into(),
            qtype: 99,
            data: vec![0u8; 600],
            ttl: 60,
        }]);
        let ctx = Arc::new(ctx);

        let (resp, _) = resolve_in_test(&ctx, "big.test", QueryType::UNKNOWN(99)).await;

        assert!(resp.header.truncated_message);
        assert!(resp.header.authoritative_answer);
    }

    #[tokio::test]
    async fn pipeline_small_buffer_client_does_not_poison_the_cache() {
        // Forwarding the client's 512-byte budget upstream while adding DO=1
        // asks for DNSSEC records that cannot fit, so upstream answers TC=1
        // with no records. Caching that wire hands the empty answer to every
        // later client — TCP included, where truncation has no meaning and no
        // retry escapes it — until the entry expires (issue #191).
        let big = crate::testutil::noerror_response(vec![DnsRecord::UNKNOWN {
            domain: "big.test".into(),
            qtype: 99,
            data: vec![0u8; 600], // over a 512-byte budget, under 4096
            ttl: 300,
        }]);
        let (upstream_addr, _seen) = crate::testutil::recording_upstream(big).await;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.forwarding_rules = vec![ForwardingRule::new(
            "big.test".to_string(),
            UpstreamPool::new(vec![Upstream::Udp(upstream_addr)], vec![]),
        )];
        let ctx = Arc::new(ctx);

        let mut cramped = DnsPacket::query(0xBEEF, "big.test", QueryType::UNKNOWN(99));
        cramped.edns = Some(crate::packet::EdnsOpt {
            udp_payload_size: 512,
            ..Default::default()
        });
        let _ = resolve_in_test_with_query(&ctx, cramped).await;

        let mut roomy = DnsPacket::query(0xBEF0, "big.test", QueryType::UNKNOWN(99));
        roomy.edns = Some(crate::packet::EdnsOpt::default());
        let (resp, path) = resolve_in_test_with_query(&ctx, roomy).await;

        assert!(
            !resp.header.truncated_message,
            "{path:?} client with a 1232-byte budget got a truncated answer it never asked for"
        );
        assert_eq!(
            resp.answers.len(),
            1,
            "the full answer must survive a small-buffer client touching the same name"
        );
    }

    #[tokio::test]
    async fn handle_query_reply_leaves_provided_socket() {
        let sock_a = Arc::new(UdpListener::bind("127.0.0.1:0").await.unwrap());
        let sock_b = Arc::new(UdpListener::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::ZoneMap::from_exact(vec![DnsRecord::A {
            domain: "multi.test".into(),
            addr: Ipv4Addr::new(10, 0, 0, 1),
            ttl: 60,
        }]);
        let ctx = Arc::new(ctx);

        let query = DnsPacket::query(0xBEEF, "multi.test", QueryType::A);
        let mut tmp = BytePacketBuffer::new();
        query.write(&mut tmp).unwrap();
        let wire = tmp.buf[..tmp.pos].to_vec();

        let mut rbuf = [0u8; 512];
        for (sock, addr) in [(&sock_a, addr_a), (&sock_b, addr_b)] {
            handle_query(
                BytePacketBuffer::from_bytes(&wire),
                client_addr,
                client_addr,
                None,
                &ctx,
                sock,
                Transport::Udp,
            )
            .await
            .unwrap();
            let (_, src) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                client.recv_from(&mut rbuf),
            )
            .await
            .expect("reply within 1s")
            .unwrap();
            assert_eq!(src, addr, "reply must come from the receiving socket");
        }
    }

    // ---- CNAME chase (issue #237) ----

    async fn ctx_with_zone(records: Vec<DnsRecord>) -> ServerCtx {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::ZoneMap::from_exact(records);
        ctx
    }

    #[tokio::test]
    async fn cname_chase_local_to_local_returns_combined_answer() {
        let ctx = Arc::new(
            ctx_with_zone(vec![
                crate::testutil::cname_record("app.example.com", "nas.lan", 60),
                crate::testutil::a_record("nas.lan", Ipv4Addr::new(192, 168, 1, 42), 60),
            ])
            .await,
        );

        let (resp, path) = resolve_in_test(&ctx, "app.example.com", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 2);
        assert!(matches!(&resp.answers[0], DnsRecord::CNAME { host, .. } if host == "nas.lan"));
        assert!(
            matches!(&resp.answers[1], DnsRecord::A { addr, .. } if *addr == Ipv4Addr::new(192, 168, 1, 42))
        );
    }

    #[tokio::test]
    async fn cname_chase_finds_local_target_written_as_typed() {
        let nas = Ipv4Addr::new(192, 168, 1, 42);
        for target in ["nas.lan.", "NAS.lan"] {
            let (upstream, seen) = crate::testutil::counting_blackhole_upstream().await;
            let mut ctx = crate::testutil::test_ctx().await;
            ctx.upstream_pool =
                Mutex::new(UpstreamPool::new(vec![Upstream::Udp(upstream)], vec![]));
            ctx.zone_map = crate::config::build_zone_map(&[
                zone("zone.example.com", "CNAME", target),
                zone("nas.lan", "A", &nas.to_string()),
            ])
            .unwrap();
            ctx.overrides
                .write()
                .unwrap()
                .insert_all(
                    [OverrideEntry::new("override.example.com", target, 60, None).unwrap()],
                );
            let ctx = Arc::new(ctx);

            for qname in ["zone.example.com", "override.example.com"] {
                let (resp, _) = resolve_in_test(&ctx, qname, QueryType::A).await;
                assert!(
                    matches!(&resp.answers[..], [DnsRecord::CNAME { host, .. }, DnsRecord::A { addr, .. }] if host == "nas.lan" && *addr == nas),
                    "{qname} -> {target:?}: {:?}",
                    resp.answers
                );
            }
            assert_eq!(
                seen.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{target:?} leaked upstream"
            );
        }
    }

    #[tokio::test]
    async fn cname_chase_unwritable_target_returns_servfail() {
        let ctx = Arc::new(
            ctx_with_zone(vec![crate::testutil::cname_record(
                "app.test", "x.ab\\", 60,
            )])
            .await,
        );
        let (resp, _) = resolve_in_test(&ctx, "app.test", QueryType::A).await;
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
    }

    #[tokio::test]
    async fn cname_chase_direct_cname_query_does_not_chase() {
        let ctx = Arc::new(
            ctx_with_zone(vec![
                crate::testutil::cname_record("app.example.com", "nas.lan", 60),
                crate::testutil::a_record("nas.lan", Ipv4Addr::new(192, 168, 1, 42), 60),
            ])
            .await,
        );

        let (resp, path) = resolve_in_test(&ctx, "app.example.com", QueryType::CNAME).await;
        assert_eq!(path, QueryPath::Local);
        assert_eq!(resp.answers.len(), 1);
        assert!(matches!(&resp.answers[0], DnsRecord::CNAME { .. }));
    }

    #[tokio::test]
    async fn cname_chase_loop_returns_servfail() {
        let ctx = Arc::new(
            ctx_with_zone(vec![
                crate::testutil::cname_record("a.test", "b.test", 60),
                crate::testutil::cname_record("b.test", "a.test", 60),
            ])
            .await,
        );
        let (resp, _) = resolve_in_test(&ctx, "a.test", QueryType::A).await;
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
    }

    #[tokio::test]
    async fn cname_chase_depth_cap_returns_servfail() {
        let chain: Vec<DnsRecord> = (0..10)
            .map(|i| {
                crate::testutil::cname_record(
                    &format!("n{}.test", i),
                    &format!("n{}.test", i + 1),
                    60,
                )
            })
            .collect();
        let ctx = Arc::new(ctx_with_zone(chain).await);
        let (resp, _) = resolve_in_test(&ctx, "n0.test", QueryType::A).await;
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
    }

    #[tokio::test]
    async fn cname_chase_local_to_upstream_returns_combined() {
        let upstream = crate::testutil::mock_upstream(crate::testutil::a_record_response(
            "public.example.org",
            Ipv4Addr::new(93, 184, 216, 34),
            300,
        ))
        .await;

        let mut ctx = ctx_with_zone(vec![crate::testutil::cname_record(
            "alias.test",
            "public.example.org",
            60,
        )])
        .await;
        ctx.upstream_pool = Mutex::new(crate::forward::UpstreamPool::new(
            vec![crate::forward::Upstream::Udp(upstream)],
            vec![],
        ));
        let ctx = Arc::new(ctx);

        let (resp, _) = resolve_in_test(&ctx, "alias.test", QueryType::A).await;
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 2);
        assert!(
            matches!(&resp.answers[0], DnsRecord::CNAME { host, .. } if host == "public.example.org")
        );
        assert!(
            matches!(&resp.answers[1], DnsRecord::A { addr, .. } if *addr == Ipv4Addr::new(93, 184, 216, 34))
        );
    }

    // A record of the query type off the chain must not end the chase.
    #[tokio::test]
    async fn cname_chase_is_not_ended_by_a_stray_record() {
        let query = DnsPacket::query(0, "alias.example", QueryType::A);
        let mut alias = DnsPacket::response_from(&query, ResultCode::NOERROR);
        alias.answers.push(crate::testutil::cname_record(
            "alias.example",
            "target.example",
            60,
        ));
        alias.answers.push(crate::testutil::a_record(
            "stray.example",
            Ipv4Addr::new(10, 6, 6, 6),
            60,
        ));
        let target =
            crate::testutil::a_record_response("target.example", Ipv4Addr::new(10, 0, 0, 9), 60);
        let upstream = crate::testutil::mock_upstream_by_qname(vec![
            ("alias.example", alias),
            ("target.example", target),
        ])
        .await;
        let ctx = ctx_with_upstream(upstream).await;
        let (resp, _) = resolve_in_test(&ctx, "alias.example", QueryType::A).await;
        let reached = resp
            .answers
            .iter()
            .any(|r| matches!(r, DnsRecord::A { domain, .. } if domain == "target.example"));
        assert!(reached, "{:?}", resp.answers);
    }

    #[tokio::test]
    async fn cname_chase_leaves_a_validated_answer_alone() {
        let mut validated = crate::testutil::noerror_response(vec![crate::testutil::cname_record(
            "alias.test",
            "target.test",
            300,
        )]);
        validated.header.authed_data = true;
        let upstream = crate::testutil::mock_upstream_by_qname(vec![
            ("alias.test", validated),
            (
                "target.test",
                crate::testutil::a_record_response("target.test", Ipv4Addr::new(192, 0, 2, 9), 60),
            ),
        ])
        .await;
        let ctx = ctx_with_upstream(upstream).await;
        let mut query = DnsPacket::query(0xBEEF, "alias.test", QueryType::A);
        query.header.authed_data = true;

        let (resp, _) = resolve_in_test_with_query(&ctx, query).await;
        assert!(resp.header.authed_data);
        assert_eq!(resp.answers.len(), 1, "{:?}", resp.answers);
    }

    #[tokio::test]
    async fn cname_chase_carries_the_denial_of_a_missing_target() {
        let soa = DnsRecord::SOA {
            domain: "test".into(),
            mname: "ns.test".into(),
            rname: "hostmaster.test".into(),
            serial: 1,
            refresh: 7200,
            retry: 3600,
            expire: 1209600,
            minimum: 300,
            ttl: 300,
        };
        let mut nxdomain = crate::testutil::noerror_response(vec![]);
        nxdomain.header.rescode = ResultCode::NXDOMAIN;
        nxdomain.authorities.push(soa.clone());
        let upstream = crate::testutil::mock_upstream_by_qname(vec![
            (
                "alias.test",
                crate::testutil::noerror_response(vec![crate::testutil::cname_record(
                    "alias.test",
                    "gone.test",
                    300,
                )]),
            ),
            ("gone.test", nxdomain),
        ])
        .await;
        let ctx = ctx_with_upstream(upstream).await;

        let (resp, _) = resolve_in_test(&ctx, "alias.test", QueryType::A).await;
        assert_eq!(resp.authorities, vec![soa]);
    }

    async fn ctx_with_upstream(upstream: SocketAddr) -> Arc<ServerCtx> {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_pool = Mutex::new(crate::forward::UpstreamPool::new(
            vec![crate::forward::Upstream::Udp(upstream)],
            vec![],
        ));
        Arc::new(ctx)
    }

    /// A silent first upstream stays first, so the stats must name the
    /// upstream that answered, not the one asked first.
    #[tokio::test]
    async fn stats_count_the_transport_of_the_upstream_that_answered() {
        let answer =
            crate::testutil::a_record_response("hedge.test", Ipv4Addr::new(10, 0, 0, 1), 60);
        let tcp = crate::testutil::udp_tcp_upstream_raw(vec![], to_wire(&answer)).await;
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.hedge_delay = Duration::from_millis(50);
        ctx.upstream_pool = Mutex::new(UpstreamPool::new(
            vec![Upstream::Udp(crate::testutil::blackhole_upstream())],
            vec![Upstream::Tcp(tcp)],
        ));
        let ctx = Arc::new(ctx);

        let (resp, _) = resolve_in_test(&ctx, "hedge.test", QueryType::A).await;
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        let snap = ctx.stats.lock().unwrap().snapshot();
        assert_eq!(
            (snap.upstream_transport_udp, snap.upstream_transport_tcp),
            (0, 1)
        );
    }

    /// Amazon-style NODATA behind a multi-link CNAME chain: the upstream
    /// returns both links in one response, and the sub-query for the
    /// intermediate name re-answers the second link. The chase must not
    /// append it twice — Chrome rejects duplicate CNAMEs as malformed
    /// (eu.primevideo.com regression).
    #[tokio::test]
    async fn cname_chase_multi_link_response_has_no_duplicate_links() {
        let chain = crate::testutil::noerror_response(vec![
            crate::testutil::cname_record("eu.video.test", "tp.video.test", 300),
            crate::testutil::cname_record("tp.video.test", "cdn.example.net", 300),
        ]);
        let tail = crate::testutil::noerror_response(vec![crate::testutil::cname_record(
            "tp.video.test",
            "cdn.example.net",
            300,
        )]);
        let nodata = crate::testutil::noerror_response(vec![]);

        let upstream = crate::testutil::mock_upstream_by_qname(vec![
            ("eu.video.test", chain),
            ("tp.video.test", tail),
            ("cdn.example.net", nodata),
        ])
        .await;
        let ctx = ctx_with_upstream(upstream).await;

        let (resp, _) = resolve_in_test(&ctx, "eu.video.test", QueryType::AAAA).await;
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(
            resp.answers.len(),
            2,
            "chain must appear exactly once: {:?}",
            resp.answers
        );
    }

    /// HTTPS (type 65) answers parse as `DnsRecord::UNKNOWN`, so the chase's
    /// termination check must compare wire type numbers — `UNKNOWN(65)` never
    /// `==` `QueryType::HTTPS`, which kept the chase running past a complete
    /// answer and re-appended the terminal record (eu.primevideo.com
    /// regression, second half).
    #[tokio::test]
    async fn cname_chase_terminates_on_unknown_variant_record_type() {
        let https_terminal = DnsRecord::UNKNOWN {
            domain: "cdn.example.net".to_string(),
            qtype: 65,
            data: vec![0, 1, 0, 0],
            ttl: 300,
        };
        let chain = crate::testutil::noerror_response(vec![
            crate::testutil::cname_record("eu.video.test", "tp.video.test", 300),
            crate::testutil::cname_record("tp.video.test", "cdn.example.net", 300),
            https_terminal.clone(),
        ]);
        let tail = crate::testutil::noerror_response(vec![https_terminal]);

        let upstream = crate::testutil::mock_upstream_by_qname(vec![
            ("eu.video.test", chain),
            ("cdn.example.net", tail),
        ])
        .await;
        let ctx = ctx_with_upstream(upstream).await;

        let (resp, _) = resolve_in_test(&ctx, "eu.video.test", QueryType::HTTPS).await;
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(
            resp.answers.len(),
            3,
            "complete answer must not be chased: {:?}",
            resp.answers
        );
    }

    // ---- DO bit upstream (issue #191) ----

    #[tokio::test]
    async fn refresh_entry_sends_do_bit_upstream() {
        let (addr, mut seen) = crate::testutil::recording_upstream(
            crate::testutil::a_record_response("example.com", Ipv4Addr::new(93, 184, 216, 34), 300),
        )
        .await;
        let ctx = crate::testutil::test_ctx().await;
        *ctx.upstream_pool.lock().unwrap() =
            crate::forward::UpstreamPool::new(vec![crate::forward::Upstream::Udp(addr)], vec![]);

        let _ = refresh_entry(&ctx, "example.com", QueryType::A).await;

        let sent = tokio::time::timeout(std::time::Duration::from_secs(1), seen.recv())
            .await
            .expect("stub upstream saw the refresh query within 1s")
            .unwrap();
        let mut buf = BytePacketBuffer::from_bytes(&sent);
        let outbound = DnsPacket::from_buffer(&mut buf).unwrap();
        assert!(
            outbound.edns.is_some_and(|e| e.do_bit),
            "cache refresh must query upstream with DO=1, or the first background \
             refresh silently downgrades an RRSIG-populated entry (issue #191)"
        );
    }

    // ---- Aggregate resolution admission (P0-1, issue #230) ----

    struct FloodResult {
        /// Concurrent resolutions admitted, from the in-flight map.
        inflight: usize,
        /// Upstream queries those resolutions opened, one per admitted
        /// resolution.
        upstream_queries: usize,
        refused: u64,
    }

    /// Drive `count` concurrent cache-miss resolutions against a blackhole
    /// upstream under a ceiling of `limit`, naming each with `name_for`.
    async fn flood(count: usize, name_for: fn(usize) -> String, limit: usize) -> FloodResult {
        let (upstream, seen) = crate::testutil::counting_blackhole_upstream().await;

        let mut ctx = crate::testutil::test_ctx().await;
        // Long enough that every admitted resolution is still in flight when
        // sampled, so nothing frees a permit and understates the peak.
        ctx.timeout = Duration::from_secs(30);
        ctx.admission = crate::admission::ResolutionAdmission::new(limit);
        let ctx = Arc::new(ctx);
        *ctx.upstream_pool.lock().unwrap() =
            UpstreamPool::new(vec![Upstream::Udp(upstream)], vec![]);

        let tasks: Vec<_> = (0..count)
            .map(|i| {
                let ctx = Arc::clone(&ctx);
                let qname = name_for(i);
                tokio::spawn(async move {
                    resolve_in_test_with_query(&ctx, DnsPacket::query(0xBEEF, &qname, QueryType::A))
                        .await
                })
            })
            .collect();

        // Settle on admitted resolutions, not upstream traffic: a walk against
        // a blackhole keeps retrying long after admission is done.
        let sample_ctx = Arc::clone(&ctx);
        let inflight = crate::testutil::wait_until_settled(
            move || sample_ctx.inflight.lock().unwrap().len(),
            Duration::from_secs(10),
        )
        .await;
        let upstream_queries = seen.load(std::sync::atomic::Ordering::SeqCst);
        let refused = ctx.stats.lock().unwrap().snapshot().refused;

        for t in tasks {
            t.abort();
        }
        FloodResult {
            inflight,
            upstream_queries,
            refused,
        }
    }

    const FLOOD: usize = 300;
    const LIMIT: usize = 32;

    fn distinct_name(i: usize) -> String {
        format!("r{i}.flood.example")
    }

    /// Coalescing only merges equal `(qname, qtype)` keys, so a flood of
    /// *distinct* names walks past it and, without the shared ceiling, buys
    /// one socket, task and walk per name.
    #[tokio::test]
    async fn distinct_name_flood_is_capped_by_admission() {
        let r = flood(FLOOD, distinct_name, LIMIT).await;
        assert_eq!(
            r.inflight, LIMIT,
            "admission must hold concurrent resolutions at the ceiling"
        );
        assert!(
            r.upstream_queries <= LIMIT,
            "a {FLOOD}-name flood opened {} upstream queries against a ceiling of {LIMIT}",
            r.upstream_queries
        );
        assert_eq!(
            r.refused,
            (FLOOD - LIMIT) as u64,
            "every turned-away query must be counted, not silently lost"
        );
    }

    /// The same ceiling on the expensive path: a recursive miss funds a whole
    /// delegation walk plus DNSSEC validation. Saturated up front rather than
    /// by flooding, which would race the walk's retry schedule.
    #[tokio::test]
    async fn recursive_walks_are_charged_to_admission() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.upstream_mode = UpstreamMode::Recursive;
        ctx.root_hints = vec![crate::testutil::blackhole_upstream()];
        ctx.admission = crate::admission::ResolutionAdmission::new(1);
        let ctx = Arc::new(ctx);

        let mut held = QueryAdmission::default();
        assert!(held.admit(&ctx.admission), "the only permit");

        let (resp, path) = resolve_in_test(&ctx, "walk.example", QueryType::A).await;
        assert_eq!(
            path,
            QueryPath::Refused,
            "a delegation walk is remote work and must be charged"
        );
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
        assert_eq!(ctx.stats.lock().unwrap().snapshot().refused, 1);
        drop(held);
    }

    /// The bound the resolver already had, and the reason the flood above is
    /// not vacuous: coalescing must keep working, and must not spend a permit
    /// per follower.
    #[tokio::test]
    async fn identical_name_flood_collapses_to_one_upstream_query() {
        let r = flood(FLOOD, |_| "same.flood.example".to_string(), LIMIT).await;
        assert_eq!(r.inflight, 1, "one key, one in-flight entry");
        assert_eq!(
            r.upstream_queries, 1,
            "followers must not each open an upstream query"
        );
        assert_eq!(r.refused, 0, "followers ride the leader's permit");
    }

    /// The ceiling sits below cache, zones, overrides and the sinkhole on
    /// purpose: charging those turns a flood into an outage for everyone else.
    #[tokio::test]
    async fn saturation_does_not_block_local_or_cached_answers() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.zone_map = crate::config::ZoneMap::from_exact(vec![DnsRecord::A {
            domain: "local.example".into(),
            addr: Ipv4Addr::new(10, 0, 0, 1),
            ttl: 60,
        }]);
        ctx.admission = crate::admission::ResolutionAdmission::new(1);
        ctx.cache.write().unwrap().insert(
            "cached.example",
            QueryType::A,
            &crate::testutil::a_record_response("cached.example", Ipv4Addr::new(10, 0, 0, 2), 300),
        );
        let ctx = Arc::new(ctx);

        let mut held = QueryAdmission::default();
        assert!(held.admit(&ctx.admission), "the only permit");

        let (_, path) = resolve_in_test(&ctx, "local.example", QueryType::A).await;
        assert_eq!(path, QueryPath::Local);
        let (_, path) = resolve_in_test(&ctx, "cached.example", QueryType::A).await;
        assert_eq!(path, QueryPath::Cached);

        let (resp, path) = resolve_in_test(&ctx, "remote.example", QueryType::A).await;
        assert_eq!(path, QueryPath::Refused, "only remote work is charged");
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
        assert_eq!(
            resp.header.id, 0xBEEF,
            "the client must be able to match it"
        );
        drop(held);
    }

    /// A chase that runs out of admission mid-chain is refused whole: keeping
    /// the free first hop's path would answer a UDP query the ceiling means to
    /// drop, and book the refusal as a cache hit.
    #[tokio::test]
    async fn a_refused_cname_target_refuses_the_chain() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.admission = crate::admission::ResolutionAdmission::new(1);
        ctx.cache.write().unwrap().insert(
            "alias.example",
            QueryType::A,
            &crate::testutil::noerror_response(vec![DnsRecord::CNAME {
                domain: "alias.example".into(),
                host: "target.example".into(),
                ttl: 300,
            }]),
        );
        let ctx = Arc::new(ctx);

        let mut held = QueryAdmission::default();
        assert!(held.admit(&ctx.admission), "the only permit");

        let (resp, path) = resolve_in_test(&ctx, "alias.example", QueryType::A).await;
        assert_eq!(
            path,
            QueryPath::Refused,
            "the target lookup was turned away, so the chain was too"
        );
        assert_eq!(resp.header.rescode, ResultCode::SERVFAIL);
        assert!(
            resp.answers.is_empty(),
            "a refusal carries no partial chain"
        );
        assert_eq!(ctx.stats.lock().unwrap().snapshot().refused, 1);
        drop(held);
    }

    /// Answering a refused UDP query would hand a spoofed flood free
    /// reflection capacity exactly when the resolver can least afford it.
    #[tokio::test]
    async fn refused_udp_query_gets_no_reply() {
        let server = Arc::new(UdpListener::bind("127.0.0.1:0").await.unwrap());
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.admission = crate::admission::ResolutionAdmission::new(1);
        let ctx = Arc::new(ctx);
        let mut held = QueryAdmission::default();
        assert!(held.admit(&ctx.admission), "the only permit");

        let query = DnsPacket::query(0xBEEF, "refused.example", QueryType::A);
        let mut tmp = BytePacketBuffer::new();
        query.write(&mut tmp).unwrap();
        let wire = tmp.buf[..tmp.pos].to_vec();

        handle_query(
            BytePacketBuffer::from_bytes(&wire),
            client_addr,
            client_addr,
            None,
            &ctx,
            &server,
            Transport::Udp,
        )
        .await
        .unwrap();

        let mut rbuf = [0u8; 512];
        let got =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut rbuf)).await;
        assert!(got.is_err(), "a refused UDP query must produce no packet");
        drop(held);
    }
}
