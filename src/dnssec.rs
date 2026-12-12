use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use log::{debug, trace};
use ring::digest;
use ring::signature;

use crate::buffer::BytePacketBuffer;
use crate::cache::{DnsCache, DnssecStatus};
use crate::packet::DnsPacket;
use crate::question::QueryType;
use crate::record::DnsRecord;
use crate::recursive::{enclosing_names, follow_cname_links, zone_in_bailiwick};
use crate::srtt::SrttCache;

#[derive(Debug, Default)]
pub struct ValidationStats {
    pub dnskey_cache_hits: u16,
    pub dnskey_fetches: u16,
    pub ds_cache_hits: u16,
    pub ds_fetches: u16,
    pub signature_checks: u16,
    pub upstream_queries: usize,
    pub elapsed_ms: u64,
}

const MAX_CHAIN_DEPTH: u8 = 10;
// KeyTrap (CVE-2023-50387): colliding key tags make RRSIGs x DNSKEYs checks
// quadratic, and each valid signature re-walks its chain. Headroom covers long
// CNAME chains, which re-walk a chain per RRset.
const MAX_SIGNATURE_CHECKS: u16 = 128;

fn signature_budget_spent(stats: &Mutex<ValidationStats>) -> bool {
    stats.lock().unwrap().signature_checks >= MAX_SIGNATURE_CHECKS
}

fn spend_signature_check(stats: &Mutex<ValidationStats>) -> bool {
    let mut stats = stats.lock().unwrap();
    if stats.signature_checks >= MAX_SIGNATURE_CHECKS {
        return false;
    }
    stats.signature_checks += 1;
    true
}

// IANA root zone trust anchor (algorithm 8 RSASHA256, flags 257 = KSK).
// KSK-2024 (tag 38696) became the sole root signer at the 2026-10-11 rollover;
// KSK-2017 (tag 20326) was dropped from the root DNSKEY RRset at the same time.
// Source: https://data.iana.org/root-anchors/root-anchors.xml
const ROOT_KSK_ALGORITHM: u8 = 8;
const ROOT_KSK_FLAGS: u16 = 257;

#[cfg(test)]
const ROOT_KSK_2024_KEY_TAG: u16 = 38696;
// Decoded from base64: AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/c...
const ROOT_KSK_2024_PUBLIC_KEY: &[u8] = &[
    0x03, 0x01, 0x00, 0x01, 0xaf, 0x7a, 0x8d, 0xeb, 0xa4, 0x9d, 0x99, 0x5a, 0x79, 0x2a, 0xef, 0xc8,
    0x02, 0x63, 0xe9, 0x91, 0xef, 0xdb, 0xc8, 0x61, 0x38, 0xa9, 0x31, 0xde, 0xb2, 0xc6, 0x5d, 0x56,
    0x82, 0xea, 0xb5, 0xd3, 0xb0, 0x37, 0x38, 0xe3, 0xdf, 0xdc, 0x89, 0xd9, 0x6d, 0xa6, 0x4c, 0x86,
    0xc0, 0x22, 0x4d, 0x9c, 0xe0, 0x25, 0x14, 0xd2, 0x85, 0xda, 0x30, 0x68, 0xb1, 0x90, 0x54, 0xe5,
    0xe7, 0x87, 0xb2, 0x96, 0x90, 0x58, 0xe9, 0x8e, 0x12, 0x56, 0x6c, 0x8c, 0x80, 0x8c, 0x40, 0xc0,
    0xb7, 0x69, 0xe1, 0xdb, 0x1a, 0x24, 0xa1, 0xbd, 0x9b, 0x31, 0xe3, 0x03, 0x18, 0x4a, 0x31, 0xfc,
    0x7b, 0xb5, 0x6b, 0x85, 0xbb, 0xba, 0x8a, 0xbc, 0x02, 0xcd, 0x50, 0x40, 0xa4, 0x44, 0xa3, 0x6d,
    0x47, 0x69, 0x59, 0x69, 0x84, 0x9e, 0x16, 0xad, 0x85, 0x6b, 0xb5, 0x8e, 0x8f, 0xac, 0x88, 0x55,
    0x22, 0x44, 0x00, 0x31, 0x9b, 0xda, 0xb2, 0x24, 0xd8, 0x3f, 0xc0, 0xe6, 0x6a, 0xab, 0x32, 0xff,
    0x74, 0xbf, 0xea, 0xf0, 0xf9, 0x1c, 0x45, 0x4e, 0x68, 0x50, 0xa1, 0x29, 0x52, 0x07, 0xbb, 0xd4,
    0xcd, 0xde, 0x8f, 0x6f, 0xfb, 0x08, 0xfa, 0xa9, 0x75, 0x5c, 0x2e, 0x32, 0x84, 0xef, 0xa0, 0x1f,
    0x99, 0x39, 0x3e, 0x18, 0x78, 0x6c, 0xb1, 0x32, 0xf1, 0xe6, 0x6e, 0xbc, 0x65, 0x17, 0x31, 0x8e,
    0x1c, 0xe8, 0xa3, 0xb7, 0x33, 0x7e, 0xbb, 0x54, 0xd0, 0x35, 0xab, 0x57, 0xd9, 0x70, 0x6e, 0xcd,
    0x93, 0x50, 0xd4, 0xaf, 0xac, 0xd8, 0x25, 0xe4, 0x3c, 0x86, 0x68, 0xee, 0xce, 0x89, 0x81, 0x9c,
    0xaf, 0x68, 0x17, 0xaf, 0x62, 0xdc, 0x4f, 0xbd, 0x82, 0xf0, 0xe3, 0x3f, 0x66, 0x47, 0xb2, 0xb6,
    0xbd, 0xa1, 0x75, 0xf1, 0x46, 0x07, 0xf5, 0x9f, 0x46, 0x35, 0x45, 0x1e, 0x6b, 0x27, 0xdf, 0x28,
    0x2e, 0xf7, 0x3d, 0x87,
];

static TRUST_ANCHORS: LazyLock<Vec<DnsRecord>> = LazyLock::new(|| {
    vec![DnsRecord::DNSKEY {
        domain: ".".into(),
        flags: ROOT_KSK_FLAGS,
        protocol: 3,
        algorithm: ROOT_KSK_ALGORITHM,
        public_key: ROOT_KSK_2024_PUBLIC_KEY.to_vec(),
        ttl: 172800,
    }]
});

struct ValidationCtx<'a> {
    cache: &'a RwLock<DnsCache>,
    root_hints: &'a [std::net::SocketAddr],
    srtt: &'a RwLock<SrttCache>,
    trust_anchors: &'a [DnsRecord],
    stats: &'a Mutex<ValidationStats>,
}

#[derive(Debug, PartialEq)]
enum RrsetVerdict {
    Verified,
    Insecure,
    Bogus,
}

enum RrsigOutcome {
    Verified,
    ChainInsecure,
    ChainBogus,
    NoMatchingKey,
}

enum KeyOutcome {
    Verified,
    ChainInsecure,
    ChainBogus,
    Skip,
}

/// Top-level validation: verify the DNSSEC chain of trust for a response.
pub async fn validate_response(
    response: &DnsPacket,
    cache: &RwLock<DnsCache>,
    root_hints: &[std::net::SocketAddr],
    srtt: &RwLock<SrttCache>,
) -> (DnssecStatus, ValidationStats) {
    let start = Instant::now();
    let stats = Mutex::new(ValidationStats::default());
    let trust_anchors = &*TRUST_ANCHORS;
    let all_rrsigs = rrsigs_in(response);

    let ctx = ValidationCtx {
        cache,
        root_hints,
        srtt,
        trust_anchors,
        stats: &stats,
    };

    prefetch_signer_dnskeys(&all_rrsigs, &ctx).await;
    let status = response_status(response, &all_rrsigs, &ctx).await;
    finish(start, stats, status)
}

fn rrsigs_in(response: &DnsPacket) -> Vec<&DnsRecord> {
    response
        .answers
        .iter()
        .chain(&response.authorities)
        .chain(&response.resources)
        .filter(|r| matches!(r, DnsRecord::RRSIG { .. }))
        .collect()
}

async fn response_status(
    response: &DnsPacket,
    all_rrsigs: &[&DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> DnssecStatus {
    let rrsets = group_rrsets(&response.answers);
    let mut status = DnssecStatus::Secure;

    for (name, qtype, rrset) in &rrsets {
        let matching_rrsigs = matching_rrsigs_for(all_rrsigs, name, *qtype);
        if matching_rrsigs.is_empty() {
            match unsigned_status(name, *qtype, ctx).await {
                DnssecStatus::Insecure => status = DnssecStatus::Insecure,
                unproven => return unproven,
            }
            continue;
        }
        match verify_rrset(name, *qtype, rrset, &matching_rrsigs, ctx).await {
            RrsetVerdict::Verified => {}
            RrsetVerdict::Insecure => status = DnssecStatus::Insecure,
            RrsetVerdict::Bogus => {
                debug!("dnssec: no valid signature for {} {:?}", name, qtype);
                return DnssecStatus::Bogus;
            }
        }
    }

    let (qname, qtype) = response
        .questions
        .first()
        .map_or(("", QueryType::UNKNOWN(0)), |q| (q.name.as_str(), q.qtype));
    let mut chain = HashSet::from([qname.to_ascii_lowercase()]);
    let Ok(end) = follow_cname_links(response, qname, &mut chain) else {
        return DnssecStatus::Bogus;
    };
    if response.header.rescode == crate::header::ResultCode::NOERROR
        && rrsets
            .iter()
            .any(|(name, t, _)| *t == qtype && chain.contains(name))
    {
        return status;
    }
    // RRSIGs form no RRset, so an answer made of them is not a denial.
    if qtype == QueryType::RRSIG
        && response.header.rescode == crate::header::ResultCode::NOERROR
        && response.answers.iter().any(|r| {
            matches!(r, DnsRecord::RRSIG { .. }) && chain.contains(&r.domain().to_ascii_lowercase())
        })
    {
        return DnssecStatus::Indeterminate;
    }
    let end = end.as_deref().unwrap_or(qname);
    match denial_status(response, end, qtype.to_num(), all_rrsigs, ctx).await {
        DnssecStatus::Secure => status,
        DnssecStatus::Indeterminate => unsigned_status(end, qtype, ctx).await,
        denial => denial,
    }
}

/// RFC 4035 §5.2: unsigned data is Insecure only below a delegation whose
/// signed parent proves it has no usable DS. Anything else is Bogus.
/// A DS skips its own label: it lives in the zone above its cut.
async fn unsigned_status(name: &str, qtype: QueryType, ctx: &ValidationCtx<'_>) -> DnssecStatus {
    let mut names = enclosing_names(name);
    if qtype == QueryType::DS {
        names.pop();
    }
    for child in names {
        let pkt = fetch_ds(child, ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
        match delegation_status(child, &pkt, ctx).await {
            DnssecStatus::Secure => {}
            DnssecStatus::Insecure => return DnssecStatus::Insecure,
            _ => break,
        }
    }
    debug!("dnssec: nothing proves '{}' unsigned", name);
    DnssecStatus::Bogus
}

/// Secure when names at and below `child` stay in a signed zone, Insecure when
/// the parent proves them unsigned, Bogus when its answer proves neither.
async fn delegation_status(child: &str, pkt: &DnsPacket, ctx: &ValidationCtx<'_>) -> DnssecStatus {
    let rrsets = group_rrsets(&pkt.answers);
    let child_ds = rrsets
        .iter()
        .find(|(owner, t, _)| *t == QueryType::DS && owner.eq_ignore_ascii_case(child));
    if let Some((_, _, ds)) = child_ds {
        let signatures = matching_rrsigs_for(&rrsigs_in(pkt), child, QueryType::DS);
        return match verify_rrset(child, QueryType::DS, ds, &signatures, ctx).await {
            RrsetVerdict::Verified if ds.iter().any(|r| is_usable_ds(r)) => DnssecStatus::Secure,
            RrsetVerdict::Bogus => DnssecStatus::Bogus,
            _ => DnssecStatus::Insecure,
        };
    }
    let nodata = pkt.header.rescode == crate::header::ResultCode::NOERROR;
    let ns_denial = validate_denial(&pkt.authorities, child, QueryType::NS.to_num(), false);
    match denial_status(pkt, child, QueryType::DS.to_num(), &rrsigs_in(pkt), ctx).await {
        DnssecStatus::Secure if !nodata => DnssecStatus::Bogus,
        // A delegation lists NS, so a proof that also denies NS shows none.
        DnssecStatus::Secure if ns_denial == DnssecStatus::Secure => DnssecStatus::Secure,
        DnssecStatus::Secure => DnssecStatus::Insecure,
        DnssecStatus::Insecure if !nsec3_over_cap(&pkt.authorities) => DnssecStatus::Insecure,
        _ => DnssecStatus::Bogus,
    }
}

/// NXDOMAIN or NODATA: check the NSEC/NSEC3 proofs in the authority section.
async fn denial_status(
    response: &DnsPacket,
    qname: &str,
    qtype: u16,
    all_rrsigs: &[&DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> DnssecStatus {
    let is_nxdomain = response.header.rescode == crate::header::ResultCode::NXDOMAIN;

    let zone_rrsigs: Vec<&DnsRecord> = match denial_zone(all_rrsigs, qname, qtype) {
        Some(zone) => all_rrsigs
            .iter()
            .copied()
            .filter(|r| {
                matches!(r, DnsRecord::RRSIG { signer_name, .. }
                    if signer_name.eq_ignore_ascii_case(zone))
            })
            .collect(),
        None => Vec::new(),
    };

    match verify_denial_rrsets(&response.authorities, &zone_rrsigs, ctx).await {
        RrsetVerdict::Verified => validate_denial(&response.authorities, qname, qtype, is_nxdomain),
        RrsetVerdict::Insecure => DnssecStatus::Insecure,
        RrsetVerdict::Bogus => DnssecStatus::Bogus,
    }
}

/// The zone that holds QNAME, or for DS the parent, is the closest
/// enclosing signer (Unbound `filter_init`).
fn denial_zone<'a>(all_rrsigs: &[&'a DnsRecord], qname: &str, qtype: u16) -> Option<&'a str> {
    let ds_in_parent = qtype == QueryType::DS.to_num() && !matches!(qname, "" | ".");
    all_rrsigs
        .iter()
        .filter_map(|r| match r {
            DnsRecord::RRSIG { signer_name, .. } => Some(signer_name.as_str()),
            _ => None,
        })
        .filter(|zone| {
            zone_in_bailiwick(qname, zone) && !(ds_in_parent && zone.eq_ignore_ascii_case(qname))
        })
        .max_by_key(|zone| zone.len())
}

fn finish(
    start: Instant,
    stats: Mutex<ValidationStats>,
    status: DnssecStatus,
) -> (DnssecStatus, ValidationStats) {
    let mut s = stats.into_inner().unwrap_or_else(|e| e.into_inner());
    s.elapsed_ms = start.elapsed().as_millis() as u64;
    (status, s)
}

async fn prefetch_signer_dnskeys(all_rrsigs: &[&DnsRecord], ctx: &ValidationCtx<'_>) {
    let mut signer_zones: Vec<String> = Vec::new();
    for r in all_rrsigs {
        if let DnsRecord::RRSIG { signer_name, .. } = r {
            let lower = signer_name.to_lowercase();
            if !signer_zones.contains(&lower) {
                signer_zones.push(lower);
            }
        }
    }
    for zone in &signer_zones {
        fetch_dnskeys(zone, ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
    }
}

fn matching_rrsigs_for<'a>(
    all_rrsigs: &[&'a DnsRecord],
    name: &str,
    qtype: QueryType,
) -> Vec<&'a DnsRecord> {
    all_rrsigs
        .iter()
        .copied()
        .filter(|r| {
            if let DnsRecord::RRSIG {
                domain,
                type_covered,
                signer_name,
                ..
            } = r
            {
                domain.eq_ignore_ascii_case(name)
                    && QueryType::from_num(*type_covered) == qtype
                    && zone_in_bailiwick(name, signer_name)
                    // A DS is signed by the zone above its owner.
                    && !(qtype == QueryType::DS && signer_name.eq_ignore_ascii_case(name))
            } else {
                false
            }
        })
        .collect()
}

async fn verify_rrset(
    name: &str,
    qtype: QueryType,
    rrset: &[&DnsRecord],
    matching_rrsigs: &[&DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> RrsetVerdict {
    for rrsig in matching_rrsigs {
        match try_verify_rrsig(rrsig, name, qtype, rrset, ctx).await {
            RrsigOutcome::Verified => return RrsetVerdict::Verified,
            RrsigOutcome::ChainInsecure => return RrsetVerdict::Insecure,
            RrsigOutcome::ChainBogus => return RrsetVerdict::Bogus,
            RrsigOutcome::NoMatchingKey => continue,
        }
    }

    // No signature verified (e.g. only algorithms we don't implement). They
    // don't matter in a zone the chain proves Insecure (RFC 4035 §5.2).
    let signer = matching_rrsigs
        .iter()
        .filter_map(|r| match r {
            DnsRecord::RRSIG { signer_name, .. } => Some(signer_name.as_str()),
            _ => None,
        })
        .max_by_key(|s| s.len());
    let Some(signer) = signer else {
        return RrsetVerdict::Bogus;
    };
    let dnskey_response =
        fetch_dnskeys(signer, ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
    match signer_chain_status(signer, &dnskey_response, ctx).await {
        DnssecStatus::Insecure => RrsetVerdict::Insecure,
        _ => RrsetVerdict::Bogus,
    }
}

async fn try_verify_rrsig(
    rrsig: &DnsRecord,
    name: &str,
    qtype: QueryType,
    rrset: &[&DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> RrsigOutcome {
    let DnsRecord::RRSIG {
        signer_name,
        key_tag,
        algorithm,
        ..
    } = rrsig
    else {
        return RrsigOutcome::NoMatchingKey;
    };

    let dnskey_response =
        fetch_dnskeys(signer_name, ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
    let dnskeys: Vec<&DnsRecord> = dnskey_response
        .iter()
        .filter(|r| matches!(r, DnsRecord::DNSKEY { .. }))
        .collect();
    if dnskeys.is_empty() {
        trace!("dnssec: no DNSKEY found for signer '{}'", signer_name);
        return RrsigOutcome::NoMatchingKey;
    }

    trace!(
        "dnssec: verifying {} {:?} | signer={} key_tag={} algo={} | {} DNSKEYs available",
        name,
        qtype,
        signer_name,
        key_tag,
        algorithm,
        dnskeys.len()
    );

    for dk in &dnskeys {
        match try_verify_with_key(dk, rrsig, rrset, signer_name, &dnskey_response, ctx).await {
            KeyOutcome::Verified => return RrsigOutcome::Verified,
            KeyOutcome::ChainInsecure => return RrsigOutcome::ChainInsecure,
            KeyOutcome::ChainBogus => return RrsigOutcome::ChainBogus,
            KeyOutcome::Skip => continue,
        }
    }
    RrsigOutcome::NoMatchingKey
}

async fn signer_chain_status(
    signer_name: &str,
    dnskey_response: &[DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> DnssecStatus {
    let status = validate_chain(
        signer_name,
        dnskey_response,
        ctx.cache,
        ctx.root_hints,
        ctx.srtt,
        ctx.trust_anchors,
        0,
        ctx.stats,
    )
    .await;
    trace!("dnssec:   chain_status for '{}': {:?}", signer_name, status);
    status
}

async fn try_verify_with_key(
    dk: &DnsRecord,
    rrsig: &DnsRecord,
    rrset: &[&DnsRecord],
    signer_name: &str,
    dnskey_response: &[DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> KeyOutcome {
    if !rrsig_verified_by(rrsig, dk, rrset, ctx.stats) {
        return KeyOutcome::Skip;
    }

    match signer_chain_status(signer_name, dnskey_response, ctx).await {
        DnssecStatus::Secure => KeyOutcome::Verified,
        DnssecStatus::Insecure => KeyOutcome::ChainInsecure,
        DnssecStatus::Bogus => KeyOutcome::ChainBogus,
        DnssecStatus::Indeterminate => KeyOutcome::Skip,
    }
}

/// Walk the chain of trust from zone DNSKEY up to root trust anchor.
/// `zone_records` contains both DNSKEY and RRSIG records from the DNSKEY response.
#[allow(clippy::too_many_arguments)]
fn validate_chain<'a>(
    zone: &'a str,
    zone_records: &'a [DnsRecord],
    cache: &'a RwLock<DnsCache>,
    root_hints: &'a [std::net::SocketAddr],
    srtt: &'a RwLock<SrttCache>,
    trust_anchors: &'a [DnsRecord],
    depth: u8,
    stats: &'a Mutex<ValidationStats>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = DnssecStatus> + Send + 'a>> {
    Box::pin(async move {
        let zone_dnskeys: Vec<&DnsRecord> = zone_records
            .iter()
            .filter(|r| matches!(r, DnsRecord::DNSKEY { .. }))
            .collect();

        trace!(
            "dnssec: validate_chain zone='{}' depth={} dnskeys={}",
            zone,
            depth,
            zone_dnskeys.len()
        );
        if depth > MAX_CHAIN_DEPTH {
            return DnssecStatus::Indeterminate;
        }
        if signature_budget_spent(stats) {
            return DnssecStatus::Bogus;
        }

        // Root base case: a trust anchor must be present *and* have signed the
        // DNSKEY RRset. Present-but-unsigned is an attack signal → Bogus (fail
        // closed), not a fall-through to the Indeterminate KSK-rollover path.
        let anchor_present = zone_dnskeys
            .iter()
            .any(|dk| trust_anchors.iter().any(|ta| same_dnskey(dk, ta)));
        if anchor_present {
            return if verify_rrset_signed(zone_records, QueryType::DNSKEY, trust_anchors, stats) {
                debug!("dnssec: root DNSKEY signed by trust anchor for '{}'", zone);
                DnssecStatus::Secure
            } else {
                debug!(
                    "dnssec: anchor present but RRset not signed by it: '{}'",
                    zone
                );
                DnssecStatus::Bogus
            };
        }

        // Not a trust anchor — need to verify via parent DS
        if zone == "." || zone.is_empty() {
            log::warn!(
                "dnssec: root zone DNSKEY does not match trust anchor — possible KSK rollover. \
                 Update Numa to get the new root trust anchor."
            );
            return DnssecStatus::Indeterminate;
        }
        let ds_response: Vec<DnsRecord> = fetch_ds(zone, cache, root_hints, srtt, stats)
            .await
            .answers
            .into_iter()
            .filter(|r| r.domain().eq_ignore_ascii_case(zone))
            .collect();
        let ds_records: Vec<&DnsRecord> = ds_response
            .iter()
            .filter(|r| matches!(r, DnsRecord::DS { .. }))
            .collect();

        if ds_records.is_empty() {
            // Nothing here proves the delegation unsigned (no NSEC/NSEC3 check),
            // so an absent DS must not count as Insecure.
            debug!("dnssec: no DS for zone '{}'", zone);
            return DnssecStatus::Indeterminate;
        }

        // RFC 4035 §5.2: a DS RRset naming only algorithms or digests we can't
        // verify leaves no authentication path, so the zone is Insecure. That
        // verdict still waits for the parent to authenticate the DS RRset.
        let has_usable_ds = ds_records.iter().any(|ds| is_usable_ds(ds));
        if has_usable_ds {
            // The RRset must be signed by the *same* KSK the DS commits to,
            // so verify only against DS-matched keys (not any KSK).
            let ds_authenticated_ksks: Vec<DnsRecord> = zone_dnskeys
                .iter()
                .copied()
                .filter(|dk| ds_records.iter().any(|ds| verify_ds(ds, dk, zone)))
                .cloned()
                .collect();
            if ds_authenticated_ksks.is_empty() {
                debug!("dnssec: DS digest mismatch for zone '{}'", zone);
                return DnssecStatus::Bogus;
            }
            if !verify_rrset_signed(
                zone_records,
                QueryType::DNSKEY,
                &ds_authenticated_ksks,
                stats,
            ) {
                debug!(
                    "dnssec: DNSKEY RRset not signed by a DS-matched KSK: '{}'",
                    zone
                );
                return DnssecStatus::Bogus;
            }
        }

        // The parent is the zone above whose signature over the DS verifies, not
        // always one label up. An insecure parent leaves the zone Insecure.
        let ds_sigs: Vec<&DnsRecord> = ds_response.iter().collect();
        for rrsig in matching_rrsigs_for(&ds_sigs, zone, QueryType::DS) {
            let DnsRecord::RRSIG {
                signer_name: parent,
                ..
            } = rrsig
            else {
                continue;
            };
            let parent_records = fetch_dnskeys(parent, cache, root_hints, srtt, stats).await;
            let parent_status = validate_chain(
                parent,
                &parent_records,
                cache,
                root_hints,
                srtt,
                trust_anchors,
                depth + 1,
                stats,
            )
            .await;
            match parent_status {
                DnssecStatus::Insecure => return DnssecStatus::Insecure,
                DnssecStatus::Secure => {}
                _ => continue,
            }
            // A digest match alone lets a forged DS endorse an attacker's KSK.
            if parent_records
                .iter()
                .any(|dk| rrsig_verified_by(rrsig, dk, &ds_records, stats))
            {
                return if has_usable_ds {
                    DnssecStatus::Secure
                } else {
                    DnssecStatus::Insecure
                };
            }
        }
        debug!(
            "dnssec: no parent signature over the DS of '{}' verifies",
            zone
        );
        DnssecStatus::Bogus
    })
}

/// Same DNSKEY identity (algorithm + public key); flags/protocol are not part
/// of key identity, so a tag comparison would be redundant.
fn same_dnskey(a: &DnsRecord, b: &DnsRecord) -> bool {
    matches!(
        (a, b),
        (
            DnsRecord::DNSKEY { algorithm: aa, public_key: ak, .. },
            DnsRecord::DNSKEY { algorithm: ba, public_key: bk, .. },
        ) if aa == ba && ak == bk
    )
}

/// The chain's single signature gate: does `dk` make a time-valid RRSIG `rrsig`
/// over `rrset`? Matches algorithm + key tag, checks validity window, then
/// verifies the signature over the canonical RRset bytes.
fn rrsig_verified_by(
    rrsig: &DnsRecord,
    dk: &DnsRecord,
    rrset: &[&DnsRecord],
    stats: &Mutex<ValidationStats>,
) -> bool {
    let (
        DnsRecord::RRSIG {
            algorithm,
            key_tag,
            expiration,
            inception,
            signature,
            ..
        },
        DnsRecord::DNSKEY {
            flags,
            protocol,
            algorithm: dk_algo,
            public_key,
            ..
        },
    ) = (rrsig, dk)
    else {
        return false;
    };
    if dk_algo != algorithm
        || compute_key_tag(*flags, *protocol, *dk_algo, public_key) != *key_tag
        || !is_rrsig_time_valid(*expiration, *inception)
        || !spend_signature_check(stats)
    {
        return false;
    }
    build_signed_data(rrsig, rrset)
        .is_some_and(|data| verify_signature(*algorithm, public_key, &data, signature))
}

/// Does the `rrset_type` RRset in `records` carry an RRSIG made by one of
/// `signing_keys` (which the caller must already trust)? Callers pass the
/// specific authenticated key(s) — the trust anchor for the root DNSKEY, or the
/// DS-matched KSKs for a child — so a signer the chain never committed to cannot
/// satisfy the check.
fn verify_rrset_signed(
    records: &[DnsRecord],
    rrset_type: QueryType,
    signing_keys: &[DnsRecord],
    stats: &Mutex<ValidationStats>,
) -> bool {
    let rrset: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| r.query_type() == rrset_type)
        .collect();
    if rrset.is_empty() {
        return false;
    }
    records.iter().any(|r| {
        matches!(r, DnsRecord::RRSIG { type_covered, .. }
            if QueryType::from_num(*type_covered) == rrset_type)
            && signing_keys
                .iter()
                .any(|dk| rrsig_verified_by(r, dk, &rrset, stats))
    })
}

// -- Fetching helpers --

/// Fetch DNSKEY response for a zone. Returns all answer records (DNSKEY + RRSIG)
/// so the caller can verify the DNSKEY RRset is self-signed.
async fn fetch_dnskeys(
    zone: &str,
    cache: &RwLock<DnsCache>,
    root_hints: &[std::net::SocketAddr],
    srtt: &RwLock<SrttCache>,
    stats: &Mutex<ValidationStats>,
) -> Vec<DnsRecord> {
    if signature_budget_spent(stats) {
        return Vec::new();
    }
    if let Some(pkt) = cache.read().unwrap().lookup(zone, QueryType::DNSKEY) {
        stats.lock().unwrap().dnskey_cache_hits += 1;
        trace!(
            "dnssec: fetch_dnskeys('{}') cache hit — {} records",
            zone,
            pkt.answers.len()
        );
        return pkt.answers;
    }

    trace!("dnssec: fetch_dnskeys('{}') cache miss — resolving", zone);
    stats.lock().unwrap().dnskey_fetches += 1;
    resolve_for_validation(zone, QueryType::DNSKEY, cache, root_hints, srtt, stats)
        .await
        .map_or_else(Vec::new, |pkt| pkt.answers)
}

// Validation fetches run one at a time, so carrying the spent count from one
// to the next gives the whole validation a single query budget.
async fn resolve_for_validation(
    name: &str,
    qtype: QueryType,
    cache: &RwLock<DnsCache>,
    root_hints: &[std::net::SocketAddr],
    srtt: &RwLock<SrttCache>,
    stats: &Mutex<ValidationStats>,
) -> Option<DnsPacket> {
    let spent = std::sync::atomic::AtomicUsize::new(stats.lock().unwrap().upstream_queries);
    let resolved =
        crate::recursive::resolve_iterative(name, qtype, cache, root_hints, srtt, 0, 0, &spent)
            .await;
    stats.lock().unwrap().upstream_queries = spent.into_inner();
    let pkt = resolved.ok()?;
    cache.write().unwrap().insert(name, qtype, &pkt);
    Some(pkt)
}

async fn fetch_ds(
    child: &str,
    cache: &RwLock<DnsCache>,
    root_hints: &[std::net::SocketAddr],
    srtt: &RwLock<SrttCache>,
    stats: &Mutex<ValidationStats>,
) -> DnsPacket {
    if signature_budget_spent(stats) {
        return DnsPacket::new();
    }
    if let Some(pkt) = cache.read().unwrap().lookup(child, QueryType::DS) {
        stats.lock().unwrap().ds_cache_hits += 1;
        return pkt;
    }

    stats.lock().unwrap().ds_fetches += 1;
    resolve_for_validation(child, QueryType::DS, cache, root_hints, srtt, stats)
        .await
        .unwrap_or_default()
}

// -- Crypto primitives --

pub fn compute_key_tag(flags: u16, protocol: u8, algorithm: u8, public_key: &[u8]) -> u16 {
    // RFC 4034 Appendix B: sum all 16-bit words of DNSKEY RDATA
    let mut rdata = Vec::with_capacity(4 + public_key.len());
    rdata.push((flags >> 8) as u8);
    rdata.push((flags & 0xFF) as u8);
    rdata.push(protocol);
    rdata.push(algorithm);
    rdata.extend_from_slice(public_key);

    let mut ac: u32 = 0;
    for (i, &byte) in rdata.iter().enumerate() {
        if i % 2 == 0 {
            ac += (byte as u32) << 8;
        } else {
            ac += byte as u32;
        }
    }
    ac += (ac >> 16) & 0xFFFF;
    (ac & 0xFFFF) as u16
}

pub fn verify_signature(algorithm: u8, public_key: &[u8], signed_data: &[u8], sig: &[u8]) -> bool {
    // Most TLD ZSKs are 1024 or 1280 bits, which RFC 5702 permits. ring's
    // default 2048-bit RSA floor would read their valid signatures as Bogus.
    match algorithm {
        8 => verify_rsa(
            &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            public_key,
            signed_data,
            sig,
        ),
        10 => verify_rsa(
            &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            public_key,
            signed_data,
            sig,
        ),
        13 => verify_ecdsa(
            &signature::ECDSA_P256_SHA256_FIXED,
            public_key,
            signed_data,
            sig,
        ),
        14 => verify_ecdsa(
            &signature::ECDSA_P384_SHA384_FIXED,
            public_key,
            signed_data,
            sig,
        ),
        15 => verify_ed25519(public_key, signed_data, sig),
        _ => {
            debug!("dnssec: unsupported algorithm {}", algorithm);
            false
        }
    }
}

fn verify_rsa(
    alg: &'static signature::RsaParameters,
    public_key: &[u8],
    signed_data: &[u8],
    sig: &[u8],
) -> bool {
    let der = match rsa_dnskey_to_der(public_key) {
        Some(d) => d,
        None => return false,
    };
    let key = signature::UnparsedPublicKey::new(alg, &der);
    key.verify(signed_data, sig).is_ok()
}

/// DNSSEC carries ECDSA keys and signatures as raw x||y and r||s (RFC 6605).
fn verify_ecdsa(
    alg: &'static signature::EcdsaVerificationAlgorithm,
    public_key: &[u8],
    signed_data: &[u8],
    sig: &[u8],
) -> bool {
    let mut uncompressed = Vec::with_capacity(1 + public_key.len());
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(public_key);

    let key = signature::UnparsedPublicKey::new(alg, &uncompressed);
    key.verify(signed_data, sig).is_ok()
}

fn verify_ed25519(public_key: &[u8], signed_data: &[u8], sig: &[u8]) -> bool {
    if public_key.len() != 32 || sig.len() != 64 {
        return false;
    }
    let key = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
    key.verify(signed_data, sig).is_ok()
}

/// Convert RFC 3110 RSA public key to DER-encoded RSAPublicKey (PKCS#1)
fn rsa_dnskey_to_der(public_key: &[u8]) -> Option<Vec<u8>> {
    if public_key.is_empty() {
        return None;
    }

    // RFC 3110: first byte is exponent length (if non-zero) or 0 followed by 2-byte length
    let (exp_len, exp_start) = if public_key[0] == 0 {
        if public_key.len() < 3 {
            return None;
        }
        let len = u16::from_be_bytes([public_key[1], public_key[2]]) as usize;
        (len, 3)
    } else {
        (public_key[0] as usize, 1)
    };

    if public_key.len() < exp_start + exp_len {
        return None;
    }

    let exponent = &public_key[exp_start..exp_start + exp_len];
    let modulus = &public_key[exp_start + exp_len..];

    if modulus.is_empty() {
        return None;
    }

    // Build ASN.1 DER: SEQUENCE { INTEGER modulus, INTEGER exponent }
    let mod_der = asn1_integer(modulus);
    let exp_der = asn1_integer(exponent);

    let seq_content_len = mod_der.len() + exp_der.len();
    let mut der = Vec::with_capacity(4 + seq_content_len);
    der.push(0x30); // SEQUENCE tag
    der.extend(asn1_length(seq_content_len));
    der.extend(&mod_der);
    der.extend(&exp_der);

    Some(der)
}

fn asn1_integer(bytes: &[u8]) -> Vec<u8> {
    // Strip leading zeros but keep at least one byte
    let stripped = match bytes.iter().position(|&b| b != 0) {
        Some(pos) => &bytes[pos..],
        None => &[0],
    };

    // Add leading zero if high bit set (to keep it positive)
    let needs_pad = stripped[0] & 0x80 != 0;
    let len = stripped.len() + if needs_pad { 1 } else { 0 };

    let mut result = Vec::with_capacity(2 + len);
    result.push(0x02); // INTEGER tag
    result.extend(asn1_length(len));
    if needs_pad {
        result.push(0x00);
    }
    result.extend(stripped);
    result
}

fn asn1_length(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

/// A DS we can follow: `verify_signature` implements its algorithm and
/// `verify_ds` its digest type.
fn is_usable_ds(ds: &DnsRecord) -> bool {
    matches!(
        ds,
        DnsRecord::DS {
            algorithm: 8 | 10 | 13 | 14 | 15,
            digest_type: 2 | 4,
            ..
        }
    )
}

pub fn verify_ds(ds: &DnsRecord, dnskey: &DnsRecord, owner: &str) -> bool {
    if let (
        DnsRecord::DS {
            key_tag: ds_tag,
            algorithm: ds_algo,
            digest_type,
            digest,
            ..
        },
        DnsRecord::DNSKEY {
            flags,
            protocol,
            algorithm: dk_algo,
            public_key,
            ..
        },
    ) = (ds, dnskey)
    {
        // Key tag and algorithm must match
        let computed_tag = compute_key_tag(*flags, *protocol, *dk_algo, public_key);
        if computed_tag != *ds_tag || dk_algo != ds_algo {
            return false;
        }

        // RFC 4034 §5.1.4: the digest covers the owner name and DNSKEY RDATA, both canonical.
        let mut input = BytePacketBuffer::canonical();
        if input.write_qname(owner).is_err() || dnskey.write_rdata(&mut input).is_err() {
            return false;
        }

        match *digest_type {
            2 => {
                // SHA-256
                let computed = digest::digest(&digest::SHA256, input.filled());
                computed.as_ref() == digest.as_slice()
            }
            4 => {
                // SHA-384
                let computed = digest::digest(&digest::SHA384, input.filled());
                computed.as_ref() == digest.as_slice()
            }
            _ => false,
        }
    } else {
        false
    }
}

// -- Canonical wire format --

/// Encode a DNS name in canonical wire form per RFC 4034 §6.2:
/// uncompressed, with ASCII letters lowercased.
pub fn name_to_wire(name: &str) -> Vec<u8> {
    let mut buf = BytePacketBuffer::canonical();
    buf.write_qname(name)
        .expect("name_to_wire: input must parse as a valid DNS name");
    buf.filled().to_vec()
}

/// RFC 4034 §3.1.8.1: the RRSIG RDATA without its signature, then each RR of
/// `rrset` in canonical form with the RRSIG's original TTL.
pub fn build_signed_data(rrsig: &DnsRecord, rrset: &[&DnsRecord]) -> Option<Vec<u8>> {
    let DnsRecord::RRSIG {
        original_ttl,
        signature,
        ..
    } = rrsig
    else {
        return None;
    };
    let mut buf = BytePacketBuffer::canonical();
    let mut data = canonical_rdata(rrsig, &mut buf)?;
    data.truncate(data.len() - signature.len());

    // RFC 4034 §6.3 orders by RDATA alone. Sorting whole wire records
    // orders by RDLENGTH first, which differs whenever RDATA lengths do.
    let mut canonical = Vec::with_capacity(rrset.len());
    for record in rrset {
        canonical.push((canonical_rdata(record, &mut buf)?, *record));
    }
    canonical.sort_by(|a, b| a.0.cmp(&b.0));

    for (rdata, record) in canonical {
        buf.seek(0).ok()?;
        buf.write_qname(record.domain()).ok()?;
        data.extend(buf.filled());
        data.extend(record.query_type().to_num().to_be_bytes());
        data.extend(1u16.to_be_bytes()); // class IN
        data.extend(original_ttl.to_be_bytes());
        data.extend((rdata.len() as u16).to_be_bytes());
        data.extend(rdata);
    }
    Some(data)
}

/// Reuses `buf` so a whole RRset needs one 4 KB scratch buffer.
fn canonical_rdata(record: &DnsRecord, buf: &mut BytePacketBuffer) -> Option<Vec<u8>> {
    if let DnsRecord::UNKNOWN { data, .. } = record {
        return Some(canonical_unknown_rdata(record.query_type(), data));
    }
    buf.seek(0).ok()?;
    record.write_rdata(buf).ok()?;
    Some(buf.filled().to_vec())
}

// RFC 4034 §6.2: SRV and NAPTR embed a domain name that is downcased in
// canonical form; every other type carried as UNKNOWN (TXT, HTTPS, SVCB, LOC)
// signs its rdata verbatim.
fn canonical_unknown_rdata(qtype: QueryType, data: &[u8]) -> Vec<u8> {
    let name_offset = match qtype {
        QueryType::SRV => Some(6), // priority + weight + port
        QueryType::NAPTR => naptr_replacement_offset(data),
        _ => None,
    };
    let mut rdata = data.to_vec();
    if let Some(off) = name_offset {
        downcase_wire_name(&mut rdata, off);
    }
    rdata
}

// order + preference (4 bytes), then three character-strings (flags, services,
// regexp), then the replacement name.
fn naptr_replacement_offset(data: &[u8]) -> Option<usize> {
    let mut off = 4usize;
    for _ in 0..3 {
        off += 1 + *data.get(off)? as usize;
    }
    Some(off)
}

fn downcase_wire_name(buf: &mut [u8], mut off: usize) {
    while let Some(&len) = buf.get(off) {
        if len == 0 || len > 63 {
            return; // root, compression pointer, or malformed — stop
        }
        let end = (off + 1 + len as usize).min(buf.len());
        buf[off + 1..end].make_ascii_lowercase();
        off = end;
    }
}

fn group_rrsets(records: &[DnsRecord]) -> Vec<(String, QueryType, Vec<&DnsRecord>)> {
    let mut groups: Vec<(String, QueryType, Vec<&DnsRecord>)> = Vec::new();
    for record in records {
        if matches!(record, DnsRecord::RRSIG { .. }) {
            continue;
        }
        let domain = record.domain().to_lowercase();
        let qtype = record.query_type();
        if let Some(group) = groups
            .iter_mut()
            .find(|(d, t, _)| *d == domain && *t == qtype)
        {
            group.2.push(record);
        } else {
            groups.push((domain, qtype, vec![record]));
        }
    }
    groups
}

fn is_rrsig_time_valid(expiration: u32, inception: u32) -> bool {
    const FUDGE: u32 = 300; // 5-minute clock skew tolerance (BIND uses 300s)
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    // RFC 4034 §3.1.5: use serial number arithmetic for wrap-safe comparison
    let inception_ok = now.wrapping_sub(inception) < (1u32 << 31);
    let expiration_ok = expiration.wrapping_sub(now) < (1u32 << 31);
    (inception_ok || now.wrapping_add(FUDGE) >= inception) && expiration_ok
}

// -- NSEC/NSEC3 denial of existence --

pub fn type_bitmap_contains(bitmap: &[u8], qtype: u16) -> bool {
    let target_window = (qtype / 256) as u8;
    let target_bit = (qtype % 256) as u8;
    let byte_offset = (target_bit / 8) as usize;
    let bit_mask = 0x80 >> (target_bit % 8);

    let mut pos = 0;
    while pos + 2 <= bitmap.len() {
        let window = bitmap[pos];
        let bmap_len = bitmap[pos + 1] as usize;
        if pos + 2 + bmap_len > bitmap.len() {
            break;
        }
        if window == target_window && byte_offset < bmap_len {
            return bitmap[pos + 2 + byte_offset] & bit_mask != 0;
        }
        pos += 2 + bmap_len;
    }
    false
}

/// RFC 4034 §6.1: lowercased labels compared as octet strings from the root.
fn canonical_dns_name_order(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (name_to_wire(a), name_to_wire(b));
    wire_labels(&a)
        .iter()
        .rev()
        .cmp(wire_labels(&b).iter().rev())
}

fn wire_labels(wire: &[u8]) -> Vec<&[u8]> {
    let mut labels = Vec::new();
    let mut pos = 0;
    while let Some(&len) = wire.get(pos).filter(|&&len| len > 0) {
        let Some(label) = wire.get(pos + 1..pos + 1 + len as usize) else {
            break;
        };
        labels.push(label);
        pos += 1 + len as usize;
    }
    labels
}

#[cfg(test)]
thread_local! {
    static NSEC_RANGE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn nsec_covers_name(owner: &str, next: &str, qname: &str) -> bool {
    use std::cmp::Ordering;
    #[cfg(test)]
    NSEC_RANGE_CHECKS.with(|n| n.set(n.get() + 1));

    let on = canonical_dns_name_order(owner, next);
    let qo = canonical_dns_name_order(qname, owner);
    let qn = canonical_dns_name_order(qname, next);
    if matches!(on, Ordering::Greater | Ordering::Equal) {
        qo == Ordering::Greater || qn == Ordering::Less
    } else {
        qo == Ordering::Greater && qn == Ordering::Less
    }
}

/// The closest encloser is the deepest ancestor `qname` shares with the
/// owner or next name of the NSEC covering it (RFC 4035 §5.4).
fn closest_encloser(qname: &str, owner: &str, next: &str) -> String {
    enclosing_names(qname)
        .into_iter()
        .take_while(|name| zone_in_bailiwick(owner, name) || zone_in_bailiwick(next, name))
        .last()
        .unwrap_or("")
        .to_string()
}

const DNAME: u16 = 39;

/// NS without SOA is the parent's side of a zone cut, whose bitmap lists only
/// what the parent holds there (RFC 4034 §4.1.2).
fn at_zone_cut(bitmap: &[u8]) -> bool {
    type_bitmap_contains(bitmap, QueryType::NS.to_num())
        && !type_bitmap_contains(bitmap, QueryType::SOA.to_num())
}

/// Names below a zone cut or a DNAME are not in this zone (RFC 6840 §4.1).
fn holds_no_names_below(bitmap: &[u8]) -> bool {
    at_zone_cut(bitmap) || type_bitmap_contains(bitmap, DNAME)
}

fn nsec_denies_name(owner: &str, next: &str, bitmap: &[u8], name: &str) -> bool {
    nsec_covers_name(owner, next, name)
        && !(zone_in_bailiwick(name, owner) && holds_no_names_below(bitmap))
}

fn nsec_proves_nodata(owner: &str, qname: &str, bitmap: &[u8], qtype: u16) -> bool {
    owner.eq_ignore_ascii_case(qname) && bitmap_proves_nodata(bitmap, qtype)
}

/// An empty non-terminal owns no NSEC; the one covering it has a next name below it.
fn nsec_proves_empty_non_terminal(owner: &str, next: &str, bitmap: &[u8], qname: &str) -> bool {
    nsec_denies_name(owner, next, bitmap, qname) && zone_in_bailiwick(next, qname)
}

/// A next name below `name` shows it exists as an empty non-terminal.
fn nsec_proves_absent(owner: &str, next: &str, bitmap: &[u8], name: &str) -> bool {
    nsec_denies_name(owner, next, bitmap, name) && !zone_in_bailiwick(next, name)
}

fn bitmap_proves_nodata(bitmap: &[u8], qtype: u16) -> bool {
    !type_bitmap_contains(bitmap, qtype)
        && !type_bitmap_contains(bitmap, QueryType::CNAME.to_num())
        && (qtype == QueryType::DS.to_num() || !at_zone_cut(bitmap))
}

/// RFC 9276 recommends 0 iterations; above this, hashing is a DoS vector
/// (CVE-2023-50868) and the proof is treated as Insecure (RFC 9276 §3.2).
const MAX_NSEC3_ITERATIONS: u16 = 150;

fn nsec3_hash(name: &str, algorithm: u8, iterations: u16, salt: &[u8]) -> Option<Vec<u8>> {
    if algorithm != 1 {
        return None; // Only SHA-1 (algorithm 1) defined
    }
    let wire_name = name_to_wire(name);
    let mut buf = Vec::with_capacity(wire_name.len() + salt.len());
    buf.extend(&wire_name);
    buf.extend(salt);

    let mut hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &buf);

    for _ in 0..iterations {
        buf.clear();
        buf.extend(hash.as_ref());
        buf.extend(salt);
        hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &buf);
    }

    Some(hash.as_ref().to_vec())
}

fn base32hex_decode(input: &str) -> Option<Vec<u8>> {
    // Lookup table: ASCII byte -> base32hex value (0xFF = invalid)
    const LUT: [u8; 128] = {
        let mut t = [0xFFu8; 128];
        // 0-9 -> 0-9
        t[b'0' as usize] = 0;
        t[b'1' as usize] = 1;
        t[b'2' as usize] = 2;
        t[b'3' as usize] = 3;
        t[b'4' as usize] = 4;
        t[b'5' as usize] = 5;
        t[b'6' as usize] = 6;
        t[b'7' as usize] = 7;
        t[b'8' as usize] = 8;
        t[b'9' as usize] = 9;
        // A-V -> 10-31 (uppercase)
        t[b'A' as usize] = 10;
        t[b'B' as usize] = 11;
        t[b'C' as usize] = 12;
        t[b'D' as usize] = 13;
        t[b'E' as usize] = 14;
        t[b'F' as usize] = 15;
        t[b'G' as usize] = 16;
        t[b'H' as usize] = 17;
        t[b'I' as usize] = 18;
        t[b'J' as usize] = 19;
        t[b'K' as usize] = 20;
        t[b'L' as usize] = 21;
        t[b'M' as usize] = 22;
        t[b'N' as usize] = 23;
        t[b'O' as usize] = 24;
        t[b'P' as usize] = 25;
        t[b'Q' as usize] = 26;
        t[b'R' as usize] = 27;
        t[b'S' as usize] = 28;
        t[b'T' as usize] = 29;
        t[b'U' as usize] = 30;
        t[b'V' as usize] = 31;
        // a-v -> 10-31 (lowercase)
        t[b'a' as usize] = 10;
        t[b'b' as usize] = 11;
        t[b'c' as usize] = 12;
        t[b'd' as usize] = 13;
        t[b'e' as usize] = 14;
        t[b'f' as usize] = 15;
        t[b'g' as usize] = 16;
        t[b'h' as usize] = 17;
        t[b'i' as usize] = 18;
        t[b'j' as usize] = 19;
        t[b'k' as usize] = 20;
        t[b'l' as usize] = 21;
        t[b'm' as usize] = 22;
        t[b'n' as usize] = 23;
        t[b'o' as usize] = 24;
        t[b'p' as usize] = 25;
        t[b'q' as usize] = 26;
        t[b'r' as usize] = 27;
        t[b's' as usize] = 28;
        t[b't' as usize] = 29;
        t[b'u' as usize] = 30;
        t[b'v' as usize] = 31;
        t
    };

    let mut bits = 0u64;
    let mut bit_count = 0u8;
    let mut output = Vec::with_capacity(input.len() * 5 / 8);

    for &ch in input.as_bytes() {
        if ch == b'=' {
            break;
        }
        if ch >= 128 {
            return None;
        }
        let val = LUT[ch as usize];
        if val == 0xFF {
            return None;
        }
        bits = (bits << 5) | val as u64;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            output.push((bits >> bit_count) as u8);
            bits &= (1 << bit_count) - 1;
        }
    }
    Some(output)
}

fn nsec3_owner_hash(domain: &str) -> Option<Vec<u8>> {
    let first_label = domain.split('.').next()?;
    base32hex_decode(first_label)
}

fn nsec3_hash_in_range(owner_hash: &[u8], next_hash: &[u8], target_hash: &[u8]) -> bool {
    if owner_hash < next_hash {
        target_hash > owner_hash && target_hash < next_hash
    } else {
        // Wrap-around
        target_hash > owner_hash || target_hash < next_hash
    }
}

fn nsec3_cover<'a>(decoded: &[(Vec<u8>, &'a DnsRecord)], target: &[u8]) -> Option<&'a DnsRecord> {
    decoded.iter().find_map(|(oh, r)| match r {
        DnsRecord::NSEC3 {
            next_hashed_owner, ..
        } if nsec3_hash_in_range(oh, next_hashed_owner, target) => Some(*r),
        _ => None,
    })
}

fn nsec3_closest_encloser(
    qname: &str,
    decoded: &[(Vec<u8>, &DnsRecord)],
    hash: impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<(String, Vec<u8>)> {
    let mut next_closer = hash(qname)?;
    for name in enclosing_names(qname).into_iter().rev().skip(1) {
        let name_hash = hash(name)?;
        let Some((_, ce)) = decoded.iter().find(|(oh, _)| *oh == name_hash) else {
            next_closer = name_hash;
            continue;
        };
        let DnsRecord::NSEC3 { type_bitmap, .. } = ce else {
            return None;
        };
        return (!holds_no_names_below(type_bitmap)).then_some((name.to_string(), next_closer));
    }
    None
}

const NSEC3_OPT_OUT: u8 = 0x01;

/// RFC 5155 §9.2: an answer that rests on an opt-out record never gets AD.
fn nsec3_opt_out(r: &DnsRecord) -> bool {
    matches!(r, DnsRecord::NSEC3 { flags, .. } if flags & NSEC3_OPT_OUT != 0)
}

/// RFC 5155 §8.6: an opt-out span proves that no DS exists.
fn nsec3_opt_out_proven(
    qname: &str,
    decoded: &[(Vec<u8>, &DnsRecord)],
    hash: impl Fn(&str) -> Option<Vec<u8>>,
) -> bool {
    nsec3_closest_encloser(qname, decoded, hash).is_some_and(|(_, next_closer)| {
        nsec3_cover(decoded, &next_closer).is_some_and(nsec3_opt_out)
    })
}

fn usable_nsec3s(authorities: &[DnsRecord]) -> Vec<&DnsRecord> {
    authorities
        .iter()
        .filter(|r| {
            matches!(r, DnsRecord::NSEC3 { hash_algorithm: 1, flags, .. } if *flags <= NSEC3_OPT_OUT)
        })
        .collect()
}

/// Over the cap the proof is never hashed, so none of its names were checked.
fn nsec3_over_cap(authorities: &[DnsRecord]) -> bool {
    matches!(usable_nsec3s(authorities).first(),
        Some(DnsRecord::NSEC3 { iterations, .. }) if *iterations > MAX_NSEC3_ITERATIONS)
}

/// The NSEC/NSEC3 RRsets a denial rests on get the same signature and
/// chain-of-trust checks as answer RRsets.
async fn verify_denial_rrsets(
    authorities: &[DnsRecord],
    all_rrsigs: &[&DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> RrsetVerdict {
    let denial_records: Vec<DnsRecord> = authorities
        .iter()
        .filter(|r| matches!(r, DnsRecord::NSEC { .. } | DnsRecord::NSEC3 { .. }))
        .cloned()
        .collect();
    let mut verdict = RrsetVerdict::Verified;
    for (name, qtype, rrset) in &group_rrsets(&denial_records) {
        let rrsigs = matching_rrsigs_for(all_rrsigs, name, *qtype);
        match verify_rrset(name, *qtype, rrset, &rrsigs, ctx).await {
            RrsetVerdict::Verified => {}
            RrsetVerdict::Insecure => verdict = RrsetVerdict::Insecure,
            RrsetVerdict::Bogus => {
                debug!("dnssec: no valid signature for denial {} {:?}", name, qtype);
                return RrsetVerdict::Bogus;
            }
        }
    }
    verdict
}

/// RFC 4035 §5.4: an NSEC covers QNAME and another denies the wildcard at the
/// closest encloser. Covers share at most one encloser per label of QNAME, so
/// each wildcard is looked up once however many covers there are.
fn nsec_proves_nxdomain(nsecs: &[&DnsRecord], qname: &str) -> bool {
    let mut enclosers: Vec<String> = Vec::new();
    for r in nsecs {
        let DnsRecord::NSEC {
            domain,
            next_domain,
            type_bitmap,
            ..
        } = r
        else {
            continue;
        };
        if nsec_proves_absent(domain, next_domain, type_bitmap, qname) {
            let ce = closest_encloser(qname, domain, next_domain);
            if !enclosers.contains(&ce) {
                enclosers.push(ce);
            }
        }
    }
    enclosers.iter().any(|ce| {
        let wildcard = format!("*.{ce}");
        nsecs.iter().any(|r| {
            matches!(r, DnsRecord::NSEC { domain, next_domain, type_bitmap, .. }
                if nsec_proves_absent(domain, next_domain, type_bitmap, &wildcard))
        })
    })
}

/// Validate denial of existence using NSEC or NSEC3 records from authority section.
fn validate_denial(
    authorities: &[DnsRecord],
    qname: &str,
    qtype: u16,
    is_nxdomain: bool,
) -> DnssecStatus {
    // Try NSEC first
    let nsecs: Vec<&DnsRecord> = authorities
        .iter()
        .filter(|r| matches!(r, DnsRecord::NSEC { .. }))
        .collect();

    if !nsecs.is_empty() {
        if is_nxdomain {
            if nsec_proves_nxdomain(&nsecs, qname) {
                debug!("dnssec: NSEC proves NXDOMAIN for '{}'", qname);
                return DnssecStatus::Secure;
            }
        } else {
            // NODATA — name exists but type doesn't
            let nodata_proven = nsecs.iter().any(|r| {
                if let DnsRecord::NSEC {
                    domain,
                    next_domain,
                    type_bitmap,
                    ..
                } = r
                {
                    nsec_proves_nodata(domain, qname, type_bitmap, qtype)
                        || nsec_proves_empty_non_terminal(domain, next_domain, type_bitmap, qname)
                } else {
                    false
                }
            });
            if nodata_proven {
                debug!("dnssec: NSEC proves NODATA for '{}' type {}", qname, qtype);
                return DnssecStatus::Secure;
            }
        }

        return DnssecStatus::Bogus;
    }

    // Try NSEC3. RFC 5155 §8.1, §8.2: skip unknown algorithms or flags and other chains.
    let nsec3s = usable_nsec3s(authorities);

    if nsec3s.is_empty()
        && authorities
            .iter()
            .any(|r| matches!(r, DnsRecord::NSEC3 { .. }))
    {
        return DnssecStatus::Bogus;
    }

    if !nsec3s.is_empty() {
        // Get hash params from first NSEC3
        if let Some(DnsRecord::NSEC3 {
            hash_algorithm,
            iterations,
            salt,
            ..
        }) = nsec3s.first().copied()
        {
            if nsec3_over_cap(authorities) {
                return DnssecStatus::Insecure;
            }
            let hash = |name: &str| nsec3_hash(name, *hash_algorithm, *iterations, salt);
            let qname_hash = match hash(qname) {
                Some(h) => h,
                None => return DnssecStatus::Indeterminate,
            };

            // Pre-decode all NSEC3 owner hashes once
            let decoded: Vec<(Vec<u8>, &DnsRecord)> = nsec3s
                .iter()
                .filter(|r| {
                    matches!(r, DnsRecord::NSEC3 { iterations: n, salt: s, .. }
                        if n == iterations && s == salt)
                })
                .filter_map(|r| {
                    if let DnsRecord::NSEC3 { domain, .. } = r {
                        match nsec3_owner_hash(domain) {
                            Some(h) => Some((h, *r)),
                            None => {
                                trace!("dnssec: malformed NSEC3 owner '{}' — skipping", domain);
                                None
                            }
                        }
                    } else {
                        None
                    }
                })
                .collect();

            if is_nxdomain {
                let next_closer_cover =
                    nsec3_closest_encloser(qname, &decoded, hash).and_then(|(ce, next_closer)| {
                        let wildcard = hash(&format!("*.{ce}"))?;
                        nsec3_cover(&decoded, &wildcard)?;
                        nsec3_cover(&decoded, &next_closer)
                    });
                if let Some(cover) = next_closer_cover {
                    debug!("dnssec: NSEC3 proves NXDOMAIN for '{}'", qname);
                    return if nsec3_opt_out(cover) {
                        DnssecStatus::Insecure
                    } else {
                        DnssecStatus::Secure
                    };
                }
            } else {
                match decoded.iter().find(|(oh, _)| *oh == qname_hash) {
                    Some((_, DnsRecord::NSEC3 { type_bitmap, .. }))
                        if bitmap_proves_nodata(type_bitmap, qtype) =>
                    {
                        debug!("dnssec: NSEC3 proves NODATA for '{}' type {}", qname, qtype);
                        return DnssecStatus::Secure;
                    }
                    None if qtype == QueryType::DS.to_num()
                        && nsec3_opt_out_proven(qname, &decoded, hash) =>
                    {
                        debug!("dnssec: NSEC3 opt-out proves no DS for '{}'", qname);
                        return DnssecStatus::Insecure;
                    }
                    _ => {}
                }
            }

            return DnssecStatus::Bogus;
        }
    }

    DnssecStatus::Indeterminate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_tag_matches_published_root_anchor() {
        let tag = compute_key_tag(
            ROOT_KSK_FLAGS,
            3,
            ROOT_KSK_ALGORITHM,
            ROOT_KSK_2024_PUBLIC_KEY,
        );
        assert_eq!(tag, ROOT_KSK_2024_KEY_TAG);
    }

    #[test]
    fn name_to_wire_root() {
        assert_eq!(name_to_wire("."), vec![0]);
        assert_eq!(name_to_wire(""), vec![0]);
    }

    #[test]
    fn name_to_wire_domain() {
        let wire = name_to_wire("Example.COM");
        assert_eq!(
            wire,
            vec![7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]
        );
    }

    #[test]
    fn name_to_wire_escaped_dot_in_label_is_not_a_separator() {
        // `exa\.mple.com` is two labels: `exa.mple` (8 bytes including the 0x2E) and `com`.
        let wire = name_to_wire("exa\\.mple.com");
        assert_eq!(
            wire,
            vec![8, b'e', b'x', b'a', b'.', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]
        );
    }

    #[test]
    fn name_to_wire_decimal_escape_is_lowercased() {
        // \065 = 'A', must become 'a' in canonical form.
        let wire = name_to_wire("\\065bc.com");
        assert_eq!(wire, vec![3, b'a', b'b', b'c', 3, b'c', b'o', b'm', 0]);
    }

    #[test]
    fn ds_verification() {
        // Verify DS digest: SHA-256(owner_wire + DNSKEY_RDATA) must match DS.digest
        let dk = DnsRecord::DNSKEY {
            domain: "test.example".into(),
            flags: 257,
            protocol: 3,
            algorithm: 8,
            public_key: vec![1, 2, 3, 4],
            ttl: 3600,
        };

        // Compute expected digest
        let owner_wire = name_to_wire("test.example");
        let mut dnskey_rdata = vec![1u8, 1, 3, 8]; // flags=257, proto=3, algo=8
        dnskey_rdata.extend(&[1, 2, 3, 4]);

        let mut input = Vec::new();
        input.extend(&owner_wire);
        input.extend(&dnskey_rdata);
        let expected = ring::digest::digest(&ring::digest::SHA256, &input);

        let ds = DnsRecord::DS {
            domain: "test.example".into(),
            key_tag: compute_key_tag(257, 3, 8, &[1, 2, 3, 4]),
            algorithm: 8,
            digest_type: 2,
            digest: expected.as_ref().to_vec(),
            ttl: 3600,
        };

        assert!(verify_ds(&ds, &dk, "test.example"));
    }

    #[test]
    fn rsa_der_conversion() {
        // Minimal RSA key: 3-byte exponent (65537 = 0x010001), 4-byte modulus
        let mut key = vec![3u8]; // exp_len = 3
        key.extend(&[0x01, 0x00, 0x01]); // exponent = 65537
        key.extend(&[0xFF, 0xAA, 0xBB, 0xCC]); // modulus

        let der = rsa_dnskey_to_der(&key).unwrap();
        // Should be a valid ASN.1 SEQUENCE containing two INTEGERs
        assert_eq!(der[0], 0x30); // SEQUENCE
    }

    #[test]
    fn group_rrsets_basic() {
        let records = vec![
            DnsRecord::A {
                domain: "example.com".into(),
                addr: "1.2.3.4".parse().unwrap(),
                ttl: 300,
            },
            DnsRecord::A {
                domain: "example.com".into(),
                addr: "5.6.7.8".parse().unwrap(),
                ttl: 300,
            },
        ];
        let groups = group_rrsets(&records);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].2.len(), 2);
    }

    #[test]
    fn type_bitmap_contains_a() {
        // Window 0, bitmap: A(1) + NS(2) + SOA(6) + MX(15) + AAAA(28)
        // Byte 0: bits 1,2 set = 0x60; byte 0 also has SOA(6) = 0x02 → 0x62
        // Actually: bit N means type N. Byte 0 covers types 0-7, byte 1 covers 8-15, etc.
        // Type 1 (A) = byte 0, bit 6 (0x40); Type 2 (NS) = byte 0, bit 5 (0x20)
        // Window 0, length 4, bitmap covers types 0-31
        let bitmap = vec![
            0u8, 4,    // window 0, 4 bytes
            0x62, // byte 0: types 1(A), 2(NS), 6(SOA) → bits 6,5,1 → 0x40|0x20|0x02
            0x01, // byte 1: type 15(MX) → bit 0 → 0x01
            0x00, // byte 2: nothing
            0x08, // byte 3: type 28(AAAA) → bit 3 → 0x08
        ];
        assert!(type_bitmap_contains(&bitmap, 1)); // A
        assert!(type_bitmap_contains(&bitmap, 2)); // NS
        assert!(type_bitmap_contains(&bitmap, 6)); // SOA
        assert!(type_bitmap_contains(&bitmap, 15)); // MX
        assert!(type_bitmap_contains(&bitmap, 28)); // AAAA
        assert!(!type_bitmap_contains(&bitmap, 5)); // CNAME — not set
        assert!(!type_bitmap_contains(&bitmap, 16)); // TXT — not set
    }

    #[test]
    fn canonical_name_ordering() {
        use std::cmp::Ordering;
        assert_eq!(
            canonical_dns_name_order("a.example.com", "b.example.com"),
            Ordering::Less
        );
        assert_eq!(
            canonical_dns_name_order("z.example.com", "a.example.org"),
            Ordering::Less // .com < .org
        );
        assert_eq!(
            canonical_dns_name_order("example.com", "a.example.com"),
            Ordering::Less // shorter sorts first
        );
        assert_eq!(
            canonical_dns_name_order("example.com", "example.com"),
            Ordering::Equal
        );
        assert_eq!(
            canonical_dns_name_order("a\\.b.test", "b.test"),
            Ordering::Less // one label "a.b" < "b"
        );
    }

    #[test]
    fn nsec_covers_name_basic() {
        // gap: alpha.example.com -> gamma.example.com
        assert!(nsec_covers_name(
            "alpha.example.com",
            "gamma.example.com",
            "beta.example.com"
        ));
        assert!(nsec_covers_name(
            "alpha.example.com",
            "gamma.example.com",
            "delta.example.com"
        ));
        assert!(!nsec_covers_name(
            "alpha.example.com",
            "gamma.example.com",
            "zebra.example.com"
        ));
    }

    // RFC 9276 §3.2: a proof hashed past the iteration cap is Insecure.
    #[test]
    fn nsec3_proof_over_iteration_cap_is_insecure() {
        let nsec3 = DnsRecord::NSEC3 {
            domain: "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.com".into(),
            hash_algorithm: 1,
            flags: 0,
            iterations: 151,
            salt: vec![],
            next_hashed_owner: vec![0xFF; 20],
            type_bitmap: vec![],
            ttl: 3600,
        };
        for is_nxdomain in [true, false] {
            assert_eq!(
                validate_denial(
                    std::slice::from_ref(&nsec3),
                    "a.example.com",
                    1,
                    is_nxdomain
                ),
                DnssecStatus::Insecure
            );
        }
    }

    #[test]
    fn closest_encloser_finds_parent() {
        assert_eq!(
            closest_encloser("foo.example.com", "example.com", "z.example.com"),
            "example.com"
        );
        assert_eq!(
            closest_encloser("x.foo.b.example.com", "a.b.example.com", "c.b.example.com"),
            "b.example.com"
        );
        assert_eq!(closest_encloser("nothing.org", "a.com", "b.com"), "");
        assert_eq!(
            closest_encloser("x.b.example.com", "a.example.com", "c.b.example.com"),
            "b.example.com"
        );
    }

    #[test]
    fn nsec_nodata_proof() {
        // NSEC at example.com with A and NS in bitmap, but not AAAA
        let bitmap = vec![0u8, 1, 0x62]; // A(1), NS(2), SOA(6)
        assert!(nsec_proves_nodata(
            "example.com",
            "example.com",
            &bitmap,
            28
        )); // AAAA not in bitmap
        assert!(!nsec_proves_nodata(
            "example.com",
            "example.com",
            &bitmap,
            1
        )); // A IS in bitmap
    }

    #[test]
    fn nsec3_hash_basic() {
        // Hash with 0 iterations, empty salt
        let hash = nsec3_hash("example.com", 1, 0, &[]).unwrap();
        assert_eq!(hash.len(), 20); // SHA-1 output
    }

    #[test]
    fn nsec3_range_check() {
        assert!(nsec3_hash_in_range(&[1], &[3], &[2])); // 1 < 2 < 3
        assert!(!nsec3_hash_in_range(&[1], &[3], &[4])); // 4 not in range
                                                         // Wrap-around: [250] -> [10] covers [255] and [5]
        assert!(nsec3_hash_in_range(&[250], &[10], &[255]));
        assert!(nsec3_hash_in_range(&[250], &[10], &[5]));
        assert!(!nsec3_hash_in_range(&[250], &[10], &[100])); // not in wrapped range
    }

    #[test]
    fn base32hex_decode_known_values() {
        // "00000000" in base32hex = all zeros
        assert_eq!(base32hex_decode("00000000").unwrap(), vec![0, 0, 0, 0, 0]);
        // "10" = 0x08 (1 << 3)
        assert_eq!(base32hex_decode("10").unwrap(), vec![0x08]);
        // case-insensitive: "vv" = "VV" = [0xFF, 0x80..] -> 31<<5|31 = 0x03FF -> bytes [0xFF]
        assert_eq!(base32hex_decode("VV"), base32hex_decode("vv"));
        // invalid char
        assert!(base32hex_decode("!!").is_none());
    }

    // Chain-of-trust authentication (issue #235). These tests mint throwaway
    // ECDSA P-256 (algo 13) keys and use a test KSK as the root trust anchor —
    // the real root's private key is, by design, unforgeable.
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    struct TestSigner {
        key: EcdsaKeyPair,
        pubkey: Vec<u8>, // DNSSEC form: raw x||y, no 0x04 prefix
        flags: u16,
    }

    fn mk_signer(flags: u16) -> TestSigner {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pubkey = key.public_key().as_ref()[1..].to_vec();
        TestSigner { key, pubkey, flags }
    }

    fn mk_dnskey(owner: &str, s: &TestSigner) -> DnsRecord {
        DnsRecord::DNSKEY {
            domain: owner.into(),
            flags: s.flags,
            protocol: 3,
            algorithm: 13,
            public_key: s.pubkey.clone(),
            ttl: 3600,
        }
    }

    /// RRSIG made by `signer` over `rrset`, signing the exact bytes the
    /// validator reconstructs via `build_signed_data`.
    fn mk_rrsig(
        signer: &TestSigner,
        signer_name: &str,
        type_covered: QueryType,
        rrset: &[&DnsRecord],
    ) -> DnsRecord {
        let mut rrsig = DnsRecord::RRSIG {
            domain: rrset[0].domain().to_string(),
            type_covered: type_covered.to_num(),
            algorithm: 13,
            labels: rrset[0]
                .domain()
                .split('.')
                .filter(|l| !l.is_empty())
                .count() as u8,
            original_ttl: 3600,
            expiration: 2_147_483_647,
            inception: 1,
            key_tag: compute_key_tag(signer.flags, 3, 13, &signer.pubkey),
            signer_name: signer_name.to_string(),
            signature: Vec::new(),
            ttl: 3600,
        };
        let signed_data = build_signed_data(&rrsig, rrset).unwrap();
        let sig = signer.key.sign(&SystemRandom::new(), &signed_data).unwrap();
        if let DnsRecord::RRSIG { signature, .. } = &mut rrsig {
            *signature = sig.as_ref().to_vec();
        }
        rrsig
    }

    fn mk_ds(child_owner: &str, child_ksk: &DnsRecord) -> DnsRecord {
        let DnsRecord::DNSKEY {
            flags,
            protocol,
            algorithm,
            public_key,
            ..
        } = child_ksk
        else {
            unreachable!()
        };
        let mut input = name_to_wire(child_owner);
        input.extend(&flags.to_be_bytes());
        input.push(*protocol);
        input.push(*algorithm);
        input.extend(public_key);
        DnsRecord::DS {
            domain: child_owner.into(),
            key_tag: compute_key_tag(*flags, *protocol, *algorithm, public_key),
            algorithm: *algorithm,
            digest_type: 2,
            digest: digest::digest(&digest::SHA256, &input).as_ref().to_vec(),
            ttl: 3600,
        }
    }

    fn mk_pkt(answers: Vec<DnsRecord>) -> DnsPacket {
        let mut p = DnsPacket::new();
        p.answers = answers;
        p
    }

    fn empty_ctx() -> (RwLock<DnsCache>, RwLock<SrttCache>, Mutex<ValidationStats>) {
        (
            RwLock::new(DnsCache::new(1000, 0, 100_000)),
            RwLock::new(SrttCache::new(false)),
            Mutex::new(ValidationStats::default()),
        )
    }

    // Duplicate keys share a key tag, so every RRSIG x DNSKEY pair reaches the
    // signature check: the same cross-product colliding key tags produce.
    #[tokio::test]
    async fn keytrap_candidate_cross_product_is_bounded() {
        const CANDIDATES: usize = 16;
        let (cache, srtt, _) = empty_ctx();
        let signer = mk_signer(256);
        let key = mk_dnskey(".", &signer);
        let answer = DnsRecord::A {
            domain: "example".into(),
            addr: "192.0.2.1".parse().unwrap(),
            ttl: 3600,
        };
        let good_sig = mk_rrsig(&signer, ".", QueryType::A, &[&answer]);

        let mut keys = BytePacketBuffer::new();
        mk_pkt(vec![key; CANDIDATES]).write(&mut keys).unwrap();
        assert!(!keys.overflowed());
        let key_packet =
            DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(keys.filled())).unwrap();
        cache
            .write()
            .unwrap()
            .insert(".", QueryType::DNSKEY, &key_packet);

        let mut answers = vec![answer];
        for i in 0..CANDIDATES {
            let mut bad_sig = good_sig.clone();
            if let DnsRecord::RRSIG { signature, .. } = &mut bad_sig {
                signature[0] ^= (i + 1) as u8;
            }
            answers.push(bad_sig);
        }
        let mut wire = BytePacketBuffer::new();
        mk_pkt(answers).write(&mut wire).unwrap();
        assert!(!wire.overflowed());
        let response =
            DnsPacket::from_buffer(&mut BytePacketBuffer::from_bytes(wire.filled())).unwrap();

        let (status, stats) = validate_response(&response, &cache, &[], &srtt).await;
        assert_eq!(status, DnssecStatus::Bogus);
        assert_eq!(stats.signature_checks, MAX_SIGNATURE_CHECKS);
        assert_eq!(stats.dnskey_fetches + stats.ds_fetches, 0);
    }

    // Positive control: a fully-signed delegation must stay Secure.
    #[tokio::test]
    async fn properly_signed_delegation_validates() {
        let (cache, srtt, stats) = empty_ctx();

        let root_ksk = mk_signer(257);
        let root_zsk = mk_signer(256);
        let root_ksk_dk = mk_dnskey(".", &root_ksk);
        let root_zsk_dk = mk_dnskey(".", &root_zsk);
        let trust_anchors = vec![root_ksk_dk.clone()];

        let root_set = vec![root_ksk_dk.clone(), root_zsk_dk.clone()];
        let root_refs: Vec<&DnsRecord> = root_set.iter().collect();
        let root_selfsig = mk_rrsig(&root_ksk, ".", QueryType::DNSKEY, &root_refs);
        let mut root_answers = root_set.clone();
        root_answers.push(root_selfsig);
        cache
            .write()
            .unwrap()
            .insert(".", QueryType::DNSKEY, &mk_pkt(root_answers));

        let test_ksk = mk_signer(257);
        let test_dk = mk_dnskey("test", &test_ksk);
        let test_set = [test_dk.clone()];
        let test_refs: Vec<&DnsRecord> = test_set.iter().collect();
        let test_selfsig = mk_rrsig(&test_ksk, "test", QueryType::DNSKEY, &test_refs);
        let test_records = vec![test_dk.clone(), test_selfsig];

        // DS for "test", signed by the root ZSK — a legitimate delegation.
        let ds = mk_ds("test", &test_dk);
        let ds_set = [ds.clone()];
        let ds_refs: Vec<&DnsRecord> = ds_set.iter().collect();
        let ds_sig = mk_rrsig(&root_zsk, ".", QueryType::DS, &ds_refs);
        cache
            .write()
            .unwrap()
            .insert("test", QueryType::DS, &mk_pkt(vec![ds, ds_sig]));

        let status = validate_chain(
            "test",
            &test_records,
            &cache,
            &[],
            &srtt,
            &trust_anchors,
            0,
            &stats,
        )
        .await;
        assert_eq!(status, DnssecStatus::Secure);
    }

    #[tokio::test]
    async fn unsigned_ds_must_not_validate() {
        let (cache, srtt, stats) = empty_ctx();

        let root_ksk = mk_signer(257);
        let root_ksk_dk = mk_dnskey(".", &root_ksk);
        let trust_anchors = vec![root_ksk_dk.clone()];
        let root_set = [root_ksk_dk.clone()];
        let root_refs: Vec<&DnsRecord> = root_set.iter().collect();
        let root_selfsig = mk_rrsig(&root_ksk, ".", QueryType::DNSKEY, &root_refs);
        cache.write().unwrap().insert(
            ".",
            QueryType::DNSKEY,
            &mk_pkt(vec![root_ksk_dk.clone(), root_selfsig]),
        );

        // Attacker zone "test": own KSK, self-signed DNSKEY set.
        let test_ksk = mk_signer(257);
        let test_dk = mk_dnskey("test", &test_ksk);
        let test_set = [test_dk.clone()];
        let test_refs: Vec<&DnsRecord> = test_set.iter().collect();
        let test_selfsig = mk_rrsig(&test_ksk, "test", QueryType::DNSKEY, &test_refs);
        let test_records = vec![test_dk.clone(), test_selfsig];

        // Forged DS — digest matches the attacker KSK, but UNSIGNED by root.
        let forged_ds = mk_ds("test", &test_dk);
        cache
            .write()
            .unwrap()
            .insert("test", QueryType::DS, &mk_pkt(vec![forged_ds]));

        let status = validate_chain(
            "test",
            &test_records,
            &cache,
            &[],
            &srtt,
            &trust_anchors,
            0,
            &stats,
        )
        .await;
        assert_ne!(
            status,
            DnssecStatus::Secure,
            "unsigned DS must not yield Secure — the parent must sign the DS RRset"
        );
    }

    #[tokio::test]
    async fn root_anchor_without_self_signature_must_not_validate() {
        let (cache, srtt, stats) = empty_ctx();
        let root_ksk = mk_signer(257);
        let root_ksk_dk = mk_dnskey(".", &root_ksk);
        let trust_anchors = vec![root_ksk_dk.clone()];
        let root_records = vec![root_ksk_dk.clone()]; // no RRSIG
        let status = validate_chain(
            ".",
            &root_records,
            &cache,
            &[],
            &srtt,
            &trust_anchors,
            0,
            &stats,
        )
        .await;
        assert_ne!(
            status,
            DnssecStatus::Secure,
            "trust-anchor presence alone must not yield Secure"
        );
    }

    #[tokio::test]
    async fn root_with_forged_ksk_must_not_validate() {
        let (cache, srtt, stats) = empty_ctx();
        let anchor = mk_signer(257);
        let anchor_dk = mk_dnskey(".", &anchor);
        let trust_anchors = [anchor_dk.clone()];

        // Set carries the (public) anchor key + an attacker KSK; signed by the
        // attacker KSK, which the attacker controls — never by the anchor.
        let attacker = mk_signer(257);
        let attacker_dk = mk_dnskey(".", &attacker);
        let root_set = vec![anchor_dk.clone(), attacker_dk.clone()];
        let root_refs: Vec<&DnsRecord> = root_set.iter().collect();
        let forged = mk_rrsig(&attacker, ".", QueryType::DNSKEY, &root_refs);
        let mut root_records = root_set.clone();
        root_records.push(forged);

        let status = validate_chain(
            ".",
            &root_records,
            &cache,
            &[],
            &srtt,
            &trust_anchors,
            0,
            &stats,
        )
        .await;
        assert_ne!(
            status,
            DnssecStatus::Secure,
            "root set signed by a non-anchor KSK must not validate"
        );
    }

    #[tokio::test]
    async fn child_with_forged_ksk_must_not_validate() {
        let (cache, srtt, stats) = empty_ctx();

        let root_ksk = mk_signer(257);
        let root_dk = mk_dnskey(".", &root_ksk);
        let trust_anchors = [root_dk.clone()];
        let root_set = [root_dk.clone()];
        let root_refs: Vec<&DnsRecord> = root_set.iter().collect();
        let root_selfsig = mk_rrsig(&root_ksk, ".", QueryType::DNSKEY, &root_refs);
        cache.write().unwrap().insert(
            ".",
            QueryType::DNSKEY,
            &mk_pkt(vec![root_dk.clone(), root_selfsig]),
        );

        // Real child KSK — the genuine DS commits to it.
        let real_ksk = mk_signer(257);
        let real_dk = mk_dnskey("test", &real_ksk);

        // Attacker's child set: real (public) KSK to satisfy the DS digest, plus
        // an attacker KSK that actually signs the set.
        let attacker = mk_signer(257);
        let attacker_dk = mk_dnskey("test", &attacker);
        let child_set = vec![real_dk.clone(), attacker_dk.clone()];
        let child_refs: Vec<&DnsRecord> = child_set.iter().collect();
        let forged = mk_rrsig(&attacker, "test", QueryType::DNSKEY, &child_refs);
        let mut child_records = child_set.clone();
        child_records.push(forged);

        // Genuine DS (digest of the REAL KSK), signed by the root.
        let ds = mk_ds("test", &real_dk);
        let ds_set = [ds.clone()];
        let ds_refs: Vec<&DnsRecord> = ds_set.iter().collect();
        let ds_sig = mk_rrsig(&root_ksk, ".", QueryType::DS, &ds_refs);
        cache
            .write()
            .unwrap()
            .insert("test", QueryType::DS, &mk_pkt(vec![ds, ds_sig]));

        let status = validate_chain(
            "test",
            &child_records,
            &cache,
            &[],
            &srtt,
            &trust_anchors,
            0,
            &stats,
        )
        .await;
        assert_ne!(
            status,
            DnssecStatus::Secure,
            "child set signed by a KSK the DS does not commit to must not validate"
        );
    }

    // Unsupported algorithms (RFC 4035 §5.2). Algorithm 18 is ML-DSA-44, which
    // 1.1.1.1 validates and Numa does not.

    fn seed_test_root(cache: &RwLock<DnsCache>) -> (TestSigner, Vec<DnsRecord>) {
        let ksk = mk_signer(257);
        let dk = mk_dnskey(".", &ksk);
        let selfsig = mk_rrsig(&ksk, ".", QueryType::DNSKEY, &[&dk]);
        cache
            .write()
            .unwrap()
            .insert(".", QueryType::DNSKEY, &mk_pkt(vec![dk.clone(), selfsig]));
        (ksk, vec![dk])
    }

    /// Cache `child`'s DS RRset for `ksks`, signed by the test root when given.
    fn seed_ds(
        cache: &RwLock<DnsCache>,
        child: &str,
        ksks: &[&DnsRecord],
        root: Option<&TestSigner>,
    ) {
        let ds_set: Vec<DnsRecord> = ksks.iter().map(|k| mk_ds(child, k)).collect();
        let mut answers = ds_set.clone();
        if let Some(root) = root {
            let refs: Vec<&DnsRecord> = ds_set.iter().collect();
            answers.push(mk_rrsig(root, ".", QueryType::DS, &refs));
        }
        cache
            .write()
            .unwrap()
            .insert(child, QueryType::DS, &mk_pkt(answers));
    }

    fn mldsa_dnskey(owner: &str) -> DnsRecord {
        DnsRecord::DNSKEY {
            domain: owner.into(),
            flags: 257,
            protocol: 3,
            algorithm: 18,
            public_key: vec![0xAB; 1312],
            ttl: 3600,
        }
    }

    #[tokio::test]
    async fn ds_naming_only_unsupported_algorithms_is_insecure() {
        let (cache, srtt, stats) = empty_ctx();
        let (root, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        seed_ds(&cache, "test", &[&pq], Some(&root));

        let status = validate_chain("test", &[pq], &cache, &[], &srtt, &anchors, 0, &stats).await;
        assert_eq!(status, DnssecStatus::Insecure);
    }

    // The downgrade guard: Insecure is only earned by a DS RRset the parent signed.
    #[tokio::test]
    async fn unsigned_ds_naming_unsupported_algorithms_is_bogus() {
        let (cache, srtt, stats) = empty_ctx();
        let (_, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        seed_ds(&cache, "test", &[&pq], None);

        let status = validate_chain("test", &[pq], &cache, &[], &srtt, &anchors, 0, &stats).await;
        assert_eq!(status, DnssecStatus::Bogus);
    }

    // A usable DS beside the unsupported one keeps the zone on the usable path:
    // stripping that path's signature must not fall back to Insecure.
    #[tokio::test]
    async fn unsupported_ds_beside_a_usable_one_still_requires_the_usable_path() {
        let (cache, srtt, stats) = empty_ctx();
        let (root, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        let ksk = mk_dnskey("test", &mk_signer(257));
        seed_ds(&cache, "test", &[&pq, &ksk], Some(&root));

        let unsigned_set = [pq, ksk];
        let status = validate_chain(
            "test",
            &unsigned_set,
            &cache,
            &[],
            &srtt,
            &anchors,
            0,
            &stats,
        )
        .await;
        assert_eq!(status, DnssecStatus::Bogus);
    }

    /// Verdict for an A record at `owner` carrying one algorithm-18 RRSIG
    /// from "test", a zone the chain proves Insecure.
    async fn verdict_for_test_signed_unsupported(owner: &str) -> RrsetVerdict {
        let (cache, srtt, stats) = empty_ctx();
        let (root, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        seed_ds(&cache, "test", &[&pq], Some(&root));
        cache
            .write()
            .unwrap()
            .insert("test", QueryType::DNSKEY, &mk_pkt(vec![pq.clone()]));

        let a = DnsRecord::A {
            domain: owner.into(),
            addr: "192.0.2.1".parse().unwrap(),
            ttl: 3600,
        };
        let mut rrsig = mk_rrsig(&mk_signer(256), "test", QueryType::A, &[&a]);
        if let (
            DnsRecord::RRSIG {
                algorithm, key_tag, ..
            },
            DnsRecord::DNSKEY {
                flags, public_key, ..
            },
        ) = (&mut rrsig, &pq)
        {
            *algorithm = 18;
            *key_tag = compute_key_tag(*flags, 3, 18, public_key);
        }

        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        let rrsigs = matching_rrsigs_for(&[&rrsig], owner, QueryType::A);
        verify_rrset(owner, QueryType::A, &[&a], &rrsigs, &ctx).await
    }

    #[tokio::test]
    async fn answer_signed_only_with_an_unsupported_algorithm_is_insecure() {
        assert_eq!(
            verdict_for_test_signed_unsupported("www.test").await,
            RrsetVerdict::Insecure
        );
    }

    // A forged RRSIG naming an unrelated Insecure zone must not downgrade
    // an answer from a zone it cannot sign.
    #[tokio::test]
    async fn rrsig_from_a_zone_outside_the_owner_is_ignored() {
        assert_eq!(
            verdict_for_test_signed_unsupported("www.bank.example").await,
            RrsetVerdict::Bogus
        );
    }

    // The .cat shape: the TLD is Insecure to us, so a properly signed zone
    // below it is Insecure too, not Bogus.
    #[tokio::test]
    async fn signed_zone_below_an_insecure_parent_is_insecure() {
        let (cache, srtt, stats) = empty_ctx();
        let (root, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        seed_ds(&cache, "test", &[&pq], Some(&root));
        cache
            .write()
            .unwrap()
            .insert("test", QueryType::DNSKEY, &mk_pkt(vec![pq]));

        // sub.test: a real KSK, self-signed. Its DS is signed with algorithm 18
        // at the parent, which nothing here can check.
        let sub = mk_signer(257);
        let sub_dk = mk_dnskey("sub.test", &sub);
        let selfsig = mk_rrsig(&sub, "sub.test", QueryType::DNSKEY, &[&sub_dk]);
        let sub_records = vec![sub_dk.clone(), selfsig];
        let sub_ds = mk_ds("sub.test", &sub_dk);
        let mut pq_sig = mk_rrsig(&sub, "test", QueryType::DS, &[&sub_ds]);
        if let DnsRecord::RRSIG { algorithm, .. } = &mut pq_sig {
            *algorithm = 18;
        }
        cache
            .write()
            .unwrap()
            .insert("sub.test", QueryType::DS, &mk_pkt(vec![sub_ds, pq_sig]));
        cache
            .write()
            .unwrap()
            .insert("sub.test", QueryType::DNSKEY, &mk_pkt(sub_records));

        let a = DnsRecord::A {
            domain: "www.sub.test".into(),
            addr: "192.0.2.1".parse().unwrap(),
            ttl: 3600,
        };
        let rrsig = mk_rrsig(&sub, "sub.test", QueryType::A, &[&a]);
        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        let verdict = verify_rrset("www.sub.test", QueryType::A, &[&a], &[&rrsig], &ctx).await;
        assert_eq!(verdict, RrsetVerdict::Insecure);
    }

    // "test" delegates a.b.test itself: b.test owns no DNSKEY, and test signed
    // the DS. A DS answer that holds another owner's signed DS decides nothing.
    #[tokio::test]
    async fn zone_cut_comes_from_the_ds_signer_and_owner() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        let child = mk_signer(257);
        let verdict = |zone: &'static str, ds_answer: Vec<DnsRecord>| {
            let child_dk = mk_dnskey(zone, &child);
            let selfsig = mk_rrsig(&child, zone, QueryType::DNSKEY, &[&child_dk]);
            let ds_answer = mk_pkt(ds_answer);
            cache
                .write()
                .unwrap()
                .insert(zone, QueryType::DS, &ds_answer);
            let keys = mk_pkt(vec![child_dk, selfsig]);
            cache
                .write()
                .unwrap()
                .insert(zone, QueryType::DNSKEY, &keys);
            let a = a_at(&format!("www.{zone}"));
            let rrsig = mk_rrsig(&child, zone, QueryType::A, &[&a]);
            let ctx = &ctx;
            async move { verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], ctx).await }
        };
        let grandchild = mk_ds("a.b.test", &mk_dnskey("a.b.test", &child));
        let mut junk_first = signed_by_test(&ksk, std::slice::from_ref(&grandchild));
        let junk = mk_rrsig(&mk_signer(257), "b.test", QueryType::DS, &[&grandchild]);
        junk_first.insert(1, junk);
        assert_eq!(
            verdict("a.b.test", junk_first).await,
            RrsetVerdict::Verified
        );
        let forged_sig = mk_rrsig(&mk_signer(257), "test", QueryType::DS, &[&grandchild]);
        let forged = verdict("a.b.test", vec![grandchild, forged_sig]).await;
        assert_eq!(forged, RrsetVerdict::Bogus);
        let sibling = mk_ds("other.test", &mldsa_dnskey("other.test"));
        let sibling = signed_by_test(&ksk, &[sibling]);
        assert_eq!(verdict("sub.test", sibling).await, RrsetVerdict::Bogus);
        let foreign = mk_ds("victim.example", &mk_dnskey("victim.example", &child));
        let foreign = signed_by_test(&ksk, &[foreign]);
        let signed_by_an_unrelated_zone = verdict("victim.example", foreign).await;
        assert_eq!(signed_by_an_unrelated_zone, RrsetVerdict::Bogus);
    }

    // Sign `record` in zone "test" (DNSKEY pre-seeded in cache), corrupt the
    // signature, and validate the full response.
    async fn tampered_rrset_status(record: DnsRecord) -> DnssecStatus {
        let (cache, srtt, _stats) = empty_ctx();
        let zsk = mk_signer(256);
        cache.write().unwrap().insert(
            "test",
            QueryType::DNSKEY,
            &mk_pkt(vec![mk_dnskey("test", &zsk)]),
        );

        let mut rrsig = mk_rrsig(&zsk, "test", record.query_type(), &[&record]);
        if let DnsRecord::RRSIG { signature, .. } = &mut rrsig {
            signature[0] ^= 0xFF;
        }

        let response = mk_pkt(vec![record, rrsig]);
        validate_response(&response, &cache, &[], &srtt).await.0
    }

    // Issue #324: TXT has no DnsRecord variant, so group_rrsets keyed the rrset
    // UNKNOWN(16) while matching_rrsigs_for compares against from_num(16) = TXT.
    // No RRSIG ever matched, the rrset was skipped, and a tampered answer
    // fell through to Secure.
    #[tokio::test]
    async fn issue_324_tampered_txt_must_not_report_secure() {
        let txt = mk_unknown("www.test", QueryType::TXT, b"\x10v=spf1 -all TAMPERED");
        assert_eq!(
            tampered_rrset_status(txt).await,
            DnssecStatus::Bogus,
            "TXT rrset with an unverifiable signature must not report Secure"
        );
    }

    // Control: the identical tamper on a type WITH a DnsRecord variant is caught.
    #[tokio::test]
    async fn issue_324_control_tampered_a_is_bogus() {
        let a = DnsRecord::A {
            domain: "www.test".into(),
            addr: "6.6.6.6".parse().unwrap(),
            ttl: 3600,
        };
        assert_eq!(tampered_rrset_status(a).await, DnssecStatus::Bogus);
    }

    fn b64(s: &str) -> Vec<u8> {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(s).unwrap()
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A DS RRset signed by a live TLD ZSK, captured 2026-09-11. Checked through
    /// verify_signature so the RRSIG validity window never expires the test.
    fn live_ds_signature_verifies(ds: DnsRecord, rrsig: DnsRecord, zsk: &str) -> bool {
        let DnsRecord::RRSIG {
            algorithm,
            signature,
            ..
        } = &rrsig
        else {
            unreachable!()
        };
        let signed_data = build_signed_data(&rrsig, &[&ds]).unwrap();
        verify_signature(*algorithm, &b64(zsk), &signed_data, signature)
    }

    #[test]
    fn rsasha256_1024_bit_zsk_verifies() {
        let ds = DnsRecord::DS {
            domain: "nic.ai".into(),
            key_tag: 53391,
            algorithm: 8,
            digest_type: 2,
            digest: hex("D880BB4B7B0AF74C6F169429C62E5AB7E3410657EA6D0669599FC5DBFE8EE4E6"),
            ttl: 3600,
        };
        let rrsig = DnsRecord::RRSIG {
            domain: "nic.ai".into(),
            type_covered: QueryType::DS.to_num(),
            algorithm: 8,
            labels: 2,
            original_ttl: 3600,
            expiration: 1790782625,
            inception: 1788964625,
            key_tag: 6279,
            signer_name: "ai".into(),
            signature: b64("aP/1l5RRjPWnS/Fo9knABTQuM5umD/eoqGrb2aE8mzWHR8Cqp0POvd9NKV/GF3rRHXR7olJtW89HUEEospxO2QWUNJIHmbUSTHpL5JZ6I7SRr+umrT1zoel10darxRbIbHdnrc4Pzi5TpBFQUWf/nSoIZi3y6kpHza/MzvSQpew="),
            ttl: 3600,
        };
        let ai_zsk = "AwEAAcGXGF627sAmlBH23MZ6x9tEv3YDch+dlYs0NrgvLZ7SfrK2BFfBs0AxA4sPCV+89VfKYLaWQwTzbNbfNeaycYLV8/xz9Iu6V4JkMJsMlMWHqjncrUDdOzr26ALzsDIhCInPmG6vVbctqcVZm7eiXAQ++5Cr6MTl1juJHzqM7phz";
        assert!(live_ds_signature_verifies(ds, rrsig, ai_zsk));
    }

    #[test]
    fn rsasha512_1280_bit_zsk_verifies() {
        let ds = DnsRecord::DS {
            domain: "gencat.cat".into(),
            key_tag: 35027,
            algorithm: 8,
            digest_type: 2,
            digest: hex("56A4B8DF62E9269FF770C0A9BF7D1EBC59C3191CCFC271FA78251986AC38B7BA"),
            ttl: 3600,
        };
        let rrsig = DnsRecord::RRSIG {
            domain: "gencat.cat".into(),
            type_covered: QueryType::DS.to_num(),
            algorithm: 10,
            labels: 2,
            original_ttl: 3600,
            expiration: 1789854697,
            inception: 1788645097,
            key_tag: 9062,
            signer_name: "cat".into(),
            signature: b64("EK7feEBxfZkb3mcIeu+Z44yentwH04Ag38901PAKfmybWG/kRwQxCQFKHYhuUVfkn5Q8w1chw+L67VhwLZuuMPXO62VRZKkTfU0Nk7OGMOTrZOwECEmRuYB5Ow52lyu6RNXcJ7gcz7XSij6kNuEFIFrBPNNRxAywEZZ3waSeTazS5v0eZDQW9t0j+DjQ91Pg3xfnAUacXr97q+8wvb3orQ=="),
            ttl: 3600,
        };
        let cat_zsk = "AwEAAYPc5dIszzH82GAg5rOm6ML7AKWqvAgY8WSfSH8x3mOXfhMeKJ0MWZbMi8CPJNaDMZgvmd4IKxBLtzGkJTN+br59Pu6nDujgBTXRC2oE4VYYVw2bpwIiWPitkmcbeqSR3W8XTV0mSYYGknoNEwmLppEk7ZMcs59culVqM99KLbTKkfcwsPVX8I3fA9efhXPchkuXkmj79gLZFduyPM0hU4k=";
        assert!(live_ds_signature_verifies(ds, rrsig, cat_zsk));
    }

    #[test]
    fn ecdsa_p384_signature_verifies() {
        use ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING;
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let dnskey = &key.public_key().as_ref()[1..];
        let sig = key.sign(&rng, b"signed data").unwrap();

        assert!(verify_signature(14, dnskey, b"signed data", sig.as_ref()));
        assert!(!verify_signature(14, dnskey, b"tampered", sig.as_ref()));
        assert!(!verify_signature(13, dnskey, b"signed data", sig.as_ref()));
    }

    fn mk_unknown(domain: &str, qtype: QueryType, data: &[u8]) -> DnsRecord {
        DnsRecord::UNKNOWN {
            domain: domain.into(),
            qtype: qtype.to_num(),
            data: data.to_vec(),
            ttl: 3600,
        }
    }

    #[test]
    fn genuine_txt_and_https_signatures_verify() {
        let zsk = mk_signer(256);
        let dk = mk_dnskey("test", &zsk);

        for (qtype, rdata) in [
            (QueryType::TXT, &b"\x0bv=spf1 -all"[..]),
            // HTTPS: priority=1, target=root, alpn="h2"
            (QueryType::HTTPS, &b"\x00\x01\x00\x00\x01\x00\x03\x02h2"[..]),
        ] {
            let rr = mk_unknown("www.test", qtype, rdata);
            let refs = [&rr];
            let rrsig = mk_rrsig(&zsk, "test", qtype, &refs);
            assert!(
                rrsig_verified_by(&rrsig, &dk, &refs, &Mutex::default()),
                "genuine {qtype:?} signature must verify"
            );

            let tampered = mk_unknown("www.test", qtype, b"\x08TAMPERED");
            assert!(
                !rrsig_verified_by(&rrsig, &dk, &[&tampered], &Mutex::default()),
                "tampered {qtype:?} rdata must not verify"
            );
        }
    }

    // RFC 4034 §6.3 orders an RRset by RDATA alone. The shorter record here has
    // the larger RDATA, so an RDLENGTH-first sort would put it first and rebuild
    // bytes the signer never signed (ai.'s mixed 1024/2048-bit ZSKs hit this).
    #[test]
    fn canonical_rrset_order_ignores_rdata_length() {
        let zsk = mk_signer(256);
        let short_high = mk_unknown("www.test", QueryType::TXT, b"\x02zz");
        let long_low = mk_unknown("www.test", QueryType::TXT, b"\x01a\x01a");
        let rrset = [&short_high, &long_low];
        let rrsig = mk_rrsig(&zsk, "test", QueryType::TXT, &rrset);

        let data = build_signed_data(&rrsig, &rrset).unwrap();
        let pos = |rdata: &[u8]| data.windows(rdata.len()).position(|w| w == rdata);
        assert!(pos(b"\x00\x04\x01a\x01a") < pos(b"\x00\x03\x02zz"));
    }

    // RFC 4034 §6.2: the signer canonicalizes the SRV target to lowercase, so a
    // response carrying the target with its original casing must still verify.
    #[test]
    fn srv_with_uppercase_target_verifies_against_canonical_signature() {
        let zsk = mk_signer(256);
        let dk = mk_dnskey("test", &zsk);

        let srv_rdata = |target_case: &[u8]| {
            let mut d = vec![0, 10, 0, 5, 0x13, 0xc4]; // prio=10 weight=5 port=5060
            d.push(3);
            d.extend(target_case);
            d.extend(b"\x04test\x00");
            d
        };
        let canonical = mk_unknown("_sip._udp.test", QueryType::SRV, &srv_rdata(b"sip"));
        let as_served = mk_unknown("_sip._udp.test", QueryType::SRV, &srv_rdata(b"SIP"));

        let rrsig = mk_rrsig(&zsk, "test", QueryType::SRV, &[&canonical]);
        assert!(rrsig_verified_by(
            &rrsig,
            &dk,
            &[&as_served],
            &Mutex::default()
        ));
    }

    #[test]
    fn naptr_canonical_downcases_only_the_replacement_name() {
        // order=100 pref=10, flags="S", services="SIP+D2U", regexp="", replacement=Sip.Test.
        let mut rdata = vec![0, 100, 0, 10];
        rdata.extend(b"\x01S\x07SIP+D2U\x00");
        rdata.extend(b"\x03Sip\x04Test\x00");

        let canon = canonical_unknown_rdata(QueryType::NAPTR, &rdata);
        let mut want = vec![0, 100, 0, 10];
        want.extend(b"\x01S\x07SIP+D2U\x00"); // character-strings untouched
        want.extend(b"\x03sip\x04test\x00");
        assert_eq!(canon, want);
    }
    fn nodata_nsec(owner: &str) -> DnsRecord {
        DnsRecord::NSEC {
            domain: owner.into(),
            next_domain: format!("zzz.{}", owner),
            type_bitmap: vec![],
            ttl: 3600,
        }
    }

    // A signed denial is only as good as the chain behind its signer's DNSKEY;
    // a key that is merely cached proves nothing.
    #[tokio::test]
    async fn denial_signed_by_an_unchained_key_is_not_secure() {
        let (cache, srtt, _stats) = empty_ctx();
        let attacker = mk_signer(257);
        cache.write().unwrap().insert(
            "test",
            QueryType::DNSKEY,
            &mk_pkt(vec![mk_dnskey("test", &attacker)]),
        );
        let nsec = nodata_nsec("www.test");
        let sig = mk_rrsig(&attacker, "test", QueryType::NSEC, &[&nsec]);

        let mut response = DnsPacket::new();
        response.questions.push(crate::question::DnsQuestion::new(
            "www.test".into(),
            QueryType::A,
        ));
        response.authorities = vec![nsec, sig];

        let status = validate_response(&response, &cache, &[], &srtt).await.0;
        assert_eq!(status, DnssecStatus::Bogus);
    }

    /// Zone "test" chained to a test root; its KSK also signs data.
    fn seed_chained_test_zone(cache: &RwLock<DnsCache>) -> (TestSigner, Vec<DnsRecord>) {
        let (root, anchors) = seed_test_root(cache);
        let ksk = mk_signer(257);
        let dk = mk_dnskey("test", &ksk);
        seed_ds(cache, "test", &[&dk], Some(&root));
        let selfsig = mk_rrsig(&ksk, "test", QueryType::DNSKEY, &[&dk]);
        cache
            .write()
            .unwrap()
            .insert("test", QueryType::DNSKEY, &mk_pkt(vec![dk, selfsig]));
        (ksk, anchors)
    }

    #[tokio::test]
    async fn denial_signed_by_a_chained_key_verifies() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);

        let nsec = nodata_nsec("www.test");
        let sig = mk_rrsig(&ksk, "test", QueryType::NSEC, &[&nsec]);
        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        let verdict = verify_denial_rrsets(&[nsec], &[&sig], &ctx).await;
        assert_eq!(verdict, RrsetVerdict::Verified);
    }

    // Verifying www.test interleaves four checks with three cache lookups:
    // DNSKEY(test), check A, DS(test), check DNSKEY(test), DNSKEY(.), check
    // DNSKEY(.), check DS. Leaving fewer checks exhausts the budget at each
    // step in turn; no lookup may follow the last check.
    #[tokio::test]
    async fn spent_signature_budget_stops_validation() {
        let max = MAX_SIGNATURE_CHECKS;
        for (spent, expected, lookups) in [
            (max - 4, RrsetVerdict::Verified, 3),
            (max - 3, RrsetVerdict::Bogus, 3),
            (max - 2, RrsetVerdict::Bogus, 2),
            (max - 1, RrsetVerdict::Bogus, 1),
            (max, RrsetVerdict::Bogus, 0),
        ] {
            let (cache, srtt, stats) = empty_ctx();
            let (ksk, anchors) = seed_chained_test_zone(&cache);
            stats.lock().unwrap().signature_checks = spent;
            let a = DnsRecord::A {
                domain: "www.test".into(),
                addr: "192.0.2.1".parse().unwrap(),
                ttl: 3600,
            };
            let rrsig = mk_rrsig(&ksk, "test", QueryType::A, &[&a]);
            let ctx = ValidationCtx {
                cache: &cache,
                root_hints: &[],
                srtt: &srtt,
                trust_anchors: &anchors,
                stats: &stats,
            };
            let verdict = verify_rrset("www.test", QueryType::A, &[&a], &[&rrsig], &ctx).await;
            assert_eq!(verdict, expected, "{spent} checks already spent");
            let stats = stats.lock().unwrap();
            assert!(stats.signature_checks <= max);
            assert_eq!(
                stats.dnskey_cache_hits + stats.ds_cache_hits,
                lookups,
                "{spent} checks already spent"
            );
        }
    }

    // The budget must refuse floods, not RRsets where a few invalid signatures
    // precede the valid one.
    #[tokio::test]
    async fn invalid_signature_minority_still_validates() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let a = DnsRecord::A {
            domain: "www.test".into(),
            addr: "192.0.2.1".parse().unwrap(),
            ttl: 3600,
        };
        let good_sig = mk_rrsig(&ksk, "test", QueryType::A, &[&a]);
        let mut sigs: Vec<DnsRecord> = (0..3)
            .map(|_| {
                let mut bad_sig = good_sig.clone();
                if let DnsRecord::RRSIG { signature, .. } = &mut bad_sig {
                    signature.fill(0xAA);
                }
                bad_sig
            })
            .collect();
        sigs.push(good_sig);
        let sig_refs: Vec<&DnsRecord> = sigs.iter().collect();
        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        let verdict = verify_rrset("www.test", QueryType::A, &[&a], &sig_refs, &ctx).await;
        assert_eq!(verdict, RrsetVerdict::Verified);
    }

    #[tokio::test]
    async fn unsigned_answer_with_unrelated_rrsig_must_not_validate_secure() {
        let (cache, srtt, _) = empty_ctx();
        let a = DnsRecord::A {
            domain: "www.test".into(),
            addr: "192.0.2.1".parse().unwrap(),
            ttl: 3600,
        };
        let unrelated_sig = mk_rrsig(&mk_signer(256), "test", QueryType::AAAA, &[&a]);
        let response = mk_pkt(vec![a, unrelated_sig]);
        let (status, _) = validate_response(&response, &cache, &[], &srtt).await;
        assert_ne!(status, DnssecStatus::Secure);
    }

    #[tokio::test]
    async fn signer_fetches_share_one_query_budget() {
        let mut refused = DnsPacket::new();
        refused.header.response = true;
        refused.header.rescode = crate::header::ResultCode::REFUSED;
        let (upstream_a, mut sent_a) = crate::testutil::recording_upstream(refused.clone()).await;
        let (upstream_b, mut sent_b) = crate::testutil::recording_upstream(refused).await;
        let (cache, srtt, _) = empty_ctx();
        let a = DnsRecord::A {
            domain: "www.test".into(),
            addr: "192.0.2.1".parse().unwrap(),
            ttl: 3600,
        };
        let proto = mk_rrsig(&mk_signer(256), "test", QueryType::A, &[&a]);
        let mut answers = vec![a];
        for i in 0..100 {
            let mut sig = proto.clone();
            if let DnsRecord::RRSIG { signer_name, .. } = &mut sig {
                *signer_name = format!("s{i}.example");
            }
            answers.push(sig);
        }
        validate_response(&mk_pkt(answers), &cache, &[upstream_a, upstream_b], &srtt).await;
        let mut queries = 0;
        while sent_a.try_recv().is_ok() || sent_b.try_recv().is_ok() {
            queries += 1;
        }
        assert!(
            queries <= crate::recursive::MAX_TOTAL_QUERIES,
            "{queries} queries"
        );
    }

    fn nsec(owner: &str, next: &str) -> DnsRecord {
        typed_nsec(owner, next, &[])
    }

    fn typed_nsec(owner: &str, next: &str, types: &[u16]) -> DnsRecord {
        DnsRecord::NSEC {
            domain: owner.into(),
            next_domain: next.into(),
            type_bitmap: bitmap(types),
            ttl: 3600,
        }
    }

    fn bitmap(types: &[u16]) -> Vec<u8> {
        let mut window = [0u8; 32];
        for t in types {
            window[*t as usize / 8] |= 0x80 >> (t % 8);
        }
        let len = window.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        if len == 0 {
            vec![]
        } else {
            [&[0, len as u8], &window[..len]].concat()
        }
    }

    // b.test is an empty non-terminal: the apex NSEC runs to a.b.test, so the
    // same record proves NODATA and refutes NXDOMAIN.
    #[test]
    fn empty_non_terminal_is_nodata_not_nxdomain() {
        let apex = typed_nsec("test", "a.b.test", APEX_TYPES);
        let nx = validate_denial(std::slice::from_ref(&apex), "b.test", 1, true);
        let nodata = validate_denial(std::slice::from_ref(&apex), "b.test", 1, false);
        // *.test exists only through a.*.test, so x.test matches the wildcard.
        let wildcard = [
            typed_nsec("test", "a.*.test", APEX_TYPES),
            nsec("a.*.test", "test"),
        ];
        let under_wildcard = validate_denial(&wildcard, "x.test", 1, true);
        assert_eq!(
            (nx, nodata, under_wildcard),
            (
                DnssecStatus::Bogus,
                DnssecStatus::Secure,
                DnssecStatus::Bogus
            )
        );
    }

    // `a\.b.test` is one label below test, so test is its closest encloser and
    // `*.test` its wildcard; `x\.b.test` is not below b.test.
    #[test]
    fn escaped_dots_stay_inside_labels_in_denials() {
        let wildcard_exists = [nsec("*.test", "b.test"), nsec("b.test", "c.test")];
        let nsec_nx = validate_denial(&wildcard_exists, "a\\.b.test", 1, true);
        let mut nsec3_proof = ce_proof("b.test", &[1], "a\\.b.test", 0);
        let wildcard = h("*.b.test");
        nsec3_proof.push(nsec3(
            &step(&wildcard, false),
            step(&wildcard, true),
            0,
            &[],
        ));
        let nsec3_nx = validate_denial(&nsec3_proof, "a\\.b.test", 1, true);
        let empty_non_terminal = validate_denial(&[nsec("test", "x\\.b.test")], "b.test", 1, false);
        assert_eq!(
            (nsec_nx, nsec3_nx, empty_non_terminal),
            (
                DnssecStatus::Bogus,
                DnssecStatus::Bogus,
                DnssecStatus::Bogus
            )
        );
    }

    #[test]
    fn nxdomain_needs_the_wildcard_at_the_closest_encloser_denied() {
        let covering = nsec("a.example.com", "g.example.com");
        assert_eq!(
            validate_denial(&[covering.clone()], "foo.example.com", 1, true),
            DnssecStatus::Bogus
        );
        let apex = nsec("example.com", "a.example.com");
        assert_eq!(
            validate_denial(&[covering, apex], "foo.example.com", 1, true),
            DnssecStatus::Secure
        );
    }

    // One RRset can hold many NSECs that cover QNAME. They share at most one
    // closest encloser per label of QNAME (two for www.test), so the wildcard
    // is looked up once per encloser, not once per cover.
    #[test]
    fn nsec_nxdomain_check_is_linear_in_records() {
        let covers: Vec<DnsRecord> = (0..1000)
            .map(|i| nsec("a.test", &format!("z{i}.test")))
            .collect();
        NSEC_RANGE_CHECKS.with(|n| n.set(0));
        let status = validate_denial(&covers, "www.test", 1, true);
        let checks = NSEC_RANGE_CHECKS.with(|n| n.get());
        assert_eq!(status, DnssecStatus::Bogus);
        assert!(checks <= 3 * covers.len(), "{checks} range checks");
    }

    // *.b.example.com exists, so a.b.example.com is synthesized from it; the
    // apex NSEC denies only *.example.com, the wrong wildcard.
    #[test]
    fn nxdomain_is_not_proven_under_an_existing_wildcard() {
        let proof = [
            nsec("*.b.example.com", "c.b.example.com"),
            nsec("example.com", "b.example.com"),
        ];
        assert_eq!(
            validate_denial(&proof, "a.b.example.com", 1, true),
            DnssecStatus::Bogus
        );
    }

    fn h(name: &str) -> Vec<u8> {
        nsec3_hash(name, 1, 0, &[]).unwrap()
    }

    /// `hash` plus or minus one, so a range between the two covers only `hash`.
    fn step(hash: &[u8], up: bool) -> Vec<u8> {
        let mut out = hash.to_vec();
        for b in out.iter_mut().rev() {
            let (v, wrapped) = if up {
                b.overflowing_add(1)
            } else {
                b.overflowing_sub(1)
            };
            *b = v;
            if !wrapped {
                break;
            }
        }
        out
    }

    /// Base32hex of a 160-bit hash: 32 characters, no padding.
    fn hash_label(hash: &[u8]) -> String {
        const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
        let (mut acc, mut bits, mut out) = (0u32, 0, String::new());
        for &b in hash {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[(acc >> bits & 31) as usize] as char);
            }
            acc &= (1 << bits) - 1;
        }
        out
    }

    fn nsec3(owner: &[u8], next: Vec<u8>, flags: u8, types: &[u16]) -> DnsRecord {
        DnsRecord::NSEC3 {
            domain: format!("{}.test", hash_label(owner)),
            hash_algorithm: 1,
            flags,
            iterations: 0,
            salt: vec![],
            next_hashed_owner: next,
            type_bitmap: bitmap(types),
            ttl: 3600,
        }
    }

    const APEX_TYPES: &[u16] = &[2, 6]; // NS SOA
    const CUT_TYPES: &[u16] = &[2, 43]; // NS DS
    const DNAME_TYPES: &[u16] = &[39];

    /// `ce` matched with `ce_types`, and `covered` covered by a record with
    /// `cover_flags`.
    fn ce_proof(ce: &str, ce_types: &[u16], covered: &str, cover_flags: u8) -> Vec<DnsRecord> {
        let (ce, covered) = (h(ce), h(covered));
        vec![
            nsec3(&ce, step(&ce, true), 0, ce_types),
            nsec3(
                &step(&covered, false),
                step(&covered, true),
                cover_flags,
                &[],
            ),
        ]
    }

    // A closest encloser at a zone cut or a DNAME holds no names below it
    // (RFC 5155 §8.3, RFC 6840 §4.1).
    #[test]
    fn nsec3_nxdomain_closest_encloser_is_not_a_cut_or_dname() {
        for (ce, ce_types, want) in [
            ("test", APEX_TYPES, DnssecStatus::Secure),
            ("sub.test", &[][..], DnssecStatus::Secure),
            ("sub.test", CUT_TYPES, DnssecStatus::Bogus),
            ("sub.test", DNAME_TYPES, DnssecStatus::Bogus),
        ] {
            let qname = format!("www.{ce}");
            let mut proof = ce_proof(ce, ce_types, &qname, 0);
            let wc = h(&format!("*.{ce}"));
            proof.push(nsec3(&step(&wc, false), step(&wc, true), 0, &[]));
            let status = validate_denial(&proof, &qname, 1, true);
            assert_eq!(status, want, "{ce} {ce_types:?}");
        }
    }

    // RFC 4035 §5.4: the same holds for an NSEC whose owner is an ancestor.
    #[test]
    fn nsec_nxdomain_cover_is_not_a_cut_or_dname() {
        for (owner, types, want) in [
            ("test", APEX_TYPES, DnssecStatus::Secure),
            ("sub.test", &[1][..], DnssecStatus::Secure),
            ("sub.test", CUT_TYPES, DnssecStatus::Bogus),
            ("sub.test", DNAME_TYPES, DnssecStatus::Bogus),
        ] {
            let qname = format!("www.{owner}");
            let cover = typed_nsec(owner, "zzz.test", types);
            let status = validate_denial(&[cover], &qname, 1, true);
            assert_eq!(status, want, "{owner} {types:?}");
        }
    }

    // The root has no parent, so it denies its own DS. The parser spells it "".
    #[test]
    fn root_ds_denial_comes_from_the_root() {
        for root in ["", "."] {
            let apex = typed_nsec(root, "aaa", APEX_TYPES);
            let sig = mk_rrsig(&mk_signer(257), root, QueryType::NSEC, &[&apex]);
            let zone = denial_zone(&[&sig], root, QueryType::DS.to_num());
            assert_eq!(zone, Some(root), "{root:?}");
        }
    }

    // The parent's record at a zone cut lists only what the parent holds
    // there (RFC 4034 §4.1.2), so it proves NODATA for DS alone.
    #[test]
    fn nodata_at_a_zone_cut_covers_ds_only() {
        for (name, types, qtype, want) in [
            ("test", APEX_TYPES, QueryType::A, DnssecStatus::Secure),
            ("sub.test", &[2][..], QueryType::DS, DnssecStatus::Secure),
            ("sub.test", CUT_TYPES, QueryType::A, DnssecStatus::Bogus),
        ] {
            let q = h(name);
            let nsec3_match = nsec3(&q, step(&q, true), 0, types);
            for record in [nsec3_match, typed_nsec(name, "zzz.test", types)] {
                let status = validate_denial(&[record], name, qtype.to_num(), false);
                assert_eq!(status, want, "{name} {types:?} {qtype:?}");
            }
        }
    }

    fn opt_out_proof(cover_flags: u8) -> Vec<DnsRecord> {
        ce_proof("test", APEX_TYPES, "unsigned.test", cover_flags)
    }

    fn ds_nodata(authorities: &[DnsRecord], qname: &str) -> DnssecStatus {
        validate_denial(authorities, qname, QueryType::DS.to_num(), false)
    }

    #[test]
    fn nsec3_opt_out_proves_ds_nodata_insecure() {
        for (cover_flags, want) in [
            (NSEC3_OPT_OUT, DnssecStatus::Insecure),
            (0, DnssecStatus::Bogus),
        ] {
            let status = ds_nodata(&opt_out_proof(cover_flags), "unsigned.test");
            assert_eq!(status, want, "cover flags {cover_flags}");
        }
    }

    #[test]
    fn nsec3_opt_out_applies_to_ds_only() {
        let a = QueryType::A.to_num();
        let status = validate_denial(&opt_out_proof(NSEC3_OPT_OUT), "unsigned.test", a, false);
        assert_eq!(status, DnssecStatus::Bogus);
    }

    #[test]
    fn nsec3_opt_out_needs_the_closest_encloser_matched() {
        let cover_only = opt_out_proof(NSEC3_OPT_OUT).split_off(1);
        assert_eq!(ds_nodata(&cover_only, "unsigned.test"), DnssecStatus::Bogus);
    }

    #[test]
    fn nsec3_opt_out_covers_the_next_closer_name() {
        let qname = "a.unsigned.test";
        let next_closer = ce_proof("test", APEX_TYPES, "unsigned.test", NSEC3_OPT_OUT);
        assert_eq!(ds_nodata(&next_closer, qname), DnssecStatus::Insecure);
        let only_qname = ce_proof("test", APEX_TYPES, qname, NSEC3_OPT_OUT);
        assert_eq!(ds_nodata(&only_qname, qname), DnssecStatus::Bogus);
    }

    #[test]
    fn nsec3_matched_ds_owner_ignores_opt_out() {
        let q = h("unsigned.test");
        for (types, want) in [
            (&[2][..], DnssecStatus::Secure),
            (CUT_TYPES, DnssecStatus::Bogus),
        ] {
            let mut proof = opt_out_proof(NSEC3_OPT_OUT);
            proof.push(nsec3(&q, step(&q, true), NSEC3_OPT_OUT, types));
            assert_eq!(ds_nodata(&proof, "unsigned.test"), want, "types {types:?}");
        }
    }

    #[test]
    fn nsec3_records_with_other_parameters_are_ignored() {
        for (record, field) in [
            (1, "algorithm"),
            (0, "flags"),
            (1, "flags"),
            (1, "iterations"),
            (1, "salt"),
        ] {
            let mut proof = opt_out_proof(NSEC3_OPT_OUT);
            let DnsRecord::NSEC3 {
                hash_algorithm,
                flags,
                iterations,
                salt,
                ..
            } = &mut proof[record]
            else {
                unreachable!()
            };
            match field {
                "algorithm" => *hash_algorithm = 2,
                "flags" => *flags |= 0x02,
                "iterations" => *iterations = 1,
                _ => *salt = vec![0xab],
            }
            let status = ds_nodata(&proof, "unsigned.test");
            assert_eq!(status, DnssecStatus::Bogus, "{field} of record {record}");
        }
    }

    #[test]
    fn nsec3_denial_without_a_usable_record_is_bogus() {
        let mut proof = opt_out_proof(NSEC3_OPT_OUT);
        for r in &mut proof {
            if let DnsRecord::NSEC3 { hash_algorithm, .. } = r {
                *hash_algorithm = 2;
            }
        }
        assert_eq!(ds_nodata(&proof, "unsigned.test"), DnssecStatus::Bogus);
    }

    fn nxdomain_proof(cover_flags: u8) -> Vec<DnsRecord> {
        let mut proof = ce_proof("test", APEX_TYPES, "www.test", cover_flags);
        let wc = h("*.test");
        proof.push(nsec3(&step(&wc, false), step(&wc, true), 0, &[]));
        proof
    }

    #[test]
    fn nsec3_nxdomain_with_an_opt_out_cover_is_insecure() {
        for (cover_flags, want) in [
            (0, DnssecStatus::Secure),
            (NSEC3_OPT_OUT, DnssecStatus::Insecure),
        ] {
            let status = validate_denial(&nxdomain_proof(cover_flags), "www.test", 1, true);
            assert_eq!(status, want, "cover flags {cover_flags}");
        }
    }

    #[test]
    fn nsec3_nxdomain_needs_the_next_closer_and_wildcard_covered() {
        for missing in [1, 2] {
            let mut proof = nxdomain_proof(0);
            proof.remove(missing);
            let status = validate_denial(&proof, "www.test", 1, true);
            assert_eq!(status, DnssecStatus::Bogus, "without record {missing}");
        }
    }

    /// A negative answer with each record signed by the key of the chained
    /// zone "test" under each name in `signers`. Only "test" signatures are valid.
    async fn signed_denial(
        signers: &[&str],
        qname: &str,
        qtype: QueryType,
        nxdomain: bool,
        records: &[DnsRecord],
    ) -> DnssecStatus {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let mut response = DnsPacket::new();
        response
            .questions
            .push(crate::question::DnsQuestion::new(qname.into(), qtype));
        if nxdomain {
            response.header.rescode = crate::header::ResultCode::NXDOMAIN;
        }
        for r in records {
            response.authorities.push(r.clone());
            for signer in signers {
                let sig = mk_rrsig(&ksk, signer, r.query_type(), &[r]);
                response.authorities.push(sig);
            }
        }
        let rrsigs = rrsigs_in(&response);
        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        response_status(&response, &rrsigs, &ctx).await
    }

    #[tokio::test]
    async fn nsec3_denial_applies_within_its_zone() {
        for (qname, want) in [
            ("www.test", DnssecStatus::Secure),
            ("www.example", DnssecStatus::Bogus),
        ] {
            let q = h(qname);
            let nodata = nsec3(&q, step(&q, true), 0, &[]);
            let status = signed_denial(&["test"], qname, QueryType::A, false, &[nodata]).await;
            assert_eq!(status, want, "{qname}");
        }
    }

    #[tokio::test]
    async fn nsec_denial_applies_within_its_zone() {
        let chain = [nsec("test", "a.test"), nsec("zzz.test", "test")];
        for (qname, want) in [
            ("zzzz.test", DnssecStatus::Secure),
            ("www.example", DnssecStatus::Bogus),
        ] {
            let status = signed_denial(&["test"], qname, QueryType::A, true, &chain).await;
            assert_eq!(status, want, "{qname}");
        }
    }

    // A DS lives in the parent zone, so only the parent's signatures count.
    #[tokio::test]
    async fn ds_denial_comes_from_the_parent() {
        for (qname, qtype, signers, want) in [
            ("test", QueryType::A, &["test"][..], DnssecStatus::Secure),
            ("test", QueryType::DS, &["test"][..], DnssecStatus::Bogus),
            (
                "test",
                QueryType::DS,
                &["test", "."][..],
                DnssecStatus::Bogus,
            ),
            (
                "sub.test",
                QueryType::DS,
                &["test"][..],
                DnssecStatus::Secure,
            ),
        ] {
            let records = [nodata_nsec(qname)];
            let status = signed_denial(signers, qname, qtype, false, &records).await;
            assert_eq!(status, want, "{qname} {qtype:?} signed as {signers:?}");
        }
    }

    /// Each record followed by its RRSIG from the chained zone "test".
    fn signed_by_test(ksk: &TestSigner, records: &[DnsRecord]) -> Vec<DnsRecord> {
        records
            .iter()
            .flat_map(|r| [r.clone(), mk_rrsig(ksk, "test", r.query_type(), &[r])])
            .collect()
    }

    fn a_at(owner: &str) -> DnsRecord {
        crate::testutil::a_record(owner, "192.0.2.1".parse().unwrap(), 3600)
    }

    #[tokio::test]
    async fn cname_answer_rests_on_the_target_denial() {
        use DnssecStatus::{Bogus, Secure};
        use QueryType::{A, CNAME};
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        let sign = |records: &[DnsRecord]| signed_by_test(&ksk, records);
        let alias = crate::testutil::cname_record("alias.test", "zzzz.test", 3600);
        let back = crate::testutil::cname_record("zzzz.test", "alias.test", 3600);
        let proof = sign(&[nsec("test", "a.test"), nsec("zzz.test", "test")]);
        let signed_alias = sign(&[alias.clone()]);
        let answered = sign(&[alias.clone(), a_at("zzzz.test")]);
        let looped = sign(&[alias.clone(), back, a_at("zzzz.test")]);
        let elsewhere = sign(&[alias.clone(), a_at("other.test")]);
        let links: Vec<DnsRecord> = std::iter::once(alias.clone())
            .chain((0..8).map(|i| {
                let (from, to) = (format!("zzzz{i}.test"), format!("zzzz{}.test", i + 1));
                crate::testutil::cname_record(if i == 0 { "zzzz.test" } else { &from }, &to, 3600)
            }))
            .collect();
        let too_long = sign(&links);
        for (row, (qtype, nxdomain, answers, authorities, want)) in [
            (A, true, signed_alias.clone(), proof.clone(), Secure),
            (A, true, signed_alias.clone(), vec![], Bogus),
            (A, false, signed_alias.clone(), vec![], Bogus),
            (A, false, signed_alias.clone(), proof.clone(), Bogus),
            (A, true, vec![alias], proof, Bogus),
            (A, false, answered.clone(), vec![], Secure),
            (CNAME, false, signed_alias, vec![], Secure),
            (A, true, answered, vec![], Bogus),
            (A, false, looped, vec![], Bogus),
            (A, false, too_long, vec![], Bogus),
            (A, false, elsewhere, vec![], Bogus),
        ]
        .into_iter()
        .enumerate()
        {
            let mut response = DnsPacket::new();
            response.questions.push(crate::question::DnsQuestion::new(
                "alias.test".into(),
                qtype,
            ));
            if nxdomain {
                response.header.rescode = crate::header::ResultCode::NXDOMAIN;
            }
            response.answers = answers;
            response.authorities = authorities;
            let rrsigs = rrsigs_in(&response);
            let status = response_status(&response, &rrsigs, &ctx).await;
            assert_eq!(status, want, "row {row}");
        }
    }

    #[tokio::test]
    async fn unsigned_data_needs_a_signed_proof_of_an_unsigned_delegation() {
        use crate::header::ResultCode::{NOERROR, NXDOMAIN};
        use DnssecStatus::{Bogus, Indeterminate, Insecure, Secure};
        use QueryType::{A, DS};
        let (cache, srtt, stats) = empty_ctx();
        let mut answer = DnsPacket::query(0, "www.unsigned.test", A);
        answer.answers.push(a_at("www.unsigned.test"));
        let unproven = validate_response(&answer, &cache, &[], &srtt).await.0;
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let ctx = ValidationCtx {
            cache: &cache,
            root_hints: &[],
            srtt: &srtt,
            trust_anchors: &anchors,
            stats: &stats,
        };
        let sign = |records: &[DnsRecord]| signed_by_test(&ksk, records);
        let hash = h("unsigned.test");
        let nsec3_at = |types: &[u16]| sign(&[nsec3(&hash, step(&hash, true), 0, types)]);
        let nsec_at = |types: &[u16]| sign(&[typed_nsec("unsigned.test", "z.test", types)]);
        let ds = mk_ds("unsigned.test", &mldsa_dnskey("unsigned.test"));
        let alg18 = mk_pkt(sign(std::slice::from_ref(&ds)));
        cache.write().unwrap().insert("unsigned.test", DS, &alg18);
        let opt_out = sign(&opt_out_proof(NSEC3_OPT_OUT));
        let mut sibling_ds = sign(&[mk_ds("other.test", &mldsa_dnskey("other.test"))]);
        if let DnsRecord::RRSIG { domain, .. } = &mut sibling_ds[1] {
            *domain = "unsigned.test".into();
        }
        let mut sha1_ds = mk_ds(
            "unsigned.test",
            &mk_dnskey("unsigned.test", &mk_signer(257)),
        );
        if let DnsRecord::DS { digest_type, .. } = &mut sha1_ds {
            *digest_type = 1;
        }
        let own_sig = mk_rrsig(&mk_signer(257), "unsigned.test", DS, &[&sha1_ds]);
        let mut over_cap = nsec3(&hash, step(&hash, true), 0, &[2]);
        if let DnsRecord::NSEC3 { iterations, .. } = &mut over_cap {
            *iterations = MAX_NSEC3_ITERATIONS + 1;
        }
        for (rescode, answers, authorities, want) in [
            (NOERROR, vec![], vec![], Bogus),
            (NOERROR, vec![], nsec_at(&[2]), Insecure),
            (NOERROR, vec![], nsec_at(&[1]), Secure),
            (NOERROR, vec![], nsec3_at(&[2]), Insecure),
            (NOERROR, vec![], nsec3_at(&[1]), Secure),
            (NOERROR, vec![], opt_out, Insecure),
            (NOERROR, vec![], sign(&[over_cap]), Bogus),
            (
                NOERROR,
                vec![],
                sign(&[nsec("test", "a.unsigned.test")]),
                Secure,
            ),
            (NOERROR, vec![], sign(&[nsec("test", "z.test")]), Bogus),
            (NOERROR, alg18.answers.clone(), vec![], Insecure),
            (NOERROR, vec![ds], vec![], Bogus),
            (NOERROR, sibling_ds, vec![], Bogus),
            (NOERROR, vec![sha1_ds, own_sig], vec![], Bogus),
            (NXDOMAIN, vec![], sign(&[nsec("test", "z.test")]), Bogus),
        ] {
            let mut pkt = mk_pkt(answers);
            pkt.authorities = authorities;
            pkt.header.rescode = rescode;
            let status = delegation_status("unsigned.test", &pkt, &ctx).await;
            assert_eq!(status, want, "{pkt:?}");
        }
        let below_cut = response_status(&answer, &[], &ctx).await;
        let ds_at_cut = unsigned_status("unsigned.test", DS, &ctx).await;
        assert_eq!((unproven, below_cut, ds_at_cut), (Bogus, Insecure, Bogus));
        let below_gap = mk_pkt(sign(&[mk_ds("a.b.test", &mldsa_dnskey("a.b.test"))]));
        cache.write().unwrap().insert("a.b.test", DS, &below_gap);
        assert_eq!(unsigned_status("a.b.test", A, &ctx).await, Bogus);
        let dotted = unsigned_status("www\\.unsigned.test", A, &ctx).await;
        assert_eq!(dotted, Bogus, "an escaped dot is not a label boundary");
        let mut rrsig = DnsPacket::query(0, "www.test", QueryType::RRSIG);
        rrsig.answers.extend(sign(&[a_at("www.test")]).pop());
        let rrsig_answer = response_status(&rrsig, &rrsigs_in(&rrsig), &ctx).await;
        let mut rrsig_nx = DnsPacket::query(0, "alias.test", QueryType::RRSIG);
        rrsig_nx.header.rescode = NXDOMAIN;
        let alias = crate::testutil::cname_record("alias.test", "zzzz.test", 3600);
        rrsig_nx.answers = sign(&[alias]);
        let rrsig_nx = response_status(&rrsig_nx, &rrsigs_in(&rrsig_nx), &ctx).await;
        assert_eq!(rrsig_nx, Bogus, "an NXDOMAIN still needs its denial");
        assert_eq!(
            rrsig_answer, Indeterminate,
            "an RRSIG answer is not a denial"
        );
    }
}
