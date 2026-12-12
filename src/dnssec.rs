use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use log::{debug, trace};
use ring::digest;
use ring::signature;

use crate::buffer::BytePacketBuffer;
use crate::cache::{DnsCache, DnssecStatus};
use crate::packet::DnsPacket;
use crate::question::QueryType;
use crate::record::DnsRecord;
use crate::recursive::{
    answers_at_chain_end, enclosing_names, follow_cname_links, zone_in_bailiwick,
};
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

// KeyTrap (CVE-2023-50387): colliding key tags make RRSIGs x DNSKEYs checks
// quadratic. A validation walks each name once and every step deeper costs a
// check, so the same budget bounds the walk.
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
    zones: Mutex<HashMap<String, Zone>>,
}

impl<'a> ValidationCtx<'a> {
    fn new(
        cache: &'a RwLock<DnsCache>,
        root_hints: &'a [std::net::SocketAddr],
        srtt: &'a RwLock<SrttCache>,
        trust_anchors: &'a [DnsRecord],
        stats: &'a Mutex<ValidationStats>,
    ) -> Self {
        Self {
            cache,
            root_hints,
            srtt,
            trust_anchors,
            stats,
            zones: Mutex::default(),
        }
    }
}

#[derive(Debug, PartialEq)]
enum RrsetVerdict {
    Verified,
    Insecure,
    Bogus,
}

/// Where the walk down from the root trust anchor stands at a name.
#[derive(Clone, Debug, PartialEq)]
enum Zone {
    /// `apex` holds the name and `keys` is its authenticated DNSKEY RRset.
    Signed {
        apex: String,
        keys: Arc<[DnsRecord]>,
    },
    /// A signed parent proved a delegation above the name has no usable DS.
    Unsigned,
    Unproven,
}

/// What a signed parent's answer to the DS query for a child name proves.
#[derive(Debug, PartialEq)]
enum Cut<'a> {
    /// No zone cut: the child is in the parent zone.
    Inside,
    /// A signed DS RRset; only its usable entries.
    Delegated(Vec<&'a DnsRecord>),
    Unsigned,
    Unproven,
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
    let ctx = ValidationCtx::new(cache, root_hints, srtt, &TRUST_ANCHORS, &stats);
    let status = response_status(response, &rrsigs_in(response), &ctx).await;
    drop(ctx);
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

/// Answer records off the CNAME chain from QNAME answer nothing: drop them and
/// their RRSIGs before validation, caching and serving.
pub fn retain_answer_chain(response: &mut DnsPacket) {
    let Some(qname) = response.questions.first().map(|q| q.name.clone()) else {
        return;
    };
    let mut chain = HashSet::from([qname.to_ascii_lowercase()]);
    let _ = follow_cname_links(response, &qname, &mut chain);
    response.answers.retain(|r| {
        let owner = r.domain().to_ascii_lowercase();
        // RFC 6672: a DNAME above a name on the chain explains that hop.
        let explains_a_hop =
            covered_type(r) == DNAME && chain.iter().any(|name| zone_in_bailiwick(name, &owner));
        chain.contains(&owner) || explains_a_hop
    });
}

/// RFC 6672 §2.2: a CNAME synthesized from a DNAME carries no RRSIG of its own.
/// A DNAME in `answers` above its owner vouches for it, and is validated with
/// the other RRsets, when the target is exactly the substitution.
fn synthesized_from_dname(answers: &[DnsRecord], record: &DnsRecord) -> bool {
    let DnsRecord::CNAME {
        domain: owner,
        host,
        ..
    } = record
    else {
        return false;
    };
    answers.iter().any(|r| {
        let DnsRecord::UNKNOWN {
            domain: dname,
            qtype: DNAME,
            data,
            ..
        } = r
        else {
            return false;
        };
        let below =
            !same_name(dname, ".") && !same_name(owner, dname) && zone_in_bailiwick(owner, dname);
        let Some(target) = rdata_name(data).filter(|_| below) else {
            return false;
        };
        let prefix = &owner[..owner.len() - dname.len() - 1];
        let substituted = match same_name(&target, ".") {
            true => prefix.to_string(),
            false => format!("{prefix}.{target}"),
        };
        host.eq_ignore_ascii_case(&substituted)
    })
}

/// The one uncompressed wire name that fills `data` exactly, as text.
fn rdata_name(data: &[u8]) -> Option<String> {
    if downcase_wire_name(&mut data.to_vec(), 0)? != data.len() {
        return None;
    }
    let mut name = String::new();
    BytePacketBuffer::from_bytes(data)
        .read_qname(&mut name)
        .ok()?;
    Some(name)
}

/// RFC 4035 §3.2.3: AD vouches for every RRset in the answer and authority
/// sections. A Secure answer keeps its answer section; a Secure denial keeps
/// the NSEC, NSEC3 and SOA records validation checked.
pub fn retain_authenticated(response: &mut DnsPacket) {
    let Some(q) = response.questions.first() else {
        return;
    };
    let answered = response.header.rescode == crate::header::ResultCode::NOERROR
        && answers_at_chain_end(response, &q.name, q.qtype);
    response.resources.clear();
    let proof = [QueryType::NSEC, QueryType::NSEC3, QueryType::SOA].map(|t| t.to_num());
    response
        .authorities
        .retain(|r| !answered && proof.contains(&covered_type(r)));
}

/// The type an RRset holds, or for an RRSIG the type it covers.
fn covered_type(record: &DnsRecord) -> u16 {
    match record {
        DnsRecord::RRSIG { type_covered, .. } => *type_covered,
        _ => record.query_type().to_num(),
    }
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
        if rrset
            .iter()
            .all(|r| synthesized_from_dname(&response.answers, r))
        {
            continue;
        }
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
        && answers_at_chain_end(response, qname, qtype)
    {
        // RRSIGs form no RRset, so an answer made of them is served unvalidated.
        return match qtype {
            QueryType::RRSIG => DnssecStatus::Indeterminate,
            _ => status,
        };
    }
    let end = end.as_deref().unwrap_or(qname);
    match denial_status(response, end, qtype.to_num(), all_rrsigs, ctx).await {
        DnssecStatus::Secure => status,
        DnssecStatus::Indeterminate => unsigned_status(end, qtype, ctx).await,
        denial => denial,
    }
}

/// RFC 4035 §5.2: unsigned data is Insecure only in a zone the walk proves unsigned.
async fn unsigned_status(name: &str, qtype: QueryType, ctx: &ValidationCtx<'_>) -> DnssecStatus {
    if zone_holding(name, qtype, ctx).await == Zone::Unsigned {
        return DnssecStatus::Insecure;
    }
    debug!("dnssec: nothing proves '{}' unsigned", name);
    DnssecStatus::Bogus
}

/// The zone holding the `qtype` RRset at `name` (a DS sits on the parent
/// side), walked down from the root trust anchor one label at a time.
async fn zone_holding(name: &str, qtype: QueryType, ctx: &ValidationCtx<'_>) -> Zone {
    let mut names = enclosing_names(name);
    if qtype == QueryType::DS {
        names.pop();
    }
    let mut zone = root_zone(ctx).await;
    for child in names {
        let Zone::Signed { apex, keys } = &zone else {
            break;
        };
        let key = child.to_ascii_lowercase();
        let known = ctx.zones.lock().unwrap().get(&key).cloned();
        zone = match known {
            Some(known) => known,
            None => {
                let next = descend(child, apex, keys, ctx).await;
                ctx.zones.lock().unwrap().insert(key, next.clone());
                next
            }
        };
    }
    zone
}

async fn root_zone(ctx: &ValidationCtx<'_>) -> Zone {
    let known = ctx.zones.lock().unwrap().get(".").cloned();
    if let Some(known) = known {
        return known;
    }
    let records = fetch_dnskeys(".", ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
    let zone = signed_zone(".", &records, ctx.trust_anchors, ctx.stats);
    if zone == Zone::Unproven && !records.is_empty() {
        log::warn!(
            "dnssec: no trust anchor signed the root DNSKEY RRset; \
             after a root KSK rollover, update Numa"
        );
    }
    ctx.zones.lock().unwrap().insert(".".into(), zone.clone());
    zone
}

/// One label down from the signed zone `apex` to `child`.
async fn descend(
    child: &str,
    apex: &str,
    keys: &Arc<[DnsRecord]>,
    ctx: &ValidationCtx<'_>,
) -> Zone {
    let response = fetch_ds(child, ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
    match cut_at(child, &response, apex, keys, ctx.stats) {
        Cut::Inside => Zone::Signed {
            apex: apex.to_string(),
            keys: keys.clone(),
        },
        Cut::Delegated(ds) => {
            let records =
                fetch_dnskeys(child, ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
            let ksks: Vec<DnsRecord> = records
                .iter()
                .filter(|dk| ds.iter().any(|d| verify_ds(d, dk, child)))
                .cloned()
                .collect();
            signed_zone(child, &records, &ksks, ctx.stats)
        }
        Cut::Unsigned => Zone::Unsigned,
        Cut::Unproven => Zone::Unproven,
    }
}

/// Reads the answer of the parent zone `apex` to the DS query for `child`.
fn cut_at<'a>(
    child: &str,
    response: &'a DnsPacket,
    apex: &str,
    keys: &[DnsRecord],
    stats: &Mutex<ValidationStats>,
) -> Cut<'a> {
    use crate::header::ResultCode::{NOERROR, NXDOMAIN};
    if !matches!(response.header.rescode, NOERROR | NXDOMAIN) {
        return Cut::Unproven;
    }
    let rrsigs = rrsigs_in(response);
    let owned = |qtype: QueryType| -> Vec<&'a DnsRecord> {
        response
            .answers
            .iter()
            .filter(|r| r.query_type() == qtype && same_name(r.domain(), child))
            .collect()
    };
    let ds = owned(QueryType::DS);
    if !ds.is_empty() {
        if !signed_by(&rrsigs, &ds, apex, keys, stats) {
            return Cut::Unproven;
        }
        let mut usable: Vec<&DnsRecord> = ds.into_iter().filter(|r| is_usable_ds(r)).collect();
        // RFC 4509 §3: a SHA-1 digest counts only when no stronger one is usable.
        let sha1 = |r: &&DnsRecord| matches!(r, DnsRecord::DS { digest_type: 1, .. });
        if usable.iter().any(|r| !sha1(r)) {
            usable.retain(|r| !sha1(r));
        }
        // RFC 4035 §5.2: a DS RRset that names only what Numa cannot verify
        // leaves no authentication path.
        return if usable.is_empty() {
            Cut::Unsigned
        } else {
            Cut::Delegated(usable)
        };
    }
    // The answer for a name that holds a CNAME is that CNAME, and a CNAME
    // never shares its name with NS (RFC 2181 §10.1).
    let cname = owned(QueryType::CNAME);
    if !cname.is_empty() {
        return if signed_by(&rrsigs, &cname, apex, keys, stats) {
            Cut::Inside
        } else {
            Cut::Unproven
        };
    }
    let proof = &response.authorities;
    if !proof_signed_by(proof, &rrsigs, apex, keys, stats) {
        return Cut::Unproven;
    }
    let ns = QueryType::NS.to_num();
    match validate_denial(proof, child, QueryType::DS.to_num(), false) {
        // A delegation lists NS, so a proof that also denies NS shows none.
        DnssecStatus::Secure
            if validate_denial(proof, child, ns, false) == DnssecStatus::Secure =>
        {
            Cut::Inside
        }
        DnssecStatus::Secure => Cut::Unsigned,
        DnssecStatus::Insecure => Cut::Unsigned,
        _ => Cut::Unproven,
    }
}

/// `apex` is Signed when one of `ksks` signed its DNSKEY RRset in `records`.
fn signed_zone(
    apex: &str,
    records: &[DnsRecord],
    ksks: &[DnsRecord],
    stats: &Mutex<ValidationStats>,
) -> Zone {
    let all: Vec<&DnsRecord> = records.iter().collect();
    let keys: Vec<&DnsRecord> = records
        .iter()
        .filter(|r| matches!(r, DnsRecord::DNSKEY { .. }) && same_name(r.domain(), apex))
        .collect();
    if !signed_by(&all, &keys, apex, ksks, stats) {
        return Zone::Unproven;
    }
    Zone::Signed {
        apex: apex.to_string(),
        keys: keys
            .into_iter()
            .filter(|dk| matches!(dk, DnsRecord::DNSKEY { algorithm, .. } if trusted_algorithm(*algorithm)))
            .cloned()
            .collect(),
    }
}

/// Names compare without case; the root is `.`, or `` as a default.
fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || matches!((a, b), ("" | ".", "" | "."))
}

/// `rrset` carries an RRSIG from `signer`, among `records`, that one of `keys` verifies.
fn signed_by(
    records: &[&DnsRecord],
    rrset: &[&DnsRecord],
    signer: &str,
    keys: &[DnsRecord],
    stats: &Mutex<ValidationStats>,
) -> bool {
    let Some(first) = rrset.first() else {
        return false;
    };
    matching_rrsigs_for(records, first.domain(), first.query_type())
        .into_iter()
        .filter(
            |r| matches!(r, DnsRecord::RRSIG { signer_name, .. } if same_name(signer_name, signer)),
        )
        .any(|r| keys.iter().any(|dk| rrsig_verified_by(r, dk, rrset, stats)))
}

/// Every NSEC and NSEC3 RRset in `proof` is signed by `signer` with `keys`.
fn proof_signed_by(
    proof: &[DnsRecord],
    rrsigs: &[&DnsRecord],
    signer: &str,
    keys: &[DnsRecord],
    stats: &Mutex<ValidationStats>,
) -> bool {
    let records: Vec<DnsRecord> = proof
        .iter()
        .filter(|r| matches!(r, DnsRecord::NSEC { .. } | DnsRecord::NSEC3 { .. }))
        .cloned()
        .collect();
    group_rrsets(&records)
        .iter()
        .all(|(_, _, rrset)| signed_by(rrsigs, rrset, signer, keys, stats))
}

/// NXDOMAIN or NODATA: the NSEC/NSEC3 proofs must be signed by the zone that
/// holds QNAME, with the keys the walk proves for it.
async fn denial_status(
    response: &DnsPacket,
    qname: &str,
    qtype: u16,
    all_rrsigs: &[&DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> DnssecStatus {
    let proof = &response.authorities;
    let is_nxdomain = response.header.rescode == crate::header::ResultCode::NXDOMAIN;
    let (zone, keys) = match denial_zone(all_rrsigs, qname, qtype) {
        Some(zone) => match zone_holding(zone, QueryType::DNSKEY, ctx).await {
            Zone::Signed { apex, keys } if same_name(&apex, zone) => (zone, keys),
            Zone::Unsigned => return DnssecStatus::Insecure,
            _ => (zone, Arc::default()),
        },
        None => (".", Arc::default()),
    };
    if !proof_signed_by(proof, all_rrsigs, zone, &keys, ctx.stats) {
        debug!("dnssec: no valid signature for the denial of '{}'", qname);
        return DnssecStatus::Bogus;
    }
    let verdict = validate_denial(proof, qname, qtype, is_nxdomain);
    // The SOA sets how long clients may cache the denial.
    let soa: Vec<&DnsRecord> = proof
        .iter()
        .filter(|r| matches!(r, DnsRecord::SOA { .. }))
        .collect();
    if verdict == DnssecStatus::Secure
        && !soa.is_empty()
        && !signed_by(all_rrsigs, &soa, zone, &keys, ctx.stats)
    {
        return DnssecStatus::Bogus;
    }
    verdict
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
        .max_by_key(|zone| enclosing_names(zone).len())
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

/// An RRset is Verified when an RRSIG verifies with the keys the walk proves
/// for its signer and that zone holds the RRset, and Insecure when the walk
/// proves the signer unsigned.
async fn verify_rrset(
    name: &str,
    qtype: QueryType,
    rrset: &[&DnsRecord],
    matching_rrsigs: &[&DnsRecord],
    ctx: &ValidationCtx<'_>,
) -> RrsetVerdict {
    let mut verdict = RrsetVerdict::Bogus;
    for rrsig in matching_rrsigs {
        let DnsRecord::RRSIG { signer_name, .. } = rrsig else {
            continue;
        };
        match zone_holding(signer_name, QueryType::DNSKEY, ctx).await {
            Zone::Signed { apex, keys } if same_name(&apex, signer_name) => {
                if keys
                    .iter()
                    .any(|dk| rrsig_verified_by(rrsig, dk, rrset, ctx.stats))
                    && zone_holds(&apex, &keys, name, qtype, ctx).await
                {
                    return RrsetVerdict::Verified;
                }
            }
            Zone::Unsigned => verdict = RrsetVerdict::Insecure,
            _ => {}
        }
    }
    verdict
}

/// RFC 4035 §5.3.1: the signer must be the zone that holds the RRset. A proof
/// from `apex` that the name sits in it without NS rules out every cut above
/// that name too: names below a cut are not in a zone's NSEC or NSEC3 chain.
async fn zone_holds(
    apex: &str,
    keys: &Arc<[DnsRecord]>,
    owner: &str,
    qtype: QueryType,
    ctx: &ValidationCtx<'_>,
) -> bool {
    let names = enclosing_names(owner);
    let name = match qtype {
        QueryType::DS => names.iter().rev().nth(1).copied().unwrap_or("."),
        _ => owner,
    };
    if same_name(name, apex) {
        return true;
    }
    let response = fetch_ds(name, ctx.cache, ctx.root_hints, ctx.srtt, ctx.stats).await;
    cut_at(name, &response, apex, keys, ctx.stats) == Cut::Inside
}

const DNSKEY_ZONE: u16 = 0x0100;
const DNSKEY_REVOKE: u16 = 0x0080;

/// The chain's single signature gate: does `dk` make a time-valid RRSIG `rrsig`
/// over `rrset`? Only a zone key of protocol 3 that is not revoked may sign
/// (RFC 4034 §2.1, RFC 5011 §2.1). Matches algorithm + key tag, checks the
/// validity window, then verifies the signature over the canonical RRset bytes.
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
        || flags & DNSKEY_ZONE == 0
        || flags & DNSKEY_REVOKE != 0
        || *protocol != 3
        || compute_key_tag(*flags, *protocol, *dk_algo, public_key) != *key_tag
        || !is_rrsig_time_valid(*expiration, *inception)
        || !spend_signature_check(stats)
    {
        return false;
    }
    build_signed_data(rrsig, rrset)
        .is_some_and(|data| verify_signature(*algorithm, public_key, &data, signature))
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
        5 | 7 => verify_rsa(
            &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            public_key,
            signed_data,
            sig,
        ),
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
    matches!(ds, DnsRecord::DS { algorithm, digest_type: 1 | 2 | 4, .. } if trusted_algorithm(*algorithm))
}

/// RFC 9905 §2: RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) verify but are not
/// trusted, so a zone that relies on them is Insecure.
fn trusted_algorithm(algorithm: u8) -> bool {
    matches!(algorithm, 8 | 10 | 13 | 14 | 15)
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

        let algorithm = match *digest_type {
            1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            2 => &digest::SHA256,
            4 => &digest::SHA384,
            _ => return false,
        };
        digest::digest(algorithm, input.filled()).as_ref() == digest.as_slice()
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

// RFC 4034 §6.2: these types carried as UNKNOWN embed domain names that are
// downcased in canonical form, as (offset of the first name, names in a row).
// Every other one (TXT, HTTPS, SVCB, LOC; A6, historic since RFC 6563) signs
// its rdata verbatim.
fn canonical_unknown_rdata(qtype: QueryType, data: &[u8]) -> Vec<u8> {
    let names = match qtype.to_num() {
        3 | 4 | 7 | 8 | 9 | 30 | 39 => Some((0, 1)), // MD MF MB MG MR NXT DNAME
        14 | 17 => Some((0, 2)),                     // MINFO RP
        18 | 21 | 36 => Some((2, 1)),                // AFSDB RT KX: preference first
        26 => Some((2, 2)),                          // PX
        24 => Some((18, 1)),                         // SIG: signer after the fixed fields
        33 => Some((6, 1)),                          // SRV: priority, weight, port
        35 => naptr_replacement_offset(data).map(|off| (off, 1)),
        _ => None,
    };
    let mut rdata = data.to_vec();
    if let Some((mut off, count)) = names {
        for _ in 0..count {
            let Some(next) = downcase_wire_name(&mut rdata, off) else {
                break;
            };
            off = next;
        }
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

/// Downcases the wire name at `off`; returns the offset after it, or None for a
/// compression pointer or a name that runs past the end.
fn downcase_wire_name(buf: &mut [u8], mut off: usize) -> Option<usize> {
    while let Some(&len) = buf.get(off) {
        if len == 0 {
            return Some(off + 1);
        }
        if len > 63 {
            return None;
        }
        let end = off + 1 + usize::from(len);
        buf.get_mut(off + 1..end)?.make_ascii_lowercase();
        off = end;
    }
    None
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
/// (CVE-2023-50868). Such a proof is never checked against the name, so it is
/// Bogus (RFC 9276 §3.2 allows SERVFAIL).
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
            if *iterations > MAX_NSEC3_ITERATIONS {
                return DnssecStatus::Bogus;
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
    fn nsec3_proof_over_iteration_cap_is_bogus() {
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
                DnssecStatus::Bogus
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
    // signature check: the same cross-product colliding key tags produce in a
    // zone whose key set the chain authenticates.
    #[tokio::test]
    async fn keytrap_candidate_cross_product_is_bounded() {
        const CANDIDATES: usize = 16;
        let (cache, srtt, stats) = empty_ctx();
        let anchor = mk_signer(257);
        let anchor_dk = mk_dnskey(".", &anchor);
        let signer = mk_signer(256);
        let key = mk_dnskey(".", &signer);
        let answer = DnsRecord::A {
            domain: "example".into(),
            addr: "192.0.2.1".parse().unwrap(),
            ttl: 3600,
        };
        let good_sig = mk_rrsig(&signer, ".", QueryType::A, &[&answer]);

        let mut key_set = vec![anchor_dk.clone()];
        key_set.extend(vec![key; CANDIDATES]);
        let refs: Vec<&DnsRecord> = key_set.iter().collect();
        let selfsig = mk_rrsig(&anchor, ".", QueryType::DNSKEY, &refs);
        key_set.push(selfsig);
        let mut keys = BytePacketBuffer::new();
        mk_pkt(key_set).write(&mut keys).unwrap();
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

        let anchors = [anchor_dk];
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let status = response_status(&response, &rrsigs_in(&response), &ctx).await;
        assert_eq!(status, DnssecStatus::Bogus);
        let stats = stats.lock().unwrap();
        assert_eq!(stats.signature_checks, MAX_SIGNATURE_CHECKS);
        assert_eq!(stats.dnskey_fetches + stats.ds_fetches, 0);
    }

    // Positive control: a fully-signed delegation must stay Secure.
    #[tokio::test]
    async fn properly_signed_delegation_validates() {
        let (cache, _, _) = empty_ctx();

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

        let zone = zone_with_keys("test", test_records, &cache, &trust_anchors).await;
        assert!(matches!(zone, Zone::Signed { .. }));
    }

    #[tokio::test]
    async fn unsigned_ds_must_not_validate() {
        let (cache, _, _) = empty_ctx();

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

        let zone = zone_with_keys("test", test_records, &cache, &trust_anchors).await;
        assert_eq!(
            zone,
            Zone::Unproven,
            "unsigned DS must not yield Secure — the parent must sign the DS RRset"
        );
    }

    #[tokio::test]
    async fn root_anchor_without_self_signature_must_not_validate() {
        let (cache, _, _) = empty_ctx();
        let root_ksk = mk_signer(257);
        let root_ksk_dk = mk_dnskey(".", &root_ksk);
        let trust_anchors = vec![root_ksk_dk.clone()];
        let root_records = vec![root_ksk_dk.clone()]; // no RRSIG
        let zone = zone_with_keys(".", root_records, &cache, &trust_anchors).await;
        assert_eq!(
            zone,
            Zone::Unproven,
            "trust-anchor presence alone must not yield Secure"
        );
    }

    #[tokio::test]
    async fn root_with_forged_ksk_must_not_validate() {
        let (cache, _, _) = empty_ctx();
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

        let zone = zone_with_keys(".", root_records, &cache, &trust_anchors).await;
        assert_eq!(
            zone,
            Zone::Unproven,
            "root set signed by a non-anchor KSK must not validate"
        );
    }

    #[tokio::test]
    async fn child_with_forged_ksk_must_not_validate() {
        let (cache, _, _) = empty_ctx();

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

        let zone = zone_with_keys("test", child_records, &cache, &trust_anchors).await;
        assert_eq!(
            zone,
            Zone::Unproven,
            "child set signed by a KSK the DS does not commit to must not validate"
        );
    }

    /// The walk's verdict on zone `name` when its DNSKEY answer is `records`.
    async fn zone_with_keys(
        name: &str,
        records: Vec<DnsRecord>,
        cache: &RwLock<DnsCache>,
        anchors: &[DnsRecord],
    ) -> Zone {
        cache
            .write()
            .unwrap()
            .insert(name, QueryType::DNSKEY, &mk_pkt(records));
        let (_, srtt, stats) = empty_ctx();
        let ctx = ValidationCtx::new(cache, &[], &srtt, anchors, &stats);
        zone_holding(name, QueryType::DNSKEY, &ctx).await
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
        let (cache, _, _) = empty_ctx();
        let (root, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        seed_ds(&cache, "test", &[&pq], Some(&root));

        let zone = zone_with_keys("test", vec![pq], &cache, &anchors).await;
        assert_eq!(zone, Zone::Unsigned);
    }

    // The downgrade guard: Insecure is only earned by a DS RRset the parent signed.
    #[tokio::test]
    async fn unsigned_ds_naming_unsupported_algorithms_is_bogus() {
        let (cache, _, _) = empty_ctx();
        let (_, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        seed_ds(&cache, "test", &[&pq], None);

        let zone = zone_with_keys("test", vec![pq], &cache, &anchors).await;
        assert_eq!(zone, Zone::Unproven);
    }

    // A usable DS beside the unsupported one keeps the zone on the usable path:
    // stripping that path's signature must not fall back to Insecure.
    #[tokio::test]
    async fn unsupported_ds_beside_a_usable_one_still_requires_the_usable_path() {
        let (cache, _, _) = empty_ctx();
        let (root, anchors) = seed_test_root(&cache);
        let pq = mldsa_dnskey("test");
        let ksk = mk_dnskey("test", &mk_signer(257));
        seed_ds(&cache, "test", &[&pq, &ksk], Some(&root));

        let unsigned_set = [pq, ksk];
        let zone = zone_with_keys("test", unsigned_set.to_vec(), &cache, &anchors).await;
        assert_eq!(zone, Zone::Unproven);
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

        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let rrsigs = matching_rrsigs_for(&[&rrsig], owner, QueryType::A);
        verify_rrset(a.domain(), QueryType::A, &[&a], &rrsigs, &ctx).await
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

        // sub.test: a real KSK, self-signed. Its DS carries the parent's
        // algorithm 18 signature, which nothing here can check, or none at all.
        let sub = mk_signer(257);
        let sub_dk = mk_dnskey("sub.test", &sub);
        let selfsig = mk_rrsig(&sub, "sub.test", QueryType::DNSKEY, &[&sub_dk]);
        let sub_records = vec![sub_dk.clone(), selfsig];
        cache
            .write()
            .unwrap()
            .insert("sub.test", QueryType::DNSKEY, &mk_pkt(sub_records));
        let sub_ds = mk_ds("sub.test", &sub_dk);
        let mut pq_sig = mk_rrsig(&sub, "test", QueryType::DS, &[&sub_ds]);
        if let DnsRecord::RRSIG { algorithm, .. } = &mut pq_sig {
            *algorithm = 18;
        }
        let a = a_at("www.sub.test");
        let rrsig = mk_rrsig(&sub, "sub.test", QueryType::A, &[&a]);
        for ds_answer in [vec![sub_ds.clone(), pq_sig], vec![sub_ds]] {
            cache
                .write()
                .unwrap()
                .insert("sub.test", QueryType::DS, &mk_pkt(ds_answer));
            let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
            let verdict = verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], &ctx).await;
            assert_eq!(verdict, RrsetVerdict::Insecure);
        }
    }

    // Each level's DS answer names every ancestor as a signer. The walk steps
    // each name once, so the work grows with the depth, not the signers.
    #[tokio::test]
    async fn validation_work_grows_with_depth_not_signers() {
        let (cache, srtt, stats) = empty_ctx();
        let (_, anchors) = seed_chained_test_zone(&cache);
        let mut names = vec!["test".to_string()];
        for i in 1..=10 {
            names.push(format!("l{i}.{}", names[i - 1]));
        }
        for (i, name) in names.iter().enumerate().skip(1) {
            let ds = mk_ds(name, &mldsa_dnskey(name));
            let mut answer = vec![ds.clone()];
            for ancestor in &names[..i] {
                answer.push(mk_rrsig(&mk_signer(257), ancestor, QueryType::DS, &[&ds]));
            }
            cache
                .write()
                .unwrap()
                .insert(name, QueryType::DS, &mk_pkt(answer));
        }
        let deepest = &names[names.len() - 1];
        let a = a_at(&format!("www.{deepest}"));
        let rrsig = mk_rrsig(&mk_signer(257), deepest, QueryType::A, &[&a]);
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let verdict = verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], &ctx).await;
        let s = stats.lock().unwrap();
        let lookups = s.ds_cache_hits + s.ds_fetches + s.dnskey_cache_hits + s.dnskey_fetches;
        assert_eq!(verdict, RrsetVerdict::Bogus);
        assert!(lookups <= 4 * names.len() as u16, "{lookups} lookups");
    }

    // "test" delegates a.b.test itself: b.test is an empty non-terminal, and
    // test signed the DS. A DS answer that holds another owner's signed DS
    // decides nothing.
    #[tokio::test]
    async fn zone_cut_comes_from_the_ds_signer_and_owner() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let (cache, srtt, stats, anchors) = (&cache, &srtt, &stats, &anchors);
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
            cache_in_zone(cache, &child, zone, a.domain());
            let rrsig = mk_rrsig(&child, zone, QueryType::A, &[&a]);
            async move {
                let ctx = ValidationCtx::new(cache, &[], srtt, anchors, stats);
                verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], &ctx).await
            }
        };
        cache_ds_denial(cache, &ksk, "test", "b.test", &[nsec("test", "a.b.test")]);
        let grandchild = mk_ds("a.b.test", &mk_dnskey("a.b.test", &child));
        let mut junk_first = signed_by_test(&ksk, std::slice::from_ref(&grandchild));
        let mut corrupt = junk_first[1].clone();
        if let DnsRecord::RRSIG { signature, .. } = &mut corrupt {
            signature[0] ^= 0xFF;
        }
        let junk = mk_rrsig(&mk_signer(257), "b.test", QueryType::DS, &[&grandchild]);
        junk_first.splice(1..1, [junk, corrupt]);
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

    // Sign `record` in the chained zone "test", flip a signature byte when
    // `tamper`, and validate the full response.
    async fn signed_rrset_status(record: DnsRecord, tamper: bool) -> DnssecStatus {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        cache_in_zone(&cache, &ksk, "test", record.domain());
        let qtype = QueryType::from_num(record.query_type().to_num());
        let mut rrsig = mk_rrsig(&ksk, "test", qtype, &[&record]);
        if let (true, DnsRecord::RRSIG { signature, .. }) = (tamper, &mut rrsig) {
            signature[0] ^= 0xFF;
        }
        let mut response = DnsPacket::query(0, record.domain(), qtype);
        response.answers = vec![record, rrsig];
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        response_status(&response, &rrsigs_in(&response), &ctx).await
    }

    // Issue #324: TXT has no DnsRecord variant, so group_rrsets keyed the rrset
    // UNKNOWN(16) while matching_rrsigs_for compares against from_num(16) = TXT.
    // No RRSIG ever matched, the rrset was skipped, and a tampered answer
    // fell through to Secure.
    #[tokio::test]
    async fn issue_324_tampered_txt_must_not_report_secure() {
        let txt = mk_unknown("www.test", QueryType::TXT, b"\x10v=spf1 -all TAMPERED");
        assert_eq!(
            signed_rrset_status(txt.clone(), false).await,
            DnssecStatus::Secure
        );
        assert_eq!(
            signed_rrset_status(txt, true).await,
            DnssecStatus::Bogus,
            "TXT rrset with an unverifiable signature must not report Secure"
        );
    }

    // Control: the identical tamper on a type WITH a DnsRecord variant is caught.
    #[tokio::test]
    async fn issue_324_control_tampered_a_is_bogus() {
        let a = a_at("www.test");
        assert_eq!(
            signed_rrset_status(a.clone(), false).await,
            DnssecStatus::Secure
        );
        assert_eq!(signed_rrset_status(a, true).await, DnssecStatus::Bogus);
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

    /// RootCanary records captured 2026-12-12, checked through verify_signature
    /// so the RRSIG validity window never expires the test.
    #[test]
    fn rsasha1_signatures_verify() {
        for (zone, algorithm, key_tag, key, sig) in [
            (
                "d2a5n1.rootcanary.net",
                5,
                25456,
                "AwEAAdalnZC9Wlmb5XsubsjpjnqbVmNdiW5D5Kn9F52y8kOF3DO7MhLsE/LnBTjCa3Xz/j2qG2J2Otpf6dDdOBmhMXW1E1yCygVdaVpggx6l8KK8u+70ajQDjpHHHexidKwuto9BUwGbxTwmFW9J/JZcMA4nsBGeVIqcf9/Rk6BPV/Jh",
                "YUQYNDxxAziXTX3a6N7GqaLYUC2JJh1uwfOtNDnC8/3qYziQajTVu9i3DiNMChVYpc9vpOVozkVu/JWjGdaupUDN22NwQJfwgKISObcb+5ev0IdxdwOh18kNU2aQIa5PS5oUYt4rnHcQDEcUzdx2v0wu4dPa3vsiOCPbGewKNEo=",
            ),
            (
                "d2a7n3.rootcanary.net",
                7,
                29565,
                "AwEAAe7URrJtNqHOe9g9zV1Sr7pSW/KnzV8vzYS5rUv2YISgMAJBnwWPOujV6L9FE2t437Ra921TBEIW8ynMeSC/4xMtXVDsr+AAHcX5iFaT3fqqTbFiY5Dc7ApiQWI5V2RYJPYFLbQoNShlzMnSvOFRVyGMDAgvwgKUtrGxc/YsgWSF",
                "By0ONDZR4PtYbxubGcXjfDo3Pj4czTbDAGh/maRVOBKTLjq6PHJssrkHJdDSsKzXmTMroSY74Trccsksmk+x+u+Zfmt0BXqgYKoYcrtl8PL1Q+ik5anldX2PWAfJvPkjGL4trcGKkp9ZwQO+DQ040R32yDTuauGkpUz/s755mnI=",
            ),
        ] {
            let owner = format!("secure.{zone}");
            let a = crate::testutil::a_record(&owner, "145.97.20.20".parse().unwrap(), 60);
            let rrsig = DnsRecord::RRSIG {
                domain: owner,
                type_covered: QueryType::A.to_num(),
                algorithm,
                labels: 4,
                original_ttl: 60,
                expiration: 1800689822,
                inception: 1796715422,
                key_tag,
                signer_name: zone.into(),
                signature: b64(sig),
                ttl: 60,
            };
            let mut data = build_signed_data(&rrsig, &[&a]).unwrap();
            assert!(verify_signature(algorithm, &b64(key), &data, &b64(sig)), "{zone}");
            *data.last_mut().unwrap() ^= 1;
            assert!(!verify_signature(algorithm, &b64(key), &data, &b64(sig)), "{zone}");
        }
    }

    #[test]
    fn sha1_ds_digest_verifies() {
        let dnskey = DnsRecord::DNSKEY {
            domain: "d1a13n3.rootcanary.net".into(),
            flags: 257,
            protocol: 3,
            algorithm: 13,
            public_key: b64("IfK8Y6eS6C+DZo3uvRbqvjd5MdV9FEMChxjBsQQCMkKmuZ9GY1PwmiCgklMeTEbPc2oD3uaSi7UsoQOmzRmz3w=="),
            ttl: 60,
        };
        let ds = DnsRecord::DS {
            domain: "d1a13n3.rootcanary.net".into(),
            key_tag: 8340,
            algorithm: 13,
            digest_type: 1,
            digest: hex("A90E47550ADEBA899134A0D099AE591CF4140344"),
            ttl: 60,
        };
        assert!(verify_ds(&ds, &dnskey, "d1a13n3.rootcanary.net"));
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

    // Verifying www.test walks down from the root: DNSKEY(.), check DNSKEY(.),
    // DS(test), check DS, DNSKEY(test), check DNSKEY(test), check A, then
    // DS(www.test) and a check of its proof. Leaving fewer checks exhausts the
    // budget at each step in turn; no lookup may follow the last check.
    #[tokio::test]
    async fn spent_signature_budget_stops_validation() {
        let max = MAX_SIGNATURE_CHECKS;
        for (spent, expected, lookups) in [
            (max - 5, RrsetVerdict::Verified, 4),
            (max - 4, RrsetVerdict::Bogus, 3),
            (max - 3, RrsetVerdict::Bogus, 3),
            (max - 2, RrsetVerdict::Bogus, 2),
            (max - 1, RrsetVerdict::Bogus, 1),
            (max, RrsetVerdict::Bogus, 0),
        ] {
            let (cache, srtt, stats) = empty_ctx();
            let (ksk, anchors) = seed_chained_test_zone(&cache);
            cache_in_zone(&cache, &ksk, "test", "www.test");
            stats.lock().unwrap().signature_checks = spent;
            let a = DnsRecord::A {
                domain: "www.test".into(),
                addr: "192.0.2.1".parse().unwrap(),
                ttl: 3600,
            };
            let rrsig = mk_rrsig(&ksk, "test", QueryType::A, &[&a]);
            let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
            let verdict = verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], &ctx).await;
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

    // A validation walks each zone once: forty signed RRsets from one zone fit
    // a budget that re-walking the chain per RRset would exhaust.
    #[tokio::test]
    async fn rrsets_from_one_zone_share_one_walk() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let records: Vec<DnsRecord> = (0..40).map(|i| a_at(&format!("h{i}.test"))).collect();
        for record in &records {
            cache_in_zone(&cache, &ksk, "test", record.domain());
        }
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let mut response = DnsPacket::query(0, "h0.test", QueryType::A);
        response.answers = signed_by_test(&ksk, &records);
        let status = response_status(&response, &rrsigs_in(&response), &ctx).await;
        assert_eq!(status, DnssecStatus::Secure);
        assert_eq!(stats.lock().unwrap().signature_checks, 3 + 2 * 40);
    }

    // An island of security: "test" proves island.test has NS and no DS, so
    // data island.test signs itself is Insecure, not Bogus.
    #[tokio::test]
    async fn signed_island_below_an_unsigned_delegation_is_insecure() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let delegation = typed_nsec("island.test", "z.test", &[2]);
        cache_ds_denial(&cache, &ksk, "test", "island.test", &[delegation]);
        let a = a_at("www.island.test");
        let rrsig = mk_rrsig(&mk_signer(257), "island.test", QueryType::A, &[&a]);
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let verdict = verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], &ctx).await;
        assert_eq!(verdict, RrsetVerdict::Insecure);
    }

    // The ip6.arpa shape: a zone cut fourteen labels below "test", with an
    // empty non-terminal at every label between, keeps the chain Secure.
    #[tokio::test]
    async fn deep_empty_non_terminals_keep_the_chain() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let zone = format!("{}test", "a.".repeat(14));
        let names = enclosing_names(&zone);
        for name in &names[1..names.len() - 1] {
            cache_ds_denial(&cache, &ksk, "test", name, &[nsec("test", &zone)]);
        }
        let child = mk_signer(257);
        let child_dk = mk_dnskey(&zone, &child);
        let ds = signed_by_test(&ksk, &[mk_ds(&zone, &child_dk)]);
        cache
            .write()
            .unwrap()
            .insert(&zone, QueryType::DS, &mk_pkt(ds));
        let selfsig = mk_rrsig(&child, &zone, QueryType::DNSKEY, &[&child_dk]);
        let keys = mk_pkt(vec![child_dk, selfsig]);
        cache
            .write()
            .unwrap()
            .insert(&zone, QueryType::DNSKEY, &keys);
        let a = a_at(&format!("www.{zone}"));
        cache_in_zone(&cache, &child, &zone, a.domain());
        let rrsig = mk_rrsig(&child, &zone, QueryType::A, &[&a]);
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let verdict = verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], &ctx).await;
        assert_eq!(verdict, RrsetVerdict::Verified);
    }

    // RFC 4035 §5.3.1: "test" signs the DS of its child zone child.test, but
    // data at and below that cut belongs to child.test, whatever "test" signs.
    #[tokio::test]
    async fn parent_signatures_stop_at_the_child_cut() {
        use QueryType::{A, DS};
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let child = mk_signer(257);
        let child_dk = mk_dnskey("child.test", &child);
        let ds = signed_by_test(&ksk, &[mk_ds("child.test", &child_dk)]);
        cache
            .write()
            .unwrap()
            .insert("child.test", DS, &mk_pkt(ds.clone()));
        let selfsig = mk_rrsig(&child, "child.test", QueryType::DNSKEY, &[&child_dk]);
        let keys = mk_pkt(vec![child_dk, selfsig]);
        cache
            .write()
            .unwrap()
            .insert("child.test", QueryType::DNSKEY, &keys);
        cache_in_zone(&cache, &child, "child.test", "www.child.test");
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let parent_ds = verify_rrset("child.test", DS, &[&ds[0]], &[&ds[1]], &ctx).await;
        assert_eq!(parent_ds, RrsetVerdict::Verified);
        let www = a_at("www.child.test");
        let cut = a_at("child.test");
        for (record, key, signer, want) in [
            (&www, &child, "child.test", RrsetVerdict::Verified),
            (&www, &ksk, "test", RrsetVerdict::Bogus),
            (&cut, &ksk, "test", RrsetVerdict::Bogus),
        ] {
            let rrsig = mk_rrsig(key, signer, A, &[record]);
            let verdict = verify_rrset(record.domain(), A, &[record], &[&rrsig], &ctx).await;
            assert_eq!(verdict, want, "{} signed by {signer}", record.domain());
        }
        let mut nxdomain = DnsPacket::query(0, "nope.child.test", A);
        nxdomain.header.rescode = crate::header::ResultCode::NXDOMAIN;
        nxdomain.authorities =
            signed_by_test(&ksk, &[typed_nsec("child.test", "z.test", &[2, 43])]);
        let status = response_status(&nxdomain, &rrsigs_in(&nxdomain), &ctx).await;
        assert_eq!(status, DnssecStatus::Bogus);
    }

    // Only a zone key of protocol 3 that is not revoked may sign (RFC 4034
    // §2.1, RFC 5011 §2.1).
    #[test]
    fn only_live_zone_keys_sign() {
        let a = a_at("test");
        let stats = Mutex::new(ValidationStats::default());
        for (flags, protocol, signs) in [
            (256, 3, true),
            (257, 3, true),
            (1, 3, false),
            (0x0180, 3, false),
            (256, 4, false),
        ] {
            let signer = mk_signer(flags);
            let mut dk = mk_dnskey("test", &signer);
            if let DnsRecord::DNSKEY { protocol: p, .. } = &mut dk {
                *p = protocol;
            }
            let mut rrsig = mk_rrsig(&signer, "test", QueryType::A, &[&a]);
            if let DnsRecord::RRSIG { key_tag, .. } = &mut rrsig {
                *key_tag = compute_key_tag(flags, protocol, 13, &signer.pubkey);
            }
            let data = build_signed_data(&rrsig, &[&a]).unwrap();
            let sig = signer.key.sign(&SystemRandom::new(), &data).unwrap();
            if let DnsRecord::RRSIG { signature, .. } = &mut rrsig {
                *signature = sig.as_ref().to_vec();
            }
            let verified = rrsig_verified_by(&rrsig, &dk, &[&a], &stats);
            assert_eq!(verified, signs, "flags {flags:#06x} protocol {protocol}");
        }
    }

    // Answer records off the CNAME chain answer nothing, so an attacker's own
    // signed RRset cannot ride along with the AD bit.
    #[test]
    fn answers_off_the_cname_chain_are_dropped() {
        let ksk = mk_signer(257);
        let alias = crate::testutil::cname_record("alias.test", "target.test", 3600);
        let mut response = DnsPacket::query(0, "alias.test", QueryType::A);
        response.answers = signed_by_test(&ksk, &[alias, a_at("target.test"), a_at("junk.test")]);
        retain_answer_chain(&mut response);
        let owners: Vec<&str> = response.answers.iter().map(|r| r.domain()).collect();
        assert_eq!(
            owners,
            ["alias.test", "alias.test", "target.test", "target.test"]
        );
    }

    // RFC 5155 §8.1: a leading NSEC3 with an unknown hash algorithm is skipped
    // and the usable chain decides.
    #[test]
    fn unknown_hash_algorithm_does_not_hide_the_usable_chain() {
        let proof = opt_out_proof(NSEC3_OPT_OUT);
        let mut foreign = proof[0].clone();
        if let DnsRecord::NSEC3 { hash_algorithm, .. } = &mut foreign {
            *hash_algorithm = 2;
        }
        let led: Vec<DnsRecord> = std::iter::once(foreign).chain(proof).collect();
        assert_eq!(ds_nodata(&led, "unsigned.test"), DnssecStatus::Insecure);
    }

    // RFC 9905 §2: an authenticated key set may hold an RSASHA1 key, but that
    // key never verifies data.
    #[tokio::test]
    async fn rsasha1_keys_are_not_trusted() {
        let (cache, _, _) = empty_ctx();
        let anchor = mk_signer(257);
        let anchor_dk = mk_dnskey(".", &anchor);
        let mut legacy = mk_dnskey(".", &mk_signer(256));
        if let DnsRecord::DNSKEY { algorithm, .. } = &mut legacy {
            *algorithm = 5;
        }
        let selfsig = mk_rrsig(&anchor, ".", QueryType::DNSKEY, &[&anchor_dk, &legacy]);
        let records = vec![anchor_dk.clone(), legacy, selfsig];
        let anchors = [anchor_dk.clone()];
        let Zone::Signed { keys, .. } = zone_with_keys(".", records, &cache, &anchors).await else {
            panic!("the root must stay signed");
        };
        let algorithms: Vec<u8> = keys
            .iter()
            .filter_map(|k| match k {
                DnsRecord::DNSKEY { algorithm, .. } => Some(*algorithm),
                _ => None,
            })
            .collect();
        assert_eq!(algorithms, [13]);
    }

    // RFC 6672: a CNAME synthesized from a signed DNAME has no RRSIG of its own
    // and rests on the DNAME. A target the DNAME does not give, or a DNAME that
    // is not above the CNAME owner, leaves the CNAME unsigned and Bogus.
    #[tokio::test]
    async fn synthesized_cname_rests_on_its_dname() {
        use DnssecStatus::{Bogus, Secure};
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        for name in [
            "b.test",
            "x.b.test",
            "a-longer-name.test",
            "x.c.test",
            "y.c.test",
        ] {
            cache_in_zone(&cache, &ksk, "test", name);
        }
        let c_test = b"\x01c\x04test\x00".to_vec();
        let mut pointer = vec![0xC0, 0x02];
        pointer.extend_from_slice(&c_test);
        pointer.resize(194, 0);
        for (dname_owner, rdata, target, want) in [
            ("b.test", c_test.clone(), "x.c.test", Secure),
            ("b.test", c_test.clone(), "y.c.test", Bogus),
            ("x.b.test", c_test.clone(), "x.c.test", Bogus),
            ("a-longer-name.test", c_test.clone(), "x.c.test", Bogus),
            ("b.test", [&c_test[..], b"junk"].concat(), "x.c.test", Bogus),
            (
                "b.test",
                c_test[..c_test.len() - 1].to_vec(),
                "x.c.test",
                Bogus,
            ),
            ("b.test", pointer.clone(), "x.c.test", Bogus),
        ] {
            let dname = mk_unknown(dname_owner, QueryType::from_num(DNAME), &rdata);
            let mut response = DnsPacket::query(0, "x.b.test", QueryType::A);
            response.answers = vec![crate::testutil::cname_record("x.b.test", target, 3600)];
            response
                .answers
                .extend(signed_by_test(&ksk, &[dname, a_at(target)]));
            let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
            let status = response_status(&response, &rrsigs_in(&response), &ctx).await;
            assert_eq!(
                status, want,
                "DNAME at {dname_owner} {rdata:?}, target {target}"
            );
        }
    }

    // RFC 4034 §6.2: names inside these types' RDATA are downcased before
    // signing, so a record published in mixed case verifies against the
    // signature over its lowercase form.
    #[test]
    fn rdata_names_are_downcased_in_canonical_form() {
        for (qtype, mixed, lower) in [
            (DNAME, &b"\x01C\x04TeSt\x00"[..], &b"\x01c\x04test\x00"[..]),
            (17, b"\x02Me\x00\x03TxT\x00", b"\x02me\x00\x03txt\x00"),
            (18, b"\x00\x01\x02Db\x00", b"\x00\x01\x02db\x00"),
        ] {
            let canonical = canonical_unknown_rdata(QueryType::from_num(qtype), mixed);
            assert_eq!(canonical, lower, "type {qtype}");
        }
        let signer = mk_signer(256);
        let lower = mk_unknown("b.test", QueryType::from_num(DNAME), b"\x01c\x04test\x00");
        let mixed = mk_unknown("b.test", QueryType::from_num(DNAME), b"\x01C\x04TeSt\x00");
        let rrsig = mk_rrsig(&signer, "test", QueryType::from_num(DNAME), &[&lower]);
        let stats = Mutex::new(ValidationStats::default());
        assert!(rrsig_verified_by(
            &rrsig,
            &mk_dnskey("test", &signer),
            &[&mixed],
            &stats
        ));
    }

    // A DS RRset signed by its own owner proves nothing, even below a proven
    // unsigned delegation.
    #[tokio::test]
    async fn ds_signed_by_its_own_owner_is_not_insecure() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let no_ds = typed_nsec("unsigned.test", "z.test", &[2]);
        cache_ds_denial(&cache, &ksk, "test", "unsigned.test", &[no_ds]);
        let ds = mk_ds(
            "unsigned.test",
            &mk_dnskey("unsigned.test", &mk_signer(257)),
        );
        let own = mk_rrsig(&mk_signer(257), "unsigned.test", QueryType::DS, &[&ds]);
        let mut response = DnsPacket::query(0, "unsigned.test", QueryType::DS);
        response.answers = vec![ds, own];
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let status = response_status(&response, &rrsigs_in(&response), &ctx).await;
        assert_eq!(status, DnssecStatus::Bogus);
    }

    // RFC 4035 §3.2.3: AD vouches for the answer and authority sections, so a
    // Secure response keeps only what validation checked.
    #[test]
    fn secure_responses_keep_only_what_validation_checked() {
        let ksk = mk_signer(257);
        let ns = DnsRecord::NS {
            domain: "test".into(),
            host: "ns.attacker.example".into(),
            ttl: 300,
        };
        let glue = a_at("ns.attacker.example");
        let mut answer = DnsPacket::query(0, "www.test", QueryType::A);
        answer.answers = signed_by_test(&ksk, &[a_at("www.test")]);
        answer.authorities = [
            vec![ns.clone()],
            signed_by_test(&ksk, &[nsec("www.test", "z.test")]),
        ]
        .concat();
        answer.resources = vec![glue.clone()];
        retain_authenticated(&mut answer);
        assert!(answer.authorities.is_empty() && answer.resources.is_empty());
        let mut denial = DnsPacket::query(0, "nope.test", QueryType::A);
        denial.header.rescode = crate::header::ResultCode::NXDOMAIN;
        denial.authorities = [
            signed_by_test(&ksk, &[soa("test"), nsec("test", "z.test")]),
            vec![ns],
        ]
        .concat();
        denial.resources = vec![glue];
        retain_authenticated(&mut denial);
        let kept: Vec<u16> = denial.authorities.iter().map(covered_type).collect();
        let (soa_type, nsec_type) = (QueryType::SOA.to_num(), QueryType::NSEC.to_num());
        assert_eq!(kept, [soa_type, soa_type, nsec_type, nsec_type]);
        assert!(denial.resources.is_empty());
    }

    // The SOA of a Secure denial sets how long clients cache it, so it needs
    // the denial zone's signature too.
    #[tokio::test]
    async fn denial_needs_its_soa_signed() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let proof = signed_by_test(&ksk, &[nsec("test", "z.test")]);
        for (soa, want) in [
            (signed_by_test(&ksk, &[soa("test")]), DnssecStatus::Secure),
            (vec![soa("test")], DnssecStatus::Bogus),
        ] {
            let mut nxdomain = DnsPacket::query(0, "nope.test", QueryType::A);
            nxdomain.header.rescode = crate::header::ResultCode::NXDOMAIN;
            nxdomain.authorities = [soa, proof.clone()].concat();
            let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
            let status = response_status(&nxdomain, &rrsigs_in(&nxdomain), &ctx).await;
            assert_eq!(status, want);
        }
    }

    // "." and a one-letter TLD are both one character long; the deeper zone is
    // the one with more labels.
    #[test]
    fn denial_zone_is_the_deepest_signer_by_labels() {
        let x = mk_rrsig(&mk_signer(257), "x", QueryType::NSEC, &[&nsec("x", "a.x")]);
        let root = mk_rrsig(&mk_signer(257), ".", QueryType::NSEC, &[&nsec(".", "aaa")]);
        assert_eq!(denial_zone(&[&x, &root], "a.x", 1), Some("x"));
    }

    // RFC 6672: the DNAME above a hop explains its CNAME and stays with it.
    #[test]
    fn the_dname_behind_a_hop_stays() {
        let ksk = mk_signer(257);
        let dname = QueryType::from_num(DNAME);
        let records = [
            mk_unknown("b.test", dname, b"\x01c\x04test\x00"),
            mk_unknown("junk.test", dname, b"\x01d\x04test\x00"),
            crate::testutil::cname_record("x.b.test", "x.c.test", 3600),
            a_at("x.c.test"),
        ];
        let mut response = DnsPacket::query(0, "x.b.test", QueryType::A);
        response.answers = signed_by_test(&ksk, &records);
        retain_answer_chain(&mut response);
        let owners: Vec<&str> = response.answers.iter().map(|r| r.domain()).collect();
        let kept = [
            "b.test", "b.test", "x.b.test", "x.b.test", "x.c.test", "x.c.test",
        ];
        assert_eq!(owners, kept);
    }

    // A zone the walk proves unsigned keeps its denials Insecure, whatever
    // signs them.
    #[tokio::test]
    async fn denial_from_an_unsigned_zone_is_insecure() {
        let (cache, srtt, stats) = empty_ctx();
        let (root, anchors) = seed_test_root(&cache);
        seed_ds(&cache, "test", &[&mldsa_dnskey("test")], Some(&root));
        let cover = nsec("test", "zzz.test");
        let sig = mk_rrsig(&mk_signer(257), "test", QueryType::NSEC, &[&cover]);
        let mut response = DnsPacket::query(0, "www.test", QueryType::A);
        response.header.rescode = crate::header::ResultCode::NXDOMAIN;
        response.authorities = vec![cover, sig];
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let status = response_status(&response, &rrsigs_in(&response), &ctx).await;
        assert_eq!(status, DnssecStatus::Insecure);
    }

    // sub.test is a name in zone "test", not a zone: a signature made with the
    // key of "test" that names sub.test as its signer proves nothing.
    #[tokio::test]
    async fn signer_must_be_the_apex_the_walk_proves() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let no_cut = typed_nsec("sub.test", "z.test", &[1]);
        cache_ds_denial(
            &cache,
            &ksk,
            "test",
            "sub.test",
            std::slice::from_ref(&no_cut),
        );
        cache_in_zone(&cache, &ksk, "test", "www.sub.test");
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let a = a_at("www.sub.test");
        let rrsig = mk_rrsig(&ksk, "sub.test", QueryType::A, &[&a]);
        assert_eq!(
            verify_rrset(a.domain(), QueryType::A, &[&a], &[&rrsig], &ctx).await,
            RrsetVerdict::Bogus
        );
        let sig = mk_rrsig(&ksk, "sub.test", QueryType::NSEC, &[&no_cut]);
        let mut nxdomain = DnsPacket::query(0, "www.sub.test", QueryType::A);
        nxdomain.header.rescode = crate::header::ResultCode::NXDOMAIN;
        nxdomain.authorities = vec![no_cut, sig];
        let status = response_status(&nxdomain, &rrsigs_in(&nxdomain), &ctx).await;
        assert_eq!(status, DnssecStatus::Bogus);
    }

    // The budget must refuse floods, not RRsets where a few invalid signatures
    // precede the valid one.
    #[tokio::test]
    async fn invalid_signature_minority_still_validates() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        cache_in_zone(&cache, &ksk, "test", "www.test");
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
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let verdict = verify_rrset(a.domain(), QueryType::A, &[&a], &sig_refs, &ctx).await;
        assert_eq!(verdict, RrsetVerdict::Verified);
    }

    #[tokio::test]
    async fn unsigned_answer_with_unrelated_rrsig_must_not_validate_secure() {
        let (cache, srtt, stats) = empty_ctx();
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        cache_in_zone(&cache, &ksk, "test", "www.test");
        let a = a_at("www.test");
        let unrelated_sig = mk_rrsig(&ksk, "test", QueryType::AAAA, &[&a]);
        let mut response = DnsPacket::query(0, "www.test", QueryType::A);
        response.answers = vec![a, unrelated_sig];
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let status = response_status(&response, &rrsigs_in(&response), &ctx).await;
        assert_eq!(status, DnssecStatus::Bogus);
    }

    // Signers that do not enclose the owner never reach the walk: a hundred
    // of them cost no more upstream queries than none.
    #[tokio::test]
    async fn foreign_signers_cost_no_queries() {
        let mut refused = DnsPacket::new();
        refused.header.response = true;
        refused.header.rescode = crate::header::ResultCode::REFUSED;
        let a = a_at("www.test");
        let proto = mk_rrsig(&mk_signer(256), "test", QueryType::A, &[&a]);
        let mut queries = Vec::new();
        for foreign in [0, 100] {
            let (upstream, mut sent) = crate::testutil::recording_upstream(refused.clone()).await;
            let (cache, srtt, _) = empty_ctx();
            let mut answers = vec![a.clone()];
            for i in 0..foreign {
                let mut sig = proto.clone();
                if let DnsRecord::RRSIG { signer_name, .. } = &mut sig {
                    *signer_name = format!("s{i}.example");
                }
                answers.push(sig);
            }
            validate_response(&mk_pkt(answers), &cache, &[upstream], &srtt).await;
            let mut count = 0;
            while sent.try_recv().is_ok() {
                count += 1;
            }
            queries.push(count);
        }
        assert_eq!(queries[0], queries[1]);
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
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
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

    /// Cache the NODATA answer of `zone` to the DS query for `name`.
    fn cache_ds_denial(
        cache: &RwLock<DnsCache>,
        key: &TestSigner,
        zone: &str,
        name: &str,
        proof: &[DnsRecord],
    ) {
        let mut answer = mk_pkt(vec![]);
        for r in proof {
            answer.authorities.push(r.clone());
            answer
                .authorities
                .push(mk_rrsig(key, zone, r.query_type(), &[r]));
        }
        answer.authorities.push(soa(zone));
        cache.write().unwrap().insert(name, QueryType::DS, &answer);
    }

    fn soa(zone: &str) -> DnsRecord {
        DnsRecord::SOA {
            domain: zone.into(),
            mname: format!("ns.{zone}"),
            rname: format!("hostmaster.{zone}"),
            serial: 1,
            refresh: 7200,
            retry: 3600,
            expire: 1209600,
            minimum: 3600,
            ttl: 3600,
        }
    }

    /// `name` holds data in `zone` and is no zone cut.
    fn cache_in_zone(cache: &RwLock<DnsCache>, key: &TestSigner, zone: &str, name: &str) {
        let nsec = typed_nsec(name, &format!("~.{zone}"), &[1]);
        cache_ds_denial(cache, key, zone, name, &[nsec]);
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
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let sign = |records: &[DnsRecord]| signed_by_test(&ksk, records);
        for i in 0..9 {
            cache_in_zone(&cache, &ksk, "test", &format!("zzzz{i}.test"));
        }
        for name in ["alias.test", "zzzz.test", "other.test"] {
            cache_in_zone(&cache, &ksk, "test", name);
        }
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
        use crate::header::ResultCode::{NOERROR, NXDOMAIN, REFUSED, SERVFAIL};
        use DnssecStatus::{Bogus, Indeterminate, Insecure};
        use QueryType::{A, DS};
        let (cache, srtt, stats) = empty_ctx();
        let mut answer = DnsPacket::query(0, "www.unsigned.test", A);
        answer.answers.push(a_at("www.unsigned.test"));
        let unproven = validate_response(&answer, &cache, &[], &srtt).await.0;
        let (ksk, anchors) = seed_chained_test_zone(&cache);
        let ctx = ValidationCtx::new(&cache, &[], &srtt, &anchors, &stats);
        let keys = [mk_dnskey("test", &ksk)];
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
        let misnamed = mk_rrsig(&ksk, ".", DS, &[&sha1_ds]);
        let sha1_only = mk_rrsig(&ksk, "test", DS, &[&sha1_ds]);
        let sha2_ds = mk_ds(
            "unsigned.test",
            &mk_dnskey("unsigned.test", &mk_signer(257)),
        );
        let both = mk_rrsig(&ksk, "test", DS, &[&sha1_ds, &sha2_ds]);
        let ns = typed_nsec("unsigned.test", "z.test", &[2]);
        let cname = crate::testutil::cname_record("unsigned.test", "elsewhere.example", 3600);
        let mut legacy_ds = mk_ds(
            "unsigned.test",
            &mk_dnskey("unsigned.test", &mk_signer(257)),
        );
        if let DnsRecord::DS { algorithm, .. } = &mut legacy_ds {
            *algorithm = 5;
        }
        let legacy_sig = mk_rrsig(&ksk, "test", DS, &[&legacy_ds]);
        let forged = mk_rrsig(&mk_signer(257), "test", QueryType::NSEC, &[&ns]);
        let mut over_cap = nsec3(&hash, step(&hash, true), 0, &[2]);
        if let DnsRecord::NSEC3 { iterations, .. } = &mut over_cap {
            *iterations = MAX_NSEC3_ITERATIONS + 1;
        }
        for (rescode, answers, authorities, want) in [
            (NOERROR, vec![], vec![], Cut::Unproven),
            (NOERROR, vec![], nsec_at(&[2]), Cut::Unsigned),
            (NOERROR, vec![], nsec_at(&[1]), Cut::Inside),
            (NOERROR, vec![], nsec3_at(&[2]), Cut::Unsigned),
            (NOERROR, vec![], nsec3_at(&[1]), Cut::Inside),
            (NOERROR, vec![], opt_out.clone(), Cut::Unsigned),
            (SERVFAIL, vec![], opt_out, Cut::Unproven),
            (REFUSED, alg18.answers.clone(), vec![], Cut::Unproven),
            (
                NOERROR,
                sign(std::slice::from_ref(&cname)),
                vec![],
                Cut::Inside,
            ),
            (NOERROR, vec![cname], vec![], Cut::Unproven),
            (NOERROR, vec![], sign(&[over_cap]), Cut::Unproven),
            (
                NOERROR,
                vec![],
                sign(&[nsec("test", "a.unsigned.test")]),
                Cut::Inside,
            ),
            (
                NOERROR,
                vec![],
                sign(&[nsec("test", "z.test")]),
                Cut::Unproven,
            ),
            (NOERROR, alg18.answers.clone(), vec![], Cut::Unsigned),
            (NOERROR, vec![ds], vec![], Cut::Unproven),
            (NOERROR, sibling_ds, vec![], Cut::Unproven),
            (
                NOERROR,
                vec![sha1_ds.clone(), own_sig],
                vec![],
                Cut::Unproven,
            ),
            (
                NOERROR,
                vec![sha1_ds.clone(), sha1_only],
                vec![],
                Cut::Delegated(vec![&sha1_ds]),
            ),
            (
                NOERROR,
                vec![sha1_ds.clone(), sha2_ds.clone(), both],
                vec![],
                Cut::Delegated(vec![&sha2_ds]),
            ),
            (
                NOERROR,
                vec![sha1_ds.clone(), misnamed],
                vec![],
                Cut::Unproven,
            ),
            (NOERROR, vec![], vec![ns.clone()], Cut::Unproven),
            (
                NOERROR,
                vec![],
                [sign(&[nsec("test", "a.test")]), vec![ns.clone()]].concat(),
                Cut::Unproven,
            ),
            (NOERROR, vec![legacy_ds, legacy_sig], vec![], Cut::Unsigned),
            (NOERROR, vec![], vec![ns, forged], Cut::Unproven),
            (
                NXDOMAIN,
                vec![],
                sign(&[nsec("test", "z.test")]),
                Cut::Unproven,
            ),
        ] {
            let mut pkt = mk_pkt(answers);
            pkt.authorities = authorities;
            pkt.header.rescode = rescode;
            let cut = cut_at("unsigned.test", &pkt, "test", &keys, &stats);
            assert_eq!(cut, want, "{pkt:?}");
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
