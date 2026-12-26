use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::buffer::{canonical_name, BytePacketBuffer};
use crate::question::QueryType;
use crate::record::DnsRecord;
use crate::Result;

#[derive(Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub blocking: BlockingConfig,
    #[serde(default)]
    pub zones: Vec<ZoneRecord>,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub services: Vec<ServiceConfig>,
    #[serde(default)]
    pub lan: LanConfig,
    #[serde(default)]
    pub dnssec: DnssecConfig,
    #[serde(default)]
    pub dot: DotConfig,
    #[serde(default)]
    pub mobile: MobileConfig,
    #[serde(default)]
    pub forwarding: Vec<ForwardingRuleConfig>,
    #[serde(default)]
    pub client_policy: Vec<crate::client_policy::ClientPolicyConfig>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct ForwardingRuleConfig {
    #[serde(deserialize_with = "string_or_vec")]
    pub suffix: Vec<String>,
    #[serde(deserialize_with = "string_or_vec")]
    pub upstream: Vec<String>,
}

impl ForwardingRuleConfig {
    fn to_runtime_rules(&self) -> Result<Vec<crate::system_dns::ForwardingRule>> {
        if self.upstream.is_empty() {
            return Err(format!(
                "forwarding rule for suffix {:?}: upstream must not be empty",
                self.suffix
            )
            .into());
        }
        let mut primary = Vec::with_capacity(self.upstream.len());
        for s in &self.upstream {
            let u = crate::forward::parse_upstream(s, 53, None)
                .map_err(|e| format!("forwarding rule for upstream '{}': {}", s, e))?;
            primary.push(u);
        }
        let pool = crate::forward::UpstreamPool::new(primary, vec![]);
        Ok(self
            .suffix
            .iter()
            .map(|s| crate::system_dns::ForwardingRule::new(s.clone(), pool.clone()))
            .collect())
    }
}

pub fn merge_forwarding_rules(
    config_rules: &[ForwardingRuleConfig],
    discovered: Vec<crate::system_dns::ForwardingRule>,
) -> Result<Vec<crate::system_dns::ForwardingRule>> {
    let mut merged: Vec<crate::system_dns::ForwardingRule> = Vec::new();
    for rule in config_rules {
        merged.extend(rule.to_runtime_rules()?);
    }
    merged.extend(discovered);
    Ok(merged)
}

#[derive(Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addrs", deserialize_with = "string_or_vec")]
    pub bind_addr: Vec<String>,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default = "default_api_bind_addr")]
    pub api_bind_addr: String,
    /// Where numa writes TLS material (CA, leaf certs, regenerated state).
    /// Defaults to `crate::data_dir()` (platform-specific system path) if unset.
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    /// Synthesize NODATA (NOERROR + empty answer) for AAAA queries, and
    /// strip `ipv6hint` from HTTPS/SVCB responses (RFC 9460). For IPv4-only
    /// networks where Happy Eyeballs fallback adds latency. Local zones,
    /// overrides, and the service proxy are not affected. Default false.
    #[serde(default)]
    pub filter_aaaa: bool,
    /// PROXY protocol v2 ingress for the plain DNS-over-TCP listener.
    /// Mirrors `[dot.proxy_protocol]` and `[proxy.proxy_protocol]`. Empty
    /// `from` (default) disables the feature; non-empty puts the TCP
    /// listener in PROXY-required mode.
    #[serde(default)]
    pub proxy_protocol: ServerProxyProtocolConfig,
    /// CIDR allowlist applied at every DNS surface. Empty =
    /// `acl::DEFAULT_ALLOW_FROM`. Loopback is always allowed.
    #[serde(default)]
    pub allow_from: Vec<String>,
    /// Ceiling on cache-miss resolutions running at once, shared by every
    /// transport. One charge per query; local, cached and coalesced answers
    /// are never charged. See `numa.toml` for the operator-facing detail.
    #[serde(
        default = "default_max_concurrent_resolutions",
        deserialize_with = "resolution_ceiling"
    )]
    pub max_concurrent_resolutions: usize,
    /// Shared secret guarding the HTTP control plane (dashboard + REST API)
    /// for non-loopback peers. Overridden by `NUMA_API_TOKEN`. Loopback is
    /// always allowed. Empty = none (only valid for a loopback `api_bind_addr`).
    #[serde(default)]
    pub api_token: Option<String>,
    /// DNS rebinding protection (#240). When true, strip private/special-use
    /// addresses (loopback, RFC 1918, link-local, ULA, `0.0.0.0/8`) from
    /// answers resolved via the upstream/recursive/cache paths, so a public
    /// hostname can't be rebound to an address inside the perimeter. Local
    /// data (zones, overrides, `.numa`, blocklist sinkhole) is never affected.
    /// DNSBL/RBL users should add their lookup zones to `rebind_allowlist`.
    #[serde(default)]
    pub rebind_protect: bool,
    /// Domains exempt from rebind protection (split-horizon home services).
    /// Suffix match: `example.com` covers `nas.example.com`, not `evilexample.com`.
    #[serde(default)]
    pub rebind_allowlist: Vec<String>,
    /// Override the built-in private-range set. Empty = built-in defaults.
    #[serde(default)]
    pub rebind_private_ranges: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            bind_addr: default_bind_addrs(),
            api_port: default_api_port(),
            api_bind_addr: default_api_bind_addr(),
            data_dir: None,
            filter_aaaa: false,
            proxy_protocol: ServerProxyProtocolConfig::default(),
            allow_from: Vec::new(),
            max_concurrent_resolutions: DEFAULT_MAX_CONCURRENT_RESOLUTIONS,
            api_token: None,
            rebind_protect: false,
            rebind_allowlist: Vec::new(),
            rebind_private_ranges: Vec::new(),
        }
    }
}

fn default_api_bind_addr() -> String {
    "127.0.0.1".to_string()
}

/// On Windows, Dnscache owns 127.0.0.1:53; numa lives on this address and an
/// NRPT rule routes Dnscache → numa.
#[cfg(windows)]
pub const NUMA_LOOPBACK_IP: &str = "127.0.0.2";

fn default_bind_addrs() -> Vec<String> {
    #[cfg(windows)]
    return vec![format!("{}:53", NUMA_LOOPBACK_IP)];
    #[cfg(not(windows))]
    return vec!["0.0.0.0:53".to_string()];
}

pub const DEFAULT_API_PORT: u16 = 5380;

fn default_api_port() -> u16 {
    DEFAULT_API_PORT
}

/// Conservative enough for a Pi Zero, well above any plausible legitimate
/// burst on a home or small-office resolver. Mirrors the TCP connection cap.
pub const DEFAULT_MAX_CONCURRENT_RESOLUTIONS: usize = 512;

fn default_max_concurrent_resolutions() -> usize {
    DEFAULT_MAX_CONCURRENT_RESOLUTIONS
}

/// Every comparable knob (unbound, dnsdist, nginx) reads 0 as "no limit".
/// Here it would refuse every cache miss, so it fails at load instead.
fn resolution_ceiling<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<usize, D::Error> {
    let limit = usize::deserialize(d)?;
    if limit == 0 {
        return Err(serde::de::Error::custom(
            "server.max_concurrent_resolutions must be at least 1 (0 would refuse every cache miss, \
             it does not mean unlimited)",
        ));
    }
    Ok(limit)
}

#[derive(Deserialize, Default, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamMode {
    Auto,
    #[default]
    Forward,
    Recursive,
    Odoh,
}

impl UpstreamMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            UpstreamMode::Auto => "auto",
            UpstreamMode::Forward => "forward",
            UpstreamMode::Recursive => "recursive",
            UpstreamMode::Odoh => "odoh",
        }
    }

    /// How long a forwarded query stays unanswered before numa also asks the
    /// next upstream. ODoH gets none: a second query doubles the relay's HPKE
    /// load and the sealed bytes an observer can correlate, and the next
    /// upstream is not oblivious.
    pub fn hedge_delay(self, hedge_ms: u64) -> Duration {
        match self {
            UpstreamMode::Odoh => Duration::ZERO,
            _ => Duration::from_millis(hedge_ms),
        }
    }

    /// DNSSEC validation runs on recursive answers only. `None` for auto,
    /// which settles on recursive or forward at startup.
    pub fn validates_dnssec(self) -> Option<bool> {
        match self {
            UpstreamMode::Recursive => Some(true),
            UpstreamMode::Forward | UpstreamMode::Odoh => Some(false),
            UpstreamMode::Auto => None,
        }
    }
}

pub const DNSSEC_NEEDS_RECURSIVE: &str = "DNSSEC validation needs [upstream] mode = \"recursive\"";

#[derive(Deserialize)]
pub struct UpstreamConfig {
    #[serde(default)]
    pub mode: UpstreamMode,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub address: Vec<String>,
    #[serde(default = "default_upstream_port")]
    pub port: u16,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub fallback: Vec<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_hedge_ms")]
    pub hedge_ms: u64,
    #[serde(default = "default_root_hints")]
    pub root_hints: Vec<String>,
    #[serde(default = "default_prime_tlds")]
    pub prime_tlds: Vec<String>,
    #[serde(default = "default_srtt")]
    pub srtt: bool,

    /// Only used when `mode = "odoh"`. Full https:// URL of the relay
    /// endpoint (including path, e.g. `https://odoh-relay.numa.rs/relay`).
    #[serde(default)]
    pub relay: Option<String>,
    /// Only used when `mode = "odoh"`. Full https:// URL of the target
    /// resolver (`https://odoh.cloudflare-dns.com/dns-query`).
    #[serde(default)]
    pub target: Option<String>,
    /// Only used when `mode = "odoh"`. When true (the default), relay failure
    /// returns SERVFAIL instead of downgrading to the `fallback` upstream —
    /// a user who configured ODoH rarely wants a silent non-oblivious path.
    #[serde(default)]
    pub strict: Option<bool>,

    /// Bootstrap IP for the relay host, used when numa is its own system
    /// resolver (otherwise the ODoH HTTPS client loops resolving through
    /// itself). TLS still validates the cert against `relay`'s hostname.
    #[serde(default)]
    pub relay_ip: Option<IpAddr>,

    /// Same as `relay_ip` but for the target host.
    #[serde(default)]
    pub target_ip: Option<IpAddr>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        UpstreamConfig {
            mode: UpstreamMode::default(),
            address: Vec::new(),
            port: default_upstream_port(),
            fallback: Vec::new(),
            timeout_ms: default_timeout_ms(),
            hedge_ms: default_hedge_ms(),
            root_hints: default_root_hints(),
            prime_tlds: default_prime_tlds(),
            srtt: default_srtt(),
            relay: None,
            target: None,
            strict: None,
            relay_ip: None,
            target_ip: None,
        }
    }
}

/// Parsed ODoH config fields. `mode = "odoh"` requires both URLs to be
/// present, to parse as `https://`, and to resolve to distinct hosts.
#[derive(Debug)]
pub struct OdohUpstream {
    pub relay_url: String,
    pub relay_host: String,
    pub target_host: String,
    pub target_path: String,
    pub strict: bool,
    pub relay_bootstrap: Option<SocketAddr>,
    pub target_bootstrap: Option<SocketAddr>,
}

impl OdohUpstream {
    /// Per-host IP overrides for the bootstrap resolver, lifted from
    /// `relay_ip`/`target_ip`. Keeps the "zero plain-DNS leak for ODoH
    /// endpoints" property when numa is its own system resolver.
    pub fn host_ip_overrides(&self) -> std::collections::BTreeMap<String, Vec<std::net::IpAddr>> {
        let mut out = std::collections::BTreeMap::new();
        if let Some(addr) = self.relay_bootstrap {
            out.entry(self.relay_host.clone())
                .or_insert_with(Vec::new)
                .push(addr.ip());
        }
        if let Some(addr) = self.target_bootstrap {
            out.entry(self.target_host.clone())
                .or_insert_with(Vec::new)
                .push(addr.ip());
        }
        out
    }
}

impl UpstreamConfig {
    /// Validate and extract ODoH-specific fields. Called during `load_config`
    /// so misconfigured ODoH fails fast at startup, the same care we take
    /// with the DNSSEC strict boot check.
    pub fn odoh_upstream(&self) -> Result<OdohUpstream> {
        let relay = self
            .relay
            .as_deref()
            .ok_or("mode = \"odoh\" requires upstream.relay")?;
        let target = self
            .target
            .as_deref()
            .ok_or("mode = \"odoh\" requires upstream.target")?;

        let relay_url = reqwest::Url::parse(relay)
            .map_err(|e| format!("upstream.relay invalid URL '{}': {}", relay, e))?;
        let target_url = reqwest::Url::parse(target)
            .map_err(|e| format!("upstream.target invalid URL '{}': {}", target, e))?;

        if relay_url.scheme() != "https" || target_url.scheme() != "https" {
            return Err("upstream.relay and upstream.target must both use https://".into());
        }
        let relay_host = relay_url
            .host_str()
            .ok_or("upstream.relay must include a host")?
            .to_string();
        let target_host = target_url
            .host_str()
            .ok_or("upstream.target must include a host")?
            .to_string();

        if relay_host == target_host {
            return Err(format!(
                "upstream.relay and upstream.target resolve to the same host ({}); the privacy property requires distinct operators",
                relay_host
            )
            .into());
        }
        if let Some(shared) = shared_registrable_domain(&relay_host, &target_host) {
            return Err(format!(
                "upstream.relay ({}) and upstream.target ({}) share the registrable domain ({}); the privacy property requires distinct operators",
                relay_host, target_host, shared
            )
            .into());
        }
        let target_path = if target_url.path().is_empty() {
            "/".to_string()
        } else {
            target_url.path().to_string()
        };

        let relay_port = relay_url.port_or_known_default().unwrap_or(443);
        let target_port = target_url.port_or_known_default().unwrap_or(443);

        Ok(OdohUpstream {
            relay_url: relay.to_string(),
            relay_host,
            target_host,
            target_path,
            strict: self.strict.unwrap_or(true),
            relay_bootstrap: self.relay_ip.map(|ip| SocketAddr::new(ip, relay_port)),
            target_bootstrap: self.target_ip.map(|ip| SocketAddr::new(ip, target_port)),
        })
    }
}

/// Returns the registrable domain (eTLD+1) shared by both hosts, if any.
/// Fails open on hosts the PSL can't parse (IP literals, bare TLDs).
fn shared_registrable_domain(relay_host: &str, target_host: &str) -> Option<String> {
    let relay = psl::domain(relay_host.as_bytes())?;
    let target = psl::domain(target_host.as_bytes())?;
    if relay.as_bytes() == target.as_bytes() {
        std::str::from_utf8(relay.as_bytes())
            .ok()
            .map(str::to_owned)
    } else {
        None
    }
}

fn string_or_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("string or array of strings")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(vec![v.to_string()])
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut v = Vec::new();
            while let Some(s) = seq.next_element::<String>()? {
                v.push(s);
            }
            Ok(v)
        }
    }
    deserializer.deserialize_any(Visitor)
}

fn default_true() -> bool {
    true
}

fn default_srtt() -> bool {
    default_true()
}

fn default_prime_tlds() -> Vec<String> {
    vec![
        // gTLDs
        "com".into(),
        "net".into(),
        "org".into(),
        "info".into(),
        "io".into(),
        "dev".into(),
        "app".into(),
        "xyz".into(),
        "me".into(),
        // EU + European ccTLDs
        "eu".into(),
        "uk".into(),
        "de".into(),
        "fr".into(),
        "nl".into(),
        "it".into(),
        "es".into(),
        "pl".into(),
        "se".into(),
        "no".into(),
        "dk".into(),
        "fi".into(),
        "at".into(),
        "be".into(),
        "ie".into(),
        "pt".into(),
        "cz".into(),
        "ro".into(),
        "gr".into(),
        "hu".into(),
        "bg".into(),
        "hr".into(),
        "sk".into(),
        "si".into(),
        "lt".into(),
        "lv".into(),
        "ee".into(),
        "ch".into(),
        "is".into(),
        // Other major ccTLDs
        "co".into(),
        "br".into(),
        "au".into(),
        "ca".into(),
        "jp".into(),
    ]
}

fn default_root_hints() -> Vec<String> {
    vec![
        "198.41.0.4".into(),     // a.root-servers.net
        "199.9.14.201".into(),   // b.root-servers.net
        "192.33.4.12".into(),    // c.root-servers.net
        "199.7.91.13".into(),    // d.root-servers.net
        "192.203.230.10".into(), // e.root-servers.net
        "192.5.5.241".into(),    // f.root-servers.net
        "192.112.36.4".into(),   // g.root-servers.net
        "198.97.190.53".into(),  // h.root-servers.net
        "192.36.148.17".into(),  // i.root-servers.net
        "192.58.128.30".into(),  // j.root-servers.net
        "193.0.14.129".into(),   // k.root-servers.net
        "199.7.83.42".into(),    // l.root-servers.net
        "202.12.27.33".into(),   // m.root-servers.net
    ]
}

fn default_upstream_port() -> u16 {
    53
}
fn default_timeout_ms() -> u64 {
    5000
}
fn default_hedge_ms() -> u64 {
    200
}

#[derive(Deserialize)]
pub struct CacheConfig {
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    #[serde(default = "default_min_ttl")]
    pub min_ttl: u32,
    #[serde(default = "default_max_ttl")]
    pub max_ttl: u32,
    #[serde(default)]
    pub warm: Vec<String>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig {
            max_entries: default_max_entries(),
            min_ttl: default_min_ttl(),
            max_ttl: default_max_ttl(),
            warm: Vec::new(),
        }
    }
}

fn default_max_entries() -> usize {
    100_000
}
fn default_min_ttl() -> u32 {
    60
}
fn default_max_ttl() -> u32 {
    86400
}

#[derive(Deserialize)]
pub struct ZoneRecord {
    pub domain: String,
    pub record_type: String,
    pub value: String,
    #[serde(default = "default_zone_ttl")]
    pub ttl: u32,
}

#[derive(Deserialize)]
pub struct BlockingConfig {
    #[serde(default = "default_blocking_enabled")]
    pub enabled: bool,
    #[serde(default = "default_blocklists")]
    pub lists: Vec<String>,
    #[serde(
        default = "default_refresh_hours",
        deserialize_with = "nonzero_refresh_hours"
    )]
    pub refresh_hours: u64,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// A zero would spin the refresh loop with a zero-second sleep, re-downloading
/// every list back to back; the config is the one place that can refuse it.
fn nonzero_refresh_hours<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let hours = u64::deserialize(deserializer)?;
    if hours == 0 {
        return Err(serde::de::Error::custom(
            "blocking.refresh_hours must be at least 1",
        ));
    }
    Ok(hours)
}

impl Default for BlockingConfig {
    fn default() -> Self {
        BlockingConfig {
            enabled: default_blocking_enabled(),
            lists: default_blocklists(),
            refresh_hours: default_refresh_hours(),
            allowlist: Vec::new(),
            exclude: Vec::new(),
        }
    }
}

impl BlockingConfig {
    /// `(sources, domains)`: URLs and paths are fetched and refreshed like `lists`.
    pub fn split_allowlist(&self) -> (Vec<String>, Vec<String>) {
        self.allowlist
            .iter()
            .cloned()
            .partition(|entry| crate::blocklist::is_list_source(entry))
    }
}

fn default_blocking_enabled() -> bool {
    true
}

/// HaGeZi discontinued the `hosts/` and `domains/` formats on 2026-08-01; the
/// wildcard list is the maintained equivalent. Bare domains there rely on
/// `find_in_set`'s parent-suffix match to cover subdomains, which is what the
/// hosts format was already getting anyway. The repo is past jsDelivr's 150 MB
/// package cap — `hosts/` already 403s there — so raw GitHub is the path least
/// likely to be withdrawn next.
pub(crate) fn default_blocklists() -> Vec<String> {
    vec![
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
            .to_string(),
    ]
}

fn default_refresh_hours() -> u64 {
    24
}

fn default_zone_ttl() -> u32 {
    300
}

#[derive(Deserialize, Clone)]
pub struct ProxyConfig {
    #[serde(default = "default_proxy_enabled")]
    pub enabled: bool,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default = "default_proxy_tls_port")]
    pub tls_port: u16,
    #[serde(default = "default_proxy_tld")]
    pub tld: String,
    #[serde(default = "default_true")]
    pub authoritative: bool,
    #[serde(default = "default_proxy_bind_addr")]
    pub bind_addr: String,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub proxy_protocol: ProxyProtocolConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        ProxyConfig {
            enabled: default_proxy_enabled(),
            port: default_proxy_port(),
            tls_port: default_proxy_tls_port(),
            tld: default_proxy_tld(),
            authoritative: default_true(),
            bind_addr: default_proxy_bind_addr(),
            trusted_proxies: Vec::new(),
            cert_path: None,
            key_path: None,
            proxy_protocol: ProxyProtocolConfig::default(),
        }
    }
}

/// PROXY protocol v2 settings for an L4-fronted listener.
///
/// Naming mirrors PowerDNS Recursor's `proxy-protocol-from` for least
/// operator surprise. An empty `from` allowlist disables the feature on
/// this listener.
#[derive(Deserialize, Clone, Debug)]
pub struct ProxyProtocolConfig {
    /// CIDR allowlist of TCP peers permitted to send PROXY v2 headers.
    /// Empty list = feature disabled. Non-empty = listener is in
    /// PROXY-required mode: connections from listed senders that omit
    /// the header are dropped, and connections from non-listed senders
    /// are dropped before any read.
    #[serde(default)]
    pub from: Vec<String>,

    /// Header read timeout, in milliseconds. Default 5000 matches
    /// hyper-server. Separate knob from TLS HANDSHAKE_TIMEOUT — different
    /// attack pattern (slowloris on the PROXY header).
    #[serde(default = "default_pp_header_timeout_ms")]
    pub header_timeout_ms: u64,
}

impl Default for ProxyProtocolConfig {
    fn default() -> Self {
        ProxyProtocolConfig {
            from: Vec::new(),
            header_timeout_ms: default_pp_header_timeout_ms(),
        }
    }
}

#[derive(Deserialize, Default)]
pub struct ServerProxyProtocolConfig {
    #[serde(default)]
    pub from: Vec<String>,
    #[serde(default = "default_pp_header_timeout_ms")]
    pub header_timeout_ms: u64,
    #[serde(default)]
    pub exceptions: Vec<SocketAddr>,
}

impl ServerConfig {
    pub fn listeners(&self) -> Result<Vec<(String, ProxyProtocolConfig)>> {
        let pp = &self.proxy_protocol;
        let bound = crate::health::parse_listeners(&self.bind_addr);
        if let Some(e) = pp.exceptions.iter().find(|e| !bound.contains(e)) {
            return Err(format!(
                "[server.proxy_protocol] exceptions: {e} is not in [server] bind_addr"
            )
            .into());
        }
        let wildcard = |addr: &SocketAddr| addr.ip().to_canonical().is_unspecified();
        for plain in &pp.exceptions {
            if let Some(other) = bound.iter().find(|other| {
                other.port() == plain.port()
                    && !pp.exceptions.contains(other)
                    && (wildcard(other) || wildcard(plain))
            }) {
                return Err(format!(
                    "[server.proxy_protocol] exceptions: {plain} and {other} overlap, use different ports"
                )
                .into());
            }
        }
        let listener = |bind: &String| {
            let plain = bind.parse().is_ok_and(|addr| pp.exceptions.contains(&addr));
            let listener_pp = ProxyProtocolConfig {
                from: if plain { Vec::new() } else { pp.from.clone() },
                header_timeout_ms: pp.header_timeout_ms,
            };
            (bind.clone(), listener_pp)
        };
        Ok(self.bind_addr.iter().map(listener).collect())
    }
}

fn default_pp_header_timeout_ms() -> u64 {
    5000
}

fn default_proxy_bind_addr() -> String {
    "127.0.0.1".to_string()
}

fn default_proxy_enabled() -> bool {
    true
}
fn default_proxy_port() -> u16 {
    80
}
fn default_proxy_tls_port() -> u16 {
    443
}
fn default_proxy_tld() -> String {
    "numa".to_string()
}

#[derive(Deserialize, Clone)]
pub struct ServiceConfig {
    pub name: String,
    pub target_port: u16,
    #[serde(default)]
    pub target_host: Option<String>,
    #[serde(default)]
    pub routes: Vec<crate::service_store::RouteEntry>,
}

#[derive(Deserialize, Clone)]
pub struct LanConfig {
    #[serde(default = "default_lan_enabled")]
    pub enabled: bool,
    #[serde(default = "default_lan_broadcast_interval")]
    pub broadcast_interval_secs: u64,
    #[serde(default = "default_lan_peer_timeout")]
    pub peer_timeout_secs: u64,
}

impl Default for LanConfig {
    fn default() -> Self {
        LanConfig {
            enabled: default_lan_enabled(),
            broadcast_interval_secs: default_lan_broadcast_interval(),
            peer_timeout_secs: default_lan_peer_timeout(),
        }
    }
}

fn default_lan_enabled() -> bool {
    false
}
fn default_lan_broadcast_interval() -> u64 {
    30
}
fn default_lan_peer_timeout() -> u64 {
    90
}

#[derive(Deserialize, Clone, Default)]
pub struct DnssecConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub strict: bool,
}

#[derive(Deserialize, Clone)]
pub struct DotConfig {
    #[serde(default = "default_dot_enabled")]
    pub enabled: bool,
    #[serde(default = "default_dot_port")]
    pub port: u16,
    #[serde(default = "default_dot_bind_addr")]
    pub bind_addr: String,
    /// Path to TLS certificate (PEM). If None, uses self-signed CA.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Path to TLS private key (PEM). If None, uses self-signed CA.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub proxy_protocol: ProxyProtocolConfig,
}

impl Default for DotConfig {
    fn default() -> Self {
        DotConfig {
            enabled: default_dot_enabled(),
            port: default_dot_port(),
            bind_addr: default_dot_bind_addr(),
            cert_path: None,
            key_path: None,
            proxy_protocol: ProxyProtocolConfig::default(),
        }
    }
}

fn default_dot_enabled() -> bool {
    true
}
fn default_dot_port() -> u16 {
    853
}
fn default_dot_bind_addr() -> String {
    "0.0.0.0".to_string()
}

pub fn bind_ip<T>(key: &str, value: &str, fallback: T) -> T
where
    T: std::str::FromStr + std::fmt::Display,
    T::Err: std::fmt::Display,
{
    value.parse().unwrap_or_else(|e| {
        log::warn!("{key} {value:?}: {e}, using {fallback} (the port is a separate setting)");
        fallback
    })
}

/// Configuration for the mobile API — a persistent HTTP listener that
/// serves a read-only subset of routes (`/health`, `/ca.pem`,
/// `/mobileconfig`, `/ca.mobileconfig`) on a LAN-reachable port, for
/// consumption by the iOS/Android companion apps.
///
/// Unlike the main API (port 5380, localhost-only by default, supports
/// state-mutating routes), the mobile API is safe to expose on the LAN
/// because every route is idempotent and read-only.
#[derive(Deserialize, Clone)]
pub struct MobileConfig {
    /// If true, spawn the mobile API listener at startup. **Default false.**
    /// Opt-in because the listener binds to the LAN by default and exposes
    /// a few read-only endpoints to any device on the same network (`/health`,
    /// `/ca.pem`, `/mobileconfig`, `/ca.mobileconfig`). None of those are
    /// cryptographically sensitive (the CA private key is never served),
    /// but users should enable this explicitly rather than have a new
    /// LAN-reachable port appear after an upgrade.
    #[serde(default)]
    pub enabled: bool,
    /// Port for the mobile API. Default 8765.
    #[serde(default = "default_mobile_port")]
    pub port: u16,
    /// Bind address for the mobile API. Default "0.0.0.0" (all interfaces)
    /// so phones on the LAN can reach it. Set to "127.0.0.1" to restrict
    /// to localhost — useful if you're running behind another front-end.
    #[serde(default = "default_mobile_bind_addr")]
    pub bind_addr: String,
}

impl Default for MobileConfig {
    fn default() -> Self {
        MobileConfig {
            enabled: false,
            port: default_mobile_port(),
            bind_addr: default_mobile_bind_addr(),
        }
    }
}

fn default_mobile_port() -> u16 {
    8765
}

fn default_mobile_bind_addr() -> String {
    "0.0.0.0".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::zone;

    #[test]
    fn named_config_path_must_be_an_existing_file() {
        let missing = format!("numa-missing-{}.toml", std::process::id());
        let error = named_config_path(&missing).unwrap_err().to_string();
        let reported = error.strip_prefix("config file not found: ").unwrap();
        assert!(Path::new(reported).is_absolute(), "{error}");
        assert!(reported.ends_with(&missing), "{error}");
        assert!(named_config_path(&std::env::temp_dir().to_string_lossy()).is_err());
    }

    #[test]
    fn load_config_file_reads_the_named_file() {
        let path = std::env::temp_dir().join(format!("numa-named-{}.toml", std::process::id()));
        std::fs::write(&path, "[server]\napi_port = 5382\n").unwrap();
        let load = load_config_file(&path.to_string_lossy());
        let _ = std::fs::remove_file(&path);
        let load = load.unwrap();
        assert!(load.found);
        assert_eq!(load.config.server.api_port, 5382);
    }

    #[test]
    fn parse_error_names_the_resolved_file_and_line() {
        let path = std::env::temp_dir()
            .join(".")
            .join(format!("numa-bad-{}.toml", std::process::id()));
        std::fs::write(&path, "[[zones]]\nvalue = 192.168.1.10\n").unwrap();
        let resolved = resolve_path(&path.to_string_lossy());
        let result = read_config(&path);
        let _ = std::fs::remove_file(&path);
        let Err(err) = result else {
            panic!("a bare IP must not parse");
        };
        let err = err.to_string();
        assert!(err.starts_with(&format!("{resolved}: ")), "{err}");
        assert!(err.contains("line 2"), "{err}");
        assert_eq!(err, err.trim_end());
    }

    #[test]
    fn read_error_names_the_file_and_keeps_its_kind() {
        let path = std::env::temp_dir().join(format!("numa-not-utf8-{}.toml", std::process::id()));
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        let resolved = resolve_path(&path.to_string_lossy());
        let result = read_config(&path);
        let _ = std::fs::remove_file(&path);
        let Err(err) = result else {
            panic!("invalid UTF-8 must not read as a config");
        };
        let kind = err.downcast_ref::<std::io::Error>().map(|e| e.kind());
        assert_eq!(kind, Some(std::io::ErrorKind::InvalidData), "{err}");
        assert!(
            err.to_string().starts_with(&format!("{resolved}: ")),
            "{err}"
        );
    }

    #[test]
    fn zones_after_a_section_header_is_reported_by_path() {
        let (_, ignored) = parse_config("[proxy]\nzones = []\n").unwrap();
        assert_eq!(ignored, ["proxy.zones"]);
    }

    #[test]
    fn shipped_configs_have_no_unknown_keys() {
        for text in [
            include_str!("../numa.toml"),
            include_str!("../packaging/client/numa.toml"),
        ] {
            let (_, ignored) = parse_config(text).unwrap();
            assert!(ignored.is_empty(), "{ignored:?}");
        }
    }

    #[test]
    fn resolution_ceiling_defaults_and_parses() {
        let default: Config = toml::from_str("").unwrap();
        assert_eq!(
            default.server.max_concurrent_resolutions,
            DEFAULT_MAX_CONCURRENT_RESOLUTIONS
        );

        let set: Config = toml::from_str("[server]\nmax_concurrent_resolutions = 64").unwrap();
        assert_eq!(set.server.max_concurrent_resolutions, 64);

        // 0 reads as "unlimited" in every comparable resolver and means the
        // opposite here, so it must fail loudly at load rather than at 3am.
        let Err(zero) = toml::from_str::<Config>("[server]\nmax_concurrent_resolutions = 0") else {
            panic!("0 must not parse");
        };
        assert!(zero.to_string().contains("at least 1"), "{zero}");
    }

    #[test]
    fn lan_disabled_by_default() {
        assert!(!LanConfig::default().enabled);
    }

    #[test]
    fn build_zone_map_accepts_ptr() {
        let zones = [zone("1.0.168.192.in-addr.arpa", "PTR", "router.lan")];
        let map = build_zone_map(&zones).expect("PTR must load");
        let records = map
            .lookup("1.0.168.192.in-addr.arpa", QueryType::PTR)
            .expect("hit");
        match &records[0] {
            DnsRecord::PTR { host, ttl, .. } => {
                assert_eq!(host, "router.lan");
                assert_eq!(*ttl, 300);
            }
            other => panic!("expected PTR, got {:?}", other),
        }
    }

    #[test]
    fn mx_value_splits_on_any_whitespace() {
        for value in ["10 mail.home.lan", "10  mail.home.lan", "10\tmail.home.lan"] {
            let map = build_zone_map(&[zone("home.lan", "MX", value)]).unwrap();
            let records = map.lookup("home.lan", QueryType::MX).expect("hit");
            assert!(
                matches!(&records[0], DnsRecord::MX { priority: 10, host, .. } if host == "mail.home.lan"),
                "{value:?} parsed as {:?}",
                records[0]
            );
        }
        assert!(build_zone_map(&[zone("home.lan", "MX", "10 mail.home.lan extra")]).is_err());
    }

    #[test]
    fn srv_value_is_priority_weight_port_target() {
        let map = build_zone_map(&[zone("_sip._tcp.home.lan", "SRV", "0 0 0 .")]).unwrap();
        let records = map
            .lookup("_sip._tcp.home.lan", QueryType::SRV)
            .expect("hit");
        assert!(
            matches!(&records[0], DnsRecord::UNKNOWN { qtype: 33, data, .. } if *data == [0; 7]),
            "{:?}",
            records[0]
        );
        for value in [
            "10 5 5060",
            "10 5 5060 sip.home.lan extra",
            "10 5 70000 sip.home.lan",
        ] {
            assert!(
                build_zone_map(&[zone("_sip._tcp.home.lan", "SRV", value)]).is_err(),
                "{value:?}"
            );
        }
    }

    #[test]
    fn txt_value_is_framed_as_character_strings() {
        let map = build_zone_map(&[
            zone("home.lan", "TXT", "v=spf1 -all"),
            zone("empty.home.lan", "TXT", ""),
        ])
        .unwrap();
        let rdata = |name| match &map.lookup(name, QueryType::TXT).expect("hit")[0] {
            DnsRecord::UNKNOWN {
                qtype: 16, data, ..
            } => data.clone(),
            other => panic!("expected TXT, got {other:?}"),
        };

        assert_eq!(rdata("home.lan"), b"\x0bv=spf1 -all");
        assert_eq!(rdata("empty.home.lan"), [0]);
    }

    #[test]
    fn zone_names_ignore_surrounding_whitespace() {
        let map = build_zone_map(&[
            zone(" nas.home.lan ", "A", " 192.168.1.10 "),
            zone("app.home.lan", "CNAME", "nas.home.lan "),
            zone("10.1.168.192.in-addr.arpa", "PTR", " nas.home.lan"),
            zone("home.lan", "NS", "\tns.home.lan\n"),
        ])
        .unwrap();

        assert!(!map
            .lookup("nas.home.lan", QueryType::A)
            .expect("hit")
            .is_empty());
        for (name, qtype, expected) in [
            ("app.home.lan", QueryType::CNAME, "nas.home.lan"),
            ("10.1.168.192.in-addr.arpa", QueryType::PTR, "nas.home.lan"),
            ("home.lan", QueryType::NS, "ns.home.lan"),
        ] {
            match &map.lookup(name, qtype).expect("hit")[0] {
                DnsRecord::CNAME { host, .. }
                | DnsRecord::PTR { host, .. }
                | DnsRecord::NS { host, .. } => assert_eq!(host, expected),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(build_zone_map(&[zone("app.home.lan", "CNAME", "nas .home.lan")]).is_err());
        assert!(build_zone_map(&[zone("nas .home.lan", "A", "192.168.1.10")]).is_err());
    }

    #[test]
    fn txt_that_cannot_fit_a_response_is_rejected_at_load() {
        let dkim_4096 = "a".repeat(800);
        assert!(build_zone_map(&[zone("k._domainkey.home.lan", "TXT", &dkim_4096)]).is_ok());

        let huge = "a".repeat(4000);
        assert!(build_zone_map(&[zone("big.home.lan", "TXT", &huge)]).is_err());

        let part = "a".repeat(900);
        let many: Vec<_> = (0..5)
            .map(|_| zone("many.home.lan", "TXT", &part))
            .collect();
        assert!(build_zone_map(&many).is_err(), "one RRset, 4.5 KB in total");
    }

    #[test]
    fn wildcard_exact_match_takes_precedence() {
        let map = build_zone_map(&[
            zone("pool.ntp.org", "A", "10.0.0.1"),
            zone("*.pool.ntp.org", "A", "10.0.0.2"),
        ])
        .unwrap();
        let records = map.lookup("pool.ntp.org", QueryType::A).expect("hit");
        match &records[0] {
            DnsRecord::A { addr, .. } => assert_eq!(addr.octets(), [10, 0, 0, 1]),
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[test]
    fn wildcard_matches_descendant() {
        let map = build_zone_map(&[zone("*.pool.ntp.org", "A", "10.0.0.2")]).unwrap();
        let records = map.lookup("time2.pool.ntp.org", QueryType::A).expect("hit");
        match &records[0] {
            DnsRecord::A { domain, addr, .. } => {
                assert_eq!(domain, "time2.pool.ntp.org", "owner must be QNAME");
                assert_eq!(addr.octets(), [10, 0, 0, 2]);
            }
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[test]
    fn wildcard_does_not_match_parent_itself() {
        let map = build_zone_map(&[zone("*.pool.ntp.org", "A", "10.0.0.2")]).unwrap();
        assert!(
            map.lookup("pool.ntp.org", QueryType::A).is_none(),
            "wildcard parent must not match the wildcard itself (RFC 4592 §2.1.1)"
        );
    }

    #[test]
    fn wildcard_longest_suffix_wins() {
        let map = build_zone_map(&[
            zone("*.b.c", "A", "10.0.0.1"),
            zone("*.a.b.c", "A", "10.0.0.2"),
        ])
        .unwrap();
        let records = map.lookup("x.a.b.c", QueryType::A).expect("hit");
        match &records[0] {
            DnsRecord::A { addr, .. } => assert_eq!(addr.octets(), [10, 0, 0, 2]),
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[test]
    fn wildcard_matches_multi_label_descendant() {
        let map = build_zone_map(&[zone("*.example.com", "A", "10.0.0.3")]).unwrap();
        let records = map
            .lookup("deep.sub.example.com", QueryType::A)
            .expect("hit");
        match &records[0] {
            DnsRecord::A { domain, addr, .. } => {
                assert_eq!(domain, "deep.sub.example.com");
                assert_eq!(addr.octets(), [10, 0, 0, 3]);
            }
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[test]
    fn wildcard_invalid_configs_rejected() {
        assert!(build_zone_map(&[zone("*", "A", "10.0.0.1")]).is_err());
        assert!(build_zone_map(&[zone("*.*.foo", "A", "10.0.0.1")]).is_err());
        assert!(build_zone_map(&[zone("foo.*.bar", "A", "10.0.0.1")]).is_err());
        assert!(build_zone_map(&[zone("*foo.bar", "A", "10.0.0.1")]).is_err());
        assert!(build_zone_map(&[zone(".", "A", "10.0.0.1")]).is_err());
        assert!(build_zone_map(&[zone("", "A", "10.0.0.1")]).is_err());
    }

    #[test]
    fn wildcard_cname_rdata_stays_literal() {
        let map = build_zone_map(&[zone("*.pool.ntp.org", "CNAME", "time.onsite")]).unwrap();
        let records = map.lookup("x.pool.ntp.org", QueryType::CNAME).expect("hit");
        match &records[0] {
            DnsRecord::CNAME { domain, host, .. } => {
                assert_eq!(domain, "x.pool.ntp.org", "owner is QNAME");
                assert_eq!(
                    host, "time.onsite",
                    "RDATA target stays literal (RFC 4592 §2.3.1)"
                );
            }
            other => panic!("expected CNAME, got {:?}", other),
        }
    }

    #[test]
    fn unwritable_host_rejected() {
        let long_label = format!("{}.lan", "a".repeat(64));
        for host in [long_label.as_str(), "x.ab\\"] {
            for (record_type, value) in [
                ("CNAME", host.to_string()),
                ("PTR", host.to_string()),
                ("NS", host.to_string()),
                ("MX", format!("10 {host}")),
            ] {
                let zones = [zone("app.test", record_type, &value)];
                assert!(build_zone_map(&zones).is_err(), "{record_type} {value}");
            }
        }
    }

    #[test]
    fn owner_and_cname_target_typed_alike_match() {
        for name in ["näs.lan", "\\065.lan", "NAS.lan."] {
            let map = build_zone_map(&[
                zone("app.lan", "CNAME", name),
                zone(name, "A", "192.168.1.42"),
            ])
            .unwrap();
            let cname = map.lookup("app.lan", QueryType::CNAME).expect("hit");
            let DnsRecord::CNAME { host, .. } = &cname[0] else {
                panic!("expected CNAME, got {:?}", cname[0]);
            };
            assert!(
                map.lookup(host, QueryType::A).is_some(),
                "{name:?} -> {host:?}"
            );
        }
    }

    #[test]
    fn cname_returned_when_qtype_absent() {
        // RFC 1034 §3.6.2: a query on a CNAME owner for a different qtype must
        // return the CNAME so the chase layer can follow it. Exact + wildcard.
        let map = build_zone_map(&[
            zone("alias.test", "CNAME", "real.test"),
            zone("*.svc.home", "CNAME", "proxy.home"),
        ])
        .unwrap();

        let exact = map.lookup("alias.test", QueryType::A).expect("hit");
        assert!(matches!(&exact[0], DnsRecord::CNAME { host, .. } if host == "real.test"));

        let wild = map.lookup("git.svc.home", QueryType::A).expect("hit");
        match &wild[0] {
            DnsRecord::CNAME { domain, host, .. } => {
                assert_eq!(domain, "git.svc.home", "wildcard owner must be QNAME");
                assert_eq!(host, "proxy.home");
            }
            other => panic!("expected CNAME, got {:?}", other),
        }
    }

    #[test]
    fn wildcard_nodata_when_qtype_absent() {
        let map = build_zone_map(&[zone("*.foo", "A", "10.0.0.1")]).unwrap();
        let result = map.lookup("x.foo", QueryType::AAAA);
        assert!(
            result.as_ref().is_some_and(|r| r.is_empty()),
            "wildcard parent matched but no AAAA — must be NODATA (Some/empty), not None (RFC 4592 §2.2.1)"
        );
    }

    #[test]
    fn exact_name_shadows_wildcard_across_types() {
        let map = build_zone_map(&[
            zone("foo.bar", "A", "10.0.0.1"),
            zone("*.bar", "AAAA", "::1"),
        ])
        .unwrap();
        let result = map.lookup("foo.bar", QueryType::AAAA);
        assert!(
            result.as_ref().is_some_and(|r| r.is_empty()),
            "exact name shadows wildcard for all types (RFC 4592 §3.3.1)"
        );
    }

    #[test]
    fn wildcard_trailing_dot_normalized() {
        let map = build_zone_map(&[zone("*.foo.bar.", "A", "10.0.0.1")]).unwrap();
        let records = map.lookup("x.foo.bar", QueryType::A).expect("hit");
        match &records[0] {
            DnsRecord::A { addr, .. } => assert_eq!(addr.octets(), [10, 0, 0, 1]),
            other => panic!("expected A, got {:?}", other),
        }
    }

    #[test]
    fn api_binds_localhost_by_default() {
        assert_eq!(ServerConfig::default().api_bind_addr, "127.0.0.1");
    }

    #[test]
    fn proxy_binds_localhost_by_default() {
        assert_eq!(ProxyConfig::default().bind_addr, "127.0.0.1");
    }

    #[test]
    fn proxy_cert_and_key_paths_default_to_none() {
        let cfg = ProxyConfig::default();
        assert!(cfg.cert_path.is_none());
        assert!(cfg.key_path.is_none());
    }

    #[test]
    fn proxy_cert_and_key_paths_parse() {
        let toml_str = r#"
[proxy]
cert_path = "/etc/numa/proxy/cert.pem"
key_path = "/etc/numa/proxy/key.pem"
"#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(
            config.proxy.cert_path.as_deref().unwrap().to_str().unwrap(),
            "/etc/numa/proxy/cert.pem"
        );
        assert_eq!(
            config.proxy.key_path.as_deref().unwrap().to_str().unwrap(),
            "/etc/numa/proxy/key.pem"
        );
    }

    #[test]
    fn empty_toml_gives_defaults() {
        let config: Config = toml::from_str("").unwrap();
        assert!(!config.lan.enabled);
        assert_eq!(config.server.api_bind_addr, "127.0.0.1");
        assert_eq!(config.proxy.bind_addr, "127.0.0.1");
        assert_eq!(config.server.api_port, ServerConfig::default().api_port);
    }

    #[test]
    fn lan_enabled_parses() {
        let config: Config = toml::from_str("[lan]\nenabled = true").unwrap();
        assert!(config.lan.enabled);
    }

    /// A scheme-less URL is not a list source, so it stays a domain.
    #[test]
    fn allowlist_splits_list_sources_from_domains() {
        let referral = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/whitelist-referral-onlydomains.txt";
        let toml = format!(
            "[blocking]\nallowlist = [\"example.com\", \"{referral}\", \"file:///etc/numa/allow.txt\", \"raw.githubusercontent.com/list.txt\"]\n"
        );
        let (sources, domains) = toml::from_str::<Config>(&toml)
            .unwrap()
            .blocking
            .split_allowlist();
        assert_eq!(sources, [referral, "file:///etc/numa/allow.txt"]);
        assert_eq!(
            domains,
            ["example.com", "raw.githubusercontent.com/list.txt"]
        );
    }

    /// `refresh_hours = 0` would spin the refresh loop with a zero sleep.
    #[test]
    fn blocking_refresh_hours_zero_is_rejected() {
        let err = toml::from_str::<Config>("[blocking]\nrefresh_hours = 0\n")
            .err()
            .expect("zero must be rejected");
        assert!(err.to_string().contains("refresh_hours must be at least 1"));
    }

    #[test]
    fn filter_aaaa_defaults_false() {
        assert!(!ServerConfig::default().filter_aaaa);
    }

    #[test]
    fn filter_aaaa_parses_from_server_section() {
        let config: Config = toml::from_str("[server]\nfilter_aaaa = true").unwrap();
        assert!(config.server.filter_aaaa);
    }

    fn listeners_that_need_a_header(exceptions: &str) -> Result<Vec<bool>> {
        need_a_header(r#"["10.0.0.1:53", "10.0.0.1:538", "[::1]:53"]"#, exceptions)
    }

    fn need_a_header(bind_addr: &str, exceptions: &str) -> Result<Vec<bool>> {
        let config: Config = toml::from_str(&format!(
            "[server]\nbind_addr = {bind_addr}\n\
             [server.proxy_protocol]\nfrom = [\"10.0.0.9/32\"]\nexceptions = {exceptions}"
        ))?;
        let listeners = config.server.listeners()?;
        Ok(listeners.iter().map(|l| !l.1.from.is_empty()).collect())
    }

    #[test]
    fn proxy_protocol_exceptions_keep_only_the_listed_listeners_plain() {
        let headers = listeners_that_need_a_header(r#"["10.0.0.1:53", "[0:0::1]:53"]"#);
        assert_eq!(headers.unwrap(), [false, true, false]);
    }

    /// The kernel can hand a connection for one of these to the other.
    #[test]
    fn proxy_protocol_exceptions_refuse_an_overlapping_wildcard() {
        for (plain, other) in [
            ("[::]:53", "0.0.0.0:53"),
            ("0.0.0.0:53", "10.0.0.1:53"),
            ("10.0.0.1:53", "[::]:53"),
            ("[::ffff:0.0.0.0]:53", "[::]:53"),
        ] {
            let bound = format!("[{plain:?}, {other:?}]");
            let err = need_a_header(&bound, &format!("[{plain:?}]")).unwrap_err();
            assert!(err.to_string().contains(other), "{err}");
            assert_eq!(need_a_header(&bound, &bound).unwrap(), [false, false]);
        }
        let other_port = r#"["0.0.0.0:53", "0.0.0.0:538"]"#;
        let headers = need_a_header(other_port, r#"["0.0.0.0:53"]"#);
        assert_eq!(headers.unwrap(), [false, true]);
    }

    #[test]
    fn proxy_protocol_exceptions_must_name_a_bound_listener() {
        for wrong in ["10.0.0.1", "10.0.0.1:5353"] {
            let err = listeners_that_need_a_header(&format!("[{wrong:?}]")).unwrap_err();
            assert!(err.to_string().contains(wrong), "{err}");
        }
    }

    #[test]
    fn custom_bind_addrs_parse() {
        let toml = r#"
            [server]
            api_bind_addr = "0.0.0.0"
            [proxy]
            bind_addr = "0.0.0.0"
        "#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.server.api_bind_addr, "0.0.0.0");
        assert_eq!(config.proxy.bind_addr, "0.0.0.0");
    }

    #[test]
    fn server_bind_addr_accepts_string_or_list() {
        let single: Config = toml::from_str(
            r#"[server]
            bind_addr = "127.0.0.1:53""#,
        )
        .unwrap();
        assert_eq!(single.server.bind_addr, vec!["127.0.0.1:53"]);

        let list: Config = toml::from_str(
            r#"[server]
            bind_addr = ["127.0.0.1:53", "10.0.0.1:53"]"#,
        )
        .unwrap();
        assert_eq!(list.server.bind_addr, vec!["127.0.0.1:53", "10.0.0.1:53"]);
    }

    #[test]
    fn service_routes_parse_from_toml() {
        let toml = r#"
            [[services]]
            name = "app"
            target_port = 3000
            routes = [
                { path = "/api", port = 4000, strip = true },
                { path = "/static", port = 5000 },
            ]
        "#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.services.len(), 1);
        assert_eq!(config.services[0].routes.len(), 2);
        assert!(config.services[0].routes[0].strip);
        assert!(!config.services[0].routes[1].strip); // default false
    }

    #[test]
    fn address_string_parses_to_vec() {
        let config: Config = toml::from_str("[upstream]\naddress = \"1.2.3.4\"").unwrap();
        assert_eq!(config.upstream.address, vec!["1.2.3.4"]);
    }

    #[test]
    fn address_array_parses() {
        let config: Config =
            toml::from_str("[upstream]\naddress = [\"1.2.3.4\", \"5.6.7.8:5353\"]").unwrap();
        assert_eq!(config.upstream.address, vec!["1.2.3.4", "5.6.7.8:5353"]);
    }

    #[test]
    fn fallback_array_parses() {
        let config: Config =
            toml::from_str("[upstream]\nfallback = [\"8.8.8.8\", \"1.1.1.1\"]").unwrap();
        assert_eq!(config.upstream.fallback, vec!["8.8.8.8", "1.1.1.1"]);
    }

    #[test]
    fn fallback_string_parses_as_singleton_vec() {
        let config: Config =
            toml::from_str("[upstream]\nfallback = \"tls://1.1.1.1#cloudflare-dns.com\"").unwrap();
        assert_eq!(
            config.upstream.fallback,
            vec!["tls://1.1.1.1#cloudflare-dns.com"]
        );
    }

    #[test]
    fn empty_address_gives_empty_vec() {
        let config: Config = toml::from_str("").unwrap();
        assert!(config.upstream.address.is_empty());
        assert!(config.upstream.fallback.is_empty());
    }

    // ── [upstream] mode = "odoh" ────────────────────────────────────────

    #[test]
    fn odoh_config_parses_and_validates() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh-relay.numa.rs/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert!(matches!(config.upstream.mode, UpstreamMode::Odoh));
        let odoh = config.upstream.odoh_upstream().unwrap();
        assert_eq!(odoh.relay_url, "https://odoh-relay.numa.rs/relay");
        assert_eq!(odoh.target_host, "odoh.cloudflare-dns.com");
        assert_eq!(odoh.target_path, "/dns-query");
        assert!(odoh.strict, "strict defaults to true under mode=odoh");
    }

    #[test]
    fn odoh_strict_false_is_honoured() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh-relay.numa.rs/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
strict = false
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert!(!config.upstream.odoh_upstream().unwrap().strict);
    }

    #[test]
    fn odoh_rejects_same_host_relay_and_target() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh.example.com/relay"
target = "https://odoh.example.com/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let err = config.upstream.odoh_upstream().unwrap_err().to_string();
        assert!(err.contains("same host"), "got: {err}");
    }

    #[test]
    fn odoh_rejects_shared_registrable_domain() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://r.cloudflare.com/relay"
target = "https://odoh.cloudflare.com/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let err = config.upstream.odoh_upstream().unwrap_err().to_string();
        assert!(err.contains("registrable domain"), "got: {err}");
        assert!(err.contains("cloudflare.com"), "got: {err}");
    }

    #[test]
    fn odoh_rejects_shared_registrable_under_multi_label_suffix() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://a.foo.co.uk/relay"
target = "https://b.foo.co.uk/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let err = config.upstream.odoh_upstream().unwrap_err().to_string();
        assert!(err.contains("foo.co.uk"), "got: {err}");
    }

    #[test]
    fn odoh_accepts_distinct_registrable_under_multi_label_suffix() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://relay.foo.co.uk/relay"
target = "https://target.bar.co.uk/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert!(config.upstream.odoh_upstream().is_ok());
    }

    #[test]
    fn odoh_accepts_distinct_private_psl_suffix_subdomains() {
        // *.github.io is a public suffix, so foo.github.io and bar.github.io
        // are independent registrable domains — accept.
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://foo.github.io/relay"
target = "https://bar.github.io/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        assert!(config.upstream.odoh_upstream().is_ok());
    }

    #[test]
    fn odoh_rejects_non_https() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "http://odoh-relay.numa.rs/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let err = config.upstream.odoh_upstream().unwrap_err().to_string();
        assert!(err.contains("https"), "got: {err}");
    }

    #[test]
    fn odoh_missing_relay_rejected() {
        let toml = r#"
[upstream]
mode = "odoh"
target = "https://odoh.cloudflare-dns.com/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let err = config.upstream.odoh_upstream().unwrap_err().to_string();
        assert!(err.contains("upstream.relay"), "got: {err}");
    }

    #[test]
    fn odoh_bootstrap_ips_parse_into_socket_addrs() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh-relay.numa.rs/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
relay_ip = "178.104.229.30"
target_ip = "104.16.249.249"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let odoh = config.upstream.odoh_upstream().unwrap();
        assert_eq!(odoh.relay_host, "odoh-relay.numa.rs");
        assert_eq!(
            odoh.relay_bootstrap.unwrap().to_string(),
            "178.104.229.30:443"
        );
        assert_eq!(
            odoh.target_bootstrap.unwrap().to_string(),
            "104.16.249.249:443"
        );
    }

    #[test]
    fn odoh_bootstrap_ips_optional() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh-relay.numa.rs/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let odoh = config.upstream.odoh_upstream().unwrap();
        assert!(odoh.relay_bootstrap.is_none());
        assert!(odoh.target_bootstrap.is_none());
    }

    #[test]
    fn odoh_bootstrap_ip_rejects_garbage() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh-relay.numa.rs/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
relay_ip = "not-an-ip"
"#;
        let err = toml::from_str::<Config>(toml).err().unwrap().to_string();
        assert!(err.contains("relay_ip"), "got: {err}");
    }

    #[test]
    fn odoh_bootstrap_uses_url_port_when_non_default() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh-relay.numa.rs:8443/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
relay_ip = "178.104.229.30"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let odoh = config.upstream.odoh_upstream().unwrap();
        assert_eq!(
            odoh.relay_bootstrap.unwrap().to_string(),
            "178.104.229.30:8443"
        );
    }

    #[test]
    fn hedge_delay_zeroed_for_odoh_mode() {
        assert_eq!(
            UpstreamMode::Odoh.hedge_delay(50),
            Duration::ZERO,
            "ODoH mode must zero hedge regardless of configured hedge_ms"
        );
        assert_eq!(
            UpstreamMode::Forward.hedge_delay(50),
            Duration::from_millis(50),
            "non-ODoH modes honour configured hedge_ms"
        );
    }

    #[test]
    fn odoh_missing_target_rejected() {
        let toml = r#"
[upstream]
mode = "odoh"
relay = "https://odoh-relay.numa.rs/relay"
"#;
        let config: Config = toml::from_str(toml).unwrap();
        let err = config.upstream.odoh_upstream().unwrap_err().to_string();
        assert!(err.contains("upstream.target"), "got: {err}");
    }

    // ── issue #82: [[forwarding]] config section ────────────────────────

    #[test]
    fn forwarding_empty_by_default() {
        let config: Config = toml::from_str("").unwrap();
        assert!(config.forwarding.is_empty());
    }

    #[test]
    fn forwarding_parses_single_rule() {
        let toml = r#"
            [[forwarding]]
            suffix = "home.local"
            upstream = "100.90.1.63:5361"
        "#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.forwarding.len(), 1);
        assert_eq!(config.forwarding[0].suffix, &["home.local"]);
        assert_eq!(config.forwarding[0].upstream, vec!["100.90.1.63:5361"]);
    }

    #[test]
    fn forwarding_parses_reverse_dns_zone() {
        let toml = r#"
            [[forwarding]]
            suffix = "168.192.in-addr.arpa"
            upstream = "100.90.1.63:5361"
        "#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.forwarding.len(), 1);
        assert_eq!(config.forwarding[0].suffix, &["168.192.in-addr.arpa"]);
    }

    #[test]
    fn forwarding_parses_multiple_rules() {
        let toml = r#"
            [[forwarding]]
            suffix = "168.192.in-addr.arpa"
            upstream = "100.90.1.63:5361"

            [[forwarding]]
            suffix = "home.local"
            upstream = "10.0.0.1"
        "#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.forwarding.len(), 2);
        assert_eq!(config.forwarding[1].upstream, vec!["10.0.0.1"]);
    }

    #[test]
    fn forwarding_parses_suffix_array() {
        let toml = r#"
            [[forwarding]]
            suffix = ["168.192.in-addr.arpa", "onsite"]
            upstream = "192.168.88.1"
        "#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.forwarding.len(), 1);
        assert_eq!(
            config.forwarding[0].suffix,
            &["168.192.in-addr.arpa", "onsite"]
        );
    }

    #[test]
    fn forwarding_suffix_array_expands_to_multiple_runtime_rules() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["168.192.in-addr.arpa".to_string(), "onsite".to_string()],
            upstream: vec!["192.168.88.1".to_string()],
        };
        let runtime = rule.to_runtime_rules().unwrap();
        assert_eq!(runtime.len(), 2);
        assert_eq!(runtime[0].suffix, "168.192.in-addr.arpa");
        assert_eq!(runtime[1].suffix, "onsite");
        assert_eq!(
            runtime[0].upstream.preferred(),
            runtime[1].upstream.preferred()
        );
    }

    #[test]
    fn forwarding_upstream_with_explicit_port() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["home.local".to_string()],
            upstream: vec!["100.90.1.63:5361".to_string()],
        };
        let runtime = rule.to_runtime_rules().unwrap();
        assert_eq!(runtime.len(), 1);
        let preferred = runtime[0].upstream.preferred().unwrap();
        assert!(matches!(preferred, crate::forward::Upstream::Udp(_)));
        assert_eq!(preferred.to_string(), "100.90.1.63:5361");
        assert_eq!(runtime[0].suffix, "home.local");
    }

    #[test]
    fn forwarding_upstream_defaults_to_port_53() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["home.local".to_string()],
            upstream: vec!["100.90.1.63".to_string()],
        };
        let runtime = rule.to_runtime_rules().unwrap();
        assert_eq!(
            runtime[0].upstream.preferred().unwrap().to_string(),
            "100.90.1.63:53"
        );
    }

    #[test]
    fn forwarding_invalid_upstream_returns_error() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["home.local".to_string()],
            upstream: vec!["not-a-valid-host".to_string()],
        };
        assert!(rule.to_runtime_rules().is_err());
    }

    #[test]
    fn forwarding_upstream_accepts_dot_scheme() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["google.com".to_string()],
            upstream: vec!["tls://9.9.9.9#dns.quad9.net".to_string()],
        };
        let runtime = rule
            .to_runtime_rules()
            .expect("tls:// upstream should parse");
        assert_eq!(runtime.len(), 1);
        assert_eq!(
            runtime[0].upstream.preferred().unwrap().to_string(),
            "tls://9.9.9.9:853#dns.quad9.net"
        );
    }

    #[test]
    fn forwarding_upstream_accepts_doh_scheme() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["goog".to_string()],
            upstream: vec!["https://dns.quad9.net/dns-query".to_string()],
        };
        let runtime = rule
            .to_runtime_rules()
            .expect("https:// upstream should parse");
        assert_eq!(runtime.len(), 1);
        assert_eq!(
            runtime[0].upstream.preferred().unwrap().to_string(),
            "https://dns.quad9.net/dns-query"
        );
    }

    #[test]
    fn forwarding_config_rules_take_precedence_over_discovered() {
        let config_rules = vec![ForwardingRuleConfig {
            suffix: vec!["home.local".to_string()],
            upstream: vec!["10.0.0.1:53".to_string()],
        }];
        let discovered = vec![crate::system_dns::ForwardingRule::new(
            "home.local".to_string(),
            crate::forward::UpstreamPool::new(
                vec![crate::forward::Upstream::Udp(
                    "192.168.1.1:53".parse().unwrap(),
                )],
                vec![],
            ),
        )];
        let merged = merge_forwarding_rules(&config_rules, discovered).unwrap();
        let picked = crate::system_dns::match_forwarding_rule("host.home.local", &merged)
            .expect("rule should match");
        assert_eq!(picked.preferred().unwrap().to_string(), "10.0.0.1:53");
    }

    #[test]
    fn forwarding_config_suffix_matches_regardless_of_case_and_trailing_dot() {
        let config_rules = vec![ForwardingRuleConfig {
            suffix: vec!["Home.Lan.".to_string()],
            upstream: vec!["10.0.0.1:53".to_string()],
        }];
        let merged = merge_forwarding_rules(&config_rules, vec![]).unwrap();
        for qname in ["home.lan", "nas.home.lan"] {
            assert!(
                crate::system_dns::match_forwarding_rule(qname, &merged).is_some(),
                "{qname} should match suffix Home.Lan."
            );
        }
    }

    #[test]
    fn forwarding_merge_preserves_non_overlapping_discovered() {
        let config_rules = vec![ForwardingRuleConfig {
            suffix: vec!["home.local".to_string()],
            upstream: vec!["10.0.0.1:53".to_string()],
        }];
        let discovered = vec![crate::system_dns::ForwardingRule::new(
            "corp.example".to_string(),
            crate::forward::UpstreamPool::new(
                vec![crate::forward::Upstream::Udp(
                    "192.168.1.1:53".parse().unwrap(),
                )],
                vec![],
            ),
        )];
        let merged = merge_forwarding_rules(&config_rules, discovered).unwrap();
        assert_eq!(merged.len(), 2);
        let picked = crate::system_dns::match_forwarding_rule("host.corp.example", &merged)
            .expect("discovered rule should still match");
        assert_eq!(picked.preferred().unwrap().to_string(), "192.168.1.1:53");
    }

    #[test]
    fn forwarding_merge_suffix_array_expands_to_multiple_rules() {
        let config_rules = vec![ForwardingRuleConfig {
            suffix: vec!["a.local".to_string(), "b.local".to_string()],
            upstream: vec!["10.0.0.1:53".to_string()],
        }];
        let merged = merge_forwarding_rules(&config_rules, vec![]).unwrap();
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn forwarding_parses_upstream_array() {
        let toml = r#"
            [[forwarding]]
            suffix = "google.com"
            upstream = ["tls://9.9.9.9#dns.quad9.net", "tls://149.112.112.112#dns.quad9.net"]
        "#;
        let config: Config = toml::from_str(toml).unwrap();
        assert_eq!(config.forwarding.len(), 1);
        assert_eq!(config.forwarding[0].upstream.len(), 2);
    }

    #[test]
    fn forwarding_upstream_array_builds_pool_with_multiple_primaries() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["google.com".to_string()],
            upstream: vec![
                "tls://9.9.9.9#dns.quad9.net".to_string(),
                "tls://149.112.112.112#dns.quad9.net".to_string(),
            ],
        };
        let runtime = rule.to_runtime_rules().unwrap();
        assert_eq!(runtime.len(), 1);
        let label = runtime[0].upstream.label();
        assert!(label.contains("+1 more"), "label was: {}", label);
    }

    #[test]
    fn forwarding_empty_upstream_array_errors() {
        let rule = ForwardingRuleConfig {
            suffix: vec!["home.local".to_string()],
            upstream: vec![],
        };
        assert!(rule.to_runtime_rules().is_err());
    }
}

pub struct ConfigLoad {
    pub config: Config,
    pub path: String,
    pub found: bool,
}

fn resolve_path(path: &str) -> String {
    // canonicalize gives the real absolute path for existing files;
    // for non-existent files, build an absolute path manually
    std::fs::canonicalize(path)
        .or_else(|_| std::env::current_dir().map(|cwd| cwd.join(path)))
        .unwrap_or_else(|_| Path::new(path).to_path_buf())
        .to_string_lossy()
        .to_string()
}

/// A config file the user named must exist: falling back to another file,
/// to defaults, or creating it would silently ignore a mistyped path.
pub fn named_config_path(path: &str) -> Result<String> {
    let resolved = resolve_path(path);
    if Path::new(&resolved).is_file() {
        Ok(resolved)
    } else {
        Err(format!("config file not found: {resolved}").into())
    }
}

pub fn load_config_file(path: &str) -> Result<ConfigLoad> {
    let named = named_config_path(path)?;
    read_config(Path::new(&named))?.ok_or_else(|| format!("config file not found: {named}").into())
}

fn read_config(path: &Path) -> Result<Option<ConfigLoad>> {
    let resolved = resolve_path(&path.to_string_lossy());
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(std::io::Error::new(e.kind(), format!("{resolved}: {e}")).into()),
    };
    let (config, ignored) =
        parse_config(&contents).map_err(|e| format!("{resolved}: {}", e.to_string().trim_end()))?;
    for key in ignored {
        log::warn!("{resolved}: unknown key `{key}` is ignored");
    }
    Ok(Some(ConfigLoad {
        config,
        path: resolved,
        found: true,
    }))
}

fn parse_config(contents: &str) -> Result<(Config, Vec<String>)> {
    let mut ignored = Vec::new();
    let config = serde_ignored::deserialize(toml::Deserializer::parse(contents)?, |path| {
        ignored.push(path.to_string())
    })?;
    Ok((config, ignored))
}

pub fn load_config(path: &str) -> Result<ConfigLoad> {
    // Try the given path first, then well-known locations (for service mode where cwd is /)
    let candidates: Vec<std::path::PathBuf> = {
        let p = Path::new(path);
        let mut v = vec![p.to_path_buf()];
        if p.is_relative() {
            let filename = p.file_name().unwrap_or(p.as_os_str());
            v.push(crate::config_dir().join(filename));
            v.push(crate::data_dir().join(filename));
            // Interactive root and sudo'd users: always consult the XDG path
            // so `touch ~/.config/numa/numa.toml` works regardless of whether
            // config_dir() routed to FHS (issue #81).
            let suggested = crate::suggested_config_path();
            if !v.contains(&suggested) {
                v.push(suggested);
            }
        }
        v
    };

    for candidate in &candidates {
        if let Some(load) = read_config(candidate)? {
            return Ok(load);
        }
    }

    let display_path = crate::suggested_config_path().to_string_lossy().to_string();
    log::info!("config not found, using defaults (create {})", display_path);
    Ok(ConfigLoad {
        config: Config::default(),
        path: display_path,
        found: false,
    })
}

#[derive(Default)]
pub struct ZoneMap {
    exact: HashMap<String, HashMap<QueryType, Vec<DnsRecord>>>,
    wildcard: HashMap<String, HashMap<QueryType, Vec<DnsRecord>>>,
}

impl ZoneMap {
    pub fn len(&self) -> usize {
        self.exact.values().map(|m| m.len()).sum::<usize>()
            + self.wildcard.values().map(|m| m.len()).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcard.is_empty()
    }

    /// `None` = no zone owns this name (fall through to next stage).
    /// `Some(rrs)` = zone owns name; empty vec is NODATA (RFC 4592 §2.2.1).
    /// RFC 1034 §3.6.2: if the qtype is absent but a CNAME exists at the
    /// same name, return the CNAME so the chase layer can follow it.
    pub fn lookup(&self, qname: &str, qtype: QueryType) -> Option<Vec<DnsRecord>> {
        if let Some(records) = self.exact.get(qname) {
            return Some(rrset_or_cname(records, qtype).to_vec());
        }
        let mut rest = qname;
        while let Some(dot) = rest.find('.') {
            rest = &rest[dot + 1..];
            if rest.is_empty() {
                break;
            }
            if let Some(records) = self.wildcard.get(rest) {
                let mut rrs = rrset_or_cname(records, qtype).to_vec();
                for r in &mut rrs {
                    r.set_domain(qname.to_string());
                }
                return Some(rrs);
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn from_exact(records: Vec<DnsRecord>) -> Self {
        let mut m = Self::default();
        for r in records {
            m.exact
                .entry(r.domain().to_string())
                .or_default()
                .entry(r.query_type())
                .or_default()
                .push(r);
        }
        m
    }
}

fn rrset_or_cname(records: &HashMap<QueryType, Vec<DnsRecord>>, qtype: QueryType) -> &[DnsRecord] {
    records
        .get(&qtype)
        .or_else(|| records.get(&QueryType::CNAME))
        .map_or(&[], Vec::as_slice)
}

pub fn build_zone_map(zones: &[ZoneRecord]) -> Result<ZoneMap> {
    let mut map = ZoneMap::default();

    for zone in zones {
        let raw = canonical_zone_name("zone domain", zone.domain.trim())?;
        let is_wildcard = raw.starts_with("*.");
        let key = if is_wildcard { &raw[2..] } else { &raw };
        if key == "." || key.contains('*') {
            return Err(format!("invalid wildcard zone '{}'", raw).into());
        }
        let domain = key.to_string();
        let value = zone.value.trim();
        let record = match QueryType::parse_str(&zone.record_type) {
            Some(QueryType::A) => DnsRecord::A {
                domain: domain.clone(),
                addr: value
                    .parse()
                    .map_err(|e| format!("invalid A record value '{}': {}", value, e))?,
                ttl: zone.ttl,
            },
            Some(QueryType::AAAA) => DnsRecord::AAAA {
                domain: domain.clone(),
                addr: value
                    .parse()
                    .map_err(|e| format!("invalid AAAA record value '{}': {}", value, e))?,
                ttl: zone.ttl,
            },
            Some(QueryType::CNAME) => DnsRecord::CNAME {
                domain: domain.clone(),
                host: canonical_zone_name("CNAME target", value)?,
                ttl: zone.ttl,
            },
            Some(QueryType::PTR) => DnsRecord::PTR {
                domain: domain.clone(),
                host: canonical_zone_name("PTR target", value)?,
                ttl: zone.ttl,
            },
            Some(QueryType::NS) => DnsRecord::NS {
                domain: domain.clone(),
                host: canonical_zone_name("NS host", value)?,
                ttl: zone.ttl,
            },
            Some(QueryType::MX) => {
                let [priority, host] = value.split_whitespace().collect::<Vec<_>>()[..] else {
                    return Err(
                        format!("MX value must be 'priority host', got '{}'", zone.value).into(),
                    );
                };
                DnsRecord::MX {
                    domain: domain.clone(),
                    priority: priority
                        .parse()
                        .map_err(|e| format!("invalid MX priority '{}': {}", priority, e))?,
                    host: canonical_zone_name("MX host", host)?,
                    ttl: zone.ttl,
                }
            }
            Some(QueryType::TXT) => DnsRecord::UNKNOWN {
                domain: domain.clone(),
                qtype: QueryType::TXT.to_num(),
                data: crate::record::txt_rdata(&zone.value),
                ttl: zone.ttl,
            },
            Some(QueryType::SRV) => {
                let [priority, weight, port, target] =
                    value.split_whitespace().collect::<Vec<_>>()[..]
                else {
                    return Err(format!(
                        "SRV value must be 'priority weight port target', got '{}'",
                        zone.value
                    )
                    .into());
                };
                let mut rdata = BytePacketBuffer::new();
                for (field, text) in [("priority", priority), ("weight", weight), ("port", port)] {
                    let number: u16 = text
                        .parse()
                        .map_err(|e| format!("invalid SRV {field} '{text}': {e}"))?;
                    rdata.write_u16(number)?;
                }
                rdata.write_qname(&canonical_zone_name("SRV target", target)?)?;
                DnsRecord::UNKNOWN {
                    domain: domain.clone(),
                    qtype: QueryType::SRV.to_num(),
                    data: rdata.filled().to_vec(),
                    ttl: zone.ttl,
                }
            }
            _ => {
                return Err(format!("unsupported record type '{}'", zone.record_type).into());
            }
        };
        let qtype = record.query_type();

        let bucket = if is_wildcard {
            &mut map.wildcard
        } else {
            &mut map.exact
        };
        let rrset = bucket.entry(domain).or_default().entry(qtype).or_default();
        rrset.push(record);
        if qtype == QueryType::TXT {
            check_txt_fits(&raw, rrset)?;
        }
    }

    Ok(map)
}

fn canonical_zone_name(what: &str, name: &str) -> Result<String> {
    if name.contains(char::is_whitespace) {
        return Err(format!("{what} '{name}' contains whitespace").into());
    }
    canonical_name(name).map_err(|e| format!("invalid {what} '{name}': {e}").into())
}

/// Room left in a response after the header, the longest possible question
/// and an EDNS OPT record. Covers the direct answer only: CNAMEs chased in
/// front of it can still overflow the buffer (TODO on serialize_with_fallback).
const TXT_RRSET_BUDGET: usize = crate::buffer::BUF_SIZE - 12 - (255 + 4) - 11;

fn check_txt_fits(name: &str, rrset: &[DnsRecord]) -> Result<()> {
    // Each answer: owner pointer to the question, fixed fields, RDATA.
    let size: usize = rrset
        .iter()
        .map(|r| match r {
            DnsRecord::UNKNOWN { data, .. } => 2 + 10 + data.len(),
            _ => 0,
        })
        .sum();
    if size > TXT_RRSET_BUDGET {
        return Err(format!(
            "TXT records at '{name}' need {size} bytes, a response holds {TXT_RRSET_BUDGET}"
        )
        .into());
    }
    Ok(())
}
