//! ODoH target-config fetcher and TTL cache (RFC 9230 §6).
//!
//! ## Ciphersuite policy
//! `odoh-rs` deserialization rejects any config whose KEM/KDF/AEAD triple is
//! not the mandatory `(X25519, HKDF-SHA256, AES-128-GCM)` (see
//! `ObliviousDoHConfigContents::deserialize`). This is stricter than the
//! plan's "pick the mandatory suite if mixed": a response containing *any*
//! non-mandatory config fails parse entirely. Real-world targets publish a
//! single mandatory config, so this is fine in practice; revisit if a target
//! that matters starts mixing suites.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use getrandom::{rand_core::UnwrapErr, SysRng};
use http_body_util::{BodyExt, Limited};
use odoh_rs::{
    ObliviousDoHConfigContents, ObliviousDoHConfigs, ObliviousDoHMessage,
    ObliviousDoHMessagePlaintext,
};
use reqwest::header::HeaderMap;
use reqwest::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tokio::time::timeout_at;

use crate::forward::read_capped;
use crate::Result;

/// MIME type used for both directions of the ODoH exchange (RFC 9230 §4).
pub(crate) const ODOH_CONTENT_TYPE: &str = "application/oblivious-dns-message";

pub(crate) const CONFIG_TUNNEL: &str = "odoh-config-tunnel";

pub(crate) const CONFIG_PATH: &str = "/.well-known/odohconfigs";

/// Cap on a target config or a sealed response read into memory. Larger
/// than a DNS reply: sealed responses add HPKE overhead.
pub(crate) const MAX_ODOH_RESPONSE_BYTES: usize = 8 * 1024;

/// Cap on the response body we read into memory when the relay returns
/// non-success. Protects against a hostile relay streaming a huge body on
/// the error path; keeps enough room to carry a human-readable reason. A
/// longer body is dropped, and the error keeps only its status.
const ERROR_BODY_PREVIEW_BYTES: usize = 1024;

/// Fallback TTL when the target's response lacks a usable `Cache-Control`
/// directive. RFC 9230 §6.2 places no hard floor; 24 h matches what Cloudflare
/// publishes in practice.
const DEFAULT_CONFIG_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Cap on any TTL we'll honour, regardless of what the target advertises.
/// Keeps a misconfigured server from pinning an old key indefinitely.
const MAX_CONFIG_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// After failed `/.well-known/odohconfigs` fetches, refetching backs off from
/// 1 s, doubling per consecutive failure up to this cap: a blip costs a
/// second, a broken target still sees one request per window, not per query.
const MAX_REFRESH_BACKOFF: Duration = Duration::from_secs(60);

const BUDGET_EXHAUSTED: &str = "ran out of query budget";

/// Parsed ODoH target config plus the freshness metadata needed to age it out.
#[derive(Debug)]
pub struct OdohTargetConfig {
    pub contents: ObliviousDoHConfigContents,
    pub key_id: Vec<u8>,
    expires_at: Instant,
}

impl OdohTargetConfig {
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

struct FailedRefresh {
    at: Instant,
    err: String,
    streak: u32,
}

fn refresh_backoff(streak: u32) -> Duration {
    Duration::from_secs(2u64.saturating_pow(streak.saturating_sub(1))).min(MAX_REFRESH_BACKOFF)
}

const MIN_REFRESH_DELAY: Duration = if cfg!(test) {
    Duration::from_millis(500)
} else {
    MAX_REFRESH_BACKOFF
};

fn refresh_delay(ttl: Duration, draw: u16) -> Duration {
    ttl.mul_f64(0.5 + 0.4 * f64::from(draw) / f64::from(u16::MAX))
        .max(MIN_REFRESH_DELAY)
}

/// TTL-gated cache of a single target's HPKE config.
///
/// Reads go through `ArcSwapOption` (lock-free hot path). Refreshes serialize
/// on an async mutex so a burst of simultaneous misses produces a single
/// outbound fetch; failed refreshes back off per [`MAX_REFRESH_BACKOFF`].
pub struct OdohConfigCache {
    target_host: String,
    configs_url: String,
    client: reqwest::Client,
    tunnel: Option<ConfigTunnel>,
    current: ArcSwapOption<OdohTargetConfig>,
    last_failure: ArcSwapOption<FailedRefresh>,
    refresh_lock: Mutex<()>,
}

impl OdohConfigCache {
    pub fn new(target_host: String, client: reqwest::Client) -> Self {
        let configs_url = format!("https://{target_host}{CONFIG_PATH}");
        Self {
            target_host,
            configs_url,
            client,
            tunnel: None,
            current: ArcSwapOption::from(None),
            last_failure: ArcSwapOption::from(None),
            refresh_lock: Mutex::new(()),
        }
    }

    pub fn with_tunnel(mut self, tunnel: ConfigTunnel) -> Self {
        self.tunnel = Some(tunnel);
        self
    }

    pub fn target_host(&self) -> &str {
        &self.target_host
    }

    async fn fetch(&self) -> Result<OdohTargetConfig> {
        if let Some(tunnel) = &self.tunnel {
            if let Some(io) = tunnel.open(&self.target_host).await? {
                return fetch_config_over(io, tunnel.tls.clone(), &self.target_host).await;
            }
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "ODoH relay {} cannot tunnel the config fetch, so numa fetches it from {} directly and the target sees this machine's IP address",
                    tunnel.relay_url,
                    self.target_host
                );
            }
        }
        fetch_odoh_config(&self.client, &self.configs_url).await
    }

    /// Return a valid config, refetching when the cache is cold or expired.
    /// Within the backoff window of a failed refresh, returns the cached
    /// error without issuing another fetch.
    ///
    /// A refetch lands on a user query and the shared client sets no request
    /// timeout, so `deadline` is what stops a stalled target hanging every
    /// query queued on the lock.
    pub async fn get(&self, deadline: Instant) -> Result<Arc<OdohTargetConfig>> {
        if let Some(cfg) = self.current.load_full() {
            if !cfg.is_expired() {
                return Ok(cfg);
            }
        }

        if let Some(err) = self.backoff_error() {
            return Err(err);
        }

        let _guard = timeout_at(deadline.into(), self.refresh_lock.lock())
            .await
            .map_err(|_| BUDGET_EXHAUSTED)?;

        // Another task may have refreshed or failed while we waited.
        if let Some(cfg) = self.current.load_full() {
            if !cfg.is_expired() {
                return Ok(cfg);
            }
        }
        if let Some(err) = self.backoff_error() {
            return Err(err);
        }

        // Only the target's own failures arm the backoff: our budget
        // running out says nothing about its health.
        let fetched = timeout_at(deadline.into(), self.fetch())
            .await
            .map_err(|_| BUDGET_EXHAUSTED)?;

        match fetched {
            Ok(fresh) => Ok(self.store(fresh)),
            Err(e) => {
                let msg = format!(
                    "ODoH config fetch failed: {}",
                    crate::format_error_chain(&*e)
                );
                let streak = self
                    .last_failure
                    .load()
                    .as_ref()
                    .map_or(1, |prev| prev.streak.saturating_add(1));
                self.last_failure.store(Some(Arc::new(FailedRefresh {
                    at: Instant::now(),
                    err: msg.clone(),
                    streak,
                })));
                Err(msg.into())
            }
        }
    }

    /// Drop the cached config. Called after the target rejects ciphertext
    /// (key rotation race) so the next `get()` refetches.
    pub fn invalidate(&self) {
        self.current.store(None);
    }

    pub fn spawn_refresh(self: &Arc<Self>, budget: Duration) {
        let cache = Arc::clone(self);
        tokio::spawn(async move {
            let mut failures: u32 = 0;
            loop {
                let delay = match cache.refresh(budget).await {
                    Ok(cfg) => {
                        failures = 0;
                        let ttl = cfg.expires_at.saturating_duration_since(Instant::now());
                        refresh_delay(ttl, crate::packet::random_id())
                    }
                    Err(e) => {
                        failures = failures.saturating_add(1);
                        log::debug!(
                            "ODoH config refresh failed: {}",
                            crate::format_error_chain(&*e)
                        );
                        refresh_backoff(failures)
                    }
                };
                tokio::time::sleep(delay).await;
            }
        });
    }

    async fn refresh(&self, budget: Duration) -> Result<Arc<OdohTargetConfig>> {
        let _guard = self.refresh_lock.lock().await;
        let fresh = tokio::time::timeout(budget, self.fetch())
            .await
            .map_err(|_| BUDGET_EXHAUSTED)??;
        Ok(self.store(fresh))
    }

    fn store(&self, fresh: OdohTargetConfig) -> Arc<OdohTargetConfig> {
        let fresh = Arc::new(fresh);
        self.current.store(Some(fresh.clone()));
        self.last_failure.store(None);
        fresh
    }

    fn backoff_error(&self) -> Option<crate::Error> {
        let fail = self.last_failure.load_full()?;
        if fail.at.elapsed() < refresh_backoff(fail.streak) {
            Some(format!("{} (backoff active)", fail.err).into())
        } else {
            None
        }
    }
}

/// Fetch `/.well-known/odohconfigs` from `configs_url` and parse it into an
/// [`OdohTargetConfig`]. The TTL is taken from the response's
/// `Cache-Control: max-age=`, clamped to [`DEFAULT_CONFIG_TTL`,
/// [`MAX_CONFIG_TTL`]] when absent or obviously wrong.
pub async fn fetch_odoh_config(
    client: &reqwest::Client,
    configs_url: &str,
) -> Result<OdohTargetConfig> {
    read_odoh_config(client.get(configs_url).send().await?).await
}

pub(crate) async fn read_odoh_config(resp: reqwest::Response) -> Result<OdohTargetConfig> {
    let resp = resp.error_for_status()?;
    let ttl = cache_control_ttl(resp.headers()).unwrap_or(DEFAULT_CONFIG_TTL);
    let body = read_capped(resp, MAX_ODOH_RESPONSE_BYTES).await?;
    parse_odoh_config(&body, ttl)
}

fn parse_odoh_config(body: &[u8], ttl: Duration) -> Result<OdohTargetConfig> {
    let mut buf = body;
    let configs: ObliviousDoHConfigs = odoh_rs::parse(&mut buf)
        .map_err(|e| format!("failed to parse ObliviousDoHConfigs: {e}"))?;
    let first = configs
        .into_iter()
        .next()
        .ok_or("target published no ODoH configs with a supported version + ciphersuite")?;
    let contents: ObliviousDoHConfigContents = first.into();
    let key_id = contents
        .identifier()
        .map_err(|e| format!("failed to derive key_id from ODoH config: {e}"))?;
    Ok(OdohTargetConfig {
        contents,
        key_id,
        expires_at: Instant::now() + ttl.min(MAX_CONFIG_TTL),
    })
}

/// Fetches the target's config through a relay's [`CONFIG_TUNNEL`], so the
/// target sees the relay's address. TLS runs end to end to the target, so
/// the relay cannot hand over a key of its own.
pub struct ConfigTunnel {
    relay_url: String,
    client: reqwest::Client,
    pub(crate) tls: Arc<rustls::ClientConfig>,
    tunneled: AtomicBool,
}

impl ConfigTunnel {
    pub fn new(
        relay_url: String,
        resolver: Option<Arc<crate::bootstrap_resolver::BootstrapResolver>>,
    ) -> Self {
        Self {
            relay_url,
            client: crate::forward::build_upgrade_client(resolver),
            tls: config_fetch_tls(),
            tunneled: AtomicBool::new(false),
        }
    }

    /// `Ok(None)` when the relay has no tunnel, as relays that predate it.
    /// Any other refusal is an error, so a relay outage never turns into a
    /// direct fetch.
    pub(crate) async fn open(&self, target_host: &str) -> Result<Option<reqwest::Upgraded>> {
        let resp = self
            .client
            .get(&self.relay_url)
            .query(&[("targethost", target_host)])
            .header(reqwest::header::CONNECTION, "upgrade")
            .header(reqwest::header::UPGRADE, CONFIG_TUNNEL)
            .send()
            .await?;
        let status = resp.status();
        if status == StatusCode::SWITCHING_PROTOCOLS {
            self.tunneled.store(true, Ordering::Relaxed);
            return Ok(Some(resp.upgrade().await?));
        }
        if direct_fetch_allowed(status, self.tunneled.load(Ordering::Relaxed)) {
            return Ok(None);
        }
        Err(format!(
            "ODoH relay {} answered {status} to the config tunnel",
            self.relay_url
        )
        .into())
    }
}

/// Relays without the tunnel refuse the GET with a 4xx or a 501, while 408
/// and 429 only ask to come back later. A relay that has tunneled once has
/// the tunnel, so it cannot switch this machine to direct fetches.
fn direct_fetch_allowed(status: StatusCode, tunneled_before: bool) -> bool {
    let refused = status == StatusCode::NOT_IMPLEMENTED
        || status.is_client_error()
            && !matches!(
                status,
                StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
            );
    refused && !tunneled_before
}

/// No session resumption: a ticket would let the target link one client's
/// config fetches.
fn config_fetch_tls() -> Arc<rustls::ClientConfig> {
    let mut config = crate::forward::webpki_client_config();
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

pub(crate) async fn fetch_config_over(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    tls: Arc<rustls::ClientConfig>,
    host: &str,
) -> Result<OdohTargetConfig> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let stream = tokio_rustls::TlsConnector::from(tls)
        .connect(name, io)
        .await?;
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
    tokio::spawn(conn);
    let request = hyper::Request::get(CONFIG_PATH)
        .header(hyper::header::HOST, host)
        .body(String::new())?;
    let response = sender.send_request(request).await?;
    if !response.status().is_success() {
        return Err(format!("{host} answered {} for its ODoH config", response.status()).into());
    }
    let ttl = cache_control_ttl(response.headers()).unwrap_or(DEFAULT_CONFIG_TTL);
    let body = Limited::new(response.into_body(), MAX_ODOH_RESPONSE_BYTES)
        .collect()
        .await?
        .to_bytes();
    parse_odoh_config(&body, ttl)
}

/// Send a DNS wire query through an ODoH relay to a target and return the
/// plaintext DNS wire response.
///
/// Flow: fetch the target's HPKE config (cached), seal the query, POST to the
/// relay with the target routing in the query string, then unseal the
/// response. On seal/unseal failure we invalidate the cache and retry once — this
/// handles the benign race where the target rotated its key between our
/// cached config and the POST.
pub async fn query_through_relay(
    wire: &[u8],
    relay_url: &str,
    target_path: &str,
    client: &reqwest::Client,
    cache: &OdohConfigCache,
    timeout_duration: Duration,
) -> Result<Vec<u8>> {
    let req = OdohRequest {
        wire,
        relay_url,
        target_path,
        client,
        cache,
        deadline: Instant::now() + timeout_duration,
    };
    match attempt_query(&req).await {
        Ok(v) => Ok(v),
        Err(AttemptError::KeyRotation(_)) => {
            cache.invalidate();
            attempt_query(&req).await.map_err(AttemptError::into_error)
        }
        Err(e) => Err(e.into_error()),
    }
}

struct OdohRequest<'a> {
    wire: &'a [u8],
    relay_url: &'a str,
    target_path: &'a str,
    client: &'a reqwest::Client,
    cache: &'a OdohConfigCache,
    /// Covers the whole exchange, retry included, so a key-rotation retry
    /// shares the caller's budget instead of starting a fresh one.
    deadline: Instant,
}

/// Classification used only by the retry path in [`query_through_relay`].
enum AttemptError {
    /// Target signalled the config we used is stale (key rotation race).
    /// Callers should invalidate the cache and retry exactly once.
    KeyRotation(String),
    /// Any other failure — transport, timeout, malformed response.
    Other(crate::Error),
}

impl AttemptError {
    fn into_error(self) -> crate::Error {
        match self {
            AttemptError::KeyRotation(m) => format!("ODoH key rotation race: {m}").into(),
            AttemptError::Other(e) => e,
        }
    }
}

async fn attempt_query(req: &OdohRequest<'_>) -> std::result::Result<Vec<u8>, AttemptError> {
    let cfg = req
        .cache
        .get(req.deadline)
        .await
        .map_err(AttemptError::Other)?;

    let plaintext = ObliviousDoHMessagePlaintext::new(req.wire, 0);
    let mut rng = UnwrapErr(SysRng);
    let (encrypted_query, client_secret) =
        odoh_rs::encrypt_query(&plaintext, &cfg.contents, &mut rng)
            .map_err(|e| AttemptError::Other(format!("ODoH encrypt failed: {e}").into()))?;
    let body = odoh_rs::compose(&encrypted_query)
        .map_err(|e| AttemptError::Other(format!("ODoH compose failed: {e}").into()))?
        .freeze();

    // RFC 9230 §5 and the reference client use URL query parameters, not
    // HTTP headers, to carry the target routing. `Targethost`/`Targetpath`
    // headers cause relays to treat the request as an unspecified-target and
    // reject it.
    let (status, failure, resp_body) = timeout_at(req.deadline.into(), async {
        let resp = req
            .client
            .post(req.relay_url)
            .header(reqwest::header::CONTENT_TYPE, ODOH_CONTENT_TYPE)
            .header(reqwest::header::ACCEPT, ODOH_CONTENT_TYPE)
            .header(reqwest::header::CACHE_CONTROL, "no-cache, no-store")
            .query(&[
                ("targethost", req.cache.target_host()),
                ("targetpath", req.target_path),
            ])
            .body(body)
            .send()
            .await?;
        let status = resp.status();
        let (failure, body) = if status.is_success() {
            (None, read_capped(resp, MAX_ODOH_RESPONSE_BYTES).await?)
        } else {
            let hop = (
                content_type_matches(resp.headers(), ODOH_CONTENT_TYPE),
                resp.url().to_string(),
            );
            let preview = read_capped(resp, ERROR_BODY_PREVIEW_BYTES).await;
            (Some(hop), preview.unwrap_or_default())
        };
        Ok::<_, crate::Error>((status, failure, body))
    })
    .await
    .map_err(|_| AttemptError::Other("ODoH relay request timed out".into()))?
    .map_err(|e| AttemptError::Other(format!("ODoH relay request failed: {e}").into()))?;

    // RFC 9230 §4.3 expects a target that can't decrypt to reply with a DNS
    // error in a sealed 200 response; a 401 from the relay/target is the
    // practical signal that our cached HPKE key is stale. Treat 400 as a
    // client-side bug (malformed ODoH envelope) — retrying would loop-fail.
    if let Some((forwarded, url)) = failure {
        let body_preview = String::from_utf8_lossy(&resp_body);
        let msg = describe_failure(
            status,
            forwarded,
            &url,
            req.cache.target_host(),
            req.target_path,
            body_preview.trim(),
        );
        return Err(if status.as_u16() == 401 {
            AttemptError::KeyRotation(msg)
        } else {
            AttemptError::Other(msg.into())
        });
    }

    let mut buf = axum::body::Bytes::from(resp_body);
    let encrypted_response: ObliviousDoHMessage = odoh_rs::parse(&mut buf)
        .map_err(|e| AttemptError::Other(format!("ODoH response parse failed: {e}").into()))?;
    let plaintext_response =
        odoh_rs::decrypt_response(&plaintext, &encrypted_response, client_secret)
            .map_err(|e| AttemptError::KeyRotation(format!("ODoH decrypt failed: {e}")))?;

    Ok(plaintext_response.into_msg().to_vec())
}

/// Attribute a non-success status to the hop that produced it: only a relay
/// that forwarded returns the target's answer under the ODoH media type (RFC
/// 9230 §4.3). An inference, not proof — a third-party relay may pass a
/// target error through verbatim.
fn describe_failure(
    status: reqwest::StatusCode,
    forwarded: bool,
    url: &str,
    target_host: &str,
    target_path: &str,
    preview: &str,
) -> String {
    let hop = if forwarded {
        format!("ODoH target https://{target_host}{target_path} returned {status}")
    } else {
        let hint = if status == reqwest::StatusCode::NOT_FOUND {
            " — check the path in upstream.relay"
        } else {
            ""
        };
        format!("ODoH relay {url} returned {status}, no ODoH response{hint}")
    };
    if preview.is_empty() {
        hop
    } else {
        format!("{hop}: {preview}")
    }
}

/// Media-type compare that tolerates parameters (`; charset=…`).
pub(crate) fn content_type_matches(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.split(';').next().unwrap_or("").trim() == expected)
        .unwrap_or(false)
}

fn cache_control_ttl(headers: &HeaderMap) -> Option<Duration> {
    let cc = headers.get(reqwest::header::CACHE_CONTROL)?.to_str().ok()?;
    for directive in cc.split(',') {
        let directive = directive.trim();
        if let Some(rest) = directive.strip_prefix("max-age=") {
            if let Ok(secs) = rest.trim().parse::<u64>() {
                if secs > 0 {
                    return Some(Duration::from_secs(secs));
                }
            }
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use odoh_rs::{ObliviousDoHConfig, ObliviousDoHKeyPair};
    use tokio::net::TcpListener;

    use crate::buffer::BytePacketBuffer;
    use crate::forward::build_https_client;

    // RFC 9180 HPKE IDs for the sole ODoH mandatory suite:
    // KEM = X25519, KDF = HKDF-SHA256, AEAD = AES-128-GCM.
    const KEM_X25519: u16 = 0x0020;
    const KDF_SHA256: u16 = 0x0001;
    const AEAD_AES128GCM: u16 = 0x0001;

    pub(crate) fn synth_configs_bytes() -> Vec<u8> {
        let kp = ObliviousDoHKeyPair::from_parameters(
            KEM_X25519,
            KDF_SHA256,
            AEAD_AES128GCM,
            &[0u8; 32],
        );
        let pk = kp.public().clone();
        let configs: ObliviousDoHConfigs = vec![ObliviousDoHConfig::from(pk)].into();
        odoh_rs::compose(&configs).unwrap().to_vec()
    }

    #[test]
    fn parse_accepts_well_formed_config() {
        let bytes = synth_configs_bytes();
        let cfg = parse_odoh_config(&bytes, Duration::from_secs(3600)).unwrap();
        assert!(!cfg.key_id.is_empty());
        assert!(!cfg.is_expired());
    }

    #[test]
    fn parse_rejects_garbage() {
        let bytes = [0xffu8; 16];
        assert!(parse_odoh_config(&bytes, Duration::from_secs(3600)).is_err());
    }

    #[test]
    fn parse_rejects_empty() {
        assert!(parse_odoh_config(&[], Duration::from_secs(3600)).is_err());
    }

    #[test]
    fn ttl_capped_at_max() {
        let bytes = synth_configs_bytes();
        let cfg = parse_odoh_config(&bytes, Duration::from_secs(100 * 24 * 60 * 60)).unwrap();
        let remaining = cfg.expires_at.saturating_duration_since(Instant::now());
        assert!(remaining <= MAX_CONFIG_TTL);
        assert!(remaining >= MAX_CONFIG_TTL - Duration::from_secs(1));
    }

    #[test]
    fn forwarded_status_names_the_target() {
        let msg = describe_failure(
            reqwest::StatusCode::NOT_FOUND,
            true,
            "https://relay.example/relay?targethost=odoh.example.com",
            "odoh.example.com",
            "/dns-query",
            "",
        );
        assert_eq!(
            msg,
            "ODoH target https://odoh.example.com/dns-query returned 404 Not Found"
        );
    }

    #[test]
    fn unforwarded_404_names_the_relay_url_and_the_setting_to_fix() {
        let msg = describe_failure(
            reqwest::StatusCode::NOT_FOUND,
            false,
            "https://relay.example/relay/",
            "odoh.example.com",
            "/dns-query",
            "",
        );
        assert!(msg.contains("https://relay.example/relay/"), "{msg}");
        assert!(msg.contains("upstream.relay"), "{msg}");
        assert!(!msg.contains("ODoH target"), "{msg}");
    }

    #[test]
    fn relay_rejection_carries_the_body_without_the_path_hint() {
        let msg = describe_failure(
            reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            false,
            "https://relay.example/relay",
            "odoh.example.com",
            "/dns-query",
            "expected application/oblivious-dns-message",
        );
        assert!(
            msg.ends_with(": expected application/oblivious-dns-message"),
            "{msg}"
        );
        assert!(!msg.contains("upstream.relay"), "{msg}");
    }

    #[test]
    fn content_type_matches_ignores_parameters() {
        let mut h = HeaderMap::new();
        h.insert(
            "content-type",
            "application/oblivious-dns-message; charset=utf-8"
                .parse()
                .unwrap(),
        );
        assert!(content_type_matches(&h, ODOH_CONTENT_TYPE));
        assert!(!content_type_matches(&HeaderMap::new(), ODOH_CONTENT_TYPE));
    }

    #[test]
    fn cache_control_parses_max_age() {
        let mut h = HeaderMap::new();
        h.insert("cache-control", "public, max-age=86400".parse().unwrap());
        assert_eq!(cache_control_ttl(&h), Some(Duration::from_secs(86400)));
    }

    #[test]
    fn cache_control_ignores_max_age_zero() {
        let mut h = HeaderMap::new();
        h.insert("cache-control", "max-age=0, no-store".parse().unwrap());
        assert_eq!(cache_control_ttl(&h), None);
    }

    #[test]
    fn cache_control_missing_falls_back() {
        let h = HeaderMap::new();
        assert_eq!(cache_control_ttl(&h), None);
    }

    #[test]
    fn is_expired_tracks_ttl() {
        let bytes = synth_configs_bytes();
        let mut cfg = parse_odoh_config(&bytes, Duration::from_secs(3600)).unwrap();
        assert!(!cfg.is_expired());
        cfg.expires_at = Instant::now() - Duration::from_secs(1);
        assert!(cfg.is_expired());
    }

    #[tokio::test]
    async fn backoff_blocks_refetch_then_escalates() {
        let cache = unreachable_cache();
        let deadline = || Instant::now() + Duration::from_secs(5);
        let attempt = || async { cache.get(deadline()).await.unwrap_err().to_string() };

        attempt().await;
        let immediate = attempt().await;
        assert!(
            immediate.contains("backoff active"),
            "expected backoff hint, got: {immediate}"
        );

        rewind_failure(&cache, Duration::from_millis(1100));
        let retry = attempt().await;
        assert!(
            !retry.contains("backoff active"),
            "one failure must back off only briefly, got: {retry}"
        );

        rewind_failure(&cache, Duration::from_millis(1100));
        let escalated = attempt().await;
        assert!(
            escalated.contains("backoff active"),
            "a second consecutive failure must back off longer, got: {escalated}"
        );
    }

    /// `.invalid` never resolves, so every fetch fails deterministically.
    fn unreachable_cache() -> OdohConfigCache {
        OdohConfigCache::new(
            "odoh-target.invalid".to_string(),
            crate::forward::numa_tls_builder()
                .timeout(Duration::from_millis(200))
                .build()
                .unwrap(),
        )
    }

    fn rewind_failure(cache: &OdohConfigCache, by: Duration) {
        let fail = cache.last_failure.load_full().unwrap();
        cache.last_failure.store(Some(Arc::new(FailedRefresh {
            at: fail.at - by,
            err: fail.err.clone(),
            streak: fail.streak,
        })));
    }

    #[test]
    fn refresh_lands_before_the_config_expires() {
        let ttl = Duration::from_secs(1000);
        for draw in [0, u16::MAX / 2, u16::MAX] {
            let delay = refresh_delay(ttl, draw);
            assert!((ttl / 2..=ttl * 9 / 10).contains(&delay), "{delay:?}");
        }
        assert_eq!(refresh_delay(Duration::ZERO, u16::MAX), MIN_REFRESH_DELAY);
    }

    #[tokio::test]
    async fn background_refresh_fetches_and_refetches_without_queries() {
        let fetches = Arc::new(tokio::sync::Semaphore::new(0));
        let counter = fetches.clone();
        let app = axum::Router::new().route(
            "/.well-known/odohconfigs",
            axum::routing::get(move || {
                counter.add_permits(1);
                async {
                    (
                        [(axum::http::header::CACHE_CONTROL, "max-age=1")],
                        synth_configs_bytes(),
                    )
                }
            }),
        );
        let mut cache = OdohConfigCache::new("odoh.invalid".to_string(), build_https_client());
        cache.configs_url = format!(
            "http://{}/.well-known/odohconfigs",
            crate::testutil::serve(app).await
        );
        Arc::new(cache).spawn_refresh(Duration::from_secs(1));

        tokio::time::timeout(Duration::from_secs(5), fetches.acquire_many(2))
            .await
            .expect("no fetch and refetch within 5 s")
            .unwrap()
            .forget();
    }

    /// The relay answers GET with `status`; only a direct fetch can succeed.
    async fn fetch_behind_relay_answering(status: StatusCode) -> Result<Arc<OdohTargetConfig>> {
        let app = axum::Router::new()
            .route("/relay", axum::routing::get(move || async move { status }))
            .route(
                CONFIG_PATH,
                axum::routing::get(|| async { synth_configs_bytes() }),
            );
        let addr = crate::testutil::serve(app).await;
        let mut cache = OdohConfigCache::new("odoh.invalid".to_string(), build_https_client())
            .with_tunnel(ConfigTunnel::new(format!("http://{addr}/relay"), None));
        cache.configs_url = format!("http://{addr}{CONFIG_PATH}");
        cache.get(Instant::now() + Duration::from_secs(5)).await
    }

    #[tokio::test]
    async fn relay_without_a_tunnel_falls_back_to_a_direct_fetch() {
        assert!(fetch_behind_relay_answering(StatusCode::METHOD_NOT_ALLOWED)
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn failing_relay_does_not_fall_back_to_a_direct_fetch() {
        let fetched = fetch_behind_relay_answering(StatusCode::BAD_GATEWAY).await;
        assert!(
            fetched.is_err(),
            "a relay outage must not reach the target directly"
        );
    }

    #[test]
    fn only_a_relay_without_the_tunnel_allows_a_direct_fetch() {
        for code in [400, 403, 404, 405, 426, 501] {
            let status = StatusCode::from_u16(code).unwrap();
            assert!(direct_fetch_allowed(status, false), "{status}");
            assert!(
                !direct_fetch_allowed(status, true),
                "{status} after a tunnel"
            );
        }
        for code in [302, 408, 429, 500, 502, 503] {
            let status = StatusCode::from_u16(code).unwrap();
            assert!(!direct_fetch_allowed(status, false), "{status}");
        }
    }

    #[test]
    fn backoff_doubles_up_to_cap() {
        assert_eq!(refresh_backoff(1), Duration::from_secs(1));
        assert_eq!(refresh_backoff(2), Duration::from_secs(2));
        assert_eq!(refresh_backoff(6), Duration::from_secs(32));
        assert_eq!(refresh_backoff(7), MAX_REFRESH_BACKOFF);
        assert_eq!(refresh_backoff(u32::MAX), MAX_REFRESH_BACKOFF);
    }

    #[tokio::test]
    async fn fetch_failure_names_the_underlying_cause() {
        let cache = unreachable_cache();
        let err = cache
            .get(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.matches(": ").count() >= 2,
            "expected the source chain after the reqwest summary, got: {err}"
        );
    }

    /// Round-trip the HPKE seal/unseal path in isolation from HTTP, using the
    /// odoh-rs primitives that `query_through_relay` wires together. Guards
    /// against silently breaking the crypto glue if we refactor that path.
    #[test]
    fn seal_unseal_round_trip() {
        use odoh_rs::{decrypt_query, encrypt_response, ResponseNonce};

        let kp = ObliviousDoHKeyPair::from_parameters(
            KEM_X25519,
            KDF_SHA256,
            AEAD_AES128GCM,
            &[0u8; 32],
        );

        let query_wire = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let query_pt = ObliviousDoHMessagePlaintext::new(query_wire, 0);
        let mut rng = UnwrapErr(SysRng);
        let (query_enc, client_secret) =
            odoh_rs::encrypt_query(&query_pt, kp.public(), &mut rng).unwrap();

        let (query_back, server_secret) = decrypt_query(&query_enc, &kp).unwrap();
        assert_eq!(query_back.into_msg().as_ref(), query_wire);

        let response_wire = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00";
        let response_pt = ObliviousDoHMessagePlaintext::new(response_wire, 0);
        let response_enc = encrypt_response(
            &query_pt,
            &response_pt,
            server_secret,
            ResponseNonce::default(),
        )
        .unwrap();

        let response_back =
            odoh_rs::decrypt_response(&query_pt, &response_enc, client_secret).unwrap();
        assert_eq!(response_back.into_msg().as_ref(), response_wire);
    }

    // --- query-budget coverage ---

    const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

    /// Outer bound, deliberately looser than the budget under test.
    const CEILING: Duration = Duration::from_secs(6);

    const QUERY_WIRE: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

    /// Accept connections and never send a byte, so a TLS client blocks forever
    /// waiting for ServerHello.
    async fn stalling_tls_endpoint() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        addr.to_string()
    }

    fn stalled_cache(target: String) -> Arc<OdohConfigCache> {
        Arc::new(OdohConfigCache::new(target, build_https_client()))
    }

    #[tokio::test]
    async fn stalled_config_fetch_respects_query_timeout() {
        let cache = stalled_cache(stalling_tls_endpoint().await);
        let client = build_https_client();

        let start = Instant::now();
        let outcome = tokio::time::timeout(
            CEILING,
            query_through_relay(
                QUERY_WIRE,
                "https://relay.invalid/relay",
                "/dns-query",
                &client,
                &cache,
                QUERY_TIMEOUT,
            ),
        )
        .await;

        assert!(
            outcome.is_ok(),
            "query still hung after {CEILING:?} against a {QUERY_TIMEOUT:?} budget"
        );
        assert!(
            outcome.unwrap().is_err(),
            "a stalled target must not yield a config"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed < QUERY_TIMEOUT * 2,
            "returned in {elapsed:?}, well past the {QUERY_TIMEOUT:?} budget"
        );
    }

    /// `get` holds `refresh_lock` across the fetch, so an unbounded one stalls
    /// every query in the cold window, not just the one that triggered it.
    #[tokio::test]
    async fn stalled_config_fetch_does_not_block_later_queries() {
        let cache = stalled_cache(stalling_tls_endpoint().await);

        let leader = tokio::spawn({
            let cache = cache.clone();
            async move { cache.get(Instant::now() + QUERY_TIMEOUT).await.map(|_| ()) }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;

        let followers: Vec<_> = (0..4)
            .map(|_| {
                let cache = cache.clone();
                tokio::spawn(
                    async move { cache.get(Instant::now() + QUERY_TIMEOUT).await.map(|_| ()) },
                )
            })
            .collect();

        let done = tokio::time::timeout(CEILING, async {
            for handle in followers.into_iter().chain([leader]) {
                assert!(
                    handle.await.unwrap().is_err(),
                    "a stalled target must not yield a config"
                );
            }
        })
        .await;

        assert!(
            done.is_ok(),
            "queries still blocked on the refresh lock after {CEILING:?}"
        );
    }

    /// A key-rotation retry re-enters `get` on the original deadline, so it can
    /// queue behind a fresher query holding the lock on a longer budget.
    #[tokio::test]
    async fn short_deadline_does_not_wait_out_a_longer_lock_holder() {
        let cache = stalled_cache(stalling_tls_endpoint().await);

        let holder = tokio::spawn({
            let cache = cache.clone();
            async move {
                cache
                    .get(Instant::now() + Duration::from_secs(5))
                    .await
                    .map(|_| ())
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let start = Instant::now();
        let late = cache.get(Instant::now() + Duration::from_millis(300)).await;
        let waited = start.elapsed();

        assert!(late.is_err(), "a stalled target must not yield a config");
        assert!(
            waited < Duration::from_secs(2),
            "waited {waited:?} for a 300ms budget: the lock wait ignored our deadline"
        );
        holder.abort();
    }

    /// Otherwise one impatient query blackholes a healthy target for 60s.
    #[tokio::test]
    async fn budget_exhaustion_does_not_arm_the_backoff() {
        let cache = stalled_cache(stalling_tls_endpoint().await);

        let impatient = cache.get(Instant::now() + Duration::from_millis(200)).await;
        assert!(
            impatient.is_err(),
            "a stalled target must not yield a config"
        );

        assert!(
            cache.last_failure.load_full().is_none(),
            "our own timeout armed the backoff"
        );
    }

    #[tokio::test]
    async fn config_fetch_over_the_cap_fails_before_it_ends() {
        let app = axum::Router::new().route(
            "/.well-known/odohconfigs",
            axum::routing::get(|| async {
                crate::testutil::body_then_stall(MAX_ODOH_RESPONSE_BYTES + 1)
            }),
        );
        let url = format!(
            "http://{}/.well-known/odohconfigs",
            crate::testutil::serve(app).await
        );

        let fetched = tokio::time::timeout(
            Duration::from_secs(1),
            fetch_odoh_config(&build_https_client(), &url),
        )
        .await
        .expect("an over-cap config was read until it ended");
        assert!(fetched.unwrap_err().to_string().contains("length limit"));
    }

    async fn query_relay_with_long_body(status: axum::http::StatusCode) -> Result<Vec<u8>> {
        let app = axum::Router::new().route(
            "/relay",
            axum::routing::post(move || async move {
                (
                    status,
                    crate::testutil::body_then_stall(MAX_ODOH_RESPONSE_BYTES + 1),
                )
            }),
        );
        let relay_url = format!("http://{}/relay", crate::testutil::serve(app).await);
        let client = build_https_client();
        let cache = OdohConfigCache::new("odoh.invalid".to_string(), client.clone());
        let cfg = parse_odoh_config(&synth_configs_bytes(), Duration::from_secs(3600)).unwrap();
        cache.current.store(Some(Arc::new(cfg)));

        tokio::time::timeout(
            Duration::from_secs(1),
            query_through_relay(
                QUERY_WIRE,
                &relay_url,
                "/dns-query",
                &client,
                &cache,
                Duration::from_secs(5),
            ),
        )
        .await
        .expect("the relay body was read until the query timeout")
    }

    #[tokio::test]
    async fn relay_response_over_the_cap_fails_before_it_ends() {
        let err = query_relay_with_long_body(axum::http::StatusCode::OK)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("length limit"), "{err}");
    }

    #[tokio::test]
    async fn relay_error_with_a_long_body_still_names_its_status() {
        let err = query_relay_with_long_body(axum::http::StatusCode::BAD_GATEWAY)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("returned 502"), "{err}");
    }

    fn example_com_query() -> BytePacketBuffer {
        let mut buf = BytePacketBuffer::new();
        crate::packet::DnsPacket::query(0xABCD, "example.com", crate::question::QueryType::A)
            .write(&mut buf)
            .unwrap();
        buf
    }

    /// The tests above hand `describe_failure` a `forwarded` flag. These two
    /// derive it from a real response, which is the assumption the feature
    /// rests on: only a relay that forwarded answers under the ODoH media
    /// type. `/nope` stays a media-type-less 404 whether the relay's front
    /// proxy answers it or the relay's own fallback does.
    #[tokio::test]
    #[ignore = "network"]
    async fn a_target_error_names_the_target() {
        let client = crate::forward::build_https_client();
        let cache = OdohConfigCache::new("odoh.crypto.sx".to_string(), client.clone());
        let buf = example_com_query();

        let err = query_through_relay(
            buf.filled(),
            "https://odoh-relay.numa.rs/relay",
            "/dns-query/",
            &client,
            &cache,
            Duration::from_secs(20),
        )
        .await
        .expect_err("a trailing slash on the target path must fail");

        let msg = err.to_string();
        assert!(
            msg.contains("ODoH target https://odoh.crypto.sx/dns-query/"),
            "{msg}"
        );
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn a_relay_error_names_the_relay_and_the_setting() {
        let client = crate::forward::build_https_client();
        let cache = OdohConfigCache::new("odoh.crypto.sx".to_string(), client.clone());
        let buf = example_com_query();

        let err = query_through_relay(
            buf.filled(),
            "https://odoh-relay.numa.rs/nope",
            "/dns-query",
            &client,
            &cache,
            Duration::from_secs(20),
        )
        .await
        .expect_err("a bad relay path must fail");

        let msg = err.to_string();
        assert!(msg.contains("https://odoh-relay.numa.rs/nope"), "{msg}");
        assert!(msg.contains("upstream.relay"), "{msg}");
        assert!(!msg.contains("ODoH target"), "{msg}");
    }
}
