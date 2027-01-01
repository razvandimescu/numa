//! ODoH relay (RFC 9230 §5) — the forward-without-reading half of the
//! protocol. Runs `numa relay`; skips all resolver initialisation (no port
//! 53, no cache, no recursion, no dashboard). The relay never reads the
//! HPKE-sealed payload and keeps no per-request logs — only aggregate
//! counters.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use log::{error, info};
use serde::Deserialize;
use tokio::net::TcpListener;

use crate::bootstrap_resolver::BootstrapResolver;
use crate::forward::{build_relay_client, read_capped};
use crate::odoh::{content_type_matches, MAX_ODOH_RESPONSE_BYTES, ODOH_CONTENT_TYPE};
use crate::Result;

/// Cap on the opaque body we accept from a client. ODoH envelopes are
/// ~100–300 bytes in practice; anything larger is malformed or hostile.
const MAX_BODY_BYTES: usize = 4 * 1024;

/// Covers the whole client-to-target round trip — not just `.send()` — so a
/// slow-drip target can't hang a worker indefinitely after headers arrive.
const TARGET_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// The relay hits many distinct target hosts on behalf of clients. A
/// per-host idle pool of 4 keeps warm TLS connections available for concurrent
/// fan-out without blowing up memory on a small VPS.
const RELAY_POOL_PER_HOST: usize = 4;

#[derive(Deserialize)]
struct RelayParams {
    targethost: String,
    targetpath: String,
}

struct RelayState {
    client: reqwest::Client,
    total_requests: AtomicU64,
    forwarded_ok: AtomicU64,
    forwarded_err: AtomicU64,
    rejected_bad_request: AtomicU64,
}

impl RelayState {
    fn new(resolver: BootstrapResolver) -> Arc<Self> {
        Arc::new(RelayState {
            client: build_relay_client(RELAY_POOL_PER_HOST, resolver),
            total_requests: AtomicU64::new(0),
            forwarded_ok: AtomicU64::new(0),
            forwarded_err: AtomicU64::new(0),
            rejected_bad_request: AtomicU64::new(0),
        })
    }
}

/// `DefaultBodyLimit` overrides axum's 2 MiB default so hostile clients
/// can't force the relay to buffer multi-MB bodies before our own cap.
///
/// `/relay/` is routed alongside `/relay` because axum does not redirect
/// trailing slashes: a client whose configured URL carries one otherwise
/// gets a bare 404 that names no cause (issue #365).
fn build_app(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/relay", post(handle_relay))
        .route("/relay/", post(handle_relay))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .route("/health", get(handle_health))
        .fallback(handle_unknown)
        .with_state(state)
}

/// An empty 404 leaves an operator nothing to debug with, and the relay
/// keeps no request logs to consult instead.
async fn handle_unknown() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        "numa ODoH relay: POST /relay?targethost=<host>&targetpath=</path>\n",
    )
}

pub async fn run(addr: SocketAddr) -> Result<()> {
    let nameservers = crate::system_dns::resolv_conf_nameservers();
    let resolver = BootstrapResolver::new(&nameservers, Default::default());
    let app = build_app(RelayState::new(resolver));
    let listener = TcpListener::bind(addr).await?;
    info!("ODoH relay listening on {}", addr);
    axum::serve(listener, app)
        .with_graceful_shutdown(crate::shutdown::signal())
        .await?;
    info!("relay stopped");
    Ok(())
}

async fn handle_health(State(state): State<Arc<RelayState>>) -> impl IntoResponse {
    let body = format!(
        "ok\ntotal {}\nforwarded_ok {}\nforwarded_err {}\nrejected_bad_request {}\n",
        state.total_requests.load(Ordering::Relaxed),
        state.forwarded_ok.load(Ordering::Relaxed),
        state.forwarded_err.load(Ordering::Relaxed),
        state.rejected_bad_request.load(Ordering::Relaxed),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
}

async fn handle_relay(
    State(state): State<Arc<RelayState>>,
    Query(params): Query<RelayParams>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    state.total_requests.fetch_add(1, Ordering::Relaxed);

    if !content_type_matches(&headers, ODOH_CONTENT_TYPE) {
        state.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/oblivious-dns-message",
        )
            .into_response();
    }

    if body.len() > MAX_BODY_BYTES {
        state.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::PAYLOAD_TOO_LARGE, "body exceeds 4 KiB cap").into_response();
    }

    if !is_valid_hostname(&params.targethost) || !params.targetpath.starts_with('/') {
        state.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::BAD_REQUEST, "invalid targethost or targetpath").into_response();
    }

    let target_url = format!("https://{}{}", params.targethost, params.targetpath);
    match forward_to_target(&state.client, &target_url, body).await {
        Ok((status, resp_body)) => {
            state.forwarded_ok.fetch_add(1, Ordering::Relaxed);
            (
                status,
                [(header::CONTENT_TYPE, ODOH_CONTENT_TYPE)],
                resp_body,
            )
                .into_response()
        }
        Err(e) => {
            // Log the underlying reason for operators; don't leak reqwest
            // internals (which can reveal the target's TLS config, IP, etc.)
            // back to arbitrary clients.
            error!("relay forward to {} failed: {}", target_url, e);
            state.forwarded_err.fetch_add(1, Ordering::Relaxed);
            (StatusCode::BAD_GATEWAY, "target unreachable").into_response()
        }
    }
}

async fn forward_to_target(
    client: &reqwest::Client,
    url: &str,
    body: Bytes,
) -> Result<(StatusCode, Vec<u8>)> {
    tokio::time::timeout(TARGET_REQUEST_TIMEOUT, async {
        let resp = client
            .post(url)
            .header(header::CONTENT_TYPE, ODOH_CONTENT_TYPE)
            .header(header::ACCEPT, ODOH_CONTENT_TYPE)
            .body(body)
            .send()
            .await?;
        let status = StatusCode::from_u16(resp.status().as_u16())?;
        Ok::<_, crate::Error>((status, read_capped(resp, MAX_ODOH_RESPONSE_BYTES).await?))
    })
    .await
    .map_err(|_| "timed out talking to target")?
}

/// Strict DNS-hostname validator, aimed at closing the SSRF surface a naive
/// `contains('.')` check leaves open (e.g. `example.com@internal.host`,
/// `evil.com/../admin`). Requires ASCII letters/digits/dot/dash, at least
/// one dot, no leading dot or dash, length ≤ 253 per RFC 1035. The URL parser
/// has the last word on IP addresses, since it reads `127.1` as `127.0.0.1`.
fn is_valid_hostname(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return false;
    }
    if h.starts_with('.') || h.starts_with('-') || h.ends_with('.') || h.ends_with('-') {
        return false;
    }
    h.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && reqwest::Url::parse(&format!("https://{h}")).is_ok_and(|url| url.domain().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::ResultCode;

    async fn spawn_relay() -> (SocketAddr, Arc<RelayState>) {
        let state = RelayState::new(BootstrapResolver::new(&[], Default::default()));
        (
            crate::testutil::serve(build_app(state.clone())).await,
            state,
        )
    }

    #[tokio::test]
    async fn rejects_missing_content_type() {
        let (addr, state) = spawn_relay().await;
        let client = crate::forward::default_client();
        let resp = client
            .post(format!(
                "http://{}/relay?targethost=odoh.example.com&targetpath=/dns-query",
                addr
            ))
            .body("body")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(state.rejected_bad_request.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn rejects_oversized_body() {
        let (addr, _state) = spawn_relay().await;
        let big = vec![0u8; MAX_BODY_BYTES + 1];
        let client = crate::forward::default_client();
        let resp = client
            .post(format!(
                "http://{}/relay?targethost=odoh.example.com&targetpath=/dns-query",
                addr
            ))
            .header(header::CONTENT_TYPE, ODOH_CONTENT_TYPE)
            .body(big)
            .send()
            .await
            .unwrap();
        // axum's DefaultBodyLimit rejects before our handler runs, so the
        // counter doesn't increment — but the status code proves the layer
        // enforced the cap. Either status is acceptable evidence.
        assert!(matches!(
            resp.status(),
            reqwest::StatusCode::PAYLOAD_TOO_LARGE | reqwest::StatusCode::BAD_REQUEST
        ));
    }

    #[tokio::test]
    async fn trailing_slash_reaches_the_relay() {
        let (addr, state) = spawn_relay().await;
        let client = crate::forward::default_client();
        let resp = client
            .post(format!(
                "http://{}/relay/?targethost=localhost&targetpath=/dns-query",
                addr
            ))
            .header(header::CONTENT_TYPE, ODOH_CONTENT_TYPE)
            .body("body")
            .send()
            .await
            .unwrap();
        // The counter only moves inside `handle_relay`, so it proves the
        // trailing slash routed all the way in rather than hitting the
        // fallback or an extractor rejection.
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(state.rejected_bad_request.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn unknown_path_names_the_endpoint() {
        let (addr, _state) = spawn_relay().await;
        let client = crate::forward::default_client();
        let resp = client
            .post(format!("http://{}/nope", addr))
            .body("body")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
        assert!(resp
            .text()
            .await
            .unwrap()
            .contains("numa ODoH relay: POST /relay"));
    }

    #[tokio::test]
    async fn rejects_targethost_without_dot() {
        let (addr, state) = spawn_relay().await;
        let client = crate::forward::default_client();
        let resp = client
            .post(format!(
                "http://{}/relay?targethost=localhost&targetpath=/dns-query",
                addr
            ))
            .header(header::CONTENT_TYPE, ODOH_CONTENT_TYPE)
            .body("body")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(state.rejected_bad_request.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn rejects_userinfo_ssrf_attempt() {
        let (addr, state) = spawn_relay().await;
        let client = crate::forward::default_client();
        // The naive contains('.') check would let this through and reqwest
        // would route to `internal.host` using `evil.com` as userinfo.
        let resp = client
            .post(format!(
                "http://{}/relay?targethost=evil.com@internal.host&targetpath=/dns-query",
                addr
            ))
            .header(header::CONTENT_TYPE, ODOH_CONTENT_TYPE)
            .body("body")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(state.rejected_bad_request.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn rejects_targetpath_without_leading_slash() {
        let (addr, state) = spawn_relay().await;
        let client = crate::forward::default_client();
        let resp = client
            .post(format!(
                "http://{}/relay?targethost=odoh.example.com&targetpath=dns-query",
                addr
            ))
            .header(header::CONTENT_TYPE, ODOH_CONTENT_TYPE)
            .body("body")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(state.rejected_bad_request.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn health_endpoint_reports_counters() {
        let (addr, _state) = spawn_relay().await;
        let client = crate::forward::default_client();
        let resp = client
            .get(format!("http://{}/health", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body = resp.text().await.unwrap();
        assert!(body.contains("ok\n"));
        assert!(body.contains("forwarded_ok 0"));
    }

    #[tokio::test]
    async fn endless_target_body_is_cut_off_at_the_cap() {
        let target = Router::new().route(
            "/dns-query",
            post(|| async {
                let chunk = Ok::<_, std::convert::Infallible>(Bytes::from_static(&[0; 1024]));
                axum::body::Body::from_stream(futures::stream::repeat(chunk))
            }),
        );
        let target_addr = crate::testutil::serve(target).await;

        let err = forward_to_target(
            &crate::forward::default_client(),
            &format!("http://{}/dns-query", target_addr),
            Bytes::new(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("length limit"), "got: {err}");
    }

    #[tokio::test]
    async fn refuses_a_name_that_resolves_to_a_private_address() {
        let app = Router::new().route("/", get(|| async { "internal" }));
        let addr = crate::testutil::serve(app).await;
        let url = format!("http://rebound.example:{}/", addr.port());
        let resolver = || {
            let names = [("rebound.example".to_string(), vec![addr.ip()])];
            BootstrapResolver::new(&[], names.into())
        };
        let plain = crate::forward::build_odoh_client(Some(Arc::new(resolver())));
        let reply = plain.get(&url).send().await;
        assert!(reply.is_ok(), "got: {reply:?}");
        let relayed = RelayState::new(resolver()).client.get(&url).send().await;
        assert!(relayed.is_err(), "got: {relayed:?}");
    }

    #[test]
    fn a_full_blocking_pool_does_not_stall_a_lookup() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (_release, held) = std::sync::mpsc::channel::<()>();
            tokio::task::spawn_blocking(move || held.recv());
            let dns = crate::testutil::rcode_server(ResultCode::NXDOMAIN).await;
            let resolver = BootstrapResolver::new(&[dns.to_string()], Default::default());
            let state = RelayState::new(resolver);
            let lookup = state.client.get("http://absent.example/").send();
            let reply = tokio::time::timeout(Duration::from_secs(2), lookup).await;
            assert!(reply.is_ok(), "the lookup waits for a thread");
        });
    }

    #[test]
    fn ignores_proxies_from_the_environment() {
        let proxies = |client| format!("{client:?}").contains("proxies");
        assert!(proxies(crate::forward::default_client()));
        let resolver = BootstrapResolver::new(&[], Default::default());
        assert!(!proxies(RelayState::new(resolver).client.clone()));
    }

    #[test]
    fn hostname_validator_accepts_and_rejects() {
        assert!(is_valid_hostname("odoh.cloudflare-dns.com"));
        assert!(is_valid_hostname("a.b"));
        assert!(!is_valid_hostname(""));
        assert!(!is_valid_hostname("localhost"));
        assert!(!is_valid_hostname(".leading.dot"));
        assert!(!is_valid_hostname("trailing.dot."));
        assert!(!is_valid_hostname("-leading.dash"));
        assert!(!is_valid_hostname("evil.com@internal.host"));
        assert!(!is_valid_hostname("evil.com/../admin"));
        assert!(!is_valid_hostname(&"a".repeat(254)));
    }

    #[test]
    fn hostname_validator_rejects_every_ipv4_spelling() {
        for host in ["127.0.0.1", "8.8.8.8", "127.1", "0x7f.1", "0177.0.0.1"] {
            assert!(!is_valid_hostname(host), "{host} is an address");
        }
        for host in ["1dot1dot1dot1.cloudflare-dns.com", "127.0.0.1.example.com"] {
            assert!(is_valid_hostname(host), "{host} is a name");
        }
    }

    /// The only test that completes a forward: every other relay test asserts
    /// a rejection, and `forwarded_ok` is checked only as zero. Sealing the
    /// query needs numa's own HPKE code, so this cannot be a shell probe like
    /// the other live-network checks.
    #[tokio::test]
    #[ignore = "network"]
    async fn seals_forwards_and_unseals_against_a_real_target() {
        let (addr, state) = spawn_relay().await;
        let client = crate::forward::build_https_client();
        let cache = crate::odoh::OdohConfigCache::new("odoh.crypto.sx".to_string(), client.clone());

        let mut buf = crate::buffer::BytePacketBuffer::new();
        crate::packet::DnsPacket::query(0xABCD, "example.com", crate::question::QueryType::A)
            .write(&mut buf)
            .unwrap();

        let wire = crate::odoh::query_through_relay(
            buf.filled(),
            &format!("http://{}/relay", addr),
            "/dns-query",
            &client,
            &cache,
            Duration::from_secs(20),
        )
        .await
        .expect("ODoH query through the local relay");

        let mut parse = crate::buffer::BytePacketBuffer::from_bytes(&wire);
        let resp = crate::packet::DnsPacket::from_buffer(&mut parse).unwrap();
        assert!(
            !resp.answers.is_empty(),
            "expected an answer for example.com"
        );
        assert_eq!(state.forwarded_ok.load(Ordering::Relaxed), 1);
    }
}
