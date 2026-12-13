//! ODoH relay (RFC 9230 §5) — the forward-without-reading half of the
//! protocol. Runs `numa relay`; skips all resolver initialisation (no port
//! 53, no cache, no recursion, no dashboard). The relay never reads the
//! HPKE-sealed payload and keeps no per-request logs — only aggregate
//! counters.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use hyper_util::rt::TokioIo;
use log::{error, info};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::forward::{build_relay_client, read_capped};
use crate::odoh::{
    content_type_matches, read_odoh_config, CONFIG_PATH, CONFIG_TUNNEL, MAX_ODOH_RESPONSE_BYTES,
    ODOH_CONTENT_TYPE,
};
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

/// A config tunnel carries one TLS handshake and one small GET, so these caps
/// leave it no use as a general proxy.
const TUNNEL_LIFETIME: Duration = Duration::from_secs(10);
const TUNNEL_MAX_BYTES: u64 = 64 * 1024;
const MAX_TUNNELS: usize = 64;

const CLIENT_HELLO_MAX_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
struct RelayParams {
    targethost: String,
    targetpath: String,
}

#[derive(Deserialize)]
struct TunnelParams {
    targethost: String,
}

struct RelayState {
    client: reqwest::Client,
    tunnel_slots: Arc<Semaphore>,
    total_requests: AtomicU64,
    forwarded_ok: AtomicU64,
    forwarded_err: AtomicU64,
    rejected_bad_request: AtomicU64,
    tunnels: AtomicU64,
}

impl RelayState {
    fn new() -> Arc<Self> {
        Arc::new(RelayState {
            client: build_relay_client(RELAY_POOL_PER_HOST),
            tunnel_slots: Arc::new(Semaphore::new(MAX_TUNNELS)),
            total_requests: AtomicU64::new(0),
            forwarded_ok: AtomicU64::new(0),
            forwarded_err: AtomicU64::new(0),
            rejected_bad_request: AtomicU64::new(0),
            tunnels: AtomicU64::new(0),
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
        .route("/relay", post(handle_relay).get(handle_tunnel))
        .route("/relay/", post(handle_relay).get(handle_tunnel))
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
    let app = build_app(RelayState::new());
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
        "ok\ntotal {}\nforwarded_ok {}\nforwarded_err {}\nrejected_bad_request {}\ntunnels {}\n",
        state.total_requests.load(Ordering::Relaxed),
        state.forwarded_ok.load(Ordering::Relaxed),
        state.forwarded_err.load(Ordering::Relaxed),
        state.rejected_bad_request.load(Ordering::Relaxed),
        state.tunnels.load(Ordering::Relaxed),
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

async fn handle_tunnel(
    State(state): State<Arc<RelayState>>,
    Query(params): Query<TunnelParams>,
    mut request: Request,
) -> Response {
    state.total_requests.fetch_add(1, Ordering::Relaxed);
    let asks_for_tunnel = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(CONFIG_TUNNEL.as_bytes()));
    let upgrade = request
        .extensions_mut()
        .remove::<hyper::upgrade::OnUpgrade>();
    let Some(upgrade) = upgrade.filter(|_| asks_for_tunnel) else {
        state.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UPGRADE_REQUIRED,
            [(header::UPGRADE, CONFIG_TUNNEL)],
            "GET /relay opens a config tunnel and needs Upgrade: odoh-config-tunnel\n",
        )
            .into_response();
    };
    if !is_valid_hostname(&params.targethost) {
        state.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::BAD_REQUEST, "invalid targethost").into_response();
    }
    let Ok(slot) = state.tunnel_slots.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many config tunnels open",
        )
            .into_response();
    };
    let target = match dial_odoh_target(&state.client, &params.targethost).await {
        Ok(target) => target,
        Err(e) => {
            error!("config tunnel to {} refused: {}", params.targethost, e);
            state.forwarded_err.fetch_add(1, Ordering::Relaxed);
            return (StatusCode::BAD_GATEWAY, "not a reachable ODoH target").into_response();
        }
    };
    state.tunnels.fetch_add(1, Ordering::Relaxed);
    tokio::spawn(tokio::time::timeout(TUNNEL_LIFETIME, async move {
        let _slot = slot;
        let client = TokioIo::new(upgrade.await.map_err(std::io::Error::other)?);
        splice(client, target, &params.targethost).await
    }));
    let switch = [
        (header::CONNECTION, "upgrade"),
        (header::UPGRADE, CONFIG_TUNNEL),
    ];
    (StatusCode::SWITCHING_PROTOCOLS, switch).into_response()
}

/// Connects to the address that just served `host`'s ODoH config under a
/// certificate for `host`. Tunnels reach only ODoH targets, and dialling the
/// checked address defeats DNS rebinding.
async fn dial_odoh_target(client: &reqwest::Client, host: &str) -> Result<TcpStream> {
    tokio::time::timeout(TARGET_REQUEST_TIMEOUT, async {
        let resp = client
            .get(format!("https://{host}{CONFIG_PATH}"))
            .send()
            .await?;
        let addr = resp.remote_addr().ok_or("no peer address")?;
        read_odoh_config(resp).await?;
        Ok::<_, crate::Error>(TcpStream::connect(addr).await?)
    })
    .await
    .map_err(|_| "timed out talking to target")?
}

async fn splice(
    mut client: impl AsyncRead + AsyncWrite + Unpin,
    mut target: TcpStream,
    host: &str,
) -> std::io::Result<()> {
    let hello = client_hello_for(&mut client, host).await?;
    let (client_rx, mut client_tx) = tokio::io::split(client);
    let (target_rx, mut target_tx) = target.split();
    let up = async {
        target_tx.write_all(&hello).await?;
        let rest = TUNNEL_MAX_BYTES.saturating_sub(hello.len() as u64);
        tokio::io::copy(&mut client_rx.take(rest), &mut target_tx).await?;
        target_tx.shutdown().await
    };
    let down = async {
        tokio::io::copy(&mut target_rx.take(TUNNEL_MAX_BYTES), &mut client_tx).await?;
        client_tx.shutdown().await
    };
    tokio::try_join!(up, down).map(|_| ())
}

/// Returns the client's first bytes once they hold a ClientHello for `host`.
/// A target that routes by the encrypted Host header instead of SNI can still
/// serve its other names.
async fn client_hello_for(
    client: &mut (impl AsyncRead + Unpin),
    host: &str,
) -> std::io::Result<Vec<u8>> {
    let mut seen = Vec::with_capacity(CLIENT_HELLO_MAX_BYTES);
    while seen.len() < CLIENT_HELLO_MAX_BYTES && client.read_buf(&mut seen).await? > 0 {
        let mut acceptor = rustls::server::Acceptor::default();
        let mut unread = seen.as_slice();
        while !unread.is_empty() && acceptor.read_tls(&mut unread)? > 0 {}
        match acceptor.accept() {
            Ok(None) => continue,
            Ok(Some(hello)) if names_target(hello.client_hello().server_name(), host) => {
                return Ok(seen)
            }
            _ => break,
        }
    }
    Err(std::io::Error::other(format!(
        "tunnel to {host} did not start with a ClientHello for it"
    )))
}

/// TLS clients send no SNI for an IP address.
fn names_target(sni: Option<&str>, host: &str) -> bool {
    match sni {
        Some(sni) => sni.eq_ignore_ascii_case(host),
        None => host.parse::<IpAddr>().is_ok(),
    }
}

/// Strict DNS-hostname validator, aimed at closing the SSRF surface a naive
/// `contains('.')` check leaves open (e.g. `example.com@internal.host`,
/// `evil.com/../admin`). Requires ASCII letters/digits/dot/dash, at least
/// one dot, no leading dot or dash, length ≤ 253 per RFC 1035.
fn is_valid_hostname(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return false;
    }
    if h.starts_with('.') || h.starts_with('-') || h.ends_with('.') || h.ends_with('-') {
        return false;
    }
    h.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::odoh::{ConfigTunnel, OdohConfigCache};

    async fn spawn_relay() -> (SocketAddr, Arc<RelayState>) {
        let state = RelayState::new();
        (
            crate::testutil::serve(build_app(state.clone())).await,
            state,
        )
    }

    /// A relay that reaches a TLS target for `numa.numa` and `other.numa`, and
    /// a tunnel through it. Both trust the target's certificate.
    async fn tunnel_to_target(
        serves_config: bool,
    ) -> (ConfigTunnel, Arc<RelayState>, Arc<rustls::ClientConfig>) {
        let (server_config, cert) = crate::testutil::self_signed_tls();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let big = || async { vec![0u8; 2 * TUNNEL_MAX_BYTES as usize] };
        let mut target = Router::new().route("/big", get(big));
        if serves_config {
            let config = || async { crate::odoh::tests::synth_configs_bytes() };
            target = target.route(CONFIG_PATH, get(config));
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, target) = (acceptor.clone(), target.clone());
                tokio::spawn(async move {
                    let tls = TokioIo::new(acceptor.accept(tcp).await?);
                    let service = hyper_util::service::TowerToHyperService::new(target);
                    let conn =
                        hyper::server::conn::http1::Builder::new().serve_connection(tls, service);
                    conn.await.map_err(std::io::Error::other)
                });
            }
        });

        let mut state = RelayState::new();
        Arc::get_mut(&mut state).unwrap().client = crate::forward::numa_tls_builder()
            .tls_certs_only([reqwest::Certificate::from_der(&cert).unwrap()])
            .resolve("numa.numa", target_addr)
            .build()
            .unwrap();
        let relay_addr = crate::testutil::serve(build_app(state.clone())).await;
        let mut tunnel = ConfigTunnel::new(format!("http://{relay_addr}/relay"), None);
        let tls = crate::testutil::tls_client(&cert, vec![]);
        tunnel.tls = tls.clone();
        (tunnel, state, tls)
    }

    /// No public CA vouches for `numa.numa`, so a direct fetch cannot succeed:
    /// the config can only have come through the tunnel.
    #[tokio::test]
    async fn config_comes_through_the_tunnel() {
        let (tunnel, state, _) = tunnel_to_target(true).await;
        OdohConfigCache::new("numa.numa".to_string(), crate::forward::default_client())
            .with_tunnel(tunnel)
            .get(std::time::Instant::now() + Duration::from_secs(5))
            .await
            .expect("config through the relay tunnel");
        assert_eq!(state.tunnels.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn tunnel_refuses_a_host_without_an_odoh_config() {
        let (tunnel, _, _) = tunnel_to_target(false).await;
        let err = tunnel
            .open("numa.numa")
            .await
            .expect_err("relay must refuse a host that serves no ODoH config");
        assert!(err.to_string().contains("502"), "{err}");
    }

    #[tokio::test]
    async fn tunnel_carries_only_a_client_hello_for_its_target() {
        let (tunnel, _, tls) = tunnel_to_target(true).await;
        let io = tunnel
            .open("numa.numa")
            .await
            .unwrap()
            .expect("relay opens the tunnel");
        let other = crate::odoh::fetch_config_over(io, tls, "other.numa").await;
        assert!(
            other.is_err(),
            "a ClientHello for another name on the target's address must not get through"
        );
    }

    #[test]
    fn client_hello_must_name_the_target() {
        assert!(names_target(Some("NUMA.numa"), "numa.numa"));
        assert!(!names_target(Some("other.numa"), "numa.numa"));
        assert!(!names_target(None, "numa.numa"));
        assert!(names_target(None, "192.0.2.1"));
    }

    #[tokio::test]
    async fn tunnel_stops_at_its_byte_cap() {
        let (tunnel, _, tls) = tunnel_to_target(true).await;
        let io = tunnel.open("numa.numa").await.unwrap().unwrap();
        let name = rustls::pki_types::ServerName::try_from("numa.numa").unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(tls)
            .connect(name, io)
            .await
            .unwrap();
        let get_big = b"GET /big HTTP/1.1\r\nhost: numa.numa\r\nconnection: close\r\n\r\n";
        stream.write_all(get_big).await.unwrap();
        let mut got = Vec::new();
        let _ = stream.read_to_end(&mut got).await;
        assert!(got.len() < TUNNEL_MAX_BYTES as usize, "{} bytes", got.len());
    }

    #[tokio::test]
    async fn relay_refuses_tunnels_over_its_cap() {
        let (tunnel, state, _) = tunnel_to_target(true).await;
        let _all = state
            .tunnel_slots
            .clone()
            .try_acquire_many_owned(MAX_TUNNELS as u32);
        let err = tunnel
            .open("numa.numa")
            .await
            .expect_err("every tunnel slot is taken");
        assert!(err.to_string().contains("503"), "{err}");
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

    /// The only test that completes a forward: every other relay test asserts
    /// a rejection, and `forwarded_ok` is checked only as zero. Sealing the
    /// query needs numa's own HPKE code, so this cannot be a shell probe like
    /// the other live-network checks.
    #[tokio::test]
    #[ignore = "network"]
    async fn seals_forwards_and_unseals_against_a_real_target() {
        let (addr, state) = spawn_relay().await;
        let client = crate::forward::build_https_client();
        let cache = OdohConfigCache::new("odoh.crypto.sx".to_string(), client.clone())
            .with_tunnel(ConfigTunnel::new(format!("http://{addr}/relay"), None));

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
        assert_eq!(state.tunnels.load(Ordering::Relaxed), 1);
    }
}
