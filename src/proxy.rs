use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Request, State};
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::routing::{any, get};
use axum::Router;
use http_body_util::BodyExt;
use hyper::header::{HeaderMap, HeaderValue};
use hyper::service::Service;
use hyper::StatusCode;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use log::{debug, error, info, warn};
use tokio::io::copy_bidirectional;
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

use crate::acl::CidrMatcher;
use crate::config::ProxyProtocolConfig;
use crate::ctx::ServerCtx;
use crate::pp2::{self, PpConfig};
use crate::tcp::{serve_connections, Slot, SlottedStream};
use crate::tls::accept_tls;

pub(crate) const REQUEST_READ_TIMEOUT: Duration =
    Duration::from_secs(if cfg!(test) { 1 } else { 30 });
// Caps proxied connections and in-flight proxied requests, each holding a backend socket.
const MAX_PROXY_CONNECTIONS: usize = if cfg!(test) { 16 } else { 128 };

const MAX_REPORTED_CLIENTS: usize = 64;

type HttpClient = Client<hyper_util::client::legacy::connect::HttpConnector, Body>;

/// State passed to the DoH handler. Includes the remote address so
/// `resolve_query` can log the client IP.
#[derive(Clone)]
pub struct DohState {
    pub ctx: Arc<ServerCtx>,
    pub remote_addr: SocketAddr,
}

#[derive(Default)]
pub(crate) struct TrustedProxies {
    matcher: CidrMatcher,
    reported: Mutex<HashSet<IpAddr>>,
}

impl TrustedProxies {
    pub(crate) fn from_entries(entries: &[String]) -> Result<Self, String> {
        Ok(TrustedProxies {
            matcher: CidrMatcher::from_entries(entries, &[], "[proxy].trusted_proxies")?,
            reported: Mutex::default(),
        })
    }

    fn trusts(&self, client: IpAddr) -> bool {
        client.is_loopback() || self.matcher.matches(client)
    }

    fn is_first_report(&self, client: IpAddr) -> bool {
        let mut reported = self.reported.lock().unwrap();
        reported.len() < MAX_REPORTED_CLIENTS && reported.insert(client)
    }
}

#[derive(Clone)]
struct ProxyState {
    ctx: Arc<ServerCtx>,
    client: HttpClient,
}

/// Gate the plain HTTP proxy on `[server].allow_from`, checking the direct TCP
/// peer — this listener has no PROXY-protocol support, so behind a load balancer
/// the peer is the balancer, not the client. Loopback and an empty allowlist are
/// always permitted, so the default open behaviour is unchanged.
async fn allow_from_guard(
    State(ctx): State<Arc<ServerCtx>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> axum::response::Response {
    if ctx.allow_from.allows(peer.ip()) {
        next.run(req).await
    } else {
        debug!("proxy: dropping {} — not in allow_from", peer.ip());
        StatusCode::FORBIDDEN.into_response()
    }
}

pub async fn start_proxy(ctx: Arc<ServerCtx>, port: u16, bind_addr: Ipv4Addr) {
    let addr: SocketAddr = (bind_addr, port).into();
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!(
                "proxy: could not bind port {} ({}) — proxy disabled",
                port, e
            );
            return;
        }
    };
    info!("HTTP proxy listening on {}", addr);

    let client: HttpClient = Client::builder(TokioExecutor::new())
        .http1_preserve_header_case(true)
        .build_http();

    let state = ProxyState {
        ctx: Arc::clone(&ctx),
        client,
    };

    let app = Router::new()
        .fallback(any(proxy_handler))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(ctx, allow_from_guard));

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

pub async fn start_proxy_tls(
    ctx: Arc<ServerCtx>,
    port: u16,
    bind_addr: Ipv4Addr,
    pp_cfg: &ProxyProtocolConfig,
) {
    let addr: SocketAddr = (bind_addr, port).into();
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!(
                "proxy: could not bind TLS port {} ({}) — HTTPS proxy disabled",
                port, e
            );
            return;
        }
    };
    info!("HTTPS proxy listening on {}", addr);

    if ctx.tls_config.is_none() {
        warn!("proxy: no TLS config — HTTPS proxy disabled");
        return;
    }

    let Ok(pp) = pp2::init("proxy", pp_cfg) else {
        return;
    };

    accept_loop_tls(listener, ctx, pp).await;
}

async fn accept_loop_tls(
    listener: tokio::net::TcpListener,
    ctx: Arc<ServerCtx>,
    pp: Option<Arc<PpConfig>>,
) {
    let client: HttpClient = Client::builder(TokioExecutor::new())
        .http1_preserve_header_case(true)
        .build_http();

    let proxy_state = ProxyState {
        ctx: Arc::clone(&ctx),
        client,
    };
    let proxy_pool = Arc::new(Semaphore::new(MAX_PROXY_CONNECTIONS));
    let proxied_requests = Arc::new(Semaphore::new(MAX_PROXY_CONNECTIONS));

    serve_connections(
        listener,
        pp,
        ctx,
        "proxy(tls)",
        move |stream, remote_addr, ctx| {
            serve_tls_connection(
                stream,
                remote_addr,
                ctx,
                proxy_state.clone(),
                Arc::clone(&proxy_pool),
                Arc::clone(&proxied_requests),
            )
        },
    )
    .await;
}

async fn serve_tls_connection(
    stream: SlottedStream,
    remote_addr: SocketAddr,
    ctx: Arc<ServerCtx>,
    proxy_state: ProxyState,
    proxy_pool: Arc<Semaphore>,
    proxied_requests: Arc<Semaphore>,
) {
    let slot = stream.slot();
    // Load the latest TLS config on each connection (picks up new service certs)
    // unwrap safe: caller guards on ctx.tls_config.is_some()
    let acceptor = TlsAcceptor::from(Arc::clone(&*ctx.tls_config.as_ref().unwrap().load()));
    let Some(tls_stream) = accept_tls(&acceptor, stream, remote_addr, "proxy(tls)").await else {
        return;
    };

    // DoH route (RFC 8484) served only on the TLS listener.
    let doh_state = DohState { ctx, remote_addr };

    // The TLS path serves via hyper directly, so `ConnectInfo` isn't
    // populated as it is on the plain listener — inject the real peer
    // (post-PROXY-protocol) so `proxy_handler` can stamp it.
    let app = Router::new()
        .route(
            "/dns-query",
            get(crate::doh::doh_get)
                .post(crate::doh::doh_post)
                .with_state(doh_state),
        )
        .fallback(any(proxy_tls_handler))
        .with_state(proxy_state)
        .layer(Extension(ConnectInfo(remote_addr)))
        .layer(Extension((slot, proxy_pool, proxied_requests)));

    if tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
        return serve_h2(tls_stream, app, remote_addr).await;
    }

    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let svc = hyper_util::service::TowerToHyperService::new(app.into_service());

    // Also closes idle keep-alive connections, which would otherwise pin a
    // connection slot forever.
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(REQUEST_READ_TIMEOUT)
        .preserve_header_case(true)
        .serve_connection(io, svc)
        .with_upgrades()
        .await
    {
        debug!("TLS connection error from {}: {}", remote_addr, e);
    }
}

/// hyper's h2 builder has no `header_read_timeout`.
async fn serve_h2(tls_stream: TlsStream<SlottedStream>, app: Router, remote_addr: SocketAddr) {
    let started = Arc::new(Notify::new());
    let in_flight = Arc::new(());
    let svc = {
        let started = Arc::clone(&started);
        let tokens = Arc::downgrade(&in_flight);
        let router = hyper_util::service::TowerToHyperService::new(app.into_service());
        hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
            started.notify_one();
            if let Some(host) = req
                .uri()
                .authority()
                .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
            {
                req.headers_mut().insert(hyper::header::HOST, host);
            }
            let token = tokens.upgrade();
            let response = router.call(req);
            async move { response.await.map(|r| hold_while_streaming(r, token)) }
        })
    };
    let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(hyper_util::rt::TokioIo::new(tls_stream), svc);
    tokio::pin!(conn);

    let idle = async {
        while tokio::time::timeout(REQUEST_READ_TIMEOUT, started.notified())
            .await
            .is_ok()
            || Arc::strong_count(&in_flight) > 1
        {}
    };
    tokio::select! {
        result = conn.as_mut() => {
            if let Err(e) = result {
                debug!("TLS connection error from {}: {}", remote_addr, e);
            }
        }
        () = idle => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(REQUEST_READ_TIMEOUT, conn).await;
        }
    }
}

fn hold_while_streaming<G: Send + 'static>(
    response: axum::response::Response,
    guard: G,
) -> axum::response::Response {
    response.map(|body| {
        Body::new(body.map_frame(move |frame| {
            let _held = &guard;
            frame
        }))
    })
}

fn error_page(title: &str, body: &str) -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — Numa</title>
<style>
*,*::before,*::after {{ margin:0;padding:0;box-sizing:border-box }}
body {{
  font-family: system-ui, -apple-system, sans-serif;
  background: #f5f0e8;
  color: #2c2418;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  -webkit-font-smoothing: antialiased;
  position: relative;
  overflow: hidden;
}}
body::before {{
  content: '';
  position: fixed;
  inset: 0;
  background-image: url("data:image/svg+xml,%3Csvg width='120' height='60' xmlns='http://www.w3.org/2000/svg'%3E%3Crect x='1' y='1' width='56' height='27' rx='1' fill='none' stroke='%23a39888' stroke-width='0.5' opacity='0.12'/%3E%3Crect x='61' y='1' width='56' height='27' rx='1' fill='none' stroke='%23a39888' stroke-width='0.5' opacity='0.12'/%3E%3Crect x='31' y='31' width='56' height='27' rx='1' fill='none' stroke='%23a39888' stroke-width='0.5' opacity='0.12'/%3E%3C/svg%3E");
  background-size: 120px 60px;
  pointer-events: none;
  opacity: 0.5;
  -webkit-mask-image: radial-gradient(ellipse at center, transparent 20%, rgba(0,0,0,0.4) 70%);
  mask-image: radial-gradient(ellipse at center, transparent 20%, rgba(0,0,0,0.4) 70%);
}}
.container {{
  position: relative;
  z-index: 1;
  text-align: center;
  max-width: 480px;
  padding: 2rem;
  animation: rise 0.6s cubic-bezier(0.22,1,0.36,1);
}}
@keyframes rise {{
  from {{ opacity:0; transform:translateY(20px) }}
  to {{ opacity:1; transform:translateY(0) }}
}}
.hero-text {{
  font-family: Georgia, 'Times New Roman', serif;
  font-size: 6rem;
  line-height: 1;
  color: #c0623a;
  letter-spacing: 0.04em;
  opacity: 0.85;
}}
.label {{
  font-family: ui-monospace, 'SF Mono', monospace;
  font-size: 0.7rem;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: #b5443a;
  margin-bottom: 1rem;
}}
.domain {{
  font-family: ui-monospace, 'SF Mono', monospace;
  font-size: 1.1rem;
  color: #2c2418;
  margin-top: 1rem;
  padding: 0.4rem 1rem;
  background: rgba(192,98,58,0.08);
  border: 1px solid rgba(192,98,58,0.15);
  border-radius: 6px;
  display: inline-block;
}}
.message {{
  color: #6b5e4f;
  margin-top: 1.2rem;
  line-height: 1.7;
  font-size: 0.95rem;
}}
.message a {{
  color: #c0623a;
  text-decoration: none;
  border-bottom: 1px solid rgba(192,98,58,0.3);
}}
.message a:hover {{ border-bottom-color: #c0623a }}
pre {{
  text-align: left;
  background: #1a1814;
  color: #e8e0d4;
  padding: 1rem 1.2rem;
  border-radius: 8px;
  font-family: ui-monospace, 'SF Mono', monospace;
  font-size: 0.78rem;
  line-height: 1.7;
  margin-top: 1.2rem;
  overflow-x: auto;
}}
pre .prompt {{ color: #8baa6e }}
pre .flag {{ color: #8b9fbb }}
pre .str {{ color: #d48a5a }}
.aside {{
  margin-top: 2.5rem;
  font-family: Georgia, 'Times New Roman', serif;
  font-style: italic;
  font-size: 0.85rem;
  color: #a39888;
  letter-spacing: 0.03em;
  opacity: 0;
  animation: fade 0.8s 1.5s forwards;
}}
@keyframes fade {{ to {{ opacity: 1 }} }}
</style></head><body>
<div class="container">
{body}
</div>
</body></html>"##
    )
}

pub fn extract_host(req: &Request) -> Option<String> {
    req.headers().get(hyper::header::HOST).and_then(host_name)
}

/// Lowercased host without port or IPv6 brackets.
pub fn host_name(host: &HeaderValue) -> Option<String> {
    let authority = hyper::http::uri::Authority::try_from(host.as_bytes()).ok()?;
    Some(
        authority
            .host()
            .trim_matches(['[', ']'])
            .to_ascii_lowercase(),
    )
}

// Proxied traffic can hold its socket indefinitely (withheld bodies, hung
// backends, upgrades), so it moves to its own pool and can't starve DoH. The
// move is one-way: later DoH requests on the same keep-alive connection stay there.
async fn proxy_tls_handler(
    Extension((slot, pool, requests)): Extension<(Slot, Arc<Semaphore>, Arc<Semaphore>)>,
    state: State<ProxyState>,
    peer: ConnectInfo<SocketAddr>,
    req: Request,
) -> axum::response::Response {
    let permit = slot
        .move_to(&pool)
        .then(|| requests.try_acquire_owned().ok())
        .flatten();
    let Some(permit) = permit else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(hyper::header::CONNECTION, "close")],
            "proxy limit reached",
        )
            .into_response();
    };
    hold_while_streaming(proxy_handler(state, peer, req).await, permit)
}

async fn proxy_handler(
    State(state): State<ProxyState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
) -> axum::response::Response {
    let hostname = match extract_host(&req) {
        Some(h) => h,
        None => {
            return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
        }
    };

    let service_name = match hostname.strip_suffix(state.ctx.proxy_tld_suffix.as_str()) {
        Some(name) => name.to_string(),
        None => {
            // Check if this domain was blocked — show a helpful styled page
            if state.ctx.blocklist.read().unwrap().is_blocked(&hostname) {
                let body = format!(
                    r#"  <div class="hero-text">&#x1f6e1;</div>
  <div class="label">Blocked by Numa</div>
  <div class="domain">{0}</div>
  <p class="message">This domain is on the ad &amp; tracker blocklist.<br>To allow it, use the <a href="http://numa.numa">dashboard</a> or:</p>
  <pre><span class="prompt">$</span> <span class="str">curl</span> <span class="flag">-X POST</span> localhost:5380/blocking/allowlist \
    <span class="flag">-d</span> '<span class="str">{{"domain":"{0}"}}</span>'</pre>"#,
                    hostname
                );
                return (
                    StatusCode::FORBIDDEN,
                    [(hyper::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    error_page(&format!("Blocked — {}", hostname), &body),
                )
                    .into_response();
            }
            return (
                StatusCode::BAD_GATEWAY,
                format!("not a {} domain: {}", state.ctx.proxy_tld_suffix, hostname),
            )
                .into_response();
        }
    };

    let request_path = req.uri().path().to_string();

    let (target_host, target_port, rewritten_path) = {
        let store = state.ctx.services.lock().unwrap();
        if let Some(entry) = store.lookup(&service_name) {
            let (port, path) = entry.resolve_route(&request_path);
            let host = entry
                .target_host
                .clone()
                .unwrap_or_else(|| "localhost".into());
            (host, port, path)
        } else {
            let mut peers = state.ctx.lan_peers.lock().unwrap();
            match peers
                .lookup(&service_name)
                .filter(|_| state.ctx.proxy_authoritative)
            {
                Some((ip, port)) => (ip.to_string(), port, request_path.clone()),
                None => {
                    let body = format!(
                        r#"  <div class="hero-text">404</div>
  <div class="domain">{0}{1}</div>
  <p class="message">This service isn't registered yet.<br>Add it from the <a href="http://numa.numa">dashboard</a> or:</p>
  <pre><span class="prompt">$</span> <span class="str">curl</span> <span class="flag">-X POST</span> numa.numa:5380/services \
    <span class="flag">-H</span> 'Content-Type: application/json' \
    <span class="flag">-d</span> '<span class="str">{{"name":"{0}","target_port":3000}}</span>'</pre>
  <div class="aside">ma-ia hii, ma-ia huu, ma-ia haa, ma-ia ha-ha</div>"#,
                        service_name, state.ctx.proxy_tld_suffix
                    );
                    return (
                        StatusCode::NOT_FOUND,
                        [(hyper::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                        error_page(
                            &format!("404 — {}{}", service_name, state.ctx.proxy_tld_suffix),
                            &body,
                        ),
                    )
                        .into_response();
                }
            }
        }
    };

    let query_string = req
        .uri()
        .query()
        .map(|q| format!("?{}", q))
        .unwrap_or_default();
    let target_uri: hyper::Uri = format!(
        "http://{}:{}{}{}",
        target_host, target_port, rewritten_path, query_string
    )
    .parse()
    .unwrap();

    stamp_client_ip(
        req.headers_mut(),
        peer.ip().to_canonical(),
        &state.ctx.trusted_proxies,
    );

    // Check for upgrade request (WebSocket, etc.)
    let is_upgrade = req.headers().get(hyper::header::UPGRADE).is_some();

    if is_upgrade {
        return handle_upgrade(req, target_uri, state.client.clone()).await;
    }

    // Regular HTTP proxy
    let (mut parts, body) = req.into_parts();
    parts.uri = target_uri;
    if parts.version == hyper::Version::HTTP_2 {
        parts.version = hyper::Version::HTTP_11;
    }
    let proxied_req = Request::from_parts(parts, body);

    match state.client.request(proxied_req).await {
        Ok(resp) => {
            let (parts, body) = resp.into_parts();
            let body = Body::new(body.map_err(axum::Error::new));
            axum::response::Response::from_parts(parts, body)
        }
        Err(e) => (StatusCode::BAD_GATEWAY, format!("proxy error: {}", e)).into_response(),
    }
}

/// Home Assistant answers 400 to an unexpected `X-Forwarded-For`, so an absent
/// header stays absent.
fn stamp_client_ip(headers: &mut HeaderMap, client: IpAddr, trusted_proxies: &TrustedProxies) {
    let header_value =
        |v: &str| HeaderValue::from_str(v).expect("an IP renders as a valid header value");
    let ip = client.to_string();
    headers.insert(crate::api_auth::CLIENT_IP_HEADER, header_value(&ip));
    if trusted_proxies.trusts(client) {
        return;
    }
    let node = match client {
        IpAddr::V4(_) => format!("for={ip}"),
        IpAddr::V6(_) => format!("for=\"[{ip}]\""),
    };
    let mut replaced = false;
    for (name, value) in [
        ("x-forwarded-for", &ip),
        ("x-real-ip", &ip),
        ("forwarded", &node),
    ] {
        if headers.contains_key(name) {
            headers.insert(name, header_value(value));
            replaced = true;
        }
    }
    if replaced && trusted_proxies.is_first_report(client) {
        warn!("proxy: replaced the forwarding headers from {client} with its own address; if it is a reverse proxy, add it to [proxy] trusted_proxies");
    }
}

async fn handle_upgrade(
    mut req: Request,
    target_uri: hyper::Uri,
    client: HttpClient,
) -> axum::response::Response {
    // Save the client-side upgrade future before forwarding
    let client_upgrade = hyper::upgrade::on(&mut req);

    // Forward the request to backend
    let (mut parts, body) = req.into_parts();
    parts.uri = target_uri;
    let backend_req = Request::from_parts(parts, body);

    let mut backend_resp = match client.request(backend_req).await {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_GATEWAY, format!("upgrade error: {}", e)).into_response()
        }
    };

    if backend_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (parts, body) = backend_resp.into_parts();
        let body = Body::new(body.map_err(axum::Error::new));
        return axum::response::Response::from_parts(parts, body);
    }

    // Save response headers before consuming for upgrade
    let resp_headers = backend_resp.headers().clone();
    let backend_upgrade = hyper::upgrade::on(&mut backend_resp);

    // Spawn bidirectional pipe once both sides are upgraded
    tokio::spawn(async move {
        let (client_io, backend_io) = match tokio::try_join!(client_upgrade, backend_upgrade) {
            Ok((c, b)) => (c, b),
            Err(e) => {
                error!("proxy upgrade failed: {}", e);
                return;
            }
        };

        let mut client_rw = hyper_util::rt::TokioIo::new(client_io);
        let mut backend_rw = hyper_util::rt::TokioIo::new(backend_io);

        match copy_bidirectional(&mut client_rw, &mut backend_rw).await {
            Ok((up, down)) => debug!("ws proxy closed: {} up, {} down bytes", up, down),
            Err(e) => debug!("ws proxy error: {}", e),
        }
    });

    // Return 101 to client with the backend's upgrade headers
    let mut resp = axum::response::Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for (key, value) in &resp_headers {
        resp = resp.header(key, value);
    }
    resp.body(Body::empty()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustls::pki_types::{CertificateDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::buffer::BytePacketBuffer;
    use crate::header::ResultCode;
    use crate::packet::DnsPacket;
    use crate::question::QueryType;
    use crate::record::DnsRecord;
    use crate::testutil::{tls_client, to_wire};

    #[test]
    fn extract_host_strips_port_and_keeps_ipv6_literals() {
        let host = |h: &str| {
            let req = Request::builder()
                .header("host", h)
                .body(Body::empty())
                .unwrap();
            extract_host(&req)
        };
        assert_eq!(host("[::1]:443").as_deref(), Some("::1"));
        assert_eq!(host("Numa.Numa:80").as_deref(), Some("numa.numa"));
        assert_eq!(host("localhost").as_deref(), Some("localhost"));
        assert_eq!(host("bad host"), None);
    }

    /// Wire a PROXY v2 IPv4 PROXY-command header (28 bytes total).
    fn pp2_v4_proxy(
        src_ip: std::net::Ipv4Addr,
        dst_ip: std::net::Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut h = Vec::with_capacity(28);
        h.extend_from_slice(&[
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
        ]);
        h.push(0x21); // v2 PROXY
        h.push(0x11); // TCP/IPv4
        h.extend_from_slice(&12u16.to_be_bytes());
        h.extend_from_slice(&src_ip.octets());
        h.extend_from_slice(&dst_ip.octets());
        h.extend_from_slice(&src_port.to_be_bytes());
        h.extend_from_slice(&dst_port.to_be_bytes());
        h
    }

    /// Spin up a DoH-capable TLS listener with a PROXY v2 allowlist and an
    /// optional `[server].allow_from` (empty = allow-all).
    async fn spawn_doh_server_with_pp(
        pp_from: &[&str],
        allow_from: &[&str],
    ) -> (SocketAddr, CertificateDer<'static>, Arc<ServerCtx>) {
        let (mut server_tls, cert_der) = crate::testutil::self_signed_tls();
        server_tls.alpn_protocols = crate::tls::proxy_alpn();
        let upstream_addr = crate::testutil::blackhole_upstream();

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.allow_from = crate::acl::AllowFromAcl::from_entries(
            &allow_from.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        ctx.zone_map = crate::config::ZoneMap::from_exact(vec![DnsRecord::A {
            domain: "doh-test.example".to_string(),
            addr: std::net::Ipv4Addr::new(10, 0, 0, 2),
            ttl: 300,
        }]);
        ctx.upstream_pool = Mutex::new(crate::forward::UpstreamPool::new(
            vec![crate::forward::Upstream::Udp(upstream_addr)],
            vec![],
        ));
        ctx.tls_config = Some(arc_swap::ArcSwap::from_pointee(server_tls));
        let ctx = Arc::new(ctx);

        let pp_cfg = ProxyProtocolConfig {
            from: pp_from.iter().map(|s| s.to_string()).collect(),
            header_timeout_ms: 500,
        };
        let pp = PpConfig::from_config(&pp_cfg).unwrap().map(Arc::new);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(accept_loop_tls(listener, Arc::clone(&ctx), pp));

        (addr, cert_der, ctx)
    }

    async fn tls_connect(
        addr: SocketAddr,
        cert_der: CertificateDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio_rustls::TlsConnector::from(tls_client(&cert_der, alpn))
            .connect(ServerName::try_from("numa.numa").unwrap(), tcp)
            .await
            .unwrap()
    }

    async fn h2_client(
        addr: SocketAddr,
        cert_der: CertificateDer<'static>,
    ) -> (
        hyper::client::conn::http2::SendRequest<Body>,
        tokio::task::JoinHandle<hyper::Result<()>>,
    ) {
        let tls = tls_connect(addr, cert_der, vec![b"h2".to_vec()]).await;
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (sender, conn) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tls),
        )
        .await
        .unwrap();
        (sender, tokio::spawn(conn))
    }

    fn doh_test_query() -> Vec<u8> {
        to_wire(&DnsPacket::query(0xE002, "doh-test.example", QueryType::A))
    }

    async fn h2_doh_answers(h2: &mut hyper::client::conn::http2::SendRequest<Body>) -> bool {
        let doh = Request::post("https://numa.numa/dns-query")
            .header(hyper::header::CONTENT_TYPE, "application/dns-message")
            .body(Body::from(doh_test_query()))
            .unwrap();
        h2.send_request(doh).await.unwrap().status() == StatusCode::OK
    }

    async fn spawn_slow_host_echo_backend() -> u16 {
        use futures::StreamExt;

        let app = Router::new().fallback(|headers: hyper::HeaderMap| async move {
            let host = headers.get(hyper::header::HOST);
            let mut first = host.map_or(Vec::new(), |h| h.as_bytes().to_vec());
            let rest = first.split_off(first.len() / 2);
            let rest = async move {
                tokio::time::sleep(REQUEST_READ_TIMEOUT * 3).await;
                Ok::<_, std::convert::Infallible>(rest)
            };
            Body::from_stream(futures::stream::iter([Ok(first)]).chain(futures::stream::once(rest)))
        });
        crate::testutil::serve(app).await.port()
    }

    /// Backend that answers every request with 101 and then holds the socket.
    async fn spawn_upgrading_backend() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\n\
                              Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                        )
                        .await;
                    let _ = sock.read(&mut buf).await;
                });
            }
        });
        port
    }

    /// Drive a single HTTP/1.1 `POST /dns-query` over an open TLS stream.
    /// Sends `Connection: close` so the server tears down after the body and
    /// `read_to_end` terminates without keep-alive bookkeeping.
    async fn doh_post_raw(
        stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        query_wire: &[u8],
    ) -> (u16, Vec<u8>) {
        let head = format!(
            "POST /dns-query HTTP/1.1\r\n\
             Host: numa.numa\r\n\
             Content-Type: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            query_wire.len(),
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(query_wire).await.unwrap();
        stream.flush().await.unwrap();

        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();

        let split = all
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header/body separator");
        let header_block = std::str::from_utf8(&all[..split]).unwrap();
        let status: u16 = header_block
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .expect("HTTP status line");
        (status, all[split + 4..].to_vec())
    }

    #[tokio::test]
    async fn silent_client_is_dropped_after_handshake_timeout() {
        let (addr, _, _) = spawn_doh_server_with_pp(&[], &[]).await;
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();

        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut [0u8; 1])).await;
        assert!(matches!(read, Ok(Ok(0))), "silent connection kept open");
    }

    #[tokio::test]
    async fn idle_tls_client_is_dropped_after_header_timeout() {
        let (addr, cert_der, _) = spawn_doh_server_with_pp(&[], &[]).await;
        for alpn in [vec![], vec![b"h2".to_vec()]] {
            let mut stream = tls_connect(addr, cert_der.clone(), alpn.clone()).await;

            let read =
                tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut Vec::new()))
                    .await;
            assert!(read.is_ok(), "idle connection offering {alpn:?} kept open");
        }
    }

    #[tokio::test]
    async fn idle_h2_connection_closes_with_goaway() {
        let (addr, cert_der, _) = spawn_doh_server_with_pp(&[], &[]).await;
        let (_h2, conn) = h2_client(addr, cert_der).await;

        let closed = tokio::time::timeout(Duration::from_secs(5), conn).await;
        assert!(
            matches!(closed, Ok(Ok(Ok(())))),
            "idle h2 connection not closed cleanly: {closed:?}"
        );
    }

    #[tokio::test]
    async fn h2_serves_doh_and_numa_sites() {
        let (addr, cert_der, ctx) = spawn_doh_server_with_pp(&[], &[]).await;
        let backend_port = spawn_slow_host_echo_backend().await;
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("app", backend_port, None, Vec::new());
        let (mut h2, _) = h2_client(addr, cert_der).await;

        assert!(h2_doh_answers(&mut h2).await, "DoH over h2 failed");

        let site = Request::get("https://app.numa/")
            .body(Body::empty())
            .unwrap();
        let resp = h2.send_request(site).await.unwrap();
        let body = resp.into_body().collect().await;
        let body = body.expect("idle timeout cut the response").to_bytes();
        assert_eq!(body, "app.numa", "backend saw the wrong Host");
    }

    #[tokio::test]
    async fn h2_streams_count_against_the_proxy_limit() {
        let (addr, cert_der, ctx) = spawn_doh_server_with_pp(&[], &[]).await;
        let stalling = Router::new().fallback(|| async { crate::testutil::body_then_stall(1) });
        let backend_port = crate::testutil::serve(stalling).await.port();
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("app", backend_port, None, Vec::new());
        let (mut h2, _) = h2_client(addr, cert_der).await;
        let site = || {
            Request::get("https://app.numa/")
                .body(Body::empty())
                .unwrap()
        };

        let mut streaming = Vec::with_capacity(MAX_PROXY_CONNECTIONS);
        for _ in 0..MAX_PROXY_CONNECTIONS {
            streaming.push(h2.send_request(site()).await.unwrap());
        }
        let extra = h2.send_request(site()).await.unwrap();
        assert_eq!(extra.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(h2_doh_answers(&mut h2).await, "the proxy limit blocked DoH");
    }

    #[tokio::test]
    async fn stalled_doh_body_is_dropped_after_read_timeout() {
        let (addr, cert_der, _) = spawn_doh_server_with_pp(&[], &[]).await;
        let mut stream = tls_connect(addr, cert_der, vec![]).await;
        stream
            .write_all(
                b"POST /dns-query HTTP/1.1\r\nHost: numa.numa\r\n\
                  Content-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n",
            )
            .await
            .unwrap();

        let mut all = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut all)).await;
        assert!(read.is_ok(), "stalled body kept the connection open");
    }

    #[tokio::test]
    async fn upgraded_connections_hold_proxy_slots() {
        let (addr, cert_der, ctx) = spawn_doh_server_with_pp(&[], &[]).await;
        let backend_port = spawn_upgrading_backend().await;
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("ws", backend_port, None, Vec::new());
        let upgrade = b"GET / HTTP/1.1\r\nHost: ws.numa\r\n\
                        Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n";

        let mut upgraded = Vec::with_capacity(MAX_PROXY_CONNECTIONS);
        for _ in 0..MAX_PROXY_CONNECTIONS {
            let mut stream = tls_connect(addr, cert_der.clone(), vec![]).await;
            stream.write_all(upgrade).await.unwrap();
            let mut head = [0u8; 12];
            stream.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"HTTP/1.1 101");
            upgraded.push(stream);
        }

        let mut extra = tls_connect(addr, cert_der.clone(), vec![]).await;
        extra.write_all(upgrade).await.unwrap();
        let mut response = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(5), extra.read_to_end(&mut response)).await;
        assert!(read.is_ok(), "rejected connection kept open");
        assert!(response.starts_with(b"HTTP/1.1 503"));

        assert!(doh_answers(addr, cert_der).await, "upgrades starved DoH");
    }

    /// Backend that accepts and reads but never answers; reports each accept.
    async fn spawn_silent_backend() -> (u16, tokio::sync::mpsc::UnboundedReceiver<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let _ = tx.send(());
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        (port, rx)
    }

    async fn doh_answers(addr: SocketAddr, cert_der: CertificateDer<'static>) -> bool {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let Ok(mut stream) = tokio_rustls::TlsConnector::from(tls_client(&cert_der, vec![]))
            .connect(ServerName::try_from("numa.numa").unwrap(), tcp)
            .await
        else {
            return false;
        };
        doh_post_raw(&mut stream, &doh_test_query()).await.0 == 200
    }

    /// Fill every slot with a proxied request stuck inside `proxy_handler`,
    /// wait out the header timeout, then check DoH still answers.
    async fn doh_survives_stalled_proxy_requests(request: &[u8]) -> bool {
        let (addr, cert_der, ctx) = spawn_doh_server_with_pp(&[], &[]).await;
        let (backend_port, mut accepted) = spawn_silent_backend().await;
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("app", backend_port, None, Vec::new());

        let mut held = Vec::with_capacity(crate::tcp::MAX_CONNECTIONS);
        for _ in 0..crate::tcp::MAX_CONNECTIONS {
            let mut stream = tls_connect(addr, cert_der.clone(), vec![]).await;
            stream.write_all(request).await.unwrap();
            accepted.recv().await.unwrap();
            held.push(stream);
        }
        tokio::time::sleep(REQUEST_READ_TIMEOUT * 2).await;

        doh_answers(addr, cert_der).await
    }

    #[tokio::test]
    async fn withheld_proxy_body_does_not_lock_out_doh() {
        assert!(
            doh_survives_stalled_proxy_requests(
                b"POST / HTTP/1.1\r\nHost: app.numa\r\nContent-Length: 12\r\n\r\n"
            )
            .await,
            "proxied requests with withheld bodies held every slot"
        );
    }

    #[tokio::test]
    async fn hung_backend_does_not_lock_out_doh() {
        assert!(
            doh_survives_stalled_proxy_requests(b"GET / HTTP/1.1\r\nHost: app.numa\r\n\r\n").await,
            "requests to a backend that never answers held every slot"
        );
    }

    #[tokio::test]
    async fn pp2_doh_happy_path_ipv4() {
        // Trusted client (127.0.0.1) sends a v4 PROXY header before the TLS
        // ClientHello; server completes TLS, parses the wire DNS message,
        // and returns NOERROR with the local-zone A record.
        let (addr, cert_der, _) = spawn_doh_server_with_pp(&["127.0.0.1"], &[]).await;
        let client_config = tls_client(&cert_der, vec![]);

        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let pp = pp2_v4_proxy(
            "203.0.113.42".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
            54321,
            443,
        );
        tcp.write_all(&pp).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let mut stream = connector
            .connect(ServerName::try_from("numa.numa").unwrap(), tcp)
            .await
            .expect("PROXY v2 + TLS handshake must succeed for trusted peer");

        let (status, body) = doh_post_raw(&mut stream, &doh_test_query()).await;
        assert_eq!(status, 200);
        let mut r_buf = BytePacketBuffer::from_bytes(&body);
        let resp = DnsPacket::from_buffer(&mut r_buf).unwrap();
        assert_eq!(resp.header.rescode, ResultCode::NOERROR);
        assert_eq!(resp.answers.len(), 1);
    }

    /// Port-80 guard: outside `allow_from` → 403, inside → pass, loopback exempt.
    #[tokio::test]
    async fn proxy_allow_from_guard_gates_by_peer_ip() {
        use tower::ServiceExt;

        let mut ctx = crate::testutil::test_ctx().await;
        ctx.allow_from =
            crate::acl::AllowFromAcl::from_entries(&["10.0.0.0/8".to_string()]).unwrap();
        let ctx = Arc::new(ctx);

        let app = Router::new()
            .route("/", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                Arc::clone(&ctx),
                allow_from_guard,
            ));

        for (peer, want) in [
            ("10.1.2.3:5000", StatusCode::OK),
            ("192.0.2.1:5000", StatusCode::FORBIDDEN),
            ("127.0.0.1:5000", StatusCode::OK),
        ] {
            let peer: SocketAddr = peer.parse().unwrap();
            let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let status = app.clone().oneshot(req).await.unwrap().status();
            assert_eq!(status, want, "peer {peer}");
        }
    }

    async fn proxy_request(
        ctx: &Arc<ServerCtx>,
        peer: SocketAddr,
        req: Request,
    ) -> axum::response::Response {
        let state = ProxyState {
            ctx: Arc::clone(ctx),
            client: Client::builder(TokioExecutor::new()).build_http(),
        };
        proxy_handler(State(state), ConnectInfo(peer), req).await
    }

    /// Under a tld that is a real domain, a name without a registered service
    /// reached the proxy through public DNS, so an mDNS peer must not get it.
    #[tokio::test]
    async fn non_authoritative_tld_is_not_proxied_to_lan_peers() {
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.proxy_tld_suffix = ".home.example".to_string();
        ctx.proxy_authoritative = false;
        ctx.lan_peers
            .lock()
            .unwrap()
            .update("127.0.0.1".parse().unwrap(), &[("tinyauth".into(), 1)]);
        let req = Request::builder()
            .header("host", "tinyauth.home.example")
            .body(Body::empty())
            .unwrap();
        let peer = SocketAddr::from(([127, 0, 0, 1], 5000));
        let status = proxy_request(&Arc::new(ctx), peer, req).await.status();
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn remote_client_cannot_forge_forwarding_headers() {
        let backend = Router::new().fallback(|headers: HeaderMap| async move {
            let seen: Vec<_> = [
                "x-numa-client-ip",
                "x-forwarded-for",
                "x-real-ip",
                "forwarded",
            ]
            .iter()
            .flat_map(|name| headers.get_all(*name).iter().map(move |v| (name, v)))
            .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
            .collect();
            seen.join(", ")
        });
        let backend_port = crate::testutil::serve(backend).await.port();
        let mut ctx = crate::testutil::test_ctx().await;
        ctx.trusted_proxies = TrustedProxies::from_entries(&["10.0.0.0/8".to_string()]).unwrap();
        ctx.services
            .lock()
            .unwrap()
            .insert_from_config("app", backend_port, None, Vec::new());
        let ctx = Arc::new(ctx);

        let forged: &[_] = &[
            ("x-numa-client-ip", "127.0.0.1"),
            ("x-forwarded-for", "127.0.0.1"),
            ("x-forwarded-for", "::1"),
            ("x-real-ip", "127.0.0.1"),
        ];
        let forged_rfc7239: &[_] = &[("forwarded", "for=127.0.0.1")];
        let outer_proxy: &[_] = &[
            ("x-numa-client-ip", "127.0.0.1"),
            ("x-forwarded-for", "198.51.100.7"),
        ];
        for (peer, sent, want) in [
            ("192.0.2.1:5000", &[][..], "x-numa-client-ip: 192.0.2.1"),
            (
                "[::ffff:192.0.2.1]:5000",
                forged,
                "x-numa-client-ip: 192.0.2.1, x-forwarded-for: 192.0.2.1, x-real-ip: 192.0.2.1",
            ),
            (
                "192.0.2.1:5000",
                forged_rfc7239,
                "x-numa-client-ip: 192.0.2.1, forwarded: for=192.0.2.1",
            ),
            (
                "[2001:db8::1]:5000",
                forged_rfc7239,
                "x-numa-client-ip: 2001:db8::1, forwarded: for=\"[2001:db8::1]\"",
            ),
            ("127.0.0.1:5000", &[], "x-numa-client-ip: 127.0.0.1"),
            (
                "127.0.0.1:5000",
                outer_proxy,
                "x-numa-client-ip: 127.0.0.1, x-forwarded-for: 198.51.100.7",
            ),
            (
                "10.1.2.3:5000",
                outer_proxy,
                "x-numa-client-ip: 10.1.2.3, x-forwarded-for: 198.51.100.7",
            ),
        ] {
            let mut req = Request::builder().header("host", "app.numa");
            for (name, value) in sent {
                req = req.header(*name, *value);
            }
            let req = req.body(Body::empty()).unwrap();
            let resp = proxy_request(&ctx, peer.parse().unwrap(), req).await;
            let seen = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(seen, want, "peer {peer}, sent {sent:?}");
        }
    }

    #[test]
    fn untrusted_client_is_reported_once() {
        let trusted_proxies = TrustedProxies::default();
        let client = |n| IpAddr::from(Ipv4Addr::from_bits(n));
        assert!(trusted_proxies.is_first_report(client(1)));
        assert!(!trusted_proxies.is_first_report(client(1)));
        let reports = (0..1000).filter(|n| trusted_proxies.is_first_report(client(*n)));
        assert_eq!(reports.count(), MAX_REPORTED_CLIENTS - 1);
    }

    /// The gated address is the proxied source in the PROXY header (not the
    /// loopback test peer), so the 443 ACL is genuinely exercised.
    #[tokio::test]
    async fn proxy_tls_allow_from_gates_proxied_client() {
        let (addr, cert_der, _) =
            spawn_doh_server_with_pp(&["127.0.0.1"], &["203.0.113.0/24"]).await;
        let client_config = tls_client(&cert_der, vec![]);

        async fn tls_connects(
            addr: SocketAddr,
            client_config: Arc<rustls::ClientConfig>,
            src: &str,
        ) -> bool {
            let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let pp = pp2_v4_proxy(
                src.parse().unwrap(),
                "10.0.0.5".parse().unwrap(),
                54321,
                443,
            );
            tcp.write_all(&pp).await.unwrap();
            tokio_rustls::TlsConnector::from(client_config)
                .connect(ServerName::try_from("numa.numa").unwrap(), tcp)
                .await
                .is_ok()
        }

        assert!(
            tls_connects(addr, client_config.clone(), "203.0.113.42").await,
            "in-range proxied client should be served"
        );
        assert!(
            !tls_connects(addr, client_config, "198.51.100.7").await,
            "out-of-range proxied client should be dropped before TLS"
        );
    }
}
