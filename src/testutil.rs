use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use tokio::net::UdpSocket;

use crate::blocklist::BlocklistStore;
use crate::buffer::BytePacketBuffer;
use crate::cache::DnsCache;
use crate::config::{UpstreamMode, ZoneMap, ZoneRecord};
use crate::ctx::ServerCtx;
use crate::forward::{Upstream, UpstreamPool};
use crate::header::ResultCode;
use crate::health::HealthMeta;
use crate::lan::PeerStore;
use crate::override_store::OverrideStore;
use crate::packet::DnsPacket;
use crate::query_log::QueryLog;
use crate::record::DnsRecord;
use crate::service_store::ServiceStore;
use crate::srtt::SrttCache;
use crate::stats::ServerStats;
/// Minimal `ServerCtx` for tests. Override fields after construction
/// (all fields are `pub`), then wrap in `Arc`.
pub async fn test_ctx() -> ServerCtx {
    ServerCtx {
        zone_map: ZoneMap::default(),
        cache: RwLock::new(DnsCache::new(100, 60, 86400)),
        refreshing: Mutex::new(HashSet::new()),
        stats: Mutex::new(ServerStats::new()),
        overrides: RwLock::new(OverrideStore::new()),
        blocklist: RwLock::new(BlocklistStore::new(
            crate::domain_list::PersistedDomainList::unpersisted(),
            crate::domain_list::PersistedDomainList::unpersisted(),
        )),
        query_log: Mutex::new(QueryLog::new(100)),
        services: Mutex::new(ServiceStore::new()),
        lan_peers: Mutex::new(PeerStore::new(90)),
        forwarding_rules: Vec::new(),
        upstream_pool: Mutex::new(UpstreamPool::new(
            vec![Upstream::Udp("127.0.0.1:53".parse().unwrap())],
            vec![],
        )),
        upstream_auto: false,
        upstream_port: 53,
        lan_ip: Mutex::new(Ipv4Addr::LOCALHOST),
        timeout: Duration::from_millis(200),
        hedge_delay: Duration::ZERO,
        proxy_tld: "numa".to_string(),
        proxy_tld_suffix: ".numa".to_string(),
        proxy_authoritative: true,
        trusted_proxies: Default::default(),
        lan_enabled: false,
        config_path: "/tmp/test-numa.toml".to_string(),
        config_found: false,
        config_dir: PathBuf::from("/tmp"),
        data_dir: PathBuf::from("/tmp"),
        tls_config: None,
        tls_byo: false,
        upstream_mode: UpstreamMode::Forward,
        root_hints: Vec::new(),
        srtt: RwLock::new(SrttCache::new(true)),
        inflight: Mutex::new(HashMap::new()),
        admission: crate::admission::ResolutionAdmission::new(
            crate::config::DEFAULT_MAX_CONCURRENT_RESOLUTIONS,
        ),
        dnssec_enabled: false,
        dnssec_strict: false,
        health_meta: HealthMeta::test_fixture(),
        ca_pem: None,
        mobile_enabled: false,
        mobile_port: 8765,
        filter_aaaa: false,
        allow_from: crate::acl::AllowFromAcl::from_entries(&[]).unwrap(),
        client_policy: crate::client_policy::ClientPolicySet::default(),
        blocking_exclude: crate::acl::CidrMatcher::default(),
        rebind: std::sync::RwLock::new(
            crate::rebind::RebindFilter::new(
                false,
                crate::domain_list::PersistedDomainList::unpersisted(),
                &[],
            )
            .unwrap(),
        ),
    }
}

/// Build a `DnsRecord::A` — concise fixture for zone-map and pipeline tests.
pub fn a_record(domain: &str, addr: Ipv4Addr, ttl: u32) -> DnsRecord {
    DnsRecord::A {
        domain: domain.to_string(),
        addr,
        ttl,
    }
}

/// Build a `DnsRecord::CNAME` — concise fixture for zone-map and pipeline tests.
pub fn cname_record(domain: &str, host: &str, ttl: u32) -> DnsRecord {
    DnsRecord::CNAME {
        domain: domain.to_string(),
        host: host.to_string(),
        ttl,
    }
}

pub fn soa_record(zone: &str) -> DnsRecord {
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

pub fn zone(domain: &str, record_type: &str, value: &str) -> ZoneRecord {
    ZoneRecord {
        domain: domain.into(),
        record_type: record_type.into(),
        value: value.into(),
        ttl: 300,
    }
}

/// Build a NOERROR response with the given answer records.
pub fn noerror_response(answers: Vec<DnsRecord>) -> DnsPacket {
    let mut pkt = DnsPacket::new();
    pkt.header.response = true;
    pkt.header.rescode = ResultCode::NOERROR;
    pkt.answers = answers;
    pkt
}

/// Build a NOERROR response containing a single A record — the shape used
/// repeatedly by pipeline/forwarding tests to seed `mock_upstream`.
pub fn a_record_response(domain: &str, addr: Ipv4Addr, ttl: u32) -> DnsPacket {
    noerror_response(vec![a_record(domain, addr, ttl)])
}

/// AAAA counterpart of `a_record_response`, for filter_aaaa pipeline tests.
pub fn aaaa_record_response(domain: &str, addr: std::net::Ipv6Addr, ttl: u32) -> DnsPacket {
    noerror_response(vec![DnsRecord::AAAA {
        domain: domain.to_string(),
        addr,
        ttl,
    }])
}

pub fn to_wire(pkt: &DnsPacket) -> Vec<u8> {
    let mut buf = BytePacketBuffer::new();
    pkt.write(&mut buf).unwrap();
    buf.filled().to_vec()
}

/// Spawn a UDP socket that answers every DNS query with the given response
/// packet, honoring the query's advertised payload budget (TC=1 when the
/// answer does not fit) and patching the query ID. Returns the socket address.
pub async fn mock_upstream(response: DnsPacket) -> SocketAddr {
    spawn_stub(to_wire(&response), true, None).await
}

pub async fn rcode_server(rcode: ResultCode) -> SocketAddr {
    mock_upstream(DnsPacket::response_from(&DnsPacket::new(), rcode)).await
}

/// The address that the recursive resolver routes back to this mock.
pub fn mock_ip(server: SocketAddr) -> Ipv4Addr {
    let [hi, lo] = server.port().to_be_bytes();
    Ipv4Addr::new(198, 18, hi, lo)
}

pub fn referral(zone: &str, ns: &[(&str, Option<Ipv4Addr>)]) -> DnsPacket {
    let mut resp = noerror_response(vec![]);
    for &(host, glue) in ns {
        resp.authorities.push(DnsRecord::NS {
            domain: zone.into(),
            host: host.into(),
            ttl: 300,
        });
        resp.resources.extend(glue.map(|a| a_record(host, a, 300)));
    }
    resp
}

/// Like `mock_upstream` but sends raw wire bytes verbatim — for intentionally
/// malformed responses that can't survive our own serializer, which must reach
/// the resolver's parser untouched (no budget substitution).
pub async fn mock_upstream_raw(bytes: Vec<u8>) -> SocketAddr {
    spawn_stub(bytes, false, None).await
}

/// Spawn a UDP socket that answers every query by qname from the given table
/// (patching the query ID) — for chase tests where follow-up sub-queries hit
/// the same upstream.
pub async fn mock_upstream_by_qname(responses: Vec<(&str, DnsPacket)>) -> SocketAddr {
    let table: Vec<(String, Vec<u8>)> = responses
        .into_iter()
        .map(|(name, pkt)| (name.to_string(), to_wire(&pkt)))
        .collect();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            let mut query_buf = BytePacketBuffer::from_bytes(&buf[..n]);
            let Ok(query) = DnsPacket::from_buffer(&mut query_buf) else {
                continue;
            };
            let Some(question) = query.questions.first() else {
                continue;
            };
            if let Some((_, bytes)) = table.iter().find(|(name, _)| *name == question.name) {
                let mut reply = reply_within_budget(bytes, &buf[..n]);
                reply[0] = buf[0];
                reply[1] = buf[1];
                let _ = sock.send_to(&reply, src).await;
            }
        }
    });
    addr
}

/// Like `mock_upstream`, but also reports each inbound query wire on the
/// returned channel, so tests can assert what actually went upstream
/// (e.g. the DO bit, issue #191).
pub async fn recording_upstream(
    response: DnsPacket,
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let addr = spawn_stub(to_wire(&response), true, Some(tx)).await;
    (addr, rx)
}

/// The one stub-upstream socket loop behind `mock_upstream`,
/// `mock_upstream_raw` and `recording_upstream`: answer every query with
/// `bytes` (ID patched), optionally within the query's advertised budget,
/// optionally reporting each inbound query wire. The unbounded recorder
/// cannot block the reply loop, whatever the test's drain cadence.
async fn spawn_stub(
    bytes: Vec<u8>,
    honor_budget: bool,
    record: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    serve_stub(sock, bytes, honor_budget, record);
    addr
}

fn serve_stub(
    sock: UdpSocket,
    bytes: Vec<u8>,
    honor_budget: bool,
    record: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
) {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            let mut reply = if honor_budget {
                reply_within_budget(&bytes, &buf[..n])
            } else {
                bytes.clone()
            };
            reply[0] = buf[0];
            reply[1] = buf[1];
            let _ = sock.send_to(&reply, src).await;
            if let Some(tx) = &record {
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        }
    });
}

/// A resolver honors the requestor's advertised payload size: an answer that
/// does not fit comes back with TC=1 and no records (RFC 6891 §6.2.4). A stub
/// that always replies in full is blind to every bug the outbound OPT can
/// cause, since that OPT is precisely what upstream acts on (issue #191).
fn reply_within_budget(full: &[u8], query_wire: &[u8]) -> Vec<u8> {
    let mut parse = BytePacketBuffer::from_bytes(query_wire);
    let Ok(query) = DnsPacket::from_buffer(&mut parse) else {
        return full.to_vec();
    };
    let budget = query
        .edns
        .as_ref()
        .map_or(512, |e| e.udp_payload_size as usize);
    if full.len() <= budget {
        return echo_question(full, &query);
    }

    let mut tc = DnsPacket::response_from(&query, ResultCode::NOERROR);
    tc.header.truncated_message = true;
    let mut out = BytePacketBuffer::new();
    tc.write(&mut out).unwrap();
    out.filled().to_vec()
}

/// Real upstreams echo the query's question; the record-only fixture builders
/// (`noerror_response`, `a_record_response`) omit it. Graft it back so replies
/// pass the resolver's RFC 5452 question check, leaving already-questioned or
/// unparseable fixtures untouched.
fn echo_question(full: &[u8], query: &DnsPacket) -> Vec<u8> {
    let mut parse = BytePacketBuffer::from_bytes(full);
    let Ok(mut resp) = DnsPacket::from_buffer(&mut parse) else {
        return full.to_vec();
    };
    if !resp.questions.is_empty() {
        return full.to_vec();
    }
    resp.questions = query.questions.clone();
    let mut out = BytePacketBuffer::new();
    match resp.write(&mut out) {
        Ok(_) => out.filled().to_vec(),
        Err(_) => full.to_vec(),
    }
}

/// UDP stub answering `udp_bytes` and a TCP stub answering `tcp_bytes` on one
/// port, for TC=1 retry tests. The OS-assigned UDP port may already be taken
/// on TCP by a parallel test, so retry until both bind.
pub async fn udp_tcp_upstream_raw(udp_bytes: Vec<u8>, tcp_bytes: Vec<u8>) -> SocketAddr {
    udp_tcp_upstream(udp_bytes, move |_| tcp_bytes.clone()).await
}

pub async fn udp_tcp_upstream(
    udp_bytes: Vec<u8>,
    tcp_reply: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
) -> SocketAddr {
    loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        if let Ok(tcp) = tokio::net::TcpListener::bind(addr).await {
            serve_stub(udp, udp_bytes, false, None);
            serve_tcp_raw(tcp, tcp_reply);
            return addr;
        }
    }
}

fn serve_tcp_raw(
    listener: tokio::net::TcpListener,
    reply: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
) {
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = answer_framed(&mut stream, &reply).await;
        }
    });
}

/// Read one length-prefixed query and answer it with `reply`, ID patched.
async fn answer_framed<S>(stream: &mut S, reply: impl Fn(&[u8]) -> Vec<u8>) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut query = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut query).await?;
    if query.len() < 2 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut reply = reply(&query);
    crate::wire::patch_id(&mut reply, u16::from_be_bytes([query[0], query[1]]));
    let mut out = Vec::with_capacity(2 + reply.len());
    out.extend_from_slice(&(reply.len() as u16).to_be_bytes());
    out.extend_from_slice(&reply);
    stream.write_all(&out).await
}

/// Self-signed TLS server config that vouches for `*.numa` + `numa.numa`, the
/// SAN shape of `tls::build_tls_config`, with its certificate for the client.
pub fn self_signed_tls() -> (rustls::ServerConfig, CertificateDer<'static>) {
    use rcgen::{CertificateParams, DnType, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let key_pair = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Numa .numa services");
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName("*.numa".try_into().unwrap()),
        rcgen::SanType::DnsName("numa.numa".try_into().unwrap()),
    ];
    let cert = params.self_signed(&key_pair).unwrap();

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let server_config = crate::tls::server_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    (server_config, cert_der)
}

/// TLS client config that trusts `cert_der` and advertises `alpn`.
pub fn tls_client(
    cert_der: &CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert_der.clone()).unwrap();
    let mut config = crate::tls::client_builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Arc::new(config)
}

/// DoT counterpart of `mock_upstream_raw`: answers each query with `bytes`
/// (ID patched), and closes a connection after `per_connection` answers. The
/// counter is the number of connections it accepted.
pub async fn dot_upstream_raw(
    bytes: Vec<u8>,
    per_connection: usize,
) -> (Upstream, Arc<std::sync::atomic::AtomicUsize>) {
    let (server_config, cert_der) = self_signed_tls();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (acceptor, bytes) = (acceptor.clone(), bytes.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                for _ in 0..per_connection {
                    if answer_framed(&mut tls, |_| bytes.clone()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let upstream = Upstream::Dot {
        addr,
        tls_name: Some("numa.numa".to_string()),
        connector: tokio_rustls::TlsConnector::from(tls_client(&cert_der, vec![])),
        idle: Arc::default(),
    };
    (upstream, accepted)
}

/// DoH counterpart of `mock_upstream_raw`: answers every POST to `/dns-query`
/// with `bytes` (ID patched) after `delay`, and reports each inbound query
/// wire on the returned channel when it arrives. The URL is ready to hand an
/// `Upstream::Doh`.
pub async fn doh_upstream_raw(
    bytes: Vec<u8>,
    delay: Duration,
) -> (String, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/dns-query",
        axum::routing::post(move |query: axum::body::Bytes| {
            let mut reply = bytes.clone();
            let tx = tx.clone();
            async move {
                if query.len() >= 2 {
                    crate::wire::patch_id(&mut reply, u16::from_be_bytes([query[0], query[1]]));
                }
                let _ = tx.send(query.to_vec());
                tokio::time::sleep(delay).await;
                (
                    [(axum::http::header::CONTENT_TYPE, "application/dns-message")],
                    reply,
                )
            }
        }),
    );
    (format!("http://{}/dns-query", serve(app).await), rx)
}

pub async fn serve(app: axum::Router) -> SocketAddr {
    use std::future::IntoFuture;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(axum::serve(listener, app).into_future());
    addr
}

/// Sends `len` bytes, then never ends: a capped read fails at once, an
/// uncapped one waits forever without filling memory.
pub fn body_then_stall(len: usize) -> axum::body::Body {
    use futures::StreamExt;

    let head = axum::body::Bytes::from(vec![0u8; len]);
    let stream = futures::stream::once(async { Ok::<_, std::convert::Infallible>(head) })
        .chain(futures::stream::pending());
    axum::body::Body::from_stream(stream)
}

/// Wait until `sample` stops changing, having first seen it rise above zero.
/// Waiting for an expected total instead would stall on whichever of bounded
/// or unbounded is the broken case. Zero counts as "not started yet", and the
/// stable window outlasts a scheduling gap partway through a ramp-up.
pub async fn wait_until_settled(mut sample: impl FnMut() -> usize, cap: Duration) -> usize {
    const STABLE: Duration = Duration::from_secs(1);
    const TICK: Duration = Duration::from_millis(5);
    let stable_ticks = (STABLE.as_millis() / TICK.as_millis()) as usize;

    let deadline = std::time::Instant::now() + cap;
    let (mut last, mut stable) = (0, 0);
    while stable < stable_ticks {
        if std::time::Instant::now() >= deadline {
            panic!("sample never held steady for {STABLE:?} within {cap:?} (last = {last})");
        }
        tokio::time::sleep(TICK).await;
        let now = sample();
        stable = if now == last && now > 0 {
            stable + 1
        } else {
            0
        };
        last = now;
    }
    last
}

/// Blackhole upstream that counts the queries it swallows: each datagram is
/// one resolution pinned open until the client-side timeout.
pub async fn counting_blackhole_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while sock.recv_from(&mut buf).await.is_ok() {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    (addr, seen)
}

/// UDP socket that accepts connections but never replies.
/// Useful as an upstream that triggers timeouts.
pub fn blackhole_upstream() -> SocketAddr {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    // Leak so it stays bound for the duration of the test process.
    Box::leak(Box::new(sock));
    addr
}
