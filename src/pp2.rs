//! PROXY protocol v2 — client IP preservation behind L4 front-ends.
//!
//! Wraps [`proxy_header::io::ProxiedStream`] with a trusted-peer CIDR gate,
//! a header-read timeout, and stats hooks. Used by the DoT and DoH accept
//! loops; see `docs/implementation/proxy-protocol-v2.md` for the design.
//!
//! Naming and semantics mirror PowerDNS Recursor's `proxy-protocol-from`:
//! an empty allowlist disables the feature; a non-empty one puts the
//! listener in PROXY-required mode.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use log::{debug, info};
use proxy_header::io::ProxiedStream;
use proxy_header::ParseConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::config::ProxyProtocolConfig;
use crate::ctx::ServerCtx;

pub(crate) const PARSE_CFG: ParseConfig = ParseConfig {
    allow_v1: false,
    allow_v2: true,
    include_tlvs: false,
};

/// Runtime form of [`ProxyProtocolConfig`]: parsed CIDR list + already-typed
/// timeout. Built once per config section at startup.
#[derive(Debug)]
pub struct PpConfig {
    from: Vec<IpNet>,
    header_timeout: Duration,
}

impl PpConfig {
    /// Returns `Ok(None)` if the feature is disabled (empty `from`).
    /// Returns `Err` if any allowlist entry fails to parse.
    pub fn from_config(
        section: &str,
        cfg: &ProxyProtocolConfig,
    ) -> Result<Option<Arc<Self>>, String> {
        if cfg.from.is_empty() {
            return Ok(None);
        }
        let context = format!("[{section}.proxy_protocol] from");
        let from = crate::acl::parse_cidr_list(&cfg.from, &context)?;
        info!(
            "{context}: PROXY v2 required, {} CIDR(s) trusted",
            cfg.from.len()
        );
        Ok(Some(Arc::new(PpConfig {
            from,
            header_timeout: Duration::from_millis(cfg.header_timeout_ms),
        })))
    }

    /// An IPv4 peer reaches a dual-stack bind as `::ffff:a.b.c.d` and `from`
    /// may name it in either form.
    pub(crate) fn allows(&self, peer: IpAddr) -> bool {
        let canonical = peer.to_canonical();
        self.from
            .iter()
            .any(|net| net.contains(&peer) || net.contains(&canonical))
    }
}

/// Read either the raw `TcpStream` (when PROXY v2 is disabled or this peer
/// isn't an allowed sender) or a [`ProxiedStream`] wrapper, returning the
/// stream and the resolved client `SocketAddr` (parsed from the header when
/// present, otherwise the actual TCP peer).
///
/// Returns `None` when the connection should be dropped — either because
/// the peer is not on the allowlist, or because the header failed to parse
/// or arrive before the timeout. Stats are recorded as a side effect.
/// Returns `(stream, remote_addr, local_command)`. `local_command` is true for
/// a PROXY-v2 LOCAL header (the front-end probing for itself, no client) so the
/// caller can exempt it from the client `allow_from`; false for a real proxied
/// client or a direct (no-PROXY) connection.
pub async fn handshake(
    tcp_stream: TcpStream,
    tcp_peer: SocketAddr,
    pp: Option<&PpConfig>,
    ctx: &Arc<ServerCtx>,
) -> Option<(Stream, SocketAddr, bool)> {
    let pp = match pp {
        Some(p) => p,
        // Feature disabled on this listener; passthrough (direct client).
        None => return Some((Stream::Bare(tcp_stream), tcp_peer, false)),
    };

    if !pp.allows(tcp_peer.ip()) {
        ctx.stats.lock().unwrap().proxy_v2_rejected_untrusted += 1;
        debug!("pp2: untrusted peer {tcp_peer}, dropping");
        return None;
    }

    let proxied = match tokio::time::timeout(
        pp.header_timeout,
        ProxiedStream::create_from_tokio(tcp_stream, PARSE_CFG),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            // proxy-header returns one error type for parse failures; we
            // can't easily split signature/version/family without inspecting
            // the message. Bucket as "signature" until the crate exposes
            // structured error variants.
            ctx.stats.lock().unwrap().proxy_v2_rejected_signature += 1;
            debug!("pp2 parse from {tcp_peer}: {e}");
            return None;
        }
        Err(_) => {
            ctx.stats.lock().unwrap().proxy_v2_timeout += 1;
            debug!("pp2: header read timeout from {tcp_peer}");
            return None;
        }
    };

    let header = proxied.proxy_header();
    let (real_addr, local_command) = match header.proxied_address() {
        Some(addr) => {
            ctx.stats.lock().unwrap().proxy_v2_accepted += 1;
            (addr.source, false)
        }
        None => {
            // LOCAL command (proxy health check) or an address-less header.
            // Use the TCP peer as the connection's remote_addr.
            ctx.stats.lock().unwrap().proxy_v2_local_command += 1;
            (tcp_peer, true)
        }
    };

    Some((Stream::Proxied(Box::new(proxied)), real_addr, local_command))
}

/// `Either`-style enum covering the two states the listener may produce:
/// the bare `TcpStream` (PROXY v2 disabled or peer-not-trusted-and-allowed
/// path), or the `ProxiedStream` wrapper (header consumed, post-header
/// bytes available for the next layer — TLS or plain DNS).
///
/// Both arms implement `AsyncRead + AsyncWrite + Unpin`, so callers hand
/// the value straight to `TlsAcceptor::accept` or to a hyper service.
pub enum Stream {
    Bare(TcpStream),
    Proxied(Box<ProxiedStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Bare(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Stream::Proxied(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Bare(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Stream::Proxied(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Bare(s) => std::pin::Pin::new(s).poll_flush(cx),
            Stream::Proxied(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Bare(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Stream::Proxied(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(from: &[&str]) -> ProxyProtocolConfig {
        ProxyProtocolConfig {
            from: from.iter().map(|s| s.to_string()).collect(),
            header_timeout_ms: 5000,
        }
    }

    #[test]
    fn empty_from_disables_feature() {
        let pp = PpConfig::from_config("server", &cfg(&[])).unwrap();
        assert!(pp.is_none());
    }

    #[test]
    fn ipv4_front_end_on_a_dual_stack_bind_matches_every_spelling() {
        let front_end = "::ffff:172.29.0.20".parse().unwrap();
        for (from, stranger_matches) in [
            ("172.29.0.20", false),
            ("172.16.0.0/12", false),
            ("::ffff:172.29.0.20", false),
            ("::ffff:172.16.0.0/108", false),
            ("::/0", true),
        ] {
            let pp = PpConfig::from_config("server", &cfg(&[from]))
                .unwrap()
                .unwrap();
            assert!(pp.allows(front_end), "{from}");
            let stranger = "::ffff:203.0.113.5".parse().unwrap();
            assert_eq!(pp.allows(stranger), stranger_matches, "{from}");
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(PpConfig::from_config("server", &cfg(&["not-a-cidr"])).is_err());
    }
}
