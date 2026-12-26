# Numa

[![CI](https://github.com/razvandimescu/numa/actions/workflows/ci.yml/badge.svg)](https://github.com/razvandimescu/numa/actions)
[![crates.io](https://img.shields.io/crates/v/numa.svg)](https://crates.io/crates/numa)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**DNS you own. Everywhere you go.** ([numa.rs](https://numa.rs))

A portable DNS resolver in a single binary that runs on your own machine, with no account, cloud service or Raspberry Pi.

- **Ad blocking.** [Hagezi Pro](https://github.com/hagezi/dns-blocklists) by default, refreshed daily.
- **Local names.** `https://frontend.numa` in place of `localhost:5173`, with a valid local certificate.
- **Developer overrides.** Ephemeral DNS overrides with auto-revert over HTTP.
- **Optional private lookups.** Resolve recursively with DNSSEC, or route queries through Oblivious DoH (ODoH, RFC 9230) so no single server sees both your IP and what you asked.

Built from scratch in Rust, with no DNS libraries. The wire-protocol parser is hand-written. Most later code was drafted with AI and reviewed by hand.

## Try it

```bash
docker run -d --name numa -p 127.0.0.1:5553:53/udp -p 127.0.0.1:5553:53/tcp \
  -p 127.0.0.1:5380:5380 ghcr.io/razvandimescu/numa
dig @127.0.0.1 -p 5553 example.com
```

This runs Numa with caching and ad blocking and leaves your system DNS alone. The dashboard is at `http://localhost:5380`. Log in with any username and the token from `docker exec numa numa token`. Clean up with `docker rm -f numa`. To keep Numa running in Docker, see [Docker](recipes/docker.md).

![Numa dashboard](assets/hero-demo.gif)

## Install

```bash
brew install razvandimescu/tap/numa                                                  # macOS
curl -fsSL https://raw.githubusercontent.com/razvandimescu/numa/main/install.sh | sh  # Linux
sudo numa install                                                                    # make Numa your system DNS
```

<details><summary>Arch, Nix, cargo, Windows</summary>

```bash
sudo pacman -S numa
nix profile install github:razvandimescu/numa
cargo install numa      # then use sudo "$(command -v numa)", because sudo does not search ~/.cargo/bin
```

Windows, in an administrator PowerShell. Reboot after `install` and after `uninstall`.

```powershell
winget install --scope machine RazvanDimescu.Numa
```

Then run `numa install` in a new administrator PowerShell, so the `numa` alias is on PATH. Without winget, use the release zip:

```powershell
cd $env:TEMP
curl.exe -LO https://github.com/razvandimescu/numa/releases/latest/download/numa-windows-x86_64.zip
tar -xf numa-windows-x86_64.zip
.\numa.exe install
```

</details>

`numa install` registers a system service, makes Numa your system DNS, serves `.numa` names on local ports 80 and 443 and adds a local CA to the system trust store. Open http://numa.numa to check it. Devices on your private network or tailnet can also query Numa; set `[server] allow_from` to change who can. `sudo numa uninstall` restores your previous DNS. Upgrades, login, removing every trace and running Numa as your only resolver: [system DNS guide](recipes/system-dns.md).

## Local services

```bash
curl -X POST localhost:5380/services -H 'Content-Type: application/json' \
  -d '{"name":"frontend","target_port":5173}'
```

Once Numa is your system DNS, `https://frontend.numa` opens port 5173 with a valid certificate and WebSocket passthrough. Path routing, LAN discovery and the Firefox CA step: [local services](recipes/local-services.md).

## Optional private lookups

By default, Numa forwards to your existing system DNS with caching and ad blocking on top so captive portals, VPNs and split DNS keep working. To go further:

- **Recursive + DNSSEC:** set `mode = "recursive"` under `[upstream]` and run `numa dnssec on`. No single resolver sees all your queries, but they are not encrypted, so your network can still read them. `mode = "auto"` resolves recursively when the root servers answer and otherwise forwards over DoH to Quad9, then Cloudflare.
- **ODoH (RFC 9230):** splits your IP address and your queries across two independent operators:

| | Sees your IP | Sees the names you look up |
|---|---|---|
| Ordinary resolver | Yes | Yes |
| ODoH relay | Yes | No, encrypted for the target |
| ODoH target | No, only the relay's IP | Yes |

To turn on ODoH, run `sudo numa config edit`, add this block, then run `sudo numa service restart`:

```toml
[upstream]
mode   = "odoh"
relay  = "https://odoh-relay.numa.rs/relay"
target = "https://odoh.cloudflare-dns.com/dns-query"
```

ODoH does not hide the sites you visit next: your network still sees their IP addresses and, without ECH, their hostnames. See [ODoH upstream](recipes/odoh-upstream.md) for the default relay, bootstrap pinning and strict mode.

## How it compares

| | Pi-hole | AdGuard Home | Unbound | Numa |
|---|---|---|---|---|
| Resolver cannot link your IP to your lookups (ODoH) | With dnscrypt-proxy | No | No | Built in |
| Local service proxy + auto TLS | No | No | No | `.numa` domains, HTTPS, WebSocket |
| Overrides with auto-revert | No | No | No | REST API, scriptable |
| Recursive resolver | No | No | Yes | Yes |
| DNSSEC validation | Yes | Relies on upstream | Yes | Yes (recursive mode) |
| Ad blocking | Yes | Yes | No | Yes |
| Per-client rules | Groups | Yes | Views / tags | By CIDR, config file only |
| Web admin UI | Full | Full | No | Dashboard |
| Maturity | Mature | Mature | Mature | New |

No DHCP, no clustering, no config sync between instances. Most settings live in the config file, not the dashboard.

## Documentation

- [`numa.toml`](numa.toml): every option, documented inline (`numa config edit` opens your live file)
- [System DNS](recipes/system-dns.md): foreground runs, install, upgrade, login, resolution modes, removal, hardening
- [Local services and LAN discovery](recipes/local-services.md)
- [Encrypted clients and phones](recipes/encrypted-clients.md): DoT listener, your own certificate, iPhone setup
- [Docker](recipes/docker.md), with Compose files for an [ODoH client](packaging/client/) and a [public ODoH relay](packaging/relay/)
- [ODoH upstream](recipes/odoh-upstream.md): how it works, default relay, IP pinning, strict mode
- [Network-wide Numa](recipes/network-wide.md), [local DNS records and split DNS](recipes/local-dns-records.md), [DoH on the LAN](recipes/doh-on-lan.md), [dnsdist in front of Numa](recipes/dnsdist-front.md)
- [REST API](src/api.rs), [numa-metrics](https://github.com/razvandimescu/numa-metrics), [benchmarks](bench/), [blog](https://numa.rs/blog/), [security](SECURITY.md)

## License

MIT
