# Numa ODoH Relay — Docker deploy

Two-container deploy: Caddy terminates TLS (auto-provisioning a Let's Encrypt
cert via ACME) and reverse-proxies to a Numa relay running on an internal
Docker network. The relay never reads sealed payloads; Caddy never logs them.

## Prerequisites

- A host with public 80/443 reachable from the internet.
- A DNS record (`A` or `AAAA`) pointing your chosen hostname at the host.
- Docker + Docker Compose v2.

## Configure

Edit `Caddyfile` and replace `odoh-relay.example.com` with your hostname.
That hostname is what ACME validates against and what ODoH clients will
configure as their relay URL: `https://<hostname>/relay`.

## Deploy

```sh
docker compose up -d
docker compose logs -f caddy   # watch ACME provisioning
```

First boot takes a few seconds while Caddy obtains the cert. Subsequent
restarts reuse the cached cert from the `caddy_data` volume.

## Verify

```sh
curl https://<hostname>/health
# ok
# total 0
# forwarded_ok 0
# forwarded_err 0
# rejected_bad_request 0
# tunnels 0
```

Then point any ODoH client at `https://<hostname>/relay` and watch the
counters tick.

## What the relay keeps and limits

- **Logs:** no per-request logs. Caddy's access log is discarded and the relay only increments the aggregate counters shown at `/health`. A failed forward writes one error line naming the target URL, never the client.
- **Stats:** the `/health` numbers are five in-memory integers (total, forwarded ok, forwarded error, rejected, tunnels) incremented per request. No client IP, target or timestamp is stored with them, and they reset to zero when the process restarts. The public instance shows its own at [odoh-relay.numa.rs/health](https://odoh-relay.numa.rs/health).
- **Request caps:** 4 KiB request body, 8 KiB target response, 5 s for the whole round trip to the target.
- **Targets:** `targethost` accepts only letters, digits, dots and dashes (at least one dot) and is always dialled over HTTPS with certificate validation, which rules out userinfo, port, path and scheme tricks. Redirects from the target are not followed. The relay connects to targets directly and ignores proxy environment variables.
- **Config tunnels:** `GET /relay?targethost=<host>` with `Upgrade: odoh-config-tunnel` lets a client fetch the target's key without showing the target its address. The relay first fetches the host's ODoH config itself and refuses a host that has none. It then connects to the address that served the config and passes only a TLS session for that host name. TLS runs from the client to the target, so the relay cannot read or replace the key. Caps: 64 tunnels at a time, 5 s for the config check, then 10 s and 64 KiB each way per tunnel. Caddy passes the upgrade through. Another reverse proxy must forward the `Upgrade` and `Connection` headers, or clients fetch the key from the target directly.
- **Rate limiting:** none built in. Add it in front of the relay, at Caddy or the host firewall, if you see abuse.
