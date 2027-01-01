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
```

Then point any ODoH client at `https://<hostname>/relay` and watch the
counters tick.

## What the relay keeps and limits

- **Logs:** no per-request logs. Caddy logs no requests, failed ones included. The relay only increments the aggregate counters shown at `/health`. A failed forward writes one error line naming the target URL, never the client.
- **Stats:** the `/health` numbers are four in-memory integers (total, forwarded ok, forwarded error, rejected) incremented per request. No client IP, target or timestamp is stored with them, and they reset to zero when the process restarts. The public instance shows its own at [odoh-relay.numa.rs/health](https://odoh-relay.numa.rs/health).
- **Request caps:** 4 KiB request body, 8 KiB target response, 5 s for the whole round trip to the target.
- **Targets:** `targethost` accepts only letters, digits, dots and dashes (at least one dot) and is always dialled over HTTPS with certificate validation, which rules out userinfo, port, path and scheme tricks. IP addresses and names that resolve only to private addresses are refused. NAT64 addresses (`64:ff9b::/96` and `64:ff9b:1::/48`) count as private, so a relay on an IPv6-only network cannot reach IPv4-only targets through them. Redirects from the target are not followed. The relay connects to targets directly and ignores proxy environment variables.
- **DNS:** the relay looks up targets with the nameservers that `/etc/resolv.conf` lists when it starts, or with Quad9 and Cloudflare if it lists none. It does not read the hosts file.
- **Rate limiting:** none built in. Add it in front of the relay, at Caddy or the host firewall, if you see abuse.
