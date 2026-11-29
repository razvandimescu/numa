# Recipes

Scenario-driven configs for common Numa deployments. Each recipe is self-contained: copy the snippet, adjust the marked fields, reload.

## Running Numa

- [System DNS](system-dns.md): foreground runs, install, upgrade, login, resolution modes, removal, primary-DNS notes and hardening.
- [Docker](docker.md): host networking or port mapping, a persistent volume and Compose files.
- [Freeing port 53](port-53.md): take the port back from dnsmasq, unbound, named or Pi-hole, including dnsmasq under NetworkManager.

## Transport / encryption

- [Encrypted clients and phones](encrypted-clients.md): the DoT listener, your own certificate and iPhone setup.
- [DoH on the LAN](doh-on-lan.md): expose Numa's built-in DNS-over-HTTPS to local clients.
- [dnsdist in front of Numa](dnsdist-front.md): terminate public TLS externally, keep Numa on loopback.
- [ODoH upstream with bootstrap pinning](odoh-upstream.md): oblivious DNS client mode without leaking the relay/target hostnames.

## Local network

- [Local services and LAN discovery](local-services.md): `.numa` names for dev servers, path routing and mDNS discovery between machines.
- [Network-wide Numa](network-wide.md): point the router at Numa so every device gets blocking and `.numa` names; IPv6 and fallback pitfalls.
- [Local DNS records and split DNS](local-dns-records.md): name your LAN hosts on any domain, answer reverse lookups, hand an internal zone to another resolver.

Missing a scenario? Open an issue or PR. These are plain Markdown with no build step.
