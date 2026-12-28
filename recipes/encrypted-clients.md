# Encrypted clients and phones

## DNS-over-TLS listener

Numa accepts encrypted queries on port 853 (RFC 7858) from clients such as iOS Private DNS, systemd-resolved and stubby. Two certificate modes:

- **Self-signed** (default): Numa creates a local CA. `numa install` adds it to the system trust store on macOS, Linux (Debian/Ubuntu, Fedora/RHEL/SUSE, Arch) and Windows. `numa uninstall` removes it.
- **Bring your own cert**: point `[dot] cert_path` and `key_path` at a publicly trusted certificate, for example from Let's Encrypt through a DNS-01 challenge. Clients then connect without trust-store setup.

For DNS-over-HTTPS clients, see [DoH on the LAN](doh-on-lan.md).

## Phone setup

Point your iPhone at Numa. Set `[mobile] enabled = true` in `numa.toml` and restart Numa. With the phone on the same network, run:

```bash
numa setup-phone
```

It prints a QR code and the install steps. When you finish them, your phone sends DNS to Numa over TLS.
