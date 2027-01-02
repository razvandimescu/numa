# Numa as your system DNS

Run Numa in the foreground, install it as your system DNS, log in, upgrade or remove it and know what to expect when it is your only resolver.

## Run in the foreground (system DNS untouched)

On Linux, `sudo` does not search `~/.cargo/bin`, `~/.nix-profile/bin` or Linuxbrew. If numa is in one of these, use `sudo "$(command -v numa)"` wherever this page says `sudo numa`.

```bash
sudo numa                              # Ctrl-C to stop (port 53 requires root/admin)
```

Test it with `dig @127.0.0.1 example.com` (`@127.0.0.2` on Windows). The dashboard is at `http://localhost:5380`. By default, devices on your private network or tailnet can also query Numa and public addresses get no answer. To change this, set `[server] allow_from` to the networks you trust.

## Install, upgrade and uninstall

| Platform | Install | Upgrade | Uninstall |
|----------|---------|---------|-----------|
| macOS | `sudo numa install` | update the binary, then `sudo numa install` | `sudo numa uninstall` |
| Linux | `sudo numa install` | `sudo numa update`, or update the binary, then `sudo "$(command -v numa)" install` | `sudo numa uninstall` |
| Windows | `numa install` (admin) + reboot | run the new `numa.exe install` (admin) | `numa uninstall` (admin) + reboot |

`install` registers a service, points system DNS at Numa and trusts its local CA. `uninstall` reverses all three. To check the install, open **http://numa.numa**. If the dashboard loads, Numa is your system DNS.

Update the binary the way you installed it (`brew upgrade`, `winget upgrade RazvanDimescu.Numa`, `cargo install numa`, or rerun install.sh). Re-running `install` restarts the service on the new binary and keeps the token and CA.

On Linux, `sudo numa update` (0.26.0 and later) does both steps when the service runs `/usr/local/bin/numa`. It checks the SHA-256 of the download and puts the old version back if the new one doesn't start. It leaves Homebrew, Arch, Nix and Docker installs alone, update those with their own tool.

On Linux, `install` reconfigures systemd-resolved with a drop-in file. `uninstall` removes it. Stop any other process that holds port 53 (dnsmasq, including NetworkManager's) before you install. See [Freeing port 53](port-53.md).

## Logging in

Over loopback (`localhost`, `127.0.0.1`, `numa.numa`), the dashboard and API need no login. From any other address, including Docker port mapping and this machine's LAN address, they ask for the API token. Numa creates the token on first start. Print it with `sudo numa token` (an administrator shell on Windows). Log in with any username and that token. To set your own token, use `[server] api_token` or `NUMA_API_TOKEN`.

## Configuration

Settings live in one TOML file. `numa config path` prints which file your install uses. `numa config edit` opens it. After a change, run `sudo numa service restart`. `numa -c FILE` runs Numa, or these commands, on a file you choose. [`numa.toml`](../numa.toml) documents every option inline.

On Windows, Numa listens on `127.0.0.2:53`, because the DNS Client service (Dnscache) owns `127.0.0.1:53`. Keep `127.0.0.2` when you edit `bind_addr`.

## Resolution modes

Set with `[upstream] mode`:

- **`forward`** (default): forwards to your existing system DNS, with caching and ad blocking on top. Captive portals, VPNs and corporate DNS keep working.
- **`recursive`**: resolves from the root servers. No single resolver sees all your queries, but the queries are not encrypted, so your network and ISP can still read them. To validate DNSSEC, run `numa dnssec on`.
- **`auto`**: probes the root servers at startup and resolves recursively if they answer. If not, it forwards over DoH to Quad9 (`https://9.9.9.9/dns-query`), which then sees your queries. If Quad9 fails, Numa retries with Cloudflare (`https://1.1.1.1/dns-query`). To pick a different provider, use `forward` with your own `[upstream]`.
- **`odoh`**: seals each query for the target with HPKE and sends it through a relay ([recipe](odoh-upstream.md)). The relay sees your IP and ciphertext. The target sees the question and the relay's IP. A relay that redirects the query hands the new destination something it cannot decrypt. Numa refuses a relay and target that share a registrable domain. ODoH does not hide the connection you open afterwards: your ISP still sees the destination IP and, without ECH, the hostname in the TLS handshake.

## Removing every trace

`uninstall` restores DNS but keeps the data directory, so a reinstall keeps the same token and CA. To remove everything, run `uninstall` first, then delete:

| Platform | Left behind |
|----------|-------------|
| macOS | the binary, `/usr/local/var/numa`, `/usr/local/var/log/numa.log` |
| Linux | the binary and any copy at `/usr/local/bin/numa`, `/var/lib/numa` |
| Windows | the binary, `%PROGRAMDATA%\numa` |
| iPhone | the "Numa DNS" profile (Settings → General → VPN & Device Management) |

Also delete `~/.config/numa` if you created a user config. If you set `[server] data_dir`, delete that path too.

## Running Numa as your primary DNS

**If Numa stops.** launchd (macOS), systemd (Linux) and the Windows service manager restart Numa when it exits. Until it restarts, DNS lookups fail if Numa is your only resolver.

If Numa runs but cannot reach its upstreams, it serves cached answers for up to an hour past their TTL (RFC 8767). Names it has not cached fail.

**Privileges.** The systemd unit runs unprivileged (`DynamicUser=yes`, only `CAP_NET_BIND_SERVICE`). The launchd daemon runs as root.

**Testing.** CI fuzzes the DNS parser on every pull request that touches it. Longer fuzzing runs weekly ([`fuzz.yml`](../.github/workflows/fuzz.yml)). CI also runs `cargo audit` on dependencies. It installs, reinstalls and uninstalls Numa on macOS and Linux.

**Resolver hardening.** In recursive mode, Numa drops answer records outside the zone being queried. It does not query nameservers at private or loopback addresses. It caps the upstream queries and referral depth of each lookup. Replies over plain UDP must match the query's random transaction ID and question. Numa answers ANY queries with a minimal HINFO record (RFC 8482) and never resolves them. To report a vulnerability privately, see [SECURITY.md](../SECURITY.md).
