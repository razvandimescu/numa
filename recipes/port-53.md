# Freeing port 53

Numa binds `0.0.0.0:53` to be the system resolver. On most Linux desktops something already owns that port, and Numa will not stop or reconfigure another resolver for you. This recipe covers the common holders.

Find out which one you have:

```bash
sudo ss -lnup 'sport = :53'     # Linux
sudo lsof -nP -iUDP:53          # macOS
```

## systemd-resolved

The only case Numa handles for you. `sudo numa install` writes `/etc/systemd/resolved.conf.d/numa.conf` with `DNSStubListener=no`, restarts resolved, and takes the port. Nothing to do here.

## dnsmasq, standalone

Turn off only its DNS. Disabling dnsmasq would also stop any DHCP it serves on your network. It doesn't start with two `port=` lines, so look for one first and comment out any that this prints:

```bash
sudo grep -rsE '^\s*port\s*=' /etc/dnsmasq.conf /etc/dnsmasq.d
```

Then:

```bash
printf '\nport=0\ndhcp-option=option:dns-server,0.0.0.0\n' | sudo tee -a /etc/dnsmasq.conf >/dev/null
sudo systemctl restart dnsmasq && sudo numa install
```

`port=0` frees port 53. Without the second line, dnsmasq stops telling DHCP clients to use this machine for DNS. If dnsmasq doesn't come back, delete the two lines and restart it, `journalctl -u dnsmasq -e` shows what it didn't like.

To undo: `sudo numa uninstall`, delete the two lines from `/etc/dnsmasq.conf`, uncomment the `port=` line if you had one, then `sudo systemctl restart dnsmasq`.

## dnsmasq, started by NetworkManager

The case in [issue #299](https://github.com/razvandimescu/numa/issues/299). `systemctl disable dnsmasq` does not help and neither does killing the process: NetworkManager runs its own dnsmasq instance and restarts it. Turn off NetworkManager's DNS cache instead.

Check whether this is your setup:

```bash
grep -r '^dns=' /etc/NetworkManager/    # dns=dnsmasq means NetworkManager owns it
```

Then:

```bash
sudo tee /etc/NetworkManager/conf.d/zz-numa.conf >/dev/null <<'EOF'
[main]
dns=none
EOF

sudo systemctl restart NetworkManager
sudo numa install
```

`dns=none` stops NetworkManager from spawning dnsmasq and from managing `/etc/resolv.conf`, leaving `numa install` free to point it at 127.0.0.1. The `zz-` prefix makes NetworkManager read this file after any other conf.d file that sets `dns=`.

To undo: `sudo numa uninstall`, then `sudo rm /etc/NetworkManager/conf.d/zz-numa.conf && sudo systemctl restart NetworkManager`.

## unbound, named, pihole-FTL

If Pi-hole also serves DHCP on your network, turn DHCP back on in your router first, since the next command stops it.

```bash
sudo systemctl disable --now unbound.service     # or named.service, pihole-FTL.service
sudo numa install
```

Pi-hole is worth a moment's thought before you disable it: Numa's `[blocking]` section covers the same ground, so this is a replacement rather than a coexistence. To undo: `sudo numa uninstall`, then `sudo systemctl enable --now unbound.service` (or the one you stopped).

## Running alongside, without taking port 53

For testing, or when the existing resolver has to stay, put Numa on a spare port. Use a separate config file, `numa config edit` would change the one an installed Numa runs on:

```toml
# test.toml
[server]
bind_addr = "127.0.0.1:5354"
```

```bash
numa -c test.toml
dig @127.0.0.1 -p 5354 example.com     # in a second terminal
```

Nothing else on the machine will use it until you point clients at that address, and `numa install` is not involved.

## Verifying

```bash
numa service status     # active (running), not activating (auto-restart) or failed
dig @127.0.0.1 example.com
```

If the install fails, Numa takes back its own changes but not yours. `journalctl -u numa -e` shows why it didn't start, and the undo steps of your section bring the old resolver back.
