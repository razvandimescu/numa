# Numa under OpenRC

`numa install` needs systemd. On OpenRC systems such as Gentoo, install the init script in this directory by hand:

```sh
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/numa --shell /sbin/nologin numa
sudo install -m 0755 numa /usr/local/bin/numa
sudo curl -fsSLo /etc/init.d/numa https://raw.githubusercontent.com/razvandimescu/numa/main/packaging/openrc/numa
sudo chmod 0755 /etc/init.d/numa
sudo rc-update add numa default
sudo rc-service numa start
```

The service runs as the `numa` user with only `CAP_NET_BIND_SERVICE` and restarts if it exits. It keeps its state in `/var/lib/numa` and logs to `/var/log/numa.log`. Put your config at `/var/lib/numa/numa.toml`.

Once `dig @127.0.0.1 example.org A` returns an address, point the system at Numa: set `/etc/resolv.conf` to `nameserver 127.0.0.1`. If your DHCP client rewrites that file, configure it to keep `127.0.0.1`.
