# Docker

```bash
# Host networking (Linux, recommended)
docker run -d --name numa --network host -v numa-data:/var/lib/numa ghcr.io/razvandimescu/numa

# Port mapping (Docker Desktop on macOS and Windows)
docker run -d --name numa -p 53:53/udp -p 53:53/tcp -p 5380:5380 -v numa-data:/var/lib/numa ghcr.io/razvandimescu/numa
```

The dashboard is at `http://localhost:5380`. With port mapping, or from another device, log in with any username and the token from `docker exec numa numa token`. The `numa-data` volume keeps the token and the local CA when you recreate the container. The image binds the API and proxy to `0.0.0.0` by default. To use your own config, mount it:

```bash
docker run -d --name numa --network host -v numa-data:/var/lib/numa \
  -v /path/to/numa.toml:/root/.config/numa/numa.toml \
  ghcr.io/razvandimescu/numa
```

With Docker Desktop's port mapping, queries from the same computer work. UDP queries from other devices arrive with a public source address, so the default `allow_from` refuses them and they time out. To serve other devices from Docker Desktop, mount this config:

```toml
[server]
api_bind_addr = "0.0.0.0"
allow_from = ["0.0.0.0/0", "::/0"]
```

Images: `linux/amd64` and `linux/arm64`.

Compose recipes:
- [`packaging/client/`](../packaging/client/): ODoH client mode, Numa with a starter `numa.toml`.
- [`packaging/relay/`](../packaging/relay/): public ODoH relay, Numa with Caddy and ACME.
