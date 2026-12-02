# iroh-proxy

One-way outbound **SOCKS5 + PAC proxy** over [Iroh](https://github.com/n0-computer/iroh) QUIC with mutual Ed25519 authentication.

Reach private homelab web apps, tailnet services, and SSH hosts from a Linux laptop **without installing a second VPN, creating a TUN device, needing root/privileged ports, or touching system DNS**.

> **Platform support:** `v0.1` targets **Linux** (uses Linux `/proc/net/tcp` for the optional peer UID check, `CLOCK_BOOTTIME` suspend detection, `getifaddrs`, and `getrandom(2)`).

---

## Why SOCKS5 + PAC over Iroh?

If your laptop already runs a corporate VPN that owns `systemd-resolved` DNS (e.g., NetBird, WireGuard, or OpenVPN), installing Tailscale or overriding local DNS/port `443` creates routing conflicts, requires elevated privileges, or opens a bidirectional mesh back into the laptop.

`iroh-proxy` takes a deliberately minimal, userspace-only approach:

- **Zero root, zero TUN, zero DNS edits:** The client runs as an unprivileged user process listening on `127.0.0.1:1080` (SOCKS5), plus an optional PAC server (`GET /proxy.pac`, e.g. `127.0.0.1:1081`) and optional fixed forwards. Your existing VPN and `systemd-resolved` stay completely untouched.
- **Standard HTTPS URLs & valid TLS certs:** Point your browser (or GNOME `org.gnome.system.proxy`) at `http://127.0.0.1:1081/proxy.pac`. Matching private subdomains (`*.example.com`) route over `SOCKS5 127.0.0.1:1080` with remote DNS resolution on your server and end-to-end TLS directly to your reverse proxy (Caddy/nginx) — no custom CA, no non-standard ports, and multiple backend `:443` hosts work seamlessly.
- **Built-in SSH `ProxyCommand`:** `iroh-proxy dial %h %p` bridges `stdin`/`stdout` over the already-warm persistent QUIC connection (~1ms overhead, no extra endpoint startup per SSH invocation).
- **Direct NAT hole-punching + relay fallback:** Powered by Iroh QUIC — punches direct UDP paths (including direct LAN UDP when at home) and falls back to n0 relays when symmetric NAT blocks UDP.

### Tradeoffs

- **Best fit:** Reaching private HTTPS web services, APIs, and SSH from an unprivileged Linux workstation where another VPN owns system DNS.
- **Not a full VPN:** TCP only (no UDP/ICMP), no mobile VPN app, and apps must either respect GNOME/browser PAC settings, support `socks5h://`, or use `iroh-proxy dial`. If you prefer named-service port forwarding + local DNS + an Android VPN app, see [iamd3vil/iroh-proxy](https://github.com/iamd3vil/iroh-proxy).

---

## Architecture

```mermaid
flowchart LR
  subgraph Client["Client laptop (unprivileged user, loopback only)"]
    Browser["Browser / Electron\n(PAC: SOCKS5 127.0.0.1:1080)"]
    SSH["ssh / git\n(ProxyCommand: iroh-proxy dial)"]
    CLI["curl --proxy socks5h://127.0.0.1:1080"]
    Status["iroh-proxy status\n($XDG_RUNTIME_DIR/iroh-proxy/status.sock)"]
    Daemon["iroh-proxy client\n127.0.0.1:1080 (SOCKS5 only, optional UID check)\noptional PAC server (GET /proxy.pac only, Host-checked)"]
    Browser --> Daemon
    SSH --> Daemon
    CLI --> Daemon
    Status --> Daemon
  end

  Daemon -- "1-way outbound QUIC (mTLS Ed25519, client inbound streams = 0)\nDirect UDP hole-punch or n0 relay fallback" --> Server

  subgraph Gateway["Homelab server (hardened systemd DynamicUser)"]
    Server["iroh-proxy server\nEndpointHooks after_handshake allowlist\nExplicit CIDR:port allowlist + hard-deny list\nOptional interface IP readiness guard"]
    Proxy1["Reverse proxy (e.g. Caddy :443)"]
    Other["Tailnet / LAN targets"]
    Server --> Proxy1
    Server --> Other
  end
```

---

## Security Model

`iroh-proxy` is built with defense-in-depth for hostile LANs and locked-down desktops:

1. **Protocol-enforced 1-way outbound:** Only the client initiates QUIC connections. The client registers no ALPNs, never calls `accept()`, and sets QUIC `max_concurrent_bidi_streams(0)` and `max_concurrent_uni_streams(0)` so the server cannot open streams back to the client.
2. **No UPnP / NAT-PMP / PCP:** `iroh` is compiled with `default-features = false, features = ["tls-ring"]`, removing the `portmapper` crate at compile time. Neither client nor server ever probes routers to open inbound ports.
3. **No client IP publishing, relay-only server publishing:**
   - The client is strictly lookup-only (`DnsAddressLookup::n0_dns()` + `PkarrResolver::n0_dns()`, no `PkarrPublisher`, no mDNS), so it never publishes laptop/office IPs or broadcasts on office LANs.
   - The server uses `PkarrPublisher::n0_dns()` with its default `AddrFilter::relay_only()`, so your home public IP is never published to public DNS/Pkarr; direct addresses are only exchanged encrypted during hole-punching with authorized peers.
4. **Mutual Ed25519 authentication:** The server verifies `conn.remote_id()` inside `EndpointHooks::after_handshake` against an explicit non-empty `allowed_clients` list before `accept()` even yields. The client connects only to the pinned `server_id`.
5. **Default-deny target policy + unconditional hard-deny list:**
   - Every `[[allow]]` rule requires an explicit `cidr` and explicit non-empty `ports` list.
   - An unconditional hard-deny list overrides any allow rule: `0.0.0.0/8` and `::/128` (prevents AdGuard/Pi-hole `0.0.0.0` sinkholes from dialing Linux loopback), `127.0.0.0/8`, `::1/128`, link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), multicast, broadcast, and the server's own non-tailnet interface IPs (preventing firewall bypass over `lo`).
   - All IPs are canonicalized (`IpAddr::to_canonical()`) so IPv4-mapped IPv6 (`::ffff:127.0.0.1`) cannot bypass IPv4 checks.
   - If a hostname resolves to multiple IPs and *any* IP is hard-denied, the request is rejected; otherwise only validated `SocketAddr`s matching `[[allow]]` are dialed directly (zero DNS-rebinding TOCTOU).
   - Optional `require_interface_ip` guards tailnet dials (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) until the expected tailnet IP is actually assigned to an interface (preventing early-boot leaks when `ip_nonlocal_bind = 1`).
6. **Hardened local listeners:**
   - `127.0.0.1:1080` speaks **SOCKS5 only** — any non-`0x05` byte (such as browser HTTP/CSRF/DNS-rebinding requests) immediately drops the connection. Any local process may connect by default; set `same_uid_only = true` to accept only processes running under the client's UID (verified through `/proc/net/tcp`).
   - Each `[[forwards]]` listener must bind a loopback address and follows the same `same_uid_only` setting.
   - When `pac_listen` is set (it is off by default), that address serves only `GET /proxy.pac` with strict `Host` header validation (`127.0.0.1:<port>` or `localhost:<port>`), `Connection: close`, and no CORS headers.
   - The generated PAC script never calls `dnsResolve()` or `isInNet()`, avoiding DNS latency and VPN interference.
   - `iroh-proxy status` reads JSON over a mode-`0600` Unix domain socket (`$XDG_RUNTIME_DIR/iroh-proxy/status.sock`), never exposed on TCP.
   - Key files must have mode `0600` or `0400` (`mode & 0o077 == 0`). Inside systemd's `$CREDENTIALS_DIRECTORY` the `0440` copy that `LoadCredential` provides is accepted, since only that service can open the directory; `keygen --out <path>` writes keys atomically with mode `0600` and never prints secrets to stdout.
7. **Laptop suspend/resume & stale-connection handling:**
   - A background watcher compares `CLOCK_BOOTTIME` vs `CLOCK_MONOTONIC` every 2s and immediately resets the QUIC connection after resume.
   - Connections idle for >10s are probed with a 2s `PING` frame before reuse; local TCP RSTs map to QUIC `reset()`/`stop()` while clean EOFs map to `finish()`.
   - Proxied target hostnames are logged at `debug` level only (`RUST_LOG=info` logs connection lifecycle only).
   - Both sides log `selected path changed` with `direct` or `relay` and the RTT whenever the path switches. The server includes the remote address; the client omits it so its journal never records network addresses.

---

## Quick Start

### 1. Build

Requires Rust `1.98+` (edition 2024) on Linux, or Nix flakes:

```sh
cargo build --release
# binary at target/release/iroh-proxy
```

Or with Nix:

```sh
nix build .#default
```

### 2. Generate keys

Generate one Ed25519 key on the server and one on the client. `keygen` writes the hex secret key to `--out` with mode `0600` and prints **only** the public `EndpointId` to stdout:

```sh
# On the server:
iroh-proxy keygen --out /etc/iroh-proxy/server.key
# -> prints <SERVER_ENDPOINT_ID>

# On the client:
iroh-proxy keygen --out ~/.config/iroh-proxy/client.key
# -> prints <CLIENT_ENDPOINT_ID>
```

You can print the public `EndpointId` of an existing key later without exposing the secret:

```sh
iroh-proxy pubkey --key-file ~/.config/iroh-proxy/client.key
```

### 3. Configure and run the server

See [examples/server.toml](examples/server.toml):

```toml
key_file = "/etc/iroh-proxy/server.key"
listen_port = 41642
allowed_clients = ["<CLIENT_ENDPOINT_ID>"]
# Optional: refuse 100.64.0.0/10 targets until this IP is present on an interface
require_interface_ip = "100.64.0.10"
max_streams = 256
connect_timeout_secs = 10

[[allow]]
cidr = "100.64.0.10/32"
ports = [443]

[[allow]]
cidr = "100.64.0.20/32"
ports = [443]

# Optional: map friendly names to specific LAN hosts without opening a whole /24
# [hosts]
# "router.home.arpa" = "192.0.2.1"
```

Start the server (or install [examples/iroh-proxy-server.service](examples/iroh-proxy-server.service)):

```sh
iroh-proxy server --config /etc/iroh-proxy/server.toml
```

If your server has a host firewall on the home LAN interface, optionally allow `41642/udp` on that LAN interface only so laptops on the same LAN get direct UDP hole-punching without opening any internet ports.

### 4. Configure and run the client

See [examples/client.toml](examples/client.toml):

```toml
key_file = "/home/you/.config/iroh-proxy/client.key"
server_id = "<SERVER_ENDPOINT_ID>"
socks_listen = "127.0.0.1:1080"
# Optional: serve a PAC file for GNOME/Chromium/Electron (off unless set)
pac_listen = "127.0.0.1:1081"

[pac]
proxy_domains = ["example.com"]
# Keep public hosts on the same domain DIRECT
bypass_domains = ["example.com", "public.example.com"]
# Proxy only exact /32 IPs (never blanket 100.64.0.0/10 or 192.168.x.0/24!)
proxy_ips = ["100.64.0.10", "100.64.0.20"]
```

Start the client (or install [examples/iroh-proxy-client.service](examples/iroh-proxy-client.service)):

```sh
iroh-proxy client --config ~/.config/iroh-proxy/client.toml
```

### 5. Use it

**Check status** (reads `$XDG_RUNTIME_DIR/iroh-proxy/status.sock`):

```sh
iroh-proxy status
# or JSON:
iroh-proxy status --json
```

**GNOME / Chromium / Electron (automatic PAC):**

```sh
gsettings set org.gnome.system.proxy autoconfig-url 'http://127.0.0.1:1081/proxy.pac'
gsettings set org.gnome.system.proxy mode 'auto'
```

Chromium, Chrome, Electron, and GIO apps automatically route matching `proxy_domains` / `proxy_ips` over `SOCKS5 127.0.0.1:1080` while sending everything else `DIRECT`. CLI tools ignore GNOME's `auto` proxy mode.

**`curl` / CLI tools:**

```sh
curl --proxy socks5h://127.0.0.1:1080 https://app.example.com
```

**SSH `ProxyCommand`** (requires allowing port `22` on the target in `server.toml`):

```sshconfig
Host homelab
  HostName 100.64.0.10
  User youruser
  ProxyCommand iroh-proxy dial %h %p
```

**Fixed forwards + local DNS (no proxy settings at all):**

A `[[forwards]]` entry binds a loopback address whose every connection goes to one fixed target through the tunnel. Point names at it with a local DNS server and every app works, including ones that ignore proxies:

```toml
# client.toml: one forward per reverse proxy; it picks the site by SNI, so TLS stays end to end
[[forwards]]
listen = "127.77.0.1:443"
target = "100.64.0.10:443"
```

Then answer your private names with `127.77.0.1`, for example with CoreDNS behind a `systemd-resolved` DNS delegate (systemd 258+) so only that domain reaches it and a corporate VPN keeps the rest:

```ini
# /etc/systemd/dns-delegate.d/example.dns-delegate
[Delegate]
DNS=127.77.0.53
Domains=~example.com
```

Binding `:443` needs `CAP_NET_BIND_SERVICE`, for example through a capability wrapper (`setcap cap_net_bind_service=ep`) restricted to your group. Return empty `AAAA` answers for forwarded names so clients don't bypass the forward over IPv6.

---

## CLI Reference

```text
iroh-proxy keygen --out <path> [--force]         Generate mode-0600 secret key, print public EndpointId
iroh-proxy pubkey --key-file <path>              Print public EndpointId for an existing key
iroh-proxy server --config <path>                Run the gateway server
iroh-proxy client --config <path>                Run the local SOCKS5 + PAC + Unix-socket status daemon
iroh-proxy dial [--proxy 127.0.0.1:1080] <h> <p> Bridge stdin/stdout over SOCKS5 (SSH ProxyCommand)
iroh-proxy status [--socket <path>] [--json]     Query status from the running client daemon
```

---

## Wire Protocol (`ALPN = "iroh-proxy/1"`)

Each proxied TCP connection opens one bidirectional QUIC stream on the shared persistent connection:

- **Request frame (client → server):**
  `version: u8 (0x01)` | `cmd: u8 (0x01 CONNECT_TCP, 0x02 PING)` | for `CONNECT_TCP`: `addr_type: u8 (0x01 IPv4, 0x03 ASCII domain, 0x04 IPv6)` + address bytes + `port: u16 BE`.
- **Response frame (server → client):**
  `version: u8 (0x01)` | `status: u8 (0x00 OK, 0x01 DENIED, 0x02 DNS_FAILED, 0x03 CONNECT_FAILED, 0x04 BAD_REQUEST)` | `msg_len: u16 BE` | UTF-8 message (`<= 512` bytes).
- On `0x00 OK`, the stream transitions directly into raw bidirectional TCP relay with half-close and RST propagation.

---

## Development & Testing

All tests — including the full end-to-end real-Iroh SOCKS5, policy, unauthorized-peer, PAC `Host`-validation, and Unix-socket status suite — run **completely offline** on loopback (`RelayMode::Disabled`):

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

[MIT](LICENSE)
