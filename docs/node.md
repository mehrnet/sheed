# `sheed-node`: the data-plane node

Status: **implemented** in `src/node`.

A node is **not** a panel. It has no web UI, no login, no action manifest, no
user database, and no authoritative billing state. It is a projection and
executor:

> The panel owns users and subscriptions. The node owns only the compiled
> data-plane state and reports usage back.

This is the difference that keeps the system from becoming another 3x-ui: there
is exactly one user authority, and no node can create a competing user record.

---

## 1. Panel vs node

| | `sheed-panel` panel | `sheed-node` node |
|---|---|---|
| Login / UI | Yes | **No** |
| Action manifest | Yes | **No** |
| User/subscription authority | Yes | **No** |
| Database | Postgres | local state only |
| HTTP API | Yes | **No** |
| Control connection | Parent/child panels, nodes | Dials the owning panel |
| Main job | users, billing, access groups, quotas, audit | apply assignments, meter, report |
| Binary | `sheed-panel` | `sheed-node` |

A node can run on a customer VPS with no Postgres and no public API. It only
needs its config, certificates, token, and a data directory.

---

## 2. Node directory

```text
<node>/
  sheed-node.toml
  certs/
    ca.crt
    node.crt
    node.key
  secrets/
    node.token
  state/
    sheed-node.pid
    desired-state.json
    wireguard.conf
    observations.db
  data/
  logs/
```

No `sheed.toml`, no panel database, no `panel_users`, no web assets.

---

## 3. Configuration

```toml
[node]
name = "node-5"
id = "01J00000000000000000000000"
token_file = "secrets/node.token"
report_interval_ms = 10000
heartbeat_interval_ms = 30000

[panel]
control = "tls://panel.example:54331"
server_name = "panel.example"
ca = "certs/ca.crt"
cert = "certs/node.crt"
key = "certs/node.key"
# Reverse control: listen for the panel instead of dialing `control`.
# listen = "127.0.0.1:15432"
# reverse_token = "reverse-control-token"

[paths]
state = "state"
data = "data"
logs = "logs"
secrets = "secrets"
certs = "certs"

[subscription_replica]
# Optional read-only subscription-page replica. The node receives a compact
# projection of subscription display metadata, page settings, and templates; it
# never receives the panel ledger, usage buckets, or raw subscription tokens.
enabled = false
# Plain HTTP is loopback-only unless `SHEED_ALLOW_PUBLIC_REPLICA=1` is set
# deliberately. Prefer native TLS below (or a loopback TLS reverse proxy) when
# exposing the listener beyond loopback. Do not reuse a port owned by an
# inbound (for example the Shadowsocks WS port).
listen = "127.0.0.1:8090"
# Native TLS for the replica listener. Set cert and key together to serve HTTPS
# directly; `tls_client_ca` additionally requires client certificates signed by
# that CA (mTLS). Leave all three empty for loopback HTTP or an external proxy.
tls_cert = ""
tls_key = ""
tls_client_ca = ""

[data_plane]
# none      = control-only node
# wireguard = render WireGuard inbounds from the panel's inbound set
# amneziawg = render AmneziaWG inbounds with obfuscation parameters
# shadowsocks = render a shadowsocks-go shared-port Shadowsocks 2022 config
# hysteria2 = render a multi-user Hysteria 2 server per egress group
# openvpn   = render an OpenVPN server, auth database, and per-user CCD
# l2tp      = render raw L2TP or L2TP/IPsec (accel-ppp + strongSwan config)
# ikev2     = render a strongSwan IKEv2 config
kind = "wireguard"
# Optional: run several cores on one node. When set, `kind` is ignored.
# kinds = ["wireguard", "openvpn"]
# `l2tp` and `ikev2` cannot be combined because both own strongSwan.
desired_state = "state/desired-state.json"
wireguard_config = "state/wireguard.conf"
amneziawg_config = "state/amneziawg.conf"
openvpn_config = "state/openvpn.conf"
openvpn_ccd = "state/openvpn-ccd"
openvpn_auth = "state/openvpn-auth.json"
openvpn_binary = "openvpn"
openvpn_args = ["--config"]
l2tp_config = "state/l2tp.conf"
l2tp_secrets = "state/l2tp-chap-secrets"
l2tp_binary = "accel-pppd"
l2tp_args = ["-c"]
l2tp_dictionary = "/opt/sheed-node/share/accel-ppp/l2tp/dictionary"
swanctl_config = "state/swanctl.conf"
strongswan_conf = "state/strongswan.conf"
strongswan_binary = "charon"
swanctl_binary = "swanctl"
shadowsocks_config = "state/shadowsocks.json"
shadowsocks_users = "state/shadowsocks-users"
shadowsocks_api = "127.0.0.1:6100"
shadowsocks_api_secret = ""
shadowsocks_binary = "shadowsocks-go"
shadowsocks_args = ["service"]
v2ray_plugin_binary = "/opt/sheed-node/bin/v2ray-plugin"
hysteria2_config = "state/hysteria2.yaml"
hysteria2_stats = "127.0.0.1:9999"
hysteria2_stats_secret = ""
hysteria2_binary = "hysteria"
hysteria2_args = ["server", "-c"]
xray_config = "state/xray.json"
xray_api = "127.0.0.1:12000"
xray_binary = "xray"
xray_args = ["run", "-c"]
# Apply the projected data plane. WireGuard uses wg-quick/wg and requires root
# or CAP_NET_ADMIN. Process cores are supervised by the node.
apply = false
# Install fwmark rules, outbound tables, blackhole routes, and the nftables
# source-IP map. Requires root or CAP_NET_ADMIN.
kernel_routing = false
```

The node generates its own machine-appointed id at `init`; the panel records and certifies that id. The token is also generated by the node and provisioned on the panel.
The client certificate must be signed by the node CA and its SHA-256
fingerprint must be pinned on the panel.

---

## 3a. Panel enrollment

The panel can issue the node identity instead of the node generating a
self-signed certificate. `nodes.enroll` generates a node id and token, signs a
node certificate with the panel CA, registers the node, and writes:

```text
certs/issued/node-<id>/node.crt
certs/issued/node-<id>/node.key     (0600)
certs/issued/node-<id>/ca.crt
certs/issued/node-<id>/token        (0600)
certs/issued/node-<id>/README
```

Copy the directory to the node and follow the README, which runs
`sheed-node init --id <id> ...` with the issued certificate, key, CA, and
token. `--id` is required so the node keeps the panel-issued identity. The
action returns only paths and the fingerprint; the token and private key never
appear in the action result or journal.

## 4. Setup flow

### Development / self-signed CA

On the node VPS, create the directory first. The node generates its own
machine-appointed ID and token, and prints both once:

```bash
sheed-node -C /srv/sheed/node-5 init \
  --control tls://panel.example:54331 \
  --server-name panel.example
```

Note the printed 26-character node ID.

On the panel instance, issue a certificate for that exact ID:

```bash
sheed-panel -C /srv/sheed/panel init --generate-certs

sheed-panel -C /srv/sheed/panel node-cert \
  --node-id <printed-id> \
  --output /srv/sheed/issued/node-5
```

This issues `node.crt`, `node.key`, and `ca.crt`, and prints the certificate
fingerprint. In production the CA key should be offline; use an offline CA and
copy the resulting files to the node instead of keeping `ca.key` on the panel.

Back on the node, copy the certificates. The existing ID is kept; only the
certificate paths are added to the config:

```bash
sheed-node -C /srv/sheed/node-5 init \
  --ca /srv/sheed/issued/node-5/ca.crt \
  --cert /srv/sheed/issued/node-5/node.crt \
  --key /srv/sheed/issued/node-5/node.key
```

Provision the token and fingerprint on the panel with the same ID:

```bash
sheed-panel -C /srv/sheed/panel run nodes.provision \
  --field node_id=<printed-id> \
  --field token=<node-token> \
  --field cert_fingerprint=<fingerprint> --yes
```

Then run the node:

```bash
sheed-node -C /srv/sheed/node-5 run
```

### Checking state

```bash
sheed-node -C /srv/sheed/node-5 config --json
sheed-node -C /srv/sheed/node-5 status
```

`status` reports the configured panel, node id, and whether the pid file points
at a live process. It does not expose a login or a control API.

---

## 4a. Data-plane projection

The panel owns inbounds and credentials. It sends a complete desired
`InboundSet` over the control connection; the node does not read a local peer
list. The set contains protocol settings and per-subscription credential JSON.
The node writes two atomic, generation-tagged artifacts:

* `state/desired-state.json` — last-good assignment summaries, inbound ids,
  protocols, and enabled users. It survives panel restarts and control outages.
* `state/wireguard.conf` — the rendered WireGuard interface config. It is
  written with mode `0600` because it contains the interface private key.

For WireGuard, the inbound settings JSON is:

```json
{
  "interface": {
    "private_key": "base64-private-key",
    "address": "10.66.0.1/24",
    "listen_port": 51820,
    "post_up": "sysctl -w net.ipv4.ip_forward=1",
    "post_down": "sysctl -w net.ipv4.ip_forward=0"
  }
}
```

`post_up` and `post_down` run through `awg-quick`, so they are the place for
host-specific setup such as enabling forwarding. When `kernel_routing = true`,
the node also installs forwarding and source-NAT rules for the tunnel devices
it creates (`wireguard`, `amneziawg`, `sheedwg<port>`, and `tun<port>`): a
managed `sheed_forward` chain is jumped from `ip filter FORWARD`, and
`ip sheed_tunnels` masquerades each client subnet when traffic leaves a
different interface. A host `FORWARD` policy of `drop` (Docker uses one) no
longer blocks tunnel clients, so per-interface `nft insert` rules are not
needed.

The node does not change host sysctls. Ensure `net.ipv4.ip_forward = 1` once,
for example with a WireGuard `post_up` or an operator-managed sysctl.

Each user's credentials JSON is:

```json
{
  "public_key": "base64-public-key",
  "allowed_ips": "10.66.0.12/32",
  "persistent_keepalive": 25
}
```

Only enabled inbounds and enabled users become peers. Disabled inbounds keep
the interface definition but omit peers so the node can re-enable them without
relearning the private key. Removing the last WireGuard inbound tears the
interface down. The verifier rejects missing keys and newline injection.

When `apply = true`, the node installs the projected file without a shell:

* missing interface → `wg-quick up <config>`;
* existing interface with interface-section changes → `wg-quick strip <config>`
  into a temporary mode-0600 file, then `wg syncconf <interface> <temp>`;
* existing interface with peer-only changes → remove changed peers with
  `wg set <interface> peer <key> remove` and add them back with
  `wg set <interface> peer <key> allowed-ips ... [persistent-keepalive ...]`.
  Unrelated peers are not touched.

The interface name is the config file stem (default `wireguard`). With egress
groups, the node writes one interface per `(inbound, outbound)` group
(`state/sheedwg<port>.conf`), using the group port and subnet. The first group
for an inbound keeps the inbound's configured port so existing client profiles
continue to work; additional groups start at 1024 (or the configured port when
it is higher). `wg show
<interface> dump` supplies aggregate peer `rx`/`tx` bytes for the node's core
metrics; per-subscription billing still uses kernel marks.

The privileged step requires root or `CAP_NET_ADMIN`; failures are reported on
the node stderr and the last-good config remains on disk. The host `wireguard`
kernel module is required; the node bundle does not include `wireguard-go` and
has no userspace fallback.

### AmneziaWG

`kind = "amneziawg"` uses the same inbound/peer schema as WireGuard, plus
AmneziaWG obfuscation parameters in `interface`:

```json
{
  "interface": {
    "private_key": "base64-private-key",
    "address": "10.77.0.1/24",
    "listen_port": 51820,
    "Jc": 4,
    "Jmin": 50,
    "Jmax": 1000,
    "S1": 30,
    "S2": 40,
    "H1": 123456
  }
}
```

The node writes `state/amneziawg.conf` and applies it with `awg-quick`/`awg`.
Peer-only changes use `awg set`, matching the WireGuard incremental path.
`Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1`-`H4` may be numbers or strings; newlines are
rejected. With `apply = false` the config is written for an external
supervisor. The out-of-tree `amneziawg` kernel module is required; the bundle
does not include `amneziawg-go` and has no userspace fallback.

### OpenVPN

`kind = "openvpn"` renders a server config, a mode-0600 credential database,
and one CCD file per user. Settings describe the listener and server
certificate material:

```json
{
  "port": 1194,
  "proto": "udp",
  "dev": "tun0",
  "server": "10.8.0.0 255.255.255.0",
  "ca": "certs/openvpn/ca.crt",
  "cert": "certs/openvpn/server.crt",
  "key": "certs/openvpn/server.key",
  "dh": "certs/openvpn/dh.pem",
  "cipher": "AES-256-GCM",
  "auth": "SHA256",
  "auth_mode": "user_pass",
  "keepalive": "10 60",
  "ccd_netmask": "255.255.255.0",
  "extra": []
}
```

`auth_mode` selects how clients authenticate:

* `user_pass` (default) — `verify-client-cert none` plus the auth helper.
* `cert` — `verify-client-cert require`; no username/password.
* `both` — a client certificate plus username/password.
* `none` — no client authentication. The server's address pool assigns
  addresses, so per-user routing and accounting cannot identify the client.

When `auth_mode` is absent, `client_cert: true` selects `both` and `false`
selects `user_pass`, which keeps older inbounds working.

Each user supplies a username, password material, and tunnel IPv4 address:

```json
{
  "username": "alice",
  "password": "client-password",
  "ip": "10.8.0.2"
}
```

`password_sha256` may be supplied instead of `password`; it is required only
for `user_pass` and `both`. The node writes `state/openvpn-auth.json` and
invokes its own `sheed-node openvpn-auth` helper through
`auth-user-pass-verify` for those modes. CCD files under `state/openvpn-ccd/`
assign the user's address. Auth/CCD changes do not restart OpenVPN; listener or
certificate changes do. The assigned address is used by the kernel source-IP
mark map.

Each listener also has a loopback management socket
(`openvpn_management`, default `127.0.0.1:7505`, offset per egress group).
When a user is removed, blackholed, disabled, or has credentials changed, the
node rewrites the auth/CCD files and sends `kill <common-name>` on the
management socket. Only that OpenVPN client is disconnected. Userpass and
certificate modes also set `ccd-exclusive`, so a revoked certificate cannot
reconnect without a CCD and receive a dynamic pool address. Rotating the
management address or listener settings still restarts the group.

The node does not issue client certificates; the panel issues them from its
OpenVPN CA and embeds them in the subscription profile.

### L2TP

`kind = "l2tp"` renders an accel-ppp raw L2TP server. accel-ppp has its own PPP
implementation, so there is no `pppd` process per session.

```json
{
  "port": 1701,
  "bind": "0.0.0.0",
  "gateway": "10.10.0.1",
  "pool": "10.10.0.2-254",
  "mtu": 1400,
  "mru": 1400,
  "thread_count": 4,
  "max_sessions": 1000,
  "dns": ["1.1.1.1", "8.8.8.8"]
}
```

Each user supplies a username, password, and fixed tunnel IPv4:

```json
{
  "username": "alice",
  "password": "client-password",
  "ip": "10.10.0.2"
}
```

The node writes `state/l2tp.conf` and a mode-0600
`state/l2tp-chap-secrets`. User changes rewrite the secrets file and send
`SIGUSR1` for an accel-ppp reload; listener/settings changes restart the
process. Blackholed or disabled users are omitted from chap-secrets.

The node also writes a loopback accel-ppp CLI section and uses
`accel-cmd terminate username <name>` (`l2tp_cmd_binary`, `l2tp_cli`,
`l2tp_cli_password`) to close only the affected PPP sessions. The assigned PPP
address feeds the kernel source-IP mark map.

Raw L2TP does not encrypt traffic. Apple's native client requires **L2TP over
IPsec (IKEv1)**, so `protocol = "l2tp-ipsec"` adds an `ipsec` settings object:

```json
{
  "port": 1701,
  "gateway": "10.10.0.1",
  "pool": "10.10.0.2-254",
  "ipsec": {
    "server_id": "vpn.example.com",
    "psk": "shared-secret",
    "proposals": ["aes256-sha256-modp2048"],
    "esp_proposals": ["aes256-sha256"]
  }
}
```

The node writes the accel-ppp config, chap-secrets, and a mode-0600
`state/swanctl.conf` with IKEv1 transport mode. It also writes
`state/strongswan.conf`, starts `charon` with `STRONGSWAN_CONF`, and loads the
swanctl file with `swanctl --load-all`. The L2TP PPP address still feeds the
kernel mark map.

### IKEv2

`kind = "ikev2"` renders a strongSwan IKEv2 swanctl config with EAP-MSCHAPv2
user authentication:

```json
{
  "server_id": "vpn.example.com",
  "pool": "10.20.0.0/24",
  "cert": "certs/ikev2/server.crt",
  "key": "certs/ikev2/server.key",
  "ca": "certs/ikev2/ca.crt",
  "dns": ["1.1.1.1"],
  "proposals": ["aes256-sha256-modp2048"],
  "esp_proposals": ["aes256-sha256"]
}
```

Users supply `username` and `password`; the node writes them into the swanctl
`eap` secrets. The file is written to `state/swanctl.conf` with mode `0600`.
The node starts `charon` and reloads the swanctl config with `swanctl
--load-all` without restarting unrelated sessions.

Every user gets a stable per-user connection name, including in shared-pool
mode. When a user is removed, blackholed, disabled, or has credentials changed,
the node reloads the config and runs `swanctl --terminate --ike <name>`, so only
that user's IKE_SA is terminated. Users with a static `address` (or `ip`) also
get a single-address pool; that address feeds the kernel source-IP mark map.
Mixing static and dynamic users in one inbound is rejected.

### Shadowsocks (shadowsocks-go)

`kind = "shadowsocks"` renders a shadowsocks-go config. Every enabled
Shadowsocks inbound becomes one `servers[]` entry with a shared AEAD-2022
listener and a per-inbound uPSK store:

```json
{
  "method": "2022-blake3-aes-128-gcm",
  "port": 8388,
  "listen": "0.0.0.0",
  "server_psk": "<base64 identity key>",
  "mtu": 1500
}
```

The panel generates `server_psk` on import when it is empty. Each subscription
with a subscription receives a `username` and a `u_psk` of the method's key length.
The node writes `state/shadowsocks-users/<inbound-id>.json` with mode `0600`
and starts `shadowsocks_binary` with `shadowsocks_args` followed by the config
path when `apply = true`.

The management API listens on `shadowsocks_api` (default
`127.0.0.1:6100`) with an optional `shadowsocks_api_secret` path prefix.
`GET /api/ssm/v1/servers/<inbound-id>/stats?clear=true` returns per-user
`uplinkBytes`/`downlinkBytes`, which is the basis for per-subscription usage.
User-store changes reload the process with `SIGUSR1`; server-setting changes
restart it.

The bundled shadowsocks-go core is built from pinned source with the sheed
per-user session patch. The patch adds a session manager around TCP and UDP
sessions and a management endpoint:

```http
POST /api/ssm/v1/servers/<inbound-id>/kick
{"users":["alice","bob"]}
```

When a subscription is removed, blackholed, disabled, or rerouted, the node
reloads the user store and calls `kick` for the affected usernames. Only those
users' TCP and UDP sessions are closed; other users on the same shared process
continue without interruption. Server-setting changes still restart the shared
process.

Shadowsocks serves all users on one port, and shadowsocks-go marks outbound
sockets per client rather than per user. Kernel routing therefore treats the
whole Shadowsocks listener as one egress group; per-user byte accounting comes
from the management API, not nftables marks.

#### Shadowsocks over WebSocket

A Shadowsocks inbound can carry TCP through `v2ray-plugin` while keeping the
same `shadowsocks-go` core and Shadowsocks 2022 credentials:

```json
{
  "method": "2022-blake3-aes-256-gcm",
  "port": 8088,
  "server_psk": "<base64 identity key>",
  "transport": "websocket",
  "ws": {
    "host": "test.m2x.ir",
    "path": "/api/v1/stream",
    "listen": "0.0.0.0",
    "upstream_port": 18088,
    "client_port": 443,
    "tls": true
  }
}
```

The node renders the Shadowsocks listener on `127.0.0.1:<upstream_port>` and
starts `v2ray_plugin_binary` on `port` with the configured Host and path. The
plugin process forwards TCP streams to the loopback Shadowsocks listener.

TLS is normally terminated by the CDN or reverse proxy in front of the node, so
the origin plugin runs plain HTTP. `ws.tls` only controls the generated client
`ss://` link; set it to `false` together with `client_port` when testing plain
WebSocket directly against the origin. `ws.client_host` can override the link
authority without changing the TLS SNI/Host header.

The generated link uses SIP003 syntax:

```text
ss://...@test.m2x.ir:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dtest.m2x.ir%3Bpath%3D%2Fapi%2Fv1%2Fstream%3Bmux%3D0#...
```

The node and generated links both use `mux=0`. The v2ray-plugin mux mode
must match on both ends; a client that forces `mux=1` needs a matching origin.


Only TCP is carried over WebSocket. UDP traffic uses the normal Shadowsocks
listener or another protocol. Clients must support the `v2ray-plugin` SIP003
transport.

### Xray VLESS/VMess

`kind = "xray"` renders one Xray process per Xray-engine inbound (VLESS/VMess,
or Trojan/Shadowsocks/SOCKS/HTTP/mixed with `settings.engine = "xray"`). Each
listener group is a separate Xray inbound on its group port, routed to a
`freedom` outbound carrying the group's kernel mark. Existing protocol cores
remain the default when `engine` is omitted. Settings are shared across
protocols:

```json
{
  "port": 443,
  "listen": "0.0.0.0",
  "network": "xhttp",
  "security": "reality",
  "client_host": "edge.example.com",
  "client_port": 443,
  "flow": "xtls-rprx-vision",
  "encryption": "none",
  "tls": {
    "server_name": "edge.example.com",
    "cert_pem": "...",
    "key_pem": "...",
    "alpn": ["h2", "http/1.1"],
    "fingerprint": "chrome",
    "pinned_peer_cert_sha256": "...",
    "verify_peer_cert_by_name": ["edge.example.com"],
    "ech_config_list": "...",
    "ech_force_query": "full",
    "cipher_suites": "..."
  },
  "reality": {
    "dest": "example.com:443",
    "server_names": ["example.com"],
    "private_key": "<base64url x25519>",
    "short_ids": ["0123456789abcdef"],
    "mldsa65_seed": "<32-byte base64url>",
    "mldsa65_verify": "<1952-byte base64url>"
  },
  "ws": {"host": "cdn.example.com", "path": "/ws", "headers": {}, "heartbeat_period": 15},
  "httpupgrade": {"host": "cdn.example.com", "path": "/up"},
  "grpc": {
    "service_name": "svc",
    "authority": "cdn.example.com",
    "multi_mode": false,
    "idle_timeout": 60,
    "health_check_timeout": 20,
    "permit_without_stream": false
  },
  "xhttp": {
    "host": "cdn.example.com",
    "path": "/x",
    "mode": "auto",
    "extra": {"scMaxEachPostBytes": "100-200", "xmux": {"maxConcurrency": "4-8"}},
    "download_settings": {"address": "download.example.com", "port": 443, "network": "ws"}
  },
  "xdrive": {"remote_folder": "/x", "service": "s3", "secrets": ["..."]},
  "quic": {"security": "secret", "key": "/key", "header_type": "none"},
  "kcp": {"mtu": 1350, "tti": 50, "uplink_capacity": 5, "downlink_capacity": 20},
  "h2": {"host": "h2.example.com", "path": "/h2", "headers": {"X-Test": "1"}},
  "tcp": {"header_type": "http"},
  "mux": {"enabled": true, "concurrency": 8, "xudp_concurrency": 16},
  "sockopt": {"domainStrategy": "ForceIP"},
  "finalmask": {
    "tcp": [{"type": "fragment", "settings": {
      "packets": "tlshello", "lengths": ["100-200"], "delays": ["10-20"]
    }}],
    "udp": [{"type": "noise", "settings": {"noise": [{"type": "str", "packet": "hi"}]}}]
  }
}
```

Transports cover TCP/RAW, WebSocket, HTTPUpgrade, gRPC/GUN, XHTTP/SplitHTTP,
XDrive, QUIC, KCP, H2, and H3. XHTTP accepts the full `extra` option map
including XMUX and `downloadSettings`. Legacy `fragment_settings.xray` and
`noise_settings.xray` are emitted on client configs as a `freedom` dialer
outbound plus `sockopt.dialerProxy`; nodes only use server-side stream options.
FinalMask is normalized to Xray field names, and server-only `filter` layers
stay in node configs while being stripped from links and client configs. Mux
and sockopt settings are applied to client outbounds.

VLESS/VMess users carry `{"uuid": "<UUID>"}` credentials; Trojan users use
`password`, Shadowsocks users use `u_psk` with inbound `method`/`server_psk`,
and SOCKS/HTTP/mixed use `username`/`password` when `auth = "userpass"`.
Legacy Trojan/Shadowsocks `transport = "websocket"` + `ws` settings are
normalized to Xray WebSocket/TLS when `engine = "xray"`. `flow =
"xtls-rprx-vision"` is valid for VLESS or Trojan over TCP with TLS or REALITY.
For VLESS, `decryption` is rendered on the node and `encryption` on clients; a
non-`none` decryption requires a client encryption value. REALITY supports
`mldsa65Seed`/`mldsa65Verify` pairs (32-byte seed and 1952-byte public key,
base64url); a verify value without a seed is rejected. When `security = "tls"`
has no `tls.cert_pem`/`key_pem` or `cert`/`key` pair, the node listens in
plaintext and expects external TLS termination (CDN or reverse proxy); the
generated client links still advertise TLS using
`tls.server_name`/transport host and `client_host`/`client_port`. REALITY
always terminates on the node.

Each rendered process enables Xray `StatsService` and policy level-0 user
counters. User emails are `sub:<id>`; `xray_stats` polls the local API with the
Xray CLI, resets the counters, and accumulates per-subscription usage into the
node meter.

### Hysteria 2

`kind = "hysteria2"` renders one Hysteria 2 server per egress group. Settings:

```json
{
  "port": 443,
  "cert_pem": "-----BEGIN CERTIFICATE-----...",
  "key_pem": "-----BEGIN PRIVATE KEY-----...",
  "sni": "hy.example.com",
  "obfs": "salamander",
  "obfs_password": "..."
}
```

The node writes `state/hysteria2-<port>.yaml` with `auth.type: http` pointing at
a loopback auth listener shared by all Hysteria 2 groups. Each group uses a
private token path; the node answers `{ok, id}` with the username as `id`.
Credentials never appear in the YAML. A per-listener `<config>.map.json` maps
usernames to subscriptions; the node polls `GET /traffic?clear=1` and adds the
deltas to the composite meter, so per-user quotas work even though Hysteria's
egress is process-global.

When a subscription is removed, blackholed, disabled, or rerouted, the auth map
is updated first and the node posts the affected usernames to the Hysteria
traffic-stats `POST /kick` endpoint. Hysteria closes only those users' QUIC
sessions; other users on the same group are unaffected. TLS/listener setting
changes still restart the group process.

When the inbound includes `cert_pem`, the panel adds `pinSHA256` (the SHA-256
of the certificate DER) to the share link. Clients that support pinning verify
this certificate even when `insecure=1` is present. Set an explicit
`pin_sha256` when the certificate lives only on the node as a path.

### SOCKS5, HTTP, and mixed proxies

The node can run native proxy listeners for developer tools and route tests.
Enable the built-in proxy with `kinds = [..., "proxy"]`; no extra binary is
needed. Inbound protocols are `socks`, `http`, and `mixed` (`mixed` accepts
both SOCKS5 and HTTP on the same port). Settings:

```json
{
  "port": 1080,
  "listen": "127.0.0.1",
  "auth": "none",
  "udp": true
}
```

`listen` is deliberately not restricted: `127.0.0.1`, a private address, or
`0.0.0.0` are all allowed. `auth` can be `none` or `userpass`; when `none`,
clients need no credentials. The inbound still uses the normal subscription
route/access-group model to allocate its egress group, so a subscription and route
(even with no client authentication) determine the outbound.

One listener is started per `(inbound, outbound)` group. With `auth =
"userpass"`, every authenticated session's outbound TCP and UDP sockets carry
a private mark derived from that subscription's route mark
(`0x40000000 + route mark`). The node installs a kernel rule for each private
mark, pointing at the same outbound table (or blackhole) as the route. This
lets a quota or policy update blackhole one subscription's proxy traffic
immediately, before the session registry closes the socket. `auth = "none"`
uses the shared group fwmark, because there is no user identity.

Credentials are updated in place. Removing or changing a credential, or
changing a user's mark, terminates that subscription's existing sessions so
they cannot keep using a stale route. SOCKS5 supports `CONNECT` and `UDP
ASSOCIATE`; HTTP supports `CONNECT` and plain HTTP forwarding. Per-user bytes
are counted when `auth = "userpass"` and fed into the same billing meter.
Proxy usage is taken from the listener's own counters, so the private proxy
marks are not added to the kernel meter a second time.

### Outbounds and kernel routing

Outbounds are separate egress definitions. A non-direct outbound settings JSON
must name the kernel device that carries it:

```json
{
  "device": "wg0",
  "gateway": "10.0.0.1"
}
```

WireGuard and AmneziaWG outbounds can be rendered and applied by the node. The
outbound settings carry the client tunnel and peers:

```json
{
  "device": "sheedwg0",
  "private_key": "...",
  "address": "10.30.0.2/32",
  "dns": "1.1.1.1",
  "peers": [
    {
      "public_key": "...",
      "endpoint": "vpn.example.com:51820",
      "allowed_ips": "0.0.0.0/0",
      "preshared_key": "...",
      "persistent_keepalive": 25
    }
  ]
}
```

AmneziaWG outbounds use the same schema plus `Jc`, `Jmin`, `Jmax`, `S1`, `S2`,
and `H1`–`H4`. The node writes `state/outbounds/<device>.conf` and brings it up
with `wg-quick`/`awg-quick` when `apply = true`.

OpenVPN outbounds accept a raw client config and optional credentials:

```json
{
  "device": "sheedovpn0",
  "config": "client\nremote vpn.example.com 1194\nproto udp\n",
  "username": "alice",
  "password": "secret"
}
```

The node writes `state/outbounds/<device>.ovpn` and a mode-0600 auth file,
then starts OpenVPN with `--dev <device>` so the kernel route device matches
the policy.

When `kernel_routing = true`, the pure planner in `src/node/planner.rs` derives
the desired kernel routing, source-mark, tunnel-device, and shaping plan from
the node policy without performing IO. The node executor then reconciles:

* one routing table per kernel outbound (`1001`, `1002`, …);
* one `ip rule` per subscription route mark: `fwmark <mark> lookup <table>`;
* private marks for authenticated SOCKS5/HTTP sessions:
  `fwmark 0x40000000+<route mark> lookup <table>`;
* a reserved blackhole table (`1000`) for quota/secret failures;
* a reserved disabled mark (`0x20000000`) for disabled or route-less tunnel
  users, plus a ten-minute retirement map for recently removed source IPs;
* an nftables source-IP map (`inet sheed source_marks`) for tunnel protocols.

WireGuard, AmneziaWG, OpenVPN, L2TP, and IKEv2 users are classified by their
tunnel source address. Native proxies attach marks to their own outbound
sockets. The executor writes only changed marks, sources, and tables;
a per-user change does not reconcile unrelated users. Route target changes run a
scoped `conntrack -D --mark <mark>` so stale flows do not stay on the old
outbound.

Policy application is transactional: if an `ip` or `nft` step fails, the node
replays the inverse of every step that already succeeded and keeps the previous
in-memory policy. After each policy, the executor writes
`state/executor-status.json` with the applied generation, route/source counts,
and the last error. `sheed-node status` displays it.

`direct` outbounds install no managed rule, so their marked traffic falls
through to the host's main routing table. Missing, disabled, or unassigned
outbounds are blackholed. Subscriptions with no remaining quota are also sent
to the blackhole table; this changes only their marks and does not restart any
core.

## 4a. Subscription identity, shared configs, and IP observations

Each subscription is one identity for one user/device (Model A). Separate
devices or people should obtain separate subscriptions; sharing one fetched
config across multiple devices is unsupported and not recommended:

* **WireGuard / AmneziaWG:** the config carries one keypair and tunnel
  address. The server keeps one peer per key and only its latest endpoint, so
  concurrent devices using the same config overwrite each other's endpoint.
* **OpenVPN:** the config carries one username/certificate identity and the
  current generator assigns one fixed CCD tunnel address per subscription.
  Copying it does not create independent concurrent sessions.
* **Proxies and Hysteria 2:** separate subscriptions have separate
  credentials; shared configs share the same quota and cutoff behavior.

Nodes also collect direct source-IP access windows where a core exposes client
addresses (native proxies, OpenVPN status, WireGuard/AmneziaWG peer dumps, and
Hysteria 2 auth). Windows are spooled locally in `state/observations.db`,
uploaded as durable batches, and acknowledged only after the panel queues them.
They are evidence only: no automatic freeze or limit is applied. Protocols
without source-address reporting emit usage metering only and no IP windows.
See [`observability.md`](observability.md).

---

## 5. Connection and reconnection

The node dials the panel over mTLS, presents its client certificate and bearer
token, and runs the control loop:

- receives assignments, snapshots, and the panel-owned desired inbound set;
- applies throttling/blocking decisions and renders protocol configs;
- reports usage;
- reconnects with backoff after a panel restart or network failure;
- writes `state/sheed-node.pid` and removes it on graceful shutdown.

The node keeps its last applied state while disconnected. A panel restart does
not stop existing user traffic; the node reconnects and resynchronizes.

---

## 6. Current scope

Implemented now:

- node directory/config/token lifecycle;
- certificate fingerprint display and issuance helper on the panel;
- mTLS connection to the panel;
- the existing sequenced assignment/snapshot/report loop;
- pid/status/shutdown handling;
- logging of throttle/assignment changes;
- panel-owned data-plane inbounds and per-subscription credentials;
- desired-inbound replay and live updates over the control protocol;
- generation-tagged desired-state persistence and last-good state loading;
- WireGuard projection from panel settings/credentials into an atomic config;
- optional in-place install with `wg-quick up` / `wg syncconf`;
- node executor with targeted fwmark rules, outbound tables, blackhole routing,
  nftables source-IP marks, rollback, scoped conntrack cleanup, and status;
- incremental WireGuard and AmneziaWG peer updates without restarting unrelated peers;
- OpenVPN server config, username/password auth, CCD assignment, `ccd-exclusive`,
  and per-user management-interface kills;
- accel-ppp raw L2TP config, chap-secrets, PPP address assignment, reload, and
  `accel-cmd terminate username` per-user session kills;
- L2TP/IPsec and IKEv2 swanctl config rendering with stable per-user connection
  names and `swanctl --terminate --ike` kills;
- disabled/removed tunnel source marks with a ten-minute fail-closed retirement;
- reusable core process supervisor with health checks and log files;
- `config`/`status` reporting for the data plane and last-good generation.

Next:

- the ingress → kernel routing → egress executor, starting with outbound entities,
  stable subscription marks, and the kernel policy router;
- supervised core processes and hot per-user updates for WireGuard,
  AmneziaWG, OpenVPN, L2TP, and IKEv2;
- desired-state acknowledgement, native usage meters, and relay/forward tasks.

## 6.1 Preflight before restart

Before replacing the binary or restarting the service, run the new binary
against the existing configuration:

```bash
sheed-node -C /srv/sheed/node check
sheed-node -C /srv/sheed/node check --json
```

The check validates the config schema, token/key permissions, certificates,
core binaries, directories, last-good state, executor status, and kernel
access without changing the data plane. `scripts/deploy-node.sh` runs it and
restores the previous binary automatically if the service does not come back.

## 7. Engine verification

Generated configs can be checked against real engines on a build or test host:

```bash
scripts/verify-node-engines.sh \
  --wg-quick /usr/bin/wg-quick \
  --awg-quick /opt/sheed-node/bin/awg-quick \
  --openvpn /opt/sheed-node/bin/openvpn \
  --accel-pppd /opt/sheed-node/sbin/accel-pppd \
  --accel-cmd /opt/sheed-node/bin/accel-cmd
```

The checks currently cover:

- WireGuard `wg-quick strip`
- AmneziaWG `awg-quick strip`
- OpenVPN config startup with a null TUN device
- accel-ppp config/module startup and `accel-cmd show stat`

Kernel routing, accounting, and shaping have a privileged harness:

```bash
sudo scripts/verify-kernel-live.sh
```

It creates a throwaway network namespace, applies `KernelRouter`,
`KernelAccounting`, and `KernelShaper` to a test interface, reads the counters,
and tears everything down. It also applies a policy with a deliberately broken
AmneziaWG renderer and asserts the kernel still installs the user's route
instead of fail-closing it. This covers the regression where one failing
protocol blackholed every tunnel user. The harness needs working `nft`/`tc`
netlink support and the netfilter/`clsact` kernel modules. CI runs it in the
`kernel` job, runs the real WireGuard/OpenVPN engine checks in the `engines`
job, loads the generated swanctl config into a real `charon` in the
`strongswan` job, and builds/loads accel-ppp in the `accel-ppp` job. Real L2TP
sessions still need a host with the L2TP/PPP kernel modules.

The full checklist and acceptance criteria are in
[`../TODO.md`](../TODO.md), starting with the panel contracts and the
`NodeExecutor`/`KernelRouter` skeleton.

The node intentionally does not depend on `sheed-master`, `sheed-store`,
`sheed-api`, `axum`, or `sqlx`. It shares only the control protocol and
transport crates.

---

## 7. Security

- mTLS client certificate signed by the node CA.
- Per-node bearer token stored as a hash on the panel.
- Certificate fingerprint pinned on the panel.
- Revocation is a panel-side node record change; the node is rejected at the
  next `Hello`.
- The node has no inbound panel API. Only the outbound control connection.
- The node token file and private key are mode `0600`.

## Fail-closed policy application

If a policy cannot be applied, the node must not keep running the previous,
possibly more permissive plan. On any apply failure it immediately re-applies
the last good kernel state with every known mark pointed at the blackhole
table, keeping the installed source marks so packets are still marked and then
dropped. The executor status records `fail-closed applied` (or
`fail-closed failed` when even that apply fails) and the node reports the error
in its `NodeState` acknowledgement.

The failed policy is retried every 30 seconds from the metrics tick until it
applies, so a transient `nft`/`ip` error does not leave the node blackholed
until the panel happens to resend.

## Cores are built-in capabilities

Protocol cores (WireGuard, AmneziaWG, OpenVPN, accel-ppp, strongSwan) are
capabilities the node image provides, not user-managed services.
Admins configure inbounds and outbounds through the panel; nobody installs,
enables, or restarts a core directly. The panel only ever sees core kinds, and
the node reports which ones are available in its capability acknowledgement.

The last-good desired state written to `state/desired-state.json` contains only
subscription ids and enabled flags — never credentials or keys — so it can be
replayed after a restart without persisting secrets on disk.

## OpenVPN certificates

The panel owns the OpenVPN trust domain. On `inbounds.import` for an OpenVPN
inbound it creates the instance CA (`certs/openvpn-ca.crt`/`.key`) on first use,
issues the server certificate, and injects `ca_pem`, `cert_pem`, `key_pem`, and
`client_cert: true` into the settings. The node writes that material to
`state/openvpn-*.crt|key` and renders `verify-client-cert require`; certificate
files never leave the panel and node.

Applying a template with an OpenVPN inbound provisions `username`, `password`,
and a client certificate issued with the username as common name. The public
subscription URL renders an `.ovpn` profile with the CA and client certificate
embedded.
