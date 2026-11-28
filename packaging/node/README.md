# sheed-node portable bundle

This bundle is self-contained. Installation and runtime do not download
packages or core binaries.

## Contents

```text
bin/sheed-node          node agent
bin/sheed-openvpn-auth  OpenVPN username/password helper
bin/openvpn             OpenVPN
bin/wg, bin/wg-quick    WireGuard tools
bin/awg, bin/awg-quick  AmneziaWG tools
bin/halfmt              MTProto proxy (pinned upstream + per-user SO_MARK patch)
bin/shadowsocks-go      Shared-port Shadowsocks 2022 with per-user stats and kick
bin/hysteria           Hysteria 2 multi-user server with traffic stats
bin/ip                  Static iproute2 ip (kernel routing)
bin/nft                 Static nftables (kernel routing)
bin/conntrack           Static conntrack CLI (NAT/flow inspection)
# proxy: SOCKS5/HTTP/mixed listeners are built into sheed-node
bin/accel-pppd          L2TP/PPP daemon (portable musl tree)
bin/accel-cmd           accel-ppp CLI
bin/charon              strongSwan IKE daemon (portable musl tree)
bin/swanctl             strongSwan VICI CLI
lib/ipsec/              strongSwan libcharon/libstrongswan/libvici
lib/accel-ppp/          accel-ppp plugins and libtriton
lib/ld-musl-*.so.1      bundled musl loader for accel-ppp
share/accel-ppp/        L2TP/PPP dictionaries
etc/sheed-node.toml     example config
systemd/                service template
scripts/mirror.sh       package-aware mirror selector
data/                   distro/release and mirror matrix
install.sh              offline installer with kernel preflight
manifest.json           versions and checksums
SHA256SUMS              bundle checksums
```

The halfmt build applies `packaging/patches/halfmt-user-marks.patch` to the
pinned upstream commit. It adds `access.user_marks` and sets `SO_MARK` on
upstream sockets so MTProto follows the same per-subscription kernel routes as
other cores.

The OpenVPN build is compiled from v2.7.9 source with the management interface
enabled (the generic static build disables it). The node uses a loopback
management socket to kill one client by common name; plugins, debug, and DCO
remain disabled.

The shadowsocks-go build applies
`packaging/patches/shadowsocks-go-kick.patch`. It tracks live TCP and UDP
sessions per username and adds `POST /servers/{server}/kick` to the local
management API, so the node can cut off one subscription without restarting the
shared server.

Raw L2TP ships the accel-ppp userspace tree; L2TP/IPsec and IKEv2 ship the
portable strongSwan `charon`/`swanctl` tree. Live L2TP sessions still need
the host `l2tp_ppp`, `pppol2tp`, `l2tp_netlink`, `ppp_generic`, and `xfrm`
kernel modules; `install.sh` preflights them.

## Install

```sh
tar xzf sheed-node-<version>-linux-<arch>.tar.gz
cd sheed-node-<version>-linux-<arch>
sudo ./install.sh --prefix /opt/sheed-node --config /etc/sheed-node --systemd
```

For a fully prepared node, pass the directory created on the panel:

```sh
sudo ./install.sh --node-dir /media/usb/node-5
```

The installer copies the prepared config, token, and certificates. It never
contacts the network for userspace files. Kernel packages, when missing, use
the host package manager and the optional mirror fallback. The node still needs
its normal panel connection.

## Verify

```sh
sha256sum -c SHA256SUMS
```

## Notes

- WireGuard requires the host `wireguard` kernel module. There is no
  userspace fallback in this bundle.
- AmneziaWG requires the out-of-tree `amneziawg` kernel module. There is no
  userspace fallback in this bundle.
- Kernel routing requires `CAP_NET_ADMIN`. The bundle's `bin/` is first on
  `PATH`, so it uses the bundled static `ip`, `nft`, and `conntrack`; host
  tools are only a fallback when a bundled binary is missing.
- L2TP/IPsec cannot bundle kernel modules; those remain a host prerequisite.
