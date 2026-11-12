# sheed-node portable bundle

This bundle is self-contained. Installation and runtime do not download
packages or core binaries.

## Contents

```text
bin/sheed-node          node agent
bin/sheed-openvpn-auth  OpenVPN username/password helper
bin/xray                Xray core
bin/openvpn             OpenVPN
bin/wg, bin/wg-quick    WireGuard tools
bin/awg, bin/awg-quick  AmneziaWG tools
bin/halfmt              MTProto proxy (pinned upstream + per-user SO_MARK patch)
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

L2TP/IPsec is listed as pending in `manifest.json`. Its userspace stack also
depends on host kernel modules; it is not silently omitted.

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
- Xray is started by sheed-node when `data_plane.apply = true`.
- Kernel routing requires `CAP_NET_ADMIN` and the host `ip`/`nft` tools.
- L2TP/IPsec cannot bundle kernel modules; those remain a host prerequisite.
