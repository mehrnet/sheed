# Portable node bundles

`scripts/build-node-bundle.py` builds a self-contained `sheed-node` workstation
for Linux. The bundle contains the node agent, static core binaries, an offline
installer, a systemd unit, and a config template.

Downloads happen only on the build machine. The resulting `.tar.gz` does not
fetch packages or binaries during installation or at runtime. The node still
connects to its panel; that is the only network dependency.

## Core matrix

| Core | Source | Status |
|---|---|---|
| `xray` | `mehrnet/static-builds` release, checksum verified | ready |
| `openvpn` | `mehrnet/static-builds` release, checksum verified | ready |
| `amneziawg-tools` | `mehrnet/static-builds` release, checksum verified | ready |
| `wireguard-tools` | upstream source, Alpine/musl static build | ready |
| `halfmt` | `MehrWizard/halfmt` source, Rust musl build | ready |
| `l2tp` | xl2tpd + pppd + strongSwan | pending |

L2TP/IPsec is deliberately marked pending. A static userland recipe is not
pinned yet, and the host kernel still needs its L2TP/IPsec modules. Those
modules cannot be shipped inside a portable tar.

## Build

Requirements on the build machine:

- Rust with the target's musl standard library
- `musl-tools` (native musl compiler)
- Docker (for the `wireguard-tools` Alpine build)
- `git`, `python3`

```sh
rustup target add x86_64-unknown-linux-musl
python3 scripts/build-node-bundle.py \
  --target linux-amd64 \
  --cores all \
  --allow-pending \
  --out-dir dist
```

The output is:

```text
dist/sheed-node-<version>-linux-<arch>.tar.gz
```

`--core-dir DIR` uses prebuilt binaries instead of downloading/building. This
is useful for an air-gapped build workstation. `--cores xray,openvpn` limits
the bundle.

## Offline install

```sh
tar xzf sheed-node-<version>-linux-<arch>.tar.gz
cd sheed-node-<version>-linux-<arch>
sudo ./install.sh --prefix /opt/sheed-node --config /etc/sheed-node --systemd
```

For a node already prepared on the panel, pass its directory:

```sh
sudo ./install.sh --node-dir /media/usb/node-5
```

The installer copies config, token, and certificates; it never contacts the
network. `SHA256SUMS` covers the whole installed bundle.

## CI

`.github/workflows/node-bundle.yml` builds amd64 and arm64 bundles on
`workflow_dispatch` and on `node-v*` tags, verifies their checksums, uploads
artifacts, and attaches tagged builds to the GitHub release.

## Notes

- Static-builds assets are verified against their published `checksums.txt`.
- Source-built cores record their git revision in `manifest.json`.
- `wg-quick`/`awg-quick` need host `ip`; kernel routing needs host `ip` and
  `nft`.
- WireGuard and AmneziaWG are kernel-only. The bundle does not ship
  `wireguard-go` or `amneziawg-go`.
- The host must provide the `wireguard` kernel module. AmneziaWG requires the
  out-of-tree `amneziawg` module, which is not in standard Debian/Ubuntu
  repositories; it needs a DKMS or vendor module package.
- L2TP/IPsec and IKEv2 still require their host kernel modules and cannot be
  made userspace-portable.
