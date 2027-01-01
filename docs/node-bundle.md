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
| `openvpn` | `mehrnet/static-builds` release, checksum verified | ready |
| `amneziawg-tools` | `mehrnet/static-builds` release, checksum verified | ready |
| `wireguard-tools` | upstream source, Alpine/musl static build | ready |
| `shadowsocks-go` | pinned upstream release, checksum verified | ready |
| `hysteria2` | pinned upstream binary, hashes.txt verified | ready |
| `trojan-go-fork` | pinned community fork V2026.12.06, SHA-256 pinned | ready (amd64; arm64 needs a source build) |
| `xray` | pinned Xray-core v26.12.31, SHA-256 pinned | ready (Xray-engine protocols, TCP/WS/HTTPUpgrade/gRPC/XHTTP/XDrive/QUIC/KCP/H2/H3, TLS/REALITY, FinalMask, mux) |
| `iproute2` | Alpine static build, `ip` | ready |
| `nftables` | Alpine static build, `nft` | ready |
| `conntrack-tools` | Alpine static build, `conntrack` | ready |
| `l2tp` | accel-ppp + strongSwan | ready (host kernel modules required) |

L2TP/IPsec ships a static userland, but the host kernel still needs its
L2TP/IPsec modules. Those modules cannot be shipped inside a portable tar,
so L2TP nodes remain host-kernel dependent.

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
is useful for an air-gapped build workstation. `--cores openvpn,amneziawg-tools` limits
the bundle.

## Offline install

```sh
tar xzf sheed-node-<version>-linux-<arch>.tar.gz
cd sheed-node-<version>-linux-<arch>
sudo ./install.sh   --prefix /opt/sheed-node   --config /etc/sheed-node   --kind wireguard   --systemd
```

`--kind` controls the kernel-module preflight: `wireguard`, `amneziawg`,
`openvpn`, `l2tp`, `ikev2`, or `none`.

If kernel packages are missing, `install.sh` tries the normal package manager.
On failure it offers `mirror.sh` and a retry:

```sh
sudo ./install.sh ... --auto-mirror
```

`--allow-stale` permits expired apt metadata for a mirror fallback; signature
verification is still required. `--skip-kernel-check` is available for
host administrators who manage kernel modules themselves.

For a node already prepared on the panel, pass its directory:

```sh
sudo ./install.sh --node-dir /media/usb/node-5
```

The installer copies config, token, and certificates; it never contacts the
network. `SHA256SUMS` covers the whole installed bundle.

## Kernel dependencies and mirror fallback

The bundle does **not** include kernel modules. `install.sh` checks the modules
needed by the selected kind and asks the host package manager to install the
matching kernel package.

`scripts/mirror.sh` selects a mirror by checking:

- `InRelease`/`Release` reachability and freshness
- required package availability in `Packages.gz`/`Packages.xz`
- latency

Example:

```sh
./scripts/mirror.sh   --packages "linux-modules-$(uname -r),linux-modules-extra-$(uname -r)"   --write-sources /tmp/sheed-sources.list
```

The mirror matrix is in `data/mirrors.tsv` and `data/releases.tsv`. It is
shipped with the bundle and can be regenerated from Mirava/official sources in
later releases.

Stale mirrors are rejected by default. `--allow-stale` permits expired
`Valid-Until` metadata, but does not disable package signatures.

## Signed bundles

Every bundle ships `SHA256SUMS`; the installer verifies it before copying
anything. To prove authenticity rather than only integrity, sign the checksum
file:

```bash
python3 scripts/build-node-bundle.py --cores all \
  --sign-key /secure/bundle-signing-key.pem
```

This writes `SHA256SUMS.sig` with `openssl dgst -sha256 -sign`. A signed bundle
installs only when the matching public key is supplied:

```bash
SHEED_BUNDLE_PUBKEY=/secure/bundle-signing-key.pub ./install.sh --systemd
# or
./install.sh --pubkey /secure/bundle-signing-key.pub
```

The installer fails with a distinct message when the checksum is wrong, when the
bundle is signed but no key was given, and when the signature does not verify.
`SHEED_BUNDLE_SIGNING_KEY` in CI enables signing; without it bundles are built
unsigned.

## CI

`.github/workflows/node-bundle.yml` builds amd64 and arm64 bundles on
`workflow_dispatch` and on `node-v*` tags, verifies their checksums, signs them
when `SHEED_BUNDLE_SIGNING_KEY` is set, uploads artifacts, and attaches tagged
builds to the GitHub release.

## Notes

- Static-builds assets are verified against their published `checksums.txt`.
- Source-built cores are pinned to a commit or tag in `packaging/cores.json`;
  the build refuses moving branch refs. The resolved short commit is recorded in
  `manifest.json`.
- Core logs are capped by `packaging/node/logrotate/sheed-node` at 100 MB and
  checked every five minutes by `sheed-node-logrotate.timer`. The bundled
  Shadowsocks core runs at `error` level; its UDP warning loop can otherwise
  produce hundreds of megabytes per minute.
- The bundle ships static `ip`, `nft`, and `conntrack`. The node's systemd
  unit puts the bundle `bin/` first on `PATH`, so kernel routing uses the
  bundled tools; the host tools are a fallback when a binary is absent.
- WireGuard and AmneziaWG are kernel-only. The bundle does not ship
  `wireguard-go` or `amneziawg-go`.
- The host must provide the `wireguard` kernel module. AmneziaWG requires the
  out-of-tree `amneziawg` module, which is not in standard Debian/Ubuntu
  repositories. Install it with `scripts/install-amneziawg-module.sh --rev
  <commit>`, which uses DKMS when available and otherwise builds the module from
  the repository's `src/` tree directly against the running kernel; branches are
  refused so the build is reproducible.
- L2TP/IPsec and IKEv2 still require their host kernel modules and cannot be
  made userspace-portable.
