#!/usr/bin/env python3
"""Build a portable, offline sheed-node workstation bundle.

The bundle contains sheed-node, static core binaries, an offline installer,
systemd unit, and a config template. Core downloads happen on the build
machine only; the resulting tar.gz has no network dependencies at install or
runtime (apart from the panel connection itself).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / "packaging"
TARGETS = {
    "linux-amd64": ("x86_64-unknown-linux-musl", "amd64"),
    "linux-arm64": ("aarch64-unknown-linux-musl", "arm64"),
}


def log(message: str) -> None:
    print(f"==> {message}", flush=True)


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    log(" ".join(str(part) for part in cmd))
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, destination: Path) -> Path:
    if destination.exists():
        return destination
    destination.parent.mkdir(parents=True, exist_ok=True)
    log(f"download {url}")
    with urllib.request.urlopen(url, timeout=120) as response, destination.open("wb") as handle:
        shutil.copyfileobj(response, handle)
    return destination


def release_checksums(base: str, tag: str, cache: Path) -> dict[str, str]:
    url = f"{base}/{tag}/checksums.txt"
    path = download(url, cache / tag / "checksums.txt")
    checksums: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        match = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if match:
            checksums[match.group(2).strip()] = match.group(1).lower()
    return checksums


BRANCH_REFS = {"master", "main", "HEAD", "develop", "trunk"}


def require_pinned_ref(core_name: str, ref: str) -> None:
    """Source builds must pin a commit or tag, never a moving branch."""
    if ref in BRANCH_REFS:
        fail(
            f"core {core_name} uses moving branch '{ref}'; "
            "pin a commit or tag in packaging/cores.json"
        )


def clone(repo: str, ref: str, destination: Path) -> Path:
    if destination.exists():
        return destination
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        run(["git", "clone", "--depth", "1", "--branch", ref, repo, str(destination)])
    except subprocess.CalledProcessError:
        shutil.rmtree(destination, ignore_errors=True)
        run(["git", "clone", repo, str(destination)])
        run(["git", "checkout", ref], cwd=destination)
    return destination


def apply_patches(repo_dir: Path, patches: list[str]) -> None:
    for patch in patches:
        patch_path = PACKAGING / patch
        if not patch_path.exists():
            fail(f"missing core patch {patch_path}")
        applied = subprocess.run(
            ["git", "apply", "--reverse", "--check", str(patch_path)],
            cwd=repo_dir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if applied.returncode == 0:
            continue
        run(["git", "apply", str(patch_path)], cwd=repo_dir)


def git_version(repo_dir: Path) -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "--short=12", "HEAD"], cwd=repo_dir, text=True
    ).strip()


def copy_executable(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    destination.chmod(destination.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def extract_release(
    core_name: str,
    core: dict,
    arch: str,
    base: str,
    cache: Path,
    bin_dir: Path,
) -> dict:
    tag = core["tag"]
    asset = core["assets"][arch]
    checksums = release_checksums(base, tag, cache)
    expected = checksums.get(asset)
    if not expected:
        fail(f"checksums.txt for {tag} does not contain {asset}")
    archive = download(f"{base}/{tag}/{asset}", cache / tag / asset)
    actual = sha256(archive)
    if actual != expected:
        fail(f"checksum mismatch for {asset}: {actual} != {expected}")
    with tempfile.TemporaryDirectory() as temp:
        temp_dir = Path(temp)
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(temp_dir, filter="data")
        if core.get("tree"):
            bundle_root = bin_dir.parent
            for subdir in core.get("tree_paths", ["bin", "lib"]):
                source = temp_dir / subdir
                if not source.exists():
                    fail(f"{asset} does not contain {subdir}/")
                shutil.copytree(source, bundle_root / subdir, dirs_exist_ok=True)
            copied = list(core["binaries"])
        else:
            copied = []
            for binary in core_binaries(core, arch):
                matches = [path for path in temp_dir.rglob(binary) if path.is_file()]
                if not matches:
                    fail(f"{asset} does not contain {binary}")
                destination = install_name(core, binary)
                copy_executable(matches[0], bin_dir / destination)
                copied.append(destination)
    return {
        "kind": "release",
        "version": core["version"],
        "tag": tag,
        "asset": asset,
        "sha256": expected,
        "binaries": copied,
    }



def extract_archive(archive: Path, destination: Path) -> None:
    """Extract a .tar.gz or .tar.zst release archive."""
    if archive.name.endswith(".tar.zst"):
        try:
            import zstandard  # type: ignore
        except ImportError:
            run(["tar", "--zstd", "-xf", str(archive), "-C", str(destination)])
            return
        with archive.open("rb") as raw:
            reader = zstandard.ZstdDecompressor().stream_reader(raw)
            with reader, tarfile.open(fileobj=reader, mode="r|") as tar:
                tar.extractall(destination, filter="data")
        return
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(destination, filter="data")


def core_binaries(core: dict, arch: str) -> list[str]:
    by_arch = core.get("binaries_by_arch", {})
    return list(by_arch.get(arch, core.get("binaries", [])))


def install_name(core: dict, binary: str) -> str:
    return core.get("install_as", binary)


def github_release(core_name: str, core: dict, arch: str, cache: Path, bin_dir: Path) -> dict:
    tag = core["tag"]
    asset = core["assets"][arch]
    base = (
        f"https://github.com/{core['repo']}/releases/download/"
        f"{urllib.parse.quote(tag, safe='')}"
    )
    archive = download(
        f"{base}/{asset}", cache / core["repo"].replace("/", "_") / tag / asset
    )
    expected = core.get("sha256", {}).get(arch)
    if not expected:
        fail(f"core {core_name} needs sha256.{arch} for {asset}")
    actual = sha256(archive)
    if actual != expected:
        fail(f"checksum mismatch for {asset}: {actual} != {expected}")
    copied = []
    with tempfile.TemporaryDirectory() as temp:
        temp_dir = Path(temp)
        extract_archive(archive, temp_dir)
        for binary in core_binaries(core, arch):
            matches = [path for path in temp_dir.rglob(binary) if path.is_file()]
            if not matches:
                fail(f"{asset} does not contain {binary}")
            destination = install_name(core, binary)
            copy_executable(matches[0], bin_dir / destination)
            copied.append(destination)
    return {
        "kind": "github-release",
        "version": core["version"],
        "tag": tag,
        "asset": asset,
        "sha256": expected,
        "binaries": copied,
    }


def github_binary(core_name: str, core: dict, arch: str, cache: Path, bin_dir: Path) -> dict:
    tag = core["tag"]
    asset = core["assets"][arch]
    base = (
        f"https://github.com/{core['repo']}/releases/download/"
        f"{urllib.parse.quote(tag, safe='')}"
    )
    cache_dir = cache / core["repo"].replace("/", "_") / tag
    binary = download(f"{base}/{asset}", cache_dir / asset)
    hashes_name = core.get("hashes", "hashes.txt")
    hashes = download(f"{base}/{hashes_name}", cache_dir / hashes_name)
    expected = None
    for line in hashes.read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and Path(parts[1]).name == asset:
            expected = parts[0].lower()
            break
    if not expected:
        fail(f"{hashes.name} for {tag} does not contain {asset}")
    actual = sha256(binary)
    if actual != expected:
        fail(f"checksum mismatch for {asset}: {actual} != {expected}")
    copy_executable(binary, bin_dir / core["binary"])
    return {
        "kind": "github-binary",
        "version": core["version"],
        "tag": tag,
        "asset": asset,
        "sha256": expected,
        "binaries": [core["binary"]],
    }

def core_dir_files(core: dict, core_dir: Path, bin_dir: Path) -> dict:
    binaries = list(core.get("binaries", []))
    if "binary" in core:
        binaries.append(core["binary"])
    if "install_as" in core:
        binaries.append(core["install_as"])
    copied = []
    for binary in binaries:
        source = core_dir / Path(binary).name
        if not source.exists():
            fail(f"core-dir is missing {source.name}")
        copy_executable(source, bin_dir / Path(binary).name)
        copied.append(Path(binary).name)
    if "extra_files" in core:
        for destination in core["extra_files"].values():
            source = core_dir / Path(destination).name
            if not source.exists():
                fail(f"core-dir is missing {source.name}")
            copy_executable(source, bin_dir / Path(destination).name)
            copied.append(Path(destination).name)
    return {
        "kind": core["kind"],
        "version": core.get("version", "prebuilt"),
        "sha256": None,
        "binaries": sorted(set(copied)),
    }


def github_zip(core_name: str, core: dict, arch: str, cache: Path, bin_dir: Path) -> dict:
    tag = core["tag"]
    asset = core["assets"][arch]
    base = (
        f"https://github.com/{core['repo']}/releases/download/"
        f"{urllib.parse.quote(tag, safe='')}"
    )
    cache_dir = cache / core["repo"].replace("/", "_") / tag
    archive = download(f"{base}/{asset}", cache_dir / asset)
    expected = core.get("sha256_by_arch", {}).get(arch)
    if expected:
        actual = sha256(archive)
        if actual != expected.lower():
            fail(f"checksum mismatch for {asset}: {actual} != {expected}")
    extract_dir = cache_dir / f"extract-{arch}"
    shutil.rmtree(extract_dir, ignore_errors=True)
    extract_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(extract_dir)
    binary = extract_dir / Path(core["binary"]).name
    if not binary.exists():
        fail(f"zip {asset} does not contain {core['binary']}")
    install_as = core.get("install_as", binary.name)
    copy_executable(binary, bin_dir / install_as)
    return {
        "kind": "github-zip",
        "version": core.get("version", tag),
        "tag": tag,
        "asset": asset,
        "sha256": expected,
        "binaries": [install_as],
    }

def build_git_make(core_name: str, core: dict, arch: str, cache: Path, bin_dir: Path) -> dict:
    repo_dir = clone(core["repo"], core["ref"], cache / "src" / core_name)
    apply_patches(repo_dir, core.get("patches", []))
    version = git_version(repo_dir)
    cc = os.environ.get(
        "CC",
        "musl-gcc" if arch == "amd64" else "aarch64-linux-musl-gcc",
    )
    env = os.environ.copy()
    env["CC"] = cc
    env.setdefault("LDFLAGS", "-static")
    run(
        [
            "make",
            "-C",
            core["make_dir"],
            core["make_target"],
            f"CC={cc}",
            "LDFLAGS=-static",
        ],
        cwd=repo_dir,
        env=env,
    )
    binary = repo_dir / core["binary"]
    copy_executable(binary, bin_dir / binary.name)
    copied = [binary.name]
    for source, destination in core.get("extra_files", {}).items():
        copy_executable(repo_dir / source, bin_dir / destination)
        copied.append(destination)
    return {
        "kind": "git-make",
        "version": version,
        "sha256": None,
        "binaries": copied,
    }


def build_alpine_make(core_name: str, core: dict, arch: str, cache: Path, bin_dir: Path) -> dict:
    repo_dir = clone(core["repo"], core["ref"], cache / "src" / core_name)
    apply_patches(repo_dir, core.get("patches", []))
    version = git_version(repo_dir)
    platform = "linux/amd64" if arch == "amd64" else "linux/arm64"
    packages = " ".join(core.get("packages", []))
    script = (
        f"apk add --no-cache {packages} >/dev/null && "
        f"make -C {core['make_dir']} {core['make_target']} LDFLAGS=-static"
    )
    run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            platform,
            "-v",
            f"{repo_dir}:/src",
            "-w",
            "/src",
            core["image"],
            "sh",
            "-c",
            script,
        ]
    )
    binary = repo_dir / core["binary"]
    copy_executable(binary, bin_dir / binary.name)
    copied = [binary.name]
    for source, destination in core.get("extra_files", {}).items():
        copy_executable(repo_dir / source, bin_dir / destination)
        copied.append(destination)
    return {
        "kind": "alpine-make",
        "version": version,
        "sha256": None,
        "binaries": copied,
    }


def build_alpine_script(
    core_name: str, core: dict, arch: str, cache: Path, bin_dir: Path
) -> dict:
    repo_dir = clone(core["repo"], core["ref"], cache / "src" / core_name)
    apply_patches(repo_dir, core.get("patches", []))
    version = git_version(repo_dir)
    platform = "linux/amd64" if arch == "amd64" else "linux/arm64"
    run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            platform,
            "-v",
            f"{repo_dir}:/src",
            "-w",
            "/src",
            core["image"],
            "sh",
            "-c",
            core["script"],
        ]
    )
    binary = repo_dir / core["binary"]
    copy_executable(binary, bin_dir / binary.name)
    return {
        "kind": "alpine-script",
        "version": version,
        "sha256": None,
        "binaries": [binary.name],
    }


def build_git_cargo(
    core_name: str,
    core: dict,
    rust_target: str,
    cache: Path,
    bin_dir: Path,
) -> dict:
    repo_dir = clone(core["repo"], core["ref"], cache / "src" / core_name)
    apply_patches(repo_dir, core.get("patches", []))
    version = git_version(repo_dir)
    target_dir = cache / "target" / core_name
    run(
        [
            "cargo",
            "build",
            "--release",
            "--target",
            rust_target,
            "--target-dir",
            str(target_dir),
        ],
        cwd=repo_dir,
    )
    binary = target_dir / rust_target / "release" / core["binary"]
    install_as = core.get("install_as", core["binary"])
    copy_executable(binary, bin_dir / install_as)
    return {
        "kind": "git-cargo",
        "version": version,
        "sha256": None,
        "binaries": [install_as],
    }


def detect_target() -> str:
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        return "linux-amd64"
    if machine in {"aarch64", "arm64"}:
        return "linux-arm64"
    fail(f"unsupported host architecture {machine}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=detect_target(), choices=sorted(TARGETS))
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--out-dir", default=str(ROOT / "dist"))
    parser.add_argument("--cores", default="all")
    parser.add_argument("--node-bin", type=Path)
    parser.add_argument("--skip-node-build", action="store_true")
    parser.add_argument("--core-dir", type=Path, help="prebuilt binaries, no downloads")
    parser.add_argument("--cache", type=Path, default=ROOT / "build" / "core-cache")
    parser.add_argument(
        "--allow-pending",
        action="store_true",
        help="continue when a selected core is marked pending",
    )
    parser.add_argument(
        "--sign-key",
        type=Path,
        help="PEM private key used to sign SHA256SUMS (openssl dgst)",
    )
    args = parser.parse_args()

    manifest = json.loads((PACKAGING / "cores.json").read_text())
    rust_target, arch = TARGETS[args.target]
    cores = manifest["cores"]
    if args.cores == "all":
        selected = [name for name, core in cores.items() if core.get("status") == "ready"]
        pending = [name for name, core in cores.items() if core.get("status") != "ready"]
        if pending:
            message = f"pending cores not bundled: {', '.join(pending)}"
            if not args.allow_pending:
                log(f"warning: {message} (use --allow-pending to silence)")
    else:
        selected = [name.strip() for name in args.cores.split(",") if name.strip()]
        for name in selected:
            if name not in cores:
                fail(f"unknown core {name}")

    bundle_name = f"sheed-node-{args.version}-{args.target}"
    bundle = Path(args.out_dir) / bundle_name
    if bundle.exists():
        shutil.rmtree(bundle)
    bin_dir = bundle / "bin"
    bin_dir.mkdir(parents=True)

    if not args.skip_node_build:
        run(
            [
                "cargo",
                "build",
                "--release",
                "-p",
                "sheed-node",
                "--target",
                rust_target,
            ],
            cwd=ROOT,
        )
        release_dir = ROOT / "target" / rust_target / "release"
        copy_executable(release_dir / "sheed-node", bin_dir / "sheed-node")
        helper = release_dir / "sheed-openvpn-auth"
        if helper.exists():
            copy_executable(helper, bin_dir / "sheed-openvpn-auth")
    elif args.node_bin:
        copy_executable(args.node_bin, bin_dir / "sheed-node")
        helper = args.node_bin.parent / "sheed-openvpn-auth"
        if helper.exists():
            copy_executable(helper, bin_dir / "sheed-openvpn-auth")
    else:
        fail("--skip-node-build requires --node-bin")

    core_manifest: dict[str, dict] = {}
    for name in selected:
        core = cores[name]
        if arch not in core.get("architectures", [arch]):
            log(f"skipping core {name} for {arch}")
            continue
        if core.get("status") != "ready":
            message = core.get("note", "core is not ready")
            if args.allow_pending:
                log(f"skipping pending core {name}: {message}")
                continue
            fail(f"core {name} is pending: {message}")
        log(f"bundling core {name}")
        if args.core_dir:
            info = core_dir_files(core, args.core_dir, bin_dir)
        elif core["kind"] == "release":
            info = extract_release(name, core, arch, manifest["static_builds"], args.cache, bin_dir)
        elif core["kind"] == "github-release":
            info = github_release(name, core, arch, args.cache, bin_dir)
        elif core["kind"] == "github-binary":
            info = github_binary(name, core, arch, args.cache, bin_dir)
        elif core["kind"] == "github-zip":
            info = github_zip(name, core, arch, args.cache, bin_dir)
        elif core["kind"] == "alpine-script":
            info = build_alpine_script(name, core, arch, args.cache, bin_dir)
        elif core["kind"] == "git-make":
            info = build_git_make(name, core, arch, args.cache, bin_dir)
        elif core["kind"] == "alpine-make":
            require_pinned_ref(name, core["ref"])
            info = build_alpine_make(name, core, arch, args.cache, bin_dir)
        elif core["kind"] == "git-cargo":
            require_pinned_ref(name, core["ref"])
            info = build_git_cargo(name, core, rust_target, args.cache, bin_dir)
        else:
            fail(f"unsupported core kind {core['kind']}")
        core_manifest[name] = info

    shutil.copytree(PACKAGING / "node", bundle, dirs_exist_ok=True)
    (bundle / "share").mkdir(exist_ok=True)
    metadata = {
        "schema": 1,
        "bundle": bundle_name,
        "version": args.version,
        "target": args.target,
        "rust_target": rust_target,
        "built_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "cores": core_manifest,
        "pending_cores": {
            name: core.get("note", "") for name, core in cores.items() if core.get("status") != "ready"
        },
    }
    (bundle / "manifest.json").write_text(json.dumps(metadata, indent=2) + "\n")
    (bundle / "etc" / "sheed-node.toml").chmod(0o644)

    checksums = []
    for path in sorted(bundle.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            checksums.append(f"{sha256(path)}  {path.relative_to(bundle)}")
    (bundle / "SHA256SUMS").write_text("\n".join(checksums) + "\n")
    if args.sign_key:
        sign_key = args.sign_key.resolve()
        if not sign_key.is_file():
            fail(f"signing key not found: {sign_key}")
        signature = bundle / "SHA256SUMS.sig"
        subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-sign",
                str(sign_key),
                "-out",
                str(signature),
                str(bundle / "SHA256SUMS"),
            ],
            check=True,
        )
        log(f"signed SHA256SUMS with {sign_key}")

    archive = Path(args.out_dir) / f"{bundle_name}.tar.gz"
    log(f"creating {archive}")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(bundle, arcname=bundle_name)
    log(f"bundle ready: {archive}")


if __name__ == "__main__":
    main()
