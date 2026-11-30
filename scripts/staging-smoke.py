#!/usr/bin/env python3
"""End-to-end staging smoke test for one sheed subscription.

The test runs as root on a Linux host with `openvpn`, `awg-quick`, `ip`,
`iptables`, and `curl`. It creates a throwaway network namespace, downloads the
OpenVPN and AmneziaWG profiles from the panel, sends real HTTP traffic through
each tunnel, and verifies that the subscription's remaining quota decreases.

Inputs (environment or flags):
  SHEED_PANEL_URL       panel base URL, for example https://panel.example
  SHEED_API_TOKEN       panel API token with subscriptions.read
  SHEED_SUBSCRIPTION_ID subscription to exercise
  SHEED_NODE_ID          node whose profiles should be tested

Example:
  sudo -E python3 scripts/staging-smoke.py \
    --panel-url http://127.0.0.1:54330 \
    --token "$(cat /srv/sheed/panel/secrets/api.token)" \
    --subscription-id 23 \
    --node-id 01M783FB7DFBMB15CDYXZCNSEP
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

HOST_VETH = "sheed-smoke-h"
CLIENT_VETH = "sheed-smoke-c"
CLIENT_SUBNET = "192.168.251"
TEST_URL = "http://1.1.1.1/"
DEFAULT_PROTOCOLS = ("openvpn", "amneziawg")


def run(args: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, check=True, text=True, **kwargs)


def run_quiet(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def call(panel_url: str, token: str, action: str, body: dict) -> dict:
    request = urllib.request.Request(
        panel_url.rstrip("/") + "/api/v1/actions/" + action,
        data=json.dumps(body).encode(),
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"{action} HTTP {error.code}: {error.read().decode()}") from error


def fetch(panel_url: str, path: str) -> bytes:
    url = panel_url.rstrip("/") + path
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read()


def remaining_bytes(panel_url: str, token: str, subscription_id: int) -> int:
    rows = call(panel_url, token, "subscriptions.list", {"limit": 1000})["subscriptions"]
    for row in rows:
        if row["subscription_id"] == subscription_id:
            return int(row["remaining_bytes"])
    raise RuntimeError(f"subscription {subscription_id} not found")


def find_profile(view: dict, node_id: str) -> dict:
    for package in view.get("packages", []):
        for profile in package.get("profiles", []):
            for endpoint in profile.get("endpoints", []):
                if endpoint.get("node_id") == node_id:
                    return profile
    raise RuntimeError(f"no profile for node {node_id}")


def find_option(profile: dict, protocol: str) -> dict:
    for endpoint in profile.get("endpoints", []):
        for option in endpoint.get("options", []):
            if option.get("protocol") == protocol:
                return option
    raise RuntimeError(f"profile has no {protocol} option")


def http_status(ns: str) -> str:
    return run_quiet(
        [
            "ip",
            "netns",
            "exec",
            ns,
            "curl",
            "-sS",
            "-m",
            "20",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            TEST_URL,
        ]
    ).stdout.strip()


def wait_for_file(pattern: str, path: Path, timeout: float) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists() and pattern in path.read_text(errors="replace"):
            return
        time.sleep(0.5)
    raise RuntimeError(f"timed out waiting for {pattern!r} in {path}")


def configure_awg(source: Path, target: Path) -> None:
    lines = []
    for line in source.read_text().splitlines():
        if line.startswith("DNS ="):
            continue
        if line.startswith("AllowedIPs ="):
            line = "AllowedIPs = 1.1.1.1/32"
        lines.append(line)
    target.write_text("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel-url", default=os.environ.get("SHEED_PANEL_URL", ""))
    parser.add_argument("--token", default=os.environ.get("SHEED_API_TOKEN", ""))
    parser.add_argument(
        "--subscription-id",
        type=int,
        default=int(os.environ.get("SHEED_SUBSCRIPTION_ID", "0")),
    )
    parser.add_argument("--node-id", default=os.environ.get("SHEED_NODE_ID", ""))
    parser.add_argument(
        "--protocols",
        default=os.environ.get("SHEED_SMOKE_PROTOCOLS", ",".join(DEFAULT_PROTOCOLS)),
    )
    parser.add_argument("--namespace", default="sheed-smoke")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument(
        "--openvpn",
        default=os.environ.get("SHEED_OPENVPN_BIN", "")
        or shutil.which("openvpn")
        or "/opt/sheed-node/bin/openvpn",
    )
    parser.add_argument(
        "--awg-quick",
        default=os.environ.get("SHEED_AWG_QUICK_BIN", "")
        or shutil.which("awg-quick")
        or "/opt/sheed-node/bin/awg-quick",
    )
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("staging-smoke must run as root (network namespace + NAT)", file=sys.stderr)
        return 2
    if not args.panel_url or not args.token or not args.subscription_id or not args.node_id:
        print("panel URL, token, subscription id, and node id are required", file=sys.stderr)
        return 2
    protocols = [value.strip() for value in args.protocols.split(",") if value.strip()]
    for tool in ("ip", "iptables", "curl"):
        if shutil.which(tool) is None:
            print(f"missing required tool: {tool}", file=sys.stderr)
            return 2
    if "openvpn" in protocols and not Path(args.openvpn).is_file():
        print(f"missing openvpn binary: {args.openvpn}", file=sys.stderr)
        return 2
    if "amneziawg" in protocols and not Path(args.awg_quick).is_file():
        print(f"missing awg-quick binary: {args.awg_quick}", file=sys.stderr)
        return 2

    channels = call(
        args.panel_url,
        args.token,
        "subscriptions.channels",
        {"subscription_id": args.subscription_id},
    )
    path = urlparse(channels["canonical_url"]).path
    view = json.loads(fetch(args.panel_url, path + "?format=json"))
    profile = find_profile(view, args.node_id)
    endpoint = profile["endpoints"][0]
    node_address = endpoint["address"]

    before = remaining_bytes(args.panel_url, args.token, args.subscription_id)
    print(f"quota before: {before}")

    tmp = Path(tempfile.mkdtemp(prefix="sheed-smoke-"))
    ns = args.namespace
    route = run_quiet(["ip", "route", "get", node_address]).stdout.split()
    egress = route[route.index("dev") + 1] if "dev" in route else "eth0"
    local_target = bool(route) and route[0] == "local"
    ip_forward = run_quiet(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
    nat_added = False
    ns_created = False
    openvpn = None
    awg_up = False

    def cleanup() -> None:
        nonlocal awg_up, ns_created, nat_added
        if awg_up:
            run_quiet(["ip", "netns", "exec", ns, args.awg_quick, "down", str(tmp / "awg.conf")])
            awg_up = False
        if openvpn is not None:
            openvpn.terminate()
            try:
                openvpn.wait(timeout=5)
            except subprocess.TimeoutExpired:
                openvpn.kill()
        if ns_created:
            run_quiet(["ip", "netns", "del", ns])
            ns_created = False
        run_quiet(["ip", "link", "del", HOST_VETH])
        if nat_added:
            run_quiet(
                [
                    "iptables",
                    "-t",
                    "nat",
                    "-D",
                    "POSTROUTING",
                    "-s",
                    f"{CLIENT_SUBNET}.0/24",
                    "-o",
                    egress,
                    "-j",
                    "MASQUERADE",
                ]
            )
        run_quiet(["sysctl", "-q", "-w", f"net.ipv4.ip_forward={ip_forward}"])
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)

    try:
        run_quiet(["ip", "netns", "del", ns])
        run(["ip", "netns", "add", ns])
        ns_created = True
        run(["ip", "link", "add", HOST_VETH, "type", "veth", "peer", "name", CLIENT_VETH])
        run(["ip", "link", "set", CLIENT_VETH, "netns", ns])
        run(["ip", "addr", "add", f"{CLIENT_SUBNET}.1/24", "dev", HOST_VETH])
        run(["ip", "link", "set", HOST_VETH, "up"])
        run(["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"])
        run(
            [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "addr",
                "add",
                f"{CLIENT_SUBNET}.2/24",
                "dev",
                CLIENT_VETH,
            ]
        )
        run(["ip", "netns", "exec", ns, "ip", "link", "set", CLIENT_VETH, "up"])
        run(
            [
                "ip",
                "netns",
                "exec",
                ns,
                "ip",
                "route",
                "add",
                "default",
                "via",
                f"{CLIENT_SUBNET}.1",
            ]
        )
        if not local_target:
            run_quiet(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
            run(
                [
                    "iptables",
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-s",
                    f"{CLIENT_SUBNET}.0/24",
                    "-o",
                    egress,
                    "-j",
                    "MASQUERADE",
                ]
            )
            nat_added = True

        for protocol in protocols:
            option = find_option(profile, protocol)
            body = fetch(args.panel_url, option["url"])
            print(f"{protocol}: downloaded {len(body)} bytes")

            if protocol == "openvpn":
                config = tmp / "client.ovpn"
                config.write_bytes(body)
                log = tmp / "openvpn.log"
                stderr_log = open(tmp / "openvpn.stderr", "wb")
                openvpn = subprocess.Popen(
                    [
                        "ip",
                        "netns",
                        "exec",
                        ns,
                        args.openvpn,
                        "--config",
                        str(config),
                        "--dev",
                        "tun10",
                        "--route-nopull",
                        "--auth-nocache",
                        "--verb",
                        "3",
                        "--log",
                        str(log),
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_log,
                )
                try:
                    wait_for_file("Initialization Sequence Completed", log, args.timeout)
                except Exception:
                    if openvpn.poll() is not None:
                        stderr_log.flush()
                        print((tmp / "openvpn.stderr").read_text(errors="replace"), file=sys.stderr)
                    raise
                finally:
                    stderr_log.close()
                run(
                    [
                        "ip",
                        "netns",
                        "exec",
                        ns,
                        "ip",
                        "route",
                        "add",
                        "1.1.1.1/32",
                        "dev",
                        "tun10",
                    ]
                )
                status = http_status(ns)
                print(f"openvpn: HTTP {status}")
                if status not in ("200", "301", "302", "403"):
                    raise RuntimeError(f"openvpn traffic failed with HTTP {status}")
                run_quiet(["ip", "netns", "exec", ns, "ip", "route", "del", "1.1.1.1/32"])
                openvpn.terminate()
                openvpn.wait(timeout=5)
                openvpn = None

            elif protocol == "amneziawg":
                config = tmp / "awg.conf"
                configure_awg_bytes = body.decode()
                source = tmp / "awg-source.conf"
                source.write_text(configure_awg_bytes)
                configure_awg(source, config)
                run(["ip", "netns", "exec", ns, args.awg_quick, "up", str(config)])
                awg_up = True
                time.sleep(5)
                status = http_status(ns)
                print(f"amneziawg: HTTP {status}")
                if status not in ("200", "301", "302", "403"):
                    raise RuntimeError(f"amneziawg traffic failed with HTTP {status}")
                run(["ip", "netns", "exec", ns, args.awg_quick, "down", str(config)])
                awg_up = False
            else:
                raise RuntimeError(f"unsupported smoke-test protocol {protocol}")

        deadline = time.time() + args.timeout
        after = before
        while time.time() < deadline:
            after = remaining_bytes(args.panel_url, args.token, args.subscription_id)
            if after < before:
                break
            time.sleep(2)
        print(f"quota after:  {after} (delta {before - after})")
        if after >= before:
            raise RuntimeError("quota did not decrease; usage accounting is not working")
        print("staging smoke passed")
        return 0
    finally:
        cleanup()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # noqa: BLE001 - top-level CLI error
        print(f"staging smoke failed: {error}", file=sys.stderr)
        sys.exit(1)
