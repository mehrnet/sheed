#!/usr/bin/env python3
"""Import users into sheed through the atomic batch actions.

CSV columns:
  name            required
  balance_centi   optional non-negative integer (default 0)
  template_id     optional; overrides --template-id for that row

The importer chunks work at 1000 users per request, which is the panel's batch
limit. It uses deterministic idempotency keys so a retried chunk returns the
original result instead of creating duplicates.

Example:
  SHEED_API_URL=http://127.0.0.1:54999 \
  SHEED_TOKEN_FILE=/srv/sheed/panel/secrets/api.token \
  scripts/import-sheed-users.py users.csv --template-id 01... --dry-run
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from collections import OrderedDict
from pathlib import Path

MAX_BATCH = 1000
ALLOWED_COLUMNS = {"name", "balance_centi", "template_id"}


def fail(message: str) -> "NoReturn":
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_token(args: argparse.Namespace) -> str:
    if args.token:
        return args.token.strip()
    if args.token_file:
        return Path(args.token_file).read_text().strip()
    token = os.environ.get("SHEED_TOKEN", "").strip()
    if token:
        return token
    fail("provide --token, --token-file, or SHEED_TOKEN")


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            fail("CSV has no header row")
        unknown = set(reader.fieldnames) - ALLOWED_COLUMNS
        if unknown:
            fail(f"unknown CSV columns: {', '.join(sorted(unknown))}")
        if "name" not in reader.fieldnames:
            fail("CSV needs a `name` column")
        rows = []
        for line, row in enumerate(reader, start=2):
            name = (row.get("name") or "").strip()
            if not name:
                fail(f"line {line}: `name` is empty")
            balance_raw = (row.get("balance_centi") or "0").strip() or "0"
            try:
                balance = int(balance_raw)
            except ValueError:
                fail(f"line {line}: `balance_centi` must be an integer")
            if balance < 0:
                fail(f"line {line}: `balance_centi` must be non-negative")
            rows.append(
                {
                    "name": name,
                    "balance_centi": str(balance),
                    "template_id": (row.get("template_id") or "").strip(),
                }
            )
    return rows


def chunks(items: list, size: int):
    for offset in range(0, len(items), size):
        yield items[offset : offset + size]


def call(
    api_url: str,
    token: str,
    action: str,
    body: dict,
) -> dict:
    payload = json.dumps(body, sort_keys=True).encode()
    digest = hashlib.sha256(action.encode() + b"\0" + payload).hexdigest()
    request = urllib.request.Request(
        f"{api_url}/api/v1/actions/{action}",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Idempotency-Key": f"import-{digest}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors="replace")
        fail(f"{action}: HTTP {error.code}: {detail}")
    except urllib.error.URLError as error:
        fail(f"{action}: {error}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="CSV file with users")
    parser.add_argument(
        "--api-url",
        default=os.environ.get("SHEED_API_URL", "http://127.0.0.1:54330"),
    )
    parser.add_argument("--token")
    parser.add_argument("--token-file")
    parser.add_argument(
        "--template-id",
        help="Default user template issued to every imported user",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=MAX_BATCH,
        help=f"users per request (max {MAX_BATCH})",
    )
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not 1 <= args.batch_size <= MAX_BATCH:
        fail(f"--batch-size must be between 1 and {MAX_BATCH}")
    api_url = args.api_url.rstrip("/")
    rows = read_rows(args.csv)
    if not rows:
        fail("CSV contains no users")

    for row in rows:
        if not row["template_id"]:
            row["template_id"] = (args.template_id or "").strip()

    if args.dry_run:
        print(f"dry run: {len(rows)} users in {args.csv}")
        for row in rows[:3]:
            print(
                f"  {row['name']}  balance_centi={row['balance_centi']}  "
                f"template={row['template_id'] or '-'}"
            )
        if len(rows) > 3:
            print(f"  ... {len(rows) - 3} more")
        return

    token = read_token(args)
    created_ids: list[int] = []
    for batch in chunks(rows, args.batch_size):
        response = call(
            api_url,
            token,
            "subscriptions.batch_create",
            {
                "users": [
                    {
                        "name": row["name"],
                        "balance_centi": int(row["balance_centi"]),
                    }
                    for row in batch
                ]
            },
        )
        subscriptions = response.get("subscriptions", [])
        if len(subscriptions) != len(batch):
            fail(
                f"batch_create returned {len(subscriptions)} users for "
                f"{len(batch)} inputs"
            )
        created_ids.extend(int(item["subscription_id"]) for item in subscriptions)
        print(
            f"created {len(created_ids)}/{len(rows)} users "
            f"(last batch {len(batch)})"
        )

    by_template: "OrderedDict[str, list[int]]" = OrderedDict()
    for row, subscription_id in zip(rows, created_ids, strict=True):
        template_id = row["template_id"]
        if template_id:
            by_template.setdefault(template_id, []).append(subscription_id)

    for template_id, subscription_ids in by_template.items():
        for batch in chunks(subscription_ids, args.batch_size):
            response = call(
                api_url,
                token,
                "subscriptions.batch_add_package",
                {
                    "subscriptions": batch,
                    "template_id": template_id,
                },
            )
            print(
                f"issued {response.get('applied', 0)} packages "
                f"from template {template_id}"
            )

    print(
        f"done: created {len(created_ids)} users; "
        f"issued packages for {sum(len(ids) for ids in by_template.values())} users"
    )


if __name__ == "__main__":
    main()
