#!/usr/bin/env python3
"""Regenerate asca/data/hermes_revoked_skills.json: Hermes Agent's revoked skills list.

Source (read-only, dev-time only; `asca` itself never downloads this at scan time):
- ``hermes_cli/data/revoked-skills.json`` in NousResearch/hermes-agent (added by PR #175314, shipped from v1.1.0).
  Hermes' docs build publishes the same file at https://hermes-assets.nousresearch.com/api/revoked-skills.json.
- Licence: the repository's MIT License (Copyright (c) 2025 Nous Research). The list file carries no terms of its own;
  the notice is copied into the snapshot as MIT requires.

Rows are kept as Hermes parses them (``tools/skill_revocation.py`` ``_parse_row``): ``repo`` (lower-case owner/repo),
``hash`` (``sha256:<16 hex>``), ``reason``, ``date``, ``action``; rows with neither repo nor hash are dropped.

Run from the repo root:   python3 scripts/refresh_revoked_skills.py
From a local copy (an installed Hermes, or a downloaded file):
    python3 scripts/refresh_revoked_skills.py --from-file /opt/hermes/hermes_cli/data/revoked-skills.json
Set GITHUB_TOKEN (or ASCA_GITHUB_TOKEN) to record the commit that last changed the file.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "asca" / "data" / "hermes_revoked_skills.json"
REPO = "NousResearch/hermes-agent"
PATH = "hermes_cli/data/revoked-skills.json"
RAW = f"https://raw.githubusercontent.com/{REPO}/{{ref}}/{PATH}"
LICENSE_RAW = f"https://raw.githubusercontent.com/{REPO}/{{ref}}/LICENSE"
API = "https://api.github.com"
LIVE = "https://hermes-assets.nousresearch.com/api/revoked-skills.json"
TIMEOUT = 60
MAX_BYTES = 16 << 20

_REPO_RE = re.compile(r"[a-z0-9][a-z0-9-]*/[a-z0-9._-]+")
_HASH_RE = re.compile(r"sha256:[0-9a-f]{16}")


def _get(url: str, token: str | None = None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "asca-refresh-revoked-skills"})
    if token and url.startswith(API):
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Accept", "application/vnd.github+json")
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        body = r.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise SystemExit(f"{url}: larger than {MAX_BYTES} bytes, refusing")
    return body


def parse_rows(doc) -> list[dict]:
    rows = doc.get("revoked") if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        raise SystemExit("not a revoked-skills document (no 'revoked' list)")
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        repo, digest = (str(row.get(k) or "").strip().lower() for k in ("repo", "hash"))
        repo = repo if _REPO_RE.fullmatch(repo) else ""
        digest = digest if _HASH_RE.fullmatch(digest) else ""
        if not (repo or digest):
            continue
        action = row.get("action")
        r = {"repo": repo, "hash": digest, "reason": str(row.get("reason") or ""), "date": str(row.get("date") or ""),
             "action": action.strip() if isinstance(action, str) else ""}
        out.append({k: v for k, v in r.items() if v})
    if not out:
        raise SystemExit("the list has no usable rows (Hermes' published list is never empty)")
    return sorted(out, key=lambda r: (r.get("repo", ""), r.get("hash", "")))


def build(rows: list[dict], license_text: str, origin: dict) -> dict:
    if "MIT License" not in license_text or "Nous Research" not in license_text:
        raise SystemExit("hermes-agent's LICENSE is no longer the MIT notice this snapshot relies on: review before "
                         "bundling")
    mit = license_text.split("\n---", 1)[0].strip()      # the notice after '---' is about OAuth client ids
    return {
        "schema": 1,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "source": {"repo": REPO, "path": PATH, "pull": f"https://github.com/{REPO}/pull/175314",
                   "published": LIVE, **origin},
        "license": "MIT",
        "license_text": mit,
        "attribution": ("Hermes Agent's revoked skills list, Copyright (c) 2025 Nous Research, MIT License "
                        f"(https://github.com/{REPO}/blob/main/LICENSE). Rows reduced to the fields Hermes matches on "
                        "and shows. Not endorsed by Nous Research."),
        "count": len(rows),
        "revoked": rows,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ref", default="main", help="git ref of hermes-agent to read (default main)")
    ap.add_argument("--from-file", type=Path, help="read the list from this file instead of GitHub")
    ap.add_argument("--license-file", type=Path, help="hermes-agent LICENSE to copy (default: fetched at --ref)")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    token = os.environ.get("ASCA_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
    origin: dict = {}
    if args.from_file:
        body = args.from_file.read_bytes()
        origin["from"] = "local copy"
    else:
        body = _get(RAW.format(ref=args.ref))
        origin["ref"] = args.ref
        if token:
            try:
                commits = json.loads(_get(f"{API}/repos/{REPO}/commits?path={PATH}&sha={args.ref}&per_page=1", token))
                if commits:
                    origin["commit"] = commits[0]["sha"]
                    origin["commit_date"] = commits[0]["commit"]["committer"]["date"]
            except (OSError, ValueError, KeyError, IndexError) as exc:
                print(f"note: could not read the last commit of {PATH}: {exc}", file=sys.stderr)
    rows = parse_rows(json.loads(body.decode("utf-8-sig")))
    lic = args.license_file.read_text(encoding="utf-8") if args.license_file else \
        _get(LICENSE_RAW.format(ref=args.ref)).decode("utf-8")
    doc = build(rows, lic, origin)
    args.out.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.out}: {doc['count']} entries "
          f"({sum('repo' in r for r in rows)} repositories, {sum('hash' in r for r in rows)} hashes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
