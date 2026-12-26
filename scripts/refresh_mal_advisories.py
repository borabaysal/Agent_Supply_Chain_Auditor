#!/usr/bin/env python3
"""Regenerate asca/data/mal_advisories.json: published malware advisories for agent/MCP-related npm and PyPI packages.

Sources (read-only, dev-time only; `asca` itself never downloads this at scan time):
- OSV's bulk export per ecosystem (https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip), keeping the
  ``MAL-*`` records, which come from OpenSSF's malicious-packages repository (Apache-2.0).
- Optionally the GitHub Advisory Database's malware advisories (REST ``GET /advisories?type=malware``, CC-BY-4.0),
  only when GITHUB_TOKEN (or ASCA_GITHUB_TOKEN) is set. GHSA ids that OSV already lists as an alias of a MAL record are
  folded into that record instead of being added twice.

Only packages whose name looks agent-related are kept (``AGENT_TOKENS``, ``AI_TOOL_BRANDS``, ``AI_TOOL_WORDS`` and
``FAKE_TOOL_BRANDS``, matched against the name's tokens: see ``agent_related``), so the file stays small.

Run from the repo root:   python3 scripts/refresh_mal_advisories.py
Offline (already downloaded zips named npm.zip / PyPI.zip):   python3 scripts/refresh_mal_advisories.py --from-dir DIR
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "asca" / "data" / "mal_advisories.json"
OSV_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
GH_API = "https://api.github.com"
GH_ECOSYSTEM = {"npm": "npm", "PyPI": "pip"}   # the REST API calls PyPI "pip"
ECOSYSTEMS = ("npm", "PyPI")
MAX_ZIP_BYTES = 1 << 30            # the npm export was ~225 MB in Dec 2026; refuse anything wildly larger
MAX_RECORD_BYTES = 4 << 20         # one OSV record
MAX_GH_PAGES = 5000                # 100 advisories per page; npm had ~1,000+ pages of malware in Dec 2026
TIMEOUT = 60
SUMMARY_MAX = 160

# A package is kept when one of its name tokens (split on anything but a-z0-9, scope included) starts or ends with
# one of these. Substring matching was tried and rejected: "llm" matched every "fulfillment-*" package.
AGENT_TOKENS = ("mcp", "claude", "codex", "anthropic", "openai", "skill", "agent", "cursor", "copilot", "gemini",
                "llm", "langchain")
# Brand names of AI coding tools, agents and model APIs that aren't common words, matched like AGENT_TOKENS (a token
# starts or ends with one). Fake AI coding CLIs take a real tool's name (codebuff-cli, Dec 2026) and fake SDKs take a
# misspelled scope (@modelcontextprotcol/*), which the generic tokens above miss. "modelcontext" keeps misspellings
# of modelcontextprotocol. Measured on the OSV export before adding: every name it added is AI-tool-related.
AI_TOOL_BRANDS = ("codebuff", "freebuff", "opencode", "kilocode", "roocode", "windsurf", "codeium", "tabnine",
                  "openhands", "opendevin", "openclaw", "clawdbot", "moltbot", "continuedev", "ampcode",
                  "modelcontext", "openrouter", "huggingface", "ollama", "deepseek", "mistral", "qwen", "gpt")
# Brands that are short or also ordinary words/names: kept only as a whole token ("cline", not "decline"; "aider",
# not "haider"). Left out because they're everyday words in package names: roo (room, root), kilo (kilogram and the
# NATO-alphabet names npm spam uses), continue (continued_*), goose (mongoose), amp (amplify), warp, zed, bolt,
# augment, cody, devin, crush, jules. Their compound spellings still count: two adjacent tokens joined
# ("roo-code" -> "roocode", "kilo-code", "open-router") are compared exactly with every brand here.
AI_TOOL_WORDS = ("cline", "aider", "kiro", "trae", "lovable", "replit", "groq")
# Brand names invented by an operator for fake AI coding CLIs, from a primary write-up (whole token only). orbitron:
# orbitron-cli / orbitron-tui, Corgea, 23 Dec 2026.
FAKE_TOOL_BRANDS = ("orbitron",)

SOURCES = [
    {"name": "OSV.dev bulk export (MAL-* records from OpenSSF malicious-packages)",
     "url": "https://google.github.io/osv.dev/data/", "data": OSV_ZIP.format(eco="<Ecosystem>"),
     "license": "Apache-2.0", "license_url": "https://github.com/ossf/malicious-packages/blob/main/LICENSE"},
    {"name": "GitHub Advisory Database (type=malware)",
     "url": "https://github.com/github/advisory-database", "data": GH_API + "/advisories?type=malware",
     "license": "CC-BY-4.0", "license_url": "https://github.com/github/advisory-database/blob/main/LICENSE.md"},
]
ATTRIBUTION = ("Contains data from the OpenSSF Malicious Packages project (https://github.com/ossf/malicious-packages, "
               "Apache-2.0) via OSV.dev, and from the GitHub Advisory Database "
               "(https://github.com/github/advisory-database, CC-BY-4.0). Reduced to id, package, affected versions, "
               "a shortened summary, published date and link; filtered to agent-related package names. "
               "Not endorsed by OpenSSF, Google or GitHub.")


_AFFIX = AGENT_TOKENS + AI_TOOL_BRANDS
_WHOLE = frozenset(AI_TOOL_WORDS + FAKE_TOOL_BRANDS)
_JOINED = _WHOLE | frozenset(AI_TOOL_BRANDS)


def agent_related(name: str) -> bool:
    toks = [t for t in re.split(r"[^a-z0-9]+", name.lower()) if t]
    if any(t.startswith(k) or t.endswith(k) for t in toks for k in _AFFIX):
        return True
    if any(t in _WHOLE for t in toks):
        return True
    # "roo-code", "kilo-code", "@open-router/x": two adjacent tokens joined, compared exactly (an affix match on the
    # joined pair would make "ozstesting-pt" a "gpt" and "tomato-llama" an "ollama")
    return any(a + b in _JOINED for a, b in zip(toks, toks[1:]))


def _summary(text: str, name: str) -> str:
    text = " ".join(str(text or "").split())
    if re.fullmatch(r"Malicious code in \S+ \((npm|PyPI)\)", text) or text in (f"Malware in {name}", ""):
        return ""                  # the boilerplate OSV/GitHub titles add nothing to the finding
    return text if len(text) <= SUMMARY_MAX else text[:SUMMARY_MAX - 1].rstrip() + "…"


# ------------------------------------------------------------------ OSV
def osv_affected(a: dict):
    """OSV affected[] entry -> "ALL" or {"versions": [...], "ranges": [[introduced, fixed, last_affected], ...]}."""
    versions = sorted({str(v) for v in a.get("versions") or [] if str(v).strip()})
    ranges = []
    for r in a.get("ranges") or []:
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        intro, fixed, last = None, None, None
        for ev in r.get("events") or []:
            if "introduced" in ev:
                if intro is not None:
                    ranges.append([intro, fixed, last])
                    fixed = last = None
                intro = str(ev["introduced"])
            elif "fixed" in ev:
                fixed = str(ev["fixed"])
            elif "last_affected" in ev:
                last = str(ev["last_affected"])
        if intro is not None:
            ranges.append([intro, fixed, last])
    if any(r == ["0", None, None] for r in ranges):
        return "ALL"
    if not versions and not ranges:
        return "ALL"               # a MAL record with no versions means the whole package is malicious
    out: dict = {"versions": versions}
    if ranges:
        out["ranges"] = ranges
    return out


def osv_rows(zpath: Path, eco: str) -> tuple[list[dict], int]:
    """(kept rows, number of MAL records read) from one OSV all.zip."""
    rows, seen = [], 0
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            base = info.filename.rsplit("/", 1)[-1]
            if not (base.startswith("MAL-") and base.endswith(".json")) or info.file_size > MAX_RECORD_BYTES:
                continue
            seen += 1
            try:
                d = json.loads(z.read(info))
            except ValueError:
                continue
            if not isinstance(d, dict) or d.get("withdrawn"):
                continue
            for a in d.get("affected") or []:
                pkg = a.get("package") or {}
                name = pkg.get("name")
                if pkg.get("ecosystem") != eco or not isinstance(name, str) or not agent_related(name):
                    continue
                rows.append({
                    "id": d["id"], "ecosystem": eco, "name": name, "affected": osv_affected(a),
                    "summary": _summary(d.get("summary"), name), "published": str(d.get("published", ""))[:10],
                    "url": f"https://osv.dev/vulnerability/{d['id']}",
                    "aliases": sorted(x for x in d.get("aliases") or [] if isinstance(x, str)),
                })
    return rows, seen


def download(url: str, dest: Path, cap: int = MAX_ZIP_BYTES) -> int:
    """Stream url to dest; refuses more than cap bytes. Returns the size."""
    req = urllib.request.Request(url, headers={"User-Agent": "asca-mal-advisory-refresh"})
    size = 0
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r, open(dest, "wb") as fh:  # noqa: S310 - fixed https URL
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > cap:
                raise ValueError(f"{url}: more than {cap} bytes, refusing")
            fh.write(chunk)
    return size


# ------------------------------------------------------------------ GitHub
_GH_RANGE = re.compile(r"^\s*(>=|<=|>|<|=)\s*(\S+)\s*$")


def gh_affected(ranges: list[str]):
    """GitHub vulnerable_version_range strings ("= 1.0.9", ">= 0", ">= 1.0, < 2.0") -> same shape as osv_affected."""
    versions, out = set(), []
    for rng in ranges:
        parts = [p for p in (rng or "").split(",") if p.strip()]
        lo, hi, hi_incl, exact = None, None, None, None
        for p in parts:
            m = _GH_RANGE.match(p)
            if not m:
                continue
            op, v = m.groups()
            if op == "=":
                exact = v
            elif op in (">=", ">"):
                lo = v if op == ">=" else lo or v      # ">" is rare for malware; treat as ">=" (over-inclusive)
            elif op == "<":
                hi = v
            elif op == "<=":
                hi_incl = v
        if exact:
            versions.add(exact)
        elif lo in ("0", "0.0.0", None) and hi is None and hi_incl is None:
            return "ALL"
        else:
            out.append([lo or "0", hi, hi_incl])
    res: dict = {"versions": sorted(versions)}
    if out:
        res["ranges"] = out
    return res


def gh_get(url: str, token: str):
    h = {"Accept": "application/vnd.github+json", "User-Agent": "asca-mal-advisory-refresh",
         "Authorization": f"Bearer {token}"}
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=TIMEOUT) as r:  # noqa: S310
        link = r.headers.get("Link") or ""
        return json.load(r), link


def gh_rows(eco: str, token: str, get=gh_get, max_pages: int = MAX_GH_PAGES, retry_wait: float = 10) -> list[dict]:
    url = f"{GH_API}/advisories?type=malware&ecosystem={GH_ECOSYSTEM[eco]}&per_page=100"
    rows, pages = [], 0
    while url and pages < max_pages:
        for attempt in range(4):                    # a long run meets the odd 502 / secondary rate limit
            try:
                data, link = get(url, token)
                break
            except urllib.error.HTTPError as exc:
                if exc.code not in (403, 429, 500, 502, 503, 504) or attempt == 3:
                    raise
            except urllib.error.URLError:
                if attempt == 3:
                    raise
            time.sleep(retry_wait * (attempt + 1))
        pages += 1
        if pages % 100 == 0:
            print(f"{eco}: {pages} GitHub pages read", file=sys.stderr)
        for a in data or []:
            if a.get("withdrawn_at"):
                continue
            by_name: dict[str, list] = {}
            for v in a.get("vulnerabilities") or []:
                p = v.get("package") or {}
                if str(p.get("ecosystem", "")).lower() in (eco.lower(), GH_ECOSYSTEM[eco]) \
                        and isinstance(p.get("name"), str):
                    by_name.setdefault(p["name"], []).append(v.get("vulnerable_version_range") or ">= 0")
            for name, rngs in by_name.items():
                if agent_related(name):
                    rows.append({"id": a["ghsa_id"], "ecosystem": eco, "name": name, "affected": gh_affected(rngs),
                                 "summary": _summary(a.get("summary"), name),
                                 "published": str(a.get("published_at") or "")[:10],
                                 "url": a.get("html_url") or f"https://github.com/advisories/{a['ghsa_id']}",
                                 "aliases": []})
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        url = m.group(1) if m else ""
    if url:
        print(f"warning: stopped after {max_pages} GitHub pages for {eco}", file=sys.stderr)
    return rows


# ------------------------------------------------------------------ merge + write
def _union(a, b):
    if a == "ALL" or b == "ALL":
        return "ALL"
    out = {"versions": sorted(set(a.get("versions", [])) | set(b.get("versions", [])))}
    ranges = [r for r in a.get("ranges", [])] + [r for r in b.get("ranges", []) if r not in a.get("ranges", [])]
    if ranges:
        out["ranges"] = ranges
    return out


def merge(osv: list[dict], gh: list[dict]) -> list[dict]:
    """OSV rows first. A GitHub row for a package that already has an OSV row is folded into the newest such OSV row:
    its GHSA id becomes an alias and its versions are added (GitHub and OpenSSF often report the same upload under
    two ids, and OSV doesn't always list the GHSA alias)."""
    uniq: dict = {}
    for r in osv:
        uniq.setdefault((r["id"], r["ecosystem"], r["name"]), dict(r, aliases=list(r["aliases"])))
    by_pkg: dict = {}
    for r in uniq.values():
        by_pkg.setdefault((r["ecosystem"], r["name"]), []).append(r)
    for g in gh:
        rows = sorted(by_pkg.get((g["ecosystem"], g["name"]), []), key=lambda r: (r["published"], r["id"]))
        if not rows:
            uniq.setdefault((g["id"], g["ecosystem"], g["name"]), g)
            continue
        host = next((r for r in rows if g["id"] in r["aliases"]), rows[-1])
        if g["id"] not in host["aliases"]:
            host["aliases"] = sorted(host["aliases"] + [g["id"]])
        host["affected"] = _union(host["affected"], g["affected"])
        if not host.get("summary") and g.get("summary"):
            host["summary"] = g["summary"]
    return sorted(uniq.values(), key=lambda r: (r["ecosystem"], r["name"].lower(), r["name"], r["id"]))


def build(rows: list[dict], generated: str, used_github: bool) -> dict:
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["ecosystem"]] = counts.get(r["ecosystem"], 0) + 1
    advisories = []
    for r in rows:
        row = {"id": r["id"], "ecosystem": r["ecosystem"], "name": r["name"], "affected": r["affected"],
               "published": r["published"], "url": r["url"]}
        if r.get("summary"):
            row["summary"] = r["summary"]
        if r.get("aliases"):
            row["aliases"] = r["aliases"]
        advisories.append(row)
    return {
        "schema": 1,
        "generated": generated,
        "sources": SOURCES if used_github else SOURCES[:1],
        "license": "Apache-2.0 (OpenSSF malicious-packages data via OSV)" + (
            "; CC-BY-4.0 (GitHub Advisory Database)" if used_github else ""),
        "attribution": ATTRIBUTION,
        "filter": {"agent_tokens": list(AGENT_TOKENS), "ai_tool_brands": list(AI_TOOL_BRANDS),
                   "ai_tool_words": list(AI_TOOL_WORDS), "fake_tool_brands": list(FAKE_TOOL_BRANDS),
                   "rule": "split the name on non-alphanumerics (scope included); keep it when a token starts or ends "
                           "with one of agent_tokens or ai_tool_brands, a token equals one of ai_tool_words or "
                           "fake_tool_brands, or two adjacent tokens joined equal any brand or word"},
        "count": len(advisories),
        "counts": dict(sorted(counts.items())),
        "advisories": advisories,
    }


def write(doc: dict, out: Path) -> int:
    text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
    # one advisory per line keeps git diffs readable
    text = text.replace(',"advisories":[{', ',"advisories":[\n{').replace('},{"id":', '},\n{"id":')
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(text + "\n", encoding="utf-8")
    os.replace(tmp, out)
    return len(text) + 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--from-dir", type=Path, help="use DIR/npm.zip and DIR/PyPI.zip instead of downloading")
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--no-github", action="store_true", help="skip the GitHub Advisory Database even with a token")
    ap.add_argument("--date", help="override the generated date (YYYY-MM-DD; tests)")
    ap.add_argument("--github-json", type=Path,
                    help="cache of the GitHub rows: read it when it exists, else write it after fetching "
                         "(the GitHub pass takes ~25 minutes)")
    args = ap.parse_args(argv)
    osv: list[dict] = []
    tmpdir = None
    try:
        for eco in ECOSYSTEMS:
            if args.from_dir:
                zpath = args.from_dir / f"{eco}.zip"
            else:
                tmpdir = tmpdir or Path(tempfile.mkdtemp(prefix="asca-osv-"))
                zpath = tmpdir / f"{eco}.zip"
                size = download(OSV_ZIP.format(eco=eco), zpath)
                print(f"{eco}: downloaded {size} bytes", file=sys.stderr)
            rows, seen = osv_rows(zpath, eco)
            print(f"{eco}: {seen} MAL records, {len(rows)} agent-related", file=sys.stderr)
            osv += rows
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)
    token = "" if args.no_github else (os.environ.get("GITHUB_TOKEN") or os.environ.get("ASCA_GITHUB_TOKEN") or "")
    gh: list[dict] = []
    used_github = False
    if args.github_json and args.github_json.is_file() and not args.no_github:
        gh = json.loads(args.github_json.read_text(encoding="utf-8"))
        used_github = True
        print(f"read {len(gh)} GitHub rows from {args.github_json}", file=sys.stderr)
    elif token:
        for eco in ECOSYSTEMS:
            got = gh_rows(eco, token)
            print(f"{eco}: {len(got)} agent-related GitHub malware advisories", file=sys.stderr)
            gh += got
        used_github = True
        if args.github_json:
            args.github_json.write_text(json.dumps(gh), encoding="utf-8")
    else:
        print("GITHUB_TOKEN not set: OSV only", file=sys.stderr)
    generated = args.date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    doc = build(merge(osv, gh), generated, used_github)
    size = write(doc, args.out)
    print(f"wrote {args.out} ({size} bytes, {doc['count']} advisories: {doc['counts']})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
