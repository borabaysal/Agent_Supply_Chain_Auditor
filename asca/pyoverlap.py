"""Two installed Python distributions that claim the same package files (``python.namespace-overlap``).

pip installs a distribution's files wherever its wheel says, and the name you ``pip install`` doesn't have to match
the name you ``import``. ``anthropic-utils`` (Island, 15 Dec 2026) used this: it "installs files under the anthropic
namespace, the same namespace used by the legitimate SDK", so installing it next to the real ``anthropic`` package
"can overwrite files belonging to the official SDK" while ``pip list`` still shows the official SDK.

Every ``*.dist-info/RECORD`` lists the files its distribution wrote (path, sha256). This module reads those lists in
each site-packages folder asca already finds and reports:

| when | severity |
|---|---|
| another distribution lists a file the owner's RECORD also lists, with a different hash | high |
| ... and the file on disk no longer matches the owner's hash, or the owner is an AI SDK | critical |
| another distribution adds files inside a package whose ``__init__.py`` the owner installed | high (critical for an AI SDK) |

Legitimate sharing stays quiet: identical files (same hash in both RECORDs), PEP 420 namespace folders (no
``__init__.py``), old-style namespace ``__init__.py`` files (``pkgutil.extend_path`` / ``declare_namespace``),
``__init__.py`` files several distributions list, ``*-stubs``, ``__pycache__``, ``.pyc``, metadata folders, paths
outside site-packages (``../../bin``), two dist-info folders of the same project, and companion packages named
``<owner>-...`` that only *add* files (``PyQt5-sip`` in ``PyQt5/``), except inside an AI SDK.

Everything is read as text: nothing is imported, no interpreter or pip is started.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import os
import re
from pathlib import Path

from .model import Finding, Severity

RULE = "python.namespace-overlap"
AI_SDKS = {"anthropic": "anthropic", "openai": "openai", "mcp": "mcp", "google-genai": "google/genai"}
MAX_DISTS = 4000                  # dist-info folders read per site-packages folder
MAX_RECORD_LINES = 100_000        # lines read per RECORD (torch has ~15k)
MAX_HASHES = 300                  # on-disk files hashed per run
MAX_HASH_BYTES = 16 << 20         # largest file hashed
NAMESPACE = re.compile(r"extend_path|declare_namespace")
SKIP_SUFFIX = (".pyc", ".pyo")
REFERENCE = "https://www.island.io/blog/beyond-pypi-uncovering-new-malware-behind-a-fake-anthropic-sdk"
FIX = ("Don't run Python in this environment until you know which package wrote these files. `pip uninstall` of "
       "the intruder isn't enough: the owner's files may already be overwritten. Rebuild the environment from a "
       "pinned lockfile (or `pip install --force-reinstall --no-deps <owner>` after removing the intruder), and "
       "rotate credentials the environment could read if the intruder isn't a package you chose.")
_hash_budget = {"n": 0}


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _ok_path(rel: str) -> bool:
    if not rel or rel.startswith(("/", "\\")) or (len(rel) > 1 and rel[1] == ":"):
        return False
    parts = rel.split("/")
    if ".." in parts or "__pycache__" in parts or rel.endswith(SKIP_SUFFIX):
        return False
    top = parts[0]
    return not (top.endswith((".dist-info", ".egg-info", ".data", "-stubs")) or len(parts) < 2 and
                top.endswith(".pth"))


def _dists(site: Path, stats: dict) -> list[tuple[str, str, Path]]:
    try:
        entries = sorted(e.name for e in os.scandir(site) if e.name.endswith(".dist-info"))
    except OSError:
        stats["python_overlap_unreadable"] = stats.get("python_overlap_unreadable", 0) + 1
        return []
    if len(entries) > MAX_DISTS:
        stats["python_overlap_capped"] = stats.get("python_overlap_capped", 0) + 1
        entries = entries[:MAX_DISTS]
    out = []
    for n in entries:
        d = site / n
        name = ver = ""
        try:
            with open(d / "METADATA", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("Name:"):
                        name = line[5:].strip()
                    elif line.startswith("Version:"):
                        ver = line[8:].strip()
                    elif not line.strip():
                        break
        except OSError:
            pass
        if not name:
            m = re.match(r"^(.+?)-([^-]+)\.dist-info$", n)
            name, ver = (m.group(1), m.group(2)) if m else (n[:-len(".dist-info")], "")
        out.append((name, ver, d))
    return out


def _record(d: Path, stats: dict) -> dict[str, str]:
    """RECORD path -> 'sha256=...' (or '') for files inside site-packages."""
    out: dict[str, str] = {}
    try:
        with open(d / "RECORD", encoding="utf-8", errors="replace", newline="") as fh:
            for i, row in enumerate(csv.reader(fh)):
                if i >= MAX_RECORD_LINES:
                    stats["python_overlap_capped"] = stats.get("python_overlap_capped", 0) + 1
                    break
                if row and _ok_path(row[0].replace("\\", "/")):
                    out[row[0].replace("\\", "/")] = row[1] if len(row) > 1 else ""
    except (OSError, csv.Error):
        return out
    stats["python_overlap_record_files"] = stats.get("python_overlap_record_files", 0) + len(out)
    return out


def _digest(p: Path, stats: dict) -> str | None:
    """'sha256=<urlsafe b64>' of an installed file, None when unreadable, too big or over budget."""
    if _hash_budget["n"] >= MAX_HASHES:
        stats["python_overlap_hash_capped"] = 1
        return None
    try:
        if p.stat().st_size > MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
    except OSError:
        return None
    _hash_budget["n"] += 1
    stats["python_overlap_hashed"] = stats.get("python_overlap_hashed", 0) + 1
    return "sha256=" + base64.urlsafe_b64encode(h.digest()).rstrip(b"=").decode("ascii")


def _namespace_init(p: Path) -> bool:
    try:
        if p.stat().st_size > 4096:
            return False
        return bool(NAMESPACE.search(p.read_text(encoding="utf-8", errors="replace")))
    except OSError:
        return False


def _ai_sdk(owner: str, unit: str) -> bool:
    return _norm(owner) in AI_SDKS or any(unit == u or unit.startswith(u + "/") for u in AI_SDKS.values())


def _owner_rank(norm: str, unit: str, files: dict[str, str]) -> tuple:
    """Who owns `unit`: the distribution named after it, else the one with more files under it."""
    named = norm.replace("-", "_") == unit.replace("/", "_")
    return (named, sum(1 for r in files if r.startswith(unit + "/")), norm)


def audit_site(site, stats: dict) -> list[Finding]:
    sp = Path(site.path)
    label = getattr(site, "label", "")
    dists = _dists(sp, stats)
    stats["python_overlap_dists"] = stats.get("python_overlap_dists", 0) + len(dists)
    recs = {}            # norm name -> (display, dist-info, files)
    for name, ver, d in dists:
        norm = _norm(name)
        files = _record(d, stats)
        if norm in recs:                          # two dist-info folders of one project (crashed upgrade)
            recs[norm][2].update(files)
            continue
        recs[norm] = (f"{name} {ver}".strip(), d, files)
    claims: dict[str, list[str]] = {}            # path -> [norm, ...]
    for norm, (_, _, files) in recs.items():
        for rel in files:
            claims.setdefault(rel, []).append(norm)

    hits: dict[tuple[str, str, str], dict] = {}   # (intruder, owner, unit) -> {"shared": [...], "added": [...], ...}

    def hit(intr, owner, unit):
        return hits.setdefault((intr, owner, unit), {"shared": [], "added": [], "changed": []})

    inits = {rel[: -len("/__init__.py")]: who for rel, who in claims.items() if rel.endswith("/__init__.py")}

    def unit_of(rel: str) -> str:                 # shallowest regular package holding rel (google/genai, anthropic)
        parts = rel.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in inits:
                return "/".join(parts[:i])
        return parts[0]

    # 1. the same file listed by two distributions with different hashes
    for rel, who in claims.items():
        if len(who) < 2:
            continue
        if len({recs[n][2][rel] for n in who} - {""}) < 2:
            continue                              # identical file (or no hash recorded): nothing replaced
        if rel.endswith("__init__.py") and _namespace_init(sp.joinpath(*rel.split("/"))):
            continue
        unit = unit_of(rel)
        owner = max(who, key=lambda n: _owner_rank(n, unit, recs[n][2]))
        want = recs[owner][2][rel]
        for intr in who:
            if intr == owner or recs[intr][2][rel] in ("", want):
                continue
            h = hit(intr, owner, unit)
            h["shared"].append(rel)
            if want.startswith("sha256="):
                got = _digest(sp.joinpath(*rel.split("/")), stats)
                if got is not None and got != want:
                    h["changed"].append(rel)

    # 2. files added inside a package whose __init__.py another distribution installed
    ns_cache: dict[str, bool] = {}
    for intr, (_, _, files) in recs.items():
        for rel in files:
            if len(claims.get(rel, ())) > 1:
                continue                          # shared file: handled above
            parts = rel.split("/")
            for i in range(1, len(parts)):
                pkg = "/".join(parts[:i])
                who = inits.get(pkg)
                if not who:
                    continue                      # PEP 420 namespace folder or no package here
                if intr in who or len(who) > 1:
                    break                         # its own package, or a shared namespace __init__
                owner = who[0]
                if pkg not in ns_cache:
                    ns_cache[pkg] = _namespace_init(sp.joinpath(*parts[:i], "__init__.py"))
                if ns_cache[pkg]:
                    break
                companion = intr.startswith(owner + "-")
                if companion and not _ai_sdk(owner, pkg):
                    break
                hit(intr, owner, pkg)["added"].append(rel)
                break

    out: list[Finding] = []
    for (intr, owner, unit), h in sorted(hits.items()):
        if not (h["shared"] or h["added"]):
            continue
        ai = _ai_sdk(owner, unit)
        crit = ai or bool(h["changed"])
        idisp, idir, _ = recs[intr]
        odisp = recs[owner][0]
        sample = sorted(h["shared"] or h["added"])[:3]
        what = []
        if h["shared"]:
            what.append(f"{len(h['shared'])} file(s) that {odisp} also lists with a different hash")
        if h["added"]:
            what.append(f"{len(h['added'])} file(s) inside {odisp}'s `{unit}/` package")
        detail = (f"{idisp} installed {' and '.join(what)} (e.g. {', '.join(sample)}). Code that imports `"
                  f"{unit.replace('/', '.')}` may run {idisp}'s files while `pip list` still shows {odisp}.")
        if h["changed"]:
            detail += (f" {len(h['changed'])} of them no longer match {odisp}'s RECORD hash on disk "
                       f"(e.g. {sorted(h['changed'])[0]}): they were overwritten.")
        if ai:
            detail += (f" `{unit.replace('/', '.')}` is an AI SDK: an impostor there sees API keys and prompts "
                       f"(anthropic-utils did this to `anthropic`, {REFERENCE}).")
        out.append(Finding(
            rule=RULE, category="python-startup", severity=Severity.CRITICAL if crit else Severity.HIGH,
            title=f"{idisp} writes into {odisp}'s `{unit.replace('/', '.')}` package ({label})".replace(" ()", ""),
            location=str(idir), subject=f"{intr}>{owner}:{unit}", detail=detail, remediation=FIX))
    return out


def audit(sites, stats: dict) -> list[Finding]:
    _hash_budget["n"] = 0
    stats.setdefault("python_overlap_dists", 0)
    out: list[Finding] = []
    for s in sites:
        try:
            out += audit_site(s, stats)
        except OSError:
            stats["python_overlap_unreadable"] = stats.get("python_overlap_unreadable", 0) + 1
    return out
