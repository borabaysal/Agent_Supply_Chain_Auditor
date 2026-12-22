"""JetBrains IDEs with security fixes for their AI agent / MCP / Claude Code features (``ide.jetbrains-vulnerable``;
``--no-jetbrains`` to skip).

Rider before 2026.3.2 could run code from an untrusted project through its Claude Code hook migration
(CVE-2026-152690). asca's ``repo.agent-hook`` already flags the repo's ``.claude/settings.json`` hooks; this check reads
which JetBrains IDE versions are installed and matches them against a curated table (``asca/jetbrains_data.py``, from
JetBrains' own bulletin).

The version comes from files only; no IDE binary is ever run:
``product-info.json`` (``name``, ``version``, ``versionSuffix``, ``buildNumber``, ``productCode``), else ``build.txt``
(``RD-263.1234.5``: product code and build, so only the release line, e.g. 2026.3, is known).

Where installs are looked for (bounded walk, symlinks not followed, unreadable folders skipped):

- macOS: ``/Applications/*.app`` and ``~/Applications/*.app`` (``Contents/Resources/product-info.json``; Toolbox 2.x
  installs there too) and Toolbox 1.x ``~/Library/Application Support/JetBrains/Toolbox/apps/**``;
- Linux: ``~/.local/share/JetBrains/**`` (Toolbox, both layouts), ``/opt/*``, ``/snap/*/current``;
- Windows: ``%LOCALAPPDATA%\\JetBrains\\Toolbox\\apps\\**``, ``%LOCALAPPDATA%\\Programs\\*`` (Toolbox 2.x) and
  ``%ProgramFiles%\\JetBrains\\*``.

Severity is the bulletin's. A Rider finding goes one step up (capped at critical) when a repo scanned with ``--repos``
has a committed ``.claude/settings.json`` with hooks: that is the file the vulnerable migration reads.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from . import agentvers, fsutil, repohooks
from .model import Finding, Severity

HOST_ROOTS = True               # tests switch the system-wide roots off (conftest)
MAX_DEPTH = 6
MAX_DIRS = 4000                 # per root
MAX_READ = 256 * 1024
_SKIP = {"lib", "plugins", "jbr", "modules", "node_modules", ".git", "bin", "license", "help", "Frameworks",
         "MacOS", "Library", "Caches", "caches", "log", "logs", "jbr-dsk", "tools"}
_BUILD = re.compile(r"^([A-Z]{2,3})-(\d{3})\.(\d+(?:\.\d+)*)")
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
_NAMES = {"IU": "IntelliJ IDEA Ultimate", "IC": "IntelliJ IDEA Community", "IE": "IntelliJ IDEA Educational",
          "PY": "PyCharm", "PC": "PyCharm Community", "PE": "PyCharm Educational", "WS": "WebStorm", "GO": "GoLand",
          "PS": "PhpStorm", "RM": "RubyMine", "CL": "CLion", "RD": "Rider", "DB": "DataGrip", "RR": "RustRover",
          "QA": "Aqua", "DS": "DataSpell"}


def cvss_severity(score: float | None) -> str:
    """CVSS 3.x base score -> severity name (NVD bands)."""
    if score is None:
        return ""
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def bundled() -> tuple[str, list[dict]]:
    from . import jetbrains_data
    return jetbrains_data.REVIEWED_AT, jetbrains_data.ADVISORIES


# ------------------------------------------------------------------ where installs are

def roots(home: Path, env: dict | None = None, system: bool = True) -> list[tuple[Path, int]]:
    """(folder, how deep to look) pairs. Shallow where installs sit directly below (apps, /opt)."""
    env = os.environ if env is None else env
    local = Path(env["LOCALAPPDATA"]) if env.get("LOCALAPPDATA") else home / "AppData" / "Local"
    out = [(home / "Applications", 2), (home / "Library" / "Application Support" / "JetBrains" / "Toolbox" / "apps", 5),
           (home / ".local" / "share" / "JetBrains", 5), (local / "JetBrains" / "Toolbox" / "apps", 5),
           (local / "Programs", 2)]
    if system and HOST_ROOTS:
        out += [(p, 2) for p in fsutil.system(Path("/Applications"), Path("/opt"), Path("/snap"))]
        if env.get("ProgramFiles"):
            out += [(p, 2) for p in fsutil.system(Path(env["ProgramFiles"]) / "JetBrains")]
    seen, uniq = set(), []
    for r, depth in out:
        if str(r) not in seen:
            seen.add(str(r))
            uniq.append((r, depth))
    return uniq


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_READ:
            return None
        return p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def _scandir(d: Path) -> list:
    try:
        with os.scandir(d) as it:
            return sorted(it, key=lambda e: e.name)
    except OSError:
        return []


def _is_dir(e) -> bool:
    try:
        return e.is_dir(follow_symlinks=False)
    except OSError:
        return False


def _is_file(e) -> bool:
    try:
        return e.is_file(follow_symlinks=False)
    except OSError:
        return False


def _install_dirs(root: Path, stats: dict, max_depth: int = MAX_DEPTH) -> list[Path]:
    """Folders holding product-info.json or build.txt below root (an .app's Contents/Resources counts)."""
    found: list[Path] = []
    stack = [(root, 0)]
    dirs = 0
    while stack:
        d, depth = stack.pop()
        dirs += 1
        if dirs > MAX_DIRS:
            stats["jetbrains_walk_truncated"] = stats.get("jetbrains_walk_truncated", 0) + 1
            break
        entries = _scandir(d)
        names = {e.name for e in entries if _is_file(e)}
        if "product-info.json" in names or "build.txt" in names:
            found.append(d)
            continue
        if depth >= max_depth:
            continue
        for e in reversed(entries):
            if not _is_dir(e) or e.name in _SKIP or e.name.startswith("."):
                continue
            p = Path(e.path)
            if e.name.endswith(".app"):
                res = p / "Contents" / "Resources"
                if fsutil.is_file(res / "product-info.json") or fsutil.is_file(res / "build.txt"):
                    found.append(res)
                continue                              # never walk into a bundle
            if root.name == "snap" and depth == 0:
                stack.append((p / "current", depth + 2))
                continue
            stack.append((p, depth + 1))
    return found


def _branch(build: str) -> str:
    """'263.1234.5' -> '2026.3' (JetBrains builds start with YYR: year 20YY, release R)."""
    m = re.match(r"^(\d{2})(\d)\.", str(build))
    return f"20{m.group(1)}.{m.group(2)}" if m else ""


def _where(d: Path) -> Path:
    """The install folder to report: the .app bundle on macOS, else the folder holding the file."""
    if d.name == "Resources" and d.parent.name == "Contents" and d.parent.parent.name.endswith(".app"):
        return d.parent.parent
    return d


def read_install(d: Path) -> tuple[dict | None, Finding | None]:
    """{product, code, version, branch, build, eap, where, source} or None; a parse note for a broken file."""
    note = None
    text = _read(d / "product-info.json")
    if text is not None:
        try:
            doc = json.loads(text)
            if not isinstance(doc, dict):
                raise ValueError("not a JSON object")
        except ValueError as exc:
            doc = None
            note = Finding(rule="scanner.parse-error", category="scanner", severity=Severity.LOW,
                           title="Couldn't read a JetBrains IDE's product-info.json",
                           location=str(d / "product-info.json"), subject="jetbrains:product-info.json",
                           detail=f"{type(exc).__name__}: {str(exc)[:160]}. Its version wasn't checked against "
                                  f"JetBrains' security fixes" + (" (build.txt was used instead)."
                                                                  if fsutil.is_file(d / "build.txt") else "."),
                           remediation="Check the IDE's version in Help → About (macOS: the app menu → About) and "
                                       "update it via JetBrains Toolbox or Help → Check for Updates.")
        if doc is not None:
            code = str(doc.get("productCode") or "")
            build = str(doc.get("buildNumber") or "")
            if not code:
                m = _BUILD.match(build)
                code = m.group(1) if m else ""
            version = str(doc.get("version") or "")
            suffix = str(doc.get("versionSuffix") or "").strip()
            if code and agentvers.parse(version):
                return {"product": str(doc.get("name") or _NAMES.get(code, code)), "code": code,
                        "version": version, "eap": suffix, "branch": _branch(build) or ".".join(version.split(".")[:2]),
                        "build": build, "where": str(_where(d)), "source": str(d / "product-info.json")}, note
    text = _read(d / "build.txt")
    m = _BUILD.match((text or "").strip())
    if m and _branch(f"{m.group(2)}.0"):
        code = m.group(1)
        return {"product": _NAMES.get(code, code), "code": code, "version": "", "eap": "",
                "branch": _branch(f"{m.group(2)}.0"), "build": f"{m.group(2)}.{m.group(3)}", "where": str(_where(d)),
                "source": str(d / "build.txt")}, note
    return None, note


def installed(home: Path, stats: dict | None = None, *, env: dict | None = None, system: bool = True,
              root_list: list[Path] | None = None) -> tuple[list[dict], list[Finding]]:
    stats = stats if stats is not None else {}
    out, notes, seen = [], [], set()
    for r, depth in (roots(home, env, system) if root_list is None else [(Path(x), MAX_DEPTH) for x in root_list]):
        if not fsutil.is_dir(r):
            continue
        for d in _install_dirs(r, stats, depth):
            key = str(_where(d))
            if key in seen:
                continue
            seen.add(key)
            inst, note = read_install(d)
            if note:
                notes.append(note)
            if inst:
                out.append(inst)
    return out, notes


# ------------------------------------------------------------------ matching

def _hit(inst: dict, row: dict) -> str:
    """'yes' / 'maybe' / '' for one install and one advisory row."""
    if inst["code"] not in row["codes"]:
        return ""
    ranges = row["ranges"]
    if inst["version"]:
        v = inst["version"]
        if inst["eap"]:
            pre = f"{v}-{re.sub(r'[^0-9A-Za-z.]', '', inst['eap']).lower() or 'eap'}"
            if any(agentvers.in_range(pre, r) for r in ranges):
                # an EAP/RC of a release the bulletin calls fixed may already carry the fix: can't tell
                return "maybe" if not any(agentvers.in_range(v, r) for r in ranges) else "yes"
            return ""
        return "yes" if any(agentvers.in_range(v, r) for r in ranges) else ""
    lo, hi = f"{inst['branch']}.0", f"{inst['branch']}.9999.9999"     # build.txt only: the release line is known
    a, b = (any(agentvers.in_range(x, r) for r in ranges) for x in (lo, hi))
    return "yes" if a and b else "maybe" if a or b else ""


def _fix_for(inst: dict, row: dict) -> str:
    """The row's fixed version for this install's release line (the lowest fixed version not below it)."""
    cur = agentvers.parse(inst["version"] or f"{inst['branch']}.0")
    fixes = sorted((f for f in row["fixed"] if agentvers.parse(f)), key=agentvers.parse)
    for f in fixes:
        if cur is None or agentvers.parse(f) > cur:
            return f
    return fixes[-1] if fixes else ""


def _up(s: Severity) -> Severity:
    return Severity(min(int(s) + 1, int(Severity.CRITICAL)))


def _down(s: Severity) -> Severity:
    return Severity(max(int(s) - 1, int(Severity.LOW)))


def committed_claude_hooks(repos) -> list[str]:
    """`.claude/settings.json` files with hooks that are committed to a scanned repo (repohooks' own parsing)."""
    out = []
    for r in repos or ():
        p = Path(r) / ".claude" / "settings.json"
        if not fsutil.is_file(p):
            continue
        try:
            doc = json.loads(_read(p) or "")
        except ValueError:
            continue
        if not isinstance(doc, dict):
            continue
        from . import discover
        if ".claude/settings.json" not in repohooks.tracked_paths(discover.resolve_git_dir(Path(r)),
                                                                   [".claude/settings.json"]):
            continue
        if repohooks._hook_groups(p, doc, True, "Claude Code"):
            out.append(str(p))
    return out


def finding(inst: dict, rows: list[tuple[dict, str]], reviewed: str, hooks: list[str]) -> Finding:
    rows = sorted(rows, key=lambda x: (-int(_SEV[x[0]["severity"]]), x[0]["id"]))
    sure = [r for r, h in rows if h == "yes"]
    worst = max((_SEV[r["severity"]] for r in sure), default=None)
    if worst is None:                                   # only "can't tell" matches: one step lower
        worst = _down(max(_SEV[r["severity"]] for r, _ in rows))
    bumped = bool(hooks) and any(r.get("claude_hooks") for r, h in rows)
    sev = _up(worst) if bumped else worst
    ver = inst["version"] + (f" {inst['eap']}" if inst["eap"] else "") if inst["version"] else \
        f"{inst['branch']}.x (build {inst['build']})"
    n = len(rows)
    verb = "is affected by" if sure else "may be affected by"
    targets = [_fix_for(inst, r) for r, _ in rows]
    target = max((t for t in targets if t), key=agentvers.parse, default="")
    ids_key = hashlib.sha256(",".join(sorted(r["id"] for r, _ in rows)).encode()).hexdigest()[:8]
    lines = "; ".join(f"{r['id']} {r['severity']}{' (CVSS ' + str(r['cvss']) + ')' if r.get('cvss') else ''}: "
                      f"{r['product']} — {r['summary']}, fixed in {', '.join(r['fixed'])}"
                      + ("" if h == "yes" else " (can't tell from the files whether this build has the fix)")
                      for r, h in rows)
    how = ("JetBrains Toolbox → the IDE's ⋮ menu → Update, or in the IDE Help → Check for Updates "
           "(macOS: the app menu → Check for Updates)")
    rem = f"Upgrade {inst['product']} to {target} or later: {how}."
    if bumped:
        rem += (" Until then don't open the repos with committed Claude Code hooks in Rider, or review the hook "
                "commands first: " + ", ".join(hooks[:3]) + ".")
    return Finding(
        rule="ide.jetbrains-vulnerable", category="integrity", severity=sev,
        title=f"{inst['product']} {ver} {verb} {n} known vulnerabilit{'y' if n == 1 else 'ies'} in its AI/agent "
              f"features",
        location=inst["where"], subject=f"jetbrains:{inst['code']}@{inst['version'] or inst['branch']}:{ids_key}",
        detail=(f"{lines}. Version read from {inst['source']}"
                + (f" (build {inst['build']})" if inst["build"] and inst["version"] else "")
                + "; nothing was run."
                + (" EAP/RC builds are compared as pre-releases of their version." if inst["eap"] else "")
                + (f" Raised one step: {len(hooks)} scanned repo(s) commit a .claude/settings.json with hooks, which "
                   f"is what Rider's Claude Code hook migration ran ({hooks[0]})." if bumped else "")
                + f" Source: JetBrains' bulletin {rows[0][0]['source']} (table reviewed {reviewed})."),
        remediation=rem)


def audit(home: Path, stats: dict | None = None, *, env: dict | None = None, repos=(), system: bool = True,
          installs: list[dict] | None = None, root_list: list[Path] | None = None) -> list[Finding]:
    stats = stats if stats is not None else {}
    notes: list[Finding] = []
    if installs is None:
        installs, notes = installed(home, stats, env=env, system=system, root_list=root_list)
    stats["jetbrains_ides"] = len(installs)
    reviewed, table = bundled()
    hooks = None
    out: list[Finding] = list(notes)
    for inst in installs:
        rows = [(r, h) for r in table if (h := _hit(inst, r))]
        if not rows:
            continue
        if hooks is None:
            hooks = committed_claude_hooks(repos)
        out.append(finding(inst, rows, reviewed, hooks))
    if stats.get("jetbrains_walk_truncated"):
        out.append(Finding(rule="scanner.budget-exhausted", category="scanner", severity=Severity.INFO,
                           title="JetBrains install search stopped at its folder limit",
                           location=str(home), subject="jetbrains:walk",
                           detail=f"{stats['jetbrains_walk_truncated']} root(s) had more than {MAX_DIRS} folders; "
                                  f"IDEs further down weren't checked.",
                           remediation="Check the IDE versions in JetBrains Toolbox."))
    return out
