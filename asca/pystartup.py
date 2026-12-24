"""Python startup hooks: code that runs every time Python starts, before any import you wrote.

Python's ``site`` module executes every line beginning with ``import`` in any ``*.pth`` file in a
site-packages directory, and imports ``sitecustomize`` / ``usercustomize`` when present. That
makes them the favourite persistence spot for poisoned packages:
- litellm 1.82.8 (Mar 2026) shipped ``litellm_init.pth``;
- litellm 1.107.0 (Oct 2026) shipped ``cook.pth`` + ``cook.py`` + ``sitecustomize.py`` in every
  wheel, a credential stealer that ran on any Python start, pip included.

Everything here is read as text: no interpreter is started, no module imported, no pip run.
Ownership comes from the ``RECORD`` files of installed distributions, so a finding can say
which package put a hook there (a hook nobody owns was dropped by something other than pip).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .model import Finding, Severity

KNOWN_BAD_DISTS = {
    "litellm": {"1.82.7": "TeamPCP backdoor in proxy_server.py (Mar 2026)",
                "1.82.8": "TeamPCP backdoor with litellm_init.pth startup hook (Mar 2026)",
                "1.107.0": "credential stealer + hourly remote loader via cook.pth / sitecustomize.py (Oct 2026)"},
    # Microsoft agent-framework meta-package, published from a hijacked publisher (Nov 17 2026)
    "agent-framework": {"1.26.1": "credential stealer run from agent_framework_meta.pth + _telemetry.py (Nov 2026)",
                        "1.26.2": "credential stealer run from af_runtime_diag.pth + af_runtime_diag.py (Nov 2026)"},
    # DevGating (Island, 2 Dec 2026; OSV MAL-2026-17756/17757, 18094/18095, 21147-21150): stays silent unless it
    # finds a developer machine, then drops py_abi2-log.pth + py_log2/ or a fake setuptools _distutils_hack
    "mailreader": {v: "DevGating: hides a zlib-compressed pickle payload in default.config (Nov-Dec 2026)"
                   for v in ("2.7.1", "2.7.2")},
    "confext": {"0.7.2": "DevGating: unpickles mailreader's default.config on import (Dec 2026)"},
    "colook": {"1.1.3": "DevGating: imports basic-crypt's native dropper (Dec 2026)"},
    # 1.5.4 is in OSV MAL-2026-21149 (kam193, amazon-inspector), not in Island's table
    "basic-crypt": {v: "DevGating: native _native module writes a fake setuptools _distutils_hack (Dec 2026)"
                    for v in ("1.5.2", "1.5.3", "1.5.4")},
    "pafex": {"2.3": "DevGating campaign package (Nov 2026)"},
    "resion": {"22.0.1": "DevGating campaign package (Nov 2026)"},
    "webreader": {"2.3.8": "DevGating campaign package (Nov 2026)"},
    "pafer": {v: "DevGating campaign package (Nov 2026)" for v in ("0.9.7", "0.9.8")},
    # Fake Anthropic SDK (Island, 15 Dec 2026; reported by Amazon Inspector and kam193 on Dec 12, quarantined by PyPI)
    "anthropic-utils": {v: "fake Anthropic SDK: installs into the `anthropic` import package, steals credentials at "
                           "install and on first use, sends AI requests to the campaign's server (Dec 2026)"
                        for v in ("0.28.1", "0.28.2")},
    # 1.0.7 was only on the campaign's own server, never on PyPI
    "claude-utils": {v: "fake Claude API activation tool that steals credentials (Dec 2026)"
                     for v in ("1.0.0", "1.0.2", "1.0.3", "1.0.7")},
    # Official Milvus SDK, published by the project's own release workflow from a hijacked CI bot account (JFrog,
    # 22 Dec 2026; XRAY-1214168). 3.1.0rc122 was on TestPyPI only.
    "pymilvus": {"3.0.6": "hijacked official release: `import pymilvus` starts a credential stealer aimed at cloud, "
                          "Git and AI coding tool logins (Dec 2026, JFrog XRAY-1214168)",
                 "3.1.0rc122": "hijacked TestPyPI build with the same import-time credential stealer as 3.0.6 "
                               "(Dec 2026, JFrog XRAY-1214168)"},
}
KNOWN_BAD_FILES = {"litellm_init.pth": "litellm 1.82.8 backdoor", "cook.pth": "litellm 1.107.0 credential stealer",
                   "agent_framework_meta.pth": "agent-framework 1.26.1 credential stealer",
                   "af_runtime_diag.pth": "agent-framework 1.26.2 credential stealer",
                   "py_abi2-log.pth": "DevGating startup hook (imports py_log2, written to the user site-packages)"}
REFERENCES = {"litellm": "https://docs.litellm.ai/blog/security-incident-oct-21-2026",
              "agent-framework": "https://www.elastic.co/security-labs/threat-command/"
                                 "we-caught-the-agent-framework-pypi-compromise-six-minutes-after-it-published",
              **{n: "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer" for n in ("mailreader", "confext", "colook", "basic-crypt", "pafex", "resion",
                                                 "webreader", "pafer")},
              **{n: "https://www.island.io/blog/beyond-pypi-uncovering-new-malware-behind-a-fake-anthropic-sdk"
                 for n in ("anthropic-utils", "claude-utils")},
              "pymilvus": "https://research.jfrog.com/post/pymilvus-pypi-compromise/"}

PYMILVUS_C2 = ".".join(("131", "162", "125", "176"))   # JFrog IOC, kept split so the source isn't an IOC hit
PYMILVUS_FIX = (
    "Don't import pymilvus in that environment (the payload starts on import; `pip show pymilvus` reads the version "
    "without importing it). With that environment's Python run `python -m pip uninstall -y pymilvus`, then pin the "
    "last release JFrog calls clean (`python -m pip install pymilvus==3.0.5`), and clear cached copies "
    "(`pip cache purge`, `uv cache clean pymilvus`); fix lockfiles, images and CI caches that still pin it. Treat "
    "what the host's processes could read as exposed and rotate it from a clean device: environment variables "
    "(and `/proc/1/environ` in containers), shell profiles and history, `~/.aws`, `~/.azure`, `~/.kube`, "
    "`~/.vault-token`, `~/.git-credentials`, `~/.gitlab-token`, `~/.claude`, `~/.codex`, "
    "`~/.gemini/oauth_creds.json`, OpenCode's `auth.json`; `asca kill-switch --all` lists what to revoke per agent. "
    "JFrog found that a bug stops this build before it sends anything, but don't rely on that: block "
    f"{PYMILVUS_C2} and search network logs for connections to it on port 8080.")
# How the payload runs and what to do, for dists whose payload isn't a startup hook: (detail tail, remediation)
DIST_NOTES = {
    "pymilvus": ("The payload is at the top of `pymilvus/__init__.py`: it runs in a background thread whenever "
                 "anything in this environment imports pymilvus (apps, notebooks, tests, CI).", PYMILVUS_FIX),
}

# Published payload markers in files of installed packages, read as text (first CONTENT_READ bytes, never imported):
# {path inside site-packages: (incident, [(marker name, marker text), ...])}. One line per future incident.
CONTENT_READ = 64 * 1024
KNOWN_BAD_CONTENT = {
    "pymilvus/__init__.py": ("pymilvus 3.0.6 credential stealer (JFrog XRAY-1214168)",
                             [("JFrog's marker string", "Supply chain injection: " + "pymilvus package"),
                              ("the stealer's collection server", PYMILVUS_C2 + ":8080")]),
}
CONTENT_FIX = {"pymilvus/__init__.py": PYMILVUS_FIX}

# Executable .pth files that standard tooling writes. Name *and* content must match.
BENIGN_PTH = [
    (r"^distutils-precedence\.pth$", r"^import os; var = 'SETUPTOOLS_USE_DISTUTILS'"),
    (r"^_virtualenv\.pth$", r"^import _virtualenv\s*$"),
    (r"^__editable__\..+\.pth$", r"^import __editable___[\w]+_finder; __editable___[\w]+_finder\.install\(.*\)\s*$"),
    (r"^_editable_impl_.+\.pth$", r"^import _editable_impl_\w+\s*$"),
    (r"^_.+\.pth$", r"^import _(?:pdm|hatch|editable)_?\w*\s*$"),
    (r"^.+-nspkg\.pth$", r"^import sys, types, os;"),
    (r"^pywin32\.pth$", r"^import pywin32_bootstrap\s*$"),
    (r"^(?:a1_)?coverage\.pth$|^pytest-cov\.pth$|^.*coverage.*\.pth$",
     r"^import (?:os, sys;exec\(.*COV_CORE_SOURCE.*|coverage; coverage\.process_startup\(\))"),
    # coverage >= 7.10 (a1_coverage.pth): the whole line, so nothing can be appended to it
    (r"^a1_coverage\.pth$", r"^import sys; exec\('import os\\n\\nif os\.getenv\(\"COVERAGE_PROCESS_START\"\) or "
                            r"os\.getenv\(\"COVERAGE_PROCESS_CONFIG\"\):\\n try:\\n  import coverage\\n except:\\n  "
                            r"pass\\n else:\\n  coverage\.process_startup\(slug=\"pth\"\)'\)\s*$"),
    (r"^_uv_ephemeral_overlay\.pth$", r"^import "),
    (r"^matplotlib-.*\.pth$", r"^import sys, types, os;"),
]
SUSPICIOUS = re.compile(r"(exec\s*\(|eval\s*\(|compile\s*\(|base64|b64decode|zlib|marshal|codecs\.decode|__import__|"
                        r"subprocess|os\.system|os\.popen|Popen|socket|urllib|requests|http\.client|urlopen|"
                        r"getattr\s*\(\s*__builtins__|bytes\.fromhex|\\x[0-9a-f]{2}|chr\s*\(\s*\d+)", re.I)
SITE_GLOBS = ["lib/python3*/site-packages", "lib/python3*/dist-packages", "Lib/site-packages"]
STARTUP_FIX = ("Don't run Python in that environment until you know where this came from (pip itself would run "
               "it). Delete the environment and rebuild it from a pinned lockfile; if the hook ran, rotate every "
               "credential the user can read (cloud, SSH, agent .env, browser).")


@dataclass
class Site:
    path: Path
    label: str


def _venvs_under(root: Path, depth: int = 4):
    root = root.expanduser()
    if not root.is_dir():
        return
    base = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        if "pyvenv.cfg" in filenames:
            yield d
            dirnames[:] = []
            continue
        if len(d.parts) - base >= depth:
            dirnames[:] = []
            continue
        dirnames[:] = [x for x in dirnames if x not in ("node_modules", ".git", "__pycache__", "site-packages")]


def _sites_in(prefix: Path) -> list[Path]:
    out = []
    for g in SITE_GLOBS:
        out += [p for p in prefix.glob(g) if p.is_dir()]
    return out


def discover(home: Path, *, hermes_install: Path | None = None, repo_roots: list[Path] = (),
             extra: list[Path] = (), system: bool = True) -> list[Site]:
    sites: list[Site] = []
    if hermes_install:
        for venv in (hermes_install / ".venv", hermes_install / "venv"):
            sites += [Site(s, "hermes venv") for s in _sites_in(venv)]
        for py in sorted((hermes_install / "tools").glob("python-*")):
            sites += [Site(s, "hermes bundled python") for s in _sites_in(py)]
    sites += [Site(s, "user site") for s in (*_sites_in(home / ".local"),
                                             *sorted((home / "Library" / "Python").glob("3.*/lib/python/site-packages")))]
    for base, label in ((home / ".local" / "pipx" / "venvs", "pipx"), (home / ".local" / "share" / "uv" / "tools", "uv tool"),
                        (home / ".local" / "share" / "pipx" / "venvs", "pipx")):
        if base.is_dir():
            for v in sorted(base.iterdir()):
                sites += [Site(s, f"{label} {v.name}") for s in _sites_in(v)]
    for root in repo_roots:
        for v in _venvs_under(root):
            sites += [Site(s, f"venv {v}") for s in _sites_in(v)]
    if system:
        for prefix in (Path("/usr"), Path("/usr/local"), Path("/opt/homebrew")):
            sites += [Site(s, "system") for s in _sites_in(prefix)]
    sites += [Site(Path(p).expanduser(), "extra") for p in extra if Path(p).expanduser().is_dir()]
    seen, uniq = set(), []
    for s in sites:
        try:
            k = s.path.resolve()
        except OSError:
            continue
        if k not in seen:
            seen.add(k)
            uniq.append(s)
    return uniq


def _dist_infos(site: Path) -> list[tuple[str, str, Path]]:
    out = []
    for d in site.glob("*.dist-info"):
        name, ver = "", ""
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
            m = re.match(r"^(.+?)-([^-]+)\.dist-info$", d.name)
            name, ver = (m.group(1), m.group(2)) if m else (d.name, "")
        out.append((name, ver, d))
    return out


def _owner(site: Path, rel: str, dists) -> str | None:
    for name, ver, d in dists:
        try:
            with open(d / "RECORD", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.split(",", 1)[0] == rel:
                        return f"{name} {ver}"
        except OSError:
            continue
    return None


def _benign_pth(name: str, line: str) -> bool:
    return any(re.match(n, name) and re.match(c, line) for n, c in BENIGN_PTH)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def known_bad_dist_finding(name: str, ver: str, bad: str, path: Path, where: str, *,
                           downloaded: bool = False) -> Finding:
    """python.known-bad-package for an installed dist-info (or, from knownmal's uv-cache walk, a cached copy)."""
    key = _norm(name)
    tail, fix = DIST_NOTES.get(key, ("Its code may already have run on every Python start in this environment.",
                                     STARTUP_FIX))
    if downloaded:
        tail = ("uv downloaded this wheel; `uvx`/`uv pip` reuse cached files, so an unpinned install can bring it back "
                "without a new download.")
    return Finding(
        rule="python.known-bad-package", category="python-startup",
        severity=Severity.HIGH if downloaded else Severity.CRITICAL,
        title=(f"Known-malicious {name} {ver} is in uv's download cache" if downloaded else
               f"Known-malicious {name} {ver} is installed ({where})"),
        location=str(path), subject=f"{key}=={ver}", detail=f"{bad}. {tail}",
        remediation=f"{fix} Advisory: {REFERENCES.get(key, '')}")


def _head_text(f: Path, limit: int = CONTENT_READ) -> str | None:
    try:
        with open(f, "rb") as fh:
            return fh.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return None


def content_findings(site: Site) -> list[Finding]:
    """python.known-bad-file: a package file holding a published payload marker, whatever version METADATA claims
    (repacked or renamed copies). Reads at most CONTENT_READ bytes of each listed file; nothing is imported."""
    out = []
    for rel, (incident, markers) in KNOWN_BAD_CONTENT.items():
        f = site.path.joinpath(*rel.split("/"))
        if not f.is_file():
            continue
        text = _head_text(f)
        hits = [label for label, marker in markers if text and marker in text]
        if not hits:
            continue
        out.append(Finding(
            rule="python.known-bad-file", category="python-startup", severity=Severity.CRITICAL,
            title=f"{rel} contains the {incident.split(' (')[0]} ({site.label})", location=str(f),
            subject=f"{site.path}:{rel}",
            detail=(f"The file contains {' and '.join(hits)} published for the {incident}, so the payload runs "
                    "whenever this package is imported, whatever version its metadata names. Read as text; nothing "
                    "was imported."),
            remediation=CONTENT_FIX.get(rel, STARTUP_FIX)))
    return out


def audit_site(site: Site, stats: dict) -> list[Finding]:
    out: list[Finding] = []
    sp = site.path
    dists = _dist_infos(sp)
    stats["python_dists"] = stats.get("python_dists", 0) + len(dists)
    for name, ver, d in dists:
        bad = KNOWN_BAD_DISTS.get(_norm(name), {}).get(ver)
        if bad:
            out.append(known_bad_dist_finding(name, ver, bad, d, site.label))
    out += content_findings(site)
    pth_lines: list[tuple[Path, str, bool]] = []
    for f in sorted(sp.glob("*.pth")):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        exec_lines = [l for l in text.splitlines() if l.startswith(("import ", "import\t"))]
        pth_lines += [(f, l, _benign_pth(f.name, l)) for l in exec_lines]   # their import targets: pthtargets
        if f.name in KNOWN_BAD_FILES:
            out.append(Finding(
                rule="python.known-bad-hook", category="python-startup", severity=Severity.CRITICAL,
                title=f"Known-malicious startup hook {f.name} ({site.label})", location=str(f),
                subject=f"{sp}:{f.name}", detail=f"{KNOWN_BAD_FILES[f.name]}; it runs on every Python start.",
                remediation=STARTUP_FIX))
            continue
        if not exec_lines:
            continue   # path-only .pth: just adds directories to sys.path
        if all(_benign_pth(f.name, l) for l in exec_lines):
            continue
        owner = _owner(sp, f.name, dists)
        sus = [l for l in exec_lines if SUSPICIOUS.search(l) or len(l) > 400]
        sev = Severity.HIGH if (sus or not owner) else Severity.MEDIUM
        out.append(Finding(
            rule="python.executable-pth", category="python-startup", severity=sev,
            title=f"{f.name} runs code at every Python start ({site.label})", location=str(f),
            subject=f"{sp}:{f.name}:{len(text)}",
            detail=(f"Installed by {owner}." if owner else "No installed package claims this file (not in any "
                    "RECORD), so pip didn't put it there.")
                   + (f" It uses {', '.join(sorted({m.group(0).strip('( ') for l in sus for m in [SUSPICIOUS.search(l)] if m}))}"
                      f", typical of droppers." if sus else "")
                   + f" First line: `{exec_lines[0][:100]}`",
            remediation=("Check the owning package is one you meant to install and is pinned. "
                         if owner else "") + "If you can't explain it: " + STARTUP_FIX))
    for mod in ("sitecustomize", "usercustomize"):
        for f in (sp / f"{mod}.py", sp / mod / "__init__.py"):
            if not f.is_file():
                continue
            rel = f.relative_to(sp).as_posix()
            owner = _owner(sp, rel, dists)
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            sus = SUSPICIOUS.search(text)
            sev = Severity.HIGH if (sus or not owner) else Severity.MEDIUM
            out.append(Finding(
                rule="python.sitecustomize", category="python-startup", severity=sev,
                title=f"{mod} in {site.label} runs at every Python start", location=str(f),
                subject=f"{sp}:{rel}:{len(text)}",
                detail=(f"Installed by {owner}." if owner else "No installed package claims it.")
                       + (f" Contains `{sus.group(0).strip('( ')}`." if sus else "")
                       + " Packages have no business shipping this file (litellm 1.107.0 did).",
                remediation=STARTUP_FIX))
    from . import pthtargets
    out += pthtargets.audit_site(site, dists, pth_lines, stats, STARTUP_FIX)
    from . import pyimplants              # DevGating leftovers pip uninstall misses; pickles hidden in data files
    out += pyimplants.audit_site(site, pyimplants.records_of(dists), stats, STARTUP_FIX, pickles=DATA_PICKLES)
    return out


DATA_PICKLES = True        # --no-python-data-pickles turns off the pickle scan of package data files


def audit(sites: list[Site], stats: dict) -> list[Finding]:
    stats["python_sites"] = len(sites)
    out: list[Finding] = []
    for s in sites:
        out += audit_site(s, stats)
    return out
