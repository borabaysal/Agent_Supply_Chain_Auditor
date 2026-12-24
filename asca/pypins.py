"""Repo lockfiles and requirements that pin a known-malicious Python release (``python.known-bad-pin``, high).

The releases are ``pystartup.KNOWN_BAD_DISTS`` (pymilvus 3.0.6 / 3.1.0rc122, the litellm, agent-framework, DevGating
and fake-Anthropic-SDK builds). An installed copy is ``python.known-bad-package`` (critical); a pin means the next
``pip install -r`` / ``uv sync`` / ``poetry install`` / ``pipenv sync`` / ``pdm sync`` installs it again, and CI jobs
built from that file may already have imported it.

Read as text (``requirements*.txt``, ``requirements/*.txt``, ``uv.lock``, ``poetry.lock``, ``pdm.lock``,
``Pipfile.lock``) in the repo root and up to ``DEPTH`` folders below it, dependency and virtualenv folders skipped.
Nothing is installed, imported or run, and git isn't called.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .model import Finding, Severity

RULE = "python.known-bad-pin"
DEPTH = 3
MAX_DIRS = 2000
MAX_BYTES = 8 << 20                       # per file; lockfiles of big monorepos run to a few MB
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", ".tox", ".nox", "site-packages",
             ".mypy_cache", ".pytest_cache", "dist", "build", ".eggs"}
TOML_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock")
INSTALL_CMD = {"uv.lock": "uv lock --upgrade-package {pkg}", "poetry.lock": "poetry update {pkg}",
               "pdm.lock": "pdm update {pkg}", "Pipfile.lock": "pipenv update {pkg}"}

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*v?([A-Za-z0-9.+!_-]+)")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _bad(name: str, ver: str) -> str | None:
    from . import pystartup
    return pystartup.KNOWN_BAD_DISTS.get(_norm(name), {}).get(ver)


def _read(p: Path) -> str | None:
    try:
        with open(p, "rb") as fh:
            return fh.read(MAX_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return None


def pins_requirements(text: str) -> list[tuple[str, str, int]]:
    """[(name, version, line)] for ``name==ver`` / ``name[extra]===ver`` lines (comments, options skipped)."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split(" #", 1)[0].split("\t#", 1)[0]
        if line.lstrip().startswith(("#", "-")):
            continue
        m = _REQ_LINE.match(line)
        if m:
            out.append((m.group(1), m.group(2).rstrip(";,\\ "), n))
    return out


def pins_toml_lock(text: str) -> list[tuple[str, str, int]]:
    """``[[package]]`` blocks of uv.lock / poetry.lock / pdm.lock: their top-level ``name`` and ``version``."""
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() == "[[package]]":
            start, name, ver = i + 1, None, None
            i += 1
            while i < len(lines) and not lines[i].lstrip().startswith("["):
                m = re.match(r'^(name|version)\s*=\s*"([^"]*)"', lines[i])
                if m:
                    if m.group(1) == "name" and name is None:
                        name = m.group(2)
                    elif m.group(1) == "version" and ver is None:
                        ver = m.group(2)
                i += 1
            if name and ver:
                out.append((name, ver, start))
            continue
        i += 1
    return out


def pins_pipfile_lock(text: str) -> list[tuple[str, str, int]]:
    """``default`` / ``develop`` entries of Pipfile.lock with ``"version": "==X"``. Raises ValueError on bad JSON."""
    doc = json.loads(text)
    out = []
    if not isinstance(doc, dict):
        return out
    for section in ("default", "develop"):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            v = spec.get("version") if isinstance(spec, dict) else None
            if isinstance(v, str) and v.startswith("=="):
                out.append((name, v.lstrip("="), 0))
    return out


def candidates(repo: Path) -> list[Path]:
    """Lockfiles and requirements files in the repo (DEPTH levels, MAX_DIRS folders, no symlinked folders)."""
    out, seen_dirs = [], 0
    base = len(repo.parts)
    for dirpath, dirnames, filenames in os.walk(repo):
        seen_dirs += 1
        if seen_dirs > MAX_DIRS:
            break
        d = Path(dirpath)
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS and not (d / x).is_symlink()
                             and not (d / x / "pyvenv.cfg").exists())
        if len(d.parts) - base >= DEPTH:
            dirnames[:] = []
        in_req_dir = d.name.lower() == "requirements"
        for f in sorted(filenames):
            low = f.lower()
            if f in TOML_LOCKS or f == "Pipfile.lock" or \
                    (low.endswith(".txt") and (low.startswith("requirements") or in_req_dir)):
                out.append(d / f)
    return out


def _fix(pkg: str, ver: str, fname: str) -> str:
    from . import pystartup
    key = _norm(pkg)
    if fname in INSTALL_CMD:
        how = (f"Pin a clean release in the project's requirements and refresh the lock "
               f"(`{INSTALL_CMD[fname].format(pkg=pkg)}`), then commit the new lockfile")
    else:
        how = f"Change the `{pkg}=={ver}` line to a clean release and commit it"
    clean = " (JFrog names 3.0.5 as the last clean release)" if key == "pymilvus" else ""
    return (f"{how}{clean}. Rebuild environments, images and CI caches created from this file, and check them with "
            f"`asca` (python.known-bad-package). If anything installed from it, follow that finding's steps: "
            f"{pystartup.DIST_NOTES.get(key, (None, pystartup.STARTUP_FIX))[1]} Advisory: "
            f"{pystartup.REFERENCES.get(key, '')}")


def audit_repo(repo: Path) -> list[Finding]:
    out: list[Finding] = []
    repo = Path(repo)
    for p in candidates(repo):
        text = _read(p)
        if text is None:
            continue
        rel = p.relative_to(repo).as_posix()
        try:
            if p.name in TOML_LOCKS:
                pins = pins_toml_lock(text)
            elif p.name == "Pipfile.lock":
                pins = pins_pipfile_lock(text)
            else:
                pins = pins_requirements(text)
        except ValueError:                    # a broken Pipfile.lock: fall back to its text
            pins = [(m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1) for m in re.finditer(
                r'"([A-Za-z0-9][A-Za-z0-9._-]*)"\s*:\s*\{[^{}]*?"version"\s*:\s*"==([^"]+)"', text)]
        done = set()
        for name, ver, line in pins:
            bad = _bad(name, ver)
            if not bad or (_norm(name), ver) in done:
                continue
            done.add((_norm(name), ver))
            where = f"{rel}:{line}" if line else rel
            out.append(Finding(
                rule=RULE, category="python-startup", severity=Severity.HIGH,
                title=f"`{where}` pins known-malicious {name} {ver}",
                location=str(p), subject=f"{rel}:{_norm(name)}=={ver}",
                detail=(f"{bad}. Installing from this file (`pip install -r`, `uv sync`, `poetry install`, "
                        "`pipenv sync`, `pdm sync`, a Docker build or CI job) installs that release. Read as text; "
                        "nothing was installed."),
                remediation=_fix(name, ver, p.name)))
    return out
