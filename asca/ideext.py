"""AI coding extensions in VS Code-family editors with known, unpatched flaws (``ide.extension-vulnerable``,
``ide.extension-token-readable``, and Amazon Q's downloaded runtime in ``asca.amazonq``; ``--no-ide-extensions`` to skip).

asca's inventory already lists editor extensions by id and version; this matches them against a small curated table
of advisories for AI coding extensions (``IDE_ADVISORIES``), the same model as the agent-version checks. Only
``package.json`` is read (``extensions.json`` decides which folder is current); nothing is run.

Bito (``Bito.Bito``), Akamai, 3 Dec 2026: on start-up the extension serves unauthenticated HTTP endpoints on a random
local port with ``Access-Control-Allow-Origin: *``. A webpage, browser extension or local script finds the port in
seconds, reads any file (including Bito's session token), overwrites files (shell start-up files, git hooks) through
``/write-file-common``, and runs commands through ``/execute-code-review-agent``. Akamai confirmed 1.6.8 and 1.7.0; Bito
hasn't responded, there's no CVE and no announced fix. 1.7.1 came out the day after the report: asca's maintainers
checked its code, and it newly restricts the permissions of Bito's token files, but both endpoints, the wildcard CORS
header and the unguarded git command are still there, so it's reported as "not confirmed fixed".

Token files (from the extension's own code): ``~/.bito/profile/*.json`` (``currentUserProfile.json`` before 1.7.0,
``profiles.json`` after) and ``~/.bitowingman/{env,config.json,config_bk.json}``, ``~/.bitowingman/ide_cra/config/*.json``.
``ide.extension-token-readable`` reports any of them readable by group/other (mode bits only, never the contents).
"""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from . import fsutil
from .inventory.collect import IDE_DIRS
from .model import Finding, Severity

AKAMAI = "https://www.akamai.com/blog/security-research/2026/dec/akamai-bito-flaw-950k-installs-command-execution"
_BITO_FIX = ("Disable or uninstall Bito until a fixed version is announced. Signing out doesn't invalidate the session "
             "token (Akamai), so ask Bito support to revoke your existing tokens. Rotate credentials in workspaces "
             "you opened while it ran, and check recently changed files, shell start-up files (~/.zshrc, ~/.bashrc, "
             "~/.profile …) and git hooks (.git/hooks) for code you didn't write.")

# id (lowercase) -> list of {versions | min/max, severity, title, detail, fix, source}
IDE_ADVISORIES: dict[str, list[dict]] = {
    "bito.bito": [
        {"versions": {"1.6.8", "1.6.9", "1.7.0"}, "severity": "high", "source": AKAMAI,
         "title": "command execution through unauthenticated local endpoints, no fixed version",
         "detail": ("Bito serves unauthenticated endpoints on a local port with a wildcard CORS header. Any webpage, "
                    "browser extension or local script can find the port in seconds, read your files and Bito session "
                    "token, overwrite files (shell start-up files, git hooks) and run commands as you. Akamai "
                    "confirmed 1.6.8 and 1.7.0 (1.6.9 sits between them); Bito hasn't responded and no CVE exists."),
         "fix": _BITO_FIX},
        {"versions": {"1.7.1"}, "severity": "medium", "source": AKAMAI,
         "title": "not confirmed fixed: the endpoints Akamai reported are still in 1.7.1",
         "detail": ("1.7.1 was released the day after Akamai's report (3 Dec 2026) with no security note. Its code "
                    "now restricts the permissions of Bito's token files, but /execute-code-review-agent and "
                    "/write-file-common, the wildcard CORS header and the unguarded git command are still there "
                    "(checked in the published 1.7.1 package). Treat it as vulnerable until Bito says otherwise."),
         "fix": _BITO_FIX},
    ],
}
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
_VDIR = re.compile(r"^(?P<id>[^.]+\.[^-]+(?:-[^-\d][^-]*)*)-(?P<v>\d+\.\d+\.\d+)")


def installed(home: Path, dirs: list[tuple[str, str | Path]] | None = None) -> list[dict]:
    """[{editor, id, version, path}] for extensions in the advisory table. package.json only."""
    out = []
    for editor, rel in (dirs if dirs is not None else IDE_DIRS):
        root = rel if isinstance(rel, Path) and rel.is_absolute() else home / rel
        if not root.is_dir():
            continue
        current = _current(root)
        try:
            entries = sorted(root.iterdir())
        except OSError:
            continue
        for d in entries:
            m = _VDIR.match(d.name)
            if not m or m.group("id").lower() not in IDE_ADVISORIES or not d.is_dir():
                continue
            if current is not None and d.name not in current:
                continue                                    # left behind after an update/uninstall
            try:
                pkg = json.loads((d / "package.json").read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            eid = f"{pkg.get('publisher', '')}.{pkg.get('name', '')}".lower()
            if eid in IDE_ADVISORIES and isinstance(pkg.get("version"), str):
                out.append({"editor": editor, "id": eid, "version": pkg["version"], "path": str(d)})
    return out


def _current(root: Path) -> set[str] | None:
    """Folder names VS Code lists as installed (extensions.json); None when there's no usable list."""
    try:
        doc = json.loads((root / "extensions.json").read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        doc = None
    names: set[str] = set()
    if isinstance(doc, list):
        for e in doc:
            if not isinstance(e, dict):
                continue
            loc = e.get("relativeLocation") or Path(str((e.get("location") or {}).get("fsPath")
                                                         or (e.get("location") or {}).get("path") or "")).name
            if loc:
                names.add(loc)
        return names or None
    try:
        obsolete = set(json.loads((root / ".obsolete").read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return None
    try:
        return {d.name for d in root.iterdir()} - obsolete
    except OSError:
        return None


def token_files(home: Path) -> list[Path]:
    out = []
    for d in (home / ".bito" / "profile", home / ".bitowingman" / "ide_cra" / "config"):
        try:
            out += sorted(p for p in d.iterdir() if p.suffix == ".json" and p.is_file() and not p.is_symlink())
        except OSError:
            pass
    out += [p for p in (home / ".bitowingman" / n for n in ("env", "config.json", "config_bk.json"))
            if p.is_file() and not p.is_symlink()]
    return out


def audit(home: Path, stats: dict | None = None, *, dirs=None) -> list[Finding]:
    stats = stats if stats is not None else {}
    out: list[Finding] = []
    inst = installed(home, dirs)
    stats["ide_advisory_extensions"] = len(inst)
    for i in inst:
        for adv in IDE_ADVISORIES[i["id"]]:
            if i["version"] not in adv["versions"]:
                continue
            out.append(Finding(
                rule="ide.extension-vulnerable", category="agent-config", severity=_SEV[adv["severity"]],
                title=f"{i['id']} {i['version']} in {i['editor']}: {adv['title']}", location=i["path"],
                subject=f"ide:{i['id']}:{i['version']}:{i['editor']}",
                detail=f"{adv['detail']} Source: {adv['source']}", remediation=adv["fix"]))
    if os.name != "nt":
        loose = [p for p in token_files(home) if _mode(p) & (stat.S_IRGRP | stat.S_IROTH)]
        if loose:
            out.append(Finding(
                rule="ide.extension-token-readable", category="secrets", severity=Severity.MEDIUM,
                title=f"Bito's session token files are readable by other users ({len(loose)})",
                location=str(loose[0]), subject="ide:bito-token-perms",
                detail=(f"{', '.join(f'{p} ({oct(_mode(p) & 0o777)})' for p in loose[:5])}. These hold your Bito "
                        f"session token, user ID and organisation (Akamai). Bito 1.7.1 restricts them itself; older "
                        f"versions leave them open. asca read the mode bits only."),
                remediation=(f"`{fsutil.cmd_chmod('600', loose)}`. If anyone else uses this machine, ask Bito "
                             f"support to revoke your tokens (signing out doesn't).")))
    from . import amazonq                      # Amazon Q's separately downloaded runtime (AWS bulletin 2026-206)
    out += amazonq.audit(home, stats, dirs=dirs)
    return out


def _mode(p: Path) -> int:
    try:
        return p.stat().st_mode
    except OSError:
        return 0
