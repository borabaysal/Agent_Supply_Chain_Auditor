""".env files that nothing guards (``repo.env-*``), and the guard lines the inventory watches.

Apiiro (2026) saw coding agents delete the ``.env`` lines from ``.gitignore``, ``.cursorignore``,
``.qwenignore``, ``.crushignore`` and Claude Code's ``permissions.deny``, then read or commit the key. asca
already finds the key; this reports the missing guard, and ``asca inventory`` reports a guard line that
disappeared (``inventory.guard-removed``).

| Finding | Severity |
|---|---|
| ``repo.env-committed``: a ``.env`` holding secret-shaped values is in the git index | high |
| ``repo.env-guard-missing``: such a ``.env`` isn't excluded by the repo's ``.gitignore`` | medium |
| ``repo.env-agent-unguarded``: it is git-ignored, the repo is set up for a coding agent, and no agent ignore file or Claude deny rule covers it | low |

Values are never printed. Template files (``.env.example``, ``.sample``, ``.template``, ``.dist``) are skipped.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import repohooks, secrets
from .allowlist import _gi_regex, gitignored
from .model import Finding, Severity

AGENT_IGNORE_FILES = (".cursorignore", ".qwenignore", ".crushignore", ".geminiignore", ".aiderignore",
                      ".codeiumignore", ".aiexclude")
CLAUDE_SETTINGS = (".claude/settings.json", ".claude/settings.local.json")
AGENT_MARKERS = (".claude", ".cursor", ".qwen", ".crush", ".gemini", "CLAUDE.md", "AGENTS.md", "GEMINI.md",
                 ".cursorrules", ".windsurfrules", ".clinerules") + AGENT_IGNORE_FILES
TEMPLATE = re.compile(r"\.(example|sample|template|dist|defaults?|tpl|schema)$", re.I)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"}
MAX_DEPTH = 3
MAX_ENV_BYTES = 256 * 1024
ENV_TOKEN = re.compile(r"(^|[/\s(*])\.env")          # a guard line about .env files


def env_files(root: Path) -> list[str]:
    """Relative posix paths of .env files up to MAX_DEPTH levels down (templates skipped)."""
    out = []
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        if len(d.parts) - root_depth >= MAX_DEPTH:
            dirnames[:] = []
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS and not os.path.islink(d / x))
        for f in sorted(filenames):
            if (f == ".env" or f.startswith(".env.")) and not TEMPLATE.search(f):
                out.append((d / f).relative_to(root).as_posix())
    return out


def _secret_count(p: Path) -> int:
    try:
        if p.stat().st_size > MAX_ENV_BYTES:
            return 0
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    return len(secrets.scan_text(text, str(p), context=".env"))


def ignore_rules(path: Path) -> list[str]:
    try:
        return [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return []


def _matches_ignore(lines: list[str], rel: str) -> bool:
    """gitignore-style match for one ignore file at the repo root (agent ignore files use that syntax)."""
    parts, hit = rel.split("/"), False
    for line in lines:
        neg = line.startswith("!")
        line = line[1:] if neg else line
        dir_only = line.endswith("/")
        line = line.strip("/") if dir_only else line
        anchored = line.startswith("/") or "/" in line
        rx = _gi_regex(line.lstrip("/"))
        for k in range(1, len(parts) + 1):
            if dir_only and k == len(parts):
                continue
            if rx.match("/".join(parts[:k]) if anchored else parts[k - 1]):
                hit = not neg
                break
    return hit


def claude_deny_rules(path: Path) -> list[str]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    deny = (doc.get("permissions") or {}).get("deny") if isinstance(doc, dict) else None
    return [r for r in deny if isinstance(r, str)] if isinstance(deny, list) else []


def _deny_covers(rules: list[str], rel: str) -> bool:
    for r in rules:
        m = re.fullmatch(r"\s*(Read|Edit|Write)\((.+)\)\s*", r)
        if not m:
            continue
        pat = m.group(2).strip()
        if pat.startswith("//") or pat.startswith("~"):        # absolute / home paths: not about this repo
            continue
        pat = pat[2:] if pat.startswith("./") else pat.lstrip("/")
        if _matches_ignore([pat], rel):
            return True
    return False


def guards(root: Path) -> list[tuple[str, str]]:
    """[(file rel, guard line)] for every .env guard line in the repo's ignore files and Claude deny lists."""
    out = []
    for rel in (".gitignore",) + AGENT_IGNORE_FILES:
        out += [(rel, ln) for ln in ignore_rules(root / rel) if ENV_TOKEN.search(ln) and not ln.startswith("!")]
    for rel in CLAUDE_SETTINGS:
        out += [(rel, r) for r in claude_deny_rules(root / rel) if ".env" in r]
    return out


def audit_repo(root: Path, git_dir: Path | None, *, assume_committed: bool = False) -> list[Finding]:
    out: list[Finding] = []
    envs = [(rel, n) for rel in env_files(root) if (n := _secret_count(root / rel))]
    if not envs:
        return out
    tracked = set(r for r, _ in envs) if assume_committed else repohooks.tracked_paths(git_dir, [r for r, _ in envs])
    agent_lines = {f: ignore_rules(root / f) for f in AGENT_IGNORE_FILES if (root / f).is_file()}
    deny = [r for f in CLAUDE_SETTINGS for r in claude_deny_rules(root / f)]
    agent_repo = any((root / m).exists() for m in AGENT_MARKERS)
    for rel, n in envs:
        p = root / rel
        covering = [f for f, lines in agent_lines.items() if _matches_ignore(lines, rel)]
        if _deny_covers(deny, rel):
            covering.append("Claude permissions.deny")
        agents = f" Agent guards covering it: {', '.join(covering)}." if covering else \
            " No agent ignore file or Claude deny rule covers it, so a coding agent reads it freely."
        if rel in tracked and not assume_committed:
            out.append(Finding(
                rule="repo.env-committed", category="secrets", severity=Severity.HIGH,
                title=f"{rel} with {n} secret-shaped value(s) is committed to git", location=str(p), subject=rel,
                detail="Everyone with the repo (and every fork, CI log and backup) has these values." + agents,
                remediation=f"Rotate the keys first (deleting the file doesn't remove them from history), then "
                            f"`git rm --cached {rel}`, add `.env*` and `!.env.example` to .gitignore, and add "
                            f"`Read(./.env*)` to .claude/settings.json `permissions.deny`."))
        elif not gitignored(root, rel):
            out.append(Finding(
                rule="repo.env-guard-missing", category="secrets", severity=Severity.MEDIUM,
                title=f"{rel} holds {n} secret-shaped value(s) and .gitignore doesn't exclude it",
                location=str(p), subject=rel,
                detail="One `git add .` (yours or an agent's) commits it. Apiiro saw coding agents remove the .env "
                       "line from .gitignore before committing." + agents,
                remediation="Add `.env*` and `!.env.example` to .gitignore, and protect it from agents too "
                            "(`.cursorignore`, `Read(./.env*)` in .claude/settings.json `permissions.deny`)."))
        elif agent_repo and not covering:
            out.append(Finding(
                rule="repo.env-agent-unguarded", category="secrets", severity=Severity.LOW,
                title=f"{rel} is git-ignored but no coding-agent rule keeps agents out of it",
                location=str(p), subject=rel,
                detail=f"It holds {n} secret-shaped value(s). .gitignore stops commits, not reads: agents open "
                       f"it, and the value lands in their transcripts and prompts.",
                remediation="Add `Read(./.env*)` to .claude/settings.json `permissions.deny` (and `.env*` to "
                            ".cursorignore if you use Cursor). `asca inventory --repos` then tells you if a "
                            "guard line disappears."))
    return out
