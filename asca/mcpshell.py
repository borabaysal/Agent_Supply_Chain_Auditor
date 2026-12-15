"""mcp-shell-server (PyPI, tumf): ``git`` on its command allowlist (``mcp.shell-allows-git``). Config text only.

The server runs only commands named in ``ALLOW_COMMANDS`` (alias ``ALLOWED_COMMANDS``) or fully matching a regex in
``ALLOW_PATTERNS``, both comma-separated (``src/mcp_shell_server/command_validator.py`` at 1.1.15: entries are
stripped, names compared exactly, patterns with ``re.fullmatch``; a pattern holding whitespace or ``;&|<>``` is
rejected by the server, so it is skipped here too).

Allowing ``git`` has been the way in for five of its advisories (GHSA-jm26-853c-62h9, CVE-2026-85735 /
GHSA-56qh-7rgp-wfgr, GHSA-557w-q6m7-9qjf, GHSA-7v25-vcp6-4hcr, GHSA-g5pp-52qm-8mp8): git runs programs named in its
configuration (``core.fsmonitor``, ``diff.external``, ``core.editor``, hooks …), and each fix blocked another spelling.
1.1.14 rejects every ``git -c`` override, but its README still says hooks, editors, merge strategies, textconv drivers
and other configuration-driven helpers "remain delegated authority": a repository whose ``.git/config`` names a
program (GitSpawn's ``core.fsmonitor``) still runs it on ``git status``.

- on a version with a git advisory, ``mcp.vulnerable-version`` is raised to critical (``escalation``);
- on any version (or an unpinned launch), ``mcp.shell-allows-git`` (medium) says that ``git`` stays a way to run code.
"""
from __future__ import annotations

import re

from .model import Finding, Severity

RULE = "mcp.shell-allows-git"
PACKAGE = "mcp-shell-server"
REPO = "https://github.com/tumf/mcp-shell-server"
_UNSAFE_PATTERN = re.compile(r"[\s;&|<>`]")
_GIT_NAMES = ("git", "git.exe")


def _norm(token: str) -> str:
    base = re.split(r"[\\/]", token)[-1]
    base = re.split(r"[<>=!~@ \[]", base)[0]
    base = base[:-4] if base.lower().endswith((".exe", ".cmd")) else base
    return re.sub(r"[-_.]+", "-", base).lower()


def is_shell_server(argv: list[str]) -> bool:
    """A launch of the PyPI mcp-shell-server: uvx/pipx, its installed `mcp-shell-server` executable, `uv run`, or
    `python -m mcp_shell_server`. npm has unrelated packages of that name (`mcp-shell-server`,
    `@mako10k/mcp-shell-server`), so a node runner anywhere on the line (also behind `cmd /c`) and scoped names
    don't count."""
    from . import mcp
    if not argv:
        return False
    node = set(mcp._NODE_RUNNERS) | {"npm", "pnpm", "yarn", "node", "docker", "podman"}
    if any(_norm(a) in node for a in argv):
        return False
    return any(_norm(a) == PACKAGE for a in argv
               if not a.startswith("@") and (not a.startswith("-") or a.startswith("--from=")))


def git_allowed(env: dict | None) -> str | None:
    """How the env lets the server run git (shown in the finding), or None. Values are config text, never secrets."""
    env = env or {}
    names = []
    for key in ("ALLOW_COMMANDS", "ALLOWED_COMMANDS"):
        v = env.get(key)
        if isinstance(v, str):
            names += [(key, c.strip()) for c in v.split(",") if c.strip()]
    for key, c in names:
        if re.split(r"[\\/]", c)[-1].lower() in _GIT_NAMES:
            return f"`{key}` lists `{c}`"
    pats = env.get("ALLOW_PATTERNS")
    if isinstance(pats, str):
        for p in (x.strip() for x in pats.split(",")):
            if not p or _UNSAFE_PATTERN.search(p):
                continue
            try:
                rx = re.compile(p)
            except re.error:
                continue
            if any(rx.fullmatch(n) for n in _GIT_NAMES):
                return f"`ALLOW_PATTERNS` entry `{p}` matches `git`"
    return None


def escalation(rows: list[dict], env: dict | None) -> tuple[Severity, str] | None:
    """For mcp.vulnerable-version: critical when a matching advisory is a git bypass and git is allowed here."""
    how = git_allowed(env)
    git_rows = [r for r in rows if r.get("git")]
    if not how or not git_rows:
        return None
    ids = ", ".join(sorted({r["ids"][0] for r in git_rows}))
    return Severity.CRITICAL, (f" This config allows git ({how}), which is exactly what {ids} need"
                               f"{'s' if len(git_rows) == 1 else ''}: any text the agent reads can run commands.")


def audit_launch(location: str, name: str, argv: list[str], env: dict | None,
                 version: str | None) -> list[Finding]:
    if not is_shell_server(argv):
        return []
    how = git_allowed(env)
    if not how:
        return []
    ver = f" {version}" if version else ""
    return [Finding(
        rule=RULE, category="mcp", severity=Severity.MEDIUM,
        title=f"Shell MCP server `{name}` (mcp-shell-server{ver}) allows `git`",
        location=f"{location}.env", subject=f"{name}:{PACKAGE}:git",
        detail=(f"{how}. git runs programs named in its own configuration: `core.fsmonitor` on `git status` "
                f"(GitSpawn), hooks, `diff.external`, editors, textconv and merge drivers. Five mcp-shell-server "
                f"advisories were bypasses through an allowed git, and 1.1.14 blocks every `git -c` override, but its "
                f"README says configuration-driven helpers \"remain delegated authority\": a repository whose "
                f".git/config names a program, or a tool that can write that file, still turns `git status` into "
                f"any command. The allowlist says \"git only\"; git's config decides what actually runs ({REPO})."),
        remediation=("Take `git` off ALLOW_COMMANDS / ALLOW_PATTERNS, or run the server in the sandbox its README "
                     "asks for (a container or a dedicated user without your keys and credentials). Keep it on "
                     "1.1.14 or later, and run `asca --repos <dir>` on the folders it works in: that reports "
                     "`git.fsmonitor`, `git.config-hook` and the other programs a repository's config would run."))]
