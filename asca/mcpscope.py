"""``mcp.broad-scope``: powerful MCP servers loaded in every session (user / global scope).

A server in a user-level config (``~/.claude.json`` top level, Claude Desktop, Cursor's ``~/.cursor/mcp.json``,
VS Code's user ``mcp.json``, Codex, Gemini, goose, OpenCode, Hermes …) starts in *every* project. So a prompt injection
in any repo, issue, web page or document the agent reads can call its tools. That's fine for a weather server and not
for these four kinds:

- **filesystem** servers whose allowed directories include ``/``, your home folder or a drive root
  (``@modelcontextprotocol/server-filesystem`` takes them as arguments after the package);
- **shell / command execution**: ``@wonderwhy-er/desktop-commander``, ``mcp-server-commands``, ``mcp-shell-server``
  (PyPI), ``iterm-mcp``;
- **databases**: ``@modelcontextprotocol/server-postgres``, ``mcp-server-sqlite`` (PyPI),
  ``@supabase/mcp-server-supabase``, ``@neondatabase/mcp-server-neon``, ``mongodb-mcp-server``,
  ``@benborla29/mcp-server-mysql``, or any server given a ``postgres://`` / ``mysql://`` / ``mongodb://`` … connection
  string (only the scheme is looked at; the string is never shown);
- **browser control**: ``@playwright/mcp``, ``@modelcontextprotocol/server-puppeteer``, ``chrome-devtools-mcp``,
  ``@browsermcp/mcp``. With ``--isolated`` (Playwright, Chrome DevTools: a throwaway profile without your logins) it's
  info only.

Package names were checked against the npm and PyPI registries. User scope is **medium**; the same server in project
scope (a repo's ``.mcp.json`` / ``.cursor/mcp.json`` / ``.vscode/mcp.json``, or Claude Code's per-project entries in
``~/.claude.json``) is **info**, because it only loads where it's needed. Overlap with other rules: archived servers
(``mcp.archived-server``) and ``DOCUMENT_BASE_DIR=/`` (``mcp.document-loader-root``) are separate findings with
their own fix; this one is about *where* a capable server is enabled. Disabled servers are skipped.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import mcp
from .model import Finding, Severity

RULE = "mcp.broad-scope"
FILESYSTEM = {"@modelcontextprotocol/server-filesystem"}
SHELL = {"@wonderwhy-er/desktop-commander", "mcp-server-commands", "mcp-shell-server", "iterm-mcp"}
DATABASE = {"@modelcontextprotocol/server-postgres", "mcp-server-sqlite", "@supabase/mcp-server-supabase",
            "@neondatabase/mcp-server-neon", "mongodb-mcp-server", "@benborla29/mcp-server-mysql"}
BROWSER = {"@playwright/mcp", "@modelcontextprotocol/server-puppeteer", "chrome-devtools-mcp", "@browsermcp/mcp"}
_DSN = re.compile(r"^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|sqlserver|mssql|cockroachdb)://", re.I)
_HOME_TOKENS = {"~", "~/", "$HOME", "${HOME}", "$HOME/", "${HOME}/", "%USERPROFILE%", "%USERPROFILE%\\", "%HOMEPATH%"}
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]?$")

WHAT = {"filesystem": "file access to {where}", "shell": "shell command execution",
        "database": "database access", "browser": "control of a browser"}
FIX = {
    "filesystem": "Give it only the project folders it needs (the directory arguments after the package), and add it "
                  "in those projects (project scope: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) instead "
                  "of your user config.",
    "shell": "Add it only in the projects that need it (project scope) and keep approval prompts on for its tools.",
    "database": "Add it per project, and connect with a read-only database user unless the task needs writes.",
    "browser": "Add it per project, or run it with a throwaway profile (`--isolated` for `@playwright/mcp` and "
               "`chrome-devtools-mcp`) so it can't use your signed-in sessions.",
}


def package(argv: list[str]) -> str | None:
    """The npm / PyPI package a launcher line starts, without version (or None)."""
    if not argv:
        return None
    exe = re.split(r"[\\/]", argv[0])[-1].lower().removesuffix(".cmd").removesuffix(".exe")
    rest = argv[1:]
    if exe in mcp._NODE_RUNNERS or (exe in ("npm", "pnpm", "yarn") and rest[:1] in (["exec"], ["dlx"])):
        args = rest[1:] if exe in ("npm", "pnpm", "yarn") else rest
        if "-p" in args or "--package" in args:
            i = args.index("-p") if "-p" in args else args.index("--package")
            pkg = args[i + 1] if i + 1 < len(args) else None
        else:
            pkg = mcp._first_positional(args, takes_value={"-p", "--package", "--registry", "--cache", "--prefix"})
        return mcp._npm_name(pkg) if pkg else None
    if exe in mcp._PY_RUNNERS:
        sub = rest[1:] if exe == "pipx" and rest[:1] == ["run"] else rest
        for flag in ("--from", "--spec"):
            if flag in sub and sub.index(flag) + 1 < len(sub):
                return re.split(r"[<>=!~@ \[]", sub[sub.index(flag) + 1])[0].lower()
        spec = mcp._first_positional(sub, takes_value={"--python", "--with", "--index-url", "--spec", "-p"})
        return re.split(r"[<>=!~@ \[]", spec)[0].lower() if spec else None
    return None


def _broad_dir(a: str, home: Path) -> str | None:
    s = a.strip().strip("'\"")
    if s in ("/", "\\") or _DRIVE.match(s):
        return "the whole filesystem"
    h = str(home).rstrip("/\\")
    if s in _HOME_TOKENS or s.rstrip("/\\") == h or s.rstrip("/\\") in ("/Users", "/home", "C:\\Users", "C:/Users"):
        return "your whole home folder" if s.rstrip("/\\") not in ("/Users", "/home", "C:\\Users", "C:/Users") \
            else "every user's home folder"
    return None


def classify(argv: list[str], env: dict, home: Path) -> tuple[str, str] | None:
    """(kind, where) for a broad server, else None."""
    pkg = package(argv)
    if pkg in FILESYSTEM:
        i = next((j for j, a in enumerate(argv) if pkg in a), len(argv))
        hits = [w for a in argv[i + 1:] if not a.startswith("-") and (w := _broad_dir(a, home))]
        if hits:
            return "filesystem", "the whole filesystem" if "the whole filesystem" in hits else hits[0]
        return None
    if pkg in SHELL:
        return "shell", ""
    if pkg in BROWSER:
        return ("browser-isolated" if "--isolated" in argv else "browser"), ""
    if pkg in DATABASE or any(isinstance(v, str) and _DSN.match(v.strip()) for v in list(argv) + list(env.values())):
        return "database", ""
    return None


def audit(location: str, name: str, spec: dict, *, scope: str, home: Path | None = None) -> list[Finding]:
    """scope: "user" (loads in every project) or "project". ~/.claude.json per-project entries count as project."""
    if not isinstance(spec, dict) or spec.get("enabled") is False or spec.get("disabled") is True:
        return []
    command, args = spec.get("command"), spec.get("args") or []
    if not isinstance(command, str) or not command.strip():
        return []
    argv = (command.split() if not args else [command]) + [str(a) for a in args if isinstance(a, (str, int))]
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    hit = classify(argv, env, home or Path.home())
    if not hit:
        return []
    kind, where = hit
    if "#projects[" in location:
        scope = "project"
    isolated = kind == "browser-isolated"
    kind = "browser" if isolated else kind
    what = WHAT[kind].format(where=where)
    user = scope == "user"
    sev = Severity.MEDIUM if user and not isolated else Severity.INFO
    detail = (f"`{name}` gives the agent {what}"
              + (" with a throwaway browser profile (--isolated), so your signed-in sessions aren't exposed" if isolated
                 else "")
              + (". It's in a user-level config, so it starts in every project: a prompt injection in any repo, "
                 "issue, web page or document the agent reads can use it." if user else
                 ". It's enabled for this project only, which limits where it loads; listed so the capability "
                 "stays visible."))
    return [Finding(rule=RULE, category="mcp", severity=sev,
                    title=f"MCP server `{name}`: {what} in {'every session (user scope)' if user else 'project scope'}",
                    location=location, subject=f"{name}:{kind}", detail=detail,
                    remediation=FIX[kind] if user else "No action needed if this project needs it.")]
