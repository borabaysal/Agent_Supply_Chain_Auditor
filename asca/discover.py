"""Repository and generic MCP-client config discovery."""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import gitconfig, hermes, mcp, secrets
from .model import Finding, Severity
from . import fsutil

MAX_DEPTH = 4


def resolve_git_dir(worktree: Path) -> Path | None:
    dot = worktree / ".git"
    if fsutil.is_dir(dot):
        return dot
    if fsutil.is_file(dot):  # worktree / submodule: "gitdir: <path>"
        try:
            line = dot.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if line.startswith("gitdir:"):
            p = Path(line[7:].strip())
            p = p if p.is_absolute() else (worktree / p)
            return p.resolve() if fsutil.exists(p) else None
    return None


def find_repos(roots: list[Path]) -> list[Path]:
    """Worktrees under each root (root included), without following symlinks."""
    from . import progress
    found: list[Path] = []
    walked = 0
    for root in roots:
        root = root.expanduser()
        if not root.is_dir():
            continue
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            walked += 1
            progress.update(f"{walked:,} folders, {len(found)} repos")
            if resolve_git_dir(d):
                found.append(d)
            if depth >= MAX_DEPTH:
                continue
            try:
                children = sorted(d.iterdir())
            except OSError:
                continue
            for c in children:
                if c.is_dir() and not c.is_symlink() and c.name not in hermes.SKIP_DIRS and not c.name.startswith("."):
                    stack.append((c, depth + 1))
    # stable + unique
    seen, uniq = set(), []
    for r in found:
        k = str(r.resolve())
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


PROJECT_MCP = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", "opencode.json",
               "opencode.jsonc", ".opencode/opencode.json", ".opencode/opencode.jsonc", ".pi/mcp.json")


def audit_repo(worktree: Path) -> list[Finding]:
    git_dir = resolve_git_dir(worktree)
    if not git_dir:
        return []
    out = hermes.audit_git_dir(git_dir, worktree)
    common = git_dir / "commondir"
    if common.is_file():  # linked worktree: shared config lives in the common dir
        try:
            cdir = (git_dir / common.read_text(encoding="utf-8").strip()).resolve()
            out += hermes.audit_git_dir(cdir, worktree)
        except OSError:
            pass
    # project-level MCP configs travel with the repo, so they are attacker-influenced too
    for name in PROJECT_MCP:
        p = worktree / name
        if p.is_file():
            out += audit_json_mcp(p, scope="project")
    return out


def global_git_configs(env: dict | None = None) -> list[Path]:
    env = env if env is not None else dict(os.environ)
    home = Path(env.get("HOME", str(Path.home())))
    xdg = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
    paths = [Path(env["GIT_CONFIG_GLOBAL"])] if env.get("GIT_CONFIG_GLOBAL") else [home / ".gitconfig",
                                                                                   xdg / "git" / "config"]
    if not env.get("GIT_CONFIG_NOSYSTEM"):
        paths.append(Path(env.get("GIT_CONFIG_SYSTEM") or "/etc/gitconfig"))
    return [p for p in paths if p.is_file()]


def audit_global_git(env: dict | None = None) -> list[Finding]:
    out: list[Finding] = []
    configs = global_git_configs(env)
    fsmonitor_disabled = False
    for p in configs:
        entries = gitconfig.parse(p.read_text(encoding="utf-8", errors="replace"), str(p))
        out += gitconfig.audit_entries(entries, scope="global")
        out += gitconfig.audit_remote_credentials(entries)
        out += gitconfig.audit_exfil_remotes(entries)      # url.<exfil host>.insteadOf rewrites every repo's pushes
        if any(e.key == "core.fsmonitor" and e.value.strip().lower() in ("false", "0", "no", "off") for e in entries):
            fsmonitor_disabled = True
    if not fsmonitor_disabled:
        out.append(Finding(
            rule="git.global-fsmonitor-default", category="repo-config", severity=Severity.LOW,
            title="Global git config does not disable core.fsmonitor",
            location=str(configs[0]) if configs else "~/.gitconfig", subject="core.fsmonitor",
            detail="Defence in depth only: a repo-local value still overrides the global one, so this does NOT "
                   "protect against GitSpawn by itself — but it removes accidental inheritance.",
            remediation="git config --global core.fsmonitor false",
        ))
    return out


class UnsupportedFormat(ValueError):
    """The file can't be parsed on this Python (TOML needs tomllib, Python 3.11+)."""


def load_mcp_doc(path: Path):
    """Parse an MCP client config: JSON (most clients), JSONC (VS Code), or TOML (Codex CLI).

    An empty or whitespace-only file means "no servers yet" (Antigravity creates a 0-byte
    ``~/.gemini/config/mcp_config.json`` before any server is added), so it returns ``{}``; a leading UTF-8 BOM
    (Windows editors) is ignored. Real broken content (truncated, garbage) still raises: that's the fail-closed
    tamper signal."""
    text = path.read_text(encoding="utf-8-sig")
    if not text.strip():
        return {}
    if path.suffix in (".yaml", ".yml"):
        from . import yamlmini
        doc = yamlmini.load(text)
        if isinstance(doc, dict) and isinstance(doc.get("extensions"), dict):
            # goose: extensions.<name>.{cmd,args,envs,uri}
            return {"mcp_servers": {k: {"command": v.get("cmd"), "args": v.get("args"), "env": v.get("envs"),
                                        "url": v.get("uri"), "enabled": v.get("enabled", True)}
                                    for k, v in doc["extensions"].items() if isinstance(v, dict)}}
        return doc
    if path.suffix == ".toml":
        try:
            import tomllib
        except ImportError:
            raise UnsupportedFormat("reading TOML needs Python 3.11+ (tomllib)") from None
        doc = tomllib.loads(text)
        # Codex: [mcp_servers.<name>] -> same shape as Hermes, iter_servers handles it
        return doc
    try:
        doc = json.loads(text)
    except ValueError:
        doc = json.loads(_strip_jsonc(text))
    from . import opencode, pi
    if opencode.is_opencode_config(path, doc):         # mcp.servers.<name> (v2) / mcp.<name> (v1), command array
        return opencode.mcp_shape(doc)
    if pi.is_pi_mcp(path) and pi.mcp_shape_problem(doc):   # Pi: mcpServers only; an unknown shape isn't a pass
        raise ValueError(f"not Pi's mcp.json format: {pi.mcp_shape_problem(doc)}")
    return doc


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings (VS Code settings files)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    import re
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def audit_json_mcp(path: Path, scope: str = "user") -> list[Finding]:
    """scope: "user" for client configs (load in every project), "project" for a repo's own MCP files."""
    try:
        doc = load_mcp_doc(path)
    except UnsupportedFormat as exc:
        return [Finding("scanner.unsupported", "scanner", Severity.LOW, f"MCP config {path.name} not checked: {exc}",
                        str(path), detail="This Python can't read the file, so its MCP servers weren't audited.",
                        remediation="Run asca with Python 3.11 or newer.")]
    except (OSError, ValueError) as exc:
        return [Finding("scanner.parse-error", "scanner", Severity.MEDIUM, f"MCP config {path.name} unreadable",
                        str(path), detail=f"{exc}. Not audited (fail closed).",
                        remediation="Fix the file so it can be audited.")]
    out: list[Finding] = []
    from . import mcpscope
    for loc, name, spec in mcp.iter_servers(doc, origin=str(path)):
        out += mcp.audit_server(loc, name, spec)
        out += mcpscope.audit(loc, name, spec, scope=scope)
    return out


# Well-known MCP client config locations (user-level). Project-level files are found
# per repo by audit_repo. Missing files are simply skipped.
CLIENT_CONFIGS = [
    ".claude.json",                                                    # Claude Code
    ".claude/settings.json",
    ".cursor/mcp.json",                                                # Cursor
    ".codeium/windsurf/mcp_config.json",                               # Windsurf
    ".gemini/settings.json",                                           # Gemini CLI
    ".gemini/config/mcp_config.json",                                  # Antigravity (app, IDE, CLI)
    ".codex/config.toml",                                              # OpenAI Codex CLI
    ".config/opencode/opencode.json",                                  # OpenCode
    ".config/opencode/opencode.jsonc",
    ".config/opencode/config.json",
    ".config/goose/config.yaml",                                       # goose (YAML: parsed via yamlmini)
    ".pi/agent/mcp.json",                                              # Pi (also $PI_CODING_AGENT_DIR/mcp.json)
    ".config/Claude/claude_desktop_config.json",                       # Claude Desktop (Linux)
    "Library/Application Support/Claude/claude_desktop_config.json",   # Claude Desktop (macOS)
    "AppData/Roaming/Claude/claude_desktop_config.json",               # Claude Desktop (Windows)
    ".config/Code/User/mcp.json",                                      # VS Code (Linux)
    "Library/Application Support/Code/User/mcp.json",                  # VS Code (macOS)
    "AppData/Roaming/Code/User/mcp.json",                              # VS Code (Windows)
]


def default_client_configs(home: Path) -> list[Path]:
    out = [home / c for c in CLIENT_CONFIGS if (home / c).is_file()]
    from . import pi
    moved = pi.agent_dir(home) / "mcp.json"            # $PI_CODING_AGENT_DIR (Pi's --agent-dir sets it too)
    if moved not in out and moved.is_file() and (not fsutil.HOME_ONLY or fsutil.inside(moved, home)):
        out.append(moved)
    return out


def audit_client_configs(paths: list[Path], stats: dict) -> list[Finding]:
    out: list[Finding] = []
    for p in paths:
        try:
            doc = load_mcp_doc(p)
        except (OSError, ValueError):
            doc = None
        n = len(mcp.iter_servers(doc, origin=str(p))) if doc is not None else 0
        stats["mcp_servers"] = stats.get("mcp_servers", 0) + n
        out += audit_json_mcp(p)
        out += secrets.audit_permissions(p, label=p.name)
    return out
