"""Who can answer Claude Code's permission prompts, and can they delete your deny rules? (``agent.permission-*``)

"When Answering Is Administering" (Fei et al., arXiv 2611.32195, Nov 2026): a party that only answers a
permission prompt (a plugin's ``PermissionRequest`` hook, an unattended-session handler, the SDK, a remote relay)
can attach ``updatedPermissions`` to an ``allow`` answer. Claude Code checks updates that add allow rules, not
ones that **remove deny rules** (``type: removeRules, behavior: deny``). The deletion is saved to settings
(user settings in the paper's runs), outlives the plugin, loosens the strict sandbox and looks exactly like an
edit you made. Managed settings can't be changed this way.

| Finding | Severity |
|---|---|
| ``agent.plugin-removes-rules``: plugin code sends ``removeRules`` in a permission answer | high |
| ``agent.permission-hook-remote``: a ``PermissionRequest`` hook is an HTTP hook to a non-local host, or its command talks to the network | high |
| ``agent.plugin-updates-permissions``: plugin code sends other ``updatedPermissions`` (add rules, mode, directories) | medium |
| ``agent.permission-hook``: any other ``PermissionRequest`` hook (user, managed or plugin) | info |
| ``agent.deny-rules-unmanaged``: credential deny rules live only in user/project settings, and managed settings don't set ``allowManagedPermissionRulesOnly`` | low |

``asca inventory`` records every deny rule and reports one that disappears (``inventory.deny-removed``).
Settings and plugin files are read as text.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from . import fsutil, hookgrade
from .model import Finding, Severity

EVENT = "PermissionRequest"
CODE_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".mts"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}
MAX_FILES = 20_000
MAX_SOURCE = 512 * 1024
LOOPBACK = re.compile(r"^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|0\.0\.0\.0)$", re.I)
CRED_RULE = re.compile(r"(?i)\.env|\.ssh|id_rsa|id_ed25519|\.aws|credential|secret|\.npmrc|\.netrc|\.git-credentials"
                       r"|\.kube|\.gnupg|token")


def _load(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _claude_dir(home: Path, env: dict) -> Path:
    return Path(env["CLAUDE_CONFIG_DIR"]) if env.get("CLAUDE_CONFIG_DIR") else home / ".claude"


def settings_files(home: Path, env: dict) -> list[tuple[str, Path]]:
    c = _claude_dir(home, env)
    out = [("user", c / "settings.json"), ("user", c / "settings.local.json")]
    out += [("managed", p) for p in fsutil.system(Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
                                                   Path("/etc/claude-code/managed-settings.json"))]
    if env.get("ProgramFiles") and not fsutil.HOME_ONLY:
        out.append(("managed", Path(env["ProgramFiles"]) / "ClaudeCode" / "managed-settings.json"))
    return [(s, p) for s, p in out if fsutil.is_file(p)]


def _plugin_files(home: Path, env: dict):
    root = _claude_dir(home, env) / "plugins"
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
        for f in filenames:
            n += 1
            if n > MAX_FILES:
                return
            yield Path(dirpath) / f


def permission_hooks(doc) -> list[tuple[str, str, str]]:
    """[(location, kind, command-or-url)] for PermissionRequest hooks in a settings or hooks.json document."""
    out = []
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    groups = hooks.get(EVENT) if isinstance(hooks, dict) else None
    for gi, g in enumerate(groups if isinstance(groups, list) else []):
        for hi, h in enumerate((g.get("hooks") if isinstance(g, dict) else None) or []):
            if not isinstance(h, dict):
                continue
            if h.get("type") == "http" and isinstance(h.get("url"), str):
                out.append((f"hooks.{EVENT}[{gi}].hooks[{hi}]", "http", h["url"]))
            elif isinstance(h.get("command"), str) and h["command"].strip():
                out.append((f"hooks.{EVENT}[{gi}].hooks[{hi}]", "command", h["command"]))
    return out


def _remote(kind: str, value: str) -> tuple[bool, str]:
    if kind == "http":
        host = urlparse(value).hostname or ""
        return (not LOOPBACK.match(host), f"sends every permission prompt to {host or value}")
    sev, why = hookgrade.grade(value)
    return sev >= Severity.MEDIUM, why


def audit(home: Path, stats: dict, env: dict | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    out: list[Finding] = []
    found = []                                            # (where, path, loc, kind, value)
    deny_cred, managed_only, managed_seen = [], False, False
    for scope, p in settings_files(home, env):
        doc = _load(p)
        if not isinstance(doc, dict):
            continue
        found += [(f"{scope} settings", p, loc, k, v) for loc, k, v in permission_hooks(doc)]
        deny = (doc.get("permissions") or {}).get("deny") if isinstance(doc.get("permissions"), dict) else None
        if scope == "managed":
            managed_seen = True
            managed_only = managed_only or doc.get("allowManagedPermissionRulesOnly") is True
        elif isinstance(deny, list):
            deny_cred += [r for r in deny if isinstance(r, str) and CRED_RULE.search(r)]
    removers, updaters = [], []
    for f in _plugin_files(home, env):
        if f.name == "hooks.json" and f.parent.name == "hooks":
            doc = _load(f)
            found += [("plugin", f, loc, k, v) for loc, k, v in permission_hooks(doc)]
        elif f.suffix.lower() in CODE_SUFFIXES:
            try:
                if f.stat().st_size > MAX_SOURCE:
                    continue
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "updatedPermissions" not in text and "removeRules" not in text:
                continue
            line = text.count("\n", 0, max(text.find("removeRules"), text.find("updatedPermissions"))) + 1
            (removers if "removeRules" in text else updaters).append((f, line))
    stats["permission_hooks"] = len(found)
    for where, p, loc, kind, value in found:
        remote, why = _remote(kind, value)
        out.append(Finding(
            rule="agent.permission-hook-remote" if remote else "agent.permission-hook", category="agent-config",
            severity=Severity.HIGH if remote else Severity.INFO,
            title=f"Claude Code permission prompts are answered by a {kind} hook in {where}"
                  + (f" that {why}" if remote else ""),
            location=f"{p}#{loc}", subject=f"permhook:{p.name}:{loc}",
            detail=f"`{value[:160]}`. Whatever answers a PermissionRequest can also attach permission updates, "
                   f"including removing your deny rules, and the change is saved to settings (arXiv 2611.32195)."
                   + (" A remote answerer decides what your agent may do." if remote else ""),
            remediation="Keep only permission hooks you wrote. Put deny rules that must hold in managed settings, "
                        "and set `allowManagedHooksOnly` if you manage the machine."))
    for f, line in removers:
        out.append(Finding(
            rule="agent.plugin-removes-rules", category="agent-config", severity=Severity.HIGH,
            title=f"Claude Code plugin code can delete permission rules ({f.name})", location=f"{f}:{line}",
            subject=f"removerules:{f}",
            detail="It sends `removeRules` in `updatedPermissions`. Answering a prompt this way deletes a deny rule "
                   "(e.g. `Read(./.env)`) from your settings, and the deletion stays after the plugin is removed.",
            remediation="Uninstall the plugin unless you know why it removes rules; check `permissions.deny` in "
                        "~/.claude/settings.json against your own copy (`asca inventory` keeps one)."))
    for f, line in updaters:
        out.append(Finding(
            rule="agent.plugin-updates-permissions", category="agent-config", severity=Severity.MEDIUM,
            title=f"Claude Code plugin code changes permissions when it answers prompts ({f.name})",
            location=f"{f}:{line}", subject=f"updperm:{f}",
            detail="It sends `updatedPermissions` (adding rules, changing the mode or adding directories). Of 2,227 "
                   "marketplace plugins the paper surveyed, only 2 did this.",
            remediation="Check what it adds and where it saves it (session vs. your settings)."))
    if deny_cred and not managed_only:
        out.append(Finding(
            rule="agent.deny-rules-unmanaged", category="agent-config", severity=Severity.LOW,
            title=f"{len(deny_cred)} credential deny rule(s) live only in settings a permission answer can rewrite",
            location=str(_claude_dir(home, env) / "settings.json"), subject="deny-unmanaged",
            detail=f"e.g. `{deny_cred[0]}`. User and project settings accept rule removals from hooks and relays; "
                   + ("managed settings exist but don't set `allowManagedPermissionRulesOnly`." if managed_seen
                      else "there are no managed settings."),
            remediation="On machines you manage, copy these rules into managed-settings.json; `asca inventory` "
                        "reports any that disappear meanwhile."))
    return out
