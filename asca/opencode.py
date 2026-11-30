"""OpenCode (``agent.opencode-*``): saved "always allow" web-fetch approvals and allow-all permission config.

OpenCode 2.4.2 changed "Always allow" for a web fetch to cover that one site; before, it saved a rule that
allowed **every** URL, and the release says "Approvals saved by earlier versions stay as they were"
(anomalyco/opencode PR #66000). Those rules live in OpenCode's SQLite database (``permission`` table:
``project_id, action, resource``), ``$OPENCODE_DB`` or ``$XDG_DATA_HOME/opencode/opencode.db``
(``~/.local/share/opencode/opencode.db``; other channels use ``opencode-<channel>.db``).

| Finding | Severity |
|---|---|
| ``agent.opencode-webfetch-allow-all``: a saved ``webfetch`` approval for resource ``*`` | medium |
| ``agent.opencode-allow-all``: config sets every tool to ``allow`` (v1 ``"permission": "allow"``) | medium |
| ``agent.opencode-webfetch-config-allow``: config lets web fetch reach any URL without asking | low |

The database is opened read-only (``mode=ro``, falling back to ``immutable=1``); only the permission table is
read. MCP servers in OpenCode configs go through the normal MCP checks (``asca.discover``), and the installed
version through ``agent.vulnerable-version`` (the MCP OAuth RCE fixed in 1.18.33 without a CVE).
"""
from __future__ import annotations

import fnmatch
import json
import os
import sqlite3
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

CONFIG_NAMES = ("opencode.json", "opencode.jsonc", "config.json")


def config_dir(home: Path, env: dict) -> Path:
    return (Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else home / ".config") / "opencode"


def config_files(home: Path, env: dict | None = None) -> list[Path]:
    env = dict(os.environ) if env is None else env
    out = [config_dir(home, env) / n for n in CONFIG_NAMES]
    if env.get("OPENCODE_CONFIG"):
        out.insert(0, Path(env["OPENCODE_CONFIG"]).expanduser())
    return [p for p in out if fsutil.is_file(p)]


def databases(home: Path, env: dict | None = None) -> list[Path]:
    env = dict(os.environ) if env is None else env
    if env.get("OPENCODE_DB"):
        p = Path(env["OPENCODE_DB"]).expanduser()
        return [p] if fsutil.is_file(p) else []
    data = (Path(env["XDG_DATA_HOME"]) if env.get("XDG_DATA_HOME") else home / ".local" / "share") / "opencode"
    try:
        return sorted(p for p in data.glob("opencode*.db") if fsutil.is_file(p))
    except OSError:
        return []


def is_opencode_config(path: Path, doc) -> bool:
    if not isinstance(doc, dict):
        return False
    schema = str(doc.get("$schema") or "")
    return "opencode.ai" in schema or path.name in ("opencode.json", "opencode.jsonc") or (
        path.name == "config.json" and path.parent.name == "opencode")


def mcp_shape(doc: dict) -> dict:
    """OpenCode MCP servers in the shape asca.mcp reads. v2: ``mcp.servers.<name>`` with ``disabled``; v1:
    ``mcp.<name>`` with ``enabled``. Both: ``type`` local/remote, ``command`` as an array, ``environment``."""
    block = doc.get("mcp")
    if not isinstance(block, dict):
        return {}
    servers = block["servers"] if isinstance(block.get("servers"), dict) else block
    out = {}
    for name, s in servers.items():
        if not isinstance(s, dict):
            continue
        cmd = s.get("command")
        argv = [str(c) for c in cmd] if isinstance(cmd, list) else ([cmd] if isinstance(cmd, str) else [])
        out[name] = {"command": argv[0] if argv else None, "args": argv[1:], "env": s.get("environment"),
                     "url": s.get("url"), "headers": s.get("headers"), "cwd": s.get("cwd"),
                     "enabled": not s.get("disabled", False) and s.get("enabled", True) is not False}
    return {"mcpServers": out}


def _load(path: Path):
    from .discover import _strip_jsonc
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(_strip_jsonc(text))


def _config_findings(path: Path, doc: dict) -> list[Finding]:
    out = []
    perm = doc.get("permission")                       # v1
    if perm == "allow":
        out.append(Finding(
            rule="agent.opencode-allow-all", category="agent-config", severity=Severity.MEDIUM,
            title="OpenCode runs every tool without asking (\"permission\": \"allow\")", location=str(path),
            subject="opencode:permission:allow",
            detail="Shell commands, edits, reads outside the project and web fetches all run without a prompt. "
                   "A prompt injection in a fetched page or a file then has nothing in its way.",
            remediation="Set `permission` to an object and keep `bash`, `edit` and `webfetch` on `ask`."))
        return out
    allow_web = isinstance(perm, dict) and perm.get("webfetch") == "allow"
    rules = doc.get("permissions")                      # v2: ordered list, last match wins
    if isinstance(rules, list):
        last = None
        for r in rules:
            if isinstance(r, dict) and fnmatch.fnmatchcase("webfetch", str(r.get("action", ""))) \
                    and str(r.get("resource", "")) in ("*", "**"):
                last = r.get("effect")
        allow_web = allow_web or last == "allow"
    if allow_web:
        out.append(Finding(
            rule="agent.opencode-webfetch-config-allow", category="agent-config", severity=Severity.LOW,
            title="OpenCode config lets web fetch reach any URL without asking", location=str(path),
            subject="opencode:config:webfetch",
            detail="An injected instruction can make the agent fetch an attacker URL with data in it (a common "
                   "exfiltration route) and nobody is asked.",
            remediation="Allow the sites you need by pattern and leave everything else on `ask`."))
    return out


def _saved_allow_all(db: Path) -> tuple[list[str], str]:
    last = ""
    for q in ("?mode=ro", "?mode=ro&immutable=1"):
        try:
            con = sqlite3.connect(f"file:{db}{q}", uri=True, timeout=1.0)
            try:
                cols = {r[1] for r in con.execute("PRAGMA table_info(permission)")}
                if not {"action", "resource"} <= cols:
                    return [], ""
                proj = "project_id" if "project_id" in cols else "''"
                rows = con.execute(f"SELECT {proj} FROM permission WHERE action = 'webfetch' "
                                   f"AND resource IN ('*', '**')").fetchall()
            finally:
                con.close()
            return [str(r[0] or "global") for r in rows], ""
        except sqlite3.Error as exc:
            last = f"{type(exc).__name__}: {exc}"
    return [], last


def audit(home: Path, stats: dict, env: dict | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    out: list[Finding] = []
    for p in config_files(home, env):
        try:
            doc = _load(p)
        except (OSError, ValueError):
            continue                                    # parse errors are reported by the MCP config audit
        if isinstance(doc, dict):
            out += _config_findings(p, doc)
    dbs = databases(home, env)
    stats["opencode_databases"] = len(dbs)
    for db in dbs:
        projects, err = _saved_allow_all(db)
        if err:
            out.append(Finding(
                rule="scanner.parse-error", category="scanner", severity=Severity.LOW,
                title=f"OpenCode database {db.name} couldn't be read", location=str(db), subject="opencode-db",
                detail=f"{err}. Saved approvals weren't checked.", remediation="Re-run when OpenCode isn't writing."))
        elif projects:
            out.append(Finding(
                rule="agent.opencode-webfetch-allow-all", category="agent-config", severity=Severity.MEDIUM,
                title=f"OpenCode has {len(projects)} saved \"always allow\" web-fetch approval(s) for every URL",
                location=str(db), subject=f"opencode:webfetch:*:{len(projects)}",
                detail="Before OpenCode 2.4.2, \"Always allow\" on one web fetch saved `webfetch: * -> allow`. 2.4.2 "
                       "made new approvals per site but kept the old ones, so the agent still fetches any URL "
                       f"without asking in {len(set(projects))} project(s).",
                remediation="Delete the rule: `sqlite3 " + str(db) + " \"DELETE FROM permission WHERE "
                            "action='webfetch' AND resource='*'\"` (OpenCode closed), then approve sites one by one."))
    return out
