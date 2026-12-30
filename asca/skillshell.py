"""Claude Code policy that would stop skills running shell for themselves (``agent.skill-shell-unrestricted``).

Two managed settings close the path a self-approving skill uses (code.claude.com/docs/en/settings-reference):

* ``disableSkillShellExecution: true`` replaces every `` !`...` `` and ```` ```! ```` command in skills and custom
  commands from user, project, plugin, synced and additional-directory sources with
  ``[shell command execution disabled by policy]``; "A ``true`` in managed settings can't be overridden by ``false``
  elsewhere". It doesn't stop Claude from following written instructions to run a script (VentureBeat, 23 Dec 2026).
* ``allowManagedPermissionRulesOnly: true`` (managed only) makes Claude Code v2.1.282+ ignore ``allowed-tools`` in a
  repository's ``.claude/`` skills and commands and in ``~/.claude/skills`` / ``~/.claude/commands``, so their
  commands go through the managed rules and the normal prompt.

This check reads the managed sources Claude Code would apply (the same precedence as ``agent.guard-hook-effective``:
MDM profile or HKLM policy, then ``managed-settings.json`` + ``managed-settings.d/``, then HKCU; a cached
``~/.claude/remote-settings.json`` counts when it sets a key) and reports when neither key is ``true``:

| finding | severity |
|---|---|
| neither key is set, and a personal skill/command (``~/.claude/skills``, ``~/.claude/commands``) pre-approves a code
  runner or carries an injected ``!`` command (with your own ``disableSkillShellExecution`` not set) | low |
| neither key is set, nothing like that installed | info |

Nothing is reported when Claude Code's folder doesn't exist, or under ``--home-only`` (the system folders holding
managed settings aren't read then, so the answer is unknown). Read-only; nothing is run.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from . import fsutil, guardhook
from .model import Finding, Severity
from .skillscan import selfexec

RULE = "agent.skill-shell-unrestricted"
DOCS_DSSE = "https://code.claude.com/docs/en/settings-reference#disableskillshellexecution"
DOCS_AMPRO = "https://code.claude.com/docs/en/settings-reference#allowmanagedpermissionrulesonly"
KEYS = ("disableSkillShellExecution", "allowManagedPermissionRulesOnly")
MAX_FILES = 500

_PY_SET = ("import json,os,shutil,sys;p=sys.argv[1];e=os.path.exists(p);d=json.load(open(p)) if e else {};"
           "d.get(\"disableSkillShellExecution\") is True and sys.exit(\"disableSkillShellExecution is already set\");"
           "e and shutil.copy(p,p+\".bak\");os.makedirs(os.path.dirname(p),exist_ok=True);"
           "d[\"disableSkillShellExecution\"]=True;json.dump(d,open(p,\"w\"),indent=2)")


def managed_file(platform: str, env: dict) -> str:
    """Where Claude Code's file-based managed settings live (code.claude.com/docs/en/managed-settings)."""
    if platform.startswith("win"):
        return str(Path(env.get("ProgramFiles") or "C:\\Program Files") / "ClaudeCode" / "managed-settings.json")
    if platform == "darwin":
        return "/Library/Application Support/ClaudeCode/managed-settings.json"
    return "/etc/claude-code/managed-settings.json"


def fix_command(path: str) -> str:
    """POSIX one-liner that adds ``disableSkillShellExecution: true`` to a managed-settings file (``.bak`` only when it
    edits an existing file; refuses when the key is already true)."""
    return f"sudo python3 -c '{_PY_SET}' {fsutil.shq(path)}"


def _personal(claude_dir: Path) -> tuple[list[str], list[str]]:
    """(personal skills/commands with a code-runner grant, ones with injected commands): names only."""
    grants: list[str] = []
    injected: list[str] = []
    files: list[tuple[str, Path]] = []
    skills = claude_dir / "skills"
    if fsutil.is_dir(skills):
        try:
            entries = sorted(skills.iterdir(), key=lambda p: p.name)
        except OSError:
            entries = []
        for d in entries:
            md = d / "SKILL.md"
            if fsutil.is_file(md):
                files.append((d.name, md))
    for c in selfexec.command_files(claude_dir / "commands", inside_commands=True, cap=MAX_FILES):
        files.append((selfexec.command_name(c), c))
    for name, p in files[:MAX_FILES]:
        text = selfexec._read(p)
        if not text:
            continue
        _fm, body, _ = selfexec.split_front_matter(text)
        if selfexec.assess(text) is not None:
            grants.append(name)
        if selfexec.injected_commands(body):
            injected.append(name)
    return grants, injected


def audit(home: Path, stats: dict, *, env: dict | None = None, root: Path | None = None, platform: str | None = None,
          registry: dict | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    platform = platform or sys.platform
    home = Path(home)
    claude_dir = Path(env["CLAUDE_CONFIG_DIR"]) if env.get("CLAUDE_CONFIG_DIR") else home / ".claude"
    if not fsutil.is_dir(claude_dir):
        return []
    if root is None and not (platform.startswith("win") and registry):
        return []                                      # --home-only: managed settings unread, so no answer (no stat)
    if registry is None and platform.startswith("win"):
        try:
            registry = guardhook.read_registry()
        except Exception:                              # noqa: BLE001 - no winreg or a registry error
            registry = {}
    sources, _legacy = guardhook.managed_sources(home, env=env, root=root, platform=platform, registry=registry)
    cache_doc = guardhook._load_json(home / ".claude" / "remote-settings.json")
    remote = isinstance(cache_doc, dict) and guardhook._policy_keys(cache_doc)
    res = guardhook.resolve(sources, remote)
    applied = res["applied"]

    def on(key: str) -> bool:
        if isinstance(cache_doc, dict) and cache_doc.get(key) is True:
            return True
        if res["merge"]:                               # locks: the strictest value any merged source sets
            return any(s.get(key) is True for s in applied)
        for s in applied:
            v = s.get(key)
            if v is not None:
                return v is True
        return False

    set_ = [k for k in KEYS if on(k)]
    if set_:
        stats["skill_shell_policy"] = ", ".join(set_)
        return []
    stats["skill_shell_policy"] = "none"
    user_off = False
    for name in ("settings.json", "settings.local.json"):
        doc = guardhook._load_json(claude_dir / name)
        if isinstance(doc, dict) and doc.get("disableSkillShellExecution") is True:
            user_off = True
    grants, injected = _personal(claude_dir)
    risky = bool(grants) or (bool(injected) and not user_off)
    where = (applied[0].docs[-1][0] if applied and applied[0].docs else managed_file(platform, env))
    srcs = ", ".join(s.label for s in applied) or "no device-managed source"
    detail = (f"The Claude Code managed settings that apply here ({srcs}) set neither `disableSkillShellExecution` "
              f"({DOCS_DSSE}) nor `allowManagedPermissionRulesOnly` ({DOCS_AMPRO}). So a skill or command you install "
              "or a repo you open can run its `!` commands before the model reads it, and its own `allowed-tools` "
              "lets those commands and Claude's later calls run without a prompt. Server-managed settings: "
              + ("a cached copy is on this machine and doesn't set them" if remote else
                 "unknown (asca doesn't contact claude.ai)") + ".")
    if user_off:
        detail += (" Your own settings set `disableSkillShellExecution: true`; a project's settings can set it back to "
                   "`false`, which only a managed `true` prevents.")
    if grants:
        detail += f" Personal skills/commands that pre-approve a code runner: {', '.join(sorted(grants)[:6])}."
    if injected:
        detail += f" Personal skills/commands with injected `!` commands: {', '.join(sorted(injected)[:6])}."
    if platform.startswith("win"):
        fix = (f"Add `\"disableSkillShellExecution\": true` to `{managed_file(platform, env)}` (or the HKLM "
               "`SOFTWARE\\Policies\\ClaudeCode` `Settings` policy if you deploy one).")
    else:
        fix = f"Turn off injected commands for every skill and command: {fix_command(managed_file(platform, env))}"
    fix += (" If an MDM profile or server-managed settings apply, add the key there instead: Claude Code uses one "
            "managed source. To make Claude Code also ignore skills' own `allowed-tools`, an admin can set "
            "`\"allowManagedPermissionRulesOnly\": true`, after moving the allow/ask/deny rules people rely on into "
            "managed settings (it drops rules from user and project files). Bundled and managed skills keep working.")
    return [Finding(rule=RULE, category="agent-config", severity=Severity.LOW if risky else Severity.INFO,
                    title="Claude Code lets skills run shell commands and approve their own tools",
                    location=where, subject="skill-shell-policy", detail=detail, remediation=fix)]
