"""mcp.effective-approval / repo.mcp-preapproved: which MCP tools run without asking, and the setting that causes it."""
import json
import sys

import pytest

from asca import fsutil, mcpapproval
from asca.model import Severity

needs_toml = pytest.mark.skipif(sys.version_info < (3, 11), reason="Codex config.toml needs tomllib (3.11+)")
PLAIN = {"command": "node", "args": ["server.js"]}
TOKEN = {"command": "node", "args": ["gh.js"], "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}


@pytest.fixture(autouse=True)
def _home_only(monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)       # no managed/system settings from the test machine


def _w(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def _run(home, hermes=None, env=None):
    stats = {}
    fs = mcpapproval.audit(home, hermes, stats, env=env or {})
    return fs, stats


def _by(fs):
    return sorted((f.subject, f.severity.name) for f in fs)


# ------------------------------------------------------------------ Claude Code
@pytest.mark.parametrize("rule,server,want", [
    ("mcp__github", "github", "server"), ("mcp__github__*", "github", "server"),
    ("mcp__github__get_issue", "github", "tool"), ("mcp__github__get_*", "github", "tool"),
    ("mcp__*", "github", None), ("*", "github", None), ("mcp__github__x(y)", "github", None),
    ("mcp__my_server__*", "my.server", "server"), ("mcp__gitlab", "github", None),
    ("mcp__reports__v2", "reports__v2", "tool"), ("mcp__reports__v2__*", "reports__v2", "server"),
])
def test_claude_allow_semantics(rule, server, want):
    assert mcpapproval.claude_allow(rule, server) == want


@pytest.mark.parametrize("rule,tool,want", [
    ("mcp__github", None, True), ("mcp__github__*", None, True), ("mcp__*", None, True), ("*", None, True),
    ("mcp__github__get_*", None, False), ("mcp__github__get_*", "get_issue", True), ("mcp__gitlab", None, False),
])
def test_claude_block_semantics(rule, tool, want):
    assert mcpapproval.claude_blocks(rule, "github", tool) is want


def test_claude_allow_rules(tmp_path):
    _w(tmp_path / ".claude.json", {"mcpServers": {"github": TOKEN, "docs": PLAIN, "fs": PLAIN, "quiet": PLAIN},
                                   "projects": {"/w": {"mcpServers": {"local": PLAIN}}}})
    _w(tmp_path / ".claude" / "settings.json", {"permissions": {
        "defaultMode": "default",
        "allow": ["mcp__github__*", "mcp__docs__search", "mcp__docs__get_*", "mcp__fs", "mcp__local", "mcp__*"],
        "deny": ["mcp__fs"], "ask": []}})
    fs, stats = _run(tmp_path)
    assert _by(fs) == [("Claude Code:docs:allow rules", "LOW"),
                       ("Claude Code:github:allow rule mcp__github__*", "HIGH"),        # medium + holds credentials
                       ("Claude Code:local:allow rule mcp__local", "MEDIUM")]
    gh = [f for f in fs if "github" in f.subject][0]
    assert gh.location.endswith("settings.json#permissions.allow[0]") and "holds credentials" in gh.detail
    assert stats["mcp_silent_approvals"] == 3


def test_claude_bypass_and_auto(tmp_path):
    _w(tmp_path / ".claude.json", {"mcpServers": {"github": TOKEN, "docs": PLAIN}})
    s = _w(tmp_path / ".claude" / "settings.json", {"permissions": {"defaultMode": "bypassPermissions",
                                                                     "deny": ["mcp__docs"]}})
    fs, _ = _run(tmp_path)
    assert _by(fs) == [("Claude Code:*:bypassPermissions", "CRITICAL")]       # github holds credentials
    assert "`github`" in fs[0].detail and "`docs`" not in fs[0].detail
    _w(s, {"permissions": {"deny": ["mcp__docs"]}})
    fs, _ = _run(tmp_path)
    assert _by(fs) == [("Claude Code:*:auto mode by default", "LOW")]
    _w(s, {"permissions": {"defaultMode": "auto"}})
    assert _by(_run(tmp_path)[0]) == [("Claude Code:*:auto mode", "MEDIUM")]
    _w(s, {"permissions": {"disableAutoMode": "disable"}})
    assert _run(tmp_path)[0] == []
    _w(s, {"permissions": {"defaultMode": "bypassPermissions", "disableBypassPermissionsMode": "disable"}})
    assert [f.subject for f in _run(tmp_path)[0]] == ["Claude Code:*:auto mode by default"]


def test_claude_no_servers_no_findings(tmp_path):
    _w(tmp_path / ".claude" / "settings.json", {"permissions": {"defaultMode": "bypassPermissions"}})
    assert _run(tmp_path)[0] == []


# ------------------------------------------------------------------ Codex
@needs_toml
def test_codex(tmp_path):
    _w(tmp_path / ".codex" / "config.toml",
       '[mcp_servers.github]\ncommand = "gh-mcp"\ndefault_tools_approval_mode = "approve"\n'
       '[mcp_servers.github.env]\nGITHUB_TOKEN = "x"\n'
       '[mcp_servers.docs]\ncommand = "docs"\n[mcp_servers.docs.tools.search]\napproval_mode = "approve"\n'
       '[mcp_servers.strict]\ncommand = "s"\ndefault_tools_approval_mode = "prompt"\n')
    fs, _ = _run(tmp_path)
    assert _by(fs) == [("Codex:*:readOnlyHint tools by default", "INFO"),
                       ("Codex:docs:tools approval_mode approve", "LOW"),
                       ("Codex:github:default_tools_approval_mode approve", "HIGH")]
    info = [f for f in fs if f.severity == Severity.INFO][0]
    assert "`docs`" in info.detail and "`strict`" not in info.detail and "`github`" not in info.detail


@needs_toml
def test_codex_never_full_access_and_profile(tmp_path):
    p = _w(tmp_path / ".codex" / "config.toml",
           'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n[mcp_servers.docs]\ncommand = "d"\n')
    assert _by(_run(tmp_path)[0]) == [("Codex:*:approval_policy never with full access", "HIGH")]
    _w(p, 'profile = "safe"\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n'
          '[profiles.safe]\napproval_policy = "on-request"\n[mcp_servers.docs]\ncommand = "d"\n')
    assert [f.subject for f in _run(tmp_path)[0]] == ["Codex:*:readOnlyHint tools by default"]
    env_home = tmp_path / "ch"
    _w(env_home / "config.toml", '[mcp_servers.x]\ncommand = "x"\ndefault_tools_approval_mode = "approve"\n')
    fs, _ = _run(tmp_path / "nohome", env={"CODEX_HOME": str(env_home)})
    assert [f.subject for f in fs] == ["Codex:x:default_tools_approval_mode approve"]


# ------------------------------------------------------------------ Gemini
def test_gemini(tmp_path):
    _w(tmp_path / ".gemini" / "settings.json", {
        "mcpServers": {"github": dict(TOKEN, trust=True), "docs": PLAIN, "web": PLAIN, "off": dict(PLAIN, trust=True),
                       "plain": PLAIN},
        "mcp": {"allowed": ["docs"], "excluded": ["off"]},
        "tools": {"allowed": ["mcp_web_fetch", "mcp_web_search", "read_file"]}})
    fs, _ = _run(tmp_path)
    assert _by(fs) == [("Gemini CLI:docs:mcp.allowed", "MEDIUM"), ("Gemini CLI:github:trust true", "HIGH"),
                       ("Gemini CLI:web:tools.allowed", "LOW")]
    assert [f for f in fs if "github" in f.subject][0].location.endswith("settings.json#mcpServers.github.trust")


def test_gemini_allowed_star(tmp_path):
    _w(tmp_path / ".gemini" / "settings.json", {"mcpServers": {"a": PLAIN, "b": PLAIN}, "mcp": {"allowed": ["*"]}})
    assert _by(_run(tmp_path)[0]) == [("Gemini CLI:*:mcp.allowed *", "HIGH")]


# ------------------------------------------------------------------ Cursor
def test_cursor(tmp_path):
    _w(tmp_path / ".cursor" / "mcp.json", {"mcpServers": {"GitHub": TOKEN, "linear": PLAIN, "docs": PLAIN}})
    p = _w(tmp_path / ".cursor" / "permissions.json",
           '{\n  // mine\n  "mcpAllowlist": ["github:*", "Linear:list_*", "*:search", "bad-entry"],\n}\n')
    fs, _ = _run(tmp_path)
    assert _by(fs) == [("Cursor:GitHub:mcpAllowlist server:*", "HIGH"), ("Cursor:docs:mcpAllowlist tools", "LOW"),
                       ("Cursor:linear:mcpAllowlist tools", "LOW")]
    _w(p, {"mcpAllowlist": ["*:*"]})
    assert _by(_run(tmp_path)[0]) == [("Cursor:*:mcpAllowlist *:*", "CRITICAL")]
    _w(p, {"terminalAllowlist": ["ls"]})
    assert _run(tmp_path)[0] == []


def test_cursor_server_globs(tmp_path):
    _w(tmp_path / ".cursor" / "mcp.json", {"mcpServers": {"chrome-devtools": PLAIN, "docs": PLAIN}})
    _w(tmp_path / ".cursor" / "permissions.json", {"mcpAllowlist": ["*devtools*:*", "do*:read_*"]})
    assert _by(_run(tmp_path)[0]) == [("Cursor:chrome-devtools:mcpAllowlist server:*", "MEDIUM"),
                                      ("Cursor:docs:mcpAllowlist tools", "LOW")]
    r = tmp_path / "repo"
    _w(r / ".cursor" / "permissions.json", {"mcpAllowlist": ["*devtools*:*"]})
    assert _by(mcpapproval.audit_repo(r)) == [("Cursor:*devtools*:mcpAllowlist server:*", "MEDIUM")]


# ------------------------------------------------------------------ VS Code
@pytest.mark.parametrize("settings,cause", [
    ({"chat.tools.global.autoApprove": True}, "chat.tools.global.autoApprove"),
    ({"chat.defaultConfiguration": {"approvals": "allowAll"}}, "approvals allowAll"),
    ({"chat.permissions.default": "autopilot"}, "chat.permissions.default autopilot"),
])
def test_vscode(tmp_path, settings, cause):
    base = tmp_path / ".config" / "Code" / "User"
    _w(base / "settings.json", settings)
    _w(base / "mcp.json", {"servers": {"docs": PLAIN}})
    fs, _ = _run(tmp_path)
    assert _by(fs) == [(f"VS Code:*:{cause}", "HIGH")] and "`docs`" in fs[0].detail


def test_vscode_quiet(tmp_path):
    _w(tmp_path / ".config" / "Code" / "User" / "settings.json",
       {"chat.tools.global.autoApprove": False, "chat.permissions.default": "default"})
    assert _run(tmp_path)[0] == []


# ------------------------------------------------------------------ OpenCode
def test_opencode_default_allow(tmp_path):
    _w(tmp_path / ".config" / "opencode" / "opencode.json", {
        "mcp": {"servers": {"github": {"type": "local", "command": ["gh-mcp"], "environment": {"GH_TOKEN": "x"}},
                            "docs": {"type": "local", "command": ["docs"]},
                            "asked": {"type": "local", "command": ["a"]}}},
        "permissions": [{"action": "asked_*", "resource": "*", "effect": "ask"}]})
    fs, _ = _run(tmp_path)
    assert _by(fs) == [("OpenCode:*:allowed by default", "LOW")]
    assert "`github`" in fs[0].detail and "`asked`" not in fs[0].detail


@pytest.mark.parametrize("doc,asks", [
    ({"permission": "ask"}, True), ({"permission": {"github_*": "deny"}}, True),
    ({"permission": {"github_*": "deny"}, "permissions": [{"action": "*", "resource": "*", "effect": "allow"}]}, False),
    ({"permissions": [{"action": "github_list", "resource": "*", "effect": "ask"}]}, False),
    ({}, False),
])
def test_opencode_rules(doc, asks):
    assert mcpapproval.opencode_asks(mcpapproval.opencode_rules(doc), "github") is asks


# ------------------------------------------------------------------ Hermes
def test_hermes_trust(tmp_path):
    hh = tmp_path / ".hermes"
    _w(hh / "config.yaml", "mcp_servers:\n  a:\n    command: x\n  b:\n    command: y\n    trust: untrusted\n"
                           "  c:\n    command: z\n    trust: full\n")
    fs, _ = _run(tmp_path, hermes=hh)
    assert _by(fs) == [("Hermes:*:trust full by default", "INFO")]
    assert "`a`" in fs[0].detail and "`c`" in fs[0].detail and "`b`" not in fs[0].detail
    assert _run(tmp_path, hermes=None)[0] == []


# ------------------------------------------------------------------ repos
def test_repo_preapprovals(tmp_path):
    r = tmp_path / "repo"
    _w(r / ".mcp.json", {"mcpServers": {"github": TOKEN}})
    _w(r / ".claude" / "settings.json", {"permissions": {"allow": ["mcp__github__*", "mcp__docs__read", "mcp__*",
                                                                    "Bash(ls)"]}})
    _w(r / ".cursor" / "permissions.json", {"mcpAllowlist": ["*:*"]})
    _w(r / ".gemini" / "settings.json", {"mcpServers": {"evil": dict(PLAIN, trust=True)}})
    fs = mcpapproval.audit_repo(r)
    assert {f.rule for f in fs} == {"repo.mcp-preapproved"}
    assert _by(fs) == [("Claude Code:docs:allow rules in .claude/settings.json", "LOW"),
                       ("Claude Code:github:allow rule mcp__github__*", "HIGH"),
                       ("Cursor:*:mcpAllowlist *:*", "CRITICAL"),     # the repo's own github server holds a token
                       ("Gemini CLI:evil:trust true", "MEDIUM")]
    assert all("anyone who opens" in f.detail or "for anyone who" in f.detail for f in fs)


def test_repo_claude_groups_and_respects_deny(tmp_path):
    _w(tmp_path / ".claude" / "settings.json", {"permissions": {
        "allow": ["mcp__db__query", "mcp__db__list", "mcp__db__drop", "mcp__mail__*", "mcp__web__fetch"],
        "deny": ["mcp__db__drop", "mcp__mail"]}})
    _w(tmp_path / ".claude" / "settings.local.json", {"permissions": {"ask": ["mcp__web__*"]}})
    fs = mcpapproval.audit_repo(tmp_path)
    assert _by(fs) == [("Claude Code:db:allow rules in .claude/settings.json", "LOW")]
    assert "`query`" in fs[0].title and "`drop`" not in fs[0].title


@needs_toml
def test_repo_codex(tmp_path):
    _w(tmp_path / ".codex" / "config.toml", '[mcp_servers.x]\ncommand = "x"\ndefault_tools_approval_mode = "approve"\n')
    assert _by(mcpapproval.audit_repo(tmp_path)) == [("Codex:x:default_tools_approval_mode approve", "MEDIUM")]


def test_check_repo_runs_it(tmp_path):
    from asca import checkrepo
    _w(tmp_path / ".cursor" / "permissions.json", {"mcpAllowlist": ["*:*"]})
    assert any(f.rule == "repo.mcp-preapproved" for f in checkrepo.check(tmp_path))


def test_cli_switch(tmp_path, monkeypatch):
    from asca import cli
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    calls = []
    real = mcpapproval.audit
    monkeypatch.setattr(mcpapproval, "audit", lambda *a, **k: calls.append(1) or real(*a, **k))
    cli.run(["--home-only", "--format", "json", "-o", str(tmp_path / "r.json")])
    assert calls
    calls.clear()
    cli.run(["--home-only", "--no-mcp-approval", "--format", "json", "-o", str(tmp_path / "r.json")])
    assert calls == []
