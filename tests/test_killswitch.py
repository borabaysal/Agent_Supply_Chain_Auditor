"""feat-agent-kill-switch-plan: `asca kill-switch AGENT|--all`, a plan only (asca never revokes or changes anything)."""
import json
import os
import plistlib
import subprocess
import sys

import pytest

from asca import autostart, cli, fsutil, killswitch
from tests.test_access import NOW, plant, rnd, write


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    h = tmp_path / "home"
    h.mkdir()
    return h


def rich(h, tmp_path):
    """plant() plus the things containment looks at."""
    v = plant(h)
    v["rule_pw"] = rnd("", 18, 41)
    write(h / ".claude" / "settings.json", json.dumps({"env": {}, "permissions": {
        "allow": ["Bash(npm test)", f"Bash(PGPASSWORD={v['rule_pw']} psql -h db.invalid)"],
        "defaultMode": "bypassPermissions"}}))
    write(h / ".claude" / "projects" / "p" / "s.jsonl", "{}\n")
    write(h / ".config" / "systemd" / "user" / "claude-job.service",
          "[Service]\nExecStartPre=/usr/bin/claude --version\nExecStart=/usr/bin/claude -p hi\n")
    la = h / "Library" / "LaunchAgents" / "com.me.codex.plist"
    la.parent.mkdir(parents=True)
    la.write_bytes(plistlib.dumps({"Label": "com.me.codex", "ProgramArguments": ["/opt/bin/codex", "exec", "x"]}))
    write(h / ".codex" / "config.toml", 'sandbox_mode = "danger-full-access"\napproval_policy = "never"\n')
    write(h / ".cursor" / "mcp.json", json.dumps({"mcpServers": {}}))
    write(h / ".config" / "Cursor" / "User" / "settings.json",
          json.dumps({"chat.tools.terminal.autoApprove": {"rm": False, "/.*/": True}}))
    root = tmp_path / "root"
    write(root / "var" / "spool" / "cron" / "crontabs" / h.name, "*/5 * * * * /usr/local/bin/codex exec nightly\n")
    return v, root


def test_single_agent_plan_order_and_steps(home, tmp_path):
    rich(home, tmp_path)
    p = killswitch.plan(home, ["Claude Code"], env={}, include_env=False, now=NOW, root=tmp_path / "root",
                        platform="linux")
    assert p["plan_only"] is True
    lts = [c["lifetime"] for c in p["revoke"]]
    assert lts == sorted(lts, key=killswitch.ORDER.get)                  # long-lived, unknown, short-lived
    longs = [c for c in p["revoke"] if c["lifetime"] == "LONG-LIVED"]
    assert longs[0]["used"] and not longs[-1]["used"]                     # its own credentials first
    assert all(c["source"] and c["do"] for c in p["revoke"])              # every step cites evidence
    do = {(c["kind"], c["name"]): c["do"] for c in p["revoke"]}
    assert do[("AWS access key (AKIA…, IAM user)", "profile default")].startswith("AWS: deactivate the key first")
    assert "gh auth logout --hostname github.com" in do[("GitHub token (gho_, OAuth: no expiry)", "gh login (github.com)")]
    assert "gcloud auth application-default revoke" in do[("Google user refresh token", "gcloud application-default credentials")]
    assert do[("AWS SSO profile", "profile work")].startswith("`aws sso logout`")
    assert "Sign out (Claude Code login" in do[("OAuth refresh token", "claudeAiOauth")]
    assert "npm token revoke" in next(v for k, v in do.items() if k[0].startswith("npm token"))
    assert "(DB_PASSWORD)" in do[("MCP env var (reference)", "DB_PASSWORD")]
    akia = next(c for c in p["revoke"] if c["name"] == "profile default")
    assert "assume" in akia["note"] and akia["used_by"] == []


def test_contain_claude(home, tmp_path):
    rich(home, tmp_path)
    p = killswitch.plan(home, ["Claude Code"], env={}, include_env=False, now=NOW, root=tmp_path / "root",
                        platform="linux")
    st = p["agents"][0]["contain"]
    whats = [s["what"] for s in st]
    assert whats[0] == "Quit it now" and "pgrep -fl claude" in st[0]["do"]
    jobs = [s for s in st if s["what"].startswith("Stop scheduled job")]
    assert len(jobs) == 1 and jobs[0]["do"] == "`systemctl --user disable --now claude-job.service`"
    mcp_ = next(s for s in st if "MCP server" in s["what"])
    assert mcp_["what"] == "Disable its 3 MCP server(s)" and "db, github, linear" in mcp_["do"]
    assert "Remove 2 standing allow rule(s)" in whats
    assert any("bypassPermissions" in w for w in whats)
    hist = next(s for s in st if s["what"].startswith("Move history"))
    assert hist["evidence"] == "~/.claude/projects" and hist["do"].startswith("After rotating")


def test_contain_codex_and_cursor(home, tmp_path):
    rich(home, tmp_path)
    p = killswitch.plan(home, ["Codex CLI", "Cursor"], env={}, include_env=False, now=NOW, root=tmp_path / "root",
                        platform="darwin")
    codex, cursor = p["agents"][0]["contain"], p["agents"][1]["contain"]
    dos = " | ".join(s["do"] for s in codex)
    assert "launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.me.codex.plist" in dos
    assert "`crontab -e` and delete line 1." in dos
    if sys.version_info >= (3, 11):
        assert 'sandbox_mode = "workspace-write"' in dos and 'approval_policy = "on-request"' in dos
    else:                                       # no tomllib: say so instead of staying silent
        assert "reading TOML needs Python 3.11+" in dos
    assert cursor[0]["do"].startswith("Quit Cursor")
    assert any("chat.tools.terminal.autoApprove" in s["do"] for s in cursor)
    assert not any("autoApprove" in s["do"] for s in codex)


def test_stop_job_commands():
    short = str
    E = autostart.Entry
    assert killswitch.stop_job(E("LaunchDaemon", "/Library/LaunchDaemons/x.plist", "x.plist", "system"), short) \
        .startswith("`sudo launchctl bootout system /Library/LaunchDaemons/x.plist`")
    assert killswitch.stop_job(E("systemd system service", "/etc/systemd/system/a.service", "a.service", "system"),
                               short) == "`sudo systemctl disable --now a.service`"
    assert killswitch.stop_job(E("Run key", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\agent", "agent",
                                 "user"), short) == r'`reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "agent" /f`'
    assert killswitch.stop_job(E("cron job", "/etc/crontab:7", "crontab line 7", "system"), short) == \
        "Delete line 7 of /etc/crontab (needs sudo)."


def test_all_dedupes_and_orders_agents(home, tmp_path):
    rich(home, tmp_path)
    p = killswitch.plan(home, None, env={}, include_env=False, now=NOW, root=tmp_path / "root", platform="linux")
    keys = [(c["kind"], c["name"], c["source"]) for c in p["revoke"]]
    assert len(keys) == len(set(keys))
    assert p["agents"][0]["agent"] == "Claude Code"                       # most long-lived reach first
    assert {a["agent"] for a in p["agents"]} >= {"Claude Code", "Codex CLI", "Hermes Agent", "goose", "Cursor"}


def test_cli_never_prints_values_or_runs_anything(home, tmp_path, capsys, monkeypatch):
    v, _root = rich(home, tmp_path)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    def boom(*a, **k):
        raise AssertionError("kill-switch must not run commands")
    for name in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, boom)
    monkeypatch.setattr(os, "system", boom)
    outs = []
    for args in (["claude code"], ["codex", "--format", "md"], ["--all", "--format", "json"], ["--all"]):
        assert cli.run(["kill-switch", *args, "--home-only"]) == 0, args
        outs.append(capsys.readouterr().out)
    blob = "\n".join(outs)
    for k, val in v.items():
        assert val not in blob, k
        assert val[4:20] not in blob, k
    assert "PLAN ONLY" in outs[0] and "- [ ] " in outs[1] and json.loads(outs[2])["plan_only"] is True
    assert "## 1. Revoke" in outs[1] and "== " not in outs[1]


def test_cli_usage_errors(home, capsys, monkeypatch):
    plant(home)
    (home / ".claude-desktop-marker").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    assert cli.run(["kill-switch", "--home-only"]) == 2
    assert "name one agent or use --all" in capsys.readouterr().err
    assert cli.run(["kill-switch", "nosuchagent", "--home-only"]) == 2
    assert "Found here: Claude Code" in capsys.readouterr().err
    assert cli.run(["kill-switch", "claude", "--all", "--home-only"]) == 2
    write(home / ".config" / "Claude" / "claude_desktop_config.json", "{}")
    assert cli.run(["kill-switch", "claude", "--home-only"]) == 0          # binary name wins over the prefix
    assert "Claude Code" in capsys.readouterr().out
