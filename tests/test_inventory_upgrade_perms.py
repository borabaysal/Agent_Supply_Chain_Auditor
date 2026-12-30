"""inventory.upgrade-permission-diff: an agent's effective permission settings before and after a version change."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from asca import report
from asca.inventory import cli, permsurface
from asca.model import Severity

NPM = Path(".npm-global") / "lib" / "node_modules"
needs_toml = pytest.mark.skipif(sys.version_info < (3, 11), reason="Codex config.toml needs tomllib (3.11+)")


def _npm(home: Path, pkg: str, version: str) -> Path:
    pj = home / NPM / pkg / "package.json"
    pj.parent.mkdir(parents=True, exist_ok=True)
    pj.write_text(json.dumps({"name": pkg, "version": version}))
    return pj


def _claude_settings(home: Path, doc: dict) -> None:
    p = home / ".claude" / "settings.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc))


def _kiro(home: Path, version: str) -> Path:
    sp = home / ".kiro" / "crew-venv" / "lib" / "python3.12" / "site-packages"
    for old in sp.glob("kirocrew-*.dist-info") if sp.is_dir() else []:
        for f in old.iterdir():
            f.unlink()
        old.rmdir()
    d = sp / f"kirocrew-{version}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: kirocrew\nVersion: {version}\n\nbody\n")
    return sp


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    sent: list[str] = []
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (sent.append(text), (True, "sent"))[1])
    envf = tmp_path / "tg.env"
    envf.write_text("TELEGRAM_BOT_TOKEN=1:x\nTELEGRAM_CHAT_ID=5\n")
    state = tmp_path / "state"

    def run(*extra):
        rc = cli.run(["--dir", str(state), "--home", str(home), "--no-hermes", "--format", "none",
                      "--telegram", "change", "--env-file", str(envf), *extra])
        return rc, json.loads((state / "inventory-latest.json").read_text())

    return type("E", (), {"home": home, "state": state, "sent": sent, "run": staticmethod(run)})


def _up(rep):
    return [f for f in rep["findings"] if f["rule"] == permsurface.RULE]


# ------------------------------------------------------------------ the curated table

@pytest.mark.parametrize("version,expect", [
    ("0.174.0", "user"), ("0.175.0", "auto_review (eligible sessions)"), ("0.175.3", "auto_review (eligible sessions)"),
    ("0.176.0", "user"), ("0.179.0", "user"), ("0.180.0", "auto_review (eligible sessions)"),
    ("0.181.2", "auto_review (eligible sessions)"), ("not-a-version", permsurface.UNKNOWN)])
def test_codex_reviewer_defaults_follow_the_release_history(version, expect):
    assert permsurface.default_for("codex", "approval reviewer", version)[0] == expect


def test_unknown_versions_and_settings_are_never_guessed():
    assert permsurface.default_for("claude-code", "permission mode", "2.1.283") == (permsurface.UNKNOWN, "")
    assert permsurface.default_for("claude-code", "permission mode", "2.1.284")[0] == "auto"
    assert permsurface.default_for("goose", "permission mode", "1.0.0") == (permsurface.UNKNOWN, "")
    assert permsurface.default_for("kiro-crew", "built-in denied commands", "0.16.9")[0] == "on"
    assert permsurface.default_for("kiro-crew", "built-in denied commands", "0.17.0")[0] == "off"


def test_every_table_row_cites_a_vendor_source():
    vendors = ("https://github.com/openai/codex/", "https://github.com/anthropics/claude-code/",
               "https://github.com/kirodotdev/KiroCrew/")
    src = Path(permsurface.__file__).read_text(encoding="utf-8")
    for (agent, setting), rows in permsurface.DEFAULTS.items():
        assert setting in permsurface.FIELDS
        for row in rows:
            assert row["source"].startswith(vendors), row
            assert f"# {row['source']}" in src or row["source"] in src.split("DEFAULTS", 1)[1]


# ------------------------------------------------------------------ CLI: first run, no change, old schema

def test_first_run_learns_silently_and_stores_the_surface(env):
    _npm(env.home, "@openai/codex", "0.179.0")
    _npm(env.home, "@anthropic-ai/claude-code", "2.1.300")
    rc, rep = env.run()
    assert rc == 0 and _up(rep) == [] and env.sent == []
    perms = json.loads((env.state / "state.json").read_text())["permissions"]
    by_agent = {v["agent"]: v for v in perms.values()}
    assert by_agent["codex"]["surface"]["approval reviewer"] == {
        "value": "user", "how": "default", "source": "https://github.com/openai/codex/pull/66480"}
    assert by_agent["claude-code"]["surface"]["permission mode"]["value"] == "auto"


def test_no_version_change_is_quiet(env):
    _npm(env.home, "@openai/codex", "0.179.0")
    env.run()
    _claude_settings(env.home, {"permissions": {"allow": ["Bash(ls:*)"]}})     # not an upgrade: other rules' job
    rc, rep = env.run()
    assert _up(rep) == []


def test_upgrade_with_nothing_changed_is_a_digest_line(env):
    _npm(env.home, "@google/gemini-cli", "0.70.0")
    env.run()
    _npm(env.home, "@google/gemini-cli", "0.71.0")
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["severity"] == "info" and f["title"] == "Gemini CLI 0.70.0 → 0.71.0: permission settings unchanged"
    assert env.sent == []


def test_old_schema_state_gives_no_false_upgrade_findings(env):
    _npm(env.home, "@openai/codex", "0.179.0")
    env.run()
    st = json.loads((env.state / "state.json").read_text())
    del st["permissions"]                                       # a state.json written before this feature
    (env.state / "state.json").write_text(json.dumps(st))
    _npm(env.home, "@openai/codex", "0.180.0")
    rc, rep = env.run()
    assert _up(rep) == [] and env.sent == []
    assert "permissions" in json.loads((env.state / "state.json").read_text())
    _npm(env.home, "@openai/codex", "0.181.0")                  # from now on upgrades are compared
    rc, rep = env.run()
    assert [f["severity"] for f in _up(rep)] == ["info"]


# ------------------------------------------------------------------ CLI: default-only and explicit changes

def test_default_only_change_from_the_table_is_medium_and_alerts(env):
    _npm(env.home, "@openai/codex", "0.179.0")
    env.run()
    _npm(env.home, "@openai/codex", "0.180.0")
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["severity"] == "medium"
    assert f["title"] == ("Codex CLI 0.179.0 → 0.180.0: approval reviewer user → auto_review (eligible sessions) "
                          "(default changed)")
    assert "https://github.com/openai/codex/releases/tag/rust-v0.180.0" in f["detail"]
    assert "approvals_reviewer = \"user\"" in f["remediation"]
    assert len(env.sent) == 1 and "approval reviewer user → auto_review" in env.sent[0]
    rc, rep = env.run()                                          # same versions: nothing new, no second alert
    assert _up(rep) == [] and len(env.sent) == 1


def test_kiro_crew_denied_commands_ship_off(env):
    _kiro(env.home, "0.16.2")
    env.run()
    _kiro(env.home, "0.17.0")
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["severity"] == "medium"
    assert f["title"] == "Kiro Crew 0.16.2 → 0.17.0: built-in denied commands on → off (default changed)"
    assert "Settings > Security > Denied Commands" in f["remediation"] and "doesn't read Kiro Crew" in f["detail"]


@needs_toml
def test_codex_config_that_is_not_eligible_keeps_the_user_reviewer(env):
    _npm(env.home, "@openai/codex", "0.179.0")
    (env.home / ".codex").mkdir()
    (env.home / ".codex" / "config.toml").write_text('sandbox_mode = "read-only"\n')
    env.run()
    _npm(env.home, "@openai/codex", "0.180.0")
    rc, rep = env.run()
    assert [(f["severity"], f["title"]) for f in _up(rep)] == [
        ("info", "Codex CLI 0.179.0 → 0.180.0: permission settings unchanged")]


@needs_toml
def test_explicit_codex_change_with_the_upgrade(env):
    _npm(env.home, "@openai/codex", "0.179.0")
    (env.home / ".codex").mkdir()
    cfg = env.home / ".codex" / "config.toml"
    cfg.write_text('approval_policy = "on-request"\napprovals_reviewer = "user"\n')
    env.run()
    _npm(env.home, "@openai/codex", "0.180.0")
    cfg.write_text('approval_policy = "never"\napprovals_reviewer = "user"\n')
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["severity"] == "medium"
    assert f["title"] == "Codex CLI 0.179.0 → 0.180.0: approval policy on-request → never (setting changed)"


def test_explicit_claude_change_lists_every_setting(env):
    _npm(env.home, "@anthropic-ai/claude-code", "2.1.300")
    _claude_settings(env.home, {"permissions": {"defaultMode": "default", "deny": ["Read(./.env)"]}})
    env.run()
    _npm(env.home, "@anthropic-ai/claude-code", "2.1.301")
    _claude_settings(env.home, {"permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash(*)"]}})
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["severity"] == "medium" and f["title"].startswith("Claude Code 2.1.300 → 2.1.301: ")
    assert "permission mode default → bypassPermissions (setting changed)" in f["detail"]
    assert "allow rules: +1 (`Bash(*)`)" in f["detail"] and "deny/ask rules: −1 (`deny:Read(./.env)`)" in f["detail"]
    assert f["title"].endswith("(+2 more)")


def test_tightening_only_is_low(env):
    _npm(env.home, "@anthropic-ai/claude-code", "2.1.300")
    _claude_settings(env.home, {"permissions": {"defaultMode": "acceptEdits"}})
    env.run()
    _npm(env.home, "@anthropic-ai/claude-code", "2.1.301")
    _claude_settings(env.home, {"permissions": {"defaultMode": "default", "deny": ["Bash(curl:*)"]}})
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["severity"] == "low" and env.sent == []


def test_previous_default_unknown_is_low_not_guessed(env):
    _npm(env.home, "@anthropic-ai/claude-code", "2.1.250")
    env.run()
    _npm(env.home, "@anthropic-ai/claude-code", "2.1.300")
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["severity"] == "low"
    assert f["title"] == ("Claude Code 2.1.250 → 2.1.300: permission mode default unknown → auto "
                          "(default unknown before)")


def test_native_installer_version_folder_keeps_the_same_key(env):
    vdir = env.home / ".local" / "share" / "claude" / "versions"
    (vdir / "2.1.283").mkdir(parents=True)
    _claude_settings(env.home, {})
    env.run()
    (vdir / "2.1.283").rmdir()
    (vdir / "2.1.300").mkdir()
    rc, rep = env.run()
    (f,) = _up(rep)
    assert f["title"].startswith("Claude Code 2.1.283 → 2.1.300: permission mode default unknown → auto")
    assert Path(f["location"]).parts[-2:] == ("versions", "2.1.300")


def test_missing_setting_in_old_surface_is_skipped():
    old = {"approval policy": {"value": "not set", "how": "default"}}
    new = {"approval policy": {"value": "not set", "how": "default"},
           "approval reviewer": {"value": "auto_review (eligible sessions)", "how": "default"}}
    assert permsurface.compare(old, new) == []
    prev = {"codex|x": {"agent": "codex", "name": "Codex CLI", "version": "0.179.0", "where": "x", "surface": old}}
    cur = {"codex|x": {**prev["codex|x"], "version": "0.180.0", "surface": new}}
    (f,) = permsurface.diff(prev, cur)
    assert f.severity == Severity.INFO
    assert permsurface.diff(None, cur) == []                     # no surface stored at all: learn silently


def test_each_upgrade_has_its_own_fingerprint():
    s = {"built-in denied commands": {"value": "on", "how": "default"}}
    off = {"built-in denied commands": {"value": "off", "how": "default"}}
    base = {"agent": "kiro-crew", "name": "Kiro Crew", "where": "w"}
    a = permsurface.diff({"k": {**base, "version": "0.16.0", "surface": s}}, {"k": {**base, "version": "0.17.0",
                                                                                   "surface": off}})
    b = permsurface.diff({"k": {**base, "version": "0.16.1", "surface": s}}, {"k": {**base, "version": "0.17.0",
                                                                                   "surface": off}})
    assert a[0].fingerprint != b[0].fingerprint


def test_hermes_approvals_mode_with_an_upgrade(tmp_path):
    home, hh, inst = tmp_path / "home", tmp_path / "hermes", tmp_path / "install"
    home.mkdir()
    hh.mkdir()
    inst.mkdir()
    (hh / "config.yaml").write_text("approvals:\n  mode: manual\n  deny:\n    - rm -rf\n")
    (inst / "install-stamp.json").write_text(json.dumps({"baseVersion": "1.0.4"}))
    before = permsurface.collect(home, hh, installs=[], hermes_install=inst)
    (hh / "config.yaml").write_text("approvals:\n  mode: off\n")
    (inst / "install-stamp.json").write_text(json.dumps({"baseVersion": "1.1.0"}))
    after = permsurface.collect(home, hh, installs=[], hermes_install=inst)
    (f,) = permsurface.diff(before, after)
    assert f.severity == Severity.MEDIUM
    assert f.title == "Hermes Agent 1.0.4 → 1.1.0: approvals mode manual → off (setting changed) (+1 more)"
    assert "approval deny rules: −1" in f.detail and "rm -rf" not in f.detail     # entries stored as hashes


def test_opencode_allow_rule_added_with_an_upgrade(tmp_path):
    home = tmp_path / "home"
    cfg = home / ".config" / "opencode" / "opencode.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"permission": {"bash": "ask"}}))
    inst = [{"agent": "opencode", "version": "2.6.6", "where": str(home / "oc" / "package.json")}]
    before = permsurface.collect(home, None, installs=inst)
    cfg.write_text(json.dumps({"permission": {"bash": "allow"}}))
    after = permsurface.collect(home, None, installs=[{**inst[0], "version": "2.6.7"}])
    (f,) = permsurface.diff(before, after)
    assert f.severity == Severity.MEDIUM and f.title.startswith("OpenCode 2.6.6 → 2.6.7: permission rules: +1")
