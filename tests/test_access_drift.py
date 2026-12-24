"""feat-access-drift: `asca access --state` / `--approved`: what each agent can reach now vs the previous run."""
import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

import pytest

from asca import accessdrift, cli, fsutil, report


def fake(prefix: str, seed: str, n: int = 32, upper: bool = False) -> str:
    """Fake credential built at run time from a hash (high entropy, no key-shaped literal in the repo)."""
    h = hashlib.sha256(("asca-drift-" + seed).encode()).hexdigest() * 2
    return prefix + (h.upper() if upper else h)[:n]


def akia(seed: str) -> str:
    return fake("AK" + "IA", seed, 16, upper=True)


def asia(seed: str) -> str:
    return fake("AS" + "IA", seed, 16, upper=True)


def write(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


class Env:
    def __init__(self, tmp_path, monkeypatch, capsys):
        self.home = tmp_path / "home"
        self.home.mkdir()
        self.state = tmp_path / "state"
        self.mp, self.capsys = monkeypatch, capsys
        monkeypatch.setattr(fsutil, "HOME_ONLY", True)
        monkeypatch.setenv("HOME", str(self.home))
        monkeypatch.setenv("USERPROFILE", str(self.home))
        for k in ("HERMES_HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                  "XDG_STATE_HOME", "ASCA_STATE", "APPDATA", "KUBECONFIG", "CLOUDSDK_CONFIG", "GH_CONFIG_DIR",
                  "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "GOOGLE_APPLICATION_CREDENTIALS",
                  "MCP_REMOTE_CONFIG_DIR", "ASCA_DASHBOARD", "TELEGRAM_BOT_TOKEN", "ASCA_TELEGRAM_BOT_TOKEN",
                  "TELEGRAM_CHAT_ID", "ASCA_TELEGRAM_CHAT_ID", "TELEGRAM_HOME_CHANNEL"):
            monkeypatch.delenv(k, raising=False)
        self.mcp({})
        self.secrets: list[str] = []

    def mcp(self, env: dict):
        write(self.home / ".claude.json", json.dumps({"mcpServers": {"gh": {"command": "npx", "args": ["x"],
                                                                             "env": env}}}))

    def aws(self, text: str):
        write(self.home / ".aws" / "credentials", text)

    def run(self, *args, state=True) -> tuple[int, str, str]:
        argv = ["access", "--home-only", "--no-env"] + (["--state", str(self.state)] if state else []) + list(args)
        self.capsys.readouterr()
        rc = cli.run(argv)
        out, err = self.capsys.readouterr()
        return rc, out, err

    def json(self, *args, state=True) -> tuple[int, dict]:
        rc, out, _ = self.run("--format", "json", *args, state=state)
        return rc, json.loads(out)

    def findings(self, *args) -> tuple[int, list[dict]]:
        rc, d = self.json(*args)
        return rc, d["drift"]["findings"]

    @property
    def state_file(self) -> Path:
        return self.state / accessdrift.STATE_FILE


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    return Env(tmp_path, monkeypatch, capsys)


def rules(fs, agent="Claude Code"):
    return sorted((f["rule"], f["severity"]) for f in fs if f["subject"].startswith(agent))


def aws_akia(seed="1"):
    return f"[default]\naws_access_key_id = {akia(seed)}\naws_secret_access_key = {fake('', 's' + seed, 40)}\n"


# ------------------------------------------------------------------ first run
def test_first_run_silent_state_private_and_valueless(env):
    key = akia("1")
    secret = fake("", "s1", 40)
    env.aws(aws_akia("1"))
    lit = fake("", "mcp", 40)
    env.mcp({"API_TOKEN": lit})
    rc, out, err = env.run()
    assert rc == 0
    assert "First run: baseline saved" in out and "[HIGH]" not in out and "[MEDIUM]" not in out
    data = env.state_file.read_bytes()
    for v in (key, secret, lit):
        assert v.encode() not in data and v not in out and v not in err
    doc = json.loads(data)
    names = {e["name"] for e in doc["agents"]["Claude Code"]}
    assert {"profile default", "API_TOKEN"} <= names
    assert all(e["tag"].startswith("sha256:") for e in doc["agents"]["Claude Code"] if e["name"] == "API_TOKEN")
    if os.name != "nt":
        assert stat.S_IMODE(env.state.stat().st_mode) == 0o700
        assert stat.S_IMODE(env.state_file.stat().st_mode) == 0o600
    rc, out, _ = env.run()
    assert rc == 0 and "No changes since the last run." in out


def test_without_flags_output_unchanged(env):
    rc, d = env.json(state=False)
    assert rc == 0 and "drift" not in d
    assert not env.state.exists()


def test_default_state_dir_from_env(env, monkeypatch, tmp_path):
    monkeypatch.setenv("ASCA_STATE", str(tmp_path / "s2"))
    env.capsys.readouterr()
    assert cli.run(["access", "--home-only", "--no-env", "--state"]) == 0
    assert (tmp_path / "s2" / accessdrift.STATE_FILE).is_file()
    monkeypatch.delenv("ASCA_STATE")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert accessdrift.default_state_dir() == tmp_path / "xdg" / "asca"


# ------------------------------------------------------------------ drift rules and severities
def test_reach_added_long_lived_is_high_and_fails(env):
    env.run()
    env.aws(aws_akia("1"))
    rc, fs = env.findings()
    assert rules(fs) == [("access.reach-added", "high")]
    assert rc == 1
    f = fs[0]
    assert f["location"] == "~/.aws/credentials" and "profile default" in f["title"]
    rc, fs = env.findings()
    assert fs == [] and rc == 0                         # learned: one-shot


def test_reach_added_short_lived_medium_but_high_when_it_can_assume_roles(env):
    env.run()
    env.aws(f"[tmp]\naws_access_key_id = {asia('2')}\naws_secret_access_key = {fake('', 's2', 40)}\n"
            f"aws_session_token = {fake('', 't2', 60)}\n")
    rc, fs = env.findings()
    assert rules(fs) == [("access.reach-added", "medium")] and rc == 0
    env.aws("")
    env.run()
    env.aws(f"[tmp]\naws_access_key_id = {asia('3')}\naws_secret_access_key = {fake('', 's3', 40)}\n"
            f"aws_session_token = {fake('', 't3', 60)}\n")
    write(env.home / ".aws" / "config", "[profile admin]\nrole_arn = arn:aws:iam::1:role/admin\nsource_profile = tmp\n")
    rc, fs = env.findings()
    added = [f for f in fs if f["rule"] == "access.reach-added" and f["subject"].startswith("Claude Code")]
    assert [f["severity"] for f in added] == ["high"]


def test_lifetime_worse_same_profile(env):
    env.aws(f"[default]\naws_access_key_id = {asia('4')}\naws_secret_access_key = {fake('', 's4', 40)}\n"
            f"aws_session_token = {fake('', 't4', 60)}\n")
    env.run()
    env.aws(aws_akia("4"))
    rc, fs = env.findings()
    assert rules(fs) == [("access.lifetime-worse", "medium")]
    assert "short-lived -> long-lived" in fs[0]["title"]


def test_configured_added_medium_and_high_when_long_lived(env):
    env.run()
    env.mcp({"API_TOKEN": fake("", "cfg", 40)})
    rc, fs = env.findings()
    assert rules(fs) == [("access.configured-added", "medium")]
    assert "is now configured with" in fs[0]["title"]
    env.mcp({"API_TOKEN": fake("", "cfg", 40), "PYPI_TOKEN": fake("py" + "pi-", "pypi", 60)})
    rc, fs = env.findings()
    assert rules(fs) == [("access.configured-added", "high")] and rc == 1


def test_reach_removed_is_info_and_no_alert(env, monkeypatch):
    env.aws(aws_akia("5"))
    env.run()
    (env.home / ".aws" / "credentials").unlink()
    sent = []
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (sent.append(text), (True, "ok"))[1])
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", fake("", "tok", 20))
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "12345")
    rc, fs = env.findings("--telegram", "change")
    assert rules(fs) == [("access.reach-removed", "info")] and rc == 0 and sent == []


def test_rotation_tag_change_reports_nothing(env):
    env.aws(aws_akia("6"))
    env.mcp({"API_TOKEN": fake("", "rot-a", 40)})
    env.run()
    before = json.loads(env.state_file.read_text())["agents"]["Claude Code"]
    env.aws(aws_akia("7"))
    env.mcp({"API_TOKEN": fake("", "rot-b", 40)})
    rc, fs = env.findings()
    assert fs == [] and rc == 0
    after = json.loads(env.state_file.read_text())["agents"]["Claude Code"]
    assert {e["tag"] for e in before} != {e["tag"] for e in after}        # the new tags are saved


def test_shell_export_moving_lines_is_same_credential(env):
    write(env.home / ".zshrc", f"export SERVICE_TOKEN={fake('', 'sh', 40)}\n")
    env.run()
    write(env.home / ".zshrc", f"# moved\nalias ll='ls -l'\nexport SERVICE_TOKEN={fake('', 'sh', 40)}\n")
    rc, fs = env.findings()
    assert fs == []


def test_new_agent_learned_silently(env):
    env.run()
    write(env.home / ".cursor" / "mcp.json", json.dumps({"mcpServers": {"db": {"command": "x"}}}))
    rc, fs = env.findings()
    assert [(f["rule"], f["severity"]) for f in fs] == [("access.agent-learned", "info")]
    shutil.rmtree(env.home / ".cursor")
    rc, fs = env.findings()
    assert [(f["rule"], f["severity"], f["subject"]) for f in fs] == [("access.reach-removed", "info", "Cursor")]


def test_fingerprint_ignores_value_and_line(env):
    a = accessdrift.Finding("access.reach-added", "access", accessdrift.Severity.HIGH, "t", "~/.zshrc",
                            subject="A: env var: X")
    assert len(a.fingerprint) == 16
    assert accessdrift.where("~/.zshrc:12") == "~/.zshrc"
    assert accessdrift.where(r"C:\Users\me\.aws\credentials") == r"C:\Users\me\.aws\credentials"
    assert accessdrift.family("AWS access key (AKIA…, IAM user)") == accessdrift.family("AWS access key (ASIA…, temporary)")


# ------------------------------------------------------------------ approved list
def test_approved_list(env, tmp_path):
    env.aws(aws_akia("8"))
    env.mcp({"API_TOKEN": fake("", "ap", 40)})
    write(env.home / ".cursor" / "mcp.json", json.dumps({"mcpServers": {}}))
    ap = write(tmp_path / "owners.json", json.dumps({
        "version": 1, "agents": {"Claude Code": {"owner": "me", "allowed_kinds": ["mcp env var"]},
                                 "Cursor": {"owner": "me"}, "_note": {}}}))
    rc, d = env.json("--approved", str(ap), state=False)
    fs = d["drift"]["findings"]
    assert [(f["rule"], f["severity"], f["subject"]) for f in fs] == [
        ("access.unapproved-reach", "medium", "Claude Code: AWS access key: profile default")]
    assert d["drift"]["state"] == "" and rc == 0
    # independent of history: on a first --state run too, and again on the next
    for _ in range(2):
        rc, d = env.json("--approved", str(ap))
        assert [f["rule"] for f in d["drift"]["findings"]] == ["access.unapproved-reach"]
    write(ap, json.dumps({"agents": {"Claude Code": {"allowed_credentials": ["profile default"],
                                                     "allowed_kinds": ["MCP env var"]}}}))
    rc, d = env.json("--approved", str(ap), state=False)
    assert d["drift"]["findings"] == []


def test_approved_bad_file_exit_2(env, tmp_path):
    ap = write(tmp_path / "owners.json", json.dumps({"agents": {"Claude Code": {"allowed_kinds": "MCP"}}}))
    rc, _, err = env.run("--approved", str(ap))
    assert rc == 2 and "allowed_kinds must be a list" in err
    write(ap, "{not json")
    rc, _, err = env.run("--approved", str(ap))
    assert rc == 2 and "isn't valid JSON" in err


# ------------------------------------------------------------------ telegram
def test_telegram_failure_does_not_save_state(env, monkeypatch):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", fake("", "tok", 20))
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "12345")
    env.run()
    saved = env.state_file.read_bytes()
    env.aws(aws_akia("9"))
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (False, "HTTP 401"))
    rc, out, err = env.run("--telegram", "change")
    assert rc == 2 and "HTTP 401" in err
    assert env.state_file.read_bytes() == saved
    sent = []
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (sent.append(text), (True, "ok"))[1])
    rc, out, err = env.run("--telegram", "change")
    assert rc == 1 and len(sent) == 1 and "profile default" in sent[0] and akia("9") not in sent[0]
    assert env.state_file.read_bytes() != saved
    rc, out, err = env.run("--telegram", "change")
    assert len(sent) == 1                                          # nothing new: no second message


def test_telegram_change_implies_default_state(env, monkeypatch, tmp_path):
    monkeypatch.setenv("ASCA_STATE", str(tmp_path / "implied"))
    env.capsys.readouterr()
    assert cli.run(["access", "--home-only", "--no-env", "--telegram", "change"]) == 0
    assert (tmp_path / "implied" / accessdrift.STATE_FILE).is_file()


def test_unapproved_alerts_once_in_change_mode(env, monkeypatch, tmp_path):
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", fake("", "tok", 20))
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "12345")
    sent = []
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (sent.append(text), (True, "ok"))[1])
    env.aws(aws_akia("10"))
    ap = write(tmp_path / "owners.json", json.dumps({"agents": {"Claude Code": {"allowed_kinds": []}}}))
    env.run("--approved", str(ap), "--telegram", "change")
    env.run("--approved", str(ap), "--telegram", "change")
    assert len(sent) == 1


# ------------------------------------------------------------------ output formats
def test_json_and_markdown_output(env):
    env.run()
    env.aws(aws_akia("11"))
    rc, d = env.json()
    dr = d["drift"]
    assert dr["result"] == "FAIL" and dr["first_run"] is False and dr["state"].endswith(accessdrift.STATE_FILE)
    assert {"rule", "severity", "title", "location", "subject", "fingerprint"} <= set(dr["findings"][0])
    assert "agents" in d and "any_process_as_you" in d                 # the existing keys are untouched
    env.aws(aws_akia("11") + f"[b]\naws_access_key_id = {akia('12')}\naws_secret_access_key = {fake('', 'b', 40)}\n")
    rc, out, _ = env.run("--format", "markdown")
    assert "## Changes since the last run" in out and "access.reach-added" in out
    rc, out, _ = env.run()
    assert "No changes since the last run." in out


# ------------------------------------------------------------------ robustness
def test_corrupt_state_warns_and_relearns(env):
    env.state.mkdir()
    env.state_file.write_text("{trunc", encoding="utf-8")
    env.aws(aws_akia("13"))
    rc, out, err = env.run()
    assert rc == 0 and "warning" in err and "learning a new baseline" in err
    assert "First run: baseline saved" in out
    assert json.loads(env.state_file.read_text())["version"] == accessdrift.STATE_VERSION
    env.state_file.write_text(json.dumps({"version": 1, "agents": {"Claude Code": [{"name": 3}]}}), encoding="utf-8")
    rc, out, err = env.run()
    assert rc == 0 and "isn't an asca access state file" in err


def test_state_dir_permission_error_is_clear(env, monkeypatch):
    real = Path.mkdir

    def deny(self, *a, **k):
        if self == env.state:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "mkdir", deny)
    rc, out, err = env.run()
    assert rc == 2 and "can't create the state folder" in err and "Permission denied" in err
    assert "Traceback" not in err


def test_state_path_is_a_file(env):
    env.state.write_text("x", encoding="utf-8")
    rc, _, err = env.run()
    assert rc == 2 and "can't create the state folder" in err


def test_state_write_permission_error(env, monkeypatch):
    env.run()
    real = os.open

    def deny(path, *a, **k):
        if str(path).endswith(".tmp"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *a, **k)
    monkeypatch.setattr(accessdrift.os, "open", deny)
    rc, _, err = env.run()
    assert rc == 2 and "can't write" in err


def test_windows_skips_chmod(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(accessdrift.os, "name", "nt")
    monkeypatch.setattr(accessdrift.os, "chmod", lambda *a: calls.append(a))
    accessdrift.prepare_dir(tmp_path / "w" / "asca")
    assert (tmp_path / "w" / "asca").is_dir() and calls == []


def test_state_sources_use_forward_slashes(env):
    write(env.home / ".config" / "gh" / "hosts.yml", f"github.com:\n    oauth_token: {fake('gh' + 'o_', 'gh', 36)}\n")
    env.run()
    srcs = {e["source"] for e in json.loads(env.state_file.read_text())["agents"]["Claude Code"]}
    assert "~/.config/gh/hosts.yml" in srcs and not any("\\" in s for s in srcs)
