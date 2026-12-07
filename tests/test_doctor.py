"""asca doctor: what asca can see, safe to paste (no paths, usernames, hostnames, repo names or tokens)."""
import getpass
import json
import os
import socket
import sys
from pathlib import Path

import pytest

from asca import cli, doctor

posix_user = pytest.mark.skipif(os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                                reason="needs POSIX permissions and a non-root user")
TOKEN = "7000000001:" + "AAH" + "x9Qm" * 8              # built here, shape only


@pytest.fixture
def box(tmp_path, monkeypatch):
    home = tmp_path / "home" / "alice-private-name"
    (home / ".claude" / "projects" / "acme-secret-client").mkdir(parents=True)
    for i in range(3):
        (home / ".claude" / "projects" / "acme-secret-client" / f"s{i}.jsonl").write_text("{}\n")
    (home / ".codex" / "sessions" / "2026").mkdir(parents=True)
    (home / ".codex" / "sessions" / "2026" / "a.jsonl").write_text("{}\n")
    (home / ".gemini").mkdir()
    custom = tmp_path / "srv" / "alice-hermes-data"
    (custom / "sessions").mkdir(parents=True)
    (custom / "sessions" / "x.json").write_text("{}")
    code = tmp_path / "code"
    for name in ("acme-private-repo", "bob-side-project"):
        (code / name / ".git").mkdir(parents=True)
        (code / name / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    env = {"HERMES_HOME": str(custom), "TELEGRAM_BOT_TOKEN": TOKEN}
    for k in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(k, str(home))
    for k in ("HERMES_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_STATE_HOME", "APPDATA", "TELEGRAM_BOT_TOKEN",
              "TELEGRAM_CHAT_ID", "ASCA_TELEGRAM_BOT_TOKEN", "ASCA_TELEGRAM_CHAT_ID", "TELEGRAM_HOME_CHANNEL"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return {"home": home, "code": code, "custom": custom, "tmp": tmp_path}


def _assert_safe(out: str, box):
    for bad in (str(box["tmp"]), box["tmp"].as_posix(), "alice", "acme", "bob-side", TOKEN, TOKEN[:12], "s0.jsonl"):
        assert bad not in out, bad
    user = getpass.getuser()
    vocab = doctor.text(doctor.collect(Path("/nonexistent-home"), env={})).lower()
    if len(user) >= 3 and user.lower() not in vocab:
        assert user not in out
    host = socket.gethostname()
    if len(host) >= 4 and host.lower() not in vocab:
        assert host not in out


def test_text_and_json_are_safe_to_paste(box, capsys):
    assert cli.run(["doctor", "--repos", str(box["code"])]) == 0
    out = capsys.readouterr().out
    _assert_safe(out, box)
    assert "Claude Code     found, readable  3 history file(s)  [~/.claude]" in out
    assert "custom location ($HERMES_HOME)" in out and "Codex CLI       found, readable  1 history file(s)" in out
    assert "Telegram alerts: incomplete (bot token: yes, chat id: no)" in out
    assert out.rstrip().splitlines()[-1] == ("asca doctor: 4 agents found (4 readable), 5 transcripts, 2 repos, "
                                             "baseline none")
    assert cli.run(["doctor", "--repos", str(box["code"]), "--format", "json"]) == 0
    raw = capsys.readouterr().out
    _assert_safe(raw, box)
    d = json.loads(raw)
    assert d["home"] == "~" and d["repos"]["git_repos"] == 2 and d["telegram"] == {"bot_token": True, "chat_id": False}


def test_no_repos_and_no_agents_say_what_to_do(tmp_path, monkeypatch, capsys):
    home = tmp_path / "empty"
    home.mkdir()
    d = doctor.collect(home, env={})
    out = doctor.text(d)
    assert "Repos: not checked. Add --repos" in out and "No agent folders found" in out
    assert out.rstrip().endswith("0 agents found (0 readable), 0 transcripts, repos not checked (add --repos), "
                                 "baseline none")


def test_baseline_states(box):
    b = box["home"] / ".config" / "asca" / "baseline.json"
    b.parent.mkdir(parents=True)
    b.write_text("{}")
    assert doctor.collect(box["home"], env={})["baseline"].startswith("none (found ~/.config/asca/baseline.json")
    assert doctor.collect(box["home"], env={}, baseline=b)["baseline"] == "given, readable, 0 accepted risk(s)"
    assert doctor.collect(box["home"], env={}, baseline=box["tmp"] / "nope.json")["baseline"] == "given, not found"


@posix_user
def test_unreadable_agent_and_transcripts_get_a_fix(box, capsys):
    gem = box["home"] / ".gemini"
    gem.chmod(0)
    locked = box["home"] / ".claude" / "projects" / "acme-secret-client" / "s1.jsonl"
    locked.chmod(0)
    try:
        d = doctor.collect(box["home"], env={})
    finally:
        gem.chmod(0o755)
        locked.chmod(0o644)
    rows = {a["agent"]: a for a in d["agents"]}
    assert rows["Gemini CLI"]["status"] == "unreadable" and "chmod" in rows["Gemini CLI"]["fix"]
    cc = rows["Claude Code"]
    assert cc["status"] == "partly readable" and cc["history_files"] == 2 and cc["history_unreadable"] == 1
    out = doctor.text(d)
    assert "found, NOT readable" in out and "fix: permissions" in out
    assert d["summary"]["agents_found"] == 3 and d["summary"]["agents_readable"] == 1


@posix_user
def test_macos_library_points_to_full_disk_access(box, monkeypatch):
    muse = box["home"] / "Library" / "Application Support" / "Muse"
    muse.mkdir(parents=True)
    muse.chmod(0)
    monkeypatch.setattr(sys, "platform", "darwin")
    try:
        d = doctor.collect(box["home"], env={})
    finally:
        muse.chmod(0o755)
    row = next(a for a in d["agents"] if a["agent"] == "Meta Muse")
    assert row["status"] == "unreadable" and "Full Disk Access" in row["fix"]


def test_reads_no_file_contents(box, monkeypatch):
    import builtins
    real_open = builtins.open

    def guarded(f, mode="r", *a, **k):
        p = str(f)
        if p.startswith(str(box["tmp"])):
            raise AssertionError(f"doctor opened a file: {p}")
        return real_open(f, mode, *a, **k)
    monkeypatch.setattr(builtins, "open", guarded)
    monkeypatch.setattr(os, "read", lambda *a, **k: (_ for _ in ()).throw(AssertionError("os.read")))
    monkeypatch.setattr(Path, "read_text", lambda *a, **k: (_ for _ in ()).throw(AssertionError("read_text")))
    monkeypatch.setattr(Path, "read_bytes", lambda *a, **k: (_ for _ in ()).throw(AssertionError("read_bytes")))
    d = doctor.collect(box["home"], env={}, repos=[box["code"]])
    assert d["summary"]["transcripts"] == 4
