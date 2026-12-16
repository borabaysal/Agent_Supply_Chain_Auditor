"""host.mops-bot: the Mops bot's install folder, registry values and tasks (Windows), read without running anything."""
import hashlib

import pytest

from asca import hostmalware, mops
from asca.model import Severity

BLOB = b"MZ harmless test bytes, not a sample"


def _pd(tmp_path, *names):
    folder = tmp_path / "ProgramData" / "Windows" / "Microsoft"
    folder.mkdir(parents=True)
    for n in names:
        (folder / n).write_bytes(BLOB)
    return {"ProgramData": str(tmp_path / "ProgramData")}


def _run(tmp_path, env=None, registry=None, windows=False):
    stats = {}
    fs = mops.audit(tmp_path / "home", stats, env=env or {}, registry=registry or {}, windows=windows)
    return fs, stats


def test_any_exe_in_the_fake_folder_is_critical(tmp_path):
    fs, stats = _run(tmp_path, env=_pd(tmp_path, "RuntimeBroker.exe", "dwm.exe", "notes.txt"))
    assert [(f.severity, f.location.rsplit("Microsoft", 1)[-1][1:]) for f in fs] == \
        [(Severity.CRITICAL, "dwm.exe"), (Severity.CRITICAL, "RuntimeBroker.exe")]
    assert stats["mops_files_hashed"] == 2
    assert "kill-switch" in fs[1].remediation and ".claude, .codex and .gemini" in fs[0].remediation


def test_published_hash_says_so(tmp_path, monkeypatch):
    digest = hashlib.sha256(BLOB).hexdigest()
    monkeypatch.setitem(mops.HASHES, digest, ("Mops bot (test)", mops.SOCKET))
    fs, _ = _run(tmp_path, env=_pd(tmp_path, "RuntimeBrokerA.exe"))
    assert fs[0].title.endswith("(Mops bot (test))") and f"sha256 {digest} matches" in fs[0].detail


def test_the_real_folder_is_not_flagged(tmp_path):
    legit = tmp_path / "ProgramData" / "Microsoft" / "Windows" / "Start Menu"
    legit.mkdir(parents=True)
    (legit / "x.exe").write_bytes(BLOB)
    fs, _ = _run(tmp_path, env={"ProgramData": str(tmp_path / "ProgramData")})
    assert fs == []


@pytest.mark.parametrize("libs,sev", [
    ([("browser_1.0.0_chunk_0", b"MZ"), ("browser_1.0.0_chunk_1", b"\x00\x01")], Severity.CRITICAL),
    ([("Stealer_1.0.2_tempchunk_0", b"")], Severity.CRITICAL),
    ([("x", b"MZ")], Severity.CRITICAL),
    ([("SomeSetting", b"\x01\x00")], Severity.HIGH),
])
def test_winrar_libs(tmp_path, libs, sev):
    fs, _ = _run(tmp_path, registry={"libs": libs})
    assert [f.severity for f in fs] == [sev] and fs[0].location == r"HKCU\Software\WinRAR\Libs"


def test_empty_or_missing_libs_key(tmp_path):
    assert _run(tmp_path, registry={"libs": []})[0] == []
    assert _run(tmp_path, registry={"libs": None})[0] == []


@pytest.mark.parametrize("value,sev,shown", [
    ("mops.to", Severity.CRITICAL, "mops.to"),
    ("moooooooooooops.cv:406", Severity.CRITICAL, "moooooooooooops.cv:406"),
    ("lavinilavinilavini.duckdns.org", Severity.CRITICAL, "lavinilavinilavini.duckdns.org"),
    ("intranet.example.invalid", Severity.HIGH, None),
])
def test_eventsystem_value(tmp_path, value, sev, shown):
    fs, _ = _run(tmp_path, registry={"c2": value})
    assert [f.severity for f in fs] == [sev]
    if shown:
        assert fs[0].title.endswith(shown)
    else:
        assert value not in fs[0].title + fs[0].detail          # an unknown value isn't printed


def test_tasks_when_visible(tmp_path):
    tasks = tmp_path / "Windows" / "System32" / "Tasks" / "Microsoft" / "Windows" / "EDP"
    tasks.mkdir(parents=True)
    (tasks / "ScheduledDef").write_text("<Task/>", encoding="utf-8")
    fs, _ = _run(tmp_path, env={"SystemRoot": str(tmp_path / "Windows")}, windows=True,
                 registry={"libs": None, "c2": None})
    assert [(f.severity, f.title) for f in fs] == \
        [(Severity.HIGH, "Scheduled task \\Microsoft\\Windows\\EDP\\ScheduledDef exists (a Mops persistence task)")]
    fs, _ = _run(tmp_path, env={"SystemRoot": str(tmp_path / "Windows")}, windows=False)
    assert fs == []                                             # tasks are only looked for on Windows


def test_hashes_are_in_the_shared_table():
    for digest in mops.HASHES:
        assert hostmalware.KNOWN[digest][0] == hostmalware.MOPS
    assert hostmalware.ADVICE[hostmalware.MOPS]


def test_cli_switch(tmp_path, monkeypatch, capsys):
    from asca import cli, fsutil
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    calls = []
    real = mops.audit
    monkeypatch.setattr(mops, "audit", lambda *a, **k: calls.append(k) or real(*a, **k))
    cli.run(["--home-only", "--format", "json", "-o", str(tmp_path / "r.json")])
    assert calls and calls[0]["registry"] == {} and calls[0]["windows"] is False
    calls.clear()
    cli.run(["--home-only", "--no-mops", "--format", "json", "-o", str(tmp_path / "r.json")])
    assert calls == []
