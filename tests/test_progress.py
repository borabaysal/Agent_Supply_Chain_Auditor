"""Progress line on long interactive scans and the "whole home folder" tip (candidate feat-scan-progress-home-tip)."""
import io
import json
from pathlib import Path

import pytest

from asca import cli, discover, doctor, progress


class TTY(io.StringIO):
    def isatty(self):
        return True


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


@pytest.fixture(autouse=True)
def _no_line():
    progress.stop()
    yield
    progress.stop()


def test_wanted_only_for_interactive_text_runs():
    tty, pipe = TTY(), io.StringIO()
    kw = dict(fmt="text", quiet=False, telegram="never", env={})
    assert progress.wanted(tty, **kw)
    assert not progress.wanted(pipe, **kw)                                  # cron, redirects, pytest
    assert not progress.wanted(tty, **{**kw, "fmt": "json"})
    assert not progress.wanted(tty, **{**kw, "fmt": "sarif"})
    assert not progress.wanted(tty, **{**kw, "fmt": "none"})
    assert not progress.wanted(tty, **{**kw, "quiet": True})
    assert not progress.wanted(tty, **{**kw, "telegram": "change"})
    assert not progress.wanted(tty, **{**kw, "env": {"CI": "true"}})


def test_line_is_throttled_and_cleared():
    out, clock = TTY(), Clock()
    line = progress.Line(out, clock=clock, width=200)
    line.phase("scanning session history")
    for i in range(100):                        # 100 updates within 0.4 s: none drawn
        clock.t = i * 0.004
        line.update(f"{i} files")
    assert out.getvalue().count("\r") == 1
    clock.t = 0.6
    line.update("150 files")
    assert out.getvalue().count("\r") == 2 and "150 files (0s)" in out.getvalue()
    clock.t = 75
    line.phase("checking repos", "3/41")
    assert out.getvalue().split("\r")[-1].rstrip() == "asca: checking repos… 3/41 (1m 15s)"
    line.clear()
    assert out.getvalue().endswith("\r") and line.shown == 0


def test_shorter_frame_pads_over_the_longer_one():
    out, clock = TTY(), Clock()
    line = progress.Line(out, clock=clock, width=200)
    line.phase("a long phase name here", "12,345 of 99,999 files")
    line.phase("short")
    last = out.getvalue().split("\r")[-1]
    assert last.startswith("asca: short… (0s)") and len(last) == len(out.getvalue().split("\r")[-2])


def test_module_calls_are_noops_without_a_line():
    progress.phase("x")
    progress.update("y")                         # nothing active: no error, nothing written


def test_find_repos_reports_folders(tmp_path):
    for i in range(3):
        (tmp_path / f"r{i}" / ".git").mkdir(parents=True)
        (tmp_path / f"r{i}" / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    out = TTY()
    progress.start(out, interval=0, width=200)
    progress.phase("looking for git repos")
    assert len(discover.find_repos([tmp_path])) == 3
    assert "folders," in out.getvalue() and "repos (" in out.getvalue()


@pytest.mark.parametrize("entry,windows,want", [
    ("~", False, "home"), ("$HOME", False, "home"), ("/home/sude", False, "home"), ("/home/sude/", False, "home"),
    ("/", False, "root"), ("/home/sude/Projects", False, None), ("~/Projects", False, None),
    ("~", True, "home"), ("%USERPROFILE%", True, "home"), ("C:\\Users\\Sude", True, "home"),
    ("c:\\users\\sude\\", True, "home"), ("C:\\", True, "root"), ("D:\\", True, "root"),
    ("C:\\Users\\Sude\\Projects", True, None), ("%USERPROFILE%\\Projects", True, None),
])
def test_broad_root(entry, windows, want):
    home = "C:\\Users\\Sude" if windows else "/home/sude"
    assert progress.broad_root(entry, home, windows=windows) == want


def test_broad_root_resolves_on_this_os(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert progress.broad_root(".", tmp_path) == "home"
    assert progress.broad_root(tmp_path / "sub", tmp_path) is None


def test_tip_wording():
    t = progress.tip_text({"home"})
    assert "whole home folder" in t and "--repos ~/Projects" in t and "scanned either way" in t


def _run(tmp_path, monkeypatch, argv, stderr):
    home = tmp_path / "home"
    (home / "Projects").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(cli.sys, "stderr", stderr)
    out = io.StringIO()
    monkeypatch.setattr(cli.sys, "stdout", out)
    rc = cli.run(["--home-only", "--no-hermes", "-o", str(tmp_path / "rep"), *argv])
    return rc, out.getvalue(), stderr.getvalue(), home


def test_cli_tip_progress_and_duration_on_a_terminal(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.fsutil, "HOME_ONLY", False)
    home = tmp_path / "home"
    rc, out, err, _ = _run(tmp_path, monkeypatch, ["--repos", str(home)], TTY())
    assert err.startswith("tip: --repos is your whole home folder")
    assert "asca: looking for git repos…" in err and "\r" in err
    assert err.endswith("\r")                                  # line cleared before the summary
    assert "  scan took " in out and "\r" not in out and "…" not in out


def test_cli_json_has_no_progress_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.fsutil, "HOME_ONLY", False)
    home = tmp_path / "home"
    rc, out, err, _ = _run(tmp_path, monkeypatch, ["--repos", str(home), "--format", "json"], TTY())
    json.loads(out)                                            # stdout is pure JSON
    assert "\r" not in out and "\r" not in err and "…" not in err
    assert err.startswith("tip:")                              # the one-line tip still helps (stderr only)


def test_cli_quiet_and_non_tty_print_nothing_extra(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.fsutil, "HOME_ONLY", False)
    home = tmp_path / "home"
    _, out, err, _ = _run(tmp_path, monkeypatch, ["--repos", str(home), "--quiet"], TTY())
    assert err == "" and "scan took" in out
    _, out, err, _ = _run(tmp_path / "b", monkeypatch, ["--repos", str(tmp_path / "b" / "home")], io.StringIO())
    assert "tip:" not in err and "\r" not in err


def test_projects_folder_gets_no_tip(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.fsutil, "HOME_ONLY", False)
    _, _, err, _ = _run(tmp_path, monkeypatch, ["--repos", str(tmp_path / "home" / "Projects")], TTY())
    assert "tip:" not in err


def test_doctor_shows_search_time_and_tip(tmp_path):
    home = tmp_path / "home"
    (home / "Projects" / "a" / ".git").mkdir(parents=True)
    (home / "Projects" / "a" / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    d = doctor.collect(home, env={}, repos=[home])
    assert d["repos"]["git_repos"] == 1 and d["repos"]["broad"] == ["home"]
    text = doctor.text(d)
    assert "finding them took" in text and "whole home folder" in text
    d2 = doctor.collect(home, env={}, repos=[home / "Projects"])
    assert d2["repos"]["broad"] == []


def test_parity_check_ignores_only_the_duration():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "parity_check", Path(__file__).resolve().parent.parent / "scripts" / "parity_check.py")
    pc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pc)
    for a, b in (("0s", "8s"), ("59s", "1m 05s"), ("1m 05s", "1h 02m")):
        assert pc.normalise(f"x\n  scan took {a}\n  report: r") == pc.normalise(f"x\n  scan took {b}\n  report: r")
    assert pc.normalise("  scan took 8s and more") != pc.normalise("  scan took 9s and more")
