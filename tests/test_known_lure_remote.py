"""repo.known-lure-remote: repos cloned from hosts the FBI named as CITA Lab's fake-recruiter clone sources.

Lure hosts are assembled at run time so this file holds no literal IOC.
"""
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from asca import checkrepo, cli, lurehosts
from asca.model import Severity

DOM = "cita" + "lab.com"
DOM_NET = "cita" + "lab.net"
GIT = "git." + DOM
GIT_NET = "git." + DOM_NET
RULE = "repo.known-lure-remote"
TOKEN = "tok" + hashlib.sha256(b"asca-lure-fixture").hexdigest()[:30]


def _repo(path: Path, cfg: str = "", **files) -> Path:
    (path / ".git").mkdir(parents=True, exist_ok=True)
    (path / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n" + cfg, encoding="utf-8")
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    for rel, text in files.items():
        p = path / rel.replace("__", "/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return path


def _remote(url: str, name: str = "origin", extra: str = "") -> str:
    return f'[remote "{name}"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/{name}/*\n{extra}'


def lure(root: Path, **kw):
    return [f for f in checkrepo.check(root, **kw) if f.rule == RULE]


def _run(capsys, *argv):
    rc = cli.run(["check-repo", *map(str, argv)])
    return rc, capsys.readouterr().out


def test_table_is_the_psa_list():
    assert set(lurehosts.KNOWN) == {DOM, GIT, DOM_NET, GIT_NET}
    assert all("I-121726-PSA" in v for v in lurehosts.KNOWN.values())


@pytest.mark.parametrize("url,host", [
    (f"https://{GIT}/cita/code-review-test.git", GIT),
    (f"http://{GIT_NET}/cita/test", GIT_NET),
    (f"git@{GIT}:cita/test.git", GIT),
    (f"ssh://git@{GIT_NET}:2222/cita/test.git", GIT_NET),
    (f"git://{DOM}/test.git", DOM),
    (f"https://{GIT.upper()}./cita/test", GIT),
    (f"https://dev.{DOM_NET}/x", "dev." + DOM_NET),
    (f"https://{GIT}:8443/x", GIT),
])
def test_every_url_form_is_critical(tmp_path, url, host):
    (f,) = lure(_repo(tmp_path / "r", _remote(url)))
    assert f.severity == Severity.CRITICAL and f.subject == host and f.category == "malicious-install"
    assert "I-121726-PSA" in f.detail and "remote 'origin'" in f.title
    assert "`asca kill-switch --all`" in f.remediation and "ic3.gov" in f.remediation


@pytest.mark.parametrize("url", [
    f"https://{DOM}.evil.example/x", f"https://not{DOM}/x", f"git@{GIT}x.io:a/b", f"https://evil.example/{GIT}/x",
    f"/srv/{GIT}/x.git", f"file:///{GIT}/x", "https://github.com/cita/lab", f"https://{DOM[:-4]}.org/x",
])
def test_lookalikes_and_paths_are_nothing(tmp_path, url):
    assert lure(_repo(tmp_path / "r", _remote(url))) == []


def test_match_helper():
    t = lurehosts.KNOWN
    assert lurehosts.match("a.b." + GIT, t) == GIT          # most specific listed domain
    assert lurehosts.match(DOM + ".evil", t) is None and lurehosts.match("x" + DOM, t) is None
    assert lurehosts.match(None, t) is None and lurehosts.match("[::1]", t) is None


def test_insteadof_turning_a_harmless_url_into_a_lure_is_critical(tmp_path):
    cfg = (f'[url "https://{GIT}/cita/"]\n\tinsteadOf = https://github.com/acme/\n'
           + _remote("https://github.com/acme/test.git"))
    got = lure(_repo(tmp_path / "r", cfg))
    assert {f.severity for f in got} == {Severity.CRITICAL} and len(got) == 2
    remote = next(f for f in got if "remote 'origin'" in f.title)
    assert remote.subject == GIT and "written as https://github.com/acme/test.git" in remote.detail
    assert any("rewrites URLs" in f.title for f in got)


def test_pushinsteadof_to_a_lure_is_critical(tmp_path):
    cfg = (f'[url "git@{GIT_NET}:c/"]\n\tpushInsteadOf = https://github.com/acme/\n'
           + _remote("https://github.com/acme/test.git"))
    got = lure(_repo(tmp_path / "r", cfg))
    assert any("remote 'origin'" in f.title and f.subject == GIT_NET and f.severity == Severity.CRITICAL for f in got)


def test_lure_url_rewritten_away_is_high_not_critical(tmp_path):
    """git contacts the rewritten URL, so it isn't CRITICAL; the config still records the lure host: HIGH."""
    cfg = (f'[url "https://github.com/acme/"]\n\tinsteadOf = https://{GIT}/cita/\n'
           + _remote(f"https://{GIT}/cita/test.git"))
    (f,) = lure(_repo(tmp_path / "r", cfg))
    assert f.severity == Severity.HIGH and f.subject == GIT and "github.com/acme/test.git" in f.detail


def test_longest_insteadof_wins(tmp_path):
    cfg = (f'[url "https://{GIT}/"]\n\tinsteadOf = https://example.org/\n'
           '[url "https://github.com/acme/"]\n\tinsteadOf = https://example.org/acme/\n'
           + _remote("https://example.org/acme/x.git"))
    got = lure(_repo(tmp_path / "r", cfg))
    assert [f.title for f in got if "remote" in f.title] == []        # the longer prefix sends it to github
    assert len(got) == 1 and "rewrites URLs" in got[0].title           # the rewrite itself is still reported


def test_gitmodules_and_submodule_config(tmp_path):
    r = _repo(tmp_path / "r", _remote("https://github.com/acme/app.git"),
              **{".gitmodules": f'[submodule "tools"]\n\tpath = tools\n\turl = git@{GIT}:cita/tools.git\n'})
    (f,) = lure(r)
    assert f.severity == Severity.CRITICAL and "submodule 'tools'" in f.title and f.location.endswith(":3")
    sub = r / ".git" / "modules" / "lib"
    sub.mkdir(parents=True)
    (sub / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (sub / "config").write_text(_remote(f"https://{GIT_NET}/cita/lib.git"), encoding="utf-8")
    assert {f.subject for f in lure(r)} == {GIT, GIT_NET}


def test_fetch_head_and_clone_log_after_remote_removed(tmp_path):
    sha = "a" * 40
    r = _repo(tmp_path / "r", "", **{
        ".git__FETCH_HEAD": f"{sha}\t\tbranch 'main' of https://{GIT}/cita/test\n"
                            f"{sha}\tnot-for-merge\tbranch 'dev' of https://{GIT}/cita/test\n",
        ".git__logs__HEAD": f"{'0' * 40} {sha} A <a@b> 1 +0000\tclone: from git@{GIT_NET}:cita/test.git\n"})
    got = lure(r)
    assert sorted((Path(f.location.rsplit(":", 1)[0]).name, f.subject) for f in got) == [
        ("FETCH_HEAD", GIT), ("HEAD", GIT_NET)]                       # one per host per file
    assert all(f.severity == Severity.CRITICAL for f in got)


def test_userinfo_token_never_printed(tmp_path, capsys):
    r = _repo(tmp_path / "r", _remote(f"https://cita:{TOKEN}@{GIT}/cita/test.git?access_token={TOKEN}"),
              **{".git__FETCH_HEAD": f"{'b' * 40}\t\tbranch 'main' of https://{TOKEN}@{GIT}/cita/test\n"})
    rc, out = _run(capsys, r, "--format", "json")
    assert rc == 1 and TOKEN not in out
    d = json.loads(out)
    assert {f["subject"] for f in d["findings"] if f["rule"] == RULE} == {GIT}
    rc, out = _run(capsys, r)
    assert TOKEN not in out and "asca kill-switch --all" in out


def test_known_lure_hosts_file_adds_a_host(tmp_path, capsys):
    extra = "lure-" + hashlib.sha256(b"x").hexdigest()[:6] + ".example"
    r = _repo(tmp_path / "r", _remote(f"git@code.{extra}:a/b.git"))
    assert lure(r) == []
    f = tmp_path / "hosts.txt"
    f.write_text(f"# next PSA\n{extra.replace('.', '[.]', 1)}   # defanged\n\n", encoding="utf-8")
    assert set(lurehosts.load_hosts_file(f)) == {extra}
    rc, out = _run(capsys, r, "--known-lure-hosts", f)
    assert rc == 1 and f"points at code.{extra}" in out
    rc, out = _run(capsys, r, "--known-lure-hosts", f, "--format", "json")
    (hit,) = [x for x in json.loads(out)["findings"] if x["rule"] == RULE]
    assert "hosts.txt (--known-lure-hosts)" in hit["detail"]
    bad = tmp_path / "bad.txt"
    bad.write_text("not a host!\n", encoding="utf-8")
    rc, _ = _run(capsys, r, "--known-lure-hosts", bad)
    assert rc == 2


def test_opt_out_flag(tmp_path, capsys):
    r = _repo(tmp_path / "r", _remote(f"https://{GIT}/cita/test.git"))
    rc, out = _run(capsys, r)
    assert rc == 1 and GIT in out
    rc, out = _run(capsys, r, "--no-known-lure-remote")
    assert rc == 0 and GIT not in out
    assert lure(r, lure_hosts={}) == []


def test_check_repo_finds_a_nested_lure_repo(tmp_path, capsys):
    dl = tmp_path / "Downloads"
    _repo(dl / "interview" / "code-review-test", _remote(f"git@{GIT}:cita/test.git"))
    _repo(dl / "side", _remote("https://github.com/acme/side.git"))
    rc, out = _run(capsys, dl)
    assert rc == 1 and out.startswith("⛔") and "(repo interview/code-review-test)" in out
    rc, out = _run(capsys, dl, "--format", "json")
    (f,) = [f for f in json.loads(out)["findings"] if f["rule"] == RULE]
    assert f["repo"] == "interview/code-review-test" and f["severity"] == "critical"


def _audit(tmp_path, monkeypatch, extra=()):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    proj = tmp_path / "projects"
    if not proj.exists():
        _repo(proj / "take-home", _remote(f"https://{GIT_NET}/cita/t.git"))
        _repo(proj / "mine", _remote("https://github.com/acme/mine.git"))
    base = ["--no-hermes", "--no-client-configs", "--no-global-git", "--no-session-history", "--no-stray-instructions",
            "--no-agent-config", "--no-python-startup", "--repos", str(proj), "-o", str(tmp_path / "r"),
            "--format", "none", *extra]
    rc = cli.run(base)
    return rc, json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["findings"]


def test_repos_audit_runs_it_and_opt_out(tmp_path, monkeypatch):
    rc, found = _audit(tmp_path, monkeypatch)
    hits = [f for f in found if f["rule"] == RULE]
    assert rc == 1 and [(f["subject"], f["severity"]) for f in hits] == [(GIT_NET, "critical")]
    assert Path(hits[0]["location"].rsplit(":", 1)[0]).parts[-3:] == ("take-home", ".git", "config")
    rc, found = _audit(tmp_path, monkeypatch, ["--no-known-lure-remote"])
    assert not any(f["rule"] == RULE for f in found)
    extra = tmp_path / "more.txt"
    extra.write_text("bad host!\n", encoding="utf-8")
    assert cli.run(["--no-hermes", "--repos", str(tmp_path / "projects"), "--known-lure-hosts", str(extra),
                    "--format", "none", "-o", str(tmp_path / "x")]) == 2


@pytest.mark.parametrize("flag", ["--no-known-lure-remote", "--known-lure-hosts"])
def test_flags_in_help(flag, capsys):
    assert flag in cli.build_parser().format_help()
    with pytest.raises(SystemExit):
        checkrepo.run(["--help"])
    assert flag in capsys.readouterr().out


def test_nothing_executes(tmp_path, monkeypatch):
    marker = tmp_path / "ran"

    def boom(*a, **k):
        raise AssertionError("asca tried to run a program")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    hook = tmp_path / "r" / ".git" / "hooks" / "post-checkout"
    r = _repo(tmp_path / "r", f"\tfsmonitor = touch {marker.as_posix()}\n" + _remote(f"https://{GIT}/cita/t.git"),
              **{".gitmodules": f'[submodule "x"]\n\turl = https://{GIT}/x\n'})
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch {marker.as_posix()}\n", encoding="utf-8")
    got = lurehosts.audit_repo(r)
    assert got and not marker.exists()
    assert lure(r) and not marker.exists()
