"""secret.git-history: secrets removed from the files but still in .git/objects (loose, packed, deltas)."""
import os
import random
import shutil
import string
import subprocess
from pathlib import Path

import pytest

from asca import discover, gitobjects, githistory
from asca.model import Severity

GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(GIT is None, reason="git is needed to build the fixture repos")
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@t.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(cwd, *args):
    subprocess.run([GIT, *args], cwd=cwd, env=ENV, check=True, capture_output=True)


def fake_key(seed):
    rnd = random.Random(seed)
    return "AKIA" + "".join(rnd.choice(string.ascii_uppercase + string.digits) for _ in range(16))


def make_repo(tmp_path, name="app", fmt=None):
    r = tmp_path / name
    r.mkdir()
    git(r, "init", "-q", "-b", "main", *([f"--object-format={fmt}"] if fmt else []))
    body = "".join(f"line {i} of some config text\n" for i in range(200))     # big enough for git to delta it
    (r / "settings.py").write_text(body)
    git(r, "add", ".")
    git(r, "commit", "-qm", "one")
    key = fake_key(name)
    (r / "settings.py").write_text(body + f'AWS_ACCESS_KEY_ID = "{key}"\n')
    git(r, "commit", "-qam", "add key")
    (r / "settings.py").write_text(body + 'AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n')
    git(r, "commit", "-qam", "remove key")
    return r, key


def run(r, budget=None):
    stats = {}
    b = budget or githistory.Budget()
    return githistory.audit_repo(r, discover.resolve_git_dir(r), b, stats), stats, b


def test_removed_key_found_in_loose_objects_and_never_printed(tmp_path, monkeypatch):
    r, key = make_repo(tmp_path)
    def boom(*a, **k):
        raise AssertionError("must not run anything")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    fs, stats, _ = run(r)
    assert len(fs) == 1
    f = fs[0]
    assert f.rule == "secret.git-history" and f.severity == Severity.MEDIUM          # no remote
    assert "settings.py" in f.detail and "no remote" in f.detail and "AWS" in f.title
    assert key not in f"{f.title}{f.detail}{f.subject}{f.remediation}" and key[:4] in f.detail
    assert stats["git_history_blobs"] >= 3


@pytest.mark.parametrize("pack", [["gc", "-q", "--aggressive"],                                   # OFS_DELTA
                                  ["repack", "-adq", "--depth=50", "--window=50"]])
def test_packed_and_deltified(tmp_path, pack):
    r, _key = make_repo(tmp_path)
    git(r, *pack)
    assert not list(r.joinpath(".git/objects").glob("[0-9a-f][0-9a-f]/*"))       # everything is in the pack now
    fs, _, _ = run(r)
    assert [f.rule for f in fs] == ["secret.git-history"]


def test_ref_delta_pack_and_whole_repo_hashes(tmp_path):
    r, _key = make_repo(tmp_path)
    gd = r / ".git"
    pack_in = subprocess.run([GIT, "rev-list", "--objects", "--all"], cwd=r, env=ENV, capture_output=True,
                             check=True).stdout
    out = tmp_path / "p"
    subprocess.run([GIT, "pack-objects", "-q", "--no-delta-base-offset", "--window=50", str(out)], cwd=r, env=ENV,
                   input=pack_in, capture_output=True, check=True)
    for f in gd.joinpath("objects").glob("[0-9a-f][0-9a-f]"):
        for obj in f.iterdir():
            obj.chmod(0o644)          # git writes loose objects read-only; Windows won't delete those
        shutil.rmtree(f)
    for f in tmp_path.glob("p-*"):
        shutil.move(str(f), gd / "objects" / "pack" / f.name)
    repo = gitobjects.Repo(gd)
    try:
        kinds = set()
        for p in repo.packs:
            for sha, off in p.entries():
                kinds.add(p.header(off)[0])
                typ, data = repo.pack_object(p, off)
                assert repo.hash_object(typ, data) == sha
        assert gitobjects.REF_DELTA in kinds
    finally:
        repo.close()
    assert len(run(r)[0]) == 1


def test_sha256_repo(tmp_path):
    try:
        r, _ = make_repo(tmp_path, fmt="sha256")
    except subprocess.CalledProcessError:
        pytest.skip("this git can't create sha256 repos")
    git(r, "gc", "-q")
    assert len(run(r)[0]) == 1


def test_pushed_is_high_and_key_still_in_head_is_left_out(tmp_path):
    r, key = make_repo(tmp_path)
    bare = tmp_path / "origin.git"
    git(tmp_path, "init", "-q", "--bare", str(bare))
    pw = "hunter2" + "-token"                                   # built here: the repo passes its own scan
    git(r, "remote", "add", "origin", f"https://user:{pw}@github.com/acme/app.git")
    git(r, "push", "-q", str(bare), "main:main")
    git(r, "update-ref", "refs/remotes/origin/main", "main")
    fs, _, _ = run(r)
    assert fs[0].severity == Severity.HIGH and "github.com" in fs[0].detail and pw not in fs[0].detail
    # a second key still committed today: in the files, not this check's business
    (r / "other.py").write_text(f'KEY = "{fake_key("second")}"\n')
    git(r, "add", ".")
    git(r, "commit", "-qm", "another")
    fs, stats, _ = run(r)
    assert len(fs) == 1 and stats["git_history_secrets_in_head"] == 1


def test_remote_but_not_pushed_is_medium(tmp_path):
    r, _ = make_repo(tmp_path)
    git(r, "remote", "add", "origin", "git@github.com:acme/app.git")
    fs, _, _ = run(r)
    assert fs[0].severity == Severity.MEDIUM and "github.com" in fs[0].detail and "isn't pushed" in fs[0].detail


def test_dropped_commit_still_on_disk(tmp_path):
    r, _ = make_repo(tmp_path)
    git(r, "reset", "-q", "--hard", "HEAD~2")                  # drop "add key" and "remove key"
    shutil.rmtree(r / ".git" / "logs")                        # and the reflog that remembers them
    fs, _, _ = run(r)
    assert len(fs) == 1 and "No branch, tag, stash or reflog" in fs[0].detail


def test_budget(tmp_path):
    r, _ = make_repo(tmp_path)
    b = githistory.Budget(total_bytes=1)
    fs, _, b = run(r, b)
    assert b.skipped_blobs >= 1
    bf = githistory.budget_finding(b)
    assert bf[0].rule == "secret.git-history-budget" and bf[0].severity == Severity.LOW


def test_cli_flag(tmp_path, monkeypatch):
    from asca import cli, fsutil
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)               # restored after the test (--home-only sets it)
    home = tmp_path / "home"
    home.mkdir()
    for k in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(k, str(home))
    code = tmp_path / "code"
    code.mkdir()
    make_repo(code)
    out = tmp_path / "r.json"
    args = ["--repos", str(code), "--home-only", "--no-hermes", "--format", "json", "-o", str(out), "--fail-on", "critical"]
    cli.run(args)
    assert "secret.git-history" in out.read_text()
    cli.run(args + ["--no-git-history"])
    assert "secret.git-history" not in out.read_text()


def test_type_names_and_doc_samples(tmp_path):
    from asca import secrets
    assert list(secrets.iter_line_secrets("    client_secret: RealtimeSessionClientSecret", set())) == []
    r = tmp_path / "lib"
    (r / "docs").mkdir(parents=True)
    git(r, "init", "-q", "-b", "main")
    import hashlib
    sample = hashlib.sha256(b"asca docs sample").hexdigest()[:32]
    (r / "docs" / "config.rst").write_text(f"Set it like this::\n\n    SECRET_KEY = '{sample}'\n")
    git(r, "add", ".")
    git(r, "commit", "-qm", "docs")
    (r / "docs" / "config.rst").write_text("Generate one with secrets.token_hex().\n")
    git(r, "commit", "-qam", "docs")
    fs, _, _ = run(r)
    assert len(fs) == 1 and fs[0].severity == Severity.LOW and "only ever in documentation" in fs[0].detail
