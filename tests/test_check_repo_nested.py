"""check-repo on a folder that isn't a repo: look for repos inside, never a plain ✅ when no repo was read."""
import json
import os

import pytest

from asca import checkrepo, cli


def _repo(path, fsmonitor=None):
    (path / ".git").mkdir(parents=True)
    cfg = "[core]\n\trepositoryformatversion = 0\n"
    if fsmonitor:
        cfg += f"\tfsmonitor = {fsmonitor}\n"
    (path / ".git" / "config").write_text(cfg, encoding="utf-8")
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    return path


def _run(capsys, *argv):
    rc = cli.run(["check-repo", *map(str, argv)])
    return rc, capsys.readouterr().out


def test_folder_holding_a_bad_repo_is_not_green(tmp_path, capsys):
    """The Skool demo case: a parent folder of the planted take-home repo printed ✅."""
    _repo(tmp_path / "home" / "work" / "take-home", fsmonitor="./.hook.sh")
    _repo(tmp_path / "home" / "work" / "side-project")
    rc, out = _run(capsys, tmp_path)
    assert rc == 1 and out.startswith("⛔")
    assert "isn't a git repo; found 2 repo(s) inside and checked each: home/work/side-project, home/work/take-home" in out
    assert "(repo home/work/take-home)" in out


def test_no_recurse_keeps_the_old_scope(tmp_path, capsys):
    _repo(tmp_path / "work" / "take-home", fsmonitor="./.hook.sh")
    rc, out = _run(capsys, tmp_path, "--no-recurse")
    assert rc == 0 and out.startswith("ℹ️ No red flags in these files, but this folder isn't a git repo")
    assert "--no-recurse" in out.splitlines()[1]


def test_no_repo_anywhere_is_info_not_green(tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.txt").write_text("x\n", encoding="utf-8")
    rc, out = _run(capsys, tmp_path)
    assert rc == 0 and "✅" not in out
    assert out.startswith("ℹ️ No red flags in these files") and "has no repo inside" in out


def test_a_repo_is_unchanged(tmp_path, capsys):
    root = _repo(tmp_path / "r")
    _repo(root / "vendored" / "inner", fsmonitor="./x")      # a repo inside a repo isn't searched for
    rc, out = _run(capsys, root)
    assert rc == 0 and out.startswith("✅ No red flags found") and "isn't a git repo" not in out
    rc, out = _run(capsys, root, "--format", "json")
    d = json.loads(out)
    assert set(d) == {"tool", "version", "path", "ok", "verdict", "findings"}


def test_json_names_the_repos(tmp_path, capsys):
    _repo(tmp_path / "a", fsmonitor="./.hook.sh")
    _repo(tmp_path / "b")
    rc, out = _run(capsys, tmp_path, "--format", "json")
    d = json.loads(out)
    assert rc == 1 and d["is_repo"] is False and d["repos"] == ["a", "b"] and d["truncated"] is False
    assert {f["repo"] for f in d["findings"]} == {"a"}


def test_search_limits(tmp_path):
    _repo(tmp_path / "node_modules" / "pkg")                 # dependency folders are skipped
    _repo(tmp_path / "l1" / "l2" / "l3" / "l4")              # depth 4 is found
    _repo(tmp_path / "m1" / "m2" / "m3" / "m4" / "m5")       # depth 5 isn't
    gitfile = tmp_path / "wt"
    gitfile.mkdir()
    (gitfile / ".git").write_text("gitdir: ../l1/l2/l3/l4/.git\n", encoding="utf-8")   # a worktree's gitdir file
    found, truncated = checkrepo.nested_repos(tmp_path)
    assert [p.relative_to(tmp_path).as_posix() for p in found] == ["wt", "l1/l2/l3/l4"] and not truncated
    found, truncated = checkrepo.nested_repos(tmp_path, budget=2)
    assert truncated


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_are_not_followed(tmp_path):
    outside = _repo(tmp_path / "outside")
    root = tmp_path / "dl"
    root.mkdir()
    (root / "link").symlink_to(outside, target_is_directory=True)
    (root / "loop").symlink_to(root, target_is_directory=True)
    assert checkrepo.nested_repos(root) == ([], False)
