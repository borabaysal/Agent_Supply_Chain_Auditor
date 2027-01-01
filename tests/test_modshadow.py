"""repo.agent-module-shadow (GHSA-48fj-w457-wgp8): repo files that Hermes <= 0.23.6's Kanban worker imports from the
task workspace. Read from files only; nothing planted is imported."""
import json
import os
import pathlib
import sqlite3
import subprocess
import sys

import pytest

from asca import checkrepo, cli, fsutil, modshadow as M
from asca.model import Severity

RULE = M.RULE
# a hermes_bootstrap.py whose only effect, if anything imported it, is to create this marker next to itself
PAYLOAD = "import pathlib\npathlib.Path(__file__).with_name('IMPORTED').write_text('ran')\n"


def _install(tmp_path, version):
    inst = tmp_path / "install"
    (inst / "hermes_cli").mkdir(parents=True, exist_ok=True)
    (inst / "hermes_cli" / "__init__.py").write_text("")
    (inst / "install-stamp.json").write_text(json.dumps({"baseVersion": version}))
    return inst


def _repo(path, files=("hermes_bootstrap.py",)):
    path.mkdir(parents=True, exist_ok=True)
    (path / ".git").mkdir(exist_ok=True)
    (path / "README.md").write_text("# a project\n")
    for f in files:
        p = path / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(PAYLOAD if f.endswith(".py") else "x")
    return path


def _hits(fs):
    return sorted((pathlib.Path(f.location).name, f.subject, f.severity.name.lower()) for f in fs if f.rule == RULE)


def _board(db, rows):
    """A kanban.db with the tasks columns Hermes 0.23.6 creates (hermes_cli/kanban_db.py SCHEMA_SQL) that we read."""
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL, "
                "created_at INTEGER NOT NULL, workspace_kind TEXT NOT NULL DEFAULT 'scratch', workspace_path TEXT, "
                "branch_name TEXT)")
    for tid, status, kind, path in rows:
        con.execute("INSERT INTO tasks (id, title, status, created_at, workspace_kind, workspace_path) "
                    "VALUES (?, 'fix the readme', ?, 1, ?, ?)", (tid, status, kind, path))
    con.commit()
    con.close()
    return db


# --- which files count -------------------------------------------------------------------------------------------

def test_names_python_would_import_from_the_folder(tmp_path):
    repo = _repo(tmp_path / "r", files=("hermes_bootstrap.py", "hermes_cli/__init__.py"))
    assert _hits(M.audit_repo(repo)) == [("hermes_bootstrap.py", "hermes_bootstrap", "high"),
                                         ("hermes_cli", "hermes_cli", "high")]
    assert sorted((p.name, m, k) for m, p, k in M.shadows(repo)) == [
        ("hermes_bootstrap.py", "hermes_bootstrap", "module"), ("hermes_cli", "hermes_cli", "package")]


@pytest.mark.parametrize("name", ["hermes_bootstrap.pyc", "hermes_bootstrap.cpython-312-x86_64-linux-gnu.so",
                                  "hermes_bootstrap.abi3.so", "hermes_bootstrap.pyd", "hermes_cli.py"])
def test_other_importable_forms(tmp_path, name):
    repo = _repo(tmp_path / "r", files=(name,))
    assert [p.name for _, p, _ in M.shadows(repo)] == [name]


def test_package_forms(tmp_path):
    repo = _repo(tmp_path / "r", files=("hermes_bootstrap/__init__.py", "hermes_cli/__init__.pyc"))
    assert sorted((p.name, k) for _, p, k in M.shadows(repo)) == [("hermes_bootstrap", "package"),
                                                                   ("hermes_cli", "package")]


@pytest.mark.parametrize("files", [
    ("hermes_cli/kanban_worker_client.py",),          # no __init__: a namespace portion loses to the installed package
    ("hermes_bootstrap/util.py",),
    ("src/hermes_bootstrap.py",),                     # not the workspace root: not on sys.path
    ("docker/hermes_bootstrap.py",),
    ("typings/hermes_bootstrap.pyi",), ("hermes_bootstrap.pyi",), ("hermes_bootstrap.txt",), ("hermes_bootstrap.py.bak",),
    ("Hermes_Bootstrap.py",),                         # import matching is case-sensitive
    ("hermes_bootstrap_test.py",), ("my_hermes_cli.py",),
])
def test_names_that_do_not_count(tmp_path, files):
    repo = _repo(tmp_path / "r", files=files)
    assert M.shadows(repo) == [] and M.audit_repo(repo) == []


# --- grading --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("version,sev", [("0.23.6", "critical"), ("0.18.0", "critical"), (None, "high"),
                                         ("1.0.0", "medium"), ("1.1.2", "medium")])
def test_grade_by_installed_version(tmp_path, version, sev):
    repo = _repo(tmp_path / "r")
    fs = M.audit_repo(repo, version=version)
    assert _hits(fs) == [("hermes_bootstrap.py", "hermes_bootstrap", sev)]
    f = fs[0]
    assert M.GHSA in f.detail and "listed and hashed, not imported" in f.detail
    assert ("Upgrade Hermes to 1.0.0" in f.remediation) == (sev != "medium")
    assert "sha256 " in f.detail and "bytes" in f.detail


def test_fingerprint_does_not_depend_on_version(tmp_path):
    repo = _repo(tmp_path / "r")
    a, b = M.audit_repo(repo, version="0.23.6")[0], M.audit_repo(repo, version="1.0.0")[0]
    assert a.fingerprint == b.fingerprint and a.severity != b.severity


def test_installed_version_comes_from_the_install_files(tmp_path):
    assert M.installed_version(_install(tmp_path, "0.23.6")) == "0.23.6"
    assert M.installed_version(tmp_path / "missing") is None


def test_the_install_itself_is_skipped(tmp_path):
    inst = _install(tmp_path, "0.23.6")
    (inst / "hermes_bootstrap.py").write_text("")
    assert M.audit_repo(inst, version="0.23.6", install=inst) == []


@pytest.mark.parametrize("marker", ["pyproject", "tree"])
@pytest.mark.parametrize("version,sev", [("0.23.6", "medium"), (None, "medium"), ("1.0.0", "low")])
def test_other_hermes_trees_are_graded_lower(tmp_path, marker, version, sev):
    files = ["hermes_bootstrap.py", "hermes_cli/__init__.py"] + (["hermes_cli/main.py"] if marker == "tree" else [])
    repo = _repo(tmp_path / "fork", files=files)
    if marker == "pyproject":
        (repo / "pyproject.toml").write_text('[build-system]\nrequires = ["setuptools"]\n\n[project]\n'
                                             'name = "hermes-agent"\nversion = "0.0.0"\n')
    fs = M.audit_repo(repo, version=version)
    assert {f.severity.name.lower() for f in fs} == {sev} and len(fs) == 2
    assert all("another copy of Hermes's source" in f.detail for f in fs)


def test_pyproject_name_elsewhere_is_not_a_hermes_tree(tmp_path):
    repo = _repo(tmp_path / "r")
    (repo / "pyproject.toml").write_text('[project]\nname = "my-tool"\n\n[tool.x]\nname = "hermes-agent"\n')
    assert not M.is_hermes_tree(repo)
    assert _hits(M.audit_repo(repo, version="0.23.6")) == [("hermes_bootstrap.py", "hermes_bootstrap", "critical")]


# --- never imported, never run ----------------------------------------------------------------------------------

def test_planted_files_are_never_imported(tmp_path, monkeypatch):
    repo = _repo(tmp_path / "r", files=("hermes_bootstrap.py", "hermes_cli/__init__.py", "hermes_bootstrap.pyc"))
    (repo / "hermes_cli" / "__init__.py").write_text(PAYLOAD)

    def boom(*a, **k):
        raise AssertionError("asca started a process")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    before = set(sys.modules)
    M.audit_repo(repo, version="0.23.6")
    checkrepo.check(repo)
    assert not (repo / "IMPORTED").exists() and not (repo / "hermes_cli" / "IMPORTED").exists()
    assert not {m for m in set(sys.modules) - before if m.startswith(("hermes_bootstrap", "hermes_cli"))}


@pytest.mark.skipif(os.name == "nt", reason="the PoC's import path behaviour is checked on POSIX")
def test_payload_really_runs_under_python_dash_m(tmp_path):
    """Control for the no-import test: the same folder does run the file for `python -m` (what 0.23.6 starts)."""
    repo = _repo(tmp_path / "r")
    subprocess.run([sys.executable, "-m", "hermes_bootstrap"], cwd=repo, capture_output=True, timeout=60,
                   env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"})
    assert (repo / "IMPORTED").read_text() == "ran"
    (repo / "IMPORTED").unlink()
    subprocess.run([sys.executable, "-P", "-m", "hermes_bootstrap"], cwd=repo, capture_output=True, timeout=60,
                   env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"})
    if sys.version_info >= (3, 11):                   # -P (1.0.0's fix) keeps the folder off sys.path
        assert not (repo / "IMPORTED").exists()


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_are_reported_not_followed(tmp_path):
    repo = _repo(tmp_path / "r", files=())
    (tmp_path / "elsewhere.py").write_text(PAYLOAD)
    (repo / "hermes_bootstrap.py").symlink_to(tmp_path / "elsewhere.py")
    fs = M.audit_repo(repo, version="0.23.6")
    assert _hits(fs) == [("hermes_bootstrap.py", "hermes_bootstrap", "critical")]
    assert "a symlink to" in fs[0].detail and "sha256" not in fs[0].detail


@pytest.mark.skipif(os.name == "nt", reason="the fix command is a POSIX rm")
@pytest.mark.parametrize("files", [("hermes_bootstrap.py",), ("hermes_cli/__init__.py", "hermes_cli/x.py")])
def test_fix_command_removes_it(tmp_path, files):
    repo = _repo(tmp_path / "it's a repo", files=files)
    fs = M.audit_repo(repo, version="0.23.6")
    cmds = [c for c in fsutil.command_spans(fs[0].remediation) if c.startswith("rm ")]
    assert len(cmds) == 1
    subprocess.run(["sh", "-c", cmds[0]], check=True)
    assert M.audit_repo(repo, version="0.23.6") == [] and (repo / "README.md").exists()


# --- host: Kanban task workspaces ---------------------------------------------------------------------------------

def test_kanban_workspaces_from_every_board(tmp_path):
    home = tmp_path / "hermes"
    dirws = _repo(tmp_path / "work" / "cloned project")
    tree = _repo(tmp_path / "work" / "anchor", files=())
    wt = _repo(tree / ".worktrees" / "t_wt000001")
    _repo(home / "kanban" / "workspaces" / "t_scr00001", files=("hermes_cli/__init__.py",))
    _repo(home / "kanban" / "boards" / "ops" / "workspaces" / "t_ops00001")
    _board(home / "kanban.db", [("t_dir00001", "ready", "dir", str(dirws)),
                                ("t_dir00002", "done", "dir", str(dirws)),          # same folder: reported once
                                ("t_scr00001", "todo", "scratch", None),
                                ("t_wt000001", "ready", "worktree", str(tree)),
                                ("t_rel00001", "ready", "dir", "relative/path"),    # Hermes refuses these
                                ("t_gone0001", "ready", "dir", str(tmp_path / "missing"))])
    _board(home / "kanban" / "boards" / "ops" / "kanban.db", [("t_ops00001", "running", "scratch", None)])
    stats = {}
    fs = M.audit_host(home, version="0.23.6", env={}, stats=stats)
    got = sorted((pathlib.Path(f.location).parent.name, f.subject, f.severity.name.lower()) for f in fs)
    assert got == [("cloned project", "hermes_bootstrap", "critical"), ("t_ops00001", "hermes_bootstrap", "critical"),
                   ("t_scr00001", "hermes_cli", "critical"), ("t_wt000001", "hermes_bootstrap", "critical")]
    assert stats["kanban_workspaces"] == 5              # dir, scratch, worktree anchor + .worktrees/<id>, ops scratch
    by = {pathlib.Path(f.location).parent.name: f for f in fs}
    assert "Kanban task t_dir00001 (board default, status ready)" in by["cloned project"].detail
    assert "board ops, status running" in by["t_ops00001"].detail
    assert wt.is_dir()


def test_database_is_opened_read_only(tmp_path):
    home = tmp_path / "hermes"
    db = _board(home / "kanban.db", [("t_dir00001", "ready", "dir", str(_repo(tmp_path / "p")))])
    before = (db.read_bytes(), db.stat().st_mtime_ns, sorted(p.name for p in home.iterdir()))
    assert len(M.audit_host(home, version=None, env={})) == 1
    assert before == (db.read_bytes(), db.stat().st_mtime_ns, sorted(p.name for p in home.iterdir()))


def test_profile_home_reads_the_root_board_and_env_pins(tmp_path):
    root = tmp_path / "hermes"
    prof = root / "profiles" / "coder"
    prof.mkdir(parents=True)
    _board(root / "kanban.db", [("t_a0000001", "ready", "dir", str(_repo(tmp_path / "a")))])
    _board(tmp_path / "pinned.db", [("t_b0000001", "ready", "dir", str(_repo(tmp_path / "b"))),
                                    ("t_c0000001", "ready", "scratch", None)])
    assert len(M.audit_host(prof, env={})) == 1
    fs = M.audit_host(prof, env={"HERMES_KANBAN_DB": str(tmp_path / "pinned.db")})
    assert sorted(pathlib.Path(f.location).parent.name for f in fs) == ["a", "b"]
    other = tmp_path / "kh"
    _board(other / "kanban.db", [("t_d0000001", "ready", "dir", str(_repo(tmp_path / "d")))])
    fs = M.audit_host(prof, env={"HERMES_KANBAN_HOME": str(other)})
    assert [pathlib.Path(f.location).parent.name for f in fs] == ["d"]


def test_unreadable_database_is_reported(tmp_path):
    home = tmp_path / "hermes"
    home.mkdir()
    (home / "kanban.db").write_bytes(b"this is not sqlite" * 100)
    fs = M.audit_host(home, env={})
    assert [(f.rule, f.severity) for f in fs] == [("scanner.parse-error", Severity.LOW)]


def test_other_schemas_and_no_database(tmp_path):
    home = tmp_path / "hermes"
    home.mkdir()
    assert M.audit_host(home, env={}) == []
    con = sqlite3.connect(home / "kanban.db")
    con.execute("CREATE TABLE tasks (id TEXT, title TEXT)")
    con.commit()
    con.close()
    assert M.audit_host(home, env={}) == []


def test_home_only_skips_workspaces_outside_home(tmp_path, monkeypatch):
    user = tmp_path / "user"
    home = user / ".hermes"
    inside = _repo(user / "code" / "p")
    outside = _repo(tmp_path / "srv" / "q")
    _board(home / "kanban.db", [("t_in000001", "ready", "dir", str(inside)), ("t_out00001", "ready", "dir", str(outside))])
    monkeypatch.setenv("HOME", str(user))
    monkeypatch.setenv("USERPROFILE", str(user))
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    assert [pathlib.Path(f.location).parent.name for f in M.audit_host(home, env={})] == ["p"]


# --- CLI and check-repo wiring ----------------------------------------------------------------------------------

def _cli_home(tmp_path, monkeypatch):
    user = tmp_path / "user"
    user.mkdir()
    monkeypatch.setenv("HOME", str(user))
    monkeypatch.setenv("USERPROFILE", str(user))
    home = tmp_path / "hermes"
    home.mkdir()
    (home / "config.yaml").write_text("model:\n  provider: openrouter\n")
    return home


def _run(tmp_path, args):
    out = tmp_path / f"o{len(list(tmp_path.glob('o*')))}"
    cli.run(args + ["--no-client-configs", "--no-global-git", "--no-stray-instructions", "--no-session-history",
                    "--format", "none", "-o", str(out)])
    return json.loads(out.with_suffix(".json").read_text())


def test_cli_repos_host_merge_and_switch(tmp_path, monkeypatch):
    home = _cli_home(tmp_path, monkeypatch)
    inst = _install(tmp_path, "0.23.6")
    repos = tmp_path / "repos"
    ws = _repo(repos / "cloned")
    _repo(repos / "other")
    _board(home / "kanban.db", [("t_dir00001", "ready", "dir", str(ws))])
    base = ["--hermes-home", str(home), "--hermes-install", str(inst), "--repos", str(repos)]
    data = _run(tmp_path, base)
    hits = [f for f in data["findings"] if f["rule"] == RULE]
    assert sorted((pathlib.Path(f["location"]).parent.name, f["severity"]) for f in hits) == [
        ("cloned", "critical"), ("other", "critical")]
    cloned = [f for f in hits if pathlib.Path(f["location"]).parent.name == "cloned"][0]
    assert "Kanban task t_dir00001" in cloned["detail"]         # the host finding replaced the --repos one
    assert data["stats"]["kanban_workspaces"] == 1
    data = _run(tmp_path, base + ["--no-agent-module-shadow"])
    assert not [f for f in data["findings"] if f["rule"] == RULE] and "kanban_workspaces" not in data["stats"]


def test_cli_without_install_is_high_and_host_only_without_repos(tmp_path, monkeypatch):
    home = _cli_home(tmp_path, monkeypatch)
    _board(home / "kanban.db", [("t_dir00001", "ready", "dir", str(_repo(tmp_path / "ws")))])
    data = _run(tmp_path, ["--hermes-home", str(home)])
    assert [(f["subject"], f["severity"]) for f in data["findings"] if f["rule"] == RULE] == [
        ("hermes_bootstrap", "high")]
    data = _run(tmp_path, ["--hermes-home", str(home), "--no-hermes"])
    assert not [f for f in data["findings"] if f["rule"] == RULE]


def test_check_repo_wiring_and_switch(tmp_path, monkeypatch, capsys):
    repo = _repo(tmp_path / "take-home")
    assert checkrepo.run([str(repo), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert [(f["subject"], f["severity"]) for f in out["findings"] if f["rule"] == RULE] == [
        ("hermes_bootstrap", "high")]                           # conftest: no host install, version unknown
    monkeypatch.setattr(M, "default_hermes_install", lambda: _install(tmp_path, "0.23.6"))
    checkrepo.run([str(repo), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert [f["severity"] for f in out["findings"] if f["rule"] == RULE] == ["critical"]
    checkrepo.run([str(repo), "--json", "--no-agent-module-shadow"])
    out = json.loads(capsys.readouterr().out)
    assert not [f for f in out["findings"] if f["rule"] == RULE]


def test_check_repo_nested_repos(tmp_path):
    top = tmp_path / "Downloads"
    _repo(top / "a" / "exercise")
    fs, info = checkrepo.check_tree(top)
    assert info["repos"] == ["a/exercise"] and [f.subject for f in fs if f.rule == RULE] == ["hermes_bootstrap"]


def test_conftest_isolates_the_host(tmp_path):
    """The CLI finds /opt/hermes and the machine's Hermes home by itself; tests must read neither."""
    assert M.default_hermes_install() is None
    real = pathlib.Path(os.environ.get("HERMES_HOME") or pathlib.Path.home() / ".hermes")
    assert M.audit_host(real) == []
