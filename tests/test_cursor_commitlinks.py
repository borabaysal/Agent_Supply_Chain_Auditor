"""Cursor (Grok Build) app version advisories (asca.agentvers, key ``cursor``) and ``repo.commit-command-link``
(asca.commitlinks, CVE-2026-156671). Installs and repos are fake folders / raw git objects; nothing is run.
Link fixtures are assembled at run time and carry a harmless argument only."""
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import zlib
from pathlib import Path

import pytest

from asca import agentvers as A, checkrepo, cli, commitlinks as C, discovery, fsutil
from asca.model import Severity

RULE = C.RULE
SCHEME = "com" + "mand" + ":"
TERM = "workbench.action.terminal." + "sendSequence"
ARG = "?%7B%22text%22%3A%22true%22%7D"          # {"text":"true"}: types the word `true`, nothing else


def link(cmd=TERM, text="details"):
    return f"[{text}]({SCHEME}{cmd}{ARG})"


# ------------------------------------------------------------------ raw loose objects (no git)

def _obj(git_dir: Path, typ: str, body: bytes) -> str:
    raw = f"{typ} {len(body)}\0".encode() + body
    sha = hashlib.sha1(raw).hexdigest()
    p = git_dir / "objects" / sha[:2] / sha[2:]
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(zlib.compress(raw))
    return sha


def _commit(git_dir: Path, *, name="Dev", email="dev@example.invalid", message="Fix the parser\n",
            committer=None, parent=None) -> str:
    blob = _obj(git_dir, "blob", b"hello\n")
    tree = _obj(git_dir, "tree", b"100644 a.txt\0" + bytes.fromhex(blob))
    who = f"{name} <{email}> 1767225600 +0000"
    body = f"tree {tree}\n" + (f"parent {parent}\n" if parent else "") + f"author {who}\n" \
           f"committer {committer or who}\n\n{message}"
    return _obj(git_dir, "commit", body.encode("utf-8"))


def _repo(tmp_path: Path, name="repo") -> tuple[Path, Path]:
    root = tmp_path / name
    gd = root / ".git"
    (gd / "objects").mkdir(parents=True)
    (gd / "refs" / "heads").mkdir(parents=True)
    (gd / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    return root, gd


def _mine(fs):
    return [f for f in fs if f.rule == RULE]


# ------------------------------------------------------------------ field rules

@pytest.mark.parametrize("kw, sev, field", [
    ({"name": "x" + link().replace("[details]", "]")}, Severity.CRITICAL, "author name"),
    ({"message": "Update docs\n\nSee " + link() + "\n"}, Severity.CRITICAL, "message"),
    ({"message": "Update\n\n" + link("runCommands") + "\n"}, Severity.CRITICAL, "message"),
    ({"message": "Update\n\n" + link("git.openChange") + "\n"}, Severity.HIGH, "message"),
    ({"message": "Update\n\n<" + SCHEME + TERM + ">\n"}, Severity.CRITICAL, "message"),
    ({"message": "Update\n\n[open][r]\n\n[r]: " + SCHEME + "git.openChange\n"}, Severity.HIGH, "message"),
    ({"message": "Update\n\n[x](command&#58;" + TERM + ")\n"}, Severity.CRITICAL, "message"),
    ({"message": "Update\n\n[x](command\\:" + TERM + ")\n"}, Severity.CRITICAL, "message"),
    ({"message": "Update\n\n[x](  <" + SCHEME.upper() + TERM + ">)\n"}, Severity.CRITICAL, "message"),
    ({"email": "a@b.invalid) " + link("git.openChange")}, Severity.HIGH, "author email"),
    ({"message": 'Update\n\n<a href="' + SCHEME + TERM + '">x</a>\n'}, Severity.MEDIUM, "message"),
    ({"committer": "Bot " + link() + " <b@x.invalid> 1767225600 +0000"}, Severity.MEDIUM, "committer"),
])
def test_link_shapes_and_grades(tmp_path, kw, sev, field):
    root, gd = _repo(tmp_path)
    _commit(gd, **kw)
    stats = {}
    fs = _mine(C.audit_repo(root, gd, stats))
    assert len(fs) == 1
    f = fs[0]
    assert f.severity == sev and field in f.detail and f.category == "malicious-install"
    assert "%7B" not in f.detail and "true%22" not in f.detail        # the link's arguments are never shown
    assert stats["commit_link_commits"] == 1 and "1 commit(s) read" in f.detail


@pytest.mark.parametrize("message", [
    "Handle the " + SCHEME + " scheme in hovers\n",              # prose, no link
    "Add " + SCHEME + TERM + " to the allow list\n",             # bare URI, not rendered as a link
    "Docs: `[x](" + "commandx:" + "y)`\n",
    "Merge branch 'main'\n\nCo-authored-by: A <a@x.invalid>\n",
    "[link](https://example.invalid/command:foo)\n",
])
def test_quiet_on_ordinary_messages(tmp_path, message):
    root, gd = _repo(tmp_path)
    _commit(gd, message=message, name="command: runner")
    assert _mine(C.audit_repo(root, gd, {})) == []


def test_several_commits_subject_and_truncation(tmp_path):
    root, gd = _repo(tmp_path)
    a = _commit(gd, message="one\n\n" + link("git.openChange") + "\n")
    f1 = _mine(C.audit_repo(root, gd))[0]
    assert a[:12] in f1.detail and f1.title.startswith("1 commit(s)")
    b = _commit(gd, message="two\n\n" + link() + "\n", parent=a)
    f2 = _mine(C.audit_repo(root, gd))[0]
    assert f2.title.startswith("2 commit(s)") and f2.severity == Severity.CRITICAL
    assert f1.fingerprint != f2.fingerprint and b[:12] in f2.detail      # a new bad commit isn't hidden by a baseline
    assert f2.detail.index(b[:12]) < f2.detail.index(a[:12])             # worst first
    cut = C.audit_repo(root, gd, max_objects=1)
    assert any(f.severity == Severity.INFO and "partly" in f.title for f in cut)


def test_no_git_dir_and_archive(tmp_path):
    (tmp_path / "plain").mkdir()
    assert C.audit_repo(tmp_path / "plain", None) == []


def test_never_runs_anything(tmp_path, monkeypatch):
    root, gd = _repo(tmp_path)
    _commit(gd, message="x\n\n" + link() + "\n")

    def boom(*a, **k):
        raise AssertionError("ran a process")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    assert _mine(C.audit_repo(root, gd))


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_packed_history_from_real_git(tmp_path):
    """Our own fixture repo, built with real git and an isolated config, then packed with deltas (gc)."""
    root = tmp_path / "packed"
    root.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.invalid",
           "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.invalid"}

    def git(*a, **extra):
        subprocess.run(["git", *a], cwd=root, env={**env, **extra}, check=True, capture_output=True)
    git("init", "-q")
    for i in range(30):
        (root / "f.txt").write_text("line\n" * (i + 1), encoding="utf-8")
        git("add", "f.txt")
        git("commit", "-q", "-m", f"change {i}")
    (root / "f.txt").write_text("last\n", encoding="utf-8")
    git("add", "f.txt")
    git("commit", "-q", "-m", "tidy", GIT_AUTHOR_NAME="Dev" + link().replace("[details]", "]"))
    git("gc", "-q", "--aggressive")
    assert not [p for p in (root / ".git" / "objects").glob("??/*")]
    stats = {}
    fs = _mine(C.audit_repo(root, root / ".git", stats))
    assert len(fs) == 1 and fs[0].severity == Severity.CRITICAL and "author name" in fs[0].detail
    assert stats["commit_link_commits"] == 31


def test_check_repo_and_cli_switches(tmp_path, monkeypatch, capsys):
    root, gd = _repo(tmp_path)
    _commit(gd, message="x\n\n" + link() + "\n")
    assert _mine(checkrepo.check(root))
    assert not _mine(checkrepo.check(root, commit_command_links=False))
    assert checkrepo.run([str(root), "--json"]) == 1
    assert any(f["rule"] == RULE for f in json.loads(capsys.readouterr().out)["findings"])
    checkrepo.run([str(root), "--json", "--no-commit-command-links"])
    assert not any(f["rule"] == RULE for f in json.loads(capsys.readouterr().out)["findings"])

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    r2, gd2 = _repo(home / "code")
    _commit(gd2, message="x\n\n" + link() + "\n")
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--repos", str(home / "code"), "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert any(f["rule"] == RULE for f in rep["findings"]) and rep["stats"]["commit_link_commits"] == 1
    cli.run(["--home-only", "--repos", str(home / "code"), "--no-commit-command-links", "--format", "json",
             "-o", str(out)])
    assert not any(f["rule"] == RULE for f in json.loads(out.read_text(encoding="utf-8"))["findings"])


# ------------------------------------------------------------------ Cursor app version

def _plist(apps: Path, name: str, version: str, bundle=A.CURSOR_BUNDLE_ID) -> Path:
    p = apps / name / "Contents" / "Info.plist"
    p.parent.mkdir(parents=True)
    with p.open("wb") as fh:
        plistlib.dump({"CFBundleIdentifier": bundle, "CFBundleShortVersionString": version}, fh)
    return p


def _product(app: Path, version, **extra) -> Path:
    base = app / "resources" / "app"
    base.mkdir(parents=True)
    d = {"nameShort": "Cursor", "applicationName": "cursor", "darwinBundleIdentifier": A.CURSOR_BUNDLE_ID,
         "vscodeVersion": "1.151.1", **extra}
    if version:
        d["version"] = version
    (base / "product.json").write_text(json.dumps(d), encoding="utf-8")
    (base / "package.json").write_text(json.dumps({"name": "Cursor", "version": "3.0.1"}), encoding="utf-8")
    return base / "product.json"


def test_detects_cursor_on_macos_linux_windows_and_appimage(tmp_path):
    home = tmp_path / "home"
    apps = tmp_path / "Applications"
    _plist(apps, "Cursor.app", "3.30.0")
    _plist(apps, "Grok Build.app", "3.37.9")
    _plist(apps, "Other.app", "1.0.0")                                       # not a Cursor bundle name
    (apps / "Visual Studio Code.app").mkdir()
    linux = tmp_path / "usr" / "share" / "cursor"
    _product(linux, "3.35.11")
    vscode = tmp_path / "code"
    _product(vscode, "1.99.0", nameShort="Code", applicationName="code", darwinBundleIdentifier="com.microsoft.VSCode")
    nover = tmp_path / "opt" / "Cursor"
    _product(nover, None)                                                    # product.json without version: package.json
    (home / "Applications").mkdir(parents=True)
    (home / "Applications" / "Cursor-3.32.24-x86_64.AppImage").write_bytes(b"\x7fELF")
    (home / "Applications" / "notes.AppImage").write_bytes(b"")
    got = {(i["agent"], i["version"], Path(i["where"]).name)
           for i in A.installed(home, env={}, brew_dirs=[], app_dirs=[apps], cursor_roots=[linux, vscode, nover])}
    assert got == {("cursor", "3.30.0", "Info.plist"), ("cursor", "3.37.9", "Info.plist"),
                   ("cursor", "3.35.11", "product.json"), ("cursor", "3.0.1", "product.json"),
                   ("cursor", "3.32.24", "Cursor-3.32.24-x86_64.AppImage")}


def test_cursor_plist_with_another_bundle_id_is_ignored(tmp_path):
    apps = tmp_path / "Applications"
    _plist(apps, "Cursor.app", "3.0.0", bundle="com.example.cursor")
    assert A.installed(tmp_path, env={}, brew_dirs=[], app_dirs=[apps], cursor_roots=[]) == []


def test_cursor_dirs_windows_and_home_only(tmp_path, monkeypatch):
    env = {"LOCALAPPDATA": str(tmp_path / "Local"), "ProgramFiles": str(tmp_path / "PF")}
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    dirs = A.cursor_dirs(tmp_path, env)
    assert (tmp_path / "Local" / "Programs" / "cursor") in dirs and (tmp_path / "PF" / "cursor") in dirs
    assert Path("/usr/share/cursor") in dirs
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    dirs = A.cursor_dirs(tmp_path, env)
    assert Path("/usr/share/cursor") not in dirs and (tmp_path / "PF" / "cursor") not in dirs
    assert (tmp_path / "Local" / "Programs" / "cursor") in dirs


def _ids(version, platforms=frozenset({"linux"})):
    return sorted(r["id"] for r in A.match(version, [c for c in A.CURATED["cursor"]
                                                     if not c.get("platforms") or platforms & set(c["platforms"])]))


@pytest.mark.parametrize("version, expect", [
    ("3.37.9", []),
    ("3.35.12", []),
    ("3.35.11", ["CURSOR-GIT-HOVER-COMMAND-LINKS"]),
    ("3.33.23", ["CURSOR-GIT-HOVER-COMMAND-LINKS"]),
    ("3.32.25", ["CURSOR-GIT-HOVER-COMMAND-LINKS"]),
    ("3.32.24", ["CURSOR-GIT-HOVER-COMMAND-LINKS", "GHSA-9c7f-cw7v-hw39"]),
    ("3.1.2", ["CURSOR-GIT-HOVER-COMMAND-LINKS", "GHSA-9c7f-cw7v-hw39"]),
])
def test_cursor_ranges_near_the_new_advisories(version, expect):
    assert _ids(version) == expect


def test_cursor_platform_rows_and_old_versions():
    assert "GHSA-p9g2-cr55-cw9c" in _ids("3.1.1", {"macos"}) and "GHSA-p9g2-cr55-cw9c" not in _ids("3.1.1")
    assert "GHSA-2jr2-8wf5-v6pf" in _ids("1.7.60", {"windows"}) and "GHSA-2jr2-8wf5-v6pf" not in _ids("1.7.60")
    assert "GHSA-2jr2-8wf5-v6pf" not in _ids("1.7.51", {"windows"})       # before the tested build: not claimed
    old = _ids("2.9.0")
    assert {"GHSA-3p48-7v9f-v5cw", "GHSA-3v8f-48vw-3mjx"} <= set(old)


def test_cursor_rows_are_well_formed():
    rows = A.CURATED["cursor"]
    assert len({r["id"] for r in rows}) == len(rows) == 25
    for r in rows:
        assert r["ranges"] and r["severity"] in A._SEV and r["url"].startswith("https://")
        assert all(A.parse(w.lstrip("<>=!")) for rng in r["ranges"] for w in [x.strip().split()[-1] for x in rng.split(",")])
        assert set(r.get("platforms", [])) <= {"macos", "windows", "linux", "wsl"}
    reviewed, table = A.bundled()
    assert table["cursor"] == [] and A.AGENTS["cursor"]["repos"] == ()


def test_cursor_finding_text(monkeypatch):
    monkeypatch.setattr(A, "PLATFORMS", lambda: {"linux"})
    f = A.audit({}, installs=[{"agent": "cursor", "version": "3.33.23", "where": "/Applications/Grok Build.app"}])[0]
    assert f.rule == "agent.vulnerable-version" and f.severity == Severity.HIGH
    assert f.title.startswith("Cursor (Grok Build) 3.33.23 is affected by 1 known vulnerability")
    assert "CVE-2026-156671" in f.detail and "pending vendor confirmation" in f.remediation
    assert "asca check-repo" in f.remediation and "Upgrade" not in f.remediation
    f = A.audit({}, installs=[{"agent": "cursor", "version": "3.32.0", "where": "/x/product.json"}])[0]
    assert "3.32.25 or later" in f.remediation and "newer than 3.35.11" in f.remediation
    assert "Only in the vendor's repository advisories" in f.detail
    f = A.audit({}, installs=[{"agent": "cursor", "version": "2.9.0", "where": "/x/product.json"}])[0]
    assert f.severity == Severity.CRITICAL
    assert A.audit({}, installs=[{"agent": "cursor", "version": "3.37.9", "where": "/x"}]) == []


def test_no_cursor_version_switch_and_discovery_row(tmp_path, monkeypatch):
    inst = [{"agent": "cursor", "version": "3.30.0", "where": "/c"}, {"agent": "codex", "version": "0.23.0", "where": "/x"}]
    assert {f.title.split(" ")[0] for f in A.audit({}, installs=inst)} == {"Cursor", "Codex"}
    stats = {}
    assert [f.title.split(" ")[0] for f in A.audit(stats, installs=inst, cursor=False)] == ["Codex"]
    assert stats["agent_versions"] == {"codex": "0.23.0"}
    rows = discovery.collect(tmp_path, installs=inst[:1], app_dirs=[])
    assert [(r["name"], r["kind"]) for r in rows] == [("Cursor (Grok Build)", "desktop app")]

    monkeypatch.setattr(A, "installed", lambda home=None: inst[:1])
    base = ["--no-hermes", "--no-client-configs", "--no-global-git", "--no-session-history", "--no-stray-instructions",
            "--no-agent-config", "--no-python-startup", "--no-docker-daemon", "--format", "none"]
    out = tmp_path / "a.json"
    assert cli.run(base + ["-o", str(out)]) == 1
    assert any(f["rule"] == "agent.vulnerable-version" for f in json.loads(out.read_text())["findings"])
    assert cli.run(base + ["--no-cursor-version", "-o", str(out)]) == 0


def test_online_reads_the_cursor_repo_advisories():
    calls = []

    def repo(r, packages, version, timeout):
        calls.append((r, packages))
        return []
    rows, errors = A.online("cursor", "3.30.0", repo=repo)
    assert calls == [("cursor/cursor", A.AGENTS["cursor"]["repo_packages"])] and rows == [] and errors == []
