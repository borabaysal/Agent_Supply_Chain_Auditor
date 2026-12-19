"""A protected path must never end the audit (apollonia, Python 3.11: Path.exists raised PermissionError on the system
TCC.db, and the whole run crashed with a traceback)."""
from __future__ import annotations

import errno
import json
import pathlib
import stat as S

import pytest

from asca import cli, fsutil, ideext, tcc
from asca.model import Severity


@pytest.fixture
def locked(tmp_path, monkeypatch):
    """A folder the OS won't let us look into, like /Library/Application Support/com.apple.TCC without Full Disk
    Access. Simulated through Path.stat so it behaves the same on every OS, filesystem and user (root included)."""
    d = tmp_path / "com.apple.TCC"
    d.mkdir()
    (d / "TCC.db").write_bytes(b"")
    real = pathlib.Path.stat

    def stat(self, *a, **kw):
        if self == d or d in self.parents:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real(self, *a, **kw)
    monkeypatch.setattr(pathlib.Path, "stat", stat)
    return d / "TCC.db"


@pytest.fixture
def py311_exists(monkeypatch):
    """Python 3.10/3.11 Path.exists/is_file/is_dir: only 'missing' means False; permission denied raises."""
    ignore = (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP)

    def strict(test):
        def f(self, *a, **kw):
            try:
                st = self.stat()
            except OSError as e:
                if e.errno in ignore:
                    return False
                raise
            return test(st)
        return f
    monkeypatch.setattr(pathlib.Path, "exists", strict(lambda st: True))
    monkeypatch.setattr(pathlib.Path, "is_file", strict(lambda st: S.S_ISREG(st.st_mode)))
    monkeypatch.setattr(pathlib.Path, "is_dir", strict(lambda st: S.S_ISDIR(st.st_mode)))


def test_the_simulation_reproduces_the_crash(locked, py311_exists):
    with pytest.raises(PermissionError):
        locked.exists()                                   # what tcc.read_db did before the fix


def test_read_db_protected_folder_is_unreadable_not_a_crash(tmp_path, locked, py311_exists):
    rows, err = tcc.read_db(locked)
    assert rows is None and "not allowed to read it" in err
    assert tcc.read_db(tmp_path / "nope" / "TCC.db") == ([], "")


def test_tcc_audit_protected_system_db_reports_low(tmp_path, locked, py311_exists):
    stats: dict = {}
    fs = tcc.audit(stats, home=tmp_path / "home", system_db=locked, mdm_plist=locked.with_name("MDM.plist"),
                   force=True, app_roots=[])
    [f] = [f for f in fs if f.rule == "host.tcc-unreadable"]
    assert f.severity == Severity.LOW and "system" in f.title and "not allowed to read it" in f.detail
    assert stats["tcc_read"] == []


def test_orphan_check_does_not_call_a_protected_app_missing(tmp_path, locked, py311_exists):
    grants = [{"service": "kTCCServiceSystemPolicyAllFiles", "client": str(locked.parent / "Some.app"),
               "client_type": 1, "auth": 2, "db": "user"}]
    fs, orphans = tcc.orphan_findings(grants, set())
    assert fs == [] and not orphans                       # can't look != missing


def _run(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    out = tmp_path / "r.json"
    code = cli.run(["--home-only", "--format", "json", "-o", str(out)])
    return code, json.loads(out.read_text(encoding="utf-8"))["findings"]


def test_a_check_that_hits_a_protected_path_is_reported_and_the_rest_runs(tmp_path, monkeypatch, locked,
                                                                           py311_exists):
    """The apollonia shape, end to end: a check calls Path.exists() on a protected path under Python 3.11."""
    def touches_protected(home, stats):
        locked.exists()
        return []
    monkeypatch.setattr(ideext, "audit", touches_protected)
    code, fs = _run(tmp_path, monkeypatch)
    assert code in (0, 1)
    [f] = [f for f in fs if f["rule"] == "scanner.check-skipped"]
    assert f["severity"] == "low" and f["location"] == str(locked) and "touches_protected" in f["subject"]
    assert "Permission denied" in f["detail"]


def test_guard_lets_real_bugs_through():
    def buggy():
        raise ValueError("a bug, not a permission problem")
    with pytest.raises(ValueError):
        cli._guard(buggy)()
    assert cli._guard(lambda: ["ok"])() == ["ok"]
