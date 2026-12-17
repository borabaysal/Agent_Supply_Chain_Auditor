"""DevGating (Island, Dec 2026): known-bad packages and startup hook, leftovers pip uninstall misses, and pickles hidden
in installed packages' data files (python.known-bad-package / -hook / -file, python.fake-setuptools-hook,
python.package-data-pickle)."""
import pickle
import struct
import zlib
from pathlib import Path

import pytest

from asca import pyimplants, pystartup
from asca.model import Severity


def _u(s: str) -> bytes:                          # SHORT_BINUNICODE
    b = s.encode()
    return b"\x8c" + bytes([len(b)]) + b


def evil_pickle(mod="builtins", name="eval", arg="1+1") -> bytes:
    """Protocol-4 opcodes for `<mod>.<name>(arg)`, written by hand (never produced by pickling a callable)."""
    return b"\x80\x04" + _u(mod) + _u(name) + b"\x93" + _u(arg) + b"\x85" + b"R" + b"."


def benign_pickle() -> bytes:
    return pickle.dumps({"theme": "dark", "size": 3}, protocol=4)


def _site(tmp_path) -> pystartup.Site:
    sp = tmp_path / "lib" / "python3.12" / "site-packages"
    sp.mkdir(parents=True)
    return pystartup.Site(sp, "test venv")


def _dist(sp: Path, name: str, ver: str, files=()):
    d = sp / f"{name.replace('-', '_')}-{ver}.dist-info"
    d.mkdir()
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n\n", encoding="utf-8")
    (d / "RECORD").write_text("".join(f"{f},sha256=x,1\n" for f in files), encoding="utf-8")


def _rules(fs):
    return sorted((f.rule, f.severity.name) for f in fs)


@pytest.fixture(autouse=True)
def _never_unpickle(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the scan must not unpickle anything")
    monkeypatch.setattr(pickle, "loads", boom)
    monkeypatch.setattr(pickle, "load", boom)


def test_campaign_packages_and_hook(tmp_path):
    s = _site(tmp_path)
    _dist(s.path, "Mailreader", "2.7.2")
    _dist(s.path, "basic-crypt", "1.5.4")
    _dist(s.path, "mailreader-fork", "2.7.2")                 # different name: quiet
    _dist(s.path, "confext", "0.7.1")                         # version not in the advisories: quiet
    (s.path / "py_abi2-log.pth").write_text("import py_log2\n", encoding="utf-8")
    (s.path / "py_log2").mkdir()
    (s.path / "py_log2" / "__init__.py").write_text("", encoding="utf-8")
    (s.path / "py_log2" / "__cached__.py").write_text("", encoding="utf-8")
    fs = pystartup.audit([s], {})
    got = _rules(fs)
    assert got.count(("python.known-bad-package", "CRITICAL")) == 2
    assert got.count(("python.known-bad-hook", "CRITICAL")) == 2       # the .pth and the py_log2/ package
    assert any("island.io" in f.remediation for f in fs if f.rule == "python.known-bad-package")


def test_real_setuptools_distutils_hack_is_quiet(tmp_path):
    s = _site(tmp_path)
    h = s.path / "_distutils_hack"
    h.mkdir()
    (h / "__init__.py").write_text("# setuptools\n", encoding="utf-8")
    (h / "override.py").write_text("__import__('_distutils_hack').do_override()\n", encoding="utf-8")
    _dist(s.path, "setuptools", "80.9.0", ["_distutils_hack/__init__.py", "_distutils_hack/override.py"])
    assert [f for f in pystartup.audit([s], {}) if f.rule == "python.fake-setuptools-hook"] == []


def test_fake_distutils_hack_base(tmp_path):
    s = _site(tmp_path)
    h = s.path / "_distutils_hack"
    h.mkdir()
    (h / "__init__.py").write_text("# setuptools\nfrom . import __base__\n", encoding="utf-8")
    (h / "__base__.py").write_text("x = 1\n", encoding="utf-8")
    (s.path / "distutils-precedence.pth").write_text("import os; var = 'SETUPTOOLS_USE_DISTUTILS'\n",
                                                    encoding="utf-8")
    fs = [f for f in pystartup.audit([s], {}) if f.rule == "python.fake-setuptools-hook"]
    assert [f.severity for f in fs] == [Severity.HIGH]
    assert "refers to `__base__`" in fs[0].detail and "No installed package lists it" in fs[0].detail


def test_pickle_hidden_behind_header_and_zlib(tmp_path):
    s = _site(tmp_path)
    pkg = s.path / "mailtool"
    pkg.mkdir()
    blob = zlib.compress(evil_pickle())
    (pkg / "default.config").write_bytes(b"\x13\x37\xbe\xef" + struct.pack("<I", len(blob)) + blob)
    (pkg / "plain.config").write_bytes(evil_pickle("os", "system", "true"))
    (pkg / "settings.dat").write_bytes(benign_pickle())                   # a pickle, but nothing callable
    (pkg / "model.pkl").write_bytes(evil_pickle())                        # .pkl is model-cache territory
    (pkg / "README.txt").write_text("builtins eval exec os system\n", encoding="utf-8")
    fs = [f for f in pystartup.audit([s], {}) if f.rule == "python.package-data-pickle"]
    by = {Path(f.location).name: f for f in fs}
    assert set(by) == {"default.config", "plain.config"}
    assert all(f.severity == Severity.HIGH for f in fs)
    assert "builtins.eval" in by["default.config"].title and "os.system" in by["plain.config"].title


def test_pickle_scan_switch(tmp_path, monkeypatch):
    s = _site(tmp_path)
    (s.path / "pkg").mkdir()
    (s.path / "pkg" / "x.config").write_bytes(evil_pickle())
    monkeypatch.setattr(pystartup, "DATA_PICKLES", False)
    assert [f for f in pystartup.audit([s], {}) if f.rule == "python.package-data-pickle"] == []


def test_pickle_calls_disassembles_only():
    assert pyimplants.pickle_calls(evil_pickle()) == ["builtins.eval"]
    assert pyimplants.pickle_calls(benign_pickle()) == []
    assert pyimplants.pickle_calls(b"not a pickle at all") == []


def test_home_stager_name(tmp_path):
    assert pyimplants.audit_home(tmp_path, {}) == []
    (tmp_path / "pip3-update.py").write_text("import pip\n", encoding="utf-8")
    fs = pyimplants.audit_home(tmp_path, {})
    assert [(f.rule, f.severity) for f in fs] == [("python.known-bad-file", Severity.MEDIUM)]


def test_cli_flag(tmp_path, monkeypatch):
    from asca import cli, fsutil
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    seen = []
    real = pystartup.audit
    monkeypatch.setattr(pystartup, "audit", lambda sites, stats: seen.append(pystartup.DATA_PICKLES) or real(sites, stats))
    cli.run(["--home-only", "--format", "json", "-o", str(tmp_path / "r.json")])
    cli.run(["--home-only", "--no-python-data-pickles", "--format", "json", "-o", str(tmp_path / "r.json")])
    assert seen == [True, False]
    monkeypatch.setattr(pystartup, "DATA_PICKLES", True)
