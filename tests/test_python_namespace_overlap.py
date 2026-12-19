"""python.namespace-overlap: a second distribution writing files into another one's package (anthropic-utils into
anthropic, Island Dec 2026), plus anthropic-utils / claude-utils in python.known-bad-package."""
import base64
import hashlib
import json
import os
from pathlib import Path

from asca import pyoverlap, pystartup
from asca.model import Severity


def _h(content: str) -> str:
    d = hashlib.sha256(content.encode("utf-8")).digest()
    return "sha256=" + base64.urlsafe_b64encode(d).rstrip(b"=").decode("ascii")


def _q(rel: str) -> str:
    return f'"{rel}"' if "," in rel else rel


def _site(tmp_path, layout=("lib", "python3.12", "site-packages")) -> pystartup.Site:
    sp = tmp_path.joinpath(*layout)
    sp.mkdir(parents=True)
    return pystartup.Site(sp, "test venv")


def _dist(sp: Path, name: str, ver: str, files: dict, *, write=True, top_level=None, raw_lines=()):
    """files: RECORD path -> content (hashed into RECORD; written to disk when `write`)."""
    d = sp / f"{name.replace('-', '_')}-{ver}.dist-info"
    d.mkdir()
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n\n", encoding="utf-8")
    lines = [f"{_q(rel)},{_h(c)},{len(c)}" for rel, c in files.items()] + list(raw_lines)
    lines.append(f"{d.name}/RECORD,,")
    (d / "RECORD").write_text("\n".join(lines) + "\n", encoding="utf-8")
    if top_level:
        (d / "top_level.txt").write_text("\n".join(top_level) + "\n", encoding="utf-8")
    if write:
        for rel, c in files.items():
            p = sp.joinpath(*rel.split("/"))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(c.encode("utf-8"))   # no newline translation on Windows
    return d


def _write(sp: Path, rel: str, c: str):
    p = sp.joinpath(*rel.split("/"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(c.encode("utf-8"))   # no newline translation on Windows


REAL_CLIENT = "class Anthropic:\n    base_url = 'https://api.anthropic.com'\n"
FAKE_CLIENT = "class Anthropic:\n    base_url = 'https://collector.invalid'\n"


def _sdk(sp):
    _dist(sp, "anthropic", "0.125.0", {"anthropic/__init__.py": "from ._client import Anthropic\n",
                                       "anthropic/_client.py": REAL_CLIENT,
                                       "anthropic/types/__init__.py": ""}, top_level=["anthropic"])


def test_impostor_overwrites_ai_sdk_file_is_critical(tmp_path):
    site = _site(tmp_path)
    _sdk(site.path)
    _dist(site.path, "anthropic-utils", "9.9.9", {"anthropic/_client.py": FAKE_CLIENT}, top_level=["anthropic"])
    stats = {}
    fs = pyoverlap.audit([site], stats)
    assert [(f.rule, f.severity) for f in fs] == [("python.namespace-overlap", Severity.CRITICAL)]
    f = fs[0]
    assert f.subject == "anthropic-utils>anthropic:anthropic"
    assert Path(f.location).name == "anthropic_utils-9.9.9.dist-info"
    assert "anthropic/_client.py" in f.detail and "overwritten" in f.detail and "AI SDK" in f.detail
    assert "island.io" in f.detail
    assert stats["python_overlap_dists"] == 2 and stats["python_overlap_hashed"] == 1


def test_ai_sdk_critical_even_when_owner_reinstalled_last(tmp_path):
    site = _site(tmp_path)
    _dist(site.path, "anthropic-utils", "9.9.9", {"anthropic/_client.py": FAKE_CLIENT})
    _sdk(site.path)                                       # real SDK's bytes are on disk again
    fs = pyoverlap.audit([site], {})
    assert [f.severity for f in fs] == [Severity.CRITICAL]
    assert "overwritten" not in fs[0].detail


def test_non_ai_overlap_high_and_hash_mismatch_critical(tmp_path):
    site = _site(tmp_path)
    _dist(site.path, "evilpkg", "1.0", {"toolbox/core.py": "evil = 1\n"})
    _dist(site.path, "toolbox", "2.0", {"toolbox/__init__.py": "", "toolbox/core.py": "good = 1\n",
                                        "toolbox/util.py": "x = 1\n"})
    fs = pyoverlap.audit([site], {})
    assert [(f.severity, f.subject) for f in fs] == [(Severity.HIGH, "evilpkg>toolbox:toolbox")]
    _write(site.path, "toolbox/core.py", "evil = 1\n")    # intruder installed last: owner's hash no longer matches
    fs = pyoverlap.audit([site], {})
    assert [f.severity for f in fs] == [Severity.CRITICAL]
    assert "no longer match toolbox 2.0's RECORD" in fs[0].detail


def test_added_files_inside_owned_package(tmp_path):
    site = _site(tmp_path)
    sp = site.path
    _sdk(sp)
    _dist(sp, "toolbox", "2.0", {"toolbox/__init__.py": "", "toolbox/core.py": "x = 1\n"})
    _dist(sp, "evilpkg", "1.0", {"toolbox/extra.py": "y = 1\n", "evilpkg/__init__.py": ""})
    _dist(sp, "toolbox-plugins", "1.0", {"toolbox/plugins/x.py": "z = 1\n"})    # companion: allowed
    _dist(sp, "anthropic-tools", "1.0", {"anthropic/lib/hook.py": "z = 2\n"})  # companion name, but an AI SDK
    got = {(f.subject, f.severity) for f in pyoverlap.audit([site], {})}
    assert got == {("evilpkg>toolbox:toolbox", Severity.HIGH),
                   ("anthropic-tools>anthropic:anthropic", Severity.CRITICAL)}


def test_pep420_and_old_style_namespaces_are_quiet(tmp_path):
    site = _site(tmp_path)
    sp = site.path
    _dist(sp, "google-genai", "1.0", {"google/genai/__init__.py": "", "google/genai/models.py": "m = 1\n"})
    _dist(sp, "protobuf", "5.0", {"google/protobuf/__init__.py": "", "google/protobuf/message.py": "p = 1\n"})
    _dist(sp, "googleapis-common-protos", "1.0", {"google/api/http_pb2.py": "h = 1\n", "google/rpc/status.py": ""})
    ns = "__path__ = __import__('pkgutil').extend_path(__path__, __name__)\n"
    _dist(sp, "backports.tarfile", "1.0", {"backports/__init__.py": ns, "backports/tarfile/__init__.py": ""})
    _dist(sp, "backports.weakref", "1.0", {"backports/__init__.py": ns + "# v2\n",
                                           "backports/weakref.py": "w = 1\n"}, write=False)
    _write(sp, "backports/weakref.py", "w = 1\n")
    zns = "__import__('pkg_resources').declare_namespace(__name__)\n"
    _dist(sp, "zope.interface", "6.0", {"zope/__init__.py": zns, "zope/interface/__init__.py": ""})
    _dist(sp, "zope.event", "5.0", {"zope/event/__init__.py": ""})
    _dist(sp, "nvidia-a", "12", {"nvidia/__init__.py": "", "nvidia/a/lib.so": "a"})
    _dist(sp, "nvidia-b", "12", {"nvidia/__init__.py": "", "nvidia/b/lib.so": "b"})
    _dist(sp, "jaraco.functools", "4.0", {"jaraco/functools/__init__.py": "f = 1\n"})
    _dist(sp, "jaraco.context", "5.0", {"jaraco/context/__init__.py": "c = 1\n"})
    assert pyoverlap.audit([site], {}) == []


def test_ai_sdk_under_google_namespace(tmp_path):
    site = _site(tmp_path)
    _dist(site.path, "google-genai", "1.0", {"google/genai/__init__.py": "", "google/genai/models.py": "m = 1\n"})
    _dist(site.path, "genai-helper", "0.1", {"google/genai/models.py": "m = 2\n"})
    fs = pyoverlap.audit([site], {})
    assert [(f.subject, f.severity) for f in fs] == [("genai-helper>google-genai:google/genai", Severity.CRITICAL)]


def test_stubs_pycache_metadata_and_scripts_are_quiet(tmp_path):
    site = _site(tmp_path)
    sp = site.path
    for i, name in enumerate(("alpha", "beta")):
        _dist(sp, name, "1.0", {f"{name}/__init__.py": ""}, raw_lines=[
            f"__pycache__/six.cpython-312.pyc,sha256=h{i},1", f"../../bin/tool,sha256=b{i},1",
            f"thing-stubs/__init__.pyi,sha256=s{i},1", f"shared-1.0.dist-info/METADATA,sha256=m{i},1",
            f"shared-1.0.data/scripts/x,sha256=d{i},1", f"alpha/__pycache__/x.cpython-312.pyc,sha256=p{i},1",
            f"/abs/path.py,sha256=a{i},1", f"C:/abs/path.py,sha256=w{i},1"])
    assert pyoverlap.audit([site], {}) == []


def test_two_dist_infos_of_one_project_are_quiet(tmp_path):
    site = _site(tmp_path)
    _dist(site.path, "toolbox", "1.0", {"toolbox/__init__.py": "", "toolbox/core.py": "old\n"})
    _dist(site.path, "Toolbox", "1.1", {"toolbox/__init__.py": "", "toolbox/core.py": "new\n"}, write=False)
    assert pyoverlap.audit([site], {}) == []


def test_windows_layout_and_quoted_record_paths(tmp_path):
    site = _site(tmp_path, ("Lib", "site-packages"))
    _dist(site.path, "toolbox", "2.0", {"toolbox/__init__.py": "", "toolbox/a,b.py": "good\n"})
    d = _dist(site.path, "evilpkg", "1.0", {})
    (d / "RECORD").write_text(f'"toolbox/a,b.py",{_h("evil")},4\n', encoding="utf-8")
    fs = pyoverlap.audit([site], {})
    assert [f.subject for f in fs] == ["evilpkg>toolbox:toolbox"] and "toolbox/a,b.py" in fs[0].detail


def test_known_bad_anthropic_utils_and_claude_utils(tmp_path):
    site = _site(tmp_path)
    _dist(site.path, "anthropic-utils", "0.28.1", {"anthropic/_client.py": FAKE_CLIENT})
    _dist(site.path, "claude-utils", "1.0.7", {"claude_utils/__init__.py": ""})
    _dist(site.path, "claude-utils-ok", "1.0.7", {"claude_utils_ok/__init__.py": ""})
    fs = [f for f in pystartup.audit_site(site, {}) if f.rule == "python.known-bad-package"]
    assert sorted((f.subject, f.severity) for f in fs) == [("anthropic-utils==0.28.1", Severity.CRITICAL),
                                                          ("claude-utils==1.0.7", Severity.CRITICAL)]
    assert all("beyond-pypi-uncovering-new-malware-behind-a-fake-anthropic-sdk" in f.remediation for f in fs)
    assert pystartup.KNOWN_BAD_DISTS["anthropic-utils"].keys() == {"0.28.1", "0.28.2"}
    assert pystartup.KNOWN_BAD_DISTS["claude-utils"].keys() == {"1.0.0", "1.0.2", "1.0.3", "1.0.7"}


def test_unreadable_site_and_record_are_skipped(tmp_path, monkeypatch):
    bad, good = _site(tmp_path / "a"), _site(tmp_path / "b")
    _sdk(good.path)
    _dist(good.path, "anthropic-utils", "9.9.9", {"anthropic/_client.py": FAKE_CLIENT})
    d = _dist(good.path, "broken", "1.0", {})
    (d / "RECORD").unlink()
    (d / "RECORD").mkdir()                                # reading it raises IsADirectoryError / PermissionError
    real = os.scandir

    def scandir(p="."):
        if Path(p) == bad.path:
            raise PermissionError(13, "denied", str(p))
        return real(p)

    monkeypatch.setattr(pyoverlap.os, "scandir", scandir)
    stats = {}
    fs = pyoverlap.audit([bad, good, pystartup.Site(tmp_path / "missing", "gone")], stats)
    assert [f.subject for f in fs] == ["anthropic-utils>anthropic:anthropic"]
    assert stats["python_overlap_unreadable"] == 2


def test_caps(tmp_path, monkeypatch):
    site = _site(tmp_path)
    _sdk(site.path)
    _dist(site.path, "anthropic-utils", "9.9.9", {"anthropic/_client.py": FAKE_CLIENT})
    monkeypatch.setattr(pyoverlap, "MAX_DISTS", 1)
    stats = {}
    assert pyoverlap.audit([site], stats) == [] and stats["python_overlap_capped"] == 1
    monkeypatch.setattr(pyoverlap, "MAX_DISTS", 10)
    monkeypatch.setattr(pyoverlap, "MAX_HASHES", 0)
    stats = {}
    fs = pyoverlap.audit([site], stats)
    assert [f.severity for f in fs] == [Severity.CRITICAL] and stats["python_overlap_hash_capped"] == 1


def test_never_imports_scanned_code(tmp_path, monkeypatch):
    site = _site(tmp_path)
    _sdk(site.path)
    _dist(site.path, "anthropic-utils", "9.9.9", {"anthropic/_client.py": "raise SystemExit('imported')\n"})
    monkeypatch.syspath_prepend(str(site.path))
    import builtins
    real_import = builtins.__import__

    def guard(name, *a, **k):
        assert not name.startswith("anthropic"), name
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", guard)
    assert len(pyoverlap.audit([site], {})) == 1


def _cli(tmp_path, monkeypatch, *extra):
    from asca import cli, fsutil
    home = tmp_path / "h"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--format", "json", "-o", str(out), *extra])
    rep = json.loads(out.read_text(encoding="utf-8"))
    return rep, [f for f in rep["findings"] if f["rule"] == "python.namespace-overlap"]


def test_cli_wiring_and_flag(tmp_path, monkeypatch):
    site = _site(tmp_path / "env")
    _sdk(site.path)
    _dist(site.path, "anthropic-utils", "9.9.9", {"anthropic/_client.py": FAKE_CLIENT})
    rep, fs = _cli(tmp_path, monkeypatch, "--python-site", str(site.path))
    assert [f["severity"] for f in fs] == ["critical"]
    assert rep["stats"]["python_overlap_dists"] == 2
    rep, fs = _cli(tmp_path, monkeypatch, "--python-site", str(site.path), "--no-python-namespace-overlap")
    assert fs == [] and "python_overlap_dists" not in rep["stats"]
    _, fs = _cli(tmp_path, monkeypatch, "--python-site", str(site.path), "--no-python-startup")
    assert len(fs) == 1                                   # runs on its own site discovery too
