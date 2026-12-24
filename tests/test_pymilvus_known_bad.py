"""Hijacked pymilvus 3.0.6 / 3.1.0rc122 (JFrog, 22 Dec 2026, XRAY-1214168): installed copies, uv's cache, payload
markers in pymilvus/__init__.py whatever the version says, and lockfiles/requirements that pin the bad builds.

The payload markers are assembled at run time (ROT13 + joins) so this file isn't itself an IOC hit."""
import codecs
import json
import sys
from pathlib import Path

import pytest

from asca import checkrepo, cli, fsutil, knownmal, pypins, pystartup
from asca.model import Finding, Severity

MARKER = codecs.decode("Fhccyl punva vawrpgvba: clzvyihf cnpxntr", "rot13")
C2 = ".".join(str(n) for n in (131, 162, 125, 176)) + ":" + str(8000 + 80)
BAD = ("3.0.6", "3.1.0rc122")


def _site(root: Path, name="venv") -> Path:
    sp = root / name / "lib" / "python3.13" / "site-packages"
    sp.mkdir(parents=True)
    (root / name / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    return sp


def _dist(sp: Path, name: str, ver: str) -> Path:
    d = sp / f"{name}-{ver}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n\nbody\n", encoding="utf-8")
    (d / "RECORD").write_text(f"{name}/__init__.py,sha256=x,1\n", encoding="utf-8")
    return d


def _init(sp: Path, body: str, tripwire: Path | None = None) -> Path:
    """pymilvus/__init__.py whose code would create `tripwire` if anything ever ran it."""
    pkg = sp / "pymilvus"
    pkg.mkdir(parents=True, exist_ok=True)
    run = f"open({str(tripwire)!r}, 'w').write('ran')\n" if tripwire else ""
    (pkg / "__init__.py").write_text(f'"""{body}"""\n{run}# Copyright (C) 2019-2023 Zilliz. All rights reserved.\n',
                                     encoding="utf-8")
    return pkg / "__init__.py"


def _scan(sp: Path):
    return pystartup.audit_site(pystartup.Site(sp, "test"), {})


def _rules(fs):
    return {(f.rule, f.severity) for f in fs}


def test_markers_are_built_at_run_time():
    assert MARKER.startswith("Supply chain") and C2.endswith(":8080")
    src = Path(__file__).read_text(encoding="utf-8")
    assert MARKER not in src and C2 not in src and C2.split(":")[0] not in src
    for f in ("pystartup.py", "pypins.py", "knownmal.py"):
        text = (Path(pystartup.__file__).parent / f).read_text(encoding="utf-8")
        assert MARKER not in text and C2.split(":")[0] not in text, f


@pytest.mark.parametrize("ver", BAD)
def test_bad_versions_in_site_packages_are_critical(tmp_path, ver):
    sp = _site(tmp_path)
    d = _dist(sp, "pymilvus", ver)
    fs = [f for f in _scan(sp) if f.rule == "python.known-bad-package"]
    assert [(f.severity, f.subject, f.location) for f in fs] == [(Severity.CRITICAL, f"pymilvus=={ver}", str(d))]
    f = fs[0]
    assert "XRAY-1214168" in f.detail and "imports pymilvus" in f.detail and "every Python start" not in f.detail
    for s in ("pip uninstall -y pymilvus", "pymilvus==3.0.5", "pip cache purge", "uv cache clean pymilvus",
              "~/.aws", "~/.azure", "~/.kube", "~/.vault-token", "~/.git-credentials", "~/.claude", "~/.codex",
              "~/.gemini/oauth_creds.json", "auth.json", "clean device", "a bug stops this build",
              "research.jfrog.com/post/pymilvus-pypi-compromise"):
        assert s in f.remediation, s


@pytest.mark.parametrize("ver", ["3.0.5", "3.0.7", "3.1.0rc121", "2.6.6"])
def test_good_versions_are_quiet(tmp_path, ver):
    sp = _site(tmp_path)
    _dist(sp, "pymilvus", ver)
    _init(sp, "Milvus Python SDK")
    assert _scan(sp) == []


@pytest.mark.parametrize("marker", ["text", "c2", "both"])
def test_payload_markers_found_even_with_a_benign_version(tmp_path, marker):
    sp = _site(tmp_path)
    _dist(sp, "pymilvus", "3.0.5")
    body = {"text": " " + MARKER, "c2": "url = 'http://" + C2 + "/collect'", "both": MARKER + "\n" + C2}[marker]
    f_init = _init(sp, body)
    fs = _scan(sp)
    assert _rules(fs) == {("python.known-bad-file", Severity.CRITICAL)}
    f = fs[0]
    assert f.location == str(f_init) and f.subject == f"{sp}:pymilvus/__init__.py"
    assert ("marker string" in f.detail) == (marker != "c2")
    assert ("collection server" in f.detail) == (marker != "text")
    assert MARKER not in f.detail + f.title and C2 not in f.detail + f.title    # names only, never the text
    assert "uv cache clean pymilvus" in f.remediation


def test_marker_past_the_read_limit_is_ignored(tmp_path):
    sp = _site(tmp_path)
    _init(sp, "x" * (pystartup.CONTENT_READ + 10) + MARKER)
    assert _scan(sp) == []


def test_bad_version_and_payload_are_two_findings(tmp_path):
    sp = _site(tmp_path)
    _dist(sp, "pymilvus", "3.0.6")
    _init(sp, MARKER)
    assert sorted(f.rule for f in _scan(sp)) == ["python.known-bad-file", "python.known-bad-package"]


def test_payload_file_is_never_imported_or_run(tmp_path, monkeypatch):
    sp = _site(tmp_path)
    _dist(sp, "pymilvus", "3.0.6")
    trip = tmp_path / "tripwire"
    _init(sp, MARKER, tripwire=trip)
    monkeypatch.syspath_prepend(str(sp))                 # even importable, it must not be imported
    before = set(sys.modules)
    fs = pystartup.audit(pystartup.discover(tmp_path / "home", repo_roots=[tmp_path], system=False), {})
    assert {"python.known-bad-file", "python.known-bad-package"} <= {f.rule for f in fs}
    assert "pymilvus" not in sys.modules and not {m for m in set(sys.modules) - before if "milvus" in m}
    assert not trip.exists()


def test_unreadable_init_is_skipped(tmp_path, monkeypatch):
    sp = _site(tmp_path)
    _init(sp, MARKER)
    real = open

    def guarded(p, *a, **k):
        if str(p).endswith("__init__.py"):
            raise PermissionError(13, "denied")
        return real(p, *a, **k)

    monkeypatch.setattr("builtins.open", guarded)
    assert pystartup.content_findings(pystartup.Site(sp, "t")) == []


def test_existing_known_bad_package_fingerprint_and_text_unchanged(tmp_path):
    """The refactor into known_bad_dist_finding must not move other dists' findings (baselines)."""
    sp = _site(tmp_path)
    d = _dist(sp, "litellm", "1.82.8")
    f = [x for x in _scan(sp) if x.rule == "python.known-bad-package"][0]
    old = Finding(rule="python.known-bad-package", category="python-startup", severity=Severity.CRITICAL,
                  title="Known-malicious litellm 1.82.8 is installed (test)", location=str(d),
                  subject="litellm==1.82.8",
                  detail="TeamPCP backdoor with litellm_init.pth startup hook (Mar 2026). Its code may already have "
                         "run on every Python start in this environment.",
                  remediation=f"{pystartup.STARTUP_FIX} Advisory: {pystartup.REFERENCES['litellm']}")
    assert (f.fingerprint, f.title, f.detail, f.remediation) == (old.fingerprint, old.title, old.detail,
                                                                 old.remediation)


# ------------------------------------------------------------------ uv's cache (knownmal's walk)
def test_uv_cache_copies(tmp_path):
    home = tmp_path / "home"
    cache = home / ".cache" / "uv"
    _dist(cache / "archive-v0" / "AbC", "pymilvus", "3.0.6")
    _dist(cache / "archive-v0" / "Env" / "lib" / "python3.12" / "site-packages", "pymilvus", "3.1.0rc122")
    _dist(cache / "archive-v0" / "Ok", "pymilvus", "3.0.5")
    (cache / "wheels-v5" / "pypi" / "pymilvus" / "3.0.6-py3-none-any").mkdir(parents=True)
    (cache / "wheels-v5" / "pypi" / "pymilvus" / "3.0.5-py3-none-any").mkdir(parents=True)
    fs = [f for f in knownmal.installed_findings(home, {}, env={}) if "pymilvus" in f.subject]
    got = sorted((f.rule, f.severity, f.subject) for f in fs)
    assert got == [("python.known-bad-package", Severity.HIGH, "pymilvus==3.0.6"),
                   ("python.known-bad-package", Severity.CRITICAL, "pymilvus==3.0.6"),
                   ("python.known-bad-package", Severity.CRITICAL, "pymilvus==3.1.0rc122")]
    down = [f for f in fs if f.severity == Severity.HIGH][0]
    assert "download cache" in down.title and "uv cache clean pymilvus" in down.remediation
    assert len({f.fingerprint for f in fs}) == 3


def test_zotero_cache_findings_unchanged(tmp_path):
    home = tmp_path / "home"
    _dist(home / ".cache" / "uv" / "archive-v0" / "Z", "zotero_mcp_server", "0.18.1")
    fs = knownmal.installed_findings(home, {}, env={})
    assert [(f.rule, f.severity) for f in fs] == [("mcp.known-malicious", Severity.CRITICAL)]


# ------------------------------------------------------------------ lockfiles and requirements
def _lock(kind: str, ver: str) -> tuple[str, str]:
    if kind == "requirements":
        return "requirements.txt", (f"# deps\nnumpy==2.1.0\npymilvus[model]=={ver} \\\n"
                                    "    --hash=sha256:00\nrequests>=2\n")
    if kind == "requirements-dev":
        return "requirements/dev.txt", f"-r base.txt\nPyMilvus == {ver} ; python_version >= '3.9'  # vector db\n"
    if kind in ("uv.lock", "poetry.lock", "pdm.lock"):
        return kind, ('version = 1\n\n[[package]]\nname = "numpy"\nversion = "2.1.0"\n\n[[package]]\n'
                      f'name = "pymilvus"\nversion = "{ver}"\nsource = {{ registry = "https://pypi.org/simple" }}\n'
                      '\n[package.metadata]\nversion = "0"\n')
    assert kind == "Pipfile.lock"
    return kind, json.dumps({"_meta": {}, "default": {"pymilvus": {"version": f"=={ver}", "hashes": []}},
                             "develop": {}}, indent=4)


KINDS = ["requirements", "requirements-dev", "uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("ver", BAD)
def test_lockfile_pins_are_high(tmp_path, kind, ver):
    rel, text = _lock(kind, ver)
    p = tmp_path.joinpath(*rel.split("/"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    fs = pypins.audit_repo(tmp_path)
    assert [(f.rule, f.severity, f.subject) for f in fs] == [("python.known-bad-pin", Severity.HIGH,
                                                             f"{rel}:pymilvus=={ver}")]
    assert fs[0].location == str(p) and "XRAY-1214168" in fs[0].detail and "3.0.5" in fs[0].remediation


@pytest.mark.parametrize("kind", KINDS)
def test_clean_pins_are_quiet(tmp_path, kind):
    rel, text = _lock(kind, "3.0.5")
    p = tmp_path.joinpath(*rel.split("/"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    assert pypins.audit_repo(tmp_path) == []


def test_pins_skip_comments_ranges_and_dependency_folders(tmp_path):
    (tmp_path / "requirements.txt").write_text("# pymilvus==3.0.6\npymilvus>=3.0.6\npymilvus!=3.0.6\n",
                                               encoding="utf-8")
    for d in ("node_modules", ".venv", "a/b/c/d"):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        (tmp_path / d / "requirements.txt").write_text("pymilvus==3.0.6\n", encoding="utf-8")
    (tmp_path / "Pipfile.lock").write_text('{"default": {"pymilvus": {"version": "==3.0.6"', encoding="utf-8")
    fs = pypins.audit_repo(tmp_path)
    assert [f.subject for f in fs] == ["Pipfile.lock:pymilvus==3.0.6"]      # a truncated lock is still read


def test_other_known_bad_dists_are_pinned_too(tmp_path):
    (tmp_path / "requirements-prod.txt").write_text("litellm==1.82.8\n", encoding="utf-8")
    assert [f.subject for f in pypins.audit_repo(tmp_path)] == ["requirements-prod.txt:litellm==1.82.8"]


def test_check_repo_reports_the_pin(tmp_path, capsys):
    repo = tmp_path / "take home"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (repo / "uv.lock").write_text(_lock("uv.lock", "3.0.6")[1], encoding="utf-8")
    assert [f.rule for f in checkrepo.check(repo)] == ["python.known-bad-pin"]
    rc = cli.run(["check-repo", str(repo), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    found = [f for f in out["findings"] if f["rule"] == "python.known-bad-pin"]
    assert len(found) == 1 and Path(found[0]["location"]).parts[-2:] == ("take home", "uv.lock")


# ------------------------------------------------------------------ main audit (CLI)
def _cli_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)               # restored after the test (--home-only sets it)
    return home


def test_cli_audit_finds_install_payload_cache_and_pin(tmp_path, monkeypatch):
    home = _cli_home(tmp_path, monkeypatch)
    repos = tmp_path / "repos"
    proj = repos / "rag-app"
    (proj / ".git").mkdir(parents=True)
    (proj / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("pymilvus==3.0.6\n", encoding="utf-8")
    sp = _site(proj, ".venv")
    _dist(sp, "pymilvus", "3.0.6")
    _init(sp, MARKER)
    (home / ".cache" / "uv" / "wheels-v5" / "pypi" / "pymilvus" / "3.0.6-py3-none-any").mkdir(parents=True)
    out = tmp_path / "r"
    cli.run(["--home-only", "--no-hermes", "--repos", str(repos), "--format", "none", "-o", str(out)])
    fs = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]
    got = {(f["rule"], f["severity"]) for f in fs if "pymilvus" in (f["title"] + f["detail"]).lower()}
    assert {("python.known-bad-package", "critical"), ("python.known-bad-package", "high"),
            ("python.known-bad-file", "critical"), ("python.known-bad-pin", "high")} <= got
    cli.run(["--home-only", "--no-hermes", "--no-python-startup", "--no-known-malicious", "--repos", str(repos),
             "--format", "none", "-o", str(out)])
    fs = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]
    assert not [f for f in fs if f["rule"].startswith("python.known-bad")]
