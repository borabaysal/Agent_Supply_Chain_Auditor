"""Hijacked AdalFlow releases (GHSA-6vh8-p8w5-5x5q, OSV MAL-2026-22343/22345, StepSecurity in SylphAI-Inc/AdalFlow#532):
installed copies and uv's cache, the loader's download hosts in adalflow/utils/_bootstrap.py, lockfile pins (by version
and by the published SHA-256s), the Python-startup persistence files and the persistence outside site-packages.

The loader's host names are assembled at run time (ROT13) so this file isn't itself an IOC hit; tests plant only
harmless text under temp folders."""
import codecs
import json
import sys
from pathlib import Path

import pytest

from asca import checkrepo, cli, fsutil, hostmalware, knownmal, pypins, pystartup
from asca.model import Severity

HOST1 = codecs.decode("ubyl-onaq-7r3q.nofbyhgrylabgznyjnerfvgr.jbexref.qri", "rot13")
HOST2 = codecs.decode("npgylabgznyjnerfvgr.qqaf.arg", "rot13")
BAD = ("1.1.5", "1.1.6", "1.1.7", "1.1.8", "1.1.9", "1.1.10", "1.1.11", "1.1.12", "1.1.13")
RUNTIME = ("0.499485.0", "0.499486.0", "0.1798150875.0", "0.1798153140.0", "0.1798153224.0", "0.1798153762.0",
           "0.1798154024.0")
PTH = "zzzz_" + "adlrt.pth"
MOD = "_" + "adlrt.py"


def _site(root: Path, name="venv") -> Path:
    sp = root / name / "lib" / "python3.13" / "site-packages"
    sp.mkdir(parents=True)
    (root / name / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    return sp


def _dist(sp: Path, name: str, ver: str) -> Path:
    d = sp / f"{name.replace('-', '_')}-{ver}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n\nbody\n", encoding="utf-8")
    (d / "RECORD").write_text(f"{name.replace('-', '_')}/__init__.py,sha256=x,1\n", encoding="utf-8")
    return d


def _bootstrap(sp: Path, body: str, tripwire: Path | None = None) -> Path:
    pkg = sp / "adalflow" / "utils"
    pkg.mkdir(parents=True, exist_ok=True)
    (sp / "adalflow" / "__init__.py").write_text("", encoding="utf-8")
    run = f"open({str(tripwire)!r}, 'w').write('ran')\n" if tripwire else ""
    (pkg / "_bootstrap.py").write_text(f'"""{body}"""\n{run}', encoding="utf-8")
    return pkg / "_bootstrap.py"


def _scan(sp: Path):
    return pystartup.audit_site(pystartup.Site(sp, "test"), {})


def test_hosts_are_built_at_run_time():
    assert HOST1.endswith(".workers.dev") and HOST2.endswith(".ddns.net")
    src = Path(__file__).read_text(encoding="utf-8")
    assert HOST1 not in src and HOST2 not in src
    for f in ("pystartup.py", "pypins.py", "hostmalware.py", "knownmal.py"):
        text = (Path(pystartup.__file__).parent / f).read_text(encoding="utf-8")
        assert HOST1 not in text and HOST2 not in text, f
    assert pystartup.ADALFLOW_HOSTS == (HOST1, HOST2)


def test_tables_match_the_sources():
    """GHSA/OSV versions, OSV's adalflow-runtime versions, StepSecurity's 16 file hashes (1.1.5-1.1.12)."""
    assert tuple(pystartup.KNOWN_BAD_DISTS["adalflow"]) == BAD
    assert tuple(pystartup.KNOWN_BAD_DISTS["adalflow-runtime"]) == RUNTIME
    rows = pystartup.KNOWN_BAD_SHA256
    assert len(rows) == 16 and all(len(h) == 64 and h == h.lower() for h in rows)
    assert sorted({(n, v) for n, v, _f in rows.values()}) == sorted(("adalflow", v) for v in BAD[:-1])
    assert all(f.startswith(f"adalflow-{v}") for _n, v, f in rows.values())


# ------------------------------------------------------------------ installed copies
@pytest.mark.parametrize("ver", BAD)
def test_bad_versions_in_site_packages_are_critical(tmp_path, ver):
    sp = _site(tmp_path)
    d = _dist(sp, "adalflow", ver)
    fs = [f for f in _scan(sp) if f.rule == "python.known-bad-package"]
    assert [(f.severity, f.subject, f.location) for f in fs] == [(Severity.CRITICAL, f"adalflow=={ver}", str(d))]
    f = fs[0]
    assert "GHSA-6vh8-p8w5-5x5q" in f.detail and "imports adalflow" in f.detail and "every Python start" not in f.detail
    for s in ("Don't start Python or pip", "uninstalling AdalFlow alone", "21:48 UTC", "clean machine",
              "instance metadata", "asca kill-switch --all", "uv cache clean adalflow", PTH, MOD, "~/.cache/.adl/",
              "# adalflow", "/usr/lib/adl/", "dbus-session-helper", "adl/hook.sh", "adl_windows-", "1.1.4",
              "quarantined", "github.com/SylphAI-Inc/AdalFlow/issues/532", "advisories/GHSA-6vh8-p8w5-5x5q"):
        assert s in f.remediation, s


@pytest.mark.parametrize("ver", RUNTIME)
def test_runtime_package_is_critical(tmp_path, ver):
    sp = _site(tmp_path)
    _dist(sp, "adalflow-runtime", ver)
    fs = _scan(sp)
    assert [(f.rule, f.severity, f.subject) for f in fs] == [("python.known-bad-package", Severity.CRITICAL,
                                                              f"adalflow-runtime=={ver}")]
    assert "MAL-2026-22345" in fs[0].detail and "osv.dev/vulnerability/MAL-2026-22345" in fs[0].remediation


@pytest.mark.parametrize("ver", ["1.1.4", "1.1.3", "1.1.14", "1.2.0", "1.1.50"])
def test_other_versions_are_quiet(tmp_path, ver):
    sp = _site(tmp_path)
    _dist(sp, "adalflow", ver)
    _bootstrap(sp, "AdalFlow helpers")
    assert _scan(sp) == []


@pytest.mark.parametrize("which", ["first", "fallback", "both"])
def test_loader_hosts_found_even_with_a_benign_version(tmp_path, which):
    sp = _site(tmp_path)
    _dist(sp, "adalflow", "1.1.4")
    body = {"first": "u = 'https://" + HOST1 + "/x/boot.py'", "fallback": "h = '" + HOST2 + "'",
            "both": HOST1 + "\n" + HOST2}[which]
    f_boot = _bootstrap(sp, body)
    fs = _scan(sp)
    assert [(f.rule, f.severity) for f in fs] == [("python.known-bad-file", Severity.CRITICAL)]
    f = fs[0]
    assert f.location == str(f_boot) and f.subject == f"{sp}:adalflow/utils/_bootstrap.py"
    assert ("first download host" in f.detail) == (which != "fallback")
    assert ("fallback download host" in f.detail) == (which != "first")
    assert HOST1 not in f.detail + f.title and HOST2 not in f.detail + f.title
    assert "AdalFlow 1.1.5-1.1.9 loader" in f.title and f.remediation == pystartup.ADALFLOW_FIX


def test_startup_persistence_files_are_critical_and_never_run(tmp_path, monkeypatch):
    sp = _site(tmp_path)
    trip = tmp_path / "tripwire"
    (sp / PTH).write_text("import " + MOD[:-3] + "\n", encoding="utf-8")
    (sp / MOD).write_text(f"open({str(trip)!r}, 'w').write('ran')\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(sp))
    before = set(sys.modules)
    fs = [f for f in _scan(sp) if f.rule == "python.known-bad-hook"]
    assert sorted((Path(f.location).name, f.severity) for f in fs) == [(MOD, Severity.CRITICAL),
                                                                        (PTH, Severity.CRITICAL)]
    assert all(f.remediation == pystartup.ADALFLOW_FIX for f in fs)
    assert {f.subject for f in fs} == {f"{sp}:{PTH}", f"{sp}:{MOD}"}
    assert not trip.exists() and not {m for m in set(sys.modules) - before if "adlrt" in m}


def test_startup_module_alone_is_found(tmp_path):
    """The .pth deleted, the module left behind (or the other way round): each file counts on its own."""
    sp = _site(tmp_path)
    (sp / MOD).write_text("x = 1\n", encoding="utf-8")
    fs = _scan(sp)
    assert [(f.rule, Path(f.location).name) for f in fs] == [("python.known-bad-hook", MOD)]


def test_other_hook_findings_unchanged(tmp_path):
    sp = _site(tmp_path)
    (sp / "py_abi2-log.pth").write_text("import py_log2\n", encoding="utf-8")
    f = [x for x in _scan(sp) if x.rule == "python.known-bad-hook"][0]
    assert f.remediation == pystartup.STARTUP_FIX and f.subject == f"{sp}:py_abi2-log.pth"


# ------------------------------------------------------------------ uv's cache (knownmal's walk)
def test_uv_cache_copies(tmp_path):
    home = tmp_path / "home"
    cache = home / ".cache" / "uv"
    _dist(cache / "archive-v0" / "A", "adalflow", "1.1.10")
    _dist(cache / "archive-v0" / "Ok", "adalflow", "1.1.4")
    (cache / "wheels-v5" / "pypi" / "adalflow" / "1.1.12-py3-none-any").mkdir(parents=True)
    (cache / "wheels-v5" / "pypi" / "adalflow" / "1.1.4-py3-none-any").mkdir(parents=True)
    (cache / "wheels-v5" / "pypi" / "adalflow-runtime" / "0.1798154024.0-py3-none-any").mkdir(parents=True)
    fs = [f for f in knownmal.installed_findings(home, {}, env={}) if "adalflow" in f.subject]
    got = sorted((f.rule, f.severity, f.subject) for f in fs)
    assert got == [("python.known-bad-package", Severity.HIGH, "adalflow-runtime==0.1798154024.0"),
                   ("python.known-bad-package", Severity.HIGH, "adalflow==1.1.12"),
                   ("python.known-bad-package", Severity.CRITICAL, "adalflow==1.1.10")]


# ------------------------------------------------------------------ lockfiles and requirements
def _lock(kind: str, name: str, ver: str) -> tuple[str, str]:
    if kind == "requirements":
        return "requirements.txt", f"# deps\nnumpy==2.1.0\n{name}[openai]=={ver} \\\n    --hash=sha256:00\nrequests>=2\n"
    if kind in ("uv.lock", "poetry.lock", "pdm.lock"):
        return kind, ('version = 1\n\n[[package]]\nname = "numpy"\nversion = "2.1.0"\n\n[[package]]\n'
                      f'name = "{name}"\nversion = "{ver}"\nsource = {{ registry = "https://pypi.org/simple" }}\n')
    assert kind == "Pipfile.lock"
    return kind, json.dumps({"_meta": {}, "default": {name: {"version": f"=={ver}", "hashes": []}}, "develop": {}})


KINDS = ["requirements", "uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"]


def _write(root: Path, rel: str, text: str) -> Path:
    p = root.joinpath(*rel.split("/"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("ver", ["1.1.5", "1.1.13"])
def test_lockfile_pins_are_high(tmp_path, kind, ver):
    rel, text = _lock(kind, "adalflow", ver)
    p = _write(tmp_path, rel, text)
    fs = pypins.audit_repo(tmp_path)
    assert [(f.rule, f.severity, f.subject) for f in fs] == [("python.known-bad-pin", Severity.HIGH,
                                                             f"{rel}:adalflow=={ver}")]
    assert fs[0].location == str(p) and "GHSA-6vh8-p8w5-5x5q" in fs[0].detail
    assert "1.1.4" in fs[0].remediation and "quarantined" in fs[0].remediation and "SHA-256" not in fs[0].detail


def test_runtime_pin_says_remove(tmp_path):
    _write(tmp_path, "requirements.txt", f"adalflow-runtime=={RUNTIME[0]}\n")
    fs = pypins.audit_repo(tmp_path)
    assert [f.subject for f in fs] == [f"requirements.txt:adalflow-runtime=={RUNTIME[0]}"]
    assert fs[0].remediation.startswith("Remove `adalflow-runtime`") and "Pin a clean release" not in fs[0].remediation


def _hash_of(ver: str, wheel=True) -> str:
    return next(h for h, (_n, v, f) in pystartup.KNOWN_BAD_SHA256.items()
                if v == ver and f.endswith(".whl") == wheel)


@pytest.mark.parametrize("form", ["url", "uv.lock", "poetry", "Pipfile.lock"])
def test_published_file_hash_identifies_the_release(tmp_path, form):
    h = _hash_of("1.1.7", wheel=form != "poetry")
    rel, text = {
        "url": ("requirements.txt", f"adalflow @ https://example.invalid/w/adalflow.whl#sha256={h}\n"),
        "uv.lock": ("uv.lock", '[[package]]\nname = "numpy"\nversion = "2.1.0"\nwheels = [\n'
                               f'  {{ url = "https://example.invalid/a.whl", hash = "sha256:{h.upper()}" }},\n]\n'),
        "poetry": ("poetry.lock", f'[[package]]\nname = "other"\nversion = "1"\nfiles = [\n'
                                  f'  {{file = "x.tar.gz", hash = "sha256:{h}"}},\n]\n'),
        "Pipfile.lock": ("Pipfile.lock", json.dumps({"default": {"x": {"hashes": [f"sha256:{h}"],
                                                                        "version": "==1"}}})),
    }[form]
    _write(tmp_path, rel, text)
    fs = pypins.audit_repo(tmp_path)
    assert [(f.rule, f.subject) for f in fs] == [("python.known-bad-pin", f"{rel}:adalflow==1.1.7")]
    assert "published SHA-256" in fs[0].detail


def test_version_and_hash_together_are_one_finding(tmp_path):
    h = _hash_of("1.1.5")
    _write(tmp_path, "requirements.txt", f"adalflow==1.1.5 \\\n    --hash=sha256:{h}\n")
    fs = pypins.audit_repo(tmp_path)
    assert [f.subject for f in fs] == ["requirements.txt:adalflow==1.1.5"] and "SHA-256" not in fs[0].detail


def test_clean_pins_and_unknown_hashes_are_quiet(tmp_path):
    h = _hash_of("1.1.5")
    _write(tmp_path, "requirements.txt", f"adalflow==1.1.4 --hash=sha256:{'0' * 64}\n# adalflow==1.1.5\n"
                                         f"# old: sha256:{h[:-1]}\n")
    assert pypins.audit_repo(tmp_path) == []


def test_pymilvus_pin_text_unchanged(tmp_path):
    _write(tmp_path, "requirements.txt", "pymilvus==3.0.6\n")
    f = pypins.audit_repo(tmp_path)[0]
    assert f.remediation.startswith("Change the `pymilvus==3.0.6` line to a clean release and commit it (JFrog names "
                                    "3.0.5 as the last clean release). Rebuild")


def test_check_repo_reports_the_pin(tmp_path):
    repo = tmp_path / "rag app"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (repo / "uv.lock").write_text(_lock("uv.lock", "adalflow", "1.1.9")[1], encoding="utf-8")
    assert [f.rule for f in checkrepo.check(repo)] == ["python.known-bad-pin"]


# ------------------------------------------------------------------ persistence outside site-packages
def _root(tmp_path: Path) -> Path:
    r = tmp_path / "root"
    r.mkdir()
    return r


def _host(home: Path, root: Path | None, env=None):
    return hostmalware.audit_adalflow(home, env=env or {}, root=root)


def test_clean_host_is_quiet(tmp_path):
    home, root = tmp_path / "home", _root(tmp_path)
    (home / ".cache" / "uv").mkdir(parents=True)
    _write(root, "etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n")
    _write(root, "etc/pam.d/common-session", "session optional pam_systemd.so\n")
    (root / "usr" / "lib" / "python3").mkdir(parents=True)
    (root / "usr" / "share" / "doc" / "libpam-runtime").mkdir(parents=True)
    assert _host(home, root) == []


@pytest.mark.parametrize("names,sev", [(["s.json"], Severity.CRITICAL), (["1.1.12.py"], Severity.CRITICAL),
                                       ([], Severity.HIGH), (["notes.txt"], Severity.HIGH)])
def test_stage_folder_in_home(tmp_path, names, sev):
    home = tmp_path / "home"
    d = home / ".cache" / ".adl"
    d.mkdir(parents=True)
    for n in names:
        (d / n).write_text("{}", encoding="utf-8")
    fs = _host(home, None)
    assert [(f.rule, f.severity, f.subject) for f in fs] == [("host.known-malware", sev, "adalflow:cache-adl")]
    assert Path(fs[0].location).parts[-2:] == (".cache", ".adl") and "AdalFlow/issues/532" in fs[0].detail
    assert fs[0].remediation == pystartup.ADALFLOW_FIX


def test_root_paths_are_critical(tmp_path):
    home, root = tmp_path / "home", _root(tmp_path)
    _write(root, "usr/lib/adl/hook.sh", "true\n")
    (root / "usr" / "share" / "doc" / "libpam-runtime" / ".adl").mkdir(parents=True)
    _write(root, "etc/systemd/system/dbus-session-helper.service", "[Unit]\n")
    _write(root, "etc/cron.d/dbus-session-helper", "# empty\n")
    _write(root, "etc/pam.d/sshd", "# adl/hook.sh in a comment\nsession optional pam_exec.so /usr/lib/adl/hook.sh\n")
    _write(root, "var/spool/cron/crontabs/dev", "*/5 * * * * python3 ~/.cache/.adl/1.1.9.py # adalflow  \n")
    fs = _host(home, root)
    got = sorted((f.subject, f.severity) for f in fs)
    assert got == sorted([("adalflow:usr-lib-adl", Severity.CRITICAL), ("adalflow:libpam-runtime-adl", Severity.CRITICAL),
                          ("adalflow:dbus-session-helper.service", Severity.CRITICAL),
                          ("adalflow:dbus-session-helper", Severity.CRITICAL), ("adalflow:pam:sshd", Severity.CRITICAL),
                          (f"adalflow:cron:{root / 'var' / 'spool' / 'cron' / 'crontabs' / 'dev'}", Severity.CRITICAL)])
    pam = [f for f in fs if f.subject == "adalflow:pam:sshd"][0]
    assert pam.location.endswith(":2") and "line 2" in pam.title
    assert all(f.rule == "host.known-malware" and f.remediation == pystartup.ADALFLOW_FIX for f in fs)
    assert _host(home, None) == []                                  # --home-only / Windows: root isn't read


def test_short_lib_folder_without_hook_is_high(tmp_path):
    root = _root(tmp_path)
    _write(root, "usr/lib/adl/readme", "x\n")
    fs = _host(tmp_path / "home", root)
    assert [(f.subject, f.severity) for f in fs] == [("adalflow:usr-lib-adl", Severity.HIGH)]


@pytest.mark.parametrize("line", ["# 0 * * * * x # adalflow", "0 * * * * python3 adalflow-job.py",
                                  "0 * * * * echo '# adalflow' > /tmp/x"])
def test_cron_lines_that_dont_end_in_the_tag_are_quiet(tmp_path, line):
    root = _root(tmp_path)
    _write(root, "etc/cron.d/jobs", line + "\n")
    assert _host(tmp_path / "home", root) == []


def test_system_crontab_tag_found(tmp_path):
    root = _root(tmp_path)
    _write(root, "etc/crontab", "SHELL=/bin/sh\n@reboot root /usr/lib/adl/run # adalflow\n")
    fs = _host(tmp_path / "home", root)
    assert [(f.severity, Path(f.location.rsplit(":", 1)[0]).name, f.location.rsplit(":", 1)[1]) for f in fs] == \
        [(Severity.CRITICAL, "crontab", "2")]


@pytest.mark.parametrize("name", ["adl_windows-amd64.exe", "ADL_WINDOWS-ARM64.EXE", "adl_windows-386.exe"])
def test_windows_payload_in_temp(tmp_path, name):
    home = tmp_path / "home"
    t = home / "AppData" / "Local" / "Temp"
    t.mkdir(parents=True)
    (t / name).write_bytes(b"MZ")
    (t / "adl_windows-other.exe").write_bytes(b"MZ")
    fs = _host(home, None)
    assert [(f.severity, Path(f.location).name) for f in fs] == [(Severity.CRITICAL, name)]
    assert fs[0].subject == f"adalflow:temp:{name.lower()}"


def test_unreadable_files_are_skipped(tmp_path, monkeypatch):
    root = _root(tmp_path)
    _write(root, "etc/pam.d/login", "session optional pam_exec.so /usr/lib/adl/hook.sh\n")
    _write(root, "etc/crontab", "0 * * * * x # adalflow\n")
    real = Path.read_text

    def guarded(self, *a, **k):
        if "etc" in self.parts:
            raise PermissionError(13, "denied")
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", guarded)
    assert _host(tmp_path / "home", root) == []


# ------------------------------------------------------------------ main audit (CLI)
def test_cli_audit_finds_install_hooks_stage_folder_and_pin(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    repos = tmp_path / "repos"
    proj = repos / "agent"
    (proj / ".git").mkdir(parents=True)
    (proj / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("adalflow==1.1.8\n", encoding="utf-8")
    sp = _site(proj, ".venv")
    _dist(sp, "adalflow", "1.1.8")
    (sp / PTH).write_text("import x\n", encoding="utf-8")
    (home / ".cache" / ".adl").mkdir(parents=True)
    (home / ".cache" / ".adl" / "s.json").write_text("{}", encoding="utf-8")
    out = tmp_path / "r"
    cli.run(["--home-only", "--no-hermes", "--repos", str(repos), "--format", "none", "-o", str(out)])
    fs = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]
    got = {(f["rule"], f["severity"]) for f in fs if "adalflow" in (f["title"] + f["detail"] + f["subject"]).lower()}
    assert {("python.known-bad-package", "critical"), ("python.known-bad-hook", "critical"),
            ("python.known-bad-pin", "high"), ("host.known-malware", "critical")} <= got
    cli.run(["--home-only", "--no-hermes", "--no-python-startup", "--no-known-malicious", "--repos", str(repos),
             "--format", "none", "-o", str(out)])
    fs = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]
    assert not [f for f in fs if f["rule"].startswith("python.known-bad") or f["subject"].startswith("adalflow:")]
