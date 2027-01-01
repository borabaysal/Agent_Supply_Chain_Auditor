"""feat-sandbox-sysbox-eci-vulnerable: Sysbox / Docker Desktop ECI on a version affected by SyncJack
(CVE-2026-138002 / GHSA-x9jv-fw95-9w3q and GHSA-29f3-v999-h2q5), and the `asca access` boundary note. Static only."""
import json
import plistlib
import subprocess
from pathlib import Path

import pytest

from asca import access, accesssandbox as sb, cli, fsutil, sysbox
from asca.model import Severity

DPKG_BLOCK = "Package: {pkg}\nStatus: {status}\nPriority: optional\nVersion: {ver}\nArchitecture: amd64\n"


def dpkg(tmp_path: Path, *entries, name="status") -> Path:
    """A dpkg status file; the first block is a real unrelated package so parsing is exercised."""
    blocks = [DPKG_BLOCK.format(pkg="bash", status="install ok installed", ver="5.2.15-2+b7")]
    for pkg, ver, *status in entries:
        blocks.append(DPKG_BLOCK.format(pkg=pkg, ver=ver, status=status[0] if status else "install ok installed"))
    p = tmp_path / name
    p.write_text("\n".join(blocks), encoding="utf-8")
    return p


def app(tmp_path: Path, version: str) -> Path:
    d = tmp_path / "Applications"
    (d / "Docker.app" / "Contents").mkdir(parents=True)
    with open(d / "Docker.app" / "Contents" / "Info.plist", "wb") as fh:
        plistlib.dump({"CFBundleShortVersionString": version, "CFBundleVersion": "245822"}, fh)
    return d


def admin(tmp_path: Path, eci, bom=False) -> Path:
    p = tmp_path / "admin-settings.json"
    doc = {"configurationFileVersion": 2}
    if eci is not None:
        doc["enhancedContainerIsolation"] = eci
    p.write_text(("\ufeff" if bom else "") + json.dumps(doc), encoding="utf-8")
    return p


def none(tmp_path):
    return dict(dpkg_status=fsutil.NO_ROOT, k8s_file=fsutil.NO_ROOT, bin_dirs=[], app_dirs=[], admin_file=None,
                win_dirs=[], daemon_json=fsutil.NO_ROOT)


def st(tmp_path, platform="linux", **kw):
    args = none(tmp_path)
    args.update(kw)
    return sysbox.state(tmp_path / "home", env={}, platform=platform, **args)


def findings(s):
    return [(f.severity, f.subject) for f in sysbox.audit(Path("/nonexistent"), {}, st=s)]


# ------------------------------------------------------------------ Sysbox
@pytest.mark.parametrize("pkg,ver,sev", [
    ("sysbox-ce", "0.7.1.linux", Severity.HIGH),          # control-file shape of the real 0.7.1 .deb
    ("sysbox-ce", "0.6.7-0.linux", Severity.HIGH),        # older docs' shape
    ("sysbox-ce", "0.7.2.linux", None),                   # fixed
    ("sysbox-ce", "0.8.0.linux", None),
    ("sysbox-ee", "0.5.2-0.ubuntu-focal", Severity.HIGH), # last public EE; CVE record: EE fixed in 0.7.10
    ("sysbox-ee", "0.7.10-0", None),
])
def test_dpkg_versions(tmp_path, pkg, ver, sev):
    got = findings(st(tmp_path, dpkg_status=dpkg(tmp_path, (pkg, ver))))
    assert got == ([] if sev is None else [(sev, f"sysbox:{pkg[-2:]}:{ver}")])


def test_removed_package_is_ignored(tmp_path):
    s = st(tmp_path, dpkg_status=dpkg(tmp_path, ("sysbox-ce", "0.7.1.linux", "deinstall ok config-files")))
    assert s["sysbox"] == [] and findings(s) == []


def test_high_finding_text(tmp_path):
    [f] = sysbox.audit(Path("/x"), {}, st=st(tmp_path, dpkg_status=dpkg(tmp_path, ("sysbox-ce", "0.7.1.linux"))))
    assert f.rule == "host.sandbox-runtime-vulnerable" and f.category == "host"
    assert "CVE-2026-138002" in f.title and "host root" in f.title
    assert "GHSA-x9jv-fw95-9w3q" in f.detail and "GHSA-29f3-v999-h2q5" in f.detail
    assert "`sudo apt-get purge sysbox-ce`" in f.remediation and "v0.7.2" in f.remediation
    assert "/usr/bin" in f.remediation                        # the advisory's "check system directories" step
    assert Path(f.location.split(" (")[0]).name == "status"


@pytest.mark.parametrize("ver,sev", [("0.7.1-0", Severity.HIGH), ("0.6.3-0", Severity.HIGH),
                                     ("0.7.5-0", Severity.MEDIUM), ("0.7.10-0", None)])
def test_k8s_deploy_version_file(tmp_path, ver, sev):
    k = tmp_path / "sysbox_installed_version"
    k.write_text(ver + "\n", encoding="utf-8")
    got = findings(st(tmp_path, k8s_file=k))
    assert got == ([] if sev is None else [(sev, f"sysbox:unknown:{ver}")])


def test_binary_without_record_is_medium(tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    (b / "sysbox-mgr").write_bytes(b"\x7fELF")
    [(sev, subj)] = findings(st(tmp_path, bin_dirs=[b]))
    assert sev == Severity.MEDIUM and subj == "sysbox:unknown:unknown"


def test_dpkg_record_wins_over_binary(tmp_path):
    b = tmp_path / "bin"
    b.mkdir()
    (b / "sysbox-mgr").write_bytes(b"")
    s = st(tmp_path, bin_dirs=[b], dpkg_status=dpkg(tmp_path, ("sysbox-ce", "0.7.2.linux")))
    assert findings(s) == []


def test_sysbox_only_read_on_linux(tmp_path):
    s = st(tmp_path, platform="darwin", dpkg_status=None, k8s_file=None, bin_dirs=None)
    assert s["sysbox"] == []


# ------------------------------------------------------------------ Docker Desktop
@pytest.mark.parametrize("eci,sev", [
    ({"value": True, "locked": True}, Severity.HIGH),
    ({"value": True}, Severity.HIGH),                        # on by default, not locked
    ({"value": False, "locked": True}, Severity.LOW),       # ECI off: Sysbox isn't used
    ({"value": False, "locked": False}, Severity.MEDIUM),    # user may have turned it on
    (None, Severity.MEDIUM),                                 # file without the key
    ("missing", Severity.MEDIUM),                            # no admin-settings.json at all
])
def test_docker_desktop_grading_by_eci(tmp_path, eci, sev):
    a = None if eci == "missing" else admin(tmp_path, eci)
    s = st(tmp_path, platform="darwin", app_dirs=[app(tmp_path, "4.99.0")], admin_file=a)
    assert findings(s) == [(sev, "docker-desktop:4.99.0")]


@pytest.mark.parametrize("ver,hit", [("4.12.2", False), ("4.13.0", True), ("4.100.1", True), ("4.101.0", False),
                                     ("4.103.0", False)])
def test_docker_desktop_range_from_cve_record(tmp_path, ver, hit):
    s = st(tmp_path, platform="darwin", app_dirs=[app(tmp_path, ver)],
           admin_file=admin(tmp_path, {"value": True, "locked": True}))
    assert bool(findings(s)) is hit


def test_docker_desktop_fix_says_release_notes_dont_confirm(tmp_path):
    s = st(tmp_path, platform="darwin", app_dirs=[app(tmp_path, "4.99.0")],
           admin_file=admin(tmp_path, {"value": True, "locked": True}))
    [f] = sysbox.audit(Path("/x"), {}, st=s)
    assert "release notes don't list this fix" in f.remediation and "latest release" in f.remediation
    assert "Desktop Linux VM" in f.detail and "turned on" in f.detail
    assert Path(f.location).parts[-3:] == ("Docker.app", "Contents", "Info.plist")


def test_linux_docker_desktop_from_dpkg(tmp_path):
    s = st(tmp_path, dpkg_status=dpkg(tmp_path, ("docker-desktop", "4.99.0-245822")),
           admin_file=admin(tmp_path, {"value": True, "locked": True}))
    [f] = sysbox.audit(Path("/x"), {}, st=s)
    assert f.severity == Severity.HIGH and f.subject == "docker-desktop:4.99.0-245822"
    assert "docker-desktop-amd64.deb" in f.remediation


def test_windows_install_version_unknown(tmp_path):
    w = tmp_path / "Program Files" / "Docker" / "Docker"
    w.mkdir(parents=True)
    on = st(tmp_path, platform="win32", win_dirs=[w], admin_file=admin(tmp_path, {"value": True, "locked": True}))
    assert findings(on) == [(Severity.MEDIUM, "docker-desktop:unknown")]
    assert findings(st(tmp_path, platform="win32", win_dirs=[w])) == []      # ECI not known on: quiet


def test_admin_settings_bom_and_garbage(tmp_path):
    assert sysbox.eci_setting(admin(tmp_path, {"value": True, "locked": True}, bom=True))["state"] == "on"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert sysbox.eci_setting(bad)["state"] == "unknown"
    assert sysbox.eci_setting(None)["state"] == "unknown"


def test_default_paths_follow_platform(tmp_path, monkeypatch):
    """Without overrides, state() looks where Docker and Sysbox document (recorded, never opened here)."""
    seen = []
    monkeypatch.setattr(sysbox, "eci_setting", lambda p: seen.append(p) or {"state": "unknown", "where": ""})
    monkeypatch.setattr(sysbox.fsutil, "is_file", lambda p: False)
    monkeypatch.setattr(sysbox.fsutil, "is_dir", lambda p: False)
    monkeypatch.setattr(sysbox, "_dpkg", lambda p: seen.append(p) or {})
    real = sysbox.state.__wrapped__ if hasattr(sysbox.state, "__wrapped__") else sysbox.state
    for plat in ("darwin", "linux", "win32"):
        real(tmp_path, env={"ProgramData": r"C:\ProgramData"}, platform=plat)
    parts = [Path(str(p).replace("\\", "/")).parts[-3:] for p in seen if p is not None]
    assert ("Application Support", "com.docker.docker", "admin-settings.json") in parts
    assert ("share", "docker-desktop", "admin-settings.json") in parts
    assert ("lib", "dpkg", "status") in parts
    assert any(p[-2:] == ("DockerDesktop", "admin-settings.json") for p in parts)


def test_home_only_reads_no_system_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    real = sysbox.state.__wrapped__ if hasattr(sysbox.state, "__wrapped__") else sysbox.state
    s = real(tmp_path, env={}, platform="linux")
    assert s == {"sysbox": [], "docker_desktop": [], "eci": {"state": "unknown", "where": "", "locked": False},
                 "sysbox_default": False}


def test_conftest_isolates_the_host(tmp_path):
    s = sysbox.state(tmp_path)
    assert s["sysbox"] == [] and s["docker_desktop"] == [] and s["eci"]["where"] == ""


def test_fingerprint_ignores_severity(tmp_path):
    a = st(tmp_path, platform="darwin", app_dirs=[app(tmp_path, "4.99.0")])
    b = dict(a, eci={"state": "on", "where": "x", "locked": True})
    [fa], [fb] = sysbox.audit(Path("/x"), {}, st=a), sysbox.audit(Path("/x"), {}, st=b)
    assert fa.severity != fb.severity and fa.fingerprint == fb.fingerprint


def test_nothing_executed(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("asca must not run anything")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr("os.system", boom)
    s = st(tmp_path, dpkg_status=dpkg(tmp_path, ("sysbox-ce", "0.7.1.linux"), ("docker-desktop", "4.99.0-1")))
    assert len(sysbox.audit(Path("/x"), {}, st=s)) == 2


# ------------------------------------------------------------------ CLI
def _state_affected(tmp_path):
    return st(tmp_path, dpkg_status=dpkg(tmp_path, ("sysbox-ce", "0.7.1.linux")))


def test_cli_reports_and_no_flag_skips(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    planted = _state_affected(tmp_path)
    monkeypatch.setattr(sysbox, "state", lambda *a, **k: planted)
    out = tmp_path / "r.json"
    base = ["--home-only", "--no-hermes", "--no-session-history", "--format", "json", "-o", str(out)]
    cli.run(base)
    rules = [f["rule"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]]
    assert rules.count("host.sandbox-runtime-vulnerable") == 1
    cli.run(base + ["--no-sysbox"])
    rules = [f["rule"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]]
    assert "host.sandbox-runtime-vulnerable" not in rules


def test_cli_guard_turns_oserror_into_low(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    def refuse(*a, **k):
        raise PermissionError(13, "Permission denied", "/var/lib/dpkg/status")
    monkeypatch.setattr(sysbox, "state", refuse)
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--no-hermes", "--no-session-history", "--format", "json", "-o", str(out)])
    got = [f for f in json.loads(out.read_text(encoding="utf-8"))["findings"] if f["rule"] == "scanner.check-skipped"]
    assert any(f["subject"] == "sysbox.audit" for f in got)


# ------------------------------------------------------------------ asca access boundaries
DEVC = '{"name": "app", "image": "mcr.microsoft.com/devcontainers/base:ubuntu"%s}'


def _home(tmp_path, monkeypatch, devc: str, compose: str | None = None):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    tok = "npm_" + "5" * 8 + "abcdef0123456789abcdef01234567"
    (h / ".npmrc").write_text(f"//registry.npmjs.org/:_authToken={tok}\n", encoding="utf-8")
    p = h / "code" / "app"
    (p / ".devcontainer").mkdir(parents=True)
    (p / ".devcontainer" / "devcontainer.json").write_text(devc, encoding="utf-8")
    if compose:
        (p / ".devcontainer" / "compose.yml").write_text(compose, encoding="utf-8")
    (h / ".claude.json").write_text(json.dumps({"projects": {str(p): {}}}), encoding="utf-8")
    return h


def _collect(h, risk):
    from datetime import datetime, timezone
    return access.collect(h, env={}, include_env=False, now=datetime(2027, 1, 1, tzinfo=timezone.utc),
                          boundaries=True, root=h / "noroot", runtime_risk=risk)


def _npm(b):
    return next(r for r in b["reach"] if r["kind"].startswith("npm token"))


def _risk(tmp_path, eci=None, sysbox_ver=None, default=False):
    kw = {}
    if eci is not None:
        kw.update(platform="darwin", app_dirs=[app(tmp_path, "4.99.0")], admin_file=admin(tmp_path, eci) if eci else None)
    if sysbox_ver:
        kw["dpkg_status"] = dpkg(tmp_path, ("sysbox-ce", sysbox_ver))
    s = st(tmp_path, **kw)
    s["sysbox_default"] = default
    return sysbox.boundary_risk(s)


def test_vulnerable_eci_is_not_shown_as_holding(tmp_path, monkeypatch):
    h = _home(tmp_path, monkeypatch, DEVC % "")
    plain = _collect(h, None)
    [b0] = plain["boundaries"]
    assert _npm(b0)["inside"] == "no" and "escape" not in b0
    d = _collect(h, _risk(tmp_path, eci={"value": True, "locked": True}))
    [b] = d["boundaries"]
    assert _npm(b)["inside"] == "unknown" and "CVE-2026-138002" in _npm(b)["why"]
    assert "Enhanced Container Isolation" in b["escape"] and any("CVE-2026-138002" in n for n in b["notes"])
    assert [f["fingerprint"] for f in d["boundary_findings"]] == [f["fingerprint"] for f in plain["boundary_findings"]]
    assert "Docker Desktop 4.99.0" in access.text(d)


def test_eci_unknown_only_adds_a_note(tmp_path, monkeypatch):
    h = _home(tmp_path, monkeypatch, DEVC % "")
    [b] = _collect(h, _risk(tmp_path, eci=False))["boundaries"]       # no admin-settings.json
    assert _npm(b)["inside"] == "no" and "escape" not in b
    assert any("if Enhanced Container Isolation is on" in n for n in b["notes"])


def test_fixed_docker_desktop_changes_nothing(tmp_path, monkeypatch):
    h = _home(tmp_path, monkeypatch, DEVC % "")
    s = st(tmp_path, platform="darwin", app_dirs=[app(tmp_path, "4.103.0")],
           admin_file=admin(tmp_path, {"value": True, "locked": True}))
    assert _collect(h, sysbox.boundary_risk(s))["boundaries"] == _collect(h, None)["boundaries"]


@pytest.mark.parametrize("run_args", ['"--runtime=sysbox-runc"', '"--runtime", "sysbox-runc"'])
def test_sysbox_runtime_in_run_args(tmp_path, monkeypatch, run_args):
    h = _home(tmp_path, monkeypatch, DEVC % f', "runArgs": [{run_args}]')
    [b] = _collect(h, _risk(tmp_path, sysbox_ver="0.7.1.linux"))["boundaries"]
    assert _npm(b)["inside"] == "unknown" and "root on the host" in b["escape"]


def test_sysbox_host_without_runtime_flag_holds(tmp_path, monkeypatch):
    h = _home(tmp_path, monkeypatch, DEVC % "")
    [b] = _collect(h, _risk(tmp_path, sysbox_ver="0.7.1.linux"))["boundaries"]
    assert _npm(b)["inside"] == "no" and "escape" not in b
    [b] = _collect(h, _risk(tmp_path, sysbox_ver="0.7.1.linux", default=True))["boundaries"]   # default-runtime
    assert _npm(b)["inside"] == "unknown"
    [b] = _collect(h, _risk(tmp_path, sysbox_ver="0.7.2.linux", default=True))["boundaries"]   # fixed
    assert _npm(b)["inside"] == "no"


def test_compose_runtime(tmp_path, monkeypatch):
    compose = "services:\n  app:\n    image: ubuntu\n    runtime: sysbox-runc\n"
    h = _home(tmp_path, monkeypatch, '{"dockerComposeFile": "compose.yml", "service": "app"}', compose)
    [b] = _collect(h, _risk(tmp_path, sysbox_ver="0.7.1.linux"))["boundaries"]
    assert b["type"] == "compose" and _npm(b)["inside"] == "unknown"


def test_daemon_json_default_runtime(tmp_path):
    dj = tmp_path / "daemon.json"
    dj.write_text('{"runtimes": {"sysbox-runc": {"path": "/usr/bin/sysbox-runc"}}, "default-runtime": "sysbox-runc"}',
                  encoding="utf-8")
    assert st(tmp_path, daemon_json=dj)["sysbox_default"] is True
    dj.write_text('{"runtimes": {"sysbox-runc": {"path": "/usr/bin/sysbox-runc"}}}', encoding="utf-8")
    assert st(tmp_path, daemon_json=dj)["sysbox_default"] is False


def test_access_cli_reads_runtime_state(tmp_path, monkeypatch):
    import io
    from contextlib import redirect_stdout
    h = _home(tmp_path, monkeypatch, DEVC % "")
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    for k in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "HERMES_HOME", "APPDATA", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(k, raising=False)
    planted = st(tmp_path, platform="darwin", app_dirs=[app(tmp_path, "4.99.0")],
                 admin_file=admin(tmp_path, {"value": True, "locked": True}))
    monkeypatch.setattr(sysbox, "state", lambda *a, **k: planted)
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert access.main(["--home-only", "--no-env", "--format", "json"]) == 0
    [b] = json.loads(buf.getvalue())["boundaries"]
    assert "escape" in b and sb.UNK == _npm(b)["inside"]
