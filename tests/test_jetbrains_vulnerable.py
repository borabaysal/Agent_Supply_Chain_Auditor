"""ide.jetbrains-vulnerable: JetBrains IDE versions with fixed AI/agent/MCP flaws (Rider CVE-2026-152690)."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from asca import cli, fsutil, jetbrains, jetbrains_data
from asca.model import Severity


def pinfo(d: Path, *, name="Rider", version="2026.3.1", build="263.1000.12", code="RD", suffix=None) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    doc = {"name": name, "version": version, "buildNumber": build, "productCode": code,
           "dataDirectoryName": f"{name}{version[:6]}", "launch": [{"os": "Linux", "launcherPath": "bin/x.sh"}]}
    if suffix:
        doc["versionSuffix"] = suffix
    (d / "product-info.json").write_text(json.dumps(doc), encoding="utf-8")
    return d


def mac_app(apps: Path, app="Rider.app", **kw) -> Path:
    pinfo(apps / app / "Contents" / "Resources", **kw)
    return apps / app


def jb(fs):
    return [f for f in fs if f.rule == "ide.jetbrains-vulnerable"]


def run(home: Path, **kw):
    return jetbrains.audit(home, st := {}, env={}, system=False, **kw), st


# ------------------------------------------------------------------ layouts

def test_macos_app_in_home_applications(tmp_path):
    where = mac_app(tmp_path / "Applications")
    (f,), st = run(tmp_path)
    f = jb([f])[0]
    assert st["jetbrains_ides"] == 1
    assert f.severity == Severity.HIGH and Path(f.location) == where
    assert "CVE-2026-152690" in f.detail and "CVE-2026-152692" in f.detail
    assert f.title.startswith("Rider 2026.3.1 is affected by 2 known vulnerabilities")
    assert "2026.3.2" in f.remediation and "Toolbox" in f.remediation
    assert "nothing was run" in f.detail


def test_system_applications_root(tmp_path, monkeypatch):
    monkeypatch.setattr(jetbrains, "HOST_ROOTS", True)
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    roots = [str(r) for r, _ in jetbrains.roots(tmp_path, {"ProgramFiles": str(tmp_path / "PF")})]
    assert {str(Path("/Applications")), str(Path("/opt")), str(Path("/snap")),
            str(tmp_path / "PF" / "JetBrains")} <= set(roots)
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)            # --home-only: no system folders
    assert str(Path("/opt")) not in [str(r) for r, _ in jetbrains.roots(tmp_path, {})]
    monkeypatch.setattr(jetbrains, "HOST_ROOTS", False)


@pytest.mark.parametrize("rel", [
    "Library/Application Support/JetBrains/Toolbox/apps/Rider/ch-0/263.1000.12/Rider.app/Contents/Resources",
    ".local/share/JetBrains/Toolbox/apps/Rider/ch-0/263.1000.12",       # Toolbox 1.x on Linux
    ".local/share/JetBrains/Toolbox/apps/rider",                         # Toolbox 2.x on Linux
    "AppData/Local/JetBrains/Toolbox/apps/Rider/ch-0/263.1000.12",       # Toolbox 1.x on Windows
    "AppData/Local/Programs/Rider",                                      # Toolbox 2.x on Windows
])
def test_toolbox_layouts(tmp_path, rel):
    pinfo(tmp_path.joinpath(*rel.split("/")))
    fs, st = run(tmp_path)
    (f,) = jb(fs)
    assert st["jetbrains_ides"] == 1 and "Rider 2026.3.1" in f.title
    exp = tmp_path.joinpath(*rel.split("/"))
    if rel.endswith("Contents/Resources"):
        exp = exp.parent.parent
    assert Path(f.location) == exp


def test_localappdata_from_env(tmp_path):
    pinfo(tmp_path / "LAD" / "Programs" / "Rider")
    fs = jetbrains.audit(tmp_path, {}, env={"LOCALAPPDATA": str(tmp_path / "LAD")}, system=False)
    assert len(jb(fs)) == 1


def test_build_txt_only_older_line_is_affected(tmp_path):
    d = tmp_path / ".local" / "share" / "JetBrains" / "Toolbox" / "apps" / "rider"
    d.mkdir(parents=True)
    (d / "build.txt").write_text("RD-262.5000.3\n")
    (f,) = jb(run(tmp_path)[0])
    assert f.severity == Severity.HIGH and "is affected by" in f.title and "2026.2.x (build 262.5000.3)" in f.title
    assert "build.txt" in f.detail


def test_build_txt_only_fix_line_is_uncertain(tmp_path):
    d = tmp_path / "AppData" / "Local" / "Programs" / "Rider"
    d.mkdir(parents=True)
    (d / "build.txt").write_text("RD-263.1000.12")
    (f,) = jb(run(tmp_path)[0])
    assert "may be affected" in f.title and f.severity == Severity.MEDIUM     # one step below high
    assert "can't tell" in f.detail


def test_build_txt_next_year_is_clean(tmp_path):
    d = tmp_path / "AppData" / "Local" / "Programs" / "Rider"
    d.mkdir(parents=True)
    (d / "build.txt").write_text("RD-271.10.2")
    assert jb(run(tmp_path)[0]) == []


def test_unrelated_build_txt_ignored(tmp_path):
    d = tmp_path / "AppData" / "Local" / "Programs" / "SomeTool"
    d.mkdir(parents=True)
    (d / "build.txt").write_text("1.2.3 built on Tuesday")
    fs, st = run(tmp_path)
    assert fs == [] and st["jetbrains_ides"] == 0


# ------------------------------------------------------------------ versions

@pytest.mark.parametrize("version,suffix,expect", [
    ("2026.3", None, "yes"), ("2026.3.0", None, "yes"), ("2026.3.1", None, "yes"), ("2026.3.1.1", None, "yes"),
    ("2026.3.2", None, ""), ("2026.3.2.1", None, ""), ("2026.3.10", None, ""), ("2027.1", None, ""),
    ("2026.2.6", None, "yes"),                           # "before 2026.3.2" has no lower bound
    ("2026.3.1", "EAP", "yes"),                          # EAP of an affected version
    ("2026.3.2", "RC", "maybe"),                         # RC of the fixed version: can't tell
    ("2027.1", "EAP", ""),                               # EAP of a later line
])
def test_rider_version_edges(version, suffix, expect):
    row = next(r for r in jetbrains_data.ADVISORIES if r["id"] == "CVE-2026-152690")
    inst = {"code": "RD", "version": version, "eap": suffix or "", "branch": version[:6], "build": ""}
    assert jetbrains._hit(inst, row) == expect


@pytest.mark.parametrize("version,hit,fix", [
    ("2026.1.5.2", "yes", "2026.1.5.3"), ("2026.1.5.3", "", ""), ("2026.1.6", "", ""),
    ("2026.2.6", "yes", "2026.2.7"), ("2026.2.7", "", ""), ("2026.3.1", "yes", "2026.3.2"), ("2026.3.2", "", ""),
    ("2025.3.4", "yes", "2026.1.5.3"),
])
def test_platform_per_line_fix(version, hit, fix):
    row = next(r for r in jetbrains_data.ADVISORIES if r["id"] == "CVE-2026-152692")
    inst = {"code": "IU", "version": version, "eap": "", "branch": version[:6], "build": ""}
    assert jetbrains._hit(inst, row) == hit
    if hit:
        assert jetbrains._fix_for(inst, row) == fix


def test_fixed_newer_and_other_products(tmp_path):
    apps = tmp_path / "Applications"
    mac_app(apps, "Rider fixed.app", version="2026.3.2", build="263.2000.1")
    mac_app(apps, "Rider new.app", version="2027.1", build="271.10.2")
    mac_app(apps, "Studio.app", name="Android Studio", version="2026.1", code="AI", build="AI-261.1.1")
    mac_app(apps, "Fleet.app", name="Fleet", version="2026.1", code="FL")
    fs, st = run(tmp_path)
    assert jb(fs) == [] and st["jetbrains_ides"] == 4


def test_datagrip_and_idea_rows(tmp_path):
    apps = tmp_path / "Applications"
    mac_app(apps, "DataGrip.app", name="DataGrip", version="2026.3.1", code="DB")
    mac_app(apps, "IntelliJ IDEA.app", name="IntelliJ IDEA", version="2026.2.6", code="IU")
    fs = {Path(f.location).name: f for f in jb(run(tmp_path)[0])}
    dg, idea = fs["DataGrip.app"], fs["IntelliJ IDEA.app"]
    assert "CVE-2026-154229" in dg.detail and "CVE-2026-152692" in dg.detail and dg.severity == Severity.HIGH
    assert "CVE-2026-152690" not in idea.detail and "Upgrade IntelliJ IDEA to 2026.2.7" in idea.remediation


def test_severity_from_bulletin_and_cvss():
    for r in jetbrains_data.ADVISORIES:
        assert r["severity"] in ("low", "medium", "high", "critical") and r["url"] and r["source"] and r["reviewed"]
        if r.get("cvss") is not None:
            assert jetbrains.cvss_severity(r["cvss"]) == r["severity"]
        assert r["id"].replace("-", "").isalnum() and r["quote"].startswith("In JetBrains")


# ------------------------------------------------------------------ repo hook cross-check

def make_repo(root: Path, committed: bool = True) -> Path:
    root.mkdir(parents=True)
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text(json.dumps(
        {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo asca-test"}]}]}}))
    git = root / ".git"
    git.mkdir()
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    if committed:
        rel = b".claude/settings.json"
        entry = b"\x00" * 60 + len(rel).to_bytes(2, "big") + rel + b"\x00" * 2
        (git / "index").write_bytes(b"DIRC" + (2).to_bytes(4, "big") + (1).to_bytes(4, "big") + entry)
    return root


def test_bump_with_committed_claude_hook(tmp_path):
    mac_app(tmp_path / "Applications")
    repo = make_repo(tmp_path / "work" / "app")
    assert jetbrains.committed_claude_hooks([repo]) == [str(repo / ".claude" / "settings.json")]
    (f,) = jb(run(tmp_path, repos=[repo])[0])
    assert f.severity == Severity.CRITICAL and "Raised one step" in f.detail
    assert str(repo / ".claude" / "settings.json") in f.remediation
    (g,) = jb(run(tmp_path)[0])
    assert g.fingerprint == f.fingerprint                  # severity isn't part of the fingerprint


def test_no_bump_for_uncommitted_hook_or_other_ide(tmp_path):
    mac_app(tmp_path / "Applications")
    repo = make_repo(tmp_path / "work" / "app", committed=False)
    (f,) = jb(run(tmp_path, repos=[repo])[0])
    assert f.severity == Severity.HIGH
    other = tmp_path / "h2"
    mac_app(other / "Applications", "IDEA.app", name="IntelliJ IDEA", version="2026.3.1", code="IU")
    repo2 = make_repo(tmp_path / "work" / "app2")
    (g,) = jb(run(other, repos=[repo2])[0])
    assert g.severity == Severity.HIGH                     # MCP debugger CVE doesn't read Claude hooks


def test_cli_end_to_end_bump_and_opt_out(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(fsutil, "HOME_ONLY", fsutil.HOME_ONLY)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    mac_app(home / "Applications")
    repo = make_repo(home / "work" / "app")
    base = ["--home-only", "--no-hermes", "--repos", str(repo), "--format", "none"]
    out = tmp_path / "r" / "asca-report"
    cli.run(base + ["-o", str(out)])
    doc = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
    hits = [f for f in doc["findings"] if f["rule"] == "ide.jetbrains-vulnerable"]
    assert len(hits) == 1 and hits[0]["severity"] == "critical"
    assert doc["stats"]["jetbrains_ides"] == 1
    out2 = tmp_path / "r2" / "asca-report"
    cli.run(base + ["--no-jetbrains", "-o", str(out2)])
    doc2 = json.loads(out2.with_suffix(".json").read_text(encoding="utf-8"))
    assert not [f for f in doc2["findings"] if f["rule"] == "ide.jetbrains-vulnerable"]
    assert "jetbrains_ides" not in doc2["stats"]


# ------------------------------------------------------------------ robustness

def test_malformed_json_is_low_note_and_falls_back(tmp_path):
    d = tmp_path / "AppData" / "Local" / "Programs" / "Rider"
    d.mkdir(parents=True)
    (d / "product-info.json").write_text('{"name": "Rider", "version": ')
    fs, _ = run(tmp_path)
    (n,) = [f for f in fs if f.rule == "scanner.parse-error"]
    assert n.severity == Severity.LOW and jb(fs) == []
    (d / "build.txt").write_text("RD-262.5000.3")
    fs, _ = run(tmp_path)
    assert len(jb(fs)) == 1 and "build.txt was used" in [f for f in fs if f.rule == "scanner.parse-error"][0].detail


@pytest.mark.parametrize("text", ["[]", "null", '{"version": 5}', '{"productCode": "RD"}', "\ufeff"])
def test_odd_json_no_crash(tmp_path, text):
    d = tmp_path / "AppData" / "Local" / "Programs" / "Rider"
    d.mkdir(parents=True)
    (d / "product-info.json").write_text(text, encoding="utf-8")
    fs, _ = run(tmp_path)
    assert jb(fs) == []


def test_unreadable_folder_skipped(tmp_path, monkeypatch):
    mac_app(tmp_path / "Applications")
    blocked = tmp_path / "AppData" / "Local" / "Programs"
    blocked.mkdir(parents=True)
    real = os.scandir

    def deny(p):
        if Path(p) == blocked:
            raise PermissionError(13, "denied", str(p))
        return real(p)
    monkeypatch.setattr(jetbrains.os, "scandir", deny)
    assert len(jb(run(tmp_path)[0])) == 1


def test_walk_budget_reports_info(tmp_path, monkeypatch):
    monkeypatch.setattr(jetbrains, "MAX_DIRS", 3)
    for i in range(6):
        (tmp_path / ".local" / "share" / "JetBrains" / f"d{i}").mkdir(parents=True)
    fs, st = run(tmp_path)
    assert st["jetbrains_walk_truncated"] == 1
    assert [f.severity for f in fs if f.rule == "scanner.budget-exhausted"] == [Severity.INFO]


def test_nothing_executed(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("executed something")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    app = mac_app(tmp_path / "Applications")
    marker = tmp_path / "ran"
    mac_os = app / "Contents" / "MacOS"
    mac_os.mkdir(parents=True)
    (mac_os / "rider").write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    (mac_os / "rider").chmod(0o755)
    assert len(jb(run(tmp_path)[0])) == 1 and not marker.exists()


def test_cli_flag():
    assert cli.build_parser().parse_args(["--no-jetbrains"]).no_jetbrains is True
