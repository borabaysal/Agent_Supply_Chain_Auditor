"""host.tcc-orphan-grant and the "agents on this host" section."""
import json
import plistlib
from pathlib import Path

from asca import browserext, cli, discovery, report, tcc
from asca.model import Report
from asca.model import Finding, Severity

from test_tcc import db

FDA, AX, SCREEN = tcc.FDA, tcc.ACCESSIBILITY, tcc.SCREEN


def app(root: Path, name: str, bundle_id: str, version: str = "1.0", nested: str | None = None) -> Path:
    b = root / f"{name}.app"
    if nested:
        b = b / "Contents" / "Library" / "LoginItems" / f"{nested}.app"
    (b / "Contents").mkdir(parents=True, exist_ok=True)
    with (b / "Contents" / "Info.plist").open("wb") as fh:
        plistlib.dump({"CFBundleIdentifier": bundle_id, "CFBundleShortVersionString": version,
                       "CFBundleExecutable": name}, fh)
    return b


def run(tmp_path, rows, roots):
    sysdb = db(tmp_path / "sys/TCC.db", rows)
    home = tmp_path / "home"
    db(home / "Library/Application Support/com.apple.TCC/TCC.db", [])
    stats = {}
    fs = tcc.audit(stats, home=home, system_db=sysdb, mdm_plist=tmp_path / "none.plist", force=True,
                   app_roots=roots)
    return fs, stats


MUSE = [(FDA, "com.meta.endo", 0, 2, ""), (AX, "com.meta.endo", 0, 2, ""), (SCREEN, "com.meta.endo", 0, 2, "")]


def test_uninstalled_muse_is_an_orphan_not_full_control(tmp_path):
    apps = tmp_path / "Applications"
    apps.mkdir()
    fs, stats = run(tmp_path, MUSE, [apps])
    assert [f.rule for f in fs] == ["host.tcc-orphan-grant"]
    f = fs[0]
    assert f.severity == Severity.MEDIUM and "Meta Muse is no longer installed" in f.title
    assert "Accessibility, Full Disk Access, Screen Recording" in f.title
    assert "tccutil reset All com.meta.endo" in f.remediation and stats["tcc_orphan_grants"] == 1


def test_installed_muse_still_gets_full_control(tmp_path):
    apps = tmp_path / "Applications"
    app(apps, "Muse", "com.meta.endo")
    fs, _ = run(tmp_path, MUSE, [apps])
    assert [f.rule for f in fs] == ["host.tcc-agent-full-control"]


def test_nested_helpers_count_as_installed_and_apple_is_skipped(tmp_path):
    apps = tmp_path / "Applications"
    app(apps, "Docker", "com.docker.docker", nested="Docker Helper")
    (apps / "Docker.app/Contents/Library/LoginItems/Docker Helper.app/Contents/Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "com.docker.helper"}))
    rows = [(FDA, "com.docker.helper", 0, 2, ""), (FDA, "com.apple.Terminal", 0, 2, ""),
            (FDA, "com.example.gone", 0, 2, ""), (FDA, str(tmp_path / "gone/node"), 1, 2, "")]
    fs, _ = run(tmp_path, rows, [apps])
    orphans = sorted((f.subject, f.severity) for f in fs if f.rule == "host.tcc-orphan-grant")
    assert orphans == [(f"tcc:orphan:{tmp_path / 'gone/node'}", Severity.LOW),
                       ("tcc:orphan:com.example.gone", Severity.LOW)]
    # Terminal is Apple's and installed by definition: still the normal finding
    assert any(f.rule == "host.tcc-full-disk" and "Terminal" in f.title for f in fs)


def test_walk_cap_reports_nothing(tmp_path, monkeypatch):
    apps = tmp_path / "Applications"
    for i in range(5):
        (apps / f"d{i}").mkdir(parents=True)
    monkeypatch.setattr(tcc, "MAX_DIRS", 3)
    fs, stats = run(tmp_path, MUSE, [apps])
    assert not any(f.rule == "host.tcc-orphan-grant" for f in fs)
    assert "skipped" in stats["tcc_orphan_check"]


# ------------------------------------------------------------------ discovery

def test_discovery_rows_and_vulnerability_counts(tmp_path):
    home = tmp_path / "home"
    app(home / "Applications", "Muse", "com.meta.endo", version="14.1")
    app(home / "Applications", "Claude", "com.anthropic.claudefordesktop", version="1.0.0")
    installs = [{"agent": "claude-code", "version": "2.1.100", "where": "/npm/claude-code/package.json"},
                {"agent": "claude-desktop", "version": "1.0.0", "where": "/Applications/Claude.app"}]
    rows = discovery.collect(home, hermes_install="/opt/hermes", hermes_version="0.23.2", installs=installs)
    assert [(r["name"], r["version"], r["kind"]) for r in rows] == [
        ("Hermes Agent", "0.23.2", "agent"), ("Claude Code", "2.1.100", "CLI"),
        ("Claude Desktop", "1.0.0", "desktop app"), ("Meta Muse", "14.1", "desktop app")]
    f = Finding(rule="agent.vulnerable-version", category="integrity", severity=Severity.HIGH,
                title="Claude Code 2.1.100 is affected by 3 known vulnerabilities (2 high, 1 low)",
                location="/npm/claude-code/package.json", subject="claude-code@2.1.100:abcd1234")
    h = Finding(rule="agent.vulnerable-version", category="integrity", severity=Severity.CRITICAL,
                title="Hermes Agent 0.23.2 is affected by CVE-2026-1", location="x", subject="CVE-2026-1")
    discovery.annotate(rows, [f, h])
    assert rows[0]["known_vulnerabilities"] == 1 and rows[0]["worst"] == "critical"
    assert rows[1]["known_vulnerabilities"] == 3 and rows[1]["worst"] == "high"
    assert rows[2]["known_vulnerabilities"] == 0
    text = "\n".join(discovery.text_lines(rows))
    assert "⚠️ Claude Code 2.1.100 (CLI): 3 known vulnerabilities (worst: high)" in text
    assert "✅ Meta Muse 14.1 (desktop app): no known vulnerabilities" in text
    md = "\n".join(discovery.markdown(rows))
    assert "## Agents on this host" in md and "| Meta Muse | 14.1 | desktop app |" in md


def test_discovery_none_found(tmp_path):
    rows = discovery.collect(tmp_path, installs=[])
    assert rows == [] and discovery.text_lines(rows) == ["  agents on this host: none found"]
    assert "No coding agents or agent apps found" in "\n".join(discovery.markdown(rows))


def test_every_run_shows_the_section(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(discovery.agentvers, "installed",
                        lambda home=None, **k: [{"agent": "codex", "version": "0.150.0", "where": "/c"}])
    out = tmp_path / "r.json"
    base = ["--no-hermes", "--no-client-configs", "--no-global-git", "--no-session-history",
            "--no-stray-instructions", "--no-agent-config", "--no-python-startup", "--no-docker-daemon",
            "--no-agent-versions", "-o", str(out)]
    cli.run(base)
    assert "Codex CLI 0.150.0 (CLI): no known vulnerabilities" in capsys.readouterr().out
    assert "| Codex CLI | 0.150.0 | CLI |" in out.with_suffix(".md").read_text(encoding="utf-8")
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["agents"][0]["name"] == "Codex CLI" and rep["agents"][0]["version"] == "0.150.0"


# ------------------------------------------------------------------ browser bridge left by an uninstalled app

def _muse_bridge(home: Path, origins=("jnakhhjmpmoohbjgfccbccfoifnmbdjd",)) -> Path:
    chrome = home / "Library/Application Support/Google/Chrome"
    (chrome / "Default").mkdir(parents=True)
    bridge = home / "Library/Application Support/Muse/ChromeBridge"
    bridge.mkdir(parents=True)
    host = bridge / "host"
    host.write_text("#!/bin/sh\nexec /usr/bin/python3 \"$(dirname \"$0\")/chrome-native-host.py\"\n")
    host.chmod(0o700)
    nm = chrome / "NativeMessagingHosts"
    nm.mkdir()
    man = nm / "com.meta.muse.endo.json"
    man.write_text(json.dumps({"name": "com.meta.muse.endo", "path": str(host), "type": "stdio",
                               "allowed_origins": [f"chrome-extension://{o}/" for o in origins]}))
    man.chmod(0o644)
    return man


def test_muse_bridge_after_uninstall_is_an_orphan(tmp_path):
    home = tmp_path / "home"
    (home / "Applications").mkdir(parents=True)              # an Applications folder, but no Muse in it
    _muse_bridge(home)
    fs = browserext.audit(home, {}, env={}, system=False)
    orphan = [f for f in fs if f.rule == "browser.nm-host-orphan"]
    assert len(orphan) == 1 and orphan[0].severity == Severity.MEDIUM      # its extension id isn't installed
    assert "Meta Muse (com.meta.endo)" in orphan[0].detail and "ChromeBridge" in orphan[0].remediation
    assert not any(f.rule == "browser.nm-host-missing" for f in fs)        # the program is still there


def test_muse_bridge_with_app_installed_is_not_an_orphan(tmp_path):
    home = tmp_path / "home"
    app(home / "Applications", "Muse", "com.meta.endo")
    _muse_bridge(home)
    assert not any(f.rule == "browser.nm-host-orphan" for f in browserext.audit(home, {}, env={}, system=False))


def test_no_applications_folder_means_no_orphan_claims(tmp_path):
    home = tmp_path / "home"
    _muse_bridge(home)                                       # Linux-like: nowhere to look for apps
    assert not any(f.rule == "browser.nm-host-orphan" for f in browserext.audit(home, {}, env={}, system=False))


def test_script_naming_a_deleted_app_is_an_orphan(tmp_path):
    home = tmp_path / "home"
    (home / "Applications").mkdir(parents=True)
    chrome = home / "Library/Application Support/Google/Chrome"
    (chrome / "NativeMessagingHosts").mkdir(parents=True)
    prog = home / "Library/Application Support/Acme/host.sh"
    prog.parent.mkdir(parents=True)
    prog.write_text('#!/bin/sh\nexec "$HOME/Applications/Acme Agent.app/Contents/MacOS/acme" --native "$@"\n')
    prog.chmod(0o700)
    (chrome / "NativeMessagingHosts/com.acme.agent.json").write_text(json.dumps(
        {"name": "com.acme.agent", "path": str(prog), "type": "stdio", "allowed_origins": []}))
    fs = [f for f in browserext.audit(home, {}, env={}, system=False) if f.rule == "browser.nm-host-orphan"]
    assert len(fs) == 1 and fs[0].severity == Severity.LOW and "Acme Agent" in fs[0].detail


# ------------------------------------------------------------------ Telegram

def test_telegram_includes_agents():
    rows = [{"name": "Hermes Agent", "version": "0.23.4", "known_vulnerabilities": 0},
            {"name": "Claude Code", "version": "2.1.128", "known_vulnerabilities": 6}]
    rep = Report(targets={"host_audit": True}, discovery=rows)
    txt = report.telegram_text(rep, host="h", report_path=None)
    assert "🤖 Agents: Hermes Agent 0.23.4 ✅ · Claude Code 2.1.128 ⚠️ 6" in txt
    assert "🤖 Agents: none found" in report.telegram_text(Report(targets={"host_audit": True}), host="h",
                                                          report_path=None)
    assert "Agents" not in report.telegram_text(Report(targets={}), host="h", report_path=None)   # other tools


def test_demo_lists_the_planted_agent(tmp_path):
    from asca import demo
    r = demo.run_demo(tmp_path)
    assert "agents on this host:" in r["audit_text"]
    assert "Claude Code 2.1.128 (CLI): 6 known vulnerabilities (worst: high)" in r["audit_text"]
