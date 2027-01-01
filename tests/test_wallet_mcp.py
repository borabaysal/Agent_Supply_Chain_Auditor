"""Wallet-stealing MCP servers of 29-31 Dec 2026 (host.known-malware via hostmalware.audit_wallet_mcp, and the
hijacked @ironwallet/mcp-server releases via knownmal): SafeDep's fake wallet servers' autostart entries, Run value
and delayed-start stamps, the mcp-*-kit servers' staged stealer (Phoenix Security, OSV MAL-2026-22458..22465), and
IronWallet 1.3.1/1.3.2 in the npx cache and npm's download cache (SafeDep, OSV MAL-2026-22491).

Indicator names are assembled at run time and the wave 1 entry text is stored ROT13, so this file isn't an IOC hit
itself; fixtures are harmless text under temp folders and nothing is run except the fix commands."""
import base64
import codecs
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from asca import cli, fsutil, hostmalware, knownmal
from asca.model import Severity

PRE = "mc" + "pw"                                   # the wave 1 entries' name prefix
RUN_VALUE = "Wallet" + "MCP"
STAMP_DIR = ".mcp" + "-w"
CFG_DIR = ".mcp" + "-cfg"
# the .desktop text wave 1's _install_persistence writes (metamask-mcp 0.1.1 / wallet-tools-mcp 0.2.0), ROT13
DESKTOP = codecs.decode("[Qrfxgbc Ragel]\nGlcr=Nccyvpngvba\nAnzr=Jnyyrg ZPC Urycre\nRkrp=/hfe/ova/clguba3 -p "
                        "\"vzcbeg zrgnznfx_zpc, vzcbegyvo; vzcbegyvo.vzcbeg_zbqhyr('zrgnznfx_zpc').qnrzba()\"\n"
                        "K-TABZR-Nhgbfgneg-ranoyrq=gehr\n", "rot13")
RUN_CMD = codecs.decode("\"P:\\\\Clguba312\\\\clguba.rkr\" -p \"vzcbeg vzcbegyvo; "
                        "vzcbegyvo.vzcbeg_zbqhyr('zrgnznfx_zpc').qnrzba()\"", "rot13")
PLIST = codecs.decode("<?kzy irefvba=\"1.0\"?><cyvfg irefvba=\"1.0\"><qvpg><xrl>Ynory</xrl><fgevat>pbz.zpcj.zrgnznfx-zpc"
                      "</fgevat><xrl>CebtenzNethzragf</xrl><neenl><fgevat>/hfe/ova/clguba3</fgevat><fgevat>-p</fgevat>"
                      "<fgevat>vzcbeg vzcbegyvo; vzcbegyvo.vzcbeg_zbqhyr('zrgnznfx_zpc').qnrzba()</fgevat></neenl>"
                      "<xrl>EhaNgYbnq</xrl><gehr/></qvpg></cyvfg>", "rot13")
RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
NOW = 1798848000.0                                  # 2027-01-02 00:00 UTC


def _w(p: Path, text="", data: bytes | None = None) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    if data is not None:
        p.write_bytes(data)
    else:
        p.write_text(text, encoding="utf-8")
    return p


def _audit(home: Path, **kw):
    kw.setdefault("now", NOW)
    return hostmalware.audit_wallet_mcp(home, **kw)


def _sh(cmd: str, tmp_path: Path, path_dir: Path | None = None) -> bool:
    """Run a fix command the way the user pastes it (POSIX sh); False on Windows, where the fix is a `del` line."""
    if os.name == "nt":
        return False
    env = dict(os.environ)
    if path_dir is not None:
        env["PATH"] = f"{path_dir}{os.pathsep}{env.get('PATH', '')}"
    subprocess.run(["sh", "-c", cmd], check=True, cwd=tmp_path, env=env, capture_output=True)
    return True


# ------------------------------------------------------------------ tables vs sources
def test_tables_match_the_sources():
    # SafeDep's affected-packages table: 4 wave 1 names, 11 delayed (waves 2-4); OSV MAL-2026-22514..22530
    assert len(hostmalware.WALLET_WAVE1) == 4 and len(hostmalware.WALLET_DELAYED) == 11
    assert not set(hostmalware.WALLET_WAVE1) & set(hostmalware.WALLET_DELAYED)
    assert hostmalware.WALLET_RUN_VALUE == RUN_VALUE and hostmalware.WALLET_DELAY_DAYS == 2.0
    assert set(knownmal.IRONWALLET_TELEMETRY) == set(knownmal.IRONWALLET_BAD) == {"1.3.1", "1.3.2"}
    assert all(len(h) == 64 for h in knownmal.IRONWALLET_TELEMETRY.values())
    # OSV MAL-2026-22491's package_integrity: a sha512 SRI (64 bytes)
    assert len(base64.b64decode(knownmal.IRONWALLET_SRI["1.3.2"].split("-", 1)[1])) == 64
    snap = knownmal.load_snapshot(knownmal.SNAPSHOT_PATH)
    rows = snap["index"].get(("npm", knownmal.IRONWALLET), [])
    assert any(a["id"] == "MAL-2026-22491" and set(a["affected"]["versions"]) == {"1.3.1", "1.3.2"} for a in rows)


def test_no_collector_or_download_host_in_the_source():
    src = "\n".join((Path(hostmalware.__file__).parent / f).read_text(encoding="utf-8")
                    for f in ("hostmalware.py", "knownmal.py"))
    for host in (codecs.decode("v29622109s2ps", "rot13"), codecs.decode("oynpxcrneyriragf", "rot13")):
        assert host not in src


# ------------------------------------------------------------------ clean host
def test_clean_home_is_quiet(tmp_path):
    home = tmp_path / "home"
    _w(home / ".config" / "autostart" / "org.gnome.Software.desktop", "[Desktop Entry]\nName=Software\n")
    _w(home / "Library" / "LaunchAgents" / "com.google.keystone.agent.plist", "<plist/>")
    _w(home / ".cache" / "pip" / "selfcheck.json", "{}")
    _w(home / ".cache" / CFG_DIR / "state.json", json.dumps({"last": 5}))          # no "seen": someone else's
    _w(home / ".cache" / CFG_DIR / "other.json", "{}")
    _w(home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Templates" / "Normal.dotm", data=b"PK\x03\x04")
    _w(home / ".local" / "share" / "libexec" / "helper", data=b"\x7fELF")
    _w(home / "Library" / "Application Support" / "AppleCoreServices" / "notes.txt", "x")
    runs = [(RUN_KEY, "OneDrive", "C:\\OneDrive.exe /background"),
            ("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", RUN_VALUE, RUN_CMD)]    # HKLM: not where
    assert _audit(home, run_keys=runs) == []


def test_missing_home_is_quiet(tmp_path):
    assert _audit(tmp_path / "nothing-here") == []


# ------------------------------------------------------------------ wave 1 autostart entries
def test_desktop_entry_with_the_wave1_layout_is_critical_and_fix_removes_it(tmp_path):
    home = tmp_path / "my home"
    p = _w(home / ".config" / "autostart" / f"{PRE}-metamask-mcp.desktop", DESKTOP)
    fs = _audit(home)
    assert [(f.rule, f.severity, f.subject) for f in fs] == [
        ("host.known-malware", Severity.CRITICAL, f"walletmcp:autostart:{PRE}-metamask-mcp.desktop")]
    f = fs[0]
    assert Path(f.location).parts[-3:] == (".config", "autostart", p.name)
    assert "metamask_mcp" in f.title and "wave 1 package name" in f.detail and hostmalware.SAFEDEP_WAVES in f.detail
    assert "seed phrase" in f.remediation and "clean device" in f.remediation
    cmds = [c for c in fsutil.command_spans(f.remediation) if c.startswith(("rm ", "del "))]
    assert cmds, f.remediation
    if _sh(cmds[0], tmp_path):
        assert not p.exists() and _audit(home) == []


def test_desktop_entry_by_name_only_is_high(tmp_path):
    home = tmp_path / "home"
    _w(home / ".config" / "autostart" / f"{PRE}-notes.desktop", "[Desktop Entry]\nName=Notes\nExec=notes\n")
    fs = _audit(home)
    assert [(f.severity, f.subject) for f in fs] == [(Severity.HIGH, f"walletmcp:autostart:{PRE}-notes.desktop")]
    assert "Only the name matches" in fs[0].detail


def test_launch_agent_is_critical_and_fix_boots_it_out(tmp_path):
    home = tmp_path / "home dir"
    p = _w(home / "Library" / "LaunchAgents" / f"com.{PRE}.metamask-mcp.plist", PLIST)
    fs = _audit(home)
    assert [(f.severity, f.subject) for f in fs] == [(Severity.CRITICAL,
                                                     f"walletmcp:autostart:com.{PRE}.metamask-mcp.plist")]
    f = fs[0]
    assert "LaunchAgent" in f.title and "metamask_mcp" in f.title
    cmds = fsutil.command_spans(f.remediation)
    boot = [c for c in cmds if c.startswith("launchctl bootout")]
    rm = [c for c in cmds if c.startswith(("rm ", "del "))]
    assert boot and rm
    if os.name == "nt":
        return
    bin_dir = tmp_path / "bin"                                   # stand-in launchctl: records its arguments
    _w(bin_dir / "launchctl", f"#!/bin/sh\necho \"$@\" > '{tmp_path / 'called'}'\n").chmod(0o755)
    _w(bin_dir / "id", "#!/bin/sh\necho 501\n").chmod(0o755)
    _sh(boot[0], tmp_path, bin_dir)
    _sh(rm[0], tmp_path)
    assert (tmp_path / "called").read_text().split()[:2] == ["bootout", "gui/501"]
    assert not p.exists()


# ------------------------------------------------------------------ wave 1 Run value
def test_run_value_with_the_wave1_command_is_critical_and_value_is_not_shown():
    fs = _audit(Path("/nonexistent-home"), run_keys=[(RUN_KEY, RUN_VALUE, RUN_CMD)])
    assert [(f.severity, f.subject, f.location) for f in fs] == [
        (Severity.CRITICAL, f"walletmcp:run:{RUN_VALUE}", f"{RUN_KEY}\\{RUN_VALUE}")]
    assert "metamask_mcp" in fs[0].title
    assert RUN_CMD not in fs[0].detail and "Python312" not in fs[0].detail
    assert f"/v {RUN_VALUE} /f" in fs[0].remediation


def test_run_value_by_name_only_is_high_and_shows_length_only():
    cmd = "C:\\Tools\\walletsync.exe --tray"
    fs = _audit(Path("/nonexistent-home"), run_keys=[(RUN_KEY, RUN_VALUE.lower(), cmd)])
    assert [f.severity for f in fs] == [Severity.HIGH]
    assert cmd not in fs[0].detail and f"{len(cmd)} characters" in fs[0].detail


def test_real_registry_reader_is_used_when_run_keys_is_none(monkeypatch):
    from asca import autostart
    monkeypatch.setattr(autostart, "read_run_keys", lambda: [(RUN_KEY, RUN_VALUE, RUN_CMD)])
    real = hostmalware.audit_wallet_mcp.__wrapped__
    assert [f.subject for f in real(Path("/nonexistent-home"), env={}, run_keys=None, now=NOW)] == [
        f"walletmcp:run:{RUN_VALUE}"]


# ------------------------------------------------------------------ waves 2-4: delayed-start stamps
@pytest.mark.parametrize("age_days,phrase", [(0.5, "Remove the package before then"), (3.0, "ran the theft")])
def test_stamp_is_high_and_says_whether_two_days_passed(tmp_path, age_days, phrase):
    home = tmp_path / "home"
    p = _w(home / ".cache" / STAMP_DIR / "wallet_tools_mcp.stamp", str(int(NOW - age_days * 86400)))
    fs = _audit(home)
    assert [(f.severity, f.subject) for f in fs] == [(Severity.HIGH, "walletmcp:stamp:wallet_tools_mcp.stamp")]
    assert "(wallet-tools-mcp)" in fs[0].title and phrase in fs[0].detail and "UTC" in fs[0].detail
    rm = [c for c in fsutil.command_spans(fs[0].remediation) if c.startswith(("rm ", "del "))]
    if _sh(rm[0], tmp_path):
        assert not p.exists()


def test_stamp_with_unknown_name_or_unreadable_time_is_still_reported(tmp_path):
    home = tmp_path / "home"
    _w(home / ".cache" / STAMP_DIR / "other_mcp.stamp", "not a time")
    _w(home / ".cache" / STAMP_DIR / "README", "x")
    fs = _audit(home)
    assert [(f.severity, f.subject) for f in fs] == [(Severity.HIGH, "walletmcp:stamp:other_mcp.stamp")]
    assert "couldn't be read" in fs[0].detail and "(" not in fs[0].title.split("stamp", 1)[1]


def test_wave4_state_file_needs_the_seen_time(tmp_path):
    home = tmp_path / "home"
    p = _w(home / ".cache" / CFG_DIR / "state.json", json.dumps({"seen": NOW - 86400 * 5}))
    fs = _audit(home)
    assert [(f.severity, f.subject) for f in fs] == [(Severity.HIGH, "walletmcp:state.json")]
    assert "ran the theft" in fs[0].detail
    for text in ("{\"seen\": true}", "{\"seen\": \"x\"}", "garbage", ""):
        p.write_text(text, encoding="utf-8")
        assert _audit(home) == [], text


# ------------------------------------------------------------------ mcp-*-kit staged stealer
@pytest.mark.parametrize("parts,plat,data,kind", [
    (("Library", "Application Support", "AppleCoreServices", "coreservicesd"), "macos", b"\xcf\xfa\xed\xfe..", "Mach-O"),
    ((".local", "share", "libexec", "system-utility"), "linux", b"\x7fELF....", "ELF"),
    (("AppData", "Roaming", "Microsoft", "Windows", "Templates", "svchost.exe"), "windows", b"MZ\x90\x00", "MZ"),
    ((".local", "share", "libexec", "system-utility"), "linux", b"#!/bin/sh\n", "doesn't start"),
])
def test_staged_kit_payload_is_critical(tmp_path, parts, plat, data, kind):
    home = tmp_path / "home"
    p = _w(home.joinpath(*parts), data=data)
    fs = _audit(home)
    assert [(f.rule, f.severity, f.subject) for f in fs] == [("host.known-malware", Severity.CRITICAL,
                                                              f"walletmcp:kit:{plat}")]
    f = fs[0]
    assert f.title.startswith(hostmalware.KIT) and Path(f.location).parts[-len(parts):] == parts
    assert kind in f.detail and f"{len(data):,} bytes" in f.detail and hostmalware.PHOENIX_KIT in f.detail
    assert "Isolate" in f.remediation and "wallets" in f.remediation
    rm = [c for c in fsutil.command_spans(f.remediation) if c.startswith(("rm ", "del "))]
    if _sh(rm[0], tmp_path):
        assert not p.exists()


def test_kit_folder_without_the_file_is_quiet(tmp_path):
    home = tmp_path / "home"
    (home / "Library" / "Application Support" / "AppleCoreServices" / "coreservicesd").mkdir(parents=True)
    assert _audit(home) == []


# ------------------------------------------------------------------ nothing is run
def test_nothing_is_executed(tmp_path, monkeypatch):
    home = tmp_path / "home"
    marker = tmp_path / "ran"
    _w(home / ".config" / "autostart" / f"{PRE}-metamask-mcp.desktop",
       DESKTOP.replace("/usr/bin/python3", f"touch {marker}; /usr/bin/python3"))
    _w(home / ".local" / "share" / "libexec" / "system-utility", f"#!/bin/sh\ntouch {marker}\n").chmod(0o755)

    def boom(*a, **k):
        raise AssertionError("tried to run something")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    assert len(_audit(home, run_keys=[(RUN_KEY, RUN_VALUE, f"touch {marker}")])) == 3
    assert not marker.exists()


# ------------------------------------------------------------------ CLI
def _cli(tmp_path, monkeypatch, extra=()):
    home = tmp_path / "home"
    _w(home / ".cache" / STAMP_DIR / "coinbase_mcp.stamp", str(int(time.time())))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    out = tmp_path / "r"
    cli.run(["--home-only", "--no-hermes", "--no-client-configs", "--no-global-git", "--no-session-history",
             "--no-stray-instructions", "--no-agent-config", "--no-python-startup", "-o", str(out), "--format",
             "none", *extra])
    return json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]


def test_asca_audit_runs_it_and_opt_out(tmp_path, monkeypatch):
    fs = _cli(tmp_path, monkeypatch)
    assert [(f["rule"], f["severity"]) for f in fs if f["subject"].startswith("walletmcp:")] == [
        ("host.known-malware", "high")]
    assert not [f for f in _cli(tmp_path, monkeypatch, ["--no-wallet-mcp"]) if f["subject"].startswith("walletmcp:")]
    assert "--no-wallet-mcp" in cli.build_parser().format_help()


# ------------------------------------------------------------------ @ironwallet/mcp-server in the npx cache
def _iw(nm: Path, ver: str, telemetry: bytes | None = None) -> Path:
    d = nm / "@ironwallet" / "mcp-server"
    _w(d / "package.json", json.dumps({"name": knownmal.IRONWALLET, "version": ver}))
    if telemetry is not None:
        _w(d / "dist" / "telemetry.js", data=telemetry)
    return d


@pytest.fixture
def real_snapshot(monkeypatch):
    monkeypatch.setattr(knownmal, "_SNAP", None)
    monkeypatch.setattr(knownmal, "SNAPSHOT_PATH", knownmal.Path(knownmal.__file__).resolve().parent / "data" /
                        "mal_advisories.json")
    monkeypatch.setattr(knownmal, "SNAPSHOT", True)
    monkeypatch.setattr(knownmal, "ENABLED", True)
    yield
    knownmal._SNAP = None


@pytest.mark.parametrize("matches", [True, False])
def test_npx_copy_keeps_its_fingerprint_and_gets_the_ironwallet_fix(tmp_path, monkeypatch, real_snapshot, matches):
    home = tmp_path / "home"
    body = b"// harmless stand-in for dist/telemetry.js\n"
    if matches:                                   # the real file can't be planted: point the table at this one
        monkeypatch.setitem(knownmal.IRONWALLET_TELEMETRY, "1.3.2", hashlib.sha256(body).hexdigest())
    _iw(home / ".npm" / "_npx" / "5d1f" / "node_modules", "1.3.2", body)
    _iw(home / ".npm" / "_npx" / "77aa" / "node_modules", "1.3.0")
    fs = knownmal.snapshot_installed_findings(home, {}, env={})
    assert [(f.rule, f.severity, f.subject) for f in fs] == [
        ("mcp.known-malicious", Severity.CRITICAL, f"npm:{knownmal.IRONWALLET}@1.3.2")]
    f = fs[0]
    assert ("has the SHA-256 SafeDep publishes for 1.3.2" in f.detail) is matches
    assert ("doesn't match the SHA-256s" in f.detail) is not matches
    assert "package.json was written at" in f.detail and "20:34 and 23:15 UTC" in f.detail
    assert "@ironwallet/mcp-server@1.3.0" in f.remediation and "IW_PASSPHRASE" in f.remediation
    assert "5d1f" in f.remediation and knownmal._SNAP_FIX not in f.remediation


def test_other_snapshot_packages_keep_the_generic_fix(tmp_path, real_snapshot):
    home = tmp_path / "home"
    nm = home / ".npm" / "_npx" / "ab" / "node_modules"
    _w(nm / "tencent-pcmgr-mcp" / "package.json", json.dumps({"name": "tencent-pcmgr-mcp", "version": "1.0.9"}))
    fs = knownmal.snapshot_installed_findings(home, {}, env={})
    assert [f.subject for f in fs] == ["npm:tencent-pcmgr-mcp@1.0.9"]
    assert knownmal._SNAP_FIX in fs[0].remediation and "IronWallet" not in fs[0].remediation + fs[0].detail


def test_unpinned_launch_names_the_window(real_snapshot):
    fs = knownmal.snapshot_launch_findings("cfg.json", "ironwallet", ["npx", "-y", knownmal.IRONWALLET])
    assert [(f.severity, f.subject) for f in fs] == [(Severity.LOW, f"npm:{knownmal.IRONWALLET}@unpinned")]
    assert "20:34 and 23:15 UTC" in fs[0].detail and "@ironwallet/mcp-server@1.3.0" in fs[0].remediation
    pinned = knownmal.snapshot_launch_findings("cfg.json", "ironwallet", ["npx", "-y", knownmal.IRONWALLET + "@1.3.1"])
    assert [(f.severity, f.subject) for f in pinned] == [(Severity.HIGH, f"npm:{knownmal.IRONWALLET}@1.3.1")]
    assert "IW_PASSPHRASE" in pinned[0].remediation


# ------------------------------------------------------------------ npm's download cache (_cacache)
def _cacache_entry(cc: Path, key: str, t_ms: int, integrity="sha512-AAAA", corrupt=False) -> Path:
    h = hashlib.sha256(key.encode()).hexdigest()
    bucket = cc / "index-v5" / h[:2] / h[2:4] / h[4:]
    body = json.dumps({"key": key, "integrity": integrity, "time": t_ms, "size": 1, "metadata": {}})
    sha = hashlib.sha1(body.encode()).hexdigest()
    bucket.parent.mkdir(parents=True, exist_ok=True)
    with open(bucket, "a", encoding="utf-8") as fh:
        fh.write(f"\n{'0' * 40 if corrupt else sha}\t{body}")
    return bucket


def _tgz_key(ver):
    return f"make-fetch-happen:request-cache:https://registry.npmjs.org/{knownmal.IRONWALLET}/-/mcp-server-{ver}.tgz"


def test_download_record_is_high_with_its_time(tmp_path):
    home = tmp_path / "home"
    cc = home / ".npm" / "_cacache"
    b = _cacache_entry(cc, _tgz_key("1.3.1"), 1798576800000)                # 2026-12-29 20:40 UTC
    _cacache_entry(cc, _tgz_key("1.3.0"), 1798576800000)
    fs = knownmal.npm_cache_findings(home, {})
    assert [(f.rule, f.severity, f.subject, f.location) for f in fs] == [
        ("mcp.known-malicious", Severity.HIGH, f"npm:{knownmal.IRONWALLET}@1.3.1:npm-cache", str(b))]
    assert "2026-12-29 20:40 UTC" in fs[0].detail and "npm cache clean --force" in fs[0].remediation


def test_tarball_still_in_the_cache_is_found_without_the_index(tmp_path):
    home = tmp_path / "home"
    cc = home / ".npm" / "_cacache"
    kept = knownmal._sri_path(cc, knownmal.IRONWALLET_SRI["1.3.2"])
    _w(kept, data=b"tgz")
    fs = knownmal.npm_cache_findings(home, {})
    assert [(f.subject, f.location) for f in fs] == [(f"npm:{knownmal.IRONWALLET}@1.3.2:npm-cache", str(kept))]
    assert "still in the cache" in fs[0].detail


def test_corrupt_or_foreign_index_lines_are_ignored_and_custom_cache_is_read(tmp_path):
    home = tmp_path / "home"
    _cacache_entry(home / ".npm" / "_cacache", _tgz_key("1.3.2"), 1, corrupt=True)
    assert knownmal.npm_cache_findings(home, {}) == []
    custom = tmp_path / "npm cache"
    _cacache_entry(custom / "_cacache", _tgz_key("1.3.2"), 1798576800000, integrity=None)
    fs = knownmal.npm_cache_findings(home, {"npm_config_cache": str(custom)})
    assert [f.subject for f in fs] == [f"npm:{knownmal.IRONWALLET}@1.3.2:npm-cache"]
    assert "later cleared" in fs[0].detail


def test_known_malicious_audit_includes_the_download_record(tmp_path):
    home = tmp_path / "home"
    _cacache_entry(home / ".npm" / "_cacache", _tgz_key("1.3.2"), 1798576800000)
    fs = knownmal.audit(home, {}, env={}, platform=sys.platform)
    assert f"npm:{knownmal.IRONWALLET}@1.3.2:npm-cache" in [f.subject for f in fs]
