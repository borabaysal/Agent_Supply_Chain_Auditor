"""Checks built from the Meta Muse test install (docs/research/meta-muse.md 3b): Muse chat caches in the
session-history scan, the composite macOS grant, Chromium extensions with debugger + nativeMessaging,
native-messaging hosts, and the desktop-agent-app inventory (Team ID read from the code signature).

Fake secrets are assembled at run time so this file passes asca's own scan."""
from __future__ import annotations

import json
import os
import random
import string
import struct
from pathlib import Path

import pytest

from asca import browserext, macapp, sessions, tcc
from asca.inventory import cli as inv_cli
from asca.inventory import collect, diff
from asca.inventory.hashing import Budget, Limits
from asca.model import Severity

from test_tcc import run as tcc_run

_RNG = random.Random(5)      # one generator: a new Random(5) per character gave the same character 36 times
GH = "gh" + "p_" + "".join(_RNG.choice(string.ascii_letters + string.digits) for _ in range(36))
MUSE_EXT = "jnakhhjmpmoohbjgfccbccfoifnmbdjd"
OTHER_IDS = ("peepoimgofiaeppbeoipiemipdgfofhf", "caidcaemelnpopmfhimlhcnnhahccjmd")
CHROME = "Library/Application Support/Google/Chrome"


# ------------------------------------------------------------------ 1. Muse chat caches

def test_muse_transcript_and_conversation_cache_are_scanned(tmp_path):
    home = tmp_path / "home"
    durable = home / "Library/Caches/com.meta.endo/HatchEmbedDurableCache"
    durable.mkdir(parents=True)
    (durable / "chat-main-transcript.json").write_text(json.dumps(
        {"messages": [{"role": "user", "text": f"use this token: GITHUB_TOKEN={GH}"}]}))
    (durable / "avatar-image.json").write_text(json.dumps({"img": "A" * 200}))       # not a transcript: skipped
    conv = home / "Library/Caches/ConversationCache"
    conv.mkdir(parents=True)
    (conv / "hatch-main.json").write_text(json.dumps({"t": f"token {GH}"}))
    (conv / "other-app.json").write_text(json.dumps({"t": "gh" + "p_" + "B" * 36}))    # not Muse's: not read
    roots = sessions.default_roots(home, None, env={})
    stats: dict = {}
    fs = [f for f in sessions.audit(roots, stats) if f.rule == "secret.session-history"]
    assert len(fs) == 1 and fs[0].severity == Severity.HIGH and GH not in json.dumps(fs[0].to_dict())
    assert "chat-main-transcript.json" in fs[0].detail and "hatch-main.json" in fs[0].detail
    assert stats["session_history_files"] == 2


# ------------------------------------------------------------------ 2. composite macOS grant

def test_muse_with_disk_control_and_screen_is_one_high_finding(tmp_path):
    fs, _ = tcc_run(tmp_path, system_rows=[(tcc.FDA, "com.meta.endo", 0, 2, "UNUSED"),
                                           (tcc.ACCESSIBILITY, "com.meta.endo", 0, 2, "UNUSED"),
                                           (tcc.SCREEN, "com.meta.endo", 0, 2, "UNUSED")],
                    user_rows=[(tcc.APPLE_EVENTS, "com.meta.endo", 0, 2, "com.apple.mail")])
    assert [(f.rule, f.severity) for f in fs] == [("host.tcc-agent-full-control", Severity.HIGH)]
    f = fs[0]
    assert f.title.startswith("Meta Muse (agent app)") and "Automation of com.apple.mail" in f.detail
    assert "not something macOS enforces" in f.detail and "Device Control and Data Access" in f.remediation


def test_partial_grants_keep_the_separate_findings(tmp_path):
    fs, _ = tcc_run(tmp_path, system_rows=[(tcc.FDA, "com.meta.endo", 0, 2, "UNUSED"),
                                           (tcc.SCREEN, "com.meta.endo", 0, 2, "UNUSED")],
                    user_rows=[(tcc.APPLE_EVENTS, "com.openai.chat", 0, 2, "com.apple.MobileSMS")])
    got = sorted((f.rule, f.title) for f in fs)
    assert got == [("host.tcc-app-control", "ChatGPT (agent app) can control other apps"),
                   ("host.tcc-full-disk", "Meta Muse (agent app) has Full Disk Access")]


# ------------------------------------------------------------------ 3/4. browser extensions and hosts

def _extension(home: Path, eid: str, perms: list[str], *, name="__MSG_extensionName__", version="2.1.12",
               profile="Default", user_data=CHROME) -> Path:
    d = home / user_data / profile / "Extensions" / eid / f"{version}_0"
    (d / "_locales" / "en").mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({"name": name, "version": version, "default_locale": "en",
                                                 "manifest_version": 3, "permissions": perms}))
    (d / "_locales" / "en" / "messages.json").write_text(json.dumps({"extensionName": {"message": "Muse from Meta"}}))
    (d / "background.js").write_text("chrome.debugger.attach({tabId: 1}, '1.3');\n")
    old = home / user_data / profile / "Extensions" / eid / "1.0.0_0"            # stale version dir: ignored
    old.mkdir()
    (old / "manifest.json").write_text(json.dumps({"name": "old", "version": "1.0.0", "permissions": []}))
    return d


def _bridge(home: Path, origins, *, program: Path | None = None, write_program=True) -> tuple[Path, Path]:
    prog = program or home / "Library/Application Support/Muse/ChromeBridge/host"
    if write_program:
        prog.parent.mkdir(parents=True, exist_ok=True)
        prog.write_text("#!/bin/sh\nexec python3 \"$(dirname \"$0\")/chrome-native-host.py\" \"$@\"\n")
        prog.chmod(0o700)
    nm = home / CHROME / "NativeMessagingHosts"
    nm.mkdir(parents=True, exist_ok=True)
    man = nm / "com.meta.muse.endo.json"
    man.write_text(json.dumps({"name": "com.meta.muse.endo", "type": "stdio", "path": str(prog),
                               "description": "Muse Chrome extension handshake with the Endo app",
                               "allowed_origins": [f"chrome-extension://{i}/" for i in origins]}))
    return man, prog


def _muse_browser(home: Path):
    _extension(home, MUSE_EXT, ["debugger", "tabs", "storage", "nativeMessaging", "sidePanel"])
    _extension(home, "a" * 32, ["storage"], name="Harmless", version="1.0")
    return _bridge(home, [*OTHER_IDS, MUSE_EXT])


def test_muse_extension_and_bridge_findings(tmp_path):
    home = tmp_path / "home"
    man, prog = _muse_browser(home)
    stats: dict = {}
    fs = browserext.audit(home, stats, env={}, system=False)
    rules = sorted((f.rule, f.severity) for f in fs)
    assert rules == [("browser.extension-debugger-native", Severity.MEDIUM), ("browser.nm-host", Severity.INFO),
                     ("browser.nm-host-unknown-origins", Severity.LOW)]
    by = {f.rule: f for f in fs}
    ext = by["browser.extension-debugger-native"]
    assert "Muse from Meta" in ext.title and "2.1.12" in ext.detail and "com.meta.muse.endo" in ext.detail
    assert "host (script)" in by["browser.nm-host"].title and "3 (1 installed" in by["browser.nm-host"].detail
    unk = by["browser.nm-host-unknown-origins"]
    assert "accepts 2 extension(s)" in unk.title and all(i in unk.detail for i in OTHER_IDS)
    assert MUSE_EXT not in unk.detail
    assert stats["browser_extensions"] == 2 and stats["native_messaging_hosts"] == 1


def test_bridge_before_extension_install_and_missing_program(tmp_path):
    home = tmp_path / "home"
    _bridge(home, [MUSE_EXT], program=home / "gone/host", write_program=False)   # app wrote it, then was removed
    fs = browserext.audit(home, {}, env={}, system=False)
    assert sorted(f.rule for f in fs) == ["browser.nm-host", "browser.nm-host-missing",
                                          "browser.nm-host-unknown-origins"]
    assert next(f for f in fs if f.rule == "browser.nm-host").title.endswith("host (missing)")


@pytest.mark.skipif(os.name != "posix", reason="mode bits")
def test_bridge_writable_by_others_is_high(tmp_path):
    home = tmp_path / "home"
    man, prog = _bridge(home, [MUSE_EXT])
    prog.chmod(0o777)
    fs = browserext.audit(home, {}, env={}, system=False)
    w = [f for f in fs if f.rule == "browser.nm-host-writable"]
    assert len(w) == 1 and w[0].severity == Severity.HIGH and "rwxrwxrwx" in w[0].detail


def test_corrupt_manifest_and_no_browsers(tmp_path):
    home = tmp_path / "home"
    assert browserext.audit(home, {}, env={}, system=False) == []
    nm = home / CHROME / "NativeMessagingHosts"
    nm.mkdir(parents=True)
    (nm / "x.json").write_text("{not json")
    [f] = browserext.audit(home, {}, env={}, system=False)
    assert f.rule == "browser.nm-host" and f.severity == Severity.LOW


def test_windows_profiles_come_from_localappdata(tmp_path):
    home, local = tmp_path / "home", tmp_path / "local"
    _extension(local, MUSE_EXT, ["debugger", "nativeMessaging"], user_data="Google/Chrome/User Data",
               profile="Profile 2")
    fs = browserext.audit(home, {}, env={"LOCALAPPDATA": str(local)}, system=False)
    assert [f.rule for f in fs] == ["browser.extension-debugger-native"] and "(Profile 2)" in fs[0].detail


def test_system_host_dirs_follow_the_system_switch(tmp_path, monkeypatch):
    sysdir = tmp_path / "etc-chrome"
    sysdir.mkdir()
    prog = sysdir / "host-bin"                       # a binary-looking program only this user can write
    prog.write_bytes(b"\x7fELF" + b"\0" * 12)
    prog.chmod(0o755)
    (sysdir / "com.example.host.json").write_text(json.dumps({"name": "com.example.host", "path": str(prog),
                                                              "allowed_origins": []}))
    monkeypatch.setattr(browserext, "SYSTEM_NM_DIRS", [("Chrome", str(sysdir))])
    home = tmp_path / "home"
    assert browserext.audit(home, {}, env={}, system=False) == []
    [f] = browserext.audit(home, {}, env={}, system=True)
    assert f.title.startswith("system-wide native-messaging host com.example.host")


# ------------------------------------------------------------------ 5. agent apps: Team ID from the signature

def _code_directory(ident: str, team: str) -> bytes:
    hdr = 88
    ib, tb = ident.encode() + b"\0", team.encode() + b"\0"
    length = hdr + len(ib) + len(tb)
    cd = struct.pack(">IIIIIIIIIBBBBIII", 0xFADE0C02, length, 0x20400, 0, length, hdr, 0, 0, 0, 32, 2, 0, 12, 0, 0,
                     hdr + len(ib))
    return cd + b"\0" * (hdr - len(cd)) + ib + tb


def _macho(ident: str, team: str, fat: bool = False) -> bytes:
    cd = _code_directory(ident, team)
    sig = struct.pack(">III", 0xFADE0CC0, 20 + len(cd), 1) + struct.pack(">II", 0, 20) + cd
    dataoff = 64
    thin = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 16, 0, 0)
    thin += struct.pack("<IIII", 0x1D, 16, dataoff, len(sig))
    thin += b"\0" * (dataoff - len(thin)) + sig
    if not fat:
        return thin
    return struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 0x0100000C, 0, 4096, len(thin), 14) + \
        b"\0" * (4096 - 28) + thin


def _app(apps: Path, bundle_id: str, version: str, build: str, team: str, *, fat=False) -> Path:
    import plistlib
    b = apps / "Muse.app"
    (b / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
    with (b / "Contents" / "Info.plist").open("wb") as fh:
        plistlib.dump({"CFBundleIdentifier": bundle_id, "CFBundleName": "Muse",
                       "CFBundleShortVersionString": version, "CFBundleVersion": build}, fh)
    (b / "Contents" / "MacOS" / "Muse").write_bytes(_macho(bundle_id, team, fat))
    return b


@pytest.mark.parametrize("fat", [False, True])
def test_team_id_is_read_from_thin_and_universal_binaries(tmp_path, fat):
    _app(tmp_path, "com.meta.endo", "14.1", "1124369063", "V9WTTPBFK9", fat=fat)
    [a] = macapp.agent_apps([tmp_path])
    assert (a.bundle_id, a.version, a.signature.team_id, a.signature.identifier) == (
        "com.meta.endo", "14.1 (1124369063)", "V9WTTPBFK9", "com.meta.endo")
    assert len(a.signature.cd_sha256) == 64 and not a.signature.error


def test_unsigned_or_garbage_binary_never_raises(tmp_path):
    b = _app(tmp_path, "com.meta.endo", "14.1", "1", "X")
    (b / "Contents/MacOS/Muse").write_bytes(b"\xcf\xfa\xed\xfe" + b"\xff" * 40)
    [a] = macapp.agent_apps([tmp_path])
    assert a.signature.team_id == "" and a.signature.error


REAL_MUSE = Path("/opt/data/work/muse/app/Muse Installer/Muse.app")


@pytest.mark.skipif(not REAL_MUSE.exists(), reason="real Muse 14.1 bundle only on the research host")
def test_real_muse_bundle_matches_codesign():
    a = macapp.read_app(REAL_MUSE)
    assert (a.signature.team_id, a.signature.identifier) == ("V9WTTPBFK9", "com.meta.endo")   # codesign -dv in VM


# ------------------------------------------------------------------ inventory: new kinds

@pytest.fixture
def inv(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    state = tmp_path / "state"

    def run():
        inv_cli.run(["--dir", str(state), "--home", str(home), "--no-hermes", "--format", "none"])
        return json.loads((state / "inventory-latest.json").read_text())

    return home, run


def _kinds(rep):
    return {(f["rule"], f["severity"]) for f in rep["findings"] if not f["suppressed"]}


def test_inventory_learns_new_kinds_silently_then_alerts_on_changes(inv):
    home, run = inv
    _muse_browser(home)
    _app(home / "Applications", "com.meta.endo", "14.1", "1124369063", "V9WTTPBFK9")
    rep = run()
    items = {(i["kind"], i["id"]): i for i in rep["items"]}
    assert items[("browser-extension", MUSE_EXT)]["note"].startswith("permissions: debugger + nativeMessaging")
    assert items[("browser-extension", MUSE_EXT)]["version"] == "2.1.12"
    assert items[("native-messaging-host", "com.meta.muse.endo")]["policy"] == "bridge"
    app = items[("agent-app", "com.meta.endo")]
    assert (app["publisher"], app["publisher_name"], app["version"]) == ("V9WTTPBFK9", "Meta Platforms, Inc.",
                                                                          "14.1 (1124369063)")
    assert _kinds(run()) == set()                                                   # learned
    man = home / CHROME / "NativeMessagingHosts" / "com.meta.muse.endo.json"
    m = json.loads(man.read_text())
    m["allowed_origins"].append("chrome-extension://" + "b" * 32 + "/")
    man.write_text(json.dumps(m))
    _app(home / "Applications", "com.meta.endo", "14.1", "1124369063", "ABCDE12345")     # re-signed by someone else
    got = _kinds(run())
    assert ("inventory.bridge-changed", "medium") in got and ("inventory.publisher-changed", "high") in got


def test_inventory_first_kind_learning_does_not_hide_later_new_extensions(inv):
    home, run = inv
    _extension(home, "a" * 32, ["storage"], name="Harmless", version="1.0")
    run()
    _extension(home, MUSE_EXT, ["debugger", "nativeMessaging"])
    assert ("inventory.new", "medium") in _kinds(run())


def test_collect_direct_with_explicit_app_dirs(tmp_path):
    _app(tmp_path / "apps", "com.openai.chat", "1.2", "1.2", "TEAMX")
    out = collect.Collected()
    collect.agent_apps(out, [tmp_path / "apps"])
    [it] = out.items
    assert (it.kind, it.name, it.publisher, it.version) == ("agent-app", "ChatGPT", "TEAMX", "1.2")
    assert diff.diff({}, out.items, approved=set()) == []           # first run with agent-app items: learn
