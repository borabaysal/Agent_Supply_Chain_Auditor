"""host.digger: the rogue ScreenConnect client and Digger's folders, registry names, shortcut and tasks (Windows),
read without running anything. Indicator strings are assembled at run time (Unit 42, CL-CRI-1313)."""
import hashlib
import struct
from pathlib import Path

import pytest

from asca import digger, hostmalware
from asca.model import Severity

# Unit 42's names, split so this file isn't itself a match for IOC scanners
CACHE_ID = "C6133" + "A08"
HELPER_DIR = "A26D" + "12EF"
RUN_VALUE = "WindowsCache" + "Manager"
SVC_A = "14.16." + "27012.6"
SVC_B = "14.38." + "33135.0"
SC = "Screen" + "Connect"
TASK_A = "MS_" + "DefOff"
TASK_B = "Windows Security " + "Policy"
STARTUP = ("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
BLOB = b"harmless test bytes, not a sample"


def _run(tmp_path, env=None, registry=None, windows=False):
    return digger.audit(tmp_path / "home", env=env or {}, registry=registry or {}, windows=windows)


def _cache(base: Path, *files: str) -> Path:
    d = base.joinpath("Microsoft", "Windows", "Caches", CACHE_ID)
    d.mkdir(parents=True)
    for f in files:
        (d / f).write_bytes(BLOB)
    return d


def _lnk(target: str, args: str = "") -> bytes:
    """Minimal shell link: header + LinkInfo (local base path, unicode) + ARGUMENTS (as in test_autostart_system)."""
    flags = 0x02 | 0x20 | 0x80
    hdr = struct.pack("<I16sIIQQQIiIH", 0x4C, b"\x01\x14\x02" + b"\x00" * 5 + b"\xc0" + b"\x00" * 6 + b"\x46",
                      flags, 0, 0, 0, 0, 0, 0, 1, 0) + b"\x00" * 10
    vol = struct.pack("<IIII", 0x11, 3, 0, 0x10) + b"\x00"
    ansi = target.encode("latin-1") + b"\x00"
    uni = target.encode("utf-16-le") + b"\x00\x00"
    hsize = 0x24
    base_off = hsize + len(vol)
    suffix_off = base_off + len(ansi)
    ubase_off = suffix_off + 1
    body = vol + ansi + b"\x00" + uni + b"\x00\x00"
    info = struct.pack("<IIIIIIIII", hsize + len(body), hsize, 1, hsize, base_off, 0, suffix_off, ubase_off,
                       ubase_off + len(uni)) + body
    return hdr + info + struct.pack("<H", len(args)) + args.encode("utf-16-le")


# ------------------------------------------------------------------ rogue ScreenConnect folder
@pytest.mark.parametrize("year", ["2015", "2017", "2019", "2022"])
def test_screenconnect_in_fake_vc_folder_is_critical(tmp_path, year):
    d = tmp_path / "PF86" / f"Microsoft Visual C++ {year}"
    d.mkdir(parents=True)
    for n in (f"{SC}.ClientService.exe", f"{SC}.Core.dll", "readme.txt"):
        (d / n).write_bytes(BLOB)
    fs = _run(tmp_path, env={"ProgramFiles(x86)": str(tmp_path / "PF86")})
    assert [(f.rule, f.severity, Path(f.location).parts[-1]) for f in fs] == \
        [("host.digger", Severity.CRITICAL, f"Microsoft Visual C++ {year}")]
    assert f"`{SC}.ClientService.exe`" in fs[0].detail and "readme" not in fs[0].detail


def test_vc_folder_without_screenconnect_or_other_year_is_quiet(tmp_path):
    pf = tmp_path / "PF86"
    (pf / "Microsoft Visual C++ 2017").mkdir(parents=True)
    (pf / "Microsoft Visual C++ 2017" / "vcruntime140.dll").write_bytes(BLOB)
    (pf / "Microsoft Visual C++ 2013").mkdir(parents=True)
    (pf / "Microsoft Visual C++ 2013" / f"{SC}.ClientService.exe").write_bytes(BLOB)   # not a published year
    (pf / f"{SC} Client (abc)").mkdir()                                              # a normal install
    assert _run(tmp_path, env={"ProgramFiles(x86)": str(pf)}) == []


def test_system_folders_need_env_or_windows(tmp_path):
    d = tmp_path / "PF86" / "Microsoft Visual C++ 2017"
    d.mkdir(parents=True)
    (d / f"{SC}.ClientService.exe").write_bytes(BLOB)
    assert _run(tmp_path) == []          # not Windows and no ProgramFiles(x86): nothing system-wide is read


# ------------------------------------------------------------------ Digger's folder and tools
@pytest.mark.parametrize("where,label", [(("home", "AppData", "Roaming"), "%AppData%"),
                                         (("home", "AppData", "Local"), "%LocalAppData%")])
def test_cache_folder_in_home(tmp_path, where, label):
    _cache(tmp_path.joinpath(*where), "ClrBase1AE9.exe", "wsc.ps1")
    fs = _run(tmp_path)
    assert [(f.severity, f.title) for f in fs] == \
        [(Severity.CRITICAL, f"Digger install folder: {label}\\Microsoft\\Windows\\Caches\\{CACHE_ID}")]
    assert "`ClrBase1AE9.exe`" in fs[0].detail and "kill-switch" in fs[0].remediation
    assert "Claude Code" in fs[0].remediation and "Cursor" in fs[0].remediation


def test_cache_folder_in_programdata_and_helpers(tmp_path):
    pd = tmp_path / "PD"
    _cache(pd)
    (pd / HELPER_DIR).mkdir()
    (pd / HELPER_DIR / "ccv.exe").write_bytes(BLOB)
    (pd / HELPER_DIR / "mzcv.exe").write_bytes(BLOB)
    fs = _run(tmp_path, env={"ProgramData": str(pd)})
    assert sorted((f.severity, f.subject) for f in fs) == [
        (Severity.CRITICAL, "digger:cache:%ProgramData%"), (Severity.CRITICAL, "digger:helpers:ccv.exe,mzcv.exe")]


def test_other_cache_folders_are_quiet(tmp_path):
    caches = tmp_path / "home" / "AppData" / "Local" / "Microsoft" / "Windows" / "Caches"
    caches.mkdir(parents=True)
    (caches / "cversions.1.db").write_bytes(BLOB)
    (caches / "{AFBF9F1A-8EE8-4C77-AF34-C647E37CA0D9}.1.ver0x0000000000000001.db").write_bytes(BLOB)
    pd = tmp_path / "PD"
    (pd / HELPER_DIR).mkdir(parents=True)
    (pd / HELPER_DIR / "other.exe").write_bytes(BLOB)
    assert _run(tmp_path, env={"ProgramData": str(pd)}) == []


# ------------------------------------------------------------------ registry
def test_services(tmp_path):
    fs = _run(tmp_path, registry={"services": {SVC_A: True, SVC_B: False, "Spooler": False}})
    assert [(f.severity, f.location) for f in fs] == [
        (Severity.CRITICAL, f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{SVC_A}"),
        (Severity.CRITICAL, f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{SVC_B}")]
    assert "ImagePath names" in fs[0].detail and "ImagePath names" not in fs[1].detail


def test_run_value_by_name_and_by_target(tmp_path):
    hkcu = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    hklm = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    secret_cmd = "powershell -enc " + "QQBCAEMA" * 20
    run = [(hkcu, RUN_VALUE, secret_cmd),
           (hklm, "Updater", r'"C:\ProgramData\Microsoft\Windows\Caches' + "\\" + CACHE_ID + r'\x1.exe"'),
           (hkcu, "OneDrive", r'"C:\Users\u\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'),
           (hkcu, "Other", r"C:\Tools\Caches" + "\\" + CACHE_ID + r"x\y.exe")]
    fs = _run(tmp_path, registry={"run": run})
    assert sorted((f.severity, f.subject) for f in fs) == [
        (Severity.CRITICAL, f"digger:run:HKCU:{RUN_VALUE}"), (Severity.CRITICAL, "digger:run:HKLM:Updater")]
    for f in fs:
        assert secret_cmd not in f.title + f.detail + f.remediation    # the command is never printed
    named = next(f for f in fs if f.subject.endswith(RUN_VALUE))
    assert f"({len(secret_cmd)} characters)" in named.detail and "encoded PowerShell" in named.detail


def test_registry_is_read_only_on_windows(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(digger, "read_registry", lambda: called.append(1) or {"services": {SVC_A: False}})
    audit = digger.audit.__wrapped__                 # conftest turns registry=None into {}
    assert audit(tmp_path, env={}, registry=None, windows=False) == [] and called == []
    fs = audit(tmp_path, env={}, registry=None, windows=True)
    assert called == [1] and [f.subject for f in fs] == [f"digger:service:{SVC_A}"]


def test_read_registry_with_a_fake_winreg(monkeypatch):
    """read_registry opens only the two service keys by name and looks only at ImagePath."""
    import sys
    import types
    from asca import autostart
    opened = []

    class Key:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def open_key(root, path):
        opened.append(path)
        if path.endswith(SVC_A):
            return Key(path)
        raise OSError("missing")

    def query(k, name):
        assert name == "ImagePath"
        return ('"C:\\Program Files (x86)\\Microsoft Visual C++ 2017\\' + SC + '.ClientService.exe" ?e=Access', 2)

    fake = types.SimpleNamespace(HKEY_LOCAL_MACHINE=2, OpenKey=open_key, QueryValueEx=query)
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.setattr(autostart, "read_run_keys", lambda: [("HKCU\\x\\Run", RUN_VALUE, "cmd")])
    reg = digger.read_registry()
    assert reg == {"services": {SVC_A: True}, "run": [("HKCU\\x\\Run", RUN_VALUE, "cmd")]}
    assert opened == ["SYSTEM\\CurrentControlSet\\Services\\" + SVC_A, "SYSTEM\\CurrentControlSet\\Services\\" + SVC_B]


def test_registry_error_means_no_registry_findings(tmp_path, monkeypatch):
    def boom():
        raise ImportError("no winreg")
    monkeypatch.setattr(digger, "read_registry", boom)
    assert digger.audit.__wrapped__(tmp_path, env={}, registry=None, windows=True) == []


# ------------------------------------------------------------------ Startup shortcut
def test_startup_shortcut_into_cache_folder(tmp_path):
    st = tmp_path.joinpath("home", "AppData", "Roaming", *STARTUP)
    st.mkdir(parents=True)
    target = r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Caches" + "\\" + CACHE_ID + r"\ClrBase1AE9.exe"
    (st / "Windows Host.lnk").write_bytes(_lnk(target))
    (st / "Notes.lnk").write_bytes(_lnk(r"C:\Program Files\Notes\notes.exe"))
    (st / "broken.lnk").write_bytes(b"not a link")
    (st / "desktop.ini").write_bytes(b"[.ShellClassInfo]")
    fs = _run(tmp_path)
    assert [(f.severity, f.title) for f in fs] == [(Severity.CRITICAL, "Digger Startup shortcut: Windows Host.lnk")]
    assert "`ClrBase1AE9.exe`" in fs[0].detail


def test_all_users_startup_via_args(tmp_path):
    pd = tmp_path / "PD"
    st = pd.joinpath(*STARTUP)
    st.mkdir(parents=True)
    arg = r'-w hidden -File "C:\ProgramData\Microsoft\Windows\Caches' + "\\" + CACHE_ID + r'\wsc.ps1"'
    (st / "policy.lnk").write_bytes(_lnk(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", arg))
    fs = _run(tmp_path, env={"ProgramData": str(pd)})
    assert [f.subject for f in fs] == ["digger:startup:policy.lnk"]


# ------------------------------------------------------------------ tasks
def test_tasks_only_on_windows(tmp_path):
    tasks = tmp_path / "Win" / "System32" / "Tasks"
    tasks.mkdir(parents=True)
    (tasks / TASK_A).write_text("<Task/>", encoding="utf-8")
    (tasks / TASK_B).write_text("<Task/>", encoding="utf-8")
    (tasks / "GoogleUpdateTaskMachineCore").write_text("<Task/>", encoding="utf-8")
    env = {"SystemRoot": str(tmp_path / "Win")}
    fs = _run(tmp_path, env=env, windows=True, registry={"services": {}, "run": []})
    assert sorted((f.severity, f.subject) for f in fs) == [
        (Severity.HIGH, f"digger:task:{TASK_A}"), (Severity.HIGH, f"digger:task:{TASK_B}")]
    assert _run(tmp_path, env=env, windows=False) == []


# ------------------------------------------------------------------ shared tables, CLI, isolation
def test_published_hashes_are_in_known_malware(tmp_path):
    fam = [d for d, v in hostmalware.KNOWN.items() if v[0] == hostmalware.DIGGER]
    assert len(fam) == 8 and all(hostmalware.KNOWN[d][2] == digger.UNIT42 for d in fam)
    assert hostmalware.ADVICE[hostmalware.DIGGER] == digger.FIX
    # the legitimate Microsoft-signed bootstrapper Unit 42 lists (renamed lure) must never be flagged
    assert ("f0b332ed4ff4f4dde04cf7463b6aba23" + "d8cd3198bd763a627c5c196c2d775760") not in hostmalware.KNOWN


def test_hash_match_through_known_malware(tmp_path, monkeypatch):
    home = tmp_path / "h"
    tmpd = home / "AppData" / "Local" / "Temp"
    tmpd.mkdir(parents=True)
    (tmpd / "run.ps1").write_bytes(BLOB)
    monkeypatch.setitem(hostmalware.KNOWN, hashlib.sha256(BLOB).hexdigest(),
                        (hostmalware.DIGGER, "PowerShell script run.ps1", digger.UNIT42))
    fs = hostmalware.audit(home, [], {}, env={})
    assert [f.title for f in fs] == ["Known Digger malware file (PowerShell script run.ps1): file in the temp folder"]
    assert "asca kill-switch" in fs[0].remediation


def test_clean_home_is_quiet(tmp_path):
    (tmp_path / "home" / "AppData" / "Roaming" / "Microsoft" / "Windows").mkdir(parents=True)
    assert _run(tmp_path) == []


def test_conftest_isolates_the_host(tmp_path):
    assert digger.audit(tmp_path) == []          # conftest: env={}, registry={}, windows=False


def test_cli_switch_and_home_only(tmp_path, monkeypatch):
    from asca import cli, fsutil
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    _cache(home / "AppData" / "Local")
    calls = []
    real = digger.audit
    monkeypatch.setattr(digger, "audit", lambda *a, **k: calls.append(k) or real(*a, **k))
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--format", "json", "-o", str(out)])
    assert calls and calls[0] == {"env": {}, "registry": {}, "windows": False}
    import json
    rules = [f["rule"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]]
    assert rules.count("host.digger") == 1        # the home folder is still checked under --home-only
    calls.clear()
    cli.run(["--home-only", "--no-digger", "--format", "json", "-o", str(out)])
    assert calls == []
