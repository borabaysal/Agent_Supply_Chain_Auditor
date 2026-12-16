"""The Mops bot on Windows (``host.mops-bot``): was it installed here, and should the agent logins count as stolen?
Read-only: files are hashed, registry values are listed (only the first two bytes of a binary value are looked at),
nothing is run.

Mops (Socket 7 Dec 2026; AIR Security's TrojanPony skill kits 26 Nov; Huntress' GTA VI lures; STEALINT; f4n6) is a
Windows backdoor whose stealer plugin copies the whole ``%USERPROFILE%\\.claude``, ``.codex`` and ``.gemini`` folders
(Socket). Every write-up gives the same footprint:

| What | Where | Severity |
|---|---|---|
| any ``.exe`` in the fake folder ``%ProgramData%\\Windows\\Microsoft`` (the real ``RuntimeBroker.exe`` lives in System32; builds use ``RuntimeBroker.exe``, ``RuntimeBrokerA.exe`` and, in one sample, ``dwm.exe``, so every exe there counts) | file | critical (a published hash says "confirmed") |
| plugin DLLs stored as ``<name>_<version>_chunk_<n>`` binary values starting with ``MZ`` | ``HKCU\\Software\\WinRAR\\Libs`` | critical |
| other values under that key (WinRAR itself documents no ``Libs`` subkey) | same | high |
| the saved C2 host | ``HKCU\\Software\\Microsoft\\EventSystem``, value ``System`` (the key alone is normal Windows) | critical with a known Mops host, else high |
| its scheduled tasks (``SvcRestartTaskWindowsLogins`` …), when the task file is visible | ``%SystemRoot%\\System32\\Tasks`` | high |

The bot and stealer hashes are also added to ``host.known-malware``, so a copy in the temp folder or started by a
Run key is caught there. Standard users usually can't see ``System32\\Tasks``, so missing tasks prove nothing.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from .model import Finding, Severity

RULE = "host.mops-bot"
SOCKET = "https://socket.dev/blog/github-mops-stealer"
AIR = "https://www.air.security/blog-posts/trojanpony"
HUNTRESS = "https://www.huntress.com/blog/gta-vi-malware-2"
STEALINT = "https://blog.stealint.com/articles/mops-stealer-redhive/"
F4N6 = ("https://f4n6.co.uk/six-gates-to-the-bot-patching-a-fake-libcurl-dll-loaders-anti-vm-checks-and-emulating-"
        "its-websocket-c2/")
FAMILY = "Mops"
# sha256 -> (what, source), copied from each write-up's IOC list
HASHES: dict[str, tuple[str, str]] = {
    "9cfbc29f6d8e2487da7a477186963b8c1074b506e1251902c00b87f027af6b3a": ("Mops bot (payload_resource.exe)", SOCKET),
    "83923ae73da008cd76e3691a1c69e8214651c9cf43e2eee556f6226ca7df751b": ("Mops stealer plugin 1.0.2", SOCKET),
    "97c6e8a58c8ca86af979fa64a516a09cdc48c6dd61fc9dd027c4af715165fb66": ("Mops bot (RuntimeBroker.exe)", STEALINT),
    "9651824ed3d16bb543762a1aa5498d7fde278567c001605d0a32c2db0125cfb3": ("Mops stealer module 1.0.2", STEALINT),
    "97bfd8a0a504f37a0527b11a378384eac6126d7afb7f5305fbf2363f5e9d614b": ("Mops bot 1.0.0 (stage 2)", F4N6),
    "bbe9c46885ad9515f383f8df2346e778c272876153e137bc18f9d92e4145d2de": ("fake lcurl.dll loader (stage 1)", F4N6),
    "d4d962763d643a2d2e1228cdd3740d6ba6b18d90ce0e0152fa7e406637753fd4": ("Mops bot (RuntimeBroker.exe, GTA VI lure)",
                                                                         HUNTRESS),
    "05d9eb20548298c6663a3bf323a099325ad0312318983fa04dfc819cd0268bd8": ("Mops bot (dat-<hex>.exe)", HUNTRESS),
    "586171ff2e021d64a58d0764fe1ec7b5a0677a1839d0b1319f679328c35b6857": ("fake libcurl.dll loader", HUNTRESS),
}
C2 = re.compile(r"(?i)(?:^|[./@])(?:mops\.to|moooooooooooops\.cv|mopsikimilie\.cc|mopsteam\.cc|"
                r"(?:lav|ini){6}\.duckdns\.org)(?::\d+)?$")
TASKS = [r"Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins",
         r"Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate",
         r"Microsoft\Windows\EDP\ScheduledDef",
         r"Microsoft\Location\MicrosoftUpdaterMachineCore"]
MAX_EXE = 50
MAX_BYTES = 64 * 1024 * 1024


def _sha256(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def read_registry() -> dict:
    """{"libs": [(value name, first two bytes)] or None when the key is missing, "c2": str or None}. Windows only."""
    import winreg  # type: ignore
    out: dict = {"libs": None, "c2": None}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\WinRAR\Libs") as k:
            vals = []
            for i in range(10_000):
                try:
                    name, val, _typ = winreg.EnumValue(k, i)
                except OSError:
                    break
                head = bytes(val[:2]) if isinstance(val, (bytes, bytearray)) else b""
                vals.append((str(name), head))
            out["libs"] = vals
    except OSError:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\EventSystem") as k:
            val = winreg.QueryValueEx(k, "System")[0]
            out["c2"] = str(val)[:200]
    except OSError:
        pass
    return out


def _advice(home: Path) -> str:
    return ("Treat the machine as compromised: disconnect it, keep evidence, then rebuild it from a known-good image. "
            "Mops' stealer copies the whole .claude, .codex and .gemini folders, so assume those logins and every key "
            "in them are stolen and revoke them from a clean device: `asca kill-switch \"Claude Code\"`, `asca "
            "kill-switch codex` and `asca kill-switch gemini` list what to revoke (or `asca kill-switch --all`). Also "
            "rotate browser sessions, saved passwords and crypto wallets (it ships browser and wallet plugins).")


def audit(home: Path, stats: dict, *, env: dict | None = None, registry: dict | None = None,
          windows: bool | None = None) -> list[Finding]:
    """registry: read_registry()'s shape for tests; None reads the real registry on Windows. windows=None means
    os.name == 'nt'; the file checks run wherever %ProgramData% is set (tests point it at a temp folder)."""
    env = dict(os.environ) if env is None else env
    windows = (os.name == "nt") if windows is None else windows
    out: list[Finding] = []
    pd = env.get("ProgramData") or env.get("PROGRAMDATA") or (r"C:\ProgramData" if windows else "")
    hashed = 0
    if pd:
        folder = Path(pd) / "Windows" / "Microsoft"
        try:
            exes = sorted((p for p in folder.iterdir() if p.suffix.lower() == ".exe" and p.is_file()),
                          key=lambda p: (p.name.lower(), p.name))[:MAX_EXE]     # same order on every OS
        except OSError:
            exes = []
        for p in exes:
            digest = _sha256(p)
            hashed += 1
            known = HASHES.get(digest or "")
            out.append(Finding(
                rule=RULE, category="host", severity=Severity.CRITICAL,
                title=(f"Mops bot installed: {p.name} in {folder}" + (f" ({known[0]})" if known else "")),
                location=str(p), subject=f"{p.name}:{digest or 'unhashed'}",
                detail=((f"sha256 {digest} matches {known[0]} ({known[1]}). " if known else
                         (f"sha256 {digest}. " if digest else ""))
                        + f"`{folder}` isn't a Windows folder (Windows uses ProgramData\\Microsoft\\Windows); every "
                        f"Mops write-up installs the bot there as RuntimeBroker.exe or RuntimeBrokerA.exe, and one "
                        f"build as dwm.exe ({SOCKET}; {AIR}; {HUNTRESS})."),
                remediation=_advice(home)))
    reg = registry
    if reg is None and windows:
        try:
            reg = read_registry()
        except Exception:                    # noqa: BLE001 - no winreg, or a registry error: no registry findings
            reg = None
    reg = reg or {}
    libs = reg.get("libs")
    if libs:
        chunks = [n for n, head in libs if "_chunk_" in n or "_tempchunk_" in n or head == b"MZ"]
        sev = Severity.CRITICAL if chunks else Severity.HIGH
        out.append(Finding(
            rule=RULE, category="host", severity=sev,
            title=(f"Mops plugin DLLs stored in the registry: {len(chunks)} value(s) under HKCU\\Software\\WinRAR\\Libs"
                   if chunks else "HKCU\\Software\\WinRAR\\Libs has values (where Mops stores its plugins)"),
            location=r"HKCU\Software\WinRAR\Libs", subject=f"winrar-libs:{len(libs)}",
            detail=((f"Value names such as `{chunks[0]}`: Mops splits each plugin DLL (browser, wallet, stealer) into "
                     f"`<name>_<version>_chunk_<n>` binary values starting with the `MZ` of a Windows executable "
                     f"({SOCKET}; {HUNTRESS}). " if chunks else
                     f"{len(libs)} value(s) there. WinRAR's own registry settings have no `Libs` subkey (its help lists "
                     f"Policy, Paths, General, Interface, ArcHistory, DialogEditHistory, Profiles), so check what wrote "
                     f"them. ")
                    + "Only value names and the first two bytes were read."),
            remediation=_advice(home) if chunks else (
                "Export the key (`reg export HKCU\\Software\\WinRAR\\Libs libs.reg`) and look at it before deleting "
                "anything; if the values hold executables, follow the Mops steps: " + _advice(home))))
    c2 = reg.get("c2")
    if c2 is not None:
        host = c2.strip().split("/")[0]
        known = bool(C2.search(host))
        out.append(Finding(
            rule=RULE, category="host", severity=Severity.CRITICAL if known else Severity.HIGH,
            title=("Mops' saved C2 host is in the registry: " + (host if known else
                   "HKCU\\Software\\Microsoft\\EventSystem has a value named System")),
            location=r"HKCU\Software\Microsoft\EventSystem", subject="eventsystem:System",
            detail=(f"The bot saves its last working command server in this value before falling back to its built-in "
                    f"host ({HUNTRESS}; {AIR})."
                    + (" The value names a published Mops host." if known else
                       f" The value isn't a published Mops host ({len(c2)} characters, not shown); the EventSystem key "
                       f"itself is normal on Windows, a value named System isn't.")),
            remediation=_advice(home)))
    if windows:
        sysroot = env.get("SystemRoot") or env.get("SYSTEMROOT") or r"C:\Windows"
        for t in TASKS:
            p = Path(sysroot, "System32", "Tasks", *t.split("\\"))
            try:
                present = p.is_file()
            except OSError:
                present = False
            if present:
                out.append(Finding(
                    rule=RULE, category="host", severity=Severity.HIGH,
                    title=f"Scheduled task \\{t} exists (a Mops persistence task)",
                    location=str(p), subject=f"task:{t}",
                    detail=f"Huntress and AIR list this task name for the Mops bot ({HUNTRESS}). Only its name was checked.",
                    remediation=_advice(home)))
    stats["mops_files_hashed"] = hashed
    return out
