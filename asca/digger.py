"""Digger and its rogue ScreenConnect client on Windows (``host.digger``): was it installed here, and should the
Claude Code and Cursor logins count as stolen? Read-only: folder and file names, registry key and value names,
and the target of Startup-folder shortcuts (the part ``asca.autostart`` already reads). Nothing is run or hashed.

Source: Unit 42, "Abuse With RMMs: The Needle in a Haystack" (Rem Dudas, Sun Obziler, 28 Dec 2026),
https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/ . Cluster CL-CRI-1313: fake download sites for ~40
utilities install a genuine ScreenConnect client pointed at the operator's relays, disguised as a Visual C++ runtime;
the operator then pushes PowerShell that turns Defender off and starts Digger, a mining RAT that also collects
Claude Code's ``.credentials.json``, Cursor's ``cursorAuth/`` values in ``state.vscdb``, browser cookies and Discord
tokens. Every indicator below is from the post's Table 2 ("Host artifacts from CL-CRI-1313 activity") and its
Appendix A:

| What | Where | Severity |
|---|---|---|
| ``ScreenConnect.*`` files in a fake runtime folder | ``C:\\Program Files (x86)\\Microsoft Visual C++ 20{15,17,19,22}\\`` | critical |
| the ScreenConnect service under a Visual C++ version number | ``HKLM\\SYSTEM\\CurrentControlSet\\Services\\14.16.27012.6`` / ``14.38.33135.0`` | critical |
| Digger's install folder | ``\\Microsoft\\Windows\\Caches\\C6133A08\\`` under ``%ProgramData%``, ``%AppData%`` or ``%LocalAppData%`` | critical |
| Digger's cookie tools ``ccv.exe`` / ``mzcv.exe`` | ``%ProgramData%\\A26D12EF\\`` | critical |
| the Run value ``WindowsCacheManager`` (encoded PowerShell), or any Run value that starts something in Digger's folder | ``HKLM``/``HKCU\\...\\CurrentVersion\\Run`` | critical |
| a Startup-folder shortcut that starts something in Digger's folder (Unit 42 doesn't name the shortcut) | user and all-users Startup folders | critical |
| the scheduled tasks ``MS_DefOff`` and ``Windows Security Policy``, when the task file is visible | ``%SystemRoot%\\System32\\Tasks`` | high |

Digger's per-host copies (``[a-z0-9]{5}.exe`` with random bytes appended) and the one-time ``WU_<8 hex>`` task
(deleted after it runs) can't be matched by name; the published hashes are in ``host.known-malware``, which hashes
the programs Run values and Startup items start and the scripts in the temp folder.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .model import Finding, Severity

RULE = "host.digger"
UNIT42 = "https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/"
FAMILY = "Digger"
VC_YEARS = ("2015", "2017", "2019", "2022")          # Table 2: Microsoft Visual C++ 20{15,17,19,22}
SC_PREFIX = "screenconnect."                          # ScreenConnect.*
SERVICES = ("14.16.27012.6", "14.38.33135.0")
SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
RUN_VALUE = "WindowsCacheManager"
CACHE = ("Microsoft", "Windows", "Caches", "C6133A08")
CACHE_REF = re.compile(r"(?i)(?:^|[\\/])Caches[\\/]C6133A08(?:[\\/]|$|\")")
HELPER_DIR = "A26D12EF"
HELPERS = ("ccv.exe", "mzcv.exe")
TASKS = ("MS_DefOff", "Windows Security Policy")
STARTUP = Path("Microsoft") / "Windows" / "Start Menu" / "Programs" / "Startup"
MAX_NAMES = 500                                       # entries listed per folder
MAX_LNK = 1 << 20                                     # larger .lnk files aren't read


def read_registry() -> dict:
    """{"services": {name: ImagePath names ScreenConnect (bool)}, "run": [(key, value name, command)]}. Windows only:
    the two service keys are opened by name (only ImagePath is looked at, and only for the word ScreenConnect)."""
    import winreg  # type: ignore
    from . import autostart
    services: dict[str, bool] = {}
    for name in SERVICES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY + "\\" + name) as k:
                try:
                    image = str(winreg.QueryValueEx(k, "ImagePath")[0])
                except OSError:
                    image = ""
                services[name] = "screenconnect" in image.lower()
        except OSError:
            continue
    return {"services": services, "run": autostart.read_run_keys()}


def _names(d: Path) -> list[str]:
    try:
        with os.scandir(d) as it:
            out = []
            for e in it:
                out.append(e.name)
                if len(out) >= MAX_NAMES:
                    break
            return sorted(out, key=lambda n: (n.lower(), n))
    except OSError:                       # absent or unreadable: say nothing rather than guess
        return []


def _isdir(p: Path) -> bool:
    try:
        return p.is_dir()
    except OSError:
        return False


def _uniq(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    seen: set[str] = set()
    for p in paths:
        k = str(p).lower()
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


FIX = ("Treat the machine as compromised: disconnect it, keep evidence, then rebuild it from a known-good image "
       "(the rogue ScreenConnect client gives the operator remote control, and its scripts switch Defender off). "
       "Unit 42 found code in Digger that collects Claude Code's `.credentials.json` login and Cursor's `cursorAuth` "
       "values, browser cookies and Discord tokens, so assume those logins are stolen and revoke them from a clean "
       "device: `asca kill-switch \"Claude Code\"` and `asca kill-switch Cursor` list what to revoke (or "
       "`asca kill-switch --all`). Also sign out of browser sessions and Discord everywhere.")


def _advice() -> str:
    return FIX


def _f(sev: Severity, title: str, location: str, subject: str, detail: str) -> Finding:
    return Finding(rule=RULE, category="malicious-install", severity=sev, title=title, location=location,
                   subject=f"digger:{subject}", detail=f"{detail} Source: Unit 42, {UNIT42}",
                   remediation=_advice())


def _startup_hits(d: Path) -> list[tuple[Path, str]]:
    """(shortcut, where it points) for .lnk files in a Startup folder whose target or arguments name Digger's folder."""
    from .autostart import parse_lnk
    out = []
    for name in _names(d):
        if not name.lower().endswith(".lnk"):
            continue
        p = d / name
        try:
            if not p.is_file() or p.stat().st_size > MAX_LNK:
                continue
            target, args = parse_lnk(p.read_bytes())
        except OSError:
            continue
        if CACHE_REF.search(target) or CACHE_REF.search(args):
            out.append((p, target))
    return out


def audit(home: Path, *, env: dict | None = None, registry: dict | None = None,
          windows: bool | None = None) -> list[Finding]:
    """registry: read_registry()'s shape for tests; None reads the real registry on Windows. windows=None means
    os.name == 'nt'. Home folders (``<home>\\AppData``) are always looked at; system folders come from env
    (``ProgramData``, ``ProgramFiles(x86)``, ``SystemRoot``) or, on Windows, their defaults. ``--home-only`` passes
    env={}, registry={} and windows=False, so only the home folder is read."""
    env = dict(os.environ) if env is None else env
    windows = (os.name == "nt") if windows is None else windows
    out: list[Finding] = []

    def var(*names: str, default: str = "") -> str:
        for n in names:
            if env.get(n):
                return env[n]
        return default if windows else ""

    pd = var("ProgramData", "PROGRAMDATA", default=r"C:\ProgramData")
    pf86 = var("ProgramFiles(x86)", "PROGRAMFILES(X86)", default=r"C:\Program Files (x86)")

    # 1. the rogue ScreenConnect client's fake Visual C++ folders
    if pf86:
        for year in VC_YEARS:
            d = Path(pf86) / f"Microsoft Visual C++ {year}"
            sc = [n for n in _names(d) if n.lower().startswith(SC_PREFIX)]
            if sc:
                shown = ", ".join(f"`{n}`" for n in sc[:6]) + (f" and {len(sc) - 6} more" if len(sc) > 6 else "")
                out.append(_f(
                    Severity.CRITICAL, f"Rogue ScreenConnect client disguised as Visual C++ {year}: {d}",
                    str(d), f"vc{year}:{len(sc)}",
                    f"The folder holds {shown}. Unit 42 lists `C:\\Program Files (x86)\\Microsoft Visual C++ "
                    "20{15,17,19,22}\\ScreenConnect.*` as CL-CRI-1313's install path: a genuine ScreenConnect client "
                    "configured for the operator's relays (the configuration rides in its Authenticode signature), "
                    "which then delivers Digger. Visual C++ runtimes don't ship ScreenConnect. Only names were read."))

    # 2. Digger's install folder and helper tools
    bases = [(home / "AppData" / "Roaming", "%AppData%"), (home / "AppData" / "Local", "%LocalAppData%")]
    for n, label in (("APPDATA", "%AppData%"), ("LOCALAPPDATA", "%LocalAppData%")):
        if windows and env.get(n):
            bases.append((Path(env[n]), label))
    if pd:
        bases.append((Path(pd), "%ProgramData%"))
    seen: set[str] = set()
    for base, label in bases:
        d = base.joinpath(*CACHE)
        if str(d).lower() in seen or not _isdir(d):
            continue
        seen.add(str(d).lower())
        names = _names(d)
        exes = [x for x in names if x.lower().endswith(".exe")]
        out.append(_f(
            Severity.CRITICAL, f"Digger install folder: {label}\\Microsoft\\Windows\\Caches\\C6133A08",
            str(d), f"cache:{label}",
            "Unit 42: Digger \"copies itself into a folder named C6133A08 under \\Microsoft\\Windows\\Caches\\\" in "
            "%ProgramData%, %AppData% or %LocalAppData% and sets the Hidden and System attributes. "
            + (f"It holds {', '.join(f'`{x}`' for x in exes[:6])}. " if exes else
               f"It holds {len(names)} entr{'y' if len(names) == 1 else 'ies'}. ")
            + "Only names were read."))
    if pd:
        d = Path(pd) / HELPER_DIR
        tools = [n for n in _names(d) if n.lower() in HELPERS]
        if tools:
            out.append(_f(
                Severity.CRITICAL, f"Digger's cookie-stealing tools in %ProgramData%\\{HELPER_DIR}: {', '.join(tools)}",
                str(d), f"helpers:{','.join(t.lower() for t in tools)}",
                f"Unit 42: Digger 1.2.871 downloads `ccv.exe` and `mzcv.exe` into `%ProgramData%\\{HELPER_DIR}\\` and "
                "runs them with the command-line syntax of NirSoft's ChromeCookiesView and MZCookiesView to take "
                "browser cookies. Only names were read."))

    # 3. registry: services named like Visual C++ versions, the Run value
    reg = registry
    if reg is None and windows:
        try:
            reg = read_registry()
        except Exception:                    # noqa: BLE001 - no winreg, or a registry error: no registry findings
            reg = None
    reg = reg or {}
    for name, sc in sorted((reg.get("services") or {}).items()):
        if name not in SERVICES:
            continue
        out.append(_f(
            Severity.CRITICAL, f"Rogue ScreenConnect service named like a Visual C++ version: {name}",
            f"HKLM\\{SERVICES_KEY}\\{name}", f"service:{name}",
            f"Unit 42 lists the service names `{SERVICES[0]}` and `{SERVICES[1]}` under "
            "`HKLM\\SYSTEM\\CurrentControlSet\\Services`: CL-CRI-1313's ScreenConnect client registers its service "
            "under \"a name that resembles a Visual C++ version number\"; Visual C++ runtimes install no service. "
            + ("Its ImagePath names ScreenConnect. " if sc else "")
            + "Only the key name and whether ImagePath mentions ScreenConnect were read."))
    for key, name, cmd in reg.get("run") or []:
        named = name.lower() == RUN_VALUE.lower()
        points = bool(CACHE_REF.search(cmd or ""))
        if not (named or points):
            continue
        hive = key.split("\\")[0].upper()
        out.append(_f(
            Severity.CRITICAL, f"Digger Run value: {key}\\{name}", f"{key}\\{name}", f"run:{hive}:{name}",
            (f"Unit 42 lists the Run value `{RUN_VALUE}` (HKLM or HKCU), \"which runs encoded PowerShell\", among "
             "CL-CRI-1313's host artifacts; the operator's first script adds it. " if named else "")
            + ("The command starts something in Digger's install folder `\\Microsoft\\Windows\\Caches\\C6133A08\\`. "
               if points else "")
            + f"The command ({len(cmd or '')} characters) isn't shown."))

    # 4. Startup-folder shortcuts into Digger's folder
    startups = [home / "AppData" / "Roaming" / STARTUP]
    if windows and env.get("APPDATA"):
        startups.append(Path(env["APPDATA"]) / STARTUP)
    if pd:
        startups.append(Path(pd) / STARTUP)
    for d in _uniq(startups):
        for p, target in _startup_hits(d):
            out.append(_f(
                Severity.CRITICAL, f"Digger Startup shortcut: {p.name}", str(p), f"startup:{p.name.lower()}",
                "Unit 42: Digger \"persists through a shortcut in the Startup folder\" after copying itself into "
                "`\\Microsoft\\Windows\\Caches\\C6133A08\\`; this shortcut starts "
                + (f"`{target.replace(chr(92), '/').rsplit('/', 1)[-1]}` from that folder. " if target else
                   "something from that folder. ")
                + "Only the shortcut's target was read."))

    # 5. scheduled tasks (their files are usually visible to administrators only)
    if windows:
        sysroot = var("SystemRoot", "SYSTEMROOT", default=r"C:\Windows")
        for t in TASKS:
            p = Path(sysroot, "System32", "Tasks", t)
            try:
                present = p.is_file()
            except OSError:
                present = False
            if present:
                out.append(_f(
                    Severity.HIGH, f"Scheduled task \\{t} exists (a CL-CRI-1313 / Digger task)", str(p), f"task:{t}",
                    ("Unit 42: `MS_DefOff` disables Defender every five days." if t == TASKS[0] else
                     "Unit 42: some Digger samples persist through a scheduled task named `Windows Security Policy` "
                     "instead of a Startup shortcut.") + " Only its name was checked."))
    out.sort(key=lambda f: (f.location.lower(), f.location))
    return out
