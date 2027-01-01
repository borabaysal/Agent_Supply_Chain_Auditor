"""Agent sandboxes on a vulnerable Sysbox runtime or Docker Desktop ECI: SyncJack (``host.sandbox-runtime-vulnerable``;
``--no-sysbox`` to skip).

Grounding (all fetched 1 Jan 2027):

- GHSA-x9jv-fw95-9w3q / CVE-2026-138002 (nestybox/sysbox-mgr) and GHSA-29f3-v999-h2q5 (nestybox/sysbox-runc, no CVE),
  published 15 Nov 2026: sysbox-mgr copies a few special folders (the inner Docker data-root, containerd, kubelet,
  k0s, k3s, rke2, buildkit) in and out of a system container with ``rsync`` as host root, followed symlinks, and took
  the Docker data-root / k3s / rke2 data-dir from the image without checking it stays in the rootfs. "A process running
  as root inside a sys container, or a malicious container image, can read, overwrite or delete files in arbitrary host
  directories as host root." Both advisories: ``<= 0.7.1`` affected, ``0.7.2`` patched. Sysbox CE 0.7.2 was released
  on 23 Nov 2026 and also fixes four more mount advisories (GHSA-2m3j-rq9r-wgjr, GHSA-73r3-r76m-fg8q,
  GHSA-x375-85ph-86x2, GHSA-j5mr-7rj2-7p5x / CVE-2026-132634).
- CVE record CVE-2026-138002 (CNA: Docker): Sysbox CE < 0.7.2; Sysbox EE 0.2.0 up to 0.7.10; Docker Desktop (module
  "Enhanced Container Isolation") 4.13.0 up to 4.101.0, where "the affected host is the Desktop Linux VM".
  CodeAnt's SyncJack write-up (20 Dec 2026) gives the same ranges and chains the two bugs into host root on Daytona.
  **Docker Desktop's own release notes for 4.101.0 don't mention this CVE or Sysbox**, so the Docker Desktop fix
  version rests on the CVE record only: findings say so and tell you to update to the latest release.
- Docker docs: ECI is Sysbox ("When ECI is turned on, all containers use the Sysbox runtime regardless of any
  ``--runtime`` flags"); it's turned on in Settings > General or by an admin in ``admin-settings.json``
  (``enhancedContainerIsolation: {value, locked}``) at ``/Library/Application Support/com.docker.docker/`` (Mac),
  ``C:\\ProgramData\\DockerDesktop\\`` (Windows), ``/usr/share/docker-desktop/`` (Linux). The user's own toggle lives
  in ``settings-store.json`` under a key Docker doesn't document, so without an admin file ECI is "unknown".

What is read (text only; nothing is run and no daemon is contacted):

| Source | Gives |
|---|---|
| dpkg's ``/var/lib/dpkg/status``: ``sysbox-ce``, ``sysbox-ee``, ``docker-desktop`` (package names and ``0.7.2.linux`` / ``4.103.0-249122`` version shapes checked in the real ``.deb`` control files) | version |
| ``/var/lib/sysbox-deploy-k8s/sysbox_installed_version`` (written by nestybox's sysbox-deploy-k8s on each node) | version, edition unknown |
| ``/usr/bin/sysbox-mgr`` with neither of the above (``make install`` puts it there) | installed, version unknown |
| ``Docker.app/Contents/Info.plist`` ``CFBundleShortVersionString`` in ``/Applications`` and ``~/Applications`` | version |
| ``C:\\Program Files\\Docker\\Docker`` or ``%LOCALAPPDATA%\\Programs\\DockerDesktop`` | installed, version unknown |
| ``admin-settings.json`` ``enhancedContainerIsolation`` | ECI on / off / unknown |
| ``/etc/docker/daemon.json`` ``default-runtime`` | whether plain containers run under sysbox-runc |

| Finding | Severity |
|---|---|
| Sysbox CE < 0.7.2 or Sysbox EE 0.2.0 to 0.7.9 installed | high |
| Sysbox from sysbox-deploy-k8s at 0.7.2 to 0.7.9 (fixed for CE; EE needs 0.7.10) | medium |
| Sysbox binaries with no version record | medium |
| Docker Desktop 4.13.0 to 4.100.x with ECI on in ``admin-settings.json`` | high |
| the same with ECI not set there (the user may have turned it on) | medium |
| the same with ECI set off and locked | low |
| Docker Desktop of unknown version (Windows) with ECI on | medium |

:func:`boundary_risk` feeds the result into ``asca access``: a dev container under a vulnerable ECI (or under
sysbox-runc on a vulnerable Sysbox host) is no longer shown as keeping unmounted credentials out.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import sys
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

RULE = "host.sandbox-runtime-vulnerable"
CVE = "CVE-2026-138002"
GHSA_MGR = "GHSA-x9jv-fw95-9w3q"
GHSA_RUNC = "GHSA-29f3-v999-h2q5"
ADVISORY = "https://github.com/nestybox/sysbox-mgr/security/advisories/GHSA-x9jv-fw95-9w3q"
CODEANT = "https://codeant.ai/security-research/syncjack-daytona-sysbox-container-escape"
CE_FIXED = (0, 7, 2)
EE_FROM, EE_FIXED = (0, 2, 0), (0, 7, 10)
DD_FROM, DD_FIXED = (4, 13, 0), (4, 101, 0)

DPKG_STATUS = Path("/var/lib/dpkg/status")
K8S_VERSION = Path("/var/lib/sysbox-deploy-k8s/sysbox_installed_version")
BIN_DIRS = (Path("/usr/bin"),)
DAEMON_JSON = Path("/etc/docker/daemon.json")
ADMIN_SETTINGS = {"darwin": Path("/Library/Application Support/com.docker.docker/admin-settings.json"),
                  "linux": Path("/usr/share/docker-desktop/admin-settings.json")}

_VER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")
_DD_FIX_NOTE = ("Docker's CVE record names Docker Desktop 4.101.0 as the first fixed release; Docker Desktop's own "
                "release notes don't list this fix, so asca can't confirm which release carries the fixed Sysbox.")


def parse(v: str) -> tuple[int, int, int] | None:
    m = _VER.match(str(v).strip())
    return tuple(int(x) for x in m.groups()) if m else None   # type: ignore[return-value]


def _vs(t: tuple) -> str:
    return ".".join(map(str, t))


# ------------------------------------------------------------------ readers
def _dpkg(status: Path | None) -> dict[str, str]:
    """{package: version} for installed sysbox-ce / sysbox-ee / docker-desktop (epoch stripped)."""
    out: dict[str, str] = {}
    if status is None:
        return out
    try:
        text = status.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for block in text.split("\n\n"):
        m = re.search(r"^Package:\s*(sysbox-ce|sysbox-ee|docker-desktop)\s*$", block, re.M)
        if not m or not re.search(r"^Status:.*\binstalled\b", block, re.M):
            continue
        v = re.search(r"^Version:\s*(?:\d+:)?(\S+)", block, re.M)
        if v:
            out[m.group(1)] = v.group(1)
    return out


def _read_small(p: Path, cap: int = 64 * 1024) -> str | None:
    try:
        with p.open("rb") as fh:
            return fh.read(cap).decode("utf-8-sig", errors="replace")
    except OSError:
        return None


def eci_setting(path: Path | None) -> dict:
    """{state: on|off|unknown, where, locked} from Docker Desktop's admin-settings.json."""
    if path is None or not fsutil.is_file(path):
        return {"state": "unknown", "where": "", "locked": False}
    text = _read_small(path)
    try:
        doc = json.loads(text) if text and text.strip() else {}
    except ValueError:
        return {"state": "unknown", "where": str(path), "locked": False, "error": "couldn't be parsed"}
    e = doc.get("enhancedContainerIsolation") if isinstance(doc, dict) else None
    if not isinstance(e, dict) or not isinstance(e.get("value"), bool):
        return {"state": "unknown", "where": str(path), "locked": False}
    locked = e.get("locked") is True
    state = "on" if e["value"] else "off" if locked else "unknown"
    return {"state": state, "where": str(path), "locked": locked}


def state(home: Path, *, env: dict | None = None, platform: str | None = None, dpkg_status: Path | None = None,
          k8s_file: Path | None = None, bin_dirs: list[Path] | None = None, app_dirs: list[Path] | None = None,
          admin_file: Path | None = None, win_dirs: list[Path] | None = None,
          daemon_json: Path | None = None) -> dict:
    """What's on disk: {sysbox: [...], docker_desktop: [...], eci: {...}, sysbox_default: bool}. Nothing is run.

    Every path can be passed in; the defaults are the system locations (none under ``--home-only``)."""
    env = os.environ if env is None else env
    platform = platform or sys.platform
    linux = platform.startswith("linux")
    sysd = lambda p: (fsutil.system(p) or [None])[0]                      # noqa: E731
    st = dpkg_status if dpkg_status is not None else (sysd(DPKG_STATUS) if linux else None)
    pk = _dpkg(st)
    sysbox: list[dict] = []
    for pkg, ed in (("sysbox-ce", "ce"), ("sysbox-ee", "ee")):
        if pkg in pk:
            sysbox.append({"edition": ed, "version": pk[pkg], "where": f"{st} ({pkg})"})
    kf = k8s_file if k8s_file is not None else (sysd(K8S_VERSION) if linux else None)
    if not sysbox and kf is not None and fsutil.is_file(kf):
        v = (_read_small(kf, 256) or "").strip()
        sysbox.append({"edition": "", "version": v, "where": f"{kf} (sysbox-deploy-k8s)"})
    if not sysbox:
        for d in (bin_dirs if bin_dirs is not None else (fsutil.system(*BIN_DIRS) if linux else [])):
            if fsutil.is_file(d / "sysbox-mgr"):
                sysbox.append({"edition": "", "version": "", "where": str(d / "sysbox-mgr")})
                break
    dd: list[dict] = []
    if "docker-desktop" in pk:
        dd.append({"version": pk["docker-desktop"], "where": f"{st} (docker-desktop)"})
    apps = app_dirs if app_dirs is not None else (
        fsutil.system(Path("/Applications")) + [home / "Applications"] if platform == "darwin" else [])
    for a in apps:
        plist = a / "Docker.app" / "Contents" / "Info.plist"
        try:
            with plist.open("rb") as fh:
                info = plistlib.load(fh)
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
        dd.append({"version": str(info.get("CFBundleShortVersionString") or ""), "where": str(plist)})
    if win_dirs is None:
        win_dirs = []
        if platform.startswith("win"):
            pf = env.get("ProgramFiles") or env.get("PROGRAMFILES") or r"C:\Program Files"
            win_dirs = fsutil.system(Path(pf) / "Docker" / "Docker")
            if env.get("LOCALAPPDATA"):
                win_dirs.append(Path(env["LOCALAPPDATA"]) / "Programs" / "DockerDesktop")
    for w in win_dirs:
        if fsutil.is_dir(w):
            dd.append({"version": "", "where": str(w)})
    if admin_file is None:
        if platform.startswith("win"):
            pd = env.get("ProgramData") or env.get("PROGRAMDATA") or r"C:\ProgramData"
            admin_file = sysd(Path(pd) / "DockerDesktop" / "admin-settings.json")
        else:
            p = ADMIN_SETTINGS.get("darwin" if platform == "darwin" else "linux" if linux else "")
            admin_file = sysd(p) if p else None
    dj = daemon_json if daemon_json is not None else (sysd(DAEMON_JSON) if linux else None)
    default_rt = False
    if dj is not None and fsutil.is_file(dj):
        try:
            doc = json.loads(_read_small(dj) or "{}")
            default_rt = isinstance(doc, dict) and doc.get("default-runtime") == "sysbox-runc"
        except ValueError:
            pass
    return {"sysbox": sysbox, "docker_desktop": dd, "eci": eci_setting(admin_file), "sysbox_default": default_rt}


# ------------------------------------------------------------------ grading
def sysbox_verdict(i: dict) -> str:
    """affected | maybe (k8s install, edition unknown, CE-fixed but EE-affected range) | unknown | fixed"""
    t = parse(i["version"])
    if t is None:
        return "unknown"
    if i["edition"] == "ee":
        return "affected" if EE_FROM <= t < EE_FIXED else "fixed"
    if t < CE_FIXED:
        return "affected"
    if not i["edition"] and t < EE_FIXED:
        return "maybe"
    return "fixed"


def dd_verdict(i: dict) -> str:
    t = parse(i["version"])
    if t is None:
        return "unknown"
    return "affected" if DD_FROM <= t < DD_FIXED else "fixed"


def boundary_risk(st: dict | None) -> dict:
    """What ``asca access`` needs: {eci: why | "", eci_unknown: note | "", sysbox: why | "", sysbox_default: bool}."""
    out = {"eci": "", "eci_unknown": "", "sysbox": "", "sysbox_default": False}
    if not st:
        return out
    eci = st.get("eci", {}).get("state", "unknown")
    bad_dd = [i for i in st.get("docker_desktop", []) if dd_verdict(i) == "affected"]
    if bad_dd and eci == "on":
        out["eci"] = (f"Docker Desktop {bad_dd[0]['version']} runs containers under Enhanced Container Isolation "
                      f"(Sysbox) affected by {CVE}: code in the container can get root in Docker Desktop's VM, which "
                      f"sees the host folders shared with it, so unmounted files aren't kept out")
    elif bad_dd and eci == "unknown":
        out["eci_unknown"] = (f"if Enhanced Container Isolation is on, Docker Desktop {bad_dd[0]['version']} runs this "
                              f"container under a Sysbox affected by {CVE} (container to VM root); asca couldn't "
                              f"tell whether it is on")
    bad_sb = [i for i in st.get("sysbox", []) if sysbox_verdict(i) in ("affected", "maybe", "unknown")]
    if bad_sb:
        v = bad_sb[0]["version"] or "of unknown version"
        out["sysbox"] = (f"runs under sysbox-runc, and Sysbox {v} on this host is (or may be) affected by {CVE}: code "
                         f"in the container can get root on the host, so unmounted files aren't kept out")
        out["sysbox_default"] = bool(st.get("sysbox_default"))
    return out


def audit(home: Path, stats: dict | None = None, *, env: dict | None = None, platform: str | None = None,
          st: dict | None = None) -> list[Finding]:
    st = state(home, env=env, platform=platform) if st is None else st
    out: list[Finding] = []
    refs = f"{GHSA_MGR} / {CVE} and {GHSA_RUNC} ({ADVISORY}; CodeAnt's SyncJack write-up: {CODEANT})"
    for i in st["sysbox"]:
        v = sysbox_verdict(i)
        if v == "fixed":
            continue
        name = {"ce": "Sysbox CE", "ee": "Sysbox EE"}.get(i["edition"], "Sysbox")
        pkg = {"ce": "sysbox-ce", "ee": "sysbox-ee"}.get(i["edition"], "")
        how = (f"`sudo apt-get purge {pkg}`, then install the 0.7.2 package from "
               f"https://github.com/nestybox/sysbox/releases/tag/v0.7.2 (Sysbox upgrades by uninstall and reinstall; "
               f"stop Sysbox containers first)" if i["edition"] == "ce" else
               "move to Sysbox CE 0.7.2 (`sudo apt-get purge sysbox-ee`, then install the CE 0.7.2 package from "
               "https://github.com/nestybox/sysbox/releases/tag/v0.7.2) or an EE build 0.7.10 or later"
               if i["edition"] == "ee" else
               "redeploy sysbox-deploy-k8s with Sysbox CE 0.7.2 or later (EE: 0.7.10 or later)"
               if "sysbox-deploy-k8s" in i["where"] else
               "check it with `sysbox-mgr --version` and rebuild or reinstall from v0.7.2 or later")
        after = (" Then, on hosts that ran untrusted images or agent workloads under Sysbox, check system folders such as "
                 "/usr/bin for unexpected changes (the advisory's recommendation).")
        if v == "affected":
            sev, title = Severity.HIGH, f"{name} {i['version']} lets code in a container get host root ({CVE}, SyncJack)"
            why = (f"{name} before {'0.7.10' if i['edition'] == 'ee' else '0.7.2'} follows symlinks and "
                   f"image-supplied paths when sysbox-mgr syncs a container's inner Docker/containerd/k3s folders in "
                   f"and out with rsync as host root, so root in a system container, or a malicious image, can read, "
                   f"overwrite or delete any host folder. Anything an agent runs in a Sysbox container can reach the "
                   f"host. {refs}.")
        elif v == "maybe":
            sev, title = Severity.MEDIUM, f"Sysbox {i['version']} from sysbox-deploy-k8s: fixed for CE, not for EE ({CVE})"
            why = (f"Sysbox CE is fixed in 0.7.2, Sysbox EE only in 0.7.10, and sysbox-deploy-k8s's version file "
                   f"doesn't say which edition it installed. {refs}.")
        else:
            sev, title = Severity.MEDIUM, f"Sysbox is installed but its version isn't recorded ({CVE}, SyncJack)"
            why = (f"sysbox-mgr is in {Path(i['where']).parent} with no dpkg or sysbox-deploy-k8s record, so asca can't "
                   f"tell whether it's 0.7.2 or later. Before 0.7.2, code in a Sysbox container can get host root. "
                   f"{refs}.")
        out.append(Finding(rule=RULE, category="host", severity=sev, title=title, location=i["where"],
                           subject=f"sysbox:{i['edition'] or 'unknown'}:{i['version'] or 'unknown'}",
                           detail=why, remediation=f"Upgrade: {how}.{after}"))
    eci = st["eci"]
    eci_txt = {"on": f"ECI is turned on in {eci['where']}" + ("" if eci.get("locked") else " (not locked)"),
               "off": f"ECI is turned off and locked in {eci['where']}",
               "unknown": (f"{eci['where']} doesn't set ECI" if eci.get("where") else
                           "No admin-settings.json sets ECI") + ", so asca can't tell whether it's on (Settings > "
                          "General > Use Enhanced Container Isolation; Docker Business only)"}[eci["state"]]
    for i in st["docker_desktop"]:
        v = dd_verdict(i)
        if v == "fixed" or (v == "unknown" and eci["state"] != "on"):
            continue
        if v == "unknown":
            sev = Severity.MEDIUM
            title = f"Docker Desktop with Enhanced Container Isolation on; version unreadable ({CVE}, SyncJack)"
        else:
            sev = {"on": Severity.HIGH, "unknown": Severity.MEDIUM, "off": Severity.LOW}[eci["state"]]
            title = (f"Docker Desktop {i['version']} ships a Sysbox that lets code in a container get root in its VM "
                     f"({CVE}, SyncJack)")
        why = (f"Enhanced Container Isolation runs every container under Sysbox. Docker's CVE record lists Docker "
               f"Desktop 4.13.0 up to 4.101.0 as affected, with the Desktop Linux VM as the host a container can take "
               f"over; that VM sees the host folders Docker Desktop shares with it. {eci_txt}. "
               + ("asca couldn't read the installed version. " if v == "unknown" else "") + f"{refs}.")
        if platform_of(i) == "linux":
            fix = ("Update Docker Desktop to the latest release: download the current package from Docker and "
                   "`sudo apt-get install ./docker-desktop-amd64.deb` (Docker's Ubuntu/Debian steps).")
        else:
            fix = "Update Docker Desktop to the latest release (Docker menu > Check for updates)."
        out.append(Finding(rule=RULE, category="host", severity=sev, title=title, location=i["where"],
                           subject=f"docker-desktop:{i['version'] or 'unknown'}", detail=why,
                           remediation=f"{fix} {_DD_FIX_NOTE}" + (" Until then, don't rely on ECI to contain agents "
                                                                 "or images you don't trust." if sev > Severity.LOW
                                                                 else "")))
    if stats is not None and (st["sysbox"] or st["docker_desktop"]):
        stats["sandbox_runtimes"] = len(st["sysbox"]) + len(st["docker_desktop"])
    return out


def platform_of(i: dict) -> str:
    return "linux" if "(docker-desktop)" in i["where"] else "other"
