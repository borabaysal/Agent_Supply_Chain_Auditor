"""Chromium browser extensions and native-messaging hosts (``browser.*``). Read-only.

Two things an agent with a browser extension adds to your machine (seen with Meta Muse, 2026):

- An **extension with ``debugger`` + ``nativeMessaging``**. ``debugger`` lets it drive any tab it attaches
  to through the Chrome DevTools Protocol (run JavaScript in the page, read it, click and type), without
  host permissions for those sites; Chrome only shows a "started debugging this browser" bar.
  ``nativeMessaging`` lets it talk to a program on your computer.
- A **native-messaging host**: a JSON manifest in the browser's ``NativeMessagingHosts`` folder naming a
  program Chrome starts (as you) whenever an allowed extension connects. Any program can write one; Muse's
  desktop app wrote its own at sign-in, before its extension was installed, allowing three extension ids.

| Finding | Severity |
|---|---|
| ``browser.extension-debugger-native``: an installed extension holds both permissions | medium |
| ``browser.nm-host-writable``: a host manifest or the program it starts is writable by other users | high |
| ``browser.nm-host-missing``: the program a host names doesn't exist | low |
| ``browser.nm-host-unknown-origins``: a host allows extension ids that aren't installed in that browser | low |
| ``browser.nm-host-orphan``: the host program is still there but the app it belongs to is uninstalled (Meta Muse left its whole ``ChromeBridge`` folder and manifest behind) | medium when it accepts extensions that aren't installed, else low |
| ``browser.nm-host``: one per host, what it starts and for which extensions | info |

Which app a host belongs to: a table of hosts seen in our research (``KNOWN_HOST_APPS``), or a ``.app`` path the
host program's own text names (a launcher script pointing into ``/Applications/X.app``). Installed apps are read
from the Applications folders' ``Info.plist`` files. Hosts whose program is inside the missing app are already
``browser.nm-host-missing``.

Manifests and the first bytes of host programs are read as files; nothing is run. Windows registers hosts
in the registry, which isn't read (only extensions are checked there); Firefox isn't covered.
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

# (label, user-data dir relative to home) per OS. Chromium keeps NativeMessagingHosts/ inside the user-data dir
# on macOS and Linux.
MAC_BROWSERS = [("Chrome", "Library/Application Support/Google/Chrome"),
                ("Chrome Beta", "Library/Application Support/Google/Chrome Beta"),
                ("Chrome Canary", "Library/Application Support/Google/Chrome Canary"),
                ("Chromium", "Library/Application Support/Chromium"),
                ("Edge", "Library/Application Support/Microsoft Edge"),
                ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser"),
                ("Vivaldi", "Library/Application Support/Vivaldi"),
                ("Arc", "Library/Application Support/Arc/User Data")]
LINUX_BROWSERS = [("Chrome", ".config/google-chrome"), ("Chrome Beta", ".config/google-chrome-beta"),
                  ("Chromium", ".config/chromium"), ("Edge", ".config/microsoft-edge"),
                  ("Brave", ".config/BraveSoftware/Brave-Browser"), ("Vivaldi", ".config/vivaldi")]
WIN_BROWSERS = [("Chrome", r"Google\Chrome\User Data"), ("Edge", r"Microsoft\Edge\User Data"),
                ("Brave", r"BraveSoftware\Brave-Browser\User Data")]          # under %LOCALAPPDATA%
# system-wide host folders: (browser label, dir)
SYSTEM_NM_DIRS = [("Chrome", "/Library/Google/Chrome/NativeMessagingHosts"),
                  ("Chromium", "/Library/Application Support/Chromium/NativeMessagingHosts"),
                  ("Edge", "/Library/Microsoft/Edge/NativeMessagingHosts"),
                  ("Chrome", "/etc/opt/chrome/native-messaging-hosts"),
                  ("Chromium", "/etc/chromium/native-messaging-hosts"),
                  ("Edge", "/etc/opt/edge/native-messaging-hosts")]

RISKY_PAIR = ("debugger", "nativeMessaging")
EXT_ID = re.compile(r"^[a-p]{32}$")
ORIGIN = re.compile(r"^chrome-extension://([a-p]{32})/?$")
MAX_MANIFEST = 1024 * 1024
# native-messaging host name -> (bundle id, app) for hosts whose program lives outside the app bundle.
# Observed: Meta Muse writes ~/Library/Application Support/Muse/ChromeBridge/host (docs/research/meta-muse.md 3b/3d).
KNOWN_HOST_APPS = {"com.meta.muse.endo": ("com.meta.endo", "Meta Muse")}
APP_DIRS = [Path("/Applications")]          # tests set this to [] so the CI runner's apps never count
APP_REF = re.compile(rb"((?:/Applications|~/Applications|\$HOME/Applications)/[^\x00\n\r\"'`]{1,120}?\.app)(?=/|[\"'`\s]|$)")
SCRIPT_SUFFIXES = (".py", ".sh", ".js", ".rb", ".pl", ".command", ".bash", ".zsh")


@dataclass
class Extension:
    browser: str
    profile: str
    id: str
    name: str
    version: str
    path: Path
    permissions: list[str]

    @property
    def risky(self) -> bool:
        return all(p in self.permissions for p in RISKY_PAIR)


@dataclass
class Host:
    browser: str
    name: str
    manifest: Path
    program: str
    origins: list[str]
    description: str = ""
    error: str = ""
    system: bool = False
    installed_for: list[str] = field(default_factory=list)


@dataclass
class Browser:
    label: str
    user_data: Path | None
    nm_dirs: list[tuple[Path, bool]]           # (dir, system-wide)


def browsers(home: Path, env: dict | None = None, *, system: bool = True) -> list[Browser]:
    env = dict(os.environ) if env is None else env
    rel = MAC_BROWSERS + LINUX_BROWSERS
    out: dict[str, Browser] = {}
    for label, r in rel:
        d = home / r
        if fsutil.is_dir(d):
            b = out.setdefault(f"{label}|{d}", Browser(label, d, []))
            b.nm_dirs.append((d / "NativeMessagingHosts", False))
    if env.get("LOCALAPPDATA") and (not fsutil.HOME_ONLY or fsutil.inside(Path(env["LOCALAPPDATA"]), home)):
        for label, r in WIN_BROWSERS:
            d = Path(env["LOCALAPPDATA"]).joinpath(*r.split("\\"))
            if fsutil.is_dir(d):
                out.setdefault(f"{label}|{d}", Browser(label, d, []))
    for label, sd in (SYSTEM_NM_DIRS if system and not fsutil.HOME_ONLY else []):
        p = Path(sd)
        if fsutil.is_dir(p):
            out.setdefault(f"{label}|system:{sd}", Browser(label, None, [])).nm_dirs.append((p, True))
    return list(out.values())


def _read_json(p: Path):
    try:
        if p.stat().st_size > MAX_MANIFEST:
            return None
        text = p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:                                    # Chrome accepts // and /* */ comments (its own sample host has them)
        from .discover import _strip_jsonc
        return json.loads(_strip_jsonc(text))
    except ValueError:
        return None


def _vkey(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[._]", v))


def _msg(ext_dir: Path, manifest: dict, value: str) -> str:
    """Resolve __MSG_key__ names from _locales/<default_locale>/messages.json (keys are case-insensitive)."""
    m = re.fullmatch(r"__MSG_(\w+)__", value or "")
    if not m:
        return value
    for loc in (manifest.get("default_locale"), "en", "en_US"):
        if not isinstance(loc, str):
            continue
        msgs = _read_json(ext_dir / "_locales" / loc / "messages.json")
        if isinstance(msgs, dict):
            for k, v in msgs.items():
                if k.lower() == m.group(1).lower() and isinstance(v, dict) and isinstance(v.get("message"), str):
                    return v["message"]
    return value


def _profiles(user_data: Path) -> list[Path]:
    try:
        return sorted(p for p in user_data.iterdir() if (p.name == "Default" or p.name.startswith("Profile "))
                      and fsutil.is_dir(p / "Extensions"))
    except OSError:
        return []


def extensions(b: Browser) -> list[Extension]:
    out = []
    if b.user_data is None:
        return out
    for prof in _profiles(b.user_data):
        try:
            ids = sorted(p for p in (prof / "Extensions").iterdir() if EXT_ID.match(p.name) and not p.is_symlink())
        except OSError:
            continue
        for d in ids:
            try:
                vers = [v for v in d.iterdir() if fsutil.is_file(v / "manifest.json")]
            except OSError:
                continue
            if not vers:
                continue
            vdir = max(vers, key=lambda v: _vkey(v.name))     # old version dirs linger until Chrome restarts
            man = _read_json(vdir / "manifest.json")
            if not isinstance(man, dict):
                continue
            perms = [p for p in man.get("permissions") or [] if isinstance(p, str)]
            out.append(Extension(b.label, prof.name, d.name, _msg(vdir, man, str(man.get("name") or d.name)),
                                 str(man.get("version") or vdir.name.split("_")[0]), vdir, perms))
    return out


def hosts(b: Browser) -> list[Host]:
    out = []
    for d, is_sys in b.nm_dirs:
        try:
            files = sorted(p for p in d.iterdir() if p.suffix == ".json")
        except OSError:
            continue
        for f in files:
            man = _read_json(f)
            if not isinstance(man, dict):
                out.append(Host(b.label, f.stem, f, "", [], error="unreadable or not JSON", system=is_sys))
                continue
            origins = [o for o in man.get("allowed_origins") or [] if isinstance(o, str)]
            out.append(Host(b.label, str(man.get("name") or f.stem), f, str(man.get("path") or ""), origins,
                            str(man.get("description") or "")[:200], system=is_sys))
    return out


def program_kind(p: Path) -> str:
    """script / binary / missing, from the first bytes (never executed)."""
    try:
        with p.open("rb") as fh:
            head = fh.read(4)
    except OSError:
        return "missing" if not fsutil.exists(p) else "unreadable"
    if head[:2] == b"#!" or p.suffix in SCRIPT_SUFFIXES:
        return "script"
    return "binary"


def _shared_group(gid: int) -> bool:
    """Is group-write a real exposure? Not for wheel/admin (they can sudo anyway) or a user-private group."""
    if gid in (0, 80):
        return False
    try:
        import grp
        import pwd
        g = grp.getgrgid(gid)
        me = pwd.getpwuid(os.getuid()).pw_name
        return not (g.gr_name == me and not [m for m in g.gr_mem if m != me])
    except (ImportError, KeyError, OSError):
        return True


def _writable_by_others(p: Path) -> list[str]:
    """The path, or a folder holding it up to the home/root, that group or other can write (posix only)."""
    if os.name != "posix":
        return []
    bad = []
    for q in [p, *p.parents][:6]:
        try:
            st = q.stat()
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX:
            continue                         # sticky dirs like /tmp: others can't replace your file
        if st.st_mode & stat.S_IWOTH or (st.st_mode & stat.S_IWGRP and _shared_group(st.st_gid)):
            bad.append(f"{q} ({stat.filemode(st.st_mode)})")
    return bad


def installed_apps(home: Path) -> dict[str, str] | None:
    """{bundle id: app path} for apps at the top of the Applications folders; None off macOS-style layouts (no
    Applications folder anywhere), so nothing is called uninstalled on Linux or Windows."""
    import plistlib
    dirs = [d for d in fsutil.system(*APP_DIRS) + [home / "Applications"] if fsutil.is_dir(d)]
    if not dirs:
        return None
    out: dict[str, str] = {}
    for d in dirs:
        try:
            bundles = sorted(p for p in d.iterdir() if p.suffix == ".app")
        except OSError:
            continue
        for b in bundles:
            try:
                with (b / "Contents" / "Info.plist").open("rb") as fh:
                    info = plistlib.load(fh)
            except (OSError, plistlib.InvalidFileException, ValueError):
                continue
            if isinstance(info, dict) and info.get("CFBundleIdentifier"):
                out[str(info["CFBundleIdentifier"])] = str(b)
    return out


def owner_gone(host: Host, prog: Path, kind: str, home: Path, apps: dict[str, str] | None) -> str:
    """The app this host belongs to when it is no longer installed (its name and why we think so), else ""."""
    if kind == "missing":
        return ""
    known = KNOWN_HOST_APPS.get(host.name)
    if known and apps is not None and known[0] not in apps:
        return f"{known[1]} ({known[0]}), which isn't installed"
    if kind != "script":
        return ""
    try:
        with prog.open("rb") as fh:
            head = fh.read(64 * 1024)
    except OSError:
        return ""
    for m in APP_REF.finditer(head):
        ref = m.group(1).decode("utf-8", "replace")
        path = Path(ref.replace("~", str(home), 1).replace("$HOME", str(home), 1))
        if not fsutil.exists(path):
            return f"{path.stem}, whose app {ref} the host program names but which no longer exists"
    return ""


def _resolve(host: Host) -> Path:
    p = Path(host.program).expanduser()
    return p if p.is_absolute() else host.manifest.parent / p


def audit(home: Path, stats: dict, *, env: dict | None = None, system: bool = True) -> list[Finding]:
    out: list[Finding] = []
    bs = browsers(home, env, system=system)
    exts = [e for b in bs for e in extensions(b)]
    installed: dict[str, set[str]] = {}
    for e in exts:
        installed.setdefault(e.browser, set()).add(e.id)
    all_installed = set().union(*installed.values()) if installed else set()
    hs = [h for b in bs for h in hosts(b)]
    apps = installed_apps(home) if hs else None
    stats["browser_extensions"] = len(exts)
    stats["native_messaging_hosts"] = len(hs)
    by_origin: dict[str, list[Host]] = {}
    for h in hs:
        for o in h.origins:
            m = ORIGIN.match(o)
            if m:
                by_origin.setdefault(m.group(1), []).append(h)

    for e in sorted(exts, key=lambda e: (e.browser, e.profile, e.id)):
        if not e.risky:
            continue
        bridge = sorted({f"{h.name} → {h.program}" for h in by_origin.get(e.id, [])})
        out.append(Finding(
            rule="browser.extension-debugger-native", category="browser", severity=Severity.MEDIUM,
            title=f"{e.browser} extension \"{e.name}\" can drive your tabs and talk to a program on this computer",
            location=str(e.path), subject=f"ext:{e.browser}:{e.id}",
            detail=f"{e.id} {e.version} ({e.profile}) has `debugger` and `nativeMessaging`. With `debugger` it can "
                   f"attach to a tab and run JavaScript in it, read the page and click or type, on any site, without "
                   f"host permissions; Chrome only shows a \"started debugging this browser\" bar. "
                   + (f"Native-messaging hosts that accept it: {'; '.join(bridge)}." if bridge else
                      "No native-messaging host on this machine accepts it yet."),
            remediation="Keep it only if you use the agent it belongs to, and watch for the \"started debugging\" "
                        "bar. Remove it at chrome://extensions when you stop using that agent; signed-in sites "
                        "in the tabs it attaches to are reachable while it is attached."))

    for h in sorted(hs, key=lambda h: (h.browser, h.name, str(h.manifest))):
        where = "system-wide" if h.system else h.browser
        if h.error:
            out.append(Finding(rule="browser.nm-host", category="browser", severity=Severity.LOW,
                               title=f"Native-messaging host manifest {h.manifest.name} couldn't be read",
                               location=str(h.manifest), subject=f"nm:{h.manifest}", detail=h.error,
                               remediation="Open the file and check what it is; delete it if nothing needs it."))
            continue
        prog = _resolve(h)
        kind = program_kind(prog)
        ids = [m.group(1) for o in h.origins if (m := ORIGIN.match(o))]
        pool = all_installed if h.system else installed.get(h.browser, set())
        missing_ids = [i for i in ids if i not in pool]
        present = [i for i in ids if i in pool]
        out.append(Finding(
            rule="browser.nm-host", category="browser", severity=Severity.INFO,
            title=f"{where} native-messaging host {h.name} starts {prog.name} ({kind})",
            location=str(h.manifest), subject=f"nm:{h.manifest}",
            detail=f"Program: {prog}. " + (f"Description: {h.description}. " if h.description else "")
                   + f"Allowed extensions: {len(ids)} ({len(present)} installed"
                   + (f": {', '.join(present)}" if present else "") + "). The browser starts this program as you "
                   "whenever an allowed extension connects; it gets whatever the extension sends it.",
            remediation=""))
        bad = _writable_by_others(prog) + _writable_by_others(h.manifest)
        if bad:
            chmod = fsutil.cmd_chmod("go-w", [b.rsplit(" (", 1)[0] for b in dict.fromkeys(bad)])
            if kind == "missing":
                # Nothing to protect: the app no longer ships this program, so the manifest is a leftover
                # (Dropbox on Bora's Mac). chmod on the manifest alone, as the old text said, left this in place.
                fix = (f"The program it starts doesn't exist, so this manifest is a leftover: delete it with "
                       f"`{fsutil.cmd_rm(h.manifest)}`. If you still use the app, remove the write access instead "
                       f"(app updates may restore it): `{chmod}`")
            else:
                fix = f"Remove group/other write access from the paths listed: `{chmod}`"
            out.append(Finding(
                rule="browser.nm-host-writable", category="browser", severity=Severity.HIGH,
                title=f"Native-messaging host {h.name} can be replaced by other users",
                location=str(h.manifest), subject=f"nm-writable:{h.manifest}",
                detail=f"Writable by group or others: {'; '.join(sorted(set(bad)))}. Whoever can write there decides "
                       f"what the browser runs as you when the extension connects.",
                remediation=fix))
        if kind == "missing":
            out.append(Finding(
                rule="browser.nm-host-missing", category="browser", severity=Severity.LOW,
                title=f"Native-messaging host {h.name} points to a program that doesn't exist",
                location=str(h.manifest), subject=f"nm-missing:{h.manifest}",
                detail=f"{prog} is missing (an uninstalled app left its manifest behind). Anything that later "
                       f"creates a file at that path is started by the browser for the allowed extensions.",
                remediation=f"If you uninstalled the app it belongs to, delete the manifest: "
                            f"`{fsutil.cmd_rm(h.manifest)}`"))
        gone = owner_gone(h, prog, kind, home, apps)
        if gone:
            folder = prog.parent
            out.append(Finding(
                rule="browser.nm-host-orphan", category="browser",
                severity=Severity.MEDIUM if missing_ids else Severity.LOW,
                title=f"{where} native-messaging host {h.name} outlived its app",
                location=str(h.manifest), subject=f"nm-orphan:{h.manifest}",
                detail=f"It belongs to {gone}, but the manifest and its program {prog} are still here, so the "
                       f"browser keeps starting that program for {len(ids)} allowed extension id(s)"
                       + (f", {len(missing_ids)} of them not installed: whoever installs an extension with one of "
                          f"those ids (its publisher, or anyone through developer mode or policy) can start it"
                          if missing_ids else "") + ". After Meta Muse was uninstalled, its manifest and its whole "
                       "ChromeBridge folder stayed exactly like this." if h.name in KNOWN_HOST_APPS else
                       f"It belongs to {gone}, but the manifest and its program {prog} are still here, so the "
                       f"browser keeps starting that program for {len(ids)} allowed extension id(s)"
                       + (f", {len(missing_ids)} of them not installed" if missing_ids else "") + ".",
                remediation=f"Delete the manifest ({h.manifest}) and the program's folder ({folder}) if you don't "
                            f"plan to reinstall the app."))
        if missing_ids:
            out.append(Finding(
                rule="browser.nm-host-unknown-origins", category="browser", severity=Severity.LOW,
                title=f"Native-messaging host {h.name} accepts {len(missing_ids)} extension(s) that aren't installed",
                location=str(h.manifest), subject=f"nm-origins:{h.manifest}",
                detail=f"Allowed but not installed in {'any profile' if h.system else h.browser + ' profiles'}: "
                       f"{', '.join(missing_ids)}. If an extension with one of these ids is installed later (only "
                       f"its publisher can publish under an id, or anyone via developer mode / policy), it can talk "
                       f"to {prog} without asking. Extensions loaded unpacked in developer mode aren't seen here.",
                remediation="Look the ids up at https://chromewebstore.google.com/detail/<id>. Ask the vendor why "
                            "the host accepts them; remove the host if you don't use the app."))
    return out
