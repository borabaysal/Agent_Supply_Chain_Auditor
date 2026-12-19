"""macOS privacy grants that hand your whole Mac to agents (``host.tcc-*``). Read-only; macOS only.

Apple says misusing Full Disk Access "puts all of the data on their Mac at risk" and is tightening the
prompt in macOS 27.3. Grants already given stay. And a grant to a **terminal or IDE** is inherited
by every CLI agent started inside it (Claude Code, Codex, Gemini CLI, Hermes …), plus any
``node``/``python`` they run.

asca reads the privacy database (TCC.db, system and user) with sqlite in read-only mode, and the
MDM-pushed grants (``MDMOverrides.plist``), which aren't in TCC.db:

| Finding | Severity |
|---|---|
| ``host.tcc-full-disk``: Full Disk Access for a terminal, IDE, agent app, or a raw ``node``/``python``/agent binary | high |
| ``host.tcc-app-control``: Accessibility (control any app's UI) or Automation of Terminal / System Events / Mail / Messages for one of those | medium |
| ``host.tcc-agent-full-control``: one of those holds Full Disk Access **and** Accessibility **and** Screen Recording (reported instead of the two above) | high |
| ``host.tcc-orphan-grant``: Full Disk Access, Accessibility or Screen Recording still granted to an app that is no longer installed (or a binary path that no longer exists); reported instead of the findings above | medium for terminals, IDEs and agent apps; low for other apps |
| ``host.tcc-unreadable``: the database can't be read | low, never a silent pass |

**Orphan grants.** Deleting an app doesn't remove its grants: macOS keys them to the bundle id (plus the signing
requirement), and a reinstall gets them back without asking. Seen with Meta Muse (docs/research/meta-muse.md, 3d):
after the app and its extension were removed, all three grants were still on. asca reads every app bundle's
``Info.plist`` under the Applications folders, CoreServices, ``/Library/Application Support`` and the home folder's
usual app places (nested helpers and extensions included). Apple's own ``com.apple.*`` clients are skipped. If the
scan can't finish (too many folders) no orphan is reported, so a missing app is never guessed.

TCC.db is itself protected: only a process with Full Disk Access can read it. So "unreadable" is the
normal result from a scheduled job, and if asca *can* read it, whatever launched asca has Full Disk
Access (reported in the stats). asca never asks for or changes a permission.
"""
from __future__ import annotations

import plistlib
import sqlite3
import sys
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

SYSTEM_DB = Path("/Library/Application Support/com.apple.TCC/TCC.db")
MDM_PLIST = Path("/Library/Application Support/com.apple.TCC/MDMOverrides.plist")
FDA = "kTCCServiceSystemPolicyAllFiles"
ACCESSIBILITY = "kTCCServiceAccessibility"
APPLE_EVENTS = "kTCCServiceAppleEvents"
SCREEN = "kTCCServiceScreenCapture"
# Mail and Messages: Automation of them lets the agent send email and messages as you (Muse asks for both)
CONTROL_TARGETS = {"com.apple.Terminal", "com.apple.systemevents", "com.googlecode.iterm2", "com.apple.finder",
                   "com.apple.mail", "com.apple.MobileSMS"}

TERMINALS = {"com.apple.Terminal": "Terminal", "com.googlecode.iterm2": "iTerm2", "dev.warp.Warp-Stable": "Warp",
             "dev.warp.Warp": "Warp", "com.mitchellh.ghostty": "Ghostty", "net.kovidgoyal.kitty": "kitty",
             "org.alacritty": "Alacritty", "io.alacritty": "Alacritty", "com.github.wez.wezterm": "WezTerm",
             "co.zeit.hyper": "Hyper", "org.tabby": "Tabby", "com.raphaelamorim.rio": "Rio"}
IDES = {"com.microsoft.VSCode": "VS Code", "com.microsoft.VSCodeInsiders": "VS Code Insiders",
        "com.todesktop.230313mzl4w4u92": "Cursor", "com.exafunction.windsurf": "Windsurf", "dev.zed.Zed": "Zed",
        "com.vscodium": "VSCodium", "com.google.antigravity": "Antigravity", "com.trae.app": "Trae"}
from .macapp import AGENT_APPS             # Claude Desktop, ChatGPT, Codex app, Meta Muse
ENABLED = sys.platform == "darwin"     # tests switch this off so the host's real TCC.db is never read
STRONG = {FDA: "Full Disk Access", ACCESSIBILITY: "Accessibility", SCREEN: "Screen Recording"}
APP_ROOTS = [Path("/Applications"), Path("/System/Applications"), Path("/System/Library/CoreServices"),
             Path("/Library/Application Support"), Path("/System/Cryptexes/App/System/Applications")]
HOME_APP_ROOTS = ("Applications", "Library/Application Support", "Downloads", "Desktop")
BUNDLE_SUFFIXES = (".app", ".appex", ".xpc", ".systemextension")
SKIP_IN_BUNDLE = {"Resources", "_CodeSignature", "Headers", "Modules", "PrivateHeaders", "lib", "include", "share"}
MAX_DIRS = 300_000
MAX_DEPTH = 12
RAW_BINARIES = ("node", "python", "python3", "bun", "deno", "claude", "codex", "gemini", "goose", "hermes", "uv", "npx")


def classify(client: str, client_type: int) -> tuple[str, str] | None:
    """(kind, display name) for clients that launch or are agents; None for everything else."""
    if client_type == 1 or client.startswith("/"):
        name = Path(client).name
        if name in RAW_BINARIES or name.startswith("python3."):
            return "binary", client
        return None
    for table, kind in ((TERMINALS, "terminal"), (IDES, "IDE"), (AGENT_APPS, "agent app")):
        if client in table:
            return kind, table[client]
    if client.startswith("com.jetbrains."):
        return "IDE", client.split(".")[-1]
    if "hermes" in client.lower():
        return "agent app", client
    return None


def read_db(path: Path) -> tuple[list[dict] | None, str]:
    """(allowed rows or None, error). Read-only URI; immutable fallback when the WAL can't be created."""
    # Path.exists() raises PermissionError on Python 3.10/3.11 when the folder is protected (it returns False from
    # 3.12 on), and the system TCC folder is protected without Full Disk Access. Missing = nothing to read;
    # not allowed to look = unreadable, reported low like any other read failure.
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return [], ""
    except OSError as exc:
        return None, f"not allowed to read it ({exc.strerror or exc})"
    last = ""
    for q in ("?mode=ro", "?mode=ro&immutable=1"):
        try:
            con = sqlite3.connect(f"file:{path}{q}", uri=True, timeout=1.0)
            try:
                cols = {r[1] for r in con.execute("PRAGMA table_info(access)")}
                if not cols:
                    return None, "no access table"
                auth = "auth_value" if "auth_value" in cols else "allowed"
                ind = "indirect_object_identifier" if "indirect_object_identifier" in cols else "''"
                rows = con.execute(f"SELECT service, client, client_type, {auth}, {ind} FROM access").fetchall()
            finally:
                con.close()
            # auth_value: 0 denied, 2 allowed, 3 limited; legacy `allowed`: 1
            return [{"service": s, "client": c, "client_type": int(t or 0), "target": i or ""}
                    for s, c, t, a, i in rows if (a == 2 if auth == "auth_value" else a == 1)], ""
        except sqlite3.Error as exc:
            last = f"{type(exc).__name__}: {exc}"
        except OSError as exc:
            last = f"{type(exc).__name__}: {exc}"
    return None, last


def installed_bundle_ids(roots: list[Path]) -> set[str] | None:
    """CFBundleIdentifier of every app/extension bundle under ``roots`` (nested ones too), or None when the walk
    hit its cap, so the caller reports nothing rather than calling an installed app missing."""
    import os
    ids: set[str] = set()
    seen = 0
    for root in roots:
        try:
            if not root.is_dir():
                continue
        except OSError:
            continue
        base = len(root.parts)
        for dirpath, dirnames, _files in os.walk(root, onerror=lambda e: None):
            seen += 1
            if seen > MAX_DIRS:
                return None
            d = Path(dirpath)
            if d.name.endswith(BUNDLE_SUFFIXES):
                try:
                    with (d / "Contents" / "Info.plist").open("rb") as fh:
                        info = plistlib.load(fh)
                    if isinstance(info, dict) and info.get("CFBundleIdentifier"):
                        ids.add(str(info["CFBundleIdentifier"]))
                except (OSError, plistlib.InvalidFileException, ValueError):
                    pass
            dirnames[:] = [x for x in dirnames if x not in SKIP_IN_BUNDLE and not x.endswith(".lproj")
                           and not os.path.islink(os.path.join(dirpath, x)) and len(d.parts) - base < MAX_DEPTH]
    return ids


def default_app_roots(home: Path) -> list[Path]:
    from . import fsutil
    return fsutil.system(*APP_ROOTS) + [home / r for r in HOME_APP_ROOTS]


def orphan_findings(grants: list[dict], installed: set[str]) -> tuple[list[Finding], set[str]]:
    """One finding per client whose strong grants outlive the app; returns the findings and those clients."""
    by_client: dict[tuple[str, int], dict[str, set[str]]] = {}
    for g in grants:
        if g["service"] not in STRONG or g.get("db") == "MDM profile":
            continue
        c, t = g["client"], g["client_type"]
        if t == 1 or c.startswith("/"):
            try:
                Path(c).stat()
                continue
            except (FileNotFoundError, NotADirectoryError):
                pass
            except OSError:               # can't look (protected folder): don't call an app missing
                continue
        elif c.startswith("com.apple.") or c in installed:
            continue
        by_client.setdefault((c, t), {}).setdefault(STRONG[g["service"]], set()).add(g["db"])
    out = []
    for (client, ctype), svcs in sorted(by_client.items()):
        cls = classify(client, ctype)
        name = cls[1] if cls else client
        kind = cls[0] if cls else ("binary" if ctype == 1 or client.startswith("/") else "app")
        what = ", ".join(sorted(svcs))
        dbs = sorted({db for v in svcs.values() for db in v})
        path_client = ctype == 1 or client.startswith("/")
        out.append(Finding(
            rule="host.tcc-orphan-grant", category="host",
            severity=Severity.MEDIUM if cls and kind != "binary" else Severity.LOW,
            title=f"{name} is no longer installed but still has {what}",
            location=f"TCC {', '.join(dbs)}", subject=f"tcc:orphan:{client}",
            detail=(f"{'The binary ' + client + ' no longer exists' if path_client else 'No app with bundle id ' + client + ' was found on this Mac'}"
                    f", yet the privacy database still grants it {what}. Deleting an app doesn't remove its grants: "
                    f"a reinstall (or a newer copy from the same developer) gets them back without asking, and "
                    f"System Settings keeps listing an app you think is gone."
                    + (" After Meta Muse was uninstalled, its Full Disk Access, Accessibility and Screen Recording "
                       "stayed on exactly like this." if client == "com.meta.endo" else "")),
            remediation=(f"`tccutil reset All {client}`, or remove it under System Settings → Privacy & Security → "
                         f"{', '.join(sorted(svcs))} (select it, press −)." if not path_client else
                         f"System Settings → Privacy & Security → {', '.join(sorted(svcs))}: remove the stale entry "
                         f"for {client} (select it, press −).")))
    return out, {c for c, _ in by_client}


def read_mdm(path: Path) -> list[dict]:
    try:
        with path.open("rb") as fh:
            doc = plistlib.load(fh)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return []
    out = []
    for client, services in (doc.items() if isinstance(doc, dict) else []):
        for svc, val in (services.items() if isinstance(services, dict) else []):
            entries = val if isinstance(val, list) else [val]
            for v in entries:
                if isinstance(v, dict) and v.get("Allowed") in (True, 1):
                    out.append({"service": svc, "client": str(client), "client_type": 1 if str(client).startswith("/")
                                else 0, "target": str(v.get("AEReceiverIdentifier") or ""), "mdm": True})
    return out


def audit(stats: dict, *, home: Path | None = None, system_db: Path = SYSTEM_DB, mdm_plist: Path = MDM_PLIST,
          force: bool = False, app_roots: list[Path] | None = None) -> list[Finding]:
    if not ENABLED and not force:
        return []
    home = home or Path.home()
    user_db = home / "Library" / "Application Support" / "com.apple.TCC" / "TCC.db"
    out: list[Finding] = []
    grants: list[dict] = []
    unreadable = []
    for label, db in (("system", system_db), ("user", user_db)):
        rows, err = read_db(db)
        if rows is None:
            unreadable.append((label, db, err))
        else:
            grants += [{**r, "db": label} for r in rows]
    grants += [{**r, "db": "MDM profile"} for r in read_mdm(mdm_plist)]
    stats["tcc_read"] = [lbl for lbl, db in (("system", system_db), ("user", user_db))
                         if lbl not in {u[0] for u in unreadable} and fsutil.exists(db)]
    if stats["tcc_read"]:
        stats["tcc_note"] = "asca could read TCC.db, so the app that launched it has Full Disk Access"
    for label, db, err in unreadable:
        out.append(Finding(
            rule="host.tcc-unreadable", category="host", severity=Severity.LOW,
            title=f"Couldn't read the {label} privacy database, so Full Disk Access grants weren't checked",
            location=str(db), subject=f"tcc:{label}",
            detail=f"{err}. TCC.db is protected: only a process with Full Disk Access can read it, which is the "
                   f"normal state for a scheduled job. This is reported so the check never passes silently.",
            remediation="Check by hand: System Settings → Privacy & Security → Full Disk Access, and Accessibility. "
                        "Remove terminals, IDEs and agent apps you don't need there. (Granting Full Disk Access to "
                        "asca's runner just to read this would itself be the risk this check is about.)"))
    # Orphans first: an uninstalled app's grants get one finding, not "can read your whole disk". Only on a real run
    # (or when a test passes app_roots), never against the CI runner's own Applications folder.
    if app_roots is not None or not force:
        installed = installed_bundle_ids(app_roots if app_roots is not None else default_app_roots(home))
        if installed is None:
            stats["tcc_orphan_check"] = "skipped: too many folders to be sure an app is missing"
        else:
            found, gone = orphan_findings(grants, installed)
            out += found
            stats["tcc_orphan_grants"] = len(found)
            grants = [g for g in grants if g["client"] not in gone]
    fda, control, screen, control_ax = {}, {}, {}, set()
    for g in grants:
        cls = classify(g["client"], g["client_type"])
        if not cls:
            continue
        if g["service"] == FDA:
            fda.setdefault((cls, g["client"]), set()).add(g["db"])
        elif g["service"] == ACCESSIBILITY or (g["service"] == APPLE_EVENTS and g["target"] in CONTROL_TARGETS):
            what = "Accessibility" if g["service"] == ACCESSIBILITY else f"Automation of {g['target']}"
            control.setdefault((cls, g["client"]), set()).add(f"{what} ({g['db']})")
            if g["service"] == ACCESSIBILITY:
                control_ax.add((cls, g["client"]))
        elif g["service"] == SCREEN:
            screen.setdefault((cls, g["client"]), set()).add(g["db"])
    stats["tcc_agent_grants"] = len(fda) + len(control)
    # Full Disk Access + Accessibility + Screen Recording on one client = it can read, see and do everything.
    # One finding (own rule, own fingerprint) instead of the separate disk and control findings.
    full = sorted(k for k in fda if k in control_ax and k in screen)
    for key in full:
        (kind, name), client = key
        what = sorted(control.pop(key))
        dbs = fda.pop(key)
        out.append(Finding(
            rule="host.tcc-agent-full-control", category="host", severity=Severity.HIGH,
            title=f"{name} ({kind}) can read your whole disk, see your screen and control every app",
            location=f"TCC {', '.join(sorted(dbs | screen[key]))}", subject=f"tcc:full:{client}",
            detail=f"Granted: Full Disk Access, Screen & System Audio Recording, {'; '.join(what)}. Together that "
                   f"is everything macOS can hand an app: read Mail, Messages and other apps' files, record the "
                   f"screen and system audio, click and type in any app. Per-app or per-folder limits inside the "
                   f"app (\"read only\", \"off\") are then rules the app keeps itself, not something macOS enforces."
                   + (" Every agent started inside it inherits all three." if kind in ("terminal", "IDE") else ""),
            remediation=f"System Settings → Privacy & Security: turn off {name} under Full Disk Access, "
                        f"Accessibility (\"Device Control and Data Access\" on macOS 27) and Screen & System Audio "
                        f"Recording, and turn on only what a task needs, when it needs it."))
    for ((kind, name), client), dbs in sorted(fda.items()):
        inherit = (" Every agent you start in it (Claude Code, Codex, Gemini CLI, Hermes …) and every node/python "
                   "script they run inherits that access." if kind in ("terminal", "IDE") else
                   " Anything this binary runs, including agent code and its tools, reads everything." if kind == "binary"
                   else " The agent can read your whole disk whenever it decides to.")
        out.append(Finding(
            rule="host.tcc-full-disk", category="host", severity=Severity.HIGH,
            title=f"{name} ({kind}) has Full Disk Access",
            location=f"TCC {', '.join(sorted(dbs))}", subject=f"tcc:fda:{client}",
            detail=f"Full Disk Access covers Mail, Messages, Safari history, other apps' data, keychains' "
                   f"files and backups.{inherit}" + (" Granted by an MDM profile." if "MDM profile" in dbs else ""),
            remediation=(f"System Settings → Privacy & Security → Full Disk Access: turn off {name}. Give agents "
                         f"access to project folders instead; macOS asks per folder (Documents, Desktop, Downloads)."
                         + (" This grant comes from an MDM profile: ask your IT admin." if "MDM profile" in dbs else ""))))
    for ((kind, name), client), what in sorted(control.items()):
        out.append(Finding(
            rule="host.tcc-app-control", category="host", severity=Severity.MEDIUM,
            title=f"{name} ({kind}) can control other apps",
            location="TCC", subject=f"tcc:control:{client}",
            detail=f"{'; '.join(sorted(what))}. An agent running inside it can click, type and script other apps, "
                   f"including approving its own prompts or running commands in another terminal.",
            remediation=f"System Settings → Privacy & Security → Accessibility / Automation: turn off {name} unless "
                        f"you need it."))
    return out
