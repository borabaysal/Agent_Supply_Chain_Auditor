"""Is the agent guard hook actually on? Claude Code managed-source precedence, Cursor fail-open guard hooks, and
OpenCode guard plugins (``asca.opencodeguard``: switched off, not installed, or ``failureMode: "open"``).

Security vendors ship "agent guards" as agent hooks. A hook that is installed is not always a hook that runs:

* **Claude Code picks one managed source.** It ranks server-managed settings (claude.ai or a Claude apps gateway), then an
  MDM/OS policy (the macOS ``com.anthropic.claudecode`` managed preferences domain, or ``HKLM\\SOFTWARE\\Policies\\ClaudeCode``
  ``Settings``), then the managed settings files (``managed-settings.json`` plus ``managed-settings.d/*.json``), then the
  user-writable ``HKCU`` value. Under the default ``managedSourcesBehavior`` (``"first-wins"``) it uses the highest-ranked source
  that carries a policy key and silently skips the rest, hooks included, unless that source sets ``"merge"``. Microsoft
  documents exactly this for Defender's runtime-protection hooks under Claude Enterprise server-managed settings.
* **Claude Code ignores the legacy Windows path** ``C:\\ProgramData\\ClaudeCode\\managed-settings.json``.
* **``disableAllHooks: true``** in managed settings turns off every hook, managed ones included; in user settings it turns off
  user-level hooks. **``allowManagedHooksOnly: true``** in the managed source that applies blocks user-level hooks.
* **Cursor hooks fail open.** A hook that crashes, times out or exits non-zero lets the action through unless its entry in
  ``hooks.json`` sets ``failClosed: true``.

Known guard hooks are recognised only by the command shapes their installers write (source at release tags): Snyk Agent Guard
(``snyk-agent-guard.sh``/``.ps1``, agent-scan v0.7.4), Numbat (``--installed-by=numbat``, v0.3.0), SideGuard
(``<binary> hook shell|mcp``, v0.1.6) and Sage's Cursor hook (``--managed-by sage-cursor``, v0.16.0).

| finding | severity |
|---|---|
| a known guard hook that won't load (skipped managed source, legacy path, ``disableAllHooks``, ``allowManagedHooksOnly``) | high |
| other hooks in a skipped managed source; ``disableAllHooks`` in managed settings; a guard in a local managed source on a machine with cached server-managed settings and no ``"merge"``; a Cursor guard hook without ``failClosed: true`` | medium |
| ``disableAllHooks`` in your user settings with no guard installed | low |
| which managed source Claude Code uses (server-managed: unknown, nothing is fetched) | info |

Read-only and offline: settings files, plists and registry values are read, hooks are never run, and only the hook's script
path is shown (a Snyk hook command carries its push key).
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import sys
from pathlib import Path

from . import fsutil, userhooks
from .model import Finding, Severity

RULE = "agent.guard-hook-effective"
DOCS = "https://code.claude.com/docs/en/managed-settings#how-claude-code-combines-managed-sources"
CURSOR_DOCS = "https://cursor.com/docs/agent/hooks"
DEFENDER = "https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview"
CONTROL_KEYS = {"managedSourcesBehavior", "wslInheritsWindowsSettings"}
MAX_FILE = 4 << 20
DOMAIN = "com.anthropic.claudecode"

# (vendor, regex that recognises the guard's hook command, regex whose first group is the path to show)
VENDORS = [
    ("Snyk Agent Guard", re.compile(r"snyk-agent-guard(?!-discover)(?:\.(?:sh|ps1))?\b", re.I),
     re.compile(r"""([^\s'"=;&|]*snyk-agent-guard(?:\.(?:sh|ps1))?)""", re.I)),
    ("Numbat", re.compile(r"(?:^|\s)--installed-by=numbat(?:\s|$)"),
     re.compile(r"""^\s*['"]?([^'"]+?)['"]?\s+hook\s""")),
    ("SideGuard", re.compile(r"sideguard[^\s]*\s+hook\s+(?:shell|mcp)\s*$", re.I),
     re.compile(r"""^\s*['"]?(.+?)['"]?\s+hook\s+(?:shell|mcp)\s*$""", re.I)),
    ("Sage", re.compile(r"\s--managed-by\s+sage-cursor\b"),
     re.compile(r"""^\s*(?:&\s*)?['"]?([^'"]+?)['"]?\s+cursor\s""")),
]


def vendor_of(cmd: str) -> tuple[str, str] | None:
    """(vendor, script path to show) when ``cmd`` is a known guard hook's command, else None."""
    for name, match, path_re in VENDORS:
        if match.search(cmd):
            m = path_re.search(cmd)
            shown = (m.group(1) if m else "").strip()
            if not shown or "=" in shown or len(shown) > 300:
                shown = "(command not shown)"
            return name, shown
    return None


def _policy_keys(doc) -> bool:
    return isinstance(doc, dict) and any(k not in CONTROL_KEYS and v is not None for k, v in doc.items())


def _load_json(p: Path):
    """Parsed JSON object, None when missing, or the string "unreadable"."""
    if not fsutil.is_file(p):
        return None
    try:
        if p.stat().st_size > MAX_FILE:
            return "unreadable"
        doc = json.loads(p.read_text(encoding="utf-8-sig") or "{}")
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return "unreadable"
    return doc if isinstance(doc, dict) else "unreadable"


def _load_plist(p: Path):
    if not fsutil.is_file(p):
        return None
    try:
        if p.stat().st_size > MAX_FILE:
            return "unreadable"
        doc = plistlib.loads(p.read_bytes())
    except FileNotFoundError:
        return None
    except Exception:                                  # noqa: BLE001 - malformed plist: Claude Code won't start
        return "unreadable"
    return doc if isinstance(doc, dict) else "unreadable"


def read_registry() -> dict:
    """{"HKLM": str|None, "HKCU": str|None}: the ``Settings`` value under SOFTWARE\\Policies\\ClaudeCode. Windows only."""
    import winreg  # type: ignore
    out: dict = {"HKLM": None, "HKCU": None}
    for name, hive in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
        try:
            with winreg.OpenKey(hive, r"SOFTWARE\Policies\ClaudeCode") as k:
                val = winreg.QueryValueEx(k, "Settings")[0]
                out[name] = val if isinstance(val, str) else ""
        except OSError:
            pass
    return out


def _parse_reg(text):
    if text is None:
        return None
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return "unreadable"
    return doc if isinstance(doc, dict) else "unreadable"


class Source:
    """One managed-settings source: rank 1 remote (unknown), 2 MDM, 3 files, 4 HKCU."""

    def __init__(self, kind: str, rank: int, label: str):
        self.kind, self.rank, self.label = kind, rank, label
        self.docs: list[tuple[str, dict]] = []           # (location, parsed doc) in merge order
        self.unreadable: list[str] = []

    @property
    def present(self) -> bool:                          # "admin document present" (managed-settings.md)
        return bool(self.unreadable) or any(_policy_keys(d) for _, d in self.docs)

    def get(self, key: str):
        """Single value as Claude Code merges the source's documents: later document wins."""
        val = None
        for _, d in self.docs:
            if key in d and d[key] is not None:
                val = d[key]
        return val

    def carries(self, key: str) -> bool:
        return any(key in d for _, d in self.docs)


def managed_sources(home: Path, *, env: dict | None = None, root: Path | None = None, platform: str | None = None,
                    registry: dict | None = None) -> tuple[list[Source], list[str]]:
    """Local Claude Code managed sources in rank order, plus legacy Windows files Claude Code doesn't read.
    root=None: no system paths (``--home-only``). registry: read_registry()'s shape (None = none)."""
    env = dict(os.environ) if env is None else env
    platform = platform or sys.platform
    win = platform.startswith("win")
    mdm = Source("mdm", 2, "MDM policy (HKLM)" if win else "MDM profile (plist)")
    files = Source("file", 3, "managed-settings.json / managed-settings.d")
    hkcu = Source("hkcu", 4, "HKCU registry")
    legacy: list[str] = []
    reg = registry or {}
    if win:
        for src, key in ((mdm, "HKLM"), (hkcu, "HKCU")):
            doc = _parse_reg(reg.get(key))
            where = f"Registry: {key}\\SOFTWARE\\Policies\\ClaudeCode\\Settings"
            if doc == "unreadable":
                src.unreadable.append(where)
            elif doc is not None:
                src.docs.append((where, doc))
        base = Path(env["ProgramFiles"]) / "ClaudeCode" if env.get("ProgramFiles") and root is not None else None
        if env.get("ProgramData") and root is not None:
            old = Path(env["ProgramData"]) / "ClaudeCode" / "managed-settings.json"
            if fsutil.is_file(old):
                legacy.append(str(old))
    elif root is not None:
        if platform == "darwin":
            prefs = Path(root, "Library", "Managed Preferences")
            user = env.get("USER") or Path(home).name
            for p in (prefs / f"{DOMAIN}.plist", prefs / user / f"{DOMAIN}.plist"):
                doc = _load_plist(p)
                if doc == "unreadable":
                    mdm.unreadable.append(str(p))
                elif doc is not None:
                    mdm.docs.append((str(p), doc))
            base = Path(root, "Library", "Application Support", "ClaudeCode")
        else:
            base = Path(root, "etc", "claude-code")
    else:
        base = None
    if base is not None:
        doc = _load_json(base / "managed-settings.json")
        if doc == "unreadable":
            files.unreadable.append(str(base / "managed-settings.json"))
        elif doc is not None:
            files.docs.append((str(base / "managed-settings.json"), doc))
        d = base / "managed-settings.d"
        if fsutil.is_dir(d):
            try:
                names = sorted(f.name for f in d.iterdir())      # Claude Code: alphabetical
            except OSError:
                names = []
                files.unreadable.append(str(d))
            for n in names:
                if n.startswith(".") or not n.endswith(".json"):
                    continue
                doc = _load_json(d / n)
                if doc == "unreadable":
                    files.unreadable.append(str(d / n))
                elif doc is not None:
                    files.docs.append((str(d / n), doc))
    return [mdm, files, hkcu], legacy


def resolve(sources: list[Source], remote: bool) -> dict:
    """Which local sources apply. remote: a server-managed cache was seen (the live answer is unknown)."""
    admin = [s for s in sources if s.kind != "hkcu"]
    hkcu = next(s for s in sources if s.kind == "hkcu")
    top = next((s for s in admin if s.present or s.carries("managedSourcesBehavior")), None)
    merge = bool(top) and top.get("managedSourcesBehavior") == "merge"
    selected = next((s for s in admin if s.present), None)
    if merge:
        applied = [s for s in admin if s.present]
    else:
        applied = [selected] if selected else []
    if not selected and hkcu.present:
        applied = [hkcu]
    skipped = [s for s in sources if s.docs and s not in applied]
    return {"applied": applied, "skipped": skipped, "merge": merge, "remote": remote,
            "top_sets_merge_lower": bool(top) and not merge and any(
                s.get("managedSourcesBehavior") == "merge" for s in admin if s is not top)}


def _hooks(doc: dict, client: str = "Claude Code") -> list[tuple[str, str]]:
    return [(loc, cmd) for loc, _what, cmd in userhooks.hooks_in(client, doc)]


def _f(sev, title, location, subject, detail, remediation) -> Finding:
    return Finding(rule=RULE, category="agent-config", severity=sev, title=title, location=location,
                   subject=subject, detail=detail, remediation=remediation)


def _cursor_files(home: Path, env: dict, root: Path | None, platform: str) -> list[tuple[str, Path]]:
    out = [("user", Path(home) / ".cursor" / "hooks.json")]
    if root is None:
        return out
    if platform.startswith("win"):
        if env.get("ProgramData"):
            out.append(("enterprise", Path(env["ProgramData"]) / "Cursor" / "hooks.json"))
    elif platform == "darwin":
        out.append(("enterprise", Path(root, "Library", "Application Support", "Cursor", "hooks.json")))
    else:
        out.append(("enterprise", Path(root, "etc", "cursor", "hooks.json")))
    return out


def _cursor_guards(doc) -> list[tuple[str, str, str, bool]]:
    """[(loc, vendor, path, failClosed)] for known guard hooks in a Cursor hooks.json."""
    out = []
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    for event, entries in (hooks.items() if isinstance(hooks, dict) else []):
        for i, e in enumerate(entries if isinstance(entries, list) else []):
            cmd = e.get("command") if isinstance(e, dict) else None
            v = vendor_of(cmd) if isinstance(cmd, str) else None
            if v:
                out.append((f"hooks.{event}[{i}]", v[0], v[1], e.get("failClosed") is True))
    return out


def audit(home: Path, stats: dict, *, env: dict | None = None, root: Path | None = None, platform: str | None = None,
          registry: dict | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    platform = platform or sys.platform
    home = Path(home)
    out: list[Finding] = []
    if registry is None and platform.startswith("win"):
        try:
            registry = read_registry()
        except Exception:                              # noqa: BLE001 - no winreg or a registry error: no registry sources
            registry = {}
    sources, legacy = managed_sources(home, env=env, root=root, platform=platform, registry=registry)
    claude_dir = Path(env["CLAUDE_CONFIG_DIR"]) if env.get("CLAUDE_CONFIG_DIR") else home / ".claude"
    cache = home / ".claude" / "remote-settings.json"
    cache_doc = _load_json(cache)
    remote = isinstance(cache_doc, dict) and _policy_keys(cache_doc)
    remote_merge = isinstance(cache_doc, dict) and cache_doc.get("managedSourcesBehavior") == "merge"
    res = resolve(sources, remote)
    applied, skipped = res["applied"], res["skipped"]

    def get_applied(key):
        """Value Claude Code takes from the applied local sources (highest-ranked one that sets it)."""
        for s in applied:
            v = s.get(key)
            if v is not None:
                return v, s
        return None, None

    guards: list[dict] = []                            # every known guard hook seen, with where it sits
    for s in sources:
        for where, doc in s.docs:
            for loc, cmd in _hooks(doc):
                v = vendor_of(cmd)
                if v:
                    guards.append({"vendor": v[0], "path": v[1], "where": where, "loc": loc, "source": s,
                                   "scope": "managed"})
    user_files = [claude_dir / "settings.json", claude_dir / "settings.local.json"]
    user_docs = []
    for p in user_files:
        doc = _load_json(p)
        if isinstance(doc, dict):
            user_docs.append((p, doc))
            for loc, cmd in _hooks(doc):
                v = vendor_of(cmd)
                if v:
                    guards.append({"vendor": v[0], "path": v[1], "where": str(p), "loc": loc, "source": None,
                                   "scope": "user"})
    for p in legacy:
        doc = _load_json(Path(p))
        for loc, cmd in (_hooks(doc) if isinstance(doc, dict) else []):
            v = vendor_of(cmd)
            if v:
                guards.append({"vendor": v[0], "path": v[1], "where": p, "loc": loc, "source": None, "scope": "legacy"})

    # 1. managed sources Claude Code skips
    for s in skipped:
        above = applied[0].label if applied else "a higher source"
        why = (f"Claude Code applies {above} and, without `\"managedSourcesBehavior\": \"merge\"` there, skips this "
               f"source entirely" + (" (a `merge` set in a lower source has no effect)" if res["top_sets_merge_lower"]
                                     else "")
               if s.kind != "hkcu" else
               "Claude Code never applies the user-writable HKCU value below an admin document that is present")
        for where, doc in s.docs:
            hs = _hooks(doc)
            gs = [(loc, vendor_of(c)) for loc, c in hs if vendor_of(c)]
            for loc, (vendor, path) in gs:
                out.append(_f(Severity.HIGH, f"{vendor} hook won't load: its Claude Code managed source is skipped",
                              f"{where}#{loc}", f"skipped:{s.kind}:{vendor}:{loc}",
                              f"The {vendor} hook (`{path}`) is in {s.label}, but {why}. The guard is installed and "
                              f"doesn't run; `/status` lists the skipped source ({DOCS}).",
                              _merge_fix(applied, s)))
            others = [loc for loc, c in hs if not vendor_of(c)]
            if others:
                out.append(_f(Severity.MEDIUM, f"{len(others)} Claude Code hook(s) in a skipped managed source won't "
                                               f"load ({Path(where).name})",
                              where, f"skipped-hooks:{s.kind}:{Path(where).name}",
                              f"{s.label} defines hooks ({', '.join(others[:5])}{'…' if len(others) > 5 else ''}), "
                              f"but {why} ({DOCS}).", _merge_fix(applied, s)))
    # 2. legacy Windows path
    for g in [g for g in guards if g["scope"] == "legacy"]:
        out.append(_f(Severity.HIGH, f"{g['vendor']} hook won't load: Claude Code doesn't read this path",
                      f"{g['where']}#{g['loc']}", f"legacy:{g['vendor']}:{g['loc']}",
                      f"The {g['vendor']} hook (`{g['path']}`) is in `C:\\ProgramData\\ClaudeCode\\managed-settings.json`. "
                      f"Claude Code reads managed settings from `C:\\Program Files\\ClaudeCode\\` and doesn't read the "
                      f"legacy ProgramData path ({DOCS}).",
                      "Move the file to `C:\\Program Files\\ClaudeCode\\managed-settings.json` (or reinstall the "
                      "guard's managed hooks with a current installer)."))
    # 3. server-managed settings may win over local guards
    if remote and not remote_merge:
        for g in [g for g in guards if g["scope"] == "managed" and g["source"] in applied and g["source"].kind != "hkcu"]:
            out.append(_f(Severity.MEDIUM, f"{g['vendor']} hook may not load: server-managed settings were cached "
                                           f"on this machine",
                          f"{g['where']}#{g['loc']}", f"remote:{g['vendor']}:{g['loc']}",
                          f"`{cache}` holds server-managed Claude Code settings. When those still apply, Claude Code "
                          f"uses them and skips the device's managed sources, including the {g['vendor']} hook "
                          f"(`{g['path']}`), unless the server-managed settings set `\"managedSourcesBehavior\": "
                          f"\"merge\"`. asca doesn't contact claude.ai, so the live setting is unknown. Microsoft documents "
                          f"this for Defender's hooks ({DEFENDER}; {DOCS}).",
                          "Run `/status` in Claude Code: it names the managed source in use and the ones it skipped. If "
                          "the device source is skipped, have the Claude admin add `\"managedSourcesBehavior\": \"merge\"` "
                          "to the server-managed settings (Claude Code 2.1.242+)."))
    # 4. disableAllHooks / allowManagedHooksOnly
    dah, dah_src = get_applied("disableAllHooks")
    if dah is True:
        gl = [g for g in guards if g["scope"] in ("managed", "user")]
        loc = dah_src.docs[-1][0] if dah_src and dah_src.docs else "managed settings"
        out.append(_f(Severity.HIGH if gl else Severity.MEDIUM,
                      ("Claude Code managed settings turn off every hook, including "
                       + ", ".join(sorted({g['vendor'] for g in gl}))) if gl else
                      "Claude Code managed settings turn off every hook",
                      f"{loc}#disableAllHooks", "disableAllHooks:managed",
                      "`disableAllHooks: true` in the managed source Claude Code applies disables every configured hook, "
                      "managed ones included" + (f": the {', '.join(sorted({g['vendor'] for g in gl}))} hook doesn't run"
                                                 if gl else "") + ". A status line is turned off too.",
                      "Remove `disableAllHooks` from managed settings unless hooks are meant to be off for everyone."))
    amo, _ = get_applied("allowManagedHooksOnly")
    if res["merge"]:
        amo = True if any(s.get("allowManagedHooksOnly") is True for s in applied) else amo
    for g in [g for g in guards if g["scope"] == "user"]:
        if amo is True:
            out.append(_f(Severity.HIGH, f"{g['vendor']} hook won't load: managed settings allow only managed hooks",
                          f"{g['where']}#{g['loc']}", f"managed-only:{g['vendor']}:{g['loc']}",
                          f"The {g['vendor']} hook (`{g['path']}`) is in your user settings, and the managed settings "
                          f"Claude Code applies set `allowManagedHooksOnly: true`, which blocks user, project and local "
                          f"hooks.", "Install the guard's managed hooks instead (its installer's managed mode), or deploy "
                                     "the hook in the same managed settings."))
    for p, doc in user_docs:
        if doc.get("disableAllHooks") is True and dah is not True:
            gl = [g for g in guards if g["scope"] == "user"]
            out.append(_f(Severity.HIGH if gl else Severity.LOW,
                          (f"Your Claude Code settings turn off hooks, including "
                           f"{', '.join(sorted({g['vendor'] for g in gl}))}") if gl else
                          "Your Claude Code settings turn off your hooks",
                          f"{p}#disableAllHooks", f"disableAllHooks:{p.name}",
                          "`disableAllHooks: true` in user settings turns off user, project and local hooks"
                          + (f", so the {', '.join(sorted({g['vendor'] for g in gl}))} hook in your user settings "
                             f"doesn't run" if gl else "") + ". Managed hooks keep running. A project's "
                          "`disableAllHooks: false` overrides it in that project.",
                          "Remove `disableAllHooks` if you didn't set it on purpose."))
    # 5. Cursor guard hooks that fail open
    cur_guards = 0
    for scope, p in _cursor_files(home, env, root, platform):
        doc = _load_json(p)
        if not isinstance(doc, dict):
            continue
        for loc, vendor, path, closed in _cursor_guards(doc):
            cur_guards += 1
            if closed:
                continue
            out.append(_f(Severity.MEDIUM, f"Cursor {vendor} hook lets actions through when it fails",
                          f"{p}#{loc}", f"cursor-failopen:{vendor}:{loc}",
                          f"The {vendor} hook (`{path}`) in {'your' if scope == 'user' else 'the enterprise'} "
                          f"`hooks.json` has no `failClosed: true`. Cursor lets the action proceed when a hook crashes, "
                          f"times out, exits non-zero or prints nothing ({CURSOR_DOCS}), so a guard that can't reach "
                          f"its service or is killed doesn't block anything.",
                          "If the guard must block, add `\"failClosed\": true` to its entry (expect blocked actions when "
                          "the guard's service is down); otherwise accept this finding in the baseline."))
    # 6. summary of which Claude Code managed source applies
    if any(s.docs or s.unreadable for s in sources) or any(g["scope"] != "legacy" for g in guards):
        parts = [f"applies: {', '.join(s.label for s in applied) or 'no device-managed source'}"
                 + (" (merged)" if res["merge"] and len(applied) > 1 else "")]
        if skipped:
            parts.append(f"skipped: {', '.join(s.label for s in skipped)}")
        parts.append("server-managed settings: " + ("a cached copy is on this machine; live state unknown" if remote
                                                     else "unknown (asca doesn't contact claude.ai)"))
        loaded = sorted({g["vendor"] for g in guards if g["scope"] in ("managed", "user")})
        out.append(_f(Severity.INFO, "Which Claude Code managed settings source applies",
                      next((w for s in sources for w, _ in s.docs), str(claude_dir / "settings.json")),
                      "managed-source", "; ".join(parts) + "."
                      + (f" Guard hooks found: {', '.join(loaded)}." if loaded else ""),
                      "Run `/status` in Claude Code to confirm: it names the managed source in use and the ones it "
                      "skipped."))
    stats["guard_hooks"] = len([g for g in guards]) + cur_guards
    return out


def audit_opencode(home: Path, stats: dict, *, env: dict | None = None, root: Path | None = None,
                   platform: str | None = None, registry: dict | None = None) -> list[Finding]:
    """OpenCode guard plugins under the same rule (``asca.opencodeguard``): the Falcon Guardian collector switched
    off, blocked by a policy, declared but not installed, or set to ``failureMode: "open"``. Its own entry point so
    the CLI can skip it (``--no-opencode-guard``) and run it in its own ``_guard``."""
    from . import opencodeguard
    env = dict(os.environ) if env is None else env
    platform = platform or sys.platform
    if registry is None and platform.startswith("win"):
        try:
            registry = opencodeguard.read_registry()
        except Exception:                              # noqa: BLE001 - no winreg or a registry error: no registry sources
            registry = {}
    out, n = opencodeguard.audit(Path(home), env=env, root=root, platform=platform, registry=registry)
    stats["guard_hooks"] = stats.get("guard_hooks", 0) + n
    return out


def _merge_fix(applied, skipped) -> str:
    if skipped.kind == "hkcu":
        return "Put the hook in the admin source Claude Code applies (MDM policy or managed settings file)."
    top = applied[0].label if applied else "the highest-ranked managed source"
    return (f"Either move the hook into {top}, or add `\"managedSourcesBehavior\": \"merge\"` to {top} (and to "
            f"server-managed settings if you use them; Claude Code 2.1.242+). Merging also adds the lower sources' "
            f"allow rules, so only do it when every lower source is admin-controlled.")
