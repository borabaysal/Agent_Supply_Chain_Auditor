"""OpenCode guard plugins (``agent.guard-hook-effective``): is the Falcon Guardian plugin declared, installed, loaded and
set to fail closed?

OpenCode 2 loads plugins from ``plugins`` (and the v1 ``plugin`` key, migrated) in ``opencode.json(c)``, and from the
``plugin/`` and ``plugins/`` folders of each config directory (anomalyco/opencode ``config/plugin/source.ts``,
``plugin/source-directory.ts``, ``config/normalize.ts``). Host-level sources, in the order their entries are applied:
folders discovered under the global and system config directories, then the global ``opencode.json``/``.jsonc``
(``$OPENCODE_CONFIG_DIR`` or ``$XDG_CONFIG_HOME/opencode``), ``$OPENCODE_CONFIG``, ``$OPENCODE_CONFIG_CONTENT``, and last
the managed config (``/etc/opencode``, ``/Library/Application Support/opencode``, ``C:\\ProgramData\\opencode``, the
``ai.opencode.managed`` MDM plist, ``HKLM\\SOFTWARE\\Policies\\opencode`` ``Config``). A ``-<plugin id>``, ``-*`` or
``-<prefix>.*`` entry switches a plugin off until a later entry adds it again, and a ``plugin.use`` deny policy keeps it
from loading (``plugin/supervisor.ts``, ``plugin/module.ts``, ``managed-policy.ts``). Package plugins are installed into
``$XDG_CACHE_HOME/opencode/npm/<name>@<spec>/<generation>/node_modules/<name>`` (``@opencode/util`` ``npm.ts``); at
startup OpenCode loads what is cached and installs missing packages in the background.

Known guard plugins (from the vendor's own package): CrowdStrike Falcon Guardian's OpenCode collector, npm
``@crowdstrike/falcon-guardian-opencode-collector``, plugin ID ``falcon-guardian``. Its ``options`` are ``baseURL``,
``timeout`` (seconds) and ``failureMode`` (``"open"`` or ``"closed"``, default ``"closed"``); the token comes from
``CS_AIDR_TOKEN``. With ``failureMode: "open"`` every prompt and tool call is allowed when Falcon Guardian gives no
verdict (no token, service down, timeout). Invalid options or a ``baseURL`` outside ``*.crowdstrike.com`` /
``*.collector-crowdstrike.com`` make every request fail (1.0.0 - 1.1.0, ``src/guard.ts``).

| finding | severity |
|---|---|
| the guard is switched off by a later ``-`` entry, blocked by a ``plugin.use`` deny, or declared but not installed | medium |
| ``failureMode: "open"`` (the title says so when a rejected ``baseURL`` means it never gets a verdict) | medium |
| invalid plugin options (the guard blocks every prompt and tool call) | low |
| the guard is declared, installed and fails closed (explicitly or by the plugin's ``"closed"`` default) | info |

No known guard plugin fails open by default (Falcon Guardian's default is ``"closed"``), so a missing ``failureMode``
is reported as closed; a guard with an open default would be added here with its own documented default.

Read-only and offline: config files, the plist and the registry value are read as text, the plugin is never loaded
or run, and ``CS_AIDR_TOKEN`` is reported as set or not set only.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import urllib.parse
from pathlib import Path, PureWindowsPath

from . import fsutil
from .model import Finding, Severity

RULE = "agent.guard-hook-effective"              # same rule as asca.guardhook (Claude Code / Cursor guard hooks)
DOCS = "https://opencode.ai/docs/plugins"
PKG = "@crowdstrike/falcon-guardian-opencode-collector"
PLUGIN_ID = "falcon-guardian"
VENDOR = "Falcon Guardian"
REPO_SLUG = "crowdstrike/falcon-guardian-opencode-collector"
GIT_RE = re.compile(r"(?:^|[/:])" + re.escape(REPO_SLUG) + r"(?:\.git)?(?:#|$)")   # github:, git+https:, owner/repo
NAMES = ("opencode.json", "opencode.jsonc")      # config/discovery.ts `names`
DIR_NAMES = ("plugin", "plugins")               # plugin/source-directory.ts `names`
PLIST = "ai.opencode.managed.plist"
PLIST_METADATA = {"PayloadDisplayName", "PayloadIdentifier", "PayloadType", "PayloadUUID", "PayloadVersion",
                  "_manualProfile"}
ALLOWED_HOST = re.compile(r"\.(collector-)?crowdstrike\.com$")
MAX_FILE = 4 << 20
WIN_ILLEGAL = set('<>:"|?*')


def _win_system_dir(env: dict) -> Path:
    """``C:\\ProgramData\\opencode`` on the drive Windows runs from (OpenCode ignores ``%ProgramData%``)."""
    drive = PureWindowsPath(env.get("SystemRoot") or env.get("windir") or "C:\\Windows").drive or "C:"
    return Path(drive + "\\", "ProgramData", "opencode")


def read_registry() -> dict:
    """{"OPENCODE": str|None}: the ``Config`` REG_SZ under ``HKLM\\SOFTWARE\\Policies\\opencode`` in the 64-bit view
    (anomalyco/opencode ``config/host.ts`` ``registryConfig``). Windows only."""
    import winreg  # type: ignore
    out: dict = {"OPENCODE": None}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\opencode", 0,
                            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)) as k:
            val = winreg.QueryValueEx(k, "Config")[0]
            out["OPENCODE"] = val if isinstance(val, str) else None
    except OSError:
        pass
    return out


def _load_text(text: str):
    from .discover import _strip_jsonc
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(_strip_jsonc(text))


def _load_file(p: Path):
    """Parsed object, None when missing or unreadable (parse errors are reported by the MCP config audit)."""
    if not fsutil.is_file(p):
        return None
    try:
        if p.stat().st_size > MAX_FILE:
            return None
        doc = _load_text(p.read_text(encoding="utf-8-sig", errors="replace") or "{}")
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _load_plist(p: Path):
    if not fsutil.is_file(p):
        return None
    try:
        if p.stat().st_size > MAX_FILE:
            return None
        doc = plistlib.loads(p.read_bytes())
    except Exception:                                  # noqa: BLE001 - malformed plist: OpenCode skips it too
        return None
    return {k: v for k, v in doc.items() if k not in PLIST_METADATA} if isinstance(doc, dict) else None


def _dirs(home: Path, env: dict, root: Path | None, platform: str) -> tuple[Path, Path | None, Path]:
    """(global config dir, system config dir or None, cache dir)."""
    if env.get("OPENCODE_CONFIG_DIR"):
        glob = Path(env["OPENCODE_CONFIG_DIR"]).expanduser()
    else:
        glob = (Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else home / ".config") / "opencode"
    cache = (Path(env["XDG_CACHE_HOME"]) if env.get("XDG_CACHE_HOME") else home / ".cache") / "opencode"
    system = None
    if root is not None:
        if platform.startswith("win"):            # a test root stands in for the system drive
            r = Path(root).resolve()
            system = _win_system_dir(env) if str(r) == r.anchor else Path(r, "ProgramData", "opencode")
        elif platform == "darwin":
            system = Path(root, "Library", "Application Support", "opencode")
        else:
            system = Path(root, "etc", "opencode")
    return glob, system, cache


def _documents(home: Path, env: dict, root: Path | None, platform: str, registry: dict | None) -> list[dict]:
    """Config documents in OpenCode's load order: [{path, scope, doc, dir}] (scope "user", "env" or "managed")."""
    glob, system, _ = _dirs(home, env, root, platform)
    out: list[dict] = []
    for n in NAMES:
        d = _load_file(glob / n)
        if d is not None:
            out.append({"path": str(glob / n), "scope": "user", "doc": d, "dir": glob})
    if env.get("OPENCODE_CONFIG"):
        p = Path(env["OPENCODE_CONFIG"]).expanduser()
        d = _load_file(p)
        if d is not None:
            out.append({"path": str(p), "scope": "user", "doc": d, "dir": p.parent})
    if env.get("OPENCODE_CONFIG_CONTENT"):
        try:
            d = _load_text(env["OPENCODE_CONFIG_CONTENT"])
        except ValueError:
            d = None
        if isinstance(d, dict):
            out.append({"path": "$OPENCODE_CONFIG_CONTENT", "scope": "env", "doc": d, "dir": None})
    if system is not None:
        for n in NAMES:
            d = _load_file(system / n)
            if d is not None:
                out.append({"path": str(system / n), "scope": "managed", "doc": d, "dir": system})
        if platform == "darwin" and root is not None:
            prefs = Path(root, "Library", "Managed Preferences")
            user = env.get("USER") or Path(home).name
            cands = ([prefs / user / PLIST] if user and user not in (".", "..") and "/" not in user else []) + \
                [prefs / PLIST]
            for p in cands:                                # most specific first; the first one present wins
                if fsutil.is_file(p):
                    d = _load_plist(p)
                    if d is not None:
                        out.append({"path": str(p), "scope": "managed", "doc": d, "dir": p.parent})
                    break
        if platform.startswith("win") and isinstance((registry or {}).get("OPENCODE"), str):
            try:
                d = _load_text(registry["OPENCODE"])
            except ValueError:
                d = None
            if isinstance(d, dict):
                out.append({"path": "Registry: HKLM\\SOFTWARE\\Policies\\opencode\\Config", "scope": "managed",
                            "doc": d, "dir": system})
    return out


def _entries(doc: dict) -> list[tuple[str, object, dict | None]]:
    """[(location, spec, options)] from v1 ``plugin`` (string or [spec, options]) then ``plugins`` (string or
    {package, options}), as config/normalize.ts concatenates them."""
    out = []
    for key in ("plugin", "plugins"):
        items = doc.get(key)
        for i, e in enumerate(items if isinstance(items, list) else []):
            loc = f"{key}[{i}]"
            if isinstance(e, str):
                out.append((loc, e, {}))
            elif key == "plugin" and isinstance(e, list) and len(e) == 2 and isinstance(e[0], str) \
                    and isinstance(e[1], dict):
                out.append((loc, e[0], e[1]))
            elif key == "plugins" and isinstance(e, dict) and isinstance(e.get("package"), str) \
                    and isinstance(e.get("options", {}), dict):
                out.append((loc, e["package"], e.get("options") or {}))
    return out


def _pkg_name(p: Path) -> str | None:
    d = _load_file(p / "package.json")
    return d.get("name") if isinstance(d, dict) and isinstance(d.get("name"), str) else None


def _pkg_version(p: Path) -> str | None:
    d = _load_file(p / "package.json")
    return str(d["version"]) if isinstance(d, dict) and isinstance(d.get("version"), str) else None


def _sanitize(s: str, platform: str) -> str:
    if not platform.startswith("win"):
        return s
    return "".join("_" if (c in WIN_ILLEGAL or ord(c) < 32) else c for c in s)


def _git_slug(spec: str) -> str:
    t = spec.split("#")[0]
    try:
        t = urllib.parse.unquote(t, errors="strict")
    except UnicodeDecodeError:
        pass
    t = re.sub(r"\.git$", "", t, flags=re.I)
    last = re.split(r"[/:\\]", t)[-1]
    return re.sub(r"^-+|-+$", "", re.sub(r"[^a-zA-Z0-9._-]+", "-", last)) or "repository"


def classify(spec: str, base: Path | None, home: Path) -> dict | None:
    """What a plugin spec names, when it is the guard: {kind: registry|git|local, key, path?}. None otherwise."""
    s = spec.strip()
    low = s.lower()
    if low == PKG or low.startswith(PKG + "@"):
        rest = s[len(PKG) + 1:] if len(s) > len(PKG) else ""
        if rest.startswith("npm:") or "/" in rest:                 # alias or an odd spec: not modelled
            return None
        return {"kind": "registry", "target": PKG, "key": f"{PKG}@{rest or 'latest'}"}
    if GIT_RE.search(low) and not low.startswith(("@", "./", "../", "/", "~", "file:")):
        return {"kind": "git", "target": s, "key": f"git-{_git_slug(s)}-{hashlib.sha256(s.encode()).hexdigest()[:12]}"}
    if s.startswith("file://"):
        p = Path(urllib.parse.unquote(urllib.parse.urlsplit(s).path))
    elif s.startswith(("./", "../")):
        if base is None:
            return None
        p = Path(os.path.normpath(Path(base) / s))
    elif s.startswith("~"):
        p = Path(home) / s[1:].lstrip("/\\")
    elif os.path.isabs(s) or PureWindowsPath(s).drive:
        p = Path(s)
    else:
        return None
    if fsutil.is_dir(p) and _pkg_name(p) == PKG:                    # a local copy, recognised by its package.json
        return {"kind": "local", "target": str(p), "path": p}
    return None


def _installed(g: dict, cache: Path, platform: str) -> tuple[bool, str | None, str | None]:
    """(installed, version, where) for a guard target, read from OpenCode's npm cache or the local folder."""
    if g["kind"] == "local":
        return True, _pkg_version(g["path"]), str(g["path"])
    d = cache / "npm" / _sanitize(g["key"], platform)
    try:
        names = os.listdir(d) if fsutil.is_dir(d) else []
    except OSError:
        names = []
    gens = sorted((n for n in names if n.isdigit() and f"{n}.rejected" not in names), key=int)
    if not gens:
        return False, None, str(d)
    pkg = d / gens[-1] / "node_modules" / "@crowdstrike" / "falcon-guardian-opencode-collector"
    if not fsutil.is_dir(pkg):
        return False, None, str(d)
    return True, _pkg_version(pkg), str(pkg)


def _wild(value: str, pattern: str, ignore_case: bool) -> bool:
    """anomalyco/opencode util/wildcard.ts: `*` any run, `?` one character, whole value."""
    v, pat = value.replace("\\", "/"), pattern.replace("\\", "/")
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pat)
    if rx.endswith("\\ .*"):
        rx = rx[:-4] + "( .*)?"
    return re.fullmatch(rx, v, re.S | (re.I if ignore_case else 0)) is not None


def _policy_deny(docs: list[dict], g: dict, spec: str, platform: str) -> tuple[bool, str | None]:
    """Whether a ``plugin.use`` policy denies the guard: the earliest-loaded document with a matching statement
    decides (managed ones first, in reverse load order), and within it the last matching statement."""
    managed = [d for d in docs if d["scope"] == "managed"]
    order = list(reversed(managed)) + [d for d in docs if d["scope"] == "user"] + \
        [d for d in docs if d["scope"] == "env"]
    target = {"registry": PKG, "git": g["target"], "local": g["target"]}[g["kind"]]
    ic = platform.startswith("win")
    for d in order:
        pol = d["doc"].get("policies")
        hit = None
        for st in (pol if isinstance(pol, list) else []):
            if not (isinstance(st, dict) and st.get("action") == "plugin.use" and isinstance(st.get("resource"), str)
                    and st.get("effect") in ("allow", "deny")):
                continue
            res = st["resource"]
            if st["effect"] == "deny":
                m = _wild(target, res, ic) or _wild(spec, res, ic)
            else:
                m = not (res != "*" and re.search(r"[*?]", res) and not os.path.isabs(target) and ":" in target) \
                    and _wild(target, res, ic)
            if m:
                hit = st
        if hit is not None:
            return hit["effect"] == "deny", d["path"]
    return False, None


def _selects(selector: str, plugin_id: str) -> bool:
    """plugin/supervisor.ts `matches`."""
    return selector == "*" or (plugin_id.startswith(selector[:-1]) if selector.endswith(".*") else selector == plugin_id)


def _f(sev, title, location, subject, detail, remediation) -> Finding:
    return Finding(rule=RULE, category="agent-config", severity=sev, title=title, location=location,
                   subject=subject, detail=detail, remediation=remediation)


def _options_problem(opts: dict) -> tuple[str | None, bool]:
    """(why the plugin's option check fails, baseURL rejected). Mirrors src/guard.ts `Options` and `config`."""
    bad = []
    if "baseURL" in opts and not isinstance(opts["baseURL"], str):
        bad.append("`baseURL` must be a string")
    t = opts.get("timeout")
    if "timeout" in opts and (isinstance(t, bool) or not isinstance(t, (int, float))):
        bad.append("`timeout` must be a number of seconds")
    if "failureMode" in opts and opts["failureMode"] not in ("open", "closed"):
        bad.append("`failureMode` must be \"open\" or \"closed\"")
    if bad:
        return "; ".join(bad), False
    url = opts.get("baseURL")
    if isinstance(url, str):
        try:
            u = urllib.parse.urlsplit(url)
            host = (u.hostname or "").lower()
        except ValueError:
            u, host = None, ""
        if u is None or u.scheme.lower() != "https" or not ALLOWED_HOST.search(host):
            return (f"`baseURL` isn't an https URL on *.crowdstrike.com or *.collector-crowdstrike.com, so the plugin "
                    f"refuses to send anything"), True
    return None, False


def audit(home: Path, *, env: dict, root: Path | None, platform: str, registry: dict | None = None
          ) -> tuple[list[Finding], int]:
    """(findings, number of guard plugin declarations seen)."""
    home = Path(home)
    glob, system, cache = _dirs(home, env, root, platform)
    docs = _documents(home, env, root, platform, registry)
    ops: list[dict] = []
    for scope, base in (("user", glob), ("managed", system)):          # folder discovery comes first
        if base is None:
            continue
        for sub in DIR_NAMES:
            folder = base / sub
            try:
                kids = sorted(folder.iterdir(), key=lambda p: str(p)) if fsutil.is_dir(folder) else []
            except OSError:
                kids = []
            for k in kids:
                if fsutil.is_dir(k) and _pkg_name(k) == PKG:
                    ops.append({"op": "add", "spec": str(k), "opts": {}, "scope": scope, "where": str(k),
                                "g": {"kind": "local", "target": str(k), "path": k}})
    for d in docs:
        for loc, spec, opts in _entries(d["doc"]):
            where = f"{d['path']}#{loc}"
            if isinstance(spec, str) and spec.startswith("-") and len(spec) > 1:
                ops.append({"op": "remove", "sel": spec[1:], "scope": d["scope"], "where": where})
                continue
            if spec == "*" or spec.endswith(".*") or spec.startswith("opencode.") or spec == PLUGIN_ID:
                ops.append({"op": "select", "sel": spec, "scope": d["scope"], "where": where})
                continue
            g = classify(spec, d["dir"], home)
            if g:
                ops.append({"op": "add", "spec": spec, "opts": opts, "scope": d["scope"], "where": where, "g": g})
    declared = [o for o in ops if o["op"] == "add"]
    if not declared:
        return [], 0

    packages: dict[str, dict] = {}                 # target -> add op, in OpenCode's Map insertion order
    enabled = False
    off_by: dict | None = None
    blocked_by: str | None = None
    for o in ops:
        if o["op"] == "remove":
            if packages and _selects(o["sel"], PLUGIN_ID) and enabled:
                enabled, off_by = False, o
        elif o["op"] == "select":
            if packages and _selects(o["sel"], PLUGIN_ID) and not enabled:
                enabled, off_by = True, None
        else:
            t = o["g"]["target"]
            denied, pol = _policy_deny(docs, o["g"], o["spec"], platform)
            if denied:                                 # supervisor.ts: drops the target and disables its plugin ID
                if packages.pop(t, None) is not None:
                    enabled = False
                blocked_by = pol
                continue
            packages[t] = o
            enabled, off_by = True, None
    token = "is set" if env.get("CS_AIDR_TOKEN") else "isn't set"
    out: list[Finding] = []
    if not packages or not enabled:
        last = declared[-1]
        sev = Severity.MEDIUM
        if off_by is not None and packages:
            out.append(_f(sev, f"OpenCode {VENDOR} plugin is switched off by a `-{off_by['sel']}` entry",
                          off_by["where"], f"opencode-off:{last['g']['target']}",
                          f"The {VENDOR} guard plugin is declared in {last['where']}, but `-{off_by['sel']}` in "
                          f"{off_by['where']} comes later and removes the `{PLUGIN_ID}` plugin, so OpenCode runs "
                          f"without it. Only two built-in policy plugins ignore removals ({DOCS}).",
                          f"Remove `-{off_by['sel']}` from {off_by['where'].split('#')[0]}, or declare the guard in "
                          f"the managed config ({system or '/etc/opencode'}/opencode.json): managed `plugins` entries "
                          f"are applied last, so user and project removals can't switch it off."))
        else:
            out.append(_f(sev, f"OpenCode {VENDOR} plugin is blocked by a plugin.use policy",
                          blocked_by or last["where"], f"opencode-blocked:{last['g']['target']}",
                          f"The {VENDOR} guard plugin is declared in {last['where']}, but a `plugin.use` policy with "
                          f"`\"effect\": \"deny\"` in {blocked_by} matches it, and OpenCode doesn't load a denied "
                          f"plugin however it was configured (https://opencode.ai/docs/policies).",
                          f"Remove the deny statement or add an earlier-loaded `{{\"action\": \"plugin.use\", "
                          f"\"resource\": \"{PKG}\", \"effect\": \"allow\"}}` in the managed config."))
        return out, len(declared)

    o = next(iter(packages.values()))                # duplicate plugin IDs: the first in boot order runs
    g, opts = o["g"], o["opts"] if isinstance(o["opts"], dict) else {}
    managed = o["scope"] == "managed"
    installed, version, where = _installed(g, cache, platform)
    subj = g["target"]
    scope_note = ("It is declared in managed config, which user and project configs can't switch off."
                  if managed else
                  f"It is declared in user config: a project's opencode.json with `\"-{PLUGIN_ID}\"` in `plugins` "
                  f"switches it off in that project.")
    if not installed:
        out.append(_f(Severity.MEDIUM, f"OpenCode {VENDOR} plugin is declared but not installed",
                      o["where"], f"opencode-notinstalled:{subj}",
                      f"{o['where']} loads `{o['spec']}`, but OpenCode's plugin cache has no installed copy "
                      f"(`{where}`). At startup OpenCode loads cached plugins and installs missing ones in the "
                      f"background, so sessions run without the guard until an install succeeds; a blocked registry "
                      f"or a failed install leaves it off ({DOCS}).",
                      "Restart the OpenCode server with network access to the npm registry (`opencode service "
                      "restart`), then check `opencode plugin list` shows the plugin as active."))
        return out, len(declared)
    problem, bad_url = _options_problem(opts)
    mode = opts.get("failureMode") if opts.get("failureMode") in ("open", "closed") else None
    ver = f" {version}" if version else ""
    if mode == "open":
        out.append(_f(Severity.MEDIUM, f"OpenCode {VENDOR} plugin lets everything through when it can't get a verdict"
                      + (" (and it never can)" if bad_url else ""),
                      o["where"], f"opencode-failopen:{subj}",
                      f"The {VENDOR} plugin{ver} (`{where}`) sets `\"failureMode\": \"open\"`: when Falcon Guardian "
                      f"gives no verdict (no token, service unreachable, timeout) the prompt or tool call is allowed. "
                      + (f"{problem}, so every check fails and the guard allows everything. " if bad_url else "")
                      + f"CS_AIDR_TOKEN {token} in the environment asca runs in (the OpenCode server's own environment "
                      f"may differ). {scope_note}",
                      "If the guard must block, set `\"failureMode\": \"closed\"` in the plugin's `options` (or drop "
                      "the key: closed is the default) and run `opencode service restart`; expect blocked prompts "
                      "and tool calls while Falcon Guardian is unreachable. Otherwise accept this finding in the "
                      "baseline."))
        return out, len(declared)
    if problem:
        out.append(_f(Severity.LOW, f"OpenCode {VENDOR} plugin options are invalid: it blocks every prompt and tool call",
                      o["where"], f"opencode-invalid:{subj}",
                      f"{problem}. The plugin then has no usable token and, failing closed, blocks every prompt and "
                      f"tool call, which usually ends with the plugin being removed.",
                      "Fix the options: `failureMode` is \"open\" or \"closed\", `timeout` a number of seconds, "
                      "`baseURL` an https URL on *.crowdstrike.com or *.collector-crowdstrike.com (or leave it out)."))
        return out, len(declared)
    out.append(_f(Severity.INFO, f"OpenCode {VENDOR} plugin is installed and fails closed", o["where"],
                  "opencode-guard",
                  f"{VENDOR} plugin{ver} at `{where}`, failureMode {mode or 'closed (default)'}. CS_AIDR_TOKEN {token} "
                  f"in the environment asca runs in. {scope_note}",
                  "Run `opencode plugin list` to confirm it is active."))
    return out, len(declared)
