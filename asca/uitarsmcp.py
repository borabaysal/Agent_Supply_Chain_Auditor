"""UI-TARS MCP servers in HTTP mode (``mcp.uitars-http-exposed``) and vulnerable ``mcp-http-server`` builds on disk
(``mcp.uitars-vulnerable-build``). CVE-2026-81735, VulnCheck KEV. Config text and package files only; nothing runs.

ByteDance's ``@agent-infra/mcp-server-commands``, ``-filesystem`` and ``-browser`` (from the UI-TARS-desktop repo) run
over stdio, or over HTTP when started with ``--port`` or ``--host`` (their entry points test ``options.port ||
options.host``). The HTTP server comes from the ``mcp-http-server`` package, whose ``startServer`` listened on
``HOST = host || '::'`` (every interface) in 1.2.0-beta.0 through 1.2.4 and applies no authentication unless the
caller passes middleware, which these servers don't. So the README's ``npx @agent-infra/mcp-server-commands --port
8089`` gave anyone on the network ``run_command`` (``child_process.exec``). The source fix (commit c2ad42e, PR #1918,
1 Jul 2026) kept the version at 1.2.4; npm got it on 30 Dec 2026 as ``mcp-http-server`` 1.2.5, pulled in by the
servers' 1.2.30. Pluto Security also reported DNS rebinding (GHSA-h392-jwjc-v348, not public): the server never checks
``Host`` or ``Origin``, so even a loopback-only HTTP server can be driven from a web page on the local network or a
browser extension. 1.2.5 doesn't change that.

Launch lines (every MCP config asca reads):

| Situation | Severity |
|---|---|
| HTTP mode on a non-loopback ``--host``, or without ``--host`` on a build whose default isn't known to be loopback | critical (commands), high (filesystem, browser) |
| HTTP mode bound to loopback: ``--host 127.0.0.1``/``localhost``/``::1``, or a pinned release whose build defaults to 127.0.0.1 | medium |
| stdio (no ``--port``/``--host``) | low |

Which default a launch gets: ``-commands``/``-filesystem`` pin ``mcp-http-server`` exactly (1.2.0-beta.0 to 1.2.29 ->
a ``'::'`` build; 1.1.1-beta.2 to 1.1.10 -> 1.1.x, ``'127.0.0.1'``; 1.2.30 -> 1.2.5, ``'127.0.0.1'``; read from each
release's registry ``dependencies`` and the tarballs). ``-browser`` uses a caret range, and an unpinned ``npx`` launch
reuses whatever its cache holds, so those count as unknown. ``mcp.uitars-vulnerable-build`` reads the copies on disk.

Installed copies: ``mcp-http-server/dist/startServer.js`` and ``.mjs`` under global npm folders, ``npx``'s cache
(``_npx/<hash>/node_modules``) and ``--repos`` ``node_modules`` (top level, nested under a package, pnpm's ``.pnpm``),
read as text. A ``HOST = host || '::'`` (or ``'0.0.0.0'``) default is high; a loopback default is quiet; a copy whose
default can't be read is low.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .model import Finding, Severity

RULE = "mcp.uitars-http-exposed"
RULE_BUILD = "mcp.uitars-vulnerable-build"
CVE = "CVE-2026-81735"
PLUTO = "https://pluto.security/blog/cvss-10-in-bytedance/"
CVE_URL = "https://www.cve.org/CVERecord?id=CVE-2026-81735"
REBIND = "GHSA-h392-jwjc-v348"
FIXED = "1.2.30"                  # servers' first release on mcp-http-server 1.2.5 (127.0.0.1 default), 30 Dec 2026
FIXED_LIB = "1.2.5"
LIB = "mcp-http-server"
SERVERS = {"commands": Severity.CRITICAL, "filesystem": Severity.HIGH, "browser": Severity.HIGH}
WHAT = {"commands": "`run_command`, which hands its input to a shell, so anyone who reaches the port runs commands as "
                    "you",
        "filesystem": "its file read and write tools for the folders it serves",
        "browser": "control of its browser (navigation, page scripts, downloads)"}
_PKG = re.compile(r"(?:^|/)@agent-infra/mcp-server-(commands|filesystem|browser)(?:@([^/\s]+))?(?=/|$)", re.I)
_LOOPBACK4 = re.compile(r"^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_HOST_LINE = re.compile(r"\bHOST\s*=\s*host\s*\|\|\s*(['\"`])(.*?)\1")
_ALL_IFACES = {"::", "0.0.0.0", "::0", "0:0:0:0:0:0:0:0"}
MAX_FILE = 1 << 20
MAX_NPX = 2_000                   # npx cache entries listed per cache folder

# One line, so it can be pasted (and rendered as a command): for every entry named argv[2] in the JSON file whose
# launch names an @agent-infra/mcp-server-* package, drop --port/--host and their values; .bak only when it edits.
_STDIO_EDIT = (
    "import sys,json,pathlib;p=pathlib.Path(sys.argv[1]);n=sys.argv[2];t=p.read_text();d=json.loads(t);S=[];"
    "W=lambda o:[(S.append(v[n]) if k in(\"mcpServers\",\"servers\",\"mcp_servers\") and isinstance(v,dict) and "
    "isinstance(v.get(n),dict) else 0,W(v)) for k,v in o.items()] if isinstance(o,dict) else "
    "[W(v) for v in o] if isinstance(o,list) else 0;W(d);F=(\"--port\",\"--host\");"
    "C=lambda a:[x for i,x in enumerate(a) if str(x).split(\"=\")[0] not in F and not(i and str(a[i-1]) in F)];"
    "E=[s for s in S if isinstance(s.get(\"args\"),list) and "
    "any(\"@agent-infra/mcp-server-\" in str(x) for x in [s.get(\"command\")]+s[\"args\"]) and C(s[\"args\"])!=s[\"args\"]];"
    "E or sys.exit(\"asca: no --port/--host in that server's args, edit the file by hand\");"
    "p.with_name(p.name+\".bak\").write_text(t);[s.__setitem__(\"args\",C(s[\"args\"])) for s in E];"
    "p.write_text(json.dumps(d,indent=2)+chr(10));print(\"switched to stdio; restart the app\")")


def loopback(host: str | None) -> bool:
    h = (host or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h in ("localhost", "::1") or bool(_LOOPBACK4.match(h)) or bool(_LOOPBACK4.match(h.removeprefix("::ffff:")))


def build_default(kind: str, version: str | None) -> str | None:
    """The listen default of the mcp-http-server build an exactly pinned -commands/-filesystem release depends on
    (registry `dependencies` of each release, checked against each mcp-http-server tarball). None: not decided."""
    from . import agentvers
    if not version or kind not in ("commands", "filesystem") or agentvers.parse(version) is None:
        return None
    if agentvers.in_range(version, f">= 1.2.0-beta.0, < {FIXED}"):
        return "::"
    if agentvers.in_range(version, f">= {FIXED}") or agentvers.in_range(version, ">= 1.1.1-beta.2, < 1.2.0-beta.0"):
        return "127.0.0.1"
    return None


def _flags(args: list[str]) -> tuple[bool, bool, str | None, bool]:
    """(--port given, --host given, --host value, value missing) from the server's own arguments (commander)."""
    port = host = missing = False
    value = None
    for i, a in enumerate(args):
        flag, eq, val = a.partition("=")
        if flag == "--port":
            port = True
        elif flag == "--host":
            host = True
            if eq:
                value = val
            elif i + 1 < len(args) and not args[i + 1].startswith("--"):
                value = args[i + 1]
            else:
                missing = True
    return port, host, value, missing


def _cfg_fix(location: str, name: str) -> str:
    from . import fsutil
    path = location.split("#", 1)[0]
    txt = (f"In {path}, MCP server `{name}`: remove `--port` and `--host` and their values from its arguments, so it "
           f"runs over stdio (Pluto's advice: neither bug applies when nothing is listening), then restart the app "
           f"that reads this file.")
    if os.name == "posix" and path.lower().endswith(".json"):
        q = fsutil.shq
        txt += (f" Or paste this; it saves the original as {Path(path).name}.bak first and rewrites the file with "
                f"2-space indents: `python3 -c {q(_STDIO_EDIT)} {q(path)} {q(name)}`")
    return txt


_COMPROMISED = ("If this port was ever reachable from another machine, treat the machine as compromised: look for "
                "unexpected child processes of the server, then rotate the SSH keys, cloud credentials and tokens its "
                "user can read.")


def audit_launch(location: str, name: str, argv: list[str]) -> list[Finding]:
    """An MCP client config entry (command + args)."""
    idx = kind = version = None
    for i, a in enumerate(argv):
        m = _PKG.search(str(a).replace("\\", "/"))
        if m:
            idx, kind, version = i, m.group(1).lower(), m.group(2)
            break
    if kind is None:
        return []
    pkg = f"@agent-infra/mcp-server-{kind}"
    from . import mcp
    ver = version if version and mcp._EXACT_VERSION.match(version) else None
    port, host, value, missing = _flags([str(a) for a in argv[idx + 1:]])
    label = f"{pkg}{' ' + ver if ver else ''}"
    base = (f"{CVE} (CVSS 10, in VulnCheck's KEV list): in HTTP mode these servers apply no authentication, and "
            f"`mcp-http-server` 1.2.0 to 1.2.4 listen on every interface (`HOST = host || '::'`) when no `--host` is "
            f"given; this one exposes {WHAT[kind]} ({PLUTO}). The source fix kept the version at 1.2.4; npm got it only "
            f"on 30 Dec 2026 ({pkg} {FIXED}, with mcp-http-server {FIXED_LIB}). Even on loopback, DNS rebinding "
            f"({REBIND}, reported by Pluto, unfixed) lets a web page on your local network or a browser extension use "
            f"the server, and the UI-TARS-desktop repository is archived.")
    if not (port or host):
        return [Finding(
            rule=RULE, category="mcp", severity=Severity.LOW,
            title=f"UI-TARS MCP server `{name}` ({label}) runs over stdio; adding --port would expose it ({CVE})",
            location=location, subject=f"{name}:{pkg}",
            detail=base + " This entry has no `--port`/`--host`, so nothing listens and neither bug applies; the "
                          "finding is here because the project is unmaintained and HTTP mode is one flag away.",
            remediation=("Keep it on stdio: don't add `--port` or `--host`. If you ever need HTTP, use "
                         f"`--host 127.0.0.1` on {FIXED} or later, and plan to replace this server."))]
    if host and not missing and value is not None and not loopback(value):
        sev, how = SERVERS[kind], f"It runs in HTTP mode on `--host {value}`, which isn't loopback."
    elif host and not missing and value is not None:
        sev, how = Severity.MEDIUM, (f"It runs in HTTP mode bound to `{value}`, so the network can't reach it, but "
                                     f"any page or extension that gets through DNS rebinding can.")
    else:
        default = build_default(kind, ver)
        if default == "127.0.0.1":
            sev, how = Severity.MEDIUM, (f"It runs in HTTP mode without `--host`; {label} uses an mcp-http-server "
                                         f"build that defaults to 127.0.0.1, so only DNS rebinding and local "
                                         f"processes reach it.")
        elif default:
            sev, how = SERVERS[kind], (f"It runs in HTTP mode without `--host`, and {label} pins an mcp-http-server "
                                       f"build whose default is `'::'`: every interface.")
        else:
            sev, how = SERVERS[kind], (
                "It runs in HTTP mode without `--host`. Which default it gets depends on the mcp-http-server copy it "
                + ("resolves (this package takes a version range)" if kind == "browser" and ver else
                   "starts: an unpinned `npx` launch keeps using the copy in its cache, and every release before "
                   f"30 Dec 2026 listens on every interface")
                + ". asca's `mcp.uitars-vulnerable-build` check reads the copies on disk.")
    fix = _cfg_fix(location, name)
    if sev >= Severity.HIGH:
        fix += (f" If you need HTTP, pass `--host 127.0.0.1` and run {FIXED} or later; that closes the network "
                f"exposure but not DNS rebinding. {_COMPROMISED}")
    else:
        fix += " If you keep HTTP, put an authenticating proxy in front that rejects unknown `Host` and any `Origin`."
    return [Finding(
        rule=RULE, category="mcp", severity=sev,
        title=(f"UI-TARS MCP server `{name}` ({label}) listens over HTTP with no authentication ({CVE})"
               if sev >= Severity.HIGH else
               f"UI-TARS MCP server `{name}` ({label}) runs in HTTP mode on loopback with no authentication"),
        location=location, subject=f"{name}:{pkg}", detail=base + " " + how, remediation=fix)]


# ------------------------------------------------------------------ copies on disk

def _read(p: Path) -> str | None:
    try:
        with open(p, "rb") as fh:
            return fh.read(MAX_FILE).decode("utf-8", errors="replace")
    except OSError:
        return None


def _lib_dirs(nm: Path) -> list[tuple[Path, str]]:
    """(mcp-http-server folder, package that pulls it in or "") directly in a node_modules folder, nested under a
    package there, and in pnpm's store."""
    out = [(nm / LIB, "")]
    try:
        scopes = [e for e in os.scandir(nm) if e.is_dir(follow_symlinks=False)]
    except OSError:
        return []
    for e in scopes:
        if e.name.startswith("@"):
            try:
                subs = [s for s in os.scandir(e.path) if s.is_dir(follow_symlinks=False)]
            except OSError:
                continue
            out += [(Path(s.path) / "node_modules" / LIB, f"{e.name}/{s.name}") for s in subs]
        elif e.name == ".pnpm":
            try:
                out += [(Path(s.path) / "node_modules" / LIB, "") for s in os.scandir(e.path)
                        if s.name.startswith(LIB + "@") and s.is_dir(follow_symlinks=False)]
            except OSError:
                continue
        elif e.name != LIB and not e.name.startswith("."):
            out.append((Path(e.path) / "node_modules" / LIB, e.name))
    return [(d, by) for d, by in out if (d / "package.json").is_file()]


def read_copy(d: Path) -> dict | None:
    """{version, defaults: {file: default}, files} for an mcp-http-server folder, None when it isn't one."""
    try:
        meta = json.loads((d / "package.json").read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(meta, dict) or meta.get("name") != LIB:
        return None
    defaults, files = {}, []
    for f in ("startServer.js", "startServer.mjs", "startServer.cjs"):
        p = d / "dist" / f
        text = _read(p)
        if text is None:
            continue
        files.append(p)
        hits = [m.group(2) for m in _HOST_LINE.finditer(text)]
        if hits:
            defaults[p] = hits
    return {"version": str(meta.get("version") or "?"), "defaults": defaults, "files": files}


def _npx_dirs(home: Path, env: dict) -> list[Path]:
    from . import knownmal
    out = []
    for cache in knownmal.npx_cache_dirs(home, env):
        try:
            entries = sorted(os.scandir(cache / "_npx"), key=lambda e: e.name)[:MAX_NPX]
        except OSError:
            continue
        out += [Path(e.path) for e in entries if e.is_dir(follow_symlinks=False)]
    return out


def _servers_beside(nm: Path) -> list[str]:
    try:
        return sorted(e.name for e in os.scandir(nm / "@agent-infra") if e.name.startswith("mcp-server-"))
    except OSError:
        return []


def audit_installs(home: Path, stats: dict, *, npm_roots=(), repos=(), env: dict | None = None) -> list[Finding]:
    from . import fsutil, knownmal, mcpsdk  # noqa: F401
    env = dict(os.environ) if env is None else env
    places: list[tuple[Path, str, str]] = []              # (node_modules, where label, kind)
    places += [(Path(r), f"global node_modules ({r})", "global") for r in npm_roots]
    places += [(h / "node_modules", "npx's cache", "npx") for h in _npx_dirs(home, env)]
    for r in repos:
        places += [(nm, f"repo {Path(r).name}", "repo") for nm in mcpsdk.node_modules_in(Path(r), want=(LIB, ".pnpm",
                                                                                                          "@agent-infra"))]
    out: list[Finding] = []
    seen: set = set()
    n = 0
    for nm, where, kind in places:
        for d, by in _lib_dirs(nm):
            try:
                st = d.stat()
                key = (st.st_dev, st.st_ino)
            except OSError:
                continue
            if key in seen:
                continue
            seen.add(key)
            info = read_copy(d)
            if info is None or not info["files"]:
                continue
            n += 1
            bad = {p: v for p, v in info["defaults"].items() if any(x in _ALL_IFACES for x in v)}
            ver = info["version"]
            users = [by] if by else _servers_beside(nm)
            used = (f" (pulled in by {', '.join(u if u.startswith('@') else '@agent-infra/' + u for u in users)})"
                    if users else "")
            if kind == "npx":
                entry = nm.parent
                cmd = f"`{knownmal._rm_dir(entry)}`"
                fix_where = (f"Delete that npx cache entry: {cmd}. The next `npx` start fetches the current release "
                             f"({FIXED} of the servers, with mcp-http-server {FIXED_LIB}).")
            elif kind == "global":
                owner = next((u for u in users if u.startswith("@agent-infra/")), "")
                if owner:
                    cmd = knownmal.npm_uninstall_cmd(nm, owner, windows=os.name == "nt", env=env).replace(
                        "npm uninstall -g", "npm install -g", 1) + f"@{FIXED}"
                    fix_where = f"Reinstall the server at {FIXED}, which pins mcp-http-server {FIXED_LIB}: `{cmd}`."
                else:
                    cmd = knownmal.npm_uninstall_cmd(nm, LIB, windows=os.name == "nt", env=env)
                    fix_where = f"Remove it, or install {LIB}@{FIXED_LIB}: `{cmd}`."
            else:
                fix_where = (f"In that project, move the UI-TARS server dependency to {FIXED} (or {LIB} to "
                             f"{FIXED_LIB}) and reinstall.")
            if bad:
                p = sorted(bad)[0]
                out.append(Finding(
                    rule=RULE_BUILD, category="mcp", severity=Severity.HIGH,
                    title=f"{LIB} {ver} in {where} listens on every interface by default ({CVE})",
                    location=str(p), subject=f"npm:{LIB}@{ver}",
                    detail=(f"{p} sets `HOST = host || "
                            f"'{bad[p][0]}'`{used}: a UI-TARS MCP server started with `--port` and no `--host` serves "
                            f"its tools to the whole network without authentication ({CVE}, CVSS 10, VulnCheck KEV; "
                            f"{PLUTO}). The version number doesn't tell: the fixed source also says 1.2.4, so asca "
                            f"read the default from the file (nothing was run)."),
                    remediation=(f"{fix_where} Until then, start these servers over stdio (no `--port`/`--host`) or "
                                 f"with `--host 127.0.0.1`. {_COMPROMISED}")))
            elif not info["defaults"]:
                p = info["files"][0]
                out.append(Finding(
                    rule=RULE_BUILD, category="mcp", severity=Severity.LOW,
                    title=f"{LIB} {ver} in {where}: its listen default couldn't be read",
                    location=str(p), subject=f"npm:{LIB}@{ver}",
                    detail=(f"{p} has no `HOST = host || '<address>'` line{used}, so asca can't tell this build from "
                            f"the ones that listen on every interface ({CVE}). It may be a fork or a rebuilt copy."),
                    remediation=("Check it by hand: `grep -n \"HOST\" " + fsutil.shq(p) + "`, and start the "
                                 "servers with `--host 127.0.0.1` or over stdio.")))
    stats["uitars_http_server_copies"] = n
    return out
