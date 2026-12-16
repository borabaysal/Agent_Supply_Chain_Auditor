"""Vite dev servers reachable from the network on a vulnerable Vite (``repo.vite-exposed-vulnerable``), and what the
two in-the-wild kits leave on the host (``host.vite-kit``). Static only: nothing in a repo is run, no server is probed.

CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 (critical, CISA KEV since 11 Dec 2026): one HTTP request to a Vite dev server
runs code inside it, but "only apps that explicitly expose the Vite dev server to the network (using ``--host`` or
``server.host``)" are affected. ``vite preview`` doesn't resolve the affected virtual modules. Fixed in vite 8.3.7,
8.2.5 (never published to npm; 8.2.6 is the first 8.2 release with the fix), 8.1.7, 7.3.8 and 6.4.6 (4.x and 5.x get
no fix), and vite-plus 1.5.1.

Per project folder (``package.json``, up to 3 levels below the repo root, dependency folders skipped):

- **version** from ``node_modules/vite/package.json`` / ``node_modules/vite-plus/package.json`` (installed), else
  ``package-lock.json``, ``pnpm-lock.yaml`` or ``yarn.lock``, in the project folder or the repo root. vite-plus
  installs Vite under ``node_modules/vite`` as an npm alias of ``@voidzero-dev/vite-plus-core``, so that
  ``package.json``'s ``name`` decides which table applies.
- **exposure**: an npm script that starts ``vite``/``vite dev``/``vite serve`` with ``--host`` (bare, or a
  non-loopback value); ``server.host`` set to ``true``, ``'0.0.0.0'`` or ``'::'`` in ``vite.config.*`` (``preview.host``
  doesn't count; an expression such as ``process.env.HOST`` is "unknown"); a compose service publishing container
  port 5173 on all interfaces; ``appPort`` 5173 in ``.devcontainer/devcontainer.json`` (``forwardPorts`` forwards to
  localhost only, so it doesn't count).

| version | exposure | severity |
|---|---|---|
| vulnerable | exposed | critical |
| vulnerable | set from a variable (unknown) | high |
| vulnerable | not exposed | medium (``vite --host``, often typed by agents in containers, turns it critical) |
| unreadable | exposed | medium |
| fixed | exposed | low |

Host (``host.vite-kit``, Lupovis 13 and 14 Dec 2026): the _sw_rpc kit appends the operator's ed25519 key to
``~/.ssh/authorized_keys`` and ``/root/.ssh/authorized_keys`` (the comment is the victim's own ``user@host``, so the
key body is matched) and, through the Docker socket, writes ``/etc/sudoers.d/99-<user>`` with ``<user>
ALL=(ALL) NOPASSWD:ALL``. LILITH_VITE_V3 writes ``/tmp/.ls1a``; the 14-December crews drop ``/dev/shm/.kworker`` or
``/usr/local/lib/.libsystemd/systemd-helper`` via ``/tmp/.d.sh``. Files are checked by name (the key by content);
nothing is executed.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

RULE = "repo.vite-exposed-vulnerable"
HOST_RULE = "host.vite-kit"
GHSA = "https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7"
LUPOVIS = "https://www.lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity"
LUPOVIS_LILITH = "https://www.lupovis.io/blog/vite-cve-2026-140097-backdoor-two-weeks-before-cve"
# (range, first installable fixed release) from the GHSA; 8.2.5 was never published to npm
VITE = [(">= 8.3.0, <= 8.3.6", "8.3.7"), (">= 8.2.0, <= 8.2.4", "8.2.6"), (">= 8.0.0, <= 8.1.6", "8.1.7"),
        (">= 7.0.0, <= 7.3.7", "7.3.8"), (">= 4.0.0, <= 6.4.5", "6.4.6")]
VITE_PLUS = [("<= 1.5.0", "1.5.1")]
PLUS_CORE = "@voidzero-dev/vite-plus-core"
SKIP = {"node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".nuxt", "vendor", "coverage"}
CONFIGS = [f"vite.config.{e}" for e in ("js", "ts", "mjs", "mts", "cjs", "cts")]
COMPOSE = ["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"]
PORT = 5173
MAX_PROJECTS = 50
_LOOP = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|::1|\[::1\])$", re.I)


def vulnerable(package: str, version: str) -> str | None:
    """The fixed release for a vulnerable version, else None."""
    from . import agentvers
    for rng, fix in (VITE_PLUS if package == "vite-plus" else VITE):
        if agentvers.in_range(version, rng):
            return fix
    return None


# ------------------------------------------------------------------ versions
def _json(p: Path):
    try:
        if p.stat().st_size > 50 * 1024 * 1024:
            return None
        return json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _installed(d: Path) -> list[tuple[str, str, str]]:
    out = []
    for pkg in ("vite", "vite-plus"):
        pj = _json(d / "node_modules" / pkg / "package.json")
        if not isinstance(pj, dict) or not isinstance(pj.get("version"), str):
            continue
        name = pj.get("name")
        if pkg == "vite" and name == PLUS_CORE:        # vite-plus's alias: its version isn't a Vite version
            continue
        if name == pkg:
            out.append((pkg, pj["version"], str(d / "node_modules" / pkg / "package.json")))
    return out


def _locked(d: Path) -> list[tuple[str, str, str]]:
    out = []
    lock = _json(d / "package-lock.json")
    if isinstance(lock, dict) and isinstance(lock.get("packages"), dict):
        for pkg in ("vite", "vite-plus"):
            e = lock["packages"].get(f"node_modules/{pkg}")
            if isinstance(e, dict) and isinstance(e.get("version"), str) and not str(e.get("version")).startswith("npm:"):
                if pkg == "vite" and e.get("name") == PLUS_CORE:
                    continue
                out.append((pkg, e["version"], str(d / "package-lock.json")))
        if out:
            return out
    for name in ("pnpm-lock.yaml", "yarn.lock"):
        p = d / name
        try:
            if not p.is_file() or p.stat().st_size > 50 * 1024 * 1024:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for pkg in ("vite", "vite-plus"):
            vers = set()
            if name == "pnpm-lock.yaml":     # v9 "  vite@6.4.5(...):", v6 "  /vite@4.5.0:"
                vers |= set(re.findall(rf"(?m)^\s{{2}}['\"]?/?{re.escape(pkg)}@(\d[\w.\-+]*)(?=[(:'\"])", text))
            else:                            # yarn: header line naming pkg@range, then version
                for block in re.split(r"\n(?=\S)", text):
                    head = block.split("\n", 1)[0]
                    if re.search(rf"(?:^|[\s,\"']){re.escape(pkg)}@", head) and "npm:" + PLUS_CORE not in head:
                        m = re.search(r"(?m)^\s+version:?\s+\"?(\d[\w.\-+]*)", block)
                        if m:
                            vers.add(m.group(1))
            for v in sorted(vers):
                out.append((pkg, v, str(p)))
        if out:
            return out
    return out


def versions(project: Path, repo: Path) -> list[tuple[str, str, str]]:
    """[(package, version, where read)]: installed copies first, then lockfiles; project folder, then repo root."""
    for d in dict.fromkeys([project, repo]):
        got = _installed(d)
        if got:
            return got
    for d in dict.fromkeys([project, repo]):
        got = _locked(d)
        if got:
            return got
    return []


# ------------------------------------------------------------------ exposure
def _host_flag(cmd: str) -> str | None:
    """'all' / None for one script segment that starts the Vite dev server."""
    toks = cmd.replace("=", " = ").split()
    try:
        i = next(i for i, t in enumerate(toks) if re.split(r"[\\/]", t)[-1] in ("vite", "vite.js"))
    except StopIteration:
        return None
    rest = toks[i + 1:]
    sub = next((t for t in rest if not t.startswith("-")), "")
    if sub in ("build", "preview", "optimize"):
        return None
    for j, t in enumerate(rest):
        if t == "--host":
            val = rest[j + 2] if j + 1 < len(rest) and rest[j + 1] == "=" and j + 2 < len(rest) else (
                rest[j + 1] if j + 1 < len(rest) and not rest[j + 1].startswith("-") and rest[j + 1] != "=" else "")
            val = val.strip("'\"")
            if not val or not _LOOP.match(val):
                return f"--host{' ' + val if val else ''}"
    return None


def _scripts(project: Path) -> list[tuple[str, str]]:
    pj = _json(project / "package.json")
    scripts = pj.get("scripts") if isinstance(pj, dict) else None
    out = []
    if isinstance(scripts, dict):
        for name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            for seg in re.split(r"&&|\|\||;|\|", cmd):
                how = _host_flag(seg)
                if how:
                    out.append((name, how))
                    break
    return out


_HOST_KEY = re.compile(r"(?<![\w.$])host\s*:\s*([^,}\n]+)")


def _enclosing_key(text: str, pos: int) -> str:
    """The key of the innermost object literal around pos (`server` in `server: { host }`), '' when it has none
    (a function's returned object, a top-level `{`)."""
    stack: list[str] = []
    for m in re.finditer(r"([A-Za-z_$][\w$]*)?\s*[:=]?\s*\{|\}", text[:pos]):
        if m.group(0) == "}":
            if stack:
                stack.pop()
        else:
            key = m.group(1) or ""
            stack.append(key if re.search(r"[:=]\s*\{$", m.group(0)) else "")
    return stack[-1] if stack else ""


def _config_host(text: str) -> tuple[str, str] | None:
    """('exposed'|'unknown', shown) for server.host in a Vite config, read as text. `preview.host` and `hmr.host`
    (the address the browser connects back to) don't count. A host literal outside a recognisable `server` block
    (returned by a helper function, a `serverOptions` object) is reported as unknown, not as exposed."""
    text = re.sub(r"(?m)(^|[^:])//.*$", r"\1", re.sub(r"/\*.*?\*/", "", text, flags=re.S))
    unknown = None
    for m in _HOST_KEY.finditer(text):
        key = _enclosing_key(text, m.start())
        val = m.group(1).strip().rstrip(",").strip()
        lit = val.strip("'\"`")
        quoted = len(val) >= 2 and val[0] in "'\"`" and val[-1] == val[0]
        if val in ("false", "undefined", "null") or (quoted and _LOOP.match(lit)):
            continue
        if key == "server":
            if val == "true" or quoted:      # true, '0.0.0.0', '::' or a LAN address / host name
                return "exposed", f"server.host: {val}"
            return "unknown", f"server.host: {val[:60]}"
        if key in ("preview", "hmr", "proxy") or key.endswith("Proxy"):
            continue
        if unknown is None and (val == "true" or quoted or key in ("", "serverOptions", "devServer")):
            unknown = ("unknown", f"host: {val[:60]} (outside a `server` block)")
    return unknown


def _compose_ports(d: Path) -> list[str]:
    from . import aistack, yamlmini
    out = []
    for name in COMPOSE:
        p = d / name
        try:
            if not p.is_file():
                continue
            doc = yamlmini.load(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:                    # noqa: BLE001 - a compose file asca can't parse is skipped here
            continue
        svcs = doc.get("services") if isinstance(doc, dict) else None
        for svc in (svcs or {}).values() if isinstance(svcs, dict) else []:
            if not isinstance(svc, dict):
                continue
            for port in svc.get("ports") or []:
                target = port.get("target") if isinstance(port, dict) else str(port).split("/")[0].split(":")[-1]
                if str(target).strip() != str(PORT):
                    continue
                for sc, shown in aistack.port_scopes(port, {}):
                    if sc == "all":
                        out.append(f"{name}: ports {shown}")
    return out


def _devcontainer(d: Path) -> list[str]:
    p = d / ".devcontainer" / "devcontainer.json"
    try:
        text = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
    except OSError:
        return []
    text = re.sub(r"(?m)^\s*//.*$", "", text)
    text = re.sub(r",(\s*[}\]])", r"\1", text)
    try:
        doc = json.loads(text) if text else None
    except ValueError:
        return []
    app = doc.get("appPort") if isinstance(doc, dict) else None
    ports = app if isinstance(app, list) else [app] if app is not None else []
    return [f"devcontainer.json appPort {x}" for x in ports if str(x).split(":")[-1].strip() == str(PORT)]


def exposure(project: Path, repo: Path) -> tuple[str, list[str]]:
    """('exposed'|'unknown'|'no', [what says so])."""
    why, unknown = [], []
    why += [f"package.json script `{n}` runs `vite {h}`" for n, h in _scripts(project)]
    for name in CONFIGS:
        p = project / name
        try:
            if p.is_file() and p.stat().st_size < 1024 * 1024:
                hit = _config_host(p.read_text(encoding="utf-8", errors="replace"))
                if hit:
                    (why if hit[0] == "exposed" else unknown).append(f"{name} `{hit[1]}`")
        except OSError:
            continue
    for d in dict.fromkeys([project, repo]):
        why += _compose_ports(d) + _devcontainer(d)
    if why:
        return "exposed", why
    if unknown:
        return "unknown", unknown
    return "no", []


# ------------------------------------------------------------------ repo audit
def projects(repo: Path, depth: int = 3) -> list[Path]:
    """Folders with a package.json that mentions vite (dependency, script or a vite.config.* beside it)."""
    out, level = [], [repo]
    for _ in range(depth + 1):
        nxt = []
        for d in level:
            pj = d / "package.json"
            try:
                text = pj.read_text(encoding="utf-8", errors="replace") if pj.is_file() else ""
            except OSError:
                text = ""
            if text and ("vite" in text or any((d / c).is_file() for c in CONFIGS)):
                out.append(d)
                if len(out) >= MAX_PROJECTS:
                    return out
            try:
                with os.scandir(d) as it:
                    nxt += [Path(e.path) for e in it if e.is_dir(follow_symlinks=False) and e.name not in SKIP
                            and not e.name.startswith(".")]
            except OSError:
                pass
        level = sorted(nxt)
    return out


def audit_repo(repo: Path) -> list[Finding]:
    out = []
    for proj in projects(repo):
        rel = proj.relative_to(repo).as_posix() if proj != repo else "."
        vers = versions(proj, repo)
        exp, why = exposure(proj, repo)
        bad = [(p, v, src, vulnerable(p, v)) for p, v, src in vers if vulnerable(p, v)]
        if bad:
            pkg, ver, src, fix = bad[0]
            sev = {"exposed": Severity.CRITICAL, "unknown": Severity.HIGH, "no": Severity.MEDIUM}[exp]
        elif vers and exp == "exposed":
            pkg, ver, src = vers[0]
            fix, sev = None, Severity.LOW
        elif not vers and exp == "exposed":
            pkg, ver, src, fix, sev = "vite", "", "", None, Severity.MEDIUM
        else:
            continue
        where = {"exposed": "is set to listen on the network", "unknown": "takes its host from a variable",
                 "no": "isn't set to listen on the network here"}[exp]
        shown = f"{pkg} {ver}" if ver else "Vite (version not readable: no node_modules or lockfile)"
        title = (f"Vite dev server in `{rel}` {where}" + (f" on {shown}, which has CVE-2026-140097 (CISA KEV)"
                 if fix else f" ({shown})"))
        detail = (f"{'; '.join(why) + '. ' if why else ''}"
                  f"{'Version read from ' + src + '. ' if src else ''}"
                  "CVE-2026-140097 (GHSA-p4f5-76q4-ffq7, critical, in CISA's KEV catalog since 11 Dec 2026): one HTTP "
                  "request to a Vite dev server listening on the network runs code inside it. Kits seen in the wild "
                  "(Lupovis, 13 and 14 Dec) read Claude Code, Codex, Gemini/Antigravity and Hermes logins first, then add "
                  f"an SSH key and a sudoers file ({LUPOVIS}).")
        if exp == "no" and fix:
            detail += (" Only servers exposed with `--host` or `server.host` are affected, so this is a latent risk: "
                       "agents often start dev servers with `--host` inside containers.")
        steps = []
        if fix:
            steps.append(f"Upgrade {pkg} to {fix} or later"
                         + (" (4.x and 5.x get no fix; move to 6.4.6 or later)" if pkg == "vite"
                            and ver.split(".")[0] in ("4", "5") else "") + ".")
        if exp != "no":
            steps.append("Keep the dev server on localhost (drop `--host` / `server.host`), or reach it through a VPN "
                         "or an authenticating proxy; for a remote box use an SSH tunnel.")
        if fix and exp != "no":
            steps.append("Patching doesn't undo a compromise: if it was reachable while vulnerable, rotate the AI-tool "
                         "logins and SSH keys on that machine first, then check `~/.ssh/authorized_keys` and "
                         "`/etc/sudoers.d/` (asca reports the kit's marks as host.vite-kit).")
        if not ver and exp == "exposed":
            steps.append("Run `npm ls vite` in that folder (or check the lockfile) and make sure it's 8.3.7, 8.2.6, "
                         "8.1.7, 7.3.8, 6.4.6 or later.")
        out.append(Finding(
            rule=RULE, category="repo", severity=sev, title=title, location=str(proj / "package.json"),
            subject=f"{rel}:{pkg}@{ver or '?'}:{exp}", detail=detail, remediation=" ".join(steps)))
    return out


# ------------------------------------------------------------------ host marks
OPERATOR_KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIP5tzeQzmweqOAYb4as9E+qLHetux71IlzpWhlT3hHat"
FILES = [  # (path under the root, severity, what)
    ("dev/shm/.kworker", Severity.HIGH, "the 14-December crews' dropped binary (Lupovis)"),
    ("usr/local/lib/.libsystemd/systemd-helper", Severity.HIGH, "the same binary when the kit ran as root (Lupovis)"),
    ("tmp/.ls1a", Severity.MEDIUM, "LILITH_VITE_V3's stage-one script (Lupovis)"),
    ("tmp/.d.sh", Severity.LOW, "the 14-December crews' dropper script (Lupovis); a short, common-looking name"),
    ("tmp/.h.sh", Severity.LOW, "a 14-December crew script (Lupovis); a short, common-looking name"),
    ("tmp/.hcout.txt", Severity.LOW, "a 14-December crew output file (Lupovis)"),
    ("tmp/.cl.sh", Severity.LOW, "the 14-December crews' clean-up script (Lupovis)"),
]


def _ssh_files(home: Path, root: Path | None) -> list[Path]:
    out = [home / ".ssh" / "authorized_keys", home / ".ssh" / "authorized_keys2"]
    if root is not None:
        out += [root / "root" / ".ssh" / "authorized_keys"]
        try:
            with os.scandir(root / "home") as it:
                out += [Path(e.path) / ".ssh" / "authorized_keys" for e in it if e.is_dir(follow_symlinks=False)]
        except OSError:
            pass
    return list(dict.fromkeys(out))


def audit_host(home: Path, *, root: Path | None = Path("/"), user: str | None = None) -> list[Finding]:
    """root=None (``--home-only``, Windows: the CLI passes None there): home only. Tests pass a temp root on any OS."""
    out: list[Finding] = []
    key_found = False
    for p in _ssh_files(home, root):
        try:
            if not p.is_file() or p.stat().st_size > 5 * 1024 * 1024:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = [n for n, ln in enumerate(text.splitlines(), 1) if OPERATOR_KEY in ln and not ln.lstrip().startswith("#")]
        if lines:
            key_found = True
            out.append(Finding(
                rule=HOST_RULE, category="host", severity=Severity.CRITICAL,
                title="The Vite _sw_rpc kit's operator SSH key is in an authorized_keys file",
                location=f"{p}:{lines[0]}", subject=f"{p}:operator-key",
                detail=(f"Line {lines[0]} holds the ed25519 key Lupovis published for the kit that exploits "
                        f"CVE-2026-140097 ({LUPOVIS}); its comment is your own user@host, which the kit writes to blend "
                        "in. Whoever holds the private key can log in as this user. The same kit also sends your own SSH "
                        "private key away and reads Claude Code, Codex, Gemini/Antigravity and Hermes logins."),
                remediation=("Delete that line from every authorized_keys file (also /root/.ssh), stop any Vite dev "
                             "server with `kill -9` and upgrade Vite before starting it again. Treat every SSH private "
                             "key and AI-tool login on this machine as stolen: rotate them (`asca kill-switch` lists "
                             "them), replace the public keys wherever they were trusted, then check "
                             "/etc/sudoers.d/ for a 99-<user> file you didn't create.")))
    if root is not None:
        who = user or os.environ.get("USER") or os.environ.get("LOGNAME") or ""
        try:
            with os.scandir(root / "etc" / "sudoers.d") as it:
                names = sorted(e.name for e in it if e.name.startswith("99-"))
        except OSError:
            names = []
        for name in names:
            p = root / "etc" / "sudoers.d" / name
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue                       # usually 0440 root: can't confirm the content, so no finding
            u = name[3:]
            if re.search(rf"(?m)^\s*{re.escape(u)}\s+ALL=\(ALL\)\s+NOPASSWD:\s*ALL\s*$", text):
                out.append(Finding(
                    rule=HOST_RULE, category="host",
                    severity=Severity.HIGH if key_found else Severity.MEDIUM,
                    title=f"/etc/sudoers.d/{name} gives `{u}` passwordless root, the file the Vite _sw_rpc kit writes",
                    location=str(p), subject=f"{p}:nopasswd",
                    detail=(f"The kit writes exactly this file and line through the Docker socket when sudo needs a "
                            f"password ({LUPOVIS}). An administrator may have created it on purpose"
                            + (f"; this is your own account ({who})" if u == who else "") + "."
                            + (" The kit's SSH key is also present, so it's the kit's." if key_found else "")),
                    remediation=("If you didn't create it, delete it (as root), take the user out of the docker group "
                                 "if it doesn't need it, and follow the authorized_keys steps.")))
    if root is not None:
        for rel, sev, what in FILES:
            p = root / rel
            try:
                if not (p.is_file() and not p.is_symlink()):
                    continue
            except OSError:
                continue
            if key_found and sev < Severity.HIGH:
                sev = Severity.HIGH
            out.append(Finding(
                rule=HOST_RULE, category="host", severity=sev,
                title=f"{p} exists: {what.split(' (')[0]}",
                location=str(p), subject=f"{p}:file",
                detail=(f"{what}. Lupovis lists this path for kits exploiting Vite's CVE-2026-140097 "
                        f"({LUPOVIS_LILITH}). Only the name was checked; nothing was run."),
                remediation=("Look at the file before deleting it (who owns it, when it was written, `file` on it). If "
                             "it isn't yours, treat the machine as compromised: stop Vite dev servers with `kill -9`, "
                             "rotate AI-tool logins and SSH keys, and check authorized_keys and /etc/sudoers.d/.")))
    return out
