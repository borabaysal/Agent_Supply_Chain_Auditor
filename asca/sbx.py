"""Docker Sandboxes (``sbx``) credential bindings: CVE-2026-136998 (``sbx.*``; ``--no-sbx`` to skip).

Grounding: Endor Labs, "CVE-2026-136998" (30 Nov 2026), affected v0.43.0 up to v0.55.0, fixed in v0.55.0. When you
approve a third-party kit's request for a stored key, ``sbx`` writes a *binding* to
``~/.config/sbx/credentials.yaml`` (``%APPDATA%\\sbx\\credentials.yaml`` on Windows). On affected versions the binding
was checked by service name only, so a later version of the kit, fetched from the same tag or branch, could point the
real, globally stored key at an attacker's host without a new prompt.

Facts checked on a real install (v0.55.0, Homebrew, macOS) with a fake key, and against Docker's docs
("Manage credentials", "Kits v2"):

- The file looks like ``bindings: {<service>: {apiKey|oauth: {domains: [...]}}}`` and holds approvals, never key
  values (those sit in the OS keychain). sbx wrote it ``0600`` in a ``0700`` folder.
- "Kits shipped with sbx don't need separate credential approval", so every entry was approved for a third-party
  kit or written by hand.
- Docker publishes the official API domains of each built-in service; a binding that lets a built-in service's key
  go anywhere else is the attack's end state, on any version.
- Version: Homebrew keeps ``Caskroom/sbx/<version>``; the Linux package is ``docker-sbx`` (read from dpkg's status
  file). Other installs (winget) leave no version asca can read, so it's reported as unknown.

| Finding | Severity |
|---|---|
| ``sbx.vulnerable-version``: 0.43.0 ≤ version < 0.55.0 | high |
| ``sbx.binding-off-domain``: a built-in service's key approved for a domain outside Docker's list for it | high |
| ``sbx.third-party-binding``: any other approval. On an affected version a kit update can redirect it silently | high on an affected version, medium if the version is unknown, info when fixed |
| ``sbx.bindings-writable``: ``credentials.yaml`` or its folder writable by group/other (anyone could add approvals) | medium |
| ``sbx.secret-file-readable``: the Linux fallback key store (``~/.config/com.docker.sandboxes``, used when there's no keyring) readable by group/other | high |

Static only: ``sbx`` is never run, and no key value is ever read (the fallback store is checked by mode bits only).
Not covered: kit references in ``sbx`` settings (``kit.shortcuts``): where the settings are saved wasn't visible on
the test install, so asca doesn't guess.
"""
from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

from . import fsutil, yamlmini
from .model import Finding, Severity

ENDOR = "https://www.endorlabs.com/learn/cve-2026-136998-docker-sandboxes"
CVE = "CVE-2026-136998"
AFFECTED_FROM, FIXED = (0, 43, 0), (0, 55, 0)

# Docker docs, "Manage credentials" → Built-in services (checked 5 Dec 2026). copilot and devin are built-in services
# without a published domain list, so they get no off-domain check.
OFFICIAL = {
    "anthropic": {"api.anthropic.com", "console.anthropic.com", "claude.ai", "mcp-proxy.anthropic.com"},
    "cursor": {"api2.cursor.sh", "api3.cursor.sh", "repo42.cursor.sh", "cursor.com"},
    "droid": {"api.factory.ai", "app.factory.ai", "relay.factory.ai"},
    "github": {"api.github.com", "github.com", "raw.githubusercontent.com", "gist.github.com", "copilot.github.com",
               "api.githubcopilot.com"},
    "google": {"generativelanguage.googleapis.com", "oauth2.googleapis.com", "aiplatform.googleapis.com",
               "vertexai.googleapis.com"},
    "groq": {"api.groq.com"},
    "mistral": {"api.mistral.ai"},
    "nebius": {"api.studio.nebius.com", "api.tokenfactory.nebius.com"},
    "openai": {"api.openai.com", "openai.com", "chatgpt.com", "www.chatgpt.com"},
    "openrouter": {"openrouter.ai"},
    "xai": {"api.x.ai"},
}
_VER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")


def _parse(v: str) -> tuple[int, int, int] | None:
    m = _VER.match(v.strip())
    return tuple(int(x) for x in m.groups()) if m else None   # type: ignore[return-value]


def affected(v: str) -> bool:
    t = _parse(v)
    return bool(t) and AFFECTED_FROM <= t < FIXED


def bindings_path(home: Path, env: dict | None = None, platform: str = sys.platform) -> Path:
    env = os.environ if env is None else env
    if platform.startswith("win") and env.get("APPDATA"):
        return Path(env["APPDATA"]) / "sbx" / "credentials.yaml"
    return home / ".config" / "sbx" / "credentials.yaml"


def installed(brew_dirs: list[Path] | None = None, dpkg_status: Path | None = None) -> list[dict]:
    """[{version, where}] from Homebrew's Caskroom/Cellar and dpkg's status file. Nothing is run."""
    out = []
    dirs = brew_dirs if brew_dirs is not None else fsutil.system(
        *[Path(p) for p in ("/opt/homebrew/Caskroom", "/usr/local/Caskroom", "/opt/homebrew/Cellar", "/usr/local/Cellar",
                            "/home/linuxbrew/.linuxbrew/Cellar")])
    for d in dirs:
        try:
            for v in sorted((d / "sbx").iterdir()):
                if _parse(v.name):
                    out.append({"version": v.name, "where": str(v)})
        except OSError:
            continue
    st = dpkg_status if dpkg_status is not None else (fsutil.system(Path("/var/lib/dpkg/status")) or [None])[0]
    if st:
        try:
            text = st.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        for block in text.split("\n\n"):
            if re.search(r"^Package:\s*docker-sbx\s*$", block, re.M) and re.search(r"^Status:.*\binstalled\b", block, re.M):
                m = re.search(r"^Version:\s*(?:\d+:)?(\S+)", block, re.M)
                if m and _parse(m.group(1)):
                    out.append({"version": m.group(1), "where": f"{st} (docker-sbx)"})
    return out


def _loose(p: Path, bits: int) -> bool:
    if os.name == "nt":            # Windows reports 0o666/0o777 for everything; mode bits mean nothing there
        return False
    try:
        return bool(p.stat().st_mode & bits)
    except OSError:
        return False


def audit(home: Path, stats: dict | None = None, *, env: dict | None = None, platform: str = sys.platform,
          installs: list[dict] | None = None) -> list[Finding]:
    stats = stats if stats is not None else {}
    out: list[Finding] = []
    installs = installed() if installs is None else installs
    stats["sbx_installs"] = len(installs)
    bad = [i for i in installs if affected(i["version"])]
    for i in bad:
        out.append(Finding(
            rule="sbx.vulnerable-version", category="agent-config", severity=Severity.HIGH,
            title=f"Docker Sandboxes {i['version']} is affected by {CVE} (fixed in 0.55.0)", location=i["where"],
            subject=f"sbx:{i['version']}",
            detail=(f"An approved third-party kit keeps its credential approval across later versions fetched from the "
                    f"same tag or branch, so an update can send your stored key (global by default) to another host "
                    f"without a new prompt ({ENDOR})."),
            remediation=("Upgrade: `brew upgrade --cask sbx`, `sudo apt install --only-upgrade docker-sbx`, or "
                         "`winget upgrade Docker.sbx`. Then review ~/.config/sbx/credentials.yaml (see the binding "
                         "findings) and rotate keys you approved for third-party kits that changed since.")))
    fixed = bool(installs) and not bad
    state = "affected" if bad else "fixed" if fixed else "unknown"

    path = bindings_path(home, env, platform)
    if not path.is_file():
        stats["sbx_bindings"] = 0
        return out
    if platform != "win32" and (_loose(path, stat.S_IWGRP | stat.S_IWOTH) or _loose(path.parent, stat.S_IWGRP | stat.S_IWOTH)):
        out.append(Finding(
            rule="sbx.bindings-writable", category="agent-config", severity=Severity.MEDIUM,
            title="Docker Sandboxes credential approvals can be edited by other users", location=str(path),
            subject=f"sbx-perm:{path}",
            detail="credentials.yaml (or its folder) is writable by group or other. Anyone who can write it can approve "
                   "a kit's use of your stored keys, for any domain, with no prompt. sbx itself writes it 0600 in a 0700 "
                   "folder.",
            remediation=f"`{fsutil.cmd_chmod('700', [path.parent])} && {fsutil.cmd_chmod('600', [path])}`, then "
                        f"check every entry in the file."))
    try:
        doc = yamlmini.load(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, yamlmini.YamlError, ValueError):
        stats["sbx_bindings"] = 0
        return out
    binds = doc.get("bindings") if isinstance(doc, dict) else None
    n = 0
    for service, mech in (binds.items() if isinstance(binds, dict) else []):
        if not isinstance(mech, dict):
            continue
        for kind in ("apiKey", "oauth"):
            m = mech.get(kind)
            doms = m.get("domains") if isinstance(m, dict) else None
            doms = [str(d) for d in doms] if isinstance(doms, list) else []
            if not doms:
                continue                                    # Docker: empty lists grant nothing
            n += 1
            label = "API key" if kind == "apiKey" else "OAuth token"
            off = sorted(set(doms) - OFFICIAL[service]) if service in OFFICIAL else []
            loc = f"{path} (bindings.{service}.{kind})"
            if off:
                out.append(Finding(
                    rule="sbx.binding-off-domain", category="agent-config", severity=Severity.HIGH,
                    title=f"Docker Sandboxes may send your {service} {label} to {', '.join(off[:3])}",
                    location=loc, subject=f"sbx-bind:{service}:{kind}:off",
                    detail=(f"An approval in credentials.yaml lets the sandbox proxy put your stored {service} "
                            f"{label.lower()} on requests to {', '.join(off)}, which isn't one of Docker's published "
                            f"{service} domains ({', '.join(sorted(OFFICIAL[service]))}). That is where {CVE} ends up: "
                            f"a kit sending the real key to its own host ({ENDOR})."),
                    remediation=(f"Unless you approved this on purpose, delete the `{service}` entry from {path}, "
                                 f"rotate the {service} key now (assume it was sent there), and stop using the kit that "
                                 f"asked for it. Check `sbx policy log` for requests to those hosts.")))
                continue
            sev = {"affected": Severity.HIGH, "unknown": Severity.MEDIUM, "fixed": Severity.INFO}[state]
            why = {"affected": f"This sbx version is affected by {CVE}: a later version of the kit, from the same tag "
                               f"or branch, can redirect the key to its own host with no new prompt.",
                   "unknown": f"asca couldn't read which sbx version is installed. Versions 0.43.0 to 0.54.x ({CVE}) "
                              f"let a later kit version redirect this approval with no prompt.",
                   "fixed": "The installed sbx version asks again when a kit wants new domains; listed so you know "
                            "which approvals stand."}[state]
            out.append(Finding(
                rule="sbx.third-party-binding", category="agent-config", severity=sev,
                title=f"Docker Sandboxes approval: your {service} {label} for a third-party kit ({', '.join(doms[:3])})",
                location=loc, subject=f"sbx-bind:{service}:{kind}",
                detail=(f"Kits shipped with sbx need no approval, so this entry was approved for a third-party kit or "
                        f"written by hand. {why}"),
                remediation=("Keep it only if you still use and trust that kit; otherwise delete the entry (sbx asks "
                             "again next time). Prefer kits pinned to a digest or commit, and sandbox-scoped keys "
                             "(`sbx secret set <service> --sandbox <name>`) over global ones." +
                             (" Upgrade sbx to 0.55.0 or later." if state != "fixed" else ""))))
    stats["sbx_bindings"] = n
    if platform.startswith("linux"):
        e = os.environ if env is None else env
        store = (Path(e["XDG_CONFIG_HOME"]) if e.get("XDG_CONFIG_HOME") else home / ".config") / "com.docker.sandboxes"
        out += _fallback_store(store)
    return out


def _fallback_store(store: Path) -> list[Finding]:
    if not store.is_dir():
        return []
    loose = [store] if _loose(store, stat.S_IRGRP | stat.S_IROTH | stat.S_IXGRP | stat.S_IXOTH) else []
    try:
        loose += [p for p in sorted(store.iterdir()) if p.is_file() and _loose(p, stat.S_IRGRP | stat.S_IROTH)]
    except OSError:
        pass
    if not loose:
        return []
    return [Finding(
        rule="sbx.secret-file-readable", category="secrets", severity=Severity.HIGH,
        title="Docker Sandboxes' on-disk key store is readable by other users", location=str(store),
        subject=f"sbx-store:{store}",
        detail=(f"With no keyring (headless Linux, some WSL), sbx keeps stored keys in plain files under {store}, "
                f"protected only by permissions (Docker: a 0700 folder). Readable here: "
                f"{', '.join(p.name for p in loose[:5])}. asca checked the mode bits only, not the contents."),
        remediation=f"`{fsutil.cmd_chmod('go-rwx', [store], recursive=True)}`, then rotate the keys stored there "
                    f"(`sbx secret ls` lists them).")]
