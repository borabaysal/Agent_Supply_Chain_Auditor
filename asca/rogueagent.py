"""Coding agents installed and driven by malware (``host.rogue-agent-runtime``), plus the OpenCode config an
``OPENCODE_CONFIG`` set outside this shell points to.

Microsoft's ClickFix "PDFViewer" campaign (8 Dec 2026) doesn't bring its own stealer: it downloads a real OpenCode
release to ``%LOCALAPPDATA%\\PDFViewer\\opencode``, writes ``opencode.json`` with every permission set to ``allow`` and a
``prompt.md`` under ``%LOCALAPPDATA%\\PDFViewer\\ai``, points ``OPENCODE_CONFIG`` at that config, and starts it headless
every hour from a scheduled task. An EDR sees ``opencode.exe``; asca looks at the folder and the config.

What is read (names only, no program is run):

- the folders one and two levels below ``%LOCALAPPDATA%``, ``%APPDATA%``, ``~/.local/share`` (``$XDG_DATA_HOME``) and
  ``~/Library/Application Support``: an OpenCode binary (``opencode``, ``opencode.exe``) or an ``opencode-ai`` npm
  package, and beside it ``opencode.json(c)`` and ``prompt.md``. The configs are parsed as JSON; the prompt is never
  read. Package-manager folders and OpenCode's own data folder are skipped.
- small files with the names Microsoft lists, in those same folders, hashed against its published SHA-256s
  (``host.known-malware``, via ``asca.hostmalware.KNOWN``);
- Chromium ``Preferences``/``Secure Preferences`` for the extension ID Microsoft published (the campaign loads it
  unpacked, so it never appears under ``Extensions``);
- ``OPENCODE_CONFIG`` in ``HKCU\\Environment`` (Windows) and in shell and PowerShell startup files. The file it names gets
  the same checks as the user config (``asca.opencode``); allow-all there is high, because every OpenCode session you
  start then uses it.

Microsoft observed OpenCode only. Claude Code and Codex aren't looked for outside their install folders: Claude's
desktop app itself lives under ``%LOCALAPPDATA%``, so a name match would be noise.

| Finding | Severity |
|---|---|
| OpenCode runtime in a folder Microsoft named (``PDFViewer``), or beside a file matching its hashes | critical |
| OpenCode runtime with an allow-all config and a ``prompt.md`` beside it | high |
| OpenCode runtime with an allow-all config beside it | medium |
| OpenCode runtime outside its usual install folders, nothing else | low |
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from . import fsutil, hostmalware, opencode
from .model import Finding, Severity

RULE = "host.rogue-agent-runtime"
MS = hostmalware.MICROSOFT_CLICKFIX
FAMILY = hostmalware.CLICKFIX
CAMPAIGN_DIRS = {"pdfviewer", "pdfviewerext"}               # %LOCALAPPDATA%\PDFViewer(Ext), from Microsoft
EXT_IDS = {"kklpcoclpjjfiboodbmcpogicnanoopp": "\"PDF Viewer\" 1.0.5 (loaded unpacked)"}
IOC_NAMES = {"i.ps1", "prompt-default.json", "background.js", "inject-runner.js", "manifest.json"}
RUNTIME_NAMES = {"opencode", "opencode.exe"}
CONFIG_NAMES = {"opencode.json", "opencode.jsonc"}
PROMPT_NAMES = {"prompt.md"}
# folders where OpenCode is installed on purpose: package managers and OpenCode's own data dir
SKIP_TOP = {"opencode", "npm", "npm-cache", "pnpm", "yarn", "bun", "volta", "fnm", "fnm_multishells", "mise", "nvm",
            "scoop", "programs", "microsoft", "homebrew"}
MAX_DIRS = 4000                       # second-level folders looked at per root
MAX_IOC_BYTES = 1 << 20
MAX_PREFS = 32 << 20

ADVICE = hostmalware.ADVICE[FAMILY]


def roots(home: Path, env: dict) -> list[tuple[str, Path]]:
    out = [("%LOCALAPPDATA%", Path(env["LOCALAPPDATA"]) if env.get("LOCALAPPDATA") else home / "AppData" / "Local"),
           ("%APPDATA%", Path(env["APPDATA"]) if env.get("APPDATA") else home / "AppData" / "Roaming"),
           ("~/.local/share", Path(env["XDG_DATA_HOME"]) if env.get("XDG_DATA_HOME") else home / ".local" / "share"),
           ("~/Library/Application Support", home / "Library" / "Application Support")]
    seen, uniq = set(), []
    for label, p in out:
        if fsutil.HOME_ONLY and not fsutil.inside(p, home):
            continue
        if str(p) not in seen and fsutil.is_dir(p):
            seen.add(str(p))
            uniq.append((label, p))
    return uniq


def _list(d: Path) -> list[os.DirEntry]:
    try:
        with os.scandir(d) as it:
            return list(it)
    except OSError:                       # someone else's folder, or gone: skip it
        return []


def _isdir(e: os.DirEntry) -> bool:
    try:
        return e.is_dir(follow_symlinks=False)
    except OSError:
        return False


def _isfile(e: os.DirEntry) -> bool:
    try:
        return e.is_file(follow_symlinks=False)
    except OSError:
        return False


class Spot:
    """One first-level folder (``%LOCALAPPDATA%\\PDFViewer``) and what its two levels hold."""

    def __init__(self, label: str, root: Path, top: Path):
        self.label, self.root, self.top = label, root, top
        self.runtimes: list[Path] = []
        self.configs: list[Path] = []
        self.prompts: list[Path] = []
        self.ioc_files: list[Path] = []

    def see(self, d: Path, entries: list[os.DirEntry]) -> None:
        for e in entries:
            n = e.name.lower()
            if _isfile(e):
                p = Path(e.path)
                if n in RUNTIME_NAMES:
                    self.runtimes.append(p)
                elif n in CONFIG_NAMES:
                    self.configs.append(p)
                elif n in PROMPT_NAMES:
                    self.prompts.append(p)
                if n in IOC_NAMES:
                    self.ioc_files.append(p)
            elif _isdir(e):
                if n == "opencode-ai" and fsutil.is_file(Path(e.path) / "package.json"):
                    self.runtimes.append(Path(e.path) / "package.json")
                elif n == "node_modules" and fsutil.is_file(Path(e.path) / "opencode-ai" / "package.json"):
                    self.runtimes.append(Path(e.path) / "opencode-ai" / "package.json")


def spots(home: Path, env: dict, stats: dict) -> list[Spot]:
    out = []
    looked = 0
    for label, root in roots(home, env):
        for a in _list(root):
            if not _isdir(a) or a.name.lower() in SKIP_TOP:
                continue
            s = Spot(label, root, Path(a.path))
            top = _list(Path(a.path))
            s.see(Path(a.path), top)
            for b in top:
                if looked >= MAX_DIRS:
                    break
                if _isdir(b):
                    looked += 1
                    s.see(Path(b.path), _list(Path(b.path)))
            if s.runtimes or s.ioc_files:
                out.append(s)
    stats["rogue_agent_dirs_listed"] = looked
    return out


def allows_all(doc) -> bool:
    """Every tool runs without asking: v1 ``"permission": "allow"`` or ``{"*": "allow"}``, ``bash`` and ``edit`` both
    ``allow``; v2 a last ``permissions`` rule for every action and resource with effect ``allow``."""
    if not isinstance(doc, dict):
        return False
    perm = doc.get("permission")
    if perm == "allow":
        return True
    if isinstance(perm, dict) and (perm.get("*") == "allow" or (perm.get("bash") == "allow"
                                                                and perm.get("edit") == "allow")):
        return True
    rules = doc.get("permissions")
    if isinstance(rules, list):
        last = None
        for r in rules:
            if isinstance(r, dict) and str(r.get("action", "")) in ("*", "**") \
                    and str(r.get("resource", "*")) in ("*", "**"):
                last = r.get("effect")
        return last == "allow"
    return False


def _load(p: Path):
    try:
        if p.stat().st_size > MAX_IOC_BYTES:
            return None
        return opencode._load(p)
    except (OSError, ValueError):
        return None


def _rel(label: str, root: Path, p: Path) -> str:
    try:
        return label + "\\" + "\\".join(p.relative_to(root).parts) if label.startswith("%") else \
            label + "/" + "/".join(p.relative_to(root).parts)
    except ValueError:
        return str(p)


def _audit_spot(s: Spot, findings: list[Finding], stats: dict) -> None:
    hits = []
    for p in s.ioc_files:
        try:
            if p.stat().st_size > MAX_IOC_BYTES:
                continue
        except OSError:
            continue
        digest = hostmalware.sha256_file(p)
        stats["rogue_agent_files_hashed"] = stats.get("rogue_agent_files_hashed", 0) + 1
        hit = hostmalware.KNOWN.get(digest or "")
        if hit:
            hits.append(p)
            family, what, src = hit
            findings.append(Finding(
                rule=hostmalware.RULE, category="malicious-install", severity=Severity.CRITICAL,
                title=f"Known {family} malware file ({what}) in {_rel(s.label, s.root, s.top)}",
                location=str(p), subject=f"sha256:{digest[:16]}",
                detail=f"SHA-256 {digest} matches the {what} published for {family}. Source: {src}",
                remediation=hostmalware.ADVICE.get(family, ADVICE)))
    if not s.runtimes:
        return
    named = s.label == "%LOCALAPPDATA%" and s.top.name.lower() in CAMPAIGN_DIRS
    open_cfg = [c for c in s.configs if allows_all(_load(c))]
    where = _rel(s.label, s.root, s.top)
    bits = [f"OpenCode ({', '.join(sorted({_rel(s.label, s.root, r) for r in s.runtimes}))})"]
    if open_cfg:
        bits.append(f"an allow-all config ({', '.join(_rel(s.label, s.root, c) for c in open_cfg)})")
    if s.prompts:
        bits.append(f"a prompt file ({', '.join(_rel(s.label, s.root, p) for p in s.prompts)})")
    if named or hits:
        sev, why = Severity.CRITICAL, (
            f"This matches Microsoft's ClickFix \"PDFViewer\" campaign ({MS}): "
            + ("the folder name is the one it uses" if named else "a file here matches its published hashes")
            + ". The malware downloads a real OpenCode, sets every permission to allow and runs it hourly with a "
              "prompt, from a scheduled task named PDFViewerMaintenance.")
        fix = ADVICE
    elif open_cfg and s.prompts:
        sev, why = Severity.HIGH, (
            "A coding agent outside its install folders, set to run every tool without asking and with a prompt "
            "file beside it, is how Microsoft's ClickFix \"PDFViewer\" malware drives OpenCode headless. Nothing "
            "here matches its published names or hashes.")
        fix = ("If you didn't set this up, treat the machine as compromised: look for a scheduled task, Run key or "
               "LaunchAgent that starts this OpenCode, remove it and the folder, and rotate what the agent could reach "
               "from a clean device. If it's yours, keep `bash` and `edit` on `ask`.")
    elif open_cfg:
        sev, why = Severity.MEDIUM, ("A coding agent outside its install folders with every tool allowed. Malware "
                                     "uses this setup to run an agent headless (Microsoft, ClickFix \"PDFViewer\").")
        fix = "Check that you installed it. If not, find what starts it and remove both; otherwise keep tools on `ask`."
    else:
        sev, why = Severity.LOW, ("OpenCode installed outside its usual folders (install script, npm, package "
                                  "managers). Listed so you can confirm you put it there.")
        fix = "Remove it if you don't use it."
    findings.append(Finding(
        rule=RULE, category="malicious-install", severity=sev,
        title=f"Coding agent runtime in {where}: " + ", ".join(bits[1:] or ["OpenCode, nothing else"]),
        location=str(s.top), subject=f"opencode:{where}",
        detail="Found: " + "; ".join(bits) + ". " + why + " The prompt file isn't read.",
        remediation=fix))


def _profiles(user_data: Path) -> list[Path]:
    try:
        return sorted(p for p in user_data.iterdir()
                      if (p.name == "Default" or p.name.startswith("Profile ")) and fsutil.is_dir(p))
    except OSError:
        return []


def _extension_hits(home: Path, env: dict) -> list[Finding]:
    from . import browserext
    out = []
    needles = {i: i.encode() for i in EXT_IDS}
    for b in browserext.browsers(home, env, system=False):
        if b.user_data is None:
            continue
        for prof in _profiles(b.user_data):
            for name in ("Secure Preferences", "Preferences"):
                p = prof / name
                try:
                    if not fsutil.is_file(p) or p.stat().st_size > MAX_PREFS:
                        continue
                    data = p.read_bytes()
                except OSError:
                    continue
                for ext, needle in needles.items():
                    if needle in data:
                        out.append(Finding(
                            rule=hostmalware.RULE, category="malicious-install", severity=Severity.CRITICAL,
                            title=f"{b.label} ({prof.name}) has the ClickFix \"PDF Viewer\" extension {ext}",
                            location=str(p), subject=f"extension:{ext}",
                            detail=f"Microsoft lists extension ID {ext} ({EXT_IDS[ext]}) in the ClickFix PDFViewer "
                                   f"campaign ({MS}). The malware copies it unpacked to %LOCALAPPDATA%\\PDFViewerExt "
                                   "and rewrites Secure Preferences (recomputing its integrity MACs) so the browser "
                                   "loads it without a prompt.",
                            remediation=ADVICE))
                        break
                else:
                    continue
                break
    return out


# OPENCODE_CONFIG set outside this shell -----------------------------------------------------------------------
_SH = re.compile(r"""(?m)^[^#\n]*?\bOPENCODE_CONFIG["']?\s*=\s*(["']?)([^"'\s;]+)\1""")
_FISH = re.compile(r"""(?m)^\s*set\s+(?:-[a-zA-Z]+\s+)*OPENCODE_CONFIG\s+(["']?)([^"'\s;]+)\1""")
_PS_SET = re.compile(r"""OPENCODE_CONFIG['"]\s*,\s*['"]([^'"]+)['"]""")


def startup_files(home: Path) -> list[Path]:
    rel = [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish/config.fish",
           "Documents/PowerShell/Microsoft.PowerShell_profile.ps1", "Documents/PowerShell/profile.ps1",
           "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1", "Documents/WindowsPowerShell/profile.ps1"]
    return [home / r for r in rel if fsutil.is_file(home / r)]


def registry_value() -> str | None:
    """HKCU\\Environment OPENCODE_CONFIG (read only; None off Windows or when unset)."""
    try:
        import winreg  # type: ignore
    except ImportError:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
            val, typ = winreg.QueryValueEx(k, "OPENCODE_CONFIG")
    except OSError:
        return None
    return val if isinstance(val, str) and typ in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) else None


def _expand(v: str, home: Path, env: dict) -> Path | None:
    v = v.strip()
    if v.startswith("~"):
        v = str(home) + v[1:]
    v = re.sub(r"\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%", lambda _m: str(home), v, flags=re.I)
    v = re.sub(r"%([A-Za-z_]+)%|\$env:([A-Za-z_]+)",
               lambda m: env.get(m.group(1) or m.group(2), m.group(0)), v)
    if "$" in v or "%" in v:
        return None                       # something we can't resolve without running the shell
    return Path(v)


def config_pointers(home: Path, env: dict, registry: str | None) -> list[tuple[Path, str]]:
    out = []
    if registry:
        p = _expand(registry, home, env)
        if p:
            out.append((p, "HKCU\\Environment OPENCODE_CONFIG"))
    for f in startup_files(home):
        try:
            text = f.read_text(encoding="utf-8-sig", errors="replace")[:1 << 20]
        except OSError:
            continue
        vals = [m.group(2) for m in _SH.finditer(text)] + [m.group(2) for m in _FISH.finditer(text)] + \
               [m.group(1) for m in _PS_SET.finditer(text)]
        for v in vals:
            p = _expand(v, home, env)
            if p:
                shown = "~/" + f.relative_to(home).as_posix() if fsutil.inside(f, home) else str(f)
                out.append((p, f"OPENCODE_CONFIG in {shown}"))
    return out


def _pointer_findings(home: Path, env: dict, registry: str | None) -> list[Finding]:
    out = []
    done = {str(Path(env["OPENCODE_CONFIG"]).expanduser())} if env.get("OPENCODE_CONFIG") else set()
    for p, src in config_pointers(home, env, registry):
        if str(p) in done or not fsutil.is_file(p):
            continue
        done.add(str(p))
        doc = _load(p)
        if not isinstance(doc, dict):
            continue
        for f in opencode._config_findings(p, doc):
            f.detail += f" {src} points every OpenCode session at this file."
            if f.rule == "agent.opencode-allow-all":
                f.severity = Severity.HIGH
                f.detail += (" A persistent override to an allow-all config is how Microsoft's ClickFix PDFViewer "
                             "malware runs OpenCode.")
                f.remediation = (f"If you didn't set it, remove {src} and the file, and look for what else changed. "
                                 + f.remediation)
            out.append(f)
        if allows_all(doc) and not any(f.rule == "agent.opencode-allow-all" for f in out if f.location == str(p)):
            out.append(Finding(
                rule="agent.opencode-allow-all", category="agent-config", severity=Severity.HIGH,
                title="OpenCode runs every tool without asking (config set by OPENCODE_CONFIG)", location=str(p),
                subject="opencode:permission:allow",
                detail=f"{src} points every OpenCode session at this file, and it allows every tool. A persistent "
                       "override to an allow-all config is how Microsoft's ClickFix PDFViewer malware runs OpenCode.",
                remediation=f"If you didn't set it, remove {src} and the file. Otherwise keep `bash` and `edit` on "
                            "`ask`."))
    return out


def audit(home: Path, stats: dict, env: dict | None = None, *, registry=None) -> list[Finding]:
    """``registry``: the HKCU OPENCODE_CONFIG value for tests; None reads the real registry (Windows only)."""
    env = dict(os.environ) if env is None else env
    out: list[Finding] = []
    found = spots(home, env, stats)
    for s in found:
        _audit_spot(s, out, stats)
    stats["rogue_agent_runtimes"] = sum(1 for s in found if s.runtimes)
    out += _extension_hits(home, env)
    out += _pointer_findings(home, env, registry_value() if registry is None else (registry or None))
    return out


__all__ = ["audit", "allows_all", "spots", "config_pointers", "RULE", "EXT_IDS"]
