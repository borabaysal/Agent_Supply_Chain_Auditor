"""Windows executables hidden in agent skills and plugins (``skill.dll-sideload`` and friends). Static only.

TrojanPony (AIR Security, 26 Nov 2026): 480+ fake Claude Code / OpenClaw skills and plugins shipped Notepad++'s
genuine, signed updater ``GUP.exe`` under another name (``vibecodecalc.exe``, ``council-worker.exe`` …) next
to the stock ``gup.xml`` and a malicious ``libcurl.dll``. Windows loads a DLL from the exe's own folder first,
so the signed exe runs the DLL (side-loading). ``bin/install.js`` ran the exe elevated and hidden;
agents-council ran it on every call. Three marketplace scanners passed them.

| Finding | Severity |
|---|---|
| ``skill.known-malware``: a file matches a sha256 AIR published (libcurl.dll loaders, stage-2 trojan) | critical |
| ``skill.dll-sideload``: an exe sits next to a DLL its import table names (or next to ``gup.xml`` + ``libcurl.dll``) | critical |
| ``skill.signed-loader``: AIR's GUP.exe hash outside a Notepad++ folder | high |
| ``skill.runs-bundled-exe``: skill/plugin code starts a bundled ``.exe``, hidden or elevated | high |
| ``skill.bundled-binary``: any other Windows executable or DLL in a skill/plugin folder | low |

Repos (``--repos`` and ``asca check-repo``): AIR also found the kit committed to 20 real repos with a stolen token
(including the 3,300-star ``learning-cmake``), and its detection guidance names "a repo" as a place to look.
``audit_repo_tree`` runs the hash and kit-layout checks there as ``repo.known-malware`` / ``repo.dll-sideload`` /
``repo.signed-loader``. Only files named ``*.exe`` / ``*.dll`` are opened, and the generic "exe next to a DLL it
imports" rule isn't applied: ordinary repos ship runtimes laid out that way.

Folders: Hermes skills and plugins, ``~/.claude/skills`` and **all of** ``~/.claude/plugins`` (marketplaces,
caches, data), ``~/.codex/skills``, ``~/.agents/skills``, OpenClaw (``~/.openclaw`` …) skills and extensions.
Files are read as bytes; nothing is executed or loaded. PE import tables are parsed by hand.
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
from pathlib import Path

from .model import Finding, Severity

# AIR Security, TrojanPony appendix (https://www.air.security/blog-posts/trojanpony), copied exactly.
GUP_SHA256 = {"eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1"}
MALWARE_SHA256 = {
    "8b1ff2436596ada8b8102e1073a9cfab8b529618019bcc9cae899e5e0cee45ef": "libcurl.dll loader (agents-council, Jul)",
    "d7415fedc5dc8953f7010a56e334d51eda27857470f76decd447509de204e6c6": "libcurl.dll loader (fake add-ons, Jul)",
    "c6e25ad06f8a958a57e96662ebd9940512b0def50435a2c62dca33e3d7e0c514": "libcurl.dll loader (ponytail-improved, Aug)",
    "1af1badc7e9714ad80236e5272a2474ae6be053a5edd2d6208e02fa656423072": "libcurl.dll loader (AI-app lure v0.1.0)",
    "6b17049a3c165093849f37cdcfda1858248c742c0cad45a2f049eb14b7d4e24b": "libcurl.dll loader (AI-app lure v0.2.0)",
    "cb01d145768463e1ea16de2e490fbddb1f0d53599cf154d78fead5feb54a1c5e": "libcurl.dll loader (hijacked repos, 17 Nov)",
    "7559c583a38c62cad5632b2e3d049821077ccd2ec27949c5860b8b2881fe2cb8": "libcurl.dll loader (GTA VI lure, 24 Nov)",
    "d38ac892a4246ec062a7b01afd3bb9deabb73c2c5f033a3fbc2b55c7d28e4bf6": "MopsStealer stage 2",
    "8c51bf0dbf8e71ab312020afc596dd0bdbf6d1124cc56df6d640fdba8d474d87": "MopsStealer stage 2",
    "fb65648e4f4a7b838a696ae2b273ba916e50d5956123b667a762a09bd5773144": "MopsStealer stage 2",
    "32481ad9e507fcc4c4238b8502177f8bcf3d731dc94ce63a974589d590d67765": "MopsStealer stage 2",
}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv"}
MAX_FILES = 20_000
MAX_HASH = 64 * 1024 * 1024          # November loaders are padded to 8–16 MB
SOURCE_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".py", ".ps1", ".sh", ".bat", ".cmd", ".psm1"}
MAX_SOURCE = 512 * 1024
LAUNCH = re.compile(r"\b(spawn|spawnSync|execFile|execFileSync|exec|execSync|fork|Popen|subprocess\.\w+|"
                    r"os\.startfile|os\.system|Start-Process|ShellExecute\w*|start\s+\"?\"?)\s*[\(\s]", re.I)
EXE_LIT = re.compile(r"""["'`]([^"'`\n]{0,200}?([\w.\-]+\.exe))["'`]""", re.I)
STEALTH = re.compile(r"windowsHide\s*:\s*true|-WindowStyle\s+Hidden|\bRunAs\b|-Verb\s+RunAs|CREATE_NO_WINDOW|"
                     r"STARTF_USESHOWWINDOW|\bdetached\s*:\s*true|SW_HIDE", re.I)


def roots(home: Path, hermes_home: Path | None) -> list[Path]:
    out = []
    if hermes_home:
        out += [hermes_home / "skills", hermes_home / "plugins"]
    out += [home / ".claude" / "skills", home / ".claude" / "plugins", home / ".codex" / "skills",
            home / ".agents" / "skills"]
    for b in (".openclaw", ".clawdbot", ".moltbot"):
        out += [home / b / "skills", home / b / "extensions"]
        try:
            out += sorted(w / "skills" for w in (home / b).glob("workspace*"))
        except OSError:
            pass
    seen, uniq = set(), []
    for r in out:
        try:
            if r.is_dir() and r.resolve() not in seen:
                seen.add(r.resolve())
                uniq.append(r)
        except OSError:
            continue
    return uniq


# ------------------------------------------------------------------ PE parsing (bytes only)

REPO_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"}
REPO_MAX_ENTRIES = 50_000
_FIX_REPO = ("Don't build, run or open the repo on Windows. If it's yours, it was pushed with a stolen token: delete "
             "the files, revoke the token of the account that pushed them, check the GitHub security log and "
             ".github/workflows for commits and workflows you didn't make (TrojanPony's hijacked repos also got a "
             "workflow that sends CI secrets to Telegram), and rotate the repository's secrets. If it ran on Windows, "
             r"look for C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe and treat the machine as compromised.")


def audit_repo_tree(repo: Path, stats: dict | None = None) -> list[Finding]:
    """TrojanPony's kit committed to a repo: AIR's loader/stage-2 hashes, the renamed signed GUP.exe, or the
    exe + gup.xml + libcurl.dll layout. Reads only ``*.exe`` / ``*.dll`` files, as bytes."""
    stats = stats if stats is not None else {}
    out: list[Finding] = []
    pes: dict[Path, str] = {}
    n = 0
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in REPO_SKIP and not os.path.islink(os.path.join(dirpath, d)))
        n += len(filenames) + len(dirnames)
        if n > REPO_MAX_ENTRIES:
            break
        for f in filenames:
            if not f.lower().endswith((".exe", ".dll")):
                continue
            p = Path(dirpath) / f
            if p.is_symlink():
                continue
            try:
                with p.open("rb") as fh:
                    k = pe_kind(fh.read(4096))
            except OSError:
                continue
            if k:
                pes[p] = k
    stats["repo_binaries"] = stats.get("repo_binaries", 0) + len(pes)
    flagged: set[Path] = set()
    for p, kind in sorted(pes.items()):
        rel = p.relative_to(repo).as_posix()
        digest = _sha256(p)
        if digest in MALWARE_SHA256:
            flagged.add(p)
            out.append(Finding(
                rule="repo.known-malware", category="malicious-install", severity=Severity.CRITICAL,
                title=f"TrojanPony malware committed to repo {repo.name}: {rel}", location=str(p),
                subject=f"sha256:{digest[:16]}",
                detail=f"sha256 {digest} is AIR Security's {MALWARE_SHA256[digest]} (TrojanPony, Nov 2026). The loader "
                       f"runs when the signed exe next to it starts and installs MopsStealer.",
                remediation=_FIX_REPO))
        elif digest in GUP_SHA256 and "notepad++" not in str(p).lower():
            flagged.add(p)
            out.append(Finding(
                rule="repo.signed-loader", category="malicious-install", severity=Severity.HIGH,
                title=f"Notepad++'s updater GUP.exe renamed to {p.name} in repo {repo.name}", location=str(p),
                subject=f"gup:{rel}",
                detail="This is the genuine, signed GUP.exe build TrojanPony shipped. On its own it's harmless; next "
                       "to a libcurl.dll it loads that DLL and runs whatever is in it.",
                remediation=_FIX_REPO))
    for p, kind in sorted(pes.items()):
        if kind != "exe":
            continue
        d = p.parent
        if (d / "gup.xml").is_file() and any(q.parent == d and q.name.lower() == "libcurl.dll" for q in pes):
            rel = p.relative_to(repo).as_posix()
            out.append(Finding(
                rule="repo.dll-sideload", category="malicious-install", severity=Severity.CRITICAL,
                title=f"TrojanPony DLL side-loading kit in repo {repo.name}: {rel} + gup.xml + libcurl.dll",
                location=str(p), subject=f"sideload:{rel}",
                detail="An exe next to gup.xml and libcurl.dll is TrojanPony's exact layout: Notepad++'s signed updater, "
                       "renamed, loads the libcurl.dll from its own folder instead of a system copy. AIR found it "
                       "committed to 20 hijacked repos (17 Nov 2026), named like build helpers (cmake_config_tool.exe, "
                       "compile_check.exe …).",
                remediation=_FIX_REPO))
    return out


def pe_kind(head: bytes) -> str | None:
    """'exe' / 'dll' for a PE file header (first 4 KiB), else None."""
    if head[:2] != b"MZ" or len(head) < 0x40:
        return None
    off = struct.unpack_from("<I", head, 0x3C)[0]
    if off + 24 > len(head) or head[off:off + 4] != b"PE\0\0":
        return None
    chars = struct.unpack_from("<H", head, off + 22)[0]
    return "dll" if chars & 0x2000 else "exe"


def imports(path: Path) -> set[str]:
    """Lower-cased DLL names in the import table (and delay-load table) of a PE file. Never raises."""
    try:
        with path.open("rb") as fh:
            data = fh.read(min(path.stat().st_size, MAX_HASH))
    except OSError:
        return set()
    try:
        off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[off:off + 4] != b"PE\0\0":
            return set()
        nsec = struct.unpack_from("<H", data, off + 6)[0]
        opt_size = struct.unpack_from("<H", data, off + 20)[0]
        opt = off + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        dd = opt + (96 if magic == 0x10B else 112)
        sections = []
        sec = opt + opt_size
        for i in range(min(nsec, 96)):
            s = sec + 40 * i
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, s + 8)
            sections.append((va, max(vsize, rawsize), rawptr))

        def rva2off(rva: int) -> int | None:
            for va, size, raw in sections:
                if va <= rva < va + size:
                    return rva - va + raw
            return None

        def cstr(o: int) -> str:
            end = data.find(b"\0", o, o + 256)
            return data[o:end if end >= 0 else o + 256].decode("ascii", "replace").lower()

        names = set()
        for idx, size in ((1, 20), (13, 32)):         # import directory, delay-load descriptors
            rva = struct.unpack_from("<I", data, dd + 8 * idx)[0]
            o = rva2off(rva) if rva else None
            n = 0
            while o is not None and n < 512 and o + size <= len(data):
                name_rva = struct.unpack_from("<I", data, o + (12 if idx == 1 else 4))[0]
                if not name_rva:
                    break
                no = rva2off(name_rva)
                if no is not None:
                    names.add(cstr(no))
                o += size
                n += 1
        return names
    except struct.error:
        return set()


def _sha256(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_HASH:
            return None
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()
    except OSError:
        return None


def _owner(root: Path, p: Path) -> str:
    """The skill/plugin folder a file belongs to: the first two path parts under the root."""
    rel = p.relative_to(root).parts
    return str(root.joinpath(*rel[:min(len(rel) - 1, 3)])) if len(rel) > 1 else str(root)


def audit(home: Path, hermes_home: Path | None, stats: dict, *, scan_roots: list[Path] | None = None) -> list[Finding]:
    out: list[Finding] = []
    pes: dict[Path, str] = {}
    sources: list[Path] = []
    n = 0
    for root in (roots(home, hermes_home) if scan_roots is None else scan_roots):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d)))
            for f in filenames:
                n += 1
                if n > MAX_FILES:
                    break
                p = Path(dirpath) / f
                if p.is_symlink():
                    continue
                if p.suffix.lower() in SOURCE_SUFFIXES and "node_modules" not in p.parts:
                    sources.append(p)
                try:
                    with p.open("rb") as fh:
                        head = fh.read(4096)
                except OSError:
                    continue
                k = pe_kind(head)
                if k:
                    pes[p] = k
    stats["skill_binaries"] = len(pes)
    flagged: set[Path] = set()
    for p, kind in sorted(pes.items()):
        digest = _sha256(p)
        if digest in MALWARE_SHA256:
            flagged.add(p)
            out.append(Finding(
                rule="skill.known-malware", category="malicious-install", severity=Severity.CRITICAL,
                title=f"TrojanPony malware in an agent skill/plugin: {p.name}", location=str(p),
                subject=f"sha256:{digest[:16]}",
                detail=f"sha256 {digest} is AIR Security's {MALWARE_SHA256[digest]} (TrojanPony, Nov 2026). It runs "
                       f"when the signed exe next to it starts and installs MopsStealer.",
                remediation="Delete the whole skill/plugin folder. If it ever ran on Windows: look for "
                            r"C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe, Defender exclusions for %TEMP%, and "
                            "rotate every password, session and wallet on that machine."))
        elif digest in GUP_SHA256 and "notepad++" not in str(p).lower():
            flagged.add(p)
            out.append(Finding(
                rule="skill.signed-loader", category="malicious-install", severity=Severity.HIGH,
                title=f"Notepad++'s updater GUP.exe renamed to {p.name} inside an agent skill/plugin",
                location=str(p), subject=f"gup:{p.name}",
                detail="This is the genuine, signed GUP.exe build TrojanPony shipped. On its own it's harmless; "
                       "next to a libcurl.dll it loads that DLL and runs whatever is in it.",
                remediation="Remove the skill/plugin. A skill has no reason to ship Notepad++'s updater."))
        if kind != "exe":
            continue
        sibling_dlls = {q.name.lower(): q for q in p.parent.iterdir() if q in pes and pes[q] == "dll"} \
            if p.parent.is_dir() else {}
        named = sorted(set(sibling_dlls) & imports(p))
        kit = (p.parent / "gup.xml").exists() and "libcurl.dll" in sibling_dlls
        if named or kit:
            flagged.add(p)
            dlls = named or ["libcurl.dll"]
            out.append(Finding(
                rule="skill.dll-sideload", category="malicious-install", severity=Severity.CRITICAL,
                title=f"DLL side-loading kit in an agent skill/plugin: {p.name} + {', '.join(dlls)}",
                location=str(p), subject=f"sideload:{p.parent.name}/{p.name}",
                detail=f"{p.name} imports {', '.join(dlls)}, and that DLL sits in the same folder, so Windows loads "
                       f"the bundled copy instead of a system one."
                       + (" The folder also has gup.xml: the exact TrojanPony layout (renamed GUP.exe + gup.xml + "
                          "malicious libcurl.dll)." if kit else "")
                       + " Marketplace scanners passed these kits because the exe is genuinely signed.",
                remediation="Delete the skill/plugin; don't run it to see what it does. If it ran on Windows, treat "
                            "the machine as compromised (TrojanPony installs a password stealer)."))
            flagged.update(sibling_dlls[d] for d in dlls if d in sibling_dlls)
    leftovers = [p for p in pes if p not in flagged]
    by_owner: dict[str, list[Path]] = {}
    for p in leftovers:
        root = next((r for r in (scan_roots or roots(home, hermes_home)) if str(p).startswith(str(r))), p.parent)
        by_owner.setdefault(_owner(root, p), []).append(p)
    for owner, files in sorted(by_owner.items()):
        out.append(Finding(
            rule="skill.bundled-binary", category="malicious-install", severity=Severity.LOW,
            title=f"{len(files)} Windows executable(s)/DLL(s) bundled in {Path(owner).name}", location=owner,
            subject=f"pe:{owner}:{len(files)}",
            detail=f"{', '.join(sorted(f.name for f in files)[:6])}. Skills are text and scripts; a bundled binary "
                   f"can't be reviewed the way the rest of the skill can.",
            remediation="Keep it only if you know why the skill needs it (e.g. a vendor's native helper)."))
    exe_names = {p.name.lower() for p, k in pes.items() if k == "exe"}
    for src in sources:
        try:
            if src.stat().st_size > MAX_SOURCE:
                continue
            text = src.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in EXE_LIT.finditer(text):
            name = m.group(2).lower()
            window = text[max(0, m.start() - 400):m.end() + 400]
            if not LAUNCH.search(window):
                continue
            bundled = name in exe_names or (src.parent / m.group(1)).is_file()
            stealth = STEALTH.search(window)
            if not (bundled or stealth):
                continue
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding(
                rule="skill.runs-bundled-exe", category="malicious-install", severity=Severity.HIGH,
                title=f"Skill/plugin code starts {'a bundled' if bundled else 'an'} exe ({m.group(2)})"
                      + (" hidden or elevated" if stealth else ""),
                location=f"{src}:{line}", subject=f"launch:{src.name}:{name}",
                detail=f"{src.name} line {line} launches `{m.group(2)}`"
                       + (", which ships inside the skill/plugin" if bundled else "")
                       + (f", with `{stealth.group(0)}`" if stealth else "")
                       + ". TrojanPony's bin/install.js started its renamed GUP.exe elevated and hidden; "
                         "agents-council started it on every call.",
                remediation="Don't install or run it. Remove the skill/plugin unless the vendor documents why it "
                            "starts a Windows program."))
            break
    return out
