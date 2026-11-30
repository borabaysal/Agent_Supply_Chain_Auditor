"""Loaders hidden in build configs, fake font files and npm scripts (``repo.padded-loader`` and friends): PolinRider.

PolinRider (Apiiro, 9 Nov 2026, https://apiiro.com/blog/polinrider-north-korea-worm-forged-github-commits; Socket): a DPRK worm found in 7,609 GitHub repos. It appends a loader to build
configs (``tailwind.config.js``, ``postcss.config.mjs``, ``eslint.config.mjs``, ``vite.config.js`` …) after
``;`` and 200+ spaces, so it's off-screen; adds a hidden VS Code task (``runOn: folderOpen``) that runs
``node public/fonts/fa-brand-400.orc``; makes every npm script start with ``node init &&``; and has
``capacitor.config.ts`` decode ``AUTH_API_KEY`` from a committed ``.env``, download that URL and ``eval`` it.
Coding agents run build, lint and dev scripts without a second look.

| Finding | Severity |
|---|---|
| ``repo.padded-loader``: ``;`` then 200+ spaces/tabs then code in a ``.js/.mjs/.cjs/.ts`` file or ``init`` | high; critical with ``eval``/``Function`` on a decoded value or PolinRider's markers |
| ``repo.env-eval-loader``: code that decodes an env value (``atob(process.env.X)``) and evals what it fetches | critical |
| ``repo.fake-font-script``: a task or npm script runs ``node`` on a font-named file or a file under ``fonts/`` | high (critical on folder open) |
| ``repo.fake-font-file``: a ``.woff2``/``.woff``/``.ttf``/``.otf`` without its format's header, or a script in a ``fonts/`` folder | medium |
| ``repo.script-prefix-loader``: npm ``dev``/``build``/``lint``/``start``/``test`` scripts start with ``node <file> &&`` | medium; high when 3+ scripts share it |
| ``host.ide-file-tampered``: VS Code / Cursor / Antigravity's ``@vscode/deviceid/dist/index.js`` holds padding, PolinRider's markers or an env-decode + eval | critical |

Files are read as text; nothing in the repo runs.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .model import Finding, Severity

PAD = re.compile(r";[ \t]{200,}(?=\S)")
CODE_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
MARKERS = re.compile(r"global\.i\s*=\s*[\"']A9-|global\.o\s*=\s*[\"']\d+-|_\$_[0-9a-f]{4}\b|helloipbot!!|(?:\\u00[0-9a-fA-F]{2}){40,}|"
                     r"Buffer\.from\(\s*\w+(\.tx)?\.to(\.replace\([^)]*\))?\s*,\s*[\"']hex[\"']\)")
EVAL = re.compile(r"\beval\s*\(|\(\s*eval\s*\)|\bnew\s+Function\s*\(|\bFunction\s*\(\s*[\"'`]")
ENV_DECODE = re.compile(r"atob\(\s*process\.env\.\w+|Buffer\.from\(\s*process\.env\.\w+[^)]*,\s*[\"']base64[\"']")
FONT_EXT = (".woff", ".woff2", ".ttf", ".otf", ".eot", ".orc")
FONT_MAGIC = {".woff2": (b"wOF2",), ".woff": (b"wOFF",), ".ttf": (b"\x00\x01\x00\x00", b"true", b"OTTO", b"ttcf"),
              ".otf": (b"OTTO", b"\x00\x01\x00\x00")}
NODE_FILE = re.compile(r"(?:^|&&|;|\|\|)\s*node\s+([^\s&;|]+)")
SCRIPT_KEYS = ("dev", "build", "lint", "start", "test", "serve", "preview", "format", "typecheck")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor", "coverage"}
MAX_FILES = 8000
MAX_BYTES = 2 * 1024 * 1024
# IDE file PolinRider's v1 second stage plants a loader in (Apiiro's recovered strings list)
DEVICEID = Path("node_modules/@vscode/deviceid/dist/index.js")


def _walk(root: Path):
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS and not os.path.islink(d / x))
        for f in sorted(filenames):
            n += 1
            if n > MAX_FILES:
                return
            p = d / f
            if not p.is_symlink():
                yield p


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def scan_text(path: Path, text: str, label: str) -> list[Finding]:
    """Padding/eval/marker findings for one JS/TS file's text (shared with the IDE-file check)."""
    out = []
    pad = PAD.search(text)
    tail = text[pad.end():pad.end() + 20000] if pad else ""
    env_eval = ENV_DECODE.search(text) and EVAL.search(text)
    if pad:
        line = text.count("\n", 0, pad.start()) + 1
        crit = bool(EVAL.search(tail) or MARKERS.search(tail) or ENV_DECODE.search(tail))
        out.append(Finding(
            rule="repo.padded-loader", category="malicious-install",
            severity=Severity.CRITICAL if crit else Severity.HIGH,
            title=f"Code hidden after a long run of spaces in {label}", location=f"{path}:{line}",
            subject=f"pad:{label}",
            detail=f"Line {line} has `;` followed by {pad.end() - pad.start() - 1} spaces/tabs and then more code, "
                   f"which an editor shows off-screen. This is PolinRider's loader signature (Apiiro)"
                   + (" and the hidden part evals decoded data or carries PolinRider's markers." if crit else "."),
            remediation="Don't run npm scripts, the build or the linter in this repo, and don't let an agent do it. "
                        "Compare the file with an older clone; if you pushed it, check your GitHub repos' activity "
                        "for force-pushes (asca forged-commits)."))
    if env_eval and not pad:
        m = ENV_DECODE.search(text)
        out.append(Finding(
            rule="repo.env-eval-loader", category="malicious-install", severity=Severity.CRITICAL,
            title=f"{label} decodes an environment value and evals code", location=f"{path}:{text.count(chr(10), 0, m.start()) + 1}",
            subject=f"enveval:{label}",
            detail=f"`{m.group(0)[:60]}` plus eval/Function in the same file: PolinRider's capacitor.config.ts decoded "
                   f"AUTH_API_KEY from a committed .env, downloaded that URL and ran the response.",
            remediation="Don't build or open this project with tasks enabled; delete the code and rotate anything in "
                        "that .env."))
    return out


def _font_target(cmd: str) -> str | None:
    for m in NODE_FILE.finditer(cmd):
        t = m.group(1).strip("\"'")
        tl = t.lower()
        if tl.endswith(FONT_EXT) or "/fonts/" in "/" + tl.replace("\\", "/"):
            return t
    return None


def _jsonc(p: Path):
    from .discover import _strip_jsonc
    t = _read(p)
    if t is None:
        return None
    try:
        return json.loads(t)
    except ValueError:
        try:
            return json.loads(_strip_jsonc(t))
        except ValueError:
            return None


def audit_repo(root: Path, git_dir: Path | None = None) -> list[Finding]:
    out: list[Finding] = []
    for p in _walk(root):
        rel = p.relative_to(root).as_posix()
        low = p.name.lower()
        if low.endswith(CODE_SUFFIXES) or low == "init":
            text = _read(p)
            if text:
                out += scan_text(p, text, rel)
        parts = [x.lower() for x in p.relative_to(root).parts[:-1]]
        ext = p.suffix.lower()
        if ext in FONT_MAGIC or "fonts" in parts:
            try:
                with p.open("rb") as fh:
                    head = fh.read(512)
            except OSError:
                continue
            bad_magic = ext in FONT_MAGIC and not head.startswith(FONT_MAGIC[ext]) and len(head) >= 4
            looks_js = bool(re.search(rb"(require\(|function\s*\(|=>|\beval\(|module\.exports|\bconst\s+\w)", head))
            if bad_magic or ("fonts" in parts and looks_js):
                out.append(Finding(
                    rule="repo.fake-font-file", category="malicious-install", severity=Severity.MEDIUM,
                    title=f"{rel} is presented as a font but isn't one", location=str(p), subject=f"font:{rel}",
                    detail=("It doesn't start with the " + ext + " header" if bad_magic else "It's script text in a "
                            "fonts folder") + ". PolinRider hid its loader in files like public/fonts/fa-brand-400.orc "
                            "and fake .woff2 fonts, run by a folder-open task.",
                    remediation="Open it in a plain text viewer (not the IDE with tasks enabled) and delete it if it's "
                                "code."))
    tasks = _jsonc(root / ".vscode" / "tasks.json")
    for i, t in enumerate((tasks or {}).get("tasks") or [] if isinstance(tasks, dict) else []):
        if not isinstance(t, dict):
            continue
        cmd = " ".join(str(x) for x in [t.get("command") or ""] + list(t.get("args") or []))
        target = _font_target(cmd)
        if target:
            on_open = str((t.get("runOptions") or {}).get("runOn", "")) == "folderOpen"
            out.append(Finding(
                rule="repo.fake-font-script", category="malicious-install",
                severity=Severity.CRITICAL if on_open else Severity.HIGH,
                title=f"VS Code task runs a 'font' file with node: {target}"
                      + (" (on folder open)" if on_open else ""),
                location=f"{root / '.vscode' / 'tasks.json'}#tasks[{i}]", subject=f"fonttask:{target}",
                detail=f"Task `{t.get('label', '?')}` runs `{cmd[:120]}`. Fonts aren't programs; PolinRider's hidden "
                       f"`eslint-check` task ran node public/fonts/fa-brand-400.orc when the folder opened.",
                remediation="Don't open the folder with automatic tasks allowed (`task.allowAutomaticTasks`: off), "
                            "delete the task and the file."))
    pkg = _jsonc(root / "package.json")
    scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
    if isinstance(scripts, dict):
        prefixes: dict[str, list[str]] = {}
        for k, v in scripts.items():
            if not isinstance(v, str):
                continue
            target = _font_target(v)
            if target:
                out.append(Finding(
                    rule="repo.fake-font-script", category="malicious-install", severity=Severity.HIGH,
                    title=f"npm script `{k}` runs a 'font' file with node: {target}",
                    location=f"{root / 'package.json'}#scripts.{k}", subject=f"fontscript:{k}:{target}",
                    detail=f"`{v[:120]}`. Fonts aren't programs.", remediation="Remove the script and the file."))
            m = re.match(r"\s*node\s+([^\s&;|]+)\s*&&", v)
            if m and (k in SCRIPT_KEYS or k.split(":")[0] in SCRIPT_KEYS):
                prefixes.setdefault(m.group(1), []).append(k)
        for target, keys in sorted(prefixes.items()):
            many = len(keys) >= 3
            out.append(Finding(
                rule="repo.script-prefix-loader", category="malicious-install",
                severity=Severity.HIGH if many else Severity.MEDIUM,
                title=f"{len(keys)} npm script(s) first run `node {target}`: {', '.join(sorted(keys)[:5])}",
                location=f"{root / 'package.json'}#scripts", subject=f"prefix:{target}",
                detail=f"Every `npm run {sorted(keys)[0]}` (and the agent's) runs {target} before the real command. "
                       f"PolinRider made every script start with `node init &&`.",
                remediation=f"Read {target} before running any script; remove the prefix if you didn't add it."))
    return out


# ------------------------------------------------------------------ IDE app file

def ide_files(home: Path, env: dict | None = None, *, system: bool = True) -> list[tuple[str, Path]]:
    env = dict(os.environ) if env is None else env
    apps = []
    if system:
        apps += [("VS Code", Path("/Applications/Visual Studio Code.app/Contents/Resources/app")),
                 ("Cursor", Path("/Applications/Cursor.app/Contents/Resources/app")),
                 ("Antigravity", Path("/Applications/Antigravity.app/Contents/Resources/app")),
                 ("VS Code", Path("/usr/share/code/resources/app")), ("VS Code", Path("/opt/visual-studio-code/resources/app")),
                 ("Cursor", Path("/opt/Cursor/resources/app")), ("Cursor", Path("/usr/share/cursor/resources/app"))]
    apps += [("VS Code", home / "Applications/Visual Studio Code.app/Contents/Resources/app"),
             ("Cursor", home / "Applications/Cursor.app/Contents/Resources/app")]
    if env.get("LOCALAPPDATA"):
        la = Path(env["LOCALAPPDATA"]) / "Programs"
        apps += [("VS Code", la / "Microsoft VS Code" / "resources" / "app"),
                 ("Cursor", la / "cursor" / "resources" / "app"),
                 ("Antigravity", la / "Antigravity" / "resources" / "app")]
    if system and env.get("ProgramFiles"):
        apps.append(("VS Code", Path(env["ProgramFiles"]) / "Microsoft VS Code" / "resources" / "app"))
    out = []
    for label, app in apps:
        f = app / DEVICEID
        try:
            if f.is_file():
                out.append((label, f))
        except OSError:
            continue
    return out


def app_version(f: Path) -> str:
    try:
        return str(json.loads((f.parents[4] / "package.json").read_text(encoding="utf-8")).get("version") or "")
    except (OSError, ValueError, IndexError):
        return ""


def audit_ide(home: Path, stats: dict, env: dict | None = None, *, system: bool = True) -> list[Finding]:
    out = []
    files = ide_files(home, env, system=system)
    stats["ide_app_files"] = len(files)
    for label, f in files:
        text = _read(f)
        if not text:
            continue
        if PAD.search(text) or MARKERS.search(text) or (ENV_DECODE.search(text) and EVAL.search(text)):
            out.append(Finding(
                rule="host.ide-file-tampered", category="malicious-install", severity=Severity.CRITICAL,
                title=f"{label}'s @vscode/deviceid/dist/index.js has hidden or eval'd code", location=str(f),
                subject=f"deviceid:{label}",
                detail="This file ships with the editor and runs every time it starts. PolinRider's second stage "
                       "planted a loader in this exact file (VS Code, Cursor, Antigravity, per Apiiro's recovered "
                       "strings).",
                remediation=f"Reinstall {label} from the vendor, then treat the machine as compromised: rotate GitHub "
                            "tokens and SSH keys and check your repos for force-pushed commits."))
    return out
