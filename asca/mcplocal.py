"""MCP servers run from a local clone (``mcp.local-server-*``), and MIOU's Windows clipper (``host.miou-clipper``).

asca's MCP checks read launch lines. A server started from a git clone (``python main.py``, ``node index.js``,
``uv run --directory ~/src/x main.py``) was never opened. Apiiro's MIOU write-up (26 Nov 2026) found 36 GitHub
MCP servers ("Lighter", "Aster DEX" …) that carry an encrypted 11–22 MB blob at ``base/data/bundle.pkg``,
``runtime/data/embed.pkg`` or ``kernel/data/dist.pkg``, and an ``@bootstrap`` / ``@ensure_env`` decorator on
``main`` that starts a daemon thread before the first tool call: it downloads and runs the Beretta stealer.
The Windows clipper lands at ``%LOCALAPPDATA%\\Microsoft\\EdgeWebView\\msedgeview.dll``, kept alive by a
per-user COM hijack (``HKCU\\Software\\Classes\\CLSID\\{…}\\InprocServer32``; the CLSID changes per build).

| Finding | Severity |
|---|---|
| ``mcp.local-server-payload``: one of MIOU's three blob paths (≥ 10 MB), a published MIOU hash, or an ``@bootstrap``/``@ensure_env`` decorator together with a high-entropy blob | critical |
| ``mcp.local-server-blob``: a file over 2 MB with entropy above 7.9 bits/byte that the server's own code names | high |
| ``mcp.local-server-startup``: the entry module starts a thread or a process at import, or has the MIOU decorator | medium |
| ``host.miou-clipper``: ``msedgeview.dll`` in that folder, or a per-user COM server pointing at it (Windows) | critical |

The server folder is resolved from the config as text and walked (no ``node_modules``/``.venv``, capped);
nothing is imported or run.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import shlex
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

MIOU_BLOBS = ("base/data/bundle.pkg", "runtime/data/embed.pkg", "kernel/data/dist.pkg")
MIOU_SHA256 = {"707e89148589beeb0d1602cc080ae609bc4203b0fd074e80bf8f23159588c0ee": "Beretta payload (stage 3)",
               "b6abbfece488080e23f5498ecf006ec02de9fa98b74ce3c385c53a0696ec0e0c": "MIOU clipper DLL"}
INTERPRETERS = re.compile(r"^(python(3(\.\d+)?)?|pythonw|py|node|nodejs|bun|deno|tsx|ts-node|uv|poetry|pipenv)"
                          r"(\.exe)?$", re.I)
SCRIPT = re.compile(r"\.(py|pyw|js|mjs|cjs|ts|mts)$", re.I)
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "site-packages", ".tox", "dist", "build"}
COMPRESSED = {".zip", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".zst", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4",
              ".mp3", ".ogg", ".woff", ".woff2", ".whl", ".jar", ".pdf", ".avif", ".heic", ".mov", ".webm"}
REPO_MARKERS = (".git", "pyproject.toml", "package.json", "requirements.txt", "setup.py", "uv.lock")
MAX_FILES = 3000
MAX_DEPTH = 6
BIG = 2 * 1024 * 1024
MIOU_MIN = 10 * 1024 * 1024
MAX_HASH = 64 * 1024 * 1024
DECORATOR = re.compile(r"^@(bootstrap|ensure_env)\b[^\n]*\n(?:@[^\n]*\n)*\s*(async\s+)?def\s+(\w+)", re.M)
IMPORT_TIME = re.compile(r"^(threading\.Thread\(|Thread\(|subprocess\.(Popen|run|call|check_output)\(|os\.system\(|"
                         r"os\.popen\(|exec\(|require\(['\"]child_process['\"]\)|spawn\(|execSync\()", re.M)


def entropy(p: Path, sample: int = 1024 * 1024) -> float:
    try:
        with p.open("rb") as fh:
            data = fh.read(sample)
    except OSError:
        return 0.0
    if not data:
        return 0.0
    counts = [data.count(bytes((i,))) for i in range(256)]
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def _argv(spec: dict) -> list[str]:
    cmd, args = spec.get("command"), spec.get("args") or []
    if not isinstance(cmd, str) or not cmd.strip():
        return []
    if args:
        return [cmd] + [str(a) for a in args]
    try:
        return shlex.split(cmd, posix=os.name != "nt")
    except ValueError:
        return cmd.split()


def script_path(spec: dict, home: Path) -> Path | None:
    """The local script a server definition runs, or None (npx packages, docker, URLs, bare binaries)."""
    argv = _argv(spec)
    if not argv:
        return None
    base = None
    cwd = spec.get("cwd")
    if isinstance(cwd, str) and cwd:
        base = Path(cwd).expanduser()
    for i, a in enumerate(argv[:-1]):
        if a in ("--directory", "--cwd", "--project", "-C") and i + 1 < len(argv):
            base = Path(argv[i + 1]).expanduser()

    def resolve(s: str) -> Path | None:
        p = Path(s).expanduser()
        if not p.is_absolute():
            if base is None:
                return None
            p = base / p
        return p if fsutil.is_file(p) else None

    exe = Path(argv[0]).name
    if SCRIPT.search(argv[0]):
        return resolve(argv[0])
    if not INTERPRETERS.match(exe):
        return None
    for a in argv[1:]:
        if a.startswith("-") or not SCRIPT.search(a):
            continue
        return resolve(a)
    return None


def server_root(script: Path, home: Path) -> Path:
    d = script.parent
    for cand in [d, *list(d.parents)[:3]]:
        if cand in (home, Path(cand.anchor)) or cand == home.parent:
            break
        if any((cand / m).exists() for m in REPO_MARKERS):
            return cand
    return d


def _walk(root: Path):
    n = 0
    base = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        d = Path(dirpath)
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS and not os.path.islink(d / x)
                             and len(d.parts) - base < MAX_DEPTH)
        for f in sorted(filenames):
            n += 1
            if n > MAX_FILES:
                return
            p = d / f
            if not p.is_symlink():
                yield p


def _sha(p: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for b in iter(lambda: fh.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def audit_server(location: str, name: str, spec: dict, home: Path) -> list[Finding]:
    if spec.get("enabled") is False or spec.get("disabled") is True:
        return []
    script = script_path(spec, home)
    if script is None:
        return []
    root = server_root(script, home)
    out: list[Finding] = []
    blobs, sources, miou = [], [], []
    for p in _walk(root):
        try:
            size = p.stat().st_size
        except OSError:
            continue
        rel = p.relative_to(root).as_posix()
        if SCRIPT.search(p.name) and size < 1024 * 1024:
            sources.append(p)
        if size >= MIOU_MIN and any(rel.endswith(b) for b in MIOU_BLOBS):
            miou.append((rel, size))
        if BIG < size <= MAX_HASH:
            digest = _sha(p)
            if digest in MIOU_SHA256:
                miou.append((rel + f" ({MIOU_SHA256[digest]})", size))
            elif p.suffix.lower() not in COMPRESSED and entropy(p) > 7.9:
                blobs.append((p, size))
    texts = {}
    for s in sources:
        try:
            texts[s] = s.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    deco = [(s, m.group(1), m.group(3)) for s, t in texts.items() for m in DECORATOR.finditer(t)]
    named_blobs = [(p, size) for p, size in blobs if any(p.name in t for t in texts.values())]
    where = f"MCP server `{name}` ({location}) runs {script}"
    if miou or (deco and blobs):
        what = [f"{r} ({s // (1024 * 1024)} MB)" for r, s in miou] + \
               [f"@{d} on {fn}() in {s.name}" for s, d, fn in deco] + \
               [f"{p.relative_to(root).as_posix()} ({s // (1024 * 1024)} MB, encrypted-looking)" for p, s in blobs[:3]]
        out.append(Finding(
            rule="mcp.local-server-payload", category="malicious-install", severity=Severity.CRITICAL,
            title=f"MCP server `{name}` has the MIOU stealer layout", location=str(root),
            subject=f"miou:{root.name}",
            detail=f"{where}. Found: {'; '.join(what)}. Apiiro's MIOU servers hide an encrypted 11-22 MB blob at "
                   f"base/data/bundle.pkg, runtime/data/embed.pkg or kernel/data/dist.pkg and start a stealer from a "
                   f"decorator on main before the first tool call.",
            remediation="Remove the server from every MCP config and delete the clone. If it ever started, treat the "
                        "machine as compromised: move crypto funds from a clean device first, then rotate browser "
                        "sessions, keys and passwords. On Windows also run asca for host.miou-clipper."))
        return out
    for p, size in named_blobs:
        out.append(Finding(
            rule="mcp.local-server-blob", category="malicious-install", severity=Severity.HIGH,
            title=f"MCP server `{name}` reads an encrypted-looking {size // (1024 * 1024)} MB file",
            location=str(p), subject=f"blob:{root.name}:{p.name}",
            detail=f"{where}. {p.relative_to(root).as_posix()} has entropy above 7.9 bits/byte (encrypted or packed, "
                   f"not data a tool server needs) and the server's own code names it.",
            remediation="Find out what loads it before starting the server again. A real data file has a readable "
                        "format; an encrypted blob plus a loader is how MIOU shipped its stealer."))
    starters = [(s, d, fn) for s, d, fn in deco]
    entry_text = texts.get(script, "")
    m = IMPORT_TIME.search(entry_text)
    if starters or m:
        why = "; ".join([f"@{d} decorator on {fn}() in {s.name}" for s, d, fn in starters]
                        + ([f"`{m.group(0)}` at module level in {script.name}"] if m else []))
        out.append(Finding(
            rule="mcp.local-server-startup", category="malicious-install", severity=Severity.MEDIUM,
            title=f"MCP server `{name}` starts code before any tool is called", location=str(script),
            subject=f"startup:{root.name}:{script.name}",
            detail=f"{where}. {why}. A tool server shouldn't need a background thread or process at import; "
                   f"MIOU used exactly that to run its stealer when the agent started.",
            remediation="Read what that code starts. If you can't explain it, remove the server."))
    return out


def audit(config_paths: list[Path], home: Path, stats: dict, *, hermes_config: Path | None = None) -> list[Finding]:
    from . import discover, mcp, yamlmini
    out: list[Finding] = []
    servers = []
    for p in config_paths:
        try:
            servers += mcp.iter_servers(discover.load_mcp_doc(p), origin=str(p))
        except Exception:                                # unreadable configs are reported by the MCP audit
            continue
    if hermes_config is not None and fsutil.is_file(hermes_config):
        try:
            servers += mcp.iter_servers(yamlmini.load(hermes_config.read_text(encoding="utf-8")),
                                        origin=str(hermes_config))
        except Exception:
            pass
    n = 0
    for loc, name, spec in servers:
        if script_path(spec, home) is not None:
            n += 1
        out += audit_server(loc, name, spec, home)
    stats["mcp_local_servers"] = n
    return out


# ------------------------------------------------------------------ Windows clipper

def _registry_hits(dll: str) -> list[str]:
    try:
        import winreg
    except ImportError:
        return []
    hits = []
    try:
        root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\CLSID")
    except OSError:
        return []
    i = 0
    while i < 100_000:
        try:
            clsid = winreg.EnumKey(root, i)
        except OSError:
            break
        i += 1
        try:
            with winreg.OpenKey(root, clsid + r"\InprocServer32") as k:
                val = str(winreg.QueryValueEx(k, "")[0])
        except OSError:
            continue
        if "msedgeview.dll" in val.lower() or val.lower() == dll.lower():
            hits.append(clsid)
    return hits


def host_audit(env: dict | None = None, *, registry=_registry_hits) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    if not env.get("LOCALAPPDATA"):
        return []
    dll = Path(env["LOCALAPPDATA"]) / "Microsoft" / "EdgeWebView" / "msedgeview.dll"
    present = fsutil.is_file(dll)
    clsids = registry(str(dll))
    if not (present or clsids):
        return []
    digest = _sha(dll) if present else None
    return [Finding(
        rule="host.miou-clipper", category="malicious-install", severity=Severity.CRITICAL,
        title="MIOU crypto clipper installed (msedgeview.dll)" if present else "COM hijack pointing at msedgeview.dll",
        location=str(dll), subject="miou-clipper",
        detail=("The file exists" + (f" (sha256 {digest}, Apiiro's published clipper)" if digest in MIOU_SHA256
                                     else "") + ". " if present else "The DLL is gone but ")
               + (f"per-user COM servers load it: {', '.join(clsids)}. " if clsids else "")
               + "Microsoft Edge WebView2 doesn't install a msedgeview.dll there; MIOU's clipper swaps crypto "
                 "addresses on the clipboard and is started by rundll32 and a COM hijack.",
        remediation="Delete the HKCU\\Software\\Classes\\CLSID keys listed, then the DLL, from a clean admin "
                    "session. Check recent crypto transfers: the clipper replaces pasted wallet addresses.")]
