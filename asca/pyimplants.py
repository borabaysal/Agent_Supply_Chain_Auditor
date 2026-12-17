"""Files the DevGating PyPI campaign leaves in site-packages and home (Island, Dec 2 2026), and pickles hidden in
installed packages' data files.

``pystartup`` already reports the campaign's packages (``python.known-bad-package``) and its startup hook
(``python.known-bad-hook``: ``py_abi2-log.pth``). This module adds what survives ``pip uninstall``:

| Rule | What | Severity |
|---|---|---|
| ``python.known-bad-hook`` | the ``py_log2/`` launcher package the hook imports (``__init__.py``, ``__cached__.py``) | critical |
| ``python.fake-setuptools-hook`` | ``_distutils_hack/__base__.py`` in any site-packages or dist-packages: real setuptools never ships it (only ``__init__.py`` and ``override.py``); critical when it matches Island's published sha256 | high / critical |
| ``python.known-bad-file`` | ``basic_crypt/_native*.so`` / ``.pyd`` matching Island's published sha256 | critical |
| ``python.known-bad-file`` | ``~/pip3-update.py``, the name of the macOS stager (overwritten with a real pip script after 3 s, so its content proves nothing) | medium |
| ``python.package-data-pickle`` | a data file inside an installed package (not ``.py``, not a ``.pkl``/model weight) that holds a pickle, optionally after a short header and zlib/gzip, whose opcodes fetch ``builtins.eval``/``exec``, ``os.system``, ``subprocess.*`` ... | high |

Static only: files are read and hashed, pickles are walked with ``pickletools.genops`` (a disassembler that builds no
objects); nothing is unpickled, imported or run. Sources (fetched for this check):
https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer and OSV
MAL-2026-21147..21150, MAL-2026-17756/17757, MAL-2026-18094/18095.
"""
from __future__ import annotations

import hashlib
import os
import pickletools
import re
import zlib
from pathlib import Path

from .model import Finding, Severity

ISLAND = "https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer"
# Island's IOC table: "Dropped _distutils_hack/__base__.py, the memory loader" and
# "basic_crypt/_native.so in the basic-crypt 1.5.3 Linux wheel".
BASE_LOADER_SHA256 = {"d3927b5df082941274e3774df444ed34e6326045ba18af9ec20127cb8d4932bf"}
NATIVE_SHA256 = {"c7b794f17288e30aeb665530f7f358887a2861889c53f24fa29b7b8e8a69258b"}
LAUNCHER_DIR = "py_log2"                     # imported by py_abi2-log.pth; holds __init__.py + __cached__.py
STAGER_NAME = "pip3-update.py"               # ~/pip3-update.py, the macOS stager posing as pip

DEVGATING_FIX = ("`pip uninstall` doesn't remove it: the hook belongs to no package. Delete `py_abi2-log.pth` and "
                 "`py_log2/` from that site-packages (the user site, `python3 -m site --user-site`, is where the "
                 "campaign writes them), and for the colook/basic-crypt variant `_distutils_hack/__base__.py` plus "
                 "the copied `_distutils_hack/__init__.py` and `distutils-precedence.pth` (reinstall setuptools "
                 "afterwards if you need it). ")

MAX_FILE = 4 * 1024 * 1024        # data files larger than this aren't opened
MAX_INFLATE = 16 * 1024 * 1024    # decompressed bytes examined per file
HEAD = 64                         # a compressed stream or pickle may start after a short header within this window
MAX_ENTRIES = 200_000             # files listed per site-packages folder for the pickle scan
# Not data: source, compiled code, and the pickle/model formats other checks (and their users) expect to be pickles.
SKIP_SUFFIXES = frozenset("""
.py .pyc .pyo .pyi .pyx .pxd .pxi .c .h .cc .cpp .hpp .cxx .so .pyd .dll .dylib .a .lib .o .obj .exe .typed
.pkl .pickle .pt .pth .bin .ckpt .joblib .npy .npz .safetensors .onnx .h5 .hdf5 .gguf .msgpack .tflite .keras
.png .jpg .jpeg .gif .ico .svg .bmp .webp .tif .tiff .ttf .otf .woff .woff2 .afm .pfb .eot
.js .mjs .cjs .ts .css .scss .html .htm .map .md .rst .whl
""".split())
_BUILTINS = ("builtins", "__builtin__")
DANGER = {**{(m, n): f"{m}.{n}" for m in _BUILTINS for n in ("eval", "exec", "compile", "__import__", "execfile")},
          **{(m, n): f"{m}.{n}" for m in ("os", "posix", "nt")
             for n in ("system", "popen", "execv", "execve", "execvp", "execl", "execlp", "spawnv", "spawnl",
                       "spawnlp", "spawnvp", "posix_spawn", "posix_spawnp", "startfile")},
          **{("subprocess", n): f"subprocess.{n}" for n in ("Popen", "call", "run", "check_call", "check_output",
                                                            "getoutput", "getstatusoutput")},
          **{("runpy", n): f"runpy.{n}" for n in ("run_path", "run_module", "_run_code", "_run_module_code")},
          ("pty", "spawn"): "pty.spawn", ("commands", "getoutput"): "commands.getoutput"}
_DANGER_NAMES = tuple({n.encode() for _, n in DANGER})
_STR_OPS = {"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"}
_PUT_OPS = {"PUT", "BINPUT", "LONG_BINPUT"}
_GET_OPS = {"GET", "BINGET", "LONG_BINGET"}
_TEXT_GLOBAL = re.compile(rb"(?:^|[\n.(])c(?:builtins|__builtin__|os|posix|nt|subprocess|runpy|pty|commands)\n")


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def pickle_calls(data: bytes) -> list[str]:
    """Dangerous callables a pickle's opcodes fetch (GLOBAL / INST / STACK_GLOBAL), read with pickletools.genops,
    which only disassembles. Stops quietly at the first malformed opcode, keeping what it saw before."""
    if not any(n in data for n in _DANGER_NAMES):
        return []
    found: list[str] = []
    recent: list[str | None] = []
    memo: dict[int, str | None] = {}
    try:
        for op, arg, _pos in pickletools.genops(data):
            name = op.name
            if name in _STR_OPS:
                recent.append(arg if isinstance(arg, str) else (arg.decode("latin-1") if isinstance(arg, bytes)
                                                               else None))
            elif name == "MEMOIZE":
                memo[len(memo)] = recent[-1] if recent else None
            elif name in _PUT_OPS:
                memo[arg] = recent[-1] if recent else None
            elif name in _GET_OPS:
                recent.append(memo.get(arg))
            elif name in ("GLOBAL", "INST"):
                mod, _, fn = str(arg).partition(" ")
                hit = DANGER.get((mod, fn))
                if hit and hit not in found:
                    found.append(hit)
                recent.append(None)
            elif name == "STACK_GLOBAL":
                if len(recent) >= 2:
                    hit = DANGER.get((recent[-2], recent[-1]))
                    if hit and hit not in found:
                        found.append(hit)
                recent.append(None)
            elif name in ("PROTO", "FRAME", "MARK"):
                continue
            else:
                recent.append(None)
            if len(recent) > 64:
                del recent[:-8]
    except Exception:          # malformed / truncated: genops raises ValueError and friends
        pass
    return found


def _looks_like_pickle(data: bytes) -> bool:
    if len(data) >= 2 and data[0] == 0x80 and 2 <= data[1] <= 5:
        return True
    return bool(_TEXT_GLOBAL.search(data[:4096]))   # protocol 0/1: text GLOBAL opcode


def _inflate(data: bytes, wbits: int) -> bytes | None:
    try:
        d = zlib.decompressobj(wbits)
        out = d.decompress(data, MAX_INFLATE)
        return out or None
    except zlib.error:
        return None


def _candidates(head_and_body: bytes):
    """(how, bytes) views of a file that might be a pickle: as is, from a pickle header within the first HEAD
    bytes, or after zlib / gzip decompression starting within the first HEAD bytes (DevGating's default.config is
    a checksum header and a length field followed by zlib data)."""
    data = head_and_body
    window = data[:HEAD]
    yield "", data
    for i in range(1, len(window) - 1):
        if window[i] == 0x80 and 2 <= window[i + 1] <= 5:
            yield f" after a {i}-byte header", data[i:]
    for i in range(len(window) - 1):
        b0, b1 = window[i], window[i + 1]
        if b0 == 0x78 and b1 in (0x01, 0x5E, 0x9C, 0xDA) and ((b0 << 8) | b1) % 31 == 0:
            out = _inflate(data[i:], 15)
            if out:
                yield (f" after a {i}-byte header and zlib" if i else " after zlib"), out
        elif b0 == 0x1F and b1 == 0x8B:
            out = _inflate(data[i:], 31)
            if out:
                yield (f" after a {i}-byte header and gzip" if i else " after gzip"), out


def scan_data_file(p: Path) -> tuple[str, list[str]] | None:
    """(how it was found, dangerous callables) when the file holds a pickle that fetches one, else None."""
    try:
        with open(p, "rb") as fh:
            data = fh.read(MAX_FILE)
    except OSError:
        return None
    for how, view in _candidates(data):
        if _looks_like_pickle(view):
            calls = pickle_calls(view)
            if calls:
                return how, calls
    return None


def _data_files(site: Path, stats: dict):
    n = 0
    for dirpath, dirnames, filenames in os.walk(site):
        dirnames[:] = sorted(d for d in dirnames if not d.endswith((".dist-info", ".egg-info"))
                             and d != "__pycache__" and not os.path.islink(os.path.join(dirpath, d)))
        for f in sorted(filenames, key=lambda x: (x.lower(), x)):
            n += 1
            if n > MAX_ENTRIES:
                stats["_python_data_budget_now"] = 1
                return
            if os.path.splitext(f)[1].lower() in SKIP_SUFFIXES:
                continue
            p = Path(dirpath, f)
            try:
                st = p.lstat()
            except OSError:
                continue
            if not p.is_file() or p.is_symlink() or st.st_size < 8 or st.st_size > MAX_FILE:
                continue
            yield p


def records_of(dists) -> dict:
    """RECORD path -> (owner "name version", hash) over the dist-infos of one site-packages folder."""
    out: dict = {}
    for name, ver, d in dists:
        try:
            with open(Path(d) / "RECORD", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.rstrip("\n").split(",")
                    if parts and parts[0]:
                        out.setdefault(parts[0], (f"{name} {ver}", parts[1] if len(parts) > 1 else ""))
        except OSError:
            continue
    return out


def audit_site(site, records: dict, stats: dict, fix: str, *, pickles: bool = True) -> list[Finding]:
    """site: pystartup.Site; records: RECORD path -> (owner, hash) for this folder."""
    out: list[Finding] = []
    sp = site.path

    def owned(rel: str) -> str:
        o = records.get(rel, (None, ""))[0]
        return f" Installed by {o} (listed in its RECORD)." if o else " No installed package lists it in RECORD."

    # py_log2/: the launcher package py_abi2-log.pth imports
    launcher = sp / LAUNCHER_DIR
    if launcher.is_dir() and not launcher.is_symlink():
        files = sorted((f.name for f in launcher.iterdir() if f.is_file()), key=lambda x: (x.lower(), x))
        rel = f"{LAUNCHER_DIR}/"
        out.append(Finding(
            rule="python.known-bad-hook", category="python-startup", severity=Severity.CRITICAL,
            title=f"DevGating launcher package {LAUNCHER_DIR}/ ({site.label})", location=str(launcher),
            subject=f"{sp}:{rel}",
            detail=(f"Island's DevGating write-up names `{LAUNCHER_DIR}/` (`__init__.py`, `__cached__.py`) as the "
                    f"launcher and stager that `py_abi2-log.pth` imports at every Python start. Files here: "
                    f"{', '.join(f'`{x}`' for x in files[:6]) or 'none'}." + owned(f"{LAUNCHER_DIR}/__init__.py")),
            remediation=DEVGATING_FIX + fix + f" Source: {ISLAND}"))

    # _distutils_hack/__base__.py: never part of setuptools
    base = sp / "_distutils_hack" / "__base__.py"
    if base.is_file():
        rel = "_distutils_hack/__base__.py"
        try:
            digest = _sha256(base) if base.stat().st_size <= MAX_FILE else ""
        except OSError:
            digest = ""
        try:
            init = (sp / "_distutils_hack" / "__init__.py").read_text(encoding="utf-8", errors="replace")
        except OSError:
            init = ""
        known = digest in BASE_LOADER_SHA256
        pth = (sp / "distutils-precedence.pth").is_file()
        out.append(Finding(
            rule="python.fake-setuptools-hook", category="python-startup",
            severity=Severity.CRITICAL if known else Severity.HIGH,
            title=(f"DevGating memory loader in _distutils_hack/__base__.py ({site.label})" if known else
                   f"_distutils_hack/__base__.py is not part of setuptools ({site.label})"),
            location=str(base), subject=f"{sp}:{rel}",
            detail=(("Its sha256 matches the loader Island published for the colook/basic-crypt build. " if known
                     else "") +
                    "setuptools' `_distutils_hack` holds only `__init__.py` and `override.py` (every setuptools "
                    "wheel 49.6-84.2 and Debian's python3-setuptools); the DevGating colook/basic-crypt build "
                    "writes its own copy with a loader in `__base__.py` and a few lines appended to "
                    "`__init__.py`." + (" This folder's `__init__.py` refers to `__base__`." if "__base__" in init
                                        else "") +
                    (" `distutils-precedence.pth` next to it imports the package at every Python start." if pth
                     else "") + owned(rel)),
            remediation=DEVGATING_FIX + fix + f" Source: {ISLAND}"))

    # basic_crypt/_native*: hash match only (the dist itself is python.known-bad-package)
    bc = sp / "basic_crypt"
    if bc.is_dir():
        for f in sorted([*bc.glob("_native*.so"), *bc.glob("_native*.pyd")], key=lambda x: (x.name.lower(), x.name)):
            try:
                if f.stat().st_size > 16 * MAX_FILE or _sha256(f) not in NATIVE_SHA256:
                    continue
            except OSError:
                continue
            rel = f.relative_to(sp).as_posix()
            out.append(Finding(
                rule="python.known-bad-file", category="python-startup", severity=Severity.CRITICAL,
                title=f"DevGating dropper module basic_crypt/{f.name} ({site.label})", location=str(f),
                subject=f"{sp}:{rel}",
                detail=("Its sha256 matches the basic-crypt 1.5.3 `_native.so` Island published: importing colook "
                        "loads it, and with a `requests` module loaded it writes a fake setuptools "
                        "`_distutils_hack` into site-packages." + owned(rel)),
                remediation=DEVGATING_FIX + fix + f" Source: {ISLAND}"))

    if pickles:
        for p in _data_files(sp, stats):
            stats["python_data_files"] = stats.get("python_data_files", 0) + 1
            hit = scan_data_file(p)
            if not hit:
                continue
            how, calls = hit
            rel = p.relative_to(sp).as_posix()
            out.append(Finding(
                rule="python.package-data-pickle", category="python-startup", severity=Severity.HIGH,
                title=f"Data file {rel} holds a pickle that calls {calls[0]} ({site.label})", location=str(p),
                subject=f"{sp}:{rel}",
                detail=(f"Read as pickle opcodes{how}, it fetches {', '.join(f'`{c}`' for c in calls)}: whatever "
                        f"unpickles this file (a config loader in the same or another package) runs that code. "
                        f"DevGating hid its payload this way in mailreader's `default.config` (zlib behind a "
                        f"checksum header; confext unpickled it on import)." + owned(rel)),
                remediation=("Don't import the package that owns it. Uninstall it and any package that loads its "
                             "config. If it was imported, the payload may have left startup files behind: "
                             + DEVGATING_FIX + fix)))
        if stats.pop("_python_data_budget_now", 0):
            out.append(Finding(
                rule="python.package-data-pickle", category="python-startup", severity=Severity.INFO,
                title=f"Pickle scan stopped after {MAX_ENTRIES} files ({site.label})", location=str(sp),
                subject=f"{sp}:budget", detail="The rest of this site-packages folder wasn't checked for pickles "
                "hidden in data files.", remediation="Check this environment separately with "
                "`--python-site DIR` pointed at a smaller folder, or rebuild it from a lockfile."))
    return out


def audit_home(home: Path, stats: dict) -> list[Finding]:
    """~/pip3-update.py, the name of DevGating's macOS stager."""
    p = Path(home) / STAGER_NAME
    if not p.is_file():
        return []
    stats["python_devgating_home_files"] = stats.get("python_devgating_home_files", 0) + 1
    return [Finding(
        rule="python.known-bad-file", category="python-startup", severity=Severity.MEDIUM,
        title=f"~/{STAGER_NAME}: name of the DevGating macOS stager", location=str(p), subject=f"home:{STAGER_NAME}",
        detail=("Island's DevGating write-up says the macOS branch writes `~/pip3-update.py`, runs it, and after 3 "
                "seconds overwrites it with a real pip upgrade script, so a clean-looking file proves nothing "
                "(Island rates this indicator 'probable, code only'). If you didn't write it, check the Python "
                "environments for the DevGating packages and startup files."),
        remediation=("If you didn't create it: delete it, then look for `py_abi2-log.pth`, `py_log2/` and "
                     "`_distutils_hack/__base__.py` in your site-packages (asca reports them) and for mailreader, "
                     f"confext, colook or basic-crypt. Source: {ISLAND}"))]
