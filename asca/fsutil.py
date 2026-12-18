"""Filesystem probes that never raise.

``Path.exists()/is_dir()/is_file()`` raise ``PermissionError`` on Python 3.10–3.13 when a parent folder
can't be entered (3.14 returns False). Walks over other people's folders (``/tmp``, shared drives,
``--repos`` roots) must skip those, not abort the whole audit.
"""
from __future__ import annotations

import re
import stat
import sys
import os
from pathlib import Path


# --home-only (and `asca demo`): system-wide locations (managed settings, /etc, temp folders) are skipped.
HOME_ONLY = False
NO_ROOT = Path(os.devnull)          # a "root" under which nothing exists: host checks then read nothing


def system(*paths):
    """System-wide paths to read, or none in --home-only mode."""
    return [] if HOME_ONLY else list(paths)


def inside(p: Path, base: Path) -> bool:
    try:
        Path(p).resolve().relative_to(Path(base).resolve())
        return True
    except (OSError, ValueError):
        return False


def is_dir(p: Path) -> bool:
    try:
        return stat.S_ISDIR(p.stat().st_mode)
    except (OSError, ValueError):
        return False


def is_file(p: Path) -> bool:
    try:
        return stat.S_ISREG(p.stat().st_mode)
    except (OSError, ValueError):
        return False


def exists(p: Path) -> bool:
    try:
        p.stat()
        return True
    except (OSError, ValueError):
        return False


def command() -> str:
    """How the user started asca, for hints they will copy: `asca` when it runs as the installed command (pipx /
    uv tool / pip), `python3 -m asca` otherwise (a git clone). A non-developer who installed it may have no
    `python3` at all (Windows opens the Microsoft Store, macOS asks for the Xcode tools)."""
    name = Path(sys.argv[0] or "").name.lower()
    return "asca" if name in ("asca", "asca.exe") else "python3 -m asca"


def utf8_stdio() -> None:
    """Redirected output on Windows defaults to cp1252, and printing ✅ or → would crash the run. Switch
    non-UTF-8 redirected streams to UTF-8 (a real console already handles Unicode, so it's left alone)."""
    import sys
    for s in (sys.stdout, sys.stderr):
        enc = (getattr(s, "encoding", "") or "").lower().replace("-", "")
        if enc != "utf8" and hasattr(s, "reconfigure"):
            try:
                if not s.isatty():
                    s.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


_CODE_SPAN = re.compile(r"(`[^`\n]*`)")       # backtick pairs, read left to right


def command_spans(text: str) -> list[str]:
    """Backticked spans with a space in them (commands), without the backticks."""
    return [c[1:-1].strip() for c in _CODE_SPAN.findall(text) if re.search(r"\s", c[1:-1].strip())]


def wrap_field(label: str, text: str, indent: int = 6, width: int = 100) -> str:
    """``label: text`` wrapped to ``width`` with continuation lines under the text, for terminal output.

    Never truncates: a fix line is often the only instruction the reader gets (it used to be cut at 200-220
    characters, mid-word). Long unbreakable tokens (paths, URLs) stay whole rather than being split.
    A backticked span with a space in it is a command: it goes on a line of its own, unwrapped and without the
    backticks, so it can be copied and pasted whole (wrapping used to split paths like "Application Support").
    """
    import textwrap
    head = " " * indent + label + ": "
    sub = " " * len(head)
    w = max(width, len(head) + 20)
    # [prose, command, prose, command, ...]: single-word code spans (`bash`, a package name) stay in the prose
    chunks: list[str] = [""]
    for piece in _CODE_SPAN.split(text):
        if piece.startswith("`") and piece.endswith("`") and len(piece) >= 2 and re.search(r"\s", piece[1:-1].strip()):
            chunks += [piece[1:-1].strip(), ""]
        else:
            chunks[-1] += piece
    out: list[str] = []
    for i, part in enumerate(chunks):
        if i % 2:
            out.append((head if not out else sub) + part)
            continue
        prose = " ".join(part.split())
        if i:                     # text after a command starts its own line: drop the joining punctuation, and
            ends = prose[:1] == "."   # capitalise only where a sentence ended ("…`cmd`. Then", not "`cmd` from a")
            prose = prose.lstrip(".,;:").strip()
            if ends:
                prose = prose[:1].upper() + prose[1:]
        if prose:
            out.append(textwrap.fill(prose, width=w, initial_indent=head if not out else sub, subsequent_indent=sub,
                                     break_long_words=False, break_on_hyphens=False))
    return "\n".join(out) if out else head.rstrip()


def shq(p) -> str:
    """A path or word quoted for pasting into the user's shell: sh/bash/zsh quoting on POSIX, double quotes on
    Windows when needed."""
    s = str(p)
    if os.name == "nt":
        return f'"{s}"' if re.search(r"[\s&()^,;'%]", s) else s
    import shlex
    return shlex.quote(s)


def _not_mine(p: Path) -> bool:
    """Owned by another user (root for /Library, /Applications): the command needs sudo."""
    if os.name != "posix":
        return False
    for q in (p, *p.parents):
        try:
            return q.stat().st_uid != os.getuid()
        except OSError:
            continue
    return False


def cmd_chmod(mode: str, paths, *, recursive: bool = False) -> str:
    """``chmod MODE 'p1' 'p2'`` for pasting, with sudo when any path belongs to another user."""
    ps = [Path(p) for p in dict.fromkeys(str(p) for p in paths)]
    sudo = "sudo " if any(_not_mine(p) for p in ps) else ""
    return f"{sudo}chmod {'-R ' if recursive else ''}{mode} " + " ".join(shq(p) for p in ps)


def cmd_rm(path) -> str:
    """``rm 'path'`` (``del`` on Windows) for pasting, with sudo when the folder holding it isn't writable."""
    p = Path(path)
    if os.name == "nt":
        return f"del {shq(p)}"
    sudo = "sudo " if (not os.access(p.parent, os.W_OK) if p.parent.exists() else _not_mine(p.parent)) else ""
    return f"{sudo}rm {shq(p)}"
