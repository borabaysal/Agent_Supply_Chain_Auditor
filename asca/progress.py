"""One updating progress line on stderr for long scans, and the "whole home folder" tip.

A tester ran ``asca --repos ~`` on Windows and saw nothing for 3-6 minutes; a silent run looks hung. So an interactive
run shows one line per phase ("looking for git repos… 8,400 folders, 12 repos (41s)") on stderr, redrawn at most twice
a second. It's off unless stderr is a terminal, and also off for ``--format json/sarif/none``, ``--quiet``, Telegram
alerts and CI (``$CI``), so reports, pipes, cron mail and logs never get a byte of it. The line is redrawn with ``\\r``
and space padding, not ANSI codes, so old Windows consoles show it cleanly.

Scanning code calls :func:`phase` and :func:`update`; both do nothing (one ``is None`` check) when no line is active.
"""
from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath

INTERVAL = 0.5          # seconds between redraws (<= 2 updates/s)

TIP = ("tip: --repos {what}; this can take minutes. Point it at your projects folder (e.g. --repos ~/Projects) for a "
       "faster scan. Agent settings and session history are scanned either way.")


class Line:
    def __init__(self, stream, clock=time.monotonic, interval: float = INTERVAL, width: int | None = None):
        self.stream, self.clock, self.interval = stream, clock, interval
        self.width = width
        self.start = clock()
        self.label = ""
        self.last_draw = -1e9
        self.shown = 0

    def phase(self, label: str, detail: str = "") -> None:
        self.label = label
        self._draw(detail, force=True)

    def update(self, detail: str) -> None:
        if self.clock() - self.last_draw >= self.interval:
            self._draw(detail)

    def _draw(self, detail: str, force: bool = False) -> None:
        now = self.clock()
        if not force and now - self.last_draw < self.interval:
            return
        self.last_draw = now
        text = f"asca: {self.label}…" + (f" {detail}" if detail else "") + f" ({elapsed(now - self.start)})"
        width = self.width or shutil.get_terminal_size((100, 20)).columns
        text = text[: max(20, width - 1)]
        pad = " " * max(0, self.shown - len(text))
        self.stream.write("\r" + text + pad)
        self.stream.flush()
        self.shown = len(text)

    def clear(self) -> None:
        if self.shown:
            self.stream.write("\r" + " " * self.shown + "\r")
            self.stream.flush()
            self.shown = 0


_active: Line | None = None


def wanted(stream, *, fmt: str, quiet: bool, telegram: str, env: dict | None = None) -> bool:
    """Show progress only on an interactive text run: never in json/sarif/none, --quiet, Telegram or CI."""
    env = os.environ if env is None else env
    try:
        tty = bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        tty = False
    return tty and fmt == "text" and not quiet and telegram == "never" and not env.get("CI")


def start(stream=None, **kw) -> Line:
    global _active
    _active = Line(stream if stream is not None else sys.stderr, **kw)
    return _active


def stop() -> None:
    global _active
    if _active is not None:
        _active.clear()
    _active = None


def phase(label: str, detail: str = "") -> None:
    if _active is not None:
        _active.phase(label, detail)


def update(detail: str) -> None:
    if _active is not None:
        _active.update(detail)


def elapsed(seconds: float) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60:02d}s"
    return f"{s // 3600}h {s % 3600 // 60:02d}m"


def broad_root(entry, home, *, windows: bool | None = None) -> str | None:
    """'home' / 'root' when a --repos entry is the whole home folder or a filesystem/drive root, else None.

    ``windows`` picks Windows path rules (``C:\\``, ``%USERPROFILE%``); default: the running OS. On the running OS
    the path is also resolved, so ``.`` from the home folder or a symlink to it counts too.
    """
    win = (os.name == "nt") if windows is None else windows
    P: type[PurePath] = PureWindowsPath if win else PurePosixPath
    s = str(entry)
    for var in (("~", "$HOME", "${HOME}", "%USERPROFILE%", "$env:USERPROFILE") if win else ("~", "$HOME", "${HOME}")):
        if s == var or s.startswith(var + "/") or (win and s.startswith(var + "\\")):
            s = str(home) + s[len(var):]
            break
    if windows is None:
        try:
            s = str(Path(s).expanduser().resolve())
        except (OSError, RuntimeError):
            pass
        try:
            h = str(Path(home).resolve())
        except (OSError, RuntimeError):
            h = str(home)
    else:
        h = str(home)
    q, hp = P(s), P(h)

    def norm(p: PurePath) -> str:
        t = str(p).rstrip("\\/") or str(p)
        return t.lower() if win else t
    if norm(q) == norm(hp):
        return "home"
    if q.anchor and str(q) == q.anchor or (q.anchor and norm(q) == norm(P(q.anchor))):
        return "root"
    return None


def tip_text(kinds: set[str]) -> str:
    what = ("is your whole home folder" if kinds == {"home"} else
            "is a whole drive or the filesystem root" if kinds == {"root"} else
            "includes your whole home folder and a drive root")
    return TIP.format(what=what)
