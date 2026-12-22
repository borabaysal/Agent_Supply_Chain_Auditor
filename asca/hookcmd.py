"""Hook command -> the script and interpreter it starts, worked out from text and ``stat`` only (nothing is run).

Agents start a hook command through a shell (Claude Code, Codex, Gemini CLI, Cursor) or, for Qwen Code's exec form
(``command`` + ``args``), directly. This module answers "which file would that start?" so other checks can read the
script as text or tell that it isn't there:

* ``node x.js``, ``python3 -u x.py``, ``bash x.sh``, ``deno run -A x.ts``, ``powershell -File x.ps1``: interpreter + script;
* ``./guard.sh`` or ``/opt/guard/bin/guard``: the program itself, its interpreter from the ``#!`` line;
* leading ``VAR=value``, ``env``, ``exec``, ``cd <dir> &&``, redirections and a trailing ``|| true`` are skipped;
* ``$CLAUDE_PROJECT_DIR``/``$QWEN_PROJECT_DIR``/``$GEMINI_PROJECT_DIR``/``$CURSOR_PROJECT_DIR`` and
  ``$(git rev-parse --show-toplevel)`` become the project folder when there is one (repo hooks), ``~``/``$HOME``/
  ``%USERPROFILE%`` the home folder; anything else computed (``$X``, ``$(...)``, backticks) makes the answer "unknown";
* Windows paths (``C:\\...``, ``.cmd``/``.exe``/``.ps1``, ``PATHEXT``) keep their backslashes.

Interpreters named without a path are looked up like ``shutil.which`` over the given ``PATH`` plus the usual install
folders (Homebrew, ``~/.local/bin``, nvm, volta, bun, deno, asdf/mise/pyenv shims), because a scheduled scan often runs
with a shorter ``PATH`` than the terminal the agent was started from. Nothing is executed, only ``stat``-ed.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from . import fsutil

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
PYTHONS = re.compile(r"^python(?:[0-9.]*)?(?:w)?(?:\.exe)?$", re.I)
JS = {"node", "nodejs", "bun", "deno", "tsx", "ts-node"}
OTHER = {"ruby", "perl", "php", "pwsh", "powershell", "osascript"}
RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "yarn", "pnpm", "npm", "uv", "poetry", "pipenv", "go", "cargo", "dotnet",
           "java", "docker", "podman"}
WRAPPERS = {"exec", "command", "nohup", "nice", "time", "builtin"}
SHELL_SYNTAX = {"if", "for", "while", "until", "case", "[", "[[", "test", "{", "(", "!", "function", "select", "echo",
                "printf", "cat", "true", "false", ":", "exit", "eval", "source", "."}
_DATA = {"cat", "echo", "printf", "tee"}
_PLACEHOLDER = re.compile(r"__[A-Z][A-Z0-9_]*__|\{\{[^}]*\}\}|<[A-Za-z_][\w -]*>")
PROJECT_VARS = ("CLAUDE_PROJECT_DIR", "QWEN_PROJECT_DIR", "GEMINI_PROJECT_DIR", "CURSOR_PROJECT_DIR")
_WINPATH = re.compile(r"""(?:^|[\s"'=])(?:[A-Za-z]:[\\/]|\\\\[A-Za-z0-9])""")
_INLINE_FLAGS = {"-c", "-e", "-E", "-p", "--eval", "--print", "-Command", "-command", "-c:"}
_FLAG_WITH_VALUE = {"-W", "-X", "-m", "--import", "--require", "-r", "--loader", "--env-file", "--config", "-I",
                    "-ExecutionPolicy", "-executionpolicy", "-WindowStyle", "-windowstyle", "--allow-read",
                    "--import-map"}
MAX_SHEBANG = 256


@dataclass
class Resolved:
    """state values: "found", "missing", "unknown" (couldn't tell from the text), or None (not applicable)."""
    command: str
    interpreter: str | None = None          # as written (``node``, ``/usr/bin/python3``)
    interp_path: Path | None = None
    interp_state: str | None = None
    script: Path | None = None
    script_state: str | None = None
    inline: bool = False                    # ``python3 -c``/``bash -c``: code on the command line, no script file
    lang: str | None = None                 # shell | python | js | None

    @property
    def runs_file(self) -> Path | None:
        return self.script if self.script_state == "found" else None


def lang_of(name: str | None) -> str | None:
    if not name:
        return None
    base = re.split(r"[\\/]", name)[-1].lower()
    base = base[:-4] if base.endswith(".exe") else base
    if base in SHELLS:
        return "shell"
    if PYTHONS.match(base):
        return "python"
    if base in JS:
        return "js"
    return None


def lang_of_file(p: Path) -> str | None:
    s = p.suffix.lower()
    return {".sh": "shell", ".bash": "shell", ".zsh": "shell", ".py": "python", ".js": "js", ".mjs": "js",
            ".cjs": "js", ".ts": "js", ".mts": "js"}.get(s)


def is_windows_cmd(cmd: str) -> bool:
    return bool(_WINPATH.search(cmd))


def split(cmd: str) -> list[str] | None:
    """Shell words of ``cmd`` (quotes removed), or None when it can't be split. Windows-style commands keep ``\\``."""
    try:
        if is_windows_cmd(cmd):
            lex = shlex.shlex(cmd, posix=False, punctuation_chars=False)
            lex.whitespace_split = True
            return [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in lex]
        return shlex.split(cmd, comments=False, posix=True)
    except ValueError:
        return None


def _top_split(cmd: str) -> list[tuple[str, str]]:
    """[(operator before, segment)] split at ``&&``, ``||``, ``;``, ``|`` outside quotes (``\\`` escapes on POSIX)."""
    out, cur, op, q, i, n = [], [], "", "", 0, len(cmd)
    win = is_windows_cmd(cmd)
    while i < n:
        c = cmd[i]
        if q:
            cur.append(c)
            if c == q:
                q = ""
            elif c == "\\" and q == '"' and not win and i + 1 < n:
                cur.append(cmd[i + 1])
                i += 1
        elif c in "\"'":
            q = c
            cur.append(c)
        elif c == "\\" and not win and i + 1 < n:
            cur += [c, cmd[i + 1]]
            i += 1
        elif cmd.startswith(("&&", "||"), i):
            out.append((op, "".join(cur)))
            op, cur = cmd[i:i + 2], []
            i += 1
        elif c in ";|" or (c == "&" and not cmd.startswith(("&>", "&1", "&2"), i) and (i == 0 or cmd[i - 1] != ">")):
            out.append((op, "".join(cur)))
            op, cur = c, []
        else:
            cur.append(c)
        i += 1
    out.append((op, "".join(cur)))
    return [(o, s.strip()) for o, s in out if s.strip()]


def _segment(cmd: str) -> tuple[str, str | None]:
    """The part of a compound command that starts the hook, and a ``cd`` target before it (if any)."""
    cwd, pick = None, None
    for op, p in _top_split(cmd):
        if pick is not None:
            if op == "|" and pick.split(" ", 1)[0] in _DATA:   # `cat | node guard.js`: the guard is the reader
                pick = p
                continue
            break
        if op == "|":
            continue
        m = re.match(r"""^cd\s+(?:"([^"]+)"|'([^']+)'|(\S+))\s*$""", p)
        if m:
            cwd = next(g for g in m.groups() if g)
            continue
        if p in ("true", ":", "exit 0") or (op == "||" and p.startswith(("echo", "printf", "exit", "true"))):
            continue
        pick = p
    return (pick if pick is not None else cmd.strip()), cwd


def expand(tok: str, *, home: Path, project: Path | None, env: dict) -> str | None:
    """Expand the variables asca can know; None when the word still depends on something computed at run time."""
    if _PLACEHOLDER.search(tok):                         # template text (`__GUARD_DIR__/x`), judged before expansion
        return None
    t = tok
    if t == "~" or t.startswith(("~/", "~\\")):
        t = str(home) + t[1:]
    for var in PROJECT_VARS:
        t = re.sub(r"\$\{" + var + r":?-[^}]*\}", "${%s}" % var, t)     # ${CLAUDE_PROJECT_DIR:-.}
        for form in ("${%s}" % var, "$" + var, "%" + var + "%"):
            if form in t:
                if project is None:
                    return None
                t = t.replace(form, str(project))
    for form in ("$(git rev-parse --show-toplevel)", "`git rev-parse --show-toplevel`"):
        if form in t:
            if project is None:
                return None
            t = t.replace(form, str(project))
    for form in ("${HOME}", "$HOME", "%USERPROFILE%", "%HOME%"):
        t = t.replace(form, str(home))
    for m in re.findall(r"%([A-Za-z_][A-Za-z0-9_()]*)%", t):
        if env.get(m):
            t = t.replace(f"%{m}%", env[m])
    if "$" in t or "`" in t or re.search(r"%[A-Za-z_][A-Za-z0-9_()]*%", t):
        return None
    return t


def _extra_dirs(home: Path) -> list[Path]:
    h = Path(home)
    out = [Path(p) for p in ("/usr/local/bin", "/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/sbin", "/usr/sbin",
                              "/snap/bin", "/opt/local/bin")]
    out += [h / ".local" / "bin", h / "bin", h / ".bun" / "bin", h / ".deno" / "bin", h / ".cargo" / "bin",
            h / ".volta" / "bin", h / ".asdf" / "shims", h / ".local" / "share" / "mise" / "shims", h / ".pyenv" / "shims",
            h / ".nodenv" / "shims", h / "n" / "bin", h / ".local" / "share" / "pnpm"]
    nvm = h / ".nvm" / "versions" / "node"
    try:
        out += sorted((d / "bin" for d in nvm.iterdir() if d.is_dir()), key=lambda p: (str(p).lower(), str(p)))
    except OSError:
        pass
    return out


def which(name: str, *, env: dict, home: Path, windows: bool | None = None) -> tuple[Path | None, str]:
    """(path, "found") / (None, "missing") / (None, "unknown" when there is no PATH to search). Never runs anything."""
    windows = is_windows_cmd(name) or (os.name == "nt" if windows is None else windows)
    if re.search(r"[\\/]", name):
        p = Path(name)
        return (p, "found") if fsutil.is_file(p) else (None, "missing")
    path = env.get("PATH") or env.get("Path") or ""
    sep = ";" if windows or (";" in path and ":" not in path.replace(":\\", "")) else os.pathsep
    dirs = [Path(d) for d in path.split(sep) if d.strip()]
    if not windows:
        dirs += _extra_dirs(home)
    exts = [""]
    if windows and not Path(name).suffix:
        exts = [x for e in (env.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";") if e
                for x in dict.fromkeys((e, e.lower()))] + [""]
    for d in dirs:
        for e in exts:
            cand = d / (name + e)
            if fsutil.is_file(cand):
                return cand, "found"
    if not path:
        return None, "unknown"
    return None, "missing"


def shebang(p: Path) -> str | None:
    """The interpreter a ``#!`` line names (``/usr/bin/env -S node --flag`` -> ``node``), or None."""
    try:
        with open(p, "rb") as fh:
            head = fh.read(MAX_SHEBANG)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    line = head[2:].split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    words = line.split()
    if not words:
        return None
    if Path(words[0]).name == "env":
        rest = [w for w in words[1:] if not w.startswith("-") and "=" not in w]
        return rest[0] if rest else None
    return words[0]


def _skip_prefix(toks: list[str]) -> list[str]:
    i = 0
    while i < len(toks):
        t = toks[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            i += 1
        elif t in WRAPPERS or t == "sudo":
            i += 1
        elif t == "env":
            i += 1
            while i < len(toks) and (toks[i].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[i])):
                i += 1
        else:
            break
    return [t for t in toks[i:] if not re.match(r"^(?:\d?>>?|<|&>|\d?>&\d)", t)]


def posix_rooted(w: str) -> bool:
    """``/usr/bin/node`` or ``\\tools\\g.js``: rooted but no drive letter (not ``Path.is_absolute()`` on Windows)."""
    return (w.startswith("/") and not w.startswith("//")) or (w.startswith("\\") and not w.startswith("\\\\"))


def _abs(w: str, win: bool) -> tuple[bool, bool]:
    """(absolute, knowable). On Windows a drive-less rooted path is resolved by the hook's shell (Git Bash maps ``/usr``,
    ``/c/...`` through its own mount table), so asca can't tell where it points."""
    if re.match(r"^[A-Za-z]:[\\/]", w) or w.startswith(("\\\\", "//")):
        return True, True
    if posix_rooted(w):
        return True, not win
    return Path(w).is_absolute(), True


def _win(windows: bool | None) -> bool:
    return os.name == "nt" if windows is None else windows


def _resolve_path(word: str, *, home: Path, project: Path | None, cwd: Path | None, env: dict,
                  windows: bool | None = None) -> tuple[Path | None, str]:
    w = expand(word, home=home, project=project, env=env)
    if w is None:
        return None, "unknown"
    p = Path(w)
    if not _abs(word, _win(windows))[1]:
        return None, "unknown"
    if not _abs(w, False)[0]:
        if cwd is None:
            return None, "unknown"
        p = cwd / w
    return (p, "found") if fsutil.is_file(p) else (p, "missing")


def resolve(command: str, *, home: Path, env: dict | None = None, project: Path | None = None,
            args: list | None = None, windows: bool | None = None) -> Resolved:
    """What ``command`` (plus Qwen exec-form ``args``) starts. ``project``: the folder hooks run in (repo hooks); None for
    user-level hooks, whose relative paths and ``$CLAUDE_PROJECT_DIR`` depend on the project open at the time."""
    env = {} if env is None else env
    home = Path(home)
    res = Resolved(command=command)
    cwd: Path | None = project
    if isinstance(args, list) and all(isinstance(a, str) for a in args):
        toks = [command] + list(args)                    # exec form: no shell, no word splitting
    else:
        seg, cd = _segment(command)
        if cd is not None:
            c = expand(cd, home=home, project=project, env=env)
            cwd = Path(c) if c and _abs(c, _win(windows)) == (True, True) else (
                (project / c) if (c and project is not None) else None)
        if project is not None:
            for form in ("$(git rev-parse --show-toplevel)", "`git rev-parse --show-toplevel`"):
                seg = seg.replace(form, str(project))
        raw = split(seg)
        if raw is None:
            return res
        toks = _skip_prefix(raw)
        if len(toks) < len(raw) and any("$(" in w or "`" in w for w in raw[:len(raw) - len(toks)]):
            res.inline = True                            # `X=$(jq …); …`: a shell one-liner, not a script
            return res
        if toks and (toks[0] in SHELL_SYNTAX or toks[0].startswith(("$(", "`", "{", "("))):
            res.inline = True
            return res
    if not toks:
        return res
    first = toks[0]
    base = re.split(r"[\\/]", first)[-1].lower()
    base_noext = re.sub(r"\.(exe|cmd|bat|com)$", "", base)
    is_interp = (lang_of(first) is not None or base_noext in OTHER) and not base.endswith((".sh", ".py", ".js", ".ps1"))
    if base_noext in RUNNERS:
        res.interpreter = first
        res.interp_path, res.interp_state = _interp(first, home=home, project=project, env=env, windows=windows)
        return res
    if is_interp:
        res.interpreter = first
        res.lang = lang_of(first)
        res.interp_path, res.interp_state = _interp(first, home=home, project=project, env=env, windows=windows)
        rest = toks[1:]
        if base_noext == "deno" and rest[:1] in (["run"], ["--"]):
            rest = rest[1:]
        if base_noext == "bun" and rest[:1] == ["run"]:
            rest = rest[1:]
        i = 0
        while i < len(rest):
            t = rest[i]
            if t in _INLINE_FLAGS or (res.lang == "shell" and re.match(r"^-[A-Za-z]*c[A-Za-z]*$", t)):
                res.inline = True
                return res
            if t in ("-File", "-file", "-f") and base_noext in ("pwsh", "powershell") and i + 1 < len(rest):
                i += 1
                break
            if t in _FLAG_WITH_VALUE:
                i += 2
                continue
            if t.startswith("-") and t != "-":
                i += 1
                continue
            break
        if i >= len(rest) or rest[i] == "-":
            res.inline = i < len(rest)                    # `python3 -` = code on stdin
            return res
        if base_noext in ("pwsh", "powershell") and not re.search(r"\.ps1$", rest[i], re.I):
            res.inline = True
            return res
        res.script, res.script_state = _resolve_path(rest[i], home=home, project=project, cwd=cwd, env=env,
                                                     windows=windows)
        if res.script_state == "missing" and not re.search(r"[\\/.]", rest[i]):
            res.script, res.script_state = None, "unknown"   # `python3 manage` / `node app`: module-ish, not a path
        return res
    # the program itself
    if re.search(r"[\\/]", first) or first.startswith("~"):
        res.script, res.script_state = _resolve_path(first, home=home, project=project, cwd=cwd, env=env,
                                                     windows=windows)
    else:
        found, state = which(first, env=env, home=home, windows=windows)
        if state == "found":
            res.script, res.script_state = found, "found"
        else:
            res.interpreter, res.interp_state = first, state      # a bare program name not on PATH
            return res
    if res.script_state == "found" and res.script is not None:
        sb = shebang(res.script)
        if sb:
            res.interpreter = sb
            res.lang = lang_of(sb)
            res.interp_path, res.interp_state = _interp(sb, home=home, project=project, env=env, windows=windows)
        res.lang = res.lang or lang_of_file(res.script)
    return res


def _interp(name: str, *, home: Path, project: Path | None, env: dict, windows: bool | None) -> tuple[Path | None, str]:
    if re.search(r"[\\/]", name) or name.startswith("~"):
        w = expand(name, home=home, project=project, env=env)
        if w is None:
            return None, "unknown"
        p = Path(w)
        if not _abs(name, _win(windows))[1] or not _abs(w, False)[0]:
            return None, "unknown"
        return (p, "found") if fsutil.is_file(p) else (p, "missing")
    return which(name, env=env, home=home, windows=windows)
