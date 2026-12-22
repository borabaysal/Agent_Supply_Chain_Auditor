"""Guard hook scripts that run tool input as code or fail open, and guard hooks that never run.

Two papers by Xinhua Xiao measure what goes wrong *inside* pre-tool guard hooks and *around* them:

* "Who Guards the Guard?" (arXiv 2612.22175, §3/§4) audited 2,639 public hook scripts. Its Class I is hook-time code
  injection: ``eval`` on a non-shell serializer's output (I-a, e.g. ``eval "$(... python3 -c ... repr(...))"``),
  shell variables interpolated into a double-quoted ``python3 -c``/``node -e`` (I-b; Appendix F also counts ``ruby -e`` and
  ``perl -e``), incomplete ``execSync`` escaping (I-c) and Python ``shell=True``/``eval`` (I-d), on input the agent's tool
  call shaped. Its Class V is fail-open-prone code: ``set -e`` without a trap (V-a), empty ``jq`` -> ``exit 0`` (V-b),
  ``except``/``catch`` -> ``exit 0`` (V-c) and silent ``exit 2`` (V-d); 422 of the 2,639 scripts (16.0%) had one.
* "When the Gate Fails" (arXiv 2612.16477, Table 4, §6.2) ran broken guards in Claude Code 2.1.337, CodeBuddy, Codex CLI
  0.176.0-a.9 and Qwen Code 0.29.4: a missing script or interpreter let 100% of the guarded writes through in all four
  (the hook never ran); a comma-separated matcher matched zero calls in Codex CLI and Qwen Code (Claude Code matched it);
  ``exit 2`` with empty stderr let every write through in Codex CLI and Qwen Code, and one stderr line flipped it to blocked.

| rule | finding | severity |
|---|---|---|
| ``agent.hook-script-unsafe`` | a hook script evals / interpolates hook input into code (Class I) | high for a pre-tool guard, medium otherwise |
| ``agent.hook-script-unsafe`` | a pre-tool guard exits 0 when parsing its input fails (V-b, V-c) | medium |
| ``agent.hook-script-unsafe`` | a pre-tool shell guard uses ``set -e`` without an ``ERR``/``EXIT`` trap (V-a) | low |
| ``agent.guard-hook-dead`` | a pre-tool hook's script or interpreter isn't on disk (Claude Code, Codex, Qwen Code) | high for a known vendor guard, medium otherwise |
| ``agent.guard-hook-dead`` | a Codex / Qwen Code pre-tool matcher is a comma list (matches nothing) | medium |
| ``agent.guard-hook-dead`` | a Codex / Qwen Code pre-tool guard exits 2 and never writes stderr | low |

Static only: hook scripts are read as text (512 KiB cap) and interpreters are only ``stat``-ed; nothing is run.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path

from . import fsutil, guardhook, hookcmd, userhooks
from .model import Finding, Severity

RULE_UNSAFE = "agent.hook-script-unsafe"
RULE_DEAD = "agent.guard-hook-dead"
P1 = "arXiv 2612.22175"
P2 = "arXiv 2612.16477"
MAX_SCRIPT = 512 * 1024
MAX_SETTINGS = 4 << 20
PRE_EVENTS = {"pretooluse", "beforetool", "beforeshellexecution", "beforemcpexecution", "beforereadfile"}
DEAD_CLIENTS = {"Claude Code", "Codex", "Qwen Code"}        # P2 Table 4 measured missing script/interpreter here
COMMA_CLIENTS = {"Codex", "Qwen Code"}                       # P2 §3.1/§6.2: comma list matched zero calls
SILENT2_CLIENTS = {"Codex", "Qwen Code"}                     # P2 §6.2: silent exit 2 permitted 30/30
REPO_FILES = (".claude/settings.json", ".claude/settings.local.json")

PATTERNS = {
    "I-a": "evals hook input",
    "I-b": "interpolates hook input into inline interpreter code",
    "I-c": "builds a shell command from hook input (execSync/exec)",
    "I-d": "passes hook input to shell=True / eval / exec",
    "V-a": "uses `set -e` without an ERR/EXIT trap",
    "V-b": "exits 0 when jq finds nothing",
    "V-c": "exits 0 from an except/catch around input parsing",
}


# ---------------------------------------------------------------- settings discovery

def _load(p: Path):
    if not fsutil.is_file(p):
        return None
    try:
        if p.stat().st_size > MAX_SETTINGS:
            return None
        doc = json.loads(p.read_text(encoding="utf-8-sig") or "{}")
    except (OSError, ValueError):
        return None                       # parse errors are reported by userhooks/agentcfg/repohooks
    return doc if isinstance(doc, dict) else None


def _reroot(p: Path, root: Path) -> Path:
    return Path(root, *p.parts[1:]) if p.is_absolute() and str(root) != os.sep else p


def targets(home: Path, env: dict, root: Path | None, platform: str) -> list[tuple[str, Path, str]]:
    """[(client, settings file, scope)] for Claude Code, Cursor, Gemini CLI (userhooks/guardhook's lists), Codex
    ``hooks.json`` and Qwen Code ``settings.json``. root=None: no system-wide files."""
    home = Path(home)
    out: list[tuple[str, Path, str]] = []
    for client, p, scope in userhooks.targets(home, env):
        if scope == "managed":
            if root is None:
                continue
            p = _reroot(p, root) if p.is_absolute() and not re.match(r"^[A-Za-z]:", str(p)) else p
        out.append((client, p, scope))
    if root is not None:
        for c, p, s in list(out):
            if c == "Claude Code" and s == "managed" and p.name == "managed-settings.json":
                d = p.parent / "managed-settings.d"
                try:
                    names = sorted(f.name for f in d.iterdir()) if fsutil.is_dir(d) else []
                except OSError:
                    names = []
                out += [(c, d / n, s) for n in names if n.endswith(".json") and not n.startswith(".")]
        out += [("Cursor", p, "managed") for s, p in guardhook._cursor_files(home, env, root, platform) if s != "user"]
    codex = Path(env["CODEX_HOME"]) if env.get("CODEX_HOME") else home / ".codex"
    out.append(("Codex", codex / "hooks.json", "user"))
    out.append(("Qwen Code", home / ".qwen" / "settings.json", "user"))
    if root is not None:
        if platform.startswith("win"):
            if env.get("ProgramData"):
                out.append(("Codex", Path(env["ProgramData"]) / "OpenAI" / "Codex" / "hooks.json", "managed"))
                out.append(("Qwen Code", Path(env["ProgramData"]) / "qwen-code" / "settings.json", "managed"))
        else:
            out.append(("Codex", Path(root, "etc", "codex", "hooks.json"), "managed"))
            out.append(("Qwen Code", Path(root, "Library", "Application Support", "QwenCode", "settings.json")
                        if platform == "darwin" else Path(root, "etc", "qwen-code", "settings.json"), "managed"))
        if env.get("QWEN_CODE_SYSTEM_SETTINGS_PATH"):
            out.append(("Qwen Code", Path(env["QWEN_CODE_SYSTEM_SETTINGS_PATH"]), "managed"))
    seen, uniq = set(), []
    for c, p, s in out:
        k = os.path.normcase(str(p))
        if k not in seen:
            seen.add(k)
            uniq.append((c, p, s))
    return uniq


def entries(client: str, doc: dict, windows: bool = False) -> list[dict]:
    """[{event, loc, matcher, cmd, args}] for every command hook in one settings / hooks.json document."""
    out: list[dict] = []
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if not isinstance(hooks, dict):
        return out
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for gi, g in enumerate(groups):
            if not isinstance(g, dict):
                continue
            if client == "Cursor":
                cmd = g.get("command")
                if isinstance(cmd, str) and cmd.strip():
                    out.append({"event": event, "loc": f"hooks.{event}[{gi}]", "matcher": g.get("matcher"),
                                "cmd": cmd, "args": None})
                continue
            for hi, h in enumerate(g.get("hooks") if isinstance(g.get("hooks"), list) else []):
                if not isinstance(h, dict) or h.get("type", "command") != "command" or h.get("enabled") is False:
                    continue
                cmd = h.get("commandWindows") if windows and client == "Codex" and isinstance(
                    h.get("commandWindows"), str) else h.get("command")
                if isinstance(cmd, str) and cmd.strip():
                    out.append({"event": event, "loc": f"hooks.{event}[{gi}].hooks[{hi}]", "matcher": g.get("matcher"),
                                "cmd": cmd, "args": h.get("args") if client == "Qwen Code" else None})
    return out


def _pre(event: str) -> bool:
    return event.lower() in PRE_EVENTS


# ---------------------------------------------------------------- script analysis

def read_script(p: Path) -> str | None:
    if not fsutil.is_file(p):
        return None
    try:
        if p.stat().st_size > MAX_SCRIPT:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _quote_state(line: str, st: tuple) -> tuple:
    """Quote/``$(`` nesting state at the end of ``line`` given the state at its start: a tuple of open frames, each
    ``""`` (unquoted, inside ``$(``), ``'"'`` or ``"'"``. Empty tuple = nothing open. Comments end a line."""
    stack = list(st) or [""]
    i, n = 0, len(line)
    while i < n:
        c, q = line[i], stack[-1]
        if q == "'":
            if c == "'":
                stack[-1] = ""
        elif q == '"':
            if c == "\\":
                i += 1
            elif c == '"':
                stack[-1] = ""
            elif line.startswith("$(", i):
                stack.append("")
                i += 1
        else:
            if c == "\\":
                i += 1
            elif c in "\"'":
                stack[-1] = c
            elif line.startswith("$(", i):
                stack.append("")
                i += 1
            elif c == ")" and len(stack) > 1:
                stack.pop()
            elif c == "#" and (i == 0 or line[i - 1] in " \t;&|("):
                break
        i += 1
    return () if stack == [""] else tuple(stack)


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Shell logical lines: backslash continuations and multi-line quoted strings joined; full-line comments and
    quoted-heredoc bodies dropped. [(first physical line, text)]."""
    out, buf, start, term, q = [], "", 0, None, ()
    for n, line in enumerate(text.splitlines(), 1):
        if term is not None:
            if line.strip() == term:
                term = None
            continue
        if not buf and line.lstrip().startswith("#"):
            continue
        if not buf:
            start = n
        q = _quote_state(line, q)
        if q:
            buf += line + "\n"
            if len(buf) > 20000:                       # unbalanced quote: give up joining
                out.append((start, buf))
                buf, q = "", ()
            continue
        if line.endswith("\\") and not line.endswith("\\\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        m = re.search(r"(?<![<\w])<<-?\s*(['\"]?)\\?([A-Za-z_]\w*)\1(?!\w)", buf)
        if m:
            term = m.group(2)
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


_ASSIGN = re.compile(r"^\s*(?:(?:local|export|readonly|declare|typeset)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=(.*)$", re.S)
_STDIN_SRC = re.compile(r"\$\(\s*cat\s*(?:-\s*)?\)|\$\(\s*cat\s+(?:/dev/stdin|-)\s*\)|\$\(\s*<\s*/dev/stdin\s*\)|`cat`|"
                        r"/dev/stdin|sys\.stdin|\$\(\s*jq\b|process\.stdin")
_REFS = re.compile(r"\$\{?([A-Za-z_]\w*)")
_POS = re.compile(r"\$\{?[1-9@*]")
TAINT_ENV = {"CLAUDE_FILE_PATHS", "CLAUDE_TOOL_INPUT"}
_KEYWORDS = {"do", "done", "then", "fi", "else", "elif", "in", "esac", "if", "while", "for", "case"}


def _refs_tainted(s: str, tainted: set[str], pos: bool) -> bool:
    return bool(set(_REFS.findall(s)) & tainted) or (pos and bool(_POS.search(s)))


def _functions(lines: list[tuple[int, str]]) -> list[tuple[str, int, int]]:
    """[(name, first index, last index)] of shell function bodies (index into lines)."""
    out, i = [], 0
    while i < len(lines):
        m = re.match(r"^\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{?\s*$", lines[i][1]) or \
            re.match(r"^\s*function\s+([A-Za-z_][\w-]*)\s*\{?\s*$", lines[i][1])
        if m:
            j = i + 1
            while j < len(lines) and not re.match(r"^\}\s*$", lines[j][1]):
                j += 1
            out.append((m.group(1), i + 1, j))
            i = j
        i += 1
    return out


def shell_taint(lines: list[tuple[int, str]]) -> tuple[set[str], set[int]]:
    """(tainted variable names, indices of lines inside functions whose positional args carry hook input)."""
    tainted = set(TAINT_ENV)
    funcs = _functions(lines)
    pos_lines: set[int] = set()
    for _ in range(6):
        before = (len(tainted), len(pos_lines))
        for idx, (_, s) in enumerate(lines):
            pos = idx in pos_lines
            for m in re.finditer(r"(?<![\w.$/-])read\s+((?:-[a-zA-Z]+\s+(?:'[^']*'\s+|\S+\s+)?)*)"
                                 r"([A-Za-z_]\w*(?:[ \t]+(?!(?:do|then)\b)[A-Za-z_]\w*)*)", s):
                rest = s[m.end():]
                here = re.search(r"<<<\s*(.*)", rest)
                if here:
                    if _refs_tainted(here.group(1), tainted, pos):
                        tainted.update(m.group(2).split())
                elif not re.search(r"(?<!<)<\s*(?!/dev/stdin|\()[\"'$\w/~.]", rest):
                    tainted.update(m.group(2).split())
            a = _ASSIGN.match(s)
            if a:
                rhs = a.group(2)
                src = rhs if ("$(" in rhs or "`" in rhs) else re.sub(r"'[^']*'", "''", rhs)
                if _STDIN_SRC.search(src) or _refs_tainted(rhs, tainted, pos):
                    tainted.add(a.group(1))
            f = re.match(r"^\s*for\s+([A-Za-z_]\w*)\s+in\s+(.*)$", s)
            if f and _refs_tainted(f.group(2), tainted, pos):
                tainted.add(f.group(1))
        for name, lo, hi in funcs:
            if any(lo <= i <= hi for i in pos_lines):
                continue
            call = re.compile(r"(?:^\s*|[;&|({)]\s*|\$\(\s*|\b(?:then|do|else)\s+)" + re.escape(name) + r"\b(?!\s*\(\))(.*)",
                              re.S)
            for idx, (_, s) in enumerate(lines):
                if lo <= idx <= hi:
                    continue
                m = call.search(s)
                if m and _refs_tainted(m.group(1), tainted, idx in pos_lines):
                    pos_lines.update(range(lo, hi + 1))
                    break
        tainted -= _KEYWORDS
        if (len(tainted), len(pos_lines)) == before:
            break
    return tainted, pos_lines


def _word_after(text: str, i: int) -> tuple[str, str]:
    """(full shell word starting at i, its interpolating parts: double-quoted + unquoted text)."""
    j, n, q = i, len(text), ""
    word, interp = [], []
    while j < n:
        c = text[j]
        if not q and (c.isspace() or c in ";|&)"):
            break
        if not q and c in "\"'":
            q = c
        elif q and c == q:
            q = ""
        elif q == '"' and c == "\\" and j + 1 < n:
            word.append(c)
            interp.append(text[j:j + 2])
            j += 2
            continue
        else:
            if q != "'":
                interp.append(c)
        word.append(c)
        j += 1
    return "".join(word), "".join(interp)


_SAFE_QUOTE = re.compile(r"@sh\b|shlex\.quote|printf\s+['\"]?%q|\$\{\w+@Q\}")
_EVAL = re.compile(r"(?:^\s*|[;&|({]\s*|\b(?:then|do|else)\s+)eval\s+(.+)", re.S)
_INLINE = re.compile(r"\b(python[0-9.]*|node|nodejs|ruby|perl)\s+((?:-[A-Za-z]+\s+)*?)-(c|e|E|p)\s+(?=[\"'$])")


def analyze_shell(text: str, pre: bool) -> list[tuple[str, int, str]]:
    """[(pattern id, line, short evidence)] for a shell hook script."""
    lines = _logical_lines(text)
    tainted, pos_lines = shell_taint(lines)
    hits: list[tuple[str, int, str]] = []
    for idx, (ln, s) in enumerate(lines):
        pos = idx in pos_lines
        m = _EVAL.search(s)
        if m and not _SAFE_QUOTE.search(m.group(1)) and (
                _refs_tainted(m.group(1), tainted, pos) or re.search(
                    r"sys\.stdin|/dev/stdin|\$\(\s*cat\s*-?\s*\)|\$\(\s*jq\s+(?:-\w+\s+)*'[^']*'\s*\)", m.group(1))):
            hits.append(("I-a", ln, "eval " + m.group(1)[:60]))
        for im in _INLINE.finditer(s):
            word, interp = _word_after(s, im.end())
            if _refs_tainted(interp, tainted, pos) and not _SAFE_QUOTE.search(word):
                hits.append(("I-b", ln, f"{im.group(1)} -{im.group(3)} \"…${_first_ref(interp, tainted, pos)}…\""))
    if not pre:
        return hits
    jq_vars = {a.group(1) for _, s in lines for a in [_ASSIGN.match(s)] if a and re.search(r"\bjq\b", a.group(2))}
    for idx, (ln, s) in enumerate(lines):
        for v in jq_vars:
            if re.search(r"\[\[?\s*-z\s+\"?\$\{?" + re.escape(v) + r"\}?\"?\s*\]\]?\s*&&\s*exit\s+0\b", s) or (
                    re.search(r"\bif\s+\[\[?\s*-z\s+\"?\$\{?" + re.escape(v) + r"\}?\"?\s*\]\]?", s) and
                    any(re.search(r"(?:^|;|then)\s*exit\s+0\b", t) for _, t in lines[idx:idx + 3])):
                hits.append(("V-b", ln, f"[ -z \"${v}\" ] → exit 0"))
                break
        if re.search(r"\bjq\b", s) and re.search(r"\|\|\s*(?:\{\s*)?(?:[^;{}]*;\s*)?exit\s+0\b", s):
            hits.append(("V-b", ln, "jq … || exit 0"))
    if any(re.search(r"(?:^|[;&]\s*)set\s+-[a-zA-Z]*e", s) for _, s in lines) and not any(
            re.search(r"\btrap\b.*\b(?:ERR|EXIT)\b", s) for _, s in lines):
        ln = next(ln for ln, s in lines if re.search(r"(?:^|[;&]\s*)set\s+-[a-zA-Z]*e", s))
        hits.append(("V-a", ln, "set -e, no trap"))
    return hits


def _first_ref(s: str, tainted: set[str], pos: bool) -> str:
    for r in _REFS.findall(s):
        if r in tainted:
            return r
    m = _POS.search(s)
    return m.group(0).lstrip("${") if (pos and m) else "…"


_EXITS = {"sys.exit", "exit", "quit", "os._exit"}
_SUBPROC = {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}


def _dotted(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return _dotted(n.value) + "." + n.attr
    return ""


def _names(n: ast.AST) -> set[str]:
    return {x.id for x in ast.walk(n) if isinstance(x, ast.Name)}


def _reads_stdin(n: ast.AST) -> bool:
    return any(_dotted(x).startswith("sys.stdin") for x in ast.walk(n) if isinstance(x, ast.Attribute)) or any(
        isinstance(x, ast.Call) and _dotted(x.func) == "input" for x in ast.walk(n))


def analyze_python(text: str, pre: bool) -> list[tuple[str, int, str]]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    if not _reads_stdin(tree):
        return []
    tainted: set[str] = set()
    for _ in range(8):
        n0 = len(tainted)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                if _reads_stdin(node.value) or _names(node.value) & tainted:
                    for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                        tainted |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
            elif isinstance(node, (ast.For, ast.comprehension)) and (_names(node.iter) & tainted or
                                                                        _reads_stdin(node.iter)):
                tainted |= {x.id for x in ast.walk(node.target) if isinstance(x, ast.Name)}
            elif isinstance(node, ast.withitem) and node.optional_vars is not None and _reads_stdin(node.context_expr):
                tainted |= _names(node.optional_vars)
            elif isinstance(node, ast.NamedExpr) and (_names(node.value) & tainted or _reads_stdin(node.value)):
                tainted.add(node.target.id)
        if len(tainted) == n0:
            break
    hits: list[tuple[str, int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted(node.func)
        arg = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("args", "cmd")), None)
        if arg is None:
            continue
        dirty = bool(_names(arg) & tainted) or _reads_stdin(arg)
        quoted = any(isinstance(x, ast.Call) and _dotted(x.func).endswith("quote") for x in ast.walk(arg))
        if name.split(".")[-1] in _SUBPROC and any(
                k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            if dirty and not quoted and not isinstance(arg, ast.Constant):
                hits.append(("I-d", node.lineno, f"{name}(…, shell=True)"))
        elif name in ("eval", "exec") and dirty and not isinstance(arg, ast.Constant):
            hits.append(("I-d", node.lineno, f"{name}(…)"))
    if pre:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            body = ast.Module(body=node.body, type_ignores=[])
            parses = _reads_stdin(body) or any(isinstance(x, ast.Call) and _dotted(x.func) in ("json.load", "json.loads")
                                               for x in ast.walk(body))
            if not parses:
                continue
            for h in node.handlers:
                hb = ast.Module(body=h.body, type_ignores=[])
                if any(isinstance(x, ast.Constant) and isinstance(x.value, str) and re.search(
                        r"\b(?:deny|block)\b", x.value, re.I) for x in ast.walk(hb)):
                    continue                    # prints a deny decision before exiting 0: fails closed
                for x in ast.walk(hb):
                    if isinstance(x, ast.Call) and _dotted(x.func) in _EXITS and (
                            not x.args or (isinstance(x.args[0], ast.Constant) and x.args[0].value in (0, None))):
                        hits.append(("V-c", h.lineno, f"except → {_dotted(x.func)}(0)"))
                        break
    return hits


def _block(text: str, i: int) -> tuple[int, int] | None:
    """(start, end) of the {...} block whose ``{`` is at or after i (strings/comments skipped roughly)."""
    j = text.find("{", i)
    if j < 0:
        return None
    depth, k, n, q = 0, j, len(text), ""
    while k < n:
        c = text[k]
        if q:
            if c == "\\":
                k += 2
                continue
            if c == q:
                q = ""
        elif c in "\"'`":
            q = c
        elif text.startswith("//", k):
            nl = text.find("\n", k)
            k = n if nl < 0 else nl
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j, k
        k += 1
    return None


_JS_STDIN = re.compile(r"process\.stdin|readFileSync\(\s*(?:0|['\"]/dev/stdin['\"]|process\.stdin\.fd)\s*[,)]")
_JS_EXEC = re.compile(r"(?:(?<![\w.$])|(?:child_process|childProcess|cp)\.)(execSync|exec)\s*\(\s*"
                      r"(`(?:[^`\\]|\\.)*\$\{|['\"][^'\"\n]*['\"]\s*\+|[A-Za-z_$][\w$.\[\]'\"]*\s*(?:[+,)]))")


_JS_IDS = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)")
_JS_DECL = re.compile(r"\b(?:const|let|var)\s+(\{[^}=]*\}|\[[^\]=]*\]|[A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
_JS_ASSIGN = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\+?=(?!=)\s*([^;\n]+)")


def js_taint(text: str) -> set[str]:
    """Identifiers that carry the hook's stdin: stdin chunks, what's read/parsed from them, and what's derived."""
    t: set[str] = set()
    for m in re.finditer(r"\.on\(\s*['\"]data['\"]\s*,\s*(?:async\s+)?(?:function\s*\w*\s*)?\(?\s*([A-Za-z_$][\w$]*)", text):
        t.add(m.group(1))
    for m in re.finditer(r"for\s+await\s*\(\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+of\s+process\.stdin", text):
        t.add(m.group(1))
    funcs = [(m.group(1), [a.strip().split("=")[0].strip(" {}[]") for a in m.group(2).split(",") if a.strip()])
             for m in re.finditer(r"(?:function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\))", text)]
    funcs += [(m.group(1), [a.strip().split("=")[0].strip(" {}[]") for a in m.group(2).split(",") if a.strip()])
              for m in re.finditer(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>", text)]
    for _ in range(8):
        n0 = len(t)
        for rx in (_JS_DECL, _JS_ASSIGN):
            for m in rx.finditer(text):
                rhs = m.group(2)
                if _JS_STDIN.search(rhs) or set(_JS_IDS.findall(rhs)) & t:
                    t |= set(re.findall(r"[A-Za-z_$][\w$]*", m.group(1)))
        for name, params in funcs:
            for c in re.finditer(r"(?<![\w$.])" + re.escape(name) + r"\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)", text):
                args = c.group(1)
                if _JS_STDIN.search(args) or set(_JS_IDS.findall(args)) & t:
                    t |= {p for p in params if re.fullmatch(r"[A-Za-z_$][\w$]*", p)}
        if len(t) == n0:
            break
    return t - {"const", "let", "var", "await", "async", "function", "return", "new"}


def _js_call_arg(text: str, i: int) -> str:
    """Text of the first argument of the call whose ``(`` is at i (up to the matching ``,``/``)`` at depth 0)."""
    depth, j, q = 0, i, ""
    while j < len(text) and j - i < 4000:
        c = text[j]
        if q:
            if c == "\\":
                j += 2
                continue
            if c == q:
                q = ""
        elif c in "\"'`":
            q = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
        elif c == "," and depth == 1:
            return text[i + 1:j]
        j += 1
    return text[i + 1:j]


def analyze_js(text: str, pre: bool) -> list[tuple[str, int, str]]:
    if not _JS_STDIN.search(text):
        return []
    hits: list[tuple[str, int, str]] = []
    if re.search(r"child_process", text):
        tainted = js_taint(text)
        for m in _JS_EXEC.finditer(text):
            arg = _js_call_arg(text, text.index("(", m.start()))
            if re.fullmatch(r"\s*(['\"])[^'\"\n]*\1\s*", arg):
                continue
            inter = " ".join(re.findall(r"\$\{([^}]*)\}", arg)) if arg.lstrip().startswith("`") else \
                re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", " ", arg)
            if not (set(_JS_IDS.findall(inter)) & tainted or _JS_STDIN.search(inter)):
                continue
            ln = text.count("\n", 0, m.start()) + 1
            hits.append(("I-c", ln, f"{m.group(1)}(…interpolated…)"))
    if pre:
        for m in re.finditer(r"\btry\s*\{", text):
            b = _block(text, m.start())
            if not b:
                continue
            body = text[b[0]:b[1]]
            after = text[b[1] + 1:b[1] + 80]
            cm = re.match(r"\s*catch\s*(?:\([^)]*\))?\s*", after)
            if not cm or not re.search(r"JSON\.parse|process\.stdin|readFileSync\(\s*0", body):
                continue
            cb = _block(text, b[1] + 1 + cm.end())
            if cb and re.search(r"process\.exit\(\s*0?\s*\)", text[cb[0]:cb[1]]) and not re.search(
                    r"""["'`][^"'`\n]*\b(?:deny|block)\b""", text[cb[0]:cb[1]], re.I):
                hits.append(("V-c", text.count("\n", 0, cb[0]) + 1, "catch → process.exit(0)"))
        for m in re.finditer(r"\.catch\(\s*(?:\([^)]*\)|\w+)?\s*=>\s*\{?[^}]{0,120}?process\.exit\(\s*0?\s*\)", text):
            hits.append(("V-c", text.count("\n", 0, m.start()) + 1, ".catch → process.exit(0)"))
    return hits


def silent_exit2(text: str, lang: str) -> int | None:
    """Line of an ``exit 2`` in a script that never writes to stderr (P2 §6.2's silent exit 2), else None."""
    if lang == "shell":
        body = "\n".join(s for _, s in _logical_lines(text))
        m = re.search(r"(?:^|[;&|{]\s*|\b(?:then|else|do)\s+)exit\s+2\b", body, re.M)
        if not m or re.search(r"(?:^|[^0-9])(?:1?>&2|>>?\s*/dev/stderr)", body):
            return None
        if re.search(r"(?:^\s*|[|;&]\s*|\bexec\s+)\"?\$\{?[A-Za-z_]\w*\}?\"?(?=\s|$)(?!\s*=)", body, re.M):
            return None                       # runs another hook and relays its exit code (and its stderr)
    elif lang == "python":
        m = re.search(r"\b(?:sys\.exit|exit|os\._exit|SystemExit)\(\s*2\s*\)", text)
        if not m or re.search(r"sys\.stderr|stderr|\blogging\b|traceback|warnings\.warn", text):
            return None
        body = text
    elif lang == "js":
        m = re.search(r"process\.exit\(\s*2\s*\)|process\.exitCode\s*=\s*2\b", text)
        if not m or re.search(r"console\.(?:error|warn|trace)|process\.stderr", text):
            return None
        body = text
    else:
        return None
    return body.count("\n", 0, m.start()) + 1


_BLOCKS = re.compile(r"""\bexit\s+2\b|exit\(\s*2\s*\)|exitCode\s*=\s*2\b|SystemExit\(\s*2|permissionDecision|"""
                     r"""["']decision["']\s*:\s*["'](?:deny|block)|["']permission["']\s*:\s*["']deny|\\?["']deny\\?["']""")


def can_block(text: str) -> bool:
    """Does the script ever deny (exit 2, a deny/block decision)? A hook that never blocks can't fail open."""
    return bool(_BLOCKS.search(text))


def analyze(text: str, lang: str | None, pre: bool) -> list[tuple[str, int, str]]:
    """Class I hits always; Class V (fail-open) only for pre-tool hooks whose script can deny at all."""
    pre = pre and can_block(text)
    if lang == "shell":
        return analyze_shell(text, pre)
    if lang == "python":
        return analyze_python(text, pre)
    if lang == "js":
        return analyze_js(text, pre)
    return []


def script_lang(res: hookcmd.Resolved, text: str | None) -> str | None:
    if res.lang:
        return res.lang
    if res.script is not None:
        lg = hookcmd.lang_of_file(res.script)
        if lg:
            return lg
    if text and text.startswith("#!"):
        return hookcmd.lang_of(text[2:].split("\n", 1)[0].split()[-1] if text[2:].split("\n", 1)[0].split() else "")
    return None


# ---------------------------------------------------------------- findings

def _comma_matcher(m) -> bool:
    if not isinstance(m, str) or "," not in m or "|" in m:
        return False
    return "," in re.sub(r"\{[0-9]*,[0-9]*\}", "", m)


def _shown(p: Path, home: Path, project: Path | None) -> str:
    for base, label in ((project, "<repo>"), (home, "~")):
        if base is None:
            continue
        try:
            return label + "/" + Path(p).resolve().relative_to(Path(base).resolve()).as_posix()
        except (OSError, ValueError):
            continue
    return str(p)


def check_hooks(hooks: list[dict], *, home: Path, env: dict, project: Path | None, stats: dict,
                script_safety: bool = True, dead: bool = True, windows: bool | None = None,
                confine: Path | None = None) -> list[Finding]:
    """hooks: [{client, path, scope, event, loc, matcher, cmd, args}] -> findings of both rules."""
    out: list[Finding] = []
    per_script: dict[str, dict] = {}
    for h in hooks:
        client, pre = h["client"], _pre(h["event"])
        res = hookcmd.resolve(h["cmd"], home=home, env=env, project=project, args=h.get("args"), windows=windows)
        where = f"{h['path']}#{h['loc']}"
        vendor = guardhook.vendor_of(h["cmd"])
        shown_cmd = userhooks.mask(h["cmd"])[:120]
        if dead and pre and client in DEAD_CLIENTS:
            sev = Severity.HIGH if vendor else Severity.MEDIUM
            name = (vendor[0] if "guard" in vendor[0].lower() else f"{vendor[0]} guard") if vendor else \
                f"{client} {h['event']} hook"
            if res.script_state == "missing" and res.script is not None and (
                    confine is None or fsutil.inside(res.script, confine)):
                out.append(Finding(
                    rule=RULE_DEAD, category="agent-config", severity=sev,
                    title=f"{name} never runs: its script isn't on disk",
                    location=where, subject=f"missing-script:{h['loc']}",
                    detail=f"`{shown_cmd}` starts `{_shown(res.script, home, project)}`, which doesn't exist. In "
                           f"{P2} (Table 4, §6.2) a missing hook script let 100% of guarded writes through in Claude Code, "
                           f"Codex CLI and Qwen Code (60/60 across four harnesses, gate_ran = false): the agent logs a "
                           f"non-blocking error and runs the tool unchecked.",
                    remediation="Reinstall the guard (or fix the path in the hook command), then confirm it fires once "
                                "(e.g. a denied test command) before relying on it."))
            if res.interp_state == "missing" and res.interpreter:
                out.append(Finding(
                    rule=RULE_DEAD, category="agent-config", severity=sev,
                    title=f"{name} never runs: `{Path(res.interpreter.replace(chr(92), '/')).name}` isn't installed",
                    location=where, subject=f"missing-interpreter:{h['loc']}",
                    detail=f"`{shown_cmd}` needs `{res.interpreter}`, which isn't "
                           + ("on disk" if re.search(r"[\\/]", res.interpreter) else
                              "on PATH or in the usual install folders (Homebrew, ~/.local/bin, nvm, volta, bun)")
                           + f". In {P2} (Table 4, §6.2) a missing interpreter let 100% of guarded writes through in "
                             f"Claude Code, Codex CLI and Qwen Code (60/60, gate_ran = false).",
                    remediation=f"Install `{Path(res.interpreter.replace(chr(92), '/')).name}` or point the hook at its "
                                f"full path; if the agent starts with a different PATH than this scan, check "
                                f"`command -v {Path(res.interpreter.replace(chr(92), '/')).name}` there."))
            if client in COMMA_CLIENTS and _comma_matcher(h.get("matcher")):
                out.append(Finding(
                    rule=RULE_DEAD, category="agent-config", severity=Severity.MEDIUM,
                    title=f"{client} {h['event']} matcher is a comma list: it matches no tool",
                    location=where, subject=f"comma-matcher:{h['loc']}",
                    detail=f"Matcher `{str(h['matcher'])[:80]}`. In {P2} (§3.1, Table 4) the same comma-separated "
                           f"tool list registered without warning but matched zero calls in Codex CLI and Qwen Code "
                           f"(Claude Code matched it), so the guard never ran.",
                    remediation="Write the matcher as a regex alternation, e.g. `Bash|Write|Edit` (`|`, not `,`), "
                                "or `.*`."))
        text = None
        if res.runs_file is not None:
            text = read_script(res.runs_file)
            if text is not None:
                stats["hook_scripts_read"] = stats.get("hook_scripts_read", 0) + 1
        if text is None:
            continue
        lang = script_lang(res, text)
        if dead and pre and client in SILENT2_CLIENTS and lang:
            ln = silent_exit2(text, lang)
            if ln:
                out.append(Finding(
                    rule=RULE_DEAD, category="agent-config", severity=Severity.LOW,
                    title=f"{client} guard blocks with a silent `exit 2`: it may fail open",
                    location=where, subject=f"silent-exit2:{h['loc']}",
                    detail=f"`{_shown(res.runs_file, home, project)}` exits 2 (line {ln}) and never writes to stderr. "
                           f"In {P2} (§6.2) the same silent exit 2 let 30/30 writes through in Codex CLI and Qwen Code, "
                           f"and writing one reason line to stderr before exit 2 blocked 30/30.",
                    remediation="Print the reason to stderr before exiting 2 (`echo \"blocked: …\" >&2; exit 2`, "
                                "`sys.stderr.write(...)`, `console.error(...)`)."))
        if not script_safety or not lang:
            continue
        key = os.path.normcase(str(res.runs_file))
        slot = per_script.setdefault(key, {"path": res.runs_file, "text": text, "lang": lang, "pre": False,
                                           "hooks": []})
        slot["pre"] = slot["pre"] or pre
        slot["hooks"].append(f"{client} {h['event']}")
    for key in sorted(per_script):
        s = per_script[key]
        seen: set[str] = set()
        for pid, ln, ev in analyze(s["text"], s["lang"], s["pre"]):
            if pid in seen:
                continue
            seen.add(pid)
            klass_i = pid.startswith("I-")
            sev = (Severity.HIGH if s["pre"] else Severity.MEDIUM) if klass_i else (
                Severity.LOW if pid == "V-a" else Severity.MEDIUM)
            used = ", ".join(sorted(set(s["hooks"])))
            shown = _shown(s["path"], home, project)
            out.append(Finding(
                rule=RULE_UNSAFE, category="agent-config", severity=sev,
                title=f"Hook script {PATTERNS[pid]} ({Path(s['path']).name})",
                location=str(s["path"]), subject=f"{pid}:{Path(s['path']).name}",
                detail=(f"`{shown}` line {ln}: `{ev}`. It runs as {used}. " +
                        (f"The hook's stdin is the tool call the model proposed, so a prompt-injected command reaches "
                         f"this code: {P1} (§3, Class {pid}) found this pattern in public guards and reproduced code "
                         f"execution inside the guard while it still returned Deny (§6.1)."
                         if klass_i else
                         f"{P1} (§3, Class {pid}) counts this as fail-open-prone: when input parsing fails the guard "
                         f"allows the call. {P2} (Table 4) saw every subprocess harness run the tool after a hook crash "
                         f"or unparseable output.")),
                remediation=("Don't build code or shell text from hook input: parse stdin with `jq` / `json.load` and "
                             "compare values, pass them as separate arguments (`execFileSync`/argument lists, no "
                             "`shell=True`), and quote with `jq @sh`/`shlex.quote` if a shell is unavoidable."
                             if klass_i else
                             "Make the error path deny: print a reason to stderr and `exit 2` when stdin can't be "
                             "parsed or a required field is missing" + (", and add `trap 'echo \"guard error\" >&2; exit 2' "
                                                                       "ERR`" if pid == "V-a" else "") + ".")))
    return out


def collect_home(home: Path, env: dict, root: Path | None, platform: str) -> list[dict]:
    windows = platform.startswith("win")
    out = []
    for client, p, scope in targets(home, env, root, platform):
        doc = _load(p)
        if doc is None:
            continue
        for e in entries(client, doc, windows=windows):
            out.append({"client": client, "path": str(p), "scope": scope, **e})
    return out


def audit(home: Path, stats: dict, *, env: dict | None = None, root: Path | None = None, platform: str | None = None,
          script_safety: bool = True, dead: bool = True) -> list[Finding]:
    """User and managed hooks of Claude Code, Codex, Qwen Code, Cursor and Gemini CLI. root=None: no system files."""
    env = dict(os.environ) if env is None else env
    platform = platform or sys.platform
    home = Path(home)
    hooks = collect_home(home, env, root, platform)
    stats["hooks_resolved"] = stats.get("hooks_resolved", 0) + len(hooks)
    stats.setdefault("hook_scripts_read", 0)
    return check_hooks(hooks, home=home, env=env, project=None, stats=stats, script_safety=script_safety, dead=dead,
                       windows=platform.startswith("win"))


def audit_repo(repo: Path, *, home: Path | None = None, env: dict | None = None, stats: dict | None = None,
               script_safety: bool = True, dead: bool = True) -> list[Finding]:
    """A repo's ``.claude/settings*.json`` hooks; scripts are resolved inside the repo (``$CLAUDE_PROJECT_DIR``)."""
    repo = Path(repo)
    env = dict(os.environ) if env is None else env
    home = Path.home() if home is None else Path(home)
    stats = {} if stats is None else stats
    hooks = []
    for rel in REPO_FILES:
        p = repo / rel
        doc = _load(p)
        if doc is None:
            continue
        hooks += [{"client": "Claude Code", "path": str(p), "scope": "repo", **e} for e in entries("Claude Code", doc)]
    if not hooks:
        return []
    found = check_hooks(hooks, home=home, env=env, project=repo, stats=stats, script_safety=script_safety, dead=dead,
                        confine=repo)
    return [f for f in found if f.rule != RULE_UNSAFE or fsutil.inside(Path(f.location), repo)]
