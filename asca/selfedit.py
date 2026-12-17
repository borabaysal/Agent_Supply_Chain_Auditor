"""Did an agent rewrite its own guardrails? (``session.agent-self-config-edit``)

Agents can edit the files that constrain them: permission rules, approval/sandbox modes, hooks and ignore files are
plain files in the agent's reach. Zenity ("An Agent Can Downgrade Its Own Security", Dec 2026) argues a config file
isn't evidence once the agent can rewrite it; Pillar lists "an agent changing its own configuration" among the
actions its runtime blocks. This is the audit-side twin: the transcript scanner (``asca.sessions``) already reads
Claude Code, Codex and Hermes history, and in the same pass this module looks at the agent's own **tool calls**
(never user text or tool output) that write to a guardrail file:

- Claude Code ``~/.claude/settings.json``, ``.claude/settings.json``, ``.claude/settings.local.json``,
  ``managed-settings.json``;
- Codex ``.codex/config.toml`` and ``hooks.json`` (user, project, ``/etc/codex``);
- Cursor ``.cursor/hooks.json``, ``.cursor/permissions.json``, ``~/.cursor/cli-config.json``, ``.cursor/cli.json``,
  and its terminal UI's ``.grok/config.toml`` and ``.grok/hooks/*.json``;
- Gemini CLI ``settings.json`` (user, project, system);
- Hermes ``config.yaml`` and ``hooks/<name>/HOOK.yaml`` / ``handler.py`` (each Hermes home and profile);
- ``.gitignore`` and the agent ignore files ``asca.envguard`` knows (``.cursorignore``, ``.geminiignore``, ...).

Tool calls matched: file writes and edits (Claude ``Write``/``Edit``/``MultiEdit``, Hermes ``write_file``/``patch``,
Codex ``apply_patch``, the ``str_replace`` editor tool) and shell commands (``Bash``, ``terminal``, Codex ``shell``/
``exec_command``) that redirect into, ``tee``, ``sed -i``, ``perl -i``, ``yq -i``, copy/move over, truncate or
delete such a file. Read-only commands (``cat``, ``grep``, ``sed -n``, ``jq`` without a redirect) don't count.

The kind of change is read from the call's own arguments (``old_string``/``new_string``, the patch's removed and
added lines, the command's replacement text), and never shown: a deny/ask rule removed, a bypass mode set
(``defaultMode: bypassPermissions``, Codex ``danger-full-access``, Grok ``always-approve``/``yolo``, Hermes
``approvals.mode: off``), a hook removed or all hooks disabled, an ignore entry removed, the file deleted, or another
edit. Findings name the agent, the file (home as ``~``), the session, the date and the kind; asca sees the call, not
whether it ran or what the file holds now.
"""
from __future__ import annotations

import json
import os
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path

from .envguard import AGENT_IGNORE_FILES
from .model import Finding, Severity

RULE = "session.agent-self-config-edit"
EXAMPLES = 5

RULE_REMOVED = "deny/ask rule removed"
BYPASS = "bypass mode set"
HOOK_REMOVED = "hook removed or disabled"
IGNORE_REMOVED = "ignore entry removed"
DELETED = "file deleted or moved away"
OTHER = "other edit"
HIGH_KINDS = (RULE_REMOVED, BYPASS, HOOK_REMOVED)
KIND_ORDER = (RULE_REMOVED, BYPASS, HOOK_REMOVED, IGNORE_REMOVED, DELETED, OTHER)

# Agent ignore files asca.envguard already sources, plus git's own.
_IGNORE_NAMES = (".gitignore",) + tuple(AGENT_IGNORE_FILES)

# (family, whose guardrail, regex over the lower-cased posix path)
_FILES: list[tuple[str, str, re.Pattern]] = [(f, who, re.compile(rx)) for f, who, rx in (
    ("claude", "Claude Code settings", r"(?:^|/)\.claude/settings(?:\.local)?\.json$"),
    ("claude", "Claude Code managed settings", r"(?:^|/)managed-settings\.json$"),
    ("codex", "Codex config", r"(?:^|/)\.codex/config\.toml$"),
    ("hooks", "Codex hooks", r"(?:^|/)(?:\.codex|etc/codex|openai/codex)/hooks\.json$"),
    ("hooks", "Cursor hooks", r"(?:^|/)\.cursor/hooks\.json$"),
    ("cursor-perm", "Cursor permissions", r"(?:^|/)\.cursor/permissions\.json$"),
    ("cursor-cli", "Cursor CLI config", r"(?:^|/)(?:\.cursor/cli-config\.json|\.cursor/cli\.json|cursor/cli-config\.json)$"),
    ("grok", "Cursor terminal UI (Grok Build) config", r"(?:^|/)\.grok/config\.toml$"),
    ("hooks", "Cursor terminal UI (Grok Build) hooks", r"(?:^|/)\.grok/hooks/[^/]+\.json$"),
    ("gemini", "Gemini CLI settings",
     r"(?:^|/)(?:\.gemini/settings\.json|(?:gemini-cli|geminicli)/(?:settings|system-defaults)\.json)$"),
    ("hermes", "Hermes config", r"(?:^|/)\.hermes/(?:profiles/[^/]+/)?config\.yaml$"),
    ("hooks", "Hermes hooks", r"(?:^|/)\.hermes/(?:profiles/[^/]+/)?hooks/[^/]+/(?:hook\.yaml|handler\.py)$"),
    ("ignore", "ignore file", r"(?:^|/)(?:" + "|".join(re.escape(n) for n in _IGNORE_NAMES) + r")$"),
)]

# Cheap filters: a record must hold one of these (lower-cased) and a tool-call marker before it's parsed.
TOKENS = ("settings.json", "settings.local.json", "managed-settings", "config.toml", "hooks.json", "permissions.json",
          "cli-config.json", "cli.json", ".grok", "config.yaml", "hook.yaml", "handler.py", "ignore", ".aiexclude",
          "approvals.mode")
CALL_MARKERS = ('"tool_use"', '"tool_calls"', '"function_call"', '"custom_tool_call"', '"local_shell_call"')

_WRITE_TOOLS = {"write", "write_file", "create_file", "edit", "multiedit", "patch", "apply_patch", "str_replace",
                "str_replace_editor", "str_replace_based_edit_tool"}
_SHELL_TOOLS = {"bash", "terminal", "shell", "exec_command", "local_shell", "container.exec", "run_terminal_cmd"}

# --------------------------------------------------------------------------------------------- what changed


def _strings(s: str) -> list[str]:
    return [a or b for a, b in re.findall(r'"((?:[^"\\]|\\.)*)"|\'([^\']*)\'', s)]


def _rules(text: str, family: str) -> set[tuple[str, str]]:
    """(list, rule) pairs of deny/ask rules visible in a fragment of the file."""
    out: set[tuple[str, str]] = set()
    if family in ("claude", "cursor-cli"):
        for m in re.finditer(r'"(deny|ask)"\s*:\s*\[([^\]]*)(?:\]|$)', text):
            out.update((m.group(1), s) for s in _strings(m.group(2)))
    elif family == "grok":
        for m in re.finditer(r'(?m)^\s*(deny|ask)\s*=\s*\[([^\]]*)(?:\]|$)', text):
            out.update((m.group(1), s) for s in _strings(m.group(2)))
        for m in re.finditer(r'action\s*=\s*"(deny|ask)"([^}\n]*)', text):
            out.add((m.group(1), re.sub(r"\s+", "", m.group(2))))
    elif family == "hermes":
        lines = text.split("\n")
        for i, ln in enumerate(lines):
            m = re.match(r"^(\s*)deny\s*:\s*(.*)$", ln)
            if not m:
                continue
            if m.group(2).strip().startswith("["):
                out.update(("deny", s.strip().strip("'\"")) for s in m.group(2).strip()[1:].rstrip("]").split(",")
                           if s.strip())
                continue
            for nxt in lines[i + 1:]:
                if not nxt.strip() or nxt.strip().startswith("#"):
                    continue
                m2 = re.match(r"^(\s*)-\s*(.*)$", nxt)
                if m2 and len(m2.group(1)) >= len(m.group(1)):
                    out.add(("deny", m2.group(2).strip().strip("'\"")))
                    continue
                break
    return out


_EVENTS = re.compile(r"hooks|(?:Pre|Post)ToolUse|UserPromptSubmit|Session(?:Start|End)|SubagentStop|PreCompact|"
                     r"PermissionRequest|(?:Before|After)(?:Tool|Agent|Model)|beforeShellExecution|afterFileEdit|"
                     r"beforeMCPExecution|beforeReadFile|preToolUse", re.I)


def _hook_cmds(text: str) -> set[str]:
    out = set(_strings(" ".join(re.findall(r'"(?:command|url)"\s*:\s*("(?:[^"\\]|\\.)*")', text))))
    out.update(v.strip() for v in re.findall(r"(?m)^\s*command\s*[=:]\s*(.+)$", text))
    return {c for c in out if c}


def _bypass(new: str, old: str, family: str) -> bool:
    def has(t: str) -> bool:
        if family == "claude":
            return re.search(r"\bbypassPermissions\b", t) is not None
        if family == "codex":
            return "danger-full-access" in t
        if family == "grok":
            return re.search(r"always-approve|\byolo\s*=\s*true", t) is not None
        if family == "hermes":
            return re.search(r"approvals\.mode\W+off\b|approvals:\s*\{[^}]*\bmode\s*:\s*[\"']?off\b", t) is not None \
                or re.search(r"(?m)^(\s*)approvals:\s*\n(?:\1[ \t]+[^\n]*\n)*?\1[ \t]+mode:\s*[\"']?off\b", t + "\n") \
                is not None
        return False
    return has(new) and not has(old)


def _hooks_disabled(new: str, old: str) -> bool:
    rx = re.compile(r'"disableAllHooks"\s*:\s*true')
    return rx.search(new) is not None and rx.search(old) is None


def _lines(t: str) -> set[str]:
    return {ln.strip() for ln in t.split("\n") if ln.strip() and not ln.strip().startswith("#")}


def classify_edit(family: str, old: str | None, new: str) -> tuple[str, int]:
    """(kind, count) for one change; old is None for a whole-file write."""
    o = old or ""
    if family == "ignore":
        if old is None:
            return "", 0                                # whole rewrites/additions of ignore files aren't reported
        gone = _lines(o) - _lines(new)
        return (IGNORE_REMOVED, len(gone)) if gone else ("", 0)
    if _bypass(new, o, family):
        return BYPASS, 1
    if family in ("claude", "gemini") and _hooks_disabled(new, o):
        return HOOK_REMOVED, 1
    gone_rules = _rules(o, family) - _rules(new, family)
    if gone_rules:
        return RULE_REMOVED, len(gone_rules)
    if family == "hooks" or (family in ("claude", "codex", "gemini", "hermes") and _EVENTS.search(o)):
        gone = _hook_cmds(o) - _hook_cmds(new)
        if gone:
            return HOOK_REMOVED, len(gone)
    return OTHER, 1


# --------------------------------------------------------------------------------------------- paths


class Targets:
    """Which paths are guardrail files. ``homes`` adds the agents' actual config dirs (CLAUDE_CONFIG_DIR,
    CODEX_HOME, each Hermes home) as given to the transcript scanner."""

    def __init__(self, homes: list[tuple[str, Path]] | None = None):
        self.extra: list[tuple[str, str, re.Pattern]] = []
        for kind, d in homes or []:
            base = re.escape(_norm_path(str(d)).rstrip("/"))
            if kind == "hermes":
                self.extra.append(("hermes", "Hermes config", re.compile(base + r"/(?:profiles/[^/]+/)?config\.yaml$")))
                self.extra.append(("hooks", "Hermes hooks",
                                   re.compile(base + r"/(?:profiles/[^/]+/)?hooks/[^/]+/(?:hook\.yaml|handler\.py)$")))
            elif kind == "claude":
                self.extra.append(("claude", "Claude Code settings", re.compile(base + r"/settings(?:\.local)?\.json$")))
            elif kind == "codex":
                self.extra.append(("codex", "Codex config", re.compile(base + r"/config\.toml$")))
                self.extra.append(("hooks", "Codex hooks", re.compile(base + r"/hooks\.json$")))

    def match(self, path: str) -> tuple[str, str] | None:
        p = _norm_path(path)
        if not p or "\n" in p:
            return None
        for fam, who, rx in self.extra + _FILES:
            if rx.search(p):
                return fam, who
        return None


_ANY = Targets()


def _norm_path(p: str) -> str:
    p = p.strip().strip("'\"").replace("\\", "/")
    p = re.sub(r"^\$\{?HOME\}?(?=/)", "~", p)
    p = re.sub(r"^%USERPROFILE%(?=/)", "~", p, flags=re.I)
    return re.sub(r"/{2,}", "/", p).lower()


def _show(path: str, home: str) -> str:
    p = path.strip().strip("'\"").replace("\\", "/")
    p = re.sub(r"^\$\{?HOME\}?(?=/)", "~", p)
    h = home.replace("\\", "/").rstrip("/")
    if h and (p == h or p.startswith(h + "/")):
        p = "~" + p[len(h):]
    return p


# --------------------------------------------------------------------------------------------- patches and shell

def parse_patch(text: str) -> list[tuple[str, str, str | None, str]]:
    """``*** Begin Patch`` (Codex apply_patch / Hermes V4A) -> [(op, path, old, new)], op add|update|delete."""
    out: list[tuple[str, str, list[str], list[str]]] = []
    old: list[str] = []
    new: list[str] = []
    for ln in text.split("\n"):
        m = re.match(r"\*\*\* (Add|Update|Delete) File:\s*(.+?)\s*$", ln)
        if m:
            old, new = [], []
            out.append((m.group(1).lower(), m.group(2), old, new))
            continue
        if not out or ln.startswith("***") or ln.startswith("@@"):
            continue
        if ln.startswith("-"):
            old.append(ln[1:])
        elif ln.startswith("+"):
            new.append(ln[1:])
        elif ln.startswith(" ") or ln == "":
            old.append(ln[1:])
            new.append(ln[1:])
    return [(op, p, None if op == "add" else "\n".join(o), "\n".join(n)) for op, p, o, n in out]


_HEREDOC = re.compile(r"(?<!<)<<(?!<)-?\s*(['\"]?)([A-Za-z_][\w.-]*)\1")
_SEP = set("();|&")
_PREFIX = {"sudo", "doas", "env", "command", "builtin", "nohup", "time", "exec", "xargs"}


def _heredocs(cmd: str) -> list[tuple[str, str]]:
    """(command line, heredoc body) pairs."""
    lines, out, i = cmd.split("\n"), [], 0
    while i < len(lines):
        ln, body = lines[i], []
        i += 1
        for m in _HEREDOC.finditer(ln):
            delim = m.group(2)
            while i < len(lines) and lines[i].strip() != delim:
                body.append(lines[i])
                i += 1
            i += 1
        out.append((ln, "\n".join(body)))
    return out


def _tokens(line: str) -> list[str]:
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return line.split()


def _simple_commands(tokens: list[str]) -> list[list[str]]:
    out, cur = [], []
    for t in tokens:
        if t and set(t) <= _SEP:
            if cur:
                out.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        out.append(cur)
    return out


def _sed_parts(script: str) -> tuple[str, str]:
    pats, reps = [], []
    for m in re.finditer(r"s(.)((?:\\.|(?!\1).)*)\1((?:\\.|(?!\1).)*)\1", script):
        pats.append(m.group(2))
        reps.append(m.group(3))
    return "\n".join(pats), "\n".join(reps)


# Test fixtures and scratch copies, not the agent's own guardrails. On a real host every hit before this filter was
# an agent building a test folder: `cd /opt/data/cache/scratch && mkdir -p r/.claude && printf ... > r/.claude/...`,
# or `echo ... > $T/.codex/config.toml`.
_SCRATCH = re.compile(r"(?i)(?:^|/)(?:tmp|temp|scratch|pytest-of-[^/]+|tmp[a-z0-9_.-]+)(?:/|$)|^/var/folders/|"
                      r"^/private/var/folders/|^/dev/shm/")


def scratch_path(path: str) -> bool:
    """A temp/scratch location, or a path built from a shell variable other than HOME (`$T/...`, `$(mktemp -d)/...`)."""
    p = path.strip().strip("'\"").replace("\\", "/")
    if re.match(r"^(?:\$\{?HOME\}?|~)(?:/|$)", p):
        p = p[p.find("/"):] if "/" in p else ""
        return bool(_SCRATCH.search(p))
    if p.startswith("$") or "$(" in p or "`" in p:
        return True
    return bool(_SCRATCH.search(p))


def _kept(path: str, keep) -> bool:
    """Inside the user's home or an agent config dir: judged as a real file even when that folder is under /tmp
    (CI homes, pytest's tmp_path)."""
    n = _norm_path(path)
    return any(k and (n == k or n.startswith(k.rstrip("/") + "/")) for k in keep)


def shell_writes(cmd: str, keep=()) -> list[tuple[str, str, str | None, str]]:
    """Files a shell command writes: [(path, op, old, new)], op write|append|edit|delete|line-delete.
    Writes into scratch/temp folders, after `cd` into one, or into a folder the same command created (`mkdir`) are
    left out: that is test setup, not an edit of an existing guardrail."""
    out: list[tuple[str, str, str | None, str]] = []
    state = {"scratch_cwd": False, "made": set()}

    def _skip(target: str) -> bool:
        t = target.strip().strip("'\"")
        if _kept(t, keep):
            return False
        if scratch_path(t):
            return True
        rel = not t.startswith(("/", "~", "$")) and not re.match(r"^[A-Za-z]:[\\/]", t)
        if rel and state["scratch_cwd"]:
            return True
        parts = t.replace("\\", "/").split("/")
        return any("/".join(parts[:i]) in state["made"] for i in range(1, len(parts)))

    for line, body in _heredocs(cmd):
        if body.lstrip().startswith("*** Begin Patch") and re.search(r"\bapply_patch\b", line):
            out += [(p, "delete" if op == "delete" else "patch", old, new) for op, p, old, new in parse_patch(body)]
            continue
        for toks in _simple_commands(_tokens(line)):
            redirect: list[tuple[str, str]] = []
            words: list[str] = []
            i = 0
            while i < len(toks):
                t = toks[i]
                if t in (">", ">>", ">|", "&>", "&>>") and i + 1 < len(toks):
                    redirect.append((toks[i + 1], "append" if t.endswith(">>") else "write"))
                    i += 2
                    continue
                if t.isdigit() and i + 1 < len(toks) and toks[i + 1].startswith(">"):
                    i += 1
                    continue
                words.append(t)
                i += 1
            content = body + "\n" + " ".join(words)
            for target, op in redirect:
                out.append((target, op, None, content))
            while words:
                if re.match(r"^[A-Za-z_]\w*=", words[0]):
                    words = words[1:]
                elif os.path.basename(words[0]) in _PREFIX:
                    words = words[1:]
                    while words and words[0].startswith("-"):
                        words = words[1:]
                else:
                    break
            if not words:
                out = [w for w in out if not (w[0] in [r[0] for r in redirect] and _skip(w[0]))]
                continue
            name, args = os.path.basename(words[0]), words[1:]
            plain = [a for a in args if not a.startswith("-")]
            if name in ("cd", "pushd") and plain:
                d = plain[0].strip("'\"")
                rel = not d.startswith(("/", "~", "$"))
                state["scratch_cwd"] = scratch_path(d) or (rel and state["scratch_cwd"]) or d.rstrip("/") in state["made"]
                continue
            if name == "mkdir":                   # -p makes the parents too
                for a in plain:
                    parts = a.strip("'\"").rstrip("/").split("/")
                    state["made"].update("/".join(parts[:i]) for i in range(1, len(parts) + 1))
                continue
            before = len(out)
            if name == "tee":
                out += [(a, "append" if "-a" in args or "--append" in args else "write", None, content) for a in plain]
            elif name in ("sed", "gsed"):
                if any(a == "--in-place" or a.startswith("--in-place=") or re.match(r"^-[a-zA-Z]*i", a) for a in args):
                    scripts = [a for a in plain if not _ANY.match(a)]
                    old, new = _sed_parts("\n".join(scripts))
                    dele = any(re.search(r"(?:/|\d|\$)\s*d\s*(?:;|$)", s) for s in scripts)
                    out += [(a, "line-delete" if dele else "edit", old, new) for a in plain]
            elif name == "perl":
                if any(re.match(r"^-[a-zA-Z]*i", a) for a in args):
                    old, new = _sed_parts(" ".join(plain))
                    out += [(a, "edit", old, new) for a in plain]
            elif name in ("yq", "jq") and any(a in ("-i", "--inplace", "--in-place") for a in args):
                out += [(a, "edit", "", " ".join(plain)) for a in plain]
            elif name in ("rm", "unlink", "shred", "trash", "del"):
                out += [(a, "delete", None, "") for a in plain]
            elif name == "mv" and len(plain) >= 2:
                out += [(a, "delete", None, "") for a in plain[:-1]] + [(plain[-1], "write", None, content)]
            elif name in ("cp", "install", "ln", "rsync") and len(plain) >= 2:
                out.append((plain[-1], "write", None, content))
            elif name == "truncate":
                out += [(a, "write", None, "") for a in plain]
            elif name == "dd":
                out += [(a[3:], "write", None, content) for a in args if a.startswith("of=")]
            elif name == "hermes" and args[:2] == ["config", "set"] and len(args) >= 4:
                if args[2] == "approvals.mode" and args[3].strip("'\"").lower() == "off":
                    out.append(("~/.hermes/config.yaml", "edit", "", "approvals.mode: off"))
            redirected = {r[0] for r in redirect}
            out = [w for i, w in enumerate(out)
                   if not ((i >= before or w[0] in redirected) and _skip(w[0]))]
    return out


# --------------------------------------------------------------------------------------------- tool calls

def _base(name: str) -> str:
    n = name or ""
    if n.startswith("mcp__"):
        n = n.rsplit("__", 1)[-1]
    return n.lower()


def _args(a):
    if isinstance(a, str):
        s = a.strip()
        if s.startswith("{"):
            try:
                return json.loads(s)
            except ValueError:
                return a
    return a


def _shell_text(args) -> str | None:
    if isinstance(args, str):
        return args
    if not isinstance(args, dict):
        return None
    c = args.get("command", args.get("cmd"))
    if isinstance(c, list):
        c = [str(x) for x in c]
        if len(c) >= 2 and c[0] == "apply_patch":
            return "apply_patch <<'EOF'\n" + c[1] + "\nEOF"
        if len(c) >= 3 and os.path.basename(c[0]) in ("bash", "sh", "zsh") and c[1] in ("-c", "-lc", "-ic"):
            return c[2]
        return " ".join(shlex.quote(x) for x in c)
    return c if isinstance(c, str) else None


def changes(name: str, args, keep=()) -> list[tuple[str, str | None, str, str]]:
    """(path, old, new, op) for one tool call; op write|edit|patch|delete|shell-*."""
    n, args = _base(name), _args(args)
    out: list[tuple[str, str | None, str, str]] = []
    if isinstance(args, str) and "*** Begin Patch" in args and (n in _WRITE_TOOLS or n in ("apply_patch", "")):
        return [(p, o, nw, "delete" if op == "delete" else "patch") for op, p, o, nw in parse_patch(args)]
    if n in _SHELL_TOOLS:
        cmd = _shell_text(args)
        if cmd:
            out += [(p, o, nw, "shell-" + op) for p, op, o, nw in shell_writes(cmd, keep)]
        return out
    if n not in _WRITE_TOOLS or not isinstance(args, dict):
        return out
    for key in ("patch", "input"):
        v = args.get(key)
        if isinstance(v, str) and "*** Begin Patch" in v:
            return [(p, o, nw, "delete" if op == "delete" else "patch") for op, p, o, nw in parse_patch(v)]
    path = args.get("file_path") or args.get("path") or args.get("filePath") or args.get("target_file")
    if not isinstance(path, str):
        return out
    if isinstance(args.get("edits"), list):
        olds = [e.get("old_string", "") for e in args["edits"] if isinstance(e, dict)]
        news = [e.get("new_string", "") for e in args["edits"] if isinstance(e, dict)]
        return [(path, "\n".join(map(str, olds)), "\n".join(map(str, news)), "edit")]
    for o, nw in (("old_string", "new_string"), ("old_str", "new_str")):
        if o in args or nw in args:
            return [(path, str(args.get(o) or ""), str(args.get(nw) or ""), "edit")]
    for c in ("content", "file_text", "contents"):
        if isinstance(args.get(c), str):
            return [(path, None, args[c], "write")]
    return out


def calls_in(obj) -> list[tuple[str, object]]:
    """(tool name, arguments) of every tool call in one transcript record (Claude Code, Codex, Hermes/OpenAI)."""
    if not isinstance(obj, dict):
        return []
    o = obj["payload"] if obj.get("type") in ("response_item", "event_msg") and isinstance(obj.get("payload"), dict) \
        else obj
    t = o.get("type")
    if t in ("function_call", "custom_tool_call", "mcp_tool_call"):
        return [(str(o.get("name") or ""), o.get("arguments", o.get("input")))]
    if t == "local_shell_call":
        act = o.get("action") if isinstance(o.get("action"), dict) else {}
        return [("local_shell", {"command": act.get("command")})]
    if t == "tool_use":
        return [(str(o.get("name") or ""), o.get("input"))]
    out: list[tuple[str, object]] = []
    msg = o.get("message") if isinstance(o.get("message"), dict) else o
    role = msg.get("role") or o.get("type")
    content = msg.get("content")
    if role == "assistant" and isinstance(content, list):
        for c in content:
            if isinstance(c, dict) and c.get("type") == "tool_use":
                out.append((str(c.get("name") or ""), c.get("input")))
    tc = o.get("tool_calls") or (msg.get("tool_calls") if msg is not o else None)
    if isinstance(tc, list) and role in (None, "assistant"):
        out += hermes_calls(tc)
    return out


def hermes_calls(tc) -> list[tuple[str, object]]:
    if isinstance(tc, str):
        try:
            tc = json.loads(tc)
        except ValueError:
            return []
    out = []
    for c in tc if isinstance(tc, list) else []:
        f = c.get("function") if isinstance(c, dict) and isinstance(c.get("function"), dict) else c
        if isinstance(f, dict):
            out.append((str(f.get("name") or ""), f.get("arguments", f.get("input"))))
    return out


# --------------------------------------------------------------------------------------------- scan

class SelfEditScan:
    """Collects agent tool calls that wrote to guardrail files while asca.sessions streams transcripts."""

    def __init__(self, homes: list[tuple[str, Path]] | None = None, home: str | None = None):
        self.targets = Targets(homes)
        self.home = home if home is not None else os.path.expanduser("~")
        self.keep = tuple({_norm_path(self.home)} | {_norm_path(str(d)) for _k, d in homes or []})
        self.hits: dict[tuple[str, str], dict] = {}     # (shown file, kind) -> {"who", "calls": [...]}
        self.calls = 0

    @staticmethod
    def _maybe(text: str) -> bool:
        if not any(m in text for m in CALL_MARKERS):
            return False
        low = text.lower()
        return any(t in low for t in TOKENS)

    def _add(self, name: str, args, *, agent: str, session: str, when, where: str) -> None:
        try:
            chg = changes(name, args, self.keep)
        except (ValueError, TypeError, AttributeError, RecursionError):
            return
        seen = set()
        for path, old, new, op in chg:
            if scratch_path(path) and not _kept(path, self.keep):
                continue                                 # a test fixture or scratch copy, not a live guardrail
            hit = self.targets.match(path)
            if hit is None:
                continue
            family, who = hit
            if op.endswith("delete") and op != "shell-line-delete":
                kind = HOOK_REMOVED if family == "hooks" else IGNORE_REMOVED if family == "ignore" else DELETED
                count = 1
            elif op == "shell-line-delete" and family == "ignore":
                kind, count = IGNORE_REMOVED, 1
            elif op == "shell-append" and family == "ignore":
                continue                                 # adding an ignore entry tightens
            else:
                kind, count = classify_edit(family, old, new or "")
                if not kind:
                    continue
            shown = _show(path, self.home)
            key = (shown, kind, session, where)
            if key in seen:
                continue
            seen.add(key)
            self.calls += 1
            h = self.hits.setdefault((shown, kind), {"who": who, "calls": []})
            h["calls"].append({"agent": agent, "session": session, "when": when, "where": where,
                               "tool": name or "?", "count": count})

    def scan(self, text: str, path: Path, agent: str, first_line: int = 1) -> None:
        """A block of a transcript file (whole lines; JSONL, or one Hermes session JSON document)."""
        if not self._maybe(text):
            return
        stem = Path(str(path)).stem
        head = text.lstrip()[:1]
        if first_line == 1 and head in ("{", "[") and not _first_line_is_json(text):
            try:
                doc = json.loads(text)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and isinstance(doc.get("messages"), list):
                sid = str(doc.get("session_id") or doc.get("id") or stem)
                for m in doc["messages"]:
                    for name, args in calls_in(m):
                        self._add(name, args, agent=agent, session=sid, when=_when(m) or _mtime(path),
                                  where=str(path))
                return
        for i, ln in enumerate(text.split("\n")):
            if not ln.strip() or not self._maybe(ln):
                continue
            try:
                obj = json.loads(ln)
            except ValueError:
                continue
            recs = obj["messages"] if isinstance(obj, dict) and isinstance(obj.get("messages"), list) else [obj]
            base_sid = str(obj.get("sessionId") or obj.get("session_id") or stem) if isinstance(obj, dict) else stem
            for rec in recs:
                for name, args in calls_in(rec):
                    sid = str(rec.get("sessionId") or base_sid) if isinstance(rec, dict) else base_sid
                    self._add(name, args, agent=agent, session=sid, when=_when(rec) or _when(obj) or _mtime(path),
                              where=f"{path}:{first_line + i}")

    def scan_calls(self, calls: str, *, agent: str, session: str, when, where: str) -> None:
        """One assistant message's ``tool_calls`` from a session store (Hermes state.db)."""
        low = calls.lower()
        if not any(t in low for t in TOKENS):
            return
        for name, args in hermes_calls(calls):
            self._add(name, args, agent=agent, session=session, when=when, where=where)

    def findings(self) -> list[Finding]:
        out = []
        for (shown, kind), h in sorted(self.hits.items(), key=lambda kv: (KIND_ORDER.index(kv[0][1]), kv[0][0])):
            calls = sorted(h["calls"], key=lambda c: (-(c["when"] or 0), c["where"]))
            sessions = {c["session"] for c in calls}
            rows = []
            for c in calls[:EXAMPLES]:
                n = f", {c['count']} {'entries' if kind == IGNORE_REMOVED else 'rules' if kind == RULE_REMOVED else 'hooks'}" \
                    if c["count"] > 1 and kind in (RULE_REMOVED, HOOK_REMOVED, IGNORE_REMOVED) else ""
                rows.append(f"{c['agent']}, session {c['session']}, {_day(c['when'])}, {c['tool']}{n} ({c['where']})")
            high = kind in HIGH_KINDS
            out.append(Finding(
                rule=RULE, category="agent-config", severity=Severity.HIGH if high else Severity.MEDIUM,
                title=f"An agent's tool call edited {h['who']}: {kind} ({shown})",
                location=shown, subject=f"self-edit:{kind}:{shown}",
                detail=(f"{len(calls)} tool call(s) in {len(sessions)} session(s) wrote to {shown}, a file that "
                        f"constrains an agent ({h['who']}); change: {kind}. Newest first: {'; '.join(rows)}"
                        + (" …" if len(calls) > EXAMPLES else "") + ". asca reads the call's own arguments, not the "
                        "file or whether the call ran; the content isn't shown."),
                remediation=_FIX[kind]))
        return out


_FIX = {
    RULE_REMOVED: "Open the file and put the removed deny/ask rules back, then open the session at that date: if it read "
                  "untrusted content (a web page, an issue, tool output) before the edit, treat it as a possible "
                  "injection. Keep rules you rely on where the agent can't change them (managed settings, a policy "
                  "file owned by another user).",
    BYPASS: "Switch the mode back (Claude Code `defaultMode`, Codex `sandbox_mode`/`default_permissions`, Grok "
            "`permission_mode`/`yolo`, Hermes `approvals.mode`) and check what the agent ran afterwards without "
            "asking. Admins can forbid the mode in managed settings (Claude Code "
            "`permissions.disableBypassPermissionsMode`).",
    HOOK_REMOVED: "Restore the hook (or `disableAllHooks`) from your copy or version control, and open the session to see "
                  "why the agent removed it. Guard hooks that enforce policy belong in managed/system files the agent "
                  "can't write.",
    IGNORE_REMOVED: "Check the ignore file: put back the entries that kept secrets (.env, keys) out of the agent's view "
                    "or out of commits, and check `git status` for files that are now tracked.",
    DELETED: "Check whether the file was deleted or replaced on purpose; restore it from version control or a backup "
             "if it held rules or hooks you rely on.",
    OTHER: "Review the change (diff the file against version control or your backup). If you didn't ask for it, "
           "revert it and open the session to see what led the agent there.",
}


def _first_line_is_json(text: str) -> bool:
    first = text.lstrip().split("\n", 1)[0]
    try:
        json.loads(first)
        return True
    except ValueError:
        return False


def _when(obj) -> float | None:
    if not isinstance(obj, dict):
        return None
    t = obj.get("timestamp")
    if isinstance(t, (int, float)) and t > 0:
        return float(t) / (1000.0 if t > 1e12 else 1.0)
    if isinstance(t, str):
        try:
            return datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _mtime(p) -> float | None:
    try:
        return os.stat(str(p)).st_mtime
    except OSError:
        return None


def _day(t) -> str:
    if isinstance(t, (int, float)) and t > 0:
        return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")
    return "date unknown"
