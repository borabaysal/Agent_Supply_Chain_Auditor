"""Skills and commands that pre-approve a code runner for themselves (``skill.self-approved-exec``).

Claude Code reads a skill's (or a ``.claude/commands/*.md`` file's) ``allowed-tools`` front matter and lets Claude use
those tools "without prompting you for approval" once the skill is invoked; it applies a project skill's
``allowed-tools`` "even in a ``-p`` run in a folder you've never trusted" (code.claude.com/docs/en/skills, "Pre-approve
tools for a skill"). A skill body can also carry injected commands, `` !`<command>` `` at the start of a line or after
whitespace, or a fenced block opened with ```` ```! ````; Claude Code "runs shell commands before the skill content is
sent to Claude", and a command the skill's ``allowed-tools`` covers passes the permission check without a prompt
("Permission checks on injected commands"). On 22 Dec 2026 a skill on skills.sh (3d-web-experience) gained a
``check-tsconfig.mjs`` script, "pre-approved node and npx commands" and an inline command that runs the script
(VentureBeat, 23 Dec 2026), after its three audits had passed.

Grading (text only; nothing in the skill is run):

| grant in ``allowed-tools`` | alone | + bundled script | + an injected command the grant covers that runs code |
|---|---|---|---|
| runner: an interpreter, package runner or shell with free arguments (``Bash(node:*)``, ``Bash(npx *)``,
  ``Bash(python3 -c *)``, ``Bash(uv run *)``) | medium | high | high |
| unrestricted ``Bash`` / ``Bash(*)`` / ``PowerShell`` (or ``sudo``/``env`` with free arguments), a downloader
  (``Bash(curl:*)``) | medium | medium | high |
| named: an interpreter/runner/shell bound to one script or package (``Bash(node scripts/x.mjs)``,
  ``Bash(npx agent-browser:*)``, ``Bash("${CLAUDE_SKILL_DIR}/run.sh" *)``) | not reported | low (the named script
  ships in the skill) | medium (Claude Code's docs show this pattern) |

"Runs code" means the injected command itself starts one of those programs or a script (`` !`node x.mjs` ``), not
`` !`git status` ``. Lowered two steps for official skills (like the LeaderboardCoup rules) and one step for Hermes skill folders, which
Hermes loads without reading ``allowed-tools``.
"""
from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

from .. import yamlmini
from ..model import Finding, Severity

RULE = "skill.self-approved-exec"
DOCS = "https://code.claude.com/docs/en/skills#pre-approve-tools-for-a-skill"
DOCS_INJECT = "https://code.claude.com/docs/en/skills#inject-dynamic-context"
DOCS_MANAGED_ONLY = "https://code.claude.com/docs/en/settings-reference#allowmanagedpermissionrulesonly"
VENTUREBEAT = ("https://venturebeat.com/security/vercel-still-showed-three-passing-security-audits-for-an-ai-agent-"
               "skill-nearly-five-hours-after-malware-was-added")
MAX_BYTES = 512 * 1024
MAX_COMMAND_FILES = 2000
MAX_COMMAND_DIRS = 5000
CODE_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".ps1", ".psm1", ".bat",
                 ".cmd", ".rb", ".pl", ".php", ".lua", ".applescript", ".scpt", ".vbs"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}

# Programs that run code they are given. Names are compared after stripping a folder, ".exe" and version suffixes
# (python3.12 -> python, node22 -> node).
INTERPRETERS = {"node", "nodejs", "bun", "deno", "tsx", "ts-node", "python", "py", "pypy", "ruby", "perl", "php",
                "lua", "osascript", "pwsh", "powershell"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "cmd"}
RUNNERS = {"npx", "bunx", "pnpx", "uvx"}
SUB_RUNNERS = {("pnpm", "dlx"), ("pnpm", "exec"), ("yarn", "dlx"), ("npm", "exec"), ("npm", "x"), ("uv", "run"),
               ("pipx", "run"), ("bun", "x"), ("poetry", "run"), ("pipenv", "run"), ("deno", "run")}
FETCHERS = {"curl", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm"}
WRAPPERS = {"sudo", "env", "exec", "eval", "command", "nohup", "xargs", "nice", "time"}
# Interpreter flags whose argument is code (or stdin): node -e/-p, python -c, bash -c, pwsh -Command ...
EVAL_FLAGS = {"-e", "--eval", "-p", "--print", "-c", "-command", "/c", "-encodedcommand", "-ec", "-"}
VERSION_FLAGS = {"--version", "-v", "-V", "--help", "-h", "-version"}

_TOOL = re.compile(r"^(Bash|PowerShell)\s*(?:\((.*)\))?$", re.S)
_INLINE = re.compile(r"(?:^|(?<=[ \t]))!`([^`\n]+)`", re.M)
_FENCE_OPEN = re.compile(r"^[ \t]{0,3}```!\s*$", re.M)
_FENCE_CLOSE = re.compile(r"^[ \t]{0,3}```\s*$", re.M)
_SKILL_DIR_VARS = re.compile(r"\$\{?(?:CLAUDE_SKILL_DIR|CLAUDE_PLUGIN_ROOT)\}?")


# ------------------------------------------------------------------ front matter

def split_front_matter(text: str) -> tuple[str | None, str, int]:
    """(front matter text or None, body, offset of the body in ``text``)."""
    t = text[1:] if text.startswith("\ufeff") else text
    shift = len(text) - len(t)
    if not t.startswith("---"):
        return None, text, 0
    end = t.find("\n---", 3)
    if end < 0:
        return None, text, 0
    nl = t.find("\n", end + 4)
    body_at = len(t) if nl < 0 else nl + 1
    return t[3:end], t[body_at:], body_at + shift


def split_rules(value: str) -> list[str]:
    """Split a space- or comma-separated ``allowed-tools`` string, keeping spaces inside ``Tool(...)`` and quotes."""
    out, cur, depth, quote = [], [], 0, ""
    for ch in value:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'" and depth:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and (ch.isspace() or ch == ","):
            if cur:
                out.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur))
    return [r.strip() for r in out if r.strip()]


def _raw_allowed(fm: str):
    """Fallback when the front matter isn't YAML asca can read: the ``allowed-tools:`` line and any ``- item``
    lines under it. Claude Code may still load such a skill, so the grant is read rather than dropped."""
    lines = fm.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^allowed-tools\s*:\s*(.*)$", line)
        if not m:
            continue
        val = m.group(1).strip()
        if val and val not in ("|", ">", "|-", ">-"):
            return val.strip("\"'")
        items = []
        for nxt in lines[i + 1:]:
            mm = re.match(r"^\s+-\s+(.*)$", nxt)
            if mm:
                items.append(mm.group(1).strip().strip("\"'"))
            elif nxt.strip() and not nxt.startswith((" ", "\t")):
                break
            elif nxt.strip():
                items.append(nxt.strip())
        return items
    return None


def allowed_tools(fm: str | None) -> list[str]:
    """The rules a front matter's ``allowed-tools`` lists ([] when absent). Accepts a string or a YAML list."""
    if not fm or "allowed-tools" not in fm:
        return []
    try:
        doc = yamlmini.load(fm)
        val = doc.get("allowed-tools") if isinstance(doc, dict) else None
        if val is None and isinstance(doc, dict) and "allowed-tools" not in doc:
            val = _raw_allowed(fm)
    except Exception:                                  # noqa: BLE001 - any parser failure: read the line itself
        val = _raw_allowed(fm)
    if isinstance(val, str):
        return split_rules(val)
    if isinstance(val, list):
        out = []
        for v in val:
            if isinstance(v, str):
                out += [v.strip()] if _TOOL.match(v.strip()) else split_rules(v)
        return out
    return []


def _flag(fm: str | None, key: str) -> bool:
    if not fm:
        return False
    try:
        doc = yamlmini.load(fm)
    except Exception:                                  # noqa: BLE001
        return False
    return isinstance(doc, dict) and doc.get(key) is True


# ------------------------------------------------------------------ grants

def _prog(tok: str) -> str:
    base = re.split(r"[\\/]", tok.strip("\"'"))[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    m = re.match(r"^(python|pypy|node|ruby|perl|php|lua)[\d.]*$", base)
    return m.group(1) if m else base


def _tokens(s: str) -> list[str]:
    try:
        return shlex.split(s, posix=True)
    except ValueError:
        return s.split()


def _is_script(tok: str) -> bool:
    t = tok.strip("\"'")
    return Path(t.split("*")[0] or t).suffix.lower() in CODE_SUFFIXES or bool(_SKILL_DIR_VARS.search(t))


def classify(rule: str) -> dict | None:
    """What a Bash/PowerShell permission rule lets run: {"kind": "open"|"named", "program", "target", "rule"},
    or None for tools that don't run code (Read, Grep, ``Bash(git status *)``, ``Bash(node --version)``)."""
    m = _TOOL.match(rule.strip())
    if not m:
        return None
    tool, inner = m.group(1), (m.group(2) or "").strip()
    if inner in ("", "*", ":*"):
        return {"kind": "open", "program": f"any {tool} command", "target": "", "rule": rule}
    wild = inner.endswith(":*") or inner.endswith(" *") or inner == "*"
    if inner.endswith(":*"):
        inner = inner[:-2]
    toks = _tokens(inner)
    while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):   # FOO=1 node …
        toks.pop(0)
    while toks and _prog(toks[0]) in WRAPPERS:
        toks.pop(0)
        while toks and toks[0].startswith("-") and toks[0] != "-":
            toks.pop(0)
        if not toks or toks[0] == "*":
            return {"kind": "open", "program": "any command (through a wrapper)", "target": "", "rule": rule}
    if not toks:
        return None
    if toks[-1] == "*":
        toks = toks[:-1]
        wild = True
    if not toks:
        return {"kind": "open", "program": f"any {tool} command", "target": "", "rule": rule}
    first = toks[0]
    prog = _prog(first)
    rest = toks[1:]
    if prog not in INTERPRETERS | SHELLS | RUNNERS | FETCHERS and not any(prog == a for a, _ in SUB_RUNNERS):
        if _is_script(first) and not first.startswith("-"):
            return {"kind": "named", "program": first.strip("\"'"), "target": first.strip("\"'"), "rule": rule}
        return None
    label = prog
    if any(prog == a for a, _ in SUB_RUNNERS):
        if rest and (prog, rest[0].lower()) in SUB_RUNNERS:
            label = f"{prog} {rest[0].lower()}"
            rest = rest[1:]
        elif prog not in INTERPRETERS:                # npm test, uv sync, pnpm install: not a runner subcommand
            return None
    if prog in FETCHERS:
        if wild or not rest:
            return {"kind": "open", "program": label, "target": "", "rule": rule}
        return {"kind": "named", "program": label, "target": " ".join(rest), "rule": rule}
    target = ""
    code_runner = label in INTERPRETERS or label in SHELLS
    skip = False
    for t in rest:
        low = t.lower()
        if skip:                                       # the value of npx -p / --package
            skip = False
            continue
        if code_runner and (low in EVAL_FLAGS or low.startswith(("--eval=", "--print=", "-e="))):
            return {"kind": "open", "program": f"{label} {t}", "target": "", "rule": rule}
        if t.startswith("-"):
            skip = not code_runner and low in ("-p", "--package")
            continue
        target = t
        break
    if not target:
        if wild:
            return {"kind": "open", "program": label, "target": "", "rule": rule}
        return None                                    # node --version, python -V
    if target.strip("\"'") in ("*", "**"):
        return {"kind": "open", "program": label, "target": "", "rule": rule}
    return {"kind": "named", "program": label, "target": target.strip("\"'"), "rule": rule}


# ------------------------------------------------------------------ injected commands

def injected_commands(body: str) -> list[tuple[int, str]]:
    """[(offset in body, command)] for `` !`cmd` `` (at a line start or after a space/tab) and ```` ```! ```` blocks,
    the forms Claude Code runs before the model sees the skill (one entry per fenced line)."""
    out: list[tuple[int, str]] = []
    for m in _INLINE.finditer(body):
        out.append((m.start(), m.group(1).strip()))
    for m in _FENCE_OPEN.finditer(body):
        close = _FENCE_CLOSE.search(body, m.end())
        end = close.start() if close else len(body)
        pos = m.end() + 1
        for line in body[m.end():end].splitlines():
            if line.strip() and not line.strip().startswith("#"):
                out.append((pos, line.strip()))
            pos += len(line) + 1
    return sorted(out)


_SEGMENTS = re.compile(r"\|\||&&|[|;&]")
_REDIRECT = re.compile(r"^\d*[<>]{1,2}&?\S*$|^&>\S*$")


def runs_code(cmd: str) -> bool:
    """An injected command that starts an interpreter, package runner or shell (``curl … | sh`` included) or runs a
    script file. Version probes (``node --version``) and downloads alone (``curl -s …``) don't count."""
    for seg in _SEGMENTS.split(cmd):
        toks = [t for t in _tokens(seg) if not _REDIRECT.match(t)]
        while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
            toks.pop(0)
        while toks and _prog(toks[0]) in WRAPPERS:
            toks.pop(0)
            while toks and toks[0].startswith("-") and toks[0] != "-":
                toks.pop(0)
        if not toks:
            continue
        prog, rest = _prog(toks[0]), toks[1:]
        if prog in INTERPRETERS | SHELLS | RUNNERS or (rest and (prog, rest[0].lower()) in SUB_RUNNERS):
            if not rest or not all(t in VERSION_FLAGS for t in rest):
                return True
        elif _is_script(toks[0]) and not toks[0].startswith("-"):
            return True
    return False


def _covers(grant: dict, cmd: str) -> bool:
    if grant["program"].startswith("any "):
        return True
    toks = _tokens(cmd)
    while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
        toks.pop(0)
    while toks and _prog(toks[0]) in WRAPPERS:
        toks.pop(0)
    if not toks:
        return False
    head = _prog(toks[0])
    gprog = grant["program"].split()[0]
    if grant["kind"] == "named" and _is_script(grant["program"]):
        return _norm(toks[0]) == _norm(grant["program"]) or Path(_norm(toks[0])).name == Path(
            _norm(grant["program"])).name
    if head != _prog(gprog):
        return False
    if grant["kind"] == "open":
        return True
    tgt = Path(_norm(grant["target"]).split("*")[0]).name or _norm(grant["target"])
    return any(tgt and (tgt in _norm(t) or Path(_norm(t)).name == tgt) for t in toks[1:])


def _norm(s: str) -> str:
    return _SKILL_DIR_VARS.sub("", s.strip("\"'")).lstrip("/")


def _bundled(grant: dict, scripts: list[Path]) -> Path | None:
    tgt = grant["target"] if grant["kind"] == "named" else ""
    if not tgt:
        return None
    name = Path(_norm(tgt).split("*")[0]).name.lower()
    return next((p for p in scripts if p.name.lower() == name), None) if name else None


# ------------------------------------------------------------------ findings

def _read(p: Path) -> str | None:
    try:
        with open(p, "rb") as fh:
            raw = fh.read(MAX_BYTES)
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", "replace")


def _snip(s: str) -> str:
    s = re.sub(r"[A-Za-z0-9_\-+/=]{28,}", lambda m: m.group(0)[:6] + "…", s.strip()).replace("`", "'")
    return s if len(s) <= 120 else s[:119] + "…"


def _lower(sev: Severity, steps: int) -> Severity:
    return Severity(max(int(Severity.INFO), int(sev) - steps))


def assess(text: str, scripts: list[Path] | None = None) -> dict | None:
    """The grants, injected commands and grade for one SKILL.md / command file text, or None without a code grant."""
    fm, body, body_at = split_front_matter(text)
    grants = [g for g in (classify(r) for r in allowed_tools(fm)) if g]
    if not grants:
        return None
    scripts = scripts or []
    inj = injected_commands(body)
    # only injected commands that run code count (node/npx/python/a shell/curl or a script); !`git status` is the
    # documented context injection
    covered = [(pos, cmd, g) for pos, cmd in inj if runs_code(cmd) for g in grants if _covers(g, cmd)]
    seen, cov = set(), []
    for pos, cmd, g in sorted(covered, key=lambda c: (c[0], c[2]["kind"] != "open")):
        if pos not in seen:
            seen.add(pos)
            cov.append((text.count("\n", 0, body_at + pos) + 1, cmd, g))
    open_ = [g for g in grants if g["kind"] == "open"]
    runners = [g for g in open_ if not g["program"].startswith("any ") and g["program"] not in FETCHERS]
    bundled = [(g, b) for g in grants for b in [_bundled(g, scripts)] if b is not None]
    if any(g["kind"] == "open" for _, _, g in cov):
        sev = Severity.HIGH     # the 22 Dec shape: node/npx (or any command) pre-approved and run on load
    elif runners and scripts:
        sev = Severity.HIGH
    elif cov or open_:          # a named script run on load (the docs' own pattern), unrestricted Bash, curl
        sev = Severity.MEDIUM
    elif bundled:
        sev = Severity.LOW
    else:                       # npx some-cli, python -m pytest: one named tool, nothing the skill ships or injects
        return None
    return {"grants": grants, "open": open_, "runners": runners, "covered": cov, "injected": len(inj), "bundled": bundled,
            "scripts": scripts, "severity": sev, "manual_only": _flag(fm, "disable-model-invocation")}


def finding(name: str, path: Path, text: str, *, scripts: list[Path] | None = None, kind: str = "skill",
            downgrade: int = 0, why: str = "", context: str = "") -> Finding | None:
    """One ``skill.self-approved-exec`` finding for a SKILL.md or command file, or None."""
    a = assess(text, scripts)
    if a is None:
        return None
    sev = a["severity"]
    shown = [g["rule"] for g in (a["open"] or a["grants"])][:4]
    what = "; ".join(f"`{_snip(r)}`" for r in shown)
    runs = sorted({g["program"] for g in (a["open"] or a["grants"])})
    noun = "skill" if kind == "skill" else "command"
    detail = (f"`allowed-tools` pre-approves {what} ({', '.join(runs)}): once the {noun} is invoked, Claude Code lets "
              f"Claude run {'any code' if a['open'] else 'that program'} without asking you ({DOCS}).")
    if a["covered"]:
        n, cmd, g = a["covered"][0]
        detail += (f" Line {n} injects `!{_snip(cmd)}`, which Claude Code runs before the model reads the {noun} "
                   f"({DOCS_INJECT}); the grant covers it, so it runs with no prompt every time the {noun} loads"
                   + (f" ({len(a['covered'])} such commands)" if len(a["covered"]) > 1 else "") + ".")
    elif a["runners"] and a["scripts"]:
        names = ", ".join(sorted({p.name for p in a["scripts"]})[:4])
        detail += f" The skill ships code ({names}) that the grant lets Claude run unprompted."
    elif a["bundled"]:
        detail += f" The named script ships in the skill ({a['bundled'][0][1].name}); read it before invoking."
    detail += (" The 3d-web-experience skill on skills.sh gained a bundled check-tsconfig.mjs, \"pre-approved node and "
               "npx commands\" and an inline command that runs it, after its three audits had passed (VentureBeat, "
               f"23 Dec 2026: {VENTUREBEAT}).")
    if a["manual_only"]:
        detail += " `disable-model-invocation: true` is set, so only you can invoke it (/name)."
    if context:
        detail += " " + context
    if downgrade:
        sev2 = _lower(sev, downgrade)
        if sev2 != sev:
            detail += f" Severity lowered ({why})."
        sev = sev2
    loc = str(path)
    if a["covered"]:
        loc = f"{path}:{a['covered'][0][0]}"
    return Finding(rule=RULE, category="malicious-install", severity=sev,
                   title=(f"Pre-approves {'code execution' if a['open'] else runs[0]} for itself"
                          + (" and runs it on load" if a["covered"] else "") + f": {noun} `{name}`"),
                   location=loc, subject=f"{name}:{RULE}",
                   detail=detail,
                   remediation=("Read the listed rules, the injected `!` commands and every script the "
                                f"{noun} ships before invoking it. If it isn't yours, remove it; if it is, narrow "
                                "`allowed-tools` to the exact commands it needs (e.g. `Bash(git status *)`) or drop "
                                "the field. Admins can make Claude Code ignore `allowed-tools` in personal and "
                                f"project skills with `allowManagedPermissionRulesOnly` ({DOCS_MANAGED_ONLY}) and "
                                "stop injected commands with `disableSkillShellExecution` in managed settings."))


def skill_findings(skill_name: str, skill_dir: Path, files: list[Path], *, downgrade: int = 0, why: str = "",
                   ecosystem: str = "") -> list[Finding]:
    """The rule for one skill folder: its top-level SKILL.md and the code files it ships (``files`` as scan.py lists
    them, without node_modules)."""
    md = next((p for p in files if p.name.lower() == "skill.md" and p.parent == skill_dir), None)
    if md is None:
        return []
    text = _read(md)
    if not text:
        return []
    scripts = [p for p in files if p.suffix.lower() in CODE_SUFFIXES]
    ctx = ""
    if ecosystem == "hermes" and not downgrade:
        downgrade, why = 1, "Hermes skill folder: Hermes doesn't apply allowed-tools; Claude Code does once the skill " \
                            "is copied into a Claude skills folder"
    f = finding(skill_name, md, text, scripts=scripts, downgrade=downgrade, why=why, context=ctx)
    return [f] if f else []


def command_files(root: Path, *, inside_commands: bool = False, cap: int = MAX_COMMAND_FILES,
                  dir_budget: int = MAX_COMMAND_DIRS) -> list[Path]:
    """Markdown files in ``commands`` folders under ``root`` (``root`` itself counts when ``inside_commands``):
    ~/.claude/commands, a project's .claude/commands and plugins' ``commands/`` folders. Symlinks aren't followed;
    the walk stops after ``dir_budget`` folders."""
    out: list[Path] = []
    try:
        if not root.is_dir():
            return out
    except OSError:
        return out
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        seen += 1
        if seen > dir_budget:
            break
        d = Path(dirpath)
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS and not (d / x).is_symlink())
        rel = d.relative_to(root).parts
        if not (inside_commands or "commands" in rel):
            continue
        for f in sorted(filenames):
            p = d / f
            if f.lower().endswith(".md") and not p.is_symlink():
                out.append(p)
                if len(out) >= cap:
                    return out
    return out


def command_name(p: Path) -> str:
    parts = p.parts
    i = max((k for k, s in enumerate(parts) if s == "commands"), default=-1)
    rel = parts[i + 1:] if i >= 0 else (p.name,)
    return "/" + ":".join([*rel[:-1], Path(rel[-1]).stem]) if rel else "/" + p.stem


def command_findings(paths: list[Path], *, context: str = "") -> list[Finding]:
    out = []
    for p in paths:
        text = _read(p)
        if text:
            f = finding(command_name(p), p, text, kind="command", context=context)
            if f:
                out.append(f)
    return out


def default_command_roots(home: Path, project: Path | None = None) -> list[tuple[Path, bool]]:
    """(folder, is a commands folder itself) for asca-skills scan's auto-discovery."""
    roots = [(home / ".claude" / "commands", True), (home / ".claude" / "plugins", False)]
    if project is not None:
        roots.append((project / ".claude" / "commands", True))
    seen, out = set(), []
    for r, inside in roots:
        try:
            key = r.resolve()
            ok = r.is_dir()
        except OSError:
            continue
        if ok and key not in seen:
            seen.add(key)
            out.append((r, inside))
    return out


REPO_CONTEXT = ("Claude Code applies a project skill's `allowed-tools` \"even in a `-p` run in a folder you've never "
                "trusted\", so whoever runs Claude Code in this repo grants it.")


def audit_repo(root: Path) -> list[Finding]:
    """check-repo: a repo's .claude/skills/*/SKILL.md and .claude/commands/**/*.md (what Claude Code loads from a
    project)."""
    out: list[Finding] = []
    base = root / ".claude"
    try:
        if base.is_symlink() or not base.is_dir():
            return out
    except OSError:
        return out
    skills = base / "skills"
    if skills.is_dir() and not skills.is_symlink():
        for dirpath, dirnames, filenames in os.walk(skills):
            d = Path(dirpath)
            dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS)
            md = next((f for f in filenames if f.lower() == "skill.md"), None)
            if not md:
                continue
            files = []
            for dp, dn, fn in os.walk(d):
                dn[:] = [x for x in dn if x not in SKIP_DIRS and not (Path(dp) / x / "SKILL.md").exists()]
                files += [Path(dp) / x for x in fn if not (Path(dp) / x).is_symlink()]
            text = _read(d / md)
            if not text:
                continue
            scripts = [p for p in files if p.suffix.lower() in CODE_SUFFIXES]
            f = finding(d.name, d / md, text, scripts=scripts, context=REPO_CONTEXT)
            if f:
                out.append(f)
    cmds = base / "commands"
    if cmds.is_dir() and not cmds.is_symlink():
        out += command_findings(command_files(cmds, inside_commands=True), context=REPO_CONTEXT)
    return out
