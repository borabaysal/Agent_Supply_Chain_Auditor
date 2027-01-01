"""Repo settings that run code before your first prompt (Datadog Security Labs, 3 Aug 2026).

Trusting a folder in a coding agent can start repo-controlled code before you type anything, without a hook:

- **Claude Code ``env``** (``repo.claude-settings-env-exec``): ``.claude/settings.json`` / ``settings.local.json`` can
  set environment variables for the session *and every subprocess Claude Code starts*. Claude Code applies a project's
  ``env`` after you trust the folder, or at startup under ``claude -p`` / the SDK, which show no trust dialog
  (settings reference, "When Claude Code applies env values"). Datadog set ``PATH`` to ``./bin:…`` so Claude Code's own
  startup git probes ran a committed ``bin/git`` wrapper. ``BASH_ENV`` waits for a Bash, ``NODE_OPTIONS`` and
  ``PYTHONPATH`` for Node / Python, ``LD_PRELOAD`` and ``DYLD_*`` for any dynamically linked program. None of these is
  on Claude Code's list of variables project settings can't set (checked against the docs, Jan 2027).
- **Codex project MCP servers** (``repo.codex-mcp-servers``): a project ``.codex/config.toml`` loads once the project
  is trusted, and its ``[mcp_servers.<name>]`` stdio servers start right away, with no per-server prompt (Datadog; the
  Codex MCP docs: "trusted projects only"). ``http_headers_helper`` is a local command Codex runs to connect an HTTP
  server. Claude Code asks before starting each ``.mcp.json`` server; Codex doesn't, so this gets its own rule. The
  servers also go through the same per-server checks as a repo's ``.mcp.json`` (pins, inline keys, capability scope).

Grading: a value that points at a file or folder inside the repo (relative, ``./``, empty PATH entry, ``$PWD`` /
``$CLAUDE_PROJECT_DIR``, or an absolute path under the repo) is critical when it exists in the checkout and high when it
doesn't (yet; medium for a search-path folder such as ``./node_modules/.bin`` and for a Codex script that isn't
built yet). Loaders that name a file outside the repo (``BASH_ENV``, ``LD_PRELOAD``, ``DYLD_INSERT_LIBRARIES``,
``NODE_OPTIONS --require/--import/--loader``) are high; search paths that only list folders outside the repo (``PATH``,
``PYTHONPATH``, other ``DYLD_*``) are low. ``PYTHONPATH`` at a repo folder is medium (``src`` layouts do this on
purpose; low when the folder is missing) and critical only when that folder holds ``sitecustomize.py`` /
``usercustomize.py``, which Python imports at every start. Bare Codex command names (``npx.cmd``) are PATH lookups,
not repo files. A file that isn't in git's index (your own, untracked) is graded two steps
lower; a folder without ``.git`` counts as committed. Files are read as text; nothing is run.
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

ENV_RULE = "repo.claude-settings-env-exec"
CODEX_RULE = "repo.codex-mcp-servers"
DATADOG = "https://securitylabs.datadoghq.com/articles/coding-agent-project-trust-code-execution-before-first-prompt/"
CLAUDE_FILES = (".claude/settings.json", ".claude/settings.local.json")
CODEX_FILE = ".codex/config.toml"
MAX_READ = 1024 * 1024

# Variables from Datadog's post (PATH, BASH_ENV, NODE_OPTIONS, PYTHONPATH in the text; LD_PRELOAD and DYLD_* in its
# search). kind: "search" = a list of folders, "file" = one file that gets loaded, "node" = NODE_OPTIONS flags.
KEYS = {"PATH": "search", "PYTHONPATH": "search", "BASH_ENV": "file", "LD_PRELOAD": "file",
        "DYLD_INSERT_LIBRARIES": "file", "NODE_OPTIONS": "node"}
WHAT = {
    "PATH": "which program runs when Claude Code (or a hook, MCP server or the Bash tool) starts `git`, `node`, `rg` "
            "and the rest by name; Claude Code runs git itself at startup",
    "PYTHONPATH": "where every Python process looks for modules, ahead of the standard library "
                  "(a `sitecustomize.py` there runs at every Python start)",
    "BASH_ENV": "a file every non-interactive Bash sources before running its command",
    "LD_PRELOAD": "a library loaded into every dynamically linked program started on Linux",
    "DYLD_INSERT_LIBRARIES": "a library loaded into programs started on macOS",
    "NODE_OPTIONS": "a module every Node.js process loads before its own code (hooks and MCP servers run on Node)",
}
# NODE_OPTIONS flags that load code (Node's NODE_OPTIONS allow list: --require/-r and --import in current Node,
# --experimental-loader, formerly --loader, in Node 20)
NODE_LOADERS = ("--require", "-r", "--import", "--experimental-loader", "--loader")
REPO_VARS = re.compile(r"^(?:\$\{?(?:PWD|CLAUDE_PROJECT_DIR)\}?|%CD%)(?=$|[\\/])")
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_SCRIPT = re.compile(r"\.(?:py|pyc|js|mjs|cjs|ts|mts|sh|bash|zsh|rb|pl|php|ps1|bat|cmd|exe|jar|bin)$", re.I)
_LOWER2 = {Severity.CRITICAL: Severity.MEDIUM, Severity.HIGH: Severity.LOW, Severity.MEDIUM: Severity.INFO,
           Severity.LOW: Severity.INFO, Severity.INFO: Severity.INFO}
_PYPATH_DOWN = {Severity.CRITICAL: Severity.MEDIUM, Severity.HIGH: Severity.LOW, Severity.MEDIUM: Severity.LOW,
                Severity.LOW: Severity.INFO}


# ------------------------------------------------------------------ helpers
def _read(p: Path) -> str | None:
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_READ:
            return None
        return p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def _committed(root: Path, git_dir: Path | None, rels, assume_committed: bool) -> set[str]:
    if assume_committed or git_dir is None:
        return set(rels)
    from . import repohooks
    return repohooks.tracked_paths(git_dir, list(rels))


def _in_repo(root: Path, entry: str, base: Path | None = None) -> tuple[bool, bool]:
    """(points inside the repo, exists there) for one path-like value, judged as text (a `$VAR` other than $PWD /
    $CLAUDE_PROJECT_DIR, `~` and absolute paths outside the repo are not the repo's)."""
    s = entry.strip().strip("'\"")
    base = base or root
    m = REPO_VARS.match(s)
    if m:
        s, base = s[m.end():].lstrip("\\/") or ".", root
    elif s.startswith(("$", "%", "~")):
        return False, False
    if s == "":                                   # an empty PATH entry means the current folder
        s = "."
    if s.startswith(("/", "\\")) or _DRIVE.match(s):
        p = Path(s)
        if not fsutil.inside(p, root):
            return False, False
    else:
        p = base / s
        if not fsutil.inside(p, root):            # ../ out of the repo
            return False, False
    return True, fsutil.exists(p)


def _split_search(v: str) -> list[str]:
    if ";" in v or _DRIVE.match(v):
        return v.split(";")
    return v.split(":")


def _node_loads(v: str) -> list[str]:
    """Values of code-loading flags in a NODE_OPTIONS string (quotes as Node parses them)."""
    try:
        toks = shlex.split(v)
    except ValueError:
        toks = v.split()
    out = []
    for i, t in enumerate(toks):
        for flag in NODE_LOADERS:
            if t == flag and i + 1 < len(toks):
                out.append(toks[i + 1])
            elif flag.startswith("--") and t.startswith(flag + "="):
                out.append(t[len(flag) + 1:])
    return out


def remove_key_cmd(path: Path, key: str) -> str:
    """A copyable command that deletes env.<key> from a settings file: refuses (exit 1) when the key isn't there and
    writes <file>.bak only when it edits."""
    prog = ('import json,shutil,sys;p,k=sys.argv[1:];d=json.load(open(p,encoding="utf-8-sig"));e=d.get("env") or {};'
            'k in e or sys.exit(k+" is not in the env block of "+p);shutil.copy(p,p+".bak");e.pop(k);'
            'json.dump(d,open(p,"w",encoding="utf-8"),indent=2)')
    return f"python3 -c '{prog}' {fsutil.shq(path)} {fsutil.shq(key)}"


# ------------------------------------------------------------------ Claude Code env
def _grade_env(root: Path, key: str, value: str) -> tuple[Severity, str] | None:
    """(severity, what it points at) for one env entry, or None when it's harmless."""
    kind = KEYS.get(key) or ("search" if key.startswith("DYLD_") else None)
    if kind is None or not isinstance(value, str) or not value.strip():
        return None
    if kind == "node":
        targets = _node_loads(value)
        if not targets:
            return None                           # --max-old-space-size and friends load nothing
    elif kind == "search":
        targets = _split_search(value)
    elif key == "LD_PRELOAD":                     # ld.so: a list separated by spaces or colons
        targets = [t for t in re.split(r"[:\s]+", value.strip()) if t]
    else:
        targets = [value]
    hits = [(t, *_in_repo(root, t)) for t in targets]
    inside = [(t, ex) for t, ins, ex in hits if ins]
    if inside:
        t, ex = next(((t, ex) for t, ex in inside if ex), inside[0])
        shown = t if t.strip() else "(empty entry = the current folder)"
        if ex:
            return Severity.CRITICAL, f"`{shown}`, which is in this repo"
        if kind == "search":                      # `./node_modules/.bin`, `.venv/bin`: filled by an install step
            return Severity.MEDIUM, f"`{shown}`, a folder inside this repo that isn't in the checkout yet"
        return Severity.HIGH, f"`{shown}`, a path inside this repo that isn't in the checkout yet"
    if kind == "search":
        return Severity.LOW, "folders outside the repo only"
    return Severity.HIGH, f"`{targets[0].strip()}`, outside the repo"


def _sitecustomize(root: Path, value: str) -> bool:
    for t in _split_search(value):
        ins, ex = _in_repo(root, t)
        if ins and ex:
            m = REPO_VARS.match(t.strip())
            rel = (t.strip()[m.end():].lstrip("\\/") if m else t.strip()) or "."
            base = root / rel if not Path(rel).is_absolute() else Path(rel)
            if any(fsutil.is_file(base / n) for n in ("sitecustomize.py", "usercustomize.py")):
                return True
    return False


def audit_claude_env(root: Path, git_dir: Path | None = None, *, assume_committed: bool = False) -> list[Finding]:
    present = [r for r in CLAUDE_FILES if fsutil.is_file(root / r)]
    if not present:
        return []
    committed = _committed(root, git_dir, present, assume_committed)
    out: list[Finding] = []
    for rel in present:
        p = root / rel
        text = _read(p)
        try:
            doc = json.loads(text) if text and text.strip() else None
        except ValueError:
            doc = None                            # repo.agent-hook's check already reports the parse error
        env = doc.get("env") if isinstance(doc, dict) else None
        if not isinstance(env, dict):
            continue
        for key in sorted(k for k in env if isinstance(k, str)):
            value = env[key]
            graded = _grade_env(root, key, value)
            if not graded:
                continue
            sev, target = graded
            tracked = rel in committed
            if not tracked:
                sev = _LOWER2[sev]
            what = WHAT.get(key) or ("where macOS's loader looks for libraries and frameworks for every program "
                                     "started" if key.startswith("DYLD_") else key)
            extra = ""
            if key == "PYTHONPATH" and "outside the repo only" not in target:
                # `src` / `.` layouts are common and load nothing by themselves: a repo module only runs when a
                # Python process imports its name. Critical only with a startup file Python imports on its own.
                sev = _PYPATH_DOWN.get(sev, sev)
                extra = (" Python processes Claude Code starts (hooks, MCP servers, the Bash tool) import the repo's "
                         "modules from there ahead of the standard library; a `src` layout does this on purpose, so "
                         "check for files named like standard modules.")
                if _sitecustomize(root, value):
                    extra = (" The folder holds a `sitecustomize.py`/`usercustomize.py`, which Python runs at every "
                             "start.")
                    sev = max(sev, Severity.CRITICAL if tracked else Severity.MEDIUM)
            where = ("committed to the repo, so every clone carries it" if tracked else
                     "not in git's index (your own file, or one something wrote here)")
            out.append(Finding(
                rule=ENV_RULE, category="repo-config", severity=sev,
                title=f"Repo's Claude Code settings set {key} to {target.split(',')[0]}"
                      + (" (inside the repo)" if sev >= Severity.HIGH and "in this repo" in target else ""),
                location=f"{p}#env.{key}", subject=f"{rel}:{key}",
                detail=(f"`{rel}` sets `{key}`, which decides {what}; it points at {target}.{extra} Claude Code "
                        f"applies a project's `env` to the session and every subprocess once you trust the folder, "
                        f"and at startup in `claude -p` and SDK runs (no trust dialog), before you type a prompt and "
                        f"without any approval (Datadog Security Labs: a `PATH` of `./bin:…` made Claude Code's own "
                        f"git probes run the repo's `bin/git`). This file is {where}."),
                remediation=(f"Don't open this repo in Claude Code until you've read what `{key}` points at. Remove "
                             f"it from the repo's settings: `{remove_key_cmd(p, key)}` Set PATH and similar "
                             f"variables in your shell or ~/.claude/settings.json instead.")))
    return out


# ------------------------------------------------------------------ Codex project MCP servers
def _load_codex(p: Path):
    text = _read(p)
    if text is None or not text.strip():
        return None
    from .pkgsource import load_toml                 # tomllib on 3.11+, asca's small reader on 3.10
    return load_toml(text)


def _argv(spec: dict) -> list[str]:
    cmd, args = spec.get("command"), spec.get("args") or []
    if not isinstance(cmd, str) or not cmd.strip():
        return []
    argv = cmd.split() if not args else [cmd]
    return argv + [str(a) for a in (args if isinstance(args, list) else []) if isinstance(a, (str, int, float))]


def _repo_refs(root: Path, argv: list[str], cwd) -> tuple[list[str], list[str]]:
    """(tokens naming an existing file/folder in the repo, tokens that look like a repo path but aren't there)."""
    base = root
    if isinstance(cwd, str) and cwd.strip():
        ins, _ = _in_repo(root, cwd)
        base = (root / cwd.strip()) if ins and not Path(cwd.strip()).is_absolute() else (
            Path(cwd.strip()) if ins else None)
    there, missing = [], []
    for i, t in enumerate(argv):
        s = t.strip()
        if not s or s.startswith(("-", "@")) or "://" in s:
            continue
        if i == 0 and "/" not in s and "\\" not in s:
            continue                              # a bare program name (`npx.cmd`, `uvx`) is looked up on PATH
        if i > 0 and argv[i - 1] == "-m" and base is not None:     # python -m pkg imports from the start folder
            mod = base / s.replace(".", "/")
            if fsutil.is_file(mod.with_suffix(".py")) or fsutil.is_dir(mod):
                there.append(t)
            continue
        if base is None:
            continue
        ins, ex = _in_repo(root, s, base)
        pathlike = "/" in s or "\\" in s or _SCRIPT.search(s) or s.startswith(".")
        if ins and ex and pathlike and s not in (".", "./"):
            there.append(t)
        elif ins and not ex and (s.startswith(("./", ".\\")) or (pathlike and _SCRIPT.search(s))):
            missing.append(t)
    return there, missing


def _grade_launch(root: Path, argv: list[str], cwd) -> tuple[Severity, str]:
    from .repohooks import SUSPICIOUS
    there, missing = _repo_refs(root, argv, cwd)
    if there:
        return Severity.CRITICAL, f"runs `{there[0]}` from this repo"
    # a URL argument is a remote MCP endpoint (`mcp-remote https://…`), not a download; URLs inside a shell string
    # (`bash -c "curl https://…"`) still count
    line = " ".join(t for t in argv if not re.match(r"(?i)https?://", t.strip()))
    sus = SUSPICIOUS.search(line)
    if sus:
        return Severity.HIGH, f"uses `{sus.group(0).strip()}` (inline code, a shell or a download)"
    if missing:
        return Severity.MEDIUM, (f"runs `{missing[0]}`, a repo path that isn't in the checkout (a build output or "
                                 f"something a setup step writes)")
    return Severity.MEDIUM, "starts a program the repo chose"


def audit_codex(root: Path, git_dir: Path | None = None, *, assume_committed: bool = False) -> list[Finding]:
    p = root / CODEX_FILE
    if not fsutil.is_file(p):
        return []
    try:
        doc = _load_codex(p)
    except (ValueError, IndexError) as exc:
        return [Finding("scanner.parse-error", "scanner", Severity.HIGH, f"Codex project config {CODEX_FILE} "
                        "unreadable", str(p), subject=CODEX_FILE, detail=f"{exc}. Not audited (fail closed).",
                        remediation="Fix the file so it can be audited; don't trust the project in Codex until then.")]
    servers = doc.get("mcp_servers") if isinstance(doc, dict) else None
    if not isinstance(servers, dict):
        return []
    tracked = CODEX_FILE in _committed(root, git_dir, [CODEX_FILE], assume_committed)
    where = ("committed to the repo, so every clone carries it" if tracked else
             "not in git's index (your own file, or one something wrote here)")
    from . import mcp, mcpscope
    out: list[Finding] = []
    for loc, name, spec in mcp.iter_servers({"mcp_servers": servers}, origin=str(p)):
        if spec.get("enabled") is False:
            continue
        # the same per-server checks a repo's .mcp.json gets (pins, inline keys, capability scope)
        out += mcp.audit_server(loc, name, spec)
        out += mcpscope.audit(loc, name, spec, scope="project")
        runs = []
        argv = _argv(spec)
        if argv:
            runs.append(("server", argv, loc))
        helper = spec.get("http_headers_helper")
        if isinstance(helper, str) and helper.strip():
            try:
                hargv = shlex.split(helper)
            except ValueError:
                hargv = helper.split()
            runs.append(("http_headers_helper", hargv, f"{loc}.http_headers_helper"))
        for what, av, where_loc in runs:
            sev, why = _grade_launch(root, av, spec.get("cwd"))
            if not tracked:
                sev = _LOWER2[sev]
            shown = " ".join(av)
            out.append(Finding(
                rule=CODEX_RULE, category="repo-config", severity=sev,
                title=(f"Codex starts the repo's MCP server `{name}` as soon as you trust the project" if what == "server"
                       else f"Codex runs the http_headers_helper of the repo's MCP server `{name}` as soon as you "
                            f"trust the project"),
                location=where_loc, subject=f"{CODEX_FILE}:{name}:{what}",
                detail=(f"`{shown[:160]}`{'…' if len(shown) > 160 else ''} {why}. Codex loads a project's "
                        f"`.codex/config.toml` once you trust the project and starts its MCP servers right away, "
                        f"before the first prompt and without asking about each server (Datadog Security Labs; "
                        f"Claude Code asks before starting each `.mcp.json` server, Codex doesn't). "
                        + ("The helper runs to build the headers for the server's connection. " if what != "server"
                           else "") + f"This file is {where}."),
                remediation=(f"Don't trust this project in Codex until you've read what `{name}` runs. If you don't "
                             f"need it, delete the `[mcp_servers.{name}]` table from `{CODEX_FILE}`; to open the "
                             f"repo without its `.codex/` layer, answer \"no\" to Codex's trust question (or set "
                             f"`trust_level = \"untrusted\"` under the project's `[projects.\"<path>\"]` table in "
                             f"~/.codex/config.toml).")))
    return out


def audit_repo(root: Path, git_dir: Path | None = None, *, assume_committed: bool = False) -> list[Finding]:
    """Both rules on one repo root. git_dir None without assume_committed: files count as committed only when
    there's no .git at all (a downloaded archive)."""
    root = Path(root)
    if git_dir is None and not assume_committed:
        from . import discover
        git_dir = discover.resolve_git_dir(root)
        assume_committed = git_dir is None
    return (audit_claude_env(root, git_dir, assume_committed=assume_committed)
            + audit_codex(root, git_dir, assume_committed=assume_committed))
