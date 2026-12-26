"""``.gitignore`` lines that run commands when a tool pastes them into a shell (``repo.gitignore-shell-substitution``).

CVE-2026-156922 (VulnCheck, CVSS 4.0 8.5): Continue CLI (``@continuedev/cli``, ``cn``) through 1.5.47 reads the
nearest ``.gitignore`` above its working folder in its Search tool and builds ``rg … -g "!<line>"`` (or
``grep --exclude="<line>" --exclude-dir="<line>"``), which ``child_process.exec`` hands to ``/bin/sh`` without asking.
Every line sits inside a double-quoted shell word, so ``$(…)``, backticks and ``${…}`` expand, and a ``"`` ends the
quote so that ``;``, ``|``, ``&``, ``<`` and ``>`` after it work as shell syntax. A repo that plants such a line runs
commands as you the first time the agent searches. Any other tool that interpolates ignore lines into a shell
command has the same exposure, so the rule judges the file, not the installed tool.

What is read: every ``.gitignore`` in the repo (no symlinks; ``.git``, ``node_modules``, virtualenvs and build
folders skipped; folders that are their own repo are left to their own pass), as text, at most 256 KiB each, with a
folder budget. Lines are split and trimmed the way Continue does (``split("\\n")`` then ``trim()``; comments,
``!`` lines and blank lines are skipped, as Continue skips them). Each file is then run through a small model of
``/bin/sh`` quoting over the exact command strings Continue builds, so a quote opened on one line and abused on the
next is attributed correctly, ``\\$`` escapes are honoured and single quotes outside the double-quoted word are
respected.

| Finding | Severity |
|---|---|
| a line that would run ``$(…)`` or a backtick command, or break out of the quote into ``;`` ``|`` ``&`` ``<`` ``>`` | high when the ``.gitignore`` is committed (in ``.git/index``, or the folder isn't a git checkout), medium when it isn't |
| a line whose only shell syntax is ``${…}`` (expands a variable, can't start a command on its own) | one step lower: medium committed, low otherwise |

A quote break is only reported when the command Continue builds from the whole file is balanced: with an
unterminated quote ``sh`` refuses the command and runs nothing (checked against ``dash``). Substitutions are reported
either way, since no ignore pattern needs them and a quote in the search pattern re-balances the command.

The line is shown shortened (80 characters) with URLs' credentials and long token-shaped strings masked.
Nothing in the repo is run; git is never run.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from .model import Finding, Severity, redact

RULE = "repo.gitignore-shell-substitution"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", ".tox", ".nox", "__pycache__", "site-packages",
             ".mypy_cache", ".pytest_cache", "dist", "build", ".next", "vendor", "bower_components"}
MAX_DIRS = 20000          # folders visited per repo
MAX_FILES = 500           # .gitignore files read per repo
MAX_BYTES = 256 * 1024
MAX_PER_FILE = 5          # findings per .gitignore (the rest are counted in the last one's detail)
SHOW = 80                 # characters of the line shown
SOURCES = ("https://nvd.nist.gov/vuln/detail/CVE-2026-156922",
           "https://www.vulncheck.com/advisories/continue-cli-through-1.5.47-os-command-injection-via-search-tool")

_JS_WS = " \t\n\r\v\f\u00a0\ufeff\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a" \
         "\u2028\u2029\u202f\u205f\u3000"          # what JavaScript's String.prototype.trim() removes
_TOKEN = re.compile(r"(?=[A-Za-z_\-+/=]*\d)(?=[0-9_\-+/=]*[A-Za-z])[A-Za-z0-9_\-+/=]{20,}")   # key-shaped: letters + digits
_USERINFO = re.compile(r"(?<=://)[^/\s@]+@")

SUBST = "command substitution $(…)"
BACKTICK = "backtick command substitution"
PARAM = "parameter expansion ${…}"
BREAK = "closes the quote and then uses shell syntax"


def gitignore_patterns(text: str) -> list[tuple[int, str]]:
    """[(1-based line number, pattern)] exactly as Continue CLI's getGitignorePatterns() keeps them."""
    out = []
    lead = len(text) - len(text.lstrip(_JS_WS))
    first_line = text.count("\n", 0, lead) + 1          # content.trim() drops leading blank lines
    for n, line in enumerate(text.strip(_JS_WS).split("\n"), first_line):
        line = line.strip(_JS_WS)
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        out.append((n, line))
    return out


def _simulate(pieces: list[tuple[int | None, str]]) -> dict[int, set[str]]:
    """Run sh's quoting over the command built from ``pieces`` ((pattern index or None for Continue's own text,
    text)) and return {pattern index: reasons} for every expansion or operator that falls on a pattern's text."""
    hits: dict[int, set[str]] = {}
    seq = [(owner, ch) for owner, text in pieces for ch in text]
    state, broke = "plain", set()           # plain = unquoted; dq = inside "…"; sq = inside '…'
    i = 0
    while i < len(seq):
        owner, c = seq[i]
        nxt = seq[i + 1][1] if i + 1 < len(seq) else ""
        why = None
        if state == "sq":
            if c == "'":
                state = "plain"
        elif state == "dq":
            if c == "\\" and nxt in '$`"\\\n':
                i += 2
                continue
            if c == "`":
                why = BACKTICK
            elif c == "$" and nxt == "(":
                why = SUBST
            elif c == "$" and nxt == "{":
                why = PARAM
            elif c == '"':
                state = "plain"
                if owner is not None:
                    broke.add(owner)
        else:
            if c == "\\":
                i += 2
                continue
            if c == "#" and (i == 0 or seq[i - 1][1] in " \t"):
                break                            # a comment: sh ignores the rest of the command line
            if c == "'":
                state = "sq"
            elif c == '"':
                state = "dq"
            elif c == "`":
                why = BACKTICK
            elif c == "$" and nxt == "(":
                why = SUBST
            elif c == "$" and nxt == "{":
                why = PARAM
            elif c in ";|&<>" and owner is not None:
                why = BREAK
        if why and owner is not None:
            hits.setdefault(owner, set()).add(why)
        i += 1
    if state != "plain":
        # An unterminated quote is a syntax error: sh runs nothing from this command line. Substitutions stay
        # reported (no ignore pattern needs them, and a search pattern with a quote in it re-balances the line);
        # quote breaks that only work in a command sh refuses are dropped.
        for k in list(hits):
            hits[k].discard(BREAK)
            if not hits[k]:
                del hits[k]
    return hits


def shell_hits(patterns: list[str]) -> dict[int, set[str]]:
    """{index into patterns: reasons} for Continue's ripgrep command and its grep fallback (union)."""
    rg: list[tuple[int | None, str]] = [(None, 'rg --line-number --with-filename --color never "x"')]
    gr: list[tuple[int | None, str]] = [(None, "grep -R -n -H -I")]
    for k, p in enumerate(patterns):
        rg += [(None, ' -g "!'), (k, p), (None, '"')]
        gr += [(None, ' --exclude="'), (k, p), (None, '" --exclude-dir="'), (k, p), (None, '"')]
    rg.append((None, ' "."'))
    gr.append((None, ' "x" .'))
    out: dict[int, set[str]] = {}
    for cmd in (rg, gr):
        for k, why in _simulate(cmd).items():
            out.setdefault(k, set()).update(why)
    return out


def shown(line: str) -> str:
    """The line for a report: credentials in URLs and long token-shaped strings masked, at most SHOW characters,
    backticks replaced so the Markdown code span stays intact."""
    s = _USERINFO.sub("***@", line)
    s = _TOKEN.sub(lambda m: redact(m.group(0)), s)
    s = s.replace("`", "ˋ")
    return s if len(s) <= SHOW else s[:SHOW - 1] + "…"


def gitignore_files(root: Path) -> tuple[list[Path], bool]:
    """(.gitignore files under root, budget hit). Doesn't follow symlinks or enter folders that are their own repo."""
    out: list[Path] = []
    dirs = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirs += 1
        if dirs > MAX_DIRS or len(out) >= MAX_FILES:
            return out, True
        d = Path(dirpath)
        keep = []
        for x in sorted(dirnames):
            if x in SKIP_DIRS or os.path.islink(d / x):
                continue
            sub = d / x
            if os.path.exists(sub / ".git") or os.path.isfile(sub / "pyvenv.cfg"):
                continue                         # a nested repo (its own pass) or a virtualenv
            keep.append(x)
        dirnames[:] = keep
        if ".gitignore" in filenames and not os.path.islink(d / ".gitignore"):
            out.append(d / ".gitignore")
    return out, False


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
    except OSError:                     # deleted meanwhile or unreadable: nothing to judge
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def audit_file(p: Path, rel: str, text: str, committed: bool) -> list[Finding]:
    pats = gitignore_patterns(text)
    hits = shell_hits([x for _, x in pats])
    if not hits:
        return []
    out: list[Finding] = []
    where = ("committed to the repo, so everyone who clones it gets it" if committed
             else "not committed (it was written on this machine, by you, a tool or an agent)")
    order = sorted(hits)
    for k in order[:MAX_PER_FILE]:
        n, line = pats[k]
        why = sorted(hits[k], key=[SUBST, BACKTICK, PARAM, BREAK].index)
        more = (f" {len(order) - MAX_PER_FILE} more line(s) in this file do the same."
                if len(order) > MAX_PER_FILE and k == order[MAX_PER_FILE - 1] else "")
        sev = Severity.HIGH if committed else Severity.MEDIUM
        if set(why) == {PARAM}:          # ${…} alone expands a variable but can't start a command: one step lower
            sev = Severity(int(sev) - 1)
        out.append(Finding(
            rule=RULE, category="repo", severity=sev,
            title=f"{rel} line {n} runs as a shell command in tools that paste ignore lines into a shell "
                  f"(Continue CLI CVE-2026-156922)",
            location=f"{p}:{n}", subject=f"{rel}:{_h(line)}",
            detail=(f"line {n}: `{shown(line)}` ({', '.join(why)}). The file is {where}. Continue CLI "
                    f"(`@continuedev/cli`, `cn`) through 1.5.47 puts every .gitignore line into "
                    f"`rg -g \"!<line>\"` and runs it with child_process.exec when its Search tool runs, so this "
                    f"executes as you without a prompt (CVE-2026-156922; no fixed release yet). Any other tool that "
                    f"interpolates ignore lines into a shell command is exposed the same way. Git itself treats the "
                    f"line as a plain pattern.{more} Sources: {', '.join(SOURCES)}"),
            remediation=("Don't run Continue CLI (`cn`) or any agent's search in this repo until the line is gone. "
                         "Read the line in an editor (it's shortened here), then delete it"
                         + (" and check `git log -p -- " + rel + "` for who added it." if committed else ".")
                         + " Run asca's agent-version check to see whether a vulnerable Continue CLI is installed.")))
    return out


def audit_repo(root: Path, git_dir: Path | None = None, assume_committed: bool = False) -> list[Finding]:
    files, truncated = gitignore_files(root)
    out: list[Finding] = []
    if not files and not truncated:
        return out
    rels = [p.relative_to(root).as_posix() for p in files]
    if git_dir is None and not assume_committed:
        from . import discover
        git_dir = discover.resolve_git_dir(root)
        assume_committed = git_dir is None
    if assume_committed:
        tracked = set(rels)
    else:
        from .repohooks import tracked_paths
        tracked = tracked_paths(git_dir, rels)
    for p, rel in zip(files, rels):
        text = _read(p)
        if text is None or not any(c in text for c in '$`"'):
            continue
        out += audit_file(p, rel, text, rel in tracked)
    if truncated:
        out.append(Finding(
            rule=RULE, category="repo", severity=Severity.INFO,
            title=f"Stopped looking for .gitignore files in {root.name} after {MAX_DIRS} folders or {MAX_FILES} files",
            location=str(root), subject="budget",
            detail=f"Read {len(files)} .gitignore file(s); folders after the budget weren't checked for lines that "
                   f"run as shell commands (CVE-2026-156922).",
            remediation="Run `asca check-repo` on the subfolder you work in to check its .gitignore files."))
    return out
