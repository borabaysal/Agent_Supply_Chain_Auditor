"""``command:`` links in commit metadata (``repo.commit-command-link``; ``--no-commit-command-links`` to skip).

CVE-2026-156671 (AISLE CNA, CVSS 3.1 8.8 / 4.0 8.6): Cursor through 3.35.11 renders a commit's **author name, author
email and message** as Markdown in the Git blame, timeline and source-control graph hovers with ``isTrusted = true``,
so a ``command:`` link in one of those fields runs an editor command on one click, with no prompt. Editor commands
drive the integrated terminal (the record's example is ``workbench.action.terminal.sendSequence``), which makes it
arbitrary command execution. The code is VS Code's (``extensions/git/src/historyProvider.ts``,
``getHistoryItemHover``): the author name goes into ``[**<name>**](mailto:<email> "...")`` and the message is
appended as Markdown; VS Code fixed it in 1.106 by trusting only the hover's own commands (microsoft/vscode
bc01289e90a7, PR #271530). AISLE found the same bug in Google Antigravity. The committer isn't shown by that hover.

What is read: every commit object in ``.git/objects`` (loose and packed, deltas resolved), as bytes, with asca's own
reader (``asca.gitobjects``); git is never run. The pass looks at most ``MAX_OBJECTS`` objects per repo (the same limit
as the AI Hulud commit-marker pass) and reports the number of commits it read. Commits on any branch, in reflogs or
dropped but not yet garbage-collected are all read; which branch holds them isn't checked.

A field counts when it holds a ``command:`` URI in a shape the Markdown renderer turns into a link: an inline link
target (``](command:`` or ``](<command:``), an autolink (``<command:...>``) or, in the message, a reference definition
(``[x]: command:...``), after decoding HTML character references and backslash escapes as Markdown does.

| Finding | Severity |
|---|---|
| a link to a terminal command (``workbench.action.terminal.*``) or ``runCommands`` (which can call it) in the author name, email or message | critical |
| a link to any other command in those fields | high |
| an HTML ``href="command:..."`` in those fields, or any of the above only in the committer | medium |

The finding names the commits (12-character ids), the field and the command id; the link's arguments (the payload)
aren't shown.
"""
from __future__ import annotations

import hashlib
import html
import re
from pathlib import Path

from .model import Finding, Severity

RULE = "repo.commit-command-link"
MAX_OBJECTS = 2_000_000          # objects looked at per repo (asca.autorunfanout.MAX_OBJECTS, the same pass shape)
MAX_COMMIT = 1024 * 1024         # bytes of one commit object that are looked at
SHOW = 5
SOURCES = ("https://www.cve.org/CVERecord?id=CVE-2026-156671",
           "https://github.com/microsoft/vscode/pull/271530")

_CMD = r"command:([A-Za-z_$][\w.$-]*)"
_SHAPES = [
    ("Markdown link", re.compile(r"(?i)\]\(\s*<?\s*" + _CMD)),
    ("autolink", re.compile(r"(?i)<" + _CMD)),
]
_REFDEF = ("reference link", re.compile(r"(?im)^[ \t]{0,3}\[[^\]\n]+\]:[ \t]*<?" + _CMD))
_HREF = ("HTML href", re.compile(r"""(?i)href\s*=\s*["']?\s*""" + _CMD))
_PRE = re.compile(rb"(?i)command(?::|&#0*58;?|&#x0*3a;?|&colon;|\\:)")      # cheap byte test before parsing
_ESC = re.compile(r"\\([!-/:-@\[-`{-~])")                                 # Markdown backslash escapes
_IDENT = re.compile(r"^(.*)<([^<>]*)>\s+-?\d+\s+[+-]\d{4}\s*$")


def _norm(text: str) -> str:
    return html.unescape(_ESC.sub(r"\1", text))


def _is_terminal(cmd: str) -> bool:
    c = cmd.lower()
    return c.startswith("workbench.action.terminal.") or c == "runcommands"


def parse_commit(data: bytes) -> dict:
    """{"author": str, "committer": str, "message": str} from a raw commit object (multi-line headers skipped)."""
    head, _, msg = data.partition(b"\n\n")
    out = {"author": "", "committer": "", "message": msg.decode("utf-8", "replace")}
    for line in head.split(b"\n"):
        if line.startswith(b"author "):
            out["author"] = line[7:].decode("utf-8", "replace")
        elif line.startswith(b"committer "):
            out["committer"] = line[10:].decode("utf-8", "replace")
    return out


def links(text: str, *, message: bool) -> list[tuple[str, str]]:
    """[(shape, command id)] of ``command:`` links in one field."""
    t = _norm(text)
    shapes = _SHAPES + ([_REFDEF] if message else []) + [_HREF]
    out = []
    for name, rx in shapes:
        for m in rx.finditer(t):
            out.append((name, m.group(1)))
    return out


def scan_commit(data: bytes) -> list[dict]:
    """[{field, shape, command, severity}] for one commit object."""
    if not _PRE.search(data[:MAX_COMMIT]):
        return []
    c = parse_commit(data[:MAX_COMMIT])
    hits = []
    fields = [("message", c["message"], True), ("committer", c["committer"], False)]
    m = _IDENT.match(c["author"])
    if m:
        fields[:0] = [("author name", m.group(1), False), ("author email", m.group(2), False)]
    else:
        fields[:0] = [("author", c["author"], False)]
    for field, text, is_msg in fields:
        for shape, cmd in links(text, message=is_msg):
            if shape == "HTML href" or field == "committer":
                sev = Severity.MEDIUM
            elif _is_terminal(cmd):
                sev = Severity.CRITICAL
            else:
                sev = Severity.HIGH
            hits.append({"field": field, "shape": shape, "command": cmd[:80], "severity": sev})
    return hits


def scan_repo(git_dir: Path, *, max_objects: int = MAX_OBJECTS) -> tuple[dict, int, bool]:
    """({commit id hex: [hits]}, commits read, complete)."""
    from . import gitobjects as go
    found: dict[str, list[dict]] = {}
    commits, seen, complete = 0, 0, True
    repo = go.Repo(git_dir)
    try:
        def check(sha: bytes, read) -> None:
            nonlocal commits
            try:
                data = read()
            except (OSError, go.ObjectError, IndexError, ValueError, MemoryError):
                return
            commits += 1
            hits = scan_commit(data)
            if hits:
                found[sha.hex()] = hits

        for p in repo.packs:
            for sha, off in p.entries():
                seen += 1
                if seen > max_objects:
                    complete = False
                    break
                try:
                    if repo.pack_type(p, off) != go.COMMIT:
                        continue
                except (go.ObjectError, IndexError, ValueError, OSError):
                    continue
                check(sha, lambda p=p, off=off: repo.pack_object(p, off)[1])
            if not complete:
                break
        if complete:
            for sha in repo.loose_ids():
                seen += 1
                if seen > max_objects:
                    complete = False
                    break
                try:
                    if repo._loose(sha, header_only=True)[0] != go.COMMIT:
                        continue
                except (OSError, go.ObjectError, ValueError):
                    continue
                check(sha, lambda sha=sha: repo._loose(sha)[1])
    finally:
        repo.close()
    return found, commits, complete


FIX = ("Don't hover or click commit details (Git blame, timeline, source-control graph) of this repo in Cursor 3.35.11 "
       "or older, VS Code older than 1.106 or Google Antigravity until you've updated them, and don't let an agent "
       "act on these commit messages. Update Cursor past 3.35.11 (Cursor hasn't published the fixed release) and VS "
       "Code to 1.106 or later. If the repo is yours, find who pushed these commits: no legitimate author name, "
       "email or message needs a command: link.")


def audit_repo(worktree: Path, git_dir: Path | None, stats: dict | None = None, *,
               max_objects: int = MAX_OBJECTS) -> list[Finding]:
    if git_dir is None or not (Path(git_dir) / "objects").is_dir():
        return []
    try:
        found, commits, complete = scan_repo(Path(git_dir), max_objects=max_objects)
    except (ValueError,) as exc:          # unreadable object format: nothing to report on
        if stats is not None:
            stats.setdefault("commit_link_errors", []).append(f"{worktree}: {exc}")
        return []
    if stats is not None:
        stats["commit_link_commits"] = stats.get("commit_link_commits", 0) + commits
    where = str(Path(git_dir) / "objects")
    out: list[Finding] = []
    if found:
        every = [(sha, h) for sha in sorted(found) for h in found[sha]]
        worst = max(h["severity"] for _, h in every)
        shown = []
        for sha in sorted(found, key=lambda s: (-int(max(h["severity"] for h in found[s])), s))[:SHOW]:
            parts = sorted({f"{h['field']}: {h['shape']} to `{h['command']}`" for h in found[sha]})
            shown.append(f"{sha[:12]} ({'; '.join(parts)})")
        more = f" … and {len(found) - SHOW} more" if len(found) > SHOW else ""
        key = hashlib.sha256(",".join(sorted(found)).encode()).hexdigest()[:8]
        out.append(Finding(
            rule=RULE, category="malicious-install", severity=worst,
            title=f"{len(found)} commit(s) carry command: links that editor Git hovers run on one click",
            location=where, subject=f"commit-command-link:{key}",
            detail=("Commit(s) " + ", ".join(shown) + more + ". Cursor through 3.35.11 (CVE-2026-156671), VS Code "
                    "before 1.106 and Google Antigravity render a commit's author name, email and message as trusted "
                    "Markdown in the Git blame, timeline and graph hovers, so clicking such a link runs that editor "
                    "command without a prompt; terminal commands make that arbitrary command execution. The "
                    "committer isn't shown by that hover (graded medium). Link arguments aren't shown. "
                    f"{commits:,} commit(s) read from .git/objects (git wasn't run); branch membership isn't "
                    f"checked. Sources: {', '.join(SOURCES)}"),
            remediation=FIX))
    if not complete:
        out.append(Finding(
            rule=RULE, category="scanner", severity=Severity.INFO,
            title="Commit metadata only partly checked for command: links", location=where,
            subject="commit-command-link-truncated",
            detail=f"Stopped after {max_objects:,} objects ({commits:,} commits read).",
            remediation="Check this repo on its own with `asca check-repo <path>`."))
    return out
