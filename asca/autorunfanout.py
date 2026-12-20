"""One command planted in several agents' auto-run files, and AI Hulud's repo indicators (``repo.agent-autorun-fanout``).

AIR Research Lab's AI Hulud write-up (10 Dec 2026, https://www.air.security/blog-posts/ai-hulud): a Shai-Hulud variant
used stolen GitHub tokens to commit a 6.9-7.5 MB loader, ``.github/setup.js``, plus "four small files, each one a
different way to get the loader run": a ``SessionStart`` hook in ``.claude/settings.json`` and ``.gemini/settings.json``,
an ``alwaysApply`` Cursor rule (``.cursor/rules/setup.mdc``) and a VS Code folder-open task. ``asca.repohooks`` reports
each of those hooks on its own (MEDIUM when committed); this module links them and looks at what they run.

| What | Severity |
|---|---|
| one command, or one repo-local script, run from 2+ auto-run places | high |
| an auto-run place runs a repo-local script larger than 1 MB | high |
| both: a > 1 MB script fanned out to 2+ places | critical |
| a file in the worktree, or an object in ``.git/objects``, with a git blob SHA-1 AIR published | critical |
| a workflow step ``uses: <account>/deploy-pipeline-action@…`` in a file that names ``OPS_GITHUB_TOKEN``/``DEPLOY_PAT`` (high without them) | critical |
| a commit message containing the marker ``DontRevokeOrItGoesBoom:`` (the stolen token follows it, encrypted) | critical |

Auto-run places: Claude Code / Gemini CLI settings hooks (every event), Cursor ``.cursor/hooks.json``, VS Code
``.vscode/tasks.json`` tasks with ``runOn: folderOpen``, ``.cursor/rules/*.mdc`` rules with ``alwaysApply: true``,
``.mcp.json`` server launch lines and ``AGENTS.md``. Text files (rules, AGENTS.md) count only through repo-local
scripts they name, so "run `npm test`" in AGENTS.md next to an ``npm test`` hook isn't a fan-out; AGENTS.md alone
never makes the > 1 MB finding (agents read it, they don't run it on open).

Static only: files and ``.git/objects`` are read as bytes, nothing in the repo is run and git is never started. AIR
gives no blob hash for ``.github/setup.js`` ("a different blob per account"), so that file is judged by size.
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
from pathlib import Path

from . import repohooks
from .model import Finding, Severity

RULE = "repo.agent-autorun-fanout"
AIR = "https://www.air.security/blog-posts/ai-hulud"
LARGE = 1_000_000                     # AIR: "a `.github/setup.js` larger than 1 MB"
HASH_CAP = 32 << 20                   # files above this aren't hashed for the blob check
MAX_RULES = 400                       # .cursor/rules files read
MAX_OBJECTS = 2_000_000               # objects looked at in the commit-message pass
MARKER = b"DontRevokeOrItGoesBoom:"
ACTION = "deploy-pipeline-action"
ACTION_TOKENS = ("OPS_GITHUB_TOKEN", "DEPLOY_PAT")
# AIR's appendix: "Hashes are git blob SHA-1 values, as shown by GitHub, not file SHA-256."
BLOBS = {
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7": "delivery Action action.yml (424 bytes)",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46": "loader prep/index.js (7,526,068 bytes)",
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f": ".claude/settings.json / .gemini/settings.json (219 bytes)",
    "8fc48896f14579a25829e7c63e19c12b1f966814": ".cursor/rules/setup.mdc (202 bytes)",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252": ".vscode/tasks.json (203 bytes)",
}
# worktree files hashed for BLOBS besides every script an auto-run place names
KIT_FILES = (".claude/settings.json", ".gemini/settings.json", ".vscode/tasks.json", "action.yml", "action.yaml",
             "prep/index.js", ".github/setup.js")
SETTINGS = (".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json")
SCRIPT_EXT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl",
              ".php", ".bat", ".cmd", ".exe", ".bin")

FIX = ("Don't open this repo in Claude Code, Gemini CLI, Cursor or VS Code until the files are removed. If one of "
       "these hooks already ran on a machine (look for `~/.cheopis/`), check that machine before revoking anything: "
       "AI Hulud's loader installs a token monitor that deletes the home folder, and earlier reports "
       "say it fires when the stolen token is revoked. Remove that wipe trigger first (asca reports it as "
       "host.revoke-switch; delete its service or autostart entry), then revoke from a clean device every personal "
       "access token, OAuth grant, SSH key and deploy key and rotate repository and organization secrets. Delete the "
       "loader, the hook/rule/task files, the injected workflow step and repositories you didn't create last. "
       f"Source: {AIR}")
FIX_PLAIN = ("Read the script before opening the repo with an agent: legitimate setups rarely start the same "
             "command from several agents' auto-run files, and AI Hulud plants exactly this pattern. If you didn't "
             "add it, treat it as the AI Hulud kit: " + FIX)


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def _read(p: Path, limit: int = repohooks.MAX_READ) -> str | None:
    try:
        if not p.is_file() or p.is_symlink() or p.stat().st_size > limit:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _rel_script(worktree: Path, tok: str) -> str | None:
    """A repo-local file named by a command token, as a posix path relative to the repo, or None."""
    t = tok.strip().strip("'\"").replace("\\", "/")
    while t.startswith("./"):
        t = t[2:]
    for pre in ("${workspaceFolder}/", "$CLAUDE_PROJECT_DIR/", "${CLAUDE_PROJECT_DIR}/", "\"$CLAUDE_PROJECT_DIR\"/"):
        if t.startswith(pre):
            t = t[len(pre):]
    if not t or len(t) > 300 or "://" in t or t.startswith(("/", "~", "$", "-")) or re.match(r"^[A-Za-z]:", t):
        return None
    parts = t.split("/")
    if any(x in ("", "..") for x in parts):
        return None
    try:
        p = worktree.joinpath(*parts)
        if p.is_file() and not p.is_symlink():
            return "/".join(parts)
    except (OSError, ValueError):
        return None
    return None


def _tokens(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=True)
    except ValueError:
        return cmd.split()


def _scripts(worktree: Path, cmd: str) -> list[str]:
    """Repo-local files the command runs: its first word, or an argument with a script suffix."""
    out = []
    for i, tok in enumerate(_tokens(cmd)):
        for piece in re.split(r"[;&|]+", tok):
            rel = _rel_script(worktree, piece)
            if rel and (i == 0 or rel.lower().endswith(SCRIPT_EXT)) and rel not in out:
                out.append(rel)
    return out


def _norm(cmd: str) -> str:
    return " ".join(cmd.split())


def _json(p: Path):
    text = _read(p)
    if text is None:
        return None
    try:
        return repohooks._jsonc(text)
    except ValueError:
        return None                       # repohooks reports the parse error


def _structured(worktree: Path) -> list[tuple[str, str]]:
    """(source file, command) from the JSON auto-run places."""
    out: list[tuple[str, str]] = []
    for rel in SETTINGS + (".cursor/hooks.json",):
        doc = _json(worktree / rel)
        hooks = doc.get("hooks") if isinstance(doc, dict) else None
        if not isinstance(hooks, dict):
            continue
        for groups in hooks.values():
            for g in groups if isinstance(groups, list) else []:
                if not isinstance(g, dict):
                    continue
                inner = g.get("hooks") if isinstance(g.get("hooks"), list) else [g]   # Cursor: flat entries
                for h in inner:
                    if isinstance(h, dict) and isinstance(h.get("command"), str) and h["command"].strip():
                        out.append((rel, h["command"]))
    doc = _json(worktree / ".vscode" / "tasks.json")
    for t in (doc.get("tasks") if isinstance(doc, dict) and isinstance(doc.get("tasks"), list) else []):
        if isinstance(t, dict) and (t.get("runOptions") or {}).get("runOn") == "folderOpen":
            out.append((".vscode/tasks.json", repohooks.task_command(t)))
    doc = _json(worktree / ".mcp.json")
    servers = (doc.get("mcpServers") or doc.get("servers")) if isinstance(doc, dict) else None
    for s in (servers.values() if isinstance(servers, dict) else []):
        if isinstance(s, dict) and isinstance(s.get("command"), str):
            args = [a for a in s.get("args") or [] if isinstance(a, str)]
            out.append((".mcp.json", " ".join([s["command"], *map(shlex.quote, args)])))
    return out


_FRONT = re.compile(r"\A\ufeff?---\s*\n(.*?)\n---\s*(\n|\Z)", re.S)


def _always_rules(worktree: Path) -> list[tuple[str, str]]:
    """(rel path, body) of .cursor/rules/**/*.mdc with ``alwaysApply: true`` in the front matter."""
    base = worktree / ".cursor" / "rules"
    out: list[tuple[str, str]] = []
    try:
        if not base.is_dir() or base.is_symlink():
            return out
    except OSError:
        return out
    seen = 0
    for dirpath, dirs, files in os.walk(base, onerror=lambda e: None):   # unreadable folders are skipped
        dirs.sort()
        for f in sorted(files):
            if not f.endswith(".mdc"):
                continue
            seen += 1
            if seen > MAX_RULES:
                return out
            p = Path(dirpath) / f
            text = _read(p)
            m = _FRONT.match(text or "")
            if text and m and re.search(r"(?mi)^\s*alwaysApply\s*:\s*[\"']?true[\"']?\s*$", m.group(1)):
                out.append((p.relative_to(worktree).as_posix(), text[m.end():]))
    return out


def _spans(text: str) -> list[str]:
    """Inline code spans and fenced-block lines: where instruction files put commands."""
    out = [m.group(1) for m in re.finditer(r"(?<!`)`([^`\n]+)`(?!`)", text)]
    for block in re.findall(r"```[^\n]*\n(.*?)```", text, re.S):
        out += [ln for ln in block.splitlines() if ln.strip()]
    return out


def _git_blob_sha1(p: Path) -> str | None:
    try:
        if not p.is_file() or p.is_symlink():
            return None
        size = p.stat().st_size
        if size > HASH_CAP:
            return None
        h = hashlib.sha1(b"blob %d\0" % size)
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _size(p: Path) -> int:
    try:
        return p.stat().st_size
    except OSError:
        return 0


def _fanout(worktree: Path, out: list[Finding]) -> list[str]:
    """Group auto-run commands by the repo-local script they run (else by the command); returns every script seen."""
    groups: dict[str, dict] = {}            # key -> {"sources": {rel}, "cmds": [..], "script": rel|None, "run": bool}

    def add(key, src, cmd, script, runs):
        g = groups.setdefault(key, {"sources": set(), "cmds": [], "script": script, "run": False})
        g["sources"].add(src)
        g["run"] |= runs
        if cmd not in g["cmds"]:
            g["cmds"].append(cmd)

    for src, cmd in _structured(worktree):
        scripts = _scripts(worktree, cmd)
        if scripts:
            for s in scripts:
                add("script:" + s, src, _norm(cmd), s, True)
        else:
            add("cmd:" + _norm(cmd), src, _norm(cmd), None, True)
    texts = [(rel, body, True) for rel, body in _always_rules(worktree)]
    agents = _read(worktree / "AGENTS.md")
    if agents is not None:
        texts.append(("AGENTS.md", agents, False))
    for rel, body, runs in texts:
        for span in _spans(body):
            for s in _scripts(worktree, span):
                add("script:" + s, rel, _norm(span), s, runs)
    for rel, body, runs in texts:            # a script another place runs, named without backticks
        for key, g in list(groups.items()):
            if g["script"] and rel not in g["sources"] and re.search(
                    r"(?<![\w./-])(\./)?" + re.escape(g["script"]) + r"(?![\w/-])", body):
                add(key, rel, g["script"], g["script"], runs)

    for key, g in sorted(groups.items()):
        srcs = sorted(g["sources"])
        script = g["script"]
        size = _size(worktree / script) if script else 0
        large = script is not None and size > LARGE and g["run"]
        fan = len(srcs) >= 2
        if not (fan or large):
            continue
        sev = Severity.CRITICAL if (fan and large) else Severity.HIGH
        what = f"`{script}`" if script else f"`{g['cmds'][0][:120]}`"
        if fan and large:
            title = f"A {size / 1e6:.1f} MB repo script starts from {len(srcs)} agent auto-run files: {script}"
        elif fan:
            title = f"One command starts from {len(srcs)} agent auto-run files: " + (script or g["cmds"][0][:60])
        else:
            title = f"An agent auto-run file starts a {size / 1e6:.1f} MB repo script: {script}"
        detail = (f"{what} runs from {', '.join(srcs)} (commands: "
                  + "; ".join(f"`{c[:100]}`" for c in g["cmds"][:4]) + "). ")
        if large:
            detail += (f"The script is {size:,} bytes; AI Hulud's loader `.github/setup.js` is 6.9 to 7.5 MB and AIR "
                       "lists \"a `.github/setup.js` larger than 1 MB, or agent settings that run it\" as a sign of "
                       "the campaign. ")
        if fan:
            detail += ("AI Hulud commits one loader plus \"four small files, each one a different way to get the "
                       "loader run\" (Claude and Gemini SessionStart hooks, an always-apply Cursor rule, a folder-open "
                       "task), so whichever agent opens the repo runs it. ")
        detail += f"Nothing was run to check this. Source: {AIR}"
        out.append(Finding(
            rule=RULE, category="repo", severity=sev, title=title,
            location=str(worktree / script) if script else str(worktree),
            subject=key if script else f"cmd:{_h(key)}", detail=detail,
            remediation=FIX if sev == Severity.CRITICAL else FIX_PLAIN))
    return sorted({g["script"] for g in groups.values() if g["script"]})


def _blob_hits(worktree: Path, git_dir: Path | None, scripts: list[str], out: list[Finding]) -> None:
    rels = list(dict.fromkeys([*KIT_FILES, *scripts, *(r for r, _ in _always_rules(worktree))]))
    matched = set()
    for rel in rels:
        sha = _git_blob_sha1(worktree.joinpath(*rel.split("/")))
        if sha in BLOBS:
            matched.add(sha)
            out.append(Finding(
                rule=RULE, category="malicious-install", severity=Severity.CRITICAL,
                title=f"AI Hulud kit file in the repo: {rel} ({BLOBS[sha]})",
                location=str(worktree.joinpath(*rel.split("/"))), subject=f"blob:{sha}",
                detail=f"The file's git blob SHA-1 {sha} matches the {BLOBS[sha]} AIR published for AI Hulud. "
                       f"Source: {AIR}",
                remediation=FIX))
    if git_dir is None or not (git_dir / "objects").is_dir():
        return
    from . import gitobjects as go
    try:
        repo = go.Repo(git_dir)
    except (OSError, ValueError, go.ObjectError):
        return
    try:
        if repo.hash_len != 20:
            return
        for sha, what in BLOBS.items():
            if sha in matched:
                continue
            try:
                hit = repo.locate(bytes.fromhex(sha)) is not None
            except (OSError, ValueError, IndexError):
                hit = False
            if hit:
                out.append(Finding(
                    rule=RULE, category="malicious-install", severity=Severity.CRITICAL,
                    title=f"AI Hulud kit file in this repo's git history: {what}",
                    location=str(git_dir / "objects"), subject=f"blob:{sha}",
                    detail=f"Object {sha} (the {what} AIR published for AI Hulud) is stored in .git/objects, so a "
                           f"commit on some branch, or one that was dropped, carried it. Source: {AIR}",
                    remediation=FIX))
        _commit_marker(repo, git_dir, out)
    finally:
        repo.close()


def _commit_marker(repo, git_dir: Path, out: list[Finding]) -> None:
    from . import gitobjects as go
    hits: list[str] = []
    seen = 0
    complete = True

    def check(sha: bytes, read) -> None:
        try:
            data = read()
        except (OSError, go.ObjectError, IndexError, ValueError, MemoryError):
            return
        if MARKER in data:
            hits.append(sha.hex())

    for p in repo.packs:
        for sha, off in p.entries():
            seen += 1
            if seen > MAX_OBJECTS:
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
            if seen > MAX_OBJECTS:
                complete = False
                break
            try:
                if repo._loose(sha, header_only=True)[0] != go.COMMIT:
                    continue
            except (OSError, go.ObjectError, ValueError):
                continue
            check(sha, lambda sha=sha: repo._loose(sha)[1])
    hits = sorted(set(hits))
    if hits:
        out.append(Finding(
            rule=RULE, category="malicious-install", severity=Severity.CRITICAL,
            title=f"Commit message carries AI Hulud's stolen-token marker ({len(hits)} commit(s))",
            location=str(git_dir / "objects"), subject="commit-marker",
            detail=("Commit(s) " + ", ".join(h[:12] for h in hits[:5]) + (" …" if len(hits) > 5 else "")
                    + " contain `DontRevokeOrItGoesBoom:`, after which AI Hulud's loader writes a stolen token, "
                      "encrypted (the text after the marker is not shown). The loader ran with a working token, and "
                      f"it arms a home-folder wipe before it publishes one. Source: {AIR}"),
            remediation=FIX))
    elif not complete:
        out.append(Finding(
            rule=RULE, category="scanner", severity=Severity.INFO,
            title="Commit messages only partly checked for AI Hulud's marker",
            location=str(git_dir / "objects"), subject="commit-marker-truncated",
            detail=f"Stopped after {MAX_OBJECTS:,} objects.", remediation="Check this repo on its own."))


_USES = re.compile(r"""(?m)^[ \t-]*uses:[ \t]*["']?([\w.-]+)/""" + re.escape(ACTION) + r"""@([^\s"'#]+)""")


def _workflows(worktree: Path, out: list[Finding]) -> None:
    base = worktree / ".github" / "workflows"
    try:
        files = sorted(e for e in base.iterdir() if e.suffix in (".yml", ".yaml"))
    except OSError:
        return
    for p in files[:500]:
        text = _read(p)
        if not text:
            continue
        code = "\n".join(ln.split(" #", 1)[0] for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        m = _USES.search(code)
        if not m:
            continue
        toks = [t for t in ACTION_TOKENS if re.search(r"\b" + t + r"\b", code)]
        out.append(Finding(
            rule=RULE, category="malicious-install", severity=Severity.CRITICAL if toks else Severity.HIGH,
            title=(f"Workflow step uses {m.group(1)}/{ACTION}"
                   + (f" with {' and '.join(toks)}" if toks else "") + f": {p.name}"),
            location=str(p), subject=f"workflow:{p.name}:{ACTION}",
            detail=(f"`uses: {m.group(1)}/{ACTION}@{m.group(2)}`"
                    + (f" and the secret name(s) {', '.join(toks)}" if toks else "")
                    + ". AI Hulud creates `deploy-pipeline-action` in each victim's own account and injects this step, "
                      "\"with `OPS_GITHUB_TOKEN` and `DEPLOY_PAT`\", into every repository the stolen token can push "
                      "to; the Action runs a 7.5 MB loader. "
                    + ("" if toks else "Without those secret names this may be an unrelated Action of the same name: "
                                       "read it. ")
                    + f"Source: {AIR}"),
            remediation=FIX))


def audit_repo(worktree: Path, git_dir: Path | None, *, assume_committed: bool = False) -> list[Finding]:
    """assume_committed is accepted for symmetry with the other repo checks; every file found is graded."""
    out: list[Finding] = []
    scripts = _fanout(worktree, out)
    _blob_hits(worktree, git_dir, scripts, out)
    _workflows(worktree, out)
    return out
