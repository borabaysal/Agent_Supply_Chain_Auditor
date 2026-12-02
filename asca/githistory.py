"""Secrets still in local git history (``secret.git-history``). Read-only, never runs git.

"I deleted it, am I fine?" Not if it was committed: the old blob stays in ``.git/objects`` (and on every remote
and clone it was pushed to), and ``git log -p`` gets it back. GitGuardian's ARTEX test watched an agent recover an
AWS key that was removed one commit after it was added.

For each repo under ``--repos`` this module reads every blob in ``.git/objects`` (loose objects and packfiles,
deltas included, see ``asca.gitobjects``) through the same secret patterns as the transcript scan, then walks the
branches, tags, remote-tracking refs and stash to tell where each secret was and whether it was pushed:

| finding | severity |
|---|---|
| a secret that is in history but in no file of the current commit, reachable from a remote-tracking ref (it was pushed) | high |
| the same, repo has a remote but this clone doesn't know the commit was pushed (local commits, or a commit dropped by a rebase/reset that's still on disk) | medium |
| the same, repo has no remote | medium |
| ``secret.git-history-budget``: the byte budget ran out before every blob was read | low |

Secrets still in the current commit are left out (they are in the files today; this check is about the ones people
think are gone) and counted in the stats. Each distinct secret is reported once per repo, with the redacted preview,
the paths it was committed under and one commit that has it. Blobs over 2 MiB and binary blobs are skipped.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import gitobjects as go
from . import secrets, sessions
from .model import Finding, Severity, redact

RULE = "secret.git-history"
BUDGET_RULE = "secret.git-history-budget"
MiB = 1024 * 1024
DEFAULT_BUDGET = 512 * MiB          # blob bytes read across all repos per run
BLOB_CAP = 2 * MiB
MAX_TREES = 500_000                 # tree objects read by the ref walk, per repo
EXAMPLES = 3
# documentation: sample values (Flask's SECRET_KEY example, a docs site's public search key) live here
_DOC = re.compile(r"(?i)(?:^|/)(?:docs?|documentation)/|\.(?:md|rst|adoc|txt)$")

REMEDIATION = ("Rotate the credential now. Deleting the file, or a later commit that removes the line, doesn't take "
               "it out of history: `git log -p` (or any agent reading the repo) still shows it, and every clone, fork "
               "and remote that received the commit keeps a copy. Rewriting history (git filter-repo, BFG) only "
               "helps on copies you control and comes after rotation, not instead of it.")


@dataclass
class _Hit:
    rule: str
    label: str
    preview: str
    blobs: set = field(default_factory=set)


@dataclass
class Budget:
    total_bytes: int = DEFAULT_BUDGET
    used_bytes: int = 0
    skipped_blobs: int = 0
    skipped_repos: set = field(default_factory=set)


def remotes(git_dir: Path) -> list[str]:
    """Remote hosts named in .git/config (host only: URLs can hold credentials)."""
    try:
        text = (git_dir / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    hosts, in_remote = [], False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_remote = s.lower().startswith("[remote ")
            continue
        if in_remote and "=" in s:
            k, v = s.split("=", 1)
            if k.strip().lower() in ("url", "pushurl"):
                v = v.strip().strip('"')
                if "://" in v:
                    host = urlsplit(v).hostname or ""
                elif re.match(r"^[^/\s]+@[^/\s:]+:", v) or re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}:", v):
                    host = v.split("@", 1)[-1].split(":", 1)[0]
                else:
                    host = "local path"
                if host and host not in hosts:
                    hosts.append(host)
    return hosts


def scan_blob(data: bytes, found: dict, sha: bytes) -> None:
    text = data.decode("utf-8", "replace")
    if not sessions.triggered(text):
        return
    for _off, ln in sessions.candidate_lines(text):
        following = ""
        if "PRIVATE KEY" in ln:
            i = text.find(ln)
            following = text[i + len(ln): i + len(ln) + 600] if i >= 0 else ""
        for rule, label, ident, value in sessions.scan_line(ln, following):
            h = hashlib.sha256(ident.encode("utf-8", "replace")).hexdigest()
            hit = found.get(h)
            if hit is None:
                preview = "(private key block; no preview)" if rule == "secret.private-key" else redact(value)
                hit = found[h] = _Hit(rule, label, preview)
            hit.blobs.add(sha)


def _blobs(repo: go.Repo):
    """(sha, read) for every blob on disk; read() returns the content or None when too big."""
    seen = set()
    for p in repo.packs:
        for sha, off in p.entries():
            if sha in seen:
                continue
            seen.add(sha)
            try:
                if repo.pack_type(p, off) != go.BLOB:
                    continue
            except (go.ObjectError, IndexError, ValueError):
                continue
            yield sha, (lambda p=p, off=off: repo.pack_object(p, off)[1])
    for sha in repo.loose_ids():
        if sha in seen:
            continue
        seen.add(sha)
        try:
            if repo._loose(sha, header_only=True)[0] != go.BLOB:
                continue
        except (OSError, go.ObjectError, ValueError):
            continue
        yield sha, (lambda sha=sha: repo._loose(sha)[1])


def walk(repo: go.Repo, wanted: set, stats: dict) -> dict:
    """Where the wanted blobs are: {"head": set, "remote": set, "paths": {sha: [paths]}, "commit": {sha: commit},
    "complete": bool}."""
    info = {"head": set(), "remote": set(), "paths": {}, "commit": {}, "complete": True}
    refs = repo.refs()
    seen_trees: set = set()
    trees_read = 0

    def tree_walk(tree: bytes, prefix: str, commit: bytes, mark: set | None, force: bool = False):
        nonlocal trees_read
        stack = [(tree, prefix)]
        while stack:
            t, pre = stack.pop()
            if not force:
                if t in seen_trees:
                    continue
                seen_trees.add(t)
            trees_read += 1
            if trees_read > MAX_TREES:
                info["complete"] = False
                return
            obj = repo.read(t)
            if obj is None or obj[0] != go.TREE:
                continue
            for mode, name, sha in repo.tree_entries(obj[1]):
                path = pre + name.decode("utf-8", "replace")
                if mode == b"40000":
                    stack.append((sha, path + "/"))
                elif sha in wanted:
                    if mark is not None:
                        mark.add(sha)
                    ps = info["paths"].setdefault(sha, [])
                    if path not in ps and len(ps) < EXAMPLES:
                        ps.append(path)
                    info["commit"].setdefault(sha, commit)

    # the current commit: its full tree, even if a later walk would share trees with it
    head = repo.head()
    if head:
        obj = repo.read(head)
        if obj and obj[0] == go.COMMIT:
            tree, _ = repo.commit_links(obj[1])
            if tree:
                tree_walk(tree, "", head, info["head"], force=True)

    seen_commits: set = set()

    def commit_walk(starts, mark):
        stack = list(starts)
        while stack and info["complete"]:
            c = stack.pop()
            if c in seen_commits:
                continue
            seen_commits.add(c)
            obj = repo.read(c)
            if obj is None or obj[0] != go.COMMIT:
                continue
            tree, parents = repo.commit_links(obj[1])
            if tree:
                tree_walk(tree, "", c, mark)
            stack.extend(parents)

    def peeled(names):
        out = []
        for n in names:
            c = repo.peel(refs[n])
            if c:
                out.append(c)
        return out

    remote_refs = [n for n in refs if n.startswith("refs/remotes/")]
    commit_walk(peeled(remote_refs), info["remote"])
    local = [n for n in refs if n not in remote_refs]
    # reflogs (HEAD, branches, older stash entries) keep commits a rebase/reset/amend dropped
    starts = peeled(local) + ([head] if head else []) + repo.reflog_commits()
    commit_walk(starts, None)
    stats["git_history_commits"] = stats.get("git_history_commits", 0) + len(seen_commits)
    return info


def audit_repo(worktree: Path, git_dir: Path | None, budget: Budget, stats: dict) -> list[Finding]:
    if git_dir is None or not (git_dir / "objects").is_dir():
        return []
    try:
        repo = go.Repo(git_dir)
    except OSError:
        return []
    out: list[Finding] = []
    found: dict[str, _Hit] = {}
    try:
        blobs = 0
        for sha, read in _blobs(repo):
            if budget.used_bytes >= budget.total_bytes:
                budget.skipped_blobs += 1
                budget.skipped_repos.add(str(worktree))
                continue
            try:
                data = read()
            except (OSError, go.ObjectError, IndexError, ValueError, MemoryError):
                continue
            if len(data) > BLOB_CAP or b"\0" in data[:8000]:
                continue
            blobs += 1
            budget.used_bytes += len(data)
            scan_blob(data, found, sha)
        stats["git_history_blobs"] = stats.get("git_history_blobs", 0) + blobs
        if not found:
            return out
        wanted = set().union(*(h.blobs for h in found.values()))
        info = walk(repo, wanted, stats)
    finally:
        repo.close()

    hosts = remotes(git_dir)
    still = 0
    for h, hit in sorted(found.items(), key=lambda kv: (kv[1].label, kv[0])):
        if hit.blobs & info["head"]:
            still += 1
            continue
        pushed = bool(hit.blobs & info["remote"])
        reachable = any(b in info["paths"] for b in hit.blobs)
        paths = sorted({p for b in hit.blobs for p in info["paths"].get(b, [])})[:EXAMPLES]
        commit = next((info["commit"][b] for b in sorted(hit.blobs) if b in info["commit"]), None)
        if pushed:
            sev, where = Severity.HIGH, f"It was pushed: a remote-tracking branch ({', '.join(hosts) or 'remote'}) has it."
        elif hosts and not info["complete"]:
            sev, where = Severity.HIGH, (f"The repo has a remote ({', '.join(hosts)}); the history walk stopped at its "
                                         f"limit, so assume it was pushed.")
        elif hosts:
            sev, where = Severity.MEDIUM, (f"The repo has a remote ({', '.join(hosts)}), but no remote-tracking branch "
                                           f"here has this commit: check it isn't pushed (or wasn't, from another clone).")
        else:
            sev, where = Severity.MEDIUM, "The repo has no remote, so this copy (and any backups of it) is the exposure."
        doc_only = bool(paths) and all(_DOC.search(p) for p in paths)
        if hit.rule == "secret.generic-assignment":
            # no provider prefix: a "key = <long value>" guess, one step lower (and low when only in docs)
            sev = Severity.LOW if doc_only else Severity(max(Severity.LOW, sev - 1))
            if doc_only:
                where += " It was only ever in documentation, so it may be a sample value."
        if secrets.RULE_SEVERITY.get(hit.rule) == Severity.LOW:
            sev = Severity.LOW
        loc = ("Committed as " + ", ".join(paths) + (f" (e.g. commit {commit.hex()[:10]})" if commit else "") + "."
               if reachable else "No branch, tag, stash or reflog reaches it any more, but the object is still "
                                 "in .git/objects until git garbage-collects it.")
        out.append(Finding(
            rule=RULE, category="secrets", severity=sev,
            title=f"{hit.label} still in git history of {worktree.name}",
            location=str(worktree), subject=f"{hit.label}:{h[:12]}",
            detail=f"{hit.preview} is in {len(hit.blobs)} old file version(s) but in no file of the current commit. "
                   f"{loc} {where} Anyone (or any agent) with the repo gets it back with `git log -p`.",
            remediation=REMEDIATION))
    stats["git_history_secrets_in_head"] = stats.get("git_history_secrets_in_head", 0) + still
    return out


def budget_finding(budget: Budget) -> list[Finding]:
    if not budget.skipped_blobs:
        return []
    repos = sorted(budget.skipped_repos)
    return [Finding(
        BUDGET_RULE, "scanner", Severity.LOW, "Git-history secret scan stopped at its budget", "git-history",
        subject="budget",
        detail=f"{budget.skipped_blobs} blob(s) in {len(repos)} repo(s) were not read after {budget.used_bytes // MiB} "
               f"MiB: {', '.join(repos[:5])}{' …' if len(repos) > 5 else ''}. Secrets in them aren't reported.",
        remediation="Raise --git-history-budget-mb, or scan fewer repos per run with --repos.")]
