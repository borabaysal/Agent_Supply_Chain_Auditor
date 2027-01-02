"""Skills from registries Hermes retired, and revoked skills in any agent's skill folder.

Hermes v1.1.0 (NousResearch/hermes-agent PRs #175162, #175226, merged 23 Dec 2026) stopped sourcing skills from
skills.sh and ClawHub: installed copies stay on disk, and ``hermes skills check``/``update`` answer
``source_unsearched`` ("Hermes no longer sources skills from skills.sh. Existing installed copies are left
unchanged.") instead of updating them. The same release (PR #175314) added a reviewed list of skills Hermes refuses to
install, update or load (``hermes_cli/data/revoked-skills.json``, also published online and saved to
``<HERMES_HOME>/cache/revoked-skills.json``). A revoked skill's files are kept, and the list protects Hermes only: the
same skill in ``~/.claude/skills``, ``~/.cursor/skills`` or ``~/.agents/skills`` still loads in those agents.

Rules
- ``skill.retired-source`` (low; medium when the install has code files): a Hermes Skills Hub lock entry (home and
  every profile) whose ``source`` Hermes no longer sources from. Matched exactly like Hermes'
  ``unsearched_source_notice``: ``skills.sh``/``skills-sh``/``skils.sh``/``skils-sh`` and ``clawhub``.
- ``skill.revoked`` (high): a skill matching the revoked list by an identity Hermes itself uses (a GitHub repository
  ``owner/repo``, or the Skills Guard content hash ``sha256:<16 hex>``), read from something on disk that records
  where the skill came from: a Hermes lock record (Hermes' own ``match_installed`` logic, ported), the skills CLI's
  lock (``~/.agents/.skill-lock.json``, ``$XDG_STATE_HOME/skills/.skill-lock.json``) plus a folder of that name in an
  agent's skill folder, the git remote of a skill checked out with git, or the hash of the files themselves.
- ``skill.revoked-name`` (low): only the folder or front-matter name equals a listed repository's name. Hermes never
  matches on a name (names are reused), so this is a pointer to look, not a verdict, and it is dropped when a lock
  record or git remote shows the skill came from a different repository.

The list: asca ships a snapshot (``asca/data/hermes_revoked_skills.json``, MIT, Copyright (c) 2025 Nous Research;
``scripts/refresh_revoked_skills.py``) and also reads the copy the installed Hermes ships and the saved online copies
in the Hermes home and its profiles, so a newer Hermes list wins without an asca release. Nothing is fetched.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import fsutil
from .model import Finding, Severity

SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "hermes_revoked_skills.json"
PR_RETIRE = "https://github.com/NousResearch/hermes-agent/pull/175162"
PR_SEARCH = "https://github.com/NousResearch/hermes-agent/pull/175226"
PR_REVOKE = "https://github.com/NousResearch/hermes-agent/pull/175314"
FIRST_WITH_LIST = (1, 1, 0)          # the three PRs are in v1.1.0 and not in v1.0.6 (GitHub compare API)

# tools/skills_hub_search.py _UNSEARCHED_REGISTRIES + SkillsShSource._ID_PREFIX_ALIASES (Hermes 1.1.2)
RETIRED_SOURCES = {"skills.sh": "skills.sh", "skills-sh": "skills.sh", "skils.sh": "skills.sh",
                   "skils-sh": "skills.sh", "clawhub": "ClawHub"}

# tools/skill_revocation.py (PR #175314; unchanged in the Hermes 1.1.2 install)
_REPO_RE = re.compile(r"[a-z0-9][a-z0-9-]*/[a-z0-9._-]+")
_HASH_RE = re.compile(r"sha256:[0-9a-f]{16}")
_REPO_HOSTS = {"github.com": "", "raw.githubusercontent.com": "", "codeload.github.com": "", "skills.sh": "",
               "api.github.com": "repos", "cdn.jsdelivr.net": "gh"}
_SKILLS_SH_PREFIXES = ("skills-sh/", "skills.sh/", "skils-sh/", "skils.sh/")
_REGISTRY_PREFIXES = ("official/", "clawhub/", "lobehub/", "browse-sh/", "@")
_REPO_METADATA = ("source_url", "repo_url", "upstream_repo")

CODE_SUFFIXES = {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
                 ".rb", ".pl", ".php", ".go", ".rs", ".exe", ".dll", ".so", ".dylib", ".jar"}
AGENT_NAMES = {"hermes": "Hermes", "openclaw": "OpenClaw", "claude": "Claude Code", "codex": "Codex",
               "generic": "agents sharing ~/.agents/skills (Codex, Cursor, OpenCode, Windsurf, Pi)", "cursor": "Cursor",
               "cline": "Cline", "opencode": "OpenCode", "windsurf": "Windsurf/Devin", "pi": "Pi"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".hub", ".archive", ".curator_backups",
             "quarantine", ".locks", "index-cache", ".scan-cache"}
MAX_SKILLS = 5000
MAX_HASH_BYTES = 64 << 20


# ------------------------------------------------------------------ the list
def parse_row(row) -> dict | None:
    """Hermes' ``_parse_row``: lower-cased ``repo`` (owner/repo) and ``hash`` (sha256:<16 hex>); a row with neither
    is ignored."""
    if not isinstance(row, dict):
        return None
    repo, digest = (str(row.get(k) or "").strip().lower() for k in ("repo", "hash"))
    repo = repo if _REPO_RE.fullmatch(repo) else ""
    digest = digest if _HASH_RE.fullmatch(digest) else ""
    if not (repo or digest):
        return None
    action = row.get("action")
    return {"repo": repo, "hash": digest, "reason": str(row.get("reason") or ""), "date": str(row.get("date") or ""),
            "action": action.strip() if isinstance(action, str) else ""}


def read_list(path: Path) -> list[dict] | None:
    """Rows of a revoked-skills file (``{"revoked": [...]}``), or None when it's missing or unreadable."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    rows = doc.get("revoked") if isinstance(doc, dict) else None
    return [r for r in map(parse_row, rows) if r] if isinstance(rows, list) else None


def list_files(hermes_home: Path | None, install: Path | None, snapshot: Path | None = None) -> list[tuple[str, Path]]:
    """(label, path) of every copy of the list to read: asca's snapshot, the installed Hermes' shipped file, and the
    saved online copies of the Hermes home and each profile."""
    out = [("asca snapshot", Path(snapshot or SNAPSHOT_PATH))]
    if install:
        out.append(("installed Hermes", Path(install) / "hermes_cli" / "data" / "revoked-skills.json"))
    if hermes_home:
        out.append(("Hermes saved copy", Path(hermes_home) / "cache" / "revoked-skills.json"))
        for prof in _profiles(Path(hermes_home)):
            out.append((f"profile {prof.name} saved copy", prof / "cache" / "revoked-skills.json"))
    return out


def load_entries(files: list[tuple[str, Path]]) -> tuple[list[dict], list[str]]:
    entries: dict[tuple[str, str], dict] = {}
    used = []
    for label, p in files:
        rows = read_list(p)
        if rows is None:
            continue
        used.append(label)
        for r in rows:
            key = (r["repo"], r["hash"])
            if key not in entries or (r["action"] and not entries[key]["action"]):   # Hermes: the one that warns wins
                entries[key] = r
    return list(entries.values()), used


# ------------------------------------------------------------------ identities (ported from Hermes)
def url_repos(url: str) -> set[str]:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".").removeprefix("www.")
    except ValueError:
        return set()
    path = [p for p in posixpath.normpath(unquote(parts.path).lower()).split("/") if p]
    if host.endswith(".github.io"):
        return {f"{host.removesuffix('.github.io')}/{name}" for name in (host, *path[:1])}
    if host not in _REPO_HOSTS:
        return set()
    if required := _REPO_HOSTS[host]:
        if path[:1] != [required]:
            return set()
        path = path[1:]
    owner_repo = path[:2]
    if host == "cdn.jsdelivr.net" and len(owner_repo) == 2:
        owner_repo[1] = owner_repo[1].partition("@")[0]
    return {"/".join(owner_repo)}


def source_repos(identifier: str, source: str = "", metadata: dict | None = None) -> set[str]:
    """Hermes' ``skill_revocation.source_repos``: every GitHub ``owner/repo`` a hub identifier and its install
    metadata name. Empty for a registry skill (ClawHub, LobeHub) that names none."""
    source = source.strip().lower()
    texts = [str((metadata or {}).get(k) or "").strip().lower() for k in _REPO_METADATA]
    text = identifier.strip().lower().removeprefix("well-known:")
    for prefix in _SKILLS_SH_PREFIXES:
        text = text.removeprefix(prefix)
    if source == "github" or f"{source}/" not in _REGISTRY_PREFIXES and not text.startswith(_REGISTRY_PREFIXES):
        texts.append(text)
    found: set[str] = set()
    for t in texts:
        found |= url_repos(t) if "://" in t else {"/".join([p for p in t.split("/") if p][:2])}
    return {r.removesuffix(".git") for r in found if _REPO_RE.fullmatch(r.removesuffix(".git"))}


def git_url_repos(url: str) -> set[str]:
    """owner/repo from a git remote or skills-CLI source: https/ssh URLs, ``git@github.com:o/r.git``, bare ``o/r``."""
    u = url.strip().lower()
    m = re.fullmatch(r"[a-z0-9._-]+@([a-z0-9.-]+):/?(.+)", u)
    if m:                                  # scp-like ssh: git@github.com:owner/repo.git
        if m.group(1) != "github.com":
            return set()
        u = "https://github.com/" + m.group(2)
    elif "://" not in u:
        parts = [p for p in u.split("/") if p]
        u = "https://github.com/" + "/".join(parts[:2]) if len(parts) == 2 else ""
    repos = {r.removesuffix(".git") for r in url_repos(u)} if u else set()
    return {r for r in repos if _REPO_RE.fullmatch(r)}


def match(entries: list[dict], repos: set[str], content_hash: str = "") -> dict | None:
    digest = content_hash.strip().lower()
    hits = [e for e in entries if (e["repo"] and e["repo"] in repos) or (digest and e["hash"] == digest)]
    return max(hits, key=lambda e: bool(e["action"]), default=None)


def content_hash(path: Path, budget: list[int] | None = None) -> str:
    """Hermes' ``skills_guard.content_hash``: ``sha256:`` + the first 16 hex of the digest over (posix relative path,
    NUL, bytes), ordered by the path string. "" past the byte budget."""
    from . import hermes
    if budget is not None:
        size = sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
        if size > budget[0]:
            return ""
        budget[0] -= size
    return "sha256:" + hermes.content_digest(path)[:16]


def sanitize_name(name: str) -> str:
    """The skills CLI's folder name for a lock key (``src/skills/sanitize.ts`` sanitizeName, ASCII part)."""
    s = re.sub(r"[^a-z0-9._]+", "-", name.lower()).strip(".-")
    return s[:255] or name.lower()


# ------------------------------------------------------------------ discovery
def _profiles(home: Path) -> list[Path]:
    try:
        return sorted(p for p in (home / "profiles").iterdir() if p.is_dir() and not p.is_symlink())
    except OSError:
        return []


def _hermes_trees(hermes_home: Path | None) -> list[tuple[Path, str | None]]:
    """(skills tree, profile name or None) for the Hermes home and each profile."""
    if not hermes_home:
        return []
    return [(Path(hermes_home) / "skills", None)] + [(p / "skills", p.name) for p in _profiles(Path(hermes_home))]


def _read_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def skill_lock_paths(home: Path, env: dict) -> list[Path]:
    """The skills CLI's global lock: ``$XDG_STATE_HOME/skills/.skill-lock.json`` else ``~/.agents/.skill-lock.json``
    (vercel-labs/skills src/lock/global.ts). Both are read: the variable may differ between shells."""
    out = []
    if env.get("XDG_STATE_HOME"):
        out.append(Path(env["XDG_STATE_HOME"]) / "skills" / ".skill-lock.json")
    out.append(home / ".agents" / ".skill-lock.json")
    if fsutil.HOME_ONLY:
        out = [p for p in out if fsutil.inside(p, home)]
    return list(dict.fromkeys(out))


def _skill_dirs(root: Path) -> list[Path]:
    """Folders holding a SKILL.md under *root*, including top-level symlinks (the skills CLI links each agent's
    folder to the copy in ~/.agents/skills)."""
    out: list[Path] = []
    try:
        top = sorted(root.iterdir(), key=lambda p: (p.name.lower(), p.name))
    except OSError:
        return out
    for e in top:
        if e.is_symlink() and e.is_dir() and any((e / n).is_file() for n in ("SKILL.md", "skill.md")):
            out.append(e)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if any(f.lower() == "skill.md" for f in filenames):
            out.append(Path(dirpath))
        if len(out) > MAX_SKILLS:
            break
    return out


def _front_name(d: Path) -> str:
    from .skillscan import scan
    md = next((d / n for n in ("SKILL.md", "skill.md") if (d / n).is_file()), None)
    fm = scan._front_matter(md) if md else {}
    return str(fm.get("name") or "").strip()


def _git_remotes(skill: Path, root: Path) -> tuple[Path | None, set[str], bool]:
    """(config file, repos, has remotes) of the nearest git checkout at or above *skill*, not above *root*."""
    from . import gitconfig
    cur = skill
    for _ in range(12):
        dotgit = cur / ".git"
        cfg = None
        if dotgit.is_dir():
            cfg = dotgit / "config"
        elif dotgit.is_file():             # worktree/submodule: "gitdir: <path>"
            try:
                line = dotgit.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                line = ""
            if line.startswith("gitdir:"):
                gd = Path(line[7:].strip())
                gd = gd if gd.is_absolute() else (cur / gd)
                cfg = gd / "config"
                if not cfg.is_file() and (gd / "commondir").is_file():
                    try:
                        cfg = (gd / (gd / "commondir").read_text(encoding="utf-8").strip()) / "config"
                    except OSError:
                        pass
        if cfg is not None:
            entries = gitconfig.read_config(cfg) if cfg.is_file() else None
            urls = [e.value for e in entries or [] if e.key.startswith("remote.") and e.key.endswith(".url")]
            repos = set().union(*(git_url_repos(str(u)) for u in urls)) if urls else set()
            return cfg, repos, bool(urls)
        if cur == root or cur.parent == cur:
            break
        cur = cur.parent
    return None, set(), False


def _cmd_rm_tree(p: Path) -> str:
    if p.is_symlink():
        return fsutil.cmd_rm(p)
    return f"rmdir /s /q {fsutil.shq(p)}" if os.name == "nt" else f"rm -rf {fsutil.shq(p)}"


def _why(e: dict) -> str:
    return f"{e['reason'].rstrip('. ') or 'no reason recorded'} (listed {e['date'] or 'undated'})"


def _has_code(files, folder: Path | None) -> bool:
    names = [str(f) for f in files] if isinstance(files, list) and files else []
    if not names and folder is not None and folder.is_dir():
        names = [p.name for p in folder.rglob("*") if p.is_file()][:2000]
    return any(Path(n).suffix.lower() in CODE_SUFFIXES for n in names)


def _version_tuple(v) -> tuple | None:
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)", str(v or ""))
    return tuple(int(x) for x in m.groups()) if m else None


# ------------------------------------------------------------------ audit
def audit(home: Path, hermes_home: Path | None, stats: dict, *, install: Path | None = None,
          hermes_version: str | None = None, env: dict | None = None, snapshot: Path | None = None,
          scan_roots: list[tuple[Path, str]] | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    home = Path(home)
    entries, used = load_entries(list_files(hermes_home, install, snapshot))
    out: list[Finding] = []
    hv = _version_tuple(hermes_version)
    old_hermes = hv is not None and hv < FIRST_WITH_LIST
    hashed = any(e["hash"] for e in entries)
    claimed: set[str] = set()             # real paths a strong signal already reported
    provenance: dict[str, set[str]] = {}  # real path -> repos a lock record / git remote says it came from

    # 1. Hermes Skills Hub lock records, home and profiles
    retired = 0
    for tree, profile in _hermes_trees(hermes_home):
        lock = tree / ".hub" / "lock.json"
        doc = _read_json(lock) if lock.is_file() else None
        installed = doc.get("installed") if isinstance(doc, dict) else None
        if not isinstance(installed, dict):
            continue                       # missing, or unreadable: hermes.audit_hub already fails closed on it
        hermes_cmd = f"hermes -p {fsutil.shq(profile)}" if profile else "hermes"
        for name, rec in sorted(installed.items()):
            if not isinstance(rec, dict):
                continue
            meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else None
            ident = str(rec.get("identifier") or "")
            source = str(rec.get("source") or "")
            repos = source_repos(ident, source, meta)
            folder = tree / str(rec.get("install_path") or name)
            real = os.path.realpath(folder)
            provenance.setdefault(real, set()).update(repos)
            loc = f"{lock}#installed.{name}"
            hit = match(entries, repos, str(rec.get("content_hash") or ""))
            uninstall = f"`{hermes_cmd} skills uninstall {fsutil.shq(name)}`"
            if hit:
                claimed.add(real)
                by = f"repository `{hit['repo']}`" if hit["repo"] in repos else f"content hash `{hit['hash']}`"
                loads = (f"This Hermes ({hermes_version}) predates the list (v1.1.0), so it still loads the skill."
                         if old_hermes else "Hermes 1.1.0+ refuses to load it, but its files are kept and any other "
                                            "agent pointed at this folder still loads them.")
                out.append(Finding(
                    rule="skill.revoked", category="malicious-install", severity=Severity.HIGH,
                    title=f"Hermes skill `{name}` is on Hermes' revoked skills list",
                    location=loc, subject=f"{name}:{hit['repo'] or hit['hash']}",
                    detail=(f"Installed from `{ident}` (source {source or '?'}); the lock record names {by}, which "
                            f"Hermes' list revokes: {_why(hit)}. {loads} "
                            + (f"Hermes' advice: {hit['action']} " if hit["action"] else "")
                            + f"Source: {PR_REVOKE}."),
                    remediation=(f"Remove it with {uninstall}" + (f", and check whether the folder is gone: "
                                 f"`{_cmd_rm_tree(folder)}`" if folder.exists() else "") +
                                 ". If it ever ran, treat this computer as compromised: from a clean device, change "
                                 "your passwords and replace your API keys.")))
                continue
            label = RETIRED_SOURCES.get(source.strip().lower())
            if not label:
                continue
            retired += 1
            code = _has_code(rec.get("files"), folder)
            gh_id = ""
            if label == "skills.sh":
                low = ident.strip()
                for p in _SKILLS_SH_PREFIXES:
                    if low.lower().startswith(p):
                        low = low[len(p):]
                        break
                gh_id = low if len([x for x in low.split("/") if x]) >= 2 and "://" not in low else ""
            older = (f" This Hermes ({hermes_version}) is older than v1.1.0 and still updates it from {label}; "
                     f"1.1.0+ stops." if old_hermes else "")
            fix = (f"Review the skill; if you keep it, reinstall it from its GitHub repository so updates come from "
                   f"there (review the upstream diff first): {uninstall} then "
                   f"`{hermes_cmd} skills install {fsutil.shq(gh_id)}`" if gh_id else
                   f"Review the skill; if you keep it, find the repository it's published from and reinstall it from "
                   f"there, otherwise remove it: {uninstall}")
            out.append(Finding(
                rule="skill.retired-source", category="pinning",
                severity=Severity.MEDIUM if code else Severity.LOW,
                title=f"Hermes skill `{name}` was installed from {label}, which Hermes no longer sources from",
                location=loc, subject=name,
                detail=(f"Installed from `{ident}` (source {source}). Hermes v1.1.0 stopped sourcing skills from "
                        f"skills.sh and ClawHub ({PR_RETIRE}, {PR_SEARCH}): the copy stays on disk, and "
                        f"`hermes skills check`/`update` now report it as no longer sourced instead of updating it, "
                        f"so it gets no fixes. "
                        + ("It includes code files that run with the agent's permissions." if code else
                           "It has no code files.") + older +
                        " It isn't on Hermes' revoked list today."),
                remediation=fix + "."))
    if retired:
        stats["skills_retired_source"] = retired

    # 2. every agent's skill folders
    if scan_roots is None:
        from .skillscan import scan
        scan_roots = [(r, eco) for r, eco in scan.default_roots(home, hermes_home) if eco != "pi-extension"]
        for prof in _profiles(Path(hermes_home)) if hermes_home else []:
            if (prof / "skills").is_dir():
                scan_roots.append((prof / "skills", "hermes"))
        if fsutil.HOME_ONLY:
            scan_roots = [(r, e) for r, e in scan_roots if fsutil.inside(r, home) or
                          (hermes_home and fsutil.inside(r, Path(hermes_home)))]
    seen: dict[str, dict] = {}            # real path -> {"paths": [(path, eco)], "name": ..., "front": ...}
    for root, eco in scan_roots:
        for d in _skill_dirs(root):
            real = os.path.realpath(d)
            s = seen.setdefault(real, {"paths": [], "root": root, "dir": Path(real)})
            if (d, eco) not in s["paths"]:
                s["paths"].append((d, eco))
    if seen:
        stats["skill_folders_checked_for_revocation"] = len(seen)

    def report(real: str, hit: dict, how: str, loc: str, subject: str):
        s = seen[real]
        claimed.add(real)
        agents = sorted({AGENT_NAMES.get(e, e) for _p, e in s["paths"]})
        paths = [p for p, _e in s["paths"]]
        cmds = " ".join(f"`{_cmd_rm_tree(p)}`" for p in dict.fromkeys([*[p for p in paths if p.is_symlink()],
                                                                        Path(real)]))
        only_hermes = set(e for _p, e in s["paths"]) == {"hermes"}
        out.append(Finding(
            rule="skill.revoked", category="malicious-install", severity=Severity.HIGH,
            title=f"Revoked skill `{Path(paths[0]).name}` is installed for {', '.join(agents)}",
            location=loc, subject=subject,
            detail=(f"{how} Hermes' revoked skills list names it: {_why(hit)}. "
                    + ("" if only_hermes else "Hermes' list only stops Hermes from loading it; the agents above load "
                                              "this folder regardless. ")
                    + f"Seen at: {', '.join(str(p) for p in paths)}. "
                    + (f"Hermes' advice: {hit['action']} " if hit["action"] else "") + f"Source: {PR_REVOKE}."),
            remediation=(f"Delete it: {cmds}. If it ever ran, treat this computer as compromised: from a clean "
                         f"device, change your passwords and replace your API keys.")))

    # 2a. the skills CLI's global lock
    by_folder: dict[str, tuple[Path, str, dict, dict]] = {}
    for lp in skill_lock_paths(home, env):
        doc = _read_json(lp) if lp.is_file() else None
        skills = doc.get("skills") if isinstance(doc, dict) else None
        if not isinstance(skills, dict):
            continue
        for key, rec in sorted(skills.items()):
            if not isinstance(rec, dict):
                continue
            repos = set()
            for k in ("source", "sourceUrl"):
                if isinstance(rec.get(k), str):
                    repos |= git_url_repos(rec[k])
            by_folder[sanitize_name(key)] = (lp, key, rec, {"repos": repos})
            for real, s in seen.items():
                if any(p.name.lower() == sanitize_name(key) for p, _e in s["paths"]):
                    provenance.setdefault(real, set()).update(repos)
            hit = match(entries, repos)
            if not hit:
                continue
            folders = [real for real, s in seen.items() if real not in claimed and
                       any(p.name.lower() == sanitize_name(key) for p, _e in s["paths"])]
            for real in folders:
                report(real, hit, f"The skills CLI's lock ({lp}) records `{key}` as installed from "
                                  f"`{rec.get('source')}`, and a folder of that name is in this agent skill folder.",
                       real, f"{key}:{hit['repo']}")
            if not folders:
                out.append(Finding(
                    rule="skill.revoked", category="malicious-install", severity=Severity.MEDIUM,
                    title=f"The skills CLI's lock records revoked skill `{key}`",
                    location=f"{lp}#skills.{key}", subject=f"{key}:{hit['repo']}",
                    detail=(f"Recorded as installed from `{rec.get('source')}`, which Hermes' revoked skills list names: "
                            f"{_why(hit)}. No folder of that name was found in the agent skill folders asca knows, so "
                            f"it may have been deleted by hand or installed into a project. "
                            + (f"Hermes' advice: {hit['action']} " if hit["action"] else "") + f"Source: {PR_REVOKE}."),
                    remediation=(f"Look for a `{sanitize_name(key)}` folder in your projects' `.agents/skills`, "
                                 f"`.claude/skills` and similar folders and delete it; then drop the lock entry with "
                                 f"`npx skills remove --global {fsutil.shq(key)}`. If it ever ran, treat this computer "
                                 f"as compromised.")))

    # 2b. git checkouts, 2c. content hashes
    budget = [MAX_HASH_BYTES]
    for real, s in sorted(seen.items()):
        if real in claimed:
            continue
        cfg, repos, _has = _git_remotes(Path(real), Path(os.path.realpath(s["root"])))
        if cfg is not None:
            provenance.setdefault(real, set()).update(repos)
            hit = match(entries, repos)
            if hit:
                report(real, hit, f"It's a git checkout whose remote ({cfg}) is `{hit['repo']}`.", real,
                       f"git:{hit['repo']}")
                continue
        if hashed:
            try:
                digest = content_hash(Path(real), budget)
            except OSError:
                digest = ""
            hit = match(entries, set(), digest) if digest else None
            if hit:
                report(real, hit, f"Its files hash to `{digest}` (Hermes' Skills Guard content hash).", real,
                       f"hash:{digest}")

    # 2d. name only
    by_name: dict[str, dict] = {}
    for e in entries:
        if e["repo"]:
            by_name.setdefault(e["repo"].split("/", 1)[1], e)
    for real, s in sorted(seen.items()):
        if real in claimed:
            continue
        names = {p.name.lower() for p, _e in s["paths"]}
        front = _front_name(Path(real)).lower()
        if front:
            names.add(front)
        e = next((by_name[n] for n in sorted(names) if n in by_name), None)
        if not e:
            continue
        known = provenance.get(real) or set()
        if known and e["repo"] not in known:
            continue                       # a lock record or git remote says it came from another repository
        paths = [p for p, _x in s["paths"]]
        agents = sorted({AGENT_NAMES.get(x, x) for _p, x in s["paths"]})
        out.append(Finding(
            rule="skill.revoked-name", category="malicious-install", severity=Severity.LOW,
            title=f"Skill `{paths[0].name}` has the name of a revoked skill repository ({e['repo']})",
            location=real, subject=f"name:{e['repo']}",
            detail=(f"Installed for {', '.join(agents)}. Only the name matches: nothing on disk records where this "
                    f"copy came from, and Hermes itself never revokes by name because names are reused. The "
                    f"repository `{e['repo']}` is on Hermes' revoked list: {_why(e)}. Seen at: "
                    f"{', '.join(str(p) for p in paths)}. Source: {PR_REVOKE}."),
            remediation=(f"Check where you got it. If it came from github.com/{e['repo']} (or you don't know), "
                         f"delete it: " + " ".join(f"`{_cmd_rm_tree(p)}`" for p in dict.fromkeys(
                             [*[p for p in paths if p.is_symlink()], Path(real)])) + ".")))
    if entries and (out or retired):
        stats["revoked_list_entries"] = len(entries)
        stats["revoked_list_sources"] = used
    return out
