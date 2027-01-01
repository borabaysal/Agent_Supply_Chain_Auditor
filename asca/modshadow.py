"""Repo files that take the place of Hermes's own Python modules (``repo.agent-module-shadow``, GHSA-48fj-w457-wgp8).

On Hermes <= 0.23.6 the Kanban dispatcher starts each worker as ``python -m hermes_cli.kanban_worker_client`` with
``cwd=<task workspace>`` (``hermes_cli/kanban_db_dispatch.py`` ``_worker_argv`` + ``Popen(cwd=workspace)``). With
``-m`` Python puts that folder first on ``sys.path``, and the client's first statement is ``import hermes_bootstrap``.
A ``hermes_bootstrap.py`` at the root of a repo used as a Kanban workspace therefore runs on the host, with the
operator's environment (provider keys, bot tokens), when the task is dispatched: before any model turn or approval
and outside any terminal-backend sandbox. A plain ``git clone`` delivers the file. The fix (PR #165264, in 1.0.0)
starts the worker with ``python -P`` so the workspace is never on ``sys.path``.

Which names are checked comes from the advisory and the fix PR only:
- ``hermes_bootstrap``: the client's first import (advisory, PoC and the fix's regression test). Python imports a
  package folder of that name, a ``.py``/``.pyc`` file or a compiled extension the same way, so all of those count.
- ``hermes_cli``: the package ``-m`` resolves first (fix PR, step 4: "imported the workspace's
  ``hermes_cli/__init__.py``"). A ``hermes_cli.py`` file runs the same way before the import fails.
For both, a folder counts only as a regular package (with an ``__init__`` file): a folder without one is a namespace
portion, and Python keeps looking and takes the installed module or package.
The advisory notes that any module the client imports later could resolve from the workspace too; only these two
were shown, so only these two are reported.

A Hermes source tree ships both names. The copy Hermes itself runs from (the install asca finds, or
``--hermes-install``) is skipped. Any other Hermes tree (a fork or a second clone: ``pyproject.toml`` ``[project]
name = "hermes-agent"``, or ``hermes_bootstrap.py`` + ``hermes_cli/__init__.py`` + ``hermes_cli/main.py``) is still
reported, because the fix PR shows that a Hermes checkout used as a workspace runs its own code in place of the
installed one, and the advisory names "a contributor's fork" as a delivery route. It is graded lower, since that code
is usually Hermes's. Both markers are easy to fake, so the finding stays visible.

Where asca looks: every ``--repos`` / ``check-repo`` repo root, and on the host the workspaces recorded in the Hermes
Kanban databases, ``<root>/kanban.db`` (default board) and ``<root>/kanban/boards/<slug>/kanban.db``, where root is
``$HERMES_KANBAN_HOME`` or the Hermes root (the parent of ``profiles/<name>``), plus a ``$HERMES_KANBAN_DB`` pin
(``hermes_cli/kanban_db.py``: ``kanban_home``, ``kanban_db_path``). The ``tasks`` table's ``workspace_kind`` /
``workspace_path`` give the folder the way ``resolve_workspace`` does: ``dir:`` and explicit scratch paths as
recorded, scratch without a path at ``<board workspaces root>/<task id>``, and a ``worktree`` anchored at a repo root
at ``<repo>/.worktrees/<task id>`` (checked next to the recorded path). The databases are opened read-only
(``mode=ro`` URI, stdlib ``sqlite3``). Nothing in a repo is imported or run; the files are only listed and hashed.

| Finding | Severity |
|---|---|
| ``repo.agent-module-shadow``: installed Hermes <= 0.23.6 | critical |
| the same with the Hermes version unknown | high |
| the same on Hermes >= 1.0.0 (the worker no longer imports from the workspace; ``python -m hermes_cli...`` run by hand in that folder still would) | medium |
| the folder is another Hermes source tree (fork, second clone): <= 0.23.6 or version unknown | medium |
| the same on Hermes >= 1.0.0 | low |
| a Kanban database that can't be read | low (``scanner.parse-error``) |
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import quote

from . import fsutil
from .model import Finding, Severity

RULE = "repo.agent-module-shadow"
GHSA = "GHSA-48fj-w457-wgp8"
CVE = "CVE-2026-154437"
URL = "https://github.com/NousResearch/hermes-agent/security/advisories/GHSA-48fj-w457-wgp8"
FIX_PR = "https://github.com/NousResearch/hermes-agent/pull/165264"
LAST_AFFECTED = (0, 23, 6)
FIXED = "1.0.0"
MODULES = ("hermes_bootstrap", "hermes_cli")
MAX_TASKS = 5000          # rows read per Kanban database
MAX_HASH = 1024 * 1024    # bytes hashed per file
PINNED = "pinned by $HERMES_KANBAN_DB"
_EXT = re.compile(r"^(?P<stem>[A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z0-9_-]+)?\.(?:so|pyd)$")
_SOURCE = (".py", ".pyw", ".pyc")
_PROJECT_NAME = re.compile(r"^\s*name\s*=\s*[\"']([^\"']+)[\"']", re.M)


def default_hermes_install() -> Path | None:
    """The Hermes install the main audit would use (conftest isolates this: tests never see the host's)."""
    from .cli import _default_install
    return _default_install()


def installed_version(install: Path | None = None) -> str | None:
    """Version of ``install`` (default: the one the main audit finds), read from files; None when unknown."""
    from .hermes import detect_hermes_version
    return detect_hermes_version(install if install is not None else default_hermes_install())[0]


def _affected(version: str | None) -> bool | None:
    from .hermes import _parse_version
    v = _parse_version(version) if version else None
    return None if v is None else v <= LAST_AFFECTED


def is_hermes_tree(root: Path) -> bool:
    """A Hermes source tree (checkout or fork): pyproject.toml ``[project]`` says ``name = "hermes-agent"``, or the
    folder holds ``hermes_bootstrap.py``, ``hermes_cli/__init__.py`` and ``hermes_cli/main.py`` (forks rename the
    project)."""
    if all(fsutil.is_file(root / f) for f in ("hermes_bootstrap.py", "hermes_cli/__init__.py", "hermes_cli/main.py")):
        return True
    p = root / "pyproject.toml"
    if not fsutil.is_file(p):
        return False
    try:
        text = p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return False
    m = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    n = _PROJECT_NAME.search(m.group(1)) if m else None
    return bool(n and n.group(1).strip().lower().replace("_", "-") == "hermes-agent")


def _same(a: Path | None, b: Path | None) -> bool:
    if a is None or b is None:
        return False
    try:
        return Path(a).resolve() == Path(b).resolve()
    except OSError:
        return False


def _stem(name: str) -> str | None:
    """The module name a file imports as (``x.py``, ``x.pyc``, ``x.cpython-312-darwin.so``, ``x.pyd`` -> ``x``)."""
    for suffix in _SOURCE:
        if name.endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)]
    m = _EXT.match(name)
    return m.group("stem") if m else None


def _module_of(name: str) -> str | None:
    """The module a top-level file name imports as, if it's one of MODULES."""
    stem = _stem(name)
    return stem if stem in MODULES else None


def _package_init(d: Path) -> Path | None:
    """The ``__init__`` file that makes ``d`` a regular package (without one it's a namespace portion, which loses
    to the installed package)."""
    try:
        with os.scandir(d) as it:
            for e in sorted(it, key=lambda e: e.name):
                if _stem(e.name) == "__init__" and not e.is_dir():
                    return Path(e.path)
    except OSError:
        return None
    return None


def shadows(root: Path) -> list[tuple[str, Path, str]]:
    """[(module, path, kind)] for entries at ``root`` that Python would import as one of MODULES from that folder.
    kind: "package" (folder with ``__init__``), "module" (file), "symlink" (either, as a link; not followed)."""
    out = []
    try:
        with os.scandir(root) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return []
    for e in entries:
        p = Path(e.path)
        link = e.is_symlink()
        try:
            is_dir = e.is_dir(follow_symlinks=True)
        except OSError:
            is_dir = False
        if is_dir and e.name in MODULES:
            if link:
                out.append((e.name, p, "symlink"))
            elif _package_init(p) is not None:
                out.append((e.name, p, "package"))
            continue
        mod = _module_of(e.name)
        if mod is None:
            continue
        out.append((mod, p, "symlink" if link else "module"))
    return out


def _describe(path: Path, kind: str) -> str:
    if kind == "symlink":
        try:
            return f"a symlink to {os.readlink(path)} (not followed)"
        except OSError:
            return "a symlink (not followed)"
    target = _package_init(path) if kind == "package" else path
    if target is None:
        return "a package folder"
    try:
        size = target.stat().st_size
        h = hashlib.sha256()
        with open(target, "rb") as fh:
            h.update(fh.read(MAX_HASH))
    except OSError:
        return "a package folder" if kind == "package" else "a file"
    what = f"a package whose {target.name} is" if kind == "package" else "a file of"
    part = "" if size <= MAX_HASH else ", first MiB"
    return f"{what} {size} bytes (sha256 {h.hexdigest()[:12]}{part})"


def _grade(version: str | None, tree: bool = False) -> tuple[Severity, str]:
    affected = _affected(version)
    if tree:
        vtext = f"The installed Hermes {version}" if version else "The installed Hermes (version not found)"
        state = ("has the fix, so only Hermes <= 0.23.6 or a `python -m hermes_cli...` started here would load it"
                 if affected is False else f"imports it from this folder ({GHSA}, {CVE}: <= 0.23.6)")
        return (Severity.LOW if affected is False else Severity.MEDIUM), (
            f"This folder is another copy of Hermes's source (a fork or second clone, not the install Hermes runs "
            f"from), so this is usually Hermes's own code, but it's this tree's code, not the installed one's. "
            f"{vtext} {state}. Graded lower for a Hermes tree; the markers are easy to fake, so check where the "
            f"tree came from.")
    if affected:
        return Severity.CRITICAL, (f"The installed Hermes {version} is affected ({GHSA}, {CVE}: <= 0.23.6), so the "
                                   f"Kanban worker imports it from this folder.")
    if affected is None:
        return Severity.HIGH, (f"The installed Hermes version wasn't found; Hermes <= 0.23.6 imports it from this "
                               f"folder ({GHSA}, {CVE}).")
    return Severity.MEDIUM, (f"The installed Hermes {version} has the fix (the worker starts with `python -P`), but "
                             f"Hermes <= 0.23.6 ({GHSA}: an older second copy, a container image) imports it, and so does "
                             f"any `python -m hermes_cli...` started in this folder. Nothing in a normal project "
                             f"needs a file with this name.")


def _finding(module: str, path: Path, kind: str, version: str | None, where: str, tree: bool = False) -> Finding:
    sev, why = _grade(version, tree)
    shown = f"{path.name}/" if kind == "package" else path.name
    what = ("the worker's first import, `import hermes_bootstrap`" if module == "hermes_bootstrap" else
            "the package `python -m hermes_cli.kanban_worker_client` loads first")
    remove = fsutil.cmd_rm(path) if kind != "package" else (
        f"rm -r {fsutil.shq(path)}" if os.name != "nt" else f"rmdir /s {fsutil.shq(path)}")
    fix = f"Upgrade Hermes to {FIXED} or later ({URL}). " if _affected(version) is not False else ""
    title = (f"{shown} at the top of {path.parent} would run as Hermes's own `{module}` when a Kanban task uses it"
             if sev >= Severity.HIGH else
             f"{shown} at the top of {path.parent} stands in for Hermes's own `{module}` (run by Hermes <= 0.23.6's "
             f"Kanban worker)")
    return Finding(
        rule=RULE, category="repo-config", severity=sev,
        title=title,
        location=str(path), subject=module,
        detail=(f"{where}{shown} is {_describe(path, kind)}. It stands in for {what}: the Kanban dispatcher starts "
                f"each worker as `python -m hermes_cli.kanban_worker_client` with this folder as its working "
                f"directory, and `-m` puts that folder first on the import path. Whatever it contains runs on the "
                f"host with the operator's environment (provider keys, bot tokens) when a task using this folder is "
                f"dispatched, before any model turn or approval and outside a container terminal backend. {why} "
                f"The file was listed and hashed, not imported."),
        remediation=(f"{fix}Don't use this folder as a Kanban workspace until you know where the tree came from."
                     if tree else
                     f"{fix}Don't use this folder as a Kanban workspace until you've read {shown}. If you didn't "
                     f"write it, remove it: `{remove}`"))


def audit_repo(repo: Path, *, version: str | None = None, install: Path | None = None) -> list[Finding]:
    """repo.agent-module-shadow for one repo root; ``version`` is the installed Hermes (None = unknown) and
    ``install`` the folder it runs from (skipped: that's the code Hermes runs anyway)."""
    if _same(repo, install):
        return []
    found = shadows(repo)
    tree = bool(found) and is_hermes_tree(repo)
    return [_finding(m, p, k, version, "", tree) for m, p, k in found]


# --- the host: Kanban task workspaces ---------------------------------------------------------------------

def kanban_root(home: Path, env: dict | None = None) -> Path:
    """``$HERMES_KANBAN_HOME``, else the Hermes root: the home itself, or the folder above ``profiles/<name>``."""
    env = os.environ if env is None else env
    override = (env.get("HERMES_KANBAN_HOME") or "").strip()
    if override:
        return Path(override).expanduser()
    home = Path(home)
    return home.parent.parent if home.parent.name == "profiles" else home


def kanban_dbs(home: Path, env: dict | None = None) -> list[tuple[Path, str]]:
    """[(kanban.db, board slug)] that exist: default board, named boards, a ``$HERMES_KANBAN_DB`` pin."""
    env = os.environ if env is None else env
    root = kanban_root(home, env)
    cands = [(root / "kanban.db", "default")]
    boards = root / "kanban" / "boards"
    try:
        with os.scandir(boards) as it:
            for e in sorted(it, key=lambda e: e.name):
                if e.is_dir(follow_symlinks=False) and e.name != "default":
                    cands.append((Path(e.path) / "kanban.db", e.name))
    except OSError:
        pass
    pin = (env.get("HERMES_KANBAN_DB") or "").strip()
    if pin:
        cands.append((Path(pin).expanduser(), PINNED))
    out, seen = [], set()
    for db, board in cands:
        try:
            key = str(db.resolve())
        except OSError:
            key = str(db)
        if key in seen or not fsutil.is_file(db):
            continue
        seen.add(key)
        out.append((db, board))
    return out


def _connect(db: Path) -> sqlite3.Connection:
    base = "file:" + quote(str(db.resolve()).replace("\\", "/"))
    last: Exception | None = None
    for q in ("?mode=ro", "?mode=ro&immutable=1"):
        try:
            con = sqlite3.connect(base + q, uri=True, timeout=1.0)
            con.execute("PRAGMA query_only=1")
            con.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
            return con
        except sqlite3.Error as exc:
            last = exc
    raise last  # type: ignore[misc]


def tasks(db: Path) -> list[tuple[str, str, str, str | None]]:
    """[(task id, status, workspace_kind, workspace_path)] from the ``tasks`` table; raises sqlite3.Error."""
    con = _connect(db)
    try:
        cols = {r[1] for r in con.execute("PRAGMA table_info(tasks)")}
        if not {"id", "workspace_kind", "workspace_path"} <= cols:
            return []
        status = "status" if "status" in cols else "''"
        rows = con.execute(f"SELECT id, {status}, workspace_kind, workspace_path FROM tasks "
                           f"ORDER BY id LIMIT {MAX_TASKS}").fetchall()
    finally:
        con.close()
    return [(str(i), str(s or ""), str(k or "scratch"), p if isinstance(p, str) and p.strip() else None)
            for i, s, k, p in rows]


def workspace_dirs(db: Path, board: str, task: tuple, env: dict) -> list[Path]:
    """The folder(s) the worker for ``task`` starts in, the way ``kanban_db_workspace.resolve_workspace`` picks it."""
    tid, _status, kind, path = task
    if path:
        p = Path(path).expanduser()
        if not p.is_absolute():
            return []                          # Hermes refuses relative workspace paths at dispatch
        out = [p]
        if kind == "worktree" and tid and "/" not in tid and "\\" not in tid:
            out.append(p / ".worktrees" / tid)      # a repo-root worktree: path anchors <repo>/.worktrees/<id>
        return out
    if kind != "scratch" or not tid or "/" in tid or "\\" in tid:
        return []
    override = (env.get("HERMES_KANBAN_WORKSPACES_ROOT") or "").strip()
    if override:
        return [Path(override).expanduser() / tid]
    if board == PINNED:
        return []                              # a pinned DB's scratch root follows its board, which isn't known
    root = db.parent if board != "default" else db.parent / "kanban"
    return [root / "workspaces" / tid]


def audit_host(home: Path, *, version: str | None = None, install: Path | None = None, env: dict | None = None,
               stats: dict | None = None) -> list[Finding]:
    """repo.agent-module-shadow for every Kanban task workspace recorded in the Hermes Kanban databases."""
    env = os.environ if env is None else env
    out: list[Finding] = []
    seen: set[str] = set()
    checked = 0
    for db, board in kanban_dbs(home, env):
        try:
            rows = tasks(db)
        except sqlite3.Error as exc:
            out.append(Finding(
                rule="scanner.parse-error", category="scanner", severity=Severity.LOW,
                title=f"Hermes Kanban database {db.name} couldn't be read", location=str(db), subject="kanban-db",
                detail=f"{type(exc).__name__}: {exc}. Task workspaces in it weren't checked for files that Hermes "
                       f"<= 0.23.6 imports ({GHSA}).",
                remediation="Re-run when the Kanban dispatcher isn't writing, or as the user who owns the file."))
            continue
        for task in rows:
            for d in workspace_dirs(db, board, task, env):
                if fsutil.HOME_ONLY and not fsutil.inside(d, Path.home()):
                    continue
                try:
                    key = str(d.resolve())
                except OSError:
                    key = str(d)
                if key in seen or not fsutil.is_dir(d):
                    continue
                seen.add(key)
                checked += 1
                if _same(d, install):
                    continue
                found = shadows(d)
                tree = bool(found) and is_hermes_tree(d)
                tid, status, kind, _ = task
                where = (f"Kanban task {tid} (board {board}, status {status or 'unknown'}) uses {d} as its "
                         f"`{kind}` workspace ({db}). ")
                out += [_finding(m, p, k, version, where, tree) for m, p, k in found]
    if stats is not None and checked:
        stats["kanban_workspaces"] = stats.get("kanban_workspaces", 0) + checked
    return out


def merge(findings: list[Finding], host: list[Finding]) -> list[Finding]:
    """Host findings replace the ``--repos`` finding for the same file (same fingerprint, the task named)."""
    fps = {f.fingerprint for f in host}
    return [f for f in findings if f.fingerprint not in fps] + host
