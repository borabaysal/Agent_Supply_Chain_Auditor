"""``repo.known-lure-remote``: repos cloned from hosts an official alert names as fake-recruiter clone sources.

Fake "code review tests" hand the target a repo URL on the attacker's own git server; the repo runs malware once it's
cloned and run. ``repo.exfil-remote`` (asca.gitconfig) only knows exfiltration drops, so such a take-home repo passed.
This check reads, as text (git is never run, nothing in the repo is executed):

- ``.git/config`` (and the files it includes): every remote's ``url`` / ``pushurl`` after the repo's own
  ``url.<base>.insteadOf`` / ``pushInsteadOf`` rewrites, plus rewrites whose target is a listed host;
- ``.gitmodules`` ``submodule.<name>.url`` entries and each submodule's ``.git/modules/**/config``;
- ``.git/FETCH_HEAD`` and the first ``clone: from <url>`` line of ``.git/logs/HEAD``, which keep the source URL after
  the remote was renamed or removed.

A host matches when it is a listed domain or a subdomain of one (case-insensitive, trailing dot ignored), for
https/http, ``ssh://``, ``git://`` and scp-like ``git@host:owner/repo`` URLs. Look-alikes such as
``<domain>.evil`` or ``not<domain>`` don't match.

Rewrites follow git: the longest ``insteadOf`` prefix wins; a push without ``pushurl`` uses the longest
``pushInsteadOf`` match, else ``insteadOf``. A remote whose *effective* URL is on a listed host is CRITICAL. A remote
whose written URL is on a listed host but a rewrite sends git elsewhere is HIGH: git no longer contacts that host, but
the config still says where the repo came from.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import gitconfig
from .model import Finding, Severity

RULE = "repo.known-lure-remote"
PSA_URL = "https://www.ic3.gov/PSA/2026/PSA261217"
PSA = (f"FBI PSA I-121726-PSA (17 Dec 2026, {PSA_URL}): North Korean TraderTraitor actors posing as \"CITA Lab\" "
       "had DevOps staff at crypto companies clone a \"code review test\" repo from these hosts; the repo carried "
       "malware that stole credentials and crypto")

# domain -> source. Taken verbatim (defanged in the PSA as citalab[.]com etc.) from the PSA's list "The FBI is aware
# of the following domains associated with this campaign". Subdomains of each match too.
KNOWN = {
    "citalab.com": PSA,
    "git.citalab.com": PSA,
    "citalab.net": PSA,
    "git.citalab.net": PSA,
}

MAX_READ = 256 * 1024                 # FETCH_HEAD / logs/HEAD prefix read


class HostsFileError(ValueError):
    pass


def load_hosts_file(path: Path) -> dict[str, str]:
    """One host per line, ``#`` comments (whole-line or trailing), blank lines ignored. Defanged ``[.]`` is accepted."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise HostsFileError(f"can't read {path}: {exc.strerror or exc}") from None
    out: dict[str, str] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        host = line.replace("[.]", ".").lower().rstrip(".")
        if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", host):
            raise HostsFileError(f"{path}:{n}: not a host name: {line[:60]!r}")
        out[host] = f"listed in {Path(path).name} (--known-lure-hosts)"
    return out


def hosts(extra_files=()) -> dict[str, str]:
    table = dict(KNOWN)
    for f in extra_files or ():
        for h, src in load_hosts_file(f).items():
            table.setdefault(h, src)
    return table


def match(host: str | None, table: dict[str, str]) -> str | None:
    """The listed domain ``host`` is (or is under), else None. Most specific listed domain wins."""
    if not host:
        return None
    h = host.lower().rstrip(".")
    if h.startswith("[") or not h:
        return None
    hits = [d for d in table if h == d or h.endswith("." + d)]
    return max(hits, key=len) if hits else None


def safe_url(url: str) -> str:
    """URL for display: userinfo of scheme URLs and any query/fragment dropped (tokens live there), length capped."""
    u = (url or "").strip()
    u = re.sub(r"^([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1***@", u, flags=re.I)
    u = re.split(r"[?#]", u, maxsplit=1)[0]
    return u[:120]


# ------------------------------------------------------------------ readers

def _config_chain(cfg: Path, depth: int = 0, seen: set | None = None) -> list[gitconfig.Entry]:
    seen = seen if seen is not None else set()
    try:
        key = str(cfg.resolve())
    except OSError:
        return []
    if key in seen or depth > gitconfig.MAX_INCLUDE_DEPTH:
        return []
    seen.add(key)
    entries = gitconfig.read_config(cfg)
    if not entries:
        return []
    out = list(entries)
    for inc in gitconfig.include_targets(entries, cfg):
        try:
            if inc.is_file():
                out += _config_chain(inc, depth + 1, seen)
        except OSError:
            continue
    return out


def _head(path: Path) -> str | None:
    try:
        with open(path, "rb") as fh:
            return fh.read(MAX_READ).decode("utf-8", errors="replace")
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        return None


def _finding(sev: Severity, host: str, hit: str, table: dict, location: str, title: str, detail: str) -> Finding:
    return Finding(
        rule=RULE, category="malicious-install", severity=sev, title=title, location=location, subject=host,
        detail=f"{detail} {table[hit]}.",
        remediation=("Don't run anything from this repo: no npm/pip install, scripts, tests or builds, and don't open "
                     "it in an IDE or coding agent. If anything in it already ran, treat this machine as compromised: "
                     "see what each agent can reach and how to cut it off with `asca kill-switch --all`, then rotate "
                     "keys, tokens and wallet credentials from a clean device and report it to the FBI at "
                     "https://www.ic3.gov (the PSA asks victims to file a complaint there)."))


def _audit_config(cfg: Path, table: dict, out: list[Finding]) -> None:
    entries = _config_chain(cfg)
    if not entries:
        return
    instead, push_instead = [], []
    for e in entries:
        k = e.key.lower()
        if k.startswith("url.") and k.endswith((".insteadof", ".pushinsteadof")):
            base = e.key[4:].rsplit(".", 1)[0]
            (push_instead if k.endswith(".pushinsteadof") else instead).append((base, e.value))
            host = gitconfig.remote_host(base)
            hit = match(host, table)
            if hit:
                out.append(_finding(
                    Severity.CRITICAL, host, hit, table, f"{e.file}:{e.line}",
                    f"git rewrites URLs to {host}, a host named as a fake-recruiter clone source",
                    f"`{e.key.rsplit('.', 1)[-1]} = {safe_url(e.value)}` sends any URL starting with that prefix to "
                    f"{safe_url(base)}."))
    remotes: dict[str, dict] = {}
    for e in entries:
        k = e.key.lower()
        if k.startswith("remote.") and k.count(".") >= 2:
            name, field_ = e.key[7:].rsplit(".", 1)
            if field_.lower() in ("url", "pushurl"):
                remotes.setdefault(name, {}).setdefault(field_.lower(), e)
    for name, fields in sorted(remotes.items()):
        best = None                                  # (severity, host, hit, entry, effective url, written url)
        for field_ in ("url", "pushurl"):
            e = fields.get(field_)
            if e is None:
                continue
            effective = [gitconfig._rewrite(e.value, instead)]
            if field_ == "url" and "pushurl" not in fields and push_instead:
                if any(e.value.startswith(p) for _b, p in push_instead):
                    effective.append(gitconfig._rewrite(e.value, push_instead))
            for u in effective:
                h = gitconfig.remote_host(u)
                hit = match(h, table)
                if hit and (best is None or best[0] < Severity.CRITICAL):
                    best = (Severity.CRITICAL, h, hit, e, u, e.value)
            h = gitconfig.remote_host(e.value)
            hit = match(h, table)
            if hit and best is None:
                best = (Severity.HIGH, h, hit, e, effective[0], e.value)
        if best is None:
            continue
        sev, h, hit, e, u, written = best
        where = f"{e.file}:{e.line}"
        if sev == Severity.CRITICAL:
            extra = "" if u == written else f" (written as {safe_url(written)}, rewritten by url.*.insteadOf)"
            out.append(_finding(
                sev, h, hit, table, where, f"git remote '{name}' points at {h}, a fake-recruiter clone source",
                f"{e.key} = {safe_url(u)}{extra}. This repo was cloned from, or fetches from, a host an FBI alert names."))
        else:
            out.append(_finding(
                sev, h, hit, table, where,
                f"git remote '{name}' was written for {h}, a fake-recruiter clone source",
                f"remote.{name} names {safe_url(written)}; a url.*.insteadOf rewrite now sends git to "
                f"{safe_url(u)}, but the config still records where the repo came from."))


def _audit_gitmodules(path: Path, table: dict, out: list[Finding]) -> None:
    entries = gitconfig.read_config(path)
    for e in entries or ():
        if e.key.lower().startswith("submodule.") and e.key.lower().endswith(".url"):
            h = gitconfig.remote_host(e.value)
            hit = match(h, table)
            if hit:
                name = e.key[10:-4]
                out.append(_finding(
                    Severity.CRITICAL, h, hit, table, f"{e.file}:{e.line}",
                    f"submodule '{name}' is fetched from {h}, a fake-recruiter clone source",
                    f"{e.key} = {safe_url(e.value)}. `git submodule update` or a recursive clone pulls it."))


_FETCH_OF = re.compile(r"\sof\s+(\S+)\s*$")
_CLONE_FROM = re.compile(r"\tclone: from (\S+)")


def _audit_logs(git_dir: Path, table: dict, out: list[Finding]) -> None:
    text = _head(git_dir / "FETCH_HEAD")
    if text:
        seen: set[str] = set()
        for n, line in enumerate(text.splitlines(), 1):
            m = _FETCH_OF.search(line)
            if not m:
                continue
            h = gitconfig.remote_host(m.group(1))
            hit = match(h, table)
            if hit and h not in seen:
                seen.add(h)
                out.append(_finding(
                    Severity.CRITICAL, h, hit, table, f"{git_dir / 'FETCH_HEAD'}:{n}",
                    f"this repo was last fetched from {h}, a fake-recruiter clone source",
                    f".git/FETCH_HEAD records a fetch of {safe_url(m.group(1))} (it stays after the remote is "
                    f"removed or renamed)."))
    text = _head(git_dir / "logs" / "HEAD")
    if text:
        for n, line in enumerate(text.splitlines(), 1):
            m = _CLONE_FROM.search(line)
            if not m:
                continue
            h = gitconfig.remote_host(m.group(1))
            hit = match(h, table)
            if hit:
                out.append(_finding(
                    Severity.CRITICAL, h, hit, table, f"{git_dir / 'logs' / 'HEAD'}:{n}",
                    f"this repo was cloned from {h}, a fake-recruiter clone source",
                    f".git/logs/HEAD records `clone: from {safe_url(m.group(1))}` (it stays after the remote is "
                    f"removed or renamed)."))
            break                                     # only the clone line counts


def audit_repo(worktree: Path, git_dir: Path | None = None, table: dict[str, str] | None = None) -> list[Finding]:
    """All repo.known-lure-remote findings for one worktree (or unpacked folder: then only .gitmodules)."""
    from . import discover
    table = KNOWN if table is None else table
    if not table:
        return []
    git_dir = git_dir if git_dir is not None else discover.resolve_git_dir(worktree)
    out: list[Finding] = []
    gm = worktree / ".gitmodules"
    try:
        if gm.is_file():
            _audit_gitmodules(gm, table, out)
    except OSError:
        pass
    if git_dir is None:
        return out
    dirs = [git_dir]
    common = git_dir / "commondir"
    try:
        if common.is_file():                           # linked worktree: config + clone log live in the common dir
            dirs.append((git_dir / common.read_text(encoding="utf-8").strip()).resolve())
    except OSError:
        pass
    for d in dirs:
        try:
            if (d / "config").is_file():
                _audit_config(d / "config", table, out)
        except OSError:
            pass
        _audit_logs(d, table, out)
        for sub in gitconfig.submodule_git_dirs(d):
            _audit_config(sub / "config", table, out)
            _audit_logs(sub, table, out)
    uniq: dict[str, Finding] = {}
    for f in out:
        uniq.setdefault(f.fingerprint, f)
    return list(uniq.values())
