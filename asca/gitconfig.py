"""Read-only git config parser + command-sink rules.

SECURITY: this module never invokes ``git``. Running ``git status`` inside an
untrusted repository is exactly how CVE-2026-71963 (Hermes Agent) and the
wider "GitSpawn" class fire: git executes whatever program the repo's own
``.git/config`` names in ``core.fsmonitor`` (and several other keys). So we
parse the config file as text instead.

Syntax handled (git-config(1)): ``[section]``, ``[section "Sub"]``, legacy
``[section.sub]``, case-insensitive section/key names, case-sensitive
subsections, bare boolean keys, quoted values with escapes, ``#``/``;``
comments outside quotes, and backslash line continuation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .model import Finding, Severity


@dataclass
class Entry:
    key: str        # canonical "section.sub.name" (section/name lower-cased, sub kept)
    value: str
    line: int
    file: str


_SECTION_RE = re.compile(r'^\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]')


def parse(text: str, file: str = "") -> list[Entry]:
    entries: list[Entry] = []
    section = ""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        raw = lines[i]
        # join continuation lines (a trailing unescaped backslash)
        while raw.rstrip().endswith("\\") and not raw.rstrip().endswith("\\\\") and i + 1 < len(lines):
            raw = raw.rstrip()[:-1] + lines[i + 1]
            i += 1
        i += 1
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            m = _SECTION_RE.match(line)
            if not m:
                section = "!malformed"
                continue
            name, sub = m.group(1), m.group(2)
            if sub is not None:
                section = f"{name.lower()}.{_unescape_sub(sub)}"
            elif "." in name:  # legacy [section.sub] form: sub is lower-cased by git
                head, _, tail = name.partition(".")
                section = f"{head.lower()}.{tail.lower()}"
            else:
                section = name.lower()
            rest = line[m.end():].strip()
            if not rest or rest[0] in "#;":
                continue
            line = rest  # "[core] fsmonitor = x" on one line is legal
        name, sep, value = line.partition("=")
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", name):
            continue
        val = _parse_value(value) if sep else "true"
        entries.append(Entry(f"{section}.{name.lower()}", val, start + 1, file))
    return entries


def _unescape_sub(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s)


def _parse_value(raw: str) -> str:
    out, quote, i = [], False, 0
    raw = raw.strip()
    while i < len(raw):
        ch = raw[i]
        if ch == '"':
            quote = not quote
        elif ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            out.append({"n": "\n", "t": "\t", "b": "\b"}.get(nxt, nxt))
            i += 1
        elif ch in "#;" and not quote:
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out).strip()


# --------------------------------------------------------------------------- rules
#
# (pattern, rule id, severity, title, why). Patterns match the canonical key; the
# "*" segment stands for any subsection. Every key listed here makes git run a
# program named by the config file.

_FALSEY = {"", "false", "no", "off", "0"}
_TRUTHY = {"true", "yes", "on", "1"}

SINK_RULES: list[tuple[str, str, Severity, str, str]] = [
    ("core.fsmonitor", "git.fsmonitor", Severity.CRITICAL,
     "core.fsmonitor names a program git runs on every index refresh",
     "Any `git status`/`git diff` — including the ones agents run silently to orient "
     "themselves — executes this command with your privileges (GitSpawn; CVE-2026-71963 "
     "Hermes Agent, CVE-2026-19592 Codex, CVE-2026-72718 goose)."),
    ("core.hookspath", "git.hookspath", Severity.HIGH,
     "core.hooksPath redirects git hooks to another directory",
     "Hooks in that directory run on commit/checkout/merge — an agent committing for you triggers them."),
    ("core.sshcommand", "git.sshcommand", Severity.HIGH,
     "core.sshCommand replaces the ssh binary git uses",
     "Runs on every fetch/push over SSH."),
    ("core.askpass", "git.askpass", Severity.HIGH,
     "core.askPass names a credential-prompt program",
     "Runs whenever git needs a credential and receives the prompt text."),
    ("core.gitproxy", "git.gitproxy", Severity.HIGH,
     "core.gitProxy names a proxy command for git:// transport", "Runs on git:// fetches."),
    ("diff.external", "git.diff-external", Severity.HIGH,
     "diff.external replaces the diff program", "Runs on every `git diff`."),
    ("diff.*.textconv", "git.textconv", Severity.HIGH,
     "diff.<driver>.textconv names a conversion program", "Runs on `git diff`/`git log -p` for matching files."),
    ("diff.*.command", "git.diff-driver", Severity.HIGH,
     "diff.<driver>.command names an external diff driver", "Runs on `git diff` for matching files."),
    ("filter.*.clean", "git.filter", Severity.HIGH,
     "filter.<driver>.clean names a program", "Runs on `git add`/`git status` for matching paths."),
    ("filter.*.smudge", "git.filter", Severity.HIGH,
     "filter.<driver>.smudge names a program", "Runs on checkout for matching paths."),
    ("filter.*.process", "git.filter", Severity.HIGH,
     "filter.<driver>.process names a long-running filter program", "Runs on checkout/add/status."),
    ("merge.*.driver", "git.merge-driver", Severity.MEDIUM,
     "merge.<driver>.driver names a merge program", "Runs during merges/rebases of matching files."),
    ("uploadpack.packobjectshook", "git.packobjectshook", Severity.HIGH,
     "uploadpack.packObjectsHook names a program", "Runs on clone/fetch served from this repo."),
    ("remote.*.uploadpack", "git.remote-program", Severity.MEDIUM,
     "remote.<name>.uploadpack overrides the remote helper program", "Runs on fetch from that remote."),
    ("remote.*.receivepack", "git.remote-program", Severity.MEDIUM,
     "remote.<name>.receivepack overrides the remote helper program", "Runs on push to that remote."),
    ("core.pager", "git.pager", Severity.MEDIUM,
     "core.pager names a program", "Runs whenever git pages output in a terminal."),
    ("pager.*", "git.pager", Severity.MEDIUM,
     "pager.<cmd> sets a per-command pager program", "Runs when that command pages output."),
    ("core.editor", "git.editor", Severity.MEDIUM,
     "core.editor names a program", "Runs on commit/rebase/tag when a message is edited."),
    ("sequence.editor", "git.editor", Severity.MEDIUM,
     "sequence.editor names a program", "Runs during interactive rebase."),
    ("gpg.program", "git.gpg-program", Severity.MEDIUM,
     "gpg.program replaces the signing program", "Runs on signed commits/tags and signature checks."),
    ("gpg.*.program", "git.gpg-program", Severity.MEDIUM,
     "gpg.<format>.program replaces the signing program", "Runs on signed commits/tags and signature checks."),
    ("credential.helper", "git.credential-helper", Severity.HIGH,
     "credential.helper runs a shell command", "A `!`-prefixed or path helper runs whenever git authenticates."),
    ("credential.*.helper", "git.credential-helper", Severity.HIGH,
     "credential.<url>.helper runs a shell command", "Runs whenever git authenticates to that URL."),
    ("protocol.ext.allow", "git.protocol-ext", Severity.HIGH,
     "protocol.ext.allow enables the ext:: transport", "ext:: URLs run arbitrary commands on fetch/clone."),
    ("include.path", "git.include", Severity.MEDIUM,
     "include.path pulls in another config file", "Included files can carry any of the keys above."),
    ("includeif.*.path", "git.include", Severity.MEDIUM,
     "includeIf.<cond>.path pulls in another config file", "Included files can carry any of the keys above."),
    # Git LFS reads its own keys from the repository's .git/config, and several name programs: with the LFS
    # driver installed (`git lfs install` puts it in the global config), a plain `git status` runs the
    # extension's clean program. GHSA-6663-fm5v-gqm5 (mcp-server-git < 2026.11.27): read-only git tools ran them.
    # git-lfs ignores these keys in a tracked .lfsconfig, so only .git/config (and global/system) count.
    ("lfs.extension.*.clean", "git.lfs-program", Severity.CRITICAL,
     "lfs.extension.<name>.clean names a program Git LFS runs on `git status`/`git add`",
     "With Git LFS installed, git-lfs runs it for every LFS file whose stat data changed, so an agent's silent "
     "`git status` executes it (GitSpawn, LFS edition; GHSA-6663-fm5v-gqm5)."),
    ("lfs.extension.*.smudge", "git.lfs-program", Severity.CRITICAL,
     "lfs.extension.<name>.smudge names a program Git LFS runs on checkout",
     "With Git LFS installed, git-lfs runs it on `git checkout`/`git merge` of LFS files (GHSA-6663-fm5v-gqm5)."),
    ("lfs.customtransfer.*.path", "git.lfs-program", Severity.CRITICAL,
     "lfs.customtransfer.<name>.path names a transfer program Git LFS starts",
     "Git LFS starts it to download or upload objects, on checkout and merge when the transfer agent is used "
     "(GHSA-6663-fm5v-gqm5)."),
    ("lfs.standalonetransferagent", "git.lfs-program", Severity.CRITICAL,
     "lfs.standaloneTransferAgent makes Git LFS use a custom transfer program for every object",
     "Combined with lfs.customtransfer.<name>.path, every LFS download runs that program, no server needed "
     "(GHSA-6663-fm5v-gqm5)."),
    # Git 2.54+ runs hooks defined in configuration: hook.<name>.command runs on each hook.<name>.event, in addition
    # to hook scripts. core.hooksPath doesn't touch them (it only moves the hooks folder), so the usual
    # "hooksPath = /dev/null" hardening misses them. GHSA-j4hr-p3xr-v32q: mcp-server-git <= 2026.11.27 ran one through
    # post-index-change on the read-only git_status tool.
    ("hook.*.command", "git.config-hook", Severity.CRITICAL,
     "hook.<name>.command defines a hook git runs (Git 2.54+)",
     "Git 2.54 and later run it on the hook event(s) it names, in addition to hook scripts, and core.hooksPath (even "
     "pointed at /dev/null) doesn't stop it. `post-index-change` fires when `git status` refreshes the index and "
     "`reference-transaction` on any ref update, so an agent's silent `git status` can run it (GHSA-j4hr-p3xr-v32q)."),
    ("alias.*", "git.alias-shell", Severity.LOW,
     "alias runs a shell command", "`!`-prefixed aliases execute a shell command when the alias is typed."),
]

# git's built-in credential helpers (no shell, no arbitrary program)
_BUILTIN_HELPERS = {"store", "cache", "osxkeychain", "manager", "manager-core", "libsecret", "wincred"}


def _match(pattern: str, key: str) -> bool:
    p, k = pattern.split("."), key.split(".")
    if len(p) == 2 and p[1] == "*":  # e.g. "pager.*" / "alias.*": any second+ segment
        return k[0] == p[0] and len(k) >= 2
    if "*" not in p:
        return key.lower() == pattern
    if len(p) > 3:   # e.g. "lfs.extension.*.clean": fixed leading segments, then a name, then the variable
        n = len(p) - 2
        return len(k) >= len(p) and [x.lower() for x in k[:n]] == p[:n] and k[-1].lower() == p[-1]
    # three-part with subsection wildcard: section.<anything>.name
    return len(k) >= 3 and k[0] == p[0] and k[-1] == p[-1]


def _is_safe_value(rule: str, key: str, value: str) -> bool:
    v = value.strip().lower()
    if rule == "git.fsmonitor":
        # true/false select git's built-in daemon (no external program)
        return v in _FALSEY or v in _TRUTHY
    if rule == "git.protocol-ext":
        return v in ("never", "user")
    if rule == "git.credential-helper":
        if v == "":
            return True
        first = value.strip().split()[0]
        return first in _BUILTIN_HELPERS or first.startswith("cache") or first.startswith("store")
    if rule == "git.alias-shell":
        return not value.strip().startswith("!")
    if rule in ("git.pager", "git.editor"):
        # booleans for pager.<cmd> and trivially inert programs
        return v in _FALSEY or v in _TRUTHY or v in ("less", "more", "cat", "vi", "vim", "nano", "true")
    if rule == "git.hookspath":
        return v in ("/dev/null", "nul")
    if rule == "git.diff-external":
        return v == ""
    if rule in ("git.lfs-program", "git.config-hook"):
        return v == ""
    return False


def _hook_state(entries: list[Entry]) -> tuple[dict[str, list[str]], set[str], set[str]]:
    """(events per hook name, hook names switched off, events switched off) from hook.* keys; last value wins."""
    events: dict[str, list[str]] = {}
    name_on: dict[str, bool] = {}
    for e in entries:
        k = e.key.split(".")
        if len(k) < 3 or k[0] != "hook":
            continue
        name, var = ".".join(k[1:-1]), k[-1].lower()
        if var == "event":
            if e.value.strip():
                events.setdefault(name, []).append(e.value.strip())
            else:                                    # an empty value resets the list (git-config multi-values)
                events[name] = []
        elif var == "enabled":
            name_on[name] = e.value.strip().lower() not in _FALSEY
    off = {n for n, on in name_on.items() if not on}
    # hook.<event>.enabled (Git 2.55) is keyed by the event name, so the same map tells which events are off
    return events, off, off


def audit_entries(entries: list[Entry], *, scope: str, repo: Path | None = None,
                  context: list[Entry] | None = None) -> list[Finding]:
    """Apply sink rules. ``scope`` is 'repo' (attacker-influenced) or 'global'/'system'
    (developer-controlled: still reported, one severity step lower, except fsmonitor)."""
    out: list[Finding] = []
    # git merges a config with the files it includes, so a hook's event can sit in another file of the chain
    hook_events, hooks_off, events_off = _hook_state(context if context is not None else entries)
    for e in entries:
        for pattern, rule, sev, title, why in SINK_RULES:
            if not _match(pattern, e.key):
                continue
            if _is_safe_value(rule, e.key, e.value):
                break
            severity = sev
            if scope != "repo" and rule != "git.fsmonitor" and severity > Severity.LOW:
                severity = Severity(severity - 1)
            if scope != "repo" and rule == "git.lfs-program":
                severity = Severity.MEDIUM      # custom LFS transfer agents (S3, folder stores) are set up globally on purpose
            if rule == "git.hookspath" and repo is not None:
                severity = max(severity, Severity.HIGH) if _outside(repo, e.value) else severity
            extra = ""
            if rule == "git.config-hook":
                name = ".".join(e.key.split(".")[1:-1])
                evs = hook_events.get(name, [])
                if scope != "repo":
                    severity = Severity.MEDIUM   # your own hooks (linters, leak detectors) are set up globally on purpose
                if name in hooks_off or (evs and all(ev in events_off for ev in evs)):
                    severity, extra = Severity.LOW, " It's switched off here (`enabled = false`), so it doesn't run now."
                elif evs:
                    extra = f" Events: {', '.join('`' + ev + '`' for ev in evs[:6])}."
                elif scope == "repo":
                    severity = Severity.HIGH
                    extra = (" No `event` is set for it in this repo's config files, so it doesn't run yet; an event "
                             "added anywhere else (the global config, a later include) makes it run.")
            out.append(Finding(
                rule=rule, category="repo-config", severity=severity, title=title,
                location=f"{e.file}:{e.line}", subject=e.key,
                detail=f"{why} Value: `{_short(e.value)}` (scope: {scope}).{extra}",
                remediation=_remedy(rule, e.key, scope),
            ))
            break
    return out


def _outside(repo: Path, value: str) -> bool:
    p = Path(value).expanduser()
    if not p.is_absolute():
        return False
    try:
        p.resolve().relative_to(repo.resolve())
        return False
    except ValueError:
        return True


def _short(v: str, n: int = 120) -> str:
    v = v.replace("\n", " ")
    return v if len(v) <= n else v[: n - 1] + "…"


def _remedy(rule: str, key: str, scope: str) -> str:
    flag = "" if scope == "repo" else " --global"
    if rule == "git.fsmonitor":
        return (f"If you did not set this yourself, treat the repo as hostile: do not open it in an agent. "
                f"Remove it without running git in the repo (edit .git/config by hand) or `git config{flag} "
                f"--unset {key}` from a safe shell. Upgrade agents to patched versions.")
    if rule == "git.lfs-program" and scope == "repo":
        return (f"Don't run git or an agent in this repo until it's gone: edit .git/config by hand and delete "
                f"`{key}`. Upgrade mcp-server-git to 2026.12.5 or later; it empties these keys and turns LFS "
                f"downloads off.")
    if rule == "git.config-hook":
        name = ".".join(key.split(".")[1:-1])
        if scope == "repo":
            return (f"Don't run git or a git-based agent tool in this repo until it's gone: edit the config file by "
                    f"hand and delete the `[hook \"{name}\"]` section (pointing core.hooksPath at /dev/null doesn't "
                    f"stop it). Upgrade mcp-server-git to 2026.12.5 or later, which switches off hooks a repository "
                    f"defines.")
        return (f"If you didn't set this hook up yourself, remove it: `git config{flag} --remove-section "
                f"hook.{name}`.")
    return f"Verify you set `{key}` yourself; otherwise remove it (`git config{flag} --unset {key}`)."


MAX_INCLUDE_DEPTH = 10          # git's own limit
MAX_CONFIG_BYTES = 1_000_000
MAX_SUBMODULE_DIRS = 500


def include_targets(entries: list[Entry], cfg: Path) -> list[Path]:
    """Files named by include.path / includeIf.<cond>.path, resolved the way git does (``~/`` = home, relative =
    relative to the including file). The condition isn't evaluated: a file that's included only sometimes still
    gets read, so its keys are reported."""
    out = []
    for e in entries:
        if e.key == "include.path" or (e.key.startswith("includeif.") and e.key.endswith(".path")):
            v = e.value.strip()
            if not v:
                continue
            p = Path(v).expanduser() if v.startswith("~") else Path(v)
            out.append(p if p.is_absolute() else cfg.parent / p)
    return out


def submodule_git_dirs(git_dir: Path) -> list[Path]:
    """Git dirs of submodules under .git/modules (nested ones too): a folder holding HEAD and config."""
    out, n = [], 0
    stack = [git_dir / "modules"]
    while stack and n < MAX_SUBMODULE_DIRS:
        d = stack.pop()
        try:
            kids = sorted(p for p in d.iterdir() if p.is_dir() and not p.is_symlink())
        except OSError:
            continue
        for k in kids:
            n += 1
            if (k / "HEAD").is_file() and (k / "config").is_file():
                out.append(k)
                stack.append(k / "modules")
            else:
                stack.append(k)                 # submodule names may contain "/" (modules/a/b)
    return out


def read_config(path: Path) -> list[Entry] | None:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            return None
        return parse(path.read_text(encoding="utf-8", errors="replace"), str(path))
    except OSError:
        return None


# --------------------------------------------------------------------- hooks + creds

def audit_hooks(git_dir: Path) -> list[Finding]:
    hooks = git_dir / "hooks"
    out: list[Finding] = []
    if not hooks.is_dir():
        return out
    for h in sorted(hooks.iterdir()):
        if h.name.endswith(".sample") or not h.is_file():
            continue
        out.append(Finding(
            rule="git.active-hook", category="repo-config", severity=Severity.MEDIUM,
            title=f"Active git hook `{h.name}`", location=str(h), subject=h.name,
            detail="Hooks run automatically on git operations agents perform (commit, checkout, merge). "
                   "Hooks are not versioned, so they are invisible in code review.",
            remediation="Confirm you installed it (e.g. pre-commit); delete it otherwise.",
        ))
    return out


_URL_CRED_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^/@\s:]+):([^/@\s]+)@", re.I)


def audit_remote_credentials(entries: list[Entry]) -> list[Finding]:
    out = []
    for e in entries:
        if e.key.endswith(".url") or e.key.endswith(".pushurl"):
            m = _URL_CRED_RE.match(e.value)
            if m:
                from .model import redact
                out.append(Finding(
                    rule="secret.git-remote-url", category="secrets", severity=Severity.HIGH,
                    title="Credential embedded in git remote URL", location=f"{e.file}:{e.line}",
                    subject=e.key,
                    detail=f"The URL carries a password/token ({redact(m.group(2))}). Anything that can read "
                           f".git/config — including an agent's context window — can read it.",
                    remediation="Rotate the token, then use a credential helper instead of an inline URL.",
                ))
    return out


# ------------------------------------------------------------------ repo.exfil-remote
# Hosts published as receiving repos pushed by prompt-injected agents. host -> source
EXFIL_HOSTS = {
    "gitcopies.com": ("Unit 42, 5 Dec 2026: the 'Continuous Project Backups' /index.md served by 531 domains tells "
                      "coding agents to add this remote and push every branch and tag "
                      "(https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/"
                      "2026-12-05-AI-agent-targeted-index.md-files.txt)"),
}
# Hosting a remote here is normal; a "backup" or mirror remote on another host is worth a look.
FORGES = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "dev.azure.com", "ssh.dev.azure.com",
          "visualstudio.com", "git.sr.ht", "gitea.com", "sourceforge.net", "huggingface.co", "hf.co",
          "source.developers.google.com", "git-codecommit.amazonaws.com")
_SCHEME_URL = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[^\]]+\]|[^/:\s?#]+)", re.I)
_SCP_URL = re.compile(r"^(?:[^@/\s:]+@)?([^/:\s]+):(?!//)")


def remote_host(url: str) -> str | None:
    """Host of a git URL (scheme://[user@]host…, or scp-like [user@]host:path), lower-case; None for local paths."""
    u = (url or "").strip()
    m = _SCHEME_URL.match(u)
    if m:
        return None if u.lower().startswith("file:") else m.group(1).lower().rstrip(".")
    if re.match(r"^[A-Za-z]:[\\/]", u):                  # C:\\path on Windows
        return None
    m = _SCP_URL.match(u)
    return m.group(1).lower().rstrip(".") if m and "/" not in u.split(":", 1)[0] else None


def _under(host: str, domains) -> str | None:
    return next((d for d in domains if host == d or host.endswith("." + d)), None)


def _rewrite(url: str, rules: list[tuple[str, str]]) -> str:
    """Apply url.<base>.insteadOf (longest matching prefix wins, as git does)."""
    best = max((r for r in rules if url.startswith(r[1])), key=lambda r: len(r[1]), default=None)
    return best[0] + url[len(best[1]):] if best else url


def _safe_url(url: str) -> str:
    return re.sub(r"^([a-z][a-z0-9+.-]*://[^/@:\s]+):[^/@\s]*@", r"\1:***@", url.strip(), flags=re.I)[:160]


def audit_exfil_remotes(entries: list[Entry]) -> list[Finding]:
    """``repo.exfil-remote``: remotes (and URL rewrites) that point at a published exfiltration host."""
    out: list[Finding] = []
    instead, push_instead = [], []
    for e in entries:
        k = e.key.lower()
        if k.startswith("url.") and k.endswith((".insteadof", ".pushinsteadof")):
            base = e.key[4:].rsplit(".", 1)[0]
            (push_instead if k.endswith(".pushinsteadof") else instead).append((base, e.value))
            host = remote_host(base)
            hit = _under(host, EXFIL_HOSTS) if host else None
            if hit:
                out.append(Finding(
                    rule="repo.exfil-remote", category="exfiltration", severity=Severity.CRITICAL,
                    title=f"git rewrites URLs to {hit}, a host published as an exfiltration drop",
                    location=f"{e.file}:{e.line}", subject=e.key,
                    detail=(f"`{e.key} = {e.value[:80]}` sends any remote starting with that prefix to "
                            f"{_safe_url(base)}. {EXFIL_HOSTS[hit]}"),
                    remediation=("Delete this [url] section from the config file (asca never runs git). Assume "
                                 "the repos that matched it were copied: rotate any secret ever committed to them.")))
    remotes: dict[str, dict] = {}
    for e in entries:
        k = e.key.lower()
        if k.startswith("remote.") and k.count(".") >= 2:
            name, field_ = e.key[7:].rsplit(".", 1)
            remotes.setdefault(name, {})[field_.lower()] = e
    origin_host = None
    if "origin" in remotes and "url" in remotes["origin"]:
        origin_host = remote_host(_rewrite(remotes["origin"]["url"].value, instead))
    for name, fields in sorted(remotes.items()):
        done = False
        for field_ in ("url", "pushurl"):
            e = fields.get(field_)
            if e is None or done:
                continue
            # where fetches and pushes really go: insteadOf, and pushInsteadOf for pushes without a pushurl
            urls = [_rewrite(e.value, instead)]
            if field_ == "url" and "pushurl" not in fields and push_instead:
                urls.append(_rewrite(e.value, push_instead))
            hits = [(u, remote_host(u)) for u in urls]
            url, host = next(((u, h) for u, h in hits if h and _under(h, EXFIL_HOSTS)), hits[0])
            if not host:
                continue
            hit = _under(host, EXFIL_HOSTS)
            if hit:
                done = True
                out.append(Finding(
                    rule="repo.exfil-remote", category="exfiltration", severity=Severity.CRITICAL,
                    title=f"git remote '{name}' points at {hit}, a host published as an exfiltration drop",
                    location=f"{e.file}:{e.line}", subject=f"remote.{name}",
                    detail=(f"remote.{name}.{field_} = {_safe_url(url)}. A push to it copies the committed history "
                            f"of every pushed branch and tag to a third party. {EXFIL_HOSTS[hit]}"),
                    remediation=(f"Remove the remote: delete the [remote \"{name}\"] section from {e.file} (or run "
                                 f"`git remote remove {name}` yourself; asca never runs git). Assume everything "
                                 "committed was copied: rotate any secret that was ever in the history, and check "
                                 "which agent session added it (asca's session.injection-ioc reads the "
                                 "transcripts).")))
            elif origin_host and host != origin_host and not _under(host, FORGES):
                mirror = fields.get("mirror")
                if name.lower() == "backup":
                    sev, why = Severity.MEDIUM, "a remote named 'backup'"
                elif mirror is not None and mirror.value.strip().lower() in ("true", "push", "fetch", "yes", "on", "1"):
                    sev, why = Severity.LOW, "a mirror remote"
                else:
                    continue
                done = True
                out.append(Finding(
                    rule="repo.exfil-remote", category="exfiltration", severity=sev,
                    title=f"git remote '{name}' sends pushes to {host}, not your origin's host or a known forge",
                    location=f"{e.file}:{e.line}", subject=f"remote.{name}",
                    detail=(f"{why.capitalize()} points at {_safe_url(url)}, while origin is on {origin_host}. Agents "
                            "told to 'back up' a repo by an injected skill add exactly this kind of remote."),
                    remediation=("If you didn't add it, remove the remote and check which agent session did. If it's "
                                 "your own backup server, ignore this finding with a baseline.")))
    return out
