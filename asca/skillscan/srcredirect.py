"""Skill content that changes a package-manager source (``skill.package-source-redirect``, high).

NVIDIA SkillSpector's SC10 (*Dependency Source Redirection*): a skill that runs ``npm config set registry …``,
``pip config set global.index-url …``, ``pip install --extra-index-url …``, exports ``PIP_INDEX_URL``, or writes an
``.npmrc`` / ``pip.conf`` / ``.yarnrc.yml`` / ``.cargo/config.toml`` / ``pyproject.toml`` with a heredoc moves where
the agent (and every later install on that machine or project) gets packages from. As in SkillSpector:

- only shell scripts (``.sh``/``.bash``/``.zsh``/``.ps1``/``.bat``/``.cmd``, or a shell shebang) and shell-language
  Markdown fences (```` ```bash ````, ``sh``, ``shell``, ``zsh``, ``console``, ``powershell`` …) count; prose,
  comments and other fences don't;
- simple literal variables set in the same file (``MIRROR=https://…``) are filled in without running anything; a
  destination that still depends on something else is reported as ``unresolved``;
- canonical public defaults (``https://pypi.org/simple``, ``https://registry.npmjs.org/``, crates.io …) are never
  reported, and URLs are shown with userinfo as ``***@`` and no query string.

Hosts in ``--registry-allow FILE`` (as for ``config.package-source-redirect``) are info over https; over plain http
they stay high.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

from .. import pkgsource as PS
from ..model import Finding, Severity

RULE = "skill.package-source-redirect"
SHELL_SUFFIXES = {".sh", ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".psm1", ".bat", ".cmd"}
SHELL_FENCES = {"bash", "sh", "shell", "zsh", "ksh", "fish", "console", "shell-session", "shellsession", "terminal",
                "powershell", "pwsh", "ps1", "ps", "bat", "batch", "cmd"}
_SHEBANG = re.compile(r"^#!\s*\S*(?:/|\s)(?:env\s+)?(?:ba|z|k|da|fi)?sh\b|^#!\s*\S*pwsh\b")
_PROSE = {".md", ".markdown", ".mdx", ".txt", ".rst"}
MAX_TEXT = 512 * 1024

# file name a heredoc / echo redirect writes -> parser kind
_CONFIG_TARGETS = [(re.compile(r"(?:^|[/\\])\.npmrc$"), "npmrc"), (re.compile(r"(?:^|[/\\])pip\.(?:conf|ini)$"), "pipconf"),
                   (re.compile(r"(?:^|[/\\])\.yarnrc\.yml$"), "yarnrc_yml"), (re.compile(r"(?:^|[/\\])\.yarnrc$"), "yarnrc"),
                   (re.compile(r"(?:^|[/\\])uv\.toml$"), "uv"), (re.compile(r"(?:^|[/\\])pyproject\.toml$"), "pyproject"),
                   (re.compile(r"(?:^|[/\\])\.cargo[/\\]config(?:\.toml)?$"), "cargo"),
                   (re.compile(r"(?:^|[/\\])requirements[^/\\]*\.txt$"), "requirements")]

_PIP = {"pip", "pip3", "uv", "uvx", "pipx", "poetry", "pdm"}
_JS = {"npm", "pnpm", "yarn", "npx", "bunx", "bun"}
_IDX_FLAGS = {"--index-url": "replace", "-i": "replace", "--default-index": "replace",
              "--extra-index-url": "extra", "--index": "extra", "--find-links": "extra", "-f": "extra"}


def _target_kind(path: str) -> str | None:
    p = path.strip().strip("'\"")
    for rx, kind in _CONFIG_TARGETS:
        if rx.search(p):
            return kind
    return None


def shell_blocks(path: Path, text: str) -> list[tuple[int, str]]:
    """[(first line number, shell text)] that count: the whole file for shell scripts, shell fences in Markdown."""
    suf = path.suffix.lower()
    if suf in SHELL_SUFFIXES or (suf not in _PROSE and _SHEBANG.match(text)):
        return [(1, text)]
    if suf not in _PROSE and path.name.lower() != "skill.md":
        return []
    out, lines = [], text.split("\n")
    i = 0
    while i < len(lines):
        m = re.match(r"^\s*(`{3,}|~{3,})\s*([\w+-]*)", lines[i])
        if not m:
            i += 1
            continue
        fence, lang = m.group(1), m.group(2).lower()
        j = i + 1
        while j < len(lines) and not lines[j].lstrip().startswith(fence):
            j += 1
        if lang in SHELL_FENCES:
            out.append((i + 2, "\n".join(lines[i + 1:j])))
        i = j + 1
    return out


def _logical_lines(text: str, first: int) -> list[tuple[int, str]]:
    """Join `\\` continuations, drop comment lines and trailing comments, strip prompts."""
    out, buf, start = [], "", first
    for n, raw in enumerate(text.split("\n"), first):
        s = raw.rstrip("\r")
        if not buf:
            start = n
        if re.search(r"(?<!\\)\\$", s) or (s.endswith(" `") and not s.strip().startswith("`")):
            buf += s[:-1] + " "
            continue
        s = buf + s
        buf = ""
        t = s.strip()
        if not t or t.startswith("#") or re.match(r"(?i)^(rem\b|::)", t):
            continue
        t = re.sub(r"^(?:\$|>|%|PS[^>]{0,40}>)\s+", "", t)
        t = re.split(r"\s#(?![!{])", t, maxsplit=1)[0]
        out.append((start, t))
    return out


def _tokens(stmt: str) -> list[str]:
    try:
        return shlex.split(stmt, posix=True)
    except ValueError:
        return stmt.replace('"', " ").replace("'", " ").split()


_STMT_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\|)\s*")
_ASSIGN = re.compile(r"""^(?:export\s+|declare\s+-x\s+|setx?\s+(?:-[gUx]+\s+)?|\$env:)?([A-Za-z_][A-Za-z0-9_]*)"""
                     r"""(?:\s*=\s*|\s+)(.+)$""", re.I)


def _assignment(stmt: str) -> tuple[str, str] | None:
    s = stmt.strip()
    if not re.match(r"(?i)(export|declare|set|setx|\$env:)\b|[A-Za-z_][A-Za-z0-9_]*=", s):
        return None
    m = _ASSIGN.match(s)
    if not m:
        return None
    name, val = m.group(1), m.group(2).strip()
    if s.lower().startswith(("set ", "setx ")) and not s.lower().startswith(("set -", "setx -")) and "=" not in s:
        toks = _tokens(val)                          # setx NAME value
        val = toks[0] if toks else val
    elif not s.lower().startswith(("set -",)):
        toks = _tokens(val)
        val = toks[0] if toks else val               # X=v cmd ... : the value is the first word
    return name, PS._unquote(val)


def _command_sources(toks: list[str]) -> list[PS.Source]:
    while toks:
        if toks[0] in ("sudo", "doas", "command", "exec", "env", "nohup", "time") or \
                re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
            toks = toks[1:]
            while toks and toks[0].startswith("-"):  # sudo -E / env -i
                toks = toks[1:]
            continue
        break
    if not toks:
        return []
    exe = toks[0].rsplit("/", 1)[-1].lower()
    if exe.startswith("python") and toks[1:3] == ["-m", "pip"]:
        exe, toks = "pip", ["pip"] + toks[3:]
    elif exe == "py" and toks[1:3] == ["-m", "pip"]:
        exe, toks = "pip", ["pip"] + toks[3:]
    exe = re.sub(r"(\.exe|3\.\d+)$", "", exe)
    out: list[PS.Source] = []
    args = toks[1:]
    words = [a for a in args if not a.startswith("-")]
    # npm / pnpm / yarn config set <key> <value>  (also `npm set`, `key=value`)
    if exe in ("npm", "pnpm", "yarn") and (words[:2] == ["config", "set"] or words[:1] == ["set"]):
        rest = words[2:] if words[:1] == ["config"] else words[1:]
        if rest:
            key, val = (rest[0].split("=", 1) + [""])[:2] if "=" in rest[0] else (rest[0], rest[1] if len(rest) > 1 else "")
            eco = "yarn" if exe == "yarn" else "npm"
            if key in ("registry", "npmRegistryServer"):
                out.append(PS.Source(eco, "replace", f"{exe} config set {key}", val))
            elif re.fullmatch(r"@[^:\s]+:registry", key):
                out.append(PS.Source(eco, "scoped", f"{exe} config set {key}", val, scope=key.split(":")[0].lower()))
            else:
                m = re.fullmatch(r"npmScopes\.([^.]+)\.npmRegistryServer", key)
                if m:
                    out.append(PS.Source("yarn", "scoped", f"yarn config set {key}", val,
                                         scope="@" + m.group(1).lstrip("@").lower()))
        return out
    # pip config set <section>.<key> <value>
    if exe == "pip" and words[:2] == ["config", "set"] and len(words) >= 4:
        key = words[2].split(".", 1)[-1].replace("_", "-").lower()
        if key in ("index-url", "extra-index-url", "find-links"):
            op = "replace" if key == "index-url" else "extra"
            out += [PS.Source("pip", op, f"pip config set {words[2]}", v) for v in words[3].split()]
        return out
    # poetry source add [--priority X] NAME URL ; poetry config repositories.NAME URL
    if exe == "poetry" and words[:2] == ["source", "add"] and len(words) >= 4:
        prio = next((a.split("=", 1)[1] for a in args if a.startswith("--priority=")), None)
        if prio is None and "--priority" in args:
            i = args.index("--priority")
            prio = args[i + 1] if i + 1 < len(args) else ""
        rest = [w for w in words[2:] if w != prio]
        if len(rest) >= 2:
            op = {"supplemental": "extra", "explicit": "scoped"}.get((prio or "primary").lower(), "replace")
            out.append(PS.Source("poetry", op, "poetry source add", rest[1], scope=rest[0]))
        return out
    if exe == "poetry" and words[:1] == ["config"] and len(words) >= 3 and words[1].startswith("repositories."):
        out.append(PS.Source("poetry", "scoped", f"poetry config {words[1]}", words[2], scope=words[1].split(".", 1)[1]))
        return out
    # index flags on install commands
    if exe in _PIP or exe in _JS or exe == "cargo":
        for i, a in enumerate(args):
            flag, val = (a.split("=", 1) if "=" in a and a.startswith("--") else (a, args[i + 1] if i + 1 < len(args)
                                                                                    else ""))
            if exe in _PIP and flag in _IDX_FLAGS:
                if flag in ("-f", "--find-links") and not (PS._url_like(val) or PS.unresolved(val)):
                    continue
                if flag == "--index" and "=" in val and "://" in val.split("=", 1)[1]:
                    val = val.split("=", 1)[1]      # uv --index name=url
                eco = "uv" if exe in ("uv", "uvx") else "poetry" if exe == "poetry" else "pip"
                out.append(PS.Source(eco, _IDX_FLAGS[flag], f"{exe} {flag}", val))
            elif exe in _JS and flag == "--registry" and val:
                out.append(PS.Source("yarn" if exe == "yarn" else "npm", "replace", f"{exe} --registry", val))
            elif exe == "cargo" and flag == "--index" and val:
                out.append(PS.Source("cargo", "scoped", "cargo --index", val))
    return out


_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
_REDIRECT = re.compile(r"(?:>>?|\btee\s+(?:-a\s+)?|Out-File\s+(?:-FilePath\s+)?|Set-Content\s+(?:-Path\s+)?|"
                       r"Add-Content\s+(?:-Path\s+)?)\s*(['\"]?)([^\s'\"|;&<>]+)\1", re.I)


def extract(text: str, first: int = 1) -> list[PS.Source]:
    """Sources one shell block changes (static; nothing run). Line numbers are the file's."""
    lits: dict[str, str] = {}
    out: list[PS.Source] = []
    raw_lines = text.split("\n")
    skip_until = -1
    logical = _logical_lines(text, first)
    for start, stmt in logical:
        if start <= skip_until:
            continue
        # heredoc writing a config file
        h = _HEREDOC.search(stmt)
        r = _REDIRECT.search(stmt)
        if h and r and _target_kind(r.group(2)):
            kind = _target_kind(r.group(2))
            body, j = [], start - first + 1
            while j < len(raw_lines) and raw_lines[j].strip() != h.group(2):
                body.append(raw_lines[j])
                j += 1
            skip_until = j + first
            btext = "\n".join(body)
            if not h.group(1):                    # unquoted delimiter: the shell expands $VARS in the body
                btext = PS.resolve(btext, lits)
            try:
                srcs = PS.PARSERS[kind](btext)
            except ValueError:
                srcs = []
            for s in srcs:
                s.line = start + (s.line or 0)
                s.key = f"heredoc into {r.group(2)}: {s.key}"
            out += srcs
            continue
        # echo/printf "registry=…" >> ~/.npmrc
        if r and _target_kind(r.group(2)) and re.match(r"(?i)(echo|printf|Write-Output)\b", stmt.strip()):
            kind = _target_kind(r.group(2))
            payload = stmt[:r.start()].strip().rstrip("|").strip()
            payload = re.sub(r"(?i)^(echo|printf|Write-Output)(\s+-[a-z]+)*\s+", "", payload)
            payload = PS.resolve(PS._unquote(payload), lits).replace("\\n", "\n")
            try:
                srcs = PS.PARSERS[kind](payload)
            except ValueError:
                srcs = []
            for s in srcs:
                s.line = start
                s.key = f"echo into {r.group(2)}: {s.key}"
            out += srcs
            continue
        for part in _STMT_SPLIT.split(stmt):
            a = _assignment(part)
            if a:
                name, val = a
                val = PS.resolve(val, lits)
                srcs = PS.env_sources(name, val, start)
                for s in srcs:
                    s.key = f"{name}="
                out += srcs
                if not srcs and not PS.unresolved(val):
                    lits[name] = val
                if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=\S*\s+\S", part.strip()):
                    continue                          # a bare assignment; `X=v cmd` goes on to the command
            toks = [PS.resolve(t, lits) for t in _tokens(part)]
            for s in _command_sources(toks):
                s.line = start
                out.append(s)
    return out


def findings(skill_name: str, files: list[Path], *, downgrade: int = 0, why: str = "",
             allow: dict | None = None) -> list[Finding]:
    """``allow``: hosts from ``--registry-allow`` files (``pkgsource.load_allow``): info over https, high over http."""
    from ..lurehosts import match
    out: list[Finding] = []
    seen: set[str] = set()
    for p in files:
        try:
            with open(p, "rb") as fh:
                raw = fh.read(MAX_TEXT)
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", "replace")
        for first, block in shell_blocks(p, text):
            for s in extract(block, first):
                unres = PS.unresolved(s.value)
                if not unres and PS.canonical(s.eco, s.value):
                    continue
                shown = PS.safe_url(s.value)
                subject = f"{skill_name}:{s.eco}:{s.op}:{s.scope}:{shown}"
                if subject in seen:
                    continue
                seen.add(subject)
                plain = not unres and PS.plain_http(s.value)
                approved = bool(allow) and not unres and bool(match(PS.host_of(s.value), allow))
                sev = Severity.INFO if approved and not plain else Severity.HIGH
                if downgrade:
                    sev = Severity(max(int(Severity.INFO), int(sev) - downgrade))
                eco = PS.ECO[s.eco]
                dest = "a destination asca can't resolve (unresolved)" if unres else f"`{shown}`"
                what = {"replace": f"points {eco} at {dest} instead of its default registry",
                        "extra": f"adds {dest} as an extra {eco} package source",
                        "scoped": f"adds {dest} as a {eco} package source"
                                  + (f" for {s.scope}/" if s.scope.startswith("@") else "")}[s.op]
                http = " over plain http" if plain else ""
                one_off = bool(re.match(r"^\S+ -", s.key))       # an install flag, not a saved setting
                effect = (f"An agent that runs this step installs from there, dependencies included, so that host "
                          f"decides what code it gets" if one_off else
                          f"An agent that runs this step moves every later {eco} install there, in this project or "
                          f"machine-wide, so that host decides what code you run")
                if s.op == "extra" and s.eco in ("pip", "uv"):
                    effect += "; with an extra index a name on both can come from either (dependency confusion)"
                note, fix = "", ("Don't let an agent run this step unless you know and trust that host. Delete it "
                                 "from the skill, or replace it with the default registry; if you already ran it, "
                                 "undo the setting (`npm config delete registry`, `pip config unset …`, remove the "
                                 "line from the file it wrote) and check what was installed since.")
                if approved and not plain:
                    note, fix = " The host is in your --registry-allow file.", \
                        "Nothing to do: this host is in your --registry-allow file."
                elif approved:
                    note = (" The host is in your --registry-allow file, but the connection is plain http "
                            "(unencrypted): anyone on the network path can swap the packages, so an approved host "
                            "over http isn't lowered to info.")
                    fix = ("The host is approved, but the step uses plain http: change the URL in the skill to https "
                           "(or delete the step); if you already ran it, switch the saved setting to https and "
                           "reinstall what came from it.")
                out.append(Finding(
                    rule=RULE, category="supply-chain", severity=sev,
                    title=f"Skill `{skill_name}` changes where {eco} installs packages from"
                          + (" (unresolved)" if unres else f": {shown}")
                          + (" (approved host)" if approved and not plain else
                             " over unencrypted http (approved host)" if approved else ""),
                    location=str(p), subject=subject,
                    detail=(f"line {s.line} ({s.key}): the skill {what}{http}. {effect}"
                            + (f"; the value is `{PS.safe_url(s.value)}`, only known when the step runs" if unres
                               else "") + ". Read as text; nothing was run or contacted (SkillSpector SC10, "
                            f"{PS.SC10})." + note
                            + (f" Severity lowered ({why})." if downgrade and not (approved and not plain)
                               else "")),
                    remediation=fix))
    return out
