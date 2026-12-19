"""Install and fetch references in skills, matched against a rotsquatting list (skill.dangling-reference).

A skill tells the agent to `pip install X`, `npx -y Y`, `git clone https://github.com/o/r`, `docker run Z`…
When X/Y/o/Z was deleted, renamed or never registered, whoever registers it first decides what every agent
following the skill runs. Bloom Security calls this *skill rotsquatting* (Project Dibs, Dec 2026:
https://bloom.security/blog/skill-rotsquatting) and published the names it found in public skills, each
marked `Registerable`, `Owner-controlled` or `Protected by Bloom`.

This module reads skill files as text (nothing is run or fetched) and pulls out every name an install or fetch
command would resolve: pip / uv / uvx / pipx, npm / npx / pnpm / yarn / bun / bunx, git clone and GitHub URLs,
raw.githubusercontent / jsDelivr / unpkg, docker pull/run, brew tap/install, cargo / gem / go install,
`--install-extension`, Deno `npm:`/`jsr:` specifiers and MCP launch configs (`"command": "npx", "args": [...]`).

Findings (built in :func:`findings`):

- ``skill.dangling-reference``: the name is in the user's rotsquatting list (Registerable = high,
  Owner-controlled = medium, Protected by Bloom = low: Bloom holds a placeholder there now), or it is an npm
  package under ``@anthropic/``, a scope that isn't Anthropic's (Anthropic publishes under ``@anthropic-ai/``;
  Bloom found 549 skills referencing ``@anthropic/`` packages that don't exist) = medium.
- ``skill.unpinned-install``: a registry install with no exact version (low): the agent gets whatever is
  newest when it runs, which is also how a newly claimed name reaches it.

Bloom's CSV carries no licence, so asca doesn't ship it: `asca-skills update-rotsquat-list` downloads it to
the state folder, or pass any file in the same format with `--rotsquat-list`.
"""
from __future__ import annotations

import csv
import io
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from ..model import Finding, Severity

BLOOM_CSV_URL = ("https://raw.githubusercontent.com/bloom-security/project-dibs/main/skill-rotsquatting/"
                 "affected-skills.csv")
BLOOM_BLOG = "https://bloom.security/blog/skill-rotsquatting"
COLUMNS = ("Reference Status", "Rotted Reference Type", "Rotted Reference Name")

STATUS_SEVERITY = {"registerable": Severity.HIGH, "owner-controlled": Severity.MEDIUM,
                   "protected by bloom": Severity.LOW}
STATUS_WHY = {
    "registerable": "Nobody owns this name: anyone can register it today and publish whatever they like under it.",
    "owner-controlled": ("The name is missing, but only whoever holds the parent account/scope/tap can create it. "
                         "The install fails for everyone today and becomes registerable the moment that owner "
                         "deletes or renames the parent."),
    "protected by bloom": ("Bloom registered this name defensively and holds an inert placeholder there, so the "
                           "install now fetches a placeholder, not what the skill's author meant."),
}

# Bloom's `Rotted Reference Type` values -> asca's reference kinds
TYPE_KIND = {
    "github repo": "github-repo", "github account": "github-account", "github pages": "github-pages",
    "npm": "npm", "pypi": "pypi", "homebrew": "homebrew", "domain": "domain", "docker": "docker",
    "docker hub": "docker", "rust crate": "cargo", "go module": "go", "vs code ext.": "vscode",
    "rubygem": "gem", "ruby gem": "gem", "jsr": "jsr",
}
KIND_LABEL = {"pypi": "PyPI project", "npm": "npm package", "github": "GitHub repository",
              "github-pages": "GitHub Pages site", "docker": "container image", "homebrew": "Homebrew formula/tap",
              "cargo": "Rust crate", "gem": "Ruby gem", "go": "Go module", "vscode": "editor extension",
              "jsr": "JSR package", "domain": "domain"}
REGISTRY_KINDS = ("pypi", "npm", "cargo", "gem", "go")   # kinds where "unpinned" means something

# vendor-looking npm scopes that belong to someone else (Bloom, Dec 2026): scope -> the vendor's real scope
LOOKALIKE_SCOPES = {"@anthropic": "@anthropic-ai"}

MAX_TEXT = 512 * 1024


# ------------------------------------------------------------------ the list

@dataclass
class Snapshot:
    """Names from a rotsquatting list: (kind, name) -> status (lower-case)."""
    entries: dict[tuple[str, str], str] = field(default_factory=dict)
    source: str = ""
    rows: int = 0

    def status(self, kind: str, name: str) -> tuple[str, str] | None:
        """(status, matched kind) for a reference; github refs also match their account."""
        name = name.lower()
        if kind == "github":
            st = self.entries.get(("github-repo", name))
            if st:
                return st, "github-repo"
            owner = name.split("/")[0]
            st = self.entries.get(("github-account", owner))
            return (st, "github-account") if st else None
        if kind == "github-pages":
            for k in (name, name.split("/")[0]):
                if ("github-pages", k) in self.entries:
                    return self.entries[("github-pages", k)], "github-pages"
            owner = name.split(".github.io")[0]
            st = self.entries.get(("github-account", owner))
            return (st, "github-account") if st else None
        if kind == "domain":
            parts = name.split(".")
            for i in range(len(parts) - 1):
                st = self.entries.get(("domain", ".".join(parts[i:])))
                if st:
                    return st, "domain"
            return None
        if kind == "go":
            parts = name.split("/")
            for i in range(len(parts), 0, -1):
                st = self.entries.get(("go", "/".join(parts[:i])))
                if st:
                    return st, "go"
            return None
        st = self.entries.get((kind, normalize(kind, name)))
        return (st, kind) if st else None


def normalize(kind: str, name: str) -> str:
    n = name.strip().lower()
    if kind == "pypi":
        return re.sub(r"[-_.]+", "-", n)
    if kind == "docker":
        n = re.sub(r"^(docker\.io|index\.docker\.io|registry-1\.docker\.io)/", "", n)
        return n[len("library/"):] if n.startswith("library/") else n
    return n


def load_snapshot(path: Path) -> Snapshot:
    """Read a rotsquatting list in Bloom's CSV format. Leading `#` lines are comments (the downloader writes
    source and date there). Raises ValueError for a file without the needed columns."""
    raw = Path(path).read_text(encoding="utf-8-sig")
    lines = raw.splitlines(keepends=True)
    while lines and lines[0].lstrip().startswith("#"):
        lines.pop(0)
    reader = csv.DictReader(io.StringIO("".join(lines)))
    missing = [c for c in COLUMNS if c not in (reader.fieldnames or [])]
    if missing:
        raise ValueError(f"{path}: not a rotsquatting list (missing column(s): {', '.join(missing)}; expected "
                         f"Bloom's affected-skills.csv format)")
    snap = Snapshot(source=str(path))
    for row in reader:
        snap.rows += 1
        kind = TYPE_KIND.get((row.get("Rotted Reference Type") or "").strip().lower())
        name = (row.get("Rotted Reference Name") or "").strip()
        status = (row.get("Reference Status") or "").strip().lower()
        if not kind or not name or not status:
            continue
        key = (kind, normalize(kind, name))
        old = snap.entries.get(key)
        # the same name under two statuses (rows from different dates): keep the riskier one
        if old is None or _rank(status) > _rank(old):
            snap.entries[key] = status
    return snap


def _rank(status: str) -> int:
    return int(STATUS_SEVERITY.get(status, Severity.MEDIUM))


def fetch_bloom_csv(dest: Path, *, timeout: float = 60.0, urlopen=None) -> int:
    """Download Bloom's list to *dest* (only on explicit request: `asca-skills update-rotsquat-list`).
    Returns the row count; raises ValueError/OSError on failure and leaves an existing file alone."""
    import datetime
    import urllib.request
    opener = urlopen or urllib.request.urlopen
    req = urllib.request.Request(BLOOM_CSV_URL, headers={"User-Agent": "asca-skills"})
    with opener(req, timeout=timeout) as resp:
        body = resp.read(64 * 1024 * 1024).decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(body))
    if any(c not in (reader.fieldnames or []) for c in COLUMNS):
        raise ValueError("downloaded file doesn't have the expected columns; keeping the previous list")
    rows = sum(1 for _ in reader)
    if not rows:
        raise ValueError("downloaded list is empty; keeping the previous list")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_text(f"# source: {BLOOM_CSV_URL}\n# fetched: {stamp}\n# Bloom Security, Project Dibs ({BLOOM_BLOG})\n"
                   + body.replace("\r\n", "\n"), encoding="utf-8")
    tmp.replace(dest)
    return rows


# ------------------------------------------------------------------ extraction

@dataclass(frozen=True)
class Ref:
    kind: str          # pypi | npm | github | github-pages | docker | homebrew | cargo | gem | go | vscode | jsr | domain
    name: str          # normalised name the registry resolves
    spec: str          # as written (with version)
    pinned: bool
    via: str           # "pip install", "npx", "URL", …
    line: int
    text: str


_PLACEHOLDER = re.compile(r"[<>{}$%*\[\]]|\.\.\.|…|^(your|my)[-_]|[-_](name|here)$|^(example|foo|bar|baz|pkg|package|"
                          r"package-name|name|owner|user|org|repo|image|tool|xxx+|placeholder)$|example", re.I)
_SEP = re.compile(r"\s*(?:&&|\|\||;|\||\)|`|\$\(|\bthen\b|\bdo\b)\s*")
_STARTERS = re.compile(
    r"(?<![\w./@:-])(?:"
    r"python(?:3(?:\.\d+)?)?\s+-m\s+pip|py\s+-m\s+pip|pip3?(?:\.\d+)?|uv\s+pip|uv\s+tool\s+(?:install|run)|uv\s+add|"
    r"uvx|pipx|poetry\s+add|npm|npx|pnpm|yarn|bunx|bun|deno|git|docker|podman|brew|cargo|gem|go|"
    r"code|code-insiders|cursor|codium|windsurf)(?=\s)")


def _join_continuations(text: str) -> tuple[str, list[int]]:
    """Join `\\`-newline continuations (and PowerShell's backtick) keeping each output line's source line."""
    out, lines, start = [], [], 1
    buf = ""
    for i, ln in enumerate(text.split("\n"), 1):
        s = ln.rstrip("\r")
        if not buf:
            start = i
        if re.search(r"(?<!\\)\\$", s) or (s.endswith(" `") and not s.strip().startswith("`")):
            buf += s[:-1] + " "
            continue
        out.append(buf + s)
        lines.append(start)
        buf = ""
    if buf:
        out.append(buf)
        lines.append(start)
    return "\n".join(out), lines


def _tokens(chunk: str) -> list[str]:
    try:
        return shlex.split(chunk, comments=False, posix=True)
    except ValueError:
        return chunk.replace('"', " ").replace("'", " ").split()


def _clean(tok: str) -> str:
    return tok.strip().strip("'\"`,;:()[]").rstrip(".")


def _ok_name(name: str) -> bool:
    return bool(name) and not _PLACEHOLDER.search(name) and len(name) <= 214


# options that take a value, per tool (anything else starting with '-' is a flag)
_PIP_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
              "--extra-index-url", "-t", "--target", "--prefix", "--root", "-f", "--find-links", "--python",
              "--platform", "--python-version", "--implementation", "--abi", "--src", "--upgrade-strategy",
              "--progress-bar", "--cache-dir", "--log", "--proxy", "--retries", "--timeout", "--trusted-host",
              "--cert", "--client-cert", "--exists-action", "--global-option", "--config-settings", "-C",
              "--only-binary", "--no-binary", "--report", "--index", "--default-index", "--group", "--extra",
              "--with", "-w", "--python-preference", "--resolution", "--prerelease", "--index-strategy",
              "--keyring-provider", "--suffix", "--pip-args", "--spec", "--include-deps", "--dev-group",
              "--optional", "--package", "--directory", "--project", "-p", "--source", "-G", "--editable"}
_NPM_VALUE = {"--registry", "--prefix", "-C", "--cwd", "--tag", "--workspace", "-w", "--filter", "-F",
              "--userconfig", "--cache", "--omit", "--include", "--location", "--node-options", "--shell",
              "-c", "--call", "--package", "-p", "--save-prefix"}
_DOCKER_VALUE = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "--network",
                 "--net", "--entrypoint", "--env-file", "-u", "--user", "--mount", "--platform", "-l", "--label",
                 "--gpus", "--add-host", "--restart", "-m", "--memory", "--cpus", "--device", "--ulimit",
                 "--hostname", "-h", "--cap-add", "--cap-drop", "--security-opt", "--shm-size", "--pull",
                 "--runtime", "--log-driver", "--log-opt", "--tmpfs", "--dns", "--ipc", "--pid", "--memory-swap",
                 "--group-add", "--link", "--expose", "--health-cmd", "--stop-signal", "--volumes-from",
                 "--cidfile", "--cgroupns", "--uts", "--userns", "--cpu-shares", "--cpuset-cpus", "-a",
                 "--attach", "--detach-keys", "--label-file", "--mac-address", "--ip", "--ip6",
                 "--network-alias", "--storage-opt", "--sysctl", "--isolation", "--domainname"}
_CARGO_VALUE = {"--version", "--vers", "--git", "--branch", "--tag", "--rev", "--path", "--root", "--registry",
                "--index", "--features", "-F", "--target", "--target-dir", "--profile", "-j", "--jobs", "--bin",
                "--example", "--config", "-Z"}
_GEM_VALUE = {"-v", "--version", "-i", "--install-dir", "-n", "--bindir", "-s", "--source", "--platform", "-P",
              "--trust-policy", "-g", "--file", "--document"}


def _positionals(args: list[str], value_opts: set[str]) -> tuple[list[str], dict[str, str]]:
    pos, opts = [], {}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos += args[i + 1:]
            break
        if a.startswith("-") and len(a) > 1:
            if "=" in a:
                k, v = a.split("=", 1)
                opts[k] = v
            elif a in value_opts:
                opts[a] = args[i + 1] if i + 1 < len(args) else ""
                i += 1
            else:
                opts[a] = ""
        else:
            pos.append(a)
        i += 1
    return pos, opts


_PEP508 = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def _pypi(spec: str, via: str, line: int, text: str) -> list[Ref]:
    spec = _clean(spec)
    if spec.startswith("git+"):
        return _url_refs(spec[4:], line, text, via)
    if not spec or "/" in spec or "\\" in spec or spec.startswith(".") or "://" in spec or \
            spec.endswith((".whl", ".tar.gz", ".zip", ".txt", ".toml", ".cfg", ".py")):
        return []
    if "@" in spec and not re.search(r"\s@\s|@\s", spec):     # uvx pkg@1.2 / pkg@latest
        name, _, ver = spec.partition("@")
        pinned = bool(re.match(r"^\d[\w.+!-]*$", ver))
    else:
        m = _PEP508.match(spec)
        if not m:
            return []
        name, rest = m.group(1), m.group(3).strip()
        pinned = bool(re.match(r"^===?\s*\d", rest))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) or not _ok_name(name) or name.lower() in ("pip", "-"):
        return []
    return [Ref("pypi", normalize("pypi", name), spec, pinned, via, line, text)]


def _npm(spec: str, via: str, line: int, text: str) -> list[Ref]:
    spec = _clean(spec)
    if spec.startswith("npm:"):
        spec = spec[4:]
    if not spec or spec.startswith((".", "/", "~", "file:", "link:", "workspace:")) or "\\" in spec:
        return []
    if "://" in spec or spec.startswith(("git+", "github:", "git@")):
        return _url_refs(spec.replace("github:", "https://github.com/").replace("git+", ""), line, text, via)
    m = re.fullmatch(r"(@[a-z0-9][\w.~-]*/[a-z0-9][\w.~-]*|[a-z0-9][\w.~-]*)(?:@(\S*))?", spec, re.I)
    if not m:
        m2 = re.fullmatch(r"([A-Za-z0-9][\w.-]*)/([A-Za-z0-9][\w.-]*)(#\S*)?", spec)   # npm i owner/repo = GitHub
        if m2 and _ok_name(m2.group(1)) and _ok_name(m2.group(2)):
            return [Ref("github", f"{m2.group(1)}/{m2.group(2)}".lower(), spec, bool(m2.group(3)), via, line,
                        text)]
        return []
    name, ver = m.group(1), m.group(2) or ""
    if not all(_ok_name(p) for p in name.lstrip("@").split("/")):
        return []
    pinned = bool(re.match(r"^\d+\.\d+\.\d+[\w.+-]*$", ver))
    return [Ref("npm", name.lower(), spec, pinned, via, line, text)]


def _image(spec: str, via: str, line: int, text: str) -> list[Ref]:
    spec = _clean(spec)
    if not spec or spec.startswith(("$", "-")) or not re.fullmatch(r"[\w.\-/:@]+", spec):
        return []
    name, digest = (spec.split("@", 1) + [""])[:2]
    tag = ""
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.split(":", 1)[1]
        name = name[: len(name) - len(tag) - 1]
    if not all(_ok_name(p) for p in name.split("/")) or name.count("/") > 4:
        return []
    pinned = bool(digest) or bool(tag and tag != "latest")
    return [Ref("docker", normalize("docker", name), spec, pinned, via, line, text)]


def _command(tokens: list[str], line: int, text: str) -> list[Ref]:
    """References in one tokenised command (first token is the tool)."""
    if not tokens:
        return []
    t = []
    for i, x in enumerate(tokens):          # "… pip install requests. Then …": the sentence ends the command
        if i > 1 and len(x) > 1 and x[-1] in ".,:;!?…" and x not in ("..",):
            t.append(x.rstrip(".,:;!?…"))
            break
        t.append(x)
    tool = t[0].lower()
    tool = tool.rsplit("/", 1)[-1]
    rest = t[1:]
    out: list[Ref] = []
    if tool in ("python", "python3", "py") or re.fullmatch(r"python3\.\d+", tool):
        if rest[:2] == ["-m", "pip"]:
            return _command(["pip"] + rest[2:], line, text)
        return []
    if tool == "uv" and rest:
        sub = rest[0]
        if sub == "pip":
            return _command(["pip"] + rest[1:], line, text)
        if sub == "add":
            pos, _ = _positionals(rest[1:], _PIP_VALUE)
            return [r for p in pos for r in _pypi(p, "uv add", line, text)]
        if sub == "tool" and len(rest) > 1 and rest[1] in ("install", "run"):
            return _command(["uvx" if rest[1] == "run" else "pipx"] + (["install"] if rest[1] == "install" else [])
                            + rest[2:], line, text)
        return []
    if tool == "poetry" and rest[:1] == ["add"]:
        pos, _ = _positionals(rest[1:], _PIP_VALUE)
        return [r for p in pos for r in _pypi(p, "poetry add", line, text)]
    if re.fullmatch(r"pip3?(\.\d+)?", tool):
        if not rest or rest[0] != "install":
            return []
        pos, opts = _positionals(rest[1:], _PIP_VALUE)
        if "-i" in opts or "--index-url" in opts or "--index" in opts or "--default-index" in opts:
            return []        # resolves on a named index, not public PyPI
        return [r for p in pos for r in _pypi(p, "pip install", line, text)]
    if tool == "pipx":
        if not rest or rest[0] not in ("install", "run", "inject"):
            return []
        pos, opts = _positionals(rest[1:], _PIP_VALUE)
        if opts.get("--spec"):
            return _pypi(opts["--spec"], "pipx " + rest[0], line, text)
        if rest[0] == "run":
            pos = pos[:1]
        elif rest[0] == "inject":
            pos = pos[1:]
        return [r for p in pos for r in _pypi(p, "pipx " + rest[0], line, text)]
    if tool == "uvx":
        pos, opts = _positionals(rest, _PIP_VALUE)
        out = []
        if opts.get("--from"):
            out += _pypi(opts["--from"], "uvx --from", line, text)
        elif pos:
            out += _pypi(pos[0], "uvx", line, text)
        for w in [v for k, v in opts.items() if k in ("--with", "-w") and v]:
            out += _pypi(w, "uvx --with", line, text)
        return out
    if tool in ("npm", "pnpm", "yarn", "bun"):
        if not rest:
            return []
        if rest[0] == "global" and len(rest) > 1:
            rest = rest[1:]
        sub = rest[0]
        if tool == "pnpm" and sub == "dlx" or tool == "yarn" and sub == "dlx" or tool == "bun" and sub == "x" \
                or tool == "npm" and sub == "exec":
            return _command(["npx"] + rest[1:], line, text)
        if sub in ("install", "i", "add", "isntall", "in"):
            pos, opts = _positionals(rest[1:], _NPM_VALUE)
            if "--registry" in opts:
                return []
            return [r for p in pos for r in _npm(p, f"{tool} {sub}", line, text)]
        return []
    if tool in ("npx", "bunx"):
        pos, opts = _positionals(rest, _NPM_VALUE)
        if "--registry" in opts:
            return []
        pkgs = [v for k, v in opts.items() if k in ("-p", "--package") and v]
        out = [r for p in pkgs for r in _npm(p, tool, line, text)]
        if not pkgs and pos:
            out += _npm(pos[0], tool, line, text)
        return out
    if tool == "deno":
        return []       # npm:/jsr: specifiers are picked up by the specifier pass
    if tool == "git":
        if rest[:1] in (["clone"], ["submodule"]):
            for a in rest[1:]:
                if "://" in a or a.startswith("git@"):
                    return _url_refs(a, line, text, "git clone")
        return []
    if tool in ("docker", "podman"):
        if not rest:
            return []
        sub = rest[0]
        if sub in ("container", "image") and len(rest) > 1:
            sub, rest = rest[1], rest[1:]
        if sub in ("pull", "run", "create"):
            pos, _ = _positionals(rest[1:], _DOCKER_VALUE)
            if pos:
                return _image(pos[0], f"{tool} {sub}", line, text)
        return []
    if tool == "brew":
        if not rest:
            return []
        sub = rest[0]
        pos, _ = _positionals(rest[1:], set())
        if sub == "tap" and pos:
            p = _clean(pos[0]).lower()
            if re.fullmatch(r"[\w.-]+/[\w.-]+", p) and _ok_name(p.split("/")[0]):
                owner, tap = p.split("/")
                out.append(Ref("homebrew", p, pos[0], False, "brew tap", line, text))
                out.append(Ref("github", f"{owner}/homebrew-{tap.removeprefix('homebrew-')}", pos[0], False,
                               "brew tap", line, text))
            return out
        if sub in ("install", "reinstall"):
            for p in pos:
                p = _clean(p).lower()
                if not re.fullmatch(r"[\w.@+-]+(/[\w.-]+/[\w.@+-]+)?", p) or not _ok_name(p.split("/")[-1]):
                    continue
                out.append(Ref("homebrew", p, p, False, "brew install", line, text))
                if p.count("/") == 2:
                    owner, tap, _f = p.split("/")
                    out.append(Ref("homebrew", f"{owner}/{tap}", p, False, "brew install", line, text))
                    out.append(Ref("github", f"{owner}/homebrew-{tap.removeprefix('homebrew-')}", p, False,
                                   "brew install", line, text))
        return out
    if tool == "cargo" and rest[:1] == ["install"]:
        pos, opts = _positionals(rest[1:], _CARGO_VALUE)
        if opts.get("--git"):
            return _url_refs(opts["--git"], line, text, "cargo install --git")
        if "--path" in opts or "--registry" in opts or "--index" in opts:
            return []
        for p in pos:
            p = _clean(p)
            name, _, ver = p.partition("@")
            if re.fullmatch(r"[A-Za-z0-9][\w-]*", name) and _ok_name(name):
                out.append(Ref("cargo", name.lower(), p, bool(ver or opts.get("--version") or opts.get("--vers")),
                               "cargo install", line, text))
        return out
    if tool == "gem" and rest[:1] == ["install"]:
        pos, opts = _positionals(rest[1:], _GEM_VALUE)
        if "-s" in opts or "--source" in opts:
            return []
        for p in pos:
            p = _clean(p)
            name, _, ver = p.partition(":")
            if re.fullmatch(r"[A-Za-z0-9][\w.-]*", name) and _ok_name(name) and not name.endswith(".gem"):
                out.append(Ref("gem", name.lower(), p, bool(ver or opts.get("-v") or opts.get("--version")),
                               "gem install", line, text))
        return out
    if tool == "go" and rest[:1] in (["install"], ["get"], ["run"]):
        pos, _ = _positionals(rest[1:], {"-o", "-C", "-tags", "-ldflags", "-gcflags", "-modfile", "-pkgdir"})
        for p in pos[:1] if rest[0] == "run" else pos:
            p = _clean(p)
            path, _, ver = p.partition("@")
            if not re.fullmatch(r"[a-z0-9][\w.-]*\.[a-z]{2,}(/[\w.~-]+)+", path, re.I) or \
                    not all(_ok_name(x) for x in path.split("/")):
                continue
            out.append(Ref("go", path.lower(), p, bool(ver) and ver != "latest", f"go {rest[0]}", line, text))
            gh = re.match(r"github\.com/([\w.-]+)/([\w.-]+)", path, re.I)
            if gh:
                out.append(Ref("github", f"{gh.group(1)}/{gh.group(2)}".lower(), p, True, f"go {rest[0]}", line,
                               text))
        return out
    if tool in ("code", "code-insiders", "cursor", "codium", "windsurf"):
        for i, a in enumerate(rest):
            if a == "--install-extension" and i + 1 < len(rest):
                ext = _clean(rest[i + 1])
                if ext.lower().endswith(".vsix"):
                    continue
                ident = ext.split("@")[0].lower()
                if re.fullmatch(r"[a-z0-9][\w-]*\.[a-z0-9][\w.-]*", ident) and _ok_name(ident.split(".")[0]):
                    out.append(Ref("vscode", ident, ext, "@" in ext, f"{tool} --install-extension", line, text))
        return out
    return out


# GitHub, raw.githubusercontent, Pages, jsDelivr, unpkg URLs
_URL = re.compile(r"(?:https?://|git@)[^\s'\"<>()`\]\[|,]+", re.I)
_GH_SKIP = {"orgs", "topics", "settings", "marketplace", "features", "about", "pricing", "login", "join", "sponsors",
            "apps", "collections", "explore", "trending", "notifications", "issues", "pulls", "search", "new",
            "enterprise", "security", "customer-stories", "readme", "site", "contact", "github", "advisories",
            "codespaces", "copilot", "events", "organizations", "users", "solutions", "resources", "team"}


def _url_refs(url: str, line: int, text: str, via: str = "URL") -> list[Ref]:
    url = url.strip().rstrip(".,;:)'\"`>")
    if url.startswith("git@"):
        m = re.match(r"git@github\.com:([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", url)
        return [Ref("github", f"{m.group(1)}/{m.group(2)}".lower(), url, False, via, line, text)] \
            if m and _ok_name(m.group(1)) and _ok_name(m.group(2)) else []
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
    except ValueError:
        return []
    if not host:
        return []
    parts = [x for x in p.path.split("/") if x]
    out = [Ref("domain", host, url, True, via, line, text)]
    if host in ("github.com", "www.github.com") and len(parts) >= 2 and parts[0].lower() not in _GH_SKIP:
        repo = re.sub(r"\.git$", "", parts[1])
        if _ok_name(parts[0]) and _ok_name(repo):
            pinned = len(parts) >= 4 and parts[2] in ("commit", "tree", "blob", "releases") and \
                bool(re.fullmatch(r"[0-9a-f]{7,40}|v?\d[\w.-]*", parts[3]))
            out.append(Ref("github", f"{parts[0]}/{repo}".lower(), url, pinned, via, line, text))
    elif host == "github.com" and len(parts) == 1 and _ok_name(parts[0]) and parts[0].lower() not in _GH_SKIP:
        out.append(Ref("github", parts[0].lower(), url, True, via, line, text))
    elif host == "raw.githubusercontent.com" and len(parts) >= 2 and _ok_name(parts[0]) and _ok_name(parts[1]):
        pinned = len(parts) >= 3 and bool(re.fullmatch(r"[0-9a-f]{40}|v?\d[\w.-]*", parts[2]))
        out.append(Ref("github", f"{parts[0]}/{parts[1]}".lower(), url, pinned, via, line, text))
    elif host.endswith(".github.io") and host.count(".") == 2 and _ok_name(host.split(".")[0]):
        name = host + ("/" + parts[0].lower() if parts else "")
        out.append(Ref("github-pages", name, url, True, via, line, text))
    elif host in ("cdn.jsdelivr.net", "fastly.jsdelivr.net") and len(parts) >= 2:
        if parts[0] == "npm":
            spec = "/".join(parts[1:3]) if parts[1].startswith("@") else parts[1]
            out += _npm(spec, "jsDelivr", line, text)
        elif parts[0] == "gh" and len(parts) >= 3:
            owner, repo = parts[1], parts[2].split("@")[0]
            if _ok_name(owner) and _ok_name(repo):
                out.append(Ref("github", f"{owner}/{repo}".lower(), url, "@" in parts[2], "jsDelivr", line, text))
    elif host in ("unpkg.com", "www.unpkg.com") and parts:
        spec = "/".join(parts[0:2]) if parts[0].startswith("@") and len(parts) > 1 else parts[0]
        out += _npm(spec, "unpkg", line, text)
    elif host == "ghcr.io" and len(parts) >= 2:
        pass
    return out


_SPECIFIER = re.compile(r"(?<![\w@/-])(npm|jsr):(@?[\w.~-]+(?:/[\w.~-]+)?(?:@[\w.^~<>=*-]+)?)")
_MCP_CMD = re.compile(r"[\"']?command[\"']?\s*[:=]\s*[\"'](npx|bunx|uvx|pipx|docker|podman|deno|node|python3?|uv|"
                      r"pnpm|yarn|bun)[\"']", re.I)
_MCP_ARGS = re.compile(r"[\"']?args[\"']?\s*[:=]\s*(\[[^\]]*\])", re.S)


_PROSE_SUFFIXES = {".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc", ".html", ".htm"}
# prose outside code: a command at the start of a line, after a prompt, list marker or env assignments
_CMD_PREFIX = re.compile(r"^\s*(?:[$>%!]+\s*|[-*+]\s+|\d+[.)]\s+|RUN\s+|sudo\s+|(?:[A-Z_][A-Z0-9_]*=\S*\s+)+)*$")
# code (scripts, fences, inline code spans): a command where a shell statement starts, not inside an echo/log string
_STMT_BEFORE = re.compile(r"(?:^\s*(?:[$>%!]+|PS[^>]{0,40}>)?|[;&|({]|\$\(|--|\b(?:then|do|else|sudo|RUN|exec|xargs|"
                          r"time|nohup|command|env|run)|\b[A-Z_][A-Z0-9_]*=\S*)\s*$")


def _is_prose(path: Path) -> bool:
    return path.suffix.lower() in _PROSE_SUFFIXES


def _command_position(before: str, prose: bool, in_block: bool) -> bool:
    if not prose or in_block:
        if re.search(r"(?:^|\s)#", before):        # shell/Python comment or Markdown heading
            return False
        return bool(_STMT_BEFORE.search(before))
    if before.count("`") % 2:                      # inside an inline code span
        return bool(_STMT_BEFORE.search(before.rsplit("`", 1)[1]))
    return bool(_CMD_PREFIX.match(before))


def extract(text: str, *, prose: bool = False) -> list[Ref]:
    """Every install/fetch reference in one file's text (static, nothing run). A command counts where a shell
    statement starts (line start, after `&&`/`;`/`|`/`$(`/`sudo`/`--`, a prompt, or the start of an inline code
    span), not inside an echo/log string or a comment. In prose (Markdown) outside code, a command counts only at
    the start of a line or in backticks: "use pip install to add things" in a sentence isn't one."""
    text = text[:MAX_TEXT]
    joined, line_of = _join_continuations(text)
    refs: list[Ref] = []
    in_fence = False
    for idx, ln in enumerate(joined.split("\n")):
        lineno = line_of[idx] if idx < len(line_of) else idx + 1
        snippet = ln.strip()
        if prose and re.match(r"^\s*(```|~~~)", ln):
            in_fence = not in_fence
            continue
        if not snippet:
            continue
        in_block = in_fence or ln.startswith(("    ", "\t"))
        for m in _STARTERS.finditer(ln):
            if not _command_position(ln[:m.start()], prose, in_block):
                continue
            seg = ln[m.start():]
            seg = _SEP.split(seg, maxsplit=1)[0]
            seg = re.split(r"\s#\s|\s+2?>\s*/dev/null|\s+2>&1", seg, maxsplit=1)[0]
            refs += _command(_tokens(seg), lineno, snippet)
        for m in _URL.finditer(ln):
            if any(r.spec == m.group(0) and r.line == lineno for r in refs):
                continue
            refs += _url_refs(m.group(0), lineno, snippet)
        for m in _SPECIFIER.finditer(ln):
            eco, spec = m.group(1), m.group(2)
            if eco == "npm":
                refs += _npm(spec, "npm: specifier", lineno, snippet)
            else:
                name = spec.split("@", 2)
                ident = "@" + name[1] if spec.startswith("@") else name[0]
                if spec.startswith("@") and "/" in ident and _ok_name(ident[1:].split("/")[0]):
                    refs.append(Ref("jsr", ident.lower(), spec, len(name) > 2, "jsr: specifier", lineno, snippet))
    # MCP launch configs: "command": "npx", "args": ["-y", "pkg"] (JSON/TOML; also inside markdown fences)
    for m in _MCP_CMD.finditer(text):
        a = _MCP_ARGS.search(text, m.end(), m.end() + 600)
        if not a:
            continue
        try:
            args = json.loads(a.group(1).replace("'", '"'))
        except ValueError:
            continue
        if not isinstance(args, list) or not all(isinstance(x, str) for x in args):
            continue
        lineno = text.count("\n", 0, m.start()) + 1
        refs += _command([m.group(1)] + args, lineno, f"\"command\": \"{m.group(1)}\", \"args\": {a.group(1)[:80]}")
    return refs


# ------------------------------------------------------------------ findings

def _fix(ref: Ref, kind_label: str, status: str | None) -> str:
    if status == "protected by bloom":
        return (f"Remove or correct the `{ref.spec}` reference in this skill: the {kind_label} is now an inert "
                f"placeholder held by Bloom. If you need the tool, find its current official name and pin it.")
    return (f"Don't let an agent run this skill until the reference is fixed: find the {kind_label}'s current "
            f"official name (its project page or the vendor's docs), replace `{ref.spec}` with it pinned to an exact "
            f"version or commit, or delete the step. Tell the skill's author; copies in other collections need the "
            f"same fix.")


def findings(skill_name: str, files: list[tuple[Path, str]], snapshot: Snapshot | None) -> list[Finding]:
    """Findings for one skill from (path, text) pairs. One finding per (kind, name), at its first occurrence."""
    first: dict[tuple[str, str], tuple[Path, Ref, int]] = {}
    for path, text in files:
        for r in extract(text, prose=_is_prose(path)):
            key = (r.kind, r.name)
            if key not in first:
                first[key] = (path, r, 1)
                continue
            p, r0, n = first[key]
            if r.pinned and not r0.pinned:     # pinned anywhere in the skill counts as pinned
                r0 = Ref(r0.kind, r0.name, r0.spec, True, r0.via, r0.line, r0.text)
            first[key] = (p, r0, n + 1)
    out: list[Finding] = []
    reported: set[str] = set()
    for (kind, name), (path, r, n) in first.items():
        label = KIND_LABEL.get(kind, kind)
        where = f"line {r.line} ({r.via}): `{_short(r.text)}`" + (f"; {n - 1} more mention(s)" if n > 1 else "")
        hit = snapshot.status(kind, name) if snapshot else None
        scope = name.split("/")[0] if kind == "npm" and name.startswith("@") else ""
        if hit:
            status, matched = hit
            sev = STATUS_SEVERITY.get(status, Severity.MEDIUM)
            mlabel = {"github-account": "GitHub account", "github-repo": "GitHub repository"}.get(matched, label)
            subj_name = name.split("/")[0] if matched == "github-account" else name
            if f"{matched}:{subj_name}" in reported:
                continue
            reported.add(f"{matched}:{subj_name}")
            why = STATUS_WHY.get(status, f"The list marks it `{status}`.")
            extra = (f" The scope `{scope}` isn't {LOOKALIKE_SCOPES[scope].lstrip('@').split('-')[0].title()}'s "
                     f"(it publishes under `{LOOKALIKE_SCOPES[scope]}/`).") if scope in LOOKALIKE_SCOPES else ""
            out.append(Finding(
                rule="skill.dangling-reference", category="supply-chain", severity=sev,
                title=f"Skill `{skill_name}` installs a {mlabel} nobody maintains: `{subj_name}` "
                      f"({status.capitalize()})",
                location=str(path), subject=f"{skill_name}:{matched}:{subj_name}",
                detail=(f"{where}. The rotsquatting list ({Path(snapshot.source).name}) marks the {mlabel} "
                        f"`{subj_name}` as {status.capitalize()}. {why}{extra} An agent following this skill "
                        f"installs whatever is published under that name (skill rotsquatting, {BLOOM_BLOG})."),
                remediation=_fix(r, label, status)))
            continue
        if scope in LOOKALIKE_SCOPES:
            real = LOOKALIKE_SCOPES[scope]
            if f"npm:{name}" in reported:
                continue
            reported.add(f"npm:{name}")
            out.append(Finding(
                rule="skill.dangling-reference", category="supply-chain", severity=Severity.MEDIUM,
                title=f"Skill `{skill_name}` installs `{name}` from a scope the vendor doesn't own ({scope}/)",
                location=str(path), subject=f"{skill_name}:npm:{name}",
                detail=(f"{where}. `{scope}/` isn't the vendor's npm scope: Anthropic publishes under `{real}/`. "
                        f"Bloom Security found 549 public skills referencing `{scope}/` packages; none of those "
                        f"packages exist, but the scope belongs to an npm account with no apparent connection to "
                        f"Anthropic, so whoever holds it can publish any of these names ({BLOOM_BLOG})."),
                remediation=(f"Replace `{r.spec}` with the vendor's real package under `{real}/` (check it on "
                             f"npmjs.com), pinned to an exact version, or delete the step.")))
            continue
        if kind in REGISTRY_KINDS and not r.pinned:
            out.append(Finding(
                rule="skill.unpinned-install", category="pinning", severity=Severity.LOW,
                title=f"Skill `{skill_name}` installs {label} `{name}` without a version",
                location=str(path), subject=f"{skill_name}:{kind}:{name}",
                detail=(f"{where}. With no exact version, the agent installs whatever is newest on the public "
                        f"registry when it runs the step. If the name is deleted and re-registered (skill "
                        f"rotsquatting, {BLOOM_BLOG}), that's the new owner's code."),
                remediation=(f"Pin `{name}` to the exact version you reviewed (e.g. "
                             f"{_pin_example(kind, name)}) in the skill.")))
    return out


def _pin_example(kind: str, name: str) -> str:
    return {"pypi": f"`{name}==<version>`", "npm": f"`{name}@<version>`", "cargo": f"`cargo install {name}@<version>`",
            "gem": f"`gem install {name} -v <version>`", "go": f"`go install {name}@<version>`"}.get(kind, "a version")


def _short(s: str) -> str:
    s = s.replace("`", "'")
    return s if len(s) <= 140 else s[:139] + "…"
