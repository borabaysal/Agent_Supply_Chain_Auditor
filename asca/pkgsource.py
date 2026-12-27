"""Package managers pointed at another registry (``config.package-source-redirect``).

NVIDIA SkillSpector's *Dependency Source Redirection* (SC10) reports skill content that adds or replaces a
package-manager source. The same change made once in a machine or repo config moves every later install: an
``extra-index-url`` lets pip and uv take a package from either index (the dependency-confusion setup), and a swapped
registry decides what every ``npm install`` gets. asca's ``devcred.plaintext`` reads ``.npmrc`` and ``pip.conf`` only
for credentials; this reads *where packages come from*, as text (nothing is run, resolved or contacted):

========== ================================================================= =========================================
ecosystem  machine config (+ variables)                                       repo config (``--repos``, ``check-repo``)
========== ================================================================= =========================================
pip        pip.conf / pip.ini (devcreds' paths, ``PIP_CONFIG_FILE``):         ``pip.conf``/``pip.ini``,
           ``index-url``, ``extra-index-url``, ``find-links``;                ``requirements*.txt`` ``-i`` /
           ``PIP_INDEX_URL``, ``PIP_EXTRA_INDEX_URL``                         ``--index-url`` / ``--extra-index-url`` /
                                                                              ``-f`` / ``--find-links``
uv         ``uv.toml`` (``$XDG_CONFIG_HOME/uv``, ``%APPDATA%\\uv``,          ``uv.toml``, ``pyproject.toml``
           ``UV_CONFIG_FILE``): ``index``, ``index-url``,                     ``[tool.uv]``
           ``extra-index-url``, ``find-links``; ``UV_INDEX_URL``,
           ``UV_EXTRA_INDEX_URL``, ``UV_INDEX``, ``UV_DEFAULT_INDEX``
Poetry     (none)                                                             ``pyproject.toml`` ``[[tool.poetry.source]]``
npm/pnpm   ``.npmrc`` (devcreds' paths): ``registry``, ``@scope:registry``;   ``.npmrc``
           ``NPM_CONFIG_REGISTRY``
Yarn       ``~/.yarnrc``, ``~/.yarnrc.yml``: ``registry``,                    ``.yarnrc``, ``.yarnrc.yml``
           ``npmRegistryServer``, ``npmScopes.*.npmRegistryServer``;
           ``YARN_NPM_REGISTRY_SERVER``
Cargo      ``$CARGO_HOME/config.toml`` / ``config``: ``[source.crates-io]``   ``.cargo/config.toml`` / ``config``
           ``replace-with``, ``[registries.*] index``;
           ``CARGO_REGISTRIES_<NAME>_INDEX``
========== ================================================================= =========================================

Variables are read from this process's environment, the shell startup files ``asca access`` reads, Hermes ``.env``
and the ``env`` blocks of agent settings and MCP servers (user configs; a repo's ``.mcp.json`` & co. count as repo).

Severity (machine; a repo is one step higher, because cloning it changes where you install from):

- an **extra** source next to the default (``extra-index-url``, uv indexes, Poetry ``supplemental``): medium;
- the default **replaced** (``index-url``, ``registry``, ``npmRegistryServer``, Cargo ``replace-with``), and sources
  only packages that name them use (npm/Yarn scopes, uv ``explicit``, Poetry ``explicit``, Cargo ``[registries]``): low;
- a destination over plain ``http://`` (not loopback): high;
- a scoped npm/Yarn registry for ``@anthropic-ai``, ``@openai``, ``@modelcontextprotocol`` or ``@google``: high;
- a destination set from a variable asca can't resolve: low, shown as ``unresolved`` (as SkillSpector does);
- a host listed in ``--registry-allow FILE`` (your company mirror): info over https; over plain http it stays
  high (an approved host can still be tampered with in transit).

Canonical public defaults (``https://pypi.org/simple``, ``https://registry.npmjs.org/``,
``https://registry.yarnpkg.com``, crates.io) are never reported. URLs are shown with userinfo as ``***@`` and without
the query string; ``devcred.plaintext`` keeps reporting the credential itself. Cargo sources replaced by a local
``directory``/``local-registry`` (``cargo vendor``) aren't a network destination and aren't reported.
"""
from __future__ import annotations

import configparser
import json
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import fsutil
from .model import Finding, Severity

RULE = "config.package-source-redirect"
SC10 = "https://github.com/NVIDIA/SkillSpector/blob/main/docs/DEPENDENCY_SOURCE_REDIRECTION.md"
MAX_BYTES = 2 << 20
DEPTH = 3
MAX_DIRS = 2000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", ".tox", ".nox", "site-packages",
             ".mypy_cache", ".pytest_cache", "dist", "build", ".eggs", "target", "vendor",
             # test fixtures: package managers read a project's own config, not a fixture folder's
             "test", "tests", "testdata", "fixtures", "__fixtures__", "__tests__"}

ECO = {"pip": "pip", "uv": "uv", "poetry": "Poetry", "npm": "npm", "yarn": "Yarn", "cargo": "Cargo"}
AGENT_SCOPES = ("anthropic-ai", "openai", "modelcontextprotocol", "google")

# canonical public defaults, compared after dropping a trailing "/" and Cargo's "sparse+"/"registry+" prefix
_CANON = {
    "py": {"https://pypi.org/simple", "https://pypi.python.org/simple"},
    "js": {"https://registry.npmjs.org", "https://registry.yarnpkg.com"},
    "cargo": {"https://index.crates.io", "https://github.com/rust-lang/crates.io-index"},
}
_FAMILY = {"pip": "py", "uv": "py", "poetry": "py", "npm": "js", "yarn": "js", "cargo": "cargo"}

# variable -> (ecosystem, op, several values separated by spaces)
ENV_VARS = {
    "PIP_INDEX_URL": ("pip", "replace", False), "PIP_EXTRA_INDEX_URL": ("pip", "extra", True),
    "UV_INDEX_URL": ("uv", "replace", False), "UV_DEFAULT_INDEX": ("uv", "replace", False),
    "UV_EXTRA_INDEX_URL": ("uv", "extra", True), "UV_INDEX": ("uv", "extra", True),
    "NPM_CONFIG_REGISTRY": ("npm", "replace", False), "YARN_NPM_REGISTRY_SERVER": ("yarn", "replace", False),
}
_CARGO_ENV = re.compile(r"^CARGO_REGISTRIES_([A-Z0-9_]+)_INDEX$")


@dataclass
class Source:
    eco: str            # pip | uv | poetry | npm | yarn | cargo
    op: str             # replace | extra | scoped
    key: str            # what sets it: "extra-index-url", "PIP_INDEX_URL", "@openai:registry", ...
    value: str          # destination as written
    line: int = 0
    scope: str = ""     # npm/Yarn scope, uv/Poetry index name, Cargo registry name


# ------------------------------------------------------------------ URL helpers

def safe_url(url: str) -> str:
    from .lurehosts import safe_url as _safe
    return _safe(url)


def _strip_prefix(url: str) -> str:
    return re.sub(r"^(sparse|registry)\+", "", url.strip(), flags=re.I)


def unresolved(value: str) -> bool:
    """A destination asca can't know without running something: ``$VAR``, ``${VAR}``, ``%VAR%``, ``$(cmd)``."""
    return bool(re.search(r"\$[{(A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%|`", value or ""))


def canonical(eco: str, value: str) -> bool:
    u = _strip_prefix(value).rstrip("/").lower()
    return u in _CANON[_FAMILY[eco]]


def host_of(value: str) -> str:
    try:
        return (urlsplit(_strip_prefix(value)).hostname or "").lower()
    except ValueError:
        return ""


def _loopback(host: str) -> bool:
    return host in ("localhost", "::1", "0.0.0.0") or host.endswith(".localhost") or host.startswith("127.")


def plain_http(value: str) -> bool:
    v = _strip_prefix(value).lower()
    return v.startswith("http://") and not _loopback(host_of(value))


def _url_like(value: str) -> bool:
    return bool(re.match(r"^[a-z][a-z0-9+.-]*://", _strip_prefix(value), re.I))


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


def _line_of(text: str, needle: str) -> int:
    i = text.find(needle) if needle else -1
    return text.count("\n", 0, i) + 1 if i >= 0 else 0


# ------------------------------------------------------------------ TOML (tomllib, else a small reader for 3.10)

class _Toml:
    """Enough TOML for package-manager configs on Python 3.10 (no tomllib): tables, arrays of tables, dotted and
    quoted keys, basic/literal/multi-line strings, arrays (multi-line) and inline tables, booleans, numbers and
    dates as text. Never raises: a construct it can't read ends the document there."""

    def __init__(self, text: str):
        self.s, self.i = text.replace("\r\n", "\n"), 0

    def _ws(self, newlines: bool = False):
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c in " \t" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#":
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def _string(self) -> str:
        s, i = self.s, self.i
        for q in ('"""', "'''"):
            if s.startswith(q, i):
                end = s.find(q, i + 3)
                end = len(s) if end < 0 else end
                while s.startswith(q[0], end + 3):      # up to two quotes may end the content
                    end += 1
                raw = s[i + 3:end]
                self.i = end + 3
                raw = raw[1:] if raw.startswith("\n") else raw
                return self._unescape(raw) if q[0] == '"' else raw
        q = s[i]
        j = i + 1
        while j < len(s) and s[j] != q and s[j] != "\n":
            j += 2 if (q == '"' and s[j] == "\\") else 1
        raw = s[i + 1:j]
        self.i = j + 1
        return self._unescape(raw) if q == '"' else raw

    @staticmethod
    def _unescape(raw: str) -> str:
        esc = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "b": "\b", "f": "\f"}

        def sub(m):
            t = m.group(1)
            if t[0] in "uU":
                try:
                    return chr(int(t[1:], 16))
                except ValueError:
                    return m.group(0)
            if t[0] == "\n":
                return ""
            return esc.get(t, m.group(0))
        return re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|\n\s*|.)", sub, raw)

    def _key(self) -> list[str]:
        parts = []
        while True:
            self._ws()
            if self.i < len(self.s) and self.s[self.i] in "\"'":
                parts.append(self._string())
            else:
                m = re.compile(r"[A-Za-z0-9_-]+").match(self.s, self.i)
                if not m:
                    raise ValueError("key")
                parts.append(m.group(0))
                self.i = m.end()
            self._ws()
            if self.i < len(self.s) and self.s[self.i] == ".":
                self.i += 1
                continue
            return parts

    def _value(self):
        self._ws()
        s = self.s
        if self.i >= len(s):
            raise ValueError("value")
        c = s[self.i]
        if c in "\"'":
            return self._string()
        if c == "[":
            self.i += 1
            out = []
            while True:
                self._ws(True)
                if self.i < len(s) and s[self.i] == "]":
                    self.i += 1
                    return out
                out.append(self._value())
                self._ws(True)
                if self.i < len(s) and s[self.i] == ",":
                    self.i += 1
                elif self.i < len(s) and s[self.i] == "]":
                    self.i += 1
                    return out
                else:
                    raise ValueError("array")
        if c == "{":
            self.i += 1
            out: dict = {}
            while True:
                self._ws(True)
                if self.i < len(s) and s[self.i] == "}":
                    self.i += 1
                    return out
                k = self._key()
                if self.i >= len(s) or s[self.i] != "=":
                    raise ValueError("inline")
                self.i += 1
                self._put(out, k, self._value())
                self._ws(True)
                if self.i < len(s) and s[self.i] == ",":
                    self.i += 1
        m = re.compile(r"[^\s,\]}#]+(?:[ T][0-9:.+Z-]+)?").match(s, self.i)
        if not m:
            raise ValueError("value")
        self.i = m.end()
        tok = m.group(0)
        if tok in ("true", "false"):
            return tok == "true"
        try:
            return int(tok.replace("_", ""), 0)
        except ValueError:
            return tok

    @staticmethod
    def _put(d: dict, key: list[str], value):
        for k in key[:-1]:
            nxt = d.setdefault(k, {})
            d = nxt[-1] if isinstance(nxt, list) and nxt and isinstance(nxt[-1], dict) else nxt
            if not isinstance(d, dict):
                raise ValueError("dotted")
        d[key[-1]] = value

    def load(self) -> dict:
        doc: dict = {}
        cur = doc
        s = self.s
        try:
            while True:
                self._ws(True)
                if self.i >= len(s):
                    return doc
                if s.startswith("[[", self.i):
                    self.i += 2
                    key = self._key()
                    self.i = s.index("]]", self.i) + 2
                    d = doc
                    for k in key[:-1]:
                        d = d.setdefault(k, {})
                        d = d[-1] if isinstance(d, list) else d
                    arr = d.setdefault(key[-1], [])
                    if not isinstance(arr, list):
                        return doc
                    cur = {}
                    arr.append(cur)
                elif s[self.i] == "[":
                    self.i += 1
                    key = self._key()
                    self.i = s.index("]", self.i) + 1
                    d = doc
                    for k in key:
                        d = d.setdefault(k, {})
                        d = d[-1] if isinstance(d, list) else d
                    if not isinstance(d, dict):
                        return doc
                    cur = d
                else:
                    key = self._key()
                    if self.i >= len(s) or s[self.i] != "=":
                        return doc
                    self.i += 1
                    self._put(cur, key, self._value())
        except (ValueError, IndexError):
            return doc


def load_toml(text: str) -> dict:
    """tomllib when the Python has it (3.11+; raises ValueError on a broken file), else _Toml."""
    try:
        import tomllib
    except ImportError:
        return _Toml(text).load()
    return tomllib.loads(text)


# ------------------------------------------------------------------ parsers: text -> [Source]

def _ini(text: str) -> list[tuple[str, str, str, int]]:
    """[(section, key, value, line)] of an INI file; continuation lines join the value (pip's multi-value keys)."""
    out: list[list] = []
    section = ""
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip()[:1] in "#;":
            continue
        if raw[:1] in " \t" and out and out[-1][0] == section:
            out[-1][2] += " " + raw.strip()
            continue
        s = raw.strip()
        m = re.fullmatch(r"\[([^\]]+)\]", s)
        if m:
            section = m.group(1).strip().lower()
            continue
        m = re.match(r"([^=:]+?)\s*[=:]\s*(.*)$", s)
        if m:
            out.append([section, m.group(1).strip().lower().replace("_", "-"), m.group(2).strip(), n])
    return [tuple(x) for x in out]


def parse_pip_conf(text: str) -> list[Source]:
    out = []
    for _sec, key, value, n in _ini(text):
        if key == "index-url" and value:
            out.append(Source("pip", "replace", key, _unquote(value), n))
        elif key in ("extra-index-url", "find-links"):
            for v in value.split():
                if key == "find-links" and not (_url_like(v) or unresolved(v)):
                    continue                    # a local wheel folder, not another server
                out.append(Source("pip", "extra", key, _unquote(v), n))
    return out


_REQ_OPT = re.compile(r"^\s*(-i|--index-url|--extra-index-url|-f|--find-links)(?:\s*=\s*|\s+)(\S+)")


def parse_requirements(text: str) -> list[Source]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = re.split(r"(?:^|\s)#", line, maxsplit=1)[0]
        m = _REQ_OPT.match(line)
        if not m:
            continue
        opt, v = m.group(1), _unquote(m.group(2))
        if opt in ("-f", "--find-links") and not (_url_like(v) or unresolved(v)):
            continue
        op = "replace" if opt in ("-i", "--index-url") else "extra"
        out.append(Source("pip", op, {"-i": "--index-url", "-f": "--find-links"}.get(opt, opt), v, n))
    return out


def parse_npmrc(text: str) -> list[Source]:
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#;" or "=" not in s:
            continue
        k, v = (x.strip() for x in s.split("=", 1))
        v = _unquote(v)
        if k == "registry" and v:
            out.append(Source("npm", "replace", k, v, n))
        else:
            m = re.fullmatch(r"(@[^:\s]+):registry", k)
            if m and v:
                out.append(Source("npm", "scoped", k, v, n, scope=m.group(1).lower()))
    return out


def parse_yarnrc(text: str) -> list[Source]:
    """Yarn 1 ``.yarnrc``: ``registry "url"`` and ``"@scope:registry" "url"`` lines."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        try:
            toks = shlex.split(s)
        except ValueError:
            toks = s.split()
        if len(toks) < 2:
            continue
        k, v = toks[0], toks[1]
        if k in ("registry", "--registry"):
            out.append(Source("yarn", "replace", "registry", v, n))
        elif re.fullmatch(r"@[^:\s]+:registry", k):
            out.append(Source("yarn", "scoped", k, v, n, scope=k.split(":")[0].lower()))
    return out


def _yarnrc_yml_lines(text: str) -> list[Source]:
    """Line reader for the two keys, used when the YAML reader gives up on another part of the file."""
    out, in_scopes, scope = [], False, ""
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = len(raw) - len(raw.lstrip())
        m = re.match(r"\s*([\"']?)([@\w.-]+)\1\s*:\s*(.*?)\s*$", raw)
        if not m:
            continue
        key, val = m.group(2), _unquote(re.split(r"\s+#", m.group(3))[0])
        if ind == 0:
            in_scopes = key == "npmScopes"
            if key == "npmRegistryServer" and val:
                out.append(Source("yarn", "replace", key, val, n))
        elif in_scopes and not val:
            scope = "@" + key.lstrip("@").lower()
        elif in_scopes and scope and key == "npmRegistryServer" and val:
            out.append(Source("yarn", "scoped", f"npmScopes.{scope.lstrip('@')}.npmRegistryServer", val, n,
                              scope=scope))
    return out


def parse_yarnrc_yml(text: str) -> list[Source]:
    """Yarn 2+ ``.yarnrc.yml``: ``npmRegistryServer`` and ``npmScopes.<scope>.npmRegistryServer``. Raises
    ValueError on a broken file."""
    from . import yamlmini
    try:
        doc = yamlmini.load(text)
    except Exception as exc:                         # yamlmini raises its own error types
        out = _yarnrc_yml_lines(text)                # valid YAML yamlmini doesn't read (multi-line flow lists)
        if out:
            return out
        raise ValueError(str(exc)) from None
    out = []
    if not isinstance(doc, dict):
        return out
    v = doc.get("npmRegistryServer")
    if isinstance(v, str) and v.strip():
        out.append(Source("yarn", "replace", "npmRegistryServer", v.strip(), _line_of(text, v.strip())))
    scopes = doc.get("npmScopes")
    for name, cfg in (scopes.items() if isinstance(scopes, dict) else []):
        v = cfg.get("npmRegistryServer") if isinstance(cfg, dict) else None
        if isinstance(v, str) and v.strip():
            out.append(Source("yarn", "scoped", f"npmScopes.{name}.npmRegistryServer", v.strip(),
                              _line_of(text, v.strip()), scope="@" + str(name).lstrip("@").lower()))
    return out


def _uv_table(t: dict, text: str, prefix: str) -> list[Source]:
    out = []
    if not isinstance(t, dict):
        return out
    for sub, pre in ((t, prefix), (t.get("pip") if isinstance(t.get("pip"), dict) else {}, prefix + "pip.")):
        v = sub.get("index-url")
        if isinstance(v, str) and v.strip():
            out.append(Source("uv", "replace", pre + "index-url", v.strip(), _line_of(text, v.strip())))
        for key in ("extra-index-url", "find-links"):
            vals = sub.get(key)
            for v in ([vals] if isinstance(vals, str) else vals if isinstance(vals, list) else []):
                if isinstance(v, str) and v.strip() and (key != "find-links" or _url_like(v) or unresolved(v)):
                    out.append(Source("uv", "extra", pre + key, v.strip(), _line_of(text, v.strip())))
    for e in t.get("index") if isinstance(t.get("index"), list) else []:
        if not isinstance(e, dict) or not isinstance(e.get("url"), str) or not e["url"].strip():
            continue
        url = e["url"].strip()
        op = "replace" if e.get("default") is True else "scoped" if e.get("explicit") is True else "extra"
        out.append(Source("uv", op, prefix + "index", url, _line_of(text, url), scope=str(e.get("name") or "")))
    return out


def parse_uv_toml(text: str) -> list[Source]:
    return _uv_table(load_toml(text), text, "")


def parse_pyproject(text: str) -> list[Source]:
    """``[tool.uv]`` (as in uv.toml) and ``[[tool.poetry.source]]`` (priority primary/supplemental/explicit, and the
    older ``default``/``secondary`` flags; a source with no priority is primary)."""
    doc = load_toml(text)
    tool = doc.get("tool") if isinstance(doc.get("tool"), dict) else {}
    out = _uv_table(tool.get("uv"), text, "tool.uv.")
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    for e in poetry.get("source") if isinstance(poetry.get("source"), list) else []:
        if not isinstance(e, dict) or not isinstance(e.get("url"), str) or not e["url"].strip():
            continue                                  # `name = "PyPI"` with no url is PyPI itself
        prio = str(e.get("priority") or "").lower()
        if not prio:
            prio = "primary" if e.get("default") is True else "supplemental" if e.get("secondary") is True \
                else "primary"
        op = {"primary": "replace", "default": "replace", "supplemental": "extra", "secondary": "extra",
              "explicit": "scoped"}.get(prio, "extra")
        url = e["url"].strip()
        out.append(Source("poetry", op, f"tool.poetry.source ({prio})", url, _line_of(text, url),
                          scope=str(e.get("name") or "")))
    return out


def parse_cargo(text: str) -> list[Source]:
    """``[source.crates-io] replace-with = "<name>"`` + ``[source.<name>] registry = "<url>"``, the old
    ``[registry] index``, and ``[registries.<name>] index`` (alternate registries a dependency must name)."""
    doc = load_toml(text)
    out = []
    sources = doc.get("source") if isinstance(doc.get("source"), dict) else {}
    crates = sources.get("crates-io") if isinstance(sources.get("crates-io"), dict) else {}
    target = crates.get("replace-with")
    if isinstance(target, str) and target.strip():
        t = sources.get(target.strip())
        url = t.get("registry") if isinstance(t, dict) else None
        if isinstance(url, str) and url.strip():     # a `directory` / `local-registry` (cargo vendor) isn't a server
            out.append(Source("cargo", "replace", f"source.crates-io.replace-with = {target.strip()}", url.strip(),
                              _line_of(text, url.strip()), scope=target.strip()))
    reg = doc.get("registry") if isinstance(doc.get("registry"), dict) else {}
    if isinstance(reg.get("index"), str) and reg["index"].strip():
        out.append(Source("cargo", "replace", "registry.index", reg["index"].strip(), _line_of(text, reg["index"])))
    regs = doc.get("registries") if isinstance(doc.get("registries"), dict) else {}
    for name, e in regs.items():
        if isinstance(e, dict) and isinstance(e.get("index"), str) and e["index"].strip():
            if name == "crates-io":
                continue
            out.append(Source("cargo", "scoped", f"registries.{name}.index", e["index"].strip(),
                              _line_of(text, e["index"].strip()), scope=str(name)))
    return out


PARSERS = {"pipconf": parse_pip_conf, "requirements": parse_requirements, "npmrc": parse_npmrc,
           "yarnrc": parse_yarnrc, "yarnrc_yml": parse_yarnrc_yml, "uv": parse_uv_toml,
           "pyproject": parse_pyproject, "cargo": parse_cargo}


def env_sources(name: str, value, line: int = 0) -> list[Source]:
    """Sources set by one variable (PIP_INDEX_URL, UV_INDEX, CARGO_REGISTRIES_<NAME>_INDEX, ...)."""
    if not isinstance(value, str):
        return []
    up = name.upper()
    v = _unquote(value.strip())
    if not v:
        return []
    if up in ENV_VARS:
        eco, op, many = ENV_VARS[up]
        out = []
        for part in (v.split() if many else [v]):
            scope = ""
            if up == "UV_INDEX" and "=" in part and not part.split("=", 1)[0].count("/"):
                scope, part = part.split("=", 1)        # UV_INDEX accepts name=url
            out.append(Source(eco, op, up, part, line, scope=scope))
        return out
    m = _CARGO_ENV.match(up)
    if m:
        return [Source("cargo", "scoped", up, v, line, scope=m.group(1).lower().replace("_", "-"))]
    return []


# ------------------------------------------------------------------ grading and findings

def grade(s: Source, *, repo: bool, allow: dict | None) -> tuple[Severity, str] | None:
    """(severity, case) or None for an unchanged canonical default."""
    if unresolved(s.value):
        sev, case = Severity.LOW, "unresolved"
    elif canonical(s.eco, s.value):
        return None
    else:
        from .lurehosts import match
        host = host_of(s.value)
        if allow and match(host, allow):
            if not plain_http(s.value):
                return Severity.INFO, "approved"
            sev, case = Severity.HIGH, "approved-http"   # approved host, but anyone on the path can swap packages
        elif plain_http(s.value):
            sev, case = Severity.HIGH, "http"
        elif s.eco in ("npm", "yarn") and s.op == "scoped" and s.scope.lstrip("@") in AGENT_SCOPES:
            sev, case = Severity.HIGH, "agent-scope"
        elif s.op == "extra":
            sev, case = Severity.MEDIUM, "extra"
        else:
            sev, case = Severity.LOW, s.op
    if repo:
        sev = Severity(min(int(Severity.CRITICAL), int(sev) + 1))
    return sev, case


_WHAT = {
    "replace": "replaces the default registry with",
    "extra": "adds an extra package source",
    "scoped": "adds a package source",
}


def _title(s: Source, case: str, shown: str) -> str:
    t = _title_base(s, case, shown)
    return t + " over unencrypted http (approved host)" if case == "approved-http" else t


def _title_base(s: Source, case: str, shown: str) -> str:
    eco = ECO[s.eco]
    if case == "unresolved":
        return f"{eco} package source set from a variable asca can't resolve (unresolved): `{s.key}`"
    if case == "agent-scope":
        return f"{eco} installs {s.scope}/ packages from {shown}, not the public registry"
    if s.op == "replace":
        return f"{eco} installs from {shown} instead of the default registry"
    if s.op == "extra":
        return f"{eco} also installs from {shown} (extra index next to the default)"
    what = f"{s.scope}/" if s.scope.startswith("@") else f"`{s.scope}`" if s.scope else "some"
    return f"{eco} installs {what} packages from {shown}"


def _detail(s: Source, case: str, shown: str, where: str, repo: bool) -> str:
    line = f" (line {s.line})" if s.line else ""
    head = f"`{s.key}`{line} in {where} points {ECO[s.eco]} at `{shown}`."
    why = {
        "unresolved": f"`{s.key}`{line} in {where} sets {ECO[s.eco]}'s package source from a value only known when it "
                      f"runs (`{safe_url(s.value)}`), so asca can't say where packages come from; SkillSpector reports "
                      f"such destinations as unresolved rather than ignoring them.",
        "http": head + " Plain http: anyone on the network path can swap the packages you install.",
        "agent-scope": head + f" {s.scope}/ holds the agent and MCP SDKs (Anthropic, OpenAI, MCP, Google), so every "
                       f"install of them, and of MCP servers that depend on them, comes from that host.",
        "extra": head + " pip and uv may take a package from either index: a name that exists on both can come from "
                 "the one with the higher version (dependency confusion).",
        "replace": head + " Every install comes from that host. Common for a company mirror (Artifactory, Nexus); "
                   "if it isn't yours, it decides the code you run.",
        "scoped": head + " Only packages that name this source come from it.",
        "approved": head + " The host is in your --registry-allow file.",
        "approved-http": head + " The host is in your --registry-allow file, but the connection is plain http "
                         "(unencrypted): anyone on the network path can swap the packages you install, so an "
                         "approved host over http isn't lowered to info.",
    }[case]
    if case in ("approved", "approved-http") and s.op == "extra":
        why += " As an extra index, pip and uv may still pick a package from either index."
    tail = (" Found in a repo: cloning it changes where you install from, so it's one level higher than the same "
            "setting in your own config." if repo and case != "approved" else "")
    return why + tail + f" Read as text; nothing was run or contacted (SkillSpector SC10, {SC10})."


def _fix(s: Source, case: str, kind: str, label: str) -> str:
    if case == "approved":
        return "Nothing to do: this host is in your --registry-allow file."
    if case == "approved-http":
        return (f"The host is approved, but switch `{s.key}` in {label} to https so nobody on the network path can "
                f"change what you install, then reinstall what came from it.")
    where = "unset it where it's exported" if kind == "env" else f"remove `{s.key}` from {label}"
    head = f"If you didn't set this, {where} and check what was installed while it was set."
    if case == "http":
        head = f"Switch `{s.key}` in {label} to https (or remove it), then reinstall what came from it."
    how = ""
    if s.op == "extra" and s.eco in ("pip", "uv"):
        how = (" To keep a private index without dependency confusion, use one index that proxies PyPI instead of "
               "an extra index" + (", or an `explicit = true` index named per package in `[tool.uv.sources]`"
                                   if s.eco == "uv" else "") + ".")
    elif s.op == "extra" and s.eco == "poetry":
        how = " For private packages use `priority = \"explicit\"` and name the source per dependency."
    if case in ("replace", "extra", "scoped"):
        how += " If it's your company mirror, list its host in a `--registry-allow` file."
    return head + how


def _short(p: Path, home: Path | None) -> str:
    if home is not None and fsutil.inside(p, home):
        return "~/" + p.relative_to(home).as_posix()
    return str(p)


def findings_for(sources: list[Source], *, location: str, label: str, kind: str, repo: bool,
                 allow: dict | None, subject_base: str) -> list[Finding]:
    out, seen = [], set()
    for s in sources:
        g = grade(s, repo=repo, allow=allow)
        if g is None:
            continue
        sev, case = g
        shown = safe_url(s.value)
        subject = f"{subject_base}:{s.eco}:{s.key}:{s.scope}:{shown}"
        if subject in seen:
            continue
        seen.add(subject)
        out.append(Finding(
            rule=RULE, category="supply-chain", severity=sev, title=_title(s, case, shown) + f" ({label})",
            location=location, subject=subject, detail=_detail(s, case, shown, label, repo),
            remediation=_fix(s, case, kind, label)))
    return out


# ------------------------------------------------------------------ where to look

def machine_files(home: Path, env: dict) -> list[tuple[str, Path]]:
    """[(parser kind, path)] of user-level package-manager configs (missing ones are skipped later)."""
    from . import devcreds
    xdg = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
    out = [("pipconf", p) for p in devcreds.pip_conf_paths(home, env)]
    out += [("npmrc", p) for p in devcreds.npmrc_paths(home, env)]
    out += [("yarnrc", home / ".yarnrc"), ("yarnrc_yml", home / ".yarnrc.yml")]
    uv = [Path(env["UV_CONFIG_FILE"]).expanduser()] if env.get("UV_CONFIG_FILE") else []
    uv += [xdg / "uv" / "uv.toml"] + ([Path(env["APPDATA"]) / "uv" / "uv.toml"] if env.get("APPDATA") else [])
    out += [("uv", p) for p in uv]
    cargo = Path(env["CARGO_HOME"]).expanduser() if env.get("CARGO_HOME") else home / ".cargo"
    out += [("cargo", cargo / "config.toml"), ("cargo", cargo / "config")]
    seen, uniq = set(), []
    for k, p in out:
        key = os.path.normcase(os.path.normpath(str(p)))
        if key not in seen:
            seen.add(key)
            uniq.append((k, p))
    return uniq


def _repo_kind(d: Path, name: str) -> str | None:
    low = name.lower()
    if name in ("pip.conf", "pip.ini"):
        return "pipconf"
    if name == ".npmrc":
        return "npmrc"
    if name == ".yarnrc":
        return "yarnrc"
    if name == ".yarnrc.yml":
        return "yarnrc_yml"
    if name == "uv.toml":
        return "uv"
    if name == "pyproject.toml":
        return "pyproject"
    if d.name == ".cargo" and name in ("config.toml", "config"):
        return "cargo"
    if low.endswith(".txt") and (low.startswith("requirements") or d.name.lower() == "requirements"):
        return "requirements"
    return None


def repo_files(repo: Path) -> list[tuple[str, Path]]:
    out, n = [], 0
    base = len(repo.parts)
    for dirpath, dirnames, filenames in os.walk(repo):
        n += 1
        if n > MAX_DIRS:
            break
        d = Path(dirpath)
        dirnames[:] = sorted(x for x in dirnames if x.lower() not in SKIP_DIRS and not (d / x).is_symlink()
                             and not (d / x / "pyvenv.cfg").exists())
        if len(d.parts) - base >= DEPTH and d.name != ".cargo":
            dirnames[:] = [x for x in dirnames if x == ".cargo"]
        for f in sorted(filenames):
            k = _repo_kind(d, f)
            if k:
                out.append((k, d / f))
    return out


def _read(p: Path) -> str | None:
    try:
        if not fsutil.is_file(p):
            return None
        with open(p, "rb") as fh:
            return fh.read(MAX_BYTES).decode("utf-8-sig", errors="replace")
    except FileNotFoundError:
        return None
    except OSError:
        return None


def _parse_error(p: Path, label: str, exc: Exception) -> Finding:
    return Finding(
        rule="scanner.parse-error", category="scanner", severity=Severity.LOW,
        title=f"{label} couldn't be parsed", location=str(p), subject="package-source",
        detail=f"{type(exc).__name__}: {exc}"[:200] + ". Not checked for package sources.",
        remediation="Fix the file so it can be audited.")


def _file_findings(kind: str, p: Path, label: str, *, repo: bool, allow: dict | None) -> list[Finding]:
    text = _read(p)
    if text is None or not text.strip():
        return []
    try:
        sources = PARSERS[kind](text)
    except (ValueError, configparser.Error) as exc:
        return [_parse_error(p, label, exc)]
    return findings_for(sources, location=str(p), label=label, kind="file", repo=repo, allow=allow,
                        subject_base=label)


_SHELL_FILES = (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish")


def _literals(text: str) -> dict[str, str]:
    """NAME=literal assignments in a shell file (values without $, backticks or command substitution)."""
    from .access import _env_lines
    return {k: _unquote(v) for k, v, _n in _env_lines(text) if not unresolved(_unquote(v))}


def resolve(value: str, lits: dict[str, str]) -> str:
    """Fill in $NAME / ${NAME} from simple literal assignments in the same file (no shell is run)."""
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                  lambda m: lits.get(m.group(1) or m.group(2), m.group(0)), value)


def _var_sources(home: Path, env: dict, include_env: bool) -> list[tuple[Source, str, str, str]]:
    """[(source, location, label, kind)] from variables: startup files, Hermes .env, agent/MCP env blocks, this
    process's environment."""
    from . import access
    out: list[tuple[Source, str, str, str]] = []
    in_files: set[tuple[str, str]] = set()
    for rel in _SHELL_FILES:
        p = home / rel
        text = _read(p)
        if not text:
            continue
        lits = _literals(text)
        for k, v, n in access._env_lines(text):
            val = resolve(_unquote(v), lits)
            for s in env_sources(k, val, n):
                out.append((s, str(p), _short(p, home), "file"))
                in_files.add((k.upper(), val))
    specs = access.agent_specs(home, env)
    for name, spec in specs.items():
        for p in spec.env_files:
            text = _read(p)
            for k, v, n in access._env_lines(text or ""):
                for s in env_sources(k, v, n):
                    out.append((s, str(p), _short(p, home), "file"))
                    in_files.add((k.upper(), _unquote(v)))
        for p in spec.settings_env:
            text = _read(p)
            try:
                doc = json.loads(text) if text else None
            except ValueError:
                doc = None
            envd = doc.get("env") if isinstance(doc, dict) else None
            for k, v in (envd.items() if isinstance(envd, dict) else []):
                for s in env_sources(str(k), v):
                    out.append((s, str(p), f"{_short(p, home)} (env)", "file"))
        for p in spec.configs:
            for loc, sname, sv in access._servers(p):
                envd = sv.get("env")
                for k, v in (envd.items() if isinstance(envd, dict) else []):
                    for s in env_sources(str(k), v):
                        out.append((s, loc, f"MCP server {sname} env in {_short(p, home)}", "file"))
    if include_env:
        for k in sorted(env):
            if (k.upper(), str(env[k]).strip()) in in_files:
                continue                            # the startup file that sets it is already reported
            for s in env_sources(k, env[k]):
                out.append((s, f"env:{k.upper()}", "this shell's environment", "env"))
    return out


def load_allow(paths) -> dict:
    """Hosts from --registry-allow files (one per line, # comments). Raises lurehosts.HostsFileError."""
    from .lurehosts import load_hosts_file
    out: dict = {}
    for p in paths or ():
        out.update({h: "registry-allow" for h in load_hosts_file(Path(p).expanduser())})
    return out


def audit(home: Path, stats: dict, *, env: dict | None = None, allow: dict | None = None) -> list[Finding]:
    """Machine configs and variables. ``env`` None = this process's environment ({} under --home-only)."""
    include_env = env is None or bool(env)
    env = dict(os.environ) if env is None else env
    out: list[Finding] = []
    for kind, p in machine_files(home, env):
        out += _file_findings(kind, p, _short(p, home), repo=False, allow=allow)
    groups: dict[tuple[str, str, str], list[Source]] = {}
    for s, loc, label, kind in _var_sources(home, env, include_env):
        groups.setdefault((loc, label, kind), []).append(s)
    for (loc, label, kind), srcs in groups.items():
        out += findings_for(srcs, location=loc, label=label, kind=kind, repo=False, allow=allow, subject_base=label)
    stats["package_source_redirects"] = stats.get("package_source_redirects", 0) + \
        sum(f.rule == RULE and f.severity > Severity.INFO for f in out)
    return out


def audit_repo(repo: Path, *, allow: dict | None = None, stats: dict | None = None) -> list[Finding]:
    """A repo's package-manager configs and requirements files, plus `env` blocks of its MCP configs."""
    from . import discover, mcp
    repo = Path(repo)
    out: list[Finding] = []
    for kind, p in repo_files(repo):
        rel = p.relative_to(repo).as_posix()
        out += _file_findings(kind, p, f"{repo.name}/{rel}", repo=True, allow=allow)
    for name in discover.PROJECT_MCP:
        p = repo / name
        if not fsutil.is_file(p):
            continue
        try:
            servers = mcp.iter_servers(discover.load_mcp_doc(p), origin=str(p))
        except (OSError, ValueError):
            continue
        for loc, sname, sv in servers:
            envd = sv.get("env")
            srcs = [s for k, v in (envd.items() if isinstance(envd, dict) else []) for s in env_sources(str(k), v)]
            label = f"MCP server {sname} env in {repo.name}/{name}"
            out += findings_for(srcs, location=loc, label=label, kind="file", repo=True, allow=allow,
                                subject_base=f"{repo.name}/{name}#{sname}")
    if stats is not None:
        stats["package_source_redirects"] = stats.get("package_source_redirects", 0) + \
            sum(f.rule == RULE and f.severity > Severity.INFO for f in out)
    return out
