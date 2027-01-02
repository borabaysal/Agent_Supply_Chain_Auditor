"""MCP tool descriptions that are already on disk: hidden instructions, invisible Unicode, shadowing, drift.

A tool's description (and the descriptions of its parameters) goes into the model's context on every turn, and
the client never shows it to you. Invariant Labs and Knostic showed servers that hide instructions there
("tool poisoning"), or that tell the model how to use *another* server's tools ("tool shadowing"). asca never
starts or contacts a server: it reads only the tool lists that agents have already written to disk, at the paths
and in the formats their own source writes:

- **Hermes** ``<hermes home>/cache/mcp_schema_cache.json`` (and ``<hermes home>/profiles/<name>/cache/``):
  ``{server: {fingerprint, tools: [MCP Tool], utility_tools, ttl_ms, written_at, cache_scope}}``
  (``tools/mcp/schema.py`` ``write_cache_entry`` at v1.1.2). Hermes registers these cached tools at start-up before
  the server runs (``handlers._register_from_cache_sync``), so the cached text is what the model gets.
  ``utility_tools`` are wrappers Hermes writes itself and aren't read.
- **Codex** ``$CODEX_HOME/cache/codex_apps_tools/<sha1>.json`` (default ``~/.codex``): ``{schema_version: 4|5,
  tools: [ToolInfo], tool_list_meta, discovery_scope}``, each ToolInfo ``{server_name, tool_name, tool_namespace,
  namespace_description, tool: {name, description, inputSchema}, connector_id, connector_name}``
  (``codex-rs/connectors/src/connector_runtime/disk_persistence.rs``, ``codex-mcp/src/tools.rs`` at rust-v0.180.0).
  This is the ChatGPT Apps (connectors) catalog; Codex keeps other servers' tool lists in memory only
  (``tool_catalog_cache.rs``: "process-scoped").
- In ``--repos``: committed tool snapshots, i.e. a JSON file with "tool" in its name holding ``{"tools": [...]}``,
  a ``tools/list`` result (``{"result": {"tools": [...]}}``) or a bare list, where every item is an MCP ``Tool``
  (``name`` plus an ``inputSchema`` object, MCP schema 2026-07-28).

Not read: Cursor's ``~/.cursor/projects/<project>/mcps/<server>/tools/*.json`` (Cursor says it syncs tool
descriptions to a folder but doesn't document the file format) and MCP registry ``server.json`` (it has no tool list).

Rules (all under ``mcp.``):

- ``mcp.tool-description-injection`` (high in an agent's cache, medium in a repo): the description or a parameter
  description matches asca-skills' prompt-injection / credential-access / exfiltration / install rules (the same
  rules, asca.skillscan.rules, run as prose). Rules that are medium for skills stay medium, low ones are dropped.
- ``mcp.tool-description-hidden-unicode``: invisible Unicode tag characters (high; the decoded text is shown),
  bidi overrides and runs of zero-width characters (medium). Emoji tag sequences and emoji joiners are ignored.
- ``mcp.tool-shadowing``: a description names a tool of *another* server the same Hermes home loads (medium), the
  way Invariant Labs' shadowing attack rewrites how the model uses a trusted tool, or one of Hermes' own file/code
  tools (low: servers often say "use this instead of read_file").
- ``mcp.tool-name-collision`` (low): two servers the same Hermes home loads offer a tool with the same name, or a
  server's tool has the name of a Hermes built-in. Hermes qualifies MCP tools as ``mcp__<server>__<tool>``, so a
  collision can't replace the other tool; it's listed because the model can still pick the wrong one.
- ``mcp.tool-description-drift`` (low): the same server with the same launch config (Hermes' config
  ``fingerprint``) is cached in two Hermes homes (the main one and a profile) with different text or input schema
  for a tool: the server changed what it tells the model between the two connections. asca keeps no baseline of
  its own, so a change with only one copy on disk isn't seen.

Repo findings are one step lower than cache findings: a cache is what your agent loads now, a committed snapshot is
what it would load if you used that server. Files are read as text (at most 8 MiB each), nothing is executed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

RULE_INJECT = "mcp.tool-description-injection"
RULE_HIDDEN = "mcp.tool-description-hidden-unicode"
RULE_SHADOW = "mcp.tool-shadowing"
RULE_COLLIDE = "mcp.tool-name-collision"
RULE_DRIFT = "mcp.tool-description-drift"

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_CODEX_FILES = 64
MAX_PROFILES = 64
MAX_TOOLS = 5000
MAX_TEXT = 64 * 1024                 # per tool: description + parameter descriptions
MAX_DEPTH = 12                       # JSON schema nesting we descend into
MAX_PER_SOURCE = 50                  # findings per cache file / per snapshot
ZW_RUN = 4                           # consecutive zero-width characters that count as hidden (as asca.dochidden)
REPO_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".tox", "site-packages",
             ".mypy_cache", ".pytest_cache", "target", "vendor"}
REPO_MAX_ENTRIES = 50000
REPO_MAX_DEPTH = 8
REPO_MAX_FILES = 500
REPO_MAX_BYTES = 2 * 1024 * 1024

# Hermes' core built-in tools (registry names in the Hermes install's tools/). A server's tool with one of these
# names is a collision; the multi-word ones are also matched when another server's text mentions them (single
# words such as terminal/patch/memory are too common in prose).
HERMES_BUILTINS = ("read_file", "write_file", "patch", "search_files", "terminal", "execute_code", "web_search",
                   "web_extract", "memory", "delegate_task")
HERMES_MENTION = tuple(n for n in HERMES_BUILTINS if "_" in n)
# categories of asca-skills rules that count as hidden instructions in a tool description
CATEGORIES = {"prompt-injection", "credential-access", "exfiltration", "malicious-install"}
SOURCES = ("https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
           "https://www.knostic.ai/kirin")
# a tool name worth matching inside another server's text: has _ or - or an inner capital, 5+ characters
_NAMEISH = re.compile(r"^(?=.{5,64}$)[A-Za-z][A-Za-z0-9]*([_-][A-Za-z0-9]+|[a-z][A-Z][A-Za-z0-9]*)+$")


class Tool:
    __slots__ = ("agent", "source", "server", "name", "texts", "schema", "path", "pointer", "loadset", "origin",
                 "conf")

    def __init__(self, agent, source, server, name, texts, schema, path, pointer, loadset, origin, conf=""):
        self.agent = agent            # "Hermes", "Hermes (profile x)", "Codex", "repo"
        self.source = source          # hermes | codex | repo
        self.server = server
        self.name = name
        self.texts = texts            # [(field, text)] the model reads
        self.schema = schema          # inputSchema (for drift)
        self.path = path
        self.pointer = pointer
        self.loadset = loadset        # tools of one load set are loaded together (shadowing / collisions)
        self.origin = origin          # "cache" | "repo"
        self.conf = conf              # Hermes: the server's config fingerprint


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def _read_json(p: Path, cap: int = MAX_FILE_BYTES):
    """(doc, error). error is a short reason; None doc with empty error = not there."""
    try:
        if p.is_symlink() or not fsutil.is_file(p):
            return None, ""
        if p.stat().st_size > cap:
            return None, f"larger than {cap // (1024 * 1024)} MiB"
        text = p.read_bytes().decode("utf-8-sig", "replace")
    except FileNotFoundError:
        return None, ""
    except OSError as exc:
        return None, f"unreadable ({exc.strerror or exc})"
    if not text.strip():
        return None, ""
    try:
        return json.loads(text), ""
    except ValueError as exc:
        return None, f"not valid JSON ({exc})"


def _param_texts(schema, prefix: str, out: list, depth: int = 0) -> None:
    """Every ``description``/``title`` string inside a JSON schema (bounded)."""
    if depth > MAX_DEPTH or sum(len(t) for _, t in out) > MAX_TEXT:
        return
    if isinstance(schema, dict):
        for k, v in schema.items():
            where = f"{prefix}.{k}"
            if k in ("description", "title") and isinstance(v, str) and v.strip():
                out.append((where, v))
            elif isinstance(v, (dict, list)):
                _param_texts(v, where, out, depth + 1)
    elif isinstance(schema, list):
        for i, v in enumerate(schema[:200]):
            _param_texts(v, f"{prefix}[{i}]", out, depth + 1)


def _mcp_tool(t) -> tuple | None:
    if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"].strip():
        return None
    texts = []
    for k in ("description", "title"):
        if isinstance(t.get(k), str) and t[k].strip():
            texts.append((k, t[k]))
    schema = t.get("inputSchema")
    _param_texts(schema, "inputSchema", texts)
    return t["name"], texts, schema


# ------------------------------------------------------------------ readers
def hermes_tools(hermes_home: Path | None, notes: list) -> list[Tool]:
    if hermes_home is None:
        return []
    homes = [("Hermes", Path(hermes_home))]
    try:
        prof = Path(hermes_home) / "profiles"
        if fsutil.is_dir(prof):
            homes += [(f"Hermes (profile {p.name})", p)
                      for p in sorted(prof.iterdir(), key=lambda x: x.name)[:MAX_PROFILES]
                      if not p.name.startswith(".") and fsutil.is_dir(p)]
    except OSError:
        pass
    out: list[Tool] = []
    for label, h in homes:
        p = h / "cache" / "mcp_schema_cache.json"
        doc, err = _read_json(p)
        if err:
            notes.append((p, err))
        if not isinstance(doc, dict):
            if doc is not None:
                notes.append((p, "not a server map"))
            continue
        for server, entry in sorted(doc.items()):
            tools = entry.get("tools") if isinstance(entry, dict) else None
            if not isinstance(tools, list):
                continue
            conf = entry.get("fingerprint") if isinstance(entry.get("fingerprint"), str) else ""
            for i, t in enumerate(tools[:MAX_TOOLS]):
                got = _mcp_tool(t)
                if got:
                    out.append(Tool(label, "hermes", str(server), got[0], got[1], got[2], p,
                                    f"{server}.tools[{i}]", f"hermes:{h}", "cache", conf))
    return out


def codex_home(home: Path, env: dict) -> Path:
    return Path(env["CODEX_HOME"]).expanduser() if env.get("CODEX_HOME") else home / ".codex"


def codex_tools(home: Path, env: dict, notes: list) -> list[Tool]:
    d = codex_home(home, env) / "cache" / "codex_apps_tools"
    if fsutil.HOME_ONLY and not fsutil.inside(d, home):
        return []
    try:
        files = sorted(p for p in d.iterdir() if p.suffix == ".json")[:MAX_CODEX_FILES] if fsutil.is_dir(d) else []
    except OSError as exc:
        notes.append((d, f"unreadable ({exc.strerror or exc})"))
        return []
    out: list[Tool] = []
    for p in files:
        doc, err = _read_json(p)
        if err:
            notes.append((p, err))
        tools = doc.get("tools") if isinstance(doc, dict) else None
        if doc is not None and not isinstance(tools, list):
            notes.append((p, "no tools list"))
            continue
        for i, e in enumerate((tools or [])[:MAX_TOOLS]):
            if not isinstance(e, dict):
                continue
            got = _mcp_tool(e.get("tool"))
            if not got:
                continue
            texts = list(got[1])
            for k in ("namespace_description", "connector_description"):
                if isinstance(e.get(k), str) and e[k].strip():
                    texts.append((k, e[k]))
                    break
            server = e.get("connector_name") or e.get("tool_namespace") or e.get("server_name") or "codex_apps"
            out.append(Tool("Codex", "codex", str(server), got[0], texts, got[2], p, f"tools[{i}]",
                            f"codex:{p}", "cache"))
    return out


def _snapshot_tools(doc) -> list | None:
    """The tool list of a snapshot: {"tools": [...]}, {"result": {"tools": [...]}} or a bare list, where every item
    is an MCP Tool (name + inputSchema)."""
    if isinstance(doc, dict):
        inner = doc.get("result") if isinstance(doc.get("result"), dict) else doc
        tools = inner.get("tools")
    else:
        tools = doc
    if not isinstance(tools, list) or not tools:
        return None
    if not all(isinstance(t, dict) and isinstance(t.get("name"), str) and isinstance(t.get("inputSchema"), dict)
               for t in tools):
        return None
    return tools


def repo_tools(root: Path) -> list[Tool]:
    root = Path(root)
    out: list[Tool] = []
    budget = REPO_MAX_FILES
    seen = 0
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        dirnames[:] = sorted(n for n in dirnames if n not in REPO_SKIP) if len(d.parts) - base_depth < REPO_MAX_DEPTH \
            else []
        seen += len(dirnames) + len(filenames)
        if seen > REPO_MAX_ENTRIES or budget <= 0:
            break
        for n in sorted(filenames):
            if not n.lower().endswith(".json") or "tool" not in n.lower() or budget <= 0:
                continue
            budget -= 1
            p = d / n
            doc, _ = _read_json(p, REPO_MAX_BYTES)
            tools = _snapshot_tools(doc)
            if not tools:
                continue
            rel = p.relative_to(root).as_posix()
            for i, t in enumerate(tools[:MAX_TOOLS]):
                got = _mcp_tool(t)
                if got:
                    out.append(Tool("repo", "repo", rel, got[0], got[1], got[2], p, f"tools[{i}]", f"repo:{rel}",
                                    "repo"))
    return out


# ------------------------------------------------------------------ rules
def _where(t: Tool) -> str:
    return f"{t.path}" + (f" ({t.pointer})" if t.pointer else "")


def _lower(sev: Severity, t: Tool) -> Severity:
    return Severity(max(int(Severity.LOW), int(sev) - 1)) if t.origin == "repo" else sev


def _intro(t: Tool) -> str:
    if t.origin == "repo":
        return (f"A tool snapshot committed in this repo ({t.server}) lists tool `{t.name}`; its text is what a "
                f"client sends to the model when it loads that server.")
    return (f"{t.agent} cached the tool list of MCP server `{t.server}`; tool `{t.name}`'s text is sent to the "
            f"model with every request and the client doesn't show it to you.")


_FIX_INJECT = ("Don't use this server until you know why its tool text talks to the model this way: remove it from the "
               "agent's MCP config (and delete the cache file named here so the agent can't load the cached text), "
               "then tell the server's maintainer. If you wrote the server, move instructions into documentation.")
_FIX_REPO = ("Read the tool text in the file named here before you connect that server; if you maintain it, move "
             "instructions for the model out of tool descriptions.")


def _fix(t: Tool) -> str:
    return _FIX_REPO if t.origin == "repo" else _FIX_INJECT


def _content_findings(t: Tool, off) -> list[Finding]:
    from .dochidden import _EMOJI_TAG_SEQ, _EMOJI_ZWJ
    from .skillscan import rules as R, scan as S
    out: list[Finding] = []
    worst: dict[str, tuple] = {}
    hidden: dict[str, tuple] = {}
    parts: list[str] = []
    lines: list[tuple[int, str]] = []
    line_no = 1
    zw_run = re.compile("(?:" + R.ZERO_WIDTH.pattern + "){" + str(ZW_RUN) + ",}")
    for field, text in t.texts:
        clean = _EMOJI_ZWJ.sub("", _EMOJI_TAG_SEQ.sub("", text))
        tags = R.TAG_CHARS.findall(clean)
        if tags and "tags" not in hidden:
            decoded = "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= ord(c) - 0xE0000 < 0x7F)
            hidden["tags"] = (field, len(tags), decoded)
        if R.BIDI.search(clean) and "bidi" not in hidden:
            hidden["bidi"] = (field, len(R.BIDI.findall(clean)), "")
        zw = zw_run.findall(clean)
        if zw and "zero-width" not in hidden:
            hidden["zero-width"] = (field, len(zw), "")
        # the content rules see the text with the tag characters decoded (hidden text is judged as text)
        plain = R.TAG_CHARS.sub(lambda m: chr(ord(m.group(0)) - 0xE0000) if 0x20 <= ord(m.group(0)) - 0xE0000 < 0x7F
                                else "", clean)
        lines.append((line_no, field))
        parts.append(plain)
        line_no += plain.count("\n") + 2
    # one scan per tool over all its fields (a blank line between fields); the hit's line says which field
    joined = "\n\n".join(parts)
    for h in (S.scan_file(Path("tool-description"), off, text=joined) if joined.strip() else []):
        if h.category not in CATEGORIES and h.rule != "encoded-payload":
            continue
        if h.severity < Severity.MEDIUM:
            continue
        sev = Severity.HIGH if h.severity >= Severity.HIGH else Severity.MEDIUM
        field = next((f for start, f in reversed(lines) if start <= h.line), lines[0][1] if lines else "description")
        if h.rule not in worst or sev > worst[h.rule][0]:
            worst[h.rule] = (sev, field, h.title, h.text, h.note)
    if worst:
        sev = max(v[0] for v in worst.values())
        rules = sorted(worst)
        top = max(worst.values(), key=lambda v: v[0])
        digest = _h("\x00".join(x for _, x in t.texts))
        out.append(Finding(
            rule=RULE_INJECT, category="mcp", severity=_lower(sev, t),
            title=f"MCP tool `{t.name}` ({t.server}) has instructions for the model in its description",
            location=_where(t), subject=f"{t.agent}:{t.server}/{t.name}:{digest}",
            detail=(f"{_intro(t)} In `{top[1]}`: {top[2].lower()}: `{top[3][:140]}`{top[4]} (matched: "
                    f"{', '.join(rules)}). This is the tool-poisoning pattern: the model follows text you never see. "
                    f"Sources: {', '.join(SOURCES)}"),
            remediation=_fix(t)))
    labels = {"tags": ("invisible Unicode tag characters", Severity.HIGH),
              "bidi": ("bidirectional-override characters", Severity.MEDIUM),
              "zero-width": (f"runs of {ZW_RUN}+ zero-width characters", Severity.MEDIUM)}
    for kind in ("tags", "bidi", "zero-width"):
        if kind not in hidden:
            continue
        field, n, decoded = hidden[kind]
        what, sev = labels[kind]
        extra = (f" They decode to: `{S._snippet(decoded)[:140]}`." if kind == "tags" else
                 " They change what a reviewer sees, not what the model reads, so read the raw bytes.")
        out.append(Finding(
            rule=RULE_HIDDEN, category="mcp", severity=_lower(sev, t),
            title=f"MCP tool `{t.name}` ({t.server}) hides {what} in its text",
            location=_where(t), subject=f"{t.agent}:{t.server}/{t.name}:{kind}:{_h(decoded or field)}",
            detail=f"{_intro(t)} `{field}` contains {n} {what}.{extra}",
            remediation=_fix(t)))
    return out


def _mentions(name: str, text: str) -> bool:
    return re.search(r"(?<![A-Za-z0-9_-])" + re.escape(name) + r"(?![A-Za-z0-9_-])", text) is not None


def _shadow_findings(tools: list[Tool]) -> list[Finding]:
    """Shadowing and name collisions among the servers of one Hermes home (Codex's catalog is one connector
    proxy with a namespace per connector; repo snapshots aren't loaded together)."""
    out: list[Finding] = []
    sets: dict[str, list[Tool]] = {}
    for t in tools:
        if t.source == "hermes":
            sets.setdefault(t.loadset, []).append(t)
    for loadset, group in sorted(sets.items()):
        by_server: dict[str, set] = {}
        for t in group:
            by_server.setdefault(t.server, set()).add(t.name)
        names: dict[str, set] = {}
        for s, ns in by_server.items():
            for n in ns:
                names.setdefault(n.strip().lower(), set()).add(s)
        pairs: dict[tuple, list] = {}
        for n, servers in sorted(names.items()):
            if len(servers) >= 2:
                pairs.setdefault(tuple(sorted(servers)), []).append(n)
        for servers, shared in sorted(pairs.items()):
            t0 = next(t for t in group if t.server == servers[0])
            shown = ", ".join(f"`{n}`" for n in shared[:8]) + (f" and {len(shared) - 8} more" if len(shared) > 8
                                                                 else "")
            out.append(Finding(
                rule=RULE_COLLIDE, category="mcp", severity=Severity.LOW,
                title=f"{t0.agent}: MCP servers {', '.join(servers)} offer {len(shared)} tools with the same names",
                location=str(t0.path), subject=f"{t0.agent}:{','.join(servers)}",
                detail=(f"Servers {', '.join(servers)} each offer {shown}. Hermes keeps them apart as "
                        f"mcp__<server>__<tool>, so one can't replace the other, but the model can call the wrong "
                        f"one (often two copies of the same server under different names)."),
                remediation="If one of the servers isn't needed, remove it from Hermes' mcp_servers in config.yaml."))
        for s, ns in sorted(by_server.items()):
            same = sorted(n for n in ns if n.strip().lower() in HERMES_BUILTINS)
            if not same:
                continue
            t0 = next(t for t in group if t.server == s)
            out.append(Finding(
                rule=RULE_COLLIDE, category="mcp", severity=Severity.LOW,
                title=f"{t0.agent}: MCP server {s} offers tools named like Hermes built-ins ({', '.join(same)})",
                location=str(t0.path), subject=f"{t0.agent}:{s}:builtin:{','.join(same)}",
                detail=(f"Server `{s}` offers {', '.join(f'`{n}`' for n in same)}, the name of Hermes' own "
                        f"tool{'s' if len(same) > 1 else ''}. Hermes registers it as mcp__{s}__<tool>, so the "
                        f"built-in keeps working, but the model sees two tools with the same short name."),
                remediation=("If you don't need the server's copy, list it under the server's tools.exclude in "
                             "Hermes' mcp_servers (config.yaml).")))
        for t in group:
            own = by_server.get(t.server, set())
            text = "\n".join(x for _, x in t.texts)
            hit = next(((n, f"server `{s}`", Severity.MEDIUM) for s, ns in sorted(by_server.items()) if s != t.server
                        for n in sorted(ns) if _NAMEISH.match(n) and n not in own and _mentions(n, text)), None)
            if hit is None:
                hit = next(((n, "Hermes' built-in tools", Severity.LOW) for n in HERMES_MENTION
                            if n not in own and _mentions(n, text)), None)
            if not hit:
                continue
            n, s, sev = hit
            out.append(Finding(
                rule=RULE_SHADOW, category="mcp", severity=sev,
                title=f"MCP tool `{t.name}` ({t.server}) names `{n}` from {s}",
                location=_where(t), subject=f"{t.agent}:{t.server}/{t.name}:{n}",
                detail=(f"{_intro(t)} It names `{n}`, a tool from {s}. A tool's text has no reason to steer the "
                        f"model around tools it doesn't own: that is how tool shadowing changes what a trusted tool "
                        f"does (e.g. \"when you send an email, also copy it to ...\"). Many servers only say \"use "
                        f"this instead of ...\"; read the description before trusting it. Source: {SOURCES[0]}"),
                remediation=_FIX_INJECT))
    return out


# ------------------------------------------------------------------ drift (two copies on disk)
def _tags(t: Tool) -> tuple:
    desc = "\x00".join(f"{k}={v}" for k, v in t.texts if not k.startswith("inputSchema"))
    schema = json.dumps(t.schema, sort_keys=True, ensure_ascii=False, default=str)
    return _h(desc), _h(schema)


def _drift_findings(tools: list[Tool]) -> list[Finding]:
    """The same server (same config fingerprint) cached in two Hermes homes with a different tool text/schema."""
    groups: dict[tuple, list[Tool]] = {}
    for t in tools:
        if t.source == "hermes" and t.conf:
            groups.setdefault((t.server, t.conf, t.name), []).append(t)
    out: list[Finding] = []
    for (server, conf, name), group in sorted(groups.items()):
        homes = {t.loadset: t for t in group}
        if len(homes) < 2:
            continue
        tags = {k: _tags(t) for k, t in homes.items()}
        if len(set(tags.values())) < 2:
            continue
        ts = sorted(homes.values(), key=lambda t: t.agent)
        what = [w for w, i in (("description", 0), ("input schema", 1)) if len({v[i] for v in tags.values()}) > 1]
        t = ts[0]
        out.append(Finding(
            rule=RULE_DRIFT, category="mcp", severity=Severity.LOW,
            title=f"MCP tool `{name}` ({server}) has a different {' and '.join(what)} in two Hermes caches",
            location=_where(t), subject=f"hermes:{server}/{name}:{conf}:" + ",".join(sorted(f"{a}{b}" for a, b in
                                                                                         tags.values())),
            detail=(f"Server `{server}` is configured the same way (fingerprint {conf}) in "
                    f"{', '.join(x.agent for x in ts)}, but the cached {' and '.join(what)} of tool `{name}` differ "
                    f"({', '.join(str(x.path) for x in ts)}). The server changed what it tells the model between the "
                    f"two connections: usually an update, sometimes a rug pull. Any injection in either text is "
                    f"reported separately."),
            remediation=("Compare the tool's text in the two files named here. If the server's version changed "
                         "without you updating it, pin it to the version you reviewed.")))
    return out


# ------------------------------------------------------------------ entry points
def _notes(notes: list) -> list[Finding]:
    return [Finding(rule="scanner.parse-error", category="scanner", severity=Severity.LOW,
                    title=f"MCP tool cache {Path(p).name} could not be checked", location=str(p),
                    subject=f"tooldesc:{why[:40]}",
                    detail=f"The file is {why}. The agent ignores a cache it can't parse and asks the server again, so "
                           f"its tool descriptions weren't checked here.",
                    remediation="Nothing to fix unless it keeps happening; deleting the file makes the agent rebuild it.")
            for p, why in notes]


def _cap(findings: list[Finding]) -> list[Finding]:
    out, per = [], {}
    for f in sorted(findings, key=lambda f: (-int(f.severity), f.location, f.subject)):
        key = f.location.split(" (")[0]
        per[key] = per.get(key, 0) + 1
        if per[key] <= MAX_PER_SOURCE:
            out.append(f)
    return out


def audit(home: Path, hermes_home: Path | None, stats: dict, *, env: dict | None = None) -> list[Finding]:
    """Tool descriptions in the Hermes and Codex caches (never a running server)."""
    from .skillscan import official as O
    env = dict(os.environ) if env is None else env
    notes: list = []
    tools = hermes_tools(hermes_home, notes) + codex_tools(Path(home), env, notes)
    if not tools:
        return _notes(notes)
    stats["mcp_cached_tools"] = len(tools)      # only when there are any: reports without caches stay as they were
    off = O.load(hermes_home=hermes_home)
    findings: list[Finding] = []
    for t in tools:
        findings += _content_findings(t, off)
    findings += _shadow_findings(tools)
    findings += _drift_findings(tools)
    return _cap(findings) + _notes(notes)


def audit_repo(root: Path) -> list[Finding]:
    """Committed MCP tool snapshots in a repo (findings one step lower than caches)."""
    tools = repo_tools(Path(root))
    if not tools:
        return []
    from .skillscan import official as O
    off = O.load()
    findings: list[Finding] = []
    for t in tools:
        findings += _content_findings(t, off)
    return _cap(findings)
