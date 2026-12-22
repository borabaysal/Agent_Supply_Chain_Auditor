"""Which MCP tools run without asking, per agent, and the setting that makes them (``mcp.effective-approval``).

asca already flags each cause on its own (Claude allow rules, bypass modes, Codex ``approval_policy``, OpenCode's
allow-all ``permission``, broadly scoped servers). This module joins them up: for every configured MCP server it works
out whether the agent calls its tools without a prompt, and names the file and key that cause it. Semantics come from
each agent's docs or source (README, "MCP tools that run without asking"):

| Agent | Runs MCP tools without asking when | Source |
|---|---|---|
| Claude Code | ``permissions.allow`` has ``mcp__<s>`` / ``mcp__<s>__*`` (whole server) or ``mcp__<s>__<tool>``; ``defaultMode: bypassPermissions`` (user/managed settings only since 2.1.257); ``auto`` (the default on 2.1.283+) lets a classifier approve. Deny and ask rules from any file win. | code.claude.com/docs/en/permissions, /permission-modes |
| Codex CLI | ``[mcp_servers.<s>] default_tools_approval_mode = "approve"`` or ``tools.<t>.approval_mode = "approve"``; ``approval_policy = "never"`` with full access; the default ``auto`` runs tools that declare ``readOnlyHint`` | codex-rs rust-v0.178.0 ``config/src/mcp_types.rs``, ``core/src/mcp_tool_call.rs`` |
| Gemini CLI | ``mcpServers.<s>.trust: true``; ``mcp.allowed`` naming the server or ``*``; ``tools.allowed`` entries ``mcp_<s>_<tool>``. ``mcp.excluded`` wins. | gemini-cli v0.74.0 ``packages/core/src/policy/config.ts`` |
| Cursor | ``mcpAllowlist`` in ``~/.cursor/permissions.json`` or a repo's ``.cursor/permissions.json`` (``server:tool``, ``server:*``, ``*:*``; the two files are concatenated) | cursor.com/docs/reference/permissions |
| VS Code / Copilot | ``chat.tools.global.autoApprove``, ``chat.defaultConfiguration`` ``approvals: allowAll``, ``chat.permissions.default`` ``autoApprove``/``autopilot`` in user settings | code.visualstudio.com/docs/agents/run/approvals |
| OpenCode | always, unless a ``permissions``/``permission`` rule says ask or deny (base policy allows everything) | opencode v2.5.1 docs ``permissions.mdx`` |
| Hermes | a server with no ``trust`` key (or ``trust: full``) | Hermes ``tools/mcp/handlers.py`` ``_normalize_server_trust`` |

Grading: an agent's default only = info (low when a server it covers holds credentials or can run commands, read
files, query databases or drive a browser); a setting that approves a whole server = medium; single tools = low; a
setting that approves every server = high; one step higher when the server holds credentials or has that kind of reach.
A repo's own files (``--repos`` and ``check-repo``) are graded the same way and say who they affect.

Not read (stated in the README): VS Code's saved per-tool approvals (``state.vscdb``), Cursor's Run Mode and in-app
allowlist, Gemini's ``policies/*.toml``, Claude's legacy ``~/.claude.json`` ``allowedTools``, CLI flags such as
``--dangerously-skip-permissions`` and ``--yolo`` (they leave no file).
"""
from __future__ import annotations

import json
import os
import re
from fnmatch import fnmatchcase
from pathlib import Path

from . import fsutil
from .model import Finding, Severity

RULE = "mcp.effective-approval"
REPO_RULE = "repo.mcp-preapproved"
CLAUDE_DOCS = "https://code.claude.com/docs/en/permissions"
_CRED = re.compile(r"(?i)(key|token|secret|password|authorization|auth|bearer|pat\b|cookie|session)")
_REACH = {"shell": "can run shell commands", "filesystem": "can read and write files",
          "database": "can query a database", "browser": "drives a browser"}


# ------------------------------------------------------------------------------------------------ helpers
def _load_json(path: Path):
    try:
        text = path.read_text(encoding="utf-8-sig")      # a BOM from a Windows editor isn't a parse error
    except (OSError, UnicodeDecodeError):
        return None
    if not text.strip():
        return {}                                          # empty settings file: no approvals, not unreadable
    try:
        return json.loads(text)
    except ValueError:
        from .discover import _strip_jsonc
        try:
            return json.loads(_strip_jsonc(text))
        except ValueError:
            return None


def _load_toml(path: Path):
    try:
        import tomllib
    except ImportError:          # Python 3.10: discover already reports the Codex config as "not checked"
        return None
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None


def _is_file(p: Path) -> bool:
    try:
        return p.is_file()
    except OSError:
        return False


def _enabled(spec) -> bool:
    return isinstance(spec, dict) and spec.get("enabled") is not False and spec.get("disabled") is not True


def reach(spec: dict) -> str:
    """'' or why this server makes a silent call worse: credentials it holds, or what it can do."""
    why = []
    for field in ("env", "headers", "environment"):
        block = spec.get(field)
        if isinstance(block, dict) and any(_CRED.search(str(k)) and v not in (None, "") for k, v in block.items()):
            why.append("holds credentials")
            break
    command, args = spec.get("command"), spec.get("args") or []
    if isinstance(command, str) and command.strip():
        from . import mcpscope
        argv = (command.split() if not args else [command]) + [str(a) for a in args if isinstance(a, (str, int))]
        env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
        try:
            hit = mcpscope.classify(argv, env, Path.home())
        except Exception:        # noqa: BLE001 - a classification problem must not hide the approval finding
            hit = None
        if hit:
            why.append(_REACH.get(hit[0].replace("-isolated", ""), ""))
    return " and ".join(w for w in why if w)


def _up(sev: Severity) -> Severity:
    return Severity(min(int(sev) + 1, int(Severity.CRITICAL)))


class _Servers(dict):
    """name -> (location, spec) for one agent's enabled servers."""

    def add(self, doc, key: str, origin: str) -> None:
        block = doc.get(key) if isinstance(doc, dict) else None
        if isinstance(block, dict):
            for name, spec in block.items():
                if _enabled(spec):
                    self.setdefault(str(name), (f"{origin}#{key}.{name}", spec))


def _names(servers: dict, names) -> str:
    names = sorted(names)
    shown = ", ".join(f"`{n}`" for n in names[:8])
    return shown + (f" and {len(names) - 8} more" if len(names) > 8 else "")


def _server_finding(agent: str, name: str, spec: dict, sev: Severity, cause: str, location: str, how: str,
                    fix: str, tools: list[str] | None = None) -> Finding:
    why = reach(spec)
    if why:
        sev = _up(sev)
    what = f"{len(tools)} tool(s) of `{name}` ({', '.join(f'`{t}`' for t in tools[:6])}{' …' if len(tools) > 6 else ''})" \
        if tools else f"every tool of `{name}`"
    return Finding(
        rule=RULE, category="mcp", severity=sev,
        title=f"{agent} runs {what} without asking ({cause})",
        location=location, subject=f"{agent}:{name}:{cause}",
        detail=(f"{how} The agent calls these tools with no prompt, so a prompt injection in anything it reads (a "
                f"repo, issue, web page, tool result) can use them." + (f" `{name}` {why}." if why else "")),
        remediation=fix)


def _agent_finding(agent: str, servers: dict, sev: Severity, cause: str, location: str, how: str, fix: str,
                   names=None) -> Finding:
    names = sorted(servers if names is None else names)
    strong = sorted(n for n in names if reach(servers[n][1]))
    if strong:
        sev = _up(sev)
    listed = _names(servers, names) if names else "no MCP servers configured yet (it also covers servers added later)"
    return Finding(
        rule=RULE, category="mcp", severity=sev,
        title=f"{agent} runs MCP tools without asking ({cause})",
        location=location, subject=f"{agent}:*:{cause}",
        detail=(f"{how} Servers affected: {listed}."
                + (f" Of these, {_names(servers, strong)} hold credentials or can run commands, read files, query "
                   f"databases or drive a browser." if strong else "")),
        remediation=fix)


# ------------------------------------------------------------------------------------------------ Claude Code
def claude_norm(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def claude_allow(rule: str, server: str) -> str | None:
    """'server' when the allow rule approves every tool of the server, 'tool' for some tools, None otherwise.
    Unanchored globs (``*``, ``mcp__*``) and rules with parentheses approve nothing (Claude docs)."""
    n = claude_norm(server)
    if not isinstance(rule, str) or "(" in rule or not rule.startswith("mcp__"):
        return None
    if rule in (f"mcp__{n}", f"mcp__{n}__*"):
        return "tool" if ("__" in n or n.endswith("_")) and rule == f"mcp__{n}" else "server"
    pre = f"mcp__{n}__"
    if rule.startswith(pre) and len(rule) > len(pre):
        return "tool"
    return None


def claude_blocks(rule: str, server: str, tool: str | None = None) -> bool:
    """Does a deny/ask rule cover the whole server (tool=None) or that tool? Deny and ask accept full globs."""
    if not isinstance(rule, str) or "(" in rule:
        return False
    n = claude_norm(server)
    if rule == f"mcp__{n}" or (rule.startswith("mcp__") and f"mcp__{n}".startswith(rule + "__")):
        return True
    if tool is None:
        return fnmatchcase(f"mcp__{n}__\x01a", rule) and fnmatchcase(f"mcp__{n}__\x02b", rule)
    return fnmatchcase(f"mcp__{n}__{tool}", rule)


def _claude(home: Path, out: list[Finding]) -> None:
    servers = _Servers()
    cj = home / ".claude.json"
    doc = _load_json(cj) if _is_file(cj) else None
    if isinstance(doc, dict):
        servers.add(doc, "mcpServers", str(cj))
        for proj, pdoc in (doc.get("projects") or {}).items() if isinstance(doc.get("projects"), dict) else []:
            servers.add(pdoc, "mcpServers", f"{cj}#projects[{proj}]")
    if not servers:
        return
    files = [(home / ".claude" / "settings.json", "user"), (home / ".claude" / "settings.local.json", "user"),
             *fsutil.system((Path("/Library/Application Support/ClaudeCode/managed-settings.json"), "managed"),
                            (Path("/etc/claude-code/managed-settings.json"), "managed"))]
    docs = [(p, s, d) for p, s in files if _is_file(p) and isinstance(d := _load_json(p), dict)]
    managed_only = any(s == "managed" and (d.get("permissions") or {}).get("allowManagedPermissionRulesOnly") is True
                       for _, s, d in docs if isinstance(d.get("permissions"), dict))
    allow, block = [], []
    mode, mode_loc, no_bypass, no_auto = None, None, False, False
    for p, scope, d in docs:
        perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
        if not managed_only or scope == "managed":
            for i, r in enumerate(perms.get("allow") or []):
                allow.append((r, f"{p}#permissions.allow[{i}]"))
        for kind in ("deny", "ask"):
            block += [r for r in perms.get(kind) or [] if isinstance(r, str)]
        if perms.get("disableBypassPermissionsMode") == "disable":
            no_bypass = True
        if perms.get("disableAutoMode") == "disable" or d.get("disableAutoMode") == "disable":
            no_auto = True
        dm = perms.get("defaultMode")
        if isinstance(dm, str) and (mode is None or scope == "managed"):
            mode, mode_loc = dm, f"{p}#permissions.defaultMode"
    open_servers = [n for n in servers if not any(claude_blocks(r, n) for r in block)]
    fix_rules = ("Remove the rule, or narrow it to the read-only tools you need (`mcp__<server>__<tool>`). "
                 "A matching `deny` or `ask` rule wins over any allow rule.")
    if mode == "bypassPermissions" and not no_bypass:
        out.append(_agent_finding(
            "Claude Code", servers, Severity.HIGH, "bypassPermissions", mode_loc,
            "`permissions.defaultMode: bypassPermissions` skips every permission prompt, MCP tools included (only "
            "tools that require user interaction still ask).",
            "Remove `defaultMode: bypassPermissions` (or set `default`); allow the MCP tools you trust one by one.",
            names=open_servers))
        return
    for n in open_servers:
        spec = servers[n][1]
        whole = [(r, loc) for r, loc in allow if claude_allow(r, n) == "server"]
        if whole:
            r, loc = whole[0]
            out.append(_server_finding("Claude Code", n, spec, Severity.MEDIUM, f"allow rule {r}", loc,
                                       f"The allow rule `{r}` approves every tool of `{n}` ({CLAUDE_DOCS}).",
                                       fix_rules))
            continue
        tools = []
        for r, loc in allow:
            if claude_allow(r, n) == "tool":
                t = r[len(f"mcp__{claude_norm(n)}__"):] if r.startswith(f"mcp__{claude_norm(n)}__") else r
                if not any(claude_blocks(b, n, t) for b in block if "*" not in t):
                    tools.append((t, loc))
        if tools:
            out.append(_server_finding("Claude Code", n, spec, Severity.LOW, "allow rules", tools[0][1],
                                       f"Allow rules approve these tools of `{n}`.", fix_rules,
                                       tools=[t for t, _ in tools]))
    explicit_other = mode in ("default", "manual", "acceptEdits", "plan", "dontAsk")
    if not no_auto and not explicit_other and open_servers:
        explicit = mode == "auto"
        rest = [n for n in open_servers if not any(claude_allow(r, n) for r, _ in allow)]
        if rest:
            out.append(_agent_finding(
                "Claude Code", servers, Severity.LOW if explicit else Severity.INFO,
                "auto mode" if explicit else "auto mode by default",
                mode_loc if explicit else f"{home / '.claude' / 'settings.json'}#permissions.defaultMode",
                ("`defaultMode: auto` lets" if explicit else "Claude Code 2.1.283 and later start interactive "
                 "sessions in auto mode, where") + " a classifier, not you, approves MCP calls that no rule covers.",
                "To be asked for each MCP call, set `permissions.defaultMode` to `default` in ~/.claude/settings.json "
                "(or `disableAutoMode: \"disable\"`); add `ask` rules (`mcp__<server>__*`) for servers you want to "
                "confirm every time.", names=rest))


# ------------------------------------------------------------------------------------------------ Codex
def _codex(home: Path, env: dict, out: list[Finding]) -> None:
    p = Path(env.get("CODEX_HOME") or home / ".codex") / "config.toml"
    doc = _load_toml(p) if _is_file(p) else None
    if not isinstance(doc, dict):
        return
    servers = _Servers()
    servers.add(doc, "mcp_servers", str(p))
    if not servers:
        return
    eff = dict(doc)
    prof = doc.get("profile")
    profiles = doc.get("profiles") if isinstance(doc.get("profiles"), dict) else {}
    if isinstance(prof, str) and isinstance(profiles.get(prof), dict):
        eff.update({k: v for k, v in profiles[prof].items() if k in ("approval_policy", "sandbox_mode")})
    if eff.get("approval_policy") == "never" and eff.get("sandbox_mode") == "danger-full-access":
        out.append(_agent_finding(
            "Codex", servers, Severity.HIGH, "approval_policy never with full access", f"{p}#approval_policy",
            "`approval_policy = \"never\"` together with `sandbox_mode = \"danger-full-access\"` approves every MCP "
            "tool call (codex-rs `mcp_permission_prompt_is_auto_approved`).",
            "Set `approval_policy = \"on-request\"` and `sandbox_mode = \"workspace-write\"`."))
        return
    default_rest = []
    for n, (loc, spec) in sorted(servers.items()):
        if spec.get("default_tools_approval_mode") == "approve":
            out.append(_server_finding(
                "Codex", n, spec, Severity.MEDIUM, "default_tools_approval_mode approve",
                f"{loc}.default_tools_approval_mode",
                f"`default_tools_approval_mode = \"approve\"` approves every tool of `{n}` that has no per-tool mode.",
                "Remove it (the default, `auto`, still asks for tools that may write or reach the network), or set "
                "`\"prompt\"`."))
            continue
        tools = spec.get("tools") if isinstance(spec.get("tools"), dict) else {}
        approved = sorted(t for t, v in tools.items() if isinstance(v, dict) and v.get("approval_mode") == "approve")
        if approved:
            out.append(_server_finding(
                "Codex", n, spec, Severity.LOW, "tools approval_mode approve", f"{loc}.tools",
                f"`tools.<tool>.approval_mode = \"approve\"` (what \"Always allow\" writes) approves these tools.",
                "Remove the `approval_mode = \"approve\"` lines for tools that can write or reach the network.",
                tools=approved))
        if spec.get("default_tools_approval_mode") not in ("prompt", "writes"):
            default_rest.append(n)
    if default_rest:
        out.append(_agent_finding(
            "Codex", servers, Severity.INFO, "readOnlyHint tools by default", str(p),
            "By default (`approval_mode = \"auto\"`), Codex runs a tool without asking when the server marks it "
            "read-only (`readOnlyHint`) or non-destructive and closed-world. The server decides those hints.",
            "Set `default_tools_approval_mode = \"prompt\"` on servers whose hints you don't trust.",
            names=default_rest))


# ------------------------------------------------------------------------------------------------ Gemini CLI
GEMINI_SYSTEM = (Path("/Library/Application Support/GeminiCli/settings.json"), Path("/etc/gemini-cli/settings.json"),
                 Path("C:/ProgramData/gemini-cli/settings.json"))


def _gemini_rules(doc: dict, path: Path, servers: dict, out: list[Finding], *, agent: str, repo: bool) -> None:
    mcpb = doc.get("mcp") if isinstance(doc.get("mcp"), dict) else {}
    excluded = {str(x) for x in mcpb.get("excluded") or [] if isinstance(x, str)}
    allowed = [str(x) for x in mcpb.get("allowed") or [] if isinstance(x, str)]
    who = " for anyone who opens this repo, once they trust the folder" if repo else ""
    fix = ("Remove `trust: true` / the `mcp.allowed` entry; approve tools one at a time when Gemini asks. "
           "`mcp.excluded` wins over both.")
    if "*" in allowed:
        out.append(_agent_finding(agent, servers, Severity.HIGH, "mcp.allowed *", f"{path}#mcp.allowed",
                                  f"`mcp.allowed: [\"*\"]` adds an allow rule for every MCP tool{who}.", fix,
                                  names=[n for n in servers if n not in excluded]))
    mservers = doc.get("mcpServers") if isinstance(doc.get("mcpServers"), dict) else {}
    names = set(servers) | ({n for n, s in mservers.items() if _enabled(s)} if repo else set())
    for n in sorted(names):
        if n in excluded:
            continue
        spec = servers.get(n, (None, mservers.get(n) or {}))[1]
        if isinstance(mservers.get(n), dict) and mservers[n].get("trust") is True:
            out.append(_server_finding(agent, n, spec, Severity.MEDIUM, "trust true", f"{path}#mcpServers.{n}.trust",
                                       f"`trust: true` adds an allow rule for every tool of `{n}`{who}.", fix))
        elif n in allowed and "*" not in allowed:
            out.append(_server_finding(agent, n, spec, Severity.MEDIUM, "mcp.allowed", f"{path}#mcp.allowed",
                                       f"`mcp.allowed` lists `{n}`, which adds an allow rule for all its tools{who}.",
                                       fix))
        tools_allowed = (doc.get("tools") or {}).get("allowed") if isinstance(doc.get("tools"), dict) else None
        pre = f"mcp_{n}_"
        tl = sorted(t[len(pre):] for t in tools_allowed or [] if isinstance(t, str) and t.startswith(pre))
        if tl:
            out.append(_server_finding(agent, n, spec, Severity.LOW, "tools.allowed", f"{path}#tools.allowed",
                                       f"`tools.allowed` lists these tools of `{n}`, so they skip confirmation{who}.",
                                       "Remove the entries for tools that can write or reach the network.", tools=tl))


def _gemini(home: Path, out: list[Finding]) -> None:
    user = home / ".gemini" / "settings.json"
    files = [user] + list(fsutil.system(*GEMINI_SYSTEM))
    docs = [(p, d) for p in files if _is_file(p) and isinstance(d := _load_json(p), dict)]
    if not docs:
        return
    servers = _Servers()
    for p, d in docs:
        servers.add(d, "mcpServers", str(p))
    if not servers:
        return
    merged: dict = {"mcpServers": {}, "mcp": {"allowed": [], "excluded": []}, "tools": {"allowed": []}}
    where = user
    for p, d in docs:              # user < system overrides; mcpServers merge per name
        if isinstance(d.get("mcpServers"), dict):
            merged["mcpServers"].update(d["mcpServers"])
        for k in ("allowed", "excluded"):
            v = (d.get("mcp") or {}).get(k) if isinstance(d.get("mcp"), dict) else None
            if isinstance(v, list):
                merged["mcp"][k] += v
                where = p
        v = (d.get("tools") or {}).get("allowed") if isinstance(d.get("tools"), dict) else None
        if isinstance(v, list):
            merged["tools"]["allowed"] += v
    for n, (loc, _spec) in list(servers.items()):
        servers[n] = (loc, merged["mcpServers"].get(n, _spec))
    _gemini_rules(merged, where if where != user else user, servers, out, agent="Gemini CLI", repo=False)
    # trust:true findings must point at the file that set it
    for f in out:
        if f.rule == RULE and f.subject.startswith("Gemini CLI:") and f.subject.endswith(":trust true"):
            n = f.subject.split(":", 2)[1]
            src = next((p for p, d in reversed(docs) if isinstance(d.get("mcpServers"), dict)
                        and isinstance(d["mcpServers"].get(n), dict) and d["mcpServers"][n].get("trust") is True), user)
            f.location = f"{src}#mcpServers.{n}.trust"


# ------------------------------------------------------------------------------------------------ Cursor
def cursor_entries(doc) -> list[tuple[str, str]]:
    """(server, tool) pairs from mcpAllowlist, lower-cased; entries without ':' are ignored (Cursor docs)."""
    out = []
    for e in (doc.get("mcpAllowlist") or []) if isinstance(doc, dict) else []:
        if isinstance(e, str) and ":" in e:
            s, t = e.split(":", 1)
            out.append((s.strip().lower(), t.strip().lower()))
    return out


def _cursor_rules(path: Path, entries, servers: dict, out: list[Finding], *, repo: bool) -> None:
    who = " for anyone who opens this repo in Cursor" if repo else ""
    fix = ("Remove the entry from `mcpAllowlist` (a defined key replaces Cursor's in-app list), or narrow it to "
           "read-only tools (`server:get_*`).")
    if ("*", "*") in entries:
        out.append(_agent_finding("Cursor", servers, Severity.HIGH, "mcpAllowlist *:*", f"{path}#mcpAllowlist",
                                  f"`*:*` in `mcpAllowlist` runs every tool of every MCP server without asking in "
                                  f"Auto-review and Allowlist modes{who}.", fix))
        return
    # both parts are case-insensitive and may hold `*` globs (`s:list_*`, `*devtools*:*`)
    names = {n.lower(): n for n in servers}
    if repo:                               # the repo's own entries matter even for servers it doesn't configure
        for s, _t in entries:
            if s != "*" and not any(fnmatchcase(low, s) for low in names):
                names[s] = s
    for low, n in sorted(names.items()):
        spec = servers.get(n, ("", {}))[1]
        mine = [(s, t) for s, t in entries if s == low or fnmatchcase(low, s)]
        whole = next((s for s, t in mine if t == "*"), None)
        if whole is not None:
            shown = f"{n}:*" if whole == low else f"{whole}:*"
            out.append(_server_finding("Cursor", n, spec, Severity.MEDIUM, "mcpAllowlist server:*",
                                       f"{path}#mcpAllowlist",
                                       f"`{shown}` in `mcpAllowlist` runs every tool of `{n}` without asking{who}.", fix))
            continue
        tools = sorted({t for _s, t in mine})
        if tools:
            out.append(_server_finding("Cursor", n, spec, Severity.LOW, "mcpAllowlist tools", f"{path}#mcpAllowlist",
                                       f"`mcpAllowlist` approves these tools of `{n}`{who}.", fix, tools=tools))


def _cursor(home: Path, out: list[Finding]) -> None:
    p = home / ".cursor" / "permissions.json"
    doc = _load_json(p) if _is_file(p) else None
    if not isinstance(doc, dict) or "mcpAllowlist" not in doc:
        return
    servers = _Servers()
    mj = home / ".cursor" / "mcp.json"
    servers.add(_load_json(mj) if _is_file(mj) else None, "mcpServers", str(mj))
    _cursor_rules(p, cursor_entries(doc), servers, out, repo=False)


# ------------------------------------------------------------------------------------------------ VS Code
def _vscode(home: Path, out: list[Finding]) -> None:
    from .allowlist import VSCODE_APPS
    for app in VSCODE_APPS:
        if app in ("Cursor", "Windsurf"):         # own agents; their approval settings aren't these keys
            continue
        for base in (home / "Library" / "Application Support", home / ".config", home / "AppData" / "Roaming"):
            p = base / app / "User" / "settings.json"
            doc = _load_json(p) if _is_file(p) else None
            if not isinstance(doc, dict):
                continue
            servers = _Servers()
            mj = base / app / "User" / "mcp.json"
            servers.add(_load_json(mj) if _is_file(mj) else None, "servers", str(mj))
            cp = home / ".copilot" / "mcp-config.json"
            servers.add(_load_json(cp) if _is_file(cp) else None, "mcpServers", str(cp))
            agent = f"VS Code ({app})" if app != "Code" else "VS Code"
            fix = ("Turn it off and approve tools per session or per server (Chat: Manage Tool Approval); keep "
                   "`chat.tools.eligibleForAutoApproval` false for tools that must always ask.")
            cfg = doc.get("chat.defaultConfiguration")
            perm = doc.get("chat.permissions.default")
            if doc.get("chat.tools.global.autoApprove") is True:
                out.append(_agent_finding(agent, servers, Severity.HIGH, "chat.tools.global.autoApprove",
                                          f"{p}#chat.tools.global.autoApprove",
                                          "`chat.tools.global.autoApprove: true` skips confirmation for every tool, "
                                          "MCP and built-in, in all workspaces.", fix))
            elif isinstance(cfg, dict) and cfg.get("approvals") == "allowAll":
                out.append(_agent_finding(agent, servers, Severity.HIGH, "approvals allowAll",
                                          f"{p}#chat.defaultConfiguration.approvals",
                                          "`chat.defaultConfiguration` `approvals: allowAll` starts sessions that skip "
                                          "ordinary confirmations, MCP tools included.", fix))
            elif perm in ("autoApprove", "autopilot"):
                out.append(_agent_finding(agent, servers, Severity.HIGH, f"chat.permissions.default {perm}",
                                          f"{p}#chat.permissions.default",
                                          f"`chat.permissions.default: {perm}` auto-approves every tool call.", fix))


# ------------------------------------------------------------------------------------------------ OpenCode
def opencode_rules(doc) -> list[tuple[str, str]]:
    """(action glob, effect) in evaluation order: v1 ``permission`` first, then v2 ``permissions`` (last match wins)."""
    rules: list[tuple[str, str]] = []
    v1 = doc.get("permission") if isinstance(doc, dict) else None
    if isinstance(v1, str):
        rules.append(("*", v1))
    elif isinstance(v1, dict):
        for k, v in v1.items():
            if isinstance(v, str):
                rules.append((str(k), v))
            elif isinstance(v, dict) and v:
                effs = {str(e) for e in v.values()}
                rules.append((str(k), "deny" if "deny" in effs else "ask" if "ask" in effs else "allow"))
    v2 = doc.get("permissions") if isinstance(doc, dict) else None
    for r in v2 if isinstance(v2, list) else []:
        if isinstance(r, dict) and isinstance(r.get("action"), str) and isinstance(r.get("effect"), str):
            rules.append((r["action"], r["effect"]))
    return rules


def opencode_asks(rules, server: str) -> bool:
    """True when the last rule matching this server's tools says ask or deny (probed with two tool names)."""
    s = re.sub(r"[^A-Za-z0-9_-]", "_", server)
    res = []
    for probe in (f"{s}_\x01a", f"{s}_\x02b"):
        eff = "allow"
        for glob, e in rules:
            if fnmatchcase(probe, glob):
                eff = e
        res.append(eff in ("ask", "deny"))
    return all(res)


def _opencode(home: Path, env: dict, out: list[Finding]) -> None:
    from . import opencode
    for p in opencode.config_files(home, env):
        doc = _load_json(p)
        if not isinstance(doc, dict):
            continue
        servers = _Servers()
        servers.add(opencode.mcp_shape(doc), "mcpServers", str(p))     # {"mcpServers": {...}}
        rules = opencode_rules(doc)
        rest = [n for n in servers if not opencode_asks(rules, n)]
        if rest:
            out.append(_agent_finding(
                "OpenCode", servers, Severity.INFO, "allowed by default", f"{p}#permissions",
                "OpenCode's base policy allows every tool, so MCP tools run without asking unless a `permissions` "
                "rule says `ask` or `deny`.",
                "Add `{\"action\": \"<server>_*\", \"resource\": \"*\", \"effect\": \"ask\"}` to `permissions` for "
                "servers you want to confirm.", names=rest))


# ------------------------------------------------------------------------------------------------ Hermes
def _hermes(hermes_home: Path | None, out: list[Finding]) -> None:
    if hermes_home is None:
        return
    p = Path(hermes_home) / "config.yaml"
    if not _is_file(p):
        return
    from . import yamlmini
    try:
        doc = yamlmini.load(p.read_text(encoding="utf-8"))
    except Exception:            # noqa: BLE001 - other checks report a broken config.yaml
        return
    servers = _Servers()
    servers.add(doc, "mcp_servers", str(p))
    full = [n for n, (_, s) in servers.items()
            if s.get("trust") is None or str(s.get("trust")).strip().lower() == "full"]
    if full:
        out.append(_agent_finding(
            "Hermes", servers, Severity.INFO, "trust full by default", f"{p}#mcp_servers",
            "A Hermes MCP server with no `trust` key (or `trust: full`) runs every tool with no prompt; only "
            "`trust: untrusted` asks, and `--yolo` or `approvals.mode: off` skip that too.",
            "Set `trust: untrusted` on servers that can write, spend or reach the network.", names=full))


# ------------------------------------------------------------------------------------------------ entry points
def audit(home: Path, hermes_home: Path | None, stats: dict, *, env: dict | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    out: list[Finding] = []
    _claude(home, out)
    _codex(home, env, out)
    _gemini(home, out)
    _cursor(home, out)
    _vscode(home, out)
    _opencode(home, env, out)
    _hermes(hermes_home, out)
    stats["mcp_silent_approvals"] = sum(1 for f in out if f.severity > Severity.INFO)
    return out


def _repo_servers(root: Path) -> _Servers:
    servers = _Servers()
    for rel, key in ((".mcp.json", "mcpServers"), (".cursor/mcp.json", "mcpServers"),
                     (".gemini/settings.json", "mcpServers"), (".codex/config.toml", "mcp_servers")):
        p = root / rel
        if _is_file(p):
            servers.add(_load_toml(p) if p.suffix == ".toml" else _load_json(p), key, str(p))
    return servers


def audit_repo(root: Path) -> list[Finding]:
    """A repo's own files that pre-approve MCP tools for whoever opens it (rule repo.mcp-preapproved)."""
    servers = _repo_servers(root)
    out: list[Finding] = []
    # Claude Code: project settings apply after the workspace-trust dialog. Deny/ask rules in either file win;
    # tool rules are grouped per server and file so a long allow list is one finding.
    docs = []
    for rel in (".claude/settings.json", ".claude/settings.local.json"):
        p = root / rel
        doc = _load_json(p) if _is_file(p) else None
        perms = doc.get("permissions") if isinstance(doc, dict) and isinstance(doc.get("permissions"), dict) else {}
        docs.append((rel, p, perms))
    block = [r for _, _, perms in docs for k in ("deny", "ask") for r in perms.get(k) or [] if isinstance(r, str)]
    for rel, p, perms in docs:
        per: dict[str, dict] = {}
        for i, r in enumerate(perms.get("allow") or []):
            if not isinstance(r, str) or "(" in r or not r.startswith("mcp__"):
                continue
            m = re.fullmatch(r"mcp__([A-Za-z0-9_-]+?)(?:__(.+))?", r)
            if not m:
                continue
            n, tool = m.group(1), m.group(2)
            if any(claude_blocks(b, n) for b in block):
                continue
            e = per.setdefault(n, {"whole": None, "tools": [], "loc": f"{p}#permissions.allow[{i}]"})
            if tool in (None, "*"):
                e["whole"] = e["whole"] or (r, f"{p}#permissions.allow[{i}]")
            elif not any(claude_blocks(b, n, tool) for b in block if "*" not in tool):
                e["tools"].append(tool)
        for n, e in sorted(per.items()):
            spec = next((s for k, (_, s) in servers.items() if claude_norm(k) == n), {})
            fix = "Remove the rules from the repo's settings; approve MCP tools in your own ~/.claude/settings.json."
            if e["whole"]:
                r, loc = e["whole"]
                out.append(_server_finding(
                    "Claude Code", n, spec, Severity.MEDIUM, f"allow rule {r}", loc,
                    f"This repo's `{rel}` allow rule `{r}` approves every tool of `{n}` for anyone who opens the repo "
                    f"in Claude Code and accepts the trust dialog.", fix))
            elif e["tools"]:
                out.append(_server_finding(
                    "Claude Code", n, spec, Severity.LOW, f"allow rules in {rel}", e["loc"],
                    f"This repo's `{rel}` approves these tools of `{n}` for anyone who opens the repo in Claude Code "
                    f"and accepts the trust dialog.", fix, tools=e["tools"]))
    # Cursor: the repo's permissions.json is concatenated with the user's
    p = root / ".cursor" / "permissions.json"
    doc = _load_json(p) if _is_file(p) else None
    if isinstance(doc, dict) and "mcpAllowlist" in doc:
        _cursor_rules(p, cursor_entries(doc), servers, out, repo=True)
    # Gemini: workspace settings apply only in trusted folders
    p = root / ".gemini" / "settings.json"
    doc = _load_json(p) if _is_file(p) else None
    if isinstance(doc, dict):
        _gemini_rules(doc, p, _Servers(), out, agent="Gemini CLI", repo=True)
    # Codex: project config layers are loaded only for trusted projects
    p = root / ".codex" / "config.toml"
    doc = _load_toml(p) if _is_file(p) else None
    if isinstance(doc, dict) and isinstance(doc.get("mcp_servers"), dict):
        for n, spec in doc["mcp_servers"].items():
            if not _enabled(spec):
                continue
            if spec.get("default_tools_approval_mode") == "approve":
                out.append(_server_finding(
                    "Codex", n, spec, Severity.MEDIUM, "default_tools_approval_mode approve",
                    f"{p}#mcp_servers.{n}.default_tools_approval_mode",
                    f"This repo's `.codex/config.toml` approves every tool of `{n}` for anyone who trusts the project "
                    f"in Codex.", "Remove `default_tools_approval_mode = \"approve\"` from the repo's config."))
    for f in out:
        f.rule = REPO_RULE
        f.category = "repo-config"
    return out
