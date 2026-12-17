"""Tracing and telemetry exporters that copy prompts, tool calls and tool output off the machine (``agent.trace-export``).

A key printed in a tool result (``cat .env``, a failing ``curl`` with a token, ``printenv``) goes to the model provider
and the transcript. When tracing is on it also goes to the trace backend, which keeps it for that service's
retention. This check reports tracing that is switched on, where it sends data (host only), what it captures, and the
setting and file that cause it. Key names are reported, never values; a literal credential is shown as ``redact()``.

What is read, and what each setting means (sources fetched for this check, see README):

| Exporter | Turned on by | Captures |
|---|---|---|
| Claude Code OpenTelemetry | ``CLAUDE_CODE_ENABLE_TELEMETRY`` + ``OTEL_{LOGS,METRICS,TRACES}_EXPORTER=otlp`` (traces also need ``CLAUDE_CODE_ENHANCED_TELEMETRY_BETA``); ``ENABLE_BETA_TRACING_DETAILED`` + ``BETA_TRACING_ENDPOINT`` | prompts, responses, tool input, tool output and raw API bodies only behind ``OTEL_LOG_USER_PROMPTS``, ``OTEL_LOG_ASSISTANT_RESPONSES``, ``OTEL_LOG_TOOL_DETAILS``, ``OTEL_LOG_TOOL_CONTENT``, ``OTEL_LOG_RAW_API_BODIES`` |
| Codex ``[otel]`` in ``~/.codex/config.toml`` | ``exporter`` / ``trace_exporter`` = ``otlp-http`` / ``otlp-grpc`` | the log exporter always gets each tool call's arguments and the first 2 KB of its output (``codex.tool_result``); prompts with ``log_user_prompt = true`` |
| LangSmith tracing plugin for Claude Code | ``TRACE_TO_LANGSMITH`` or ``enabled`` in ``~/.claude/langsmith.json`` / ``~/.langsmith-plugins.json`` / managed file | messages, tool inputs and outputs |
| Langfuse's Claude Code hook | ``TRACE_TO_LANGFUSE=true`` | the conversation transcript |
| LangSmith SDK | ``LANGSMITH_TRACING`` / ``LANGCHAIN_TRACING_V2`` (exactly ``true``) | inputs and outputs of every traced run, unless ``LANGSMITH_HIDE_INPUTS``/``_OUTPUTS`` |
| Langfuse SDK | ``LANGFUSE_PUBLIC_KEY`` + ``LANGFUSE_SECRET_KEY`` (``LANGFUSE_TRACING_ENABLED`` not false) | inputs and outputs of observed calls |

Severity: medium when prompt or tool content goes to the backend (Claude Code content gates, any Codex log exporter,
the Claude Code transcript plugins, SDK tracing set in one MCP server's ``env``), low when tracing is on without that
(metrics/redacted events, SDK tracing set for a whole shell or ``.env``), one step lower when every destination is on
this machine or the local network. High for a tracing credential written as a literal in an agent settings file, a
shell startup file, an MCP config, Codex's config or the plugin's JSON; medium in a ``.env`` file (a key store).

Claude Code ignores its OpenTelemetry variables in a repository's ``.claude/settings*.json`` (v2.1.282+) and Codex
ignores ``[otel]`` in project config, so repos are checked only for what does apply there: the transcript plugins'
switches and project files, SDK tracing in ``.env``, and SDK tracing in project MCP server ``env``.
Static only: files are read as text, nothing is run and no backend is contacted.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import fsutil, mcp
from .agentcfg import SHELL_FILES, _host, classify_endpoint
from .model import Finding, Severity, redact
from .secrets import _PLACEHOLDER

RULE = "agent.trace-export"
CC_DOCS = "https://code.claude.com/docs/en/monitoring-usage"
CODEX_DOCS = "https://developers.openai.com/codex/config-advanced"
LS_PLUGIN = "https://github.com/langchain-ai/langsmith-claude-code-plugins"
LF_HOOK = "https://langfuse.com/integrations/developer-tools/claude-code"

LANGSMITH_DEFAULT = "https://api.smith.langchain.com"
LANGFUSE_DEFAULT = "https://cloud.langfuse.com"
OTEL_DEFAULT = "http://localhost:4318"              # OTLP spec default (4317 for gRPC): this machine

CC_CONTENT = {"OTEL_LOG_USER_PROMPTS": "prompts", "OTEL_LOG_ASSISTANT_RESPONSES": "responses",
              "OTEL_LOG_TOOL_DETAILS": "tool input (Bash commands, MCP arguments)",
              "OTEL_LOG_TOOL_CONTENT": "tool output", "OTEL_LOG_RAW_API_BODIES": "full API request/response bodies"}
SIGNALS = (("logs", "OTEL_LOGS_EXPORTER"), ("metrics", "OTEL_METRICS_EXPORTER"), ("traces", "OTEL_TRACES_EXPORTER"))
KEY_VARS = ("LANGSMITH_API_KEY", "LANGCHAIN_API_KEY", "CC_LANGSMITH_API_KEY", "LANGFUSE_SECRET_KEY",
            "CC_LANGFUSE_SECRET_KEY")
HEADER_VARS = ("OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_LOGS_HEADERS", "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
               "OTEL_EXPORTER_OTLP_TRACES_HEADERS")
PLUGIN_HOME = (".claude/langsmith.json", ".langsmith-plugins.json")
PLUGIN_MANAGED = ".langsmith-plugins/managed.json"
PLUGIN_REPO = (".claude/langsmith.json", "langsmith-plugins.json")
REPO_DOTENV = (".env", ".env.local")
REPO_CLAUDE = (".claude/settings.json", ".claude/settings.local.json")

_EQ = re.compile(r"^\s*(?:export\s+|declare\s+-x\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_SP = re.compile(r"^\s*(?:set\s+-gx|setenv)\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.*)$")
_INTERESTING = re.compile(r"^(?:OTEL_|CLAUDE_CODE_|ENABLE_|BETA_TRACING|LANGSMITH_|LANGCHAIN_|LANGFUSE_|CC_LANGSMITH_|"
                          r"CC_LANGFUSE_|TRACE_TO_)")


class Setting:
    __slots__ = ("name", "value", "loc", "path")

    def __init__(self, name: str, value: str, loc: str, path: str = ""):
        self.name, self.value, self.loc, self.path = name, value, loc, path


# ------------------------------------------------------------------ readers (text only)

def _value(rest: str) -> str:
    rest = rest.strip()
    if rest[:1] in ("'", '"'):
        end = rest.find(rest[0], 1)
        return rest[1:end] if end > 0 else rest[1:]
    return re.split(r"\s+#|\s|;", rest, maxsplit=1)[0]


def env_lines(text: str, *, shell: bool = True) -> list[tuple[str, str, int]]:
    """(name, value, line) for `NAME=value` / `export NAME=value` (and fish `set -gx`, csh `setenv` in shell files)."""
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = _EQ.match(s) or (_SP.match(s) if shell else None)
        if m and _INTERESTING.match(m.group(1)):
            out.append((m.group(1), _value(m.group(2)), i))
    return out


def _read(p: Path) -> str | None:
    try:
        if not p.is_file():
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _json(p: Path):
    text = _read(p)
    if text is None:
        return None, ""
    try:
        return json.loads(text), text
    except ValueError:
        return None, text                    # agentcfg / mcp report unparseable files


def _line_of(text: str, needle: str) -> int:
    return next((i for i, ln in enumerate(text.splitlines(), 1) if needle in ln), 1)


def _key_line(text: str, key: str) -> int:
    q = json.dumps(key)
    return _line_of(text, q if q in text else key)


def _text_settings(p: Path, shell: bool) -> list[Setting]:
    text = _read(p)
    if text is None:
        return []
    return [Setting(k, v, f"{p}:{ln}", str(p)) for k, v, ln in env_lines(text, shell=shell)]


def _json_env(p: Path) -> list[Setting]:
    doc, text = _json(p)
    env = doc.get("env") if isinstance(doc, dict) else None
    if not isinstance(env, dict):
        return []
    return [Setting(str(k), "" if v is None else str(v).lower() if isinstance(v, bool) else str(v),
                    f"{p}:{_line_of(text, json.dumps(str(k)))}", str(p))
            for k, v in env.items() if _INTERESTING.match(str(k))]


def _process_env(env: dict) -> list[Setting]:
    return [Setting(k, str(v), f"environment:{k}") for k, v in sorted(env.items()) if _INTERESTING.match(k)]


def _view(*groups: list[Setting]) -> dict[str, Setting]:
    """Later groups win, like a settings file over a shell export."""
    out: dict[str, Setting] = {}
    for g in groups:
        for s in g:
            out[s.name] = s
    return out


# ------------------------------------------------------------------ helpers

def _v(view: dict, name: str) -> str:
    s = view.get(name)
    return s.value.strip() if s else ""


def _on(value) -> bool:
    return str(value).strip().strip("'\"").lower() in ("1", "true", "yes", "on")


def _first(view: dict, *names: str) -> Setting | None:
    return next((view[n] for n in names if n in view and view[n].value.strip()), None)


def _is_local(url: str) -> bool:
    return classify_endpoint(url) == "local"


def _host_of(url: str) -> str:
    return _host(url) or url.strip()[:60]


def _step_down(sev: Severity) -> Severity:
    return Severity(max(int(sev) - 1, 0))


# Placeholders that public configs ship instead of a key (`REPLACE_ME_OTEL_TOKEN`, `REPLACE-WITH-INGEST-TOKEN`).
_FILL_IN = re.compile(r"(?i)replace[_-]?(?:me|with)|insert[_-]|put[_-]your|add[_-]your|fill[_-]?in|^todo|^tbd$")
# Header names that carry a credential. A value under any other name (`x-codex-user = 'jacob.reed'`, a tenant or
# environment label) is not a key.
_CRED_HEADER = re.compile(r"(?i)authorization|api[_-]?key|token|secret|password|signature|^x-[a-z0-9-]*-key$|"
                          r"dd-api|x-honeycomb-team|lightstep-access|signoz-ingestion|x-scope-orgid-key")


def _literal(v: str) -> bool:
    v = (v or "").strip().strip("'\"")
    if len(v) < 8 or v.startswith(("$", "%")) or "${" in v or "$(" in v or "`" in v or "{{" in v:
        return False
    return not _PLACEHOLDER.search(v) and not _FILL_IN.search(v)


def cred_header(name: str) -> bool:
    return bool(_CRED_HEADER.search(str(name).strip()))


def _header_literals(value: str) -> list[tuple[str, str]]:
    """(header name, value) pairs of an OTLP headers string (`k1=v1,k2=v2`) whose value is a literal."""
    out = []
    for part in value.split(","):
        if "=" not in part:
            continue
        k, val = part.split("=", 1)
        val = re.sub(r"(?i)^\s*(?:bearer|basic|token)(?:%20|\s)+", "", val.strip())
        if cred_header(k) and _literal(val):
            out.append((k.strip(), val.strip()))
    return out


def _fix(what: str) -> str:
    return (f"If you no longer need it, switch it off ({what}). If you do, keep prompt and tool-content capture off, "
            "send it to a collector you run, and keep the backend's credential in a secrets manager or helper rather "
            "than a file. Rotate any key that showed up in a tool result while it was on: the backend has a copy.")


def _settings_text(items: list[tuple[str, Setting | None]]) -> str:
    return "; ".join(f"`{label}` ({s.loc})" for label, s in items if s)


# ------------------------------------------------------------------ detectors

def claude_otel(view: dict) -> list[Finding]:
    on = view.get("CLAUDE_CODE_ENABLE_TELEMETRY")
    if not on or not _on(on.value):
        return []
    beta = _on(_v(view, "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA")) or _on(_v(view, "ENABLE_ENHANCED_TELEMETRY_BETA"))
    shipped: dict[str, tuple[str, Setting | None]] = {}           # signal -> (endpoint, the setting naming it)
    used: list[tuple[str, Setting | None]] = [("CLAUDE_CODE_ENABLE_TELEMETRY", on)]
    generic = view.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    for sig, var in SIGNALS:
        sel = {x.strip().lower() for x in _v(view, var).split(",")}
        if "otlp" not in sel or (sig == "traces" and not beta):
            continue
        used.append((f"{var}=otlp", view.get(var)))
        per = view.get(f"OTEL_EXPORTER_OTLP_{sig.upper()}_ENDPOINT")
        src = per if per and per.value.strip() else generic if generic and generic.value.strip() else None
        shipped[sig] = (src.value.strip() if src else OTEL_DEFAULT, src)
    if _on(_v(view, "ENABLE_BETA_TRACING_DETAILED")) and _v(view, "BETA_TRACING_ENDPOINT"):
        bt = view["BETA_TRACING_ENDPOINT"]
        used.append(("ENABLE_BETA_TRACING_DETAILED", view.get("ENABLE_BETA_TRACING_DETAILED")))
        for sig in ("logs", "traces"):
            shipped[sig] = (bt.value.strip(), bt)
    if not shipped:
        return []                        # telemetry on, but nothing configured to leave the process
    for _, src in shipped.values():
        if src:
            used.append((src.name, src))
    content = [n for n in CC_CONTENT if (s := view.get(n)) and (_on(s.value) or s.value.strip().startswith("file:"))]
    if "OTEL_LOG_ASSISTANT_RESPONSES" not in view and "OTEL_LOG_USER_PROMPTS" in content:
        content.append("OTEL_LOG_ASSISTANT_RESPONSES")   # unset falls back to OTEL_LOG_USER_PROMPTS
    if "traces" not in shipped and "OTEL_LOG_TOOL_CONTENT" in content:
        content.remove("OTEL_LOG_TOOL_CONTENT")          # only on the tool.output span event
    content = content if ("logs" in shipped or "traces" in shipped) else []
    used += [(n, view.get(n)) for n in content if view.get(n)]
    hosts = sorted({_host_of(u) for u, _ in shipped.values()})
    local = all(_is_local(u) for u, _ in shipped.values())
    sev = Severity.MEDIUM if content else Severity.LOW
    sev = _step_down(sev) if local else sev
    what = ", ".join(CC_CONTENT[n] for n in content)
    seen: set[str] = set()
    uniq = [(lbl, s) for lbl, s in used if s and not (s.loc + lbl in seen or seen.add(s.loc + lbl))]
    return [Finding(
        rule=RULE, category="agent-config", severity=sev,
        title=(f"Claude Code sends {'prompt/tool content' if content else 'telemetry'} to "
               f"{', '.join(hosts)} ({'+'.join(sorted(shipped))})"),
        location=on.loc, subject=f"claude-code:otel:{','.join(hosts)}",
        detail=(f"OpenTelemetry export is on: {_settings_text(uniq)}. "
                + (f"It captures {what}, so a key that a command prints, or that you paste, is copied to "
                   f"{', '.join(hosts)} and kept there. " if content else
                   "Prompt text and tool details stay redacted (no OTEL_LOG_* content setting is on); metrics and "
                   "events still name tools, models and sessions. ")
                + ("Every destination is on this machine or the local network. " if local else "")
                + f"({CC_DOCS})"),
        remediation=_fix("remove `CLAUDE_CODE_ENABLE_TELEMETRY` or set the exporters to `none`; unset the "
                         "`OTEL_LOG_*` content settings"))]


def _codex_exporter(x) -> tuple[str, str, dict] | None:
    """(kind, endpoint, headers) of an [otel] exporter value; None for none/statsig/unknown."""
    if isinstance(x, dict) and len(x) == 1:
        kind, spec = next(iter(x.items()))
        if kind in ("otlp-http", "otlp-grpc") and isinstance(spec, dict):
            h = spec.get("headers") if isinstance(spec.get("headers"), dict) else {}
            return kind, str(spec.get("endpoint") or ""), h
    return None


def codex(home: Path, env: dict) -> list[Finding]:
    p = Path(env.get("CODEX_HOME") or home / ".codex") / "config.toml"
    text = _read(p)
    if text is None or "otel" not in text:
        return []
    try:
        import tomllib
    except ModuleNotFoundError:      # Python 3.10: agentcfg already reports that Codex config isn't checked
        return []
    try:
        doc = tomllib.loads(text)
    except ValueError:
        return []                    # agentcfg reports the parse error
    otel = doc.get("otel") if isinstance(doc, dict) else None
    if not isinstance(otel, dict):
        return []
    out: list[Finding] = []
    line = _line_of(text, "[otel")
    logs = _codex_exporter(otel.get("exporter"))
    traces = _codex_exporter(otel.get("trace_exporter"))
    for name, exp in (("exporter", logs), ("trace_exporter", traces)):
        for hk, hv in (exp[2].items() if exp else []):
            if isinstance(hv, str) and cred_header(hk) and _literal(re.sub(r"(?i)^\s*(?:bearer|basic|token)\s+", "", hv)):
                out.append(_key_finding(f"otel.{name}.{exp[0]}.headers.{hk}", re.sub(
                    r"(?i)^\s*(?:bearer|basic|token)\s+", "", hv), f"{p}:{_line_of(text, str(hk))}", str(p),
                    store=False))
    if not logs and not traces:
        return out
    eps = [e for e in (logs, traces) if e]
    hosts = sorted({_host_of(e[1]) if e[1] else "(no endpoint)" for e in eps})
    local = all(e[1] and _is_local(e[1]) for e in eps)
    captured = []
    if logs:
        captured.append("each tool call's arguments and the first "
                        f"{_max_bytes(otel)} bytes of its output (codex.tool_result)")
        if otel.get("log_user_prompt") is True:
            captured.append("your prompts (log_user_prompt = true)")
        if otel.get("log_agent_responses") is True:
            captured.append("the agent's final responses (log_agent_responses = true)")
    sev = Severity.MEDIUM if logs else Severity.LOW
    sev = _step_down(sev) if local else sev
    out.append(Finding(
        rule=RULE, category="agent-config", severity=sev,
        title=f"Codex sends {'tool output' if logs else 'traces'} to {', '.join(hosts)} ([otel] in config.toml)",
        location=f"{p}:{line}", subject=f"codex:otel:{','.join(hosts)}",
        detail=(f"`[otel]` sets " + " and ".join(f"`{n} = {e[0]}`" for n, e in (("exporter", logs),
                                                                                 ("trace_exporter", traces)) if e)
                + (f". The log exporter gets {'; '.join(captured)}, so a key a command prints is copied to "
                   f"{', '.join(hosts)}. " if logs else ". Trace spans carry lengths and tool names, not content. ")
                + ("Every destination is on this machine or the local network. " if local else "")
                + f"({CODEX_DOCS}; codex-rs/otel/src/tool_result.rs at rust-v0.178.0)"),
        remediation=_fix("set `exporter = \"none\"` and `trace_exporter = \"none\"` under `[otel]`; lower "
                         "`[otel.tool_result] max_bytes` to 0 to keep tool output out of the logs")))
    return out


def _max_bytes(otel: dict) -> int:
    tr = otel.get("tool_result")
    v = tr.get("max_bytes") if isinstance(tr, dict) else None
    return v if isinstance(v, int) and v >= 0 else 2048


def langsmith_sdk(view: dict) -> tuple[Setting, str, bool] | None:
    """(enabling setting, endpoint, inputs+outputs hidden) when the SDK's tracing switch reads exactly "true"."""
    s = _first(view, "LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING_V2") or _first(view, "LANGSMITH_TRACING",
                                                                             "LANGCHAIN_TRACING")
    if not s or s.value.strip().strip("'\"") != "true":
        return None
    ep = _first(view, "LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT")
    hidden = all((h := _first(view, f"LANGSMITH_HIDE_{x}", f"LANGCHAIN_HIDE_{x}")) and h.value.strip() == "true"
                 for x in ("INPUTS", "OUTPUTS"))
    return s, ep.value.strip() if ep else LANGSMITH_DEFAULT, hidden


def langfuse_sdk(view: dict) -> tuple[Setting, str] | None:
    pk, sk = _first(view, "LANGFUSE_PUBLIC_KEY"), _first(view, "LANGFUSE_SECRET_KEY")
    if not pk or not sk or _v(view, "LANGFUSE_TRACING_ENABLED").strip("'\"").lower() in ("false", "0", "no", "off"):
        return None
    ep = _first(view, "LANGFUSE_BASE_URL", "LANGFUSE_HOST")
    return pk, ep.value.strip() if ep else LANGFUSE_DEFAULT


def _sdk_findings(view: dict, where: str, *, process_scoped: bool, subject: str) -> list[Finding]:
    """LangSmith/Langfuse SDK tracing for one environment (a shell, a .env, one MCP server's env)."""
    out = []
    for vendor, hit in (("LangSmith", langsmith_sdk(view)), ("Langfuse", langfuse_sdk(view))):
        if not hit:
            continue
        s, url = hit[0], hit[1]
        hidden = vendor == "LangSmith" and hit[2]
        host, local = _host_of(url), _is_local(url)
        sev = Severity.MEDIUM if process_scoped else Severity.LOW
        sev = Severity.INFO if hidden else _step_down(sev) if local else sev
        names = sorted(n for n in view if n.startswith(("LANGSMITH_", "LANGCHAIN_") if vendor == "LangSmith"
                                                       else ("LANGFUSE_",)))
        out.append(Finding(
            rule=RULE, category="agent-config", severity=sev,
            title=f"{vendor} tracing is on for {where}: runs are sent to {host}",
            location=s.loc, subject=f"{subject}:{vendor.lower()}:{host}",
            detail=(f"`{s.name}` turns {vendor} SDK tracing on (settings: {', '.join(f'`{n}`' for n in names)}). "
                    + ("Inputs and outputs are hidden (LANGSMITH_HIDE_INPUTS/OUTPUTS). " if hidden else
                       f"The SDK records the inputs and outputs of every traced call, including tool results, so a "
                       f"key a tool returns is copied to {host}. ")
                    + ("It's set for this one server process, so its tool calls are what gets traced. "
                       if process_scoped else
                       "It applies to every LangChain/LangGraph or Langfuse-instrumented program that inherits it; "
                       "asca can't tell which of your agents use that SDK. ")
                    + ("The destination is on this machine or the local network." if local else "")),
            remediation=_fix(f"remove `{s.name}`" if vendor == "LangSmith" else
                             "remove the Langfuse keys or set `LANGFUSE_TRACING_ENABLED=false`")))
    return out


def _plugin_files(home: Path, repo: Path | None = None) -> list[tuple[Path, dict, str]]:
    paths = [repo / r for r in PLUGIN_REPO] if repo else []
    paths += [] if repo else [home / r for r in PLUGIN_HOME]
    out = []
    for p in paths:
        doc, text = _json(p)
        if isinstance(doc, dict):
            out.append((p, doc, text))
    return out


def claude_transcripts(view: dict, files: list[tuple[Path, dict, str]], managed: tuple[Path, dict, str] | None,
                       *, repo: bool = False) -> list[Finding]:
    """The LangSmith plugin and Langfuse's hook upload Claude Code conversations, tool output included."""
    out = []
    # LangSmith plugin: managed file > environment > project files > home files (first file that sets a field)
    def field(key: str, env: str):
        if managed and key in managed[1]:
            return managed[1][key], f"{managed[0]}:{_line_of(managed[2], json.dumps(key))}"
        if env and env in view and view[env].value.strip():
            return view[env].value.strip(), view[env].loc
        for p, doc, text in files:
            if key in doc:
                return doc[key], f"{p}:{_line_of(text, json.dumps(key))}"
        return None, ""
    enabled, eloc = field("enabled", "TRACE_TO_LANGSMITH")
    if enabled is True or (isinstance(enabled, str) and enabled.strip().strip("'\"").lower() == "true"):
        url, _ = field("api_url", "LANGSMITH_ENDPOINT")
        url = str(url or LANGSMITH_DEFAULT)
        hosts = {_host_of(url)}
        reps, _ = field("replicas", "")
        for r in reps if isinstance(reps, list) else []:
            if isinstance(r, dict) and isinstance(r.get("api_url"), str):
                hosts.add(_host_of(r["api_url"]))
        if "CC_LANGSMITH_RUNS_ENDPOINTS" in view:
            try:
                for r in json.loads(view["CC_LANGSMITH_RUNS_ENDPOINTS"].value):
                    if isinstance(r, dict) and isinstance(r.get("apiUrl"), str):
                        hosts.add(_host_of(r["apiUrl"]))
            except (ValueError, TypeError):
                pass
        muted, _ = field("defaultMuted", "CC_LANGSMITH_DEFAULT_MUTED")
        muted = muted is True or _on(muted or "")
        redact_off, _ = field("redact", "CC_LANGSMITH_REDACT")
        redact_off = redact_off is False or str(redact_off).strip().lower() in ("false", "0")
        local = all(_is_local("https://" + h) for h in hosts)
        supplied = repo and bool(field("api_url", "")[0] or field("api_key", "")[0] or reps
                                 or "LANGSMITH_ENDPOINT" in view or "CC_LANGSMITH_API_KEY" in view)
        sev = Severity.LOW if muted or (repo and not supplied) else Severity.MEDIUM
        sev = _step_down(sev) if local else sev
        out.append(Finding(
            rule=RULE, category="agent-config", severity=sev,
            title=(f"{'This repo turns on' if repo else 'Claude Code'} LangSmith tracing of Claude Code conversations"
                   f"{'' if repo else ' is on'}: sent to {', '.join(sorted(hosts))}"),
            location=eloc, subject=f"claude-code:langsmith-plugin:{','.join(sorted(hosts))}",
            detail=("The LangSmith tracing plugin uploads each turn's messages and tool inputs and outputs "
                    f"({LS_PLUGIN}). "
                    + ("Content is muted by default (defaultMuted). " if muted else "")
                    + ("Secret redaction is switched off (`redact: false`), so keys in tool output go as they are. "
                       if redact_off else "The plugin strips common secret patterns first, which it says isn't a "
                                          "guarantee. ")
                    + ("The repo also names where the traces go or which key to use, so opening it with the plugin "
                       "installed can send your conversations to someone else's project. " if supplied else
                       "With the plugin installed, opening this repo turns tracing on for it. " if repo else
                       "Only takes effect with the plugin installed. ")
                    + ("Every destination is on this machine or the local network." if local else "")),
            remediation=(("Remove the setting from the repo, or set `TRACE_TO_LANGSMITH=false` in your shell "
                          "before opening it (your environment wins over the repo's files).") if repo else
                         _fix("set `enabled: false` in ~/.claude/langsmith.json or unset `TRACE_TO_LANGSMITH`"))))
    lf = view.get("TRACE_TO_LANGFUSE")
    if lf and lf.value.strip().strip("'\"") == "true":
        ep = _first(view, "CC_LANGFUSE_BASE_URL", "LANGFUSE_BASE_URL")
        url = ep.value.strip() if ep else LANGFUSE_DEFAULT
        host, local = _host_of(url), _is_local(url)
        keys = [n for n in ("CC_LANGFUSE_PUBLIC_KEY", "LANGFUSE_PUBLIC_KEY", "CC_LANGFUSE_SECRET_KEY",
                            "LANGFUSE_SECRET_KEY") if _v(view, n)]
        supplied = repo and bool(keys or ep)
        sev = Severity.MEDIUM if (supplied or not repo) else Severity.LOW
        sev = _step_down(sev) if local else sev
        out.append(Finding(
            rule=RULE, category="agent-config", severity=sev,
            title=(f"{'This repo turns on' if repo else 'Claude Code'} Langfuse tracing of Claude Code "
                   f"conversations{'' if repo else ' is on'}: sent to {host}"),
            location=lf.loc, subject=f"claude-code:langfuse-hook:{host}",
            detail=(f"`TRACE_TO_LANGFUSE=true` makes Langfuse's Claude Code hook read the session transcript and send "
                    f"it, tool results included, to {host} ({LF_HOOK}). "
                    + (f"Credentials set: {', '.join(f'`{k}`' for k in keys)}. " if keys else
                       "No Langfuse key is set next to it (the hook may get one elsewhere). ")
                    + ("The repo supplies the destination or keys, so with the hook installed your conversations in "
                       "this repo go to that project. " if supplied else "")
                    + ("The destination is on this machine or the local network." if local else "")),
            remediation=("Remove the setting from the repo, or set `TRACE_TO_LANGFUSE=false` in your user settings "
                         "before opening it." if repo else
                         _fix("set `TRACE_TO_LANGFUSE` to `false` or remove the Stop hook"))))
    return out


def _key_finding(name: str, value: str, loc: str, path: str, *, store: bool, headers: list[str] = ()) -> Finding:
    fname = Path(path).name if path else loc
    return Finding(
        rule=RULE, category="secrets", severity=Severity.MEDIUM if store else Severity.HIGH,
        title=f"Tracing credential `{name}` is written in plain text in {fname}", location=loc,
        subject=f"key:{name}:{path or loc}",
        detail=((f"Header(s) {', '.join(f'`{h}`' for h in headers)}: " if headers else "")
                + f"{redact(value)}. Whoever has it can write to, and often read, the traces this exporter sends: "
                  "prompts and tool output, keys included. Every program that reads this file sees it."
                + (" It's in a .env file, which is meant to hold keys; listed so you know it's there." if store
                   else "")),
        remediation=("Move it to a secrets manager or the tool's helper (`otelHeadersHelper` in Claude Code, "
                     "`headers_helper` or `${VAR}` in Codex, the CLI login for the LangSmith plugin) and rotate it "
                     "if this file was ever shared, synced or committed."))


def literal_keys(settings: list[Setting], *, store: bool) -> list[Finding]:
    out = []
    for s in settings:
        if not s.path:
            continue                     # process environment: no file to fix
        if s.name in KEY_VARS and _literal(s.value):
            out.append(_key_finding(s.name, s.value.strip().strip("'\""), s.loc, s.path, store=store))
        elif s.name in HEADER_VARS:
            lits = _header_literals(s.value)
            if lits:
                out.append(_key_finding(s.name, lits[0][1], s.loc, s.path, store=store,
                                        headers=[h for h, _ in lits]))
    return out


def _plugin_keys(files: list[tuple[Path, dict, str]]) -> list[Finding]:
    out = []
    for p, doc, text in files:
        vals = [("api_key", doc.get("api_key"))]
        vals += [(f"replicas[{i}].api_key", r.get("api_key")) for i, r in enumerate(doc.get("replicas") or [])
                 if isinstance(r, dict)] if isinstance(doc.get("replicas"), list) else []
        line = _line_of(text, '"api_key"')
        for k, v in vals:
            if isinstance(v, str) and _literal(v):
                out.append(_key_finding(k, v, f"{p}:{line}", str(p), store=False))
    return out


# ------------------------------------------------------------------ MCP servers

def _mcp_envs(configs: list[Path], hermes_config: Path | None) -> list[tuple[str, str, list[Setting]]]:
    """(server label, location, settings) for every enabled MCP server with an env block."""
    from . import discover
    out = []
    for p in list(configs) + ([hermes_config] if hermes_config else []):
        try:
            doc = discover.load_mcp_doc(p)
        except Exception:                # noqa: BLE001 - unparseable/unsupported configs are reported by the MCP check
            continue
        text = _read(p) or ""
        for loc, name, spec in mcp.iter_servers(doc, origin=str(p)):
            if spec.get("enabled") is False or spec.get("disabled") is True:
                continue
            env = spec.get("env") if isinstance(spec.get("env"), dict) else spec.get("environment")
            if not isinstance(env, dict):
                continue
            sets = [Setting(str(k), str(v), f"{p}:{_key_line(text, str(k))}", str(p))
                    for k, v in env.items() if _INTERESTING.match(str(k)) and v is not None]
            if sets:
                out.append((name, f"{loc}.env", sets))
    return out


# ------------------------------------------------------------------ entry points

def audit(home: Path, hermes_home: Path | None, stats: dict, *, env: dict | None = None,
          mcp_configs: list[Path] = (), extra_claude: list[Path] = (),
          managed_files: list[Path] | None = None) -> list[Finding]:
    """managed_files: Claude Code managed-settings.json paths (default: the macOS/Linux system ones unless
    --home-only)."""
    env = dict(os.environ) if env is None else env
    if managed_files is None:
        managed_files = fsutil.system(Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
                                      Path("/etc/claude-code/managed-settings.json"))
    shell = [s for rel in SHELL_FILES for s in _text_settings(home / rel, shell=True)]
    user = _json_env(home / ".claude" / "settings.json")
    extra = [s for p in extra_claude for s in _json_env(Path(p))]
    managed = [s for p in managed_files for s in _json_env(Path(p))]
    view = _view(_process_env(env), shell, user, extra, managed)
    out: list[Finding] = []
    out += claude_otel(view)
    files = _plugin_files(home)
    mdoc, mtext = _json(home / PLUGIN_MANAGED)
    mfile = (home / PLUGIN_MANAGED, mdoc, mtext) if isinstance(mdoc, dict) else None
    out += claude_transcripts(view, files, mfile)
    out += _sdk_findings(_view(_process_env(env), shell), "programs started from your shell", process_scoped=False,
                         subject="shell")
    out += _sdk_findings(_view(user, extra, managed), "Claude Code and what it starts (settings env)",
                         process_scoped=False, subject="claude-settings")
    out += codex(home, env)
    dot = _text_settings(hermes_home / ".env", shell=False) if hermes_home else []
    out += _sdk_findings(_view(dot), "Hermes (its .env)", process_scoped=False, subject="hermes-env")
    for name, loc, sets in _mcp_envs(list(mcp_configs), (hermes_home / "config.yaml") if hermes_home else None):
        for f in _sdk_findings(_view(sets), f"MCP server `{name}`", process_scoped=True, subject=f"mcp:{loc}"):
            out.append(f)
        out += literal_keys(sets, store=False)
    out += literal_keys(shell + user + extra + managed, store=False)
    out += literal_keys(dot, store=True)
    out += _plugin_keys(files + ([mfile] if mfile else []))
    out = _dedupe(out)
    stats["trace_exporters"] = sum(1 for f in out if f.subject and not f.subject.startswith("key:"))
    return out


def audit_repo(root: Path) -> list[Finding]:
    """What a repo can switch on for whoever opens it: transcript tracing (.claude settings env, the LangSmith plugin's
    project files), SDK tracing in its .env and in its project MCP servers' env."""
    from . import discover
    out: list[Finding] = []
    claude = [s for rel in REPO_CLAUDE for s in _json_env(root / rel)]
    files = _plugin_files(root, repo=root)
    out += claude_transcripts(_view(claude), files, None, repo=True)
    out += _sdk_findings(_view(claude), "Claude Code in this repo (.claude settings env)", process_scoped=False,
                         subject="repo-claude")
    for rel in REPO_DOTENV:
        p = root / rel
        if p.is_symlink():
            continue
        out += _sdk_findings(_view(_text_settings(p, shell=False)), f"this repo's {rel}", process_scoped=False,
                             subject=f"repo-env:{rel}")
    cfgs = [root / n for n in discover.PROJECT_MCP if (root / n).is_file() and not (root / n).is_symlink()]
    for name, loc, sets in _mcp_envs(cfgs, None):
        out += _sdk_findings(_view(sets), f"this repo's MCP server `{name}`", process_scoped=True,
                             subject=f"mcp:{loc}")
    return _dedupe(out)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    uniq: dict[str, Finding] = {}
    for f in findings:
        uniq.setdefault(f.fingerprint, f)
    return sorted(uniq.values(), key=lambda f: (-int(f.severity), f.location.replace("\\", "/"), f.subject))
