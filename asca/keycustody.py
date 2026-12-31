"""Key custody: which third-party gateways, routers and observability services hold or proxy your provider keys.

PromptLayer (22 Dec 2026) kept the provider API keys its customers stored, together with the key that encrypted them,
and both were stolen. asca's blast-radius card shows where a key sits on this machine and ``agent.trace-export``
shows which tracing services receive transcripts; this lists the services that can *use* your keys, and which keys
reach each one. Two ways a key gets there:

- **proxy base URL**: an SDK base URL (``OPENAI_BASE_URL``, ``ANTHROPIC_BASE_URL``, any ``*_BASE_URL`` /
  ``*_API_BASE``, Hermes ``model.base_url``, Codex ``model_providers``) points at a service's host, or at any host
  that isn't the provider's own: every request carries the provider key next to it through that service;
- **service key present**: the service's own key (``PROMPTLAYER_API_KEY``, ``HELICONE_API_KEY``, ...) is set, so
  you have an account there, and the service may hold the provider keys you stored in its dashboard (BYOK,
  playground or evaluation keys). Which ones can't be seen from this machine; keys found in the same place are
  listed because they are the likely ones.

Read from the files ``asca access`` already reads (shell startup files, this shell's environment, agent settings
``env``, MCP server ``env``/``headers``, agent ``.env`` files, Codex ``shell_environment_policy``) and the agent
endpoint settings ``secret.sent-to-provider`` reads. Static: nothing is contacted. Names only: a literal value is
shown as ``model.redact()`` (4-char prefix, length, sha256 tag), never the value.

Severity (rule ``access.key-custody``): info per service; medium when the service published a key- or
prompt-exposure incident (``provexpo.INCIDENTS``, the table ``secret.sent-to-provider`` uses) and a literal key
(not a reference) holds or reaches it. Base URLs are shown without userinfo, query or fragment
(``pkgsource.safe_url``).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import access, agentcfg, discover, fsutil, provexpo, respond
from .model import Finding, Severity, redact
from .pkgsource import safe_url

RULE = "access.key-custody"
PROXY, SERVICE_KEY = "proxy base URL", "service key"


@dataclass(frozen=True)
class Service:
    id: str
    name: str
    kind: str                    # gateway | router | observability
    hosts: tuple[str, ...]       # documented API hosts (subdomains count)
    key_vars: tuple[str, ...]    # the service's own key
    base_vars: tuple[str, ...]   # where its SDK is pointed (self-hosted instances)
    headers: tuple[str, ...]     # request headers that carry the service key
    holds: str                   # what it stores, in the docs' words
    docs: tuple[str, ...]
    default: str = ""            # host used when no base variable is set


# Every row from the service's own docs (URLs in `docs`, fetched for this check).
SERVICES = [
    # docs.promptlayer.com/features/observability/traces/auto-instrumentation/openai: PROMPTLAYER_API_KEY,
    # PROMPTLAYER_BASE_URL, api.promptlayer.com (OPENAI_API_KEY "is read by OpenAI and is not sent to PromptLayer");
    # stored provider keys: PromptLayer Security Incident Report, 22 Dec 2026
    Service("promptlayer", "PromptLayer", "observability", ("promptlayer.com",), ("PROMPTLAYER_API_KEY",),
            ("PROMPTLAYER_BASE_URL",), (),
            "kept the API keys customers stored for third-party model providers",
            ("https://docs.promptlayer.com/features/observability/traces/auto-instrumentation/openai",
             "https://www.promptlayer.com/"), "api.promptlayer.com"),
    # docs.helicone.ai/integrations/overview, /getting-started/integration-method/openai-proxy and /anthropic:
    # oai.helicone.ai, anthropic.helicone.ai, ai-gateway.helicone.ai, Helicone-Auth: Bearer $HELICONE_API_KEY;
    # /gateway/overview: BYOK, or "with credits, we manage provider API keys for you"
    Service("helicone", "Helicone", "gateway", ("helicone.ai",), ("HELICONE_API_KEY",), (), ("helicone-auth",),
            "proxies each request with your provider key; its AI Gateway can store your provider keys (BYOK)",
            ("https://docs.helicone.ai/getting-started/integration-method/openai-proxy",
             "https://docs.helicone.ai/gateway/overview")),
    # docs.portkey.ai/docs/api-reference/inference-api/authentication: api.portkey.ai/v1, x-portkey-api-key,
    # PORTKEY_API_KEY; /product/ai-gateway/virtual-keys: "Provider credentials stored securely"
    Service("portkey", "Portkey", "gateway", ("portkey.ai",), ("PORTKEY_API_KEY",), (), ("x-portkey-api-key",),
            "stores provider credentials (virtual keys / Model Catalog) and proxies requests",
            ("https://docs.portkey.ai/docs/api-reference/inference-api/authentication",
             "https://docs.portkey.ai/docs/product/ai-gateway/virtual-keys")),
    # openrouter.ai/docs/quickstart: openrouter.ai/api/v1, OPENROUTER_API_KEY; /docs/guides/overview/auth/byok:
    # "Your provider keys are securely encrypted and used for all requests routed through the specified provider"
    Service("openrouter", "OpenRouter", "router", ("openrouter.ai",), ("OPENROUTER_API_KEY",), (), (),
            "stores provider keys you add for BYOK (encrypted, per workspace)",
            ("https://openrouter.ai/docs/quickstart", "https://openrouter.ai/docs/guides/overview/auth/byok")),
    # vercel.com/docs/ai-gateway/authentication-and-byok/api-keys (AI_GATEWAY_API_KEY) and /byok
    # (ai-gateway.vercel.sh; "Keys you add in the dashboard are available across your Vercel team")
    Service("vercel-ai-gateway", "Vercel AI Gateway", "gateway", ("ai-gateway.vercel.sh",), ("AI_GATEWAY_API_KEY",),
            (), (), "stores provider credentials you add for BYOK, shared across the Vercel team",
            ("https://vercel.com/docs/ai-gateway/authentication-and-byok/byok",
             "https://vercel.com/docs/ai-gateway/authentication-and-byok/api-keys")),
    # developers.cloudflare.com/ai-gateway/configuration/bring-your-own-keys/ and /usage/providers/openai/:
    # gateway.ai.cloudflare.com/v1/{account_id}/{gateway_id}/..., CF_AIG_TOKEN, keys "stored securely with Secrets Store"
    Service("cloudflare-ai-gateway", "Cloudflare AI Gateway", "gateway", ("gateway.ai.cloudflare.com",),
            ("CF_AIG_TOKEN",), (), (), "stores provider keys in Cloudflare Secrets Store (BYOK)",
            ("https://developers.cloudflare.com/ai-gateway/configuration/bring-your-own-keys/",
             "https://developers.cloudflare.com/ai-gateway/usage/providers/openai/")),
    # docs.litellm.ai/docs/providers/litellm_proxy (LITELLM_PROXY_API_KEY, LITELLM_PROXY_API_BASE) and
    # /docs/proxy/user_keys (LITELLM_PROXY_URL, LITELLM_API_KEY = a virtual key); self-hosted, so no fixed host
    Service("litellm", "LiteLLM proxy", "gateway", (), ("LITELLM_API_KEY", "LITELLM_PROXY_API_KEY"),
            ("LITELLM_PROXY_URL", "LITELLM_PROXY_API_BASE"), (),
            "holds the provider keys in its own config; whoever runs the proxy holds them",
            ("https://docs.litellm.ai/docs/providers/litellm_proxy", "https://docs.litellm.ai/docs/proxy/user_keys")),
    # langfuse.com/docs/observability/get-started: LANGFUSE_SECRET_KEY, LANGFUSE_BASE_URL / LANGFUSE_HOST,
    # cloud.langfuse.com (us., jp., hipaa.); /docs/administration/llm-connection: provider API keys per project
    Service("langfuse", "Langfuse", "observability", ("langfuse.com",), ("LANGFUSE_SECRET_KEY",),
            ("LANGFUSE_BASE_URL", "LANGFUSE_HOST"), (),
            "stores provider API keys as LLM Connections (playground, LLM-as-a-judge evaluations)",
            ("https://langfuse.com/docs/observability/get-started",
             "https://langfuse.com/docs/administration/llm-connection"), "cloud.langfuse.com"),
    # kb.langchain.com 3567245886 (LANGSMITH_API_KEY, LANGCHAIN_API_KEY) and 6271700631 (LANGSMITH_ENDPOINT,
    # LANGCHAIN_ENDPOINT, api./eu.api./apac.api./aws.api.smith.langchain.com); docs.langchain.com/langsmith/
    # workspace-secrets: OPENAI_API_KEY, ANTHROPIC_API_KEY ... stored as workspace secrets
    Service("langsmith", "LangSmith", "observability", ("smith.langchain.com",), ("LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"),
            ("LANGSMITH_ENDPOINT", "LANGCHAIN_ENDPOINT"), (),
            "stores provider API keys as workspace secrets (playground, evaluators)",
            ("https://kb.langchain.com/articles/6271700631-pointing-the-langsmith-sdk-and-cli-at-a-non-us-regional-endpoint",
             "https://docs.langchain.com/langsmith/workspace-secrets"), "api.smith.langchain.com"),
]
BY_ID = {s.id: s for s in SERVICES}
_KEY_VAR = {v: s for s in SERVICES for v in s.key_vars}
_BASE_VAR = {v: s for s in SERVICES for v in s.base_vars}
_HEADER = {h: s for s in SERVICES for h in s.headers}

# provider key variable -> the respond.STEPS label (revoke page); the value's own shape wins when it has one
NAME_LABEL = {"OPENAI_API_KEY": "OpenAI-style API key", "CODEX_API_KEY": "OpenAI-style API key",
              "ANTHROPIC_API_KEY": "Anthropic API key", "ANTHROPIC_AUTH_TOKEN": "Anthropic API key",
              "OPENROUTER_API_KEY": "OpenRouter API key", "GEMINI_API_KEY": "Google API key",
              "GOOGLE_API_KEY": "Google API key"}
# model-provider key names that BYOK / playground stores take (docs.langchain.com/langsmith/workspace-secrets lists
# these as the provider secrets), used to pick the keys "next to" a service key; other *_API_KEY names aren't listed
PROVIDER_KEYS = set(NAME_LABEL) | {"BASETEN_API_KEY", "DEEPINFRA_API_KEY", "DEEPSEEK_API_KEY", "FIREWORKS_API_KEY",
                                   "GROQ_API_KEY", "MISTRAL_API_KEY", "XAI_API_KEY"}
# keys a service's incident report confirmed as taken: their revoke steps are shown even when none is on this machine
CONFIRMED = {"PromptLayer": ("Anthropic API key", "OpenAI-style API key")}
_GENERIC_BASE = re.compile(r"^([A-Z][A-Z0-9_]*?)(?:_API_BASE(?:_URL)?|_BASE_URL)$")
_KEY_SUFFIX = ("_API_KEY", "_AUTH_TOKEN", "_KEY", "_TOKEN")


@dataclass
class _Ctx:
    """One place settings live together: a shell file set, an MCP server block, a settings ``env``, a ``.env``."""
    label: str
    agent: str                                  # "" = your shell: every agent started from it inherits it
    pairs: list[tuple[str, str, str]]           # (name, value, source)
    headers: list[tuple[str, str, str]]


class _Paths(access._Short):
    """access's ~-shortener that remembers each file it shortened."""
    def __init__(self, home: Path):
        super().__init__(home)
        self.seen: dict[str, str] = {}

    def __call__(self, p) -> str:
        s = super().__call__(p)
        self.seen[s] = str(p)
        return s


# ------------------------------------------------------------------ readers (the files asca access reads)
def _interesting(name: str) -> bool:
    return (name in _KEY_VAR or name in _BASE_VAR or name in NAME_LABEL or bool(_GENERIC_BASE.match(name))
            or name.endswith(_KEY_SUFFIX))


def _shell_ctx(home: Path, root: Path, env: dict, short, include_env: bool) -> _Ctx:
    files = [home / n for n in (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile",
                                ".config/fish/config.fish")]
    if not fsutil.HOME_ONLY:
        files.append(root / "etc" / "environment")
    pairs, names = [], set()
    for p in files:
        for k, v, line in access._env_lines(access._read(p) or ""):
            if _interesting(k):
                pairs.append((k, _unquote(v), f"{short(p)}:{line}"))
                names.add(k)
    if include_env:
        pairs += [(k, env[k], "this shell's environment") for k in sorted(env)
                  if k not in names and isinstance(env[k], str) and _interesting(k)]
    return _Ctx("your shell", "", pairs, [])


def _json_env(p: Path, key: str = "env") -> dict:
    text = access._read(p)
    try:
        doc = json.loads(text) if text and text.strip() else None
    except ValueError:
        return {}
    d = doc.get(key) if isinstance(doc, dict) else None
    return d if isinstance(d, dict) else {}


def _agent_ctxs(home: Path, env: dict, short, hermes_home: Path | None) -> list[_Ctx]:
    out: list[_Ctx] = []
    for agent, spec in access.agent_specs(home, env).items():
        if agent == "Hermes Agent":
            if hermes_home is None:
                continue
            spec.configs, spec.env_files = [hermes_home / "config.yaml"], [hermes_home / ".env"]
        for cfg in spec.configs:
            for _loc, name, srv in access._servers(cfg):
                where = f"MCP server {name} in {short(cfg)}"
                envd = srv.get("env") if isinstance(srv.get("env"), dict) else {}
                hdrs = srv.get("headers") if isinstance(srv.get("headers"), dict) else {}
                pairs = [(str(k), v, f"{where} (env)") for k, v in envd.items() if isinstance(v, str)]
                heads = [(str(k), v, f"{where} (headers)") for k, v in hdrs.items() if isinstance(v, str)]
                if pairs or heads:
                    out.append(_Ctx(where, agent, pairs, heads))
        for s in spec.settings_env:
            envd = _json_env(s)
            if envd:
                out.append(_Ctx(f"{short(s)} (env)", agent,
                                [(str(k), v, f"{short(s)} (env)") for k, v in envd.items() if isinstance(v, str)], []))
        if agent == "Codex CLI" and fsutil.is_file(spec.configs[0]):
            try:
                doc = discover.load_mcp_doc(spec.configs[0])
            except (OSError, ValueError, discover.UnsupportedFormat):
                doc = {}
            pol = doc.get("shell_environment_policy") if isinstance(doc, dict) else None
            sets = pol.get("set") if isinstance(pol, dict) else None
            if isinstance(sets, dict) and sets:
                where = f"{short(spec.configs[0])} (shell_environment_policy.set)"
                out.append(_Ctx(where, agent, [(str(k), v, where) for k, v in sets.items() if isinstance(v, str)], []))
        for e in spec.env_files:
            pairs = [(k, _unquote(v), f"{short(e)}:{ln}") for k, v, ln in access._env_lines(access._read(e) or "")]
            if pairs:
                out.append(_Ctx(short(e), agent, pairs, []))
    return out


def _unquote(v: str) -> str:
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v


# ------------------------------------------------------------------ classification
def _service_for_host(host: str) -> Service | None:
    return next((s for s in SERVICES if s.hosts and agentcfg._match(host, s.hosts)), None)


def _url_value(v: str) -> str | None:
    """A usable URL from a base-URL setting; None for references, commands and placeholders."""
    v = _unquote(v or "")
    if not v or access._REF.match(v) or access._CMD.search(v) or "${" in v:
        return None
    h = agentcfg._host(v)
    return v if h and ("." in h or h == "localhost" or ":" in h) else None


def _key(name: str, value: str, source: str, now: datetime, provider: bool = True) -> dict | None:
    """Shown form of one key: name, where, redact() for a literal, the kind for a reference. None = placeholder.
    provider=False (a service's own key): the revoke label comes from the name only, never from an sk- shape."""
    raw = _unquote(value or "")
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    c = access._from_value(name, raw, source, now, in_file=True)
    if c is None:
        return None
    literal = bool(c.tag)
    label = next((lb for lb in sorted(respond.STEPS, key=len, reverse=True)
                  if provider and literal and lb.lower() in c.kind.lower()), None) or NAME_LABEL.get(name, "")
    return {"name": name, "source": source, "label": label, "live": literal,
            "shown": redact(raw) if literal else (c.note or c.kind)}


def _provider_keys(prefix: str, ctx: _Ctx, shell: _Ctx, now: datetime) -> list[dict]:
    """Keys sent with a ``<PREFIX>_BASE_URL``: ``<PREFIX>_API_KEY`` / ``_AUTH_TOKEN`` / ``_KEY`` / ``_TOKEN`` in the same
    place, else in your shell (agents inherit it)."""
    names = {prefix + s for s in _KEY_SUFFIX}
    for c in (ctx, shell) if ctx is not shell else (ctx,):
        found = [k for n, v, src in c.pairs if n in names and (k := _key(n, v, src, now))]
        if found:
            return found
    return []


def _neighbours(ctx: _Ctx, now: datetime, skip: str) -> list[dict]:
    """Provider keys in the same place as a service key (the likely ones stored there too)."""
    return [k for n, v, src in ctx.pairs if n != skip and n in PROVIDER_KEYS and n not in _KEY_VAR
            and (k := _key(n, v, src, now))]


class _Map:
    def __init__(self):
        self.entries: dict[str, dict] = {}

    def add(self, sid: str, name: str, kind: str, host: str, route: dict, service: Service | None = None) -> None:
        e = self.entries.setdefault(sid, {"id": sid, "service": name, "kind": kind, "hosts": [],
                                          "holds": service.holds if service else "",
                                          "docs": list(service.docs) if service else [], "routes": []})
        if host and host not in e["hosts"]:
            e["hosts"].append(host)
        sig = (route["via"], route["var"], route["source"])
        if all((r["via"], r["var"], r["source"]) != sig for r in e["routes"]):
            e["routes"].append(route)


def _proxy(m: _Map, var: str, url: str, source: str, agent: str, keys: list[dict]) -> None:
    host = agentcfg._host(url)
    svc = _service_for_host(host)
    route = {"via": PROXY, "var": var, "source": source, "agent": agent, "base_url": safe_url(url), "keys": keys}
    if svc:
        m.add(svc.id, svc.name, svc.kind, host, route, svc)
        return
    kind = provexpo.classify(url)
    if kind in ("first", "local", "empty"):
        return
    if kind == "router":
        name = provexpo._router_name(host)
        m.add("router:" + provexpo._norm(name), name, "router", host, route)
    elif kind == "host":
        m.add("host:" + host, host, "model host", host, route)
    else:
        m.add("gateway:" + host, host, "unrecognised gateway", host, route)


def _scan_ctx(m: _Map, ctx: _Ctx, shell: _Ctx, now: datetime) -> None:
    hosts: dict[str, str] = {}                      # service id -> base URL set in this place (or the shell)
    for c in (shell, ctx) if ctx is not shell else (ctx,):
        for n, v, _src in c.pairs:
            if n in _BASE_VAR and (u := _url_value(v)):
                hosts[_BASE_VAR[n].id] = u
    for n, v, src in ctx.pairs:
        if n in _KEY_VAR:
            svc = _KEY_VAR[n]
            k = _key(n, v, src, now, provider=False)
            if k is None:
                continue
            url = hosts.get(svc.id, "")
            if url and provexpo.classify(url) == "local":
                continue                            # your own instance on this machine / network
            host = agentcfg._host(url) if url else svc.default
            m.add(svc.id, svc.name, svc.kind, host,
                  {"via": SERVICE_KEY, "var": n, "source": src, "agent": ctx.agent,
                   "base_url": safe_url(url) if url else "", "key": k, "keys": _neighbours(ctx, now, n)}, svc)
        elif n in _BASE_VAR:
            continue                                # where a service SDK sends its own data, not a provider key
        elif (g := _GENERIC_BASE.match(n)) and (u := _url_value(v)):
            _proxy(m, n, u, src, ctx.agent, _provider_keys(g.group(1), ctx, shell, now))
    for n, v, src in ctx.headers:
        svc = _HEADER.get(n.lower())
        if svc and (k := _key(n, v, src, now, provider=False)):
            m.add(svc.id, svc.name, svc.kind, "", {"via": SERVICE_KEY, "var": n, "source": src, "agent": ctx.agent,
                                                   "base_url": "", "key": k, "keys": []}, svc)


def _routes(m: _Map, home: Path, hermes_home: Path | None, env: dict, ctxs: list[_Ctx], shell: _Ctx,
            now: datetime, short) -> None:
    """Agent endpoint settings (Hermes ``model``, Codex ``model_providers``): the same reader as
    ``secret.sent-to-provider``. Claude Code's ``ANTHROPIC_BASE_URL`` is already read from settings ``env`` and the
    shell above."""
    table = provexpo.routes(home, hermes_home, env)
    for label, rs in table.items():
        if label == "Claude Code":
            continue
        for r in rs:
            url = r.url or (f"https://{r.host}" if r.host else "")
            if r.location.startswith("environment:") or not (url or r.kind == "router"):
                continue                            # this shell's variables: read above
            if label.startswith("Hermes"):
                own = [c for c in ctxs if c.agent == "Hermes Agent"]
                prefix = provexpo._norm(r.label).upper()
                keys = [k for c in own for n, v, src in c.pairs if n.startswith(prefix) and n.endswith(_KEY_SUFFIX)
                        and (k := _key(n, v, src, now))]
                agent = r.agent
            else:
                keys = _provider_keys("OPENAI", shell, shell, now) or _provider_keys("CODEX", shell, shell, now)
                agent = "Codex CLI"
            path, _, frag = r.location.partition("#")
            src = f"{short(Path(path))}#{frag}" if frag else short(Path(path))
            if url:
                _proxy(m, frag or "base_url", url, src, agent, keys)
            else:                                   # a Hermes router slug with no documented host
                m.add("router:" + provexpo._norm(r.label), r.label, "router", "",
                      {"via": PROXY, "var": frag, "source": src, "agent": agent, "base_url": "", "keys": keys})


# ------------------------------------------------------------------ grading + collect
def _grade(e: dict) -> None:
    inc = provexpo.incident_for(e["service"]) or next((i for h in e["hosts"] if (i := provexpo.incident_for(h))), None)
    for r in e["routes"]:
        r["live"] = (r["key"]["live"] if r["via"] == SERVICE_KEY else any(k["live"] for k in r["keys"]))
    e["live"] = any(r["live"] for r in e["routes"])
    e["incident"] = ({"name": inc.name, "what": inc.what, "start": inc.start, "end": inc.end, "source": inc.source}
                     if inc else None)
    e["severity"] = "medium" if inc and e["live"] else "info"
    labels = {k["label"] for r in e["routes"] for k in r["keys"] + ([r["key"]] if r.get("key") else []) if k["label"]}
    if inc:
        labels |= set(CONFIRMED.get(inc.name, ()))
    e["revoke"] = [{"label": lb, "steps": respond.STEPS[lb]} for lb in sorted(labels) if lb in respond.STEPS]


def collect(home: Path, *, env: dict | None = None, hermes_home: Path | None = None, root: Path = Path("/"),
            include_env: bool = True, now: datetime | None = None) -> list[dict]:
    """Every third-party service that holds or receives a provider key, worst first. Names and redact() only."""
    import os
    env = dict(os.environ) if env is None else env
    now = now or datetime.now(timezone.utc)
    short = _Paths(home)
    shell = _shell_ctx(home, root, env, short, include_env)
    ctxs = _agent_ctxs(home, env, short, hermes_home)
    m = _Map()
    _scan_ctx(m, shell, shell, now)
    for c in ctxs:
        _scan_ctx(m, c, shell, now)
    _routes(m, home, hermes_home, env, ctxs, shell, now, short)
    out = list(m.entries.values())
    for e in out:
        for r in e["routes"]:                   # the file behind a ~-shortened source, for the finding's location
            r["file"] = max((p for s, p in short.seen.items() if s in r["source"]), key=len, default="")
        _grade(e)
    return sorted(out, key=lambda e: (e["severity"] != "medium", e["service"].lower()))


# ------------------------------------------------------------------ findings + rendering
def _key_text(k: dict) -> str:
    return f"{k['name']} ({k['shown']}, {k['source']})"


def _route_text(r: dict) -> str:
    if r["via"] == PROXY:
        keys = ", ".join(_key_text(k) for k in r["keys"]) or "no key found next to it"
        return f"{r['var']} = {r['base_url']} in {r['source']} sends {keys} through it"
    near = (f"; next to it: {', '.join(k['name'] for k in r['keys'])}" if r["keys"] else "")
    return f"service key {_key_text(r['key'])}" + (f", pointed at {r['base_url']}" if r["base_url"] else "") + near


def _location(r: dict) -> str:
    """The file a route was read from (no line number, so editing the file keeps the fingerprint)."""
    if r["source"] == "this shell's environment":
        return f"environment:{r['var']}"
    return r.get("file") or r["source"]


def findings(entries: list[dict]) -> list[Finding]:
    out = []
    for e in entries:
        inc = e["incident"]
        srcs = sorted({_location(r) for r in e["routes"]})
        via = sorted({r["via"] for r in e["routes"]})
        detail = (f"{e['service']} ({e['kind']}{', ' + ', '.join(e['hosts']) if e['hosts'] else ''}) "
                  + ("receives your provider keys through a proxy base URL" if via == [PROXY] else
                     "has your service key, so it may hold provider keys you stored there" if via == [SERVICE_KEY]
                     else "receives keys through a proxy base URL and has your service key")
                  + ". " + "; ".join(_route_text(r) for r in e["routes"]) + "."
                  + (f" It {e['holds']} ({e['docs'][-1]})." if e["holds"] and e["docs"] else ""))
        if inc:
            when = f"{inc['start']} to {inc['end']}" if inc["start"] else f"until {inc['end']}"
            detail += f" {inc['name']} published an incident ({when}): {inc['what']} ({inc['source']})."
            if not e["live"]:
                detail += " Every key here is a reference, so asca can't tell which value it holds."
        steps = " ".join(r["steps"] for r in e["revoke"])
        if inc:
            fix = (f"Revoke every provider key you ever stored in or sent through {e['service']} directly with the "
                   f"provider, put the new keys in your apps, and check usage and billing; then remove the "
                   f"{e['service']} settings listed above. " + (f"Steps: {steps}" if steps else "")).strip()
        else:
            fix = ("Nothing to fix if you chose this service. Keep the list short: a key that sits with a third party "
                   "is exposed to its breaches too, so remove settings for services you no longer use and revoke "
                   "provider keys you stored there.")
        out.append(Finding(
            rule=RULE, category="agent-config", severity=Severity.MEDIUM if e["severity"] == "medium" else Severity.INFO,
            title=(f"{e['service']} holds or receives your keys" + (f" and published a key-exposure incident"
                                                                    if inc and e["live"] else "")),
            location=srcs[0] if srcs else e["service"], subject=f"custody:{e['id']}",
            detail=detail, remediation=fix))
    return out


def audit(home: Path, hermes_home: Path | None, stats: dict, *, env: dict | None = None,
          root: Path | None = None, collect_out: list | None = None) -> list[Finding]:
    entries = collect(home, env=env, hermes_home=hermes_home, root=root or Path("/"))
    stats["key_custody_services"] = len(entries)
    if collect_out is not None:
        collect_out[:] = entries
    return findings(entries)


def _flag(e: dict) -> str:
    return " ⚠️ incident" if e["severity"] == "medium" else ""


def text_lines(entries: list[dict], indent: str = "  ", compact: bool = False) -> list[str]:
    """compact (the audit summary): revoke steps only for services with an incident; the report has the rest."""
    word = "key custody" if indent else "Key custody"
    if not entries:
        return [f"{indent}{word}: no third-party gateway or observability service holds or receives your keys"]
    out = [f"{indent}{word} (third parties that hold or receive your keys):"]
    for e in entries:
        out.append(f"{indent}  {e['service']} ({e['kind']}){_flag(e)}")
        for r in e["routes"]:
            out.append(fsutil.wrap_field("via", _route_text(r), indent=len(indent) + 4))
        if e["incident"]:
            out.append(fsutil.wrap_field("incident", f"{e['incident']['what']} ({e['incident']['source']})",
                                         indent=len(indent) + 4))
        for rv in (e["revoke"] if not compact or e["incident"] else []):
            out.append(fsutil.wrap_field("revoke", rv["steps"], indent=len(indent) + 4))
    return out


def markdown(entries: list[dict], level: str = "##") -> list[str]:
    out = [f"{level} Key custody", "",
           "Third-party gateways, routers and observability services that hold or receive your provider keys "
           "(names and masked values only).", ""]
    if not entries:
        return out + ["None found.", ""]
    cell = lambda s: str(s).replace("|", "\\|").replace("\n", " ")   # noqa: E731
    out += ["| service | severity | how | setting | where | keys |", "|---|---|---|---|---|---|"]
    for e in entries:
        for r in e["routes"]:
            keys = ", ".join(f"{k['name']} `{k['shown']}`" for k in ([r["key"]] if r.get("key") else []) + r["keys"])
            setting = r["var"] + (f" = `{r['base_url']}`" if r["base_url"] else "")
            out.append("| " + " | ".join(cell(x) for x in (e["service"], e["severity"], r["via"], setting,
                                                            f"`{r['source']}`", keys or "—")) + " |")
    out.append("")
    for e in entries:
        if e["incident"] or e["revoke"]:
            out.append(f"- **{e['service']}**" + (f": {e['incident']['what']} ({e['incident']['source']})"
                                                  if e["incident"] else ""))
            out += [f"  - revoke ({rv['label']}): {rv['steps']}" for rv in e["revoke"]]
    out.append("")
    return out


def telegram_line(entries: list[dict], max_items: int = 6) -> str:
    import html
    names = [html.escape(e["service"]) + (" ⚠️" if e["severity"] == "medium" else "") for e in entries[:max_items]]
    more = f" · +{len(entries) - max_items}" if len(entries) > max_items else ""
    return "🔑 Key custody: " + (" · ".join(names) + more if names else "none")
