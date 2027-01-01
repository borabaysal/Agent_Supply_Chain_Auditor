"""``asca access``: per agent, every credential it can reach. Read-only, offline, names only.

Okta's agent-identity pitch (2026) is that standing credentials break IAM for agents. This shows what that looks like
on one machine. A local agent runs as you, so it reaches two kinds of credentials:

- **what it is configured to use:** keys and token references in its MCP servers' ``env`` and ``headers``, the
  ``env`` block of its own settings, its own login and MCP OAuth token store, and the environment of scheduled jobs
  that start it;
- **what any process running as you can read:** developer credential files (AWS profiles, ``gh``, git credentials,
  ``.npmrc``, ``.pypirc``, ``.netrc``, pip, Docker, kubeconfig, gcloud, Azure, Hugging Face, Terraform),
  credential-looking
  variables exported in your shell startup files and in this shell, and *other* agents' token stores. Any agent that
  can read files or run commands reaches all of it.

Each credential is labelled ``LONG-LIVED`` (works until someone revokes it: passwords, API keys, AKIA keys, refresh
tokens), ``SHORT-LIVED`` (expires on its own: ASIA session keys, OAuth access tokens with an expiry, exec/SSO
plugins that mint tokens on demand) or ``UNKNOWN``, with the expiry date where the file says it.

Never shown: values. Output has names, kinds, file paths and expiry dates; JSON adds a ``sha256:`` 8-hex tag per
literal value so other tools can match it. Limits (also printed): Keychain / Credential Manager / keyring contents
aren't read (asca says when a tool keeps its login there), effective cloud or GitHub permissions aren't checked (no
network), and an agent's sandbox may stop it reading some files (``asca.accesssandbox`` reads dev containers and
sandbox settings to say which).

Token-store paths come from each tool's docs or source: Claude Code ``~/.claude/.credentials.json`` (Linux/Windows;
macOS uses the Keychain), Codex ``$CODEX_HOME/auth.json``, Gemini CLI ``~/.gemini/oauth_creds.json`` and
``mcp-oauth-tokens.json``, OpenCode ``~/.local/share/opencode/auth.json`` and ``mcp-auth.json``, Pi
``~/.pi/agent/auth.json`` (``$PI_CODING_AGENT_DIR``; ``!command`` keys aren't stored, so aren't listed), its
``models.json`` keys and ``mcp-auth.json``, goose
``~/.config/goose/secrets.yaml`` (file-based secret storage), mcp-remote ``~/.mcp-auth`` (``MCP_REMOTE_CONFIG_DIR``),
Hermes ``auth.json`` and ``mcp-tokens/``. Their contents are walked for the usual OAuth fields (``access_token``,
``refresh_token``, ``expires_at`` …); nothing else in them is assumed.
"""
from __future__ import annotations

import argparse
import base64
import configparser
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, devcreds, discover, doctor, fsutil, mcp, respond, secrets, yamlmini

LONG, SHORT, UNKNOWN = "LONG-LIVED", "SHORT-LIVED", "UNKNOWN"
ORDER = {LONG: 0, SHORT: 1, UNKNOWN: 2}
MAX_FILE = 2 * 1024 * 1024

# credential-looking variable names (MCP env, settings env, shell exports, unit Environment=)
_CRED_NAME = re.compile(r"(?i)(key|token|secret|passw(or)?d|pwd|credential|authorization|auth|bearer|session|cookie|"
                        r"private|dsn|conn(ection)?_?str)")
_NOT_CRED = re.compile(r"(?i)(^|[_.-])(path|file|dir|url|uri|host|port|region|endpoint|model|user(name)?|id|ttl|"
                       r"timeout|type|method|mode|kind|scheme|provider|fingerprint|hint|label|name|header_?name|"
                       r"expir\w*|issued\w*|created\w*|updated\w*|scopes?|count|limit|max_?tokens)$")
_SHORT_NAMES = {"AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"}
_REF = re.compile(r"^\s*(\$\{?(env:)?[A-Za-z_][A-Za-z0-9_]*\}?|\{env:[A-Za-z_][A-Za-z0-9_]*\}|%[A-Za-z_]+%|"
                  r"\$\{input:[^}]+\})\s*$")
_CMD = re.compile(r"\$\(|`|\bop\s+read\b|\bsecurity\s+find-|\bpass\s+show\b|\bgcloud\s+auth\b|\baws\s+")
_EXPORT = re.compile(r"""^\s*(?:export\s+|declare\s+-x\s+|setenv\s+|set\s+-[gUx]+\s+)?([A-Za-z_][A-Za-z0-9_]*)"""
                     r"""(?:\s*=\s*|\s+)(.*?)\s*$""")
_JWT = re.compile(r"^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
_LONG_LABELS = ("Anthropic API key", "OpenAI-style API key", "OpenRouter API key", "Cynos API key", "Slack token",
                "Telegram bot token", "Stripe", "Hugging Face", "Google API key", "private key", "PyPI", "password")
_AGENT_BINS = {"claude": "Claude Code", "codex": "Codex CLI", "gemini": "Gemini CLI", "goose": "goose",
               "opencode": "OpenCode", "openclaw": "OpenClaw", "hermes": "Hermes Agent", "cursor-agent": "Cursor"}


@dataclass
class Cred:
    lifetime: str
    kind: str                       # "AWS access key (AKIA…)", "GitHub token (gho_)", "env var", "OAuth token store" …
    name: str                       # variable / profile / host / server, never the value
    source: str                     # where it was found (~-shortened path, "this shell", "MCP server x")
    expires: str = ""               # ISO date when the file says
    note: str = ""
    tag: str = ""                   # sha256:8hex of a literal value (JSON only)
    in_file: bool = True            # readable by any process running as you

    def key(self) -> tuple:
        return (self.kind, self.name, self.source)


@dataclass
class AgentAccess:
    name: str
    folder: str
    mcp_servers: int = 0
    mcp_with_credentials: int = 0
    mcp_broad: list[str] = field(default_factory=list)   # "name (kind)" for mcp.broad-scope servers
    uses: list[Cred] = field(default_factory=list)


# ------------------------------------------------------------------ helpers
def _tag(v: str) -> str:
    return "sha256:" + hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()[:8]


class _Short:
    def __init__(self, home: Path):
        self.home = home

    def __call__(self, p) -> str:
        s = str(p)
        h = str(self.home)
        return "~" + s[len(h):].replace("\\", "/") if s == h or s.startswith(h + os.sep) else s


def _read(p: Path) -> str | None:
    try:
        if not fsutil.is_file(p) or p.stat().st_size > MAX_FILE:
            return None
        return p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def _when(v) -> datetime | None:
    """Epoch seconds / milliseconds or an ISO string -> aware datetime."""
    try:
        if isinstance(v, bool):
            return None
        if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", v)):
            x = float(v)
            if x > 1e11:
                x /= 1000.0
            return datetime.fromtimestamp(x, tz=timezone.utc)
        if isinstance(v, str) and re.match(r"\d{4}-\d{2}-\d{2}", v):
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return None


def _fmt(d: datetime | None, now: datetime) -> str:
    if not d:
        return ""
    return d.strftime("%Y-%m-%d %H:%M UTC") + (" (expired)" if d < now else "")


def _jwt_exp(v: str) -> datetime | None:
    if not _JWT.match(v):
        return None
    try:
        part = v.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return _when(claims.get("exp")) if isinstance(claims, dict) else None
    except (ValueError, TypeError):
        return None


def classify_value(v: str, now: datetime, name: str = "") -> tuple[str, str, str]:
    """(lifetime, kind, expires) for a literal credential value. Only the shape is used; the value isn't kept."""
    v = v.strip().strip("'\"")
    if name.upper() in _SHORT_NAMES:
        return SHORT, "AWS session token", ""
    if v.lower().startswith("bearer "):
        v = v[7:].strip()
    exp = _jwt_exp(v)
    if exp:
        return SHORT, "JWT (has an expiry)", _fmt(exp, now)
    for p, (lt, kind) in (("AKIA", (LONG, "AWS access key (AKIA…, IAM user)")),
                          ("ASIA", (SHORT, "AWS access key (ASIA…, temporary)")),
                          ("gho_", (LONG, "GitHub token (gho_, OAuth: no expiry)")),
                          ("ghp_", (UNKNOWN, "GitHub token (ghp_ classic: expiry set at creation, maybe none)")),
                          ("github_pat_", (UNKNOWN, "GitHub token (fine-grained: expiry set at creation)")),
                          ("ghu_", (SHORT, "GitHub token (ghu_, app user token: 8 hours)")),
                          ("ghs_", (SHORT, "GitHub token (ghs_, app installation token: 1 hour)")),
                          ("pypi-", (LONG, "PyPI token (no expiry)")),
                          ("ABSK", (LONG, "Amazon Bedrock API key (ABSK…, long-term: works until its chosen expiry, up to 36,500 days)")),
                          ("bedrock-api-key-", (SHORT, "Amazon Bedrock short-term API key (bedrock-api-key-…, 12 hours at most)")),
                          ("hf_", (LONG, "Hugging Face token (no expiry)"))):
        if v.startswith(p):
            return lt, kind, ""
    for _rule, _sev, label, _val, _end in secrets.iter_line_secrets(v, set()):
        if any(x.lower() in label.lower() for x in _LONG_LABELS):
            return LONG, label + " (no expiry)", ""
        return UNKNOWN, label, ""
    return UNKNOWN, "secret value", ""


def is_cred_name(k: str) -> bool:
    return bool(_CRED_NAME.search(k)) and not _NOT_CRED.search(k)


def wanted(k: str, v, now: datetime) -> bool:
    """A credential-looking name, or any name whose value has a known key shape or a user:password@ URL."""
    if is_cred_name(k):
        return True
    if not isinstance(v, str) or len(v) < 12:
        return False
    return bool(devcreds._URL_CRED.search(v)) or classify_value(v, now)[1] != "secret value"


def _from_value(name: str, value, source: str, now: datetime, *, in_file: bool, what: str = "env var") -> Cred | None:
    if not isinstance(value, str) or not value.strip():
        return None
    if _REF.match(value):
        ref = re.sub(r"[${}%]|env:|input:", "", value.strip())
        return Cred(UNKNOWN, f"{what} (reference)", name, source, note=f"reads {ref} at start-up; its lifetime is "
                    "whatever that variable holds", in_file=in_file)
    if _CMD.search(value):
        return Cred(UNKNOWN, f"{what} (from a command)", name, source,
                    note="set by running a command (secret manager, cloud CLI …)", in_file=in_file)
    lt, kind, exp = classify_value(value, now, name)
    if kind == "secret value" and devcreds._URL_CRED.search(value):
        lt, kind = LONG, "password in a URL (no expiry)"
    if kind == "secret value" and _not_secret(value):
        return None
    return Cred(lt, kind if kind != "secret value" else what, name, source, expires=exp, tag=_tag(value.strip()),
                in_file=in_file)


def _not_secret(v: str) -> bool:
    v = v.strip().strip("'\"")
    return (len(v) < 12 or secrets._looks_low_entropy(v) or v.lower() in ("true", "false", "null", "none")
            or bool(re.fullmatch(r"https?://\S+", v)) and "@" not in v)


# ------------------------------------------------------------------ token stores (walked for OAuth fields)
_ACCESS = ("access_token", "accessToken", "access", "token", "id_token")
_REFRESH = ("refresh_token", "refreshToken", "refresh")
_EXP = ("expiresAt", "expires_at", "expiry_date", "expiry", "expires", "expiresOn", "expires_on", "expiration")
_APIKEY = re.compile(r"(?i)^(OPENAI_API_KEY|api_?key|key)$")


def token_store(p: Path, label: str, now: datetime, short) -> list[Cred]:
    text = _read(p)
    if text is None:
        return []
    try:
        doc = json.loads(text) if p.suffix != ".yaml" else yamlmini.load(text)
    except ValueError:
        return [Cred(UNKNOWN, "token store (unreadable format)", label, short(p))]
    out: list[Cred] = []
    stack: list[tuple[str, object]] = [("", doc)]
    while stack:
        path, node = stack.pop()
        if isinstance(node, list):
            stack += [(f"{path}[{i}]", x) for i, x in enumerate(node)]
            continue
        if not isinstance(node, dict):
            continue
        has_refresh = any(isinstance(node.get(k), str) and node[k] for k in _REFRESH)
        has_access = any(isinstance(node.get(k), str) and node[k] for k in _ACCESS)
        if has_refresh or has_access:
            exp = next((_when(node[k]) for k in _EXP if k in node and _when(node[k])), None)
            if exp is None:
                exp = next((_jwt_exp(node[k]) for k in _ACCESS if isinstance(node.get(k), str)
                            and _jwt_exp(node[k])), None)
            approx = ""
            if exp is None and isinstance(node.get("expires_in"), (int, float)) and not isinstance(node["expires_in"], bool):
                try:                       # relative lifetime: counted from when the file was last written
                    exp = datetime.fromtimestamp(p.stat().st_mtime + float(node["expires_in"]), tz=timezone.utc)
                    approx = " (approx., from the file's save time)"
                except (OSError, OverflowError, ValueError):
                    exp = None
            entry = path.strip(".") or "login"
            if has_refresh:
                out.append(Cred(LONG, "OAuth refresh token", entry, short(p),
                                note=f"{label}; renews access until revoked" +
                                     (f"; current access token until {_fmt(exp, now)}" if exp else "")))
            else:
                out.append(Cred(SHORT if exp else UNKNOWN, "OAuth access token", entry, short(p),
                                expires=_fmt(exp, now) + (approx if exp else ""), note=label))
            continue
        for k, v in node.items():
            if isinstance(v, str) and v and (_APIKEY.match(str(k)) or is_cred_name(str(k))):
                c = _from_value(str(k), v, short(p), now, in_file=True, what="API key")
                if c:
                    c.name, c.note = (f"{path}.{k}".strip("."), label)
                    out.append(c)
            elif isinstance(v, (dict, list)):
                stack.append((f"{path}.{k}", v))
    return out


def _dir_stores(d: Path, label: str, now: datetime, short, limit: int = 200) -> list[Cred]:
    out: list[Cred] = []
    try:
        files = sorted(f for f in d.rglob("*.json") if fsutil.is_file(f))[:limit]
    except OSError:
        return out
    for f in files:
        out += token_store(f, label, now, short)
    return out


# ------------------------------------------------------------------ agents: what each is configured to use
@dataclass
class _Spec:
    configs: list[Path]            # MCP / settings files
    stores: list[tuple[Path, str]]  # token stores (file or dir), label
    env_files: list[Path] = field(default_factory=list)
    settings_env: list[Path] = field(default_factory=list)   # JSON files with a top-level "env" object


def agent_specs(home: Path, env: dict) -> dict[str, _Spec]:
    def over(var: str, default: Path) -> Path:
        return Path(env[var]).expanduser() if env.get(var) else default
    sup = [home / "Library" / "Application Support", home / ".config", home / "AppData" / "Roaming"]
    if env.get("APPDATA"):
        sup.append(Path(env["APPDATA"]))
    claude, codex, hermes = over("CLAUDE_CONFIG_DIR", home / ".claude"), over("CODEX_HOME", home / ".codex"), \
        over("HERMES_HOME", home / ".hermes")
    oc_data = Path(env.get("XDG_DATA_HOME") or home / ".local" / "share") / "opencode"
    return {
        "Claude Code": _Spec([home / ".claude.json", claude / "settings.json"],
                             [(claude / ".credentials.json", "Claude Code login and MCP OAuth tokens")],
                             settings_env=[claude / "settings.json"]),
        "Claude Desktop": _Spec([s / "Claude" / "claude_desktop_config.json" for s in sup], []),
        "Codex CLI": _Spec([codex / "config.toml"], [(codex / "auth.json", "Codex login (auth.json)")]),
        "Cursor": _Spec([home / ".cursor" / "mcp.json"], []),
        "Gemini CLI": _Spec([home / ".gemini" / "settings.json"],
                            [(home / ".gemini" / "oauth_creds.json", "Gemini CLI Google login"),
                             (home / ".gemini" / "mcp-oauth-tokens.json", "Gemini CLI MCP OAuth tokens"),
                             (home / ".gemini" / "a2a-oauth-tokens.json", "Gemini CLI agent-to-agent OAuth tokens")]),
        # antigravity.google/docs/mcp: global MCP config and the app/IDE's MCP OAuth token store
        "Antigravity": _Spec([home / ".gemini" / "config" / "mcp_config.json"],
                             [(home / ".gemini" / "antigravity" / "mcp_oauth_tokens.json",
                               "Antigravity MCP OAuth tokens")]),
        "goose": _Spec([home / ".config" / "goose" / "config.yaml"],
                       [(home / ".config" / "goose" / "secrets.yaml", "goose secrets (file-based storage)")]),
        "OpenCode": _Spec([home / ".config" / "opencode" / n for n in ("opencode.json", "opencode.jsonc", "config.json")],
                          [(oc_data / "auth.json", "OpenCode provider logins"),
                           (oc_data / "mcp-auth.json", "OpenCode MCP OAuth tokens")]),
        # Pi (docs/configuration.md, mcp.md): auth.json and models.json are read by _pi_creds
        "Pi": _Spec([over("PI_CODING_AGENT_DIR", home / ".pi" / "agent") / "mcp.json"],
                    [(over("PI_CODING_AGENT_DIR", home / ".pi" / "agent") / "mcp-auth.json", "Pi MCP OAuth tokens")]),
        "Windsurf": _Spec([home / ".codeium" / "windsurf" / "mcp_config.json"], []),
        "VS Code": _Spec([s / "Code" / "User" / "mcp.json" for s in sup], []),
        "Hermes Agent": _Spec([hermes / "config.yaml"], [(hermes / "auth.json", "Hermes provider logins"),
                                                         (hermes / "mcp-tokens", "Hermes MCP OAuth tokens")],
                              env_files=[hermes / ".env"]),
    }


def _servers(p: Path) -> list[tuple[str, str, dict]]:
    if not fsutil.is_file(p):
        return []
    try:
        return mcp.iter_servers(discover.load_mcp_doc(p), origin=str(p))
    except (OSError, ValueError, discover.UnsupportedFormat):
        return []


def _broad(p: Path, home: Path) -> list[str]:
    """Servers ``mcp.broad-scope`` flags in this file, as "name (kind)" (same rule as the audit)."""
    from . import mcpscope
    out = []
    for loc, name, spec in _servers(p):
        for f in mcpscope.audit(loc, name, spec, scope="user", home=home):
            kind = f.subject.rsplit(":", 1)[1]
            out.append(f"{name} ({kind}{', one project' if '#projects[' in loc else ''})")
    return out


def _mcp_creds(p: Path, now: datetime, short) -> tuple[int, int, list[Cred], bool]:
    out: list[Cred] = []
    servers = _servers(p)
    with_creds, uses_mcp_remote = 0, False
    for _loc, name, spec in servers:
        found = []
        argv = [str(spec.get("command") or "")] + [str(a) for a in (spec.get("args") or []) if isinstance(a, (str, int))]
        uses_mcp_remote |= any("mcp-remote" in a for a in argv)
        for field_ in ("env", "headers"):
            d = spec.get(field_)
            if not isinstance(d, dict):
                continue
            for k, v in d.items():
                if wanted(str(k), v, now) or (isinstance(v, str) and v.lower().startswith("bearer ")):
                    c = _from_value(str(k), v, f"MCP server {name} ({field_}) in {short(p)}", now, in_file=True,
                                    what="MCP header" if field_ == "headers" else "MCP env var")
                    if c:
                        found.append(c)
        with_creds += bool(found)
        out += found
    return len(servers), with_creds, out, uses_mcp_remote


def _env_lines(text: str) -> list[tuple[str, str, int]]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = _EXPORT.match(s)
        if m and (s.startswith(("export ", "declare ", "setenv ", "set ")) or "=" in s.split()[0]):
            val = m.group(2).split(" #")[0].strip()
            out.append((m.group(1), val, i))
    return out


def _settings_env(p: Path, now: datetime, short) -> list[Cred]:
    text = _read(p)
    try:
        doc = json.loads(text) if text else None
    except ValueError:
        return []
    envd = doc.get("env") if isinstance(doc, dict) else None
    return [c for k, v in (envd.items() if isinstance(envd, dict) else [])
            if wanted(str(k), v, now) and (c := _from_value(str(k), v, f"{short(p)} (env)", now, in_file=True))]


def _codex_env(p: Path, now: datetime, short) -> list[Cred]:
    if not fsutil.is_file(p):
        return []
    try:
        doc = discover.load_mcp_doc(p)
    except (OSError, ValueError, discover.UnsupportedFormat):
        return []
    pol = doc.get("shell_environment_policy") if isinstance(doc, dict) else None
    sets = pol.get("set") if isinstance(pol, dict) else None
    return [c for k, v in (sets.items() if isinstance(sets, dict) else [])
            if wanted(str(k), v, now) and (c := _from_value(str(k), v, f"{short(p)} (shell_environment_policy.set)",
                                                          now, in_file=True))]


def _pi_creds(adir: Path, now: datetime, short) -> list[Cred]:
    """Pi's ``auth.json`` (``{provider: {"type": "api_key", "key", "env"} | {"type": "oauth", "access", "refresh",
    "expires"}}``, src/core/auth-storage.ts) and ``models.json`` ``apiKey``/``headers``. A ``!command`` value runs a
    secret manager when Pi needs the key; nothing is stored, so it isn't listed."""
    from . import pi
    out: list[Cred] = []
    p = adir / "auth.json"
    text = _read(p)
    doc = None
    if text is not None:
        try:
            doc = json.loads(text) if text.strip() else {}
        except ValueError:
            out.append(Cred(UNKNOWN, "token store (unreadable format)", "Pi auth.json", short(p)))
    for prov, c in (doc.items() if isinstance(doc, dict) else []):
        if not isinstance(c, dict):
            continue
        if c.get("type") == "oauth":
            exp = _when(c.get("expires"))
            if isinstance(c.get("refresh"), str) and c["refresh"]:
                out.append(Cred(LONG, "OAuth refresh token", f"{prov} login", short(p),
                                note="Pi provider login; renews access until revoked"
                                     + (f"; current access token until {_fmt(exp, now)}" if exp else "")))
            elif isinstance(c.get("access"), str) and c["access"]:
                out.append(Cred(SHORT if exp else UNKNOWN, "OAuth access token", f"{prov} login", short(p),
                                expires=_fmt(exp, now), note="Pi provider login"))
        elif c.get("type") == "api_key":
            k = c.get("key")
            if isinstance(k, str) and k.strip() and not k.lstrip().startswith("!"):
                cr = _from_value(f"{prov} key", k, short(p), now, in_file=True, what="API key")
                if cr:
                    cr.note = "Pi provider key"
                    out.append(cr)
            envd = c.get("env")
            for ek, ev in (envd.items() if isinstance(envd, dict) else []):
                if isinstance(ev, str) and not ev.lstrip().startswith("!") and wanted(str(ek), ev, now):
                    cr = _from_value(str(ek), ev, f"{short(p)} ({prov} env)", now, in_file=True)
                    if cr:
                        out.append(cr)
    m = adir / "models.json"
    mtext = _read(m)
    try:
        mdoc = json.loads(mtext) if mtext and mtext.strip() else None
    except ValueError:
        mdoc = None
    for loc, k, v in pi.models_values(mdoc):
        if isinstance(v, str) and not v.lstrip().startswith("!") and (k == "apiKey" or wanted(k, v, now)):
            cr = _from_value(k, v, f"{short(m)} ({loc})", now, in_file=True,
                             what="models.json API key" if k == "apiKey" else "models.json header")
            if cr:
                out.append(cr)
    return out


def _dotenv(p: Path, now: datetime, short) -> list[Cred]:
    text = _read(p)
    return [c for k, v, _ in _env_lines(text or "") if wanted(k, v, now)
            and (c := _from_value(k, v, short(p), now, in_file=True))]


def _units(home: Path, root: Path, now: datetime, short) -> dict[str, list[Cred]]:
    """Environment of scheduled jobs (systemd units, LaunchAgents) that start an agent."""
    out: dict[str, list[Cred]] = {}
    files = []
    for d in [home / ".config" / "systemd" / "user", home / "Library" / "LaunchAgents"] + \
             ([] if fsutil.HOME_ONLY else [root / "etc" / "systemd" / "system", root / "Library" / "LaunchDaemons"]):
        try:
            files += sorted(f for f in d.iterdir() if f.suffix in (".service", ".plist") and fsutil.is_file(f))
        except OSError:
            continue
    for f in files:
        text = _read(f) if f.suffix == ".service" else ""
        if f.suffix == ".service" and not text:
            continue
        if f.suffix == ".service":
            cmd = " ".join(m.group(1) for m in re.finditer(r"(?m)^\s*ExecStart\s*=\s*(.+)$", text))
            pairs = []
            for m in re.finditer(r"(?m)^\s*Environment\s*=\s*(.+)$", text):
                for item in re.findall(r'"([^"]*)"|(\S+)', m.group(1)):
                    kv = item[0] or item[1]
                    if "=" in kv:
                        pairs.append(tuple(kv.split("=", 1)) + (f"{short(f)} (Environment=)",))
            for m in re.finditer(r"(?m)^\s*EnvironmentFile\s*=\s*-?(.+)$", text):
                ef = Path(os.path.expanduser(m.group(1).strip().replace("%h", str(home))))
                pairs += [(k, v, f"{short(ef)} (EnvironmentFile of {f.name})") for k, v, _ in _env_lines(_read(ef) or "")]
        else:
            import plistlib
            try:
                pl = plistlib.loads(f.read_bytes()) if f.stat().st_size <= MAX_FILE else None
            except Exception:                                   # noqa: BLE001 - malformed plist: skip it
                continue
            args = pl.get("ProgramArguments") if isinstance(pl, dict) else None
            cmd = " ".join(str(a) for a in args) if isinstance(args, list) else str(pl.get("Program", ""))
            ev = pl.get("EnvironmentVariables") if isinstance(pl, dict) else None
            pairs = [(str(k), str(v), f"{short(f)} (EnvironmentVariables)") for k, v in
                     (ev.items() if isinstance(ev, dict) else [])]
        agent = next((a for b, a in _AGENT_BINS.items() if re.search(rf"(^|[/\s\\]){re.escape(b)}(\s|$|\.)", cmd)),
                     None)
        if not agent:
            continue
        out.setdefault(agent, []).extend(c for k, v, src in pairs if wanted(k, v, now)
                                         and (c := _from_value(k, v, src, now, in_file=True)))
    return out


# ------------------------------------------------------------------ what any process running as you can read
def _aws(home: Path, env: dict, short) -> list[Cred]:
    out = []
    cfile = Path(env.get("AWS_SHARED_CREDENTIALS_FILE") or home / ".aws" / "credentials")
    kfile = Path(env.get("AWS_CONFIG_FILE") or home / ".aws" / "config")
    profiles = respond.aws_profiles(home) if (fsutil.is_file(cfile) or fsutil.is_file(kfile)) else {}
    for name, p in profiles.items():
        roles = [r for _, r in p["roles"]]
        note = (f"can assume {len(roles)} role(s): " + ", ".join(roles[:4]) + (" …" if len(roles) > 4 else "")) \
            if roles else ""
        out.append(Cred(SHORT if p["temporary"] else LONG,
                        "AWS access key (ASIA…, temporary)" if p["temporary"] else "AWS access key (AKIA…, IAM user)",
                        f"profile {name}", short(p["file"]), note=note, tag="sha256:" + p["key_tag"]))
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        cp.read(kfile, encoding="utf-8")
    except (configparser.Error, OSError, UnicodeDecodeError):
        return out
    for sec in cp.sections():
        name = sec[len("profile "):] if sec.startswith("profile ") else sec
        if sec.startswith(("sso-session ", "services ")) or name in profiles:
            continue
        if cp.has_option(sec, "sso_session") or cp.has_option(sec, "sso_start_url"):
            out.append(Cred(SHORT, "AWS SSO profile", f"profile {name}", short(kfile),
                            note="IAM Identity Center: short-lived role credentials on demand (cache in ~/.aws/sso)"))
        elif cp.has_option(sec, "credential_process"):
            out.append(Cred(UNKNOWN, "AWS credential_process", f"profile {name}", short(kfile),
                            note="an external program supplies the keys"))
        elif cp.has_option(sec, "role_arn") and cp.has_option(sec, "web_identity_token_file"):
            out.append(Cred(SHORT, "AWS web-identity role", f"profile {name}", short(kfile)))
    return out


def _gh(home: Path, env: dict, now: datetime, short) -> list[Cred]:
    from .ghtoken import _gh_config_dirs
    out = []
    for d in _gh_config_dirs(home, env):
        p = d / "hosts.yml"
        text = _read(p)
        if text is None:
            continue
        try:
            doc = yamlmini.load(text) or {}
        except ValueError:
            continue
        for host, cfg in (doc.items() if isinstance(doc, dict) else []):
            tokens = []
            stack = [cfg]
            while stack:
                node = stack.pop()
                if isinstance(node, dict):
                    for k, v in node.items():
                        (tokens.append(v) if k == "oauth_token" and isinstance(v, str) else stack.append(v))
            if tokens:
                for t in tokens:
                    lt, kind, exp = classify_value(t, now)
                    out.append(Cred(lt, kind, f"gh login ({host})", short(p), expires=exp, tag=_tag(t)))
            else:
                out.append(Cred(UNKNOWN, "GitHub CLI login (in the OS keyring, not read)", f"gh login ({host})",
                                short(p), note="gh keeps the token in Keychain / Credential Manager / keyring"))
    return out


def _dev_files(home: Path, env: dict, now: datetime, short) -> list[Cred]:
    out = []
    for kind, p in devcreds.targets(home, env):
        text = _read(p)
        if text is None:
            continue
        if kind == "azure":
            try:
                doc = json.loads(text)
            except ValueError:
                continue
            rts = doc.get("RefreshToken") if isinstance(doc, dict) else None
            ats = doc.get("AccessToken") if isinstance(doc, dict) else None
            if isinstance(rts, dict) and rts:
                out.append(Cred(LONG, "Azure CLI refresh token", f"{len(rts)} account(s)", short(p),
                                note="renews Azure sessions until revoked or unused for ~90 days"))
            elif isinstance(ats, dict) and ats:
                exp = max((_when(a.get("expires_on")) for a in ats.values() if isinstance(a, dict)
                           and _when(a.get("expires_on"))), default=None)
                out.append(Cred(SHORT, "Azure CLI access token", f"{len(ats)} token(s)", short(p), expires=_fmt(exp, now)))
            continue
        if kind == "hf":
            if text.strip():
                out.append(Cred(LONG, "Hugging Face token (no expiry)", "token file", short(p), tag=_tag(text.strip())))
            continue
        if kind == "docker":
            try:
                d = json.loads(text)
            except ValueError:
                d = {}
            if isinstance(d, dict):
                if d.get("credsStore"):
                    n = len(d.get("auths") or {}) if isinstance(d.get("auths"), dict) else 0
                    out.append(Cred(UNKNOWN, f"Docker logins in credsStore '{d['credsStore']}' (not read)",
                                    f"{n} registr{'y' if n == 1 else 'ies'}", short(p)))
                for reg, helper in (d.get("credHelpers") or {}).items() if isinstance(d.get("credHelpers"), dict) else []:
                    out.append(Cred(UNKNOWN, f"Docker credential helper '{helper}' (not read)", reg, short(p)))
        try:
            pairs = devcreds.PARSERS[kind](text) if kind in devcreds.PARSERS else []
        except (ValueError, configparser.Error):
            continue
        hosts = {m.group(2): m.group(3) for m in devcreds._URL_CRED.finditer(text)}
        if kind == "terraform":
            try:
                hosts = {tok: f"terraform login ({h})" for h, tok in devcreds.terraform_tokens(text)}
            except ValueError:
                continue
        for label, value in pairs:
            lt, k2, exp = classify_value(value, now)
            if k2 == "secret value" or k2 == label:
                lt, k2 = _DEV_KIND.get(label, (UNKNOWN, label))
            out.append(Cred(lt, k2, hosts.get(value, label), short(p), expires=exp, tag=_tag(value)))
    return out


# devcreds label -> (lifetime, kind) when the value itself says nothing
_DEV_KIND = {"netrc password": (LONG, "netrc password (no expiry)"),
             "package index password": (LONG, "package index password (no expiry)"),
             "Docker registry credentials": (LONG, "Docker registry login (password or token, stored)"),
             "npm token": (UNKNOWN, "npm token (granular tokens expire, legacy ones don't)"),
             "git credentials": (UNKNOWN, "git credentials (password or token)"),
             "GitHub token": (UNKNOWN, "GitHub credentials in git-credentials"),
             "PyPI token": (LONG, "PyPI password (no expiry)"),
             "Terraform API token": (UNKNOWN, "Terraform API token (expiry chosen when it was created; the file doesn't say)")}


def _kube(home: Path, env: dict, short) -> list[Cred]:
    paths = [Path(x) for x in env.get("KUBECONFIG", "").split(os.pathsep) if x] or [home / ".kube" / "config"]
    out = []
    for p in paths:
        text = _read(p)
        if not text:
            continue
        try:
            doc = yamlmini.load(text)
        except ValueError:
            out.append(Cred(UNKNOWN, "kubeconfig (couldn't parse)", "kubeconfig", short(p)))
            continue
        for u in (doc.get("users") or []) if isinstance(doc, dict) else []:
            if not isinstance(u, dict) or not isinstance(u.get("user"), dict):
                continue
            n, usr = str(u.get("name", "?")), u["user"]
            if "exec" in usr:
                cmd = (usr["exec"] or {}).get("command", "?") if isinstance(usr["exec"], dict) else "?"
                out.append(Cred(SHORT, "Kubernetes exec plugin", n, short(p), note=f"`{cmd}` mints tokens on demand"))
            if usr.get("token") or usr.get("tokenFile"):
                out.append(Cred(UNKNOWN, "Kubernetes bearer token", n, short(p),
                                note="service-account tokens are often long-lived"))
            if usr.get("client-key-data") or usr.get("client-key"):
                out.append(Cred(UNKNOWN, "Kubernetes client certificate", n, short(p),
                                note="valid until the certificate expires (not read)"))
            if usr.get("password"):
                out.append(Cred(LONG, "Kubernetes password", n, short(p)))
            if usr.get("auth-provider"):
                out.append(Cred(UNKNOWN, "Kubernetes auth-provider", n, short(p)))
    return out


def _gcloud(home: Path, env: dict, short) -> list[Cred]:
    cfg = Path(env["CLOUDSDK_CONFIG"]) if env.get("CLOUDSDK_CONFIG") else \
        (Path(env["APPDATA"]) / "gcloud" if env.get("APPDATA") else home / ".config" / "gcloud")
    out = []
    files = [(cfg / "application_default_credentials.json", "gcloud application-default credentials")]
    if env.get("GOOGLE_APPLICATION_CREDENTIALS"):
        files.append((Path(env["GOOGLE_APPLICATION_CREDENTIALS"]), "GOOGLE_APPLICATION_CREDENTIALS file"))
    kinds = {"authorized_user": (LONG, "Google user refresh token"),
             "service_account": (LONG, "Google service-account private key"),
             "external_account": (SHORT, "Google workload identity federation"),
             "impersonated_service_account": (SHORT, "Google impersonated service account"),
             "external_account_authorized_user": (LONG, "Google workforce refresh token")}
    for p, label in files:
        text = _read(p)
        if not text:
            continue
        try:
            t = json.loads(text).get("type", "?")
        except (ValueError, AttributeError):
            t = "?"
        lt, kind = kinds.get(t, (UNKNOWN, f"Google credentials ({t})"))
        out.append(Cred(lt, kind, label, short(p)))
    if fsutil.is_file(cfg / "credentials.db"):
        out.append(Cred(LONG, "gcloud CLI login (refresh tokens, not read)", "gcloud auth login", short(cfg / "credentials.db")))
    return out


def _shell(home: Path, root: Path, env: dict, now: datetime, short, include_env: bool) -> list[Cred]:
    files = [home / n for n in (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile",
                                ".config/fish/config.fish")]
    if not fsutil.HOME_ONLY:
        files.append(root / "etc" / "environment")
    out, names = [], set()
    for p in files:
        for k, v, line in _env_lines(_read(p) or ""):
            if wanted(k, v, now) and (c := _from_value(k, v, f"{short(p)}:{line}", now, in_file=True)):
                out.append(c)
                names.add(k)
    if include_env:
        for k in sorted(env):
            if k not in names and wanted(k, env[k], now) and k not in ("SSH_AUTH_SOCK", "GPG_AGENT_INFO"):
                c = _from_value(k, env[k], "this shell's environment", now, in_file=False)
                if c:
                    c.note = (c.note + "; " if c.note else "") + "agents started from this shell inherit it"
                    out.append(c)
    return out


# ------------------------------------------------------------------ collect + render
def collect(home: Path, *, env: dict | None = None, root: Path = Path("/"), include_env: bool = True,
            now: datetime | None = None, reach_out: dict | None = None, boundaries: bool = False,
            repos: list[Path] | None = None, sbx_installs: list[dict] | None = None,
            runtime_risk: dict | None = None) -> dict:
    """reach_out: filled with {agent: {"uses": [Cred], "reach": [Cred]}} for ``--state`` (access drift).

    boundaries: also read each agent's execution boundary (dev containers under the known projects and ``repos``,
    Claude Code / Codex sandbox settings, Docker Sandboxes) and say, per credential, whether it's still reachable
    inside it; adds ``boundaries`` / ``boundary_findings`` keys only when something was found.

    runtime_risk: ``asca.sysbox.boundary_risk(...)``; a container on a Sysbox affected by SyncJack isn't shown as
    keeping unmounted credentials out (those become ``unknown`` and the boundary gets an ``escape`` key)."""
    env = dict(os.environ) if env is None else env
    now = now or datetime.now(timezone.utc)
    short = _Short(home)
    detected = {a.name: a for a in doctor.agents_table(home, env) if any(fsutil.is_dir(p) for p, _ in a.dirs)}
    specs = agent_specs(home, env)
    units = _units(home, root, now, short)
    mcp_auth = Path(env.get("MCP_REMOTE_CONFIG_DIR") or home / ".mcp-auth")
    agents: list[AgentAccess] = []
    for name, spec in specs.items():
        cfgs = [c for c in spec.configs if fsutil.is_file(c)]
        if name not in detected and not cfgs:
            continue
        folder = next((short(p) for p, _ in detected[name].dirs if fsutil.is_dir(p)), "") if name in detected else ""
        a = AgentAccess(name, folder)
        remote = False
        for c in cfgs:
            n, w, creds, r = _mcp_creds(c, now, short)
            a.mcp_servers += n
            a.mcp_with_credentials += w
            a.uses += creds
            a.mcp_broad += _broad(c, home)
            remote |= r
        for s in spec.settings_env:
            a.uses += _settings_env(s, now, short)
        if name == "Codex CLI":
            a.uses += _codex_env(spec.configs[0], now, short)
        if name == "Pi":
            a.uses += _pi_creds(spec.configs[0].parent, now, short)
        for e in spec.env_files:
            a.uses += _dotenv(e, now, short)
        for p, label in spec.stores:
            a.uses += _dir_stores(p, label, now, short) if fsutil.is_dir(p) else token_store(p, label, now, short)
        if remote and fsutil.is_dir(mcp_auth):
            a.uses += _dir_stores(mcp_auth, "mcp-remote OAuth tokens", now, short)
        a.uses += units.get(name, [])
        a.uses = _dedupe(a.uses)
        agents.append(a)
    for name in detected:
        if name not in specs:
            agents.append(AgentAccess(name, next((short(p) for p, _ in detected[name].dirs if fsutil.is_dir(p)), "")))
    shared = _dedupe(_aws(home, env, short) + _gh(home, env, now, short) + _dev_files(home, env, now, short)
                     + _kube(home, env, short) + _gcloud(home, env, short)
                     + _shell(home, root, env, now, short, include_env)
                     + (_dir_stores(mcp_auth, "mcp-remote OAuth tokens", now, short) if fsutil.is_dir(mcp_auth) else []))
    readable = _dedupe(shared + [c for a in agents for c in a.uses if c.in_file])
    rows = []
    totals: dict[str, list[Cred]] = {}
    for a in agents:
        total = _dedupe(a.uses + readable)
        totals[a.name] = total
        if reach_out is not None:
            reach_out[a.name] = {"uses": list(a.uses), "reach": total}
        rows.append({"agent": a.name, "folder": a.folder, "mcp_servers": a.mcp_servers,
                     "mcp_servers_with_credentials": a.mcp_with_credentials, "mcp_servers_broad": a.mcp_broad,
                     "uses": [asdict(c) for c in _sorted(a.uses)], "uses_counts": _counts(a.uses),
                     "reachable_counts": _counts(total), "reachable_total": len(total)})
    d = {"tool": "asca access", "version": __version__, "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "agents": rows, "any_process_as_you": [asdict(c) for c in _sorted(shared)],
         "any_process_counts": _counts(shared), "limits": LIMITS}
    if boundaries:
        _boundaries(d, home, env, short, root, repos or [], sbx_installs, totals, _dedupe(shared + readable),
                    runtime_risk)
    from . import keycustody          # third parties that hold or receive these keys (PromptLayer, Dec 2026)
    hh = Path(env["HERMES_HOME"]).expanduser() if env.get("HERMES_HOME") else home / ".hermes"
    if fsutil.HOME_ONLY and not fsutil.inside(hh, home):    # --home-only: a $HERMES_HOME elsewhere isn't read
        hh = home / ".hermes"
    d["key_custody"] = keycustody.collect(home, env=env, hermes_home=hh if fsutil.is_dir(hh) else None, root=root,
                                          include_env=include_env, now=now)
    return d


def _boundaries(d: dict, home: Path, env: dict, short, root: Path, repos: list[Path], sbx_installs, totals: dict,
                everything: list[Cred], runtime_risk: dict | None = None) -> None:
    from . import accesssandbox as sb
    bounds, findings = sb.collect(home, env, short, repos=repos, root=root, sbx_installs=sbx_installs,
                                  runtime_risk=runtime_risk)
    if not bounds and not findings:
        return
    out = []
    for b in bounds:
        named = [a for a in b.agents if a in totals]
        creds = _dedupe([c for a in named for c in totals[a]]) if named else everything
        reach = []
        for c in _sorted(creds):
            v = sb.verdict(b, c, home)
            reach.append(dict({"lifetime": c.lifetime, "kind": c.kind, "name": c.name, "source": c.source}, **v))
        counts = {k: sum(r["inside"] == k for r in reach) for k in (sb.YES, sb.NO, sb.UNK)}
        out.append({"id": b.id, "type": b.type, "label": b.label(), "config": b.config, "line": b.line,
                    "agents": b.agents, "condition": b.condition, "covers": b.covers, "reads": b.reads,
                    "writes": b.writes, "network": b.network, "notes": b.notes, "unknown": b.unknown,
                    "mounts": [m.to_dict() for m in b.mounts],
                    "env": [{"name": k, "from": h, "line": ln} for k, h, ln in b.env],
                    "reach": reach, "reach_counts": counts})
        if b.escape:
            out[-1]["escape"] = b.escape
    d["boundaries"] = out
    d["boundary_findings"] = [f.to_dict() for f in findings]
    for r in d["agents"]:
        r["boundaries"] = [b["id"] for b in out if r["agent"] in b["agents"]]


_TAG = {"yes": "reachable", "no": "not reachable", "unknown": "unknown"}


def _boundary_text(d: dict) -> list[str]:
    import textwrap
    out = ["", "Execution boundaries (read from files; nothing was started or built):"]
    if not d["boundaries"]:
        out.append("  (none found)")
    for b in d["boundaries"]:
        c = b["reach_counts"]
        out += ["", f"  {b['label']}" + (f" for {', '.join(b['agents'])}" if b["agents"] else
                                         " for any agent run in it" if b["type"] in ("devcontainer", "compose")
                                         else "")]
        for k in ("condition", "covers", "reads", "writes", "network"):
            if b[k]:
                out.append(fsutil.wrap_field("when" if k == "condition" else k, b[k], indent=4))
        for n in b["notes"]:
            out.append(fsutil.wrap_field("note", n, indent=4))
        total = sum(c.values())
        out.append(f"    inside it: {c['yes']} of {total} reachable, {c['no']} not reachable, {c['unknown']} unknown")
        for r in b["reach"]:
            if b["type"] == "claude-sandbox":
                if r.get("sandboxed_shell") != "hidden":
                    continue
                tag = "sandboxed Bash: hidden"
            elif r["inside"] == "no" or (r["inside"] == "yes" and b["type"] == "codex-sandbox"):
                continue
            else:
                tag = _TAG[r["inside"]]
            out.append(f"    {tag:<22} {r['lifetime']:<12} {r['kind']}: {r['name']}")
            out.append(fsutil.wrap_field("why", r["why"], indent=27))
    if d["boundary_findings"]:
        out += ["", "Mounts and variables that re-expose credentials (access.mount-exposes-credentials):"]
        for f in d["boundary_findings"]:
            out.append(f"  [{f['severity'].upper()}] {f['title']}")
            out.append(fsutil.wrap_field("at", f["location"], indent=4))
            out.append(fsutil.wrap_field("why", f["detail"], indent=4))
            out.append(fsutil.wrap_field("fix", f["remediation"], indent=4))
    out.append("")
    out.append(textwrap.fill("Static reading can't see: flags given on the command line (docker run -v, claude "
                             "--settings, codex --sandbox, sbx run <folder>), mounts and helpers an IDE injects, and "
                             "settings delivered by MDM or the claude.ai console.", 100, initial_indent="  ",
                             subsequent_indent="  "))
    return out


LIMITS = ["Keychain, Credential Manager and keyring contents aren't read: asca says when a tool keeps its login there.",
          "Effective permissions aren't checked (no network): what an AWS key, GitHub token or cloud login can actually "
          "do depends on its policies and scopes.",
          "An agent's sandbox may stop it reading some of these files; without one (or with full disk access) it "
          "reaches all of them.",
          "Names and file paths only: no values; JSON carries a sha256 tag per literal value for matching."]


def _dedupe(cs: list[Cred]) -> list[Cred]:
    seen, out = set(), []
    for c in cs:
        if c.key() not in seen:
            seen.add(c.key())
            out.append(c)
    return out


def _sorted(cs: list[Cred]) -> list[Cred]:
    return sorted(cs, key=lambda c: (ORDER[c.lifetime], c.kind, c.name))


def _counts(cs: list[Cred]) -> dict[str, int]:
    return {LONG: sum(c.lifetime == LONG for c in cs), SHORT: sum(c.lifetime == SHORT for c in cs),
            UNKNOWN: sum(c.lifetime == UNKNOWN for c in cs)}


def _cnt(d: dict) -> str:
    return f"{d[LONG]} long-lived, {d[SHORT]} short-lived, {d[UNKNOWN]} unknown"


def summary_line(r: dict) -> str:
    u = r["uses_counts"]
    used = sum(u.values())
    return (f"{r['agent']}: uses {used} credential(s) ({_cnt(u)}) through {r['mcp_servers']} MCP server(s); with file "
            f"access it can reach {r['reachable_total']} ({_cnt(r['reachable_counts'])})")


def _row(c: dict, width: int = 100) -> list[str]:
    head = f"  {c['lifetime']:<12} {c['kind']}: {c['name']}"
    lines = [head]
    tail = c["source"] + (f"; expires {c['expires']}" if c["expires"] else "") + (f"; {c['note']}" if c["note"] else "")
    lines.append(fsutil.wrap_field("at", tail, indent=15, width=width))
    return lines


def text(d: dict) -> str:
    out = ["asca access: what each agent on this machine can reach (names only, values are never read out)", ""]
    shared = d["any_process_as_you"]
    out.append(f"Any agent that can read files or run commands as you reaches these {len(shared)} "
               f"({_cnt(d['any_process_counts'])}):")
    for c in shared:
        out += _row(c)
    if not shared:
        out.append("  (none found)")
    for r in d["agents"]:
        out += ["", f"{r['agent']}" + (f" ({r['folder']})" if r["folder"] else "")
                + f": {r['mcp_servers']} MCP server(s), {r['mcp_servers_with_credentials']} with credentials"
                + (f", broad: {', '.join(r['mcp_servers_broad'])}" if r["mcp_servers_broad"] else "")]
        if not r["uses"]:
            out.append("  configured with no credentials asca can see")
        for c in r["uses"]:
            out += _row(c)
        for bid in r.get("boundaries", []):
            b = next(x for x in d["boundaries"] if x["id"] == bid)
            c = b["reach_counts"]
            out.append(f"  boundary: {b['label']}: inside it reaches {c['yes']} of {sum(c.values())}"
                       + (f" ({c['unknown']} unknown)" if c["unknown"] else ""))
    if not d["agents"]:
        out += ["", "No agents found in this home folder."]
    if "boundaries" in d:
        out += _boundary_text(d)
    if "key_custody" in d:
        from . import keycustody
        out += [""] + keycustody.text_lines(d["key_custody"], indent="")
    import textwrap
    out += ["", "Limits:"] + [textwrap.fill(x, 100, initial_indent="  - ", subsequent_indent="    ")
                              for x in d["limits"]]
    out += ["", "Summary:"] + [f"  {summary_line(r)}" for r in d["agents"]]
    return "\n".join(out) + "\n"


def markdown(d: dict) -> str:
    def table(rows):
        lines = ["| lifetime | kind | name | where | expires | note |", "|---|---|---|---|---|---|"]
        for c in rows:
            lines.append("| " + " | ".join(str(c[k]).replace("|", "\\|") for k in
                                            ("lifetime", "kind", "name", "source", "expires", "note")) + " |")
        return lines
    out = [f"# asca access ({d['generated']})", "", "Names and paths only; no credential values.", "",
           f"## Any agent that can read files or run commands as you ({_cnt(d['any_process_counts'])})", ""]
    out += table(d["any_process_as_you"]) if d["any_process_as_you"] else ["None found."]
    for r in d["agents"]:
        out += ["", f"## {r['agent']}", "", summary_line(r) + ".", ""]
        out += table(r["uses"]) if r["uses"] else ["Configured with no credentials asca can see."]
    if "boundaries" in d:
        out += ["", "## Execution boundaries", "", "Read from files; nothing was started or built."]
        for b in d["boundaries"]:
            c = b["reach_counts"]
            out += ["", f"### {b['label']}", "",
                    f"For {', '.join(b['agents']) or 'any agent run in it'}. Covers: {b['covers']}. Reads: {b['reads']}. "
                    f"Inside it: {c['yes']} reachable, {c['no']} not reachable, {c['unknown']} unknown.", "",
                    "| inside | lifetime | kind | name | where | why |", "|---|---|---|---|---|---|"]
            for r in b["reach"]:
                out.append("| " + " | ".join(str(x).replace("|", "\\|") for x in (
                    r.get("sandboxed_shell") and f"{r['inside']} (sandboxed Bash: {r['sandboxed_shell']})"
                    or r["inside"], r["lifetime"], r["kind"], r["name"], r["source"], r["why"])) + " |")
        if d["boundary_findings"]:
            out += ["", "## Mounts that re-expose credentials", ""]
            for f in d["boundary_findings"]:
                out += [f"- **{f['severity']}** {f['title']} (`{f['location']}`): {f['detail']} Fix: {f['remediation']}"]
    if "key_custody" in d:
        from . import keycustody
        out += [""] + keycustody.markdown(d["key_custody"])
    out += ["", "## Limits", ""] + [f"- {x}" for x in d["limits"]]
    return "\n".join(out) + "\n"


def main(argv: list[str]) -> int:
    from . import accessdrift as drift_mod, owners, report
    from .model import Severity
    ap = argparse.ArgumentParser(prog="asca access", description="Per agent, every credential it can reach: names, "
                                 "kinds, lifetimes and expiry dates (read-only, offline, never the values).")
    ap.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    ap.add_argument("--no-env", action="store_true", help="leave out credential-looking variables of this shell")
    ap.add_argument("--home-only", action="store_true", help="read only inside your home folder")
    ap.add_argument("--repos", type=Path, action="append", default=[], metavar="DIR",
                    help="also look for dev containers and project sandbox settings in DIR and the git repos under it "
                         "(repeatable; projects in ~/.claude.json and Codex's config are always read)")
    ap.add_argument("--no-sandbox-boundary", action="store_true",
                    help="don't read execution boundaries (dev containers, Claude Code / Codex sandbox settings, "
                         "Docker Sandboxes) or report access.mount-exposes-credentials")
    ap.add_argument("--state", nargs="?", const="", type=str, metavar="DIR",
                    help="compare with the previous run and save this one (names, kinds, paths, lifetimes, sha256 "
                         "tags; never values) in DIR (default $ASCA_STATE or ~/.local/state/asca); the first run "
                         "learns silently")
    ap.add_argument("--approved", type=Path, metavar="FILE",
                    help="owners file whose agents list allowed_credentials / allowed_kinds: anything else they "
                         "reach is access.unapproved-reach")
    ap.add_argument("--fail-on", default="high", help="with --state/--approved: exit 1 at this severity (default high)")
    ap.add_argument("--alert-on", default="medium", help="lowest severity that triggers a `change` alert")
    ap.add_argument("--telegram", choices=("never", "fail", "always", "change"), default="never",
                    help="send the drift findings to Telegram (`change` implies --state)")
    ap.add_argument("--telegram-chat")
    ap.add_argument("--env-file", type=Path, help="dotenv with TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID")
    ap.add_argument("--host-label", default=None)
    a = ap.parse_args(argv)
    fsutil.HOME_ONLY = bool(a.home_only)
    if a.state is None and a.telegram == "change":
        a.state = ""
    tracking = a.state is not None or a.approved is not None
    try:
        fail_on, alert_on = Severity.parse(a.fail_on), Severity.parse(a.alert_on)
        approved = drift_mod.load_approved(a.approved.expanduser()) if a.approved else None
    except (ValueError, owners.OwnersError) as exc:
        print(f"asca access: {exc}", file=sys.stderr)
        return 2
    if a.telegram != "never" and not tracking:
        a.state = ""
        tracking = True
    reach: dict = {}
    installs = risk = None
    if not a.no_sandbox_boundary:
        from . import sbx, sysbox
        installs = sbx.installed()
        risk = sysbox.boundary_risk(sysbox.state(Path.home()))    # SyncJack: is the container runtime holding?
    d = collect(Path.home(), include_env=not a.no_env, reach_out=reach, boundaries=not a.no_sandbox_boundary,
                repos=a.repos, sbx_installs=installs, runtime_risk=risk)
    if not tracking:
        sys.stdout.write(json.dumps(d, indent=1) + "\n" if a.format == "json" else
                         markdown(d) if a.format == "markdown" else text(d))
        return 0

    snap = drift_mod.snapshot(reach)
    state_dir = state_file = None
    prev, warning = None, ""
    try:
        if a.state is not None:
            state_dir = Path(a.state).expanduser() if a.state else drift_mod.default_state_dir()
            drift_mod.prepare_dir(state_dir)
            state_file = state_dir / drift_mod.STATE_FILE
            prev, warning = drift_mod.load_state(state_file)
    except drift_mod.StateError as exc:
        print(f"asca access: {exc}. Pass --state DIR with a folder you can write.", file=sys.stderr)
        return 2
    if warning:
        print(f"asca access: warning: {warning}", file=sys.stderr)
    first_run = state_file is not None and prev is None
    findings = []
    if prev is not None:
        findings += drift_mod.diff(prev["agents"], snap)
    if approved is not None:
        findings += drift_mod.unapproved(approved, snap, a.approved)
    failed = any(f.severity >= fail_on and f.severity > Severity.INFO for f in findings)
    drift = {"state": str(state_file) if state_file else "", "first_run": first_run, "warning": warning,
             "tracked": sum(len(v) for v in snap.values()), "agents": len(snap),
             "result": "FAIL" if failed else "PASS", "findings": [f.to_dict() for f in findings]}
    d["drift"] = drift
    view = dict(drift, _findings=findings)
    if a.format == "json":
        sys.stdout.write(json.dumps(d, indent=1) + "\n")
    elif a.format == "markdown":
        sys.stdout.write(markdown(d) + drift_mod.markdown(view))
    else:
        sys.stdout.write(text(d) + drift_mod.text(view))

    prev_alerted = set(prev.get("alerted", [])) if prev else set()
    alertable = {f.fingerprint for f in findings if f.severity >= alert_on}
    send = (a.telegram == "always" or (a.telegram == "fail" and failed)
            or (a.telegram == "change" and bool(alertable - prev_alerted)))
    if send:
        import socket
        token, chat = report.resolve_telegram(a.telegram_chat, a.env_file)
        if not token or not chat:
            print("asca access: telegram: missing bot token or chat id", file=sys.stderr)
            return 2
        ok, desc = report.send_telegram(drift_mod.telegram(findings, host=a.host_label or socket.gethostname(),
                                                           alert_on=alert_on, custody=d.get("key_custody")),
                                        token=token, chat_id=chat)
        print(f"asca access: telegram: {desc}", file=sys.stderr)
        if not ok:
            return 2   # state not saved: the same changes alert again next run
    if state_file is not None:
        try:
            drift_mod.save_state(state_file, snap, alertable, d["generated"])
        except drift_mod.StateError as exc:
            print(f"asca access: {exc}. Pass --state DIR with a folder you can write.", file=sys.stderr)
            return 2
    return 1 if failed else 0
