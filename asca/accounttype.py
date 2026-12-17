"""Which account each coding agent is signed in with (``agent.account-type``): company or personal.

Data-retention and training terms differ between a company plan and a personal one, and nothing on the screen says
which one an agent is using. This reads the non-secret account fields the agents themselves store and reports, per
agent, ``org`` / ``personal`` / ``unknown`` plus the email **domain** only. Full addresses, names, user ids and tokens
are never output; JWTs are decoded in memory without verifying them, and only the claims below are looked at.

| Agent | File (read-only) | Fields used | Source |
|---|---|---|---|
| Claude Code | ``~/.claude.json`` (``$CLAUDE_CONFIG_DIR/.claude.json``; a legacy ``.claude/.config.json`` wins) | ``oauthAccount.emailAddress``, ``oauthAccount.organizationType`` | cli.js 2.1.112; public sample in ccstatusline#504 |
| Claude Code | ``~/.claude/.credentials.json`` (Linux/Windows) | ``claudeAiOauth.subscriptionType`` (team/enterprise/pro/max) | cli.js 2.1.112 |
| Codex CLI | ``$CODEX_HOME/auth.json`` | ``auth_mode``; ``tokens.id_token`` claims ``email`` / ``https://api.openai.com/profile.email``, ``https://api.openai.com/auth.chatgpt_plan_type`` | codex rust-v0.178.0 token_data.rs, protocol auth.rs |
| Gemini CLI | ``~/.gemini/google_accounts.json`` (``$GEMINI_CLI_HOME``; ``~/.cache/.gemini`` under the macOS sandbox) | ``active`` | gemini-cli v0.74.0 userAccountManager.ts, storage.ts |
| GitHub CLI | ``hosts.yml`` (``GH_CONFIG_DIR`` ...) | host names (a host other than github.com = GitHub Enterprise) | cli/cli v2.107.0, go-gh |
| GitHub Copilot (language server) | ``~/.config/github-copilot/auth.db`` ``oauth_tokens.auth_authority``; legacy ``apps.json`` / ``hosts.json`` keys | host names | @github/copilot-language-server 1.580.4 |
| OpenCode | ``~/.local/share/opencode/auth.json`` (``$XDG_DATA_HOME``) | ``github-copilot`` entry, ``enterpriseUrl`` | opencode v2.5.1 legacy-credential migration, github-copilot plugin |
| Hermes Agent | ``$HERMES_HOME/auth.json`` | ``providers.openai-codex.tokens.access_token`` claims (same names as Codex) | Hermes auth.py, credential_pool.py |

Verdict: a plan field beats the domain (Claude team/enterprise or a ChatGPT workspace plan = org; Claude Pro/Max or
ChatGPT Free/Plus/Pro = personal). Without one, a domain equal to (or under) ``--org-domain`` = org, a consumer mail
domain (gmail.com, outlook.com ...) = personal, anything else = unknown. A GitHub Enterprise host = org.
Severity: info, or low for a personal account when ``--org-domain`` says this is a company machine.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from . import fsutil, yamlmini
from .model import Finding, Severity

RULE = "agent.account-type"
ORG, PERSONAL, UNKNOWN = "org", "personal", "unknown"
MAX_FILE = 2 * 1024 * 1024
MAX_CLAUDE_JSON = 64 * 1024 * 1024          # ~/.claude.json also keeps per-project history and grows large

# consumer mail providers: an account on one of these is a personal account
CONSUMER = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.co.uk", "hotmail.fr", "live.com",
    "msn.com", "icloud.com", "me.com", "mac.com", "yahoo.com", "yahoo.co.uk", "yahoo.fr", "ymail.com",
    "proton.me", "protonmail.com", "pm.me", "aol.com", "gmx.com", "gmx.de", "gmx.net", "web.de", "mail.com",
    "zoho.com", "yandex.com", "yandex.ru", "mail.ru", "qq.com", "163.com", "126.com", "fastmail.com", "hey.com",
    "tutanota.com", "tuta.io",
})
# Claude: oauthAccount.organizationType and claudeAiOauth.subscriptionType (cli.js maps one to the other)
CLAUDE_PLANS = {"claude_team": (ORG, "Claude Team"), "claude_enterprise": (ORG, "Claude Enterprise"),
                "claude_max": (PERSONAL, "Claude Max"), "claude_pro": (PERSONAL, "Claude Pro"),
                "team": (ORG, "Claude Team"), "enterprise": (ORG, "Claude Enterprise"),
                "max": (PERSONAL, "Claude Max"), "pro": (PERSONAL, "Claude Pro")}
# ChatGPT plans, from codex-rs/protocol/src/auth.rs (KnownPlan, is_workspace_account)
CHATGPT_ORG = frozenset({"team", "self_serve_business_prolite", "self_serve_business_usage_based", "business",
                         "ent26", "hc_consumption", "law", "finserv", "enterprise_cbp_automation",
                         "enterprise_cbp_usage_based", "enterprise", "hc", "edu", "education", "edu_plus", "edu_pro",
                         "sci", "sci_plus"})
CHATGPT_PERSONAL = frozenset({"free", "go", "plus", "pro", "prolite", "promax"})
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


@dataclass
class Account:
    agent: str
    location: str
    domain: str = ""            # email domain, or the GitHub host for GitHub logins
    plan: str = ""              # readable plan name when the file has one
    plan_verdict: str = ""      # ORG / PERSONAL from the plan field, "" when none
    host: str = ""              # GitHub host (gh, Copilot, OpenCode) instead of an email domain
    note: str = ""              # why there's no domain (API key login ...)


# ------------------------------------------------------------------ small readers (never raise)
def _read_json(p: Path, cap: int = MAX_FILE):
    try:
        if not fsutil.is_file(p) or p.stat().st_size > cap:
            return None
        return json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError):
        return None


def domain_of(email) -> str:
    """The domain part of an email address, lower-cased, or "" when it doesn't look like one."""
    if not isinstance(email, str) or "@" not in email:
        return ""
    d = email.strip().rsplit("@", 1)[1].strip().strip(".").lower()
    return d if _DOMAIN.match(d) else ""


def host_of(value) -> str:
    """A host name from ``ghe.example.com``, ``https://ghe.example.com/``, ``host:8443``."""
    if not isinstance(value, str):
        return ""
    h = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value.strip().lower())
    h = h.split("/", 1)[0].split("@")[-1].rsplit(":", 1)[0].strip(".")
    return h if _DOMAIN.match(h) or h == "localhost" else ""


def jwt_claims(token) -> dict:
    """Payload of a JWT, decoded without verifying it. The token itself is never kept or returned."""
    if not isinstance(token, str) or token.count(".") != 2:
        return {}
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, TypeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _chatgpt(claims: dict) -> tuple[str, str, str]:
    """(domain, plan, plan_verdict) from OpenAI token claims, as codex-rs parse_chatgpt_jwt_claims reads them."""
    prof = claims.get("https://api.openai.com/profile")
    email = claims.get("email") or (prof.get("email") if isinstance(prof, dict) else None)
    auth = claims.get("https://api.openai.com/auth")
    plan = auth.get("chatgpt_plan_type") if isinstance(auth, dict) else None
    plan = plan.strip().lower() if isinstance(plan, str) else ""
    verdict = ORG if plan in CHATGPT_ORG else PERSONAL if plan in CHATGPT_PERSONAL else ""
    shown = f"ChatGPT {plan}" if verdict else (f"ChatGPT plan {plan[:40]!r}" if plan else "")
    return domain_of(email), shown, verdict


# ------------------------------------------------------------------ per agent
def _env_path(env: dict, var: str, default: Path) -> Path:
    return Path(env[var]).expanduser() if env.get(var) else default


def _claude(home: Path, env: dict) -> list[Account]:
    cfg_dir = _env_path(env, "CLAUDE_CONFIG_DIR", home / ".claude")
    legacy = cfg_dir / ".config.json"
    cfg = legacy if fsutil.is_file(legacy) else \
        (Path(env["CLAUDE_CONFIG_DIR"]).expanduser() if env.get("CLAUDE_CONFIG_DIR") else home) / ".claude.json"
    from .access import agent_specs                          # same token-store path `asca access` lists
    creds_path = agent_specs(home, env)["Claude Code"].stores[0][0]
    doc = _read_json(cfg, MAX_CLAUDE_JSON)
    acct = doc.get("oauthAccount") if isinstance(doc, dict) else None
    acct = acct if isinstance(acct, dict) else {}
    creds = _read_json(creds_path)
    oauth = creds.get("claudeAiOauth") if isinstance(creds, dict) else None
    sub = oauth.get("subscriptionType") if isinstance(oauth, dict) else None
    if not acct.get("emailAddress") and not isinstance(oauth, dict):
        return []                                   # not signed in with a Claude account (API key, Bedrock, Vertex)
    a = Account("Claude Code", str(cfg if acct else creds_path), domain=domain_of(acct.get("emailAddress")))
    for raw in (acct.get("organizationType"), sub):           # the account profile first, then the token store
        if isinstance(raw, str) and raw.strip().lower() in CLAUDE_PLANS:
            a.plan_verdict, a.plan = CLAUDE_PLANS[raw.strip().lower()]
            break
    if not a.domain and not acct:
        a.note = "the account email lives in ~/.claude.json, which has no oauthAccount"
    return [a]


def _codex(home: Path, env: dict) -> list[Account]:
    from .access import agent_specs
    p = agent_specs(home, env)["Codex CLI"].stores[0][0]
    doc = _read_json(p)
    if not isinstance(doc, dict):
        return []
    mode = doc.get("auth_mode") if isinstance(doc.get("auth_mode"), str) else ""
    tokens = doc.get("tokens") if isinstance(doc.get("tokens"), dict) else {}
    a = Account("Codex CLI", str(p))
    if tokens.get("id_token"):
        a.domain, a.plan, a.plan_verdict = _chatgpt(jwt_claims(tokens.get("id_token")))
        if not a.domain and not a.plan:
            a.note = "its id_token couldn't be decoded"
    elif doc.get("OPENAI_API_KEY") or mode.lower() == "apikey":
        a.note = "it's signed in with an API key, which carries no account email"
    elif mode:
        a.note = f"auth_mode {mode[:30]!r} stores no account email"
    else:
        return []
    return [a]


def _gemini(home: Path, env: dict) -> list[Account]:
    root = Path(env["GEMINI_CLI_HOME"]).expanduser() if env.get("GEMINI_CLI_HOME") else home
    out = []
    for p in (root / ".gemini" / "google_accounts.json", root / ".cache" / ".gemini" / "google_accounts.json"):
        doc = _read_json(p)
        if isinstance(doc, dict) and isinstance(doc.get("active"), str) and doc["active"].strip():
            out.append(Account("Gemini CLI", str(p), domain=domain_of(doc["active"]),
                               note="" if domain_of(doc["active"]) else "the active account isn't an email address"))
    return out


def _github_hosts(agent: str, location: str, hosts: list[str]) -> list[Account]:
    out = []
    for h in sorted(set(hosts), key=lambda s: (s.lower(), s)):
        if h == "github.com":
            out.append(Account(agent, location, host=h, note="github.com logins aren't tied to an organisation"))
        else:
            out.append(Account(agent, location, host=h, plan="GitHub Enterprise host", plan_verdict=ORG))
    return out


def _gh(home: Path, env: dict) -> list[Account]:
    from .ghtoken import _gh_config_dirs                      # same lookup `asca access` uses
    out = []
    for d in _gh_config_dirs(home, env):
        p = d / "hosts.yml"
        try:
            if not fsutil.is_file(p) or p.stat().st_size > MAX_FILE:
                continue
            doc = yamlmini.load(p.read_text(encoding="utf-8-sig", errors="replace")) or {}
        except (OSError, ValueError):
            continue
        hosts = [host_of(k) for k, v in doc.items() if isinstance(v, dict)] if isinstance(doc, dict) else []
        out += _github_hosts("GitHub CLI", str(p), [h for h in hosts if h])
    return out


def _copilot_dirs(home: Path, env: dict) -> list[Path]:
    out = []
    xdg = env.get("XDG_CONFIG_HOME")
    if xdg and os.path.isabs(xdg):
        out.append(Path(xdg) / "github-copilot")
    for d in (home / ".config" / "github-copilot", home / "AppData" / "Local" / "github-copilot"):
        if d not in out:
            out.append(d)
    return out


def _copilot_db_hosts(db: Path) -> list[str]:
    for q in ("?mode=ro", "?mode=ro&immutable=1"):
        try:
            con = sqlite3.connect(f"file:{db.as_posix()}{q}", uri=True, timeout=1.0)
            try:
                cols = {r[1] for r in con.execute("PRAGMA table_info(oauth_tokens)")}
                if "auth_authority" not in cols:
                    return []
                return [str(r[0]) for r in con.execute("SELECT DISTINCT auth_authority FROM oauth_tokens LIMIT 50")]
            finally:
                con.close()
        except sqlite3.Error:
            continue
    return []


def _copilot(home: Path, env: dict) -> list[Account]:
    out = []
    for d in _copilot_dirs(home, env):
        db = d / "auth.db"
        if fsutil.is_file(db):
            hosts = [host_of(h) for h in _copilot_db_hosts(db)]
            out += _github_hosts("GitHub Copilot", str(db), [h for h in hosts if h])
        for name, split in (("apps.json", True), ("hosts.json", False)):
            doc = _read_json(d / name)
            if not isinstance(doc, dict):
                continue
            hosts = []
            for k, v in doc.items():
                auth = v.get("authAuthority") if isinstance(v, dict) else None
                key = k.rsplit(":", 1)[0] if split and ":" in k else k
                hosts.append(host_of(auth) or host_of(key))
            out += _github_hosts("GitHub Copilot", str(d / name), [h for h in hosts if h])
    return out


def _opencode(home: Path, env: dict) -> list[Account]:
    from .access import agent_specs
    p = agent_specs(home, env)["OpenCode"].stores[0][0]
    doc = _read_json(p)
    if not isinstance(doc, dict):
        return []
    hosts = []
    for k, v in doc.items():
        if not isinstance(v, dict) or v.get("type") != "oauth":
            continue
        ent = host_of(v.get("enterpriseUrl"))
        if ent:
            hosts.append(ent)
        elif str(k).startswith("github-copilot"):
            hosts.append("github.com")
    return _github_hosts("OpenCode", str(p), hosts)


def _hermes(home: Path, env: dict, hermes_home: Path | None) -> list[Account]:
    if hermes_home is None:                                   # --no-hermes, or no Hermes home on this machine
        return []
    p = Path(hermes_home) / "auth.json"
    doc = _read_json(p)
    prov = doc.get("providers") if isinstance(doc, dict) else None
    codex = prov.get("openai-codex") if isinstance(prov, dict) else None
    tokens = codex.get("tokens") if isinstance(codex, dict) else None
    if not isinstance(tokens, dict) or not tokens.get("access_token"):
        return []
    a = Account("Hermes Agent (OpenAI Codex login)", str(p))
    a.domain, a.plan, a.plan_verdict = _chatgpt(jwt_claims(tokens.get("access_token")))
    if not a.domain and not a.plan:
        a.note = "its access token couldn't be decoded"
    return [a]


def collect(home: Path, hermes_home: Path | None = None, *, env: dict | None = None) -> list[Account]:
    env = dict(os.environ) if env is None else env
    out: list[Account] = []
    for fn in (_claude, _codex, _gemini, _gh, _copilot, _opencode):
        try:
            out += fn(home, env)
        except (OSError, ValueError, RecursionError):
            continue
    try:
        out += _hermes(home, env, hermes_home)
    except (OSError, ValueError):
        pass
    return out


# ------------------------------------------------------------------ verdict + findings
def parse_org_domains(values) -> list[str]:
    """``--org-domain`` values (repeatable, comma lists, ``@corp.com`` or ``*.corp.com``) -> domains.
    Raises ValueError for anything that isn't a domain name."""
    out: list[str] = []
    for v in values or []:
        for part in str(v).split(","):
            d = part.strip().lower().lstrip("@").removeprefix("*.").strip(".")
            if not d:
                continue
            if not _DOMAIN.match(d):
                raise ValueError(f"--org-domain {part.strip()!r} isn't a domain name (e.g. example.com)")
            if d not in out:
                out.append(d)
    return out


def _matches(domain: str, org_domains: list[str]) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in org_domains)


def verdict(a: Account, org_domains: list[str]) -> tuple[str, str]:
    """(org/personal/unknown, the reason in words)."""
    name = a.domain or a.host
    if a.plan_verdict:
        return a.plan_verdict, f"plan: {a.plan}"
    if a.domain and _matches(a.domain, org_domains):
        return ORG, f"{a.domain} is your --org-domain"
    if a.domain in CONSUMER:
        return PERSONAL, f"{a.domain} is a consumer mail provider"
    if a.domain:
        return UNKNOWN, (f"{a.domain} isn't a consumer mail domain or your --org-domain" if org_domains else
                         f"{a.domain} isn't a consumer mail domain; pass --org-domain to compare it")
    return UNKNOWN, a.note or (f"{name}: no account email stored" if name else "no account email stored")


_WORDS = {ORG: "a company account", PERSONAL: "a personal account", UNKNOWN: "an account asca can't classify"}


def audit(home: Path, hermes_home: Path | None, stats: dict, *, env: dict | None = None,
          org_domains=()) -> list[Finding]:
    org = list(org_domains or [])
    out: list[Finding] = []
    counts = {ORG: 0, PERSONAL: 0, UNKNOWN: 0}
    for a in collect(home, hermes_home, env=env):
        v, why = verdict(a, org)
        counts[v] += 1
        shown = a.domain or a.host
        sev = Severity.LOW if v == PERSONAL and org else Severity.INFO
        extra = ""
        if v == ORG and org and a.domain and not _matches(a.domain, org):
            extra = f" The email domain ({a.domain}) isn't your --org-domain ({', '.join(org)}): check it's your company's workspace."
        if v == PERSONAL and a.domain and _matches(a.domain, org):
            extra = " The email is at your --org-domain, but the plan is a personal one."
        if v == PERSONAL:
            fix = ("If company work runs in this agent, sign it in with the company account (log out in the agent, "
                   "then log in again with the work login), or move the work to a machine that is. Personal plans "
                   "run under the consumer terms (data retention, training settings), not your company's agreement.")
        elif v == ORG:
            fix = "Nothing to do if this is the workspace you expect; it's listed so an audit can confirm it."
        else:
            fix = ("Check in the agent which account it uses" +
                   ("." if org else "; with --org-domain your company's domain counts as a company account."))
        out.append(Finding(
            rule=RULE, category="agent-config", severity=sev,
            title=f"{a.agent} is signed in with {_WORDS[v]}" + (f" ({shown})" if shown else ""),
            location=a.location, subject=f"{a.agent}:{v}:{shown or '-'}",
            detail=(f"Verdict {v.upper()}: {why}." + extra + " Only the domain is shown; the full address, names and "
                    "tokens aren't read out (tokens are decoded in memory for their claims only)."),
            remediation=fix))
    out.sort(key=lambda f: (f.subject.lower(), f.location))
    stats["agent_accounts"] = len(out)
    stats["agent_accounts_personal"] = counts[PERSONAL]
    return out
