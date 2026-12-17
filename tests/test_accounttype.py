"""agent.account-type: company or personal login per agent, email domain only, never tokens or full addresses."""
import base64
import json
import sqlite3

import pytest

from asca import accounttype, fsutil
from asca.model import Severity

LOCAL = "jane.q.dev"                 # local part: must never appear in output


def _w(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def _b64(d) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def _jwt(claims) -> str:
    return _b64({"alg": "RS256", "typ": "JWT"}) + "." + _b64(claims) + ".c2lnbmF0dXJlLW5vdC1jaGVja2Vk"


def _email(domain):
    return LOCAL + "@" + domain


def _run(home, hermes=None, env=None, org=()):
    stats = {}
    fs = accounttype.audit(home, hermes, stats, env=env or {}, org_domains=list(org))
    return fs, stats


def _no_leak(fs, *secrets):
    blob = json.dumps([f.to_dict() for f in fs])
    assert LOCAL not in blob
    for s in secrets:
        assert s not in blob


def _one(fs):
    assert len(fs) == 1, [f.title for f in fs]
    return fs[0]


# ------------------------------------------------------------------ Claude Code
def test_claude_gmail_is_personal_info_then_low_with_org_domain(tmp_path):
    _w(tmp_path / ".claude.json", {"oauthAccount": {"emailAddress": _email("gmail.com"), "organizationName": "x"}})
    f = _one(_run(tmp_path)[0])
    assert (f.severity, f.rule) == (Severity.INFO, "agent.account-type")
    assert f.title == "Claude Code is signed in with a personal account (gmail.com)"
    assert f.location.replace("\\", "/").endswith("/.claude.json")
    fs, stats = _run(tmp_path, org=["corp.example.com"])
    assert _one(fs).severity == Severity.LOW and stats == {"agent_accounts": 1, "agent_accounts_personal": 1}
    _no_leak(fs, "organizationName")


def test_claude_plan_beats_domain(tmp_path):
    _w(tmp_path / ".claude.json", {"oauthAccount": {"emailAddress": _email("gmail.com"),
                                                    "organizationType": "claude_team"}})
    f = _one(_run(tmp_path, org=["corp.example.com"])[0])
    assert f.severity == Severity.INFO and "company account (gmail.com)" in f.title
    assert "plan: Claude Team" in f.detail and "isn't your --org-domain" in f.detail


def test_claude_subscription_type_from_credentials(tmp_path):
    tok = "sk-ant-oat01-" + "Q" * 40
    _w(tmp_path / ".claude.json", {"oauthAccount": {"emailAddress": _email("corp.example.com")}})
    _w(tmp_path / ".claude" / ".credentials.json",
       {"claudeAiOauth": {"accessToken": tok, "refreshToken": tok + "r", "subscriptionType": "pro"}})
    fs, _ = _run(tmp_path, org=["example.com"])
    f = _one(fs)
    assert f.severity == Severity.LOW and "personal account (corp.example.com)" in f.title
    assert "plan: Claude Pro" in f.detail and "the plan is a personal one" in f.detail
    _no_leak(fs, tok, "sk-ant")


def test_claude_org_domain_without_plan(tmp_path):
    _w(tmp_path / ".claude.json", {"oauthAccount": {"emailAddress": _email("Eng.Corp.Example.COM")}})
    f = _one(_run(tmp_path, org=["corp.example.com"])[0])
    assert "company account (eng.corp.example.com)" in f.title and f.severity == Severity.INFO
    f = _one(_run(tmp_path)[0])
    assert "can't classify" in f.title and "pass --org-domain" in f.detail


def test_claude_not_signed_in_reports_nothing(tmp_path):
    _w(tmp_path / ".claude.json", {"firstStartTime": "x", "oauthAccount": None, "projects": {}})
    assert _run(tmp_path)[0] == []


def test_claude_config_dir_and_legacy_config(tmp_path):
    cfg = tmp_path / "cfg"
    _w(cfg / ".claude.json", {"oauthAccount": {"emailAddress": _email("outlook.com")}})
    _w(tmp_path / "home" / ".claude.json", {"oauthAccount": {"emailAddress": _email("corp.example.com")}})
    f = _one(_run(tmp_path / "home", env={"CLAUDE_CONFIG_DIR": str(cfg)})[0])
    assert "(outlook.com)" in f.title
    _w(cfg / ".config.json", {"oauthAccount": {"emailAddress": _email("icloud.com")}})   # legacy file wins
    assert "(icloud.com)" in _one(_run(tmp_path / "home", env={"CLAUDE_CONFIG_DIR": str(cfg)})[0]).title


def test_claude_credentials_only(tmp_path):
    _w(tmp_path / ".claude" / ".credentials.json", {"claudeAiOauth": {"accessToken": "x", "subscriptionType": "enterprise"}})
    f = _one(_run(tmp_path)[0])
    assert f.title == "Claude Code is signed in with a company account" and "Claude Enterprise" in f.detail


# ------------------------------------------------------------------ Codex CLI
@pytest.mark.parametrize("plan,verdict", [("team", "company"), ("business", "company"), ("enterprise", "company"),
                                          ("edu", "company"), ("plus", "personal"), ("free", "personal"),
                                          ("pro", "personal")])
def test_codex_plan(tmp_path, plan, verdict):
    tok = _jwt({"email": _email("corp.example.com"), "https://api.openai.com/auth": {"chatgpt_plan_type": plan}})
    _w(tmp_path / ".codex" / "auth.json", {"auth_mode": "chatgpt", "tokens": {
        "id_token": tok, "access_token": tok, "refresh_token": "rt-secret-value", "account_id": "acct-1"}})
    fs, _ = _run(tmp_path)
    f = _one(fs)
    assert f.title == f"Codex CLI is signed in with a {verdict} account (corp.example.com)"
    assert f"ChatGPT {plan}" in f.detail
    _no_leak(fs, tok, tok.split(".")[1], "rt-secret-value", "acct-1")


def test_codex_profile_claim_email_and_codex_home(tmp_path):
    tok = _jwt({"https://api.openai.com/profile": {"email": _email("hotmail.com")}})
    _w(tmp_path / "ch" / "auth.json", {"tokens": {"id_token": tok, "access_token": "a", "refresh_token": "r"}})
    f = _one(_run(tmp_path / "home", env={"CODEX_HOME": str(tmp_path / "ch")})[0])
    assert f.title == "Codex CLI is signed in with a personal account (hotmail.com)"


def test_codex_api_key_and_bad_token(tmp_path):
    _w(tmp_path / ".codex" / "auth.json", {"auth_mode": "apikey", "OPENAI_API_KEY": "sk-proj-" + "z" * 40})
    f = _one(_run(tmp_path)[0])
    assert "can't classify" in f.title and "API key" in f.detail
    _w(tmp_path / ".codex" / "auth.json", {"tokens": {"id_token": "not.a.jwt!", "access_token": "a"}})
    assert "couldn't be decoded" in _one(_run(tmp_path)[0]).detail


# ------------------------------------------------------------------ Gemini CLI
def test_gemini_active_account(tmp_path):
    _w(tmp_path / ".gemini" / "google_accounts.json", {"active": _email("gmail.com"), "old": [_email("x.com")]})
    assert "personal account (gmail.com)" in _one(_run(tmp_path)[0]).title
    _w(tmp_path / ".gemini" / "google_accounts.json", {"active": _email("corp.example.com"), "old": []})
    assert "company account (corp.example.com)" in _one(_run(tmp_path, org=["corp.example.com"])[0]).title
    _w(tmp_path / ".gemini" / "google_accounts.json", {"active": None, "old": [_email("gmail.com")]})
    assert _run(tmp_path)[0] == []


def test_gemini_cli_home_and_sandbox_dir(tmp_path):
    _w(tmp_path / "g" / ".gemini" / "google_accounts.json", {"active": _email("proton.me")})
    _w(tmp_path / "g" / ".cache" / ".gemini" / "google_accounts.json", {"active": _email("yahoo.com")})
    fs, _ = _run(tmp_path / "home", env={"GEMINI_CLI_HOME": str(tmp_path / "g")})
    assert sorted(f.title.rsplit("(", 1)[1] for f in fs) == ["proton.me)", "yahoo.com)"]


# ------------------------------------------------------------------ GitHub logins (gh, Copilot, OpenCode)
def test_gh_hosts(tmp_path):
    _w(tmp_path / ".config" / "gh" / "hosts.yml",
       "github.com:\n    user: octo\n    git_protocol: https\n    users:\n        octo:\n"
       "ghe.corp.example.com:\n    user: me\n    oauth_token: gho_" + "a" * 36 + "\n")
    fs, _ = _run(tmp_path)
    assert [f.title for f in fs] == ["GitHub CLI is signed in with a company account (ghe.corp.example.com)",
                                     "GitHub CLI is signed in with an account asca can't classify (github.com)"]
    assert "GitHub Enterprise host" in fs[0].detail
    _no_leak(fs, "octo", "gho_")


def test_copilot_auth_db_and_legacy_files(tmp_path):
    d = tmp_path / ".config" / "github-copilot"
    d.mkdir(parents=True)
    con = sqlite3.connect(d / "auth.db")
    con.execute("CREATE TABLE oauth_tokens (token_id INTEGER PRIMARY KEY, auth_authority TEXT NOT NULL, "
                "oauth_client_id TEXT, user_login TEXT, scopes TEXT, token_ciphertext BLOB)")
    con.execute("INSERT INTO oauth_tokens (auth_authority, oauth_client_id, user_login, scopes, token_ciphertext) "
                "VALUES ('octo-corp.ghe.com', 'Iv1', 'someone', '', x'00')")
    con.commit()
    con.close()
    _w(d / "apps.json", {"github.com:Iv1.b507a08c87ecfe98": {"user": "someone", "oauth_token": "ghu_" + "b" * 36}})
    fs, _ = _run(tmp_path)
    assert sorted(f.title for f in fs) == [
        "GitHub Copilot is signed in with a company account (octo-corp.ghe.com)",
        "GitHub Copilot is signed in with an account asca can't classify (github.com)"]
    _no_leak(fs, "someone", "ghu_")


def test_opencode_enterprise_url(tmp_path):
    _w(tmp_path / ".local" / "share" / "opencode" / "auth.json", {
        "github-copilot": {"type": "oauth", "refresh": "r1", "access": "a1", "expires": 0,
                           "enterpriseUrl": "https://GHE.Corp.Example.com/"},
        "anthropic": {"type": "api", "key": "sk-ant-api03-" + "c" * 40}})
    fs, _ = _run(tmp_path)
    assert _one(fs).title == "OpenCode is signed in with a company account (ghe.corp.example.com)"
    _no_leak(fs, "sk-ant", "r1")


# ------------------------------------------------------------------ Hermes
def test_hermes_codex_login(tmp_path):
    tok = _jwt({"https://api.openai.com/profile": {"email": _email("gmail.com")},
                "https://api.openai.com/auth": {"chatgpt_plan_type": "plus"}})
    hermes = tmp_path / "hermes"
    _w(hermes / "auth.json", {"providers": {"openai-codex": {"tokens": {"access_token": tok, "refresh_token": "r"}},
                                            "nous": {"account_tier": "x", "org_id": "o"}}})
    fs, _ = _run(tmp_path / "home", hermes=hermes, org=["corp.example.com"])
    f = _one(fs)
    assert f.title == "Hermes Agent (OpenAI Codex login) is signed in with a personal account (gmail.com)"
    assert f.severity == Severity.LOW
    _no_leak(fs, tok)
    assert _run(tmp_path / "home", hermes=None)[0] == []


# ------------------------------------------------------------------ robustness + options
def test_malformed_files_never_crash(tmp_path):
    _w(tmp_path / ".claude.json", "{not json")
    _w(tmp_path / ".codex" / "auth.json", [1, 2])
    _w(tmp_path / ".gemini" / "google_accounts.json", {"active": 5})
    _w(tmp_path / ".config" / "gh" / "hosts.yml", ":\n  - [")
    _w(tmp_path / ".config" / "github-copilot" / "auth.db", "not a database")
    _w(tmp_path / ".local" / "share" / "opencode" / "auth.json", {"x": "y"})
    assert _run(tmp_path)[0] == []


def test_domain_helpers():
    assert accounttype.domain_of(_email("Sub.Example.co.uk.")) == "sub.example.co.uk"
    assert accounttype.domain_of("no-at-sign") == "" and accounttype.domain_of(_email("bad domain")) == ""
    assert accounttype.host_of("https://ghe.example.com:8443/path") == "ghe.example.com"
    assert accounttype.jwt_claims("a.b") == {} and accounttype.jwt_claims(None) == {}


def test_parse_org_domains():
    assert accounttype.parse_org_domains(["corp.example.com, @Other.Example.org", "*.third.example.net",
                                          "corp.example.com"]) == \
        ["corp.example.com", "other.example.org", "third.example.net"]
    with pytest.raises(ValueError):
        accounttype.parse_org_domains(["not a domain"])
    with pytest.raises(ValueError):
        accounttype.parse_org_domains(["localhost"])


# ------------------------------------------------------------------ CLI
def _cli_home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    _w(home / ".claude.json", {"oauthAccount": {"emailAddress": _email("gmail.com")}})
    return home


def _findings(path):
    return [f for f in json.loads(path.read_text(encoding="utf-8"))["findings"] if f["rule"] == "agent.account-type"]


def test_cli_org_domain_and_switch(tmp_path, monkeypatch, capsys):
    from asca import cli
    _cli_home(tmp_path, monkeypatch)
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--format", "json", "-o", str(out)])
    fs = _findings(out)
    assert [(f["severity"], f["title"]) for f in fs] == [
        ("info", "Claude Code is signed in with a personal account (gmail.com)")]
    assert json.loads(out.read_text(encoding="utf-8"))["stats"]["agent_accounts_personal"] == 1
    cli.run(["--home-only", "--org-domain", "corp.example.com,other.example.org", "--format", "json", "-o", str(out)])
    assert [f["severity"] for f in _findings(out)] == ["low"]
    cli.run(["--home-only", "--no-agent-account", "--format", "json", "-o", str(out)])
    assert _findings(out) == []
    assert LOCAL not in out.read_text(encoding="utf-8")


def test_cli_bad_org_domain_exits_2(tmp_path, monkeypatch, capsys):
    from asca import cli
    _cli_home(tmp_path, monkeypatch)
    assert cli.run(["--home-only", "--org-domain", "not a domain", "--format", "json",
                    "-o", str(tmp_path / "r.json")]) == 2
    assert "isn't a domain name" in capsys.readouterr().err
