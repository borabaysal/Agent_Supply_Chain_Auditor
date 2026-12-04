"""feat-agent-access-map: `asca access`, per agent every credential it can reach (names only, offline)."""
import base64
import json
import os
import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asca import access, cli, fsutil

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def rnd(prefix: str, n: int, seed: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    """Fake credential made at run time, so the repo holds no key-shaped strings."""
    r = random.Random(seed)
    return prefix + "".join(r.choice(alphabet) for _ in range(n))


def jwt(exp: datetime) -> str:
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'none'})}.{b64({'exp': int(exp.timestamp())})}." + rnd("", 20, 9)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)            # no /etc reads on the test machine
    h = tmp_path / "home"
    h.mkdir()
    return h


def write(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def plant(h: Path) -> dict:
    """A home with one credential of each kind. Returns the planted values (must never appear in output)."""
    v = {
        "akia": rnd("AKIA", 16, 1, string.ascii_uppercase + string.digits),
        "asia": rnd("ASIA", 16, 2, string.ascii_uppercase + string.digits),
        "aws_secret": rnd("", 40, 3), "gho": rnd("gho_", 36, 4), "npm": rnd("npm_", 36, 5),
        "pypi": rnd("pypi-", 60, 6), "netrc": rnd("", 20, 7), "ant": rnd("sk-ant-api03-", 80, 8),
        "mcp_lit": rnd("ghp_", 36, 10), "refresh": rnd("", 40, 11), "access": jwt(NOW + timedelta(hours=1)),
        "codex_key": rnd("sk-", 48, 12), "unit": rnd("", 32, 13), "shell": rnd("sk-or-v1-", 64, 14),
        "dburl_pw": rnd("", 16, 15), "goose": rnd("sk-", 48, 16),
        "or_hex": rnd("sk-or-v1-", 64, 14, "0123456789abcdef"),
    }
    write(h / ".aws" / "credentials", f"[default]\naws_access_key_id = {v['akia']}\naws_secret_access_key = {v['aws_secret']}\n"
                                      f"[tmp]\naws_access_key_id = {v['asia']}\naws_secret_access_key = x\naws_session_token = y\n")
    write(h / ".aws" / "config", "[profile admin]\nrole_arn = arn:aws:iam::1:role/admin\nsource_profile = default\n"
                                 "[profile work]\nsso_session = corp\nsso_account_id = 1\n[sso-session corp]\nsso_start_url = x\n"
                                 "[profile ext]\ncredential_process = /usr/bin/get-creds\n")
    write(h / ".config" / "gh" / "hosts.yml", f"github.com:\n    oauth_token: {v['gho']}\n    user: me\n")
    write(h / ".npmrc", f"//registry.npmjs.org/:_authToken={v['npm']}\n")
    write(h / ".pypirc", f"[pypi]\nusername = __token__\npassword = {v['pypi']}\n")
    write(h / ".netrc", f"machine example.invalid login me password {v['netrc']}\n")
    write(h / ".kube" / "config", "apiVersion: v1\nusers:\n- name: eks\n  user:\n    exec:\n      command: aws\n"
                                  "- name: sa\n  user:\n    token: abc\n")
    write(h / ".config" / "gcloud" / "application_default_credentials.json", json.dumps({"type": "authorized_user"}))
    write(h / ".docker" / "config.json", json.dumps({"credsStore": "osxkeychain", "auths": {"ghcr.io": {}}}))
    write(h / ".zshrc", f"export PATH=/usr/bin\nexport OPENROUTER_API_KEY={v['or_hex']}\n"
                        f"export MY_APP_SECRET={v['shell']}\n"
                        "export GITHUB_TOKEN=$(gh auth token)\n"
                        f"export DATABASE_URL=postgres://app:{v['dburl_pw']}@db.invalid/app\n")
    # Claude Code: MCP env (literal + reference), settings env, token store
    write(h / ".claude.json", json.dumps({"mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.0.0"],
                   "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": v["mcp_lit"]}},
        "linear": {"command": "npx", "args": ["-y", "mcp-remote@0.1.0", "https://mcp.linear.app/sse"]},
        "db": {"command": "db-mcp", "env": {"DB_PASSWORD": "${DB_PASSWORD}", "LOG_LEVEL": "debug"}}}}))
    write(h / ".claude" / "settings.json", json.dumps({"env": {"ANTHROPIC_API_KEY": v["ant"], "EDITOR": "vim"}}))
    write(h / ".claude" / ".credentials.json", json.dumps({"claudeAiOauth": {
        "accessToken": v["access"], "refreshToken": v["refresh"], "expiresAt": int((NOW + timedelta(hours=1)).timestamp() * 1000)}}))
    write(h / ".mcp-auth" / "mcp-remote-0.1.0" / "abc_tokens.json",
          json.dumps({"access_token": rnd("", 30, 17), "expires_in": 3600, "token_type": "Bearer"}))
    # Codex: API key in auth.json
    write(h / ".codex" / "auth.json", json.dumps({"OPENAI_API_KEY": v["codex_key"], "tokens": None}))
    # goose file-based secrets
    write(h / ".config" / "goose" / "secrets.yaml", f"OPENAI_API_KEY: {v['goose']}\n")
    # a scheduled job that starts Hermes with a token in its environment
    write(h / ".config" / "systemd" / "user" / "hermes-gateway.service",
          f"[Service]\nExecStart=/usr/local/bin/hermes gateway\nEnvironment=TELEGRAM_BOT_TOKEN={v['unit']} LOG=1\n")
    (h / ".hermes").mkdir()
    return v


def by(d, agent=None):
    rows = d["any_process_as_you"] if agent is None else next(r for r in d["agents"] if r["agent"] == agent)["uses"]
    return {(c["kind"], c["name"]): c for c in rows}


def test_shared_files_classified(home):
    plant(home)
    d = access.collect(home, env={}, include_env=False, now=NOW)
    s = by(d)
    lt = {k: c["lifetime"] for k, c in s.items()}
    assert lt[("AWS access key (AKIA…, IAM user)", "profile default")] == "LONG-LIVED"
    assert "admin" in s[("AWS access key (AKIA…, IAM user)", "profile default")]["note"]      # assumable role
    assert lt[("AWS access key (ASIA…, temporary)", "profile tmp")] == "SHORT-LIVED"
    assert lt[("AWS SSO profile", "profile work")] == "SHORT-LIVED"
    assert lt[("AWS credential_process", "profile ext")] == "UNKNOWN"
    assert lt[("GitHub token (gho_, OAuth: no expiry)", "gh login (github.com)")] == "LONG-LIVED"
    assert lt[("PyPI token (no expiry)", "PyPI token")] == "LONG-LIVED"
    assert lt[("netrc password (no expiry)", "netrc password")] == "LONG-LIVED"
    assert any(k[0].startswith("npm token") and v == "UNKNOWN" for k, v in lt.items())
    assert lt[("Kubernetes exec plugin", "eks")] == "SHORT-LIVED"
    assert lt[("Kubernetes bearer token", "sa")] == "UNKNOWN"
    assert lt[("Google user refresh token", "gcloud application-default credentials")] == "LONG-LIVED"
    assert any("credsStore 'osxkeychain' (not read)" in k[0] for k in s)
    assert lt[("OpenRouter API key (no expiry)", "OPENROUTER_API_KEY")] == "LONG-LIVED"
    assert lt[("env var (from a command)", "GITHUB_TOKEN")] == "UNKNOWN"
    assert lt[("env var", "MY_APP_SECRET")] == "UNKNOWN"                  # nothing in the value says more
    assert next(v for k, v in lt.items() if k[1] == "DATABASE_URL") == "LONG-LIVED"
    assert ("env var", "PATH") not in s


def test_agents_uses(home):
    plant(home)
    d = access.collect(home, env={}, include_env=False, now=NOW)
    cc = next(r for r in d["agents"] if r["agent"] == "Claude Code")
    assert (cc["mcp_servers"], cc["mcp_servers_with_credentials"]) == (3, 2)
    u = by(d, "Claude Code")
    assert u[("GitHub token (ghp_ classic: expiry set at creation, maybe none)", "GITHUB_PERSONAL_ACCESS_TOKEN")]["lifetime"] == "UNKNOWN"
    assert u[("MCP env var (reference)", "DB_PASSWORD")]["note"].startswith("reads DB_PASSWORD")
    assert ("MCP env var", "LOG_LEVEL") not in u
    assert u[("Anthropic API key (no expiry)", "ANTHROPIC_API_KEY")]["lifetime"] == "LONG-LIVED"
    rt = u[("OAuth refresh token", "claudeAiOauth")]
    assert rt["lifetime"] == "LONG-LIVED" and "2026-12-04 13:00 UTC" in rt["note"]
    assert any("mcp-remote" in c["note"] for c in u.values())                     # it launches mcp-remote
    assert by(d, "Codex CLI")[("OpenAI-style API key (no expiry)", "OPENAI_API_KEY")]["lifetime"] == "LONG-LIVED"
    assert by(d, "goose")[("OpenAI-style API key (no expiry)", "OPENAI_API_KEY")]["lifetime"] == "LONG-LIVED"
    assert by(d, "Hermes Agent")[("env var", "TELEGRAM_BOT_TOKEN")]["source"].endswith(
        "hermes-gateway.service (Environment=)")
    # reachable = shared + every agent's file-based credentials (Claude Code can read Codex's auth.json)
    assert cc["reachable_total"] > len(d["any_process_as_you"]) + len(cc["uses"]) - 1
    assert "Claude Code: uses" in access.summary_line(cc)


def test_never_prints_values_any_format(home, capsys, monkeypatch):
    vals = plant(home)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("MY_SERVICE_TOKEN", rnd("", 30, 99))
    outs = []
    for fmt in ("text", "json", "markdown"):
        assert cli.run(["access", "--format", fmt, "--home-only"]) == 0
        outs.append(capsys.readouterr().out)
    blob = "\n".join(outs)
    for k, v in list(vals.items()) + [("env", os.environ["MY_SERVICE_TOKEN"])]:
        assert v not in blob, k
        assert v[4:20] not in blob, k
    assert "MY_SERVICE_TOKEN" in outs[0]                    # this shell's env names are listed…
    assert cli.run(["access", "--no-env", "--home-only"]) == 0
    assert "MY_SERVICE_TOKEN" not in capsys.readouterr().out   # …unless --no-env
    assert "Limits:" in outs[0] and "Summary:" in outs[0]


def test_expiry_from_jwt_and_expired_marker(home):
    write(home / ".gemini" / "mcp-oauth-tokens.json", json.dumps([{"serverName": "x", "token": {
        "accessToken": jwt(NOW - timedelta(days=1)), "tokenType": "Bearer"}}]))
    d = access.collect(home, env={}, include_env=False, now=NOW)
    c = next(c for c in by(d, "Gemini CLI").values() if c["kind"] == "OAuth access token")
    assert c["lifetime"] == "SHORT-LIVED" and c["expires"].endswith("(expired)")


def test_classify_value_shapes():
    for v, want in ((rnd("ghu_", 36, 1), "SHORT-LIVED"), (rnd("ghs_", 36, 2), "SHORT-LIVED"),
                    (rnd("github_pat_", 60, 3), "UNKNOWN"), (rnd("hf_", 34, 4), "LONG-LIVED"),
                    (jwt(NOW + timedelta(minutes=5)), "SHORT-LIVED")):
        assert access.classify_value(v, NOW)[0] == want, v[:6]
    assert access.classify_value("x", NOW, "AWS_SESSION_TOKEN")[0] == "SHORT-LIVED"


def test_names_that_arent_credentials():
    for k in ("auth_type", "token_endpoint_auth_method", "secret_fingerprint", "TOKEN_LIMIT", "KEY_PATH", "API_URL"):
        assert not access.is_cred_name(k), k
    for k in ("GITHUB_TOKEN", "client_secret", "apiKey", "Authorization", "PGPASSWORD", "OPENAI_API_KEY"):
        assert access.is_cred_name(k), k


def test_empty_home_and_keyring_only_gh(home):
    write(home / ".config" / "gh" / "hosts.yml", "github.com:\n    user: me\n    git_protocol: https\n")
    d = access.collect(home, env={}, include_env=False, now=NOW)
    assert d["agents"] == []
    assert [c["kind"] for c in d["any_process_as_you"]] == ["GitHub CLI login (in the OS keyring, not read)"]
    assert "No agents found" in access.text(d)


def test_relative_expires_in_uses_file_time(home):
    f = write(home / ".mcp-auth" / "x_tokens.json", json.dumps({"access_token": rnd("", 30, 1), "expires_in": 3600}))
    os.utime(f, (NOW.timestamp(), NOW.timestamp()))
    d = access.collect(home, env={}, include_env=False, now=NOW)
    c = next(c for c in d["any_process_as_you"] if c["kind"] == "OAuth access token")
    assert c["lifetime"] == "SHORT-LIVED" and c["expires"].startswith("2026-12-04 13:00 UTC (approx.")
