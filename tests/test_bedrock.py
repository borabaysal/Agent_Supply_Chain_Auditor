"""Amazon Bedrock API keys (Jack's suggestion #2): ABSK / bedrock-api-key- shapes and AWS_BEARER_TOKEN_BEDROCK."""
import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from asca import access, bedrock, fsutil, killswitch, respond, secrets, sessions
from asca.model import Severity

ACCOUNT = "1234" + "56789012"
NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)


def _rand(seed: str, n: int) -> str:
    out = ""
    while len(out) < n:
        out += base64.b64encode(hashlib.sha256((seed + str(len(out))).encode()).digest()).decode().strip("=+/")
    return out[:n]


def long_key(seed="a") -> tuple[str, str]:
    user = "BedrockAPIKey-" + _rand(seed + "u", 4).lower()
    raw = f"{user}-at-{ACCOUNT}:{_rand(seed + 's', 60)}"
    return "AB" + "SK" + base64.b64encode(raw.encode()).decode(), user


def short_key(seed="b") -> str:
    url = ("bedrock.amazonaws.com/?Action=CallWithBearerToken&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
           + "AS" + "IA" + _rand(seed, 16).upper() + "%2F20261205%2Fus-east-1%2Fbedrock%2Faws4_request&X-Amz-Expires=43200")
    return "bedrock-api" + "-key-" + base64.b64encode(url.encode()).decode() + "&Version=1"


def no_value(f, value):
    blob = json.dumps(f.to_dict())
    return value not in blob and value[4:40] not in blob


def test_long_term_shape_and_owner():
    key, user = long_key()
    assert len(key) == 132                                       # Wiz: "They are 132 characters"
    (f,) = secrets.scan_text(f"AWS_BEARER_TOKEN_BEDROCK={key}\n", "/x/.env", context="a .env file")
    assert (f.rule, f.severity, f.subject) == ("secret.bedrock-api-key", Severity.HIGH, "Amazon Bedrock API key")
    assert f"IAM user `{user}` in account {ACCOUNT}" in f.detail and no_value(f, key)
    assert secrets.bedrock_owner(key) == (user, ACCOUNT)


def test_short_term_shape():
    k = short_key()
    (f,) = secrets.scan_text(f'token = "{k}"\n', "/x/c.toml", context="config")
    assert (f.rule, f.severity) == ("secret.bedrock-short-term-key", Severity.MEDIUM) and no_value(f, k)


@pytest.mark.parametrize("text", ["the prefix ABSKQmVkcm9ja0FQSUtleS is how you spot them",
                                  "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t…", "ABSK" + "x" * 120 + " example"])
def test_mentions_and_placeholders_are_not_keys(text):
    assert [f.rule for f in secrets.scan_text(text, "/x", context="doc") if "bedrock" in f.rule] == []


def test_respond_steps_and_access_lifetimes():
    key, _ = long_key()
    fs = secrets.scan_text(f"k={key}\nt={short_key()}\n", "/x/f", context="f")
    respond.enrich(fs, Path("/nonexistent"))
    by = {f.rule: f.remediation for f in fs}
    assert "Long-term API keys" in by["secret.bedrock-api-key"] and "BedrockAPIKey-" in by["secret.bedrock-api-key"]
    assert "update-access-key" not in by["secret.bedrock-api-key"]            # not the IAM access-key steps
    assert "within 12 hours" in by["secret.bedrock-short-term-key"]
    lt, kind, _ = access.classify_value(key, NOW)
    assert lt == access.LONG and kind.startswith("Amazon Bedrock API key (ABSK")
    lt2, kind2, _ = access.classify_value(short_key(), NOW)
    assert lt2 == access.SHORT and kind2.startswith("Amazon Bedrock short-term API key")
    step = killswitch.revoke_step({"kind": kind, "name": "AWS_BEARER_TOKEN_BEDROCK", "source": "~/.zshrc"})
    assert "Long-term API keys" in step
    step2 = killswitch.revoke_step({"kind": kind2, "name": "AWS_BEARER_TOKEN_BEDROCK", "source": "~/.zshrc"})
    assert "within 12 hours" in step2


def test_transcripts_are_triggered():
    key, user = long_key("t")
    assert sessions.triggered(f'{{"output": "AWS_BEARER_TOKEN_BEDROCK={key}"}}')
    hits = list(sessions.scan_line(f'{{"output": "AWS_BEARER_TOKEN_BEDROCK={key}"}}'))
    assert [h[0] for h in hits] == ["secret.bedrock-api-key"]


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    return h


def test_bearer_env_in_settings_shell_and_dotenv(home):
    key, user = long_key("e")
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"AWS_BEARER_TOKEN_BEDROCK": key,
                                                                         "CLAUDE_CODE_USE_BEDROCK": "1"}}))
    (home / ".zshrc").write_text(f"export PATH=$PATH:/x\nexport AWS_BEARER_TOKEN_BEDROCK='{short_key()}'\n"
                                 "AWS_BEARER_TOKEN_BEDROCK=$(security find-generic-password -w -s bedrock)\n")
    (home / ".bashrc").write_text("export AWS_BEARER_TOKEN_BEDROCK=${MY_TOKEN}\nexport AWS_BEARER_TOKEN_BEDROCK=xxxxxxxx\n")
    (home / ".profile").write_text("export AWS_BEARER_TOKEN_BEDROCK=" + _rand("o", 40) + "\n")
    hh = home / ".hermes"
    hh.mkdir()
    (hh / ".env").write_text(f"AWS_BEARER_TOKEN_BEDROCK={key}\n")
    fs = bedrock.audit(home, hh, st := {})
    got = sorted((Path(f.location.rsplit(":", 1)[0]).name, f.severity.name, f.title.split(" set")[0]) for f in fs)
    assert got == [(".env", "MEDIUM", "Amazon Bedrock API key"),
                   (".profile", "MEDIUM", "Amazon Bedrock API key"),
                   (".zshrc", "LOW", "Amazon Bedrock short-term API key"),
                   ("settings.json", "HIGH", "Amazon Bedrock API key")]
    s = next(f for f in fs if f.location.endswith("settings.json:1"))
    assert f"IAM user `{user}`" in s.detail and "Perplexity" in s.detail
    assert all(no_value(f, key) for f in fs) and st["bedrock_bearer_env"] == 4
    respond.enrich(fs, home)
    assert "Long-term API keys" in s.remediation


def test_nothing_set_nothing_found(home):
    (home / ".claude" / "settings.json").write_text(json.dumps({"env": {"AWS_REGION": "us-east-1"}}))
    assert bedrock.audit(home, None) == []
