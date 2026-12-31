"""feat-access-key-custody-map: third parties that hold or receive your provider keys (access.key-custody)."""
import json
import random
import string
from datetime import datetime, timezone
from pathlib import Path

import pytest

from asca import access, accessdrift, cli, dashboard, fsutil, keycustody, provexpo, report
from asca.model import Report, Severity

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def rnd(prefix: str, n: int, seed: int) -> str:
    """Fake credential made at run time, so the repo holds no key-shaped strings."""
    r = random.Random(seed)
    return prefix + "".join(r.choice(string.ascii_letters + string.digits) for _ in range(n))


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


def by_service(entries):
    return {e["service"]: e for e in entries}


def keys():
    return {"pl": rnd("pl_", 32, 1), "oai": rnd("sk-proj-", 48, 2), "hel": rnd("sk-helicone-", 30, 3),
            "ant": rnd("sk-" + "ant-api03-", 80, 4), "ls": rnd("lsv2_pt_", 40, 5), "pk": rnd("", 32, 6),
            "tog": rnd("", 64, 7), "or": rnd("sk-or-v1-", 64, 8), "pw": rnd("", 14, 9)}


def plant(h: Path) -> dict:
    v = keys()
    write(h / ".zshrc", f"export PROMPTLAYER_API_KEY={v['pl']}\nexport OPENAI_API_KEY={v['oai']}\n"
                        f"export OPENAI_BASE_URL='https://user:{v['pw']}@oai.helicone.ai/v1?token={v['pw']}'\n")
    write(h / ".claude" / "settings.json", json.dumps({"env": {
        "ANTHROPIC_BASE_URL": "https://llm-gw.corp.invalid/anthropic", "ANTHROPIC_API_KEY": v["ant"]}}))
    write(h / ".cursor" / "mcp.json", json.dumps({"mcpServers": {"tools": {
        "command": "npx", "args": ["-y", "some-server@1.0.0"],
        "env": {"LANGSMITH_API_KEY": v["ls"], "TOGETHER_BASE_URL": "https://api.together.xyz/v1",
                "TOGETHER_API_KEY": v["tog"]},
        "headers": {"Helicone-Auth": "Bearer " + v["hel"], "x-portkey-api-key": v["pk"]}}}}))
    return v


# ------------------------------------------------------------------ the map
def test_services_routes_and_grading(home):
    v = plant(home)
    es = by_service(keycustody.collect(home, env={}, now=NOW))
    assert set(es) == {"PromptLayer", "Helicone", "llm-gw.corp.invalid", "LangSmith", "Portkey", "api.together.xyz"}
    pl = es["PromptLayer"]
    assert pl["severity"] == "medium" and pl["incident"]["name"] == "PromptLayer"
    (r,) = pl["routes"]
    assert r["via"] == keycustody.SERVICE_KEY and r["var"] == "PROMPTLAYER_API_KEY" and r["source"] == "~/.zshrc:1"
    assert [k["name"] for k in r["keys"]] == ["OPENAI_API_KEY"]          # next to it: the likely stored key
    # PromptLayer confirmed OpenAI and Anthropic keys decrypted: both revoke pages, even with no Anthropic key here
    assert {x["label"] for x in pl["revoke"]} == {"Anthropic API key", "OpenAI-style API key"}
    hel = es["Helicone"]
    assert hel["severity"] == "info" and {r["via"] for r in hel["routes"]} == {keycustody.PROXY, keycustody.SERVICE_KEY}
    proxy = next(r for r in hel["routes"] if r["via"] == keycustody.PROXY)
    assert proxy["base_url"] == "https://***@oai.helicone.ai/v1"           # userinfo and query dropped
    assert [k["name"] for k in proxy["keys"]] == ["OPENAI_API_KEY"] and proxy["keys"][0]["live"]
    auth = next(r for r in hel["routes"] if r["via"] == keycustody.SERVICE_KEY)
    assert auth["var"] == "Helicone-Auth" and auth["key"]["label"] == ""  # its own key, never "OpenAI" by shape
    gw = es["llm-gw.corp.invalid"]
    assert gw["kind"] == "unrecognised gateway" and gw["routes"][0]["agent"] == "Claude Code"
    assert gw["routes"][0]["keys"][0]["name"] == "ANTHROPIC_API_KEY"
    # a base URL at a provider with a published incident (the secret.sent-to-provider table) and a literal key
    tog = es["api.together.xyz"]
    assert tog["kind"] == "model host" and tog["incident"]["name"] == "Together AI" and tog["severity"] == "medium"
    assert es["Portkey"]["routes"][0]["var"] == "x-portkey-api-key"
    assert es["LangSmith"]["hosts"] == ["api.smith.langchain.com"]


def test_first_party_local_placeholders_and_references(home):
    write(home / ".zshrc", "export OPENAI_BASE_URL=https://api.openai.com/v1\n"
                           f"export OPENAI_API_KEY={rnd('sk-proj-', 48, 2)}\n"
                           "export ANTHROPIC_BASE_URL=http://localhost:4000\n"
                           "export LANGFUSE_HOST=http://127.0.0.1:3000\n"
                           f"export LANGFUSE_SECRET_KEY={rnd('sk-lf-', 36, 3)}\n"
                           "export HELICONE_API_KEY=your_helicone_key_here\n"
                           "export GROQ_BASE_URL=${GROQ_URL}\n")
    assert keycustody.collect(home, env={}, now=NOW) == []
    write(home / ".zshrc", "export PROMPTLAYER_API_KEY=$(op read op://vault/promptlayer/key)\n")
    (pl,) = keycustody.collect(home, env={}, now=NOW)
    assert pl["severity"] == "info" and pl["incident"] and not pl["live"]       # a reference: value unknown
    (f,) = keycustody.findings([pl])
    assert f.severity == Severity.INFO and "reference" in f.detail


def test_langfuse_cloud_default_and_self_hosted_company_host(home):
    k = rnd("sk-lf-", 36, 3)
    write(home / ".hermes" / ".env", f"LANGFUSE_SECRET_KEY={k}\n")
    (lf,) = keycustody.collect(home, env={}, hermes_home=home / ".hermes", now=NOW)
    assert lf["service"] == "Langfuse" and lf["hosts"] == ["cloud.langfuse.com"] and lf["routes"][0]["agent"] == \
        "Hermes Agent"
    write(home / ".hermes" / ".env", f"LANGFUSE_SECRET_KEY={k}\nLANGFUSE_BASE_URL=https://langfuse.corp.invalid\n")
    (lf,) = keycustody.collect(home, env={}, hermes_home=home / ".hermes", now=NOW)
    assert lf["hosts"] == ["langfuse.corp.invalid"]
    assert keycustody.collect(home, env={}, hermes_home=None, now=NOW) == []   # --no-hermes: not read


def test_hermes_model_base_url_and_its_key(home):
    k = rnd("sk-or-v1-", 64, 8)
    write(home / ".hermes" / "config.yaml", "model:\n  provider: openrouter\n  base_url: https://openrouter.ai/api/v1\n")
    write(home / ".hermes" / ".env", f"OPENROUTER_API_KEY={k}\n")
    (o,) = keycustody.collect(home, env={}, hermes_home=home / ".hermes", now=NOW)
    assert o["service"] == "OpenRouter" and o["kind"] == "router"
    vias = {r["via"] for r in o["routes"]}
    assert vias == {keycustody.PROXY, keycustody.SERVICE_KEY}
    proxy = next(r for r in o["routes"] if r["via"] == keycustody.PROXY)
    assert proxy["source"].endswith("config.yaml#model.base_url") and proxy["keys"][0]["name"] == "OPENROUTER_API_KEY"
    assert {x["label"] for x in o["revoke"]} == {"OpenRouter API key"}


def test_this_shell_environment(home):
    env = {"PORTKEY_API_KEY": rnd("", 32, 6), "PATH": "/usr/bin"}
    (p,) = keycustody.collect(home, env=env, now=NOW)
    assert p["routes"][0]["source"] == "this shell's environment"
    (f,) = keycustody.findings([p])
    assert f.location == "environment:PORTKEY_API_KEY"
    assert keycustody.collect(home, env=env, include_env=False, now=NOW) == []


def test_fingerprint_survives_line_moves_and_names_the_file(home):
    v = plant(home)
    fp = {f.subject: (f.fingerprint, f.location) for f in keycustody.findings(keycustody.collect(home, env={}))}
    write(home / ".zshrc", "# moved\n\n" + (home / ".zshrc").read_text())
    fp2 = {f.subject: (f.fingerprint, f.location) for f in keycustody.findings(keycustody.collect(home, env={}))}
    assert fp == fp2
    assert Path(fp["custody:promptlayer"][1]).parts[-2:] == ("home", ".zshrc")
    assert v["pl"] not in json.dumps(fp)


def test_promptlayer_incident_is_cited_and_not_a_model_route():
    inc = provexpo.incident_for("PromptLayer")
    assert inc and inc.start == "2026-12-18" and inc.source.startswith("https://docs.google.com/document/")
    assert provexpo.classify("https://api.promptlayer.com") == "unknown"     # never a router/host: no sent-to-provider
    assert all(s.docs and all(u.startswith("https://") for u in s.docs) for s in keycustody.SERVICES)


# ------------------------------------------------------------------ outputs: never a value
def _no_values(blob: str, v: dict) -> None:
    for name, val in v.items():
        assert val not in blob, name
        assert val[5:21] not in blob, name


def test_no_value_leak_in_access_outputs(home, capsys, monkeypatch):
    v = plant(home)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    outs = []
    for fmt in ("text", "json", "markdown"):
        assert cli.run(["access", "--format", fmt, "--home-only", "--no-sandbox-boundary", "--no-env"]) == 0
        outs.append(capsys.readouterr().out)
    blob = "\n".join(outs)
    _no_values(blob, v)
    assert "Key custody (third parties" in outs[0] and "## Key custody" in outs[2]
    d = json.loads(outs[1])
    assert {e["service"] for e in d["key_custody"]} == {"PromptLayer", "Helicone", "llm-gw.corp.invalid", "LangSmith",
                                                        "Portkey", "api.together.xyz"}
    from asca.model import redact
    assert redact(v["pl"]) in outs[0]                                     # the masked form is what's shown
    tg = accessdrift.telegram([], host="h", alert_on=Severity.MEDIUM, custody=d["key_custody"])
    assert "🔑 Key custody: api.together.xyz ⚠️ · PromptLayer ⚠️ · " in tg
    _no_values(tg, v)


def test_audit_outputs_and_switch(home, tmp_path, capsys, monkeypatch):
    v = plant(home)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    out = tmp_path / "rep" / "r"
    cli.run(["--home-only", "--no-hermes", "--format", "text", "-o", str(out)])
    text = capsys.readouterr().out
    md = out.with_suffix(".md").read_text(encoding="utf-8")
    doc = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
    rules = [f for f in doc["findings"] if f["rule"] == keycustody.RULE]
    assert {f["severity"] for f in rules} == {"medium", "info"}
    assert any(f["severity"] == "medium" and "PromptLayer" in f["title"] for f in rules)
    pl = next(f for f in rules if "PromptLayer" in f["title"])
    assert "console.anthropic.com" in pl["remediation"] and "platform.openai.com" in pl["remediation"]
    assert "key custody (third parties" in text and "## Key custody" in md and doc["key_custody"]
    rep = Report(targets=doc["targets"], custody=doc["key_custody"])
    tg = report.telegram_text(rep, host="h", report_path=None)
    assert "🔑 Key custody:" in tg
    page = tmp_path / "dash"
    (page / "audit").mkdir(parents=True)
    (page / "audit" / "latest.json").write_text(json.dumps(doc), encoding="utf-8")
    html = dashboard.render({"audit": dashboard.load("audit", page / "audit" / "latest.json")}, host="h", now=NOW,
                            mem={"seen": {}}, history=[], state_dir=page, stale_hours=26)
    assert "Key custody: third parties holding your keys" in html
    assert '<a href="https://console.anthropic.com/settings/keys" rel="noreferrer noopener">' in html
    _no_values("\n".join([text, md, json.dumps(doc), tg, html]), v)
    cli.run(["--home-only", "--no-hermes", "--no-key-custody", "--format", "none", "-o", str(out)])
    doc2 = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
    assert "key_custody" not in doc2 and not any(f["rule"] == keycustody.RULE for f in doc2["findings"])
    assert "## Key custody" not in out.with_suffix(".md").read_text(encoding="utf-8")


def test_other_reports_unchanged():
    """Report users other than the host audit (check-repo, asca-skills) don't get the section."""
    r = Report(targets={}, custody=None)
    assert "key_custody" not in json.loads(report.to_json(r)) and "Key custody" not in report.to_markdown(r)
    assert "Key custody" not in report.telegram_text(r, host="h", report_path=None)


def test_dashboard_escapes_custody_text(tmp_path):
    evil = "<script>alert(1)</script>"
    j = dashboard.Job(key="audit", data={"key_custody": [{
        "service": evil, "kind": evil, "severity": "medium", "incident": {"name": evil, "what": evil,
                                                                          "source": "javascript:alert(2)"},
        "routes": [{"via": evil, "var": evil, "source": evil, "base_url": evil,
                    "key": {"name": evil, "shown": evil}, "keys": []}],
        "revoke": [{"label": "x", "steps": f"go to https://example.invalid/keys {evil}"}]}]})
    h = dashboard._custody_html(j)
    assert "<script" not in h and "&lt;script&gt;" in h and 'href="javascript' not in h
    assert '<a href="https://example.invalid/keys"' in h
    assert dashboard._custody_html(None) == "" and dashboard._custody_html(dashboard.Job(key="audit")) == ""


def test_text_compact_shows_revoke_only_for_incidents(home):
    plant(home)
    es = keycustody.collect(home, env={}, now=NOW)
    full, short = keycustody.text_lines(es), keycustody.text_lines(es, compact=True)
    assert sum("revoke:" in x for x in short) == 2              # PromptLayer's two; Together's key has no steps
    assert sum("revoke:" in x for x in full) > sum("revoke:" in x for x in short)
    assert keycustody.text_lines([]) == ["  key custody: no third-party gateway or observability service holds or "
                                         "receives your keys"]
