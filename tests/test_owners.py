"""feat-owners-review: optional owners file (owner, purpose, reviewed_at per agent / MCP server)."""
import json
from datetime import date
from pathlib import Path

import pytest

from asca import cli, fsutil, intune, owners, sarif
from asca.inventory import cli as inv_cli
from asca.model import Severity
from tests.test_access import write

TODAY = date(2026, 12, 4)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(h / ".config"))
    for k in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "HERMES_HOME", "APPDATA", "XDG_DATA_HOME"):
        monkeypatch.delenv(k, raising=False)
    write(h / ".claude.json", json.dumps({"mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.0.0"]},
        "db": {"command": "uvx", "args": ["mcp-server-sqlite"]},
        "old": {"command": "npx", "args": ["x"], "disabled": True}}}))
    (h / ".claude").mkdir()
    write(h / ".cursor" / "mcp.json", json.dumps({"mcpServers": {"github": {"command": "npx", "args": ["gh-mcp"]}}}))
    return h


def doc(**over):
    d = {"version": 1, "default_review_every_days": 90,
         "agents": {"Claude Code": {"owner": "bora", "purpose": "coding", "reviewed_at": "2026-11-01"},
                    "Codex CLI": {"owner": "bora"}},
         "mcp_servers": {"github": {"owner": "bora", "reviewed_at": "2026-08-01"},
                         "Cursor/github": {"owner": "team-web", "reviewed_at": "2026-12-01", "review_every_days": 30},
                         "_comment": {"owner": "x"}}}
    d.update(over)
    return d


def run(h, d):
    return {(f.rule, f.subject): f for f in owners.audit(d, h / "owners.json", h, env={}, today=TODAY)}


def test_findings(home):
    r = run(home, doc())
    assert r[("owners.missing", "mcp-server:Claude Code/db")].severity == Severity.LOW      # not in the file
    assert r[("owners.missing", "agent:Cursor/Cursor")].severity == Severity.LOW
    od = r[("owners.review-overdue", "mcp-server:Claude Code/github")]                    # 2026-08-01 + 90 < today
    assert od.severity == Severity.LOW and "due 2026-10-30" in od.detail
    assert ("owners.review-overdue", "mcp-server:Cursor/github") not in r                 # Agent/name wins, current
    assert ("owners.missing", "mcp-server:Claude Code/old") not in r                      # disabled: skipped
    assert ("owners.review-overdue", "agent:Claude Code/Claude Code") not in r
    st = r[("owners.stale-entry", "agents:Codex CLI")]
    assert st.severity == Severity.INFO and st.location.endswith("owners.json#agents.Codex CLI")
    assert not any(k[1] == "mcp_servers:_comment" for k in r)


def test_review_problems(home):
    d = doc(agents={"Claude Code": {"owner": "bora"}, "Cursor": {"owner": "x", "reviewed_at": "last week"}})
    r = run(home, d)
    assert "never reviewed" in r[("owners.review-overdue", "agent:Claude Code/Claude Code")].detail
    assert "isn't a YYYY-MM-DD date" in r[("owners.review-overdue", "agent:Cursor/Cursor")].detail
    d = doc(agents={"Claude Code": {"owner": "", "reviewed_at": "2026-12-01"}})
    assert "has no owner" in run(home, d)[("owners.missing", "agent:Claude Code/Claude Code")].detail


def test_load_errors(tmp_path):
    p = write(tmp_path / "o.json", "{nope")
    with pytest.raises(owners.OwnersError, match="isn't valid JSON"):
        owners.load(p)
    with pytest.raises(owners.OwnersError, match="'agents' must be an object"):
        owners.load(write(tmp_path / "o2.json", json.dumps({"agents": []})))
    with pytest.raises(owners.OwnersError, match="positive whole number"):
        owners.load(write(tmp_path / "o3.json", json.dumps({"default_review_every_days": 0})))
    y = write(tmp_path / "o.yaml", "agents:\n  Claude Code:\n    owner: bora\nmcp_servers: {}\n")
    assert owners.load(y)["agents"]["Claude Code"]["owner"] == "bora"


def test_init_and_status(home, capsys):
    assert cli.run(["owners", "--init"]) == 0
    p = home / ".config" / "asca" / "owners.json"
    d = json.loads(p.read_text())
    assert set(d["agents"]) == {"Claude Code", "Cursor"} and d["mcp_servers"]["github"]["_used_by"] == ["Claude Code",
                                                                                                         "Cursor"]
    assert "old" not in d["mcp_servers"] and d["agents"]["Claude Code"]["owner"] == ""
    assert cli.run(["owners", "--init"]) == 2 and "already exists" in capsys.readouterr().err
    assert cli.run(["owners"]) == 0
    out = capsys.readouterr().out
    assert "NO OWNER" in out and "[low] No owner recorded for agent Claude Code" in out
    assert cli.run(["owners", "--file", str(home / "missing.json")]) == 2
    assert "asca owners --init" in capsys.readouterr().err


def test_no_file_no_findings_and_audit_flag(home, tmp_path, capsys):
    base = ["--home-only", "--format", "json", "-o", str(tmp_path / "r" / "rep")]
    cli.run(base)
    rep = json.loads(capsys.readouterr().out)
    assert not any(f["rule"].startswith("owners.") for f in rep["findings"])
    p = write(tmp_path / "owners.json", json.dumps(doc()))
    cli.run(base + ["--owners", str(p)])
    rep = json.loads(capsys.readouterr().out)
    rules = {f["rule"] for f in rep["findings"]}
    assert {"owners.missing", "owners.review-overdue", "owners.stale-entry"} <= rules
    assert intune.result(report=tmp_path / "r" / "rep.json")["AscaOwnersMissing"] >= 2
    bad = write(tmp_path / "bad.json", "[]")
    assert cli.run(base + ["--owners", str(bad)]) == 2


def test_sarif_owner_properties(home):
    d = doc()
    things = owners.found(home, {})
    get = owners.lookup(d, things)
    loc = next(t.location for t in things if t.kind == "mcp-server" and t.agent == "Cursor")
    from asca.model import Finding
    fs = [Finding("pin.mcp-package", "pinning", Severity.HIGH, "x", loc, subject="github"),
          Finding("pin.mcp-package", "pinning", Severity.HIGH, "y", loc + ".env.TOKEN", subject="github"),
          Finding("git.fsmonitor", "repo-config", Severity.HIGH, "z", "/elsewhere/.git/config")]
    res = sarif.to_sarif(fs, owners=get)["runs"][0]["results"]
    assert res[0]["properties"]["owner"] == "team-web" and res[0]["properties"]["review_due"] == "2026-12-31"
    assert res[1]["properties"]["owner"] == "team-web"
    assert "owner" not in res[2]["properties"]
    assert "owner" not in sarif.to_sarif(fs)["runs"][0]["results"][0]["properties"]


def test_intune_counts_and_rules(tmp_path):
    rep = write(tmp_path / "r.json", json.dumps({
        "generated_at": "2026-12-04T00:00:00Z", "result": "PASS", "version": "0.8.0",
        "counts": {"critical": 0, "high": 0, "medium": 0},
        "findings": [{"rule": "owners.missing"}, {"rule": "owners.missing", "suppressed": True},
                     {"rule": "owners.review-overdue"}, {"rule": "git.fsmonitor"}]}))
    r = intune.result(report=rep)
    assert (r["AscaOwnersMissing"], r["AscaReviewsOverdue"]) == (1, 1)
    assert intune.result(report=tmp_path / "none.json")["AscaOwnersMissing"] == 0
    names = [x["SettingName"] for x in intune.rules(require_owners=True)["Rules"]]
    assert names[-2:] == ["AscaOwnersMissing", "AscaReviewsOverdue"]
    assert "AscaOwnersMissing" not in [x["SettingName"] for x in intune.rules()["Rules"]]


def test_inventory_owner_table(home, tmp_path, capsys):
    p = write(tmp_path / "owners.json", json.dumps(doc()))
    rc = inv_cli.run(["--dir", str(tmp_path / "inv"), "--home", str(home), "--no-hermes", "--no-skills",
                      "--format", "json", "--owners", str(p),
                      "--mcp-config", str(home / ".claude.json")])
    payload = json.loads(capsys.readouterr().out)
    assert rc in (0, 1)
    row = next(r for r in payload["owners"] if r["kind"] == "mcp-server" and r["agent"] == "Cursor")
    assert (row["owner"], row["review_due"]) == ("team-web", "2026-12-31")
    md = (tmp_path / "inv" / "inventory-latest.md").read_text()
    assert "## Owners" in md and "| mcp-server | db | Claude Code | **none** |" in md
    inv_cli.run(["--dir", str(tmp_path / "inv2"), "--home", str(home), "--no-hermes", "--no-skills", "--format",
                 "json"])
    assert "owners" not in json.loads(capsys.readouterr().out)
