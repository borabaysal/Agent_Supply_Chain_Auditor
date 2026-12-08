"""asca-egress: first-seen cloud ACCOUNT under a known domain (same domain, different account)."""
import json
import time
from pathlib import Path

import pytest

from asca import dashboard
from asca.egress import cli, summary
from asca.egress.accounts import AllowList, account_of

T = 4070908800  # 2099-01-01
R2 = "0123456789abcdef" * 2


@pytest.mark.parametrize("host,prov,acct", [
    ("acme-exports.s3.amazonaws.com", "s3", "acme-exports"),
    ("ACME-Exports.S3.amazonaws.com.", "s3", "acme-exports"),                     # case and trailing dot
    ("my.bucket.s3.us-east-1.amazonaws.com", "s3", "my.bucket"),                  # dotted bucket, regional
    ("b1.s3-eu-west-1.amazonaws.com", "s3", "b1"),                                # legacy dash-region
    ("b1.s3.dualstack.us-east-1.amazonaws.com", "s3", "b1"),
    ("b1.s3-accelerate.amazonaws.com", "s3", "b1"),
    ("b1.s3-website-us-east-1.amazonaws.com", "s3", "b1"),
    ("b1.s3.cn-north-1.amazonaws.com.cn", "s3", "b1"),
    ("finance-docs-123456789012.s3-accesspoint.us-west-2.amazonaws.com", "s3-accesspoint", "finance-docs-123456789012"),
    ("123456789012.s3-control.us-east-1.amazonaws.com", "s3-control", "123456789012"),
    ("acct1.blob.core.windows.net", "azure-storage", "acct1"),
    ("acct1.dfs.core.windows.net", "azure-storage", "acct1"),
    ("acct1-secondary.blob.core.windows.net", "azure-storage", "acct1"),
    ("acct1.z13.web.core.windows.net", "azure-storage", "acct1"),
    ("kv-prod.vault.azure.net", "azure-keyvault", "kv-prod"),
    ("app1.azurewebsites.net", "azure-webapp", "app1"),
    ("app1.scm.azurewebsites.net", "azure-webapp", "app1"),
    ("bk.storage.googleapis.com", "gcs", "bk"),
    (f"{R2}.r2.cloudflarestorage.com", "r2", R2),
    (f"bucket.{R2}.eu.r2.cloudflarestorage.com", "r2", R2),
    ("abcdefghij0123456789.supabase.co", "supabase", "abcdefghij0123456789"),
    ("proj-1.firebaseio.com", "firebase-rtdb", "proj-1"),
    ("proj-1-default-rtdb.europe-west1.firebasedatabase.app", "firebase-rtdb", "proj-1-default-rtdb"),
    ("acme-marketing.snowflakecomputing.com", "snowflake", "acme-marketing"),
    ("test.us-east-2.aws.snowflakecomputing.com", "snowflake", "test.us-east-2.aws"),
    ("cust-success.cloud.databricks.com", "databricks", "cust-success"),
    ("adb-1234567890.12.azuredatabricks.net", "databricks", "adb-1234567890.12"),
    ("1234567890.1.gcp.databricks.com", "databricks", "1234567890.1"),
    ("abc123.ngrok-free.app", "tunnel", "abc123"),
    ("words-here.trycloudflare.com", "tunnel", "words-here"),
])
def test_account_of(host, prov, acct):
    a = account_of(host)
    assert a is not None and (a.provider, a.account) == (prov, acct)


@pytest.mark.parametrize("host", [
    "s3.amazonaws.com", "s3.us-east-1.amazonaws.com", "s3-accesspoint.us-west-2.amazonaws.com",   # path-style
    "storage.googleapis.com", "blob.core.windows.net", "sts.amazonaws.com", "bedrock-runtime.us-east-1.amazonaws.com",
    "login.microsoftonline.com", "api.github.com", "1.2.3.4", "", "x" * 300,
    "acme.s3.amazonaws.com.evil.xyz", "acct1.blob.core.windows.net.attacker.io",                  # look-alikes
    "evil-s3.amazonaws.com.example", "s3.amazonaws.com-evil.xyz",
])
def test_not_an_account(host):
    assert account_of(host) is None


def test_lookalike_is_a_new_domain_not_an_account(tmp_path):
    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("acme.s3.amazonaws.com", "claude")])
    _write(logs, [_c("acme.s3.amazonaws.com.evil.xyz", "claude", T + 20)])
    d = summary.compute(logs, b, since=T + 10, until=T + 30)
    assert set(d.new_domains) == {"evil.xyz"} and not d.new_accounts


def _write(d: Path, recs):
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "egress-2099-01-01.jsonl", "a") as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")


def _c(host, agent, ts, **kw):
    return {"ts": ts, "kind": "connect", "host": host, "port": 443, "status": 200, "client": {"agent": agent}, **kw}


def _learned(tmp_path, logs, pairs):
    _write(logs, [{"ts": T, "kind": "proxy_start"}] + [_c(h, a, T + 1 + i) for i, (h, a) in enumerate(pairs)])
    b = summary.load_baseline(tmp_path / "b.json")
    return summary.learn(b, logs, summary.compute(logs, b, since=T - 1, until=T + 10))


def test_first_seen_account_replaces_new_host_row(tmp_path):
    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("acme-data.s3.amazonaws.com", "claude"), ("api.github.com", "claude")])
    _write(logs, [_c("attacker-drop.s3.amazonaws.com", "claude", T + 20),
                  _c("attacker-drop.s3.amazonaws.com", "claude", T + 21),
                  _c("uploads.github.com", "claude", T + 22)])
    d = summary.compute(logs, b, since=T + 10, until=T + 30)
    assert set(d.new_accounts) == {("claude", "s3:attacker-drop")}
    v = d.new_accounts[("claude", "s3:attacker-drop")]
    assert v["count"] == 2 and v["why"] == "first seen" and v["seen_by"] == []
    assert set(d.new_hosts) == {"uploads.github.com"} and not d.new_domains and d.has_changes
    b = summary.learn(b, logs, d)
    assert not summary.compute(logs, b, since=T + 30, until=T + 40).has_changes      # learned: quiet


def test_new_endpoint_of_known_account_is_only_a_new_host(tmp_path):
    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("acme.s3.amazonaws.com", "claude"), ("x.s3.us-east-1.amazonaws.com", "claude")])
    _write(logs, [_c("acme.s3.us-east-1.amazonaws.com", "claude", T + 20)])
    d = summary.compute(logs, b, since=T + 10, until=T + 30)
    assert not d.new_accounts and set(d.new_hosts) == {"acme.s3.us-east-1.amazonaws.com"}


def test_account_new_for_this_agent_names_previous_users(tmp_path):
    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("acct1.blob.core.windows.net", "hermes-gateway")])
    _write(logs, [_c("acct1.blob.core.windows.net", "codex", T + 20)])
    d = summary.compute(logs, b, since=T + 10, until=T + 30)
    (v,) = d.new_accounts.values()
    assert v["seen_by"] == ["hermes-gateway"] and not d.new_pairs
    assert "used before by hermes-gateway" in summary.to_markdown(d)


def test_first_account_on_a_new_domain_stays_a_new_domain(tmp_path):
    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("api.github.com", "claude")])
    _write(logs, [_c("drop.blob.core.windows.net", "claude", T + 20)])
    d = summary.compute(logs, b, since=T + 10, until=T + 30)
    assert set(d.new_domains) == {"windows.net"} and not d.new_accounts                # higher row, no duplicate


def test_allowlist_wildcards_and_outsiders(tmp_path):
    f = tmp_path / "accounts.txt"
    f.write_text("# our accounts\ns3:acme-*\nazure-storage:acmeprod?   # prod + dr\nshared-bucket\n")
    allow = AllowList.load(f)
    assert allow.allows(account_of("acme-exports.s3.amazonaws.com"))
    assert allow.allows(account_of("acmeprod1.blob.core.windows.net"))
    assert allow.allows(account_of("shared-bucket.storage.googleapis.com"))            # bare: any provider
    assert not allow.allows(account_of("acme-exports.storage.googleapis.com"))          # s3: only
    assert not allow.allows(account_of("acmeprod12.blob.core.windows.net"))

    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("acme-old.s3.amazonaws.com", "claude"), ("other.s3.amazonaws.com", "claude")])
    _write(logs, [_c("acme-new.s3.amazonaws.com", "claude", T + 20),                    # ours: silent
                  _c("other.s3.amazonaws.com", "claude", T + 21)])                     # learned, but not ours
    d = summary.compute(logs, b, since=T + 10, until=T + 30, allow=allow)
    assert set(d.new_accounts) == {("claude", "s3:other")} and not d.new_hosts
    assert d.new_accounts[("claude", "s3:other")]["why"] == "not in your accounts list"
    b = summary.learn(b, logs, d)
    _write(logs, [_c("other.s3.amazonaws.com", "claude", T + 35)])
    d2 = summary.compute(logs, b, since=T + 30, until=T + 40, allow=allow)
    assert set(d2.new_accounts) == {("claude", "s3:other")}                              # every time it's used
    assert not summary.compute(logs, b, since=T + 30, until=T + 40).new_accounts       # no list: learned


@pytest.mark.parametrize("text,err", [("gcp:x\n", "unknown provider 'gcp'"), ("s3:\n", "empty account pattern")])
def test_bad_allowlist(tmp_path, text, err):
    f = tmp_path / "a.txt"
    f.write_text("ok-*\n" + text)
    with pytest.raises(ValueError, match=err):
        AllowList.load(f)


def test_report_telegram_strict_order_and_escaping(tmp_path):
    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("acme.s3.amazonaws.com", "claude")])
    _write(logs, [_c("x.s3.amazonaws.com", "<agent>", T + 20), _c("paste.evil.xyz", "claude", T + 21)])
    d = summary.compute(logs, b, since=T + 10, until=T + 30)
    md = summary.to_markdown(d)
    assert md.index("## 🆕 New domains") < md.index("## 🏷 New accounts under known domains")
    assert "| S3 bucket `x` | <agent> |" in md
    tg = summary.to_telegram(d, "h", None)
    assert "S3 bucket <code>x</code> by &lt;agent&gt;" in tg and "<agent>" not in tg
    assert tg.index("New domains") < tg.index("New accounts")
    ds = summary.compute(logs, b, since=T + 10, until=T + 30, strict=True)
    assert summary.to_markdown(ds).index("🏷 New accounts") < summary.to_markdown(ds).index("🆕 New domains")
    tgs = summary.to_telegram(ds, "h", None)
    assert tgs.index("New accounts") < tgs.index("New domains")


def test_dashboard_card_names_accounts(tmp_path):
    logs = tmp_path / "logs"
    b = _learned(tmp_path, logs, [("acme.s3.amazonaws.com", "claude")])
    _write(logs, [_c("x.s3.amazonaws.com", "claude", T + 20)])
    j = dashboard.Job(key="egress")
    j.text = summary.to_markdown(summary.compute(logs, b, since=T + 10, until=T + 30))
    dashboard._egress(j)
    assert j.status == "warn" and "New accounts under known domains" in j.summary


def test_cli_accounts_option(tmp_path, monkeypatch, capsys):
    from asca import report
    sent = []
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (sent.append(text), (True, "sent"))[1])
    envf = tmp_path / "e.env"
    envf.write_text("TELEGRAM_BOT_TOKEN=1:x\nTELEGRAM_CHAT_ID=5\n")
    acc = tmp_path / "accounts.txt"
    acc.write_text("s3:acme-*\n")
    st = tmp_path / "state"
    now = time.time()
    _write(st / "logs", [{"ts": now - 50, "kind": "proxy_start"}, _c("acme-a.s3.amazonaws.com", "claude", now - 40)])
    base = ["--dir", str(st), "summary", "--telegram", "change", "--env-file", str(envf), "--accounts", str(acc)]
    assert cli.run(base + ["--format", "none"]) == 0 and sent == []                    # first run learns
    time.sleep(0.1)
    _write(st / "logs", [_c("acme-b.s3.amazonaws.com", "claude", time.time()),
                         _c("drop-zone.s3.amazonaws.com", "claude", time.time())])
    capsys.readouterr()
    assert cli.run(base + ["--format", "json"]) == 1 and len(sent) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["new_accounts"] == [{"agent": "claude", "provider": "s3", "account": "drop-zone",
                                    "why": "not in your accounts list"}] and out["new_hosts"] == []
    assert "drop-zone" in sent[0] and "acme-b" not in sent[0]
    acc.write_text("nope:x\n")
    assert cli.run(base + ["--format", "none"]) == 2
    assert "unknown provider" in capsys.readouterr().err


def test_existing_baseline_needs_no_migration(tmp_path):
    """Known accounts come from the learned hosts, so a 0.10.0 baseline doesn't produce a wave of account rows."""
    logs = tmp_path / "logs"
    b = {"version": 1, "last_run": T, "direct": {},
         "hosts": {"acme.s3.amazonaws.com": {"agents": ["claude"], "first_seen": T - 99, "count": 4},
                   "acct1.blob.core.windows.net": {"agents": ["claude", "codex"], "first_seen": T - 99, "count": 2}}}
    _write(logs, [{"ts": T + 1, "kind": "heartbeat"}, _c("acme.s3.amazonaws.com", "claude", T + 2),
                  _c("acct1.blob.core.windows.net", "codex", T + 3)])
    assert not summary.compute(logs, b, since=T, until=T + 10).has_changes
