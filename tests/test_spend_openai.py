"""asca spend, OpenAI: hard-spend-limit audit + tripwire against a fake Admin API.

Every payload is shaped like the documented responses:
  spend limits  https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/spend_limit/methods/retrieve
                https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/spend_limit/methods/retrieve
  projects      https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/methods/list
  API keys      https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/api_keys/methods/list
  costs         https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/usage/methods/costs
  usage         https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/usage/methods/completions
  guide         https://developers.openai.com/api/docs/guides/spend-limits
No test reaches the network: urlopen raises for the whole module, and keys are assembled at run time.
"""
import hashlib
import io
import json
import os
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asca import respond, spend
from asca.model import Finding, Severity

_H = hashlib.sha256(b"asca-test-openai-spend").hexdigest()
FAKE_ADMIN = "sk-" + "admin-" + _H + _H[:20]
FAKE_NORMAL = "sk-" + "proj-" + _H[::-1] + _H[:16]
NOW = datetime(2026, 11, 17, 15, 20, tzinfo=timezone.utc)
MIDNIGHT = NOW.replace(hour=0, minute=0)
OPTS = SimpleNamespace(factor=3.0, min_usd=2.0, max_daily_usd=None, cap_factor=10.0, cap_floor_usd=50.0)
ENV_NAMES = spend.WANT + ("OPENROUTER_API_KEY",)


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("urlopen reached: a test tried to use the network")
    monkeypatch.setattr(spend.urllib.request, "urlopen", boom)
    for n in ENV_NAMES:
        monkeypatch.delenv(n, raising=False)


def _err(url, code):
    return urllib.error.HTTPError(url, code, "err", {}, io.BytesIO(b""))


def limit_obj(kind, cents, status="inactive"):
    # OrganizationSpendLimit / ProjectSpendLimit response example
    return {"object": f"{kind}.spend_limit", "threshold_amount": cents, "currency": "USD", "interval": "month",
            "enforcement": {"status": status}}


def key_obj(kid, cents=None, status="inactive", owner="user", key_status="active"):
    # ProjectAPIKey: spend_limit is an object or null
    k = {"object": "organization.project.api_key", "redacted_value": "sk-abc...def", "name": f"name-{kid}",
         "created_at": 1711471533, "status": key_status, "deleted_at": None, "expires_at": None,
         "last_used_at": 1711471534, "id": kid, "owner_project_access": "active",
         "owner": {"type": owner, owner: {"id": "x", "name": "n", "role": "owner", "created_at": 1}},
         "spend_limit": None}
    if cents is not None:
        k["spend_limit"] = {"currency": "USD", "enforcement": {"status": status}, "interval": "month",
                            "threshold_amount": cents}
    return k


class FakeOpenAI:
    """Routes the documented GET endpoints. org/project limit: dict, None (-> 404) or an int HTTP error code."""

    def __init__(self, projects, keys, org=None, proj_limits=None, costs=None, usage=None, page=2):
        self.projects, self.keys, self.org = projects, keys, org
        self.proj_limits = proj_limits or {}
        self.costs = costs or {}            # {day: [(key_id, project_id, usd)]}
        self.usage = usage or {}            # {hour datetime: [(key_id, model, tokens)]}
        self.page, self.urls = page, []

    def _limit(self, url, v):
        if v is None:
            raise _err(url, 404)
        if isinstance(v, int):
            raise _err(url, v)
        return v

    def _cursor(self, items, q):
        after = q.get("after", [None])[0]
        i = 0 if after is None else [x["id"] for x in items].index(after) + 1
        chunk = items[i:i + self.page]
        return {"object": "list", "data": chunk, "first_id": chunk[0]["id"] if chunk else None,
                "last_id": chunk[-1]["id"] if chunk else None, "has_more": i + self.page < len(items)}

    def _paged(self, buckets, q):
        i = int(q.get("page", ["0"])[0])                  # 10 buckets per page, next_page = next offset
        more = i + 10 < len(buckets)
        return {"object": "page", "data": buckets[i:i + 10], "has_more": more,
                "next_page": str(i + 10) if more else None}

    def __call__(self, url, headers, timeout=20):
        self.urls.append(url)
        assert url.startswith("https://api.openai.com/v1/organization/")
        assert headers == {"Authorization": f"Bearer {FAKE_ADMIN}"}
        u = urllib.parse.urlsplit(url)
        path, q = u.path[len("/v1"):], urllib.parse.parse_qs(u.query)
        parts = path.strip("/").split("/")
        if path == "/organization/spend_limit":
            return self._limit(url, self.org)
        if path == "/organization/projects":
            assert "include_archived" not in q            # archived projects are left out by default
            return self._cursor(self.projects, q)
        if len(parts) == 4 and parts[3] == "spend_limit":
            return self._limit(url, self.proj_limits.get(parts[2]))
        if len(parts) == 4 and parts[3] == "api_keys":
            assert q["status"] == ["active"]
            return self._cursor(self.keys.get(parts[2], []), q)
        if path == "/organization/costs":
            assert q["bucket_width"] == ["1d"] and sorted(q["group_by"]) == ["api_key_id", "project_id"]
            buckets = []
            for d, rows in sorted(self.costs.items()):
                t = int(datetime.fromisoformat(d).replace(tzinfo=timezone.utc).timestamp())
                buckets.append({"object": "bucket", "start_time": t, "end_time": t + 86400, "results": [
                    {"object": "organization.costs.result", "amount": {"value": usd, "currency": "usd"},
                     "line_item": None, "project_id": pid, "api_key_id": kid} for kid, pid, usd in rows]})
            return self._paged(buckets, q)
        if path == "/organization/usage/completions":
            assert q["bucket_width"] == ["1h"] and sorted(q["group_by"]) == ["api_key_id", "model"]
            buckets = []
            for h, rows in sorted(self.usage.items()):
                t = int(h.timestamp())
                buckets.append({"object": "bucket", "start_time": t, "end_time": t + 3600, "results": [
                    {"object": "organization.usage.completions.result", "input_tokens": tok, "output_tokens": 0,
                     "num_model_requests": 1, "project_id": None, "user_id": None, "api_key_id": kid, "model": m,
                     "batch": None, "service_tier": None} for kid, m, tok in rows]})
            return self._paged(buckets, q)
        raise AssertionError(f"unexpected URL {url}")


def project(pid, status="active"):
    return {"id": pid, "object": "organization.project", "name": f"P {pid}", "created_at": 1711471533,
            "archived_at": None if status == "active" else 1711471999, "status": status}


def days(n):
    return [(MIDNIGHT - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(n, -1, -1)]


def caps(fake, costs=True, opts=OPTS):
    c = spend.openai_costs(FAKE_ADMIN, NOW, fake) if costs else None
    return spend.audit_openai_caps(FAKE_ADMIN, opts, fake, c)


def by_rule(fs):
    return sorted((f.rule, f.severity, f.location) for f in fs)


# ------------------------------------------------------------------ caps audit

def test_admin_key_prefix():
    assert spend.is_openai_admin_key(FAKE_ADMIN) and not spend.is_openai_admin_key(FAKE_NORMAL)
    assert not spend.is_openai_admin_key("sk-" + "proj-admin-" + _H)


def test_uncapped_key_with_nothing_above_it_is_high():
    fake = FakeOpenAI([project("proj_a")], {"proj_a": [key_obj("key_capped", 5000), key_obj("key_open")]})
    fs, status = caps(fake)
    assert by_rule(fs) == [("spend.no-hard-limit", Severity.LOW, "openai:organization"),
                           ("spend.no-hard-limit", Severity.HIGH, "openai:project/proj_a/key/key_open")]
    high = [f for f in fs if f.severity == Severity.HIGH][0]
    assert "nothing caps it" in high.title and high.subject == "openai:proj_a:key_open:no-hard-limit"
    assert "Set hard limit" in high.remediation and "<project_id>" in high.remediation
    assert "1 of 2 active key(s)" in status


@pytest.mark.parametrize("org,proj,word", [(limit_obj("organization", 200000), None, "organization limit of $2,000.00"),
                                           (None, limit_obj("project", 30000), "project limit of $300.00")])
def test_key_capped_only_by_org_or_project_is_medium(org, proj, word):
    fake = FakeOpenAI([project("proj_a")], {"proj_a": [key_obj("key_open")]}, org=org,
                      proj_limits={"proj_a": proj} if proj else {})
    fs, _ = caps(fake, costs=False)
    f = [f for f in fs if f.location.endswith("key/key_open")][0]
    assert (f.rule, f.severity) == ("spend.no-hard-limit", Severity.MEDIUM) and word in f.title
    assert "One stolen key can spend all of" in f.detail
    assert f.subject == "openai:proj_a:key_open:no-hard-limit"          # same fingerprint as the HIGH variant


def test_inactive_status_means_configured_not_missing():
    # docs: `enforcing` while the limit blocks requests, `inactive` otherwise -> both mean a limit is set
    fake = FakeOpenAI([project("proj_a")], {"proj_a": [key_obj("key_ok", 2000, "inactive"),
                                                        key_obj("key_hit", 2000, "enforcing")]},
                      org=limit_obj("organization", 2000))
    fs, _ = caps(fake, costs=False)
    assert by_rule(fs) == [("spend.cap-reached", Severity.MEDIUM, "openai:project/proj_a/key/key_hit")]


def test_cap_too_high_with_floor():
    c = {d: [("key_big", "proj_a", 1.0), ("key_mid", "proj_a", 1.0)] for d in days(19)}   # $20 each in 30 days
    fake = FakeOpenAI([project("proj_a")], {"proj_a": [key_obj("key_big", 100000), key_obj("key_mid", 15000),
                                                        key_obj("key_tiny", 4000)]},
                      org=limit_obj("organization", 300000), proj_limits={"proj_a": limit_obj("project", 50000)},
                      costs=c)
    fs, _ = caps(fake)
    assert by_rule(fs) == [("spend.cap-too-high", Severity.MEDIUM, "openai:organization"),
                           ("spend.cap-too-high", Severity.MEDIUM, "openai:project/proj_a"),
                           ("spend.cap-too-high", Severity.MEDIUM, "openai:project/proj_a/key/key_big")]
    # key_mid: $150 < 10 x $20; key_tiny: $40 is under the $50 floor although it spent nothing
    assert "$1,000.00" in [f for f in fs if "key_big" in f.location][0].title
    fs2, _ = caps(fake, opts=SimpleNamespace(**{**vars(OPTS), "cap_floor_usd": 5000.0}))
    assert fs2 == []


def test_unreadable_limits_give_one_info_and_keep_key_high():
    fake = FakeOpenAI([project("proj_a"), project("proj_b")], {"proj_a": [key_obj("key_open")]}, org=403,
                      proj_limits={"proj_a": 403, "proj_b": 403})
    fs, status = caps(fake, costs=False)
    info = [f for f in fs if f.rule == "spend.caps-unreadable"]
    assert len(info) == 1 and info[0].severity == Severity.INFO and "Organization limits" in info[0].remediation
    high = [f for f in fs if f.rule == "spend.no-hard-limit"][0]
    assert high.severity == Severity.HIGH and "couldn't be read" in high.title
    assert "not compared with spend" in status


def test_pagination_archived_and_inactive_keys():
    projects = [project("proj_1"), project("proj_old", status="archived"), project("proj_2"), project("proj_3")]
    keys = {p: [key_obj(f"{p}_k{i}") for i in range(5)] for p in ("proj_1", "proj_2", "proj_3", "proj_old")}
    keys["proj_1"].append(key_obj("proj_1_revoked", key_status="inactive"))
    keys["proj_2"][0] = key_obj("proj_2_k0", owner="service_account")
    c = {d: [("proj_1_k0", "proj_1", 0.5)] for d in days(30)}
    fake = FakeOpenAI(projects, keys, org=limit_obj("organization", 100000), costs=c, page=2)
    cost = spend.openai_costs(FAKE_ADMIN, NOW, fake)
    assert sum(1 for u in fake.urls if "/costs" in u) == 4 and round(cost["keys"]["proj_1_k0"][days(0)[0]], 2) == 0.5
    fs, status = spend.audit_openai_caps(FAKE_ADMIN, OPTS, fake, cost)
    locs = {f.location for f in fs if f.rule == "spend.no-hard-limit"}
    assert len(locs) == 15 and not any("proj_old" in x or "revoked" in x for x in locs)
    assert any("after=" in u for u in fake.urls if u.split("?")[0].endswith("/projects"))
    assert any("after=" in u for u in fake.urls if "/api_keys" in u)
    assert "service account" in [f.title for f in fs if "proj_2_k0" in f.location][0]
    assert "0 of 15 active key(s) in 3 project(s)" in status


# ------------------------------------------------------------------ tripwire

HOUR = NOW.replace(minute=0)


def normal_usage(extra=None):
    u = {HOUR - timedelta(hours=h): [("key_mine", "gpt-5.4-mini", 20000)] for h in range(2, 160, 3)}
    for h, rows in (extra or {}).items():
        u[h] = u.get(h, []) + rows
    return u


def test_tripwire_spike_new_key_new_model_and_hour_spike():
    st = {}
    c = {d: [("key_mine", "proj_a", 3.0)] for d in days(10)}
    fake = FakeOpenAI([], {}, costs=c, usage=normal_usage({HOUR: [("key_mine", "gpt-5.4-mini", 1000)]}))
    assert spend.check_openai(FAKE_ADMIN, st, NOW, OPTS, fake) == []          # first run: learns keys and models
    assert st["openai"]["status"].startswith("normal")
    c[days(0)[-1]] = [("key_mine", "proj_a", 3.0), ("key_evil", "proj_a", 400.0)]
    fake = FakeOpenAI([], {}, costs=c, usage=normal_usage({HOUR: [("key_mine", "gpt-5.4-mini", 900000),
                                                                  ("key_evil", "o9-pro", 5000000)]}))
    fs = spend.check_openai(FAKE_ADMIN, st, NOW, OPTS, fake)
    got = sorted((f.rule, f.subject) for f in fs)
    today = NOW.strftime("%Y-%m-%d")
    assert got == [("spend.new-key", "openai:newkey:key_evil"), ("spend.new-model", "openai:newmodel:o9-pro"),
                   ("spend.spike", f"openai:key_evil:spike:{today}"),
                   ("spend.spike", f"openai:key_mine:hour-spike:{today}")]
    assert all(f.severity >= Severity.MEDIUM for f in fs)
    assert "key_evil" in st["openai"]["seen_keys"] and "o9-pro" in st["openai"]["seen_models"]
    assert spend.check_openai(FAKE_ADMIN, st, NOW, OPTS, fake) and not [            # third run: no longer new
        f for f in spend.check_openai(FAKE_ADMIN, st, NOW, OPTS, fake) if f.rule.startswith("spend.new")]
    blob = json.dumps(st)
    assert FAKE_ADMIN not in blob and "sk-" not in blob


def test_org_spike_only_without_a_key_spike():
    c = {d: [(None, None, 2.0)] for d in days(10)}
    c[days(0)[-1]] = [(None, None, 50.0)]
    fs = spend.check_openai(FAKE_ADMIN, {}, NOW, OPTS, FakeOpenAI([], {}, costs=c))
    assert [(f.rule, f.subject) for f in fs] == [("spend.spike", f"openai:spike:{NOW:%Y-%m-%d}")]


# ------------------------------------------------------------------ CLI

def _run(tmp_path, args, get, env_text, capsys=None):
    env = tmp_path / ".env"
    env.write_text(env_text)
    state = tmp_path / "dir with space" / "spend state.json"
    rc = spend.run(["--env-file", str(env), "--state", str(state)] + args, get=get, now=NOW)
    return rc, state


def never(url, headers, timeout=20):
    raise AssertionError(f"request made: {url}")


def test_normal_key_only_is_info_and_never_sent(tmp_path, capsys):
    rc, state = _run(tmp_path, ["--json", "--provider", "openai"], never, f"OPENAI_API_KEY={FAKE_NORMAL}\n")
    out = capsys.readouterr().out
    d = json.loads(out)
    assert rc == 0 and [f["rule"] for f in d["findings"]] == ["spend.admin-key-needed"]
    assert d["findings"][0]["severity"] == "info"
    assert FAKE_NORMAL not in out and FAKE_NORMAL not in state.read_text()


def test_wrong_prefix_admin_var_is_not_sent(tmp_path, capsys):
    rc, _ = _run(tmp_path, ["--provider", "openai"], never, f"OPENAI_ADMIN_KEY={FAKE_NORMAL}\n")
    out = capsys.readouterr().out
    assert rc == 0 and "isn't an Admin key; not sent" in out and FAKE_NORMAL not in out


def test_caps_only_json_never_contains_key_and_skips_tripwires(tmp_path, capsys):
    fake = FakeOpenAI([project("proj_a")], {"proj_a": [key_obj("key_open")]})
    env = f"OPENAI_ADMIN_KEY={FAKE_ADMIN}\nOPENROUTER_API_KEY=sk-or-v1-{_H}{_H}\n"
    rc, state = _run(tmp_path, ["--caps", "--json"], fake, env)
    out = capsys.readouterr().out
    d = json.loads(out)
    assert rc == 1 and {f["rule"] for f in d["findings"]} == {"spend.no-hard-limit"}
    assert not any("/usage/" in u for u in fake.urls)                     # tripwire skipped; OpenRouter not called
    assert FAKE_ADMIN not in out and FAKE_ADMIN not in state.read_text() and _H not in out
    assert "caps:" in d["status"]["openai"]
    assert state.exists() and (os.name == "nt" or state.stat().st_mode & 0o777 == 0o600)


def test_no_caps_skips_audit(tmp_path, capsys):
    fake = FakeOpenAI([project("proj_a")], {}, costs={d: [("k", "proj_a", 1.0)] for d in days(10)})
    rc, _ = _run(tmp_path, ["--no-caps", "--provider", "openai"], fake, f"OPENAI_ADMIN_KEY={FAKE_ADMIN}\n")
    assert rc == 0 and not any("/projects" in u or "spend_limit" in u for u in fake.urls)
    assert any("/usage/completions" in u for u in fake.urls)


def test_default_run_does_caps_and_tripwire_and_telegram_change(tmp_path, monkeypatch, capsys):
    sent = []
    monkeypatch.setattr(spend.report, "resolve_telegram", lambda *a: ("t", "c"))
    monkeypatch.setattr(spend.report, "send_telegram", lambda text, **k: (sent.append(text), (True, "ok"))[1])
    keys = {"proj_a": [key_obj("key_open")]}
    c = {d: [("key_open", "proj_a", 1.0)] for d in days(10)}
    fake = FakeOpenAI([project("proj_a")], keys, org=limit_obj("organization", 5000), costs=c, usage=normal_usage())
    args = ["--provider", "openai", "--telegram", "change"]
    rc, state = _run(tmp_path, args, fake, f"OPENAI_ADMIN_KEY={FAKE_ADMIN}\n")
    assert rc == 1 and len(sent) == 1 and "no hard spend limit of its own" in sent[0]
    assert any("/usage/completions" in u for u in fake.urls) and any("/spend_limit" in u for u in fake.urls)
    assert spend.run(["--env-file", str(tmp_path / ".env"), "--state", str(state)] + args, get=fake, now=NOW) == 1
    assert len(sent) == 1                                                 # same findings: silent
    keys["proj_a"] = [key_obj("key_open", 3000)]                         # owner set a $30 hard limit
    assert spend.run(["--env-file", str(tmp_path / ".env"), "--state", str(state)] + args, get=fake, now=NOW) == 0
    assert len(sent) == 2 and "Back to normal" in sent[1]
    out = capsys.readouterr().out
    assert FAKE_ADMIN not in out and FAKE_ADMIN not in state.read_text() and FAKE_ADMIN not in "".join(sent)


def test_costs_forbidden_still_audits_caps(tmp_path, capsys):
    class NoCosts(FakeOpenAI):
        def __call__(self, url, headers, timeout=20):
            if "/costs" in url:
                self.urls.append(url)
                raise _err(url, 403)
            return super().__call__(url, headers, timeout)
    fake = NoCosts([project("proj_a")], {"proj_a": [key_obj("key_open")]}, org=limit_obj("organization", 9000))
    rc, _ = _run(tmp_path, ["--provider", "openai"], fake, f"OPENAI_ADMIN_KEY={FAKE_ADMIN}\n")
    out = capsys.readouterr().out
    assert rc == 1 and "no hard spend limit of its own" in out and "OpenAI: HTTP 403" in out
    assert "Costs API HTTP 403" in out


# ------------------------------------------------------------------ safety

def test_host_allowlist():
    for bad in ("https://api.openai.com.evil.example/v1/organization/projects",
                "http://api.openai.com/v1/organization/projects", "https://api.openai.com/v2/x",
                "https://evil.example/?u=https://api.openai.com/v1/"):
        with pytest.raises(ValueError):
            spend._get(bad, {})


def test_get_only(monkeypatch):
    seen = []

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        seen.append((req.get_method(), req.full_url))
        return Resp(b'{"object": "list", "data": [], "has_more": false}')
    monkeypatch.setattr(spend.urllib.request, "urlopen", fake_urlopen)
    spend._get("https://api.openai.com/v1/organization/projects?limit=100", {"Authorization": "Bearer x"})
    assert seen == [("GET", "https://api.openai.com/v1/organization/projects?limit=100")]
    src = Path(spend.__file__).read_text(encoding="utf-8")
    assert src.count("method=") == 1 and 'method="GET"' in src         # no POST/PATCH/DELETE anywhere


def test_offline_audit_points_openai_keys_at_caps():
    f = Finding(rule="secret.exposed", category="secrets", severity=Severity.HIGH,
                title="OpenAI-style API key in .env", location="/home/u/.env", subject="OpenAI-style API key:abcd")
    fp = f.fingerprint
    respond.enrich([f], Path("/nonexistent-home"))
    assert "asca spend --caps" in f.remediation and "Set hard limit" in f.remediation and f.fingerprint == fp
