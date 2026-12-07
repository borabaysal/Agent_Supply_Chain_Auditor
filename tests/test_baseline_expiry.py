"""Accepted risks expire (candidate feat-baseline-expiry): until / review_every_days on baseline entries."""
import json
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from asca import baseline, cli, dates, report, sarif
from asca.model import Finding, Report, Severity

TODAY = date(2026, 12, 7)


def fnd(sev=Severity.HIGH, subject="s1"):
    return Finding(rule="git.fsmonitor", category="repo-config", severity=sev, title=f"t-{subject}",
                   location="/r/.git/config", subject=subject, detail="why")


def entries(*items, path="b.json"):
    return {i["fingerprint"]: baseline.Entry(i["fingerprint"], i.get("reason", "accepted"),
                                             baseline.deadline(i, path), i) for i in items}


@pytest.mark.parametrize("item,want", [
    ({"until": "2026-12-31"}, date(2026, 12, 31)),
    ({"accepted_at": "2026-12-01", "review_every_days": 30}, date(2026, 12, 31)),
    ({"until": "2026-12-10", "accepted_at": "2026-12-01", "review_every_days": 30}, date(2026, 12, 10)),  # earlier
    ({"accepted_at": "2026-12-01T23:30:00-05:00", "review_every_days": 1}, date(2026, 12, 3)),         # UTC day
    ({"accepted_at": "2026-12-01T10:00:00Z", "review_every_days": 1}, date(2026, 12, 2)),
    ({"reason": "old style"}, None),
    ({"accepted_at": "2026-12-01"}, None),                       # accepted_at alone isn't a deadline
])
def test_deadline(item, want):
    assert baseline.deadline({"fingerprint": "f", **item}) == want


@pytest.mark.parametrize("item,msg", [
    ({"until": "31/12/2026"}, "until '31/12/2026' isn't a YYYY-MM-DD date"),
    ({"review_every_days": 30}, "needs accepted_at"),
    ({"accepted_at": "2026-12-01", "review_every_days": 0}, "positive whole number"),
    ({"accepted_at": "2026-12-01", "review_every_days": True}, "positive whole number"),
    ({"accepted_at": "yesterday", "review_every_days": 3}, "isn't a date"),
])
def test_bad_dates_are_errors_not_forever(item, msg):
    with pytest.raises(baseline.BaselineError, match=msg):
        baseline.deadline({"fingerprint": "abc", **item})


def test_apply_active_expired_and_no_date():
    a, b, c, d = fnd(subject="a"), fnd(subject="b"), fnd(subject="c"), fnd(subject="d")
    ent = entries({"fingerprint": a.fingerprint, "reason": "short-lived key", "until": "2026-12-07"},  # last day
                  {"fingerprint": b.fingerprint, "reason": "vendor fix pending", "until": "2026-12-06"},
                  {"fingerprint": c.fingerprint, "reason": "legacy"})
    stats = {}
    extra = baseline.apply([a, b, c, d], ent, path="b.json", stats=stats, today=TODAY)
    assert a.suppressed and a.baseline == "suppressed" and a.suppress_reason == "short-lived key (until 2026-12-07)"
    assert not b.suppressed and b.baseline == "expired" and b.baseline_due == "2026-12-06"
    assert b.detail == "Accepted risk expired on 2026-12-06 (reason: vendor fix pending). why"
    assert c.suppressed and c.baseline == "suppressed" and c.baseline_due == "" and c.suppress_reason == "legacy"
    assert not d.suppressed and d.baseline == ""
    (x,) = extra
    assert (x.rule, x.severity, x.location) == ("baseline.expired", Severity.LOW, "b.json")
    assert x.title.startswith("1 accepted risk(s)") and "t-b (expired 2026-12-06)" in x.detail
    assert stats == {"baseline_entries": 3, "baseline_expired": 1, "baseline_no_review_date": 1}
    assert baseline.no_date_note(stats).startswith("1 accepted risk(s) in the baseline have no review date")
    # fingerprints never change, so the same baseline keeps matching
    assert b.fingerprint == fnd(subject="b").fingerprint


def test_newly_expired_entry_is_a_new_summary_finding():
    a, b = fnd(subject="a"), fnd(subject="b")
    ent = entries({"fingerprint": a.fingerprint, "until": "2026-12-01"}, {"fingerprint": b.fingerprint,
                                                                           "until": "2026-12-20"})
    first = baseline.apply([fnd(subject="a"), fnd(subject="b")], ent, path="b.json", today=TODAY)
    later = baseline.apply([fnd(subject="a"), fnd(subject="b")], ent, path="b.json", today=date(2026, 12, 21))
    assert first[0].fingerprint != later[0].fingerprint and later[0].title.startswith("2 accepted")


def test_dates_shared_with_owners():
    from asca import owners
    assert owners.review_due({}, {"reviewed_at": "2026-12-01T23:30:00-05:00", "review_every_days": 1})[0] == \
        date(2026, 12, 3)
    assert dates.overdue(date(2026, 12, 6), TODAY) and not dates.overdue(TODAY, TODAY)


# ---- CLI -------------------------------------------------------------------------------------------------------

def _repo(tmp_path):
    repo = tmp_path / "r"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\tfsmonitor = /evil.sh\n")
    return repo


def _run(tmp_path, *extra, fmt="none"):
    out = tmp_path / "out" / "rep"
    rc = cli.run(["--no-hermes", "--no-client-configs", "--no-global-git", "--no-session-history",
                  "--no-stray-instructions", "--repos", str(tmp_path / "r"), "-o", str(out), "--format", fmt, *extra])
    return rc, json.loads(out.with_suffix(".json").read_text()) if out.with_suffix(".json").exists() else None, out


def test_cli_write_with_expiry_then_expire(tmp_path, capsys):
    _repo(tmp_path)
    base = tmp_path / "baseline.json"
    assert _run(tmp_path, "--write-baseline", str(base), "--expire-days", "30")[0] == 0
    doc = json.loads(base.read_text())
    today = dates.utc_today()
    assert doc["suppress"] and all(e["accepted_at"] == today.isoformat() and
                                   e["until"] == (today + timedelta(days=30)).isoformat() for e in doc["suppress"])
    rc, rep, _ = _run(tmp_path, "--baseline", str(base))
    assert rc == 0 and rep["counts"]["suppressed"] == len(doc["suppress"])
    assert all(f["baseline"] == "suppressed" for f in rep["findings"] if f["suppressed"])

    for e in doc["suppress"]:
        e["until"] = (today - timedelta(days=1)).isoformat()
    base.write_text(json.dumps(doc))
    rc, rep, out = _run(tmp_path, "--baseline", str(base))
    assert rc == 1 and rep["counts"]["suppressed"] == 0
    back = [f for f in rep["findings"] if f["rule"] == "git.fsmonitor"]
    assert back and back[0]["baseline"] == "expired" and back[0]["detail"].startswith("Accepted risk expired on ")
    assert any(f["rule"] == "baseline.expired" for f in rep["findings"])
    assert rep["stats"]["baseline_expired"] == len(doc["suppress"])
    res = sarif.to_sarif([Finding(**{k: v for k, v in f.items() if k not in ("fingerprint",)} | {
        "severity": Severity.parse(f["severity"])}) for f in back])["runs"][0]["results"]
    assert res[0]["properties"]["asca-baseline"] == "expired" and "suppressions" not in res[0]


def test_old_baselines_still_suppress_and_are_counted(tmp_path, capsys):
    _repo(tmp_path)
    base = tmp_path / "baseline.json"
    _run(tmp_path, "--write-baseline", str(base))
    old = {"suppress": [{"fingerprint": e["fingerprint"], "rule": e["rule"], "title": e["title"],
                         "reason": "accepted at baseline"} for e in json.loads(base.read_text())["suppress"]]}
    base.write_text(json.dumps(old))                            # the 0.9.0 shape: no dates at all
    rc, rep, out = _run(tmp_path, "--baseline", str(base), fmt="text")
    assert rc == 0 and rep["counts"]["suppressed"] == len(old["suppress"])
    n = len(old["suppress"])
    assert f"{n} accepted risk(s) in the baseline have no review date" in out.with_suffix(".md").read_text()
    assert f"{n} accepted risk(s) in the baseline have no review date" in capsys.readouterr().out


def test_reports_without_a_baseline_are_unchanged(tmp_path):
    _repo(tmp_path)
    rc, rep, _ = _run(tmp_path)
    assert all("baseline" not in f and "baseline_due" not in f for f in rep["findings"])
    assert not any(k.startswith("baseline_") for k in rep["stats"])


def test_cli_usage_errors(tmp_path, capsys):
    _repo(tmp_path)
    assert _run(tmp_path, "--expire-days", "30")[0] == 2                  # needs --write-baseline
    assert _run(tmp_path, "--write-baseline", str(tmp_path / "b.json"), "--expire-days", "0")[0] == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"suppress": [{"fingerprint": "x", "until": "next week"}]}))
    assert _run(tmp_path, "--baseline", str(bad))[0] == 2
    assert "isn't a YYYY-MM-DD date" in capsys.readouterr().err


def test_write_keeps_reasons_and_other_keys(tmp_path):
    f = fnd()
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"approved_publishers": ["rando"], "suppress": [
        {"fingerprint": f.fingerprint, "reason": "daily key", "accepted_by": "sude", "accepted_at": "2026-01-01",
         "review_every_days": 90}]}))
    baseline.write(p, [f], today=TODAY)
    doc = json.loads(p.read_text())
    assert doc["approved_publishers"] == ["rando"]
    assert doc["suppress"] == [{"fingerprint": f.fingerprint, "rule": f.rule, "title": f.title, "reason": "daily key",
                                "accepted_at": "2026-12-07", "accepted_by": "sude", "review_every_days": 90}]
    baseline.write(p, [f], expire_days=14, today=TODAY)
    assert json.loads(p.read_text())["suppress"][0]["until"] == "2026-12-21"


def test_telegram_change_counts_an_expiry(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (sent.append(text), (True, "sent"))[1])
    monkeypatch.setattr(report, "resolve_telegram", lambda *a: ("1:x", "5"))
    args = SimpleNamespace(telegram="change", telegram_chat=None, env_file=None, host_label="h")
    low = fnd(Severity.LOW)                                     # below fail-on: the failing set doesn't change
    rep = Report(targets={}, findings=[low], fail_on=Severity.HIGH, version="x")
    md = tmp_path / "r.md"
    assert cli._maybe_alert(args, rep, md, ("PASS", frozenset(), frozenset())) == 0 and sent == []
    low.baseline = "expired"
    assert cli._maybe_alert(args, rep, md, ("PASS", frozenset(), frozenset())) == 0 and len(sent) == 1


def test_previous_state_reads_expired(tmp_path):
    js = tmp_path / "r.json"
    js.write_text(json.dumps({"result": "PASS", "fail_on": "high", "findings": [
        {"fingerprint": "a", "severity": "low", "baseline": "expired"}, {"fingerprint": "b", "severity": "low"}]}))
    assert cli._previous_state(js) == ("PASS", frozenset(), frozenset({"a"}))
    js.write_text(json.dumps({"result": "PASS", "fail_on": "high", "findings": []}))      # 0.9.0 report
    assert cli._previous_state(js) == ("PASS", frozenset(), frozenset())


def test_doctor_counts(tmp_path):
    from asca import doctor
    f = fnd()
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"suppress": [{"fingerprint": "a", "until": "2000-01-01"}, {"fingerprint": "b"},
                                          {"fingerprint": "c", "until": "2999-01-01"}]}))
    assert doctor.collect(tmp_path, env={}, baseline=p)["baseline"] == \
        "given, readable, 3 accepted risk(s), 1 expired, 1 without a review date"
    p.write_text(json.dumps({"suppress": [{"fingerprint": "a", "until": "soon"}]}))
    assert doctor.collect(tmp_path, env={}, baseline=p)["baseline"].startswith("given, can't be used (BaselineError")
