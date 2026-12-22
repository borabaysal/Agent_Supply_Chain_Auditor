"""`--format ndjson` (+ `--ocsf`) for SIEM ingestion: the main audit, check-repo and asca-skills scan."""
import io
import json
import os
import subprocess
import sys
import time
from datetime import date, timedelta
from pathlib import Path

import pytest

from asca import cli, demo, fsutil, ndjson

ROOT = Path(__file__).resolve().parent.parent
ENVELOPE = {"type", "time", "host", "asca_version", "tool"}


@pytest.fixture
def planted(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)       # --home-only sets the global; restored after the test
    home = tmp_path / "home"
    home.mkdir()
    facts = demo.plant(home)
    return {"home": home, "facts": facts, "tmp": tmp_path}


def _audit(p, fmt, *extra):
    home = p["home"]
    with demo.fake_env(home):
        try:
            return demo._capture(cli.run, ["--home-only", "--no-hermes", "--repos", str(home / "work"),
                                           "--format", fmt, "-o", str(p["tmp"] / "rep" / "asca-report"),
                                           "--host-label", "siem-test-host", *extra])
        finally:
            fsutil.HOME_ONLY = False


def _lines(text):
    assert text.endswith("\n")
    rows = text.split("\n")[:-1]
    for r in rows:
        assert r == r.strip() and "\r" not in r                   # one compact object per line
    return [json.loads(r) for r in rows]


def _strip(line):
    return {k: v for k, v in line.items() if k not in ENVELOPE and k != "baseline"}


def _get(obj, dotted):
    for part in dotted.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def _check_ocsf(ev):
    for attr in ndjson.OCSF_REQUIRED:
        v = _get(ev, attr)
        assert v not in (None, "", {}), (attr, ev)
    assert ev["class_uid"] == 2004 and ev["category_uid"] == 2 and ev["activity_id"] == 1
    assert ev["type_uid"] == ev["class_uid"] * 100 + ev["activity_id"] == 200401
    assert isinstance(ev["time"], int) and ev["time"] > 1_600_000_000_000          # epoch milliseconds
    assert ev["metadata"]["version"] == ndjson.OCSF_VERSION
    assert ev["metadata"]["product"]["name"] == "asca"
    assert ev["finding_info"]["types"] == [ev["unmapped"]["rule"]]
    assert ev["status_id"] in (1, 3)


# ---------------------------------------------------------------- main audit


def test_audit_ndjson_matches_json_field_for_field(planted):
    rc_json, text_json = _audit(planted, "json")
    rc_nd, text_nd = _audit(planted, "ndjson")
    doc = json.loads(text_json)
    lines = _lines(text_nd)
    findings, summary = lines[:-1], lines[-1]
    assert rc_json == rc_nd == 1
    assert len(findings) == len(doc["findings"]) > 5 and summary["type"] == "summary"
    assert all(x["type"] == "finding" for x in findings)
    assert [x["fingerprint"] for x in findings] == [f["fingerprint"] for f in doc["findings"]]   # same order
    for line, f in zip(findings, doc["findings"]):
        assert _strip(line) == {k: v for k, v in f.items() if k != "baseline"}
        assert line["host"] == "siem-test-host" and line["asca_version"] == doc["version"]
        assert line["baseline"] is None                         # no --baseline
        assert line["time"] == summary["scan_end"]
        assert line["severity"] in ("critical", "high", "medium", "low", "info")
    assert summary["counts"] == doc["counts"] and summary["result"] == doc["result"] == "FAIL"
    assert summary["fail_on"] == "high" and summary["findings"] == len(findings)
    assert summary["suppressed"] == 0 and summary["host"] == "siem-test-host"
    assert summary["scan_start"] <= summary["scan_end"] and summary["duration_s"] >= 0
    for k in ("scan_start", "scan_end", "time"):
        assert summary[k].endswith("Z") and "T" in summary[k]


def test_audit_ndjson_is_deterministic_apart_from_times(planted):
    a = _lines(_audit(planted, "ndjson")[1])
    b = _lines(_audit(planted, "ndjson")[1])
    drop = {"time", "scan_start", "scan_end", "duration_s"}
    assert [{k: v for k, v in x.items() if k not in drop} for x in a] == \
           [{k: v for k, v in x.items() if k not in drop} for x in b]


def test_redaction_parity_no_raw_secret(planted):
    facts = planted["facts"]
    _, text_json = _audit(planted, "json")
    _, text_nd = _audit(planted, "ndjson")
    _, text_ocsf = _audit(planted, "ndjson", "--ocsf")
    for text in (text_json, text_nd, text_ocsf):
        assert facts["key"] not in text and facts["password"] not in text
    doc = json.loads(text_json)
    secret_rows = [f for f in doc["findings"] if f["rule"].startswith("secret.")]
    assert secret_rows, "demo plants a fake key"
    nd = {x["fingerprint"]: x for x in _lines(text_nd)[:-1]}
    ocsf = {x["finding_info"]["uid"]: x for x in _lines(text_ocsf)}
    for f in secret_rows:                                     # the same masked preview, nothing more
        assert nd[f["fingerprint"]]["title"] == f["title"] and nd[f["fingerprint"]]["subject"] == f["subject"]
        assert ocsf[f["fingerprint"]]["finding_info"]["title"] == f["title"]
        assert ocsf[f["fingerprint"]]["finding_info"]["desc"] == f["detail"]


def test_ocsf_lines_validate_and_map_severity(planted):
    rc_json, text_json = _audit(planted, "json")
    rc, text = _audit(planted, "ndjson", "--ocsf")
    doc = json.loads(text_json)
    events = _lines(text)
    assert rc == rc_json == 1
    assert len(events) == len(doc["findings"])                 # no summary line under --ocsf
    sev = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    for ev, f in zip(events, doc["findings"]):
        _check_ocsf(ev)
        assert ev["finding_info"]["uid"] == f["fingerprint"] and ev["finding_info"]["title"] == f["title"]
        assert ev["severity_id"] == sev[f["severity"]] and ev["unmapped"]["severity"] == f["severity"]
        assert ev["device"]["hostname"] == "siem-test-host"
        assert ev["resources"][0]["name"] == f["location"]
        assert ev["metadata"]["product"]["version"] == doc["version"]
        if f.get("remediation"):
            assert ev["remediation"]["desc"] == f["remediation"]
        assert ev["status_id"] == 1


def test_baseline_states_new_suppressed_expired(planted):
    _, text_json = _audit(planted, "json")
    fps = [f["fingerprint"] for f in json.loads(text_json)["findings"]]
    base = planted["tmp"] / "baseline.json"
    yesterday = (date.today() - timedelta(days=2)).isoformat()
    base.write_text(json.dumps({"suppress": [
        {"fingerprint": fps[0], "reason": "accepted for the test", "accepted_at": "2026-01-01",
         "until": "2099-01-01"},
        {"fingerprint": fps[1], "reason": "was accepted", "accepted_at": "2026-01-01", "until": yesterday},
    ]}), encoding="utf-8")
    rc_j, tj = _audit(planted, "json", "--baseline", str(base))
    rc_n, tn = _audit(planted, "ndjson", "--baseline", str(base))
    rc_o, to = _audit(planted, "ndjson", "--ocsf", "--baseline", str(base))
    assert rc_j == rc_n == rc_o
    doc = json.loads(tj)
    lines = _lines(tn)
    states = {x["fingerprint"]: x["baseline"] for x in lines[:-1]}
    assert states[fps[0]] == "suppressed" and states[fps[1]] == "expired"
    assert set(states.values()) == {"new", "suppressed", "expired"}
    for line, f in zip(lines[:-1], doc["findings"]):
        assert _strip(line) == {k: v for k, v in f.items() if k != "baseline"}
        assert line["baseline"] == f.get("baseline", "new")
    summary = lines[-1]
    assert summary["baseline"] is True and summary["suppressed"] == doc["counts"]["suppressed"] == 1
    assert summary["baseline_expired"] == 1 and summary["counts"] == doc["counts"]
    ev = {e["finding_info"]["uid"]: e for e in _lines(to)}
    for e in ev.values():
        _check_ocsf(e)
    assert ev[fps[0]]["status_id"] == 3 and ev[fps[0]]["status"] == "Suppressed"
    assert "accepted for the test" in ev[fps[0]]["status_detail"]
    assert ev[fps[1]]["status_id"] == 1 and yesterday in ev[fps[1]]["status_detail"]
    assert ev[fps[1]]["unmapped"]["baseline"] == "expired"


def test_ocsf_without_ndjson_is_a_usage_error(planted, capsys):
    rc, out = _audit(planted, "json", "--ocsf")
    assert rc == 2 and out == ""
    assert "--ocsf needs --format ndjson" in capsys.readouterr().err


def test_sarif_and_json_unchanged_by_the_new_flag():
    choices = next(a for a in cli.build_parser()._actions if "--format" in a.option_strings).choices
    assert tuple(choices) == ("text", "json", "sarif", "ndjson", "none")


# ---------------------------------------------------------------- check-repo


def test_check_repo_ndjson_and_ocsf(planted):
    repo = planted["facts"]["repo"]
    rc_j, tj = demo._capture(cli.run, ["check-repo", str(repo), "--format", "json"])
    rc_n, tn = demo._capture(cli.run, ["check-repo", str(repo), "--format", "ndjson", "--host-label", "h1"])
    rc_o, to = demo._capture(cli.run, ["check-repo", str(repo), "--format", "ndjson", "--ocsf"])
    doc = json.loads(tj)
    lines = _lines(tn)
    assert rc_j == rc_n == rc_o == 1
    assert len(lines) == len(doc["findings"]) + 1 and len(doc["findings"]) >= 1
    for line, f in zip(lines[:-1], doc["findings"]):
        assert _strip(line) == f and line["tool"] == "asca check-repo" and line["host"] == "h1"
    s = lines[-1]
    assert s["type"] == "summary" and s["result"] == "FAIL" and s["fail_on"] == "medium"
    assert s["verdict"] == doc["verdict"] and s["path"] == doc["path"]
    assert sum(s["counts"][k] for k in ("critical", "high", "medium", "low", "info")) == len(doc["findings"])
    events = _lines(to)
    assert len(events) == len(doc["findings"])
    for e in events:
        _check_ocsf(e)


def test_check_repo_clean_folder_passes_with_only_a_summary(tmp_path):
    (tmp_path / "README.md").write_text("hello\n", encoding="utf-8")
    rc, text = demo._capture(cli.run, ["check-repo", str(tmp_path), "--format", "ndjson"])
    lines = _lines(text)
    assert rc == 0 and len(lines) == 1 and lines[0]["result"] == "PASS" and lines[0]["findings"] == 0
    rc, text = demo._capture(cli.run, ["check-repo", str(tmp_path), "--format", "ndjson", "--ocsf"])
    assert rc == 0 and text == ""
    rc, _ = demo._capture(cli.run, ["check-repo", str(tmp_path), "--ocsf"])
    assert rc == 2


# ---------------------------------------------------------------- asca-skills scan


def test_skills_scan_ndjson(tmp_path):
    from asca.skillscan import cli as scli
    root = tmp_path / "skills"
    (root / "helper").mkdir(parents=True)
    (root / "helper" / "SKILL.md").write_text("---\nname: helper\n---\nSummarise text, naïvely ✅.\n", encoding="utf-8")
    base = ["--dir", str(tmp_path / "st"), "--hermes-home", str(tmp_path / "nohome"), "scan", str(root),
            "--no-apps", "--host-label", "h2"]
    rc_j, tj = demo._capture(scli.run, base + ["--format", "json"])
    rc_n, tn = demo._capture(scli.run, base + ["--format", "ndjson"])
    doc = json.loads(tj)
    lines = _lines(tn)
    assert rc_j == rc_n
    assert len(lines) == len(doc["findings"]) + 1
    assert [x["fingerprint"] for x in lines[:-1]] == [f["fingerprint"] for f in doc["findings"]]
    assert lines[-1]["tool"] == "asca-skills" and lines[-1]["counts"] == doc["counts"]
    assert lines[-1]["result"] == doc["result"] and lines[-1]["blocked"] == 0
    rc_o, to = demo._capture(scli.run, base + ["--format", "ndjson", "--ocsf"])
    assert rc_o == rc_j and len(_lines(to) if to else []) == len(doc["findings"])
    assert demo._capture(scli.run, base + ["--ocsf"])[0] == 2


# ---------------------------------------------------------------- rendering and streams


def _doc(*titles):
    sevs = ["critical", "high", "medium", "low", "info"]
    return {"tool": "agent-supply-chain-auditor", "version": "9.9.9", "result": "FAIL", "fail_on": "high",
            "findings": [{"rule": f"r.{i}", "category": "c", "severity": sevs[i % 5], "title": t,
                          "location": f"/x/{i}", "subject": "", "detail": "d", "remediation": "",
                          "suppressed": False, "suppress_reason": "", "fingerprint": f"{i:016x}"}
                         for i, t in enumerate(titles)]}


def test_render_severity_table_and_compact_lines():
    titles = ["a", "b", "c", "d", "e"]
    text = ndjson.render(_doc(*titles), host="h", started=1_800_000_000.0, ended=1_800_000_002.5, ocsf=True)
    evs = _lines(text)
    assert [e["severity_id"] for e in evs] == [5, 4, 3, 2, 1]
    assert [e["severity"] for e in evs] == ["Critical", "High", "Medium", "Low", "Informational"]
    assert all(e["time"] == 1_800_000_002_500 for e in evs) and "remediation" not in evs[0]
    native = _lines(ndjson.render(_doc(*titles), host="h", started=1_800_000_000.0, ended=1_800_000_002.5))
    assert native[-1]["duration_s"] == 2.5 and native[-1]["counts"]["critical"] == 1
    assert native[-1]["scan_start"] == "2027-01-15T08:00:00.000Z"
    assert ", " not in text and ": " not in text.replace("Detection Finding: Create", "")


def test_write_to_cp1252_stream_emits_utf8_and_lf():
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", newline="\r\n")   # Windows redirected stdout
    text = ndjson.render(_doc("naïve ✅ 漢字 — title"), host="h", started=0.0, ended=1.0)
    ndjson.write(text, stream)
    data = raw.getvalue()
    assert b"\r" not in data and data.decode("utf-8") == text
    assert json.loads(data.decode("utf-8").splitlines()[0])["title"] == "naïve ✅ 漢字 — title"


def test_redirected_stdout_cp1252_subprocess_does_not_crash(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    (repo / "naïve-✅.md").write_text("hi\n", encoding="utf-8")
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONPATH=str(ROOT))
    out = tmp_path / "out.ndjson"
    with open(out, "wb") as fh:                                          # stdout redirected to a file
        r = subprocess.run([sys.executable, "-m", "asca", "check-repo", str(repo), "--format", "ndjson"],
                           stdout=fh, stderr=subprocess.PIPE, env=env, cwd=str(tmp_path), timeout=300)
    assert r.returncode in (0, 1), r.stderr.decode("utf-8", "replace")
    data = out.read_bytes()
    assert b"\r\n" not in data
    lines = _lines(data.decode("utf-8"))
    assert lines[-1]["type"] == "summary" and any(ord(ch) > 127 for ch in lines[-1]["verdict"])


def test_append_friendly(tmp_path):
    """Two runs appended to one file stay one valid object per line (the `>> asca.ndjson` forwarder setup)."""
    f = tmp_path / "asca.ndjson"
    for _ in range(2):
        with open(f, "ab") as fh:
            ndjson.write(ndjson.render(_doc("x", "y"), host="h", started=time.time() - 1, ended=time.time()),
                         io.TextIOWrapper(fh, encoding="utf-8"))
    rows = _lines(f.read_text(encoding="utf-8"))
    assert [r["type"] for r in rows] == ["finding", "finding", "summary"] * 2


def test_telegram_status_goes_to_stderr_under_ndjson(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    from asca import report
    from asca.model import Report, Severity
    monkeypatch.setattr(report, "send_telegram", lambda text, **k: (True, "sent"))
    monkeypatch.setattr(report, "resolve_telegram", lambda *a: ("1:x", "5"))
    rep = Report(targets={}, findings=[], fail_on=Severity.HIGH, version="x")
    for fmt, unchanged in (("ndjson", ("PASS", frozenset(), frozenset())), ("ndjson", None), ("json", None)):
        args = SimpleNamespace(telegram="change", telegram_chat=None, env_file=None, host_label="h", format=fmt)
        assert cli._maybe_alert(args, rep, tmp_path / "r.md", unchanged) == 0
        out = capsys.readouterr()
        assert ("asca: telegram" in out.out) == (fmt == "json") and ("asca: telegram" in out.err) == (fmt != "json")


def test_help_mentions_ndjson_and_ocsf():
    h = cli.build_parser().format_help()
    assert "ndjson" in h and "--ocsf" in h and "OCSF" in h
