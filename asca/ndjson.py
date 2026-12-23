"""NDJSON output for SIEM ingestion (``--format ndjson``), optionally as OCSF Detection Finding events (``--ocsf``).

One JSON object per line, UTF-8, ``\\n`` line ends, no pretty-printing, so a log forwarder (Splunk Universal
Forwarder, Elastic Agent, Fluent Bit, Azure Monitor Agent) can tail a file that runs append to::

    asca --format ndjson >> /var/log/asca/asca.ndjson

**asca-native lines (default).** One ``{"type": "finding", ...}`` line per finding, in the order ``--format json``
lists them, then one ``{"type": "summary", ...}`` line. Each finding line is the ``--format json`` finding object
itself (same keys, same values, same redaction: it is built from the parsed JSON document, never from raw data)
with an envelope in front: ``type``, ``time`` (scan end, ISO 8601 UTC), ``host``, ``asca_version``, ``tool``, and
``baseline`` always present: ``null`` without ``--baseline``, else ``new`` / ``suppressed`` / ``expired``.

**OCSF lines (``--ocsf``).** Each finding becomes an OCSF Detection Finding (class_uid 2004, category Findings 2,
activity Create, type_uid 200401) following schema version ``OCSF_VERSION``; asca-specific fields go into
``unmapped``. No summary line is written under ``--ocsf``, so every line of the stream is the same OCSF class and
a SIEM's OCSF parser never meets a foreign record (the run summary is in the native stream and the JSON report).
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

OCSF_VERSION = "1.10.0"   # schema.ocsf.io "latest" when this was written (https://schema.ocsf.io/api/version)
OCSF_SCHEMA_URL = "https://schema.ocsf.io/1.10.0/classes/detection_finding"
OCSF_CLASS_UID = 2004      # Detection Finding
OCSF_CATEGORY_UID = 2      # Findings
OCSF_ACTIVITY_CREATE = 1   # "A finding was created."
OCSF_TYPE_UID = OCSF_CLASS_UID * 100 + OCSF_ACTIVITY_CREATE   # 200401 "Detection Finding: Create"
# severity_id enum of the class (0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal, 99 Other)
OCSF_SEVERITY = {"info": (1, "Informational"), "low": (2, "Low"), "medium": (3, "Medium"), "high": (4, "High"),
                 "critical": (5, "Critical")}
# status_id enum: 1 New ("yet to be reviewed"), 3 Suppressed ("reviewed ... and is now suppressed")
OCSF_STATUS_NEW, OCSF_STATUS_SUPPRESSED = (1, "New"), (3, "Suppressed")
# Attributes asca always fills. Required by the 1.10.0 class: class_uid, category_uid, type_uid, activity_id,
# severity_id, time, metadata (with metadata.product and metadata.version required inside it), finding_info (with
# finding_info.uid required). finding_info.title is only "recommended" there; asca always sets it.
OCSF_REQUIRED = ("class_uid", "category_uid", "type_uid", "activity_id", "severity_id", "time",
                 "metadata.product", "metadata.version", "finding_info.uid", "finding_info.title")
VENDOR = "Agent Supply-Chain Auditor (asca)"
_SEVERITIES = ("critical", "high", "medium", "low", "info")


def iso_utc(epoch: float) -> str:
    """ISO 8601 UTC with milliseconds, e.g. ``2026-12-22T10:00:00.123Z``."""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _baseline_state(d: dict, baseline_used: bool):
    return d.get("baseline") or ("new" if baseline_used else None)


def native_finding(d: dict, *, host: str, version: str, time_iso: str, tool: str, baseline_used: bool) -> dict:
    line = {"type": "finding", "time": time_iso, "host": host, "asca_version": version, "tool": tool}
    line.update(d)
    line["baseline"] = _baseline_state(d, baseline_used)
    return line


def ocsf_finding(d: dict, *, host: str, version: str, time_ms: int, tool: str) -> dict:
    sev_id, sev_name = OCSF_SEVERITY.get(d.get("severity", ""), (0, "Unknown"))
    status_id, status = OCSF_STATUS_SUPPRESSED if d.get("suppressed") else OCSF_STATUS_NEW
    ev = {
        "class_uid": OCSF_CLASS_UID, "class_name": "Detection Finding",
        "category_uid": OCSF_CATEGORY_UID, "category_name": "Findings",
        "activity_id": OCSF_ACTIVITY_CREATE, "activity_name": "Create",
        "type_uid": OCSF_TYPE_UID, "type_name": "Detection Finding: Create",
        "severity_id": sev_id, "severity": sev_name,
        "status_id": status_id, "status": status,
        "time": time_ms,
        "message": d.get("title", ""),
        "metadata": {"version": OCSF_VERSION, "log_name": tool,
                     "product": {"name": "asca", "vendor_name": VENDOR, "version": version}},
        "finding_info": {"uid": d.get("fingerprint", ""), "title": d.get("title", ""), "desc": d.get("detail", ""),
                         "types": [d.get("rule", "")], "created_time": time_ms},
        "device": {"hostname": host, "type_id": 0},          # type_id 0 = Unknown (asca doesn't classify hosts)
        "resources": [{"name": d.get("location", ""), "type": d.get("category", "")}],
    }
    if d.get("baseline") == "expired":
        ev["status_detail"] = f"Accepted risk in the asca baseline expired on {d.get('baseline_due', '?')}"
    elif d.get("suppressed"):
        ev["status_detail"] = f"Accepted in the asca baseline: {d.get('suppress_reason', '')}".rstrip(": ")
    if d.get("remediation"):
        ev["remediation"] = {"desc": d["remediation"]}
    mapped = {"title", "detail", "remediation", "fingerprint"}
    ev["unmapped"] = {k: v for k, v in d.items() if k not in mapped}
    return ev


def counts(findings: list[dict]) -> dict:
    out = {s: 0 for s in _SEVERITIES}
    for d in findings:
        if not d.get("suppressed") and d.get("severity") in out:
            out[d["severity"]] += 1
    out["suppressed"] = sum(1 for d in findings if d.get("suppressed"))
    return out


def render(doc: dict, *, host: str, started: float, ended: float, ocsf: bool = False,
           baseline_used: bool = False, extra: dict | None = None) -> str:
    """NDJSON text for a ``--format json`` document (``findings`` in their JSON order, ``version``, ``tool``,
    and ``result``/``fail_on``/``counts``/``stats`` where the command has them)."""
    findings = doc.get("findings", [])
    version = doc.get("version", "")
    tool = doc.get("tool", "asca")
    end_iso = iso_utc(ended)
    lines = []
    for d in findings:
        if ocsf:
            lines.append(ocsf_finding(d, host=host, version=version, time_ms=int(round(ended * 1000)), tool=tool))
        else:
            lines.append(native_finding(d, host=host, version=version, time_iso=end_iso, tool=tool,
                                        baseline_used=baseline_used))
    if not ocsf:
        c = doc.get("counts") or counts(findings)
        summary = {"type": "summary", "time": end_iso, "host": host, "asca_version": version, "tool": tool,
                   "scan_start": iso_utc(started), "scan_end": end_iso,
                   "duration_s": round(max(0.0, ended - started), 3),
                   "result": doc.get("result", ""), "fail_on": doc.get("fail_on", ""),
                   "findings": len(findings), "counts": c, "suppressed": c.get("suppressed", 0),
                   "baseline": bool(baseline_used)}
        stats = doc.get("stats") or {}
        for k in ("baseline_entries", "baseline_expired", "baseline_no_review_date"):
            if k in stats:
                summary[k] = stats[k]
        summary.update(extra or {})
        lines.append(summary)
    return "".join(_dump(x) + "\n" for x in lines)


def write(text: str, stream=None) -> None:
    """Write UTF-8 bytes with ``\\n`` line ends straight to the binary stream when there is one (no cp1252, no
    ``\\r\\n`` translation on Windows); text-only streams (``io.StringIO``) get the text."""
    stream = sys.stdout if stream is None else stream
    buf = getattr(stream, "buffer", None)
    if buf is None:
        stream.write(text)
        return
    stream.flush()
    buf.write(text.encode("utf-8"))
    buf.flush()
