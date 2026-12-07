"""Baseline files: accepted risks, now with an end date (``baseline.expired``).

A baseline entry used to suppress its finding forever, so an accepted risk was never looked at again: the standing
exception access reviews exist to catch. Entries can now say until when they hold::

    {"suppress": [
      {"fingerprint": "3f1c…", "rule": "secret.session-history", "title": "…",
       "reason": "daily short-lived key, expires on its own", "accepted_by": "sude",
       "accepted_at": "2026-12-07", "until": "2027-03-07"},
      {"fingerprint": "9ab0…", "reason": "…", "accepted_at": "2026-12-07", "review_every_days": 90}
    ]}

- ``until``: the last day the acceptance holds. ``review_every_days``: the acceptance holds that many days after
  ``accepted_at``. With both, the earlier date wins. Dates are compared as UTC days (``asca.dates``).
- After that day the entry stops suppressing: the finding is reported again, its detail starting "Accepted risk
  expired on <date> (reason: …)", and one LOW ``baseline.expired`` finding lists how many entries expired.
- Entries without a date keep suppressing (old baselines work unchanged); the report footer and ``asca doctor``
  count them ("N accepted risks have no review date").
- A date that doesn't parse, or a ``review_every_days`` that isn't a positive whole number, is a usage error
  (exit 2): a typo must not quietly turn into "accepted forever".

Used by the audit (``--baseline``) and ``asca inventory --baseline``. Fingerprints are unchanged.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from . import dates
from .model import Finding, Severity


class BaselineError(ValueError):
    pass


@dataclass
class Entry:
    fingerprint: str
    reason: str
    deadline: date | None
    data: dict


def load(path: Path) -> tuple[dict, dict[str, Entry]]:
    """(document, entries by fingerprint). Raises OSError / ValueError (BaselineError) on a bad file."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise BaselineError(f"{path}: expected a JSON object with a \"suppress\" list")
    entries: dict[str, Entry] = {}
    for item in doc.get("suppress", []) or []:
        if not (isinstance(item, dict) and item.get("fingerprint")):
            continue
        fp = str(item["fingerprint"])
        entries[fp] = Entry(fp, str(item.get("reason") or "accepted"), deadline(item, path), item)
    return doc, entries


def deadline(item: dict, path: Path | str = "baseline") -> date | None:
    """Last day the acceptance holds (until / accepted_at + review_every_days, earlier wins); None = no date."""
    fp = str(item.get("fingerprint", ""))[:16]
    out: list[date] = []
    if item.get("until") not in (None, ""):
        try:
            out.append(dates.parse_day(item["until"]))
        except ValueError:
            raise BaselineError(f"{path}: entry {fp}: until {str(item['until'])[:30]!r} isn't a YYYY-MM-DD date")
    if item.get("review_every_days") not in (None, ""):
        days = dates.days_value(item["review_every_days"])
        if days is None:
            raise BaselineError(f"{path}: entry {fp}: review_every_days must be a positive whole number")
        if item.get("accepted_at") in (None, ""):
            raise BaselineError(f"{path}: entry {fp}: review_every_days needs accepted_at (the day it was accepted)")
        try:
            out.append(dates.due(dates.parse_day(item["accepted_at"]), days))
        except ValueError:
            raise BaselineError(f"{path}: entry {fp}: accepted_at {str(item['accepted_at'])[:30]!r} isn't a date")
    return min(out) if out else None


def apply(findings: list[Finding], entries: dict[str, Entry], *, path: Path | str, stats: dict | None = None,
          today: date | None = None) -> list[Finding]:
    """Suppress accepted findings, un-suppress expired ones. Returns extra findings (``baseline.expired``)."""
    today = today or dates.utc_today()
    stats = stats if stats is not None else {}
    expired: list[tuple[Finding, Entry]] = []
    for f in findings:
        e = entries.get(f.fingerprint)
        if e is None:
            continue
        if dates.overdue(e.deadline, today):
            f.baseline, f.baseline_due = "expired", e.deadline.isoformat()
            note = f"Accepted risk expired on {e.deadline.isoformat()} (reason: {e.reason})."
            if not f.detail.startswith("Accepted risk expired"):
                f.detail = note + (" " + f.detail if f.detail else "")
            expired.append((f, e))
        else:
            f.suppressed, f.suppress_reason = True, e.reason
            f.baseline = "suppressed"
            if e.deadline:
                f.baseline_due = e.deadline.isoformat()
                f.suppress_reason = f"{e.reason} (until {e.deadline.isoformat()})"
    stats["baseline_entries"] = len(entries)
    stats["baseline_expired"] = len(expired)
    stats["baseline_no_review_date"] = sum(1 for e in entries.values() if e.deadline is None)
    if not expired:
        return []
    # the subject changes with the set of expired entries, so a newly expired one is a new finding (and alert)
    tag = hashlib.sha256(",".join(sorted(e.fingerprint for _, e in expired)).encode()).hexdigest()[:12]
    names = "; ".join(f"{f.title} (expired {e.deadline.isoformat()})" for f, e in expired[:5])
    more = f"; … {len(expired) - 5} more" if len(expired) > 5 else ""
    return [Finding(
        rule="baseline.expired", category="governance", severity=Severity.LOW,
        title=f"{len(expired)} accepted risk(s) in the baseline expired and are reported again",
        location=str(path), subject=f"baseline-expired:{tag}",
        detail=f"{names}{more}. Each one is listed again with its original severity.",
        remediation=("Review each one: fix it, or accept it again with a new `until` / `accepted_at` (re-running "
                     "`asca --write-baseline FILE --expire-days N` re-accepts everything still present).")),
    ]


def no_date_note(stats: dict) -> str:
    n = stats.get("baseline_no_review_date") or 0
    return (f"{n} accepted risk(s) in the baseline have no review date (add `until` or `review_every_days`)."
            if n else "")


def write(path: Path, findings: list[Finding], *, expire_days: int | None = None, today: date | None = None) -> int:
    """Write every finding as an accepted entry. Reasons, accepted_by and review_every_days already in FILE for the
    same fingerprint are kept; accepted_at is today (writing it again is the review)."""
    today = today or dates.utc_today()
    old: dict[str, dict] = {}
    keep: dict = {}
    try:
        prev = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(prev, dict):           # other keys (inventory's approved_publishers) stay as they were
            keep = {k: v for k, v in prev.items() if k != "suppress"}
        for item in prev.get("suppress", []) if isinstance(prev, dict) else []:
            if isinstance(item, dict) and item.get("fingerprint"):
                old[str(item["fingerprint"])] = item
    except (OSError, ValueError):
        pass
    rows = []
    for f in sorted(findings, key=lambda x: x.fingerprint):
        o = old.get(f.fingerprint, {})
        row = {"fingerprint": f.fingerprint, "rule": f.rule, "title": f.title,
               "reason": o.get("reason") or "accepted at baseline", "accepted_at": today.isoformat()}
        if o.get("accepted_by"):
            row["accepted_by"] = o["accepted_by"]
        if expire_days:
            row["until"] = dates.due(today, expire_days).isoformat()
        elif dates.days_value(o.get("review_every_days")):
            row["review_every_days"] = o["review_every_days"]
        rows.append(row)
    path.write_text(json.dumps({**keep, "suppress": rows}, indent=2) + "\n", encoding="utf-8")
    return len(rows)


def summary(path: Path, today: date | None = None) -> str:
    """One line for `asca doctor`: entries, without a review date, expired. Raises like load()."""
    today = today or dates.utc_today()
    _doc, entries = load(path)
    nodate = sum(1 for e in entries.values() if e.deadline is None)
    exp = sum(1 for e in entries.values() if dates.overdue(e.deadline, today))
    parts = [f"{len(entries)} accepted risk(s)"]
    if exp:
        parts.append(f"{exp} expired")
    if nodate:
        parts.append(f"{nodate} without a review date")
    return ", ".join(parts)
