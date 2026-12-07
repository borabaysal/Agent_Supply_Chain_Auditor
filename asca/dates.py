"""Calendar dates for review deadlines (owners file, baseline expiry), compared in UTC.

Dates are whole days. ``YYYY-MM-DD`` is taken as written; a full timestamp (``2026-12-07T23:30:00-05:00``,
``…Z``) is converted to its UTC day first, so a deadline doesn't move with the machine's time zone. A deadline day
itself still counts as on time: something is overdue/expired only when today (UTC) is after it.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone


def parse_day(value) -> date:
    """UTC calendar day of a date or timestamp string; ValueError if it isn't one."""
    s = str(value).strip()
    if len(s) > 10:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
        return dt.astimezone(timezone.utc).date() if dt.tzinfo else dt.date()
    return date.fromisoformat(s)


def utc_today() -> date:
    return datetime.now(timezone.utc).date()


def days_value(v) -> int | None:
    """A positive whole number of days, else None (bools aren't numbers here)."""
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else None


def due(start: date, days: int) -> date:
    return start + timedelta(days=days)


def overdue(deadline: date | None, today: date) -> bool:
    return deadline is not None and deadline < today
