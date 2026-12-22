"""``asca spend``: hard-spend-limit audit and tripwire for stolen AI keys (LLMjacking). Opt-in, online, read-only.

A stolen API key is usually found by its bill: someone runs it hard, often on models you
never use. Run this hourly; it alerts when spend jumps, so you can revoke the key the same day.

**Only a hard limit enforced by the provider stops a burst.** A hijacked OpenAI key has spent
about GBP 5,000 in one minute; no polling alert reacts that fast (OpenAI's Costs API has daily
buckets). So for OpenAI asca first audits the caps: which API keys, projects and the
organization have a hard monthly spend limit, and whether a cap is far above real use.

**OpenAI** (an **Admin key**, ``OPENAI_ADMIN_KEY``, ``sk-admin-…``; normal keys can't read
organization settings): caps audit (``--caps`` runs only that), plus the tripwire: daily cost
per key and for the organization, tokens per key in the last hour, and keys or models never
used before.

**OpenRouter** (any normal key, ``OPENROUTER_API_KEY``): ``GET /api/v1/key`` returns that key's
cumulative ``usage``. asca stores one sample per run (numbers only) and compares today's spend
with the median of the last 7 complete days, and the last hour with a normal day.

**Anthropic** (an **Admin key**, ``ANTHROPIC_ADMIN_KEY``, ``sk-ant-admin01-…``; normal API keys
can't read usage): the Cost API gives daily cost, compared the same way; the Usage API grouped
by API key and model shows an **API key or model that has never been used before** in your
organisation, a common sign of a key being resold.

What it can't do: no provider reports where requests come from (Anthropic's
``inference_geo`` is where the model ran, not the caller), so there is no "new region" alert.

Keys come from the environment or your agents' ``.env`` files (``--env-file``), are sent only to
their own provider's API host, and are never printed or stored; the state file keeps numbers,
a short hash per key, and Anthropic/OpenAI API key IDs and model names (not secret). asca never
sets or changes a limit: every request is a GET.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import statistics
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path

from . import __version__, blastradius, fsutil, report
from .model import Finding, Severity

OPENROUTER = "https://openrouter.ai/api/v1"
ANTHROPIC = "https://api.anthropic.com/v1"
OPENAI = "https://api.openai.com/v1"
ANTHROPIC_VERSION = "2023-06-01"
KEEP_DAYS = 9
MIN_HISTORY_DAYS = 3
WANT = ("OPENROUTER_API_KEY", "ANTHROPIC_ADMIN_KEY", "ANTHROPIC_API_KEY", "OPENAI_ADMIN_KEY", "OPENAI_API_KEY")
_ENV = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def _get(url: str, headers: dict, timeout: float = 20.0):
    for base in (OPENROUTER, ANTHROPIC, OPENAI):
        if url.startswith(base + "/"):
            break
    else:
        raise ValueError(f"refusing to send a key to {url}")
    req = urllib.request.Request(url, headers=headers | {"User-Agent": f"asca/{__version__}"}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:     # noqa: S310 (fixed https hosts)
        return json.load(r)


def _tag(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:8]


def find_keys(env_files: list[Path], env: dict | None = None) -> dict[str, str]:
    """Provider keys (``WANT``) from the environment, then the .env files. OPENAI_API_KEY is only noted as present:
    a normal OpenAI key can't read organization settings, so asca never sends it anywhere."""
    env = dict(os.environ) if env is None else env
    want = WANT
    out = {k: env[k].strip() for k in want if env.get(k, "").strip()}
    for p in env_files:
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for ln in lines:
            m = _ENV.match(ln)
            if m and m.group(1) in want and m.group(1) not in out:
                v = m.group(2).strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                if v:
                    out[m.group(1)] = v
    return out


def _day(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d")


def _usage_at(samples: list[dict], t: datetime) -> float | None:
    """Cumulative usage at the last sample taken at or before t."""
    best = None
    for s in samples:
        st = datetime.fromisoformat(s["t"])
        if st <= t and (best is None or st >= datetime.fromisoformat(best["t"])):
            best = s
    return None if best is None else float(best["usage"])


def judge(today_spend: float, daily: list[float], hour_spend: float | None, *, factor: float, min_usd: float,
          max_daily: float | None) -> tuple[Severity | None, str]:
    """(severity, why) for one provider. daily = complete previous days (newest last)."""
    if max_daily is not None and today_spend > max_daily:
        return Severity.HIGH, f"today's spend ${today_spend:.2f} is over your ceiling of ${max_daily:.2f}"
    if len(daily) < MIN_HISTORY_DAYS:
        return None, f"learning: {len(daily)} of {MIN_HISTORY_DAYS} days of history"
    base = statistics.median(daily[-7:])
    if today_spend > max(base * factor, base + min_usd):
        return Severity.HIGH, (f"today's spend ${today_spend:.2f} is {today_spend / base:.1f}× the 7-day median "
                               f"(${base:.2f}/day)" if base > 0 else
                               f"today's spend ${today_spend:.2f} while the last 7 days were $0.00")
    if hour_spend is not None and hour_spend > max(base, min_usd):
        return Severity.HIGH, f"${hour_spend:.2f} in the last hour, more than a normal day (${base:.2f})"
    return None, f"normal: today ${today_spend:.2f}, 7-day median ${base:.2f}/day"


# ------------------------------------------------------------------ OpenRouter

def check_openrouter(key: str, state: dict, now: datetime, opts, get=_get) -> list[Finding]:
    d = get(f"{OPENROUTER}/key", {"Authorization": f"Bearer {key}"})["data"]
    tag = _tag(key)
    st = state.setdefault("openrouter", {}).setdefault(tag, {"samples": []})
    samples = [s for s in st["samples"] if now - datetime.fromisoformat(s["t"]) <= timedelta(days=KEEP_DAYS)]
    usage = float(d.get("usage") or 0.0)
    samples.append({"t": now.isoformat(timespec="seconds"), "usage": usage})
    st["samples"] = samples
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start_today = _usage_at(samples[:-1], midnight)
    out: list[Finding] = []
    label = f"OpenRouter key {d.get('label') or tag}"
    if start_today is None:
        st["status"] = "learning: first sample today"
        return out
    today = usage - start_today
    daily = []
    for back in range(7, 0, -1):
        a, b = _usage_at(samples, midnight - timedelta(days=back)), _usage_at(samples, midnight - timedelta(days=back - 1))
        if a is not None and b is not None and b >= a:
            daily.append(b - a)
    hour_ago = _usage_at(samples[:-1], now - timedelta(minutes=55))
    hour = usage - hour_ago if hour_ago is not None else None
    sev, why = judge(today, daily, hour, factor=opts.factor, min_usd=opts.min_usd, max_daily=opts.max_daily_usd)
    st["status"] = why
    if sev:
        out.append(Finding(rule="spend.spike", category="spend", severity=sev,
                           title=f"{label}: spend spike, {why}", location="openrouter.ai/api/v1/key",
                           subject=f"openrouter:{tag}:spike:{_day(now)}",
                           detail=f"Key usage is cumulative ${usage:.2f}. A jump like this is how stolen keys usually "
                                  f"show up (LLMjacking). Check which models ran at https://openrouter.ai/activity.",
                           remediation="If you didn't cause it: delete the key at https://openrouter.ai/settings/keys, "
                                       "create a new one with a credit limit, put it in your agents' .env and restart "
                                       "them. Then find where it leaked (`asca` secret findings, the dashboard's "
                                       "leaked-keys card)."))
    lim, rem = d.get("limit"), d.get("limit_remaining")
    if isinstance(lim, (int, float)) and lim > 0 and isinstance(rem, (int, float)) and rem < 0.1 * lim:
        out.append(Finding(rule="spend.limit-low", category="spend", severity=Severity.MEDIUM,
                           title=f"{label}: ${rem:.2f} of its ${lim:.2f} limit left",
                           location="openrouter.ai/api/v1/key", subject=f"openrouter:{tag}:limit",
                           detail="The key is close to its credit limit; if your agents didn't use that much, someone "
                                  "else did.", remediation="Check https://openrouter.ai/activity, then rotate the key."))
    if lim is None:
        out.append(Finding(rule="spend.no-limit", category="spend", severity=Severity.LOW,
                           title=f"{label} has no credit limit", location="openrouter.ai/api/v1/key",
                           subject=f"openrouter:{tag}:nolimit",
                           detail="A stolen key without a limit can spend your whole balance.",
                           remediation="Set a limit on the key at https://openrouter.ai/settings/keys."))
    return out


# ------------------------------------------------------------------ Anthropic (Admin key)

def _pages(url: str, headers: dict, get, max_pages: int = 10) -> list:
    """List endpoints with ``page`` = the previous response's ``next_page`` (Anthropic, OpenAI usage/costs)."""
    out, page = [], None
    for _ in range(max_pages):
        d = get(url + (f"&page={urllib.parse.quote(page)}" if page else ""), headers)
        out += d.get("data") or []
        if not d.get("has_more") or not d.get("next_page"):
            break
        page = d["next_page"]
    return out


def check_anthropic(key: str, state: dict, now: datetime, opts, get=_get) -> list[Finding]:
    h = {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION}
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start = (midnight - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = (midnight + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cost = _pages(f"{ANTHROPIC}/organizations/cost_report?starting_at={start}&ending_at={end}&limit=31", h, get)
    per_day: dict[str, float] = {}
    for b in cost:
        day = str(b.get("starting_at", ""))[:10]
        # amounts are decimal strings in cents (Cost API docs)
        per_day[day] = per_day.get(day, 0.0) + sum(float(r.get("amount") or 0) for r in b.get("results") or []) / 100
    today_key = _day(now)
    today = per_day.get(today_key, 0.0)
    daily = [per_day[d] for d in sorted(per_day) if d < today_key][-7:]
    out: list[Finding] = []
    st = state.setdefault("anthropic", {})
    sev, why = judge(today, daily, None, factor=opts.factor, min_usd=opts.min_usd, max_daily=opts.max_daily_usd)
    st["status"] = why
    if sev:
        out.append(Finding(rule="spend.spike", category="spend", severity=sev,
                           title=f"Anthropic organisation: spend spike, {why}", location="api.anthropic.com cost_report",
                           subject=f"anthropic:spike:{today_key}",
                           detail="Cost data can lag a few minutes. See which key and model at "
                                  "https://platform.claude.com/usage.",
                           remediation="If you didn't cause it: find the key in the Usage page (group by API key), "
                                       "disable it at https://platform.claude.com/settings/keys, create a new one for "
                                       "your agents, then find where it leaked."))
    usage = _pages(f"{ANTHROPIC}/organizations/usage_report/messages?starting_at={start}&ending_at={end}"
                   f"&bucket_width=1d&limit=31&group_by[]=api_key_id&group_by[]=model", h, get)
    seen_keys, seen_models = set(st.get("seen_keys", [])), set(st.get("seen_models", []))
    first_run = "seen_keys" not in st
    recent_keys, recent_models = set(), set()
    for b in usage:
        recent = str(b.get("starting_at", ""))[:10] == today_key
        for r in b.get("results") or []:
            tokens = sum(int(r.get(k) or 0) for k in ("uncached_input_tokens", "output_tokens", "cache_read_input_tokens"))
            if not tokens:
                continue
            k, m = r.get("api_key_id") or "console/playground", r.get("model") or "?"
            if recent:
                recent_keys.add(k)
                recent_models.add(m)
            else:
                seen_keys.add(k)
                seen_models.add(m)
    if not first_run:
        for k in sorted(recent_keys - seen_keys):
            out.append(Finding(rule="spend.new-key", category="spend", severity=Severity.HIGH,
                               title=f"Anthropic: API key {k} was used today for the first time in 8+ days",
                               location="api.anthropic.com usage_report", subject=f"anthropic:newkey:{k}",
                               detail="A key that suddenly starts working can be one an attacker just created with a "
                                      "stolen Admin key, or an old leaked key being used.",
                               remediation="Check who created the key at https://platform.claude.com/settings/keys; "
                                           "disable it if it isn't yours, and rotate your Admin key."))
        for m in sorted(recent_models - seen_models):
            out.append(Finding(rule="spend.new-model", category="spend", severity=Severity.MEDIUM,
                               title=f"Anthropic: model {m} was used today for the first time in 8+ days",
                               location="api.anthropic.com usage_report", subject=f"anthropic:newmodel:{m}",
                               detail="Key resellers often run the most expensive model. Fine if you just switched.",
                               remediation="Check which API key used it (Usage page, group by API key)."))
    st["seen_keys"] = sorted(seen_keys | recent_keys)
    st["seen_models"] = sorted(seen_models | recent_models)
    return out


# ------------------------------------------------------------------ OpenAI (Admin key)
#
# Endpoints (all GET, all under https://api.openai.com/v1, Admin key as a Bearer token):
#   /organization/spend_limit                     OrganizationSpendLimit {threshold_amount (cents), enforcement.status}
#   /organization/projects                        Project {id, name, status, archived_at}; cursor `after` + has_more
#   /organization/projects/{id}/spend_limit       ProjectSpendLimit, same shape as the organization's
#   /organization/projects/{id}/api_keys          ProjectAPIKey {id, name, owner.type, spend_limit or null}
#   /organization/costs                           1d buckets only; amount.value in dollars; page/next_page
#   /organization/usage/completions               1m / 1h / 1d buckets; group_by api_key_id, model; page/next_page
# Docs: https://developers.openai.com/api/docs/guides/spend-limits and
#       https://developers.openai.com/api/reference/resources/admin/

OPENAI_ADMIN_PREFIX = "sk-admin-"
HOUR_MIN_TOKENS = 500_000
_OAI_KEYS_URL = "https://platform.openai.com/api-keys"
_OAI_ORG_LIMITS_URL = "https://platform.openai.com/settings/organization/limits"
_OAI_SETTINGS_URL = "https://platform.openai.com/settings/"
_OAI_ADMIN_KEYS_URL = "https://platform.openai.com/settings/organization/admin-keys"
FIX_KEY = (f"Set a hard limit on the key: {_OAI_KEYS_URL} → edit the key → Monthly spend limit → Set hard limit → "
           "enter the amount in USD → Save. Pick a little more than the key's busiest month. With an Admin key the "
           "same change is `curl -X POST https://api.openai.com/v1/organization/projects/<project_id>/api_keys/"
           "<api_key_id> -H \"Authorization: Bearer $OPENAI_ADMIN_KEY\" -H \"Content-Type: application/json\" -d "
           "'{\"spend_limit\": {\"threshold_amount\": 10000, \"currency\": \"USD\", \"interval\": \"month\"}}'` "
           "(threshold in cents; 10000 = $100). asca only reads limits, it never changes them.")
FIX_PROJECT = (f"Project settings ({_OAI_SETTINGS_URL}) → Limits → Spend → Edit spend limit → Monthly spend limit → "
               "turn on Enforce a hard limit → Save.")
FIX_ORG = (f"Organization limits ({_OAI_ORG_LIMITS_URL}) → Spend → Edit spend limit → Monthly spend limit → turn on "
           "Enforce a hard limit → Save.")
WHY_CAPS = ("Only a hard limit enforced by OpenAI stops a burst: a stolen key can spend thousands in a minute, and "
            "OpenAI's cost data comes in daily buckets, so no alert (asca's included) can react that fast.")


def is_openai_admin_key(key: str) -> bool:
    return key.startswith(OPENAI_ADMIN_PREFIX)


def _cursor_pages(url: str, headers: dict, get, max_pages: int = 50) -> list:
    """List endpoints with ``after`` = last object ID and ``has_more`` (projects, API keys)."""
    out, after = [], None
    sep = "&" if "?" in url else "?"
    for _ in range(max_pages):
        d = get(url + (f"{sep}after={urllib.parse.quote(after)}" if after else ""), headers)
        data = d.get("data") or []
        out += data
        if not d.get("has_more") or not data:
            break
        after = d.get("last_id") or data[-1].get("id")
        if not after:
            break
    return out


def _read_limit(url: str, headers: dict, get) -> dict:
    """{'state': 'set'|'none'|'unreadable', 'usd', 'status', 'why'} for an organization or project spend limit."""
    try:
        d = get(url, headers)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:                  # no limit configured (not stated in the docs; see README "Limits")
            return {"state": "none"}
        return {"state": "unreadable", "why": f"HTTP {exc.code}"}
    if not isinstance(d, dict) or not isinstance(d.get("threshold_amount"), (int, float)):
        return {"state": "none"}
    return {"state": "set", "usd": d["threshold_amount"] / 100,          # cents (OrganizationSpendLimit docs)
            "status": (d.get("enforcement") or {}).get("status")}


def _key_limit(k: dict) -> dict:
    sl = k.get("spend_limit")
    if not isinstance(sl, dict) or not isinstance(sl.get("threshold_amount"), (int, float)):
        return {"state": "none"}
    return {"state": "set", "usd": sl["threshold_amount"] / 100, "status": (sl.get("enforcement") or {}).get("status")}


def openai_costs(key: str, now: datetime, get=_get) -> dict:
    """{'days': {YYYY-MM-DD: $}, 'keys': {key_id: {day: $}}, 'projects': {project_id: {day: $}}} for the last 30 days
    plus today, from the Costs API (1d buckets, amount.value in dollars), grouped by api_key_id and project_id."""
    h = {"Authorization": f"Bearer {key}"}
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    start, end = int((midnight - timedelta(days=30)).timestamp()), int((midnight + timedelta(days=1)).timestamp())
    rows = _pages(f"{OPENAI}/organization/costs?start_time={start}&end_time={end}&bucket_width=1d&limit=31"
                  f"&group_by=api_key_id&group_by=project_id", h, get, max_pages=40)
    out: dict = {"days": {}, "keys": {}, "projects": {}}
    for b in rows:
        day = _day(datetime.fromtimestamp(int(b.get("start_time") or 0), timezone.utc))
        for r in b.get("results") or []:
            v = float((r.get("amount") or {}).get("value") or 0.0)
            out["days"][day] = out["days"].get(day, 0.0) + v
            for field, bucket in (("api_key_id", "keys"), ("project_id", "projects")):
                if r.get(field):
                    d = out[bucket].setdefault(r[field], {})
                    d[day] = d.get(day, 0.0) + v
    return out


def _usd(x: float) -> str:
    return f"${x:,.2f}"


def audit_openai_caps(key: str, opts, get=_get, costs: dict | None = None,
                      costs_error: str | None = None) -> tuple[list[Finding], str]:
    """Hard-spend-limit audit for every active project and API key. Read-only: GET requests only."""
    h = {"Authorization": f"Bearer {key}"}
    out: list[Finding] = []
    cap_factor, cap_floor = opts.cap_factor, opts.cap_floor_usd
    month = lambda series: sum((series or {}).values())                         # noqa: E731 (30-day spend)
    org = _read_limit(f"{OPENAI}/organization/spend_limit", h, get)
    projects = [p for p in _cursor_pages(f"{OPENAI}/organization/projects?limit=100", h, get)
                if (p.get("status") or "active") == "active" and not p.get("archived_at")]
    unreadable: list[str] = ["organization"] if org["state"] == "unreadable" else []
    n_keys = n_capped = 0
    for p in projects:
        pid = str(p.get("id"))
        pname = p.get("name") or pid
        proj = _read_limit(f"{OPENAI}/organization/projects/{urllib.parse.quote(pid)}/spend_limit", h, get)
        if proj["state"] == "unreadable":
            unreadable.append(f"project {pid}")
        keys = _cursor_pages(f"{OPENAI}/organization/projects/{urllib.parse.quote(pid)}/api_keys"
                             f"?limit=100&status=active&owner_project_access=any", h, get)
        for k in keys:
            if (k.get("status") or "active") != "active":
                continue
            kid = str(k.get("id"))
            n_keys += 1
            owner = "service account" if (k.get("owner") or {}).get("type") == "service_account" else "user"
            label = f"OpenAI key \"{k.get('name') or kid}\" ({kid}, {owner}, project {pname})"
            loc = f"openai:project/{pid}/key/{kid}"
            lim = _key_limit(k)
            spent = month((costs or {}).get("keys", {}).get(kid)) if costs else None
            if lim["state"] == "set":
                n_capped += 1
                cap = lim["usd"]
                if lim.get("status") == "enforcing":
                    out.append(Finding(
                        rule="spend.cap-reached", category="spend", severity=Severity.MEDIUM,
                        title=f"{label} hit its hard limit of {_usd(cap)}: OpenAI is blocking it",
                        location=loc, subject=f"openai:{pid}:{kid}:cap-reached",
                        detail="The limit did its job. If your agents didn't use that much this month, someone else "
                               "did: a hard limit being hit is what a stolen key looks like when it's capped.",
                        remediation=f"Check the key's usage at https://platform.openai.com/settings/organization/usage "
                                    f"(group by API key). If it isn't yours, revoke it at {_OAI_KEYS_URL} and create "
                                    "a new one with a hard limit."))
                if spent is not None and cap > cap_floor and cap > cap_factor * spent:
                    out.append(Finding(
                        rule="spend.cap-too-high", category="spend", severity=Severity.MEDIUM,
                        title=f"{label}: hard limit {_usd(cap)} is over {cap_factor:g}× its last 30 days' spend "
                              f"({_usd(spent)})",
                        location=loc, subject=f"openai:{pid}:{kid}:cap-too-high",
                        detail="A cap far above what the key really uses still lets a thief spend the whole amount "
                               "before it stops them.",
                        remediation=f"Lower it to a little above the key's busiest month: {_OAI_KEYS_URL} → edit the "
                                    "key → Monthly spend limit → Set hard limit."))
                continue
            caps = [(n, x["usd"]) for n, x in (("project", proj), ("organization", org)) if x["state"] == "set"]
            if caps:
                where = " and ".join(f"the {n} limit of {_usd(v)}" for n, v in caps)
                out.append(Finding(
                    rule="spend.no-hard-limit", category="spend", severity=Severity.MEDIUM,
                    title=f"{label} has no hard spend limit of its own; it's capped only by {where}",
                    location=loc, subject=f"openai:{pid}:{kid}:no-hard-limit",
                    detail=f"One stolen key can spend all of {where} and stop every other key with it. {WHY_CAPS}",
                    remediation=FIX_KEY))
            else:
                unknown = [n for n, x in (("project", proj), ("organization", org)) if x["state"] == "unreadable"]
                out.append(Finding(
                    rule="spend.no-hard-limit", category="spend", severity=Severity.HIGH,
                    title=f"{label} has no hard spend limit"
                          + (f" (the {' and '.join(unknown)} limit couldn't be read)" if unknown
                             else ", and neither its project nor the organization has one: nothing caps it"),
                    location=loc, subject=f"openai:{pid}:{kid}:no-hard-limit",
                    detail=f"Spend alerts only send an email; traffic goes on. {WHY_CAPS}",
                    remediation=FIX_KEY + " Also set a project and an organization limit as a backstop: "
                                + FIX_PROJECT + " " + FIX_ORG))
        if proj["state"] == "set" and costs:
            spent = month(costs.get("projects", {}).get(pid))
            if proj["usd"] > cap_floor and proj["usd"] > cap_factor * spent:
                out.append(Finding(
                    rule="spend.cap-too-high", category="spend", severity=Severity.MEDIUM,
                    title=f"OpenAI project {pname} ({pid}): hard limit {_usd(proj['usd'])} is over {cap_factor:g}× "
                          f"its last 30 days' spend ({_usd(spent)})",
                    location=f"openai:project/{pid}", subject=f"openai:{pid}:cap-too-high",
                    detail="A cap far above real use lets a stolen key spend the whole amount before it stops.",
                    remediation="Lower it: " + FIX_PROJECT))
    if org["state"] == "none":
        out.append(Finding(
            rule="spend.no-hard-limit", category="spend", severity=Severity.LOW,
            title="OpenAI organization has no hard spend limit", location="openai:organization",
            subject="openai:organization:no-hard-limit",
            detail="The organization limit is the backstop for keys and projects without their own limit, and for "
                   f"keys created later. {WHY_CAPS}", remediation=FIX_ORG))
    elif org["state"] == "set" and costs:
        spent = month(costs.get("days"))
        if org["usd"] > cap_floor and org["usd"] > cap_factor * spent:
            out.append(Finding(
                rule="spend.cap-too-high", category="spend", severity=Severity.MEDIUM,
                title=f"OpenAI organization: hard limit {_usd(org['usd'])} is over {cap_factor:g}× the last 30 days' "
                      f"spend ({_usd(spent)})", location="openai:organization",
                subject="openai:organization:cap-too-high",
                detail="A cap far above real use lets a stolen key spend the whole amount before it stops.",
                remediation="Lower it: " + FIX_ORG))
    if unreadable:
        out.append(Finding(
            rule="spend.caps-unreadable", category="spend", severity=Severity.INFO,
            title=f"OpenAI: couldn't read the hard spend limit of {', '.join(unreadable[:5])}"
                  + (f" and {len(unreadable) - 5} more" if len(unreadable) > 5 else ""),
            location="openai:organization", subject="openai:caps-unreadable",
            detail="The Admin key may lack permission for spend limits. Check them in the console instead.",
            remediation=FIX_ORG + " " + FIX_PROJECT))
    status = (f"caps: {n_capped} of {n_keys} active key(s) in {len(projects)} project(s) have a hard limit; "
              f"organization limit: " + (_usd(org["usd"]) if org["state"] == "set" else org["state"]))
    if costs is None:
        status += f"; cap sizes not compared with spend ({costs_error or 'no cost data'})"
    return out, status


def check_openai(key: str, state: dict, now: datetime, opts, get=_get, costs: dict | None = None,
                 names: dict | None = None) -> list[Finding]:
    """Spike tripwire: daily cost per key and for the organization (Costs API, 1d buckets) against the 7-day
    median, the last hour's tokens per key (Usage API, 1h buckets) against the key's busiest hour of the past week,
    and API keys or models used in the last 24 hours for the first time."""
    h = {"Authorization": f"Bearer {key}"}
    names = names or {}
    costs = costs if costs is not None else openai_costs(key, now, get)
    today = _day(now)
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    prev = [_day(midnight - timedelta(days=i)) for i in range(7, 0, -1)]
    st = state.setdefault("openai", {})
    out: list[Finding] = []
    label = lambda kid: f"OpenAI key \"{names[kid]}\" ({kid})" if names.get(kid) else f"OpenAI key {kid}"  # noqa: E731
    key_spike = False
    for kid, series in sorted(costs["keys"].items()):
        sev, why = judge(series.get(today, 0.0), [series.get(d, 0.0) for d in prev], None, factor=opts.factor,
                         min_usd=opts.min_usd, max_daily=None)
        if sev:
            key_spike = True
            out.append(Finding(
                rule="spend.spike", category="spend", severity=sev, title=f"{label(kid)}: spend spike, {why}",
                location=f"openai:key/{kid}", subject=f"openai:{kid}:spike:{today}",
                detail="Cost data comes in daily buckets and can lag. See which models ran at "
                       "https://platform.openai.com/settings/organization/usage (group by API key).",
                remediation=f"If you didn't cause it: revoke the key at {_OAI_KEYS_URL}, create a new one with a "
                            "hard spend limit for your agents, then find where it leaked (`asca` secret findings)."))
    total = costs["days"]
    sev, why = judge(total.get(today, 0.0), [total.get(d, 0.0) for d in prev], None, factor=opts.factor,
                     min_usd=opts.min_usd, max_daily=opts.max_daily_usd)
    st["status"] = why
    if sev and (not key_spike or (opts.max_daily_usd is not None and total.get(today, 0.0) > opts.max_daily_usd)):
        out.append(Finding(
            rule="spend.spike", category="spend", severity=sev, title=f"OpenAI organization: spend spike, {why}",
            location="api.openai.com organization/costs", subject=f"openai:spike:{today}",
            detail="See which key and model at https://platform.openai.com/settings/organization/usage.",
            remediation=f"If you didn't cause it: find the key on the Usage page (group by API key), revoke it at "
                        f"{_OAI_KEYS_URL} and create a new one with a hard spend limit."))
    hour = now.replace(minute=0, second=0, microsecond=0)
    start = int((hour - timedelta(hours=167)).timestamp())
    usage = _pages(f"{OPENAI}/organization/usage/completions?start_time={start}&bucket_width=1h&limit=168"
                   f"&group_by=api_key_id&group_by=model", h, get, max_pages=100)
    recent_cut, new_cut = (hour - timedelta(hours=1)).timestamp(), (now - timedelta(hours=24)).timestamp()
    per_hour: dict[str, dict[int, int]] = {}
    seen_keys, seen_models = set(st.get("seen_keys", [])), set(st.get("seen_models", []))
    first_run = "seen_keys" not in st
    recent_keys, recent_models = set(), set()
    for b in usage:
        t = int(b.get("start_time") or 0)
        for r in b.get("results") or []:
            tokens = int(r.get("input_tokens") or 0) + int(r.get("output_tokens") or 0)
            if not tokens and not r.get("num_model_requests"):
                continue
            kid, model = r.get("api_key_id") or "console/playground", r.get("model") or "?"
            per_hour.setdefault(kid, {})
            per_hour[kid][t] = per_hour[kid].get(t, 0) + tokens
            if t >= new_cut:
                recent_keys.add(kid)
                recent_models.add(model)
            else:
                seen_keys.add(kid)
                seen_models.add(model)
    for kid, hours in sorted(per_hour.items()):
        older = [v for t, v in hours.items() if t < recent_cut]
        if not older:
            continue                         # no history for this key: spend.new-key covers it
        last = max((v for t, v in hours.items() if t >= recent_cut), default=0)
        busiest = max(older)
        if last > max(opts.factor * busiest, HOUR_MIN_TOKENS):
            out.append(Finding(
                rule="spend.spike", category="spend", severity=Severity.HIGH,
                title=f"{label(kid)}: {last:,} tokens in the last hour, over {opts.factor:g}× its busiest hour of the "
                      f"past week ({busiest:,})",
                location=f"openai:key/{kid}", subject=f"openai:{kid}:hour-spike:{today}",
                detail="Usage data comes in 1-hour buckets. A sudden jump in one key's tokens is what a stolen key "
                       f"looks like. {WHY_CAPS}",
                remediation=f"If you didn't cause it: revoke the key at {_OAI_KEYS_URL} now and create a new one "
                            "with a hard spend limit."))
    if not first_run:
        for kid in sorted(recent_keys - seen_keys):
            out.append(Finding(
                rule="spend.new-key", category="spend", severity=Severity.HIGH,
                title=f"{label(kid)} was used in the last 24 hours for the first time",
                location="api.openai.com organization/usage/completions", subject=f"openai:newkey:{kid}",
                detail="A key that suddenly starts working can be one an attacker created with a stolen Admin key, "
                       "or an old leaked key being used.",
                remediation=f"Check who created the key at {_OAI_KEYS_URL}; revoke it if it isn't yours, and rotate "
                            f"your Admin keys at {_OAI_ADMIN_KEYS_URL}."))
        for m in sorted(recent_models - seen_models):
            out.append(Finding(
                rule="spend.new-model", category="spend", severity=Severity.MEDIUM,
                title=f"OpenAI: model {m} was used in the last 24 hours for the first time",
                location="api.openai.com organization/usage/completions", subject=f"openai:newmodel:{m}",
                detail="Key resellers often run the most expensive model. Fine if you just switched.",
                remediation="Check which API key used it (Usage page, group by API key)."))
    st["seen_keys"] = sorted(seen_keys | recent_keys)
    st["seen_models"] = sorted(seen_models | recent_models)
    return out


# ------------------------------------------------------------------ CLI

def run(argv: list[str], get=_get, now: datetime | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="asca spend", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Hard-spend-limit audit (OpenAI) and spend tripwire (OpenRouter, Anthropic, OpenAI) for stolen "
                    "AI keys. Online, read-only: GET requests only, each key only to its own provider.",
        epilog="Only a hard limit enforced by the provider stops a burst: a hijacked OpenAI key has spent about\n"
               "GBP 5,000 in one minute, and OpenAI's cost data comes in daily buckets, so no alert can react in\n"
               "time. With OPENAI_ADMIN_KEY (sk-admin-...) asca audits the hard limits of every API key, project\n"
               "and the organization on each run; --caps runs only that audit. asca never sets or changes a limit.\n"
               "A normal OPENAI_API_KEY can't read limits or usage and is never sent.")
    p.add_argument("--env-file", action="append", type=Path, default=None, metavar="FILE",
                   help="agent .env to read keys from (repeatable; default: the agents' usual .env files)")
    p.add_argument("--provider", action="append", choices=["openrouter", "anthropic", "openai"], default=None)
    p.add_argument("--caps", action="store_true", help="only audit hard spend limits (OpenAI keys, projects, "
                                                        "organization), skip the tripwires")
    p.add_argument("--no-caps", action="store_true", help="skip the OpenAI hard-limit audit (it runs by default "
                                                           "when OPENAI_ADMIN_KEY is set)")
    p.add_argument("--cap-factor", type=float, default=10.0, help="flag a hard limit over this many times the last "
                                                                  "30 days' spend (default 10)")
    p.add_argument("--cap-floor-usd", type=float, default=50.0, help="never flag hard limits at or below this many "
                                                                     "dollars as too high (default 50)")
    p.add_argument("--factor", type=float, default=3.0, help="alert when today is this many times the 7-day median "
                                                             "(default 3)")
    p.add_argument("--min-usd", type=float, default=2.0, help="ignore jumps smaller than this many dollars (default 2)")
    p.add_argument("--max-daily-usd", type=float, help="also alert when a day's spend passes this, even while learning")
    p.add_argument("--state", type=Path, default=Path("~/.local/state/asca/spend.json"))
    p.add_argument("--json", action="store_true")
    p.add_argument("--telegram", choices=["never", "always", "change"], default="never")
    p.add_argument("--telegram-chat")
    p.add_argument("--host-label", default=socket.gethostname())
    args = p.parse_args(argv)
    now = now or datetime.now(timezone.utc)
    env_files = [f.expanduser() for f in args.env_file] if args.env_file else blastradius.default_env_files()
    keys = find_keys(env_files)
    providers = args.provider or ["openrouter", "anthropic", "openai"]
    if args.caps:
        providers = [x for x in providers if x == "openai"]
    state_path = args.state.expanduser()
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    findings: list[Finding] = []
    notes: list[str] = []
    errors: list[str] = []
    checks = []
    if "openrouter" in providers and not args.caps:
        if keys.get("OPENROUTER_API_KEY"):
            checks.append(("OpenRouter", lambda: check_openrouter(keys["OPENROUTER_API_KEY"], state, now, args, get)))
        else:
            notes.append("OpenRouter: no OPENROUTER_API_KEY found")
    if "anthropic" in providers:
        if keys.get("ANTHROPIC_ADMIN_KEY"):
            checks.append(("Anthropic", lambda: check_anthropic(keys["ANTHROPIC_ADMIN_KEY"], state, now, args, get)))
        elif keys.get("ANTHROPIC_API_KEY"):
            notes.append("Anthropic: only a normal API key found; usage needs an Admin key (ANTHROPIC_ADMIN_KEY, "
                         "sk-ant-admin01-…, created at platform.claude.com/settings/admin-keys)")
        elif args.provider:
            notes.append("Anthropic: no ANTHROPIC_ADMIN_KEY found")
    if "openai" in providers:
        admin = keys.get("OPENAI_ADMIN_KEY", "")
        if admin and is_openai_admin_key(admin):
            oai: dict = {}

            def _costs():
                if "costs" not in oai:
                    try:
                        oai["costs"] = openai_costs(admin, now, get)
                    except urllib.error.HTTPError as exc:
                        oai["costs"], oai["costs_error"] = None, f"Costs API HTTP {exc.code}"
                return oai["costs"]

            def _caps():
                fs, st = audit_openai_caps(admin, args, get, _costs(), oai.get("costs_error"))
                state.setdefault("openai", {})["caps"] = st
                return fs

            def _trip():
                costs = _costs()
                if costs is None:
                    raise urllib.error.HTTPError(f"{OPENAI}/organization/costs", int(oai["costs_error"].split()[-1]),
                                                 "costs", {}, None)
                return check_openai(admin, state, now, args, get, costs)
            if not args.no_caps:
                checks.append(("OpenAI caps", _caps))
            if not args.caps:
                checks.append(("OpenAI", _trip))
        elif admin:
            notes.append("OpenAI: OPENAI_ADMIN_KEY doesn't start with sk-admin-, so it isn't an Admin key; not sent")
        elif keys.get("OPENAI_API_KEY"):
            findings.append(Finding(
                rule="spend.admin-key-needed", category="spend", severity=Severity.INFO,
                title="OpenAI: only a normal API key found; checking hard spend limits and usage needs an Admin key",
                location="openai:organization", subject="openai:admin-key-needed",
                detail="A normal key (OPENAI_API_KEY) can't read organization settings, so asca didn't send it "
                       f"anywhere. {WHY_CAPS}",
                remediation=f"An organization owner creates an Admin key at {_OAI_ADMIN_KEYS_URL} and puts it in "
                            "OPENAI_ADMIN_KEY for asca. Meanwhile set the limits by hand: " + FIX_KEY.split(" With")[0]
                            + " " + FIX_PROJECT + " " + FIX_ORG))
        elif args.provider or args.caps:
            notes.append("OpenAI: no OPENAI_ADMIN_KEY found")
    for label, fn in checks:
        try:
            findings += fn()
        except urllib.error.HTTPError as exc:
            errors.append(f"{label}: HTTP {exc.code}" + (" (key rejected or not allowed to read usage)"
                                                         if exc.code in (401, 403) else ""))
        except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{label}: {type(exc).__name__}")
    status = {k: (v.get("status") if k == "anthropic" else
                  "; ".join(str(v[x]) for x in ("caps", "status") if v.get(x)) if k == "openai" else
                  {t: s.get("status") for t, s in v.items()})
              for k, v in state.items() if k in ("openrouter", "anthropic", "openai")}
    bad = [f for f in findings if f.severity >= Severity.MEDIUM]
    headline = (f"🚨 AI spend: {len(bad)} warning(s)" if bad else
                "⚠️ AI spend: couldn't check" if errors and len(errors) == len(checks) else
                ("✅ AI spend caps OK" if args.caps else "✅ AI spend normal") if checks else
                "ℹ️ AI spend: no provider key to check")
    if args.json:
        print(json.dumps({"tool": "asca spend", "version": __version__, "headline": headline, "status": status,
                          "notes": notes, "errors": errors, "findings": [f.to_dict() for f in findings]}, indent=1))
    else:
        print(headline)
        for f in sorted(findings, key=lambda f: -f.severity):
            print(f"  [{f.severity.name}] {f.title}")
            if f.remediation:
                print(fsutil.wrap_field("fix", f.remediation))
        for prov, s in status.items():
            print(f"  {prov}: {s if isinstance(s, str) else '; '.join(str(x) for x in s.values())}")
        for n in notes + errors:
            print(f"  note: {n}")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_suffix(".tmp")
    if args.telegram != "never":
        key = sorted(f.subject for f in bad) + sorted(e.split(":")[0] for e in errors)
        prev = state.get("last_alert_key")
        if args.telegram == "always" or (key != prev and (key or prev)):
            token, chat = report.resolve_telegram(args.telegram_chat, (args.env_file or [None])[0])
            if not token or not chat:
                print("asca spend: telegram: missing bot token or chat id", file=sys.stderr)
                return 2
            text = (f"<b>{escape(headline)}</b> ({escape(args.host_label)})\n"
                    + "\n".join(f"• {escape(f.title)}" for f in bad[:6])
                    + "".join(f"\n• {escape(e)}" for e in errors)
                    + ("" if key or not prev else "\nBack to normal."))
            sent, desc = report.send_telegram(text[:4000], token=token, chat_id=chat)
            if not sent:
                print(f"asca spend: telegram: {desc}", file=sys.stderr)
                return 2
        state["last_alert_key"] = key
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(state_path)
    if errors and not findings and len(errors) == len(checks):
        return 2
    return 1 if bad else 0
