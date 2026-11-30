"""``asca forged-commits OWNER/REPO``: force-pushes that replaced a commit with a forged copy (online, opt-in).

PolinRider (Apiiro, Nov 2026) pushed its loader into thousands of repos by force-pushing a copy of the latest
commit: same author, message and timestamps to the second, plus the loader. ``git log`` can't tell, but
GitHub's Activity API records every force-push with the commit it replaced. Apiiro: in 94% of 9,990 injection
pushes the new commit claimed to be more than an hour older than the push that delivered it, and in 628 repos
the replaced commit was a merge GitHub had signed while the copy was unsigned.

| Finding | Severity |
|---|---|
| ``repo.forged-commit``: the new commit copies the replaced one's author, committer, **both dates** and message | critical |
| ``repo.force-push-signature-lost``: the replaced commit was verified, the new one isn't | high on the default branch, else medium |
| ``repo.force-push-backdated``: the new commit's committer date is more than an hour before the push | low; medium over 7 days |
| ``repo.force-push``: other force-pushes in the window | info |

Calibration (30 Nov 2026, last 100 force-pushes of ``anomalyco/opencode``): comparing author and message only
called 55 of 100 forged, because ``git commit --amend`` keeps the author date and message. A copy is now only
called forged when the **committer** date is unchanged too (0 of 100) (an amend
or rebase always sets a new one). Pushing a branch rebased a few hours earlier is normal, so a backdated commit
alone is only a note; Apiiro's one-hour rule is a strong signal across thousands of pushes, not per push.

Uses ``GET /repos/{o}/{r}/activity?activity_type=force_push`` and ``GET /repos/{o}/{r}/commits/{sha}``;
public repos work without a token (rate-limited), ``GITHUB_TOKEN``/``ASCA_GITHUB_TOKEN`` raises the limit.
Exit codes: 0 nothing at or above ``--fail-on``, 1 findings, 2 usage or API error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request

from .model import Finding, Severity

API = "https://api.github.com"
HOUR = dt.timedelta(hours=1)
WEEK = dt.timedelta(days=7)


def _get(url: str, token: str | None, timeout: float = 20.0):
    h = {"Accept": "application/vnd.github+json", "User-Agent": "asca-forged-commits",
         "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
        link = r.headers.get("Link", "")
        return json.loads(r.read() or b"null"), link


def _ts(s) -> dt.datetime | None:
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def check(repo: str, *, token: str | None = None, ref: str | None = None, time_period: str | None = None,
          max_pages: int = 5, get=_get) -> tuple[list[Finding], dict]:
    stats = {"force_pushes": 0, "commits_unavailable": 0}
    try:
        default_branch = (get(f"{API}/repos/{repo}", token)[0] or {}).get("default_branch") or ""
    except urllib.error.HTTPError:
        default_branch = ""
    url = f"{API}/repos/{repo}/activity?activity_type=force_push&per_page=100"
    if ref:
        url += f"&ref={ref}"
    if time_period:
        url += f"&time_period={time_period}"
    events = []
    for _ in range(max_pages):
        data, link = get(url, token)
        events += data or []
        m = re.search(r'<([^>]+)>;\s*rel="next"', link or "")
        if not m:
            break
        url = m.group(1)
    stats["force_pushes"] = len(events)
    cache: dict[str, dict | None] = {}

    def commit(sha: str):
        if sha not in cache:
            try:
                cache[sha], _ = get(f"{API}/repos/{repo}/commits/{sha}", token)
            except urllib.error.HTTPError:
                cache[sha] = None                         # replaced commits can be garbage-collected (404/422)
                stats["commits_unavailable"] += 1
        return cache[sha]

    out: list[Finding] = []
    for ev in events:
        before, after, pushed = ev.get("before"), ev.get("after"), _ts(ev.get("timestamp"))
        refname = str(ev.get("ref", "")).removeprefix("refs/heads/")
        actor = (ev.get("actor") or {}).get("login", "?")
        new = commit(after) if after else None
        old = commit(before) if before and set(before) != {"0"} else None
        loc = f"https://github.com/{repo}/activity?ref={refname}"
        if not new or not pushed:
            continue
        nc, oc = new.get("commit") or {}, (old or {}).get("commit") or {}
        cdate = _ts((nc.get("committer") or {}).get("date"))
        gap = (pushed - cdate) if cdate else dt.timedelta(0)
        nver = (nc.get("verification") or {}).get("verified") is True
        over = (oc.get("verification") or {}).get("verified") is True
        copy = bool(oc) and after != before and nc.get("message") == oc.get("message") and \
            (nc.get("author") or {}) == (oc.get("author") or {}) and \
            (nc.get("committer") or {}) == (oc.get("committer") or {})
        short = f"{(before or '')[:7]} -> {after[:7]}"
        base = (f"Force-push to {refname} by {actor} at {ev.get('timestamp')} ({short}). New commit committer date "
                f"{(nc.get('committer') or {}).get('date')}, {'verified' if nver else 'not verified'}"
                + (f"; replaced commit {'verified' if over else 'not verified'}" if old else
                   "; the replaced commit is no longer on GitHub") + ".")
        fix = ("Compare the two commits (`git diff " + short.replace(" -> ", " ") + "` on a clone that has both, or "
               "GitHub's compare view). Look for code after long runs of spaces in config files (asca check-repo). "
               "Revert, rotate the pusher's tokens and SSH keys, and turn on branch protection against force-pushes.")
        if copy:
            out.append(Finding(rule="repo.forged-commit", category="integrity", severity=Severity.CRITICAL,
                               title=f"{repo}: commit on {refname} replaced by a forged copy", location=loc,
                               subject=f"{repo}:{after}",
                               detail=base + " The new commit has the replaced one's author, committer, both "
                                             "timestamps and message, which an amend or rebase never produces: a "
                                             "copy built to look like history didn't change (PolinRider's method).",
                               remediation=fix))
        elif gap > HOUR or (over and not nver):
            if gap > HOUR:
                out.append(Finding(rule="repo.force-push-backdated", category="integrity",
                                   severity=Severity.MEDIUM if gap > WEEK else Severity.LOW,
                                   title=f"{repo}: force-pushed commit on {refname} claims to be {gap.days}d "
                                         f"{gap.seconds // 3600}h older than its push", location=loc,
                                   subject=f"{repo}:{after}:backdated",
                                   detail=base + " Rebases and amends set a fresh committer date, so the commit "
                                                 "was made well before it was pushed. Normal for a branch rebased "
                                                 "earlier; PolinRider's forged copies keep the original date.",
                                   remediation=fix))
            if over and not nver:
                out.append(Finding(rule="repo.force-push-signature-lost", category="integrity",
                                   severity=Severity.HIGH if refname == default_branch else Severity.MEDIUM, title=f"{repo}: force-push on {refname} replaced a "
                                                                 f"verified commit with an unverified one",
                                   location=loc, subject=f"{repo}:{after}:unsigned",
                                   detail=base + " A commit GitHub signed (e.g. a web merge) can't be recreated "
                                                 "off GitHub with that signature.", remediation=fix))
        else:
            out.append(Finding(rule="repo.force-push", category="integrity", severity=Severity.INFO,
                               title=f"{repo}: force-push on {refname} by {actor}", location=loc,
                               subject=f"{repo}:{after}:fp", detail=base, remediation=""))
    return out, stats


def run(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="asca forged-commits", description=__doc__.split("\n")[0])
    ap.add_argument("repo", nargs="+", help="OWNER/REPO (repeatable)")
    ap.add_argument("--ref", help="only this branch")
    ap.add_argument("--time-period", choices=("day", "week", "month", "quarter", "year"))
    ap.add_argument("--max-pages", type=int, default=5, help="activity pages of 100 per repo (default 5)")
    ap.add_argument("--fail-on", default="high")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    a = ap.parse_args(argv)
    token = os.environ.get("ASCA_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
    try:
        fail_on = Severity.parse(a.fail_on)
    except ValueError as exc:
        print(f"asca forged-commits: {exc}", file=sys.stderr)
        return 2
    allf, allstats = [], {}
    for repo in a.repo:
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
            print(f"asca forged-commits: expected OWNER/REPO, got {repo!r}", file=sys.stderr)
            return 2
        try:
            f, st = check(repo, token=token, ref=a.ref, time_period=a.time_period, max_pages=max(1, a.max_pages))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"asca forged-commits: {repo}: {exc}", file=sys.stderr)
            return 2
        allf += f
        allstats[repo] = st
    allf.sort(key=lambda f: (-int(f.severity), f.rule, f.location))
    if a.format == "json":
        print(json.dumps({"stats": allstats, "findings": [f.to_dict() for f in allf]}, indent=2))
    else:
        for repo, st in allstats.items():
            print(f"{repo}: {st['force_pushes']} force-push(es) checked")
        for f in allf:
            if f.severity > Severity.INFO:
                print(f"[{f.severity.name}] {f.title}\n    {f.detail}\n    -> {f.remediation}")
        if not any(f.severity > Severity.INFO for f in allf):
            print("No forged or backdated force-pushes found.")
    return 1 if any(f.severity >= fail_on for f in allf) else 0
