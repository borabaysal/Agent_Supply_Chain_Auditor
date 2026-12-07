"""Re-run a CI run whose only problem is jobs GitHub never gave a runner (used by retry-runner-shortage.yml).

GitHub's macOS arm64 runners (`macos-latest`) are sometimes short of capacity. A queued job is then cancelled with
the annotation "The job was not acquired by Runner of type hosted even after multiple attempts": no step ran, so
there's nothing to fix in the code, but the PR shows a red check until someone clicks "Re-run failed jobs".

This script does that click, and only for that cause:
- every job that didn't succeed must be cancelled, have run no step, and carry the "not acquired" annotation. Any
  real failure (a step ran and failed, or any other cancellation) means no retry: that one has to be looked at.
- at most MAX_ATTEMPTS attempts per run in total (the workflow also checks run_attempt before starting).

Standard library only. Reads GITHUB_REPOSITORY, RUN_ID, RUN_ATTEMPT and GH_TOKEN; `--dry-run` decides and prints
without re-running. It never checks out or runs code from the PR: it only reads job metadata and calls one API.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request

NOT_ACQUIRED = "was not acquired by Runner"
MAX_ATTEMPTS = 3                       # the original run plus two automatic retries
OK = ("success", "skipped", "neutral")


def decide(jobs: list[dict], annotations: dict, attempt: int) -> tuple[bool, str]:
    """(retry?, why). jobs: the attempt's jobs from the API; annotations: {job id: [annotation messages]}."""
    if attempt >= MAX_ATTEMPTS:
        return False, f"attempt {attempt} of {MAX_ATTEMPTS}: not retrying again"
    bad = [j for j in jobs if j.get("conclusion") not in OK]
    if not bad:
        return False, "no failed or cancelled jobs"
    for j in bad:
        no_runner = (j.get("conclusion") == "cancelled" and not j.get("steps")
                     and any(NOT_ACQUIRED in m for m in annotations.get(j.get("id"), [])))
        if not no_runner:
            return False, f"{j.get('name')}: {j.get('conclusion')} for another reason; not retrying"
    return True, "no runner for: " + ", ".join(sorted(j.get("name", "?") for j in bad))


def _api(method: str, path: str, token: str):
    req = urllib.request.Request(f"https://api.github.com{path}", method=method, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "asca-ci-retry"})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read()
    return json.loads(body) if body else {}


def main(argv: list[str] | None = None, api=_api) -> int:
    argv = sys.argv[1:] if argv is None else argv
    repo, token = os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"]
    run, attempt = int(os.environ["RUN_ID"]), int(os.environ["RUN_ATTEMPT"])
    base = f"/repos/{repo}"
    jobs = api("GET", f"{base}/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100", token).get("jobs", [])
    annotations: dict = {}
    for j in jobs:
        if j.get("conclusion") == "cancelled" and not j.get("steps"):
            cr = str(j.get("check_run_url") or "").rsplit("/", 1)[-1] or str(j.get("id"))
            annotations[j.get("id")] = [str(a.get("message", ""))
                                        for a in api("GET", f"{base}/check-runs/{cr}/annotations", token)]
    retry, why = decide(jobs, annotations, attempt)
    print(f"run {run} attempt {attempt}: {'retry' if retry else 'no retry'} ({why})")
    if retry and "--dry-run" not in argv:
        api("POST", f"{base}/actions/runs/{run}/rerun-failed-jobs", token)
        print("re-run requested for the failed jobs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
