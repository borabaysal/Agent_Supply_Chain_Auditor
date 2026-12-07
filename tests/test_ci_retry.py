"""scripts/ci_retry_runner_shortage.py: re-run only CI runs whose sole problem is jobs that never got a runner."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("ci_retry", ROOT / "scripts" / "ci_retry_runner_shortage.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

MSG = "The job was not acquired by Runner of type hosted even after multiple attempts"


def job(i, name, conclusion, steps=()):
    return {"id": i, "name": name, "conclusion": conclusion, "steps": list(steps),
            "check_run_url": f"https://api.github.com/repos/o/r/check-runs/{i}"}


OK = job(1, "pytest (ubuntu-latest, 3.12)", "success", [{"name": "x"}])
NORUN = job(2, "pytest (macos-latest, 3.12)", "cancelled")


@pytest.mark.parametrize("jobs,ann,attempt,want,why", [
    ([OK, NORUN], {2: [MSG]}, 1, True, "no runner for: pytest (macos-latest, 3.12)"),
    ([OK, NORUN], {2: [MSG]}, 2, True, "no runner"),
    ([OK, NORUN], {2: [MSG]}, 3, False, "not retrying again"),                       # capped
    ([OK], {}, 1, False, "no failed or cancelled jobs"),
    ([OK, NORUN], {2: ["The operation was canceled."]}, 1, False, "another reason"),  # someone cancelled it
    ([OK, job(2, "j", "cancelled", [{"name": "Set up job"}])], {2: [MSG]}, 1, False, "another reason"),  # steps ran
    ([NORUN, job(3, "install-parity (ubuntu-latest)", "failure", [{"name": "x"}])], {2: [MSG]}, 1, False,
     "install-parity (ubuntu-latest): failure"),                                       # a real failure wins
    ([OK, job(4, "t", "timed_out", [{"name": "x"}])], {}, 1, False, "timed_out"),
    ([job(5, "s", "skipped"), NORUN], {2: [MSG]}, 1, True, "no runner"),
])
def test_decide(jobs, ann, attempt, want, why):
    retry, msg = m.decide(jobs, ann, attempt)
    assert retry is want and why in msg


def _fake(jobs, ann):
    calls = []

    def api(method, path, token):
        calls.append((method, path))
        if path.endswith("/annotations"):
            return [{"message": t} for t in ann.get(int(path.split("/")[-2]), [])]
        if "/jobs" in path:
            return {"jobs": jobs}
        return {}
    return api, calls


@pytest.fixture
def env(monkeypatch):
    for k, v in {"GITHUB_REPOSITORY": "o/r", "GH_TOKEN": "t", "RUN_ID": "77", "RUN_ATTEMPT": "1"}.items():
        monkeypatch.setenv(k, v)


def test_main_reruns_failed_jobs_only_for_no_runner(env, capsys):
    api, calls = _fake([OK, NORUN], {2: [MSG]})
    assert m.main([], api=api) == 0
    assert ("GET", "/repos/o/r/actions/runs/77/attempts/1/jobs?per_page=100") in calls
    assert ("GET", "/repos/o/r/check-runs/2/annotations") in calls
    assert ("GET", "/repos/o/r/check-runs/1/annotations") not in calls            # only for step-less cancels
    assert calls[-1] == ("POST", "/repos/o/r/actions/runs/77/rerun-failed-jobs")
    assert "retry (no runner for" in capsys.readouterr().out


def test_main_dry_run_and_real_failure_post_nothing(env, capsys):
    api, calls = _fake([OK, NORUN], {2: [MSG]})
    m.main(["--dry-run"], api=api)
    api2, calls2 = _fake([NORUN, job(3, "x", "failure", [{"name": "s"}])], {2: [MSG]})
    m.main([], api=api2)
    assert not [c for c in calls + calls2 if c[0] == "POST"]


def test_workflow_is_narrow():
    wf = (ROOT / ".github" / "workflows" / "retry-runner-shortage.yml").read_text(encoding="utf-8")
    assert "workflow_run:" in wf and "workflows: [tests, action-selftest]" in wf
    assert "run_attempt < 3" in wf and m.MAX_ATTEMPTS == 3                       # same cap in both places
    assert "actions: write" in wf and "contents: write" not in wf and "pull-requests: write" not in wf
    assert "persist-credentials: false" in wf
    # no PR code: no ref/head checkout, and no event text other than the numeric id/attempt in the step
    assert "ref:" not in wf and "head_sha" not in wf and "head_branch" not in wf
    assert "github.event.workflow_run.display_title" not in wf
    names = {ln.split("name:", 1)[1].strip() for p in (ROOT / ".github" / "workflows").glob("*.yml")
             for ln in p.read_text(encoding="utf-8").splitlines()[:6] if ln.startswith("name:")}
    assert {"tests", "action-selftest"} <= names                                 # the names it listens for exist
