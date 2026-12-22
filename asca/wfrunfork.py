"""Privileged workflows that check out a fork pull request's code and run it (``repo.workflow-run-fork-checkout``).

A ``workflow_run`` workflow starts after another workflow finishes and runs in the base repository's context:
it gets the repository's secrets and a token that can write, even when the run that triggered it came from a
fork. GitHub introduced it so that an unprivileged ``pull_request`` workflow can build untrusted code and a
privileged follow-up can comment the results (GitHub Security Lab, "Preventing pwn requests"). It turns into a
"pwn request" when the follow-up checks out the triggering pull request's head
(``github.event.workflow_run.head_sha`` / ``head_branch`` / ``head_repository`` / ``pull_requests[*].head``, or a
repository and SHA read from an artifact the PR's run uploaded) and then runs code from it: ``npm ci``,
``pip install .``, ``make``, a repo script. That is how Gemini CLI's ``GEMINI_API_KEY`` left its CI on
18 Dec 2026 (SafeDep, StepSecurity): ``Testing: E2E (Chained)`` read the fork's repository and commit from the
``Trigger E2E`` artifact, checked it out and ran ``npm run test:always_passing_evals`` with the key in the step
environment; the PR had pointed that script at a stealer. Genesis's ``Nyx Plugin`` workflow ran a fork's Python
build backend through ``uv pip install`` the same way.

``pull_request_target`` jobs that check out the PR head and run its code are reported by this rule too, unless the
job runs a coding agent (``repo.ci-agent-untrusted-trigger`` already reports those).

What this reads, statically: ``.github/workflows/*.yml|yaml`` (and local reusable workflows they call) as text.
Nothing is run. Per job, in order:

1. a checkout of the head: ``actions/checkout`` whose ``ref:`` / ``repository:`` comes from the event's head fields
   or from a value an artifact fed (download step -> step output / ``$GITHUB_ENV`` / job output -> ``needs``), or a
   ``git checkout|fetch|switch|clone`` / ``gh pr checkout`` in ``run:`` with such a value;
2. a later step (or the same ``run:``) that runs code from the checkout: package-manager installs and scripts,
   ``pip install .`` / ``-e`` / ``-r``, ``uv sync|run``, ``make``, ``node``/``python`` of a repo file, ``./script``,
   ``bundle exec``, ``cargo build|test``, ``go generate|test|run``, Gradle/Maven, ``uses: ./`` (an action from the
   checkout). With ``path:`` on the checkout, only steps that work in that folder count.

Severity: HIGH when secrets other than ``GITHUB_TOKEN`` are in reach (workflow/job env, the env or ``with:`` of the
code step or any later step, a checkout ``token:`` kept on disk, ``secrets: inherit``) or the token can write
(write scopes, ``write-all``, ``id-token: write``, or no ``permissions`` anywhere, as for
``repo.ci-agent-untrusted-trigger``); MEDIUM when read-only with no secrets. One level lower when the job only runs
for same-repo branches (``head_repository.full_name == github.repository``, ``head_repository.fork == false``),
for OWNER/MEMBER/COLLABORATOR or behind a maintainer label, and one level lower when ``actions/checkout`` v7+ does
the checkout without ``allow-unsafe-pr-checkout: true`` (v7 refuses fork pull request code on these triggers).
Workflows not in the git index are lowered one level. A ``workflow_run`` whose triggering workflows (found by name
in the same folder) run only on ``push`` / ``schedule`` / ``workflow_dispatch`` and similar maintainer events is
not reported: forks can't start it.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import yamlmini
from .ciagent import GATE_IF, GATE_STEP, HEAD_CHECKOUT, MAX_FILES, MAX_READ, SECRET, WORKFLOW_DIR, _agent_of, \
    _flat, _lower, _perm_state, _triggers
from .model import Finding, Severity
from .repohooks import tracked_paths

RULE = "repo.workflow-run-fork-checkout"
PRIVILEGED = ("workflow_run", "pull_request_target")

# The triggering run's head, as the workflow_run payload names it.
WR_HEAD = re.compile(
    r"github\.event\.workflow_run\.(?:head_sha|head_branch|head_commit\.id|"
    r"head_repository\.(?:full_name|clone_url|html_url|git_url|ssh_url|url|name|owner\.login)|"
    r"pull_requests(?:\[[^\]]*\]|\.\*)\.(?:head\.(?:sha|ref|repo\.\w+)|number))", re.I)
PRT_HEAD = re.compile(HEAD_CHECKOUT.pattern + r"|github\.event\.pull_request\.head\.repo\.(?:full_name|clone_url|"
                      r"html_url|ssh_url|name|owner\.login)|github\.event\.(?:pull_request\.)?number\b", re.I)
_NEEDS = re.compile(r"needs\.([\w-]+)\.outputs\.([\w-]+)")
_STEPS = re.compile(r"steps\.([\w-]+)\.outputs\.")
_ENVX = re.compile(r"\benv\.([A-Za-z_]\w*)")
_INPUTS = re.compile(r"\binputs\.([\w-]+)")
_SHVAR = re.compile(r"\$\{?([A-Za-z_]\w*)")
_WRITES = re.compile(r"GITHUB_OUTPUT|GITHUB_ENV|core\.setOutput|core\.exportVariable|::set-output")
_ENV_WRITE = re.compile(r"""(?:echo|printf)\s+(?:-\w+\s+)*['"]?([A-Za-z_]\w*)=[^\n]*?>>\s*['"]?\$\{?GITHUB_ENV""")
_EXPORT_VAR = re.compile(r"""core\.exportVariable\(\s*['"]([A-Za-z_]\w*)['"]""")
_GIT_FETCH = re.compile(r"\b(?:git\s+(?:-c\s+\S+\s+)*(?:checkout|fetch|switch|pull|clone|reset|worktree\s+add)|"
                        r"gh\s+pr\s+checkout)\b")
# Commands that change the working tree. A bare `git fetch` only downloads objects: it counts once a later
# checkout / switch / reset puts what it fetched into the tree.
_GIT_TREE = re.compile(r"\b(?:git\s+(?:-c\s+\S+\s+)*(?:checkout|switch|pull|reset\s+--hard|worktree\s+add|clone)|"
                       r"gh\s+pr\s+checkout)\b")
_GIT_ONLY_FETCH = re.compile(r"\bgit\s+(?:-c\s+\S+\s+)*fetch\b")
DOWNLOADERS = ("actions/download-artifact", "dawidd6/action-download-artifact")
_DL_RUN = re.compile(r"\bgh\s+run\s+download\b|/artifacts/\d*[^\n]*?/zip|\bdownloadArtifact\b", re.I)

# A command at statement position: line start, after ; && || | ( $( `, then/do/else, sudo/env/time.
_STMT = r"(?:^|[;&|(`]|\$\(|\bthen\b|\bdo\b|\belse\b)\s*(?:(?:sudo|env|time|exec|xvfb-run(?:\s+-a)?)\s+)*"
CODE = [(re.compile(p, re.M), what) for p, what in (
    (r"\b(?:npm|pnpm|yarn|bun)\s+(?:install|i|ci|add|run(?:-script)?|test|t|build|exec|x|start|pack|publish|"
     r"rebuild|dev)\b(?![^\n;&|]*\s(?:-g|--global|--ignore-scripts)\b)", "a package manager install or script"),
    (_STMT + r"yarn\s*(?:$|[;&|)])", "a package manager install"),
    (r"\bnpx\s", "npx"),
    (r"\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip)\s+install\b[^\n;&|]*?(?:\s-e\b|\s--editable\b|\s['\"]?\.(?:\[[^\]\s]*\])?['\"]?(?=\s|$)|"
     r"\s['\"]?\./|\s-r\b|\s--requirement\b)", "`pip install` of the checkout"),
    (r"\buv\s+(?:sync|run|build)\b", "uv"),
    (r"\b(?:poetry|pdm|pipenv|hatch)\s+(?:install|run|build|sync|test)\b", "a Python project tool"),
    (_STMT + r"(?:tox|nox|pytest)\b", "the test runner"),
    (r"\bpython3?\s+(?:-\w+\s+)*(?:-m\s+(?:pytest|build|unittest|tox|nox|pip\s+wheel)\b|setup\.py\b|[\w./-]+\.py\b)",
     "a Python script from the checkout"),
    (r"\bnode\s+(?:--?[\w-]+(?:=\S+)?\s+)*[\w./-]+\.(?:c|m)?[jt]s\b", "a Node script from the checkout"),
    (r"\b(?:ts-node|tsx)\s+\S|\bdeno\s+(?:run|task|test)\b", "a script from the checkout"),
    (_STMT + r"(?:make|gmake|cmake|meson|ninja|rake|just)(?:\s|$)", "the build file"),
    (_STMT + r"\./[\w.-][\w./-]*", "a script from the checkout"),
    (r"\b(?:bash|sh|zsh|pwsh|powershell)\s+(?:-\w+\s+)*\.?/?[\w./-]+\.(?:sh|bash|ps1)\b", "a script from the checkout"),
    (r"\bbundle\s+(?:install|exec)\b", "Bundler"),
    (r"\bcargo\s+(?:build|test|run|check|clippy|bench|install\s+--path)\b", "Cargo (build.rs runs)"),
    (r"\bgo\s+(?:generate|test|run)\b", "`go generate|test|run`"),
    (_STMT + r"(?:mvn|mvnw|gradle|gradlew|\./gradlew|\./mvnw|sbt|ant)\b", "the JVM build"),
    (r"\bdotnet\s+(?:build|test|run|restore|pack|publish)\b", "`dotnet`"),
    (r"\bcomposer\s+(?:install|update|run|test)\b", "Composer"),
    (r"\bpre-commit\s+run\b", "pre-commit hooks from the checkout"),
    (r"\bdocker\s+(?:build|buildx\s+build|compose\s+(?:up|build|run))\b", "a Docker build of the checkout"),
    (r"\b(?:bazel|bazelisk)\s+(?:build|test|run)\b|\b(?:turbo|nx|lerna)\s+run\b", "the monorepo build"),
)]
CODE_ACTIONS = ("cypress-io/github-action", "bahmutov/npm-install", "borales/actions-yarn", "pre-commit/action",
                "gradle/gradle-build-action")
# Gates the sources accept: same-repo heads only, a write-access association, or a label only maintainers can set.
GATE_SAME_REPO = re.compile(
    r"workflow_run\.head_repository\.full_name\s*==\s*github\.repository\b|"
    r"github\.repository\s*==\s*github\.event\.workflow_run\.head_repository\.full_name|"
    r"workflow_run\.head_repository\.fork\s*==\s*false|!\s*github\.event\.workflow_run\.head_repository\.fork\b|"
    r"workflow_run\.head_repository\.id\s*==\s*github\.(?:event\.)?repository(?:_|\.)id|"
    r"labels\.\*\.name|github\.event\.label\.name\s*==", re.I)
_PUSH_ONLY = re.compile(r"workflow_run\.event\s*==\s*['\"]push['\"]", re.I)
_OTHER_EVENT = re.compile(r"workflow_run\.event\s*==\s*['\"](?!push['\"])|workflow_run\.event\s*!=|pull_request", re.I)
_TITLE = re.compile(r"workflow_run\.display_title|workflow_run\.head_commit\.message", re.I)
# Triggers forks can't cause: a workflow_run after workflows that only have these isn't reachable from a fork.
MAINTAINER_TRIGGERS = {"push", "schedule", "workflow_dispatch", "release", "merge_group", "repository_dispatch",
                       "create", "delete", "registry_package", "page_build", "deployment", "workflow_call",
                       "milestone", "label", "gollum"}

REF = ("https://safedep.io/blog/fork-pull-request-secret-theft-gemini-cli-supabase ; "
       "https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack ; "
       "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/")
FIX = ("Don't check out or run the pull request's code in the privileged job: build and test it in the unprivileged "
       "`pull_request` workflow and hand only results (test reports, coverage, the PR number) to the `workflow_run` "
       "workflow as artifacts. Treat artifact contents as untrusted data: never take a repository, ref or SHA for a "
       "checkout from them, and download them to the runner's temp folder (`RUNNER_TEMP`), not the workspace. If "
       "secrets are needed, keep them in a separate job that never runs PR code, set `permissions:` to read-only, and "
       "run any job that must build the head only for same-repo branches (an `if:` that compares "
       "`github.event.workflow_run.head_repository.full_name` with `github.repository`). If this job already ran on "
       "a fork PR, rotate every secret it could read.")


def _norm(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _uses(step: dict) -> str:
    u = step.get("uses")
    return u.strip() if isinstance(u, str) else ""


def _base(uses: str) -> str:
    return uses.split("@", 1)[0].strip().lower()


class _Ctx:
    """What counts as attacker-controlled in one job: event head fields, tainted job outputs (needs), step outputs,
    env names, and (in a called workflow) inputs."""

    def __init__(self, head: re.Pattern, needs: set, inputs: set | None = None):
        self.head, self.needs, self.inputs = head, needs, inputs or set()
        self.steps: set[str] = set()
        self.env: set[str] = set()

    def hits(self, text: str, extra_env: set | None = None, shell: bool = False) -> list[str]:
        """The attacker-controlled references in text (empty = none)."""
        if not text:
            return []
        env = self.env | (extra_env or set())
        out = [m.group(0) for m in self.head.finditer(text)]
        out += [m.group(0) for m in _NEEDS.finditer(text) if (m.group(1), m.group(2)) in self.needs]
        out += [m.group(0) for m in _STEPS.finditer(text) if m.group(1) in self.steps]
        out += [m.group(0) for m in _ENVX.finditer(text) if m.group(1) in env]
        out += [m.group(0) for m in _INPUTS.finditer(text) if m.group(1) in self.inputs]
        if shell:
            out += ["$" + m.group(1) for m in _SHVAR.finditer(text) if m.group(1) in env]
        return list(dict.fromkeys(out))


def _env_names(d, ctx: _Ctx) -> set[str]:
    return {str(k) for k, v in d.items() if ctx.hits(_flat(v))} if isinstance(d, dict) else set()


def _logical(text: str) -> list[str]:
    """Shell lines with backslash / backtick continuations joined."""
    out, cur = [], ""
    for line in text.split("\n"):
        s = line.strip()
        if s.endswith(("\\", "`")):
            cur += s[:-1] + " "
            continue
        out.append(cur + s)
        cur = ""
    if cur:
        out.append(cur)
    return out


def _code_in(text: str) -> str | None:
    for line in _logical(text):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        for rx, what in CODE:
            m = rx.search(s)
            if m:
                return f"{what} (`{s[:80]}`)"
    return None


def _runs_code(step: dict, path: str | None, trusted: tuple = ()) -> str | None:
    """How this step runs code from the checkout (None = it doesn't). trusted: folders of other checkouts (the
    base branch's scripts checked out beside the head): commands that name them run trusted code."""
    uses = _uses(step)
    run = step.get("run") if isinstance(step.get("run"), str) else ""
    wd = str(step.get("working-directory") or "")
    if trusted and (any(t in wd for t in trusted) or any(uses.startswith(f"./{t}") for t in trusted)):
        return None
    if trusted and run:
        run = "\n".join(ln for ln in _logical(run) if not any(t + "/" in ln for t in trusted))
    in_path = path is None or path in wd or path in run or path in uses
    if uses.startswith("./") and in_path:
        return f"an action from the checkout (`uses: {uses[:60]}`)"
    if _base(uses) in CODE_ACTIONS and (path is None or path in _flat(step.get("with")) or path in wd):
        return f"`{_base(uses)}`, which installs and runs the project"
    if run and in_path:
        return _code_in(run)
    return None


def _checkout_path(with_: dict) -> str | None:
    p = str(with_.get("path") or "").strip().strip("/")
    return None if p in ("", ".", "./", "${{ github.workspace }}") else p


def _major(uses: str, raw_line: str) -> int | None:
    m = re.search(r"@v(\d+)", uses) or re.search(r"#\s*(?:ratchet:)?(?:actions/checkout@)?v(\d+)", raw_line)
    return int(m.group(1)) if m else None


def _step_lines(lines: list[str], job_id: str) -> list[int]:
    """1-based line numbers of each step item of jobs.<job_id> (best effort over the raw text)."""
    ind = lambda s: len(s) - len(s.lstrip(" "))
    try:
        j0 = next(i for i, ln in enumerate(lines) if re.match(r"jobs\s*:", ln))
    except StopIteration:
        return []
    key = re.compile(r"\s+['\"]?" + re.escape(str(job_id)) + r"['\"]?\s*:")
    jind = None
    start = None
    for i in range(j0 + 1, len(lines)):
        ln = lines[i]
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if ind(ln) == 0:
            break
        if jind is None:
            jind = ind(ln)
        if ind(ln) == jind and key.match(ln):
            start = i
            break
    if start is None:
        return []
    out: list[int] = []
    steps_ind = item = None
    for i in range(start + 1, len(lines)):
        ln = lines[i]
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if ind(ln) <= jind:
            break
        if steps_ind is None:
            if re.match(r"\s+steps\s*:", ln):
                steps_ind = ind(ln)
            continue
        if ind(ln) < steps_ind or (ind(ln) == steps_ind and not ln.lstrip().startswith("-")):
            break
        if ln.lstrip().startswith("-") and (item is None or ind(ln) == item):
            item = ind(ln)
            out.append(i + 1)
    return out


def _gated(*ifs: str) -> str | None:
    text = "\n".join(x for x in ifs if x)
    m = GATE_SAME_REPO.search(text) or GATE_IF.search(text)
    return m.group(0) if m else None


def _needs_ifs(doc: dict, job: dict) -> list[str]:
    """`if:` of the jobs this job needs (transitively): a skipped gate job skips this one too, unless its own `if:`
    overrides that with always() / !cancelled() / failure()."""
    if re.search(r"\balways\(\)|!\s*cancelled\(\)|\bfailure\(\)", str(job.get("if") or "")):
        return []
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    out, todo, seen = [], [job], set()
    while todo:
        j = todo.pop()
        needs = j.get("needs")
        for n in [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []:
            if n in seen or not isinstance(jobs.get(n), dict):
                continue
            seen.add(n)
            out.append(str(jobs[n].get("if") or ""))
            todo.append(jobs[n])
    return out


def _push_only(job_if: str) -> bool:
    """The job runs only when the triggering run was a push (or a manual dispatch): forks can't push here."""
    return bool(_PUSH_ONLY.search(job_if)) and not _OTHER_EVENT.search(job_if)


def _fork_reachable(doc: dict, others: dict[str, list], depth: int = 0) -> bool:
    """False only when every workflow this workflow_run waits for is in the folder and none can start from a fork."""
    on = next((doc[k] for k in ("on", "True", True) if k in doc), None)
    wr = on.get("workflow_run") if isinstance(on, dict) else None
    names = wr.get("workflows") if isinstance(wr, dict) else None
    if isinstance(names, str):
        names = [names]
    if not isinstance(names, list) or not names:
        return True
    for n in names:
        entries = others.get(str(n))
        if not entries:
            return True
        for t, d in entries:
            if not t:
                return True
            rest = t - MAINTAINER_TRIGGERS
            if rest == {"workflow_run"} and depth < 3 and d is not doc:
                if _fork_reachable(d, others, depth + 1):
                    return True
            elif rest:
                return True
    return False


def audit_repo(repo: Path, git_dir: Path | None, stats: dict | None = None, *,
               assume_committed: bool = False) -> list[Finding]:
    wf_dir = repo / WORKFLOW_DIR
    try:
        if not wf_dir.is_dir():
            return []
        files = sorted(p for p in wf_dir.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file()
                       and not p.is_symlink())[:MAX_FILES]
    except PermissionError:
        return []
    texts: dict[Path, str] = {}
    docs: dict[Path, dict] = {}
    by_name: dict[str, list] = {}
    for p in files:
        try:
            if p.stat().st_size > MAX_READ:
                continue
            text = _norm(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        texts[p] = text
        try:
            doc = yamlmini.load(text)
        except yamlmini.YamlError:
            doc = None
        if isinstance(doc, dict):
            docs[p] = doc
            trig = _triggers(doc)
            names = {f"{WORKFLOW_DIR}/{p.name}", p.name}
            if isinstance(doc.get("name"), str):
                names.add(doc["name"])
            for n in names:
                by_name.setdefault(n, []).append((trig, doc))
    rels = {p: f"{WORKFLOW_DIR}/{p.name}" for p in texts}
    tracked = tracked_paths(git_dir, list(rels.values()))
    out: list[Finding] = []
    for p, text in texts.items():
        if not any(t in text for t in PRIVILEGED):
            continue
        rel = rels[p]
        committed = assume_committed or git_dir is None or rel in tracked
        doc = docs.get(p)
        if doc is None:
            if _GIT_FETCH.search(text) or "actions/checkout" in text:
                if _mentions_agent(text):
                    continue                  # repo.ci-agent-untrusted-trigger reports the parse error
                out.append(Finding(
                    rule=RULE, category="repo", severity=Severity.LOW,
                    title=f"Privileged workflow `{p.name}` couldn't be parsed", location=f"{p}:1", subject="parse",
                    detail="It mentions `workflow_run` or `pull_request_target` and a checkout, but asca couldn't read "
                           "its YAML, so it couldn't check whether it runs a fork pull request's code.",
                    remediation="Review this workflow by hand, or report the YAML construct to asca."))
            continue
        trig = _triggers(doc)
        if not trig & set(PRIVILEGED):
            continue
        if stats is not None:
            stats["privileged_workflows"] = stats.get("privileged_workflows", 0) + 1
        if "workflow_run" in trig and "pull_request_target" not in trig and not _fork_reachable(doc, by_name):
            continue
        out += _audit_workflow(p, rel, text, doc, trig, committed, repo)
    return out


def _mentions_agent(text: str) -> bool:
    from .ciagent import AGENT_CLI, USES_AGENT
    return bool(USES_AGENT.search(text) or AGENT_CLI.search(text))


def _audit_workflow(path: Path, rel: str, text: str, doc: dict, trig: set, committed: bool, repo: Path,
                    *, caller: dict | None = None) -> list[Finding]:
    """caller (reusable workflows): {"job": id, "inputs": tainted input names, "secrets": names or None (inherit),
    "perm": (writes, oidc), "if": caller job if, "trig": caller triggers, "rel": caller file}."""
    pats = []
    if caller is None:
        if "workflow_run" in trig:
            pats.append(WR_HEAD.pattern)
        if "pull_request_target" in trig:
            pats.append(PRT_HEAD.pattern)
    else:
        pats = [WR_HEAD.pattern, PRT_HEAD.pattern]
    head = re.compile("|".join(pats), re.I)
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    lines = text.split("\n")
    # Fixpoint over job outputs: a job whose output carries the head (or artifact data) taints `needs.<job>.outputs`.
    needs: set[tuple[str, str]] = set()
    results: dict[str, list] = {}
    for _ in range(6):
        before = set(needs)
        for job_id, job in jobs.items():
            if isinstance(job, dict):
                ctx = _Ctx(head, needs, caller["inputs"] if caller else None)
                results[job_id] = _scan_job(job_id, job, doc, ctx)
                outs = job.get("outputs") if isinstance(job.get("outputs"), dict) else {}
                for o, v in outs.items():
                    if ctx.hits(_flat(v)):
                        needs.add((str(job_id), str(o)))
        if needs == before:
            break
    out: list[Finding] = []
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        callee = _uses(job)
        if callee.startswith("./") and caller is None:
            out += _reusable(path, rel, job_id, job, doc, trig, committed, repo, head, needs)
            continue
        hit = results.get(job_id)
        if not hit or _push_only(str(job.get("if") or "") + ("\n" + caller["if"] if caller else "")):
            continue
        if caller is None and "workflow_run" not in trig and any(
                _agent_of(s) for s in job.get("steps") or [] if isinstance(s, dict)):
            continue                          # pull_request_target + agent: repo.ci-agent-untrusted-trigger's case
        out.append(_finding(path, rel, text, lines, doc, trig, job_id, job, hit, committed, caller))
    return out


def _scan_job(job_id, job: dict, doc: dict, ctx: _Ctx):
    """(checkout idx, checkout step, refs, code idx, how, same_run) for the first head checkout followed by code."""
    ctx.env |= _env_names(doc.get("env"), ctx) | _env_names(job.get("env"), ctx)
    steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
    downloaded = False
    fetched: list | None = None               # head refs a `git fetch` downloaded but didn't check out yet
    checkout = None                           # (idx, step, refs, path)
    trusted: list[str] = []                   # folders of checkouts that aren't the head
    for idx, step in enumerate(steps):
        uses = _uses(step)
        run = step.get("run") if isinstance(step.get("run"), str) else ""
        step_env = _env_names(step.get("env"), ctx)
        flat = _flat({k: v for k, v in step.items()})
        is_dl = _base(uses) in DOWNLOADERS or bool(_DL_RUN.search(run)) or bool(_DL_RUN.search(_flat(step.get("with"))))
        tainted = bool(ctx.hits(flat, step_env, shell=True)) or is_dl or (
            downloaded and (bool(_WRITES.search(flat)) or _base(uses) == "actions/github-script"))
        if is_dl:
            downloaded = True
        if tainted:
            if isinstance(step.get("id"), str):
                ctx.steps.add(step["id"])
            ctx.env |= set(_ENV_WRITE.findall(run)) | set(_EXPORT_VAR.findall(flat))
        if _base(uses) == "actions/checkout" and (checkout is None or idx != checkout[0]):
            w = step.get("with") if isinstance(step.get("with"), dict) else {}
            tp = _checkout_path(w)
            if tp and not ctx.hits(_flat(w.get("ref")) + "\n" + _flat(w.get("repository")), step_env):
                trusted.append(tp)
        if checkout is not None:
            how = _runs_code(step, checkout[3], tuple(trusted))
            if how:
                return checkout[0], checkout[1], checkout[2], idx, how, False
        if checkout is None:
            with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
            if _base(uses) == "actions/checkout":
                refs = ctx.hits(_flat(with_.get("ref")) + "\n" + _flat(with_.get("repository")), step_env)
                if refs:
                    checkout = (idx, step, refs, _checkout_path(with_))
            elif run:
                found = _git_checkout(run, ctx, step_env, fetched)
                if found:
                    refs, rest, path = found
                    if refs[0] == "fetch":       # fetched, not yet in the tree: wait for a later checkout
                        fetched = refs[1:]
                        continue
                    checkout = (idx, step, refs, path)
                    how = _code_in(rest) if path is None or path in rest else None
                    if how:
                        return idx, step, refs, idx, how, True
    return None


def _git_checkout(run: str, ctx: _Ctx, step_env: set, fetched: list | None):
    """(refs, text after the command, clone folder) for a run: script that puts the head into a working tree;
    (["fetch", refs...], "", None) when it only fetches it; None otherwise."""
    lines = _logical(run)
    only_fetch = None
    for i, line in enumerate(lines):
        if line.startswith("#"):
            continue
        for part in re.split(r"&&|;|\|\|", line):
            if not _GIT_FETCH.search(part):
                continue
            refs = ctx.hits(part, step_env, shell=True)
            after = "\n".join([line[line.find(part) + len(part):]] + lines[i + 1:])
            if _GIT_TREE.search(part):
                if not refs and (fetched or only_fetch):
                    refs = list(fetched or only_fetch)
                if refs:
                    return refs, after, _clone_dir(part)
            elif refs and _GIT_ONLY_FETCH.search(part):
                only_fetch = refs
    return (["fetch"] + only_fetch, "", None) if only_fetch else None


def _clone_dir(cmd: str) -> str | None:
    m = re.search(r"\bgit\s+(?:-c\s+\S+\s+)*clone\b(.*)", cmd)
    if not m:
        return None
    args = [a for a in m.group(1).split() if not a.startswith("-")]
    if len(args) >= 2:
        return args[1].strip("'\"/") or None
    if args:
        return re.sub(r"\.git$", "", args[0].rstrip("/").rsplit("/", 1)[-1]).strip("'\"}") or None
    return None


def _secrets(step_or_job) -> set[str]:
    flat = _flat(step_or_job)
    names = set(SECRET.findall(flat))
    if re.search(r"toJSON\(\s*secrets\s*\)", flat, re.I):
        names.add("(all secrets via toJSON(secrets))")
    names.discard("GITHUB_TOKEN")
    return names


def _finding(path, rel, text, lines, doc, trig, job_id, job, hit, committed, caller) -> Finding:
    c_idx, c_step, refs, code_idx, how, same_run = hit
    steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
    step_lines = _step_lines(lines, job_id)
    line = step_lines[c_idx] if c_idx < len(step_lines) else 1
    raw_line = ""
    if line > 0 and line - 1 < len(lines):
        raw_line = "\n".join(lines[line - 1:line + 2])
    with_ = c_step.get("with") if isinstance(c_step.get("with"), dict) else {}
    # Secrets the PR's code can reach: workflow/job env, the code step and every later step, a persisted token.
    names = _secrets(doc.get("env")) | _secrets(job.get("env"))
    for s in steps[code_idx:]:
        names |= _secrets(s)
    private = []                              # other checkouts made with a secret: their files are on disk
    for s in steps[:code_idx]:
        w = s.get("with") if isinstance(s.get("with"), dict) else {}
        if _base(_uses(s)) != "actions/checkout" or not _secrets(w.get("token")):
            continue
        if str(w.get("persist-credentials", "true")).strip().lower() != "false":
            names |= _secrets(w.get("token"))  # the token stays in .git/config for the PR's code to read
        elif s is not c_step and w.get("repository"):
            private.append(f"`{str(w.get('repository'))[:60]}` checked out with "
                           f"{', '.join(f'`{x}`' for x in sorted(_secrets(w.get('token'))))}")
    if caller is not None:
        if caller["secrets"] is None:
            pass                              # secrets: inherit - every secret the callee names is real
        else:
            names = {n for n in names if n in caller["secrets"] or n.startswith("(")}
    perm_levels = [doc.get("permissions"), job.get("permissions")]
    writes, oidc = _perm_state(*perm_levels)
    no_perm_block = all(x is None for x in perm_levels)
    if caller is not None and no_perm_block:
        writes, oidc = caller["perm"]
        no_perm_block = caller["no_perm"]
    power = []
    if writes is None:
        power.append("a token the workflow doesn't restrict (the repository default may be read-write)"
                     if no_perm_block else "a token with write access to everything (`write-all`)")
    elif writes:
        power.append("a token that can write " + ", ".join(f"`{w}`" for w in sorted(writes)))
    if oidc:
        power.append("an OIDC token (`id-token: write`), which any cloud account that trusts this repo accepts")
    if private:
        power.append("the files of " + "; ".join(private[:2]))
    if names:
        power.append("secrets " + ", ".join(f"`{s}`" for s in sorted(names)[:5])
                     + (f" and {len(names) - 5} more" if len(names) > 5 else ""))
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    sev = Severity.HIGH if power else Severity.MEDIUM
    notes = []
    ifs = [str(job.get("if") or ""), str(c_step.get("if") or ""), str(steps[code_idx].get("if") or "")]
    ifs += _needs_ifs(doc, job)
    if caller is not None:
        ifs.append(caller["if"])
    gate = _gated(*ifs)
    if not gate:
        gate_step = next((s for s in steps[:c_idx + 1] if GATE_STEP.search(_flat(s))), None)
        if gate_step is not None:
            gate = "a collaborator-permission check step"
    down = 0
    if gate:
        down += 1
        notes.append(f"The job is gated (`{gate[:80]}`), so only same-repo branches or maintainers start it; a gate "
                     "that a maintainer can be tricked into passing (a label on a PR that changes later) still leaves "
                     "a window, so treat this as a temporary fix.")
    elif any(_TITLE.search(x) for x in ifs):
        notes.append("Its `if:` checks the run title or commit message, which the PR author writes: not a gate "
                     "(the Genesis attacker edited the PR title to start `Ready` and pass exactly such a check).")
    if _base(_uses(c_step)) == "actions/checkout":
        major = _major(_uses(c_step), raw_line)
        unsafe = str(with_.get("allow-unsafe-pr-checkout", "")).strip().lower() == "true"
        if unsafe:
            notes.append("The checkout sets `allow-unsafe-pr-checkout: true`, which switches off actions/checkout "
                         "v7's refusal to check out fork pull request code on this trigger.")
        elif major is not None and major >= 7:
            down += 1
            notes.append(f"actions/checkout v{major} refuses to check out fork pull request code on `workflow_run` and "
                         "`pull_request_target` unless `allow-unsafe-pr-checkout: true` is set, which limits this to "
                         "values it can recognise as the PR head; a `git fetch` step or an older pin bypasses it.")
    floor = order.index(Severity.LOW)
    sev = order[max(floor, order.index(sev) - down)]
    trig_names = caller["trig"] if caller is not None else trig
    risky = [t for t in PRIVILEGED if t in trig_names]
    c_name = str(c_step.get("name") or _uses(c_step) or "run")[:60]
    where = (f"step {c_idx + 1} (`{c_name}`)")
    code_where = "the same step" if same_run else f"step {code_idx + 1}"
    via = ", ".join(f"`{r}`" for r in refs[:3])
    called = (f" It is called from job `{caller['job']}` of `{caller['rel']}` with the head passed as an input"
              + (" and `secrets: inherit`." if caller["secrets"] is None else ".")) if caller else ""
    detail = (f"Runs on {', '.join(f'`{t}`' for t in risky)}, a trigger that gets this repository's secrets and token "
              f"even when the run behind it came from a fork.{called} Job `{job_id}` checks out the pull request's code "
              f"in {where} (from {via}) and {code_where} then runs {how}, so the PR author's package.json, Makefile, "
              f"build backend or scripts run with "
              + (", ".join(power) if power else "a read-only token and no secrets, which limits the damage to what its "
                 "output (comments, artifacts, caches) can do")
              + ". This is how Gemini CLI's GEMINI_API_KEY was taken on 18 Dec 2026: a privileged `workflow_run` job "
                "read the fork's repository and commit from an artifact, checked it out and ran `npm run "
                "test:always_passing_evals` with the key in its environment. "
              + " ".join(notes) + f" ({REF})")
    title = (f"Workflow `{path.name}` runs a fork pull request's code in privileged job `{job_id}`"
             + (" with secrets" if names else ""))
    subject = str(job_id) if caller is None else f"{caller['job']}/{job_id}"
    return _lower(Finding(rule=RULE, category="repo", severity=sev, title=title, location=f"{path}:{line}",
                          subject=subject, detail=detail.replace("  ", " "), remediation=FIX), committed)


def _reusable(path, rel, job_id, job, doc, trig, committed, repo: Path, head, needs) -> list[Finding]:
    """A job that calls a local reusable workflow with the head as an input: check the called workflow's jobs."""
    target = _uses(job).split("@", 1)[0]
    rel_t = target[2:] if target.startswith("./") else target
    p = repo.joinpath(*[x for x in rel_t.split("/") if x])
    try:
        if not p.is_file() or p.is_symlink() or p.stat().st_size > MAX_READ:
            return []
        text = _norm(p.read_text(encoding="utf-8", errors="replace"))
        cdoc = yamlmini.load(text)
    except (OSError, yamlmini.YamlError):
        return []
    if not isinstance(cdoc, dict):
        return []
    ctx = _Ctx(head, needs)
    ctx.env |= _env_names(doc.get("env"), ctx)
    with_ = job.get("with") if isinstance(job.get("with"), dict) else {}
    inputs = {str(k) for k, v in with_.items() if ctx.hits(_flat(v))}
    if not inputs:
        return []
    sec = job.get("secrets")
    secrets = None if str(sec).strip() == "inherit" else (
        {str(k) for k in sec} if isinstance(sec, dict) else set())
    perm_levels = [doc.get("permissions"), job.get("permissions")]
    caller = {"job": str(job_id), "inputs": inputs, "secrets": secrets, "perm": _perm_state(*perm_levels),
              "no_perm": all(x is None for x in perm_levels), "if": str(job.get("if") or ""), "trig": trig,
              "rel": rel}
    return _audit_workflow(p, rel_t, text, cdoc, _triggers(cdoc), committed, repo, caller=caller)
