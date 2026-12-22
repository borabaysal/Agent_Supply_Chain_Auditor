"""repo.workflow-run-fork-checkout: privileged workflow_run / pull_request_target jobs that check out a fork pull
request's code and run it (the Gemini CLI key theft shape, SafeDep / StepSecurity, Dec 2026).

Fixtures are inline workflow YAML modelled on the quoted workflows (Gemini CLI's chained_e2e.yml, Genesis's
nyx_plugin.yml, GitHub Security Lab's examples). Nothing is executed."""
import json
import os
import struct
import subprocess
import textwrap
from pathlib import Path

import pytest

from asca import checkrepo, cli, wfrunfork
from asca.model import Severity

RULE = "repo.workflow-run-fork-checkout"
WR = "on:\n  workflow_run:\n    workflows: [\"Trigger E2E\"]\n    types: [completed]\n"
PRT = "on:\n  pull_request_target:\n"


def _index(git: Path, paths):
    body = b""
    for p in paths:
        raw = p.encode()
        entry = b"\x00" * 40 + b"\x00" * 20 + struct.pack(">H", len(raw)) + raw + b"\x00"
        entry += b"\x00" * ((8 - len(entry) % 8) % 8)
        body += entry
    (git / "index").write_bytes(b"DIRC" + struct.pack(">II", 2, len(paths)) + body)


def make(tmp_path: Path, files: dict, tracked=None, git=True, newline="\n") -> tuple[Path, Path | None]:
    wt = tmp_path / "wt"
    wf = wt / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (wf / name).write_bytes(textwrap.dedent(text).replace("\n", newline).encode())
    if not git:
        return wt, None
    g = wt / ".git"
    g.mkdir(exist_ok=True)
    (g / "config").write_text("[core]\n\tbare = false\n")
    (g / "HEAD").write_text("ref: refs/heads/main\n")
    _index(g, [f".github/workflows/{n}" for n in (files if tracked is None else tracked)])
    return wt, g


def run(tmp_path, files, **kw):
    wt, g = make(tmp_path, files, **kw)
    return wfrunfork.audit_repo(wt, g)


def wf(steps: str, on: str = WR, perms: str = "", env: str = "", job_if: str = "", extra_jobs: str = "") -> str:
    """One job `test` with the given steps (indented 6), optional workflow-level permissions/env and job if."""
    out = on
    if perms:
        out += perms
    out += "jobs:\n" + extra_jobs + "  test:\n    runs-on: ubuntu-latest\n"
    if job_if:
        out += f"    if: {job_if}\n"
    if env:
        out += "    env:\n" + "".join(f"      {line}\n" for line in env.split("\n"))
    out += "    steps:\n" + textwrap.indent(textwrap.dedent(steps).strip("\n"), "      ") + "\n"
    return out


CHECKOUT_SHA = """\
- uses: actions/checkout@v4
  with:
    ref: ${{ github.event.workflow_run.head_sha }}
"""
READ_ONLY = "permissions:\n  contents: read\n"


def sev(fs):
    return [f.severity for f in fs if f.rule == RULE]


# ------------------------------------------------------------------ the expression forms


@pytest.mark.parametrize("ref", [
    "ref: ${{ github.event.workflow_run.head_sha }}",
    "ref: ${{ github.event.workflow_run.head_branch }}",
    "repository: ${{ github.event.workflow_run.head_repository.full_name }}",
    "ref: ${{ github.event.workflow_run.pull_requests[0].head.sha }}",
    "ref: refs/pull/${{ github.event.workflow_run.pull_requests[0].number }}/head",
])
def test_each_head_expression(tmp_path, ref):
    text = wf(f"- uses: actions/checkout@v4\n  with:\n    {ref}\n- run: npm ci\n", perms=READ_ONLY)
    fs = run(tmp_path, {"e2e.yml": text})
    assert sev(fs) == [Severity.MEDIUM]
    assert fs[0].subject == "test"
    assert fs[0].location.endswith("e2e.yml:11")


def test_gemini_shape_artifact_fed_ref_with_key_is_high(tmp_path):
    """The chain in Gemini CLI's chained_e2e.yml: artifact -> github-script output -> job output -> needs -> env ->
    $GITHUB_OUTPUT -> job output -> needs -> checkout ref/repository; then npm with GEMINI_API_KEY in the step env."""
    text = WR + textwrap.dedent("""\
    permissions:
      contents: 'read'
      statuses: 'write'
    jobs:
      download_repo_name:
        runs-on: ubuntu-latest
        outputs:
          repo_name: '${{ steps.output-repo-name.outputs.repo_name }}'
          head_sha: '${{ steps.output-repo-name.outputs.head_sha }}'
        steps:
          - name: 'Download the repo_name artifact'
            uses: 'actions/download-artifact@634f93cb2916e3fdff6788551b99b062d0335ce0' # ratchet:actions/download-artifact@v5
            with:
              name: 'repo_name'
              run-id: '${{ github.event.workflow_run.id }}'
              path: '${{ runner.temp }}/artifacts'
          - name: 'Output Repo Name and SHA'
            id: 'output-repo-name'
            uses: 'actions/github-script@ed597411d8f924073f98dfc5c65a23a2325f34cd'
            with:
              script: |
                const repo_name = String(fs.readFileSync(repoPath)).trim();
                core.setOutput('repo_name', repo_name);
      parse_run_context:
        runs-on: ubuntu-latest
        needs: 'download_repo_name'
        outputs:
          repository: '${{ steps.set_context.outputs.REPO }}'
          sha: '${{ steps.set_context.outputs.SHA }}'
        steps:
          - id: 'set_context'
            env:
              REPO: '${{ needs.download_repo_name.outputs.repo_name || github.repository }}'
              SHA: '${{ needs.download_repo_name.outputs.head_sha || github.sha }}'
            run: |
              echo "REPO=$REPO" >> "$GITHUB_OUTPUT"
              echo "SHA=$SHA" >> "$GITHUB_OUTPUT"
      evals:
        runs-on: ubuntu-latest
        needs: 'parse_run_context'
        steps:
          - name: 'Checkout'
            uses: 'actions/checkout@08eba0b27e820071cde6df949e0beb9ba4906955' # ratchet:actions/checkout@v5
            with:
              ref: '${{ needs.parse_run_context.outputs.sha }}'
              repository: '${{ needs.parse_run_context.outputs.repository }}'
              persist-credentials: false
              fetch-depth: 0
          - name: 'Check if evals should run'
            id: 'check_evals'
            run: |
              SHOULD_RUN=$(node scripts/changed_prompt.js)
              echo "should_run=$SHOULD_RUN" >> "$GITHUB_OUTPUT"
          - name: 'Run Evals (Required to pass)'
            env:
              GEMINI_API_KEY: '${{ secrets.GEMINI_API_KEY }}'
            run: 'npm run test:always_passing_evals'
    """)
    fs = run(tmp_path, {"chained_e2e.yml": text})
    assert [(f.subject, f.severity) for f in fs] == [("evals", Severity.HIGH)]
    f = fs[0]
    assert "GEMINI_API_KEY" in f.detail and "needs.parse_run_context.outputs.sha" in f.detail
    assert "node scripts/changed_prompt.js" in f.detail            # the first step that runs the head's code
    assert "`statuses`" in f.detail
    assert Path(f.location.rsplit(":", 1)[0]).name == "chained_e2e.yml"
    assert f.location.rsplit(":", 1)[1] == str(text.split("\n").index("      - name: 'Checkout'") + 1)


def test_artifact_read_in_run_and_github_env(tmp_path):
    text = wf("""\
    - uses: dawidd6/action-download-artifact@v6
      with:
        name: pr
    - run: echo "PR_SHA=$(cat pr/sha)" >> $GITHUB_ENV
    - uses: actions/checkout@v4
      with:
        ref: ${{ env.PR_SHA }}
    - run: make test
    """, perms=READ_ONLY)
    assert sev(run(tmp_path, {"x.yml": text})) == [Severity.MEDIUM]


def test_gh_run_download_then_git_checkout_in_run(tmp_path):
    text = wf("""\
    - run: gh run download ${{ github.event.workflow_run.id }} -n pr
    - id: pr
      run: echo "sha=$(cat sha.txt)" >> "$GITHUB_OUTPUT"
    - uses: actions/checkout@v4
    - run: |
        git fetch origin ${{ steps.pr.outputs.sha }}
        git checkout FETCH_HEAD
        ./build.sh
    """, perms=READ_ONLY)
    fs = run(tmp_path, {"x.yml": text})
    assert sev(fs) == [Severity.MEDIUM] and "the same step" in fs[0].detail


def test_git_checkout_with_env_var_in_run(tmp_path):
    text = wf("""\
    - uses: actions/checkout@v4
    - env:
        HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
      run: git checkout "$HEAD_SHA"
    - run: pip install -e .
    """, perms=READ_ONLY)
    assert sev(run(tmp_path, {"x.yml": text})) == [Severity.MEDIUM]


def test_git_fetch_alone_is_not_a_checkout(tmp_path):
    """Celeritas-style: fetch the PR into a ref and let a base-branch script diff it; the tree stays the base."""
    text = wf("""\
    - uses: actions/checkout@v4
    - env:
        PR_SHA: ${{ github.event.workflow_run.head_sha }}
      run: |
        git fetch origin "${PR_SHA}:refs/heads/pr-head"
        python3 scripts/ci/process-regression.py --pr-ref refs/heads/pr-head
    """)
    assert run(tmp_path, {"x.yml": text}) == []


# ------------------------------------------------------------------ what runs code


@pytest.mark.parametrize("cmd", [
    "npm ci", "npm install", "pnpm install --frozen-lockfile", "yarn", "yarn build", "bun install", "npx vitest",
    "pip install -e .", "pip install .", "python -m pip install -r requirements.txt",
    'uv pip install --system ".[dev]"', "uv sync --all-extras", "poetry install", "tox -e py",
    "pytest -q", "python -m build", "python scripts/release.py", "node scripts/changed_prompt.js",
    "make", "make test", "cmake --build build", "./build.sh", "bash scripts/test.sh", "bundle exec rake",
    "cargo build --release", "cargo test", "go generate ./...", "go test ./...", "./gradlew check", "mvn -B verify",
    "dotnet build", "composer install", "pre-commit run --all-files", "docker build -t x .",
    "uv pip install --system \\\n    --no-sources-package gs-nyx \\\n    \".[dev]\" ./nyx_plugin",
])
def test_each_code_running_command(tmp_path, cmd):
    run_block = "- run: |\n" + textwrap.indent(cmd, "    ") + "\n"
    text = wf(CHECKOUT_SHA + run_block, perms=READ_ONLY)
    assert sev(run(tmp_path, {"x.yml": text})) == [Severity.MEDIUM], cmd


@pytest.mark.parametrize("step", [
    "- uses: ./.github/actions/setup\n",
    "- uses: cypress-io/github-action@v6\n",
])
def test_actions_that_run_the_checkout(tmp_path, step):
    assert sev(run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + step, perms=READ_ONLY)})) == [Severity.MEDIUM]


@pytest.mark.parametrize("cmd", [
    "npm ci --ignore-scripts", "npm install -g markdownlint-cli", "git diff --stat", "cat package.json",
    "echo make sure", "grep -r TODO .",
])
def test_passive_commands_are_not_reported(tmp_path, cmd):
    assert run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + f"- run: {cmd}\n", perms=READ_ONLY)}) == []


def test_head_in_subfolder_and_build_in_base_is_quiet(tmp_path):
    text = wf("""\
    - uses: actions/checkout@v4
    - uses: actions/checkout@v4
      with:
        ref: ${{ github.event.workflow_run.head_sha }}
        path: pr
    - run: npm ci
    - run: diff -r src pr/src
    """, perms=READ_ONLY)
    assert run(tmp_path, {"x.yml": text}) == []
    text2 = text.replace("      - run: npm ci\n", "      - run: npm ci\n        working-directory: pr\n")
    assert sev(run(tmp_path / "b", {"x.yml": text2})) == [Severity.MEDIUM]


def test_trusted_helper_checkout_beside_head_is_not_head_code(tmp_path):
    text = wf("""\
    - uses: actions/checkout@v4
      with:
        ref: ${{ github.event.workflow_run.head_sha }}
    - uses: actions/checkout@v4
      with:
        ref: ${{ github.workflow_sha }}
        path: _trusted
    - run: bash _trusted/scripts/report.sh
    """, perms=READ_ONLY)
    assert run(tmp_path, {"x.yml": text}) == []


def test_code_step_before_checkout_does_not_count(tmp_path):
    text = wf("- uses: actions/checkout@v4\n- run: npm ci\n" + CHECKOUT_SHA + "- run: cat README.md\n", perms=READ_ONLY)
    assert run(tmp_path, {"x.yml": text}) == []


# ------------------------------------------------------------------ what's in reach -> severity


def test_secret_in_job_env(tmp_path):
    fs = run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm test\n", perms=READ_ONLY,
                                    env="NPM_TOKEN: ${{ secrets.NPM_TOKEN }}")})
    assert sev(fs) == [Severity.HIGH] and "`NPM_TOKEN`" in fs[0].detail and "with secrets" in fs[0].title


def test_secret_in_step_env_of_code_step(tmp_path):
    step = "- run: npm test\n  env:\n    API_KEY: ${{ secrets.API_KEY }}\n"
    assert sev(run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + step, perms=READ_ONLY)})) == [Severity.HIGH]


def test_secret_in_with_of_later_step(tmp_path):
    steps = CHECKOUT_SHA + "- run: npm ci\n- uses: codecov/codecov-action@v5\n  with:\n    token: ${{ secrets.CODECOV_TOKEN }}\n"
    fs = run(tmp_path, {"x.yml": wf(steps, perms=READ_ONLY)})
    assert sev(fs) == [Severity.HIGH] and "CODECOV_TOKEN" in fs[0].detail


def test_secret_only_in_earlier_step_is_out_of_reach(tmp_path):
    steps = ("- uses: some/notify@v1\n  with:\n    token: ${{ secrets.SLACK_TOKEN }}\n" + CHECKOUT_SHA
             + "- run: npm ci\n")
    assert sev(run(tmp_path, {"x.yml": wf(steps, perms=READ_ONLY)})) == [Severity.MEDIUM]


def test_github_token_alone_is_not_a_secret(tmp_path):
    steps = CHECKOUT_SHA + "- run: npm ci\n  env:\n    GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"
    assert sev(run(tmp_path, {"x.yml": wf(steps, perms=READ_ONLY)})) == [Severity.MEDIUM]


def test_persisted_checkout_token_is_in_reach(tmp_path):
    steps = ("- uses: actions/checkout@v4\n  with:\n    ref: ${{ github.event.workflow_run.head_sha }}\n"
             "    token: ${{ secrets.BOT_PAT }}\n- run: npm ci\n")
    fs = run(tmp_path, {"x.yml": wf(steps, perms=READ_ONLY)})
    assert sev(fs) == [Severity.HIGH] and "BOT_PAT" in fs[0].detail
    off = steps.replace("    token:", "    persist-credentials: false\n    token:")
    assert sev(run(tmp_path / "b", {"x.yml": wf(off, perms=READ_ONLY)})) == [Severity.MEDIUM]


def test_private_repo_checked_out_beside_head_is_reported(tmp_path):
    """Genesis: a private plugin repo checked out with a read token, then `uv pip install` of the head."""
    steps = CHECKOUT_SHA + textwrap.dedent("""\
    - uses: actions/checkout@v4
      with:
        repository: Genesis-Embodied-AI/nyx-genesis-plugin
        token: ${{ secrets.GENESIS_REPO_CONTENTS_READ_ONLY_ACCESS_TOKEN }}
        path: nyx_plugin
        persist-credentials: false
    - run: uv pip install --system ".[dev]" ./nyx_plugin
    """)
    fs = run(tmp_path, {"x.yml": wf(steps, perms=READ_ONLY)})
    assert sev(fs) == [Severity.HIGH] and "nyx-genesis-plugin" in fs[0].detail


def test_secrets_inherit_into_local_reusable_workflow(tmp_path):
    caller = WR + textwrap.dedent("""\
    permissions:
      contents: read
    jobs:
      call:
        uses: ./.github/workflows/build.yml
        with:
          sha: ${{ github.event.workflow_run.head_sha }}
        secrets: inherit
    """)
    callee = textwrap.dedent("""\
    on:
      workflow_call:
        inputs:
          sha:
            type: string
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ inputs.sha }}
          - run: npm ci
            env:
              NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
    """)
    fs = run(tmp_path, {"caller.yml": caller, "build.yml": callee})
    assert [(f.subject, f.severity) for f in fs] == [("call/build", Severity.HIGH)]
    assert Path(fs[0].location.rsplit(":", 1)[0]).name == "build.yml" and "secrets: inherit" in fs[0].detail
    no_secrets = caller.replace("    secrets: inherit\n", "")
    assert sev(run(tmp_path / "b", {"caller.yml": no_secrets, "build.yml": callee})) == [Severity.MEDIUM]


@pytest.mark.parametrize("perms,expected", [
    ("", Severity.HIGH),                                              # no permissions block: repo default
    ("permissions: write-all\n", Severity.HIGH),
    ("permissions:\n  contents: write\n", Severity.HIGH),
    ("permissions:\n  pull-requests: write\n", Severity.HIGH),
    ("permissions:\n  id-token: write\n  contents: read\n", Severity.HIGH),
    ("permissions:\n  packages: write\n", Severity.HIGH),
    ("permissions:\n  actions: write\n", Severity.HIGH),
    ("permissions:\n  contents: read\n", Severity.MEDIUM),
    ("permissions: read-all\n", Severity.MEDIUM),
    ("permissions: {}\n", Severity.MEDIUM),
])
def test_permissions_variants(tmp_path, perms, expected):
    assert sev(run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", perms=perms)})) == [expected]


# ------------------------------------------------------------------ gates and checkout v7


@pytest.mark.parametrize("gate", [
    "github.event.workflow_run.head_repository.full_name == github.repository",
    "github.repository == github.event.workflow_run.head_repository.full_name",
    "github.event.workflow_run.head_repository.fork == false",
    "!github.event.workflow_run.head_repository.fork",
    "contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), github.event.pull_request.author_association)",
    "contains(github.event.pull_request.labels.*.name, 'safe to test')",
])
def test_gates_lower_one_level(tmp_path, gate):
    secrets = "TOKEN: ${{ secrets.TOKEN }}"
    assert sev(run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", job_if=gate, env=secrets)})) == [Severity.MEDIUM]
    assert sev(run(tmp_path / "b", {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", perms=READ_ONLY,
                                               job_if=gate)})) == [Severity.LOW]


def test_gate_on_a_needed_job_counts(tmp_path):
    extra = ("  detect:\n    runs-on: ubuntu-latest\n    if: github.event.workflow_run.head_repository.fork == false\n"
             "    steps:\n      - run: 'true'\n")
    text = wf(CHECKOUT_SHA + "- run: npm ci\n", env="T: ${{ secrets.T }}", extra_jobs=extra)
    text = text.replace("  test:\n    runs-on: ubuntu-latest\n", "  test:\n    runs-on: ubuntu-latest\n    needs: detect\n")
    assert sev(run(tmp_path, {"x.yml": text})) == [Severity.MEDIUM]


def test_title_check_is_not_a_gate(tmp_path):
    """Genesis gated on the run title starting with 'Ready'; the attacker edited the PR title (StepSecurity)."""
    gate = "startsWith(github.event.workflow_run.display_title, 'Ready ')"
    fs = run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", job_if=gate, env="T: ${{ secrets.T }}")})
    assert sev(fs) == [Severity.HIGH] and "not a gate" in fs[0].detail


def test_push_only_workflow_run_is_not_reported(tmp_path):
    gate = "github.event.workflow_run.event == 'push' && github.event.workflow_run.conclusion == 'success'"
    assert run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", job_if=gate)}) == []
    gate2 = "github.event.workflow_run.event == 'push' || github.event.workflow_run.event == 'pull_request'"
    assert sev(run(tmp_path / "b", {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", job_if=gate2)})) == [Severity.HIGH]


def test_checkout_v7_lowers_unless_unsafe_opt_in(tmp_path):
    v7 = CHECKOUT_SHA.replace("@v4", "@v7")
    env = "T: ${{ secrets.T }}"
    fs = run(tmp_path, {"x.yml": wf(v7 + "- run: npm ci\n", env=env)})
    assert sev(fs) == [Severity.MEDIUM] and "allow-unsafe-pr-checkout" in fs[0].detail
    pinned = v7.replace("actions/checkout@v7", "actions/checkout@" + "ab" * 20 + " # v7.0.1")
    assert sev(run(tmp_path / "p", {"x.yml": wf(pinned + "- run: npm ci\n", env=env)})) == [Severity.MEDIUM]
    unsafe = v7 + "    allow-unsafe-pr-checkout: true\n"
    fs = run(tmp_path / "b", {"x.yml": wf(unsafe + "- run: npm ci\n", env=env)})
    assert sev(fs) == [Severity.HIGH] and "allow-unsafe-pr-checkout: true" in fs[0].detail


# ------------------------------------------------------------------ safe workflow_run shapes


def test_security_lab_comment_example_is_quiet(tmp_path):
    """GitHub Security Lab's CommentPR.yml: download the artifact outside the workspace and comment."""
    text = textwrap.dedent("""\
    name: Comment on the pull request
    on:
      workflow_run:
        workflows: ["Receive PR"]
        types:
          - completed
    permissions:
      actions: read
      pull-requests: write
    jobs:
      elevated:
        runs-on: ubuntu-latest
        if: >
          github.event.workflow_run.event == 'pull_request' &&
          github.event.workflow_run.conclusion == 'success'
        steps:
          - name: 'Download artifact'
            uses: actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c # v8.0.1
            with:
              name: pr
              path: ${{ runner.temp }}/pr
              run-id: ${{ github.event.workflow_run.id }}
              github-token: ${{ secrets.GITHUB_TOKEN }}
          - name: 'Comment on PR'
            uses: actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3 # v9.0.0
            with:
              github-token: ${{ secrets.GITHUB_TOKEN }}
              script: |
                var fs = require('fs');
                const issue_number_raw = fs.readFileSync('${{ runner.temp }}/pr/NR', 'utf8').trim();
    """)
    receive = "name: Receive PR\non:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  build:\n" \
              "    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: /bin/bash ./build.sh\n"
    assert run(tmp_path, {"CommentPR.yml": text, "ReceivePR.yml": receive}) == []


def test_default_ref_checkout_is_quiet(tmp_path):
    text = wf("- uses: actions/checkout@v4\n- run: npm ci\n- run: npm run report\n  env:\n    T: ${{ secrets.T }}\n")
    assert run(tmp_path, {"x.yml": text}) == []


def test_publish_test_results_pattern_is_quiet(tmp_path):
    text = WR + textwrap.dedent("""\
    permissions: {}
    jobs:
      test-results:
        runs-on: ubuntu-latest
        if: github.event.workflow_run.conclusion != 'skipped'
        permissions:
          checks: write
          pull-requests: write
          actions: read
        steps:
          - name: Download and Extract Artifacts
            uses: dawidd6/action-download-artifact@v6
            with:
              run_id: ${{ github.event.workflow_run.id }}
              path: artifacts
          - name: Publish Test Results
            uses: EnricoMi/publish-unit-test-result-action@v2
            with:
              commit: ${{ github.event.workflow_run.head_sha }}
              event_file: artifacts/Event File/event.json
              event_name: ${{ github.event.workflow_run.event }}
              files: "artifacts/**/*.xml"
    """)
    assert run(tmp_path, {"x.yml": text}) == []


def test_workflow_run_after_push_only_workflow_is_quiet(tmp_path):
    deploy = WR.replace("Trigger E2E", "CI") + "jobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n" + textwrap.indent(
        CHECKOUT_SHA + "- run: npm ci\n", "      ")
    ci_push = "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: 'true'\n"
    assert run(tmp_path, {"deploy.yml": deploy, "ci.yml": ci_push}) == []
    ci_pr = ci_push.replace("  push:\n", "  pull_request:\n  push:\n")
    assert sev(run(tmp_path / "b", {"deploy.yml": deploy, "ci.yml": ci_pr})) == [Severity.HIGH]
    # a chain: CI (push) -> Release (workflow_run) -> deploy (workflow_run)
    rel = "name: Release\non:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\njobs:\n  r:\n" \
          "    runs-on: ubuntu-latest\n    steps:\n      - run: 'true'\n"
    chained = deploy.replace("[\"CI\"]", "[\"Release\"]")
    assert run(tmp_path / "c", {"deploy.yml": chained, "rel.yml": rel, "ci.yml": ci_push}) == []


def test_no_privileged_trigger_is_quiet(tmp_path):
    text = wf(CHECKOUT_SHA.replace("workflow_run.head_sha", "pull_request.head.sha") + "- run: npm ci\n",
              on="on:\n  pull_request:\n")
    assert run(tmp_path, {"x.yml": text}) == []


# ------------------------------------------------------------------ pull_request_target without an agent


def test_pull_request_target_head_checkout_without_agent(tmp_path):
    """GitHub Security Lab's INSECURE example."""
    text = textwrap.dedent("""\
    on:
      pull_request_target
    jobs:
      build:
        name: Build and test
        runs-on: ubuntu-latest
        steps:
        - uses: actions/checkout@v2
          with:
            ref: ${{ github.event.pull_request.head.sha }}
        - uses: actions/setup-node@v1
        - run: |
            npm install
            npm build
        - uses: completely/fakeaction@v2
          with:
            arg1: ${{ secrets.supersecret }}
    """)
    fs = run(tmp_path, {"x.yml": text})
    assert [(f.subject, f.severity) for f in fs] == [("build", Severity.HIGH)]
    assert "`pull_request_target`" in fs[0].detail and "supersecret" in fs[0].detail


def test_pull_request_target_with_agent_left_to_ciagent(tmp_path):
    text = wf("- uses: actions/checkout@v4\n  with:\n    ref: ${{ github.event.pull_request.head.sha }}\n"
              "- run: npm ci\n- uses: anthropics/claude-code-base-action@v1\n", on=PRT)
    assert run(tmp_path, {"x.yml": text}) == []


# ------------------------------------------------------------------ files, wiring, invariants


def test_uncommitted_workflow_is_lowered(tmp_path):
    fs = run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n")}, tracked=[])
    assert sev(fs) == [Severity.MEDIUM] and "isn't committed" in fs[0].detail


def test_crlf_workflow(tmp_path):
    fs = run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", perms=READ_ONLY)}, newline="\r\n")
    assert sev(fs) == [Severity.MEDIUM] and fs[0].location.endswith(":11")


def test_fingerprint_is_rule_location_subject(tmp_path):
    import hashlib
    f = run(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n")})[0]
    raw = "\x00".join((RULE, f.location, "test"))
    assert f.fingerprint == hashlib.sha256(raw.encode()).hexdigest()[:16]


def test_unparseable_privileged_workflow_is_low(tmp_path):
    text = "on: workflow_run\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with: [unclosed\n"
    fs = run(tmp_path, {"x.yml": text})
    assert [f.severity for f in fs] in ([], [Severity.LOW])          # PyYAML vs yamlmini may differ on this text
    for f in fs:
        assert f.subject == "parse"


def test_symlinked_workflow_not_read(tmp_path):
    (tmp_path / "real.yml").write_text(wf(CHECKOUT_SHA + "- run: npm ci\n"))
    wt, g = make(tmp_path, {})
    try:
        os.symlink(tmp_path / "real.yml", wt / ".github" / "workflows" / "x.yml")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    assert wfrunfork.audit_repo(wt, g) == []


def test_nothing_is_executed(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("asca ran something")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    text = wf(CHECKOUT_SHA + "- run: npm ci\n", env="T: ${{ secrets.T }}")
    assert sev(run(tmp_path, {"x.yml": text})) == [Severity.HIGH]
    assert [f.rule for f in checkrepo.check(make(tmp_path / "c", {"x.yml": text}, git=False)[0])
            if f.rule == RULE] == [RULE]


def test_check_repo_and_opt_out(tmp_path, capsys):
    wt, _ = make(tmp_path, {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", env="T: ${{ secrets.T }}")}, git=False)
    assert cli.run(["check-repo", str(wt), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    rules = [f["rule"] for f in data["findings"]] if isinstance(data, dict) else [f["rule"] for f in data]
    assert RULE in rules
    cli.run(["check-repo", str(wt), "--json", "--no-workflow-run-fork-checkout"])
    data = json.loads(capsys.readouterr().out)
    rules = [f["rule"] for f in data["findings"]] if isinstance(data, dict) else [f["rule"] for f in data]
    assert RULE not in rules
    assert RULE not in {f.rule for f in checkrepo.check(wt, workflow_run_fork_checkout=False)}


def test_check_repo_nested_folder(tmp_path):
    parent = tmp_path / "parent"
    make(parent / "a", {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n")})
    findings, info = checkrepo.check_tree(parent)
    assert info["repos"] == ["a/wt"] and RULE in {f.rule for f in findings}


QUIET = ["--no-hermes", "--no-client-configs", "--no-global-git", "--no-session-history", "--no-agent-config",
         "--no-python-startup", "--no-stray-instructions", "--no-docker-daemon", "--no-persona", "--no-agent-allowlist"]


def test_repos_audit_and_opt_out(tmp_path):
    make(tmp_path / "repos", {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n", env="T: ${{ secrets.T }}")})
    out = tmp_path / "out.json"

    def rules(*extra):
        cli.run(["--repos", str(tmp_path / "repos")] + QUIET + ["-o", str(out), "--format", "none", *extra])
        return [f for f in json.loads(out.read_text())["findings"] if f["rule"] == RULE]

    found = rules()
    assert [f["severity"] for f in found] == ["high"]
    assert rules("--no-workflow-run-fork-checkout") == []


def test_guarded_in_audit(tmp_path, monkeypatch):
    """An OSError inside the check becomes scanner.check-skipped instead of crashing the audit."""
    make(tmp_path / "repos", {"x.yml": wf(CHECKOUT_SHA + "- run: npm ci\n")})

    def deny(*a, **k):
        raise PermissionError(13, "denied", str(tmp_path))
    monkeypatch.setattr(wfrunfork, "audit_repo", deny)
    out = tmp_path / "out.json"
    cli.run(["--repos", str(tmp_path / "repos")] + QUIET + ["-o", str(out), "--format", "none"])
    rules = {f["rule"] for f in json.loads(out.read_text())["findings"]}
    assert "scanner.check-skipped" in rules
