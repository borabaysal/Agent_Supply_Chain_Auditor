"""MCP launchers: dependency drift (``mcp.launcher-dep-drift``) and vulnerable pinned versions
(``mcp.vulnerable-version``).

**Pinned isn't frozen.** ``npx -y pkg@1.4.2`` or ``uvx pkg==1.4.2`` fixes the server's own version, but
its dependencies are resolved again from the registry, within the ranges the package allows, whenever
the launcher rebuilds its cache. Corelight (Nov 2026) watched one MCP server pinned to one release and commit
run with 15 different dependency sets across 19 builds in five weeks. So every exact-pinned ``npx``/``bunx``/
``pnpx``/``npm exec``/``uvx``/``pipx`` launch gets an INFO note, unless the launch line installs from
constraints or a lock (``--constraints``/``-c``, ``--with-requirements``, ``--require-hashes``, ``--locked``,
``--frozen``). Images pinned by digest and local paths are frozen already.

**Pinned isn't safe.** The pinned version is matched against a small bundled table of verified MCP server
advisories, and with ``--online-advisories`` against OSV and GitHub advisories for every pinned package.

| package | affected | advisory |
|---|---|---|
| ``awslabs.document-loader-mcp-server`` (PyPI) | ``>= 1.0.10, < 1.0.21`` | CVE-2026-130901, AWS bulletin 2026-195-AWS |
| ``mcp-server-git`` (PyPI) | ``< 2026.11.27`` | GHSA-6663-fm5v-gqm5 (no CVE): a repository's own .git/config runs programs through Git LFS |
| ``mcp-server-git`` (PyPI) | ``< 2026.12.5`` | 20 advisories (servers v2.7.0), incl. GHSA-j4hr-p3xr-v32q: hooks defined in .git/config (Git 2.54+) |
| ``mcp-server-fetch`` (PyPI) | ``< 2026.12.5`` | 4 advisories (memory exhaustion, hang, robots.txt BOM) |
| ``@modelcontextprotocol/server-filesystem`` (npm) | ``< 2.4.2`` | 5 advisories, incl. 3 ``--read-only-dir`` bypasses |
| ``@modelcontextprotocol/server-memory`` (npm) | ``< 2.2.3`` | 3 advisories (symlink races) |
| ``@circleci/mcp-server-circleci`` (npm) | ``< 0.19.2`` | 5 advisories, CVE-2026-95854 to -95858 (command injection, DNS rebinding, file write, unauthenticated shared-token mode) |
| ``mcp-shell-server`` (PyPI) | ``< 1.1.14`` | 15 advisories, incl. CVE-2026-85735 / GHSA-56qh-7rgp-wfgr: an allowed ``git`` runs any command (critical when ``ALLOW_COMMANDS``/``ALLOW_PATTERNS`` allow git) |
| ``mcp-server-git`` (PyPI) | ``<= 2026.12.18`` | GHSA-wmqp-mjqx-wrvr (no CVE): git error text returns remote-URL credentials to the caller; GHSA-3vc8-qc33-7g2j (low): ``ext::`` remotes |
| ``@pulumi/mcp-server`` (npm) | ``>= 0.1.6, < 0.3.0``; ``< 0.3.0`` | CVE-2026-82515: no authentication on the HTTP transport + a provider name that ``pulumi package get-schema`` fetches and runs (critical when the launch line starts ``http``/``sse``, high on stdio); CVE-2026-82516: argument injection (medium) |
| ``@gongrzhe/server-gmail-autoauth-mcp`` (npm) | ``>= 1.1.10, <= 1.1.11`` | CVE-2026-161558: path traversal in ``download_attachment``; no fixed release (the repo is archived and npm's latest is 1.1.11) |

The npm servers used date versions (``2026.8.31``) before restarting at 1.0.0, and npm ranks those above 2.x: a
pinned date release gets its own medium finding (``mcp.date-version-trap``), because no range matches it and no
update offers the fix.

For document-loader, AWS says setting ``DOCUMENT_BASE_DIR`` (to the document folder, never ``/``) mitigates
it when you can't upgrade, so a set value lowers the finding to medium, and ``/`` is flagged on its own.

For mcp-shell-server, a vulnerable version whose config allows ``git`` is raised to critical when one of the matching
advisories is a git bypass, and ``git`` on the allowlist is reported on any version (``mcp.shell-allows-git``,
``asca/mcpshell.py``).

For the Pulumi server the launch line's subcommand decides the severity: ``http`` (0.1.8 and later) and ``sse``
(0.1.3 to 0.1.7) listen without authentication, on all interfaces unless ``MCP_HTTP_HOST`` is loopback (read by
0.1.8 and later). Docker's ``mcp/pulumi`` image has one tag, ``latest``, last pushed 2025-09-23, fifteen months
before 0.3.0, so a launch of that image (untagged, ``latest`` or one of its digests) is reported as predating the
fix; other tags and digests aren't judged.
"""
from __future__ import annotations

import os
import re
import urllib.error
from pathlib import Path

from .model import Finding, Severity

DEPRECATED_CIRCLECI = "CircleCI has deprecated this package (its README says the repository will be archived) and recommends its hosted MCP server or the CircleCI CLI MCP: https://circleci.com/docs/guides/toolkit/circleci-mcp-overview/"

DEPRECATED_PULUMI = ('npm marks every @pulumi/mcp-server release deprecated: "Replaced by the hosted Pulumi MCP '
                     'server: https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/".')
PULUMI_RCE_URL = ("https://www.vulncheck.com/advisories/pulumi-mcp-server-0.3.0-unauthenticated-remote-code-execution-"
                  "via-http-transport")
GMAIL_MITIGATION = ("There is no fixed release under this name: GongRzhe/Gmail-MCP-Server is archived on GitHub and "
                    "npm's latest release, 1.1.11, is affected. Remove this server from the config and use the "
                    "service's own maintained MCP server, if it has one; until then, don't let the agent download "
                    "attachments from mail you don't trust.")

ADVISORIES: dict[tuple[str, str], list[dict]] = {
    ("PyPI", "awslabs-document-loader-mcp-server"): [{
        "ids": ["CVE-2026-130901", "AWS-2026-195"], "ranges": [">= 1.0.10, < 1.0.21"], "fixed": "1.0.21",
        "severity": "high",
        "summary": "Path traversal: when DOCUMENT_BASE_DIR is unset or empty and CI or test environment variables "
                   "are present, the default base-directory restriction isn't applied.",
        "url": "https://aws.amazon.com/security/security-bulletins/2026-195-aws/"}],
    ("PyPI", "mcp-server-git"): [{
        "ids": ["GHSA-6663-fm5v-gqm5"], "ranges": ["< 2026.11.27"], "fixed": "2026.11.27", "severity": "high",
        "summary": "Git LFS runs programs named by the repository's own .git/config (lfs.extension.<name>.clean/"
                   "smudge, lfs.customtransfer.<name>.path with lfs.standaloneTransferAgent), so the read-only "
                   "git_status tool runs code in a hostile repository when Git LFS is installed; no CVE",
        "url": "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5"},
        {'ids': ['GHSA-j4hr-p3xr-v32q', 'GHSA-3r4g-w7c3-fqrx', 'GHSA-72h3-v69g-xwxj', 'GHSA-crwj-9h86-9238', 'GHSA-pjvq-3c9r-6h2q', 'GHSA-xg98-h8vw-5545'], 'ranges': ['< 2026.12.5'], 'fixed': '2026.12.5', 'severity': 'critical', 'summary': "20 advisories fixed in 2026.12.5 (servers v2.7.0, 5 Dec 2026), 5 critical and 10 high: hooks a repository defines in its .git/config (Git 2.54+) run on the read-only git_status (GHSA-j4hr-p3xr-v32q); the repo's gpg.program runs via git_merge/git_branch; submodule filter drivers, a hidden .git's filter and core.worktree filters run; a filter in an include file runs; several ways to write or read outside --repository", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories'},
        {"ids": ["GHSA-3vc8-qc33-7g2j"], "ranges": [">= 2026.11.4, < 2026.12.18"], "fixed": "2026.12.18", "severity": "low",
         "summary": "git_remote shows credentials written into ext:: remote-helper commands; no CVE",
         "url": "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3vc8-qc33-7g2j"},
        {"ids": ["GHSA-wmqp-mjqx-wrvr"], "ranges": ["<= 2026.12.18"], "fixed": "2026.12.25", "severity": "high",
         "summary": "git error text goes back to the caller unredacted: in a partial clone whose lazy fetch fails, a "
                    "token in the remote URL's user name, query or fragment is returned to the model (and to "
                    "anyone calling an opt-in streamable-http server); no CVE",
         "url": "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wmqp-mjqx-wrvr"}],
    ("PyPI", "mcp-server-fetch"): [{'ids': ['GHSA-3xw7-4r9f-3qf8', 'GHSA-8hv3-6wmw-hg7m', 'GHSA-ggc4-rvqq-2xjh', 'GHSA-m4f6-xq5r-g74q'], 'ranges': ['< 2026.12.5'], 'fixed': '2026.12.5', 'severity': 'medium', 'summary': "a small page or robots.txt can exhaust the server's memory or hang it for minutes, and robots.txt is ignored when it starts with a UTF-8 BOM (fixed in 2026.12.5)", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories'}],
    ("npm", "@modelcontextprotocol/server-filesystem"): [{'ids': ['GHSA-74fx-4rhc-wgcp', 'GHSA-wvx6-97c6-mr3g', 'GHSA-xchx-7969-4mm4', 'GHSA-v9mf-5f74-gfqh', 'GHSA-6ffx-f875-85xq'], 'ranges': ['< 2.4.2'], 'fixed': '2.4.2', 'severity': 'high', 'summary': '5 advisories fixed in 2.4.2 (5 Dec 2026): --read-only-dir can be bypassed on case-insensitive Linux mounts (high), through move_file with intermediate symlinks, and by create_directory with an NFC-twin symlink; a non-UTF-8 allowed directory resolves to a sibling symlink; symlink errors leak outside paths', 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories'}],
    ("npm", "@modelcontextprotocol/server-memory"): [{'ids': ['GHSA-72p8-6x4x-6673', 'GHSA-48j5-hj63-c82c', 'GHSA-8qfg-5898-h84g'], 'ranges': ['< 2.2.3'], 'fixed': '2.2.3', 'severity': 'medium', 'summary': "symlink races: a planted symlink at the memory file leaks its target on save, saveGraph's temp path exposes protected files (fixed in 2.2.2), refreshLock touches any file the server user owns (fixed in 2.2.3)", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories'}],
    ("npm", "@circleci/mcp-server-circleci"): [
        {"ids": ["CVE-2026-95856", "GHSA-m9x7-h9px-p447"], "ranges": ["< 0.16.1"], "fixed": "0.16.1", "severity": "critical",
         "summary": "command injection through run_evaluation_tests (promptFiles fileName) runs shell in your CircleCI job with the server's token; in the shared-token remote mode no authentication is needed",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-m9x7-h9px-p447", "extra": DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95855", "GHSA-jwj7-74jh-p5c4"], "ranges": ["< 0.17.0"], "fixed": "0.17.0", "severity": "high",
         "summary": "DNS rebinding: a web page reaches the local HTTP server and runs its tools with the server-held token",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-jwj7-74jh-p5c4", "extra": DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95854", "GHSA-8xjg-jpfh-5257"], "ranges": ["< 0.17.0"], "fixed": "0.18.0", "severity": "medium",
         "summary": "run_pipeline, rerun_workflow and run_rollback_pipeline carry no destructiveHint, so clients may run them without asking",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-8xjg-jpfh-5257", "extra": DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95857", "GHSA-4pxc-9x5p-39fc"], "ranges": ["< 0.19.1"], "fixed": "0.19.1", "severity": "high",
         "summary": "path traversal: outputDir and csvFilePath let a caller, or a prompt injection, write and read files anywhere the server's user can",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-4pxc-9x5p-39fc", "extra": DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95858", "GHSA-xv5j-cwgj-22r4"], "ranges": [">= 0.16.1, <= 0.19.1"], "fixed": "0.19.2", "severity": "critical",
         "summary": "shared-token remote mode (REQUIRE_REQUEST_TOKEN=false) on the default 0.0.0.0 bind serves any non-browser client without a credential, who can run_pipeline with arbitrary config; only that deployment mode is exposed",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-xv5j-cwgj-22r4", "extra": DEPRECATED_CIRCLECI}],
    ("PyPI", "mcp-shell-server"): [
        {"ids": ["GHSA-jm26-853c-62h9"], "ranges": ["<= 1.0.3"], "fixed": "1.0.4", "severity": "high", "git": True,
         "summary": "an allowed git runs any command through a git alias (`git -c alias.x=!cmd x`)",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-jm26-853c-62h9"},
        {"ids": ["CVE-2026-85735", "GHSA-56qh-7rgp-wfgr", "GHSA-7f33-9mwg-h5hj"], "ranges": ["<= 1.1.1"], "fixed": "1.1.2", "severity": "high", "git": True,
         "summary": "an allowed git runs any command through `git -c` keys the filter missed (core.fsmonitor, diff.external, core.editor, credential.helper)",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-56qh-7rgp-wfgr"},
        {"ids": ["GHSA-88qq-fvcm-92qq"], "ranges": ["<= 1.1.2"], "fixed": "1.1.3", "severity": "high", "git": False,
         "summary": "an allowed sed (`e` command) or find (`-fprintf`) runs commands or writes any file",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-88qq-fvcm-92qq"},
        {"ids": ["GHSA-gvwf-5g64-3vvw"], "ranges": ["<= 1.1.2"], "fixed": "1.1.3", "severity": "high", "git": False,
         "summary": "an allowed awk runs commands from a script file",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-gvwf-5g64-3vvw"},
        {"ids": ["GHSA-557w-q6m7-9qjf"], "ranges": ["<= 1.1.5"], "fixed": "1.1.6", "severity": "high", "git": True,
         "summary": "the git policy checked 3 config keys and only on `-c`: other executing keys and persistent `git config` writes run commands",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-557w-q6m7-9qjf"},
        {"ids": ["GHSA-pp9g-g8q6-vrhj"], "ranges": ["<= 1.1.5"], "fixed": "1.1.6", "severity": "high", "git": False,
         "summary": "the list of exec-capable commands was incomplete, so allowed wrappers run any command",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-pp9g-g8q6-vrhj"},
        {"ids": ["GHSA-4jf8-v4wq-h68r"], "ranges": ["<= 1.1.5"], "fixed": "1.1.6", "severity": "high", "git": False,
         "summary": "argument policies keyed on exact names, so gawk/gtar/gfind bypass them",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-4jf8-v4wq-h68r"},
        {"ids": ["GHSA-5rc2-j254-g375"], "ranges": ["<= 1.1.6"], "fixed": "1.1.7", "severity": "medium", "git": False,
         "summary": "basename-equivalent interpreters (mawk, nawk) bypass the hardening",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-5rc2-j254-g375"},
        {"ids": ["GHSA-7wg7-jj87-qp4c"], "ranges": ["<= 1.1.7"], "fixed": "1.1.8", "severity": "medium", "git": False,
         "summary": "a literal `|` in an argument is read as a pipeline operator",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-7wg7-jj87-qp4c"},
        {"ids": ["GHSA-74g6-ch7r-v7jr"], "ranges": ["<= 1.1.8"], "fixed": "1.1.9", "severity": "high", "git": False,
         "summary": "sort options run programs and write outside the working directory",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-74g6-ch7r-v7jr"},
        {"ids": ["GHSA-8wm7-jvxq-2r3m"], "ranges": ["<= 1.1.10"], "fixed": "1.1.11", "severity": "high", "git": False,
         "summary": "gawk program-source options run commands",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-8wm7-jvxq-2r3m"},
        {"ids": ["GHSA-7v25-vcp6-4hcr"], "ranges": ["<= 1.1.11"], "fixed": "1.1.12", "severity": "high", "git": True,
         "summary": "git global options get around the persistent-config policy and run commands",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-7v25-vcp6-4hcr"},
        {"ids": ["GHSA-3g42-7xr6-4x77"], "ranges": [">= 1.0.4, <= 1.1.13"], "fixed": "1.1.14", "severity": "high", "git": False,
         "summary": "tar execution options pass through alternate spellings",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-3g42-7xr6-4x77"},
        {"ids": ["GHSA-g5pp-52qm-8mp8"], "ranges": [">= 1.0.4, <= 1.1.13"], "fixed": "1.1.14", "severity": "high", "git": True,
         "summary": "executable names and git helper-selection options were missing from the rejection rules",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-g5pp-52qm-8mp8"},
        {"ids": ["GHSA-x97g-5v53-g5cq"], "ranges": [">= 1.0.4, <= 1.1.13"], "fixed": "1.1.14", "severity": "high", "git": False,
         "summary": "the safe child PATH was ignored when the process was created",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-x97g-5v53-g5cq"}],
    # Pulumi: CVE records (VulnCheck, 29 Dec 2026); 0.3.0 (22 Dec 2026) adds a bearer token, a 127.0.0.1 default and
    # `--` before the provider. "http_rce" rows are raised to critical when the launch line starts http/sse.
    ("npm", "@pulumi/mcp-server"): [
        {"ids": ["CVE-2026-82515"], "ranges": [">= 0.1.6, < 0.3.0"], "fixed": "0.3.0", "severity": "high",
         "http_rce": True,
         "summary": "the HTTP transport needs no credential and listens on all interfaces by default, and the "
                    "registry tools pass a caller-chosen provider to `pulumi package get-schema`, which fetches and "
                    "runs it: code runs as the server, with its Pulumi access token and cloud credentials",
         "url": PULUMI_RCE_URL, "extra": DEPRECATED_PULUMI},
        {"ids": ["CVE-2026-82516"], "ranges": ["< 0.3.0"], "fixed": "0.3.0", "severity": "medium",
         "summary": "argument injection: the provider value reaches `pulumi package get-schema` without `--`, so a "
                    "value starting with `-` is read as a pulumi CLI flag (e.g. profiling output written to a path "
                    "the caller picks)",
         "url": "https://www.vulncheck.com/advisories/pulumi-mcp-server-0.3.0-argument-injection-via-provider-parameter",
         "extra": DEPRECATED_PULUMI}],
    # CVE record (VulnCheck, 29 Dec 2026, "unsupported-when-assigned"); the GitHub repo is archived, npm latest 1.1.11
    ("npm", "@gongrzhe/server-gmail-autoauth-mcp"): [
        {"ids": ["CVE-2026-161558"], "ranges": [">= 1.1.10, <= 1.1.11"], "fixed": "", "severity": "high",
         "summary": "path traversal in download_attachment: an emailed attachment whose filename holds ../ is written "
                    "outside savePath, so the agent can overwrite files such as shell startup scripts (code "
                    "execution)",
         "url": "https://www.vulncheck.com/advisories/gmail-mcp-server-1.1.10-through-1.1.11-path-traversal-via-"
                "download-attachment", "mitigation": GMAIL_MITIGATION}],
}
REVIEWED_AT = "2027-01-01"

# Docker's mcp/pulumi image (docker/mcp-registry servers/pulumi, run command `stdio`): one tag, `latest`, last pushed
# 2025-09-23; 0.3.0 was published 2026-12-22. Its index and per-platform digests (Docker Hub, 1 Jan 2027).
PULUMI_IMAGE = "mcp/pulumi"
PULUMI_IMAGE_PUSHED = "2025-09-23"
PULUMI_IMAGE_DIGESTS = {
    "sha256:06ba14e1f542b18d843834974b93c140a5a6b9e3afe68f5b4defc5898bcebfef",     # index (latest)
    "sha256:5907142b571dff901030669d08b52d84f47e2d14aa753899ae76cf6e82aa202d",     # linux/amd64
    "sha256:8536675b822c9c8833f8401d2a8faf69139c06d6b38dac5e3b778c571a67b02d",     # linux/arm64
}
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}

# The official npm servers were published with date versions (2025.x, 2026.x) until 2026.8.31, then restarted at
# 1.0.0 (11 Oct 2026). Semver ranks 2026.8.31 above 2.4.2, so no advisory range ("< 2.4.2") matches it, and `npm
# update` or a caret range never offers the fixed 2.x line. package -> (last date release, first semver release, date)
DATE_LINE = {
    "@modelcontextprotocol/server-filesystem": ("2026.8.31", "1.0.0", "2026-10-11"),
    "@modelcontextprotocol/server-memory": ("2026.8.31", "1.0.0", "2026-10-11"),
}


# Which app reads an MCP config file, so the fix can say what to restart (first match on the path wins).
_CONFIG_APPS = (("claude_desktop_config", "Claude Desktop"), (".claude", "Claude Code"), (".codex", "Codex"),
                (".cursor", "Cursor"), ("windsurf", "Windsurf"), (".gemini", "Gemini CLI"), (".hermes", "Hermes"),
                ("opencode", "OpenCode"), ("/code/user/", "VS Code"), ("\\code\\user\\", "VS Code"),
                (".vscode", "VS Code"), ("zed", "Zed"))
# Edits only when the old argument is there, and saves the original as <file>.bak first (a second run changes
# nothing and keeps that copy).
_PIN_EDIT = ("import sys,pathlib;p=pathlib.Path(sys.argv[1]);t=p.read_text();o,n=sys.argv[2:];"
             "(o in t) or sys.exit(\"asca: argument not found, edit the file by hand\");"
             "p.with_name(p.name+\".bak\").write_text(t);p.write_text(t.replace(o,n));print(\"pinned; restart the app\")")


def pin_fix(location: str, name: str, token: str, new: str, *, lead: str = "Pin a fixed release.",
            lookup: str | None = None, npm_name: str | None = None) -> str:
    """How to pin, in steps: the file, the server, the exact launch argument before and after, what to restart;
    on POSIX with a JSON/TOML file, also a pasteable command that makes the edit (keeping a .bak copy).
    ``lookup`` (unpinned launches): the command that prints the newest version; with ``npm_name`` the pasteable
    command runs it and pins that version."""
    from . import fsutil
    path = location.split("#", 1)[0]
    low = path.replace("\\", "/").lower()
    app = next((a for k, a in _CONFIG_APPS if k.replace("\\", "/") in low), None)
    txt = (f"{lead} In {path}, MCP server `{name}`: change the launch argument `{token}` to `{new}`"
           + (f", using a version you've reviewed. The newest is printed by: `{lookup}`." if lookup else ".")
           + f" Then restart {app or 'the agent that reads this file'} so it starts that version.")
    if os.name == "posix" and low.endswith((".json", ".toml")) and token != new and (not lookup or npm_name):
        q = fsutil.shq
        old_arg = q(chr(34) + token + chr(34))
        if npm_name:            # "\"pkg@$v\"": the shell fills in the version npm printed
            new_arg = '"\\"' + npm_name + '@$v\\""'
            txt += (f" Or paste this to pin the version npm has now; it saves the original as {Path(path).name}.bak "
                    f"first: `v=$({lookup}) && python3 -c {q(_PIN_EDIT)} {q(path)} {old_arg} {new_arg}`")
        else:
            txt += (f" Or paste this; it saves the original as {Path(path).name}.bak first: "
                    f"`python3 -c {q(_PIN_EDIT)} {q(path)} {old_arg} {q(chr(34) + new + chr(34))}`")
    return txt


def date_line(ecosystem: str, package: str, version: str) -> tuple[str, str, str] | None:
    """DATE_LINE row when *version* is one of the package's old date releases (major 2025 or later)."""
    if ecosystem != "npm" or package.lower() not in DATE_LINE:
        return None
    m = re.match(r"^(\d+)\.", version)
    return DATE_LINE[package.lower()] if m and int(m.group(1)) >= 2025 else None


def date_line_finding(location: str, name: str, package: str, version: str, rule: str = "mcp.date-version-trap"):
    from . import agentvers
    row = date_line("npm", package, version)
    if not row:
        return None
    fixed = max((r["fixed"] for r in ADVISORIES.get(("npm", package.lower()), []) if r.get("fixed")),
                key=lambda v: agentvers.parse(v) or (), default="the latest 2.x")
    return Finding(
        rule=rule, category="mcp", severity=Severity.MEDIUM,
        title=f"MCP server `{name}` runs {package} {version}, an old date-versioned release that updates skip",
        location=location, subject=f"{name}:{package}@{version}",
        detail=f"{package} used date versions until {row[0]}, then restarted at {row[1]} ({row[2]}). npm ranks "
               f"{version} above every 2.x release, so `npm update`, `npx` cache refreshes and caret ranges never "
               f"offer the fixed line, and advisory ranges such as \"< {fixed}\" don't match it either. Whether "
               f"each later advisory applies to this old code isn't confirmed; it hasn't received any fix since "
               f"{row[0]}.",
        remediation=(pin_fix(location, name, f"{package}@{version}", f"{package}@{fixed}")
                     if fixed != "the latest 2.x" else
                     f"Pin the current release explicitly: `{package}@{fixed}`, then restart the agent."))
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM,
        "low": Severity.LOW}
_FROZEN_FLAGS = {"--constraints", "-c", "--constraint", "--with-requirements", "--require-hashes", "--locked",
                 "--frozen", "--build-constraints", "--overrides"}

# pinned launches seen in this run, for the optional online lookup: (location, name, ecosystem, package, version)
LAUNCHES: list[tuple[str, str, str, str, str]] = []


def norm(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


def pinned_launch(argv: list[str]) -> dict | None:
    """{runner, ecosystem, package, version, frozen} for an exact-pinned package launcher, else None."""
    from . import mcp
    exe = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    exe = exe[:-4] if exe.endswith((".cmd", ".exe")) else exe
    rest = argv[1:]
    frozen = any(a.split("=", 1)[0] in _FROZEN_FLAGS for a in rest)
    if exe in mcp._NODE_RUNNERS or (exe in ("npm", "pnpm", "yarn") and rest[:1] in (["exec"], ["dlx"])):
        pkg = mcp._first_positional(rest[1:] if exe in ("npm", "pnpm", "yarn") else rest,
                                    takes_value={"-p", "--package", "--registry", "--cache", "--prefix"})
        if not pkg or pkg.startswith((".", "/", "file:", "http:", "https:", "git", "github:")):
            return None
        name = mcp._npm_name(pkg)
        ver = pkg[len(name):].lstrip("@")
        if mcp._EXACT_VERSION.match(ver):
            return {"runner": exe, "ecosystem": "npm", "package": name, "version": ver.lstrip("v"), "frozen": frozen,
                    "token": pkg, "new": lambda fixed, _n=name: f"{_n}@{fixed}",
                    "after": rest[rest.index(pkg) + 1:] if pkg in rest else []}
        return None
    if exe in mcp._PY_RUNNERS:
        sub = rest[1:] if exe == "pipx" and rest[:1] == ["run"] else rest
        spec = None
        for flag in ("--from", "--spec"):
            if flag in sub and sub.index(flag) + 1 < len(sub):
                spec = sub[sub.index(flag) + 1]
        spec = spec or mcp._first_positional(sub, takes_value={"--python", "--with", "--index-url", "-p", "--from",
                                                               "--spec", *_FROZEN_FLAGS})
        if not spec or spec.startswith((".", "/", "git+")):
            return None
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:==\s*|@)(v?\d[^,;\s]*)$", spec)
        if m and "*" not in m.group(2) and mcp._EXACT_VERSION.match(m.group(2)):
            return {"runner": exe, "ecosystem": "PyPI", "package": m.group(1), "version": m.group(2).lstrip("v"),
                    "frozen": frozen, "token": spec,
                    "new": lambda fixed, _s=spec, _a=m.start(2), _b=m.end(2): _s[:_a] + fixed + _s[_b:]}
    return None


def _root(v) -> bool:
    return isinstance(v, str) and v.strip().rstrip("/\\") in ("", "C:", "c:") and v.strip() not in ("",)


def pulumi_transport(args: list[str]) -> str | None:
    """The Pulumi server's subcommand (`stdio`, `http`, `sse`): its first positional argument (yargs; `--port`
    takes a value). None when there's none (the server then exits without starting)."""
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a == "--port":
            skip = True
        elif not a.startswith("-"):
            return a.lower()
    return None


def _pulumi_grade(rows, transport, local=None):
    """(severity, note) for @pulumi/mcp-server rows, or None to keep the rows' own severity. Only rows tagged
    http_rce are raised. `local`: why an HTTP listener isn't reachable from the network (None = it is)."""
    if not any(r.get("http_rce") for r in rows):
        return None
    if transport in ("http", "sse"):
        after = (" 0.3.0 requires a bearer token in HTTP mode (`MCP_HTTP_AUTH_TOKEN`, or one it prints at startup) "
                 "and listens on 127.0.0.1 unless `MCP_HTTP_HOST` says otherwise."
                 + (" It has no `sse` subcommand: change `sse` to `stdio` (or `http`) when you pin it." if transport == "sse"
                    else ""))
        if local:
            return Severity.HIGH, (f" The launch line starts the `{transport}` transport, which takes no "
                                   f"credential; {local}, so local programs and the agent's callers can reach "
                                   f"it." + after)
        return Severity.CRITICAL, (f" The launch line starts the `{transport}` transport, which takes no credential "
                                   f"and listens on all interfaces: anyone who can reach the port can run code "
                                   f"as the server. Treat the Pulumi access token and the cloud credentials it "
                                   f"could read as exposed." + after)
    if transport == "stdio":
        return Severity.HIGH, (" It runs over stdio here, so only the agent reaches the tools, but a prompt "
                               "injection can still pick the provider it runs.")
    return None


def _vuln_finding(location, name, launch, rows, env) -> Finding:
    from . import agentvers
    pkg, ver = launch["package"], launch["version"]
    sev = max((_SEV.get(r.get("severity", ""), Severity.MEDIUM) for r in rows), default=Severity.MEDIUM)
    ids = sorted({i for r in rows for i in r["ids"]})
    note = ""
    if norm("PyPI", pkg) == "awslabs-document-loader-mcp-server" and launch["ecosystem"] == "PyPI":
        base = (env or {}).get("DOCUMENT_BASE_DIR")
        if isinstance(base, str) and base.strip() and not _root(base):
            sev, note = Severity.MEDIUM, (" DOCUMENT_BASE_DIR is set, which AWS lists as the mitigation until you "
                                          "upgrade.")
        else:
            note = " DOCUMENT_BASE_DIR isn't set here, so the restriction depends on the vulnerable default."
    if norm("PyPI", pkg) == "mcp-shell-server" and launch["ecosystem"] == "PyPI":
        from . import mcpshell
        esc = mcpshell.escalation(rows, env)
        if esc:
            sev, note = esc
    if pkg.lower() == "@pulumi/mcp-server" and launch["ecosystem"] == "npm":
        host = (env or {}).get("MCP_HTTP_HOST")
        transport = pulumi_transport(launch.get("after", []))
        local = (f"MCP_HTTP_HOST={host.strip()} keeps it on loopback" if transport == "http" and isinstance(host, str)
                 and host.strip().lower() in _LOOPBACK and agentvers.in_range(ver, ">= 0.1.8") else None)
        esc = _pulumi_grade(rows, transport, local)
        if esc:
            sev, note = esc
    # the newest fix of every bundled advisory for the package, so the pin doesn't land on a release that an
    # advisory starting later (e.g. CircleCI's 0.16.1..0.19.1) still covers
    every = rows + ADVISORIES.get((launch["ecosystem"], norm(launch["ecosystem"], pkg)), [])
    fixed = sorted({r["fixed"] for r in every if r.get("fixed")}, key=lambda v: agentvers.parse(v) or ())
    extra = " ".join(dict.fromkeys(r["extra"] for r in rows if r.get("extra")))
    mitigation = " ".join(dict.fromkeys(r["mitigation"] for r in every if r.get("mitigation")))
    return Finding(
        rule="mcp.vulnerable-version", category="mcp", severity=sev,
        title=f"MCP server `{name}` runs {pkg} {ver}, which has {len(rows)} known "
              f"vulnerabilit{'y' if len(rows) == 1 else 'ies'}",
        location=location, subject=f"{name}:{pkg}@{ver}:{','.join(ids)}",
        detail="; ".join(f"{'/'.join(r['ids'])}: {r['summary']}" + (f" ({r['url']})" if r.get("url") else "")
                         for r in rows)[:900] + "." + note + " Pinning kept this version in place.",
        remediation=(pin_fix(location, name, launch["token"], launch["new"](fixed[-1])) if fixed and launch.get("token")
                     else mitigation if not fixed and mitigation
                     else f"Pin a fixed release: `{pkg}{'==' if launch['ecosystem'] == 'PyPI' else '@'}"
                          f"{fixed[-1] if fixed else '<fixed-version>'}`, then restart the agent.")
                    + (" " + extra if extra else ""))


def audit(location: str, name: str, argv: list[str], env: dict | None = None) -> list[Finding]:
    from . import agentvers
    out: list[Finding] = []
    launch = pinned_launch(argv)
    out.extend(pulumi_image(location, name, argv))     # mcp/pulumi predates 0.3.0
    if (env or {}).get("DOCUMENT_BASE_DIR") is not None and _root((env or {}).get("DOCUMENT_BASE_DIR")) \
            and "document-loader" in " ".join(argv):
        out.append(Finding(
            rule="mcp.document-loader-root", category="mcp", severity=Severity.MEDIUM,
            title=f"MCP server `{name}`: DOCUMENT_BASE_DIR is the filesystem root",
            location=f"{location}.env.DOCUMENT_BASE_DIR", subject=f"{name}:DOCUMENT_BASE_DIR",
            detail="Setting it to `/` removes the base-directory restriction, so the agent (and any prompt "
                   "injection) can load any file the user can read (AWS bulletin 2026-195-AWS).",
            remediation="Set DOCUMENT_BASE_DIR to the folder that holds your documents."))
    from . import circlecimcp                # REQUIRE_REQUEST_TOKEN=false undoes CircleCI's auth fix
    out.extend(circlecimcp.audit_launch(location, name, argv, env))
    from . import uitarsmcp                  # CVE-2026-81735: UI-TARS servers in HTTP mode, no auth, '::' default
    out.extend(uitarsmcp.audit_launch(location, name, argv))
    from . import mcpshell                   # git on a shell server's allowlist runs what git's config names
    out.extend(mcpshell.audit_launch(location, name, argv, env, launch["version"] if launch else None))
    if not launch:
        return out
    LAUNCHES.append((location, name, launch["ecosystem"], launch["package"], launch["version"]))
    rows = [r for r in ADVISORIES.get((launch["ecosystem"], norm(launch["ecosystem"], launch["package"])), [])
            if any(agentvers.in_range(launch["version"], rng) for rng in r["ranges"])]
    if rows:
        out.append(_vuln_finding(location, name, launch, rows, env))
    trap = date_line_finding(location, name, launch["package"], launch["version"]) \
        if launch["ecosystem"] == "npm" else None
    if trap:
        out.append(trap)
    if not launch["frozen"]:
        how = ("a local install from the package's lockfile (`npm ci` in a dedicated folder) or a container image "
               "pinned by digest" if launch["ecosystem"] == "npm" else
               "a dedicated environment installed once from the project's hash-pinned requirements "
               "(`uv pip install --require-hashes -r requirements.txt`, then `--no-deps` for the server) or a "
               "container image pinned by digest")
        out.append(Finding(
            rule="mcp.launcher-dep-drift", category="mcp", severity=Severity.INFO,
            title=f"MCP server `{name}` is pinned to {launch['package']} {launch['version']}, but its dependencies "
                  f"aren't",
            location=location, subject=f"{name}:{launch['ecosystem']}:{launch['package']}@{launch['version']}",
            detail=f"`{launch['runner']}` resolves the server's dependencies again from the registry whenever it "
                   f"rebuilds its cache, within whatever ranges the package allows. Corelight saw one MCP server "
                   f"pinned to one release run with 15 different dependency sets over 19 builds in five weeks. A "
                   f"malicious dependency release only has to be live during one rebuild.",
            remediation=f"Freeze it: run the server from {how}, and point the agent config at that. Someone then "
                        f"owns updates on purpose."))
    return out


def _published(run_args: list[str]) -> bool | None:
    """True when a `docker run` publishes a port beyond loopback (or uses the host network), None when it
    publishes on loopback only, False when it publishes nothing."""
    vals, i, loop = [], 0, False
    while i < len(run_args):
        a = run_args[i]
        if a in ("-P", "--publish-all"):
            return True
        if a in ("-p", "--publish", "--network", "--net") and i + 1 < len(run_args):
            vals.append((a, run_args[i + 1]))
            i += 1
        elif a.startswith(("--publish=", "--network=", "--net=")) or (a.startswith("-p") and len(a) > 2):
            k, _, v = a.partition("=") if a.startswith("--") else ("-p", "", a[2:])
            vals.append((k, v))
        i += 1
    for k, v in vals:
        if k in ("--network", "--net"):
            if v == "host":
                return True
            continue
        host = v.rsplit(":", 2)[0] if v.count(":") >= 2 and not v.startswith("[") else (
            v[:v.index("]") + 1] if v.startswith("[") else "")
        if host.lower() in _LOOPBACK:
            loop = True
        else:
            return True
    return None if loop else False


def pulumi_image(location: str, name: str, argv: list[str]) -> list[Finding]:
    """`docker run ... mcp/pulumi[:latest|@<known digest>] <transport>`: every published build predates 0.3.0."""
    from . import mcp
    exe = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower() if argv else ""
    exe = exe[:-4] if exe.endswith(".exe") else exe
    if exe not in ("docker", "podman") or "run" not in argv[1:]:
        return []
    run = argv[argv.index("run", 1) + 1:]
    image = mcp._docker_image(run)
    if not image:
        return []
    ref = re.sub(r"^(?:docker\.io|index\.docker\.io|registry-1\.docker\.io)/", "", image.lower())
    repo, _, digest = ref.partition("@")
    repo, _, tag = repo.partition(":") if ":" in repo.rsplit("/", 1)[-1] else (repo, "", "")
    if repo != PULUMI_IMAGE or (digest and digest not in PULUMI_IMAGE_DIGESTS) or (tag and tag != "latest"):
        return []
    rows = ADVISORIES[("npm", "@pulumi/mcp-server")]
    after = run[run.index(image) + 1:]
    transport = pulumi_transport(after)
    sev = max(_SEV[r["severity"]] for r in rows)
    pub = _published(run[:run.index(image)])
    graded = _pulumi_grade(rows, transport, None if pub else "the container publishes no port" if pub is False
                           else "the container publishes its port on loopback only")
    note = ""
    if graded:
        sev, note = graded
    ids = sorted({i for r in rows for i in r["ids"]})
    shown = image if digest else f"{PULUMI_IMAGE}:{tag or 'latest'}"
    return [Finding(
        rule="mcp.vulnerable-version", category="mcp", severity=sev,
        title=f"MCP server `{name}` runs the {PULUMI_IMAGE} image, which predates the fix for {len(rows)} known "
              f"vulnerabilities",
        location=location, subject=f"{name}:docker:{PULUMI_IMAGE}@{digest or tag or 'latest'}:{','.join(ids)}",
        detail=(f"`{shown}`: Docker Hub's {PULUMI_IMAGE} has one tag, latest, last pushed {PULUMI_IMAGE_PUSHED}; "
                f"the fix, @pulumi/mcp-server 0.3.0, was published on 2026-12-22, so no build of this image has "
                f"it. " + "; ".join(f"{'/'.join(r['ids'])}: {r['summary']} ({r['url']})" for r in rows) + "."
                + note + " If the image was rebuilt after 2026-12-22, check the version inside it."),
        remediation=("Stop using this image. Pulumi replaced the package with its hosted MCP server "
                     "(https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/); if you need the local server, "
                     "run `npx -y @pulumi/mcp-server@0.3.0 stdio` instead, then restart the agent."))]


def online(launches=None, *, osv=None, ghsa=None, timeout: float = 20.0) -> tuple[list[Finding], list[str]]:
    """OSV + GitHub advisories for every pinned launch seen (--online-advisories). Returns (findings, errors).
    Advisories already in the bundled table aren't repeated."""
    from . import advisories as adv
    osv = osv or adv.query_osv
    ghsa = ghsa or adv.query_ghsa
    out, errors = [], []
    seen_pkgs: dict[tuple[str, str, str], list] = {}
    for location, name, eco, pkg, ver in (LAUNCHES if launches is None else launches):
        key = (eco, pkg, ver)
        if key not in seen_pkgs:
            found = []
            for label, fn, e in (("osv.dev", osv, eco), ("GitHub advisories", ghsa, "pip" if eco == "PyPI" else eco)):
                try:
                    found += fn(e, pkg, ver, timeout)
                except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as exc:
                    errors.append(f"{label} {pkg}: {type(exc).__name__}")
            seen_pkgs[key] = adv.merge(found)
        bundled = {i for r in ADVISORIES.get((eco, norm(eco, pkg)), []) for i in r["ids"]}
        rows = [{"ids": sorted(a.ids), "summary": a.summary, "fixed": a.fixed.split(",")[0].strip(),
                 "severity": a.severity.name.lower(), "url": a.url}
                for a in seen_pkgs[key] if not (a.ids & bundled)]
        if rows:
            f = _vuln_finding(location, name, {"package": pkg, "version": ver, "ecosystem": eco}, rows, {})
            f.detail += " (from osv.dev and GitHub advisories)"
            out.append(f)
    return out, errors
