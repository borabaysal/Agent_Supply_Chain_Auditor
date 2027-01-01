"""MCP SDKs and servers installed as libraries (``mcp.sdk-vulnerable``). Read-only.

``mcp.vulnerable-version`` reads MCP launch lines. An application that *uses* the MCP SDK (an MCP client you
build, an agent framework) has it installed in a venv or ``node_modules`` instead, where no launch line names it.
asca reads the version from package metadata:

- Python: ``<name>-<version>.dist-info/METADATA`` in the site-packages asca already finds for its startup-hook
  check (Hermes venvs, user site, pipx/uv tools, venvs under ``--repos``; system sites unless ``--home-only``);
- npm: ``package.json`` under ``node_modules`` in global npm folders and in every ``--repos`` repo (plus one level
  of nested ``node_modules``).

| package | affected | advisory |
|---|---|---|
| ``mcp`` (PyPI) | ``>= 1.9.1, < 1.30.0``; ``>= 2.0.0a1, < 2.2.0`` | CVE-2026-115563 / GHSA-qx49-fqc8-xw99: the OAuth client sends the client secret, code and PKCE verifier to an authorization server the MCP server picks |
| ``@modelcontextprotocol/sdk`` (npm) | ``>= 1.12.0, < 1.31.0`` | CVE-2026-104850 / GHSA-6qxp-vccf-f47h: same flaw in the TypeScript SDK |
| ``@modelcontextprotocol/client`` (npm) | ``>= 2.0.0, < 2.2.0`` | CVE-2026-104850 / GHSA-6qxp-vccf-f47h |
| ``@modelcontextprotocol/sdk`` (npm) | ``< 1.32.0`` | CVE-2026-111769 / GHSA-6prh-2h8m-c8cw: HTTP transports and OAuth requests followed cross-origin redirects with custom headers and token-request bodies |
| ``@modelcontextprotocol/client`` (npm) | ``>= 2.0.0, < 2.3.0`` | CVE-2026-111769 / GHSA-6prh-2h8m-c8cw |
| ``mcp-server-git`` (PyPI) | ``< 2026.11.27`` | GHSA-6663-fm5v-gqm5 (no CVE): Git LFS runs programs named by a repository's .git/config |
| ``mcp-server-git`` (PyPI) | ``< 2026.12.5`` | 20 advisories (servers v2.7.0), incl. GHSA-j4hr-p3xr-v32q |
| ``mcp-server-git`` (PyPI) | ``<= 2026.12.18`` | GHSA-wmqp-mjqx-wrvr (no CVE): git errors return remote-URL tokens; GHSA-3vc8-qc33-7g2j (low) |
| ``mcp-server-fetch`` (PyPI) | ``< 2026.12.5`` | 4 advisories |
| ``@modelcontextprotocol/server-filesystem`` (npm) | ``< 2.4.2`` | 5 advisories, incl. 3 ``--read-only-dir`` bypasses |
| ``@modelcontextprotocol/server-memory`` (npm) | ``< 2.2.3`` | 3 advisories |
| ``@circleci/mcp-server-circleci`` (npm) | ``< 0.19.2`` | 5 advisories, CVE-2026-95854 to -95858 |
| ``mcp-shell-server`` (PyPI) | ``< 1.1.14`` | 15 advisories, incl. CVE-2026-85735 (allowed ``git`` runs any command) |
| ``fastmcp`` (PyPI) | ``>= 2.10.0, < 3.4.8``; ``>= 4.0.0a1, < 4.0.11`` | GHSA-gpgx-58w2-xwwf (critical, no CVE): a server's output-schema ``title`` is evaluated as Python in the client |
| ``fastmcp`` (PyPI) | ``>= 2.10.0, < 3.4.17``; ``>= 4.0.0a1, < 4.2.11`` | GHSA-c2xp-w798-5c6j (high, no CVE): a ``$ref: "#"`` resolved by title calls an internal function with server data |
| ``fastmcp-slim`` (PyPI) | ``>= 3.3.0b1, < 3.4.17``; ``>= 4.0.0a1, < 4.2.11`` | GHSA-c2xp-w798-5c6j (GHSA-gpgx-58w2-xwwf lists only ``fastmcp``) |

One finding per installed copy. With ``--online-advisories`` OSV and the GitHub Advisory Database are asked about
each installed version as well. The OAuth advisories need more than an upgrade, so their remediation says what
else to do (set the expected issuer, clear stored client registrations, rotate secrets).

GHSA-c2xp-w798-5c6j is raised one level (high -> critical) when Python source in the repo that holds the install, or
in a scanned repo when the install sits outside every scanned repo, calls ``create_proxy(`` in a file that mentions
``fastmcp``: such a proxy relays elicitation from its upstream by default, so an untrusted upstream reaches the
proxy process. That search is a text grep with file and byte budgets; nothing is imported.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import mcpvers
from .model import Finding, Severity

_OAUTH_PY = ("Upgrade, then: pass `issuer=` to `ClientCredentialsOAuthProvider` / `PrivateKeyJWTOAuthProvider` (without "
             "it they still follow the authorization server the MCP server names), clear stored OAuth client "
             "registrations once so the client registers again (registrations stored before 1.30.0 stay unbound), "
             "and if the client may have connected to an untrusted MCP server, rotate its client secret and revoke "
             "its tokens. The 1.x `RFC7523OAuthClientProvider` has no issuer option: move off it.")
_OAUTH_TS = ("Upgrade, then: pass `expectedIssuer` to the bundled providers (`ClientCredentialsProvider`, the private-key "
             "JWT providers, `CrossAppAccessProvider`), add `issuer` to tokens and client information your "
             "`OAuthClientProvider` saved before upgrading or clear them so users sign in again, save what "
             "`saveTokens()`/`saveClientInformation()` receive including `issuer`, and rotate the client secret or "
             "signing key and revoke tokens if it may have connected to an untrusted MCP server.")
_REDIRECT_TS = ("Upgrade; if a redirect may have reached a host you don't control, rotate the API keys and "
                "`client_secret` the application held and revoke its tokens. Until then, pass a `fetch` that refuses "
                "redirects.")

# (ecosystem, normalised name) -> advisories. Ranges and fixes copied from the GitHub advisories.
TABLE: dict[tuple[str, str], list[dict]] = {
    ("PyPI", "mcp"): [{
        "ids": ["CVE-2026-115563", "GHSA-qx49-fqc8-xw99"], "ranges": [">= 1.9.1, < 1.30.0", ">= 2.0.0a1, < 2.2.0"],
        "fixed": {"1": "1.30.0", "2": "2.2.0"}, "severity": "high", "label": "MCP Python SDK",
        "summary": "the OAuth client (mcp.client.auth) lets the MCP server choose where the client secret, "
                   "authorization code and PKCE verifier are sent",
        "extra": _OAUTH_PY, "url": "https://github.com/advisories/GHSA-qx49-fqc8-xw99"}],
    ("npm", "@modelcontextprotocol/sdk"): [
        {"ids": ["CVE-2026-104850", "GHSA-6qxp-vccf-f47h"], "ranges": [">= 1.12.0, < 1.31.0"], "fixed": {"1": "1.31.0"},
         "severity": "high", "label": "MCP TypeScript SDK",
         "summary": "the OAuth client lets the MCP server choose which authorization server receives stored refresh "
                    "tokens, the client secret or a signed assertion",
         "extra": _OAUTH_TS, "url": "https://github.com/advisories/GHSA-6qxp-vccf-f47h"},
        {"ids": ["CVE-2026-111769", "GHSA-6prh-2h8m-c8cw"], "ranges": ["< 1.32.0"], "fixed": {"1": "1.32.0"},
         "severity": "medium", "label": "MCP TypeScript SDK",
         "summary": "HTTP client transports and OAuth requests follow cross-origin redirects, re-sending custom "
                    "headers, the session id and (on 307/308) token-request bodies",
         "extra": _REDIRECT_TS, "url": "https://github.com/advisories/GHSA-6prh-2h8m-c8cw"}],
    ("npm", "@modelcontextprotocol/client"): [
        {"ids": ["CVE-2026-104850", "GHSA-6qxp-vccf-f47h"], "ranges": [">= 2.0.0, < 2.2.0"], "fixed": {"2": "2.2.0"},
         "severity": "high", "label": "MCP TypeScript client",
         "summary": "the OAuth client lets the MCP server choose which authorization server receives stored refresh "
                    "tokens, the client secret or a signed assertion",
         "extra": _OAUTH_TS, "url": "https://github.com/advisories/GHSA-6qxp-vccf-f47h"},
        {"ids": ["CVE-2026-111769", "GHSA-6prh-2h8m-c8cw"], "ranges": [">= 2.0.0, < 2.3.0"], "fixed": {"2": "2.3.0"},
         "severity": "medium", "label": "MCP TypeScript client",
         "summary": "HTTP client transports and OAuth requests follow cross-origin redirects, re-sending custom "
                    "headers, the session id and (on 307/308) token-request bodies",
         "extra": _REDIRECT_TS, "url": "https://github.com/advisories/GHSA-6prh-2h8m-c8cw"}],
    ("PyPI", "mcp-server-git"): [{
        "ids": ["GHSA-6663-fm5v-gqm5"], "ranges": ["< 2026.11.27"], "fixed": {"": "2026.11.27"}, "severity": "high",
        "label": "mcp-server-git", "summary": "Git LFS runs programs named by a repository's own .git/config, so the "
                                              "read-only git_status tool runs code in a hostile repository; no CVE",
        "extra": "Docker images don't move with PyPI: rebuild `mcp/git` after upgrading.",
        "url": "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5"},
        {'ids': ['GHSA-j4hr-p3xr-v32q', 'GHSA-3r4g-w7c3-fqrx', 'GHSA-72h3-v69g-xwxj', 'GHSA-crwj-9h86-9238', 'GHSA-pjvq-3c9r-6h2q', 'GHSA-xg98-h8vw-5545'], 'ranges': ['< 2026.12.5'], 'fixed': {'': '2026.12.5'}, 'severity': 'critical', 'summary': "20 advisories fixed in 2026.12.5 (servers v2.7.0, 5 Dec 2026), 5 critical and 10 high: hooks a repository defines in its .git/config (Git 2.54+) run on the read-only git_status (GHSA-j4hr-p3xr-v32q); the repo's gpg.program runs via git_merge/git_branch; submodule filter drivers, a hidden .git's filter and core.worktree filters run; a filter in an include file runs; several ways to write or read outside --repository", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories', 'label': 'mcp-server-git', 'extra': "Docker images don't move with PyPI: rebuild `mcp/git` after upgrading."},
        {"ids": ["GHSA-3vc8-qc33-7g2j"], "ranges": [">= 2026.11.4, < 2026.12.18"], "fixed": {"": "2026.12.18"},
         "severity": "low", "label": "mcp-server-git",
         "summary": "git_remote shows credentials written into ext:: remote-helper commands; no CVE",
         "url": "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-3vc8-qc33-7g2j"},
        {"ids": ["GHSA-wmqp-mjqx-wrvr"], "ranges": ["<= 2026.12.18"], "fixed": {"": "2026.12.25"},
         "severity": "high", "label": "mcp-server-git",
         "summary": "git error text goes back to the caller unredacted, so a token in a remote URL's user name, "
                    "query or fragment reaches the model when a partial clone's lazy fetch fails; no CVE",
         "extra": "Docker images don't move with PyPI: rebuild `mcp/git` after upgrading.",
         "url": "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-wmqp-mjqx-wrvr"}],
    ("PyPI", "mcp-server-fetch"): [{'ids': ['GHSA-3xw7-4r9f-3qf8', 'GHSA-8hv3-6wmw-hg7m', 'GHSA-ggc4-rvqq-2xjh', 'GHSA-m4f6-xq5r-g74q'], 'ranges': ['< 2026.12.5'], 'fixed': {'': '2026.12.5'}, 'severity': 'medium', 'summary': "a small page or robots.txt can exhaust the server's memory or hang it for minutes, and robots.txt is ignored when it starts with a UTF-8 BOM (fixed in 2026.12.5)", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories', 'label': 'mcp-server-fetch'}],
    ("npm", "@modelcontextprotocol/server-filesystem"): [{'ids': ['GHSA-74fx-4rhc-wgcp', 'GHSA-wvx6-97c6-mr3g', 'GHSA-xchx-7969-4mm4', 'GHSA-v9mf-5f74-gfqh', 'GHSA-6ffx-f875-85xq'], 'ranges': ['< 2.4.2'], 'fixed': {'2': '2.4.2', '1': '2.4.2'}, 'severity': 'high', 'summary': '5 advisories fixed in 2.4.2 (5 Dec 2026): --read-only-dir can be bypassed on case-insensitive Linux mounts (high), through move_file with intermediate symlinks, and by create_directory with an NFC-twin symlink; a non-UTF-8 allowed directory resolves to a sibling symlink; symlink errors leak outside paths', 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories', 'label': 'MCP filesystem server'}],
    ("npm", "@modelcontextprotocol/server-memory"): [{'ids': ['GHSA-72p8-6x4x-6673', 'GHSA-48j5-hj63-c82c', 'GHSA-8qfg-5898-h84g'], 'ranges': ['< 2.2.3'], 'fixed': {'2': '2.2.3', '1': '2.2.3'}, 'severity': 'medium', 'summary': "symlink races: a planted symlink at the memory file leaks its target on save, saveGraph's temp path exposes protected files (fixed in 2.2.2), refreshLock touches any file the server user owns (fixed in 2.2.3)", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories', 'label': 'MCP memory server'}],
    ("npm", "@circleci/mcp-server-circleci"): [
        {"ids": ["CVE-2026-95856", "GHSA-m9x7-h9px-p447"], "ranges": ["< 0.16.1"], "fixed": {"0": "0.16.1"}, "severity": "critical",
         "label": "CircleCI MCP server", "summary": "command injection through run_evaluation_tests (promptFiles fileName) runs shell in your CircleCI job with the server's token; in the shared-token remote mode no authentication is needed",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-m9x7-h9px-p447", "extra": mcpvers.DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95855", "GHSA-jwj7-74jh-p5c4"], "ranges": ["< 0.17.0"], "fixed": {"0": "0.17.0"}, "severity": "high",
         "label": "CircleCI MCP server", "summary": "DNS rebinding: a web page reaches the local HTTP server and runs its tools with the server-held token",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-jwj7-74jh-p5c4", "extra": mcpvers.DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95854", "GHSA-8xjg-jpfh-5257"], "ranges": ["< 0.17.0"], "fixed": {"0": "0.18.0"}, "severity": "medium",
         "label": "CircleCI MCP server", "summary": "run_pipeline, rerun_workflow and run_rollback_pipeline carry no destructiveHint, so clients may run them without asking",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-8xjg-jpfh-5257", "extra": mcpvers.DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95857", "GHSA-4pxc-9x5p-39fc"], "ranges": ["< 0.19.1"], "fixed": {"0": "0.19.1"}, "severity": "high",
         "label": "CircleCI MCP server", "summary": "path traversal: outputDir and csvFilePath let a caller, or a prompt injection, write and read files anywhere the server's user can",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-4pxc-9x5p-39fc", "extra": mcpvers.DEPRECATED_CIRCLECI},
        {"ids": ["CVE-2026-95858", "GHSA-xv5j-cwgj-22r4"], "ranges": [">= 0.16.1, <= 0.19.1"], "fixed": {"0": "0.19.2"}, "severity": "critical",
         "label": "CircleCI MCP server", "summary": "shared-token remote mode (REQUIRE_REQUEST_TOKEN=false) on the default 0.0.0.0 bind serves any non-browser client without a credential, who can run_pipeline with arbitrary config; only that deployment mode is exposed",
         "url": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-xv5j-cwgj-22r4", "extra": mcpvers.DEPRECATED_CIRCLECI}],
    ("PyPI", "mcp-shell-server"): [
        {"ids": ["GHSA-jm26-853c-62h9"], "ranges": ["<= 1.0.3"], "fixed": {"": "1.0.4"}, "severity": "high", "git": True, "label": "mcp-shell-server",
         "summary": "an allowed git runs any command through a git alias (`git -c alias.x=!cmd x`)",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-jm26-853c-62h9"},
        {"ids": ["CVE-2026-85735", "GHSA-56qh-7rgp-wfgr", "GHSA-7f33-9mwg-h5hj"], "ranges": ["<= 1.1.1"], "fixed": {"": "1.1.2"}, "severity": "high", "git": True, "label": "mcp-shell-server",
         "summary": "an allowed git runs any command through `git -c` keys the filter missed (core.fsmonitor, diff.external, core.editor, credential.helper)",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-56qh-7rgp-wfgr"},
        {"ids": ["GHSA-88qq-fvcm-92qq"], "ranges": ["<= 1.1.2"], "fixed": {"": "1.1.3"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "an allowed sed (`e` command) or find (`-fprintf`) runs commands or writes any file",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-88qq-fvcm-92qq"},
        {"ids": ["GHSA-gvwf-5g64-3vvw"], "ranges": ["<= 1.1.2"], "fixed": {"": "1.1.3"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "an allowed awk runs commands from a script file",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-gvwf-5g64-3vvw"},
        {"ids": ["GHSA-557w-q6m7-9qjf"], "ranges": ["<= 1.1.5"], "fixed": {"": "1.1.6"}, "severity": "high", "git": True, "label": "mcp-shell-server",
         "summary": "the git policy checked 3 config keys and only on `-c`: other executing keys and persistent `git config` writes run commands",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-557w-q6m7-9qjf"},
        {"ids": ["GHSA-pp9g-g8q6-vrhj"], "ranges": ["<= 1.1.5"], "fixed": {"": "1.1.6"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "the list of exec-capable commands was incomplete, so allowed wrappers run any command",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-pp9g-g8q6-vrhj"},
        {"ids": ["GHSA-4jf8-v4wq-h68r"], "ranges": ["<= 1.1.5"], "fixed": {"": "1.1.6"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "argument policies keyed on exact names, so gawk/gtar/gfind bypass them",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-4jf8-v4wq-h68r"},
        {"ids": ["GHSA-5rc2-j254-g375"], "ranges": ["<= 1.1.6"], "fixed": {"": "1.1.7"}, "severity": "medium", "git": False, "label": "mcp-shell-server",
         "summary": "basename-equivalent interpreters (mawk, nawk) bypass the hardening",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-5rc2-j254-g375"},
        {"ids": ["GHSA-7wg7-jj87-qp4c"], "ranges": ["<= 1.1.7"], "fixed": {"": "1.1.8"}, "severity": "medium", "git": False, "label": "mcp-shell-server",
         "summary": "a literal `|` in an argument is read as a pipeline operator",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-7wg7-jj87-qp4c"},
        {"ids": ["GHSA-74g6-ch7r-v7jr"], "ranges": ["<= 1.1.8"], "fixed": {"": "1.1.9"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "sort options run programs and write outside the working directory",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-74g6-ch7r-v7jr"},
        {"ids": ["GHSA-8wm7-jvxq-2r3m"], "ranges": ["<= 1.1.10"], "fixed": {"": "1.1.11"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "gawk program-source options run commands",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-8wm7-jvxq-2r3m"},
        {"ids": ["GHSA-7v25-vcp6-4hcr"], "ranges": ["<= 1.1.11"], "fixed": {"": "1.1.12"}, "severity": "high", "git": True, "label": "mcp-shell-server",
         "summary": "git global options get around the persistent-config policy and run commands",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-7v25-vcp6-4hcr"},
        {"ids": ["GHSA-3g42-7xr6-4x77"], "ranges": [">= 1.0.4, <= 1.1.13"], "fixed": {"": "1.1.14"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "tar execution options pass through alternate spellings",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-3g42-7xr6-4x77"},
        {"ids": ["GHSA-g5pp-52qm-8mp8"], "ranges": [">= 1.0.4, <= 1.1.13"], "fixed": {"": "1.1.14"}, "severity": "high", "git": True, "label": "mcp-shell-server",
         "summary": "executable names and git helper-selection options were missing from the rejection rules",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-g5pp-52qm-8mp8"},
        {"ids": ["GHSA-x97g-5v53-g5cq"], "ranges": [">= 1.0.4, <= 1.1.13"], "fixed": {"": "1.1.14"}, "severity": "high", "git": False, "label": "mcp-shell-server",
         "summary": "the safe child PATH was ignored when the process was created",
         "url": "https://github.com/tumf/mcp-shell-server/security/advisories/GHSA-x97g-5v53-g5cq"}],
    ("PyPI", "fastmcp"): [
        {"ids": ["GHSA-gpgx-58w2-xwwf"], "ranges": [">= 2.10.0, < 3.4.8", ">= 4.0.0a1, < 4.0.11"], "fixed": {"2": "3.4.8", "3": "3.4.8", "4": "4.0.11"}, "severity": "critical", "label": "FastMCP", "summary": "a server-supplied tool output schema's self-reference `title` is evaluated as Python code when the client parses a structured tool result, running attacker code in the client process", "url": "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-gpgx-58w2-xwwf"},
        {"ids": ["GHSA-c2xp-w798-5c6j"], "ranges": [">= 2.10.0, < 3.4.17", ">= 4.0.0a1, < 4.2.11"], "fixed": {"2": "3.4.17", "3": "3.4.17", "4": "4.2.11"}, "severity": "high", "label": "FastMCP", "summary": "a malicious MCP server's JSON schema makes the client call one of its own internal functions with server-chosen data (a `$ref: \"#\"` resolved by the schema title), shown to run code on 4.1.8 and later; reached from tool results with an output schema and from elicitation requests, which a `create_proxy()` proxy relays from its upstream by default; bypasses the GHSA-gpgx-58w2-xwwf fix", "url": "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-c2xp-w798-5c6j", "extra_by_branch": {"2": "There is no patched 2.x release, so 2.x users need to upgrade to 3.4.17 or newer."}, "extra": "Until then, connect FastMCP clients and proxies only to MCP servers you fully trust.", "proxy": True},
    ],
    ("PyPI", "fastmcp-slim"): [
        {"ids": ["GHSA-c2xp-w798-5c6j"], "ranges": [">= 3.3.0b1, < 3.4.17", ">= 4.0.0a1, < 4.2.11"], "fixed": {"3": "3.4.17", "4": "4.2.11"}, "severity": "high", "label": "FastMCP", "summary": "a malicious MCP server's JSON schema makes the client call one of its own internal functions with server-chosen data (a `$ref: \"#\"` resolved by the schema title), shown to run code on 4.1.8 and later; reached from tool results with an output schema and from elicitation requests, which a `create_proxy()` proxy relays from its upstream by default; bypasses the GHSA-gpgx-58w2-xwwf fix", "url": "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-c2xp-w798-5c6j", "extra_by_branch": {"2": "There is no patched 2.x release, so 2.x users need to upgrade to 3.4.17 or newer."}, "extra": "Until then, connect FastMCP clients and proxies only to MCP servers you fully trust.", "proxy": True},
    ],
}
REVIEWED_AT = "2027-01-01"
GLOBAL_NPM = True                     # tests switch this off
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
NPM_PACKAGES = ("@modelcontextprotocol/sdk", "@modelcontextprotocol/client",
                "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
                "@circleci/mcp-server-circleci")
SCOPES = sorted({p.split("/")[0] for p in NPM_PACKAGES})
PY_PACKAGES = ("mcp", "mcp-server-git", "mcp-server-fetch", "mcp-shell-server", "fastmcp", "fastmcp-slim")
SKIP = {".git", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"}
MAX_REPO_DIRS = 20_000
PROXY_PACKAGES = ("fastmcp", "fastmcp-slim")        # rows marked "proxy" escalate on create_proxy( in a repo
PROXY_SKIP = SKIP | {"node_modules", "site-packages", "env", ".tox", ".nox", ".mypy_cache", ".pytest_cache"}
MAX_PROXY_FILES = 5_000                # .py files read per repo
MAX_PROXY_BYTES = 64 << 20             # total bytes read per repo
MAX_PROXY_FILE = 1 << 20               # bytes read per file
_PROXY_CALL = re.compile(r"^[^#\n]*(?<!def )(?<!\w)create_proxy\s*\(", re.M)

def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _py_installs(site: Path) -> list[tuple[str, str, Path]]:
    out = []
    try:
        cands = [p for p in site.iterdir() if p.name.endswith(".dist-info") and p.name.lower().startswith(("mcp", "fastmcp"))]
    except OSError:
        return out
    for d in cands:
        name = version = ""
        try:
            with (d / "METADATA").open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.strip():
                        break
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("Version:"):
                        version = line.split(":", 1)[1].strip()
        except OSError:
            continue
        if norm(name) in PY_PACKAGES and version:
            out.append((norm(name), version, d))
    return out


def _npm_pkg(nm: Path) -> list[tuple[str, str, Path]]:
    out = []
    for pkg in NPM_PACKAGES:
        pj = nm / pkg / "package.json"
        try:
            doc = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        v = doc.get("version") if isinstance(doc, dict) else None
        if isinstance(v, str) and v:
            out.append((pkg, v, pj))
    return out


def node_modules_in(root: Path, want=None) -> list[Path]:
    """Every node_modules folder under a repo root that holds a package scope we look for (one nested level).
    `want` names other package folders to look for instead (aistack: `eve`)."""
    names = SCOPES if want is None else list(want)
    out, n = [], 0
    for dirpath, dirnames, _files in os.walk(root):
        n += 1
        if n > MAX_REPO_DIRS:
            break
        d = Path(dirpath)
        if d.name == "node_modules":
            if any((d / s).is_dir() for s in names):
                out.append(d)
            # one level of nesting: node_modules/<pkg>/node_modules
            dirnames[:] = [x for x in dirnames if not x.startswith(".")]
            nested = []
            for x in dirnames:
                for cand in ((d / x / "node_modules"),) + tuple(
                        (d / x / y / "node_modules") for y in (_safe_list(d / x) if x.startswith("@") else [])):
                    if any((cand / s).is_dir() for s in names):
                        nested.append(cand)
            out += nested
            dirnames[:] = []
            continue
        dirnames[:] = [x for x in dirnames if x not in SKIP and not os.path.islink(os.path.join(dirpath, x))]
    return out


def _safe_list(p: Path) -> list[str]:
    try:
        return [x.name for x in p.iterdir() if x.is_dir()]
    except OSError:
        return []


def _branch(version: str) -> str:
    m = re.match(r"(\d+)", version)
    return m.group(1) if m else ""


def _fixed_for(row: dict, version: str) -> str:
    f = row["fixed"]
    return f.get(_branch(version)) or f.get("") or sorted(f.values())[-1]


def proxy_use(root: Path) -> tuple[str, bool]:
    """(first .py file under `root` calling ``create_proxy(`` in a file that mentions fastmcp, budget ran out).
    Read as text; venvs (``pyvenv.cfg``), dependency folders and ``.git`` are skipped, symlinks aren't followed."""
    files = total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        if "pyvenv.cfg" in filenames and Path(dirpath) != Path(root):
            dirnames[:] = []
            continue
        dirnames[:] = sorted(x for x in dirnames if x not in PROXY_SKIP and not x.startswith(".")
                             and not os.path.islink(os.path.join(dirpath, x)))
        for f in sorted(filenames):
            if not f.endswith(".py"):
                continue
            if files >= MAX_PROXY_FILES or total >= MAX_PROXY_BYTES:
                return "", True
            fp = os.path.join(dirpath, f)
            if os.path.islink(fp):
                continue
            files += 1
            try:
                with open(fp, "rb") as fh:
                    data = fh.read(MAX_PROXY_FILE)
            except OSError:
                continue
            total += len(data)
            if b"create_proxy" not in data or b"fastmcp" not in data.lower():
                continue
            if _PROXY_CALL.search(data.decode("utf-8", errors="replace")):
                return os.path.relpath(fp, root), False
    return "", False


def _inside(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except (ValueError, OSError):
        return False


def _proxy_context(path: Path, label: str, repos, all_found, cache: dict) -> tuple[str, str]:
    """(why the proxy escalation applies or "", budget note or "") for one fastmcp install."""
    def use(r):
        k = str(r)
        if k not in cache:
            cache[k] = proxy_use(Path(r))
        return cache[k]
    holders = [Path(r) for r in repos if _inside(path, r)]
    if holders:
        r = max(holders, key=lambda x: len(Path(x).parts))      # innermost repo
        hit, cut = use(r)
        if hit:
            return f"repo {r.name} holds this install and {hit} calls create_proxy(", ""
        return "", f"The create_proxy( search in repo {r.name} stopped at its file budget." if cut else ""
    if label.startswith("venv "):                                  # a venv under --repos outside any git repo
        proj = path
        while proj.parent != proj and not (proj / "pyvenv.cfg").is_file():
            proj = proj.parent
        if (proj / "pyvenv.cfg").is_file():
            hit, cut = use(proj.parent)
            if hit:
                return f"project {proj.parent.name} holds this venv and {hit} calls create_proxy(", ""
    notes = []
    for r in repos:                                                # repos without their own fastmcp install
        if any(_inside(p, r) for e, n, _v, p, _l in all_found if e == "PyPI" and n in PROXY_PACKAGES):
            continue
        hit, cut = use(r)
        if hit:
            return (f"repo {Path(r).name} uses fastmcp and {hit} calls create_proxy( (whether it runs on this copy "
                    f"isn't known)"), ""
        if cut:
            notes.append(Path(r).name)
    return "", (f"The create_proxy( search stopped at its file budget in {', '.join(notes)}." if notes else "")


def installs(home: Path, *, sites=(), npm_roots=(), repos=()) -> list[tuple[str, str, str, Path, str]]:
    """[(ecosystem, package, version, path, where-label)]."""
    found, seen = [], set()
    for s in sites:
        for name, ver, path in _py_installs(s.path):
            key = (str(path.resolve()) if path.exists() else str(path))
            if key not in seen:
                seen.add(key)
                found.append(("PyPI", name, ver, path, s.label))
    nms = [(Path(r), "global npm") for r in npm_roots] + [(nm, f"repo {r.name}") for r in repos
                                                             for nm in node_modules_in(Path(r))]
    for nm, label in nms:
        for name, ver, path in _npm_pkg(nm):
            key = str(path)
            if key not in seen:
                seen.add(key)
                found.append(("npm", name, ver, path, label))
    return found


def audit(home: Path, stats: dict, *, sites=(), npm_roots=(), repos=(), online: bool = False,
          osv=None, ghsa=None) -> list[Finding]:
    from . import advisories as adv
    from . import agentvers
    out: list[Finding] = []
    found = installs(home, sites=sites, npm_roots=npm_roots, repos=repos)
    stats["mcp_sdk_installs"] = len(found)
    proxy_cache: dict = {}
    for eco, name, ver, path, label in found:
        trap = mcpvers.date_line(eco, name, ver)
        if trap:
            fixed = _fixed_for(TABLE[(eco, name)][0], "2.0.0") if TABLE.get((eco, name)) else "the latest 2.x"
            out.append(Finding(
                rule="mcp.date-version-trap", category="mcp", severity=Severity.MEDIUM,
                title=f"{name} {ver} installed in {label} is an old date-versioned release that updates skip",
                location=str(path), subject=f"{eco}:{name}@{ver}",
                detail=f"{name} used date versions until {trap[0]}, then restarted at {trap[1]} ({trap[2]}). npm ranks "
                       f"{ver} above every 2.x release, so `npm update` and caret ranges never offer the fixed line, and "
                       f"advisory ranges don't match it. Whether each later advisory applies to this old code isn't "
                       f"confirmed; it hasn't received any fix since {trap[0]}. Read from {path}.",
                remediation=f"Install the current release explicitly: `npm install -g {name}@{fixed}` (or in the "
                            f"project that holds it)."))
        rows = [r for r in TABLE.get((eco, name), []) if any(agentvers.in_range(ver, rng) for rng in r["ranges"])]
        live = []
        if online:
            known = {i for r in rows for i in r["ids"]}
            for fn, e in ((osv or adv.query_osv, "PyPI" if eco == "PyPI" else "npm"),
                          (ghsa or adv.query_ghsa, "pip" if eco == "PyPI" else "npm")):
                try:
                    live += [a for a in fn(e, name, ver) if not (a.ids & known)]
                except Exception as exc:            # a feed outage must not hide the bundled result
                    out.append(Finding(rule="scanner.feed-unavailable", category="scanner", severity=Severity.LOW,
                                       title="Online advisory feed unavailable", location=str(path),
                                       subject=f"mcpsdk:{name}:{fn.__name__}", detail=f"{type(exc).__name__}: {exc}",
                                       remediation="Check network access to osv.dev / api.github.com."))
            live = adv.merge(live) if live else []
        if not rows and not live:
            continue
        proxy, proxy_note = ("", "")
        if eco == "PyPI" and name in PROXY_PACKAGES and any(r.get("proxy") for r in rows):
            proxy, proxy_note = _proxy_context(path, label, repos, found, proxy_cache)

        def _row_sev(r):
            s = _SEV.get(r["severity"], Severity.MEDIUM)
            return Severity(min(s + 1, Severity.CRITICAL)) if proxy and r.get("proxy") else s
        sev = max([_row_sev(r) for r in rows] + [a.severity for a in live])
        label_name = rows[0]["label"] if rows else name
        ids = sorted({i for r in rows for i in r["ids"]} | {a.primary for a in live})
        fixes = sorted({_fixed_for(r, ver) for r in rows + TABLE.get((eco, name), []) if rows}
                       | {a.fixed for a in live if a.fixed},
                       key=lambda v: agentvers.parse(v.split(",")[0].strip()) or ())
        extra = " ".join(dict.fromkeys(x for r in rows for x in (r.get("extra_by_branch", {}).get(_branch(ver)),
                                                                 r.get("extra")) if x))
        n = len(rows) + len(live)
        out.append(Finding(
            rule="mcp.sdk-vulnerable", category="mcp", severity=sev,
            title=f"{label_name} ({name}) {ver} installed in {label} has {n} known vulnerabilit{'y' if n == 1 else 'ies'}",
            location=str(path), subject=f"{eco}:{name}@{ver}:{','.join(ids)}",
            detail="; ".join([f"{'/'.join(r['ids'])}: {r['summary']} ({r['url']})" for r in rows]
                             + [f"{a.primary}: {a.summary} ({a.url})" for a in live])[:1200]
                   + (f". Raised one level for {'/'.join(i for r in rows if r.get('proxy') for i in r['ids'])}: "
                      f"{proxy}; a create_proxy() proxy relays elicitation from its upstream by default, so an "
                      f"untrusted upstream reaches the proxy process" if proxy else "")
                   + f". Read from {path} (nothing was imported or run)."
                   + (f" {proxy_note}" if proxy_note else ""),
            remediation=(f"Upgrade {name} to {fixes[-1] if fixes else 'a fixed release'} or later. " + extra).strip()))
    return out
