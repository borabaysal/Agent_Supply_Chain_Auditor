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
| ``mcp-server-fetch`` (PyPI) | ``< 2026.12.5`` | 4 advisories |
| ``@modelcontextprotocol/server-filesystem`` (npm) | ``< 2.4.2`` | 5 advisories, incl. 3 ``--read-only-dir`` bypasses |
| ``@modelcontextprotocol/server-memory`` (npm) | ``< 2.2.3`` | 3 advisories |
| ``@circleci/mcp-server-circleci`` (npm) | ``< 0.19.2`` | 5 advisories, CVE-2026-95854 to -95858 |

One finding per installed copy. With ``--online-advisories`` OSV and the GitHub Advisory Database are asked about
each installed version as well. The OAuth advisories need more than an upgrade, so their remediation says what
else to do (set the expected issuer, clear stored client registrations, rotate secrets).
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
        {'ids': ['GHSA-j4hr-p3xr-v32q', 'GHSA-3r4g-w7c3-fqrx', 'GHSA-72h3-v69g-xwxj', 'GHSA-crwj-9h86-9238', 'GHSA-pjvq-3c9r-6h2q', 'GHSA-xg98-h8vw-5545'], 'ranges': ['< 2026.12.5'], 'fixed': {'': '2026.12.5'}, 'severity': 'critical', 'summary': "20 advisories fixed in 2026.12.5 (servers v2.7.0, 5 Dec 2026), 5 critical and 10 high: hooks a repository defines in its .git/config (Git 2.54+) run on the read-only git_status (GHSA-j4hr-p3xr-v32q); the repo's gpg.program runs via git_merge/git_branch; submodule filter drivers, a hidden .git's filter and core.worktree filters run; a filter in an include file runs; several ways to write or read outside --repository", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories', 'label': 'mcp-server-git', 'extra': "Docker images don't move with PyPI: rebuild `mcp/git` after upgrading."}],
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
}
REVIEWED_AT = "2026-12-13"
GLOBAL_NPM = True                     # tests switch this off
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
NPM_PACKAGES = ("@modelcontextprotocol/sdk", "@modelcontextprotocol/client",
                "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
                "@circleci/mcp-server-circleci")
SCOPES = sorted({p.split("/")[0] for p in NPM_PACKAGES})
PY_PACKAGES = ("mcp", "mcp-server-git", "mcp-server-fetch")
SKIP = {".git", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"}
MAX_REPO_DIRS = 20_000


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _py_installs(site: Path) -> list[tuple[str, str, Path]]:
    out = []
    try:
        cands = [p for p in site.iterdir() if p.name.endswith(".dist-info") and p.name.lower().startswith("mcp")]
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


def node_modules_in(root: Path) -> list[Path]:
    """Every node_modules folder under a repo root that holds a package scope we look for (one nested level)."""
    out, n = [], 0
    for dirpath, dirnames, _files in os.walk(root):
        n += 1
        if n > MAX_REPO_DIRS:
            break
        d = Path(dirpath)
        if d.name == "node_modules":
            if any((d / s).is_dir() for s in SCOPES):
                out.append(d)
            # one level of nesting: node_modules/<pkg>/node_modules
            dirnames[:] = [x for x in dirnames if not x.startswith(".")]
            nested = []
            for x in dirnames:
                for cand in ((d / x / "node_modules"),) + tuple(
                        (d / x / y / "node_modules") for y in (_safe_list(d / x) if x.startswith("@") else [])):
                    if any((cand / s).is_dir() for s in SCOPES):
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
        sev = max([_SEV.get(r["severity"], Severity.MEDIUM) for r in rows] + [a.severity for a in live])
        label_name = rows[0]["label"] if rows else name
        ids = sorted({i for r in rows for i in r["ids"]} | {a.primary for a in live})
        fixes = sorted({_fixed_for(r, ver) for r in rows + TABLE.get((eco, name), []) if rows}
                       | {a.fixed for a in live if a.fixed},
                       key=lambda v: agentvers.parse(v.split(",")[0].strip()) or ())
        extra = " ".join(dict.fromkeys(r["extra"] for r in rows if r.get("extra")))
        n = len(rows) + len(live)
        out.append(Finding(
            rule="mcp.sdk-vulnerable", category="mcp", severity=sev,
            title=f"{label_name} ({name}) {ver} installed in {label} has {n} known vulnerabilit{'y' if n == 1 else 'ies'}",
            location=str(path), subject=f"{eco}:{name}@{ver}:{','.join(ids)}",
            detail="; ".join([f"{'/'.join(r['ids'])}: {r['summary']} ({r['url']})" for r in rows]
                             + [f"{a.primary}: {a.summary} ({a.url})" for a in live])[:1200]
                   + f". Read from {path} (nothing was imported or run).",
            remediation=(f"Upgrade {name} to {fixes[-1] if fixes else 'a fixed release'} or later. " + extra).strip()))
    return out
