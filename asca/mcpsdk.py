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

One finding per installed copy. With ``--online-advisories`` OSV and the GitHub Advisory Database are asked about
each installed version as well. The OAuth advisories need more than an upgrade, so their remediation says what
else to do (set the expected issuer, clear stored client registrations, rotate secrets).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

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
        "url": "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-6663-fm5v-gqm5"}],
}
REVIEWED_AT = "2026-12-01"
GLOBAL_NPM = True                     # tests switch this off
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
NPM_PACKAGES = ("@modelcontextprotocol/sdk", "@modelcontextprotocol/client")
PY_PACKAGES = ("mcp", "mcp-server-git")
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
    """Every node_modules folder under a repo root that holds an @modelcontextprotocol package (one nested level)."""
    out, n = [], 0
    for dirpath, dirnames, _files in os.walk(root):
        n += 1
        if n > MAX_REPO_DIRS:
            break
        d = Path(dirpath)
        if d.name == "node_modules":
            if (d / "@modelcontextprotocol").is_dir():
                out.append(d)
            # one level of nesting: node_modules/<pkg>/node_modules
            dirnames[:] = [x for x in dirnames if not x.startswith(".")]
            nested = []
            for x in dirnames:
                for cand in ((d / x / "node_modules"),) + tuple(
                        (d / x / y / "node_modules") for y in (_safe_list(d / x) if x.startswith("@") else [])):
                    if (cand / "@modelcontextprotocol").is_dir():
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
        fixes = sorted({_fixed_for(r, ver) for r in rows} | {a.fixed for a in live if a.fixed},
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
