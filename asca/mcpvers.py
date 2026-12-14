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

The npm servers used date versions (``2026.8.31``) before restarting at 1.0.0, and npm ranks those above 2.x: a
pinned date release gets its own medium finding (``mcp.date-version-trap``), because no range matches it and no
update offers the fix.

For document-loader, AWS says setting ``DOCUMENT_BASE_DIR`` (to the document folder, never ``/``) mitigates
it when you can't upgrade, so a set value lowers the finding to medium, and ``/`` is flagged on its own.
"""
from __future__ import annotations

import re
import urllib.error

from .model import Finding, Severity

DEPRECATED_CIRCLECI = "CircleCI has deprecated this package (its README says the repository will be archived) and recommends its hosted MCP server or the CircleCI CLI MCP: https://circleci.com/docs/guides/toolkit/circleci-mcp-overview/"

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
        {'ids': ['GHSA-j4hr-p3xr-v32q', 'GHSA-3r4g-w7c3-fqrx', 'GHSA-72h3-v69g-xwxj', 'GHSA-crwj-9h86-9238', 'GHSA-pjvq-3c9r-6h2q', 'GHSA-xg98-h8vw-5545'], 'ranges': ['< 2026.12.5'], 'fixed': '2026.12.5', 'severity': 'critical', 'summary': "20 advisories fixed in 2026.12.5 (servers v2.7.0, 5 Dec 2026), 5 critical and 10 high: hooks a repository defines in its .git/config (Git 2.54+) run on the read-only git_status (GHSA-j4hr-p3xr-v32q); the repo's gpg.program runs via git_merge/git_branch; submodule filter drivers, a hidden .git's filter and core.worktree filters run; a filter in an include file runs; several ways to write or read outside --repository", 'url': 'https://github.com/modelcontextprotocol/servers/security/advisories'}],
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
}
REVIEWED_AT = "2026-12-13"

# The official npm servers were published with date versions (2025.x, 2026.x) until 2026.8.31, then restarted at
# 1.0.0 (11 Oct 2026). Semver ranks 2026.8.31 above 2.4.2, so no advisory range ("< 2.4.2") matches it, and `npm
# update` or a caret range never offers the fixed 2.x line. package -> (last date release, first semver release, date)
DATE_LINE = {
    "@modelcontextprotocol/server-filesystem": ("2026.8.31", "1.0.0", "2026-10-11"),
    "@modelcontextprotocol/server-memory": ("2026.8.31", "1.0.0", "2026-10-11"),
}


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
        remediation=f"Pin the current release explicitly: `{package}@{fixed}`, then restart the agent.")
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
            return {"runner": exe, "ecosystem": "npm", "package": name, "version": ver.lstrip("v"), "frozen": frozen}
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
                    "frozen": frozen}
    return None


def _root(v) -> bool:
    return isinstance(v, str) and v.strip().rstrip("/\\") in ("", "C:", "c:") and v.strip() not in ("",)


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
    # the newest fix of every bundled advisory for the package, so the pin doesn't land on a release that an
    # advisory starting later (e.g. CircleCI's 0.16.1..0.19.1) still covers
    every = rows + ADVISORIES.get((launch["ecosystem"], norm(launch["ecosystem"], pkg)), [])
    fixed = sorted({r["fixed"] for r in every if r.get("fixed")}, key=lambda v: agentvers.parse(v) or ())
    extra = " ".join(dict.fromkeys(r["extra"] for r in rows if r.get("extra")))
    return Finding(
        rule="mcp.vulnerable-version", category="mcp", severity=sev,
        title=f"MCP server `{name}` runs {pkg} {ver}, which has {len(rows)} known "
              f"vulnerabilit{'y' if len(rows) == 1 else 'ies'}",
        location=location, subject=f"{name}:{pkg}@{ver}:{','.join(ids)}",
        detail="; ".join(f"{'/'.join(r['ids'])}: {r['summary']}" + (f" ({r['url']})" if r.get("url") else "")
                         for r in rows)[:900] + "." + note + " Pinning kept this version in place.",
        remediation=f"Pin a fixed release: `{pkg}{'==' if launch['ecosystem'] == 'PyPI' else '@'}"
                    f"{fixed[-1] if fixed else '<fixed-version>'}`, then restart the agent."
                    + (" " + extra if extra else ""))


def audit(location: str, name: str, argv: list[str], env: dict | None = None) -> list[Finding]:
    from . import agentvers
    out: list[Finding] = []
    launch = pinned_launch(argv)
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
