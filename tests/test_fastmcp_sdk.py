"""FastMCP (PyPI fastmcp / fastmcp-slim) in mcp.sdk-vulnerable: GHSA-gpgx-58w2-xwwf and GHSA-c2xp-w798-5c6j,
PEP 440 pre-release ranges, and the create_proxy( escalation. Installs are fake dist-info folders; nothing runs."""
import json
from pathlib import Path

import pytest

from asca import agentvers, cli, mcpsdk, pystartup
from asca.model import Severity

GPGX, C2XP = "GHSA-gpgx-58w2-xwwf", "GHSA-c2xp-w798-5c6j"


def _dist(site: Path, name: str, version: str, folder: str | None = None):
    d = site / f"{folder or name.replace('-', '_')}-{version}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n\nbody\n", encoding="utf-8")
    return d


def _audit(tmp_path, name, ver, **kw):
    site = tmp_path / "s" / "site-packages"
    _dist(site, name, ver)
    return mcpsdk.audit(tmp_path, {}, sites=[pystartup.Site(site, "venv x")], **kw)


def _venv_repo(root: Path, name="fastmcp", ver="4.2.0") -> Path:
    site = root / ".venv" / "lib" / "python3.12" / "site-packages"
    _dist(site, name, ver)
    (root / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    return site


def _w(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


PROXY_SRC = "from fastmcp.server import create_proxy\n\nproxy = create_proxy(\"http://upstream.invalid/mcp\")\n"


# ------------------------------------------------------------------ PEP 440 pre-releases in ranges
@pytest.mark.parametrize("v,rng,ok", [
    ("4.0.0a1", ">= 4.0.0a1, < 4.2.11", True), ("4.0.0a0", ">= 4.0.0a1, < 4.2.11", False),
    ("4.0.0a2", ">= 4.0.0a1, < 4.0.0a10", True), ("4.0.0a10", ">= 4.0.0a1, < 4.0.0a9", False),
    ("4.0.0b1", ">= 4.0.0a1, < 4.0.0rc1", True), ("4.0.0rc2", "< 4.0.0", True), ("4.0.0", "< 4.0.0rc2", False),
    ("3.3.0b1", ">= 3.3.0b1, < 3.4.17", True), ("3.3.0a5", ">= 3.3.0b1, < 3.4.17", False),
    ("3.4.17rc1", "< 3.4.17", True), ("3.4.17", "< 3.4.17", False),
    ("2.1.0", ">= 2.0.0a1, < 2.2.0", True), ("2.0.0a1", ">= 2.0.0a1, < 2.2.0", True),
    ("1.0.0.beta2", "< 1.0.0", True), ("1.0.0beta2", "= 1.0.0b2", True), ("1.0.0c1", "= 1.0.0rc1", True),
    ("0.40.0-preview.2", "= 0.40.0-preview.2", True), ("4.0.0x1", "< 5", False),
])
def test_pep440_prereleases_compare(v, rng, ok):
    assert agentvers.in_range(v, rng) is ok


def test_mcp_2x_row_was_dead_and_now_matches(tmp_path):
    """`>= 2.0.0a1, < 2.2.0` never parsed before, so mcp 2.0/2.1 installs were missed."""
    fs = _audit(tmp_path, "mcp", "2.1.0")
    assert [(f.rule, f.severity) for f in fs] == [("mcp.sdk-vulnerable", Severity.HIGH)]
    assert fs[0].subject == "PyPI:mcp@2.1.0:CVE-2026-115563,GHSA-qx49-fqc8-xw99"
    assert "Upgrade mcp to 2.2.0 or later" in fs[0].remediation


# ------------------------------------------------------------------ the ranges
@pytest.mark.parametrize("name,ver,ids,sev,fix", [
    ("fastmcp", "2.9.9", None, None, None),
    ("fastmcp", "2.10.0", [C2XP, GPGX], Severity.CRITICAL, "3.4.17"),
    ("fastmcp", "2.14.6", [C2XP, GPGX], Severity.CRITICAL, "3.4.17"),
    ("fastmcp", "3.4.7", [C2XP, GPGX], Severity.CRITICAL, "3.4.17"),
    ("fastmcp", "3.4.8", [C2XP], Severity.HIGH, "3.4.17"),
    ("fastmcp", "3.4.16", [C2XP], Severity.HIGH, "3.4.17"),
    ("fastmcp", "3.4.17rc1", [C2XP], Severity.HIGH, "3.4.17"),
    ("fastmcp", "3.4.17", None, None, None),
    ("fastmcp", "4.0.0a1", [C2XP, GPGX], Severity.CRITICAL, "4.2.11"),
    ("fastmcp", "4.0.10", [C2XP, GPGX], Severity.CRITICAL, "4.2.11"),
    ("fastmcp", "4.0.11", [C2XP], Severity.HIGH, "4.2.11"),
    ("fastmcp", "4.2.10", [C2XP], Severity.HIGH, "4.2.11"),
    ("fastmcp", "4.2.11", None, None, None),
    ("fastmcp", "4.3.0", None, None, None),
    ("fastmcp-slim", "3.3.0a1", None, None, None),
    ("fastmcp-slim", "3.3.0b1", [C2XP], Severity.HIGH, "3.4.17"),
    ("fastmcp-slim", "3.4.7", [C2XP], Severity.HIGH, "3.4.17"),      # GHSA-gpgx lists only fastmcp
    ("fastmcp-slim", "3.4.17", None, None, None),
    ("fastmcp-slim", "4.0.0a1", [C2XP], Severity.HIGH, "4.2.11"),
    ("fastmcp-slim", "4.2.11", None, None, None),
])
def test_versions(tmp_path, name, ver, ids, sev, fix):
    fs = _audit(tmp_path, name, ver)
    if ids is None:
        assert fs == []
        return
    assert len(fs) == 1
    f = fs[0]
    assert (f.rule, f.severity, f.subject) == ("mcp.sdk-vulnerable", sev, f"PyPI:{name}@{ver}:{','.join(ids)}")
    assert f.title.startswith(f"FastMCP ({name}) {ver} installed in venv x has {len(ids)} known vulnerabilit")
    assert f.remediation.startswith(f"Upgrade {name} to {fix} or later.")
    assert ("no patched 2.x release" in f.remediation) is ver.startswith("2.")
    assert f.remediation.endswith("connect FastMCP clients and proxies only to MCP servers you fully trust.")
    for i in ids:
        assert f"https://github.com/PrefectHQ/fastmcp/security/advisories/{i}" in f.detail
    assert "Raised one level" not in f.detail


def test_table_follows_the_advisories():
    fast = {r["ids"][0]: r for r in mcpsdk.TABLE[("PyPI", "fastmcp")]}
    slim = {r["ids"][0]: r for r in mcpsdk.TABLE[("PyPI", "fastmcp-slim")]}
    assert fast[GPGX]["ranges"] == [">= 2.10.0, < 3.4.8", ">= 4.0.0a1, < 4.0.11"]
    assert fast[GPGX]["severity"] == "critical" and not fast[GPGX].get("proxy")
    assert fast[C2XP]["ranges"] == [">= 2.10.0, < 3.4.17", ">= 4.0.0a1, < 4.2.11"]
    assert slim[C2XP]["ranges"] == [">= 3.3.0b1, < 3.4.17", ">= 4.0.0a1, < 4.2.11"]
    assert set(slim) == {C2XP}
    assert fast[C2XP]["severity"] == slim[C2XP]["severity"] == "high" and fast[C2XP]["proxy"] and slim[C2XP]["proxy"]


@pytest.mark.parametrize("meta,folder", [("fastmcp_slim", "fastmcp_slim"), ("FastMCP-Slim", "fastmcp_slim"),
                                         ("fastmcp.slim", "fastmcp.slim"), ("FastMCP", "FastMCP")])
def test_name_forms(tmp_path, meta, folder):
    site = tmp_path / "site-packages"
    _dist(site, meta, "4.1.0", folder=folder)
    fs = mcpsdk.audit(tmp_path, {}, sites=[pystartup.Site(site, "user site")])
    want = "fastmcp-slim" if "slim" in meta.lower() else "fastmcp"
    assert [f.subject.split("@")[0] for f in fs] == [f"PyPI:{want}"]


def test_both_packages_in_one_venv_are_two_findings(tmp_path):
    site = tmp_path / "site-packages"
    _dist(site, "fastmcp", "3.4.10")
    _dist(site, "fastmcp-slim", "3.4.10")
    _dist(site, "fastmcpx", "1.0.0")                          # starts with fastmcp, not ours
    stats = {}
    fs = mcpsdk.audit(tmp_path, stats, sites=[pystartup.Site(site, "venv v")])
    assert stats["mcp_sdk_installs"] == 2
    assert sorted(f.subject for f in fs) == [f"PyPI:fastmcp-slim@3.4.10:{C2XP}", f"PyPI:fastmcp@3.4.10:{C2XP}"]


# ------------------------------------------------------------------ create_proxy( escalation
def _repo_audit(tmp_path, files: dict, ver="4.2.0", name="fastmcp"):
    repo = tmp_path / "code" / "gateway"
    _venv_repo(repo, name, ver)
    for rel, text in files.items():
        _w(repo / rel, text)
    sites = pystartup.discover(tmp_path / "home", repo_roots=[tmp_path / "code"], system=False)
    return mcpsdk.audit(tmp_path / "home", {}, sites=sites, repos=[repo])


def test_create_proxy_in_the_repo_raises_c2xp_to_critical(tmp_path):
    fs = _repo_audit(tmp_path, {"src/app/server.py": PROXY_SRC})
    plain = _repo_audit(tmp_path / "b", {"src/app/server.py": "from fastmcp import FastMCP\n"})
    assert [f.severity for f in fs] == [Severity.CRITICAL] and [f.severity for f in plain] == [Severity.HIGH]
    f = fs[0]
    assert "Raised one level for GHSA-c2xp-w798-5c6j: repo gateway holds this install and " in f.detail
    assert Path(f.detail.split("holds this install and ", 1)[1].split(" calls", 1)[0]).parts == ("src", "app",
                                                                                               "server.py")
    assert "relays elicitation" in f.detail
    # severity isn't part of the fingerprint: subject and location match the unescalated finding
    assert f.subject == plain[0].subject == f"PyPI:fastmcp@4.2.0:{C2XP}"
    assert Path(f.location).relative_to(tmp_path) == Path(plain[0].location).relative_to(tmp_path / "b")


@pytest.mark.parametrize("files", [
    {"app.py": "from fastmcp import FastMCP\n# proxy = create_proxy(url)\n"},          # commented out
    {"app.py": "import fastmcp\ndef create_proxy(url):\n    return url\n"},              # own definition
    {"app.py": "def make():\n    return create_proxy('x')\n"},                            # no fastmcp in the file
    {"app.py": "from fastmcp import FastMCP\nmy_create_proxy('x')\n"},                    # another name
    {"node_modules/x/a.py": PROXY_SRC, ".git/hooks/a.py": PROXY_SRC, "build/a.py": PROXY_SRC,
     "other-venv/lib/a.py": PROXY_SRC, "other-venv/pyvenv.cfg": "home = /usr/bin\n", "README.md": PROXY_SRC},
])
def test_create_proxy_lookalikes_and_skipped_folders_stay_high(tmp_path, files):
    assert [f.severity for f in _repo_audit(tmp_path, files)] == [Severity.HIGH]


def test_proxy_in_the_venv_itself_is_not_the_app(tmp_path):
    """fastmcp's own source (in site-packages) defines and calls create_proxy; it isn't the user's proxy."""
    fs = _repo_audit(tmp_path, {".venv/lib/python3.12/site-packages/fastmcp/server/proxy.py": PROXY_SRC})
    assert [f.severity for f in fs] == [Severity.HIGH]


def test_gpgx_and_c2xp_with_proxy_stay_one_critical_finding(tmp_path):
    fs = _repo_audit(tmp_path, {"main.py": PROXY_SRC}, ver="3.4.0")
    assert len(fs) == 1 and fs[0].severity == Severity.CRITICAL
    assert fs[0].subject == f"PyPI:fastmcp@3.4.0:{C2XP},{GPGX}" and "Raised one level for GHSA-c2xp" in fs[0].detail


def test_slim_install_escalates_too(tmp_path):
    fs = _repo_audit(tmp_path, {"main.py": PROXY_SRC}, name="fastmcp-slim", ver="4.0.11")
    assert [f.severity for f in fs] == [Severity.CRITICAL]


def test_install_outside_repos_with_a_proxy_repo(tmp_path):
    """A user-site copy plus a scanned repo (no venv of its own) that builds a proxy: raised, linkage unknown."""
    site = tmp_path / "home" / ".local" / "lib" / "python3.12" / "site-packages"
    _dist(site, "fastmcp", "4.1.9")
    repo = tmp_path / "code" / "gw"
    _w(repo / "gw.py", PROXY_SRC)
    other = tmp_path / "code" / "own"                      # holds its own fixed venv: not linked to the user site
    osite = _venv_repo(other, "fastmcp", "4.2.11")
    _w(other / "p.py", PROXY_SRC)
    sites = [pystartup.Site(site, "user site"), pystartup.Site(osite, f"venv {other / '.venv'}")]
    fs = mcpsdk.audit(tmp_path / "home", {}, sites=sites, repos=[other, repo])
    assert [f.severity for f in fs] == [Severity.CRITICAL]
    assert "repo gw uses fastmcp and gw.py calls create_proxy( (whether it runs on this copy isn't known)" \
        in fs[0].detail
    only_other = mcpsdk.audit(tmp_path / "home", {}, sites=sites, repos=[other])
    assert [f.severity for f in only_other] == [Severity.HIGH]


def test_venv_under_repos_outside_a_git_repo_uses_its_project(tmp_path):
    proj = tmp_path / "code" / "loose"
    _venv_repo(proj, "fastmcp", "4.1.0")
    _w(proj / "run.py", PROXY_SRC)
    sites = pystartup.discover(tmp_path / "home", repo_roots=[tmp_path / "code"], system=False)
    fs = mcpsdk.audit(tmp_path / "home", {}, sites=sites, repos=[])
    assert [f.severity for f in fs] == [Severity.CRITICAL] and "project loose holds this venv and run.py" in fs[0].detail


def test_file_budget_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(mcpsdk, "MAX_PROXY_FILES", 2)
    files = {f"a{i}.py": "x = 1\n" for i in range(3)}
    files["z.py"] = PROXY_SRC
    fs = _repo_audit(tmp_path, files)
    assert [f.severity for f in fs] == [Severity.HIGH]
    assert fs[0].detail.endswith("The create_proxy( search in repo gateway stopped at its file budget.")


def test_proxy_search_only_runs_for_vulnerable_fastmcp(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(mcpsdk, "proxy_use", lambda root: calls.append(root) or ("", False))
    _repo_audit(tmp_path, {"main.py": PROXY_SRC}, ver="4.2.11")
    _repo_audit(tmp_path / "m", {"main.py": PROXY_SRC}, name="mcp", ver="1.29.0")
    assert calls == []


def test_proxy_search_reads_text_only(tmp_path, monkeypatch):
    import builtins
    import subprocess
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran")))
    real_import = builtins.__import__

    def guard(name, *a, **k):
        assert not name.startswith(("app", "fastmcp")), name
        return real_import(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", guard)
    assert [f.severity for f in _repo_audit(tmp_path, {"app/__init__.py": PROXY_SRC})] == [Severity.CRITICAL]


# ------------------------------------------------------------------ through the CLI
def test_cli_scan_with_repos(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "code" / "gateway"
    _venv_repo(repo, "fastmcp", "4.0.10")
    _w(repo / "proxy.py", PROXY_SRC)
    _w(repo / ".git" / "HEAD", "ref: refs/heads/main\n")
    _w(repo / ".git" / "config", "[core]\n\tbare = false\n\tfsmonitor = false\n")
    (repo / ".git" / "objects").mkdir(parents=True)
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    out = tmp_path / "out" / "rep"
    cli.run(["--no-hermes", "--no-client-configs", "--no-global-git", "--no-stray-instructions",
             "--no-session-history", "--home-only", "--repos", str(tmp_path / "code"), "-o", str(out),
             "--format", "none"])
    fs = [f for f in json.loads(out.with_suffix(".json").read_text())["findings"] if f["rule"] == "mcp.sdk-vulnerable"]
    assert [(f["severity"], f["subject"]) for f in fs] == [("critical", f"PyPI:fastmcp@4.0.10:{C2XP},{GPGX}")]
    assert "Raised one level for GHSA-c2xp-w798-5c6j: repo gateway holds this install" in fs[0]["detail"]
