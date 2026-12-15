"""mcp-shell-server: 15 bundled advisories (< 1.1.14) and `git` on its allowlist (mcp.shell-allows-git)."""
import pytest

from asca import mcp, mcpsdk, mcpshell, mcpvers
from asca.model import Severity

ADV = mcpvers.ADVISORIES[("PyPI", "mcp-shell-server")]


def _launch(ver, env=None, argv=None):
    fs = mcpvers.audit("cfg#mcpServers.sh", "sh", argv or ["uvx", f"mcp-shell-server=={ver}"], env or {})
    return {f.rule: f for f in fs if f.rule != "mcp.launcher-dep-drift"}


# ------------------------------------------------------------------ the table
def test_tables_agree_and_follow_the_advisories():
    sdk = mcpsdk.TABLE[("PyPI", "mcp-shell-server")]
    assert [r["ids"] for r in ADV] == [r["ids"] for r in sdk] and len(ADV) == 15
    assert [r["ranges"] for r in ADV] == [r["ranges"] for r in sdk]
    assert {r["fixed"] for r in ADV} == {r["fixed"][""] for r in sdk}
    cve = [r for r in ADV if "CVE-2026-85735" in r["ids"]][0]
    assert cve["ranges"] == ["<= 1.1.1"] and cve["fixed"] == "1.1.2" and cve["git"]
    assert cve["url"].endswith("GHSA-56qh-7rgp-wfgr")
    assert sum(r["git"] for r in ADV) == 5
    for dup in ("GHSA-38g6-q83h-hj4f", "GHSA-vfjj-qwhx-h2wc", "GHSA-q8pm-q3r2-q7cg"):   # duplicates, left out
        assert all(dup not in r["ids"] for r in ADV)


@pytest.mark.parametrize("ver,n", [("1.0.0", 12), ("1.0.3", 12), ("1.0.4", 14), ("1.1.1", 14),
                                   ("1.1.2", 13), ("1.1.13", 3), ("1.1.14", 0), ("1.1.15", 0)])
def test_launch_versions(ver, n):
    f = _launch(ver).get("mcp.vulnerable-version")
    if not n:
        assert f is None
        return
    assert f.severity == Severity.HIGH and f"has {n} known vulnerabilit" in f.title
    assert "`mcp-shell-server==1.1.14`" in f.remediation


# ------------------------------------------------------------------ git on the allowlist
@pytest.mark.parametrize("env,how", [
    ({"ALLOW_COMMANDS": "ls,cat,git"}, "`ALLOW_COMMANDS` lists `git`"),
    ({"ALLOWED_COMMANDS": "ls ,  git , echo"}, "`ALLOWED_COMMANDS` lists `git`"),
    ({"ALLOW_COMMANDS": "/usr/bin/git"}, "`ALLOW_COMMANDS` lists `/usr/bin/git`"),
    ({"ALLOW_COMMANDS": "C:\\Program Files\\Git\\cmd\\git.exe"}, "lists"),
    ({"ALLOW_PATTERNS": "python[0-9.]*,g.*"}, "`ALLOW_PATTERNS` entry `g.*` matches `git`"),
    ({"ALLOW_PATTERNS": ".*"}, "entry `.*`"),
    ({"ALLOW_PATTERNS": "gi[t]"}, "entry `gi[t]`"),
])
def test_git_allowed(env, how):
    assert how in mcpshell.git_allowed(env)


@pytest.mark.parametrize("env", [
    {}, {"ALLOW_COMMANDS": "ls,cat,pwd,grep,wc,touch,find"},       # the README example
    {"ALLOW_COMMANDS": "gitk,git-lfs,legit"},                        # names are compared exactly
    {"ALLOW_PATTERNS": "git-.*,gi"},                                 # full match: neither matches `git`
    {"ALLOW_PATTERNS": "git status"},                                # the server rejects whitespace in a pattern
    {"ALLOW_PATTERNS": "(git"},                                      # not a regex
    {"ALLOW_COMMANDS": "${SHELL_ALLOW}"}, {"ALLOW_COMMANDS": 3},
])
def test_git_not_allowed(env):
    assert mcpshell.git_allowed(env) is None


@pytest.mark.parametrize("ver,sev", [("1.0.3", Severity.CRITICAL), ("1.1.1", Severity.CRITICAL),
                                     ("1.1.13", Severity.CRITICAL), ("1.1.14", None)])
def test_git_raises_vulnerable_versions(ver, sev):
    fs = _launch(ver, {"ALLOW_COMMANDS": "ls,git"})
    assert fs["mcp.shell-allows-git"].severity == Severity.MEDIUM
    v = fs.get("mcp.vulnerable-version")
    assert (v.severity if v else None) == sev
    if v:
        assert "This config allows git (`ALLOW_COMMANDS` lists `git`)" in v.detail


def test_non_git_advisories_alone_stay_high(monkeypatch):
    """1.1.13 matches g5pp (a git bypass); without it only tar/PATH rows are left, and git doesn't raise those."""
    rows = [r for r in ADV if "GHSA-g5pp-52qm-8mp8" not in r["ids"]]
    monkeypatch.setitem(mcpvers.ADVISORIES, ("PyPI", "mcp-shell-server"), rows)
    assert _launch("1.1.13", {"ALLOW_COMMANDS": "git"})["mcp.vulnerable-version"].severity == Severity.HIGH


@pytest.mark.parametrize("argv,hit", [
    (["uvx", "mcp-shell-server"], True),
    (["/Users/x/.local/bin/uvx", "--from", "mcp-shell-server==1.1.15", "mcp-shell-server"], True),
    (["pipx", "run", "mcp_shell_server"], True),
    (["/Users/x/.local/bin/mcp-shell-server"], True),
    (["C:\\Users\\x\\.local\\bin\\mcp-shell-server.exe"], True),
    (["uv", "--directory", "/src/mcp-shell-server", "run", "mcp-shell-server"], True),
    (["python3", "-m", "mcp_shell_server"], True),
    (["npx", "-y", "mcp-shell-server"], False),                     # npm's package of the same name is unrelated
    (["cmd", "/c", "npx", "-y", "@mako10k/mcp-shell-server"], False),
    (["node", "/opt/mcp-shell-server/dist/index.js"], False),
    (["uvx", "mcp-server-git"], False), (["uvx", "mcp-shell-server-extra"], False), ([], False),
])
def test_which_launches_are_the_shell_server(argv, hit):
    assert mcpshell.is_shell_server(argv) is hit


def test_finding_text_and_unpinned():
    f = _launch(None, {"ALLOW_COMMANDS": "git"}, argv=["uvx", "mcp-shell-server"])["mcp.shell-allows-git"]
    assert f.title == "Shell MCP server `sh` (mcp-shell-server) allows `git`"
    assert "core.fsmonitor" in f.detail and "remain delegated authority" in f.detail
    assert "asca --repos" in f.remediation and f.location == "cfg#mcpServers.sh.env"
    assert "mcp.vulnerable-version" not in _launch(None, {"ALLOW_COMMANDS": "git"}, argv=["uvx", "mcp-shell-server"])


def test_through_the_mcp_config_path():
    spec = {"command": "uvx", "args": ["mcp-shell-server==1.1.1"], "env": {"ALLOW_COMMANDS": "ls,cat,git"}}
    got = {(f.rule, f.severity) for f in mcp.audit_server("cfg#mcpServers.shell", "shell", spec)}
    assert ("mcp.vulnerable-version", Severity.CRITICAL) in got and ("mcp.shell-allows-git", Severity.MEDIUM) in got


# ------------------------------------------------------------------ installed copies
def _dist(site, ver, name="mcp_shell_server"):
    d = site / f"{name}-{ver}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.4\nName: mcp-shell-server\nVersion: {ver}\n\nbody\n",
                                encoding="utf-8")


def test_installed_copies(tmp_path):
    from types import SimpleNamespace
    a, b = tmp_path / "a" / "site-packages", tmp_path / "b" / "site-packages"
    _dist(a, "1.1.1")
    _dist(b, "1.1.15")
    sites = [SimpleNamespace(path=a, label="venv a"), SimpleNamespace(path=b, label="venv b")]
    stats = {}
    fs = mcpsdk.audit(tmp_path, stats, sites=sites)
    assert [(f.rule, f.severity) for f in fs] == [("mcp.sdk-vulnerable", Severity.HIGH)]
    assert "mcp-shell-server (mcp-shell-server) 1.1.1 installed in venv a has 14 known" in fs[0].title
    assert "Upgrade mcp-shell-server to 1.1.14 or later" in fs[0].remediation
