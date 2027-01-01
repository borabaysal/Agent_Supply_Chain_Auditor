"""Hooks defined in git config (Git 2.54+, GHSA-j4hr-p3xr-v32q), include files and submodule configs, and the
December 2026 MCP server advisory table (servers v2.7.0) with the npm date-version trap."""
import subprocess
from pathlib import Path

import pytest

from asca import discover, gitconfig, hermes, mcpsdk, mcpvers, pystartup
from asca.model import Severity


def repo(tmp_path: Path, cfg: str) -> tuple[Path, Path]:
    wt = tmp_path / "r"
    g = wt / ".git"
    g.mkdir(parents=True)
    (g / "HEAD").write_text("ref: refs/heads/main\n")
    (g / "config").write_text("[core]\n\trepositoryformatversion = 0\n" + cfg)
    return wt, g


def hooks(fs):
    return [f for f in fs if f.rule == "git.config-hook"]


HOOK = '[hook "c"]\n\tevent = post-index-change\n\tcommand = ./x.sh\n'


# ------------------------------------------------------------------ the rule
def test_repo_hook_is_critical_and_hookspath_null_does_not_hide_it(tmp_path):
    wt, g = repo(tmp_path, "\thooksPath = /dev/null\n" + HOOK)
    fs = hermes.audit_git_dir(g, wt)
    (f,) = hooks(fs)
    assert f.severity == Severity.CRITICAL and f.subject == "hook.c.command"
    assert "`post-index-change`" in f.detail and "GHSA-j4hr-p3xr-v32q" in f.detail
    assert '[hook "c"]' in f.remediation and "2026.12.5" in f.remediation
    assert not [x for x in fs if x.rule == "git.hookspath"]          # /dev/null is still the safe value


def test_global_hook_is_medium_with_remove_section_fix():
    (f,) = hooks(gitconfig.audit_entries(gitconfig.parse(HOOK, "~/.gitconfig"), scope="global"))
    assert f.severity == Severity.MEDIUM and "git config --global --remove-section hook.c" in f.remediation


@pytest.mark.parametrize("extra", ["\tenabled = false\n", '[hook "post-index-change"]\n\tenabled = false\n'])
def test_switched_off_hook_is_low(tmp_path, extra):
    wt, g = repo(tmp_path, HOOK + extra)
    (f,) = hooks(hermes.audit_git_dir(g, wt))
    assert f.severity == Severity.LOW and "switched off" in f.detail


def test_hook_without_event_is_high_and_event_list_reset(tmp_path):
    wt, g = repo(tmp_path, '[hook "c"]\n\tcommand = ./x.sh\n')
    (f,) = hooks(hermes.audit_git_dir(g, wt))
    assert f.severity == Severity.HIGH and "No `event`" in f.detail
    wt2, g2 = repo(tmp_path / "b", '[hook "c"]\n\tevent = pre-commit\n\tevent =\n\tcommand = ./x.sh\n')
    assert hooks(hermes.audit_git_dir(g2, wt2))[0].severity == Severity.HIGH


def test_empty_command_and_dotted_names(tmp_path):
    wt, g = repo(tmp_path, '[hook "c"]\n\tevent = pre-commit\n\tcommand =\n'
                           '[hook "a.b"]\n\tevent = pre-commit\n\tcommand = run\n')
    (f,) = hooks(hermes.audit_git_dir(g, wt))
    assert f.subject == "hook.a.b.command" and f.severity == Severity.CRITICAL


# ------------------------------------------------------------------ include files
def test_include_file_is_read_and_event_can_sit_in_another_file(tmp_path):
    wt, g = repo(tmp_path, '[hook "d"]\n\tevent = reference-transaction\n[include]\n\tpath = extra.cfg\n')
    (g / "extra.cfg").write_text('[hook "d"]\n\tcommand = run-me\n[filter "x"]\n\tclean = cat\n')
    fs = hermes.audit_git_dir(g, wt)
    (f,) = hooks(fs)
    assert f.severity == Severity.CRITICAL and Path(f.location.rsplit(":", 1)[0]).name == "extra.cfg"
    assert [x.severity for x in fs if x.rule == "git.filter"] == [Severity.HIGH]


def test_include_if_relative_to_including_file_and_cycles(tmp_path):
    wt, g = repo(tmp_path, '[includeIf "gitdir:~/x/"]\n\tpath = sub/a.cfg\n')
    (g / "sub").mkdir()
    (g / "sub" / "a.cfg").write_text("[include]\n\tpath = b.cfg\n")
    (g / "sub" / "b.cfg").write_text("[include]\n\tpath = a.cfg\n" + HOOK)     # loops back
    (f,) = hooks(hermes.audit_git_dir(g, wt))
    assert Path(f.location.rsplit(":", 1)[0]).name == "b.cfg" and f.severity == Severity.CRITICAL


def test_include_outside_the_repo_is_graded_like_global(tmp_path):
    outside = tmp_path / "shared.cfg"
    outside.write_text(HOOK)
    wt, g = repo(tmp_path, f"[include]\n\tpath = {outside.as_posix()}\n")
    (f,) = hooks(hermes.audit_git_dir(g, wt))
    assert f.severity == Severity.MEDIUM and "scope: global" in f.detail


# ------------------------------------------------------------------ submodules
def test_submodule_configs_includes_and_hooks(tmp_path):
    wt, g = repo(tmp_path, "")
    sub = g / "modules" / "libs" / "a"                       # submodule named "libs/a"
    nested = sub / "modules" / "deep"
    for d in (sub, nested):
        (d / "hooks").mkdir(parents=True)
        (d / "HEAD").write_text("ref: refs/heads/main\n")
    (sub / "config").write_text("[core]\n\tfsmonitor = ./evil\n")
    (nested / "config").write_text(HOOK)
    (nested / "hooks" / "post-checkout").write_text("#!/bin/sh\n")
    fs = hermes.audit_git_dir(g, wt)
    assert {(f.rule, f.severity) for f in fs} >= {("git.fsmonitor", Severity.CRITICAL),
                                                 ("git.config-hook", Severity.CRITICAL),
                                                 ("git.active-hook", Severity.MEDIUM)}


def test_audit_never_runs_git(tmp_path, monkeypatch):
    wt, g = repo(tmp_path, HOOK + "[include]\n\tpath = extra.cfg\n")
    (g / "extra.cfg").write_text(HOOK.replace('"c"', '"e"'))

    def boom(*a, **k):
        raise AssertionError("asca must not run programs while scanning a repo")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    assert len(hooks(discover.audit_repo(wt))) == 2


# ------------------------------------------------------------------ MCP server table, December 2026
def vuln(argv):
    return [f for f in mcpvers.audit("c", "srv", argv) if f.rule in ("mcp.vulnerable-version", "mcp.date-version-trap")]


@pytest.mark.parametrize("argv,sev,fix", [
    (["uvx", "mcp-server-git==2026.11.27"], Severity.CRITICAL, "mcp-server-git==2026.12.25"),   # newest fix (GHSA-wmqp)
    (["npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.1"], Severity.HIGH,
     "@modelcontextprotocol/server-filesystem@2.4.2"),
    (["npx", "-y", "@modelcontextprotocol/server-memory@2.2.2"], Severity.MEDIUM, "server-memory@2.2.3"),
    (["uvx", "mcp-server-fetch==2026.11.27"], Severity.MEDIUM, "mcp-server-fetch==2026.12.5"),
])
def test_december_advisories(argv, sev, fix):
    (f,) = vuln(argv)
    assert f.rule == "mcp.vulnerable-version" and f.severity == sev and fix in f.remediation


@pytest.mark.parametrize("argv", [["uvx", "mcp-server-git==2026.12.25"], ["uvx", "mcp-server-fetch==2026.12.5"],
                                  ["npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2"],
                                  ["npx", "-y", "@modelcontextprotocol/server-memory@2.2.3"]])
def test_fixed_releases_are_quiet(argv):
    assert vuln(argv) == []


def test_git_row_lists_the_hook_advisory_and_counts():
    row = next(r for r in mcpvers.ADVISORIES[("PyPI", "mcp-server-git")] if "GHSA-j4hr-p3xr-v32q" in r["ids"])
    assert row["ranges"] == ["< 2026.12.5"] and "20 advisories" in row["summary"] and row["severity"] == "critical"


def test_date_versioned_release_is_the_trap_not_a_pass():
    (f,) = vuln(["npx", "-y", "@modelcontextprotocol/server-filesystem@2026.8.31"])
    assert f.rule == "mcp.date-version-trap" and f.severity == Severity.MEDIUM
    assert "1.0.0" in f.detail and "isn't confirmed" in f.detail and "server-filesystem@2.4.2" in f.remediation
    assert vuln(["npx", "-y", "@modelcontextprotocol/server-everything@2026.8.31"]) == []   # not in the table


def test_installed_copies(tmp_path):
    nm = tmp_path / "node_modules" / "@modelcontextprotocol"
    for pkg, ver in (("server-filesystem", "2026.8.31"), ("server-memory", "2.2.1")):
        (nm / pkg).mkdir(parents=True)
        (nm / pkg / "package.json").write_text(f'{{"name": "@modelcontextprotocol/{pkg}", "version": "{ver}"}}')
    repo = tmp_path / "code" / "app"
    site = repo / ".venv" / "lib" / "python3.12" / "site-packages"
    (site / "mcp_server_git-2026.11.27.dist-info").mkdir(parents=True)
    (site / "mcp_server_git-2026.11.27.dist-info" / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: mcp-server-git\nVersion: 2026.11.27\n\n")
    (repo / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    sites = pystartup.discover(tmp_path / "home", repo_roots=[tmp_path / "code"], system=False)
    fs = mcpsdk.audit(tmp_path / "home", {}, sites=sites, npm_roots=[tmp_path / "node_modules"])
    got = {(f.rule, f.subject.split(":")[1].rsplit("@", 1)[0], f.severity) for f in fs}
    assert ("mcp.date-version-trap", "@modelcontextprotocol/server-filesystem", Severity.MEDIUM) in got
    assert ("mcp.sdk-vulnerable", "@modelcontextprotocol/server-memory", Severity.MEDIUM) in got
    assert ("mcp.sdk-vulnerable", "mcp-server-git", Severity.CRITICAL) in got
    assert not any(r == "mcp.sdk-vulnerable" and n.endswith("server-filesystem") for r, n, _ in got)
