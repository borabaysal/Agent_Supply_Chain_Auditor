"""UI-TARS MCP servers in HTTP mode (CVE-2026-81735): launch lines (mcp.uitars-http-exposed), mcp-http-server copies
on disk (mcp.uitars-vulnerable-build) and the archived-server entries."""
import json
import os
import shlex
import subprocess
import sys

import pytest

from asca import cli, fsutil, mcp, mcpvers, uitarsmcp
from asca.model import Severity

RULE, BUILD = "mcp.uitars-http-exposed", "mcp.uitars-vulnerable-build"
CMDS, FS, BROWSER = ("@agent-infra/mcp-server-commands", "@agent-infra/mcp-server-filesystem",
                     "@agent-infra/mcp-server-browser")
# the listen lines as published: mcp-http-server 1.2.4 (and 1.2.0 ... 1.2.3) vs 1.2.5 / commit c2ad42e
VULN = "    const HOST = host || '::';\n    const PORT = Number(port || process.env.PORT || 8080);\n"
FIXED = "    const HOST = host || '127.0.0.1';\n    const PORT = Number(port || process.env.PORT || 8080);\n"


def launch(argv):
    return [f for f in uitarsmcp.audit_launch("/h/.cursor/mcp.json#mcpServers.x", "x", argv) if f.rule == RULE]


def sev(argv):
    fs = launch(argv)
    assert len(fs) <= 1
    return fs[0].severity if fs else None


# ------------------------------------------------------------------ launch lines
@pytest.mark.parametrize("argv,want", [
    (["npx", "-y", CMDS, "--port", "8089"], Severity.CRITICAL),                   # the README's command
    (["npx", "-y", FS, "--port", "8089", "--allowed-directories", "/srv"], Severity.HIGH),
    (["npx", "-y", BROWSER, "--port", "8089"], Severity.HIGH),
    (["npx", "-y", CMDS, "--host", "0.0.0.0"], Severity.CRITICAL),               # --host alone starts HTTP too
    (["npx", "-y", CMDS, "--host=192.168.1.5", "--port=9"], Severity.CRITICAL),
    (["npx", "-y", CMDS, "--port", "9", "--host", "::"], Severity.CRITICAL),
    (["npx", "-y", CMDS, "--port", "9", "--host"], Severity.CRITICAL),            # no value: commander refuses/default
    (["npx", "-y", CMDS, "--port", "9", "--host", "127.0.0.1"], Severity.MEDIUM),
    (["npx", "-y", CMDS, "--host=localhost", "--port", "9"], Severity.MEDIUM),
    (["npx", "-y", CMDS, "--host", "::1", "--port", "9"], Severity.MEDIUM),
    (["npx", "-y", CMDS, "--host", "[::1]", "--port", "9"], Severity.MEDIUM),
    (["npx", "-y", CMDS, "--host", "127.0.0.2", "--port", "9"], Severity.MEDIUM),
    (["npx", "-y", f"{CMDS}@1.2.29", "--port", "9"], Severity.CRITICAL),         # pins mcp-http-server 1.2.4
    (["npx", "-y", f"{CMDS}@1.2.0-beta.0", "--port", "9"], Severity.CRITICAL),   # first '::' build
    (["npx", "-y", f"{CMDS}@1.2.30", "--port", "9"], Severity.MEDIUM),           # pins 1.2.5: 127.0.0.1
    (["npx", "-y", f"{FS}@1.2.30", "--port", "9"], Severity.MEDIUM),
    (["npx", "-y", f"{FS}@1.1.10", "--port", "9"], Severity.MEDIUM),             # pins 1.1.5: 127.0.0.1
    (["npx", "-y", f"{BROWSER}@1.2.30", "--port", "9"], Severity.HIGH),          # caret range: build not decided
    (["npx", "-y", f"{CMDS}@1.2.30", "--port", "9", "--host", "0.0.0.0"], Severity.CRITICAL),
    (["node", "/usr/lib/node_modules/@agent-infra/mcp-server-commands/dist/index.cjs", "--port", "9"],
     Severity.CRITICAL),
    (["node.exe", "C:\\Users\\a b\\AppData\\Roaming\\npm\\node_modules\\@agent-infra\\mcp-server-filesystem\\dist"
      "\\index.cjs", "--port", "9"], Severity.HIGH),
    (["npx", "-y", CMDS], Severity.LOW),                                          # stdio
    (["npx", "-y", f"{FS}@1.2.29", "--allowed-directories", "/srv"], Severity.LOW),
    (["npx", "--port", "9", "-y", CMDS], Severity.LOW),                           # npx's own flags don't count
    (["npx", "-y", "@modelcontextprotocol/server-filesystem", "--port", "9"], None),
    (["npx", "-y", "mcp-server-commands", "--port", "9"], None),                  # g0t4's package of that bin name
    (["npx", "-y", "@agent-infra/mcp-server-commandsx", "--port", "9"], None),
    (["npx", "-y", "@agent-infra/mcp-server-shell", "--port", "9"], None),
])
def test_launch_matrix(argv, want):
    assert sev(argv) == want


def test_text_and_fingerprint_stable_across_grades():
    hi = launch(["npx", "-y", CMDS, "--port", "8089"])[0]
    lo = launch(["npx", "-y", CMDS])[0]
    mid = launch(["npx", "-y", CMDS, "--port", "8089", "--host", "127.0.0.1"])[0]
    assert hi.fingerprint == lo.fingerprint == mid.fingerprint
    assert "CVE-2026-81735" in hi.detail and "run_command" in hi.detail and "GHSA-h392-jwjc-v348" in hi.detail
    assert "--host 127.0.0.1" in hi.remediation and "compromised" in hi.remediation
    assert "compromised" not in mid.remediation and "Origin" in mid.remediation
    assert "--port" not in fsutil.command_spans(lo.remediation)


def test_through_every_mcp_config_entry():
    spec = {"command": "npx", "args": ["-y", CMDS, "--port", "8089"]}
    got = {(f.rule, f.severity) for f in mcp.audit_server("/h/.mcp.json#mcpServers.cmd", "cmd", spec)}
    assert (RULE, Severity.CRITICAL) in got and ("mcp.archived-server", Severity.MEDIUM) in got
    assert not mcp.audit_server("c#mcpServers.cmd", "cmd", dict(spec, disabled=True))
    # command as one string (no args list)
    one = mcp.audit_server("c#mcpServers.cmd", "cmd", {"command": f"npx -y {CMDS} --port 8089"})
    assert (RULE, Severity.CRITICAL) in {(f.rule, f.severity) for f in one}
    # not a vulnerable-version row: stdio launches of a pinned 1.2.29 aren't reported as vulnerable
    assert not [f for f in mcpvers.audit("c", "cmd", ["npx", "-y", f"{CMDS}@1.2.29"], {})
                if f.rule == "mcp.vulnerable-version"]


@pytest.mark.parametrize("ver,default", [
    ("1.0.1-beta.15", None), ("1.1.0", None), ("1.1.1-beta.1", None),   # no mcp-http-server dependency
    ("1.1.1-beta.2", "127.0.0.1"), ("1.1.10", "127.0.0.1"),
    ("1.2.0-beta.0", "::"), ("1.2.0", "::"), ("1.2.16-beta.0", "::"), ("1.2.29", "::"),
    ("1.2.30", "127.0.0.1"), (None, None), ("latest", None)])
def test_build_default_table(ver, default):
    # from each release's registry `dependencies` (mcp-http-server pinned exactly) and that release's startServer.js
    assert uitarsmcp.build_default("commands", ver) == default
    assert uitarsmcp.build_default("filesystem", ver) == default
    assert uitarsmcp.build_default("browser", ver) is None


@pytest.mark.skipif(os.name != "posix", reason="the pasteable edit is offered on POSIX")
def test_stdio_fix_command_runs(tmp_path):
    d = tmp_path / "a dir's" / ".cursor"
    d.mkdir(parents=True)
    cfg = d / "mcp.json"
    doc = {"mcpServers": {"ui tars": {"command": "npx", "args": ["-y", CMDS, "--port", "8089", "--host=0.0.0.0",
                                                                  "--cwd", "/w"]},
                          "other": {"command": "npx", "args": ["-y", "x-mcp", "--port", "1"]}},
           "projects": {"/p": {"mcpServers": {"ui tars": {"command": "npx", "args": [FS, "--host", "::", "--port",
                                                                                       8090]}}}}}
    cfg.write_text(json.dumps(doc), encoding="utf-8")
    loc = f"{cfg}#mcpServers.ui tars"
    f = launch_at(loc, doc["mcpServers"]["ui tars"])
    [cmd] = [c for c in fsutil.command_spans(f.remediation) if c.startswith("python3")]
    r = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    new = json.loads(cfg.read_text(encoding="utf-8"))
    assert new["mcpServers"]["ui tars"]["args"] == ["-y", CMDS, "--cwd", "/w"]
    assert new["projects"]["/p"]["mcpServers"]["ui tars"]["args"] == [FS]
    assert new["mcpServers"]["other"]["args"] == ["-y", "x-mcp", "--port", "1"]   # other servers untouched
    assert json.loads((d / "mcp.json.bak").read_text(encoding="utf-8")) == doc
    assert launch_at(loc, new["mcpServers"]["ui tars"]).severity == Severity.LOW  # now stdio
    again = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert again.returncode != 0 and "edit the file by hand" in again.stderr
    assert json.loads((d / "mcp.json.bak").read_text(encoding="utf-8")) == doc     # backup kept


def launch_at(loc, spec, name="ui tars"):
    return [f for f in mcp.audit_server(loc, name, spec) if f.rule == RULE][0]


def test_no_command_for_yaml_or_toml():
    for path in ("/h/.hermes/config.yaml#mcp_servers.x", "/h/.codex/config.toml#mcp_servers.x"):
        f = uitarsmcp.audit_launch(path, "x", ["npx", "-y", CMDS, "--port", "1"])[0]
        assert not [c for c in fsutil.command_spans(f.remediation) if c.startswith("python3")]
        assert "remove `--port` and `--host`" in f.remediation


# ------------------------------------------------------------------ copies on disk
def plant(nm, text, version="1.2.4", name="mcp-http-server", by=None, mjs=True):
    d = nm / (f"{by}/node_modules/mcp-http-server" if by else "mcp-http-server")
    (d / "dist").mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"name": name, "version": version}), encoding="utf-8")
    (d / "dist" / "startServer.js").write_text("async function startSseAndStreamableHttpMcpServer(params) {\n"
                                              + text + "}\n", encoding="utf-8")
    if mjs:
        (d / "dist" / "startServer.mjs").write_text(text, encoding="utf-8")
    return d


def audit(home, **kw):
    stats = {}
    return uitarsmcp.audit_installs(home, stats, env=kw.pop("env", {}), **kw), stats


def test_npx_cache_vulnerable_and_fixed(tmp_path):
    home = tmp_path / "home"
    npx = home / ".npm" / "_npx"
    nm = npx / "0a1b2c" / "node_modules"
    plant(nm, VULN)
    (nm / "@agent-infra" / "mcp-server-commands").mkdir(parents=True)
    plant(npx / "ffee" / "node_modules", FIXED, version="1.2.5")
    fs, stats = audit(home)
    assert stats["uitars_http_server_copies"] == 2
    [f] = fs
    assert (f.rule, f.severity) == (BUILD, Severity.HIGH)
    assert "npx's cache" in f.title and "@agent-infra/mcp-server-commands" in f.detail
    assert "HOST = host || '::'" in f.detail
    assert os.path.basename(f.location).startswith("startServer.")


def test_npx_fix_command_clears_it(tmp_path):
    if os.name != "posix":
        pytest.skip("rm -rf fix on POSIX")
    home = tmp_path / "h o'me"
    plant(home / ".npm" / "_npx" / "0a1b" / "node_modules", VULN)
    [f] = audit(home)[0]
    [cmd] = [c for c in fsutil.command_spans(f.remediation) if c.startswith("rm ")]
    assert shlex.split(cmd)[-1] == str(home / ".npm" / "_npx" / "0a1b")
    subprocess.run(["sh", "-c", cmd], check=True)
    assert audit(home)[0] == []


def test_npm_config_cache_env(tmp_path):
    cache = tmp_path / "cache dir"
    plant(cache / "_npx" / "a" / "node_modules", VULN)
    assert audit(tmp_path / "home", env={"npm_config_cache": str(cache)})[0]
    assert not audit(tmp_path / "home")[0]


def test_global_nested_under_the_server(tmp_path):
    root = tmp_path / "prefix" / "lib" / "node_modules"
    plant(root, VULN, by="@agent-infra/mcp-server-filesystem")
    [f] = audit(tmp_path / "home", npm_roots=[root])[0]
    assert "pulled in by @agent-infra/mcp-server-filesystem" in f.detail
    assert f"@agent-infra/mcp-server-filesystem@{uitarsmcp.FIXED}" in f.remediation
    if os.name == "posix":
        assert f"--prefix {fsutil.shq(tmp_path / 'prefix')}" in f.remediation


def test_repo_layouts_and_dedupe(tmp_path):
    repo = tmp_path / "repo"
    nm = repo / "node_modules"
    real = plant(nm / ".pnpm" / "mcp-http-server@1.2.4" / "node_modules", VULN).parent   # pnpm store
    plant(nm, FIXED, version="1.2.5", by="@agent-infra/mcp-server-commands")
    if os.name == "posix":
        (nm / "mcp-http-server").symlink_to(real / "mcp-http-server")      # pnpm's hoisted link: same copy
    fs, stats = audit(tmp_path / "home", repos=[repo])
    assert [(f.rule, f.severity) for f in fs] == [(BUILD, Severity.HIGH)]
    assert "repo repo" in fs[0].title
    assert stats["uitars_http_server_copies"] == 2


def test_unknown_default_and_other_packages(tmp_path):
    root = tmp_path / "g"
    plant(root, "    const HOST = host || DEFAULT_HOST;\n", version="1.2.5")          # a fork's rebuild
    [f] = audit(tmp_path / "home", npm_roots=[root])[0]
    assert (f.rule, f.severity) == (BUILD, Severity.LOW)
    other = tmp_path / "o"
    plant(other, VULN, name="not-mcp-http-server")                                 # a different package
    assert audit(tmp_path / "home", npm_roots=[other])[0] == []
    empty = tmp_path / "e"
    d = empty / "mcp-http-server"
    d.mkdir(parents=True)
    (d / "package.json").write_text('{"name": "mcp-http-server", "version": "0.0.1"}', encoding="utf-8")
    assert audit(tmp_path / "home", npm_roots=[empty])[0] == []                    # 0.0.1 ships no server code


@pytest.mark.parametrize("default,bad", [("::", True), ("0.0.0.0", True), ("127.0.0.1", False),
                                         ("localhost", False)])
def test_defaults(tmp_path, default, bad):
    plant(tmp_path / "g", f"const HOST = host || \"{default}\";\n", mjs=False)
    assert bool(audit(tmp_path / "home", npm_roots=[tmp_path / "g"])[0]) == bad


def test_only_one_file_vulnerable_is_enough(tmp_path):
    d = plant(tmp_path / "g", FIXED)
    (d / "dist" / "startServer.mjs").write_text(VULN, encoding="utf-8")
    [f] = audit(tmp_path / "home", npm_roots=[tmp_path / "g"])[0]
    assert f.location.endswith("startServer.mjs")


def test_nothing_runs(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("asca must not run anything")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    plant(tmp_path / "home" / ".npm" / "_npx" / "a" / "node_modules", VULN)
    assert audit(tmp_path / "home")[0]


# ------------------------------------------------------------------ archived list
@pytest.mark.parametrize("pkg", [CMDS, FS, BROWSER])
def test_archived(pkg):
    [f] = [f for f in mcp.audit_server("c#mcpServers.s", "s", {"command": "npx", "args": ["-y", f"{pkg}@1.2.30"]})
           if f.rule == "mcp.archived-server"]
    assert f.severity == Severity.MEDIUM and "UI-TARS-desktop" in f.detail and "GHSA-h392-jwjc-v348" in f.detail
    assert "MCPhantom" not in f.detail and "no fixed version will ever exist" not in f.detail


def test_reference_archived_text_unchanged():
    [f] = [f for f in mcp.audit_server("c", "p", {"command": "npx", "args": ["@modelcontextprotocol/server-puppeteer"]})
           if f.rule == "mcp.archived-server"]
    assert f.detail.endswith("Pinning a version doesn't help here, because no fixed version will ever exist. Coding "
                             "agents still pick these names from their training data (Glow Labs, MCPhantom: "
                             f"{mcp.MCPHANTOM_URL}).")
    assert f.detail.startswith("`@modelcontextprotocol/server-puppeteer` is unmaintained: no security fixes or "
                               f"releases will come. Listed in {mcp.ARCHIVE_URL}. ")


# ------------------------------------------------------------------ CLI
def _home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"tars": {
        "command": "npx", "args": ["-y", CMDS, "--port", "8089"]}}}), encoding="utf-8")
    plant(home / ".npm" / "_npx" / "9f" / "node_modules", VULN)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    return home


def _found(out):
    return {(x["rule"], x["severity"]) for x in json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
            ["findings"]}


def test_cli(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    repo = tmp_path / "proj"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / ".git" / "config").write_text("[core]\n\tfsmonitor = false\n", encoding="utf-8")
    plant(repo / "node_modules", VULN, by="@agent-infra/mcp-server-browser")
    (repo / ".mcp.json").write_text(json.dumps({"mcpServers": {"b": {"command": "npx", "args": [
        BROWSER, "--host", "0.0.0.0"]}}}), encoding="utf-8")
    out = tmp_path / "r"
    cli.run(["--home-only", "--no-hermes", "--repos", str(repo), "--format", "none", "-o", str(out)])
    got = _found(out)
    assert {(RULE, "critical"), (RULE, "high"), (BUILD, "high")} <= got
    rows = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]
    assert len([r for r in rows if r["rule"] == BUILD]) == 2                       # npx cache + repo
    cli.run(["--home-only", "--no-hermes", "--no-uitars-mcp", "--repos", str(repo), "--format", "none",
             "-o", str(out)])
    got = _found(out)
    assert not [r for r in got if r[0] == BUILD] and (RULE, "critical") in got     # launch lines still checked


def test_real_home_is_never_read(monkeypatch):
    from pathlib import Path
    assert uitarsmcp.audit_installs(Path.home(), {}) == []                         # conftest isolation


def test_help_lists_switch(capsys):
    with pytest.raises(SystemExit):
        cli.run(["--help"])
    assert "--no-uitars-mcp" in capsys.readouterr().out


if __name__ == "__main__":
    sys.exit(pytest.main([__file__]))
