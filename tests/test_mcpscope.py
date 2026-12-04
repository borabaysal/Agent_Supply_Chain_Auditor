"""feat-mcp-broad-scope: `mcp.broad-scope`, powerful MCP servers loaded in every session."""
import json
from pathlib import Path

import pytest

from asca import access, discover, fsutil, hermes, mcpscope
from asca.model import Severity
from tests.test_access import NOW, write

HOME = Path("/home/me")


def find(argv, scope="user", env=None, location="cfg.json#mcpServers.s"):
    spec = {"command": argv[0], "args": argv[1:]}
    if env:
        spec["env"] = env
    return mcpscope.audit(location, "s", spec, scope=scope, home=HOME)


@pytest.mark.parametrize("argv,kind", [
    (["npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.1", "/"], "filesystem"),
    (["npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/code", "~"], "filesystem"),
    (["npx.cmd", "-y", "@modelcontextprotocol/server-filesystem", "C:\\"], "filesystem"),
    (["npx", "-y", "@wonderwhy-er/desktop-commander@0.3.5"], "shell"),
    (["npx", "mcp-server-commands"], "shell"),
    (["uvx", "mcp-shell-server==1.1.15"], "shell"),
    (["uvx", "mcp-server-sqlite", "--db-path", "/home/me/app.db"], "database"),
    (["npx", "-y", "@supabase/mcp-server-supabase@0.21.0", "--read-only"], "database"),
    (["npx", "-y", "mongodb-mcp-server"], "database"),
    (["npx", "-y", "@playwright/mcp@0.0.86"], "browser"),
    (["npx", "chrome-devtools-mcp@1.15.0"], "browser"),
    (["npm", "exec", "@browsermcp/mcp"], "browser"),
])
def test_broad_servers_user_scope_medium(argv, kind):
    f, = find(argv)
    assert f.rule == "mcp.broad-scope" and f.severity == Severity.MEDIUM and f.subject == f"s:{kind}"
    assert "every project" in f.detail and f.remediation == mcpscope.FIX[kind]


def test_filesystem_wording_and_narrow_dirs():
    assert "the whole filesystem" in find(["npx", "@modelcontextprotocol/server-filesystem", "/home/me/x", "/"])[0].title
    assert "your whole home folder" in find(["npx", "@modelcontextprotocol/server-filesystem", "$HOME"])[0].title
    assert "every user's home folder" in find(["npx", "@modelcontextprotocol/server-filesystem", "/Users"])[0].title
    assert find(["npx", "@modelcontextprotocol/server-filesystem", "/home/me/code"]) == []      # one project: fine
    assert find(["npx", "@modelcontextprotocol/server-filesystem"]) == []                       # roots from the client


def test_connection_string_any_server_value_never_shown():
    pw = "Zq" + "x7" * 9
    f, = find(["node", "/opt/db/index.js"], env={"DATABASE_URL": f"postgres://app:{pw}@db.invalid/app"})
    assert f.subject == "s:database" and pw not in json.dumps(f.__dict__, default=str)
    f, = find(["my-db-mcp", f"mysql://u:{pw}@h/db"])
    assert pw not in f.title + f.detail + f.location
    assert find(["node", "x.js"], env={"API_URL": "https://example.invalid"}) == []


def test_project_scope_isolated_and_disabled_are_quiet():
    assert find(["npx", "@playwright/mcp"], scope="project")[0].severity == Severity.INFO
    assert find(["npx", "@playwright/mcp"], location="~/.claude.json#projects[/w/app].mcpServers.s")[0].severity \
        == Severity.INFO                                         # Claude Code per-project entry
    iso, = find(["npx", "@playwright/mcp", "--isolated"])
    assert iso.severity == Severity.INFO and "throwaway browser profile" in iso.detail
    assert mcpscope.audit("x", "s", {"command": "npx", "args": ["mcp-server-commands"], "disabled": True},
                          scope="user", home=HOME) == []
    for argv in (["npx", "-y", "@modelcontextprotocol/server-memory"], ["uvx", "mcp-server-fetch"],
                 ["docker", "run", "-i", "mcp/filesystem"], ["python3", "server.py"]):
        assert find(argv) == [], argv


def test_wired_into_client_configs_repos_and_hermes(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    cfg = write(tmp_path / ".cursor" / "mcp.json", json.dumps({"mcpServers": {
        "sh": {"command": "npx", "args": ["-y", "@wonderwhy-er/desktop-commander@0.3.5"]}}}))
    assert [f.severity for f in discover.audit_client_configs([cfg], {}) if f.rule == mcpscope.RULE] == [Severity.MEDIUM]
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    write(repo / ".mcp.json", json.dumps({"mcpServers": {"pw": {"command": "npx", "args": ["@playwright/mcp@0.0.86"]}}}))
    assert [f.severity for f in discover.audit_repo(repo) if f.rule == mcpscope.RULE] == [Severity.INFO]
    hh = tmp_path / "hermes"
    write(hh / "config.yaml", "mcp_servers:\n  db:\n    command: uvx\n    args: [\"mcp-server-sqlite\"]\n")
    assert [f.subject for f in hermes.audit_mcp_config(hh, {}) if f.rule == mcpscope.RULE] == ["db:database"]


def test_access_map_lists_broad_servers(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    h = tmp_path / "home"
    write(h / ".claude.json", json.dumps({"mcpServers": {
        "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", str(h)]},
        "weather": {"command": "npx", "args": ["-y", "weather-mcp"]}},
        "projects": {"/w/app": {"mcpServers": {"pw": {"command": "npx", "args": ["@playwright/mcp"]}}}}}))
    d = access.collect(h, env={}, include_env=False, now=NOW)
    cc = next(r for r in d["agents"] if r["agent"] == "Claude Code")
    assert cc["mcp_servers"] == 3
    assert cc["mcp_servers_broad"] == ["files (filesystem)", "pw (browser, one project)"]
    assert "broad: files (filesystem), pw (browser, one project)" in access.text(d)
