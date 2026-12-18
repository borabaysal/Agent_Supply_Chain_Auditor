"""CircleCI MCP server: vulnerable versions (5 advisories, < 0.19.2) and shared-token mode (REQUIRE_REQUEST_TOKEN=false)."""
import json

import pytest

from asca import aistack, circlecimcp, mcp, mcpsdk, mcpvers
from asca.model import Severity

PKG = "@circleci/mcp-server-circleci"


def rules(fs):
    return {(f.rule, f.severity) for f in fs}


# ------------------------------------------------------------------ versions in launch lines
@pytest.mark.parametrize("ver,n,sev", [("0.16.0", 4, Severity.CRITICAL), ("0.16.1", 4, Severity.CRITICAL),
                                       ("0.17.0", 2, Severity.CRITICAL), ("0.19.1", 1, Severity.CRITICAL),
                                       ("0.19.2", 0, None), ("0.21.0", 0, None)])
def test_launch_versions(ver, n, sev):
    fs = [f for f in mcpvers.audit("cfg#mcpServers.cci", "cci", ["npx", "-y", f"{PKG}@{ver}"], {})
          if f.rule == "mcp.vulnerable-version"]
    if not n:
        assert fs == []
        return
    assert len(fs) == 1 and fs[0].severity == sev
    assert f"has {n} known vulnerabilit" in fs[0].title
    assert f"{PKG}@0.19.2" in fs[0].remediation and "deprecated" in fs[0].remediation


def test_other_servers_remediation_unchanged():
    fs = mcpvers.audit("c", "fs", ["npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.1"], {})
    v = [f for f in fs if f.rule == "mcp.vulnerable-version"][0]
    # the pin lands on the newest fix of the package's own advisories (CircleCI's rows don't leak in)
    assert v.remediation.startswith("Pin a fixed release. In c, MCP server `fs`: change the launch argument "
                                    "`@modelcontextprotocol/server-filesystem@2.4.1` to "
                                    "`@modelcontextprotocol/server-filesystem@2.4.2`. Then restart")


# ------------------------------------------------------------------ installed copies
def _pkg(nm, ver):
    d = nm / "@circleci" / "mcp-server-circleci"
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"name": PKG, "version": ver}), encoding="utf-8")


def test_installed_global_and_repo(tmp_path):
    g = tmp_path / "global" / "node_modules"
    _pkg(g, "0.18.0")
    repo = tmp_path / "repo"
    _pkg(repo / "node_modules", "0.19.2")
    _pkg(repo / "node_modules" / "some-wrapper" / "node_modules", "0.17.0")
    stats = {}
    fs = mcpsdk.audit(tmp_path, stats, npm_roots=[g], repos=[repo])
    by = sorted((f.location.split("node_modules")[0], f.severity) for f in fs)
    assert stats["mcp_sdk_installs"] == 3
    assert len(fs) == 2 and all(f.rule == "mcp.sdk-vulnerable" and f.severity == Severity.CRITICAL for f in fs), by
    assert all("CircleCI MCP server" in f.title and "0.19.2" in f.remediation for f in fs)


# ------------------------------------------------------------------ shared-token mode
REMOTE = {"start": "remote", "REQUIRE_REQUEST_TOKEN": "false", "CIRCLECI_TOKEN": "${CIRCLECI_TOKEN}"}


@pytest.mark.parametrize("env,version,exposure,expected", [
    ({"REQUIRE_REQUEST_TOKEN": "true", "start": "remote"}, None, "published", None),
    ({**REMOTE, "REQUIRE_REQUEST_TOKEN": "False"}, None, "published", None),    # only exactly "false" turns it off
    ({"REQUIRE_REQUEST_TOKEN": "false"}, None, "network", Severity.LOW),          # stdio ignores it
    ({**REMOTE, "MCP_BIND_HOST": "127.0.0.1"}, None, "network", Severity.MEDIUM),
    ({**REMOTE, "MCP_BIND_HOST": "[::1]"}, "0.18.0", "network", Severity.MEDIUM),
    ({**REMOTE, "MCP_BIND_HOST": "::ffff:127.0.0.5"}, None, "published", Severity.MEDIUM),
    (REMOTE, "0.21.0", "published", Severity.LOW),                               # 0.19.2+ refuses to start
    (REMOTE, None, "published", Severity.MEDIUM),                                # version unknown
    (REMOTE, "0.19.1", "published", Severity.CRITICAL),                          # CVE-2026-95858
    (REMOTE, "0.19.1", "network", Severity.HIGH),
    (REMOTE, "0.19.1", "contained", Severity.MEDIUM),
    ({**REMOTE, "MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS": "true"}, "0.21.0", "published", Severity.CRITICAL),
    ({**REMOTE, "MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS": "true"}, None, "network", Severity.HIGH),
    ({**REMOTE, "MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS": "TRUE"}, "0.21.0", "published", Severity.LOW),
])
def test_grading_follows_the_servers_code(env, version, exposure, expected):
    f = circlecimcp.finding("w", "cci", env, version=version, exposure=exposure)
    assert (f.severity if f else None) == expected
    if f:
        assert f.rule == "mcp.circleci-shared-token" and "REQUIRE_REQUEST_TOKEN=true" in f.remediation


def test_mcp_config_docker_remote_published():
    spec = {"command": "docker", "args": ["run", "--rm", "-p", "8000:8000", "-e", "start=remote", "-e",
                                          "REQUIRE_REQUEST_TOKEN=false", "-e", "MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS",
                                          "-e", "CIRCLECI_TOKEN", "circleci/mcp-server-circleci:0.21.0"],
            "env": {"MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS": "true"}}
    fs = [f for f in mcp.audit_server("cfg#mcpServers.cci", "cci", spec) if f.rule == "mcp.circleci-shared-token"]
    assert [f.severity for f in fs] == [Severity.CRITICAL] and "0.21.0" in fs[0].title
    spec["args"][2:4] = ["-p", "127.0.0.1:8000:8000"]
    fs = [f for f in mcp.audit_server("cfg#mcpServers.cci", "cci", spec) if f.rule == "mcp.circleci-shared-token"]
    assert [f.severity for f in fs] == [Severity.MEDIUM]


def test_mcp_config_npx_and_unrelated():
    spec = {"command": "npx", "args": ["-y", f"{PKG}@0.19.0"], "env": {**REMOTE}}
    fs = mcp.audit_server("cfg#mcpServers.cci", "cci", spec)
    assert (("mcp.circleci-shared-token", Severity.HIGH) in rules(fs)
            and ("mcp.vulnerable-version", Severity.CRITICAL) in rules(fs))
    other = {"command": "npx", "args": ["-y", "some-other-mcp@1.0.0"], "env": {**REMOTE}}
    assert not [f for f in mcp.audit_server("c", "o", other) if f.rule == "mcp.circleci-shared-token"]


def test_docker_env_and_ports():
    env, ports = circlecimcp.docker_env_and_ports(["--env=start=remote", "-e", "A=b=c", "--publish", "9:9", "-e", "X"])
    assert env == {"start": "remote", "A": "b=c"} and ports == ["9:9"]


# ------------------------------------------------------------------ compose and .env
COMPOSE = """services:
  mcp:
    image: circleci/mcp-server-circleci:{tag}
    ports:
      - "{port}"
    environment:
      start: remote
      REQUIRE_REQUEST_TOKEN: "false"
      MCP_ALLOW_UNAUTHENTICATED_NETWORK_ACCESS: "true"
      CIRCLECI_TOKEN: ${{CIRCLECI_TOKEN}}
"""


def _stack(tmp_path, tag="0.21.0", port="8000:8000", env_file=None):
    d = tmp_path / "home" / "infra" / "cci"
    d.mkdir(parents=True)
    (d / "compose.yaml").write_text(COMPOSE.format(tag=tag, port=port), encoding="utf-8")
    if env_file is not None:
        (d / ".env").write_text(env_file, encoding="utf-8")
    stats = {}
    return aistack.audit(tmp_path / "home", stats, root=tmp_path / "root", env={}, sites=[], system_dirs=[])


def test_compose_published_is_critical(tmp_path):
    fs = _stack(tmp_path)
    got = rules(fs)
    assert ("mcp.circleci-shared-token", Severity.CRITICAL) in got
    assert ("aistack.port-exposed", Severity.MEDIUM) in got
    assert not any(f.rule == "aistack.vulnerable-version" for f in fs)


def test_compose_old_image_and_loopback(tmp_path):
    fs = _stack(tmp_path, tag="0.19.0", port="127.0.0.1:8000:8000")
    got = rules(fs)
    assert ("mcp.circleci-shared-token", Severity.MEDIUM) in got
    assert ("aistack.vulnerable-version", Severity.CRITICAL) in got
    assert not any(f.rule == "aistack.port-exposed" for f in fs)


def test_dotenv_next_to_the_stack(tmp_path):
    d = tmp_path / "home" / "svc"
    d.mkdir(parents=True)
    (d / ".env").write_text("start=remote\nREQUIRE_REQUEST_TOKEN=false\nCIRCLECI_TOKEN=x\n", encoding="utf-8")
    other = tmp_path / "home" / "unrelated"
    other.mkdir(parents=True)
    (other / ".env").write_text("start=remote\nREQUIRE_REQUEST_TOKEN=false\n", encoding="utf-8")
    fs = aistack.audit(tmp_path / "home", {}, root=tmp_path / "root", env={}, sites=[], system_dirs=[])
    hits = [f for f in fs if f.rule == "mcp.circleci-shared-token"]
    assert [f.severity for f in hits] == [Severity.MEDIUM] and hits[0].location.endswith(".env")
