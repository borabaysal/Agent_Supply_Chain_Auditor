"""MCP vulnerable-version rows, January 2027: Pulumi MCP server (CVE-2026-82515/-82516, HTTP transport decides the
severity; Docker's mcp/pulumi image predates the fix), @gongrzhe/server-gmail-autoauth-mcp (CVE-2026-161558, archived,
no fixed release) and mcp-server-git (GHSA-wmqp-mjqx-wrvr, GHSA-3vc8-qc33-7g2j)."""
import json
import os
import subprocess

import pytest

from asca import fsutil, mcp, mcpsdk, mcpvers, pystartup
from asca.model import Severity

PULUMI = "@pulumi/mcp-server"
GMAIL = "@gongrzhe/server-gmail-autoauth-mcp"
IMAGE_DIGEST = "sha256:06ba14e1f542b18d843834974b93c140a5a6b9e3afe68f5b4defc5898bcebfef"


@pytest.fixture(autouse=True)
def _fresh():
    mcpvers.LAUNCHES.clear()
    yield
    mcpvers.LAUNCHES.clear()


def _run(command, args, env=None, location="cfg.json#mcpServers.srv"):
    spec = {"command": command, "args": args}
    if env is not None:
        spec["env"] = env
    return mcp.audit_server(location, "srv", spec)


def _vuln(fs):
    return [f for f in fs if f.rule == "mcp.vulnerable-version"]


# ------------------------------------------------------------------------------------------- Pulumi, npm launches
@pytest.mark.parametrize("args,sev,ids", [
    (["-y", f"{PULUMI}@0.2.0", "http"], Severity.CRITICAL, "CVE-2026-82515,CVE-2026-82516"),
    (["-y", f"{PULUMI}@0.2.0", "http", "--port", "3001"], Severity.CRITICAL, "CVE-2026-82515,CVE-2026-82516"),
    (["-y", f"{PULUMI}@0.1.8", "--port", "3001", "http"], Severity.CRITICAL, "CVE-2026-82515,CVE-2026-82516"),
    (["-y", f"{PULUMI}@0.1.6", "sse"], Severity.CRITICAL, "CVE-2026-82515,CVE-2026-82516"),     # first affected
    (["-y", f"{PULUMI}@0.2.0", "stdio"], Severity.HIGH, "CVE-2026-82515,CVE-2026-82516"),
    (["-y", f"{PULUMI}@0.2.0"], Severity.HIGH, "CVE-2026-82515,CVE-2026-82516"),             # no subcommand
    (["-y", f"{PULUMI}@0.1.5", "sse"], Severity.MEDIUM, "CVE-2026-82516"),     # before CVE-2026-82515's range
    (["-y", f"{PULUMI}@0.1.0", "stdio"], Severity.MEDIUM, "CVE-2026-82516"),
])
def test_pulumi_pinned_below_the_fix(args, sev, ids):
    (f,) = _vuln(_run("npx", args))
    assert f.severity == sev and f.subject.endswith(":" + ids)
    assert f"{PULUMI}@0.3.0" in f.remediation and "Replaced by the hosted Pulumi MCP server" in f.remediation


@pytest.mark.parametrize("args", [[f"{PULUMI}@0.3.0", "http"], [f"{PULUMI}@0.3.0", "stdio"], [f"{PULUMI}@0.3.1"],
                                  [f"{PULUMI}@latest", "http"]])
def test_pulumi_fixed_or_unpinned_is_not_a_vulnerable_version(args):
    assert _vuln(_run("npx", ["-y", *args])) == []


def test_pulumi_http_note_names_the_transport_and_the_fixed_behaviour():
    (f,) = _vuln(_run("npx", ["-y", f"{PULUMI}@0.2.0", "http"]))
    assert "`http` transport" in f.detail and "listens on all interfaces" in f.detail
    assert "MCP_HTTP_AUTH_TOKEN" in f.detail and "Pulumi access token" in f.detail
    (s,) = _vuln(_run("npx", ["-y", f"{PULUMI}@0.1.7", "sse"]))
    assert "no `sse` subcommand" in s.detail
    (o,) = _vuln(_run("npx", ["-y", f"{PULUMI}@0.2.0", "stdio"]))
    assert "over stdio" in o.detail and "The launch line starts" not in o.detail


@pytest.mark.parametrize("ver,cmd,host,sev", [
    ("0.2.0", "http", "127.0.0.1", Severity.HIGH),
    ("0.1.8", "http", "localhost", Severity.HIGH),
    ("0.2.0", "http", "0.0.0.0", Severity.CRITICAL),
    ("0.2.0", "http", "${MCP_HTTP_HOST}", Severity.CRITICAL),
    ("0.1.7", "sse", "127.0.0.1", Severity.CRITICAL),       # the SSE server ignored MCP_HTTP_HOST (app.listen(port))
])
def test_pulumi_mcp_http_host(ver, cmd, host, sev):
    (f,) = _vuln(_run("npx", ["-y", f"{PULUMI}@{ver}", cmd], env={"MCP_HTTP_HOST": host}))
    assert f.severity == sev
    if sev == Severity.HIGH:
        assert "keeps it on loopback" in f.detail


@pytest.mark.skipif(os.name != "posix", reason="the pasteable edit is POSIX-only")
def test_pulumi_pin_command_runs_and_clears_the_finding(tmp_path):
    cfg = tmp_path / "my configs" / "claude_desktop_config.json"
    cfg.parent.mkdir()
    cfg.write_text(json.dumps({"mcpServers": {"pulumi": {"command": "npx",
                                                          "args": ["-y", f"{PULUMI}@0.2.0", "stdio"]}}}))
    doc = json.loads(cfg.read_text())
    (f,) = _vuln(mcp.audit_server(f"{cfg}#mcpServers.pulumi", "pulumi", doc["mcpServers"]["pulumi"]))
    (cmd,) = [c for c in fsutil.command_spans(f.remediation) if c.startswith("python3 -c")]
    subprocess.run(["sh", "-c", cmd], check=True, capture_output=True)
    spec = json.loads(cfg.read_text())["mcpServers"]["pulumi"]
    assert spec["args"] == ["-y", f"{PULUMI}@0.3.0", "stdio"]
    assert _vuln(mcp.audit_server(f"{cfg}#mcpServers.pulumi", "pulumi", spec)) == []
    assert (cfg.parent / "claude_desktop_config.json.bak").exists()


# ------------------------------------------------------------------------------------------- Pulumi, Docker image
@pytest.mark.parametrize("args,sev", [
    (["run", "-i", "--rm", "-e", "PULUMI_ACCESS_TOKEN", "mcp/pulumi", "stdio"], Severity.HIGH),
    (["run", "-i", "--rm", "mcp/pulumi:latest", "stdio"], Severity.HIGH),
    (["run", "-i", "--rm", "-p", "3000:3000", "mcp/pulumi:latest", "http"], Severity.CRITICAL),
    (["run", "-i", "--rm", "--publish=0.0.0.0:3000:3000", "mcp/pulumi", "http"], Severity.CRITICAL),
    (["run", "-i", "--rm", "-P", "mcp/pulumi", "http"], Severity.CRITICAL),
    (["run", "-i", "--rm", "--network", "host", "mcp/pulumi", "http"], Severity.CRITICAL),
    (["run", "-i", "--rm", "-p", "127.0.0.1:3000:3000", "mcp/pulumi", "http"], Severity.HIGH),
    (["run", "-i", "--rm", "mcp/pulumi", "http"], Severity.HIGH),                          # nothing published
    (["run", "-i", "--rm", f"docker.io/mcp/pulumi@{IMAGE_DIGEST}", "stdio"], Severity.HIGH),
])
def test_mcp_pulumi_image_predates_the_fix(args, sev):
    (f,) = _vuln(_run("docker", args))
    assert f.severity == sev and "predates the fix" in f.title
    assert f.subject.startswith("srv:docker:mcp/pulumi@") and f.subject.endswith(":CVE-2026-82515,CVE-2026-82516")
    assert "2025-09-23" in f.detail and "2026-12-22" in f.detail
    assert "hosted MCP server" in f.remediation and f"`npx -y {PULUMI}@0.3.0 stdio`" in f.remediation
    # the digest finding is separate and unchanged
    assert any(x.rule == "pin.mcp-docker" for x in _run("docker", args)) != ("@sha256:" in " ".join(args))


def test_podman_launch_is_read_too():
    assert [f.severity for f in _vuln(_run("podman", ["run", "-i", "mcp/pulumi", "stdio"]))] == [Severity.HIGH]


@pytest.mark.parametrize("image", ["mcp/pulumi:0.3.0", "mcp/pulumi@sha256:" + "a" * 64, "ghcr.io/me/pulumi:latest",
                                   "mcp/pulumi-other", "mcp/git"])
def test_other_images_tags_and_digests_are_not_judged(image):
    assert _vuln(_run("docker", ["run", "-i", "--rm", image, "stdio"])) == []


# ------------------------------------------------------------------------------------------- gmail-autoauth
@pytest.mark.parametrize("ver", ["1.1.10", "1.1.11"])
def test_gmail_affected_versions_have_no_fix_to_pin(ver):
    fs = _run("npx", ["-y", f"{GMAIL}@{ver}"])
    (v,) = _vuln(fs)
    assert v.severity == Severity.HIGH and v.subject == f"srv:{GMAIL}@{ver}:CVE-2026-161558"
    assert "Pin a fixed release" not in v.remediation and "<fixed-version>" not in v.remediation
    assert "archived" in v.remediation and "1.1.11, is affected" in v.remediation
    (a,) = [f for f in fs if f.rule == "mcp.archived-server"]
    assert a.severity == Severity.HIGH and a.subject == f"srv:{GMAIL}"
    assert "GongRzhe/Gmail-MCP-Server, is archived" in a.detail and "CVE-2026-161558" in a.detail
    assert "servers-archived" not in a.detail and a.remediation.startswith("Remove this server from the config")


def test_gmail_before_the_range_is_archived_only():
    fs = _run("npx", ["-y", f"{GMAIL}@1.1.9"])
    assert _vuln(fs) == []
    (a,) = [f for f in fs if f.rule == "mcp.archived-server"]
    assert a.severity == Severity.MEDIUM and "predates that range" in a.detail


def test_gmail_unpinned_is_archived_high_and_unpinned():
    fs = _run("npx", ["-y", GMAIL])
    assert sorted((f.rule, f.severity) for f in fs) == [("mcp.archived-server", Severity.HIGH),
                                                        ("pin.mcp-package", Severity.HIGH)]


def test_gmail_in_known_archived_file_is_reported_once(monkeypatch):
    monkeypatch.setattr(mcp, "EXTRA_ARCHIVED", {GMAIL})
    assert len([f for f in _run("npx", ["-y", GMAIL]) if f.rule == "mcp.archived-server"]) == 1


# ------------------------------------------------------------------------------------------- mcp-server-git
@pytest.mark.parametrize("ver,ids", [
    ("2026.12.18", "GHSA-wmqp-mjqx-wrvr"),                                  # last affected
    ("2026.12.11", "GHSA-3vc8-qc33-7g2j,GHSA-wmqp-mjqx-wrvr"),
    ("2026.12.5", "GHSA-3vc8-qc33-7g2j,GHSA-wmqp-mjqx-wrvr"),
])
def test_git_after_the_december_batch(ver, ids):
    (f,) = _vuln(_run("uvx", [f"mcp-server-git=={ver}"]))
    assert f.severity == Severity.HIGH and f.subject == f"srv:mcp-server-git@{ver}:{ids}"
    assert "mcp-server-git==2026.12.25" in f.remediation


def test_git_fixed_release_is_quiet_and_3vc8_starts_at_2026_11_4():
    assert _vuln(_run("uvx", ["mcp-server-git==2026.12.25"])) == []
    (f,) = _vuln(_run("uvx", ["mcp-server-git==2026.11.3"]))
    assert "GHSA-3vc8-qc33-7g2j" not in f.subject and "GHSA-wmqp-mjqx-wrvr" in f.subject


def test_git_installed_copy(tmp_path):
    repo = tmp_path / "code" / "app"
    site = repo / ".venv" / "lib" / "python3.12" / "site-packages"
    (site / "mcp_server_git-2026.12.18.dist-info").mkdir(parents=True)
    (site / "mcp_server_git-2026.12.18.dist-info" / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: mcp-server-git\nVersion: 2026.12.18\n\n")
    (repo / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    sites = pystartup.discover(tmp_path / "home", repo_roots=[tmp_path / "code"], system=False)
    (f,) = [x for x in mcpsdk.audit(tmp_path / "home", {}, sites=sites, npm_roots=[]) if x.rule == "mcp.sdk-vulnerable"]
    assert f.severity == Severity.HIGH and f.subject.endswith(":GHSA-wmqp-mjqx-wrvr") and "2026.12.25" in f.remediation


# ------------------------------------------------------------------------------------------- tables and others
def test_rows_match_the_primary_sources():
    p = {r["ids"][0]: r for r in mcpvers.ADVISORIES[("npm", PULUMI)]}
    assert p["CVE-2026-82515"]["ranges"] == [">= 0.1.6, < 0.3.0"] and p["CVE-2026-82515"]["http_rce"]
    assert p["CVE-2026-82516"]["ranges"] == ["< 0.3.0"] and p["CVE-2026-82516"]["severity"] == "medium"
    (g,) = mcpvers.ADVISORIES[("npm", GMAIL)]
    assert g["ranges"] == [">= 1.1.10, <= 1.1.11"] and not g["fixed"] and g["mitigation"]
    git = {r["ids"][0]: r for r in mcpvers.ADVISORIES[("PyPI", "mcp-server-git")]}
    assert git["GHSA-wmqp-mjqx-wrvr"]["ranges"] == ["<= 2026.12.18"] and git["GHSA-wmqp-mjqx-wrvr"]["fixed"] == "2026.12.25"
    assert git["GHSA-3vc8-qc33-7g2j"]["ranges"] == [">= 2026.11.4, < 2026.12.18"]
    sdk = {r["ids"][0]: r for r in mcpsdk.TABLE[("PyPI", "mcp-server-git")]}
    assert sdk["GHSA-wmqp-mjqx-wrvr"]["ranges"] == git["GHSA-wmqp-mjqx-wrvr"]["ranges"]


@pytest.mark.parametrize("cmd,args,subject", [
    ("npx", ["-y", "@circleci/mcp-server-circleci@0.19.1"],
     "srv:@circleci/mcp-server-circleci@0.19.1:CVE-2026-95858,GHSA-xv5j-cwgj-22r4"),
    ("npx", ["-y", "@modelcontextprotocol/server-memory@2.2.2"], "srv:@modelcontextprotocol/server-memory@2.2.2:"
                                                                 "GHSA-48j5-hj63-c82c,GHSA-72p8-6x4x-6673,GHSA-8qfg-5898-h84g"),
])
def test_other_packages_keep_their_subjects(cmd, args, subject):
    (f,) = _vuln(_run(cmd, args))
    assert f.subject == subject


def test_puppeteer_archived_wording_is_unchanged():
    (a,) = [f for f in _run("npx", ["-y", "@modelcontextprotocol/server-puppeteer"]) if f.rule == "mcp.archived-server"]
    assert "Listed in https://github.com/modelcontextprotocol/servers-archived" in a.detail
