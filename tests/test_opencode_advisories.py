"""OpenCode's GHSA-6rrh-crf8-pfvx in the bundled agent-version table.

Expected row is the vendor's repository advisory
(api.github.com/repos/anomalyco/opencode/security-advisories/GHSA-6rrh-crf8-pfvx, read 30 Dec 2026; the global
advisory database returns 404 for it): CVE-2026-154438, high, `@opencode/cli` ">= 2.0.0, < 2.2.6", patched 2.2.6.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asca import agentvers
from asca.model import Severity

GHSA = "GHSA-6rrh-crf8-pfvx"


def _audit(tmp_path: Path, pkg: str, version: str):
    prefix = tmp_path / "npm prefix"
    pj = prefix / "lib" / "node_modules" / Path(*pkg.split("/")) / "package.json"
    pj.parent.mkdir(parents=True, exist_ok=True)
    pj.write_text(json.dumps({"name": pkg, "version": version}), encoding="utf-8")
    inst = agentvers.installed(tmp_path / "home", env={"NPM_CONFIG_PREFIX": str(prefix)})
    assert [(i["agent"], i["version"]) for i in inst] == [("opencode", version)]
    return agentvers.audit({}, installs=inst)


def test_bundled_row_matches_the_advisory_exactly():
    _, table = agentvers.bundled()
    [r] = [r for r in table["opencode"] if r["id"] == GHSA]
    assert (r["cve"], r["severity"], r["ranges"], r["fixed"]) == ("CVE-2026-154438", "high", [">= 2.0.0, < 2.2.6"],
                                                                   "2.2.6")
    assert r["source"] == "anomalyco/opencode repository advisory"
    assert r["url"] == f"https://github.com/anomalyco/opencode/security/advisories/{GHSA}"


@pytest.mark.parametrize("version", ["2.0.0", "2.1.3", "2.2.5"])
def test_install_in_range_is_flagged(tmp_path, version):
    [f] = _audit(tmp_path, "@opencode/cli", version)
    assert f.rule == "agent.vulnerable-version" and f.severity == Severity.HIGH and GHSA in f.detail
    assert f.title == f"OpenCode {version} is affected by 1 known vulnerability (1 high)"
    assert "Upgrade OpenCode to 2.2.6 or later" in f.remediation and "@opencode/cli@latest" in f.remediation


@pytest.mark.parametrize("version", ["2.2.6", "2.7.0"])
def test_patched_install_is_quiet(tmp_path, version):
    assert _audit(tmp_path, "@opencode/cli", version) == []


def test_1x_install_unchanged(tmp_path):
    """The 2.x row doesn't touch 1.x: opencode-ai 1.18.21 still gets GHSA-632h-h47v-g4x4 and its 1.18.22 fix.
    On Windows and WSL the curated MCP OAuth row (fixed in 1.18.33, those platforms only) also applies, so the
    upgrade target there is 1.18.33; either way it is never the 2.x fix."""
    [f] = _audit(tmp_path, "opencode-ai", "1.18.21")
    assert GHSA not in f.detail and "GHSA-632h-h47v-g4x4" in f.detail
    target = "1.18.33" if agentvers.host_platforms() & {"windows", "wsl"} else "1.18.22"
    assert f"Upgrade OpenCode to {target} or later" in f.remediation and "opencode-ai@latest" in f.remediation
    assert "2.2.6" not in f.remediation
