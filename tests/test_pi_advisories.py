"""Pi's published advisories in the bundled agent-version table, and the old npm name @mariozechner/pi-coding-agent.

Expected rows are the GitHub Advisory Database records (api.github.com/advisories/<id>, read 27 Dec 2026):
GHSA-mqxh-6gq7-558m, GHSA-jfgx-wxx8-mp94, GHSA-r95r-rj6r-c39x, GHSA-7v5m-pr3q-6453. The old name has no patched
version in any of them; npm marks it deprecated in favour of @earendil-works/pi-coding-agent (last release 0.73.1).
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from asca import agentvers, discovery, fsutil
from asca.model import Severity

NEW, OLD = "@earendil-works/pi-coding-agent", "@mariozechner/pi-coding-agent"

# (id, cve, severity, ranges, fixed), exactly as published per package
EXPECTED = {
    "pi": [
        ("GHSA-7v5m-pr3q-6453", "CVE-2026-54326", "low", [">= 0.74.0, < 0.78.1"], "0.78.1"),
        ("GHSA-jfgx-wxx8-mp94", "CVE-2026-54328", "high", [">= 0.74.0, < 0.78.1"], "0.78.1"),
        ("GHSA-mqxh-6gq7-558m", "CVE-2026-54325", "medium", ["< 0.79.0"], "0.79.0"),
        ("GHSA-r95r-rj6r-c39x", "CVE-2026-54327", "low", [">= 0.74.0, < 0.78.1"], "0.78.1"),
    ],
    "pi-mariozechner": [   # GHSA-mqxh-6gq7-558m lists only the new name
        ("GHSA-7v5m-pr3q-6453", "CVE-2026-54326", "low", [">= 0.27.5, <= 0.73.1"], ""),
        ("GHSA-jfgx-wxx8-mp94", "CVE-2026-54328", "high", [">= 0.50.0, <= 0.73.1"], ""),
        ("GHSA-r95r-rj6r-c39x", "CVE-2026-54327", "low", [">= 0.28.0, <= 0.73.1"], ""),
    ],
}


def _plant(prefix: Path, pkg: str, version: str) -> Path:
    pj = prefix / "lib" / "node_modules" / Path(*pkg.split("/")) / "package.json"
    pj.parent.mkdir(parents=True, exist_ok=True)
    pj.write_text(json.dumps({"name": pkg, "version": version}), encoding="utf-8")
    return pj


def _audit(tmp_path: Path, *plants: tuple[str, str]):
    prefix = tmp_path / "npm prefix"
    for pkg, ver in plants:
        _plant(prefix, pkg, ver)
    inst = agentvers.installed(tmp_path / "home", env={"NPM_CONFIG_PREFIX": str(prefix)})
    return inst, agentvers.audit({}, installs=inst)


def _ids(f) -> list[str]:
    return sorted(x for x in f.detail.replace(";", " ").split() if x.startswith("GHSA-"))


def test_bundled_rows_match_the_advisories_exactly():
    _, table = agentvers.bundled()
    for key, want in EXPECTED.items():
        got = [(r["id"], r["cve"], r["severity"], r["ranges"], r["fixed"]) for r in table[key]]
        assert got == want, key
        assert all(r["url"] == f"https://github.com/advisories/{r['id']}" for r in table[key])
    assert agentvers.AGENTS["pi-mariozechner"]["npm"] == OLD and agentvers.AGENTS["pi"]["npm"] == NEW


@pytest.mark.parametrize("version,ids,worst", [
    ("0.74.0", ["GHSA-7v5m-pr3q-6453", "GHSA-jfgx-wxx8-mp94", "GHSA-mqxh-6gq7-558m", "GHSA-r95r-rj6r-c39x"], "high"),
    ("0.78.0", ["GHSA-7v5m-pr3q-6453", "GHSA-jfgx-wxx8-mp94", "GHSA-mqxh-6gq7-558m", "GHSA-r95r-rj6r-c39x"], "high"),
    ("0.78.1", ["GHSA-mqxh-6gq7-558m"], "medium"),
    ("0.79.0", [], None),
    ("1.12.0", [], None),
])
def test_new_name_install(tmp_path, version, ids, worst):
    inst, out = _audit(tmp_path, (NEW, version))
    assert [(i["agent"], i["version"]) for i in inst] == [("pi", version)]
    if not ids:
        assert out == []
        return
    [f] = out
    assert f.rule == "agent.vulnerable-version" and _ids(f) == ids and f.severity == Severity[worst.upper()]
    assert f.title.startswith(f"Pi {version} is affected by {len(ids)} known")
    assert "0.79.0 or later" in f.remediation and f"{NEW}@latest" in f.remediation


@pytest.mark.parametrize("version,ids,worst", [
    ("0.73.1", ["GHSA-7v5m-pr3q-6453", "GHSA-jfgx-wxx8-mp94", "GHSA-r95r-rj6r-c39x"], "high"),
    ("0.50.0", ["GHSA-7v5m-pr3q-6453", "GHSA-jfgx-wxx8-mp94", "GHSA-r95r-rj6r-c39x"], "high"),
    ("0.49.9", ["GHSA-7v5m-pr3q-6453", "GHSA-r95r-rj6r-c39x"], "low"),
    ("0.28.0", ["GHSA-7v5m-pr3q-6453", "GHSA-r95r-rj6r-c39x"], "low"),
    ("0.27.9", ["GHSA-7v5m-pr3q-6453"], "low"),
    ("0.27.5", ["GHSA-7v5m-pr3q-6453"], "low"),
    ("0.27.4", [], None),
    ("0.6.2", [], None),
])
def test_old_name_install(tmp_path, version, ids, worst):
    inst, out = _audit(tmp_path, (OLD, version))
    assert [(i["agent"], i["version"]) for i in inst] == [("pi-mariozechner", version)]
    assert Path(inst[0]["where"]).parts[-4:] == ("node_modules", "@mariozechner", "pi-coding-agent", "package.json")
    if not ids:
        assert out == []
        return
    [f] = out
    assert _ids(f) == ids and f.severity == Severity[worst.upper()]
    assert f.title.startswith(f"Pi (@mariozechner/pi-coding-agent) {version} is affected by {len(ids)} known")
    assert f.subject.startswith(f"pi-mariozechner@{version}:")
    # no patched release under the old name: the fix is moving to the new one at the newest fix across its rows
    assert "has no fixed release" in f.remediation and "deprecated" in f.remediation
    assert f"Move to {NEW} 0.79.0 or later" in f.remediation
    assert "No fixed version is listed" not in f.remediation and "Upgrade" not in f.remediation
    [cmd] = [c for c in fsutil.command_spans(f.remediation) if c.startswith("npm ")]
    assert cmd.startswith(f"npm uninstall -g --prefix ") and cmd.endswith(f"&& npm install -g --prefix "
                                                                         f"{fsutil.shq(tmp_path / 'npm prefix')} {NEW}@latest")


def test_agent_list_names_both_packages(tmp_path):
    inst, _ = _audit(tmp_path, (OLD, "0.73.1"), (NEW, "1.12.0"))
    rows = discovery.collect(tmp_path / "home", installs=inst, app_dirs=[])
    assert sorted(r["name"] for r in rows) == ["Pi", "Pi (@mariozechner/pi-coding-agent)"]


def test_old_copy_next_to_a_new_install_says_remove_it(tmp_path):
    inst, out = _audit(tmp_path, (OLD, "0.73.1"), (NEW, "1.12.0"))
    [f] = out                                   # 1.12.0 is fixed: only the old copy is reported
    assert f.subject.startswith("pi-mariozechner@0.73.1:")
    assert f"{NEW} 1.12.0 is also installed at" in f.remediation and "which -a pi" in f.remediation
    cmds = [c for c in fsutil.command_spans(f.remediation) if c.startswith("npm ")]
    assert cmds == [f"npm uninstall -g --prefix {fsutil.shq(tmp_path / 'npm prefix')} {OLD}"]


def test_fingerprints_of_other_agents_unchanged(tmp_path):
    inst, out = _audit(tmp_path, ("@openai/codex", "0.23.0"))
    assert [f.subject.split(":")[0] for f in out] == ["codex@0.23.0"]
    assert "Upgrade Codex CLI" in out[0].remediation


def test_online_queries_the_old_name(tmp_path):
    seen = []
    agentvers.online("pi-mariozechner", "0.73.1",
                     osv=lambda eco, name, v, t: seen.append(("osv", name)) or [],
                     ghsa=lambda eco, name, v, t: seen.append(("ghsa", name)) or [],
                     repo=lambda r, pkgs, v, t: seen.append(("repo", r, tuple(sorted(pkgs)))) or [])
    assert seen == [("osv", OLD), ("ghsa", OLD), ("repo", "earendil-works/pi", (OLD,))]


@pytest.mark.skipif(os.name != "posix", reason="runs the fix with sh and a stand-in npm")
def test_move_command_runs(tmp_path):
    _, [f] = _audit(tmp_path, (OLD, "0.60.0"))
    [cmd] = [c for c in fsutil.command_spans(f.remediation) if c.startswith("npm ")]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "npm.log"
    npm = bin_dir / "npm"
    npm.write_text(f'#!/bin/sh\nprintf "%s|" "$@" >> "{log}"\necho >> "{log}"\n', encoding="utf-8")
    npm.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
    subprocess.run(["sh", "-c", cmd], check=True, env=env)
    prefix = str(tmp_path / "npm prefix")
    assert log.read_text().splitlines() == [f"uninstall|-g|--prefix|{prefix}|{OLD}|",
                                            f"install|-g|--prefix|{prefix}|{NEW}@latest|"]
