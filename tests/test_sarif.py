"""feat-sarif-github-action: SARIF 2.1.0 output for the audit and check-repo, plus the composite action."""
import json
import random
import string
from pathlib import Path

import pytest

from asca import checkrepo, cli, sarif
from asca.model import Finding, Severity

REPO = Path(__file__).resolve().parent.parent


def _hostile(root: Path, key: str | None = None) -> Path:
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tfsmonitor = ./run-me.sh\n")
    if key:
        (root / ".env").write_text(f"OPENAI_API_KEY={key}\n")
    return root


def _key() -> str:
    rnd = random.Random(42)
    return "sk-" + "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(48))


def _sarif(capsys, argv) -> tuple[int, dict]:
    rc = cli.run(argv)
    return rc, json.loads(capsys.readouterr().out)


def test_check_repo_sarif_levels_paths_and_no_secret_values(tmp_path, capsys):
    key = _key()
    root = _hostile(tmp_path / "take-home", key)
    rc, doc = _sarif(capsys, ["check-repo", str(root), "--format", "sarif"])
    assert rc == 1 and doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "asca" and run["originalUriBaseIds"]["%SRCROOT%"]["uri"].endswith("/")
    fs = next(r for r in run["results"] if r["ruleId"] == "git.fsmonitor")
    assert fs["level"] == "error"
    assert fs["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": ".git/config", "uriBaseId": "%SRCROOT%"},
                                                      "region": {"startLine": 3}}
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["git.fsmonitor"]["properties"]["security-severity"] == "9.5"
    assert all(run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"] for r in run["results"])
    raw = json.dumps(doc)
    assert key not in raw and key[3:20] not in raw and str(tmp_path) not in raw.replace(root.resolve().as_uri(), "")


def test_check_repo_clean_folder_and_json_alias_unchanged(tmp_path, capsys):
    (tmp_path / "clean").mkdir()
    rc, doc = _sarif(capsys, ["check-repo", str(tmp_path / "clean"), "--format", "sarif"])
    assert rc == 0 and doc["runs"][0]["results"] == [] and doc["runs"][0]["tool"]["driver"]["rules"] == []
    root = _hostile(tmp_path / "h")
    assert cli.run(["check-repo", str(root), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["tool"] == "asca check-repo"


def test_fingerprints_survive_a_different_checkout_folder(tmp_path, capsys):
    a = _hostile(tmp_path / "runner-1" / "work" / "repo")
    b = _hostile(tmp_path / "runner-2" / "elsewhere" / "repo")
    _, da = _sarif(capsys, ["check-repo", str(a), "--format", "sarif"])
    _, db = _sarif(capsys, ["check-repo", str(b), "--format", "sarif"])
    fa = [r["partialFingerprints"]["ascaFingerprint/v1"] for r in da["runs"][0]["results"]]
    fb = [r["partialFingerprints"]["ascaFingerprint/v1"] for r in db["runs"][0]["results"]]
    assert fa and fa == fb
    assert [r["properties"]["asca-fingerprint"] for r in da["runs"][0]["results"]] != \
        [r["properties"]["asca-fingerprint"] for r in db["runs"][0]["results"]]   # the JSON report's one is per-path


def test_severity_mapping_and_baseline_suppressions(tmp_path):
    fs = [Finding(f"x.{s.name.lower()}", "secrets", s, f"t {s.name}", str(tmp_path / "a.py") + ":2") for s in Severity]
    fs.append(Finding("x.accepted", "secrets", Severity.HIGH, "accepted one", str(tmp_path / "b.py"),
                      suppressed=True, suppress_reason="baseline: ours"))
    run = sarif.to_sarif(fs, root=tmp_path)["runs"][0]
    lv = {r["ruleId"]: r["level"] for r in run["results"]}
    assert lv == {"x.critical": "error", "x.high": "error", "x.medium": "warning", "x.low": "note", "x.info": "note",
                  "x.accepted": "error"}
    acc = next(r for r in run["results"] if r["ruleId"] == "x.accepted")
    assert acc["suppressions"] == [{"kind": "external", "status": "accepted", "justification": "baseline: ours"}]
    assert "suppressions" not in next(r for r in run["results"] if r["ruleId"] == "x.high")


@pytest.mark.parametrize("loc,want", [
    ("/r/.git/config:3", ("/r/.git/config", 3, "")),
    ("/r/.vscode/tasks.json#tasks[0]", ("/r/.vscode/tasks.json", None, "tasks[0]")),
    (r"C:\r\.git\config:12", (r"C:\r\.git\config", 12, "")),
    (r"C:\r\x.json", (r"C:\r\x.json", None, "")),
    ("~/.gitconfig", ("~/.gitconfig", None, "")),
])
def test_split_location(loc, want):
    assert sarif.split_location(loc) == want


def test_locations_outside_the_root_and_logical_ones(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    fs = [Finding("a", "x", Severity.LOW, "home cfg", "~/.gitconfig"),
          Finding("b", "x", Severity.LOW, "abs", str(tmp_path / "other" / "f.json") + "#mcpServers.x"),
          Finding("c", "x", Severity.LOW, "nowhere", "Hermes gateway")]
    res = sarif.to_sarif(fs, root=tmp_path / "repo")["runs"][0]["results"]
    assert res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("file://")
    assert res[1]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "mcpServers.x"
    assert res[2]["locations"][0] == {"logicalLocations": [{"fullyQualifiedName": "Hermes gateway", "kind": "element"}]}


def test_audit_format_sarif_with_one_repos_folder(tmp_path, capsys, monkeypatch):
    from asca import fsutil
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    home = tmp_path / "home"
    home.mkdir()
    for k in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(k, str(home))
    code = tmp_path / "code"
    _hostile(code / "app")
    rc, doc = _sarif(capsys, ["--home-only", "--no-hermes", "--repos", str(code), "--format", "sarif",
                              "--output", str(tmp_path / "r.md"), "--no-git-history"])
    assert rc == 1
    fs = next(r for r in doc["runs"][0]["results"] if r["ruleId"] == "git.fsmonitor")
    assert fs["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/.git/config"
    assert (tmp_path / "r.json").is_file()                       # the usual reports are still written


def test_action_yml_passes_inputs_through_env_only():
    text = (REPO / "action.yml").read_text(encoding="utf-8")
    run = text.split("run: |", 1)[1]
    assert "${{" not in run                                      # no expression injection into the script
    for v in ("ASCA_PATH: ${{ inputs.path }}", "ASCA_FAIL_ON: ${{ inputs.fail-on }}", "--format sarif"):
        assert v in text
    sha = (REPO / ".github/workflows/action-selftest.yml").read_text(encoding="utf-8")
    assert "uses: ./" in sha and "upload-sarif" not in sha


def test_readme_action_pin_matches_the_selftest_pin():
    import re
    pin = re.compile(r"uses: borabaysal/Agent_Supply_Chain_Auditor@([0-9a-f]{40})  # (v\d+\.\d+\.\d+)")
    readme = pin.findall((REPO / "README.md").read_text(encoding="utf-8"))
    selftest = pin.findall((REPO / ".github/workflows/action-selftest.yml").read_text(encoding="utf-8"))
    assert len(readme) == 1 and readme == selftest, (readme, selftest)
