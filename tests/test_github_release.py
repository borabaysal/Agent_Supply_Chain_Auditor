"""GitHub releases: every tag gets one, made by the release workflow from docs/releases/<tag>.md."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

import asca

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import release_check  # noqa: E402
import release_notes  # noqa: E402

WF = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")


def _job(name: str) -> str:
    m = re.search(rf"(?ms)^  {name}:\n(.*?)(?=^  [a-z][\w-]*:\n|\Z)", WF)
    assert m, name
    return m.group(1)


def test_every_notes_file_makes_a_release_body():
    files = sorted((ROOT / "docs" / "releases").glob("v*.md"))
    assert len(files) >= 15
    for f in files:
        b = release_notes.body(f.stem)
        assert b.strip() and not b.startswith("#"), f.name


def test_current_version_has_notes():
    assert release_notes.body(f"v{asca.__version__}")


def test_missing_or_misheaded_notes_stop_the_release(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(release_notes, "REPO", tmp_path)
    (tmp_path / "docs" / "releases").mkdir(parents=True)
    with pytest.raises(ValueError, match="no release notes"):
        release_notes.body("v9.9.9")
    (tmp_path / "docs" / "releases" / "v9.9.9.md").write_text("# v9.9.9\n\ntext\n")
    with pytest.raises(ValueError, match="must start with"):
        release_notes.body("v9.9.9")
    (tmp_path / "docs" / "releases" / "v9.9.9.md").write_text("# asca v9.9.9\n\n")
    with pytest.raises(ValueError, match="no text"):
        release_notes.body("v9.9.9")
    monkeypatch.setattr(release_check, "versions", lambda: ("9.9.9", "9.9.9"))
    assert release_check.main(["v9.9.9"]) == 1
    assert "no text" in capsys.readouterr().out


def test_release_notes_cli():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "release_notes.py"), f"v{asca.__version__}"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and not r.stdout.startswith("#") and len(r.stdout) > 100
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "release_notes.py"), "v0.0.0"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 1 and "no release notes" in r.stderr


def test_workflow_creates_the_github_release_after_pypi():
    job = _job("github-release")
    assert "needs: pypi" in job
    assert "contents: write" in job and "id-token" not in job
    assert "scripts/release_notes.py" in job and '--title "asca $TAG"' in job and "--verify-tag" in job
    assert '--latest="$latest"' in job and "--sort=-v:refname" in job      # only the highest version is Latest
    assert "persist-credentials: false" in job


def test_only_the_release_job_can_write_to_the_repo():
    assert re.search(r"(?m)^permissions:\n  contents: read$", WF)
    assert WF.count("contents: write") == 1


def test_workflow_actions_are_pinned_to_commits():
    uses = re.findall(r"uses: (\S+)", WF)
    assert uses and all(re.search(r"@[0-9a-f]{40}$", u) for u in uses), uses
