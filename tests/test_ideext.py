"""Unpatched AI coding extensions in VS Code-family editors (Jack's suggestion #3: Bito)."""
import json
import os
import sys
from pathlib import Path

import pytest

from asca import cli, ideext
from asca.model import Severity

posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")


def ext(root: Path, folder: str, publisher="Bito", name="Bito", version=None):
    d = root / folder
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"publisher": publisher, "name": name,
                                                "version": version or folder.rsplit("-", 1)[1]}))
    return d


def vulns(fs):
    return sorted((f.severity.name, f.title.split(":")[0]) for f in fs if f.rule == "ide.extension-vulnerable")


@pytest.mark.parametrize("v,sev", [("1.6.8", "HIGH"), ("1.6.9", "HIGH"), ("1.7.0", "HIGH"), ("1.7.1", "MEDIUM"),
                                   ("1.6.7", None), ("1.7.2", None)])
def test_bito_versions(tmp_path, v, sev):
    ext(tmp_path / ".vscode" / "extensions", f"bito.bito-{v}")
    got = vulns(ideext.audit(tmp_path, st := {}))
    assert got == ([(sev, f"bito.bito {v} in vscode")] if sev else [])
    assert st["ide_advisory_extensions"] == 1


def test_cursor_and_advice(tmp_path):
    ext(tmp_path / ".cursor" / "extensions", "bito.bito-1.7.0-universal", version="1.7.0")
    (f,) = [f for f in ideext.audit(tmp_path) if f.rule == "ide.extension-vulnerable"]
    assert "in cursor" in f.title and "akamai.com" in f.detail
    assert "Bito support" in f.remediation and "git hooks" in f.remediation and "shell start-up" in f.remediation


def test_extensions_json_decides_current(tmp_path):
    root = tmp_path / ".vscode" / "extensions"
    ext(root, "bito.bito-1.7.0")
    ext(root, "bito.bito-1.7.3")                  # updated; the old folder is left behind
    (root / "extensions.json").write_text(json.dumps([{"identifier": {"id": "bito.bito"}, "version": "1.7.3",
                                                       "relativeLocation": "bito.bito-1.7.3"}]))
    assert vulns(ideext.audit(tmp_path)) == []


def test_obsolete_list_when_no_manifest(tmp_path):
    root = tmp_path / ".vscode" / "extensions"
    ext(root, "bito.bito-1.7.0")
    (root / ".obsolete").write_text(json.dumps({"bito.bito-1.7.0": True}))
    assert vulns(ideext.audit(tmp_path)) == []


def test_lookalike_publisher_ignored(tmp_path):
    ext(tmp_path / ".vscode" / "extensions", "bito.bito-1.7.0", publisher="NotBito")
    assert vulns(ideext.audit(tmp_path)) == []


@posix
def test_token_files_permissions(tmp_path):
    prof = tmp_path / ".bito" / "profile"
    prof.mkdir(parents=True)
    (prof / "profiles.json").write_text("{}")
    wm = tmp_path / ".bitowingman"
    wm.mkdir()
    (wm / "env").write_text("x")
    for p in (prof / "profiles.json", wm / "env"):
        os.chmod(p, 0o600)
    assert [f for f in ideext.audit(tmp_path) if f.rule == "ide.extension-token-readable"] == []
    os.chmod(prof / "profiles.json", 0o644)
    (f,) = [f for f in ideext.audit(tmp_path) if f.rule == "ide.extension-token-readable"]
    assert f.severity == Severity.MEDIUM and "profiles.json (0o644)" in f.detail and "env" not in f.detail


def test_cli_switch():
    assert cli.build_parser().parse_args(["--no-ide-extensions"]).no_ide_extensions is True
