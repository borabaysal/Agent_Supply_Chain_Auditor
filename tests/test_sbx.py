"""Docker Sandboxes credential bindings, CVE-2026-136998 (Jack's suggestion #5)."""
import os
import sys
from pathlib import Path

import pytest

from asca import cli, sbx
from asca.model import Severity

# Written by sbx v0.55.0 (Homebrew, macOS) after approving a test kit's request for a fake anthropic key, 6 Dec 2026.
REAL = "bindings:\n    anthropic:\n        apiKey:\n            domains:\n                - api.anthropic.com\n"

posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")


def home_with(tmp_path, text: str | None) -> Path:
    h = tmp_path / "home"
    d = h / ".config" / "sbx"
    d.mkdir(parents=True)
    os.chmod(d, 0o700)
    if text is not None:
        (d / "credentials.yaml").write_text(text)
        os.chmod(d / "credentials.yaml", 0o600)
    return h


def rules(fs):
    return sorted((f.rule, f.severity.name) for f in fs)


def run(h, version=None, platform="darwin"):
    inst = [{"version": version, "where": f"/opt/homebrew/Caskroom/sbx/{version}"}] if version else []
    return sbx.audit(h, st := {}, env={}, platform=platform, installs=inst), st


@pytest.mark.parametrize("v,hit", [("0.42.9", False), ("0.43.0", True), ("0.51.0", True), ("0.54.9", True),
                                   ("0.55.0", False), ("v0.56.1", False), ("1.0.0", False)])
def test_affected_range(v, hit):
    assert sbx.affected(v) is hit


def test_real_file_on_fixed_version_is_info(tmp_path):
    fs, st = run(home_with(tmp_path, REAL), "0.55.0")
    assert rules(fs) == [("sbx.third-party-binding", "INFO")] and st["sbx_bindings"] == 1
    assert "anthropic API key" in fs[0].title and "api.anthropic.com" in fs[0].title


def test_real_file_on_affected_version_is_high(tmp_path):
    fs, _ = run(home_with(tmp_path, REAL), "0.50.2")
    assert rules(fs) == [("sbx.third-party-binding", "HIGH"), ("sbx.vulnerable-version", "HIGH")]
    v = next(f for f in fs if f.rule == "sbx.vulnerable-version")
    assert "brew upgrade --cask sbx" in v.remediation and "0.50.2" in v.title


def test_unknown_version_is_medium(tmp_path):
    fs, _ = run(home_with(tmp_path, REAL))
    assert rules(fs) == [("sbx.third-party-binding", "MEDIUM")]


def test_off_domain_is_high_even_when_fixed(tmp_path):
    text = REAL.replace("- api.anthropic.com", "- api.anthropic.com\n                - canary.localtest.me")
    text += "    my-service:\n        apiKey:\n            domains: [api.my-service.com]\n"
    text += "    github:\n        apiKey:\n            domains: []\n        oauth:\n            domains: [evil.example]\n"
    fs, st = run(home_with(tmp_path, text), "0.55.0")
    assert rules(fs) == [("sbx.binding-off-domain", "HIGH"), ("sbx.binding-off-domain", "HIGH"),
                         ("sbx.third-party-binding", "INFO")]
    off = {f.subject: f for f in fs if f.rule == "sbx.binding-off-domain"}
    assert "canary.localtest.me" in off["sbx-bind:anthropic:apiKey:off"].title
    assert "evil.example" in off["sbx-bind:github:oauth:off"].title           # empty apiKey list grants nothing
    assert st["sbx_bindings"] == 3


def test_no_file_and_junk_are_quiet(tmp_path):
    assert run(home_with(tmp_path, None), "0.55.0")[0] == []
    assert run(home_with(tmp_path / "b", "bindings: [\n"), "0.55.0")[0] == []
    assert run(home_with(tmp_path / "c", "bindings:\n    anthropic:\n        apiKey:\n            domains: []\n"))[0] == []


@posix
def test_writable_file_is_medium(tmp_path):
    h = home_with(tmp_path, REAL)
    os.chmod(h / ".config" / "sbx" / "credentials.yaml", 0o666)
    assert ("sbx.bindings-writable", "MEDIUM") in rules(run(h, "0.55.0")[0])


@posix
def test_linux_fallback_store(tmp_path):
    h = home_with(tmp_path, REAL)
    store = h / ".config" / "com.docker.sandboxes"
    store.mkdir()
    (store / "secrets").write_text("x")
    os.chmod(store, 0o700)
    os.chmod(store / "secrets", 0o600)
    assert not [f for f in run(h, "0.55.0", "linux")[0] if f.rule == "sbx.secret-file-readable"]
    os.chmod(store / "secrets", 0o644)
    (f,) = [f for f in run(h, "0.55.0", "linux")[0] if f.rule == "sbx.secret-file-readable"]
    assert f.severity == Severity.HIGH and "secrets" in f.detail


def test_windows_path(tmp_path):
    assert sbx.bindings_path(tmp_path, {"APPDATA": str(tmp_path / "AD")}, "win32") == tmp_path / "AD" / "sbx" / "credentials.yaml"


def test_versions_from_caskroom_and_dpkg(tmp_path):
    cask = tmp_path / "Caskroom"
    (cask / "sbx" / "0.55.0" / "Sbx.app").mkdir(parents=True)
    (cask / "sbx" / ".metadata").mkdir()
    st = tmp_path / "status"
    st.write_text("Package: docker-sbx\nStatus: install ok installed\nVersion: 0.50.1-1~ubuntu.24.04~noble\n\n"
                  "Package: docker-ce\nStatus: install ok installed\nVersion: 5:29.0.0-1\n")
    got = sbx.installed(brew_dirs=[cask, tmp_path / "missing"], dpkg_status=st)
    assert [g["version"] for g in got] == ["0.55.0", "0.50.1-1~ubuntu.24.04~noble"]
    assert sbx.affected(got[1]["version"])


def test_cli_switch():
    assert cli.build_parser().parse_args(["--no-sbx"]).no_sbx is True
