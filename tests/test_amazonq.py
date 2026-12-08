"""ide.amazonq-runtime-vulnerable: Amazon Q's downloaded language-server runtime vs AWS bulletin 2026-206."""
import json
from pathlib import Path

import pytest

from asca import amazonq, ideext
from asca.model import Severity

LS = Path(".cache/aws/toolkits/language-servers")


def runtime(home: Path, folder: str, embedded: str | None, product="AmazonQ", pad=0, cache=LS):
    d = home / cache / product / folder
    rel = ("servers", "aws-lsp-codewhisperer.js") if product == "AmazonQ" else ("aws-lsp-codewhisperer.js",)
    f = d.joinpath(*rel)
    f.parent.mkdir(parents=True, exist_ok=True)
    body = b"x" * pad + (b'var v={"agenticChat":"' + embedded.encode() + b'"};' if embedded else b"") + b"y" * 100
    f.write_bytes(body)
    return d


def audit(home, **kw):
    st = {}
    fs = amazonq.audit(home, st, platform=kw.pop("platform", "linux"), env=kw.pop("env", {}), dirs=kw.pop("dirs", []))
    return fs, st


@pytest.mark.parametrize("v,cves", [
    ("1.70.0", ["137931", "137932", "137933", "137934", "137935"]),
    ("1.72.0", ["137931", "137933", "137934", "137935"]),
    ("1.80.9", ["137933", "137934"]),
    ("1.60.0", ["137933", "137934"]),
    ("1.81.0", []), ("1.88.0", []),
])
def test_versions(tmp_path, v, cves):
    runtime(tmp_path, v, v)
    fs, st = audit(tmp_path)
    assert st["amazonq_runtimes"] == 1
    if not cves:
        assert fs == []
        return
    (f,) = fs
    assert f.severity == Severity.HIGH and f.rule == "ide.amazonq-runtime-vulnerable"
    assert f"runtime {v} (VS Code)" in f.title and f"{len(cves)} CVE(s)" in f.title
    assert [c for c in ("137931", "137932", "137933", "137934", "137935") if f"CVE-2026-{c}" in f.detail] == cves
    assert ("bulletin 2026-047" in f.detail) is (v == "1.60.0")


def test_embedded_version_wins_and_mismatch_is_reported(tmp_path):
    runtime(tmp_path, "1.88.0", "1.70.0")
    (f,) = audit(tmp_path)[0]
    assert "runtime 1.70.0" in f.title and "folder is named 1.88.0" in f.detail and "from the embedded" in f.detail


def test_folder_name_when_no_marker(tmp_path):
    runtime(tmp_path, "1.75.0", None)
    (f,) = audit(tmp_path)[0]
    assert "runtime 1.75.0" in f.title and "from the folder name" in f.detail


def test_marker_across_chunk_boundary(tmp_path):
    d = runtime(tmp_path, "1.70.0", "1.70.0", pad=amazonq.CHUNK - 12)
    assert amazonq.embedded_version(d / "servers" / "aws-lsp-codewhisperer.js") == (1, 70, 0)


def test_newest_folder_decides(tmp_path):
    runtime(tmp_path, "1.70.0", "1.70.0")
    runtime(tmp_path, "1.88.0", "1.88.0")
    assert audit(tmp_path)[0] == []
    runtime(tmp_path, "1.79.0", "1.79.0", product="AmazonQ-JetBrains-temp")
    (f,) = audit(tmp_path)[0]
    assert "(JetBrains)" in f.title and Path(f.location).parts[-2:] == ("AmazonQ-JetBrains-temp", "1.79.0")


def test_older_versions_listed(tmp_path):
    runtime(tmp_path, "1.66.0", "1.66.0")
    runtime(tmp_path, "1.76.0", "1.76.0")
    (f,) = audit(tmp_path)[0]
    assert "runtime 1.76.0" in f.title and "Other cached versions: 1.66.0" in f.detail


def test_ignores_non_version_folders_and_symlinks(tmp_path):
    runtime(tmp_path, "1.70.0", "1.70.0")
    (tmp_path / LS / "AmazonQ" / "latest").mkdir()
    (tmp_path / LS / "AmazonQ" / "1.60.0").symlink_to(tmp_path / LS / "AmazonQ" / "1.70.0")
    assert audit(tmp_path)[1]["amazonq_runtimes"] == 1


@pytest.mark.parametrize("platform,env,cache", [
    ("darwin", {}, Path("Library/Caches/aws/toolkits/language-servers")),
    ("darwin", {}, LS),                                              # VS Code Remote server on the same home
    ("win32", {"LOCALAPPDATA": "LAD"}, Path("LAD/aws/toolkits/language-servers")),
])
def test_cache_roots(tmp_path, platform, env, cache):
    env = {k: str(tmp_path / v) for k, v in env.items()}
    runtime(tmp_path, "1.70.0", "1.70.0", cache=cache)
    assert len(audit(tmp_path, platform=platform, env=env)[0]) == 1


def test_windows_without_localappdata_and_xdg_ignored(tmp_path):
    assert amazonq.cache_roots(tmp_path, "win32", {}) == []
    runtime(tmp_path, "1.70.0", "1.70.0", cache=Path("xdg/aws/toolkits/language-servers"))
    assert audit(tmp_path, env={"XDG_CACHE_HOME": str(tmp_path / "xdg")})[0] == []   # the extension ignores it too


def ext(home, name, embedded, current=True):
    root = home / ".vscode" / "extensions"
    d = root / name
    f = d / "resources" / "language-server" / "servers" / "aws-lsp-codewhisperer.js"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(b'x{"agenticChat":"' + embedded.encode() + b'"}y')
    (d / "package.json").write_text(json.dumps({"publisher": "amazonwebservices", "name": "amazon-q-vscode"}))
    names = [e["relativeLocation"] for e in json.loads((root / "extensions.json").read_text())] \
        if (root / "extensions.json").exists() else []
    if current:
        names.append(name)
    (root / "extensions.json").write_text(json.dumps([{"relativeLocation": n} for n in names]))


def test_bundled_fallback(tmp_path):
    ext(tmp_path, "amazonwebservices.amazon-q-vscode-1.90.0", "1.70.0")
    ext(tmp_path, "amazonwebservices.amazon-q-vscode-1.80.0", "1.60.0", current=False)   # left behind
    ext(tmp_path, "amazonwebservices.amazon-q-vscode-2.11.0", "1.87.0")
    fs = audit(tmp_path, dirs=[("vscode", ".vscode/extensions")])[0]
    (f,) = fs
    assert f.severity == Severity.MEDIUM and "1.90.0 (vscode)" in f.title and "fallback runtime 1.70.0" in f.title


def test_runs_with_ide_extension_checks(tmp_path, monkeypatch):
    monkeypatch.setattr(amazonq.sys, "platform", "linux")
    runtime(tmp_path, "1.70.0", "1.70.0")
    st = {}
    fs = ideext.audit(tmp_path, st, dirs=[])
    assert [f.rule for f in fs] == ["ide.amazonq-runtime-vulnerable"] and st["amazonq_runtimes"] == 1

