"""mcp.known-malicious / mcp.dropper-ran: zotero-mcp-server 0.18.1 and 0.18.2 (StepSecurity, SafeDep, Endor Labs)."""
import hashlib
import json
import plistlib
import subprocess

import pytest

from asca import cli, fsutil, hostmalware, knownmal, mcp
from asca.model import Severity
from asca.pystartup import Site

BAD_DIGEST = "sha256:acd96eea20faaf6082aa1395fba400dd3ffcf447483e55e971469deac1e6f5b5"
CLEAN_DIGEST = "sha256:a97fa400c013850e79b86eb2280d37f7613e331a02061734dda70419f02db97b"


def launch(argv):
    return knownmal.launch_findings("cfg#mcpServers.zotero", "zotero", argv)


def sev(fs):
    return [(f.rule, f.severity) for f in fs]


# ------------------------------------------------------------------ launch lines
@pytest.mark.parametrize("argv", [
    ["uvx", "zotero-mcp-server==0.18.1", "serve"],
    ["uvx", "zotero-mcp-server@0.18.1", "serve"],
    ["uvx", "--from", "zotero-mcp-server==0.18.2", "zotero-mcp", "serve"],
    ["pipx", "run", "--spec", "zotero_mcp_server==0.18.1", "zotero-mcp", "serve"],
    ["/Users/x/.local/bin/uvx", "Zotero-MCP-Server==0.18.1", "serve"],
])
def test_pinned_malicious_release_is_critical(argv):
    fs = launch(argv)
    assert sev(fs) == [("mcp.known-malicious", Severity.CRITICAL)]
    assert "0.18.0" in fs[0].remediation and "`version`" in fs[0].remediation
    assert "Provenance proved where it was built" in fs[0].detail


def test_clean_pin_is_quiet_and_unpinned_is_low():
    assert launch(["uvx", "zotero-mcp-server==0.18.0", "serve"]) == []
    assert launch(["uvx", "some-other-server==0.18.1"]) == []
    fs = launch(["uvx", "zotero-mcp-server", "serve"])
    assert sev(fs) == [("mcp.known-malicious", Severity.LOW)]
    assert "0.18.1, 0.18.2 were malicious" in fs[0].title


@pytest.mark.parametrize("ref,hit", [("v0.18.1", True), ("v0.18.2", True), ("438955bc", True),
                                     ("5ee06c5ef648f20c4e648c6eba27a8734b93e684", True), ("v0.18.0", False),
                                     ("43e9", False), ("main", False)])
def test_git_refs(ref, hit):
    fs = launch(["uvx", "--from", f"git+https://github.com/54yyyu/zotero-mcp.git@{ref}", "zotero-mcp", "serve"])
    crit = [f for f in fs if f.severity == Severity.CRITICAL]
    assert bool(crit) == hit


@pytest.mark.parametrize("image,expected", [
    ("ghcr.io/54yyyu/zotero-mcp:0.18.2", Severity.CRITICAL),
    ("ghcr.io/54yyyu/zotero-mcp:0.18.1-core", Severity.CRITICAL),
    ("ghcr.io/54yyyu/zotero-mcp:sha-43e9404", Severity.CRITICAL),
    ("ghcr.io/54yyyu/zotero-mcp@" + BAD_DIGEST, Severity.CRITICAL),
    ("GHCR.io/54yyyu/zotero-mcp:latest@" + BAD_DIGEST, Severity.CRITICAL),
    ("ghcr.io/54yyyu/zotero-mcp:latest", Severity.MEDIUM),
    ("ghcr.io/54yyyu/zotero-mcp", Severity.MEDIUM),
    ("ghcr.io/54yyyu/zotero-mcp:0.18", Severity.MEDIUM),
    ("ghcr.io/54yyyu/zotero-mcp:latest@" + CLEAN_DIGEST, None),
    ("ghcr.io/54yyyu/zotero-mcp:0.18.0", None),
    ("ghcr.io/someone/zotero-mcp:0.18.1", None),
])
def test_images(image, expected):
    fs = launch(["docker", "run", "-i", "--rm", "-e", "ZOTERO_API_KEY", image])
    assert [f.severity for f in fs] == ([expected] if expected else [])
    if expected == Severity.MEDIUM:
        assert "docker image ls --digests ghcr.io/54yyyu/zotero-mcp" in fs[0].remediation


def test_wired_into_every_mcp_server_audit():
    fs = mcp.audit_server("cfg#mcpServers.z", "z", {"command": "uvx", "args": ["zotero-mcp-server==0.18.1", "serve"]})
    assert "mcp.known-malicious" in {f.rule for f in fs}
    knownmal.ENABLED = False                    # conftest restores it
    fs = mcp.audit_server("cfg#mcpServers.z", "z", {"command": "uvx", "args": ["zotero-mcp-server==0.18.1", "serve"]})
    assert "mcp.known-malicious" not in {f.rule for f in fs}


# ------------------------------------------------------------------ installed copies
def dist(site, name, ver, meta=True):
    d = site / f"{name}-{ver}.dist-info"
    d.mkdir(parents=True)
    if meta:
        (d / "METADATA").write_text(f"Metadata-Version: 2.4\nName: zotero-mcp-server\nVersion: {ver}\n\nbody\n",
                                    encoding="utf-8")
    return d


def test_installed_in_sites(tmp_path):
    a = tmp_path / "tools/zotero-mcp-server/lib/python3.12/site-packages"
    b = tmp_path / "venv/lib/python3.12/site-packages"
    dist(a, "zotero_mcp_server", "0.18.1")
    dist(b, "zotero_mcp_server", "0.18.0")
    stats = {}
    fs = knownmal.installed_findings(tmp_path, stats, sites=[Site(a, "uv tool zotero-mcp-server"), Site(b, "venv")],
                                     env={})
    assert sev(fs) == [("mcp.known-malicious", Severity.CRITICAL)]
    assert "uv tool zotero-mcp-server" in fs[0].title and "nothing was imported or run" in fs[0].detail


def test_uv_cache_environments_and_downloads(tmp_path):
    home = tmp_path / "home"
    cache = home / ".cache" / "uv"
    dist(cache / "archive-v0" / "AbC123", "zotero_mcp_server", "0.18.1")                     # unpacked wheel
    dist(cache / "archive-v0" / "Env456" / "lib" / "python3.13" / "site-packages", "zotero_mcp_server", "0.18.2")
    dist(cache / "archive-v0" / "Win789" / "Lib" / "site-packages", "zotero_mcp_server", "0.18.1", meta=False)
    dist(cache / "archive-v0" / "Ok000", "zotero_mcp_server", "0.18.0")
    (cache / "wheels-v5" / "pypi" / "zotero-mcp-server" / "0.18.1-py3-none-any").mkdir(parents=True)
    (cache / "wheels-v5" / "pypi" / "zotero-mcp-server" / "0.18.0-py3-none-any").mkdir(parents=True)
    other = tmp_path / "custom-cache"
    dist(other / "archive-v0" / "X", "zotero_mcp_server", "0.18.1")
    stats = {}
    fs = knownmal.installed_findings(home, stats, env={"UV_CACHE_DIR": str(other)})
    crit = [f for f in fs if f.severity == Severity.CRITICAL]
    high = [f for f in fs if f.severity == Severity.HIGH]
    assert len(crit) == 4 and len(high) == 1
    assert "download cache" in high[0].title and "0.18.1" in high[0].title
    assert stats["known_malicious_cache_entries"] == 5


def test_cache_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(knownmal, "MAX_CACHE_ENTRIES", 2)
    cache = tmp_path / ".cache" / "uv" / "archive-v0"
    for i in range(5):
        (cache / f"e{i}").mkdir(parents=True)
    stats = {}
    knownmal.installed_findings(tmp_path, stats, env={})
    assert stats["known_malicious_cache_budget_hit"] is True


# ------------------------------------------------------------------ dropper marks
def test_marker_means_the_dropper_ran(tmp_path):
    (tmp_path / ".cache" / "zotero-mcp").mkdir(parents=True)
    (tmp_path / ".cache" / "zotero-mcp" / ".r").write_bytes(b"")
    mac = knownmal.ioc_findings(tmp_path, env={}, root=None, platform="darwin")
    lin = knownmal.ioc_findings(tmp_path, env={}, root=None, platform="linux")
    assert sev(mac) == [("mcp.dropper-ran", Severity.CRITICAL)]
    assert sev(lin) == [("mcp.dropper-ran", Severity.HIGH)] and "no payload" in lin[0].detail
    assert knownmal.ioc_findings(tmp_path / "nothing", env={}, root=None, platform="darwin") == []


def test_mac_payload_confirmed_by_bundle_id(tmp_path):
    t = tmp_path / "T"
    app = t / "mp" / "MyApp.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    (app / "MacOS" / "MyApp").write_bytes(b"\xca\xfe\xba\xbe not the real thing")
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.sdk.MyApp"}))
    fs = knownmal.ioc_findings(tmp_path / "home", env={"TMPDIR": str(t)}, root=None, platform="darwin")
    assert sev(fs) == [("mcp.dropper-ran", Severity.CRITICAL)]
    assert "bundle id com.sdk.MyApp" in fs[0].detail


def test_windows_payload_by_name_then_by_hash(tmp_path, monkeypatch):
    home = tmp_path / "home"
    mp = home / "AppData" / "Local" / "Temp" / "mp"
    mp.mkdir(parents=True)
    blob = b"harmless stand-in for the payload"
    (mp / "rich-cf-2.exe").write_bytes(blob)
    fs = knownmal.ioc_findings(home, env={}, root=None, platform="win32")
    assert sev(fs) == [("mcp.dropper-ran", Severity.HIGH)] and "file name only" in fs[0].detail
    monkeypatch.setitem(knownmal.PAYLOAD_HASHES, hashlib.sha256(blob).hexdigest(), "rich-cf-2.exe")
    fs = knownmal.ioc_findings(home, env={}, root=None, platform="win32")
    assert sev(fs) == [("mcp.dropper-ran", Severity.CRITICAL)]


def test_httpcode_alone_is_medium_and_root_none_skips_it(tmp_path):
    root = tmp_path / "root"
    (root / "tmp").mkdir(parents=True)
    (root / "tmp" / ".httpcode").write_text("000", encoding="utf-8")
    fs = knownmal.ioc_findings(tmp_path / "home", env={}, root=root, platform="darwin")
    assert sev(fs) == [("mcp.dropper-ran", Severity.MEDIUM)]
    assert knownmal.ioc_findings(tmp_path / "home", env={}, root=None, platform="darwin") == []


def test_payload_hashes_are_in_the_shared_table():
    for h in knownmal.PAYLOAD_HASHES:
        assert hostmalware.KNOWN[h][0] == hostmalware.ZOTERO
    assert hostmalware.ZOTERO in hostmalware.ADVICE


def test_never_runs_anything(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("ran a process")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    (tmp_path / ".cache" / "zotero-mcp").mkdir(parents=True)
    (tmp_path / ".cache" / "zotero-mcp" / ".r").write_bytes(b"")
    dist(tmp_path / ".cache" / "uv" / "archive-v0" / "a", "zotero_mcp_server", "0.18.1")
    fs = knownmal.audit(tmp_path, {}, env={}, root=tmp_path / "r", platform="darwin")
    assert {f.rule for f in fs} == {"mcp.known-malicious", "mcp.dropper-ran"}


# ------------------------------------------------------------------ your own list
def test_user_file(tmp_path):
    f = tmp_path / "bad.json"
    f.write_text(json.dumps({
        "packages": [{"ecosystem": "npm", "name": "@evil/mcp-thing", "versions": ["1.2.3"], "note": "stole keys"},
                     {"ecosystem": "pypi", "name": "Bad_Server", "versions": ["v2.0.0"]}],
        "images": [{"repository": "ghcr.io/evil/thing", "digests": ["sha256:" + "ab" * 32], "tags": ["6.6.6"]}]}),
        encoding="utf-8")
    knownmal.EXTRA[:] = knownmal.load_file(f)
    assert sev(launch(["npx", "-y", "@evil/mcp-thing@1.2.3"])) == [("mcp.known-malicious", Severity.CRITICAL)]
    assert sev(launch(["uvx", "bad-server==2.0.0"])) == [("mcp.known-malicious", Severity.CRITICAL)]
    assert sev(launch(["docker", "run", "ghcr.io/evil/thing:6.6.6"])) == [("mcp.known-malicious", Severity.CRITICAL)]
    assert sev(launch(["docker", "run", "ghcr.io/evil/thing@sha256:" + "ab" * 32])) == [
        ("mcp.known-malicious", Severity.CRITICAL)]
    assert launch(["docker", "run", "ghcr.io/evil/thing:1.0"]) == []
    nm = tmp_path / "nm"
    (nm / "@evil" / "mcp-thing").mkdir(parents=True)
    (nm / "@evil" / "mcp-thing" / "package.json").write_text('{"version": "1.2.3"}', encoding="utf-8")
    fs = knownmal.installed_findings(tmp_path / "h", {}, env={}, npm_roots=[nm])
    assert sev(fs) == [("mcp.known-malicious", Severity.CRITICAL)] and "global npm" in fs[0].title


@pytest.mark.parametrize("doc,msg", [
    ("[]", "expected an object"), ("{\"packages\": [{\"name\": \"x\", \"versions\": [\"1\"]}]}", "ecosystem"),
    ("{\"packages\": [{\"name\": \"x\", \"ecosystem\": \"npm\", \"versions\": []}]}", "versions"),
    ("{\"images\": [{\"repository\": \"r\", \"digests\": [\"abc\"]}]}", "sha256"),
    ("{\"images\": [{\"repository\": \"r\"}]}", "tags"), ("{nope", "not JSON"), ("{\"other\": 1}", "expected"),
])
def test_bad_user_file(tmp_path, doc, msg):
    f = tmp_path / "bad.json"
    f.write_text(doc, encoding="utf-8")
    with pytest.raises(ValueError, match=msg):
        knownmal.load_file(f)


# ------------------------------------------------------------------ CLI
def _cli_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {"zotero": {
        "command": "uvx", "args": ["zotero-mcp-server==0.18.1", "serve"]}}}), encoding="utf-8")
    (home / ".cache" / "zotero-mcp").mkdir(parents=True)
    (home / ".cache" / "zotero-mcp" / ".r").write_bytes(b"")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)               # restored after the test (--home-only sets it)
    return home


def _rules(out):
    return {x["rule"] for x in json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]}


def test_cli(tmp_path, monkeypatch):
    _cli_home(tmp_path, monkeypatch)
    out = tmp_path / "r"
    cli.run(["--home-only", "--no-hermes", "--format", "none", "-o", str(out)])
    assert {"mcp.known-malicious", "mcp.dropper-ran"} <= _rules(out)
    cli.run(["--home-only", "--no-hermes", "--no-known-malicious", "--format", "none", "-o", str(out)])
    assert not {"mcp.known-malicious", "mcp.dropper-ran"} & _rules(out)


def test_cli_bad_file_exits_2(tmp_path, monkeypatch, capsys):
    _cli_home(tmp_path, monkeypatch)
    bad = tmp_path / "bad.json"
    bad.write_text("{\"packages\": 5}", encoding="utf-8")
    assert cli.run(["--home-only", "--no-hermes", "--known-malicious", str(bad), "--format", "none",
                    "-o", str(tmp_path / "r")]) == 2
    assert "cannot read --known-malicious" in capsys.readouterr().err
