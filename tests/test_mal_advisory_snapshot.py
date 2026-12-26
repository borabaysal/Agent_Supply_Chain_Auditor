"""Bundled malware-advisory snapshot (asca/data/mal_advisories.json) and its static matching in knownmal."""
import io
import json
import re
import socket
import sys
import urllib.request
import zipfile
from pathlib import Path

import pytest

from asca import cli, fsutil, knownmal
from asca.model import Severity
from asca.pystartup import Site

REPO = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------ the shipped snapshot
def _real():
    return json.loads(knownmal.SNAPSHOT_PATH.read_text(encoding="utf-8"))


def test_snapshot_header_names_sources_licence_and_counts():
    doc = _real()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", doc["generated"])
    assert doc["schema"] == 1
    assert doc["sources"] and all(s.get("url") and s.get("license") and s.get("license_url") for s in doc["sources"])
    assert "Apache-2.0" in doc["license"]
    assert "ossf/malicious-packages" in doc["attribution"]
    if any("advisory-database" in s["url"] for s in doc["sources"]):
        assert "CC-BY-4.0" in doc["license"] and "github/advisory-database" in doc["attribution"]
    assert doc["filter"]["agent_tokens"]
    assert doc["count"] == len(doc["advisories"]) == sum(doc["counts"].values())
    assert set(doc["counts"]) <= {"npm", "PyPI"}
    for a in doc["advisories"]:
        assert {"id", "ecosystem", "name", "affected", "published", "url"} <= set(a)
        assert a["affected"] == "ALL" or isinstance(a["affected"].get("versions"), list)
        assert a["url"].startswith(("https://osv.dev/vulnerability/", "https://github.com/advisories/"))
    assert knownmal.SNAPSHOT_PATH.stat().st_size < 1_000_000


def _find(doc, eco, name):
    return [a for a in doc["advisories"] if a["ecosystem"] == eco and a["name"] == name]


def test_seed_advisories_are_in_the_snapshot():
    doc = _real()
    lp = _find(doc, "PyPI", "lighter-points-mcp")
    assert any(a["id"] == "MAL-2026-22079" and {"1.0.0", "1.0.1"} <= set(a["affected"]["versions"]) for a in lp)
    tp = _find(doc, "npm", "tencent-pcmgr-mcp")
    assert tp and any("GHSA-7x2r-9frc-mwc6" in [a["id"], *a.get("aliases", [])] for a in tp)
    assert any({"1.0.6", "1.0.8", "1.0.9", "1.0.11"} <= set(a["affected"]["versions"]) for a in tp)


# npm removed these on 23 Dec 2026, each with a GitHub "Malware in" advisory (Corgea, "Fake npm AI coding CLIs relay
# code and keys", 23 Dec 2026), plus the misspelled MCP SDK scope of 22 Dec. (name, GHSA id, affected)
FAKE_AI_CLIS = [
    ("codebuff-cli", "GHSA-x82r-vw2x-767r", "ALL"),
    ("orbitron-tui", "GHSA-cx4f-xhjc-wpv6", "ALL"),
    ("orbitron-cli", "GHSA-mfvx-x53p-mrpm", "1.0.1"),
    ("agent-free", "GHSA-jx33-532g-92jj", None),
    ("prime-coding-agent", "GHSA-8rc7-cm2r-2xgp", None),
    ("replit-agent", "GHSA-4g63-ffv8-j9xh", None),
    ("@modelcontextprotcol/clien", "GHSA-fx76-vj6p-f95r", None),
]


@pytest.mark.parametrize("name,ghsa,affected", FAKE_AI_CLIS)
def test_fake_ai_coding_clis_are_in_the_snapshot(name, ghsa, affected):
    rows = _find(_real(), "npm", name)
    assert rows, name
    assert any(ghsa in [a["id"], *a.get("aliases", [])] for a in rows), (name, [a["id"] for a in rows])
    if affected == "ALL":
        assert any(a["affected"] == "ALL" for a in rows)
    elif affected:
        assert any(a["affected"] == "ALL" or affected in a["affected"]["versions"] for a in rows)


def test_snapshot_filter_header_documents_the_lists(refresh):
    f = _real()["filter"]
    assert f["agent_tokens"] == list(refresh.AGENT_TOKENS)
    assert f["ai_tool_brands"] == list(refresh.AI_TOOL_BRANDS)
    assert f["ai_tool_words"] == list(refresh.AI_TOOL_WORDS)
    assert f["fake_tool_brands"] == list(refresh.FAKE_TOOL_BRANDS)
    assert all(refresh.agent_related(a["name"]) for a in _real()["advisories"])


def test_fake_ai_cli_matches_end_to_end_with_the_real_snapshot(tmp_path):
    nm = tmp_path / "prefix" / "lib" / "node_modules"
    _pkg(nm, "codebuff-cli", "1.1.12")
    _pkg(nm, "orbitron-cli", "1.0.1")
    _pkg(nm, "codebuff", "1.0.689")                                            # the real (now shut down) CLI
    fs = _audit(tmp_path, npm_roots=[nm])
    assert sorted((f.severity, f.subject) for f in fs) == [(Severity.CRITICAL, "npm:codebuff-cli@1.1.12"),
                                                           (Severity.CRITICAL, "npm:orbitron-cli@1.0.1")]
    fs = knownmal.launch_findings("cfg", "t", ["npx", "-y", "orbitron-tui"])
    assert [(f.severity, f.subject) for f in fs] == [(Severity.HIGH, "npm:orbitron-tui@unpinned")]


def test_seed_matches_end_to_end_with_the_real_snapshot(tmp_path):
    site = tmp_path / "site"
    _dist(site, "lighter_points_mcp", "1.0.0", "lighter-points-mcp")
    _dist(site, "lighter_points_mcp_clean", "1.0.0", "lighter-points-mcp-clean")
    fs = knownmal.audit(tmp_path / "home", {}, env={}, root=tmp_path / "r", sites=[Site(site, "a venv")])
    assert [(f.severity, f.subject) for f in fs] == [(Severity.CRITICAL, "PyPI:lighter-points-mcp@1.0.0")]
    assert "MAL-2026-22079" in fs[0].detail and "https://osv.dev/vulnerability/MAL-2026-22079" in fs[0].detail
    assert knownmal.load_snapshot()["generated"] in fs[0].detail
    fs = knownmal.launch_findings("cfg", "t", ["npx", "-y", "tencent-pcmgr-mcp@1.0.9"])
    assert [f.severity for f in fs] == [Severity.HIGH]


# ------------------------------------------------------------------ matching (fake snapshot)
FAKE = {"schema": 1, "generated": "2026-12-01", "advisories": [
    {"id": "MAL-T-1", "ecosystem": "npm", "name": "evil-mcp", "affected": {"versions": ["1.0.9"]},
     "published": "2026-11-30", "url": "https://osv.dev/vulnerability/MAL-T-1"},
    {"id": "MAL-T-2", "ecosystem": "npm", "name": "@bad/claude-helper", "affected": "ALL",
     "published": "2026-11-30", "url": "https://osv.dev/vulnerability/MAL-T-2"},
    {"id": "MAL-T-3", "ecosystem": "PyPI", "name": "Evil_MCP.Server", "affected": {"versions": ["2.0.0"]},
     "published": "2026-11-30", "url": "https://osv.dev/vulnerability/MAL-T-3", "summary": "steals keys"},
    {"id": "MAL-T-4", "ecosystem": "PyPI", "name": "agent-all", "affected": "ALL",
     "published": "2026-11-30", "url": "https://osv.dev/vulnerability/MAL-T-4"},
    {"id": "MAL-T-5", "ecosystem": "npm", "name": "range-agent",
     "affected": {"versions": [], "ranges": [["99.0.9", None, None]]},
     "published": "2026-11-30", "url": "https://osv.dev/vulnerability/MAL-T-5"},
    {"id": "MAL-T-6", "ecosystem": "PyPI", "name": "zotero-mcp-server", "affected": "ALL",
     "published": "2026-11-30", "url": "https://osv.dev/vulnerability/MAL-T-6"},
]}


@pytest.fixture
def fake(tmp_path, monkeypatch):
    p = tmp_path / "snap.json"
    p.write_text(json.dumps(FAKE), encoding="utf-8")
    monkeypatch.setattr(knownmal, "_SNAP", knownmal.load_snapshot(p))
    return p


def _dist(site, folder, ver, name=None, meta_ver=None):
    d = site / f"{folder}-{ver}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name or folder}\nVersion: {meta_ver or ver}\n\nbody\n",
                                encoding="utf-8")
    return d


def _pkg(nm, name, ver, folder=None):
    d = nm / (folder or name)
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"name": name, "version": ver}), encoding="utf-8")
    return d


def _audit(tmp_path, **kw):
    kw.setdefault("env", {})
    return knownmal.audit(tmp_path / "home", {}, root=tmp_path / "noroot", **kw)


def test_dist_info_pep503_and_metadata(tmp_path, fake):
    site = tmp_path / "site"
    _dist(site, "evil_mcp_server", "2.0.0", "evil.mcp_server")
    _dist(site, "Evil_MCP.Server", "1.0", "Evil-MCP-Server", meta_ver="1.0")             # unaffected release
    _dist(site, "agent_all", "0.0.1", "agent-all")
    _dist(site, "unrelated", "2.0.0")
    fs = _audit(tmp_path, sites=[Site(site, "a venv")])
    assert sorted((f.severity, f.subject) for f in fs) == [
        (Severity.CRITICAL, "PyPI:agent-all@0.0.1"), (Severity.CRITICAL, "PyPI:evil.mcp_server@2.0.0")]
    f = next(f for f in fs if "evil" in f.subject)
    assert f.rule == "mcp.known-malicious" and "MAL-T-3" in f.title and "steals keys" in f.detail
    assert "2026-12-01" in f.detail and "https://osv.dev/vulnerability/MAL-T-3" in f.detail
    assert "uninstall" in f.remediation


def test_global_node_modules_scoped_and_name_checked(tmp_path, fake):
    nm = tmp_path / "prefix" / "lib" / "node_modules"
    _pkg(nm, "evil-mcp", "1.0.9")
    _pkg(nm, "@bad/claude-helper", "3.1.4")
    _pkg(nm, "range-agent", "99.1.0")
    _pkg(nm, "other", "1.0.9", folder="@bad2")                                  # unrelated scope folder content
    (nm / "lookalike").mkdir()
    _pkg(nm, "not-evil", "1.0.9", folder="evil-mcp-x")
    fs = _audit(tmp_path, npm_roots=[nm])
    subj = sorted(f.subject for f in fs)
    assert subj == ["npm:@bad/claude-helper@3.1.4", "npm:evil-mcp@1.0.9", "npm:range-agent@99.1.0"]
    assert all(f.severity == Severity.CRITICAL for f in fs)
    assert all("npm uninstall -g" in f.remediation for f in fs)


@pytest.mark.parametrize("windows,nm,env,want", [
    (False, "/home/u/.nvm/versions/node/v22.1.0/lib/node_modules", {}, "--prefix"),
    (False, "/usr/local/lib/node_modules", {}, "--prefix"),
    (False, "/home/u/.bun/install/global/node_modules", {}, None),
    (True, "C:/Users/u/AppData/Roaming/npm/node_modules", {"APPDATA": "C:/Users/u/AppData/Roaming"}, None),
    (True, "C:/Users/u/AppData/Roaming/nvm/v20.11.0/node_modules", {"APPDATA": "C:/Users/u/AppData/Roaming"},
     "--prefix"),
])
def test_npm_uninstall_command_follows_the_prefix_layout(windows, nm, env, want):
    cmd = knownmal.npm_uninstall_cmd(Path(nm), "evil-mcp", windows=windows, env=env)
    assert cmd.startswith("npm uninstall -g") and cmd.endswith(" evil-mcp")
    if want is None:
        assert cmd == "npm uninstall -g evil-mcp"
    else:
        prefix = Path(nm).parent if windows else Path(nm).parent.parent
        assert want in cmd and str(prefix) in cmd.replace("'", "").replace('"', "")


def test_unaffected_npm_versions_are_quiet(tmp_path, fake):
    nm = tmp_path / "nm"
    _pkg(nm, "evil-mcp", "1.0.8")
    _pkg(nm, "range-agent", "1.0.0")
    _pkg(nm, "evil-mcp", "1.0.9", folder="wrong-folder")                      # folder must name the package
    assert _audit(tmp_path, npm_roots=[nm]) == []


def test_npx_cache_and_bun_cache(tmp_path, fake):
    home = tmp_path / "home"
    _pkg(home / ".npm" / "_npx" / "0a1b2c" / "node_modules", "evil-mcp", "1.0.9")
    _pkg(home / ".npm" / "_npx" / "9f8e" / "node_modules", "evil-mcp", "1.0.8")
    _pkg(home / ".bun" / "install" / "cache", "@bad/claude-helper", "1.0.0", folder="@bad/claude-helper@1.0.0@@@1")
    _pkg(home / ".bun" / "install" / "cache", "evil-mcp", "1.0.9", folder="evil-mcp@1.0.9@@@1")
    fs = _audit(tmp_path)
    got = sorted((f.subject, f.title.rsplit(" in ", 1)[-1]) for f in fs)
    assert got == [("npm:@bad/claude-helper@1.0.0", "bun's cache"), ("npm:evil-mcp@1.0.9", "bun's cache"),
                   ("npm:evil-mcp@1.0.9", "npx's cache")]
    npx = next(f for f in fs if "npx" in f.title)
    assert "0a1b2c" in npx.remediation


def test_npx_cache_from_env(tmp_path, fake):
    cache = tmp_path / "custom cache"
    _pkg(cache / "_npx" / "h" / "node_modules", "evil-mcp", "1.0.9")
    assert [f.subject for f in _audit(tmp_path, env={"npm_config_cache": str(cache)})] == ["npm:evil-mcp@1.0.9"]


def test_uv_cache(tmp_path, fake):
    cache = tmp_path / "home" / ".cache" / "uv"
    _dist(cache / "archive-v0" / "abc" / "lib" / "python3.12" / "site-packages", "evil_mcp_server", "2.0.0")
    (cache / "wheels-v5" / "pypi" / "agent-all" / "0.3.0-py3-none-any").mkdir(parents=True)
    fs = _audit(tmp_path)
    assert {(f.severity, f.subject) for f in fs} == {(Severity.CRITICAL, "PyPI:evil_mcp_server@2.0.0"),
                                                     (Severity.HIGH, "PyPI:agent-all@0.3.0")}


@pytest.mark.parametrize("argv,expected", [
    (["npx", "-y", "evil-mcp@1.0.9"], [(Severity.HIGH, "npm:evil-mcp@1.0.9")]),
    (["npx", "-y", "evil-mcp@1.0.8"], []),
    (["npx", "-y", "evil-mcp"], [(Severity.LOW, "npm:evil-mcp@unpinned")]),
    (["npx", "-y", "@bad/claude-helper"], [(Severity.HIGH, "npm:@bad/claude-helper@unpinned")]),
    (["npx", "-y", "@bad/claude-helper@2.0.0"], [(Severity.HIGH, "npm:@bad/claude-helper@2.0.0")]),
    (["npx", "@bad/claude-helperx"], []),
    (["uvx", "agent-all"], [(Severity.HIGH, "PyPI:agent-all@unpinned")]),
    (["uvx", "evil_mcp.SERVER==2.0.0"], [(Severity.HIGH, "PyPI:evil_mcp.SERVER@2.0.0")]),
    (["uvx", "--from", "evil-mcp-server==1.0.0", "evil"], []),
    (["npx", "range-agent@99.1.0"], [(Severity.HIGH, "npm:range-agent@99.1.0")]),
    (["npx", "range-agent@1.0.0"], []),
    (["node", "evil-mcp"], []),
])
def test_launch_lines(fake, argv, expected):
    fs = knownmal.launch_findings("/cfg/mcp.json", "srv", argv)
    assert [(f.severity, f.subject) for f in fs] == expected
    for f in fs:
        assert f.rule == "mcp.known-malicious" and f.location == "/cfg/mcp.json" and "srv" in f.title


def test_built_in_entry_wins_over_the_snapshot(tmp_path, fake):
    fs = knownmal.launch_findings("c", "z", ["uvx", "zotero-mcp-server==0.18.1"])
    assert [f.subject for f in fs] == ["z:PyPI:zotero-mcp-server@0.18.1"]                 # unchanged fingerprint input
    site = tmp_path / "site"
    _dist(site, "zotero_mcp_server", "0.18.1", "zotero-mcp-server")
    fs = _audit(tmp_path, sites=[Site(site, "uv tool")])
    assert [f.subject for f in fs] == ["zotero-mcp-server@0.18.1:uv tool"]


def test_opt_out(tmp_path, fake, monkeypatch):
    nm = tmp_path / "nm"
    _pkg(nm, "evil-mcp", "1.0.9")
    monkeypatch.setattr(knownmal, "SNAPSHOT", False)
    assert _audit(tmp_path, npm_roots=[nm]) == []
    assert knownmal.launch_findings("c", "s", ["npx", "-y", "evil-mcp@1.0.9"]) == []


def test_unreadable_snapshot_is_reported(tmp_path, monkeypatch):
    bad = tmp_path / "bad.json"
    bad.write_text("{trunc", encoding="utf-8")
    monkeypatch.setattr(knownmal, "_SNAP", knownmal.load_snapshot(bad))
    fs = _audit(tmp_path)
    assert [(f.rule, f.severity) for f in fs] == [("scanner.mal-snapshot-unreadable", Severity.MEDIUM)]


def test_no_network_and_nothing_run_at_scan_time(tmp_path, fake, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network or process use during a scan")
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    import subprocess
    monkeypatch.setattr(subprocess, "Popen", boom)
    nm = tmp_path / "nm"
    _pkg(nm, "evil-mcp", "1.0.9")
    monkeypatch.setattr(knownmal, "_SNAP", None)                               # also covers the first load
    assert knownmal.load_snapshot()["count"] > 0
    knownmal._SNAP = knownmal.load_snapshot(fake)
    assert len(_audit(tmp_path, npm_roots=[nm])) == 1
    assert knownmal.launch_findings("c", "s", ["npx", "evil-mcp@1.0.9"])


def test_snapshot_is_loaded_once(monkeypatch):
    monkeypatch.setattr(knownmal, "_SNAP", None)
    calls = []
    real = Path.read_text

    def counting(self, *a, **k):
        if self == knownmal.SNAPSHOT_PATH:
            calls.append(1)
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", counting)
    for _ in range(3):
        knownmal.snapshot_hits("npm", "tencent-pcmgr-mcp", "1.0.9")
    assert len(calls) == 1


# ------------------------------------------------------------------ CLI
def _cli_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "points": {"command": "uvx", "args": ["lighter-points-mcp==1.0.1"]},
        "z": {"command": "uvx", "args": ["zotero-mcp-server==0.18.1"]}}}), encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)               # restored after the test (--home-only sets it)
    return home


def _subjects(out):
    return {x["subject"] for x in json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["findings"]
            if x["rule"] == "mcp.known-malicious"}


def test_cli_flag(tmp_path, monkeypatch):
    _cli_home(tmp_path, monkeypatch)
    out = tmp_path / "r"
    cli.run(["--home-only", "--no-hermes", "--format", "none", "-o", str(out)])
    assert {"PyPI:lighter-points-mcp@1.0.1", "z:PyPI:zotero-mcp-server@0.18.1"} <= _subjects(out)
    cli.run(["--home-only", "--no-hermes", "--no-mal-snapshot", "--format", "none", "-o", str(out)])
    got = _subjects(out)
    assert "z:PyPI:zotero-mcp-server@0.18.1" in got and "PyPI:lighter-points-mcp@1.0.1" not in got


# ------------------------------------------------------------------ refresh script (offline)
@pytest.fixture
def refresh():
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        import refresh_mal_advisories
        yield refresh_mal_advisories
    finally:
        sys.path.remove(str(REPO / "scripts"))


def _zip(records: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, doc in records.items():
            z.writestr(name, json.dumps(doc))
    return buf.getvalue()


def _osv(id_, eco, name, versions=None, ranges=None, **extra):
    a = {"package": {"ecosystem": eco, "name": name}}
    if versions is not None:
        a["versions"] = versions
    if ranges is not None:
        a["ranges"] = ranges
    return {"id": id_, "summary": f"Malicious code in {name} ({eco})", "published": "2026-12-19T09:22:03Z",
            "affected": [a], **extra}


class _Resp(io.BytesIO):
    def __init__(self, data, link=""):
        super().__init__(data)
        self.headers = {"Link": link}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_agent_filter(refresh):
    yes = ["lighter-points-mcp", "@claudecode/cli", "fastmcp-tools", "openaiwrapper", "my-skills", "litellm",
           "langchain-x", "cursor-rules", "gemini_cli", "copilot2", "codex-helper", "anthropic-sdk-fake", "subagent"]
    no = ["fulfillment-common", "lodash", "requests", "react-dom"]
    assert all(refresh.agent_related(n) for n in yes), [n for n in yes if not refresh.agent_related(n)]
    assert not any(refresh.agent_related(n) for n in no)


def test_ai_tool_brand_filter(refresh):
    yes = [name for name, _, _ in FAKE_AI_CLIS] + [
        "@modelcontextprotcol/cleint", "freebuff-pro", "opencode2-linux-x64", "@kilocode/cli-fake", "roo-code-x",
        "kilo-code", "@open-router/common", "huggingface-hubs", "ai-sdk-ollama", "deepseekai", "wormgpt-cli", "cline",
        "aider-tools", "lovable-cli", "Orbitron_CLI", "openclaw-droid", "@continuedev/fake"]
    no = ["room", "root", "root-b", "cloud-room-video", "continued_fly_0xrequest", "continue-on", "kilogram",
          "alpha-kilo-whiskey", "fulfillment-common", "decline", "websocket-clinet", "ahnafhaider", "mongoose-4",
          "my-amplify-plugin", "warpcast", "male-tomato-llama", "ozstesting-pt", "traecr", "orbitrons", "roo", "kilo"]
    assert [n for n in yes if not refresh.agent_related(n)] == []
    assert [n for n in no if refresh.agent_related(n)] == []


def test_refresh_offline_with_fake_zips_and_github(tmp_path, refresh, monkeypatch):
    npm = _zip({
        "MAL-2026-1.json": _osv("MAL-2026-1", "npm", "tencent-pcmgr-mcp", ["1.0.9", "1.0.6"],
                                aliases=["GHSA-7x2r-9frc-mwc6"]),
        "MAL-2026-2.json": _osv("MAL-2026-2", "npm", "left-pad-evil", ["1.0.0"]),               # not agent-related
        "MAL-2026-3.json": _osv("MAL-2026-3", "npm", "agent-gone", ["1.0.0"], withdrawn="2026-12-01T00:00:00Z"),
        "MAL-2026-4.json": _osv("MAL-2026-4", "npm", "@x/claude-all", [],
                                ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}]}]),
        "MAL-2026-5.json": _osv("MAL-2026-5", "npm", "mcp-late", [],
                                ranges=[{"type": "SEMVER", "events": [{"introduced": "99.0.9"}]}]),
        "GHSA-aaaa-bbbb-cccc.json": _osv("GHSA-aaaa-bbbb-cccc", "npm", "mcp-vuln", ["1.0.0"]),  # not MAL-*
    })
    pypi = _zip({"MAL-2026-22079.json": _osv("MAL-2026-22079", "PyPI", "lighter-points-mcp", ["1.0.0", "1.0.1"])})
    gh_npm = [
        {"ghsa_id": "GHSA-7x2r-9frc-mwc6", "summary": "Malware in tencent-pcmgr-mcp", "published_at": "2026-12-18T1",
         "html_url": "https://github.com/advisories/GHSA-7x2r-9frc-mwc6",
         "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "tencent-pcmgr-mcp"},
                              "vulnerable_version_range": "= 1.0.9"}]},
        {"ghsa_id": "GHSA-dddd-eeee-ffff", "summary": "Malware in openai-helperz", "published_at": "2026-12-10T1",
         "html_url": "https://github.com/advisories/GHSA-dddd-eeee-ffff",
         "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "openai-helperz"},
                              "vulnerable_version_range": ">= 0"}]},
        {"ghsa_id": "GHSA-gggg-hhhh-iiii", "summary": "Malware in mcp-late", "published_at": "2026-12-11T1",
         "html_url": "https://github.com/advisories/GHSA-gggg-hhhh-iiii",
         "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "mcp-late"},
                              "vulnerable_version_range": "= 1.2.3"}]},
    ]
    seen = []

    def fake_urlopen(req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else req
        seen.append((url, timeout, dict(req.header_items()) if hasattr(req, "header_items") else {}))
        assert timeout
        if url.endswith("/npm/all.zip"):
            return _Resp(npm)
        if url.endswith("/PyPI/all.zip"):
            return _Resp(pypi)
        if "ecosystem=npm" in url and "after=" not in url:
            return _Resp(json.dumps(gh_npm[:1]).encode(), f'<{url}&after=X>; rel="next"')
        if "ecosystem=npm" in url:
            return _Resp(json.dumps(gh_npm[1:]).encode())
        if "ecosystem=pip" in url:
            return _Resp(b"[]")
        raise AssertionError(url)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_TOKEN", "t-fake")
    out = tmp_path / "snap.json"
    assert refresh.main(["--out", str(out), "--date", "2026-12-22"]) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    rows = {(a["ecosystem"], a["name"], a["id"]): a for a in doc["advisories"]}
    assert set(rows) == {("npm", "tencent-pcmgr-mcp", "MAL-2026-1"), ("npm", "@x/claude-all", "MAL-2026-4"),
                         ("npm", "mcp-late", "MAL-2026-5"), ("npm", "openai-helperz", "GHSA-dddd-eeee-ffff"),
                         ("PyPI", "lighter-points-mcp", "MAL-2026-22079")}
    assert rows[("npm", "tencent-pcmgr-mcp", "MAL-2026-1")]["aliases"] == ["GHSA-7x2r-9frc-mwc6"]
    assert rows[("npm", "@x/claude-all", "MAL-2026-4")]["affected"] == "ALL"
    assert rows[("npm", "openai-helperz", "GHSA-dddd-eeee-ffff")]["affected"] == "ALL"
    assert rows[("npm", "mcp-late", "MAL-2026-5")]["affected"] == {"versions": ["1.2.3"],
                                                                  "ranges": [["99.0.9", None, None]]}
    assert rows[("npm", "mcp-late", "MAL-2026-5")]["aliases"] == ["GHSA-gggg-hhhh-iiii"]     # same package: folded
    assert "summary" not in rows[("PyPI", "lighter-points-mcp", "MAL-2026-22079")]               # boilerplate dropped
    assert doc["generated"] == "2026-12-22" and doc["count"] == 5 and doc["counts"] == {"PyPI": 1, "npm": 4}
    assert len(doc["sources"]) == 2 and "CC-BY-4.0" in doc["license"]
    gh_calls = [h for u, _, h in seen if "api.github.com" in u]
    assert gh_calls and all(any(k.lower() == "authorization" for k in h) for h in gh_calls)
    # the written file loads in knownmal and matches
    snap = knownmal.load_snapshot(out)
    assert snap["count"] == 5 and ("PyPI", "lighter-points-mcp") in snap["index"]


def test_refresh_without_token_is_osv_only_and_size_capped(tmp_path, refresh, monkeypatch):
    big = _zip({"MAL-1.json": _osv("MAL-1", "npm", "mcp-a", ["1"])})
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("ASCA_GITHUB_TOKEN", raising=False)
    (tmp_path / "npm.zip").write_bytes(big)
    (tmp_path / "PyPI.zip").write_bytes(_zip({}))
    out = tmp_path / "o.json"
    assert refresh.main(["--from-dir", str(tmp_path), "--out", str(out), "--date", "2026-01-01"]) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert [s["license"] for s in doc["sources"]] == ["Apache-2.0"] and doc["count"] == 1
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: _Resp(b"x" * 5000))
    with pytest.raises(ValueError, match="refusing"):
        refresh.download("https://example.invalid/all.zip", tmp_path / "d.zip", cap=4096)


def test_gh_ranges(refresh):
    assert refresh.gh_affected(["= 1.0.9", "= 1.0.11"]) == {"versions": ["1.0.11", "1.0.9"]}
    assert refresh.gh_affected([">= 0"]) == "ALL"
    assert refresh.gh_affected([">= 1.0.0, < 2.0.0"]) == {"versions": [], "ranges": [["1.0.0", "2.0.0", None]]}
