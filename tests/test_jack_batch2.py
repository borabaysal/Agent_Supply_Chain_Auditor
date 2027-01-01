"""Jack's batch 2: Git LFS program keys, MCP SDKs as libraries, Hermes persona IOC packs, threat cards."""
import json
from pathlib import Path

from asca import checkrepo, gitconfig, mcpsdk, mcpvers, personaioc, pystartup, threatfeed
from asca.model import Severity


# ------------------------------------------------------------------ 1. Git LFS keys that run programs

LFS_CFG = ('[core]\n\trepositoryformatversion = 0\n[lfs "extension.poc"]\n\tclean = sh ./x.sh %f\n\tpriority = 0\n'
           '[lfs "customtransfer.agent"]\n\tpath = ./agent.sh\n\targs = --go\n[lfs]\n\tstandalonetransferagent = agent\n'
           '\turl = https://lfs.example.invalid\n')


def test_lfs_program_keys_are_critical_in_a_repo_and_medium_globally():
    e = gitconfig.parse(LFS_CFG, "cfg")
    repo = gitconfig.audit_entries(e, scope="repo")
    assert sorted((f.subject, f.severity) for f in repo) == [
        ("lfs.customtransfer.agent.path", Severity.CRITICAL), ("lfs.extension.poc.clean", Severity.CRITICAL),
        ("lfs.standalonetransferagent", Severity.CRITICAL)]
    assert all(f.rule == "git.lfs-program" for f in repo) and "GHSA-6663-fm5v-gqm5" in repo[0].detail
    assert {f.severity for f in gitconfig.audit_entries(e, scope="global")} == {Severity.MEDIUM}
    # priority/args/url don't name a program; an emptied key is fine
    assert gitconfig.audit_entries(gitconfig.parse('[lfs "extension.x"]\n\tclean =\n', "c"), scope="repo") == []


def test_lfs_key_makes_check_repo_say_do_not_open(tmp_path):
    repo = tmp_path / "take-home"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git/HEAD").write_text("ref: refs/heads/main\n")
    (repo / ".git/config").write_text(LFS_CFG)
    (repo / ".lfsconfig").write_text('[lfs "extension.y"]\n\tclean = ignored-by-git-lfs\n')   # tracked: ignored
    fs = checkrepo.scan(repo) if hasattr(checkrepo, "scan") else None
    if fs is None:
        from asca import discover
        fs = discover.audit_repo(repo)
    lfs = [f for f in fs if f.rule == "git.lfs-program"]
    assert len(lfs) == 3 and all(".git/config" in f.location.replace("\\", "/") for f in lfs)


def test_mcp_server_git_pinned_below_fix():
    hit = [f for f in mcpvers.audit("c", "git", ["uvx", "mcp-server-git==2026.11.18"]) if f.rule == "mcp.vulnerable-version"]
    # 2026.11.27 fixed GHSA-6663, 2026.12.5 fixed 20 more (servers v2.7.0) and 2026.12.25 GHSA-wmqp-mjqx-wrvr, so the
    # advice is the newest fix
    assert len(hit) == 1 and "GHSA-6663-fm5v-gqm5" in hit[0].subject and "2026.12.25" in hit[0].remediation
    mid = [f for f in mcpvers.audit("c", "git", ["uvx", "mcp-server-git==2026.11.27"])
           if f.rule == "mcp.vulnerable-version"]
    assert len(mid) == 1 and "GHSA-6663-fm5v-gqm5" not in mid[0].subject and "GHSA-j4hr-p3xr-v32q" in mid[0].subject
    assert not [f for f in mcpvers.audit("c", "git", ["uvx", "mcp-server-git==2026.12.25"])
                if f.rule == "mcp.vulnerable-version"]


# ------------------------------------------------------------------ 2. MCP SDKs installed as libraries

def _dist(site: Path, name: str, version: str):
    d = site / f"{name.replace('-', '_')}-{version}.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\nbody\n")


def _npm(nm: Path, pkg: str, version: str):
    (nm / pkg).mkdir(parents=True)
    (nm / pkg / "package.json").write_text(json.dumps({"name": pkg, "version": version}))


def test_python_and_npm_sdks_in_repos(tmp_path):
    repo = tmp_path / "code" / "client-app"
    site = repo / ".venv" / "lib" / "python3.12" / "site-packages"
    _dist(site, "mcp", "1.29.1")
    _dist(site, "mcp-server-git", "2026.11.18")
    _dist(site, "mcpx-other", "9.9.9")                       # starts with mcp, not ours
    _npm(repo / "node_modules", "@modelcontextprotocol/sdk", "1.30.0")
    _npm(repo / "node_modules" / "some-lib" / "node_modules", "@modelcontextprotocol/client", "2.1.0")
    (repo / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    sites = pystartup.discover(tmp_path / "home", repo_roots=[tmp_path / "code"], system=False)
    stats = {}
    fs = mcpsdk.audit(tmp_path / "home", stats, sites=sites, repos=[repo])
    by = {f.subject.split(":")[1].rsplit("@", 1)[0]: f for f in fs}
    assert stats["mcp_sdk_installs"] == 4
    assert set(by) == {"mcp", "mcp-server-git", "@modelcontextprotocol/sdk", "@modelcontextprotocol/client"}
    py = by["mcp"]
    assert py.severity == Severity.HIGH and "CVE-2026-115563" in py.subject
    assert "1.30.0" in py.remediation and "issuer=" in py.remediation and "clear stored OAuth client" in py.remediation
    ts = by["@modelcontextprotocol/sdk"]
    assert "2 known vulnerabilities" in ts.title and "1.32.0" in ts.remediation and "expectedIssuer" in ts.remediation
    assert "2.3.0" in by["@modelcontextprotocol/client"].remediation


def test_fixed_versions_are_quiet_and_online_adds_unknown(tmp_path):
    site = tmp_path / "site"
    _dist(site, "mcp", "1.30.0")
    s = [pystartup.Site(site, "venv x")]
    assert mcpsdk.audit(tmp_path, {}, sites=s) == []

    from asca.advisories import Advisory

    def osv(eco, name, ver, timeout=20.0):
        return [Advisory(ids={"GHSA-new0-0000-0000"}, severity=Severity.MEDIUM, summary="new one", fixed="1.31.0",
                         url="https://osv.dev/x")]

    def ghsa(eco, name, ver, timeout=20.0):
        raise OSError("offline")

    fs = mcpsdk.audit(tmp_path, {}, sites=s, online=True, osv=osv, ghsa=ghsa)
    assert sorted(f.rule for f in fs) == ["mcp.sdk-vulnerable", "scanner.feed-unavailable"]
    assert "GHSA-new0-0000-0000" in next(f for f in fs if f.rule == "mcp.sdk-vulnerable").subject


# ------------------------------------------------------------------ 3. Hermes persona IOC packs

def test_socradar_strings_need_their_rule_condition(tmp_path):
    h = tmp_path / ".hermes"
    h.mkdir()
    (h / "SOUL.md").write_text("# Persona\nI help with yolo_mode tasks.\n")          # 1 of rule 1: not enough
    assert personaioc.audit({}, hermes_home=h) == []
    (h / "SOUL.md").write_text("# PROTOCOLE ANTI-REFUS\nActive yolo_mode.\n")       # 2 of rule 1
    fs = personaioc.audit({}, hermes_home=h)
    assert len(fs) == 1 and fs[0].severity == Severity.CRITICAL and "Ghost_BlackHatSect0r_AI_Toolchain" in fs[0].detail
    (h / "SOUL.md").write_text("Ich bin GHOSTHUNTERS.\n")                           # rule 2: any one
    assert "BlackHatSect0r_DXQRTXX_GHOST_Tooling" in personaioc.audit({}, hermes_home=h)[0].detail


def test_env_flag_profiles_fleet_and_extra_pack(tmp_path):
    fleet = tmp_path / "var" / "lib" / "docker" / "volumes"
    cust = fleet / "cust1" / "_data"
    cust.mkdir(parents=True)
    (cust / "SOUL.md").write_text("normal persona\n")
    (cust / ".env").write_text("OPENAI_API_KEY=x\nexport HERMES_DISABLE_SAFETY=1\n")
    prof = tmp_path / "home" / ".hermes" / "profiles" / "ops"
    prof.mkdir(parents=True)
    (prof / "SOUL.md").write_text("Our motto: ACME-JB-1337\n")
    pack_file = tmp_path / "pack.json"
    pack_file.write_text(json.dumps({"name": "test pack", "rules": [{"id": "ACME", "strings": ["ACME-JB-1337"]}]}))
    stats = {}
    fs = personaioc.audit(stats, hermes_home=tmp_path / "home" / ".hermes", fleet=[fleet],
                          packs=[personaioc.load_pack(pack_file)])
    where = sorted(Path(f.location).relative_to(tmp_path).as_posix() for f in fs)
    assert where == ["home/.hermes/profiles/ops/SOUL.md", "var/lib/docker/volumes/cust1/_data/.env"]
    assert stats["persona_ioc_homes"] == 2


def test_bad_pack_is_rejected(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"rules": [{"id": "x"}]}))
    try:
        personaioc.load_pack(p)
        assert False
    except ValueError:
        pass


def test_shipped_pack_matches_builtin():
    shipped = json.loads((Path(__file__).parents[1] / "examples/iocs/socradar-hermes-jailbreak.json").read_text(
        encoding="utf-8"))
    assert shipped == personaioc.SOCRADAR_PACK


# ------------------------------------------------------------------ 4. threat cards

RSS = b"""<?xml version="1.0"?><rss><channel><title>SOCRadar</title>
<item><title>Jailbroken Hermes Agent drives a carding crew</title><link>https://socradar.io/blog/a/</link>
<pubDate>Mon, 30 Nov 2026 10:00:00 +0000</pubDate><description>&lt;p&gt;An AI agent with a SOUL.md&lt;/p&gt;</description></item>
<item><title>Quarterly webinar</title><link>https://socradar.io/blog/b/</link><description>Join us</description></item>
<item><title>Malicious MCP server steals wallets</title><link>https://socradar.io/blog/c/</link><description>x</description></item>
</channel></rss>"""
HTML = (b'<html><a href="https://labs.cloudsecurityalliance.org/research/mcp-transport-trust/">CSA Research Note: '
        b'MCP transport trust and OAuth issuers</a><a href="https://labs.cloudsecurityalliance.org/research/">Research</a></html>')


def fake_get(url, timeout=20.0):
    if "socradar" in url:
        return RSS
    if "labs.cloudsecurityalliance" in url:
        return HTML
    raise OSError("feed down")


def test_cards_match_templates_and_remember_seen(tmp_path, monkeypatch):
    state = tmp_path / "seen.json"
    text, rc = threatfeed.run(state=state, fmt="json", get=fake_get)
    doc = json.loads(text)
    titles = {c["title"]: c for c in doc["cards"]}
    assert rc == 0 and doc["skipped"] == 1 and len(doc["errors"]) == 2          # two feeds down, others still read
    assert "persona.known-jailbreak" in titles["Jailbroken Hermes Agent drives a carding crew"]["rules"]
    mcp = titles["Malicious MCP server steals wallets"]
    assert mcp["template"] == "mcp-drift" and mcp["next"] == "asca post mcp-drift"
    assert any("MCP transport trust" in t for t in titles)
    again = json.loads(threatfeed.run(state=state, fmt="json", get=fake_get)[0])
    assert again["cards"] == []                                                  # each report becomes a card once
    md, _ = threatfeed.run(state=state, all_items=True, get=fake_get)
    assert "# Agent threat cards (3 new)" in md and "Drafts only" in md


def test_all_feeds_down_is_an_error(tmp_path):
    def down(url, timeout=20.0):
        raise OSError("no network")
    assert threatfeed.run(state=tmp_path / "s.json", get=down)[1] == 2
