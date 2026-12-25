"""aistack.vulnerable-version rows for LiteLLM (GHSA-6g5v-v6mm-qqfv), Vercel eve (GHSA-jhmh-wq24-gp3p) and Kiro Crew
(CVE-2026-149931 / GHSA-gf66-cjq8-86rv), and aistack.litellm-body-parsing-off."""
import json
import os
import textwrap
from pathlib import Path

import pytest

from asca import aistack, cli, mcpsdk, pystartup
from asca.model import Severity

LITELLM = "GHSA-6g5v-v6mm-qqfv"
EVE = "GHSA-jhmh-wq24-gp3p"
KIRO = "CVE-2026-149931"


def _w(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


def _run(home, **kw):
    kw.setdefault("root", home.parent / "root")
    kw.setdefault("env", {})
    kw.setdefault("sites", [])
    kw.setdefault("system_dirs", [])
    return aistack.audit(home, {}, **kw)


def _vulns(fs, ident):
    return [f for f in fs if f.rule == "aistack.vulnerable-version" and ident in f.subject]


def _dist(site: Path, name: str, ver: str) -> Path:
    return _w(site / f"{name}-{ver}.dist-info" / "METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n\n")


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    return h


# ---------------------------------------------------------------- LiteLLM, installed package
@pytest.mark.parametrize("ver,fixed", [
    ("1.74.0", "1.108.33"), ("1.108.32", "1.108.33"), ("1.108.33", None), ("1.108.35", None),
    ("1.109.0", "1.112.9"), ("1.111.2", "1.112.9"), ("1.112.8", "1.112.9"), ("1.112.9", None),
    ("1.113.0rc1", "1.113.7"), ("1.113.6", "1.113.7"), ("1.113.7", None),
    ("1.114.0", "1.114.1"), ("1.114.1", None), ("1.115.1", None), ("1.74.9.post1", "1.108.33")])
def test_litellm_site_packages_names_the_fix_for_its_release_line(home, ver, fixed):
    site = home / "venv" / "lib" / "python3.12" / "site-packages"
    _dist(site, "litellm", ver)
    fs = _vulns(_run(home, sites=[pystartup.Site(site, "venv")]), LITELLM)
    if fixed is None:
        assert fs == []
        return
    [f] = fs
    assert f.severity == Severity.HIGH and f.subject == f"litellm:{ver}:{LITELLM}"
    assert f.remediation.startswith(f"Upgrade to {fixed} or later.")
    assert "parse_request_body_like_route" in f.remediation and "lowercase" in f.remediation
    assert "enterprise" in f.detail and aistack.LITELLM_GHSA in f.detail


# ---------------------------------------------------------------- LiteLLM, compose image tags
def _litellm_compose(home, image, ports='"127.0.0.1:4000:4000"'):
    _w(home / "llm" / "compose.yaml", f"""\
        services:
          proxy:
            image: {image}
            ports:
              - {ports}
        """)


@pytest.mark.parametrize("image,fixed", [
    ("ghcr.io/berriai/litellm:main-v1.74.0-stable", "1.108.33"),
    ("ghcr.io/berriai/litellm:v1.108.1-lts", "1.108.33"),
    ("ghcr.io/berriai/litellm:1.84.0-rc.1", "1.108.33"),
    ("ghcr.io/berriai/litellm-database:main-v1.112.0", "1.112.9"),
    ("ghcr.io/berriai/litellm:litellm_stable_release_branch-v1.113.2-stable", "1.113.7"),
    ("ghcr.io/berriai/litellm:v1.114.0", "1.114.1"),
    ("ghcr.io/berriai/litellm:v1.108.10-lts-enterprise.1", "1.108.33"),   # older than the fixed private images
    ("ghcr.io/berriai/litellm:v1.115.1", None),
    ("ghcr.io/berriai/litellm:1.108.33-lts", None),
    ("ghcr.io/berriai/litellm:main-latest", None),                         # floating: version unknown
    ("ghcr.io/berriai/litellm:main-stable", None),
    ("ghcr.io/berriai/litellm", None),
    ("ghcr.io/berriai/litellm:v1.108.23-lts-enterprise.1", None),          # the advisory's fixed private images
    ("ghcr.io/berriai/litellm:v1.112.1-enterprise.1", None),
    ("ghcr.io/berriai/litellm:v1.113.3-enterprise.2", None),
])
def test_litellm_image_tags(home, image, fixed):
    _litellm_compose(home, image)
    fs = _vulns(_run(home), LITELLM)
    if fixed is None:
        assert fs == []
        return
    [f] = fs
    assert f.severity == Severity.HIGH and "published" not in f.title
    assert f.remediation.startswith(f"Upgrade to {fixed} or later.")


def test_litellm_image_published_on_all_interfaces_is_critical(home):
    _litellm_compose(home, "ghcr.io/berriai/litellm:main-v1.80.0-stable", ports='"4000:4000"')
    fs = _run(home)
    [f] = _vulns(fs, LITELLM)
    assert f.severity == Severity.CRITICAL and f.title.endswith("and is published on all interfaces")
    # the existing port finding is unchanged and separate
    [p] = [x for x in fs if x.rule == "aistack.port-exposed"]
    assert p.severity == Severity.MEDIUM and p.subject == "LiteLLM:proxy:4000:4000"


def test_litellm_floating_tag_published_reports_only_the_port(home):
    _litellm_compose(home, "ghcr.io/berriai/litellm:main-stable", ports='"4000:4000"')
    assert sorted(f.rule for f in _run(home)) == ["aistack.port-exposed"]


# ---------------------------------------------------------------- LiteLLM, the setting that undoes the fix
def _cfg(home, extra, master="os.environ/LITELLM_MASTER_KEY"):
    return _w(home / "llm" / "config.yaml", f"""\
        model_list:
          - model_name: gpt
            litellm_params:
              model: openai/gpt-4o
        general_settings:
          master_key: {master}
        {extra}
        """)


@pytest.mark.parametrize("line,hit", [("  parse_request_body_like_route: false", True),
                                      ("  parse_request_body_like_route: False", True),
                                      ("  parse_request_body_like_route: \"false\"", True),
                                      ("  parse_request_body_like_route: true", False),
                                      ("", False)])
def test_litellm_body_parsing_off(home, line, hit):
    p = _cfg(home, line)
    fs = [f for f in _run(home) if f.rule == "aistack.litellm-body-parsing-off"]
    assert bool(fs) is hit
    if hit:
        [f] = fs
        assert f.severity == Severity.HIGH and f.location == f"{p}#general_settings.parse_request_body_like_route"
        assert LITELLM in f.title and "Remove `parse_request_body_like_route: false`" in f.remediation


def test_litellm_body_parsing_off_is_reported_next_to_a_fixed_version_too(home):
    _cfg(home, "  parse_request_body_like_route: false")
    _w(home / "llm" / "compose.yaml", "services:\n  proxy:\n    image: ghcr.io/berriai/litellm:v1.115.1\n")
    assert sorted(f.rule for f in _run(home)) == ["aistack.litellm-body-parsing-off"]


# ---------------------------------------------------------------- Vercel eve
def _eve(nm: Path, ver: str, repo="git+https://github.com/vercel/eve.git") -> Path:
    doc = {"name": "eve", "version": ver, "bin": {"eve": "./bin/eve.js"}}
    if repo:
        doc["repository"] = {"type": "git", "url": repo}
    return _w(nm / "eve" / "package.json", json.dumps(doc))


@pytest.mark.parametrize("ver,hit", [("0.7.0", True), ("0.80.2", True), ("0.82.9", True), ("0.83.0", False),
                                     ("1.28.0", False), ("0.6.0-beta.20", False)])
def test_eve_in_a_repo(home, tmp_path, ver, hit):
    repo = tmp_path / "app"
    pj = _eve(repo / "node_modules", ver)
    fs = _vulns(_run(home, repo_roots=[repo]), EVE)
    assert bool(fs) is hit
    if hit:
        [f] = fs
        assert f.severity == Severity.HIGH and f.location == str(pj) and f.subject == f"eve:{ver}:{EVE}"
        assert "`eve start`" in f.detail and "`eve dev`" in f.detail and "Vercel" in f.detail
        assert "^0.83.0" in f.remediation and "/.well-known/workflow/v1/flow" in f.remediation


def test_eve_same_name_older_project_is_ignored(home, tmp_path):
    repo = tmp_path / "app"
    _eve(repo / "node_modules", "0.5.3", repo="git@github.com:DmitryBaranovskiy/eve.git")
    _eve(repo / "pkgs" / "a" / "node_modules", "0.4.2", repo=None)
    assert _vulns(_run(home, repo_roots=[repo]), EVE) == []


def test_eve_nested_node_modules_and_dmitry_repo_with_vercel_version(home, tmp_path):
    repo = tmp_path / "app"
    pj = _eve(repo / "node_modules" / "some-tool" / "node_modules", "0.75.0")
    _w(repo / "node_modules" / "some-tool" / "package.json", '{"name": "some-tool", "version": "1.0.0"}')
    [f] = _vulns(_run(home, repo_roots=[repo]), EVE)
    assert Path(f.location) == pj


def test_eve_global_npm_root_names_the_prefix(home, tmp_path):
    prefix = tmp_path / "node prefix"
    _eve(prefix / "lib" / "node_modules", "0.81.0")
    [f] = _vulns(_run(home, npm_roots=[prefix / "lib" / "node_modules"]), EVE)
    assert "npm install -g --prefix" in f.remediation and "eve@latest" in f.remediation
    assert str(prefix) in f.remediation


def test_eve_global_roots_are_off_in_tests_and_follow_the_module_switch(home, monkeypatch):
    _eve(home / ".npm-global" / "lib" / "node_modules", "0.81.0")
    assert mcpsdk.GLOBAL_NPM is False                       # conftest
    assert _vulns(_run(home), EVE) == []
    monkeypatch.setattr(mcpsdk, "GLOBAL_NPM", True)
    roots = aistack.default_npm_roots(home, {})
    assert home / ".npm-global" / "lib" / "node_modules" in roots
    assert len(_vulns(_run(home, npm_roots=[r for r in roots if str(r).startswith(str(home))]), EVE)) == 1


# ---------------------------------------------------------------- Kiro Crew
def _site(prefix: Path) -> Path:
    _w(prefix / "pyvenv.cfg", "home = /usr/bin\n")
    return prefix / "lib" / "python3.12" / "site-packages"


@pytest.mark.parametrize("ver,hit", [("0.7.9", True), ("0.5.0", True), ("0.8.0rc1", False), ("0.8.0", False),
                                     ("0.17.0", False)])
def test_kirocrew_managed_venv_default(home, ver, hit):
    _dist(_site(home / ".kiro" / "crew-venv"), "kirocrew", ver)
    fs = _vulns(_run(home), "kirocrew:")
    assert bool(fs) is hit
    if hit:
        [f] = fs
        assert f.severity == Severity.CRITICAL and KIRO in f.title
        assert "re-run Kiro Crew's install script" in f.remediation
        for step in ("`kirocrew stop`", "token_signing.key", "`~/.kiro/crew/`", "`kirocrew token`", "`kirocrew logout`",
                     "Rotate"):
            assert step in f.remediation
        assert aistack.KIROCREW_GHSA in f.detail


def test_kirocrew_venv_from_environment(home, tmp_path):
    _dist(_site(home / "kc-data-venv"), "kirocrew", "0.7.0")              # ${KIROCREW_HOME}-venv
    _dist(_site(tmp_path / "elsewhere"), "kirocrew", "0.6.0")             # KIROCREW_VENV
    assert len(_vulns(_run(home, env={"KIROCREW_HOME": "~/kc-data"}), "kirocrew:")) == 1
    [f] = _vulns(_run(home, env={"KIROCREW_VENV": str(tmp_path / "elsewhere")}), "kirocrew:")
    assert "0.6.0" in f.title
    assert _vulns(_run(home, env={"KIROCREW_VENV": "relative/venv"}), "kirocrew:") == []   # default only, none there


def test_kirocrew_current_link_names_the_live_tree(home):
    venv = home / ".kiro" / "crew-venv"
    _dist(_site(venv), "kirocrew", "0.7.0")
    newer = home / ".kiro" / "crew-venv-0.17.0"
    _dist(_site(newer), "kirocrew", "0.17.0")
    try:
        os.symlink(newer, home / ".kiro" / "crew-venv-current", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks here")
    assert _vulns(_run(home), "kirocrew:") == []                           # the gateway restarts on 0.17.0


def test_kirocrew_old_venv_inside_the_data_home(home):
    _dist(_site(home / ".kiro" / "crew" / "venv"), "kirocrew", "0.6.1")
    assert len(_vulns(_run(home), "kirocrew:")) == 1


def test_kirocrew_pipx_venv_once_with_pipx_advice(home):
    pipx = home / ".local" / "pipx" / "venvs" / "kirocrew"
    _dist(_site(pipx), "kirocrew", "0.7.5")
    sites = pystartup.discover(home, system=False)
    [f] = _vulns(_run(home, sites=sites), "kirocrew:")
    assert "`pipx upgrade kirocrew`" in f.remediation and "token_signing.key" in f.remediation


def test_kirocrew_lts_distribution_is_not_matched(home):
    _dist(_site(home / ".kiro" / "crew-venv"), "kirocrew-lts", "0.7.0")    # not named by the advisory
    assert _vulns(_run(home), "kirocrew") == []


@pytest.mark.parametrize("tag,hit", [("0.7.2", True), ("v0.7.2", True), ("0.8.0", False), ("stable", False),
                                     ("latest", False)])
def test_kirocrew_image(home, tag, hit):
    _w(home / "kc" / "compose.yaml", f'services:\n  crew:\n    image: ghcr.io/kirodotdev/kirocrew:{tag}\n'
                                     f'    ports:\n      - "127.0.0.1:8080:8080"\n')
    fs = _vulns(_run(home), "kirodotdev/kirocrew:")
    assert bool(fs) is hit
    if hit:
        assert fs[0].severity == Severity.CRITICAL and fs[0].remediation.startswith("Pull a 0.8.0 or later image")


def test_kirocrew_image_published_gets_the_port_finding(home):
    _w(home / "kc" / "compose.yaml", 'services:\n  crew:\n    image: ghcr.io/kirodotdev/kirocrew:stable\n'
                                     '    ports:\n      - "8080:8080"\n')
    [f] = _run(home)
    assert f.rule == "aistack.port-exposed" and f.title.startswith("Kiro Crew (`crew`)")
    assert "127.0.0.1" in f.remediation


# ---------------------------------------------------------------- existing rows unchanged
def test_existing_rows_keep_severity_and_text(home):
    site = home / "venv" / "lib" / "python3.12" / "site-packages"
    _dist(site, "langflow", "1.2.0")
    [f] = _run(home, sites=[pystartup.Site(site, "venv")])
    assert f.severity == Severity.CRITICAL and f.title == "Langflow 1.2.0 has CVE-2025-3248"
    assert f.subject == "langflow:1.2.0:CVE-2025-3248" and f.remediation == "Upgrade to 1.3.0 or later."


def test_cli_reports_eve_from_repos_and_kirocrew_from_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    _dist(_site(home / ".kiro" / "crew-venv"), "kirocrew", "0.7.0")
    repo = tmp_path / "repo"
    _w(repo / "package.json", '{"name": "app", "dependencies": {"eve": "^0.80.0"}}')
    _eve(repo / "node_modules", "0.80.0")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    out = tmp_path / "out" / "rep"
    base = ["--no-hermes", "--no-client-configs", "--no-global-git", "--no-stray-instructions",
            "--no-session-history", "--home-only", "--repos", str(repo), "-o", str(out), "--format", "none"]
    cli.run(base)
    found = {(f["rule"], f["subject"]) for f in json.loads(out.with_suffix(".json").read_text())["findings"]}
    assert ("aistack.vulnerable-version", f"eve:0.80.0:{EVE}") in found
    assert ("aistack.vulnerable-version", f"kirocrew:0.7.0:{KIRO} (GHSA-gf66-cjq8-86rv)") in found
