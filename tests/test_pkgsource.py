"""config.package-source-redirect: pip, uv, Poetry, npm/pnpm, Yarn and Cargo pointed at another registry
(NVIDIA SkillSpector SC10), read as text from machine configs, variables and repos."""
import builtins
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from asca import checkrepo, cli, pkgsource
from asca.model import Severity

RULE = "config.package-source-redirect"
# fixture hosts only (.invalid never resolves); credentials assembled at run time
CORP = "pkgs.corp.example.invalid"
PW = hashlib.sha256(b"pkgsource-fixture").hexdigest()[:20]
CRED_URL = "https://ci" + ":" + PW + "@" + CORP + "/simple?tok" + "en=" + PW[::-1]


def _w(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    return p


def _home(tmp_path) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    return h


def _audit(home, env=None, allow=None):
    return [f for f in pkgsource.audit(home, {}, env={} if env is None else env, allow=allow) if f.rule == RULE]


def _dest(f) -> str:
    m = re.search(r"[a-z+]+://\S*$", f.subject)
    return m.group(0) if m else f.subject


def _sev(findings):
    return sorted((f.severity.name, f.subject.split(":", 1)[1]) for f in findings)


# ------------------------------------------------------------------ pip

@pytest.mark.parametrize("url", ["https://pypi.org/simple", "https://pypi.org/simple/", "https://pypi.python.org/simple"])
def test_plain_pip_conf_with_the_default_index_reports_nothing(tmp_path, url):
    h = _home(tmp_path)
    _w(h / ".config" / "pip" / "pip.conf", f"[global]\nindex-url = {url}\n")
    assert pkgsource.audit(h, {}, env={}) == []


def test_pip_conf_cases(tmp_path):
    h = _home(tmp_path)
    _w(h / ".config" / "pip" / "pip.conf",
       f"[global]\nindex-url = https://{CORP}/simple\nextra-index-url =\n    https://extra.example.invalid/simple\n"
       "    http://plain.example.invalid/simple\nfind-links = /opt/wheels\n[install]\nfind_links = https://links.example.invalid/\n")
    f = _audit(h)
    got = {(x.severity, _dest(x)) for x in f}
    assert (Severity.LOW, f"https://{CORP}/simple") in got
    assert (Severity.MEDIUM, "https://extra.example.invalid/simple") in got
    assert (Severity.HIGH, "http://plain.example.invalid/simple") in got
    assert (Severity.MEDIUM, "https://links.example.invalid/") in got
    assert not any("/opt/wheels" in x.subject for x in f)          # a local wheel folder isn't another server
    assert all(x.location == str(h / ".config" / "pip" / "pip.conf") for x in f)


def test_credentials_in_the_url_are_masked_and_the_query_dropped(tmp_path):
    h = _home(tmp_path)
    _w(h / ".pip" / "pip.conf", f"[global]\r\nextra-index-url = {CRED_URL}\r\n")      # CRLF too
    f = _audit(h)
    assert len(f) == 1 and f[0].severity == Severity.MEDIUM
    blob = json.dumps([x.to_dict() for x in f])
    assert PW not in blob and PW[::-1] not in blob and "ci:" not in blob
    assert f"https://***@{CORP}/simple" in f[0].title


def test_windows_pip_ini_and_pip_config_file(tmp_path):
    h = _home(tmp_path)
    appdata = tmp_path / "AppData" / "Roaming"
    _w(appdata / "pip" / "pip.ini", "[global]\nextra-index-url = https://win.example.invalid/simple\n")
    other = _w(tmp_path / "elsewhere.conf", "[global]\nindex-url = https://cfg.example.invalid/simple\n")
    f = _audit(h, env={"APPDATA": str(appdata), "PIP_CONFIG_FILE": str(other)})
    locs = {Path(x.location).parts[-2:] for x in f}
    assert ("pip", "pip.ini") in locs and (tmp_path.name, "elsewhere.conf") in locs


# ------------------------------------------------------------------ variables

def test_process_environment_variables(tmp_path):
    h = _home(tmp_path)
    env = {"PIP_INDEX_URL": "https://pypi.org/simple", "PIP_EXTRA_INDEX_URL": "https://a.example.invalid/simple",
           "UV_INDEX": "corp=https://uv.example.invalid/simple", "npm_config_registry": "https://npm.example.invalid/",
           "YARN_NPM_REGISTRY_SERVER": "http://yarn.example.invalid", "CARGO_REGISTRIES_MY_REG_INDEX":
           "sparse+https://cargo.example.invalid/index/", "UV_DEFAULT_INDEX": "${MIRROR}"}
    f = _audit(h, env=env)
    by = {x.location: x for x in f}
    assert "env:PIP_INDEX_URL" not in by                              # the default
    assert by["env:PIP_EXTRA_INDEX_URL"].severity == Severity.MEDIUM
    assert by["env:UV_INDEX"].severity == Severity.MEDIUM and "corp" in by["env:UV_INDEX"].subject
    assert by["env:NPM_CONFIG_REGISTRY"].severity == Severity.LOW
    assert by["env:YARN_NPM_REGISTRY_SERVER"].severity == Severity.HIGH
    assert by["env:CARGO_REGISTRIES_MY_REG_INDEX"].severity == Severity.LOW
    u = by["env:UV_DEFAULT_INDEX"]
    assert u.severity == Severity.LOW and "unresolved" in u.title


def test_startup_file_resolves_literals_and_reports_unresolved(tmp_path):
    h = _home(tmp_path)
    _w(h / ".bashrc", f'MIRROR="https://{CORP}"\nexport PIP_INDEX_URL="$MIRROR/simple"\n'
                      'export PIP_EXTRA_INDEX_URL="$(vault read -field=url pkgs)"\n# export UV_INDEX_URL=http://x.invalid\n')
    f = _audit(h, env={"PIP_INDEX_URL": f"https://{CORP}/simple"})
    titles = {x.title for x in f}
    assert any(f"https://{CORP}/simple instead of the default" in t for t in titles)
    assert any("unresolved" in t and "PIP_EXTRA_INDEX_URL" in t for t in titles)
    assert not any("x.invalid" in t for t in titles)                 # commented out
    assert not any(x.location.startswith("env:") for x in f)         # same value as the startup file: one finding


def test_agent_and_mcp_env_blocks(tmp_path):
    h = _home(tmp_path)
    _w(h / ".claude.json", json.dumps({"mcpServers": {"py": {"command": "uvx", "args": ["some-server==1.0"],
                                                             "env": {"PIP_EXTRA_INDEX_URL": "https://e.example.invalid/s"}}}}))
    _w(h / ".claude" / "settings.json", json.dumps({"env": {"NPM_CONFIG_REGISTRY": "https://n.example.invalid/"}}))
    f = _audit(h)
    mcp = [x for x in f if "#mcpServers.py" in x.location]
    assert len(mcp) == 1 and mcp[0].severity == Severity.MEDIUM and "MCP server py" in mcp[0].title
    st = [x for x in f if Path(x.location).name == "settings.json"]
    assert len(st) == 1 and st[0].severity == Severity.LOW


# ------------------------------------------------------------------ npm / Yarn

def test_npmrc_registry_scopes_and_defaults(tmp_path):
    h = _home(tmp_path)
    _w(h / ".npmrc", "registry=https://registry.npmjs.org/\n@openai:registry=https://npm.example.invalid/\n"
                     "@mycorp:registry=https://npm.example.invalid/\n@anthropic-ai:registry=https://registry.npmjs.org/\n"
                     "//npm.example.invalid/:_authToken=${NPM_TOKEN}\n")
    f = _audit(h)
    assert _sev(f) == [("HIGH", "npm:@openai:registry:@openai:https://npm.example.invalid/"),
                       ("LOW", "npm:@mycorp:registry:@mycorp:https://npm.example.invalid/")]
    _w(h / ".npmrc", "registry=${MY_REGISTRY}\n")
    f = _audit(h)
    assert len(f) == 1 and f[0].severity == Severity.LOW and "unresolved" in f[0].title


def test_yarnrc_and_yarnrc_yml(tmp_path):
    h = _home(tmp_path)
    _w(h / ".yarnrc", 'registry "https://registry.yarnpkg.com"\n"@google:registry" "https://y1.example.invalid"\n')
    _w(h / ".yarnrc.yml", "npmRegistryServer: \"https://y2.example.invalid\"\nnpmScopes:\n  anthropic-ai:\n"
                          "    npmRegistryServer: \"https://y3.example.invalid\"\n  corp:\n    npmRegistryServer: https://y4.example.invalid\n")
    got = {(x.severity, _dest(x)) for x in _audit(h)}
    assert got == {(Severity.HIGH, "https://y1.example.invalid"), (Severity.LOW, "https://y2.example.invalid"),
                   (Severity.HIGH, "https://y3.example.invalid"), (Severity.LOW, "https://y4.example.invalid")}


# ------------------------------------------------------------------ uv / Poetry / Cargo

UV_TOML = """index-url = "https://u1.example.invalid/simple"
extra-index-url = ["https://u2.example.invalid/simple", "https://pypi.org/simple"]

[[index]]
name = "corp"
url = "https://u3.example.invalid/simple"
explicit = true

[[index]]
name = "extra"
url = "https://u4.example.invalid/simple"

[pip]
extra-index-url = ["http://u5.example.invalid/simple"]
"""

PYPROJECT = '''[project]
name = "demo"
description = """multi-line
[tool.uv]
index-url = "https://not-a-table.example.invalid"
"""

[tool.uv]
index = [{ name = "def", url = "https://p1.example.invalid/simple", default = true }]

[[tool.poetry.source]]
name = "corp"
url = "https://p2.example.invalid/simple"
priority = "supplemental"

[[tool.poetry.source]]
name = "private"
url = "https://p3.example.invalid/simple"
priority = "explicit"

[[tool.poetry.source]]
name = "mirror"
url = "https://p4.example.invalid/simple"

[[tool.poetry.source]]
name = "PyPI"
priority = "primary"
'''

CARGO = """[source.crates-io]
replace-with = "corp"

[source.corp]
registry = "sparse+https://c1.example.invalid/index/"

[registries.internal]
index = "https://c2.example.invalid/git/index"

[registries.crates-io]
protocol = "sparse"
"""


def test_uv_toml(tmp_path):
    h = _home(tmp_path)
    _w(h / ".config" / "uv" / "uv.toml", UV_TOML)
    got = {(x.severity, _dest(x)) for x in _audit(h)}
    assert got == {(Severity.LOW, "https://u1.example.invalid/simple"), (Severity.MEDIUM, "https://u2.example.invalid/simple"),
                   (Severity.LOW, "https://u3.example.invalid/simple"), (Severity.MEDIUM, "https://u4.example.invalid/simple"),
                   (Severity.HIGH, "http://u5.example.invalid/simple")}


def test_cargo_config(tmp_path):
    h = _home(tmp_path)
    _w(h / ".cargo" / "config.toml", CARGO)
    got = {(x.severity, _dest(x)) for x in _audit(h)}
    assert got == {(Severity.LOW, "sparse+https://c1.example.invalid/index/"),
                   (Severity.LOW, "https://c2.example.invalid/git/index")}
    _w(h / ".cargo" / "config.toml", '[source.crates-io]\nreplace-with = "vendored-sources"\n\n'
                                     '[source.vendored-sources]\ndirectory = "vendor"\n')
    assert _audit(h) == []                                            # cargo vendor: no server
    _w(h / ".cargo" / "config.toml", '[source.crates-io]\nreplace-with = "m"\n[source.m]\n'
                                     'registry = "sparse+https://index.crates.io/"\n')
    assert _audit(h) == []                                            # crates.io itself


def _expected_pyproject(repo=True):
    up = 1 if repo else 0
    return {(Severity(1 + up), "https://p1.example.invalid/simple"), (Severity(2 + up), "https://p2.example.invalid/simple"),
            (Severity(1 + up), "https://p3.example.invalid/simple"), (Severity(1 + up), "https://p4.example.invalid/simple")}


@pytest.mark.parametrize("fallback", [False, True])
def test_repo_pyproject_uv_and_poetry_with_and_without_tomllib(tmp_path, monkeypatch, fallback):
    if fallback:                                                       # Python 3.10 has no tomllib
        real_import = builtins.__import__

        def no_tomllib(name, *a, **k):
            if name == "tomllib":
                raise ImportError(name)
            return real_import(name, *a, **k)
        monkeypatch.setattr(builtins, "__import__", no_tomllib)
    repo = tmp_path / "repo"
    _w(repo / "pyproject.toml", PYPROJECT)
    f = pkgsource.audit_repo(repo)
    got = {(x.severity, _dest(x)) for x in f}
    assert got == _expected_pyproject()
    assert not any("not-a-table" in x.subject for x in f)


def test_mini_toml_matches_tomllib_on_the_fixtures():
    tomllib = pytest.importorskip("tomllib")
    for text in (UV_TOML, PYPROJECT, CARGO):
        assert pkgsource._Toml(text).load() == tomllib.loads(text)


def test_broken_toml_is_reported_not_passed(tmp_path):
    pytest.importorskip("tomllib")
    repo = tmp_path / "repo"
    _w(repo / "uv.toml", 'index-url = "https://x.example.invalid\n')
    f = pkgsource.audit_repo(repo)
    assert [x.rule for x in f] == ["scanner.parse-error"]


# ------------------------------------------------------------------ repos

def test_repo_findings_are_one_level_higher(tmp_path):
    repo = tmp_path / "repo"
    _w(repo / "requirements.txt", "--extra-index-url https://r1.example.invalid/simple\n-i https://pypi.org/simple\n"
                                  "requests==2.32.3  # --index-url http://comment.example.invalid\n")
    _w(repo / "requirements" / "dev.txt", "--index-url=http://r2.example.invalid/simple\n")
    _w(repo / ".npmrc", "@modelcontextprotocol:registry=https://r3.example.invalid/\n")
    _w(repo / "web" / ".yarnrc.yml", "npmRegistryServer: https://r4.example.invalid\n")
    _w(repo / ".cargo" / "config.toml", '[registries.x]\nindex = "https://r5.example.invalid/index"\n')
    _w(repo / "pip.conf", "[global]\nindex-url = https://r6.example.invalid/simple\n")
    _w(repo / ".mcp.json", json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "x@1.0.0"],
                                                            "env": {"NPM_CONFIG_REGISTRY": "https://r7.example.invalid/"}}}}))
    _w(repo / "tests" / "fixtures" / ".npmrc", "registry=http://fixture.example.invalid/\n")    # not read
    _w(repo / "node_modules" / "x" / ".npmrc", "registry=http://dep.example.invalid/\n")         # not read
    got = {(x.severity, _dest(x)) for x in pkgsource.audit_repo(repo)}
    assert got == {(Severity.HIGH, "https://r1.example.invalid/simple"),
                   (Severity.CRITICAL, "http://r2.example.invalid/simple"),
                   (Severity.CRITICAL, "https://r3.example.invalid/"),
                   (Severity.MEDIUM, "https://r4.example.invalid"),
                   (Severity.MEDIUM, "https://r5.example.invalid/index"),
                   (Severity.MEDIUM, "https://r6.example.invalid/simple"),
                   (Severity.MEDIUM, "https://r7.example.invalid/")}


def test_loopback_http_is_not_the_http_case(tmp_path):
    h = _home(tmp_path)
    _w(h / ".npmrc", "registry=http://localhost:4873/\n")             # a local Verdaccio
    f = _audit(h)
    assert len(f) == 1 and f[0].severity == Severity.LOW


# ------------------------------------------------------------------ allow file, CLI

def test_registry_allow_lowers_to_info(tmp_path):
    h = _home(tmp_path)
    _w(h / ".npmrc", f"registry=https://{CORP}/npm/\n")
    _w(h / ".config" / "pip" / "pip.conf", f"[global]\nextra-index-url = https://mirror.{CORP}/simple\n"
                                           "index-url = https://other.example.invalid/simple\n")
    allow_file = _w(tmp_path / "allow.txt", "# our mirrors\npkgs.corp.example.invalid\n")
    f = _audit(h, allow=pkgsource.load_allow([allow_file]))
    sev = {_dest(x): x.severity for x in f}
    assert sev == {f"https://{CORP}/npm/": Severity.INFO, f"https://mirror.{CORP}/simple": Severity.INFO,
                   "https://other.example.invalid/simple": Severity.LOW}


def _cli_home(tmp_path, monkeypatch):
    h = _home(tmp_path)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    _w(h / ".npmrc", "@openai:registry=https://cli.example.invalid/\n")
    return h


def _run(argv, capsys):
    rc = cli.run(argv)
    return rc, capsys.readouterr()


def test_cli_reports_and_opt_out(tmp_path, monkeypatch, capsys):
    h = _cli_home(tmp_path, monkeypatch)
    base = ["--home-only", "--no-hermes", "--format", "json", "-o", str(tmp_path / "r" / "x.json")]
    _run(base, capsys)
    data = json.loads((tmp_path / "r" / "x.json").read_text(encoding="utf-8"))
    hits = [f for f in data["findings"] if f["rule"] == RULE]
    assert len(hits) == 1 and hits[0]["severity"] == "high" and hits[0]["location"] == str(h / ".npmrc")
    _run(base + ["--no-package-source-redirect"], capsys)
    data = json.loads((tmp_path / "r" / "x.json").read_text(encoding="utf-8"))
    assert not [f for f in data["findings"] if f["rule"] == RULE]


def test_cli_bad_allow_file_exits_2(tmp_path, monkeypatch, capsys):
    _cli_home(tmp_path, monkeypatch)
    bad = _w(tmp_path / "allow.txt", "not a host!\n")
    rc, out = _run(["--home-only", "--no-hermes", "--format", "none", "-o", str(tmp_path / "r" / "x.json"),
                    "--registry-allow", str(bad)], capsys)
    assert rc == 2 and "--registry-allow" in out.err
    rc, out = _run(["check-repo", str(tmp_path), "--registry-allow", str(bad)], capsys)
    assert rc == 2 and "--registry-allow" in out.err


def test_check_repo_and_its_flags(tmp_path, capsys):
    repo = tmp_path / "take-home"
    _w(repo / ".git" / "HEAD", "ref: refs/heads/main\n")
    _w(repo / ".npmrc", f"registry=https://{CORP}/\n")
    rc, out = _run(["check-repo", str(repo), "--json"], capsys)
    hits = [f for f in json.loads(out.out)["findings"] if f["rule"] == RULE]
    assert len(hits) == 1 and hits[0]["severity"] == "medium"
    allow = _w(tmp_path / "allow.txt", CORP + "\n")
    rc, out = _run(["check-repo", str(repo), "--json", "--registry-allow", str(allow)], capsys)
    hits = [f for f in json.loads(out.out)["findings"] if f["rule"] == RULE]
    assert [h["severity"] for h in hits] == ["info"] and rc == 0
    rc, out = _run(["check-repo", str(repo), "--json", "--no-package-source-redirect"], capsys)
    assert not [f for f in json.loads(out.out)["findings"] if f["rule"] == RULE]


def test_repos_flag_runs_the_repo_check(tmp_path, monkeypatch, capsys):
    _cli_home(tmp_path, monkeypatch)
    repo = tmp_path / "work" / "proj"
    _w(repo / ".git" / "HEAD", "ref: refs/heads/main\n")
    _w(repo / "requirements.txt", "--extra-index-url https://repo.example.invalid/simple\nrequests\n")
    _run(["--home-only", "--no-hermes", "--repos", str(tmp_path / "work"), "--format", "none",
          "-o", str(tmp_path / "r" / "x.json")], capsys)
    data = json.loads((tmp_path / "r" / "x.json").read_text(encoding="utf-8"))
    hits = [f for f in data["findings"] if f["rule"] == RULE and "repo.example.invalid" in f["subject"]]
    assert len(hits) == 1 and hits[0]["severity"] == "high"


def test_nothing_is_executed(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("executed something")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    h = _home(tmp_path)
    marker = tmp_path / "ran"
    _w(h / ".bashrc", f'export PIP_INDEX_URL="$(touch {marker.as_posix()})"\n')
    _w(h / ".npmrc", f"registry=`touch {marker.as_posix()}`\n")
    f = _audit(h)
    assert len(f) == 2 and all("unresolved" in x.title for x in f)
    assert not marker.exists()


def test_fingerprints_do_not_hold_credentials_or_line_numbers(tmp_path):
    h = _home(tmp_path)
    p = _w(h / ".npmrc", f"registry={CRED_URL}\n")
    a = _audit(h)
    _w(p, "\n\n# moved\n" + p.read_text(encoding="utf-8"))
    b = _audit(h)
    assert [x.fingerprint for x in a] == [x.fingerprint for x in b]
    assert PW not in a[0].subject


def test_yarnrc_yml_yamlmini_cant_read_still_gives_the_keys(tmp_path):
    h = _home(tmp_path)
    _w(h / ".yarnrc.yml", 'npmRegistryServer: "https://y5.example.invalid"\nnodeModulesHoistPattern: [\n  "*"\n]\n'
                          "npmScopes:\n  openai:\n    npmRegistryServer: https://y6.example.invalid  # scope\n")
    got = {(x.severity, _dest(x)) for x in _audit(h)}
    assert got == {(Severity.LOW, "https://y5.example.invalid"), (Severity.HIGH, "https://y6.example.invalid")}


def test_registry_allow_keeps_plain_http_high(tmp_path):
    """Bora 2026-12-26: an approved host over plain http can still be tampered with in transit."""
    h = _home(tmp_path)
    _w(h / ".npmrc", f"registry=http://{CORP}/npm/\n")
    _w(h / ".config" / "pip" / "pip.conf", f"[global]\nextra-index-url = https://mirror.{CORP}/simple\n")
    _w(h / ".yarnrc", "registry \"http://localhost:4873/\"\n")       # loopback http: graded as before (low)
    allow_file = _w(tmp_path / "allow.txt", CORP + "\n")
    allow = pkgsource.load_allow([allow_file])
    f = _audit(h, allow=allow)
    by = {_dest(x): x for x in f}
    assert {d: x.severity for d, x in by.items()} == {
        f"http://{CORP}/npm/": Severity.HIGH, f"https://mirror.{CORP}/simple": Severity.INFO,
        "http://localhost:4873/": Severity.LOW}
    hx = by[f"http://{CORP}/npm/"]
    assert "approved" in hx.title and "unencrypted" in hx.title
    assert "--registry-allow" in hx.detail and "unencrypted" in hx.detail and "plain http" in hx.detail
    assert "https" in hx.remediation and "Nothing to do" not in hx.remediation
    # the fingerprint is the same as without the allow file (subject holds no grade)
    plain = {_dest(x): x.fingerprint for x in _audit(h)}
    assert plain[f"http://{CORP}/npm/"] == hx.fingerprint
    # the stats count the approved-over-http finding (info ones aren't counted)
    st: dict = {}
    pkgsource.audit(h, st, env={}, allow=allow)
    assert st["package_source_redirects"] == 2


def test_registry_allow_http_in_repo_is_one_higher(tmp_path):
    repo = tmp_path / "r"
    _w(repo / ".npmrc", f"registry=http://{CORP}/\n")
    _w(repo / "requirements.txt", f"--extra-index-url https://{CORP}/simple\nx==1\n")
    allow = {CORP: "registry-allow"}
    sev = {_dest(x): x.severity for x in pkgsource.audit_repo(repo, allow=allow) if x.rule == RULE}
    assert sev == {f"http://{CORP}/": Severity.CRITICAL, f"https://{CORP}/simple": Severity.INFO}
