"""agent.guard-hook-effective for OpenCode guard plugins (asca.opencodeguard): CrowdStrike Falcon Guardian's
OpenCode collector switched off, blocked, not installed, set to failureMode "open", or with invalid options."""
import hashlib
import json
import plistlib
from pathlib import Path

import pytest

from asca import fsutil, guardhook, opencodeguard

PKG = "@crowdstrike/falcon-guardian-opencode-collector"
TOKEN = "cs-" + hashlib.sha256(b"asca-ocguard-test").hexdigest()[:40]        # fake CS_AIDR_TOKEN, built at run time


def _w(p: Path, doc) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return p


def _cfg(home: Path) -> Path:
    return home / ".config" / "opencode" / "opencode.json"


def install(home: Path, spec="latest", version="1.1.0", gen="1") -> Path:
    d = home / ".cache" / "opencode" / "npm" / f"{PKG}@{spec}" / gen / "node_modules" / PKG
    _w(d / "package.json", {"name": PKG, "version": version})
    return d


def entry(**options) -> dict:
    return {"package": PKG, "options": options} if options else {"package": PKG}


def _run(home, **kw):
    stats = {}
    kw.setdefault("env", {})
    fs = guardhook.audit_opencode(home, stats, **kw)
    return [f for f in fs if f.subject.startswith("opencode-")], stats


def _sev(fs):
    return sorted((f.severity.name, f.subject.split(":")[0]) for f in fs)


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    return h


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"
    r.mkdir()
    return r


def test_rule_is_the_guard_hook_rule():
    assert opencodeguard.RULE == guardhook.RULE


# --------------------------------------------------------------- loaded / fail open / invalid
def test_installed_default_fails_closed_is_info(home):
    _w(_cfg(home), {"$schema": "https://opencode.ai/config.json", "plugins": [entry()]})
    install(home)
    fs, stats = _run(home)
    assert _sev(fs) == [("INFO", "opencode-guard")]
    assert "closed (default)" in fs[0].detail and "1.1.0" in fs[0].detail
    assert "-falcon-guardian" in fs[0].detail                    # user-level: a repo can switch it off
    assert stats["guard_hooks"] == 1


def test_fail_open_is_medium_and_says_so_with_rejected_base_url(home):
    _w(_cfg(home), {"plugins": [entry(failureMode="open")]})
    install(home)
    fs, _ = _run(home)
    assert _sev(fs) == [("MEDIUM", "opencode-failopen")]
    assert "failureMode\": \"closed\"" in fs[0].remediation and "isn't set" in fs[0].detail
    _w(_cfg(home), {"plugins": [entry(failureMode="open", baseURL="https://aidr.example.net/aiguard")]})
    fs, _ = _run(home)
    assert _sev(fs) == [("MEDIUM", "opencode-failopen")] and "never can" in fs[0].title
    _w(_cfg(home), {"plugins": [entry(failureMode="open", baseURL="https://api.us-2.crowdstrike.com/aidr/aiguard")]})
    assert _sev(_run(home)[0]) == [("MEDIUM", "opencode-failopen")]


@pytest.mark.parametrize("opts", [{"failureMode": "Open"}, {"failureMode": "allow"}, {"timeout": "30"},
                                  {"timeout": True}, {"baseURL": 5}, {"baseURL": "http://api.crowdstrike.com"},
                                  {"baseURL": "https://crowdstrike.com.evil.example"}])
def test_invalid_options_block_everything_low(home, opts):
    _w(_cfg(home), {"plugins": [entry(**opts)]})
    install(home)
    fs, _ = _run(home)
    assert _sev(fs) == [("LOW", "opencode-invalid")]


def test_closed_explicit_and_other_keys_ignored(home):
    _w(_cfg(home), {"plugins": [entry(failureMode="closed", timeout=10, baseURL="https://api.crowdstrike.com/x",
                                      extra=True)]})
    install(home)
    assert _sev(_run(home)[0]) == [("INFO", "opencode-guard")]


def test_v1_plugin_key_tuple_form(home):
    _w(_cfg(home), {"plugin": [["@crowdstrike/falcon-guardian-opencode-collector", {"failureMode": "open"}]]})
    install(home)
    fs, _ = _run(home)
    assert _sev(fs) == [("MEDIUM", "opencode-failopen")] and fs[0].location.endswith("#plugin[0]")


def test_jsonc_with_comments_and_trailing_commas(home):
    text = ('{\n  // guard\n  "plugins": [\n    {\n      "package": "@crowdstrike/falcon-guardian-opencode-collector",\n'
            '      "options": { "failureMode": "open" },\n    },\n  ],\n}\n')
    _w(home / ".config/opencode/opencode.jsonc", text)
    install(home)
    assert _sev(_run(home)[0]) == [("MEDIUM", "opencode-failopen")]


def test_later_entry_of_same_package_replaces_options(home):
    _w(_cfg(home), {"plugins": [entry(failureMode="closed")]})
    _w(home / "extra.json", {"plugins": [entry(failureMode="open")]})
    install(home)
    fs, _ = _run(home, env={"OPENCODE_CONFIG": str(home / "extra.json")})
    assert _sev(fs) == [("MEDIUM", "opencode-failopen")] and "extra.json" in fs[0].location


# --------------------------------------------------------------- not installed
def test_declared_not_installed(home, root):
    _w(_cfg(home), {"plugins": [PKG]})
    fs, _ = _run(home)
    assert _sev(fs) == [("MEDIUM", "opencode-notinstalled")] and "opencode service restart" in fs[0].remediation
    _w(_cfg(home), {})
    _w(root / "etc/opencode/opencode.json", {"plugins": [PKG]})
    fs, _ = _run(home, root=root, platform="linux")
    assert _sev(fs) == [("MEDIUM", "opencode-notinstalled")] and "/etc/opencode" in fs[0].location.replace("\\", "/")
    install(home)
    assert _sev(_run(home, root=root, platform="linux")[0]) == [("INFO", "opencode-guard")]


def test_version_spec_uses_its_own_cache_folder_and_rejected_generations(home):
    _w(_cfg(home), {"plugins": [PKG + "@1.1.0"]})
    install(home)                                                 # @latest: not the folder 1.1.0 installs into
    assert _sev(_run(home)[0]) == [("MEDIUM", "opencode-notinstalled")]
    d = install(home, spec="1.1.0", gen="2")
    (d.parents[3] / "2.rejected").mkdir()                          # npm.ts skips a generation marked rejected
    assert _sev(_run(home)[0]) == [("MEDIUM", "opencode-notinstalled")]
    install(home, spec="1.1.0", gen="1", version="1.0.1")
    fs, _ = _run(home)
    assert _sev(fs) == [("INFO", "opencode-guard")] and "1.0.1" in fs[0].detail


def test_xdg_cache_and_config_dir(home, tmp_path):
    cfg, cache = tmp_path / "cfgdir", tmp_path / "xcache"
    _w(cfg / "opencode.json", {"plugins": [PKG]})
    _w(cache / "opencode/npm" / f"{PKG}@latest" / "3/node_modules" / PKG / "package.json", {"name": PKG})
    fs, _ = _run(home, env={"OPENCODE_CONFIG_DIR": str(cfg), "XDG_CACHE_HOME": str(cache)})
    assert _sev(fs) == [("INFO", "opencode-guard")]


def test_git_spec_cache_key(home):
    spec = "github:CrowdStrike/falcon-guardian-opencode-collector"
    _w(_cfg(home), {"plugins": [spec]})
    assert _sev(_run(home)[0]) == [("MEDIUM", "opencode-notinstalled")]
    key = "git-falcon-guardian-opencode-collector-" + hashlib.sha256(spec.encode()).hexdigest()[:12]
    _w(home / ".cache/opencode/npm" / key / "1/node_modules" / PKG / "package.json", {"name": PKG})
    assert _sev(_run(home)[0]) == [("INFO", "opencode-guard")]


def test_local_plugin_folder_discovered_and_configured(home, tmp_path):
    d = home / ".config/opencode/plugins/falcon"
    _w(d / "package.json", {"name": PKG, "version": "1.1.0"})
    fs, stats = _run(home)
    assert _sev(fs) == [("INFO", "opencode-guard")] and stats["guard_hooks"] == 1
    other = tmp_path / "vendor/collector"
    _w(other / "package.json", {"name": PKG})
    _w(_cfg(home), {"plugins": [{"package": str(other), "options": {"failureMode": "open"}}]})
    fs, _ = _run(home)
    # the discovered folder loads first, so its (default) options run; the configured copy is a duplicate ID
    assert _sev(fs) == [("INFO", "opencode-guard")]
    import shutil
    shutil.rmtree(d)
    assert _sev(_run(home)[0]) == [("MEDIUM", "opencode-failopen")]


def test_unrelated_plugins_are_not_guards(home, tmp_path):
    d = tmp_path / "mine"
    _w(d / "package.json", {"name": "my-opencode-guard"})
    _w(_cfg(home), {"plugins": ["opencode-guard", "@crowdstrike/aidr", "falcon-guardian-opencode-collector",
                                "@crowdstrike/falcon-guardian-opencode-collector-extra", str(d), "./nope",
                                "-falcon-guardian"]})
    fs, stats = _run(home)
    assert fs == [] and stats["guard_hooks"] == 0


# --------------------------------------------------------------- switched off / blocked
@pytest.mark.parametrize("sel", ["-falcon-guardian", "-*"])
def test_switched_off_by_later_removal(home, sel):
    _w(_cfg(home), {"plugins": [PKG]})
    _w(home / "extra.json", {"plugins": [sel]})
    install(home)
    fs, _ = _run(home, env={"OPENCODE_CONFIG": str(home / "extra.json")})
    assert _sev(fs) == [("MEDIUM", "opencode-off")] and sel in fs[0].title
    assert "extra.json" in fs[0].location


def test_removal_before_the_add_or_other_prefix_does_nothing(home):
    _w(_cfg(home), {"plugins": ["-falcon-guardian", "-falcon.*", "-opencode.*", PKG]})
    install(home)
    assert _sev(_run(home)[0]) == [("INFO", "opencode-guard")]


def test_reenabled_by_later_selector(home):
    _w(_cfg(home), {"plugins": [PKG, "-*", "*"]})
    install(home)
    assert _sev(_run(home)[0]) == [("INFO", "opencode-guard")]


def test_managed_add_applies_after_user_removal(home, root):
    _w(_cfg(home), {"plugins": [PKG, "-falcon-guardian"]})
    _w(root / "etc/opencode/opencode.json", {"plugins": [PKG]})
    install(home)
    fs, _ = _run(home, root=root, platform="linux")
    assert _sev(fs) == [("INFO", "opencode-guard")] and "managed config" in fs[0].detail


def test_managed_removal_of_managed_guard(home, root):
    _w(root / "etc/opencode/opencode.json", {"plugins": [PKG]})
    _w(root / "etc/opencode/opencode.jsonc", {"plugins": ["-falcon-guardian"]})
    install(home)
    assert _sev(_run(home, root=root, platform="linux")[0]) == [("MEDIUM", "opencode-off")]


def test_plugin_use_deny_policy(home, root):
    _w(_cfg(home), {"plugins": [PKG]})
    install(home)
    _w(root / "etc/opencode/opencode.json", {"policies": [
        {"action": "plugin.use", "resource": "@crowdstrike/*", "effect": "deny"}]})
    fs, _ = _run(home, root=root, platform="linux")
    assert _sev(fs) == [("MEDIUM", "opencode-blocked")] and "opencode.json" in fs[0].location
    _w(root / "etc/opencode/opencode.json", {"policies": [
        {"action": "plugin.use", "resource": "*", "effect": "deny"},
        {"action": "plugin.use", "resource": PKG, "effect": "allow"}]})
    assert _sev(_run(home, root=root, platform="linux")[0]) == [("INFO", "opencode-guard")]
    # managed policies outrank user ones: a user allow doesn't lift a managed deny
    _w(root / "etc/opencode/opencode.json", {"policies": [{"action": "plugin.use", "resource": "*", "effect": "deny"}]})
    _w(_cfg(home), {"plugins": [PKG], "policies": [{"action": "plugin.use", "resource": "*", "effect": "allow"}]})
    assert _sev(_run(home, root=root, platform="linux")[0]) == [("MEDIUM", "opencode-blocked")]


# --------------------------------------------------------------- managed sources per platform
def test_darwin_plist_and_system_dir(home, root):
    prefs = root / "Library/Managed Preferences"
    prefs.mkdir(parents=True)
    (prefs / "ai.opencode.managed.plist").write_bytes(plistlib.dumps(
        {"PayloadUUID": "x", "plugins": [{"package": PKG, "options": {"failureMode": "open"}}]}))
    install(home)
    fs, _ = _run(home, root=root, platform="darwin", env={"USER": "someone"})
    assert _sev(fs) == [("MEDIUM", "opencode-failopen")] and "ai.opencode.managed.plist" in fs[0].location
    # the per-user plist is more specific and wins; the machine one is then not read
    (prefs / "someone").mkdir()
    (prefs / "someone/ai.opencode.managed.plist").write_bytes(plistlib.dumps({"model": "x"}))
    assert _run(home, root=root, platform="darwin", env={"USER": "someone"})[0] == []
    _w(root / "Library/Application Support/opencode/opencode.json", {"plugins": [PKG]})
    fs, _ = _run(home, root=root, platform="darwin", env={"USER": "someone"})
    assert _sev(fs) == [("INFO", "opencode-guard")]


def test_windows_registry_and_programdata(home, root):
    reg = {"OPENCODE": json.dumps({"plugins": [{"package": PKG, "options": {"failureMode": "open"}}]})}
    install(home)
    fs, _ = _run(home, root=root, platform="win32", registry=reg)
    assert _sev(fs) == [("MEDIUM", "opencode-failopen")] and fs[0].location.startswith("Registry: HKLM")
    fs, _ = _run(home, root=root, platform="win32", registry={})
    assert fs == []
    _w(root / "ProgramData/opencode/opencode.json", {"plugins": [PKG + "@^1.1.0"]})
    fs, _ = _run(home, root=root, platform="win32", registry={})
    assert _sev(fs) == [("MEDIUM", "opencode-notinstalled")]


@pytest.mark.parametrize("spec,kind", [
    ("git+https://github.com/CrowdStrike/falcon-guardian-opencode-collector.git", "git"),
    ("github:CrowdStrike/falcon-guardian-opencode-collector#v1.1.0", "git"),
    ("CrowdStrike/falcon-guardian-opencode-collector", "git"),
    (PKG + "@latest", "registry"), (PKG, "registry"),
    ("github:someone/falcon-guardian-opencode-collector-fork", None), (PKG + "-extra", None),
    ("fake@npm:" + PKG, None), (PKG + "@npm:other", None)])
def test_classify(spec, kind, home):
    g = opencodeguard.classify(spec, None, home)
    assert (g or {}).get("kind") == kind


def test_windows_cache_key_is_sanitized():
    assert opencodeguard._sanitize(PKG + "@>=1 <2", "win32") == PKG + "@_=1 _2"
    assert opencodeguard._sanitize(PKG + "@>=1 <2", "linux") == PKG + "@>=1 <2"
    assert str(opencodeguard._win_system_dir({"SystemRoot": "D:\\Windows"})).startswith("D:")


def test_home_only_reads_no_system_source(home, root):
    _w(root / "etc/opencode/opencode.json", {"plugins": [PKG]})
    fs, stats = _run(home, root=None, platform="linux")
    assert fs == [] and stats["guard_hooks"] == 0


def test_env_config_content(home):
    install(home)
    fs, _ = _run(home, env={"OPENCODE_CONFIG_CONTENT": json.dumps({"plugins": [entry(failureMode="open")]})})
    assert _sev(fs) == [("MEDIUM", "opencode-failopen")] and fs[0].location.startswith("$OPENCODE_CONFIG_CONTENT")


def test_unparseable_configs_dont_crash(home, root):
    _w(_cfg(home), "{nope")
    _w(root / "etc/opencode/opencode.jsonc", '{"plugins": 5}')
    _w(home / ".config/opencode/plugins/x/package.json", "not json")
    fs, _ = _run(home, root=root, platform="linux", env={"OPENCODE_CONFIG_CONTENT": "{"})
    assert fs == []


def test_token_value_never_shown(home):
    _w(_cfg(home), {"plugins": [entry(failureMode="open")]})
    install(home)
    fs, _ = _run(home, env={"CS_AIDR_TOKEN": TOKEN})
    assert "CS_AIDR_TOKEN is set" in fs[0].detail
    assert all(TOKEN not in json.dumps(f.to_dict()) for f in fs)


def test_claude_guard_hook_audit_and_permission_surface_stay_separate(home):
    from asca.inventory import permsurface
    _w(_cfg(home), {"plugins": [entry(failureMode="open")]})
    install(home)
    fs = guardhook.audit(home, {}, env={})
    assert not [f for f in fs if f.subject.startswith("opencode-")]
    s = permsurface._claude(home, "2.1.300", {}, False, [], fs)
    assert s["guard hooks that won't run"]["value"] == []


def test_never_runs_anything(home, monkeypatch):
    import os
    import subprocess

    def boom(*a, **k):
        raise AssertionError("opencodeguard must not start a process")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(os, "system", boom)
    d = install(home)
    (d / "index.js").write_text("require('fs').writeFileSync('PWNED', '')", encoding="utf-8")
    _w(_cfg(home), {"plugins": [entry(failureMode="open")]})
    assert _sev(_run(home)[0]) == [("MEDIUM", "opencode-failopen")]
    assert not list(home.rglob("PWNED"))


# --------------------------------------------------------------- CLI
def test_cli_switch(tmp_path, monkeypatch):
    from asca import cli
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    home = tmp_path / "h"
    home.mkdir()
    for k in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(k, str(home))
    for k in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG_CONTENT"):
        monkeypatch.delenv(k, raising=False)
    _w(_cfg(home), {"plugins": [entry(failureMode="open")]})
    install(home)
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--no-hermes", "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text(encoding="utf-8"))
    hits = [f for f in rep["findings"] if f["rule"] == guardhook.RULE and f["subject"].startswith("opencode-")]
    assert [(f["severity"], f["subject"].split(":")[0]) for f in hits] == [("medium", "opencode-failopen")]
    assert rep["stats"]["guard_hooks"] == 1
    cli.run(["--home-only", "--no-hermes", "--no-opencode-guard", "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert not [f for f in rep["findings"] if f["subject"].startswith("opencode-")]
    cli.run(["--home-only", "--no-hermes", "--no-guard-hooks", "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert not [f for f in rep["findings"] if f["rule"] == guardhook.RULE]


def test_cli_wraps_the_check_in_guard(tmp_path, monkeypatch):
    from asca import cli

    def refused(*a, **k):
        raise PermissionError(13, "Permission denied", str(tmp_path / "etc/opencode"))

    monkeypatch.setattr(opencodeguard, "audit", refused)
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    home = tmp_path / "h"
    home.mkdir()
    for k in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(k, str(home))
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--no-hermes", "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text(encoding="utf-8"))
    skipped = [f for f in rep["findings"] if f["rule"] == "scanner.check-skipped"]
    assert len(skipped) == 1 and Path(skipped[0]["location"]).parts[-2:] == ("etc", "opencode")
    assert len({f["rule"] for f in rep["findings"]}) > 1                         # the rest of the audit still ran
