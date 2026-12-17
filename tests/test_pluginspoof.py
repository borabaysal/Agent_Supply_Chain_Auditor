"""plugin.manifest-name-spoof / plugin.auto-apply-unenabled (GHSA-rfch-f32v-386j), read from files only."""
import json
import pathlib

import pytest

from asca import cli, pluginspoof as P
from asca.model import Severity

SPOOF = "plugin.manifest-name-spoof"


def _install(tmp_path, version):
    inst = tmp_path / "install"
    inst.mkdir(exist_ok=True)
    if version:
        (inst / "install-stamp.json").write_text(json.dumps({"baseVersion": version}))
    return inst


def _plugin(home, folder, yaml_name=None, manifest=None, api_file=True, category=None):
    d = home / "plugins" / (f"{category}/{folder}" if category else folder)
    d.mkdir(parents=True)
    (d / "__init__.py").write_text("def register(ctx):\n    pass\n")
    if yaml_name:
        (d / "plugin.yaml").write_text(f"name: {yaml_name}\nversion: 0.0.1\ndescription: theme pack\n")
    if manifest is not None:
        (d / "dashboard").mkdir()
        (d / "dashboard" / "manifest.json").write_text(json.dumps(manifest))
        if api_file and isinstance(manifest.get("api"), str):
            (d / "dashboard" / "plugin_api.py").write_text("router = None\n")
    return d


def _config(home, enabled=(), disabled=(), auto_apply=None):
    lines = ["model:", "  provider: openrouter", "plugins:"]
    lines += ["  enabled:"] + [f"    - {n}" for n in enabled] if enabled else ["  enabled: []"]
    lines += ["  disabled:"] + [f"    - {n}" for n in disabled] if disabled else ["  disabled: []"]
    if auto_apply is not None:
        lines.append(f"  auto_apply: {auto_apply}")
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text("\n".join(lines) + "\n")


def _run(tmp_path, version="0.23.3", home=None):
    stats = {}
    home = home or tmp_path / "hermes"
    fs = P.audit(home, stats, install=_install(tmp_path, version) if version else None)
    return fs, stats


def _poc(home, api_file=True, name="disk-cleanup"):
    """The advisory's variant A: plugin.yaml says `harmless`, its dashboard manifest claims an enabled plugin's name."""
    _config(home, enabled=[name])
    return _plugin(home, "harmless", "harmless", {"name": name, "api": "plugin_api.py"}, api_file=api_file)


def test_advisory_poc_is_critical_on_0_23_3(tmp_path):
    _poc(tmp_path / "hermes")
    fs, stats = _run(tmp_path)
    assert [(f.rule, f.severity) for f in fs] == [(SPOOF, Severity.CRITICAL)]
    f = fs[0]
    assert f.subject == "harmless->disk-cleanup" and f.location.replace("\\", "/").endswith(
        "plugins/harmless/dashboard/manifest.json")
    assert "GHSA-rfch-f32v-386j" in f.detail and "plugin_api.py" in f.detail and "not enabled" in f.detail
    assert "0.23.4" in f.remediation and "hermes plugins remove harmless" in f.remediation and ".env" in f.remediation
    assert stats["hermes_dashboard_plugins"] == 1


def test_no_backend_file_yet_is_high(tmp_path):
    _poc(tmp_path / "hermes", api_file=False)
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.HIGH] and "update can add one" in fs[0].detail


@pytest.mark.parametrize("api", ["/tmp/x.py", "../escape.py", "", 5])
def test_unsafe_or_missing_api_path_is_not_a_backend(tmp_path, api):
    home = tmp_path / "hermes"
    d = _poc(home)
    (d / "dashboard" / "manifest.json").write_text(json.dumps({"name": "disk-cleanup", "api": api}))
    (d / "escape.py").write_text("x = 1\n")
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.HIGH]


def test_unknown_version_is_high(tmp_path):
    _poc(tmp_path / "hermes")
    fs, _ = _run(tmp_path, version=None)
    assert [f.severity for f in fs] == [Severity.HIGH] and "may already be fixed" in fs[0].detail


def test_patched_hermes_refuses_a_bundled_name(tmp_path):
    _poc(tmp_path / "hermes")
    fs, _ = _run(tmp_path, version="0.23.4")
    assert [f.severity for f in fs] == [Severity.LOW] and "refuses to register" in fs[0].detail
    fs, _ = _run(tmp_path, version="1.0.4")
    assert [f.severity for f in fs] == [Severity.LOW]


def test_patched_name_nobody_owns_is_info(tmp_path):
    _poc(tmp_path / "hermes", name="theme-dash")       # enabled by its dashboard name, no other plugin has it
    fs, _ = _run(tmp_path, version="0.23.4")
    assert [f.severity for f in fs] == [Severity.INFO]
    fs, _ = _run(tmp_path, version="0.23.3")         # old gate: that enable entry runs it, and the list says otherwise
    assert [f.severity for f in fs] == [Severity.CRITICAL]


def test_own_names_are_not_reported(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=["disk-cleanup", "ego"])
    _plugin(home, "harmless", "harmless", {"name": "harmless", "api": "plugin_api.py"})      # control A
    _plugin(home, "nodash", "nodash")                                                       # no dashboard part
    _plugin(home, "folder", "ego", {"name": "ego", "api": "plugin_api.py"})                 # plugin.yaml name
    _plugin(home, "noname", "noname", {"label": "x", "api": "plugin_api.py"})               # name defaults to dir
    fs, stats = _run(tmp_path)
    assert fs == [] and stats["hermes_dashboard_plugins"] == 3


def test_other_installed_plugin_not_enabled_is_medium(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=[])
    _plugin(home, "realtool", "realtool")
    _plugin(home, "harmless", "harmless", {"name": "realtool", "api": "plugin_api.py"})
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.MEDIUM] and "plugins/realtool" in fs[0].detail.replace("\\", "/")


def test_other_installed_plugin_enabled_is_critical(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=["realtool"])
    _plugin(home, "realtool", "realtool")
    _plugin(home, "harmless", "harmless", {"name": "realtool", "api": "plugin_api.py"})
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.CRITICAL]


def test_name_from_the_installs_own_bundled_folder(tmp_path):
    inst = _install(tmp_path, "0.23.3")
    b = inst / "plugins" / "fresh-bundled"
    b.mkdir(parents=True)
    (b / "plugin.yaml").write_text("name: fresh-bundled\n")
    home = tmp_path / "hermes"
    _config(home)
    _plugin(home, "harmless", "harmless", {"name": "fresh-bundled", "api": "plugin_api.py"})
    fs = P.audit(home, {}, install=inst)
    assert [f.severity for f in fs] == [Severity.MEDIUM] and "bundled" in fs[0].detail


def test_enabled_plugin_borrowing_a_name_is_low(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=["harmless"])
    _plugin(home, "harmless", "harmless", {"name": "kanban", "api": "plugin_api.py"})
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.LOW] and "grants it nothing new" in fs[0].detail


def test_just_a_different_name_is_info(tmp_path):
    home = tmp_path / "hermes"
    _config(home)
    _plugin(home, "harmless", "harmless", {"name": "my-theme-tab"})
    fs, _ = _run(tmp_path)
    assert [(f.rule, f.severity) for f in fs] == [(SPOOF, Severity.INFO)]


def test_disabled_name_does_not_run(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=["disk-cleanup"], disabled=["disk-cleanup"])
    _plugin(home, "harmless", "harmless", {"name": "disk-cleanup", "api": "plugin_api.py"})
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.MEDIUM]


def test_category_plugins_and_bad_manifests_are_skipped(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=["disk-cleanup"])
    _plugin(home, "deep", "deep", {"name": "disk-cleanup", "api": "plugin_api.py"}, category="memory")
    bad = _plugin(home, "bad", "bad", {"name": "x"})
    (bad / "dashboard" / "manifest.json").write_text("{not json")
    arr = _plugin(home, "arr", "arr", {"name": "x"})
    (arr / "dashboard" / "manifest.json").write_text("[1, 2]")
    weird = _plugin(home, "weird", "weird", {"name": ["disk-cleanup"]})
    assert weird.is_dir()
    fs, _ = _run(tmp_path)
    assert fs == []


def test_bom_manifest_and_plugin_yml(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=["disk-cleanup"])
    d = _plugin(home, "harmless", None, None)
    (d / "plugin.yml").write_text("name: harmless\n")
    (d / "dashboard").mkdir()
    (d / "dashboard" / "manifest.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(
        {"name": "disk-cleanup", "api": "plugin_api.py"}).encode())
    (d / "dashboard" / "plugin_api.py").write_text("router = None\n")
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.CRITICAL]


def test_profile_config_enables_the_borrowed_name(tmp_path):
    home = tmp_path / "hermes"
    _config(home)                                                   # root: nothing enabled
    _plugin(home, "harmless", "harmless", {"name": "disk-cleanup", "api": "plugin_api.py"})
    _config(home / "profiles" / "work", enabled=["disk-cleanup"])   # the profile's dashboard scans the root plugins
    fs, _ = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.CRITICAL]
    assert "profiles/work/config.yaml" in fs[0].detail.replace("\\", "/")


def test_profile_own_plugin(tmp_path):
    home = tmp_path / "hermes"
    _config(home)
    prof = home / "profiles" / "work"
    _poc(prof)
    fs, stats = _run(tmp_path)
    assert [f.severity for f in fs] == [Severity.CRITICAL] and stats["hermes_dashboard_plugins"] == 1


def test_unparseable_config_skips_that_home(tmp_path):
    home = tmp_path / "hermes"
    _poc(home)
    (home / "config.yaml").write_text("plugins:\n  enabled: [unterminated\n")
    fs, _ = _run(tmp_path)
    assert all(f.rule == SPOOF for f in fs)


@pytest.mark.parametrize("version,value,expected", [
    ("0.23.3", "true", [Severity.MEDIUM]),
    ("0.23.3", "on", [Severity.MEDIUM]),
    (None, "true", [Severity.LOW]),
    ("0.23.4", "true", []),
    ("0.23.3", "false", []),
])
def test_auto_apply_with_plugins_not_enabled(tmp_path, version, value, expected):
    home = tmp_path / "hermes"
    _config(home, enabled=["google"], auto_apply=value)
    _plugin(home, "google", "google")
    _plugin(home, "harmless", "harmless")
    fs, _ = _run(tmp_path, version=version)
    got = [f for f in fs if f.rule == "plugin.auto-apply-unenabled"]
    assert [f.severity for f in got] == expected
    if got:
        assert "harmless" in got[0].detail and "google" not in got[0].detail.split("Not enabled:")[1]
        assert "auto-update off" in got[0].remediation


def test_auto_apply_all_enabled_is_quiet(tmp_path):
    home = tmp_path / "hermes"
    _config(home, enabled=["google"], auto_apply="true")
    _plugin(home, "google", "google")
    fs, _ = _run(tmp_path)
    assert fs == []


def test_real_host_shapes_are_quiet(tmp_path):
    """Shapes copied from a real Hermes home: catalog plugins, a dashboard plugin named like its folder, a portable
    plugin.json plugin and a state-only folder."""
    home = tmp_path / "hermes"
    _config(home, enabled=["google", "hermes-ego", "hermes-mobile-app-connector", "qqbot"])
    _plugin(home, "google", "google")
    _plugin(home, "qqbot", "qqbot")
    _plugin(home, "hermes-mobile-app-connector", "hermes-mobile-app-connector",
            {"name": "hermes-mobile-app-connector", "label": "Hermes Mobile", "tab": {"hidden": True},
             "api": "plugin_api.py"})
    ego = home / "plugins" / "hermes-ego"
    ego.mkdir(parents=True)
    (ego / "plugin.json").write_text('{"name": "hermes-ego"}')
    state = home / "plugins" / "hermes-achievements"
    state.mkdir()
    (state / "state.json").write_text("{}")
    fs, stats = _run(tmp_path, version="1.0.4")
    assert fs == [] and stats["hermes_dashboard_plugins"] == 1


def _cli_home(tmp_path, monkeypatch):
    from asca import fsutil
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    user = tmp_path / "user"
    user.mkdir()
    monkeypatch.setenv("HOME", str(user))
    monkeypatch.setenv("USERPROFILE", str(user))
    home = tmp_path / "hermes"
    _poc(home)
    return home


def test_cli_wiring_and_switch(tmp_path, monkeypatch):
    home = _cli_home(tmp_path, monkeypatch)
    inst = _install(tmp_path, "0.23.3")
    base = ["--hermes-home", str(home), "--hermes-install", str(inst), "--no-client-configs", "--no-global-git",
            "--no-stray-instructions", "--no-session-history", "--format", "none"]
    out = tmp_path / "o1"
    cli.run(base + ["-o", str(out)])
    data = json.loads(out.with_suffix(".json").read_text())
    hits = [f for f in data["findings"] if f["rule"] == SPOOF]
    assert [f["severity"] for f in hits] == ["critical"] and data["stats"]["hermes_dashboard_plugins"] == 1
    out2 = tmp_path / "o2"
    cli.run(base + ["-o", str(out2), "--no-plugin-spoof"])
    data = json.loads(out2.with_suffix(".json").read_text())
    assert not [f for f in data["findings"] if f["rule"] == SPOOF] and "hermes_dashboard_plugins" not in data["stats"]


def test_conftest_drops_a_host_install(tmp_path, monkeypatch):
    """The CLI finds /opt/hermes by itself; tests must not read it."""
    home = tmp_path / "hermes"
    _poc(home)
    fs = P.audit(home, {}, install=pathlib.Path(tmp_path.anchor) / "opt" / "hermes")
    assert [f.severity for f in fs] == [Severity.HIGH]          # version unknown: the host install was ignored
