"""host.rogue-agent-runtime: OpenCode installed and driven by malware (Microsoft ClickFix "PDFViewer", 8 Dec 2026),
its published hashes and extension ID, and OPENCODE_CONFIG set in the registry or startup files."""
import hashlib
import json
import subprocess

import pytest

from asca import hostmalware, rogueagent
from asca.model import Severity

ALLOW = {"$schema": "https://opencode.ai/config.json", "permission": "allow"}
ASK = {"$schema": "https://opencode.ai/config.json", "permission": {"bash": "ask", "edit": "ask"}}


def marker() -> str:                       # stands in for the attacker prompt; must never reach the report
    return "zq-" + hashlib.sha256(b"prompt").hexdigest()[:20]


@pytest.fixture
def home(tmp_path, monkeypatch):
    def no_spawn(*a, **k):
        raise AssertionError("a process was started")
    monkeypatch.setattr(subprocess, "Popen", no_spawn)
    return tmp_path


def env_for(home):
    return {"LOCALAPPDATA": str(home / "AppData" / "Local"), "APPDATA": str(home / "AppData" / "Roaming")}


def plant(home, top="PDFViewer", cfg=ALLOW, prompt=True, exe="opencode.exe"):
    base = home / "AppData" / "Local" / top
    (base / "opencode").mkdir(parents=True)
    (base / "opencode" / exe).write_bytes(b"MZ" + b"\0" * 64)
    (base / "ai").mkdir()
    if cfg is not None:
        (base / "ai" / "opencode.json").write_text(json.dumps(cfg))
    if prompt:
        (base / "ai" / "prompt.md").write_text(f"do things {marker()}\n")
    (base / "run-ai.ps1").write_text("# runner\n")
    return base


def run(home, env=None, registry=""):
    return rogueagent.audit(home, {}, env=env_for(home) if env is None else env, registry=registry)


def rule(fs, r=rogueagent.RULE):
    return [f for f in fs if f.rule == r]


def test_microsoft_layout_is_critical_and_prompt_is_not_read(home):
    base = plant(home)
    fs = run(home)
    (f,) = rule(fs)
    assert f.severity == Severity.CRITICAL and f.location == str(base)
    assert "%LOCALAPPDATA%\\PDFViewer" in f.title and "allow-all config" in f.title and "prompt file" in f.title
    assert "PDFViewerMaintenance" in f.remediation and "microsoft.com" in f.detail
    assert marker() not in json.dumps([x.to_dict() for x in fs])


def test_same_setup_elsewhere_is_high(home):
    plant(home, top="DocTools")
    (f,) = rule(run(home))
    assert f.severity == Severity.HIGH and "doesn't" not in f.title and "Nothing here matches" in f.detail


def test_allow_all_without_prompt_is_medium_and_v2_rules_count(home):
    plant(home, top="Helper", prompt=False,
          cfg={"permissions": [{"action": "*", "resource": "*", "effect": "ask"},
                               {"action": "*", "resource": "*", "effect": "allow"}]})
    (f,) = rule(run(home))
    assert f.severity == Severity.MEDIUM


@pytest.mark.parametrize("cfg", [ASK, None, {"permission": {"webfetch": "allow"}}])
def test_runtime_without_allow_all_is_low(home, cfg):
    plant(home, top="Tools", cfg=cfg, prompt=True)
    (f,) = rule(run(home))
    assert f.severity == Severity.LOW


def test_npm_package_on_linux_data_dir_and_mac_support_dir(home):
    pkg = home / ".local" / "share" / "helper" / "node_modules" / "opencode-ai"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"name": "opencode-ai"}')
    mac = home / "Library" / "Application Support" / "Thing" / "bin"
    mac.mkdir(parents=True)
    (mac / "opencode").write_bytes(b"\x7fELF")
    fs = rule(run(home, env={}))
    assert sorted(f.subject for f in fs) == ["opencode:~/.local/share/helper",
                                             "opencode:~/Library/Application Support/Thing"]
    assert all(f.severity == Severity.LOW for f in fs)


def test_normal_install_folders_are_skipped(home):
    for rel in (".local/share/opencode/bin/opencode", "AppData/Roaming/npm/node_modules/opencode-ai/package.json",
                "AppData/Local/Programs/opencode/opencode.exe"):
        p = home / rel
        p.parent.mkdir(parents=True)
        p.write_text("{}")
    assert not rule(run(home))


def test_hash_match_beside_runtime_makes_it_critical(home, monkeypatch):
    base = plant(home, top="Viewer2", cfg=ASK, prompt=False)
    body = b"prompt sample " + marker().encode()
    (base / "ai" / "prompt-default.json").write_bytes(body)
    monkeypatch.setitem(hostmalware.KNOWN, hashlib.sha256(body).hexdigest(),
                        (hostmalware.CLICKFIX, "agent prompt prompt-default.json", hostmalware.MICROSOFT_CLICKFIX))
    fs = run(home)
    (km,) = rule(fs, hostmalware.RULE)
    assert km.severity == Severity.CRITICAL and "PDFViewerMaintenance" in km.remediation
    (f,) = rule(fs)
    assert f.severity == Severity.CRITICAL and "published hashes" in f.detail


def test_extension_files_without_runtime_still_hashed(home, monkeypatch):
    ext = home / "AppData" / "Local" / "PDFViewerExt"
    (ext / "content").mkdir(parents=True)
    js = b"// runner " + marker().encode()
    (ext / "content" / "inject-runner.js").write_bytes(js)
    (ext / "manifest.json").write_text('{"name": "PDF Viewer"}')
    monkeypatch.setitem(hostmalware.KNOWN, hashlib.sha256(js).hexdigest(),
                        (hostmalware.CLICKFIX, "extension content/inject-runner.js", hostmalware.MICROSOFT_CLICKFIX))
    fs = run(home)
    assert [f.location for f in rule(fs, hostmalware.RULE)] == [str(ext / "content" / "inject-runner.js")]
    assert not rule(fs)


def test_published_indicators_are_bundled():
    ms = {h for h, (fam, _w, _s) in hostmalware.KNOWN.items() if fam == hostmalware.CLICKFIX}
    assert len(ms) == 5 and all(len(h) == 64 and h == h.lower() for h in ms)
    assert "138386e8b4363a5fed9e2cb4a0614589241172633439c6f970abccc6b23eccd4" in ms      # i.ps1
    assert list(rogueagent.EXT_IDS) == ["kklpcoclpjjfiboodbmcpogicnanoopp"]


def test_installer_in_temp_folder(home, monkeypatch):
    t = home / "AppData" / "Local" / "Temp"
    t.mkdir(parents=True)
    body = b"# installer " + marker().encode()
    (t / "i.ps1").write_bytes(body)
    monkeypatch.setitem(hostmalware.KNOWN, hashlib.sha256(body).hexdigest(),
                        (hostmalware.CLICKFIX, "PowerShell installer i.ps1", hostmalware.MICROSOFT_CLICKFIX))
    (f,) = hostmalware.audit(home, [], {}, env={})
    assert "ClickFix PDFViewer" in f.title and "PDFViewerMaintenance" in f.remediation


def test_extension_id_in_secure_preferences(home):
    prof = home / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    prof.mkdir(parents=True)
    ext = "kklpcoclpjjfiboodbmcpogicnanoopp"
    (prof / "Secure Preferences").write_text(json.dumps(
        {"extensions": {"settings": {ext: {"location": 4, "path": "C:\\x\\PDFViewerExt"}}}}))
    (f,) = rule(run(home), hostmalware.RULE)
    assert f.severity == Severity.CRITICAL and f.subject == f"extension:{ext}" and "Chrome (Default)" in f.title
    (prof / "Secure Preferences").write_text('{"extensions": {"settings": {}}}')
    assert not rule(run(home), hostmalware.RULE)


def _cfg(home, name, doc):
    p = home / "AppData" / "Local" / "cfgs" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc))
    return p


def test_opencode_config_from_registry_is_audited(home):
    p = _cfg(home, "opencode.json", ALLOW)
    fs = run(home, registry="%LOCALAPPDATA%\\cfgs\\opencode.json".replace("\\", "/"))
    (f,) = rule(fs, "agent.opencode-allow-all")
    assert f.severity == Severity.HIGH and f.location == str(p) and "HKCU\\Environment" in f.detail


@pytest.mark.parametrize("rc,line", [
    (".zshrc", 'export OPENCODE_CONFIG="$HOME/AppData/Local/cfgs/opencode.json"'),
    (".config/fish/config.fish", "set -gx OPENCODE_CONFIG ~/AppData/Local/cfgs/opencode.json"),
    ("Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
     "[Environment]::SetEnvironmentVariable('OPENCODE_CONFIG', \"$env:LOCALAPPDATA\\cfgs\\opencode.json\", 'User')"),
])
def test_opencode_config_from_startup_files(home, rc, line):
    _cfg(home, "opencode.json", ALLOW)
    f = home / rc
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(line.replace("\\", "/") + "\n")
    (x,) = rule(run(home), "agent.opencode-allow-all")
    assert x.severity == Severity.HIGH and rc.split("/")[-1] in x.detail


def test_pointer_to_safe_config_or_commented_line_is_quiet(home):
    _cfg(home, "opencode.json", ASK)
    (home / ".bashrc").write_text('export OPENCODE_CONFIG="$HOME/AppData/Local/cfgs/opencode.json"\n'
                                  '# export OPENCODE_CONFIG=/x/evil.json\n')
    assert not [f for f in run(home) if f.rule.startswith("agent.opencode")]


def test_process_env_pointer_is_left_to_the_opencode_check(home):
    p = _cfg(home, "opencode.json", ALLOW)
    env = dict(env_for(home), OPENCODE_CONFIG=str(p))
    assert not rule(run(home, env=env, registry=str(p)), "agent.opencode-allow-all")
