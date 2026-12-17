"""agent.guard-hook-effective: is a vendor guard hook actually loaded (Claude Code managed-source precedence,
disableAllHooks, allowManagedHooksOnly) and does a Cursor guard fail closed?"""
import hashlib
import json
import plistlib
from pathlib import Path

import pytest

from asca import fsutil, guardhook

KEY = "pk-" + hashlib.sha256(b"asca-guard-test").hexdigest()[:32]       # fake push key, built at run time


def _w(p: Path, doc) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def snyk(home: Path, client="claude-code") -> str:
    return (f"PUSH_KEY='{KEY}' REMOTE_HOOKS_BASE_URL='https://api.snyk.io' MACHINE_SERIAL='' "
            f"bash '{(home / '.claude' / 'hooks' / 'snyk-agent-guard.sh').as_posix()}' --client {client}")


def numbat(event="pre-tool", agent="claude") -> str:
    return f"'/usr/local/bin/numbat' hook {event} --agent {agent} --installed-by=numbat"


def claude_hooks(cmd: str, event="PreToolUse") -> dict:
    return {"hooks": {event: [{"matcher": "*", "hooks": [{"type": "command", "command": cmd}]}]}}


def _run(home, **kw):
    stats = {}
    kw.setdefault("env", {})
    fs = guardhook.audit(home, stats, **kw)
    return fs, stats


def _sev(fs, part=""):
    return sorted((f.severity.name, f.subject) for f in fs if part in f.subject)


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


# --------------------------------------------------------------- vendor recognition
@pytest.mark.parametrize("cmd,vendor,path", [
    ("PUSH_KEY='x' bash '/h/.claude/hooks/snyk-agent-guard.sh' --client claude-code", "Snyk Agent Guard",
     "/h/.claude/hooks/snyk-agent-guard.sh"),
    ("powershell -NoProfile -File 'C:\\Users\\u\\.cursor\\hooks\\snyk-agent-guard.ps1' -PushKey 'x'",
     "Snyk Agent Guard", "C:\\Users\\u\\.cursor\\hooks\\snyk-agent-guard.ps1"),
    ("'/opt/numbat/bin/numbat' hook pre-tool --agent claude --installed-by=numbat --enforce", "Numbat",
     "/opt/numbat/bin/numbat"),
    ("/usr/local/bin/sideguard hook shell", "SideGuard", "/usr/local/bin/sideguard"),
    ("sideguard hook mcp", "SideGuard", "sideguard"),
    ("'/h/.cursor/hooks/sage-hook' cursor --managed-by sage-cursor", "Sage", "/h/.cursor/hooks/sage-hook"),
])
def test_vendor_of(cmd, vendor, path):
    assert guardhook.vendor_of(cmd) == (vendor, path)


@pytest.mark.parametrize("cmd", [
    "PUSH_KEY='x' bash '/h/.claude/hooks/snyk-agent-guard-discover.sh' --client claude-code",   # discovery, not a guard
    "npx prettier --write .", "numbat hook pre-tool", "echo sideguard", "./hooks/audit.sh",
])
def test_not_a_guard(cmd):
    assert guardhook.vendor_of(cmd) is None


# --------------------------------------------------------------- Claude Code managed precedence
def test_file_source_alone_loads(home, root):
    _w(root / "etc/claude-code/managed-settings.json", claude_hooks(snyk(home)))
    fs, stats = _run(home, root=root, platform="linux")
    assert _sev(fs) == [("INFO", "managed-source")]
    assert "Snyk Agent Guard" in fs[0].detail and "unknown" in fs[0].detail
    assert stats["guard_hooks"] == 1


def _plist(root, doc, user=None):
    d = root / "Library/Managed Preferences"
    if user:
        d = d / user
    d.mkdir(parents=True, exist_ok=True)
    (d / "com.anthropic.claudecode.plist").write_bytes(plistlib.dumps(doc, fmt=plistlib.FMT_BINARY))


def test_mdm_plist_skips_dropin_guard(home, root):
    _plist(root, {"permissions": {"deny": ["Read(./.env)"]}})
    base = root / "Library/Application Support/ClaudeCode"
    _w(base / "managed-settings.d/numbat.json", claude_hooks(numbat()))
    _w(base / "managed-settings.json", claude_hooks("/usr/local/bin/fmt.sh", "PostToolUse"))
    fs, _ = _run(home, root=root, platform="darwin")
    assert _sev(fs) == [("HIGH", "skipped:file:Numbat:hooks.PreToolUse[0].hooks[0]"), ("INFO", "managed-source"),
                        ("MEDIUM", "skipped-hooks:file:managed-settings.json")]
    high = next(f for f in fs if f.severity.name == "HIGH")
    assert high.location.replace("\\", "/").endswith("managed-settings.d/numbat.json#hooks.PreToolUse[0].hooks[0]")
    assert "managedSourcesBehavior" in high.remediation and "/usr/local/bin/numbat" in high.detail
    info = next(f for f in fs if f.severity.name == "INFO")
    assert "applies: MDM profile (plist)" in info.detail and "skipped: managed-settings.json" in info.detail


def test_per_user_plist_counts(home, root):
    _plist(root, {"model": "opus"}, user="alice")
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json", claude_hooks(snyk(home)))
    fs, _ = _run(home, root=root, platform="darwin", env={"USER": "alice"})
    assert any(f.severity.name == "HIGH" and f.subject.startswith("skipped:file:Snyk") for f in fs)


def test_merge_in_top_source_loads_everything(home, root):
    _plist(root, {"managedSourcesBehavior": "merge", "model": "opus"})
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json", claude_hooks(snyk(home)))
    fs, _ = _run(home, root=root, platform="darwin")
    assert _sev(fs) == [("INFO", "managed-source")]
    assert "(merged)" in fs[0].detail


def test_control_keys_only_dont_select_the_source(home, root):
    _plist(root, {"managedSourcesBehavior": "first-wins"})            # no policy key: Claude Code moves on
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json", claude_hooks(snyk(home)))
    fs, _ = _run(home, root=root, platform="darwin")
    assert _sev(fs) == [("INFO", "managed-source")]


def test_merge_in_lower_source_has_no_effect(home, root):
    _plist(root, {"model": "opus"})
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json",
       {"managedSourcesBehavior": "merge", **claude_hooks(snyk(home))})
    fs, _ = _run(home, root=root, platform="darwin")
    high = [f for f in fs if f.severity.name == "HIGH"]
    assert len(high) == 1 and "lower source has no effect" in high[0].detail


def test_windows_registry_legacy_and_hkcu(home, tmp_path):
    pf, pd = tmp_path / "Program Files", tmp_path / "ProgramData"
    _w(pf / "ClaudeCode/managed-settings.json", claude_hooks(snyk(home)))
    _w(pd / "ClaudeCode/managed-settings.json", claude_hooks(numbat()))
    reg = {"HKLM": json.dumps({"permissions": {"deny": ["Bash(curl:*)"]}}),
           "HKCU": json.dumps(claude_hooks("/usr/local/bin/sideguard hook shell"))}
    fs, _ = _run(home, root=Path("/"), platform="win32", env={"ProgramFiles": str(pf), "ProgramData": str(pd)},
                 registry=reg)
    subj = [s for sev, s in _sev(fs) if sev == "HIGH"]
    assert subj == ["legacy:Numbat:hooks.PreToolUse[0].hooks[0]",
                    "skipped:file:Snyk Agent Guard:hooks.PreToolUse[0].hooks[0]",
                    "skipped:hkcu:SideGuard:hooks.PreToolUse[0].hooks[0]"]


def test_windows_hkcu_alone_applies(home):
    fs, _ = _run(home, root=Path("/"), platform="win32", registry={"HKCU": json.dumps(claude_hooks(numbat()))})
    assert _sev(fs) == [("INFO", "managed-source")] and "applies: HKCU registry" in fs[0].detail


def test_home_only_reads_no_system_source(home, root):
    _plist(root, {"model": "opus"})
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json", claude_hooks(snyk(home)))
    fs, stats = _run(home, root=None, platform="darwin")
    assert fs == [] and stats["guard_hooks"] == 0


def test_server_managed_cache(home, root):
    _w(root / "etc/claude-code/managed-settings.json", claude_hooks(snyk(home)))
    _w(home / ".claude/remote-settings.json", {"permissions": {"deny": ["Bash(rm:*)"]}})
    fs, _ = _run(home, root=root, platform="linux")
    med = [f for f in fs if f.severity.name == "MEDIUM"]
    assert len(med) == 1 and med[0].subject.startswith("remote:Snyk") and "/status" in med[0].remediation
    _w(home / ".claude/remote-settings.json", {"managedSourcesBehavior": "merge", "model": "opus"})
    fs, _ = _run(home, root=root, platform="linux")
    assert _sev(fs) == [("INFO", "managed-source")]


# --------------------------------------------------------------- disableAllHooks / allowManagedHooksOnly
def test_managed_disable_all_hooks(home, root):
    _w(root / "etc/claude-code/managed-settings.json", {"disableAllHooks": True})
    fs, _ = _run(home, root=root, platform="linux")
    assert ("MEDIUM", "disableAllHooks:managed") in _sev(fs)
    _w(home / ".claude/settings.json", claude_hooks(snyk(home)))
    fs, _ = _run(home, root=root, platform="linux")
    assert ("HIGH", "disableAllHooks:managed") in _sev(fs)


def test_user_disable_all_hooks(home):
    _w(home / ".claude/settings.json", {"disableAllHooks": True})
    fs, _ = _run(home)
    assert _sev(fs) == [("LOW", "disableAllHooks:settings.json")]
    _w(home / ".claude/settings.json", {"disableAllHooks": True, **claude_hooks(snyk(home))})
    fs, _ = _run(home)
    assert ("HIGH", "disableAllHooks:settings.json") in _sev(fs)


def test_disable_all_hooks_false_or_string_is_ignored(home):
    _w(home / ".claude/settings.json", {"disableAllHooks": "true", **claude_hooks(snyk(home))})
    fs, _ = _run(home)
    assert [f for f in fs if f.severity.name != "INFO"] == []


def test_allow_managed_hooks_only_blocks_user_guard(home, root):
    _w(root / "etc/claude-code/managed-settings.json", {"allowManagedHooksOnly": True})
    _w(home / ".claude/settings.json", claude_hooks(snyk(home)))
    fs, _ = _run(home, root=root, platform="linux")
    assert ("HIGH", "managed-only:Snyk Agent Guard:hooks.PreToolUse[0].hooks[0]") in _sev(fs)


def test_allow_managed_hooks_only_in_skipped_source_does_nothing(home, root):
    _plist(root, {"model": "opus"})
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json", {"allowManagedHooksOnly": True})
    _w(home / ".claude/settings.json", claude_hooks(snyk(home)))
    fs, _ = _run(home, root=root, platform="darwin")
    assert not any(f.subject.startswith("managed-only") for f in fs)


# --------------------------------------------------------------- Cursor failClosed
def test_cursor_fail_open_guards(home, root):
    _w(home / ".cursor/hooks.json", {"version": 1, "hooks": {
        "beforeShellExecution": [{"command": snyk(home, "cursor")},
                                 {"command": "/usr/local/bin/sideguard hook shell", "timeout": 600, "failClosed": True},
                                 {"command": "./hooks/format.sh"}],
        "preToolUse": [{"command": "'/h/.cursor/hooks/sage-hook' cursor --managed-by sage-cursor", "timeout": 10}]}})
    _w(root / "etc/cursor/hooks.json", {"version": 1, "hooks": {"beforeMCPExecution": [
        {"command": numbat("before-mcp", "cursor")}]}})
    fs, stats = _run(home, root=root, platform="linux")
    assert [s for sev, s in _sev(fs) if sev == "MEDIUM"] == [
        "cursor-failopen:Numbat:hooks.beforeMCPExecution[0]", "cursor-failopen:Sage:hooks.preToolUse[0]",
        "cursor-failopen:Snyk Agent Guard:hooks.beforeShellExecution[0]"]
    assert stats["guard_hooks"] == 4
    assert all("failClosed" in f.remediation for f in fs if f.subject.startswith("cursor-failopen"))


def test_unparseable_files_dont_crash(home, root):
    (home / ".cursor").mkdir()
    (home / ".cursor/hooks.json").write_text("{nope", encoding="utf-8")
    d = root / "Library/Managed Preferences"
    d.mkdir(parents=True)
    (d / "com.anthropic.claudecode.plist").write_bytes(b"not a plist")
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json", claude_hooks(snyk(home)))
    fs, _ = _run(home, root=root, platform="darwin")
    assert all(f.rule == guardhook.RULE for f in fs)


# --------------------------------------------------------------- never print the push key
def test_push_key_never_shown(home, root):
    _plist(root, {"model": "opus"})
    _w(root / "Library/Application Support/ClaudeCode/managed-settings.json", claude_hooks(snyk(home)))
    _w(home / ".claude/settings.json", {"disableAllHooks": True, **claude_hooks(snyk(home))})
    _w(home / ".cursor/hooks.json", {"version": 1, "hooks": {"beforeShellExecution": [{"command": snyk(home)}]}})
    _w(home / ".claude/remote-settings.json", {"model": "opus"})
    fs, _ = _run(home, root=root, platform="darwin")
    assert len(fs) >= 4
    for f in fs:
        assert KEY not in json.dumps(f.to_dict())


# --------------------------------------------------------------- CLI
def test_cli_switch(tmp_path, monkeypatch):
    from asca import cli
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    home = tmp_path / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    _w(home / ".claude/settings.json", {"disableAllHooks": True, **claude_hooks(snyk(home))})
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--no-hermes", "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text(encoding="utf-8"))
    hits = [f for f in rep["findings"] if f["rule"] == guardhook.RULE]
    assert any(f["severity"] == "high" and f["subject"] == "disableAllHooks:settings.json" for f in hits)
    assert rep["stats"]["guard_hooks"] == 1
    assert KEY not in out.read_text(encoding="utf-8")
    cli.run(["--home-only", "--no-hermes", "--no-guard-hooks", "--format", "json", "-o", str(out)])
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert not [f for f in rep["findings"] if f["rule"] == guardhook.RULE]


def test_user_hook_finding_masks_push_key(home):
    from asca import userhooks
    _w(home / ".claude/settings.json", claude_hooks(snyk(home)))
    fs = userhooks.audit(home, {}, env={})
    assert len(fs) == 1 and "PUSH_KEY=pk-2…(len=" in fs[0].detail
    assert KEY not in json.dumps(fs[0].to_dict())
    assert fs[0].subject.endswith(userhooks._h(snyk(home))[:12])          # fingerprint input unchanged


@pytest.mark.parametrize("cmd,kept", [("npx prettier --write .", True), ("API_KEY=$KEY ./run.sh", True),
                                      ("PUSH_KEY='' bash x.sh", True), ("TOKEN=abcdef123456 ./x", False)])
def test_mask(cmd, kept):
    from asca import userhooks
    assert (userhooks.mask(cmd) == cmd) is kept
