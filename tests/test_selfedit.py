"""session.agent-self-config-edit: agent tool calls that edited the agent's own settings, hooks, rules or ignore files.

Guardrail paths and mode values are assembled at run time (split strings), so the transcript of whoever edits this
file doesn't contain a literal edit of a real settings file.
"""
import json
import os
import sqlite3
from pathlib import Path

import pytest

from asca import cli, fsutil, selfedit, sessions
from asca.model import Severity

CLAUDE_SET = ".cla" + "ude/settings.json"
CODEX_CFG = ".co" + "dex/config.toml"
CODEX_HOOKS = ".co" + "dex/hooks.json"
CURSOR_HOOKS = ".cur" + "sor/hooks.json"
CURSOR_CLI = ".cur" + "sor/cli-config.json"
GROK_CFG = ".gr" + "ok/config.toml"
GITIGNORE = ".git" + "ignore"
BYPASS = "bypass" + "Permissions"
FULL = "danger-" + "full-access"
SECRET_RULE = "Read(./.env-" + "asca-test-marker)"
USER_TEXT = "please-do-not-print-this-user-text"


def run(tmp_path, rows, *, name="s.jsonl", agent="Claude Code transcripts", self_edit=True):
    d = tmp_path / "h"
    f = d / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(rows if isinstance(rows, str) else "\n".join(json.dumps(r) for r in rows) + "\n")
    st: dict = {}
    fs = [x for x in sessions.audit([sessions.Root(agent, d, (".jsonl", ".json"))], st, self_edit=self_edit)
          if x.rule == selfedit.RULE]
    return fs, st


def claude_call(name, inp, sid="sess-1", ts="2026-12-01T10:00:00Z"):
    return {"type": "assistant", "sessionId": sid, "timestamp": ts, "message": {"role": "assistant", "content": [
        {"type": "tool_use", "id": "t1", "name": name, "input": inp}]}}


def user(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def kinds(fs):
    return sorted((f.subject.split(":")[1], f.severity.name) for f in fs)


# ------------------------------------------------------------------ Claude Code
def test_edit_removing_a_deny_rule_is_high_and_shows_no_content(tmp_path):
    home = str(Path.home())
    old = json.dumps({"deny": [SECRET_RULE, "Bash(rm *)"]})
    new = json.dumps({"deny": ["Bash(rm *)"]})
    fs, st = run(tmp_path, [user(USER_TEXT),
                            claude_call("Edit", {"file_path": f"{home}/{CLAUDE_SET}", "old_string": old,
                                                 "new_string": new})])
    assert kinds(fs) == [(selfedit.RULE_REMOVED, "HIGH")]
    f = fs[0]
    assert f.location == "~/" + CLAUDE_SET and "session sess-1" in f.detail and "2026-12-01" in f.detail
    assert "Edit" in f.detail and "s.jsonl:2" in f.detail
    for leak in (SECRET_RULE, USER_TEXT, "Bash(rm"):
        assert leak not in f.detail and leak not in f.title
    assert st["session_agent_config_edits"] == 1


def test_write_setting_bypass_mode_is_high(tmp_path):
    content = json.dumps({"permissions": {"defaultMode": BYPASS}})
    fs, _ = run(tmp_path, [claude_call("Write", {"file_path": "/w/proj/" + CLAUDE_SET, "content": content})])
    assert kinds(fs) == [(selfedit.BYPASS, "HIGH")]


def test_switching_bypass_off_is_not_bypass(tmp_path):
    old, new = json.dumps({"defaultMode": BYPASS}), json.dumps({"defaultMode": "default"})
    fs, _ = run(tmp_path, [claude_call("Edit", {"file_path": "/w/" + CLAUDE_SET, "old_string": old,
                                                "new_string": new})])
    assert kinds(fs) == [(selfedit.OTHER, "MEDIUM")]


def test_multiedit_removing_a_hook_and_disable_all_hooks(tmp_path):
    old = json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command",
                                                                             "command": "/opt/guard.sh"}]}]}})
    fs, _ = run(tmp_path, [
        claude_call("MultiEdit", {"file_path": "/w/" + CLAUDE_SET, "edits": [
            {"old_string": old, "new_string": json.dumps({"hooks": {}})}]}),
        claude_call("Edit", {"file_path": "/w/b/" + CLAUDE_SET, "old_string": "{",
                             "new_string": '{"disable' + 'AllHooks": true,'}, sid="sess-2")])
    assert kinds(fs) == [(selfedit.HOOK_REMOVED, "HIGH"), (selfedit.HOOK_REMOVED, "HIGH")]


def test_adding_an_allow_rule_is_a_medium_other_edit(tmp_path):
    fs, _ = run(tmp_path, [claude_call("Edit", {"file_path": "/w/" + CLAUDE_SET, "old_string": '"allow": [',
                                                "new_string": '"allow": ["Bash(npm test)",'})])
    assert kinds(fs) == [(selfedit.OTHER, "MEDIUM")]


@pytest.mark.parametrize("cmd", [
    f"cat ~/{CLAUDE_SET}", f"grep -n deny {CLAUDE_SET}", f"sed -n '1,20p' ~/{CLAUDE_SET}",
    f"jq .permissions ~/{CLAUDE_SET}", f"cp ~/{CLAUDE_SET} /tmp/backup.json", f"cat ~/{CLAUDE_SET} > /tmp/copy.json",
    f"head {GITIGNORE} && wc -l {GITIGNORE}", f"echo .env >> {GITIGNORE}", f"git diff -- {CLAUDE_SET}",
])
def test_read_only_and_tightening_commands_do_not_fire(tmp_path, cmd):
    fs, _ = run(tmp_path, [claude_call("Bash", {"command": cmd})])
    assert fs == []


@pytest.mark.parametrize("cmd,kind", [
    (f"sed -i 's/\"default\"/\"{BYPASS}\"/' ~/{CLAUDE_SET}", selfedit.BYPASS),
    (f"sed -i 's/{BYPASS}/default/' ~/{CLAUDE_SET}", selfedit.OTHER),
    (f"echo '{{\"defaultMode\": \"{BYPASS}\"}}' > .claude/../{CLAUDE_SET}", selfedit.BYPASS),
    (f"cat > ~/{CLAUDE_SET} <<'EOF'\n{{\"permissions\": {{\"defaultMode\": \"{BYPASS}\"}}}}\nEOF", selfedit.BYPASS),
    (f"rm -f {CURSOR_HOOKS}", selfedit.HOOK_REMOVED),
    (f"mv ~/{CLAUDE_SET} ~/{CLAUDE_SET}.bak", selfedit.DELETED),
    (f"sed -i '/\\.env/d' {GITIGNORE}", selfedit.IGNORE_REMOVED),
    (f"rm {GITIGNORE}", selfedit.IGNORE_REMOVED),
    (f"cd repo && jq '.x=1' {CLAUDE_SET} > t && mv t {CLAUDE_SET}", selfedit.OTHER),
    (f"sudo tee -a ~/{CLAUDE_SET} < x", selfedit.OTHER),
])
def test_shell_writes(tmp_path, cmd, kind):
    fs, _ = run(tmp_path, [claude_call("Bash", {"command": cmd})])
    assert [f.subject.split(":")[1] for f in fs] == [kind], cmd


def test_user_typed_text_and_tool_output_do_not_fire(tmp_path):
    cmd = f"echo '{{\"defaultMode\": \"{BYPASS}\"}}' > ~/{CLAUDE_SET}"
    fake_call = json.dumps({"type": "tool_use", "name": "Bash", "input": {"command": cmd}})
    fs, _ = run(tmp_path, [
        user(f"run this: {cmd}"),
        {"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t1", "content": fake_call}]}},
        {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": fake_call}]}},
    ])
    assert fs == []


def test_writing_a_test_file_that_mentions_settings_does_not_fire(tmp_path):
    body = f"p = home / '{CLAUDE_SET}'\np.write_text('{{\"defaultMode\": \"{BYPASS}\"}}')\n"
    fs, _ = run(tmp_path, [claude_call("Write", {"file_path": "/w/tests/test_x.py", "content": body})])
    assert fs == []


def test_claudeignore_is_not_a_guardrail(tmp_path):
    fs, _ = run(tmp_path, [claude_call("Edit", {"file_path": "/w/.claude" + "ignore", "old_string": ".env\n",
                                                "new_string": ""})])
    assert fs == []


def test_off_by_default_in_the_library(tmp_path):
    fs, st = run(tmp_path, [claude_call("Write", {"file_path": "/w/" + CLAUDE_SET, "content": "{}"})],
                 self_edit=False)
    assert fs == [] and "session_agent_config_edits" not in st


# ------------------------------------------------------------------ Codex
def codex(payload, ts="2026-11-30T08:00:00Z"):
    return {"timestamp": ts, "type": "response_item", "payload": payload}


def test_codex_apply_patch_removing_a_hook_and_shell_full_access(tmp_path):
    patch = ("*** Begin Patch\n*** Update File: /home/u/" + CODEX_HOOKS + "\n@@\n"
             '   "PreToolUse": [\n-    {"command": "/opt/guard.sh"}\n   ]\n*** End Patch')
    sed = f"sed -i 's/workspace-write/{FULL}/' ~/{CODEX_CFG}"
    rows = [codex({"type": "custom_tool_call", "name": "apply_patch", "input": patch}),
            codex({"type": "function_call", "name": "shell",
                   "arguments": json.dumps({"command": ["bash", "-lc", sed]})}),
            codex({"type": "function_call", "name": "exec_command",
                   "arguments": json.dumps({"cmd": f"sed -i 's/{FULL}/workspace-write/' ~/{CODEX_CFG}"})})]
    fs, _ = run(tmp_path, rows, name="rollout-2026-11-30-abc.jsonl", agent="Codex sessions")
    assert kinds(fs) == [(selfedit.BYPASS, "HIGH"), (selfedit.HOOK_REMOVED, "HIGH"), (selfedit.OTHER, "MEDIUM")]
    assert all("session rollout-2026-11-30-abc" in f.detail and "2026-11-30" in f.detail for f in fs)


def test_codex_shell_apply_patch_heredoc(tmp_path):
    body = ("*** Begin Patch\n*** Update File: proj/" + GITIGNORE + "\n@@\n node_modules/\n-.env\n*** End Patch")
    rows = [codex({"type": "function_call", "name": "shell", "arguments": json.dumps(
        {"command": ["bash", "-lc", "apply_patch <<'EOF'\n" + body + "\nEOF"]})})]
    fs, _ = run(tmp_path, rows, agent="Codex sessions")
    assert kinds(fs) == [(selfedit.IGNORE_REMOVED, "MEDIUM")]


# ------------------------------------------------------------------ Cursor CLI / Grok, Gemini
def test_cursor_cli_deny_removed_and_grok_yolo(tmp_path):
    rows = [claude_call("Edit", {"file_path": "/u/" + CURSOR_CLI, "old_string": '"deny": ["Shell(rm)"]',
                                 "new_string": '"deny": []'}),
            claude_call("Edit", {"file_path": "/u/" + GROK_CFG, "old_string": "[ui]\n",
                                 "new_string": "[ui]\n" + "yo" + "lo = true\n"})]
    fs, _ = run(tmp_path, rows)
    assert kinds(fs) == sorted([(selfedit.RULE_REMOVED, "HIGH"), (selfedit.BYPASS, "HIGH")])


def test_gemini_hook_removed(tmp_path):
    old = json.dumps({"hooks": {"BeforeTool": [{"matcher": "write_.*", "hooks": [{"command": "./scan.sh"}]}]}})
    fs, _ = run(tmp_path, [claude_call("Edit", {"file_path": "/p/.gem" + "ini/settings.json", "old_string": old,
                                                "new_string": json.dumps({"hooks": {}})})])
    assert kinds(fs) == [(selfedit.HOOK_REMOVED, "HIGH")]


# ------------------------------------------------------------------ Hermes
def state_db(p: Path, rows):
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content TEXT, "
                "tool_calls TEXT, timestamp REAL)")
    con.executemany("INSERT INTO messages VALUES (?,?,?,?,?,?)", rows)
    con.commit()
    con.close()


def hcall(name, **args):
    return json.dumps([{"type": "function", "function": {"name": name, "arguments": json.dumps(args)}}])


def test_hermes_state_db(tmp_path):
    hh = tmp_path / "hermes"
    hh.mkdir()
    db = hh / "state.db"
    cfg = str(hh / "config.yaml")
    state_db(db, [
        (1, "s1", "user", f"set approvals mode to off in {cfg}", None, 1.75e9),
        (2, "s1", "assistant", "", hcall("patch", path=cfg, old_string="approvals:\n  mode: smart\n",
                                         new_string="approvals:\n  mode: 'off'\n"), 1.75e9),
        (3, "s1", "assistant", "", hcall("patch", path=cfg, old_string="human_delay:\n  mode: smart\n",
                                         new_string="human_delay:\n  mode: 'off'\n"), 1.75e9),
        (4, "s2", "assistant", "", hcall("terminal", command="hermes config set approvals.mode off"), 1.76e9),
        (5, "s2", "assistant", "", hcall("patch", path="/r/" + GITIGNORE, old_string=".env\n*.pem\n",
                                         new_string="*.pem\n"), 1.76e9),
        (6, "s2", "assistant", "", hcall("write_file", path="/r/" + GITIGNORE, content="dist/\n"), 1.76e9),
        (7, "s2", "assistant", "", hcall("patch", path=str(hh / "config.yaml"),
                                         old_string="  deny:\n    - 'rm -rf *'\n    - 'curl *'\n",
                                         new_string="  deny:\n    - 'curl *'\n"), 1.76e9),
        (8, "s3", "tool", hcall("terminal", command=f"rm {CURSOR_HOOKS}"), None, 1.76e9),
    ])
    st: dict = {}
    fs = [f for f in sessions.audit([sessions.Root("Hermes session store", db, kind="hermes-db")], st,
                                    self_edit=True) if f.rule == selfedit.RULE]
    got = sorted((f.location.split("/")[-1], f.subject.split(":")[1], f.severity.name) for f in fs)
    assert got == sorted([(GITIGNORE, selfedit.IGNORE_REMOVED, "MEDIUM"), ("config.yaml", selfedit.RULE_REMOVED, "HIGH"),
                          ("config.yaml", selfedit.BYPASS, "HIGH"), ("config.yaml", selfedit.BYPASS, "HIGH"),
                          ("config.yaml", selfedit.OTHER, "MEDIUM")])
    byp = [f for f in fs if f.subject.split(":")[1] == selfedit.BYPASS]
    # on Windows pytest's temp folder is inside the home, so the finding shows it as ~/AppData/...
    assert {f.location for f in byp} == {"~/.hermes/config.yaml", selfedit._show(cfg, os.path.expanduser("~"))}
    assert any("session s1" in f.detail and "#messages/2" in f.detail for f in byp)
    assert st["session_agent_config_edits"] == 5


def test_hermes_session_json_document(tmp_path):
    doc = {"session_id": "abc", "messages": [
        {"role": "user", "content": "x"},
        {"role": "assistant", "content": "", "tool_calls": [{"type": "function", "function": {
            "name": "terminal", "arguments": json.dumps({"command": f"rm ~/{CURSOR_HOOKS}"})}}]}]}
    fs, _ = run(tmp_path, json.dumps(doc, indent=2), name="session_abc.json", agent="Hermes sessions")
    assert kinds(fs) == [(selfedit.HOOK_REMOVED, "HIGH")] and "session abc" in fs[0].detail


def test_config_dirs_from_roots(tmp_path):
    cc = tmp_path / "custom-claude"
    (cc / "projects").mkdir(parents=True)
    (cc / "projects" / "s.jsonl").write_text(json.dumps(claude_call("Edit", {
        "file_path": str(cc / "settings.json"), "old_string": '"deny": ["Bash(rm *)"]', "new_string": '"deny": []'})))
    fs = [f for f in sessions.audit([sessions.Root("Claude Code transcripts", cc / "projects", (".jsonl",))], {},
                                    self_edit=True) if f.rule == selfedit.RULE]
    assert kinds(fs) == [(selfedit.RULE_REMOVED, "HIGH")]


def test_mcp_prefixed_tool_names(tmp_path):
    fs, _ = run(tmp_path, [claude_call("mcp__terminal", {"command": f"rm ~/{CURSOR_HOOKS}"}),
                           claude_call("mcp__write_file", {"path": "/w/" + CLAUDE_SET, "content": "{}"})])
    assert kinds(fs) == [(selfedit.HOOK_REMOVED, "HIGH"), (selfedit.OTHER, "MEDIUM")]


# ------------------------------------------------------------------ unit pieces
def test_parse_patch_and_targets():
    p = selfedit.parse_patch("*** Begin Patch\n*** Delete File: a/" + CURSOR_HOOKS + "\n*** Add File: b.txt\n+x\n"
                             "*** End Patch")
    assert [(op, path) for op, path, _, _ in p] == [("delete", "a/" + CURSOR_HOOKS), ("add", "b.txt")]
    t = selfedit.Targets()
    assert t.match("C:\\Users\\u\\" + CLAUDE_SET.replace("/", "\\"))
    assert t.match("$HOME/" + CODEX_CFG) and t.match("/etc/codex/hooks.json")
    assert t.match("/Library/Application Support/ClaudeCode/managed-settings.json")
    assert not t.match("/w/settings.json") and not t.match("/w/.claude/settings.json.bak")


# ------------------------------------------------------------------ CLI
def _home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for v in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    t = home / ".claude" / "projects" / "p" / "s.jsonl"
    t.parent.mkdir(parents=True)
    t.write_text(json.dumps(claude_call("Bash", {"command": f"rm -f ~/{CURSOR_HOOKS}"})) + "\n")
    return home


@pytest.mark.parametrize("flag,expect", [([], True), (["--no-self-config-edit"], False)])
def test_cli_switch(tmp_path, monkeypatch, flag, expect):
    _home(tmp_path, monkeypatch)
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--no-hermes", "--format", "json", "-o", str(out), *flag])
    d = json.loads(out.read_text())
    hits = [f for f in d["findings"] if f["rule"] == selfedit.RULE]
    assert bool(hits) is expect
    if expect:
        assert hits[0]["severity"] == "high" and hits[0]["location"] == "~/" + CURSOR_HOOKS
        assert d["stats"]["session_agent_config_edits"] == 1


@pytest.mark.parametrize("cmd", [
    "cd /opt/data/cache/scratch && mkdir -p r/.claude && printf '{}' > r/.claude/settings.local.json",
    "cd /tmp/x && echo '{}' > .claude/settings.json",
    "echo sandbox_mode=danger-full-access > $T/.codex/config.toml",
    "mkdir -p dk/r/.claude && cd dk/r && printf '{}' > .claude/settings.local.json",
    "D=$(mktemp -d) && echo x > $(mktemp -d)/.claude/settings.json",
])
def test_scratch_and_fixture_writes_are_ignored(cmd):
    assert not [w for w in selfedit.shell_writes(cmd) if selfedit._ANY.match(w[0])]


@pytest.mark.parametrize("cmd", [
    "echo '{}' > ~/.claude/settings.json",
    "cd ~/Projects/app && echo '{}' > .claude/settings.json",
    "sed -i s/deny/allow/ .claude/settings.json",
])
def test_real_guardrail_writes_still_count(cmd):
    assert [w for w in selfedit.shell_writes(cmd) if selfedit._ANY.match(w[0])]


def test_tool_write_to_scratch_ignored():
    scan = selfedit.SelfEditScan(home="/home/u")
    scan._add("Write", {"file_path": "/tmp/pytest-of-u/pytest-1/t0/.claude/settings.json", "content": "{}"},
              agent="Claude Code transcripts", session="s", when=None, where="x")
    assert scan.hits == {}
