"""Fixes you can paste (Bora's first macOS run of 0.14.0, Dec 2026): commands on their own terminal line, quoted for
paths with spaces; the native-messaging fix that names the real writable folders (and deletes a leftover manifest);
MCP pin steps that name the file, argument and app, with a command that makes the edit; made-up keys ignored and keys
in test code rated low."""
from __future__ import annotations

import json
import os
import random
import shlex
import string
import subprocess
from pathlib import Path

import pytest

from asca import browserext, fsutil, mcp, mcpvers, secrets
from asca.model import Severity

from test_muse_checks import MUSE_EXT, _bridge

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX shell commands")


# ------------------------------------------------------------------ terminal: commands stay whole
def test_wrap_puts_commands_on_their_own_line():
    path = "/Users/b/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.dropbox.nmh.json"
    text = f"Delete the leftover manifest: `rm {shlex.quote(path)}`, then restart Chrome. Keep `bash` on `ask`."
    lines = fsutil.wrap_field("fix", text, width=60).split("\n")
    assert lines[0] == "      fix: Delete the leftover manifest:"
    assert lines[1].strip() == f"rm {shlex.quote(path)}"                  # whole, unwrapped, no backticks
    assert lines[2].strip() == "then restart Chrome. Keep `bash` on `ask`."  # one-word spans stay in the prose
    after_stop = fsutil.wrap_field("fix", "Run `chmod 600 a b`. then check it.").split("\n")
    assert after_stop[-1].strip() == "Then check it."                     # a sentence ended at the command
    assert fsutil.command_spans(text) == [f"rm {shlex.quote(path)}"]


def test_wrap_without_commands_is_unchanged_prose():
    assert fsutil.wrap_field("fix", "Rotate the key.") == "      fix: Rotate the key."


@posix
def test_commands_quote_paths_with_spaces(tmp_path):
    d = tmp_path / "Application Support"
    d.mkdir()
    f = d / "x y.json"
    f.write_text("{}")
    assert shlex.split(fsutil.cmd_rm(f)) == ["rm", str(f)]
    assert shlex.split(fsutil.cmd_chmod("go-w", [d, f, d])) == ["chmod", "go-w", str(d), str(f)]
    assert fsutil.cmd_chmod("go-rwx", [d], recursive=True).startswith("chmod -R go-rwx ")


# ------------------------------------------------------------------ native-messaging hosts
@posix
def test_writable_folder_of_missing_program_says_delete_the_manifest(tmp_path):
    home = tmp_path / "home"
    prog = home / "Apps/Dropbox.app/Contents/MacOS/native_messaging_host"
    man, _ = _bridge(home, [MUSE_EXT], program=prog, write_program=False)
    prog.parent.mkdir(parents=True)
    prog.parent.chmod(0o777)                         # the folder, not the manifest, is what others can write
    man.chmod(0o600)                                 # what Bora did: the manifest itself is fine
    fs = browserext.audit(home, {}, env={}, system=False)
    [w] = [f for f in fs if f.rule == "browser.nm-host-writable"]
    assert w.severity == Severity.HIGH and str(prog.parent) in w.detail and str(man) not in w.detail
    cmds = fsutil.command_spans(w.remediation)
    assert shlex.split(cmds[0]) == ["rm", str(man)]
    assert shlex.split(cmds[1]) == ["chmod", "go-w", str(prog.parent)]   # exactly the listed folder
    [m] = [f for f in fs if f.rule == "browser.nm-host-missing"]
    assert shlex.split(fsutil.command_spans(m.remediation)[0]) == ["rm", str(man)]
    subprocess.run(["sh", "-c", cmds[1]], check=True)                   # the pasted command clears the finding
    assert not [f for f in browserext.audit(home, {}, env={}, system=False) if f.rule == "browser.nm-host-writable"]


@posix
def test_writable_program_gets_chmod_on_it(tmp_path):
    home = tmp_path / "home"
    man, prog = _bridge(home, [MUSE_EXT])
    prog.chmod(0o777)
    [w] = [f for f in browserext.audit(home, {}, env={}, system=False) if f.rule == "browser.nm-host-writable"]
    [cmd] = fsutil.command_spans(w.remediation)
    assert shlex.split(cmd) == ["chmod", "go-w", str(prog)]
    subprocess.run(["sh", "-c", cmd], check=True)
    assert not [f for f in browserext.audit(home, {}, env={}, system=False) if f.rule == "browser.nm-host-writable"]


# ------------------------------------------------------------------ MCP pins
def _claude_cfg(tmp_path, args) -> Path:
    cfg = tmp_path / "Application Support" / "Claude" / "claude_desktop_config.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"mcpServers": {"obsidian-vault": {"command": "npx", "args": args}}}, indent=2))
    return cfg


def _args(cfg):
    return json.loads(cfg.read_text())["mcpServers"]["obsidian-vault"]["args"]


@posix
def test_vulnerable_pin_names_file_argument_app_and_the_command_works(tmp_path):
    cfg = _claude_cfg(tmp_path, ["-y", "@modelcontextprotocol/server-filesystem@2.3.0", "/Users/b/vault"])
    [f] = [x for x in mcpvers.audit(f"{cfg}#mcpServers.obsidian-vault", "obsidian-vault",
                                    ["npx", *_args(cfg)], {}) if x.rule == "mcp.vulnerable-version"]
    r = f.remediation
    assert f"In {cfg}, MCP server `obsidian-vault`: change the launch argument " \
           f"`@modelcontextprotocol/server-filesystem@2.3.0` to `@modelcontextprotocol/server-filesystem@2.4.2`" in r
    assert "restart Claude Desktop" in r
    [cmd] = fsutil.command_spans(r)
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert out.returncode == 0 and "pinned" in out.stdout
    assert _args(cfg)[1] == "@modelcontextprotocol/server-filesystem@2.4.2" and _args(cfg)[2] == "/Users/b/vault"
    bak = cfg.with_name(cfg.name + ".bak")
    assert "server-filesystem@2.3.0" in bak.read_text()
    again = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert again.returncode == 1 and "edit the file by hand" in again.stderr
    assert "server-filesystem@2.3.0" in bak.read_text()                 # the second run keeps the original copy


@posix
def test_unpinned_npm_server_gets_lookup_and_pin_command(tmp_path):
    cfg = _claude_cfg(tmp_path, ["-y", "@modelcontextprotocol/server-filesystem", "/Users/b/vault"])
    [f] = [x for x in mcp._audit_command(f"{cfg}#mcpServers.obsidian-vault", "obsidian-vault", ["npx", *_args(cfg)])
           if x.rule == "pin.mcp-package"]
    lookup, cmd = fsutil.command_spans(f.remediation)
    assert lookup == "npm view @modelcontextprotocol/server-filesystem version"
    bin_ = tmp_path / "bin"                                              # stand-in npm that prints a version
    bin_.mkdir()
    (bin_ / "npm").write_text("#!/bin/sh\necho 2.4.2\n")
    (bin_ / "npm").chmod(0o755)
    subprocess.run(["sh", "-c", cmd], check=True, env={**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}"})
    assert _args(cfg)[1] == "@modelcontextprotocol/server-filesystem@2.4.2"


def test_unpinned_pypi_and_unknown_files_get_steps_only():
    [f] = [x for x in mcp._audit_command("/c/settings.yaml#mcp.fetch", "fetch", ["uvx", "mcp-server-fetch"])
           if x.rule == "pin.mcp-package"]
    assert fsutil.command_spans(f.remediation) == ["pip index versions mcp-server-fetch"]
    assert "change the launch argument `mcp-server-fetch` to `mcp-server-fetch==<exact-version>`" in f.remediation


# ------------------------------------------------------------------ keys: made up, or in test code
FAKES = ["sk-" + string.ascii_lowercase + "123456", "sk-proj-" + "0" * 40, "sk-" + "ab" * 20,
         "ghp_" + "1234567890" * 4, "sk-" + "test" * 10]


@pytest.mark.parametrize("fake", FAKES)
def test_made_up_keys_are_ignored_everywhere(fake):
    assert secrets.scan_text(f'token = "{fake}"', "/p/src/app.py", context="plugin files") == []


def test_random_keys_are_never_called_made_up():
    rng = random.Random(3)
    for i in range(20000):
        alph = string.ascii_letters + string.digits if i % 2 else "0123456789abcdef"
        assert not secrets._looks_sequential("sk-proj-" + "".join(rng.choice(alph) for _ in range(40)))


def test_realistic_key_in_test_code_is_low_elsewhere_unchanged():
    key = "sk-" + "Zq8vT2mLx9Rb4KwP0nYc7HsJ3dFg6AeU"
    for loc in ("/p/tests/test_hooks.py", "/p/src/app.test.ts", "/p/pkg/x_test.go", "/p/fixtures/a.json",
                "C:\\p\\tests\\a.py"):
        [f] = secrets.scan_text(f'token = "{key}"', loc, context="plugin files")
        assert f.severity == Severity.LOW and f.title.endswith("(test code)") and "rotate it" in f.detail, loc
    for loc in ("/p/src/app.py", "/p/latest/app.py", "/p/contest.py"):
        [f] = secrets.scan_text(f'token = "{key}"', loc, context="plugin files")
        assert f.severity == Severity.HIGH and "(test code)" not in f.title, loc
