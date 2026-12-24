"""feat-access-sandbox-aware: `asca access` reads each agent's execution boundary (dev containers, compose, Claude Code
and Codex sandbox settings, Docker Sandboxes) and reports access.mount-exposes-credentials. Static only."""
import hashlib
import io
import json
import os
import subprocess
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

import pytest

from asca import access, accesssandbox as sb, fsutil

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def fake(prefix: str, seed: str, n: int = 32, upper: bool = False) -> str:
    """Fake credential made at run time from a hash (no key-shaped strings in the repo, real entropy)."""
    h = hashlib.sha256(seed.encode()).hexdigest()
    h = (h * 2)[:n]
    return prefix + (h.upper() if upper else h)


def write(p: Path, text: str, newline: str = "\n") -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="") as f:
        f.write(text.replace("\n", newline))
    return p


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)            # no /etc reads on the test machine
    h = tmp_path / "home"
    h.mkdir()
    return h


def plant(h: Path) -> dict:
    v = {"akia": fake("AKIA", "a", 16, upper=True), "aws_secret": fake("", "b", 40), "gho": fake("gho_", "c", 36),
         "npm": fake("npm_", "d", 36), "ghtok": fake("ghp_", "e", 36)}
    write(h / ".aws" / "credentials", f"[default]\naws_access_key_id = {v['akia']}\naws_secret_access_key = "
                                      f"{v['aws_secret']}\n")
    write(h / ".config" / "gh" / "hosts.yml", f"github.com:\n    oauth_token: {v['gho']}\n    user: me\n")
    write(h / ".npmrc", f"//registry.npmjs.org/:_authToken={v['npm']}\n")
    write(h / ".zshrc", f"export GITHUB_TOKEN={v['ghtok']}\n")
    (h / ".claude").mkdir(exist_ok=True)
    return v


def project(h: Path, name: str = "app") -> Path:
    p = h / "code" / name
    p.mkdir(parents=True)
    cj = h / ".claude.json"
    d = json.loads(cj.read_text()) if cj.exists() else {}
    d.setdefault("projects", {})[str(p)] = {}
    cj.write_text(json.dumps(d))
    return p


def run(h: Path, **kw):
    return access.collect(h, env={}, include_env=False, now=NOW, boundaries=True, root=h / "noroot", **kw)


def bnd(d, typ):
    return [b for b in d["boundaries"] if b["type"] == typ]


def reach(b):
    return {(r["kind"].split(" (")[0], r["name"]): r for r in b["reach"]}


def rules(d):
    return [(f["severity"], f["title"], f["location"]) for f in d["boundary_findings"]]


DEVC_JSONC = """// dev container for the app
{
  "name": "app",
  "image": "mcr.microsoft.com/devcontainers/base:ubuntu",
  /* AWS for the deploy scripts */
  "mounts": [
    "source=${localEnv:HOME}${localEnv:USERPROFILE}/.aws,target=/home/vscode/.aws,type=bind,consistency=cached",
    {"source": "node-cache", "target": "/home/vscode/.npm", "type": "volume"},
  ],
  "features": {"ghcr.io/devcontainers/features/node:1": {}, "ghcr.io/anthropics/devcontainer-features/claude-code:1": {}},
}
"""


def test_jsonc_devcontainer_string_mount_aws_medium(home):
    plant(home)
    pr = project(home)
    f = write(pr / ".devcontainer" / "devcontainer.json", DEVC_JSONC)
    d = run(home)
    [b] = bnd(d, "devcontainer")
    assert b["agents"] == ["Claude Code"]
    r = reach(b)
    assert r[("AWS access key", "profile default")]["inside"] == "yes"
    assert "mounted into the container" in r[("AWS access key", "profile default")]["why"]
    assert r[("npm token", "npm token")]["inside"] == "no"
    assert r[("GitHub token", "gh login (github.com)")]["inside"] == "unknown"     # VS Code git credential helper
    [(sev, title, loc)] = rules(d)
    assert sev == "medium" and "AWS credentials" in title
    assert loc.replace("\\", "/").endswith(".devcontainer/devcontainer.json:7")
    assert Path(loc.rsplit(":", 1)[0].replace("~", str(home), 1)) == f
    # the named volume is not a host mount, the default workspace mount is the project folder
    m = {x["origin"]: x for x in b["mounts"]}
    assert m["default workspace"]["source"] == "~/code/app"
    assert any(x["type"] == "volume" and x["source"] == "" for x in b["mounts"])
    row = next(x for x in d["agents"] if x["agent"] == "Claude Code")
    assert row["boundaries"] == [b["id"]]


def test_object_mount_ssh_and_workspace_folder(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json", json.dumps({
        "image": "x", "workspaceMount": "source=${localWorkspaceFolder},target=/work,type=bind",
        "workspaceFolder": "/work",
        "mounts": [{"source": "${localEnv:HOME}/.ssh", "target": "/root/.ssh", "type": "bind"},
                   {"source": "${localWorkspaceFolder}/../shared", "target": "/shared", "type": "bind"}]}, indent=1))
    d = run(home)
    [b] = bnd(d, "devcontainer")
    src = {x["origin"] + x["target"]: x["source"] for x in b["mounts"]}
    assert src["workspaceMount/work"] == "~/code/app"
    assert src["mounts/shared"] == "~/code/shared"
    assert [t for _s, t, _l in rules(d)] == ["dev container (~/code/app/.devcontainer/devcontainer.json) re-exposes SSH "
                                             "keys (~/.ssh)"]


def test_compose_short_and_long_volumes(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json", json.dumps({"dockerComposeFile": ["docker-compose.yml"],
                                                                  "service": "dev", "workspaceFolder": "/w"}))
    write(pr / ".devcontainer" / "docker-compose.yml", """services:
  dev:
    image: ubuntu
    volumes:
      - ..:/w:cached
      - ~/.config/gh:/root/.config/gh:ro
      - type: bind
        source: ${HOME}/.kube
        target: /root/.kube
      - cache:/var/cache
  db:
    image: postgres
    volumes:
      - ${HOME}/.aws:/aws
volumes:
  cache:
""")
    d = run(home)
    [b] = bnd(d, "compose")
    got = sorted((s, t.split(" re-exposes ")[1], l.replace("\\", "/").rsplit("/", 1)[1]) for s, t, l in rules(d))
    assert got == [("medium", "GitHub CLI login (~/.config/gh)", "docker-compose.yml:6"),
                   ("medium", "kubeconfig (~/.kube)", "docker-compose.yml:8")]      # the db service isn't the agent's
    r = reach(b)
    assert r[("GitHub token", "gh login (github.com)")]["inside"] == "yes"
    assert r[("AWS access key", "profile default")]["inside"] == "no"
    assert {x["source"] for x in b["mounts"] if x["type"] == "bind"} == {"~/code/app", "~/.config/gh", "~/.kube"}


def test_docker_sock_high_and_everything_reachable(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer.json", json.dumps({"image": "x", "runArgs": ["-v", "/var/run/docker.sock:/var/run/docker.sock"]}))
    d = run(home)
    [b] = bnd(d, "devcontainer")
    assert {r["inside"] for r in b["reach"]} == {"yes"}
    [(sev, title, _)] = rules(d)
    assert sev == "high" and "Docker socket" in title


def test_docker_outside_of_docker_feature_is_high(home):
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json",
          json.dumps({"image": "x", "features": {"ghcr.io/devcontainers/features/docker-outside-of-docker:1": {}}}))
    assert [s for s, _t, _l in rules(run(home))] == ["high"]


@pytest.mark.parametrize("src", ["${localEnv:HOME}", "${localEnv:HOME}${localEnv:USERPROFILE}/", "/", "C:\\\\Users\\\\me"])
def test_home_or_root_mount_is_high(home, src):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json",
          '{"image": "x", "mounts": ["source=' + src + ',target=/host,type=bind"]}')
    d = run(home)
    [(sev, title, _)] = rules(d)
    assert sev == "high" and ("home folder" in title or "host folder" in title)
    [b] = bnd(d, "devcontainer")
    assert reach(b)[("AWS access key", "profile default")]["inside"] == "yes"


def test_credential_env_passthrough_and_ssh_agent(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json", json.dumps({
        "image": "x",
        "containerEnv": {"GITHUB_TOKEN": "${localEnv:GITHUB_TOKEN}", "TZ": "${localEnv:TZ}",
                         "SSH_AUTH_SOCK": "/ssh-agent"},
        "remoteEnv": {"OPENAI_API_KEY": "${localEnv:OPENAI_API_KEY:}"},
        "mounts": ["source=${localEnv:SSH_AUTH_SOCK},target=/ssh-agent,type=bind"],
        "runArgs": ["-e", "AWS_SECRET_ACCESS_KEY", "--env=LOG_LEVEL=debug"]}, indent=1))
    d = run(home)
    subjects = sorted(f["subject"].split(":", 1)[1] for f in d["boundary_findings"])
    assert subjects == ["env AWS_SECRET_ACCESS_KEY", "env GITHUB_TOKEN", "env OPENAI_API_KEY",
                        "your SSH agent (SSH_AUTH_SOCK)"]
    assert {f["severity"] for f in d["boundary_findings"]} == {"medium"}
    [b] = bnd(d, "devcontainer")
    # the token exported in ~/.zshrc is passed in by name
    assert reach(b)[("GitHub token", "GITHUB_TOKEN")]["inside"] == "yes"


def test_shell_env_reach_in_container(home):
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json",
          json.dumps({"image": "x", "containerEnv": {"MY_API_KEY": "${localEnv:MY_API_KEY}"}}))
    env = {"MY_API_KEY": fake("sk-", "f", 40), "OTHER_SECRET": fake("", "g", 40)}
    d = access.collect(home, env=env, include_env=True, now=NOW, boundaries=True, root=home / "noroot")
    [b] = bnd(d, "devcontainer")
    r = {x["name"]: x["inside"] for x in b["reach"]}
    assert r["MY_API_KEY"] == "yes" and r["OTHER_SECRET"] == "no"


def test_unknown_feature_and_unresolved_source_stay_unknown(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json", json.dumps({
        "image": "x", "features": {"ghcr.io/someone/features/thing:1": {}},
        "mounts": ["source=${localEnv:MY_DIR}/data,target=/data,type=bind"]}))
    d = run(home)
    [b] = bnd(d, "devcontainer")
    assert reach(b)[("AWS access key", "profile default")]["inside"] == "unknown"
    assert not d["boundary_findings"]
    assert any("thing" in u for u in b["unknown"]) and any("MY_DIR" in u for u in b["unknown"])


def test_privileged_is_unknown(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json",
          json.dumps({"image": "x", "features": {"ghcr.io/devcontainers/features/docker-in-docker:2": {}}}))
    [b] = bnd(run(home), "devcontainer")
    assert reach(b)[("AWS access key", "profile default")]["inside"] == "unknown"


def test_named_devcontainer_and_crlf(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "py" / "devcontainer.json", DEVC_JSONC, newline="\r\n")
    d = run(home)
    [b] = bnd(d, "devcontainer")
    assert reach(b)[("AWS access key", "profile default")]["inside"] == "yes"
    [(_s, _t, loc)] = rules(d)
    assert loc.endswith(":7")


def test_windows_paths_in_mounts(home):
    assert sb.canon("C:/Users/me/.aws", home) == "~/.aws"
    assert sb.canon("/Users/me/.kube", home) == "~/.kube"
    assert sb.canon(home.as_posix() + "/.ssh", home) == "~/.ssh"
    assert sb.exposure("//./pipe/docker_engine")[0][0].name == "HIGH"
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json",
          json.dumps({"image": "x", "runArgs": ["-v", "C:\\Users\\me\\.aws:/root/.aws:ro",
                                                "--mount", "type=bind,source=C:\\Users\\me\\.azure,target=/a"]}))
    d = run(home)
    assert sorted(t.split(" re-exposes ")[1] for _s, t, _l in rules(d)) == ["AWS credentials (~/.aws)",
                                                                           "Azure CLI tokens (~/.azure)"]


def test_unparseable_devcontainer_is_unknown_not_isolated(home):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json", '{"image": "x", "mounts": [')
    [b] = bnd(run(home), "devcontainer")
    assert {r["inside"] for r in b["reach"]} == {"unknown"}


# ------------------------------------------------------------------ Claude Code
def _claude(home, sandbox, perms=None, where=None):
    p = where or home / ".claude" / "settings.json"
    d = {"sandbox": sandbox}
    if perms:
        d["permissions"] = perms
    write(p, json.dumps(d))


def test_claude_sandbox_default_reads_stay_reachable(home):
    plant(home)
    _claude(home, {"enabled": True})
    d = run(home)
    [b] = bnd(d, "claude-sandbox")
    r = reach(b)
    assert {x["inside"] for x in b["reach"]} == {"yes"}               # Read tool, hooks, MCP: outside the sandbox
    assert r[("AWS access key", "profile default")]["sandboxed_shell"] == "hidden"   # hidden by default (v2.1.341+)
    assert r[("npm token", "npm token")]["sandboxed_shell"] == "readable"
    assert "Read tool" in r[("npm token", "npm token")]["why"]
    assert not d["boundary_findings"]


def test_claude_sandbox_deny_read_and_preset_none(home):
    plant(home)
    _claude(home, {"enabled": True, "filesystem": {"denyRead": ["~/.npmrc"]}, "credentials": {"preset": "none"}},
            perms={"deny": ["Read(~/.config/gh/**)"]})
    [b] = bnd(run(home), "claude-sandbox")
    r = reach(b)
    assert r[("npm token", "npm token")]["sandboxed_shell"] == "hidden"
    assert r[("AWS access key", "profile default")]["sandboxed_shell"] == "readable"
    gh = r[("GitHub token", "gh login (github.com)")]
    assert gh["sandboxed_shell"] == "hidden" and gh["inside"] == "yes" and "Read tool is denied" in gh["why"]


def test_claude_sandbox_off_or_unset_adds_nothing(home):
    plant(home)
    _claude(home, {"enabled": False, "filesystem": {"denyRead": ["~/.npmrc"]}})
    assert "boundaries" not in run(home)


def test_claude_project_sandbox(home):
    plant(home)
    pr = project(home)
    _claude(home, {"enabled": True}, where=pr / ".claude" / "settings.local.json")
    [b] = bnd(run(home), "claude-sandbox")
    assert b["config"].replace("\\", "/") == "~/code/app/.claude/settings.local.json"
    assert "~/code/app" in b["condition"]


# ------------------------------------------------------------------ Codex
@pytest.mark.parametrize("mode", ["read-only", "workspace-write", "danger-full-access"])
def test_codex_modes_never_narrow_reads(home, mode):
    plant(home)
    write(home / ".codex" / "config.toml", f'sandbox_mode = "{mode}"\n\n[sandbox_workspace_write]\nnetwork_access = true\n')
    [b] = bnd(run(home), "codex-sandbox")
    assert {r["inside"] for r in b["reach"]} == {"yes"}
    assert b["condition"] == f"sandbox_mode = {mode}"
    if mode == "workspace-write":
        assert b["network"].startswith("on")


def test_codex_profile_and_custom_permissions(home):
    plant(home)
    write(home / ".codex" / "config.toml", 'profile = "safe"\n[profiles.safe]\nsandbox_mode = "read-only"\n')
    [b] = bnd(run(home), "codex-sandbox")
    assert b["condition"] == "profiles.safe.sandbox_mode = read-only"
    write(home / ".codex" / "config.toml", 'default_permissions = "mine"\n[permissions.mine.filesystem]\n'
                                           '":minimal" = "read"\n')
    [b] = bnd(run(home), "codex-sandbox")
    assert {r["inside"] for r in b["reach"]} == {"unknown"}


def test_codex_toml_fallback_parser_matches():
    text = ('# c\nsandbox_mode = "workspace-write"  # x\nprofile = "p"\n[profiles.p]\nsandbox_mode = "read-only"\n'
            '[sandbox_workspace_write]\nwritable_roots = ["/a", "/b"]\nnetwork_access = false\n'
            '[projects."/home/me/app"]\ntrust_level = "trusted"\n')
    import builtins
    real = builtins.__import__

    def no_toml(name, *a, **k):
        if name == "tomllib":
            raise ImportError
        return real(name, *a, **k)
    builtins.__import__ = no_toml
    try:
        mini = sb._toml(text)
    finally:
        builtins.__import__ = real
    assert mini["sandbox_mode"] == "workspace-write" and mini["profiles"]["p"]["sandbox_mode"] == "read-only"
    assert mini["sandbox_workspace_write"] == {"writable_roots": ["/a", "/b"], "network_access": False}
    assert "/home/me/app" in mini["projects"]


# ------------------------------------------------------------------ Docker Sandboxes
def test_docker_sandboxes_boundary(home):
    plant(home)
    write(home / ".config" / "sbx" / "credentials.yaml", "bindings:\n  github:\n    apiKey:\n      domains: [api.github.com]\n")
    d = run(home, sbx_installs=[{"version": "0.55.0", "where": "/opt/homebrew/Caskroom/sbx/0.55.0"}])
    [b] = bnd(d, "docker-sandboxes")
    assert reach(b)[("AWS access key", "profile default")]["inside"] == "no"
    assert any("1 stored key" in n for n in b["notes"]) and any("SSH agent" in n for n in b["notes"])


# ------------------------------------------------------------------ output compatibility, CLI
def test_no_boundary_output_unchanged(home):
    plant(home)
    project(home)
    a = access.collect(home, env={}, include_env=False, now=NOW)
    b = run(home)
    assert a == b
    assert access.text(a) == access.text(b) and access.markdown(a) == access.markdown(b)


def _cli(home, monkeypatch, *args):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for k in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "HERMES_HOME", "APPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
              "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "KUBECONFIG", "CLOUDSDK_CONFIG"):
        monkeypatch.delenv(k, raising=False)
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = access.main(["--home-only", "--no-env", *args])
    return rc, buf.getvalue()


def test_cli_json_text_and_opt_out(home, monkeypatch):
    v = plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json", DEVC_JSONC)
    rc, out = _cli(home, monkeypatch, "--format", "json")
    d = json.loads(out)
    assert rc == 0
    assert d["boundary_findings"][0]["rule"] == sb.RULE and d["boundary_findings"][0]["fingerprint"]
    assert {"id", "type", "config", "agents", "reach", "reach_counts", "mounts", "env"} <= set(d["boundaries"][0])
    rc, text = _cli(home, monkeypatch)
    assert "Execution boundaries" in text and "boundary: dev container" in text
    assert "reachable" in text and "mounted into the container" in text and "[MEDIUM]" in text
    for val in v.values():
        assert val not in out and val not in text
    rc, out = _cli(home, monkeypatch, "--format", "json", "--no-sandbox-boundary")
    d = json.loads(out)
    assert "boundaries" not in d and "boundary_findings" not in d and "boundaries" not in d["agents"][0]
    rc, md = _cli(home, monkeypatch, "--format", "markdown")
    assert "## Execution boundaries" in md and "## Mounts that re-expose credentials" in md


def test_cli_repos_finds_devcontainer(home, monkeypatch, tmp_path):
    plant(home)
    repo = tmp_path / "elsewhere" / "svc"
    (repo / ".git").mkdir(parents=True)
    write(repo / ".devcontainer" / "devcontainer.json", json.dumps({"image": "x", "mounts": [
        "source=${localEnv:HOME}/.kube,target=/k,type=bind"]}))
    _rc, out = _cli(home, monkeypatch, "--format", "json")
    assert "boundaries" not in json.loads(out)
    _rc, out = _cli(home, monkeypatch, "--format", "json", "--repos", str(tmp_path / "elsewhere"))
    assert [f["title"].split(" re-exposes ")[1] for f in json.loads(out)["boundary_findings"]] == ["kubeconfig (~/.kube)"]


def test_nothing_executed(home, monkeypatch):
    plant(home)
    pr = project(home)
    write(pr / ".devcontainer" / "devcontainer.json", json.dumps({
        "image": "x", "initializeCommand": "touch " + str(home / "MARKER"), "dockerComposeFile": "c.yml",
        "service": "s"}))
    write(pr / ".devcontainer" / "c.yml", "services:\n  s:\n    image: x\n    command: touch MARKER2\n")
    _claude(home, {"enabled": True})
    write(home / ".codex" / "config.toml", 'sandbox_mode = "workspace-write"\n')

    def boom(*a, **k):
        raise AssertionError("asca access must not run anything")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(os, "system", boom)
    rc, _ = _cli(home, monkeypatch)
    assert rc == 0 and not (home / "MARKER").exists()
