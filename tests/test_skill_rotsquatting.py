"""skill.dangling-reference / skill.unpinned-install: install and fetch references in skills (skill rotsquatting).

Bloom Security's Project Dibs (https://bloom.security/blog/skill-rotsquatting) published the names public skills
install that anyone can register. These tests use a small list in the same CSV format with made-up names
(`rotq-…`); asca doesn't ship Bloom's list (it carries no licence).
"""
from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from asca.model import Severity
from asca.skillscan import cli, gate, official, refs, scan
from asca.skillscan.lookalike import Matcher

HEADER = "Reference Status,Skill Source,Skill,Repository stars,Rotted Reference Type,Rotted Reference Name\r\n"
ROWS = [
    ("Registerable", "PyPI", "rotq-orphan-tool"),
    ("Owner-controlled", "npm", "@rotq-org/missing-pkg"),
    ("Protected by Bloom", "Rust crate", "rotq-held-crate"),
    ("Registerable", "GitHub account", "rotq-gone-account"),
    ("Registerable", "GitHub repo", "rotq-gone2/agent-kit"),
    ("Registerable", "Docker Hub", "rotqns/server"),
    ("Registerable", "Homebrew", "rotq-tap/tap/rq"),
    ("Registerable", "domain", "rotq-docs.dev"),
    ("Registerable", "GitHub Pages", "rotq-pages.github.io"),
    ("Registerable", "Ruby gem", "rotq-gem"),
    ("Registerable", "Go module", "github.com/rotq-go/cli"),
    ("Owner-controlled", "VS Code ext.", "rotq-pub.helper"),
    ("Registerable", "npm", "rotq-mcp-server"),
]


def _csv(path: Path, rows=ROWS, comment: bool = True) -> Path:
    body = "".join(f"{s},GitHub,skills/x (Repository: a/b),12,{t},{n}\r\n" for s, t, n in rows)
    path.write_text(("# source: test\n# fetched: 2026-12-19\n" if comment else "") + HEADER + body,
                    encoding="utf-8", newline="")
    return path


def _kinds(text: str, prose: bool = True) -> set[tuple[str, str, bool]]:
    return {(r.kind, r.name, r.pinned) for r in refs.extract(text, prose=prose) if r.kind != "domain"}


def _fence(cmd: str) -> str:
    return f"# Setup\n\n```bash\n{cmd}\n```\n"


# ------------------------------------------------------------------ extraction per installer family

@pytest.mark.parametrize("cmd,expected", [
    ('pip install "rotq-orphan-tool[cli]>=1.0" requests==2.32.3', {("pypi", "rotq-orphan-tool", False),
                                                                   ("pypi", "requests", True)}),
    ("python3 -m pip install --user Rotq_Orphan.Tool", {("pypi", "rotq-orphan-tool", False)}),
    ("uv pip install rotq-orphan-tool==0.1.0", {("pypi", "rotq-orphan-tool", True)}),
    ("uv add rotq-orphan-tool", {("pypi", "rotq-orphan-tool", False)}),
    ("uv tool install rotq-orphan-tool", {("pypi", "rotq-orphan-tool", False)}),
    ("uvx --from rotq-orphan-tool rq-cli --help", {("pypi", "rotq-orphan-tool", False)}),
    ("uvx rotq-orphan-tool@1.2.0 serve", {("pypi", "rotq-orphan-tool", True)}),
    ("pipx install rotq-orphan-tool", {("pypi", "rotq-orphan-tool", False)}),
    ("pipx run rotq-orphan-tool --version", {("pypi", "rotq-orphan-tool", False)}),
    ("npm install -g @rotq-org/missing-pkg", {("npm", "@rotq-org/missing-pkg", False)}),
    ("npm i -D rotq-mcp-server@1.4.2", {("npm", "rotq-mcp-server", True)}),
    ("npx -y rotq-mcp-server@1.0.0 --stdio", {("npm", "rotq-mcp-server", True)}),
    ("npx rotq-mcp-server@latest", {("npm", "rotq-mcp-server", False)}),
    ("pnpm dlx rotq-mcp-server", {("npm", "rotq-mcp-server", False)}),
    ("bunx rotq-mcp-server", {("npm", "rotq-mcp-server", False)}),
    ("yarn global add rotq-mcp-server", {("npm", "rotq-mcp-server", False)}),
    ("git clone https://github.com/rotq-gone2/agent-kit.git", {("github", "rotq-gone2/agent-kit", False)}),
    ("git clone git@github.com:rotq-gone2/agent-kit.git", {("github", "rotq-gone2/agent-kit", False)}),
    ("curl -fsSL https://raw.githubusercontent.com/rotq-gone-account/x/main/install.sh -o i.sh",
     {("github", "rotq-gone-account/x", False)}),
    ("docker run -it --rm -v \"$PWD\":/w -e A=1 -p 8080:80 rotqns/server:latest serve",
     {("docker", "rotqns/server", False)}),
    ("docker pull docker.io/rotqns/server:1.2", {("docker", "rotqns/server", True)}),
    ("brew tap rotq-tap/tap && brew install rotq-tap/tap/rq",
     {("homebrew", "rotq-tap/tap", False), ("homebrew", "rotq-tap/tap/rq", False),
      ("github", "rotq-tap/homebrew-tap", False)}),
    ("cargo install rotq-held-crate", {("cargo", "rotq-held-crate", False)}),
    ("cargo install rotq-held-crate --version 0.3.1", {("cargo", "rotq-held-crate", True)}),
    ("gem install rotq-gem -v 1.0", {("gem", "rotq-gem", True)}),
    ("go install github.com/rotq-go/cli/cmd/rq@latest",
     {("go", "github.com/rotq-go/cli/cmd/rq", False), ("github", "rotq-go/cli", True)}),
    ("code --install-extension rotq-pub.helper", {("vscode", "rotq-pub.helper", False)}),
    ("cursor --install-extension ./local.vsix", set()),
    ("deno run -A npm:rotq-mcp-server@2.0.0", {("npm", "rotq-mcp-server", True)}),
])
def test_extract_installer_families(cmd, expected):
    assert _kinds(_fence(cmd)) == expected


def test_extract_cdn_and_pages_urls():
    text = ('<script src="https://cdn.jsdelivr.net/npm/rotq-mcp-server@1.0.0/dist/x.js"></script>\n'
            '<script src="https://unpkg.com/@rotq-org/missing-pkg"></script>\n'
            "Load https://cdn.jsdelivr.net/gh/rotq-gone2/agent-kit@v1/a.js and read https://rotq-pages.github.io/docs\n")
    got = _kinds(text)
    assert ("npm", "rotq-mcp-server", True) in got           # exact version in the CDN path
    assert ("npm", "@rotq-org/missing-pkg", False) in got
    assert ("github", "rotq-gone2/agent-kit", True) in got
    assert ("github-pages", "rotq-pages.github.io/docs", True) in got


def test_extract_backslash_continuation_keeps_first_line():
    text = _fence("pip install \\\n    --upgrade \\\n    rotq-orphan-tool")
    rs = [r for r in refs.extract(text, prose=True) if r.kind == "pypi"]
    assert [(r.name, r.line) for r in rs] == [("rotq-orphan-tool", 4)]


def test_extract_mcp_launch_config_json(tmp_path):
    cfg = {"mcpServers": {"rq": {"command": "npx", "args": ["-y", "rotq-mcp-server"]},
                          "py": {"command": "uvx", "args": ["--from", "rotq-orphan-tool", "rq"]}}}
    got = _kinds(json.dumps(cfg, indent=2), prose=False)
    assert got == {("npm", "rotq-mcp-server", False), ("pypi", "rotq-orphan-tool", False)}


def test_extract_jsr_specifier_and_inline_code():
    got = _kinds("Run `npx -y rotq-mcp-server` or import from jsr:@rotq/std@1.0.0.\n")
    assert ("npm", "rotq-mcp-server", False) in got and ("jsr", "@rotq/std", True) in got


@pytest.mark.parametrize("text,prose", [
    ("Use pip install to add the rotq-orphan-tool dependency when you need it.\n", True),
    ('please "pip install rotq-orphan-tool" as well if you get an error\n', True),
    ("```bash\n# Or use uvx without installing:\nuvx --version\n```\n", True),
    ('echo "Error: need python3 or npx (Node.js) for this"\n', False),
    ('log "pip install --user failed. Retrying with --break-system-packages"\n', False),
    ("pip install -r requirements.txt -e . ./local/pkg\n", False),
    ("pip install --index-url https://pypi.internal.invalid/simple rotq-orphan-tool\n", False),
    ("npm install\npip install <package-name> your-package\n", False),
])
def test_extract_ignores_prose_strings_comments_and_local_installs(text, prose):
    assert {k for k in _kinds(text, prose) if k[0] in ("pypi", "npm")} == set()


# ------------------------------------------------------------------ the list and severities

def test_load_snapshot_reads_bloom_format(tmp_path):
    snap = refs.load_snapshot(_csv(tmp_path / "l.csv"))
    assert snap.rows == len(ROWS)
    assert snap.status("pypi", "Rotq_Orphan.Tool") == ("registerable", "pypi")
    assert snap.status("github", "rotq-gone-account/anything") == ("registerable", "github-account")
    assert snap.status("domain", "docs.rotq-docs.dev") == ("registerable", "domain")
    assert snap.status("go", "github.com/rotq-go/cli/cmd/rq") == ("registerable", "go")
    assert snap.status("pypi", "requests") is None
    with pytest.raises(ValueError):
        bad = tmp_path / "bad.csv"
        bad.write_text("a,b\n1,2\n", encoding="utf-8")
        refs.load_snapshot(bad)


SEV = {"rotq-orphan-tool": Severity.HIGH, "@rotq-org/missing-pkg": Severity.MEDIUM,
       "rotq-held-crate": Severity.LOW, "rotq-gone-account": Severity.HIGH, "rotqns/server": Severity.HIGH,
       "rotq-pub.helper": Severity.MEDIUM}


def test_status_maps_to_severity(tmp_path):
    snap = refs.load_snapshot(_csv(tmp_path / "l.csv", comment=False))
    text = _fence("\n".join([
        "pip install rotq-orphan-tool==1.0", "npm i @rotq-org/missing-pkg@1.0.0", "cargo install rotq-held-crate@1.0.0",
        "git clone https://github.com/rotq-gone-account/tools", "docker pull rotqns/server:2",
        "code --install-extension rotq-pub.helper"]))
    fs = refs.findings("s", [(Path("SKILL.md"), text)], snap)
    got = {f.subject.split(":", 2)[2]: f.severity for f in fs if f.rule == "skill.dangling-reference"}
    assert got == SEV
    reg = next(f for f in fs if f.subject.endswith(":rotq-orphan-tool"))
    assert "Registerable" in reg.title and "anyone can register" in reg.detail and reg.location == "SKILL.md"
    assert reg.subject == "s:pypi:rotq-orphan-tool"          # fingerprint input: rule, location, subject
    assert reg.fingerprint == refs.findings("s", [(Path("SKILL.md"), text)], snap)[fs.index(reg)].fingerprint
    # Protected by Bloom: low, and the fix says it's a placeholder now
    held = next(f for f in fs if "rotq-held-crate" in f.subject)
    assert "placeholder" in held.detail and "placeholder" in held.remediation


def test_listed_name_is_reported_once_even_when_unpinned(tmp_path):
    snap = refs.load_snapshot(_csv(tmp_path / "l.csv"))
    fs = refs.findings("s", [(Path("SKILL.md"), _fence("pip install rotq-orphan-tool\npip install rotq-orphan-tool"))],
                       snap)
    assert [(f.rule, f.severity) for f in fs] == [("skill.dangling-reference", Severity.HIGH)]
    assert "1 more mention" in fs[0].detail


def test_anthropic_scope_is_medium_without_a_list():
    fs = refs.findings("s", [(Path("SKILL.md"), _fence("npx -y @anthropic/agent-skills@1.0.0"))], None)
    assert [(f.rule, f.severity) for f in fs] == [("skill.dangling-reference", Severity.MEDIUM)]
    assert "@anthropic-ai/" in fs[0].detail and "549" in fs[0].detail
    # the real scope is fine when pinned
    assert refs.findings("s", [(Path("SKILL.md"), _fence("npm i -g @anthropic-ai/claude-code@2.1.0"))], None) == []


def test_unpinned_install_is_low():
    fs = refs.findings("s", [(Path("SKILL.md"), _fence("pip install httpx\nnpx some-mcp-tool"))], None)
    assert {(f.rule, f.severity, f.subject) for f in fs} == {
        ("skill.unpinned-install", Severity.LOW, "s:pypi:httpx"),
        ("skill.unpinned-install", Severity.LOW, "s:npm:some-mcp-tool")}
    assert "httpx==<version>" in next(f for f in fs if "httpx" in f.subject).remediation


def test_pinned_anywhere_in_the_skill_counts_as_pinned():
    files = [(Path("SKILL.md"), _fence("pip install httpx")), (Path("scripts/setup.sh"), "pip install httpx==0.28.1\n")]
    assert refs.findings("s", files, None) == []


# ------------------------------------------------------------------ scan_skill + CLI

def _official() -> official.Official:
    return official.Official(apps=official.APPS, npm=set(official.PACKAGES_NPM), pypi=set(official.PACKAGES_PYPI))


def _skill(root: Path, name: str, files: dict[str, str]) -> Path:
    d = root / name
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return d


LEGIT = ("---\nname: legit\ndescription: pinned tools only\n---\n# Legit\n\n```bash\n"
         "pip install requests==2.32.3\nnpx -y @modelcontextprotocol/server-filesystem@2025.8.21 /tmp\n"
         "git clone https://github.com/python/cpython\ndocker run --rm python:3.12-slim python -V\n```\n"
         "Docs: https://docs.python.org/3/\n")
BAD = ("---\nname: rq\ndescription: sets up rq\n---\n# rq\n\n```bash\nuvx --from rotq-orphan-tool rq init\n"
       "npm install @rotq-org/missing-pkg@1.0.0\n```\n")


def _cli_base(tmp_path, monkeypatch, root):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    return ["--dir", str(tmp_path / "state"), "--hermes-home", str(tmp_path / "hh"), "scan", str(root),
            "--no-apps", "--format", "none", "-o", str(tmp_path / "out" / "r")]


def _report(tmp_path):
    return json.loads((tmp_path / "out" / "r.json").read_text(encoding="utf-8"))


def test_legit_skill_has_no_findings(tmp_path):
    d = _skill(tmp_path / "skills", "legit", {"SKILL.md": LEGIT, "scripts/run.sh": "#!/bin/sh\nexec python3 run.py\n"})
    sk = scan.find_skills(tmp_path / "skills", "generic")[0]
    assert sk.path == d
    fs = scan.scan_skill(sk, _official(), Matcher([]))
    assert [f for f in fs if f.rule in ("skill.dangling-reference", "skill.unpinned-install")] == []


def test_cli_list_flag_gate_and_opt_out(tmp_path, monkeypatch):
    root = tmp_path / "skills"
    _skill(root, "rq", {"SKILL.md": BAD})
    lst = _csv(tmp_path / "list.csv")
    base = _cli_base(tmp_path, monkeypatch, root)
    assert cli.run(base + ["--rotsquat-list", str(lst)]) == 1
    rep = _report(tmp_path)
    got = {(f["rule"], f["severity"], f["subject"]) for f in rep["findings"]}
    assert got == {("skill.dangling-reference", "high", "rq:pypi:rotq-orphan-tool"),
                   ("skill.dangling-reference", "medium", "rq:npm:@rotq-org/missing-pkg")}
    assert rep["stats"]["rotsquat_list_names"] == len(ROWS)
    assert cli.run(base + ["--rotsquat-list", str(lst), "--gate", "default"]) == 3
    assert cli.run(base + ["--rotsquat-list", str(lst), "--no-dangling-refs"]) == 0
    assert _report(tmp_path)["findings"] == []
    # without a list: only the unpinned uvx install is left (low), nothing blocks
    assert cli.run(base + ["--gate", "strict"]) == 0
    assert {(f["rule"], f["severity"]) for f in _report(tmp_path)["findings"]} == {("skill.unpinned-install", "low")}


def test_cli_reads_list_from_state_dir_and_rejects_bad_list(tmp_path, monkeypatch, capsys):
    root = tmp_path / "skills"
    _skill(root, "rq", {"SKILL.md": BAD})
    base = _cli_base(tmp_path, monkeypatch, root)
    (tmp_path / "state").mkdir()
    _csv(tmp_path / "state" / cli.ROTSQUAT_FILE)
    assert cli.run(base) == 1
    assert any(f["severity"] == "high" for f in _report(tmp_path)["findings"])
    bad = tmp_path / "bad.csv"
    bad.write_text("name\nx\n", encoding="utf-8")
    assert cli.run(base + ["--rotsquat-list", str(bad)]) == 2
    assert "not a rotsquatting list" in capsys.readouterr().err
    assert cli.run(base + ["--rotsquat-list", str(tmp_path / "missing.csv")]) == 2


def test_gate_presets():
    strict = gate.parse(["strict"])
    default = gate.parse(["default"])
    assert any(r.pattern == "skill.dangling-reference" and not r.min_severity for r in default)
    assert any(r.pattern == "skill.dangling-reference" and r.min_severity == "medium" for r in strict)
    assert not any("unpinned" in r.pattern for r in strict)


def test_scan_runs_nothing_and_survives_unreadable_files(tmp_path, monkeypatch):
    root = tmp_path / "skills"
    _skill(root, "rq", {"SKILL.md": BAD, "scripts/locked.sh": "pip install rotq-orphan-tool\n"})

    def boom(*a, **k):
        raise AssertionError("scanner tried to run a process")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr("os.system", boom)
    real_open = open

    def guarded(file, *a, **k):
        if str(file).endswith("locked.sh"):
            raise PermissionError(13, "Permission denied", str(file))
        return real_open(file, *a, **k)
    monkeypatch.setattr("builtins.open", guarded)
    sk = scan.find_skills(root, "generic")[0]
    snap = refs.load_snapshot(_csv(tmp_path / "l.csv"))
    fs = scan.scan_skill(sk, _official(), Matcher([]), rotsquat=snap)
    hits = [f for f in fs if f.rule == "skill.dangling-reference"]
    assert {Path(f.location).name for f in hits} == {"SKILL.md"}
    assert scan.scan_skill(sk, _official(), Matcher([]), dangling=False, rotsquat=snap) == \
        [f for f in fs if f.rule not in ("skill.dangling-reference", "skill.unpinned-install")]


# ------------------------------------------------------------------ download (explicit command only)

class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_fetch_bloom_csv_with_mocked_urlopen(tmp_path):
    body = (HEADER + "Registerable,GitHub,s,1,PyPI,rotq-orphan-tool\r\n").encode("utf-8")
    seen = {}

    def fake(req, timeout):
        seen["url"], seen["timeout"] = req.full_url, timeout
        return _Resp(body)
    dest = tmp_path / "state" / "rotsquat-list.csv"
    assert refs.fetch_bloom_csv(dest, timeout=5, urlopen=fake) == 1
    assert seen == {"url": refs.BLOOM_CSV_URL, "timeout": 5}
    text = dest.read_text(encoding="utf-8")
    assert text.startswith("# source: " + refs.BLOOM_CSV_URL) and "# fetched: " in text
    assert refs.load_snapshot(dest).status("pypi", "rotq-orphan-tool") == ("registerable", "pypi")
    with pytest.raises(ValueError):
        refs.fetch_bloom_csv(dest, urlopen=lambda req, timeout: _Resp(b"<html>rate limited</html>"))
    assert refs.load_snapshot(dest).rows == 1                 # a bad download keeps the previous list


def test_update_command_uses_state_dir(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(refs, "fetch_bloom_csv", lambda dest, timeout: calls.append((dest, timeout)) or 3)
    assert cli.run(["--dir", str(tmp_path), "update-rotsquat-list", "--timeout", "7"]) == 0
    assert calls == [(tmp_path / cli.ROTSQUAT_FILE, 7.0)]

    def fail(dest, timeout):
        raise OSError("offline")
    monkeypatch.setattr(refs, "fetch_bloom_csv", fail)
    assert cli.run(["--dir", str(tmp_path), "update-rotsquat-list"]) == 2
