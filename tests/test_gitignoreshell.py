"""repo.gitignore-shell-substitution (CVE-2026-156922) and Continue CLI in the agent-version check."""
import hashlib
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from asca import agentvers, checkrepo, cli, discovery, fsutil, gitignoreshell as G
from asca.model import Severity

RULE = G.RULE
# shell syntax is assembled at run time so no sample sits in the source as one string
D, P, B, Q = "$", "(", "`", '"'
SUB = D + P + "id)"                    # command substitution
TICK = B + "id" + B                    # backtick substitution
BREAK = "x" + Q + "; id; echo " + Q    # closes Continue's quote, then a command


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
        _w(root / rel, text)
    _index(root / ".git", list(files) if tracked is None else tracked)
    return root


def _mine(fs):
    return [f for f in fs if f.rule == RULE]


def _hits(text):
    pats = [x for _, x in G.gitignore_patterns(text)]
    return {pats[k]: why for k, why in G.shell_hits(pats).items()}


def test_substitution_committed_high_uncommitted_medium(tmp_path):
    root = _repo(tmp_path, {".gitignore": f"node_modules/\n*.log\n{SUB}\n", "sub/.gitignore": f"dist/\n{TICK}\n"},
                 tracked=[".gitignore"])
    fs = sorted(_mine(G.audit_repo(root)), key=lambda f: f.subject)
    assert [(f.subject.split(":")[0], f.severity) for f in fs] == [(".gitignore", Severity.HIGH),
                                                                     ("sub/.gitignore", Severity.MEDIUM)]
    assert Path(fs[0].location.rsplit(":", 1)[0]).parts[-2:] == ("repo", ".gitignore")
    assert fs[0].location.endswith(":3") and fs[1].location.endswith(":2")
    assert G.SUBST in fs[0].detail and G.BACKTICK in fs[1].detail
    assert "Continue CLI" in fs[0].detail and "1.5.47" in fs[0].detail and "CVE-2026-156922" in fs[0].title
    assert "Any other tool" in fs[0].detail and "not committed" in fs[1].detail
    assert "`cn`" in fs[0].remediation and "git log -p" in fs[0].remediation


def test_folder_without_git_counts_as_committed(tmp_path):
    _w(tmp_path / "zip" / ".gitignore", SUB + "\n")
    assert [f.severity for f in _mine(G.audit_repo(tmp_path / "zip"))] == [Severity.HIGH]


@pytest.mark.parametrize("text, reason", [
    (SUB + "\n", G.SUBST),
    ("build/" + TICK + "\n", G.BACKTICK),
    (BREAK + "\n", G.BREAK),
    ("x" + Q + " | id | cat " + Q + "\n", G.BREAK),
    ("x" + Q + " > out " + Q + "\n", G.BREAK),
    (SUB + "\r\n", G.SUBST),                                   # CRLF: Continue's trim() drops the \r
    ("  " + SUB + "  \n", G.SUBST),
    ("a" + Q + "\n; id ;\nb" + Q + "\n", G.BREAK),             # quote opened on one line, used on the next
])
def test_lines_that_run(text, reason):
    hits = _hits(text)
    assert hits and any(reason in w for w in hits.values()), hits


@pytest.mark.parametrize("text", [
    "node_modules/\n*.log\n.env*\n!.env.example\n",
    "*$py.class\n$RECYCLE.BIN/\n~$*.doc*\n*.$$$\n*.l$?\n$tf/\n",      # real github/gitignore template lines
    "# run " + TICK + " to rebuild " + SUB + "\n",               # comments are skipped (Continue skips them too)
    "   # " + TICK + "\n",
    "!" + SUB + "\n",                                            # negated lines are skipped by Continue
    "\\" + SUB + "\n",                                           # \$ is a literal dollar inside "…"
    "a" + Q + "b\n",                                             # a stray quote alone: nothing runs
    "a" + Q + "\n; id ;\n",                                      # unbalanced: sh refuses the whole command
    "x" + Q + "'; id;'" + Q + "\n",                              # single-quoted after the break: literal
    "x" + Q + " #; id\n",                                        # sh comment after the break
    "a\\" + Q + "; id\n",                                        # escaped quote doesn't close
    "",
    "\n\n",
])
def test_lines_that_dont_run(text):
    assert _hits(text) == {}


def test_parameter_expansion_alone_is_one_step_lower(tmp_path):
    root = _repo(tmp_path, {".gitignore": D + "{HOME}/cache\n"})
    fs = _mine(G.audit_repo(root))
    assert [f.severity for f in fs] == [Severity.MEDIUM] and G.PARAM in fs[0].detail
    root2 = _repo(tmp_path, {".gitignore": D + "{x:-" + SUB + "}\n"}, name="r2")
    assert [f.severity for f in _mine(G.audit_repo(root2))] == [Severity.HIGH]


def test_skips_dependency_folders_nested_repos_venvs_and_symlinks(tmp_path):
    root = _repo(tmp_path, {".gitignore": "dist/\n", "node_modules/pkg/.gitignore": SUB + "\n",
                            "venvx/.gitignore": SUB + "\n", "venvx/pyvenv.cfg": "home = /usr\n",
                            "vendored/.git/HEAD": "ref: refs/heads/main\n", "vendored/.gitignore": SUB + "\n"})
    assert _mine(G.audit_repo(root)) == []
    target = tmp_path / "outside.gitignore"
    _w(target, SUB + "\n")
    try:
        (root / "lnk").mkdir()
        os.symlink(target, root / "lnk" / ".gitignore")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert _mine(G.audit_repo(root)) == []


def test_shown_line_is_masked_and_short(tmp_path):
    key = "sk-" + hashlib.sha256(b"gitig-fixture").hexdigest()[:32]
    url = "https://user:" + "pass" + "word1@example.invalid/x"
    line = SUB.replace("id", "curl " + url + " -H " + key) + "/" + "a" * 120
    root = _repo(tmp_path, {".gitignore": line + "\n"})
    f = _mine(G.audit_repo(root))[0]
    assert key not in f.detail and "word1" not in f.detail and "a" * 100 not in f.detail
    assert "len=35" in f.detail and "***@" in f.detail
    shown = f.detail.split("`", 2)[1]
    assert len(shown) <= G.SHOW and "`" not in shown
    assert key not in json.dumps(f.to_dict())


def test_many_lines_are_capped_per_file(tmp_path):
    root = _repo(tmp_path, {".gitignore": "".join(f"{SUB}{i}\n" for i in range(8))})
    fs = _mine(G.audit_repo(root))
    assert len(fs) == G.MAX_PER_FILE and "3 more line(s)" in fs[-1].detail
    assert len({f.fingerprint for f in fs}) == G.MAX_PER_FILE


def test_folder_budget_is_reported(tmp_path, monkeypatch):
    root = _repo(tmp_path, {f"d{i}/.gitignore": "x\n" for i in range(5)})
    monkeypatch.setattr(G, "MAX_DIRS", 2)
    fs = _mine(G.audit_repo(root))
    assert [f.severity for f in fs] == [Severity.INFO] and "Stopped looking" in fs[0].title


def test_never_runs_anything(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("ran a program")
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    root = _repo(tmp_path, {".gitignore": SUB + "\n"})
    assert _mine(G.audit_repo(root))


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="needs a POSIX sh")
def test_model_agrees_with_real_sh(tmp_path):
    # The command Continue builds, with `true` in place of rg/grep and `: > M` (creates an empty file) as the payload.
    pay = ": > M"
    cases = [D + P + pay + ")", B + pay + B, "x" + Q + "; " + pay + "; echo " + Q, "\\" + D + P + pay + ")",
             "x" + Q + "'; " + pay + ";'" + Q, "x" + Q + " #; " + pay, "a\\" + Q + "; " + pay, "node_modules/",
             "a" + Q + "\n; " + pay + " ;", "a" + Q + "\n; " + pay + " ;\nb" + Q]
    for n, text in enumerate(cases):
        pats = [x for _, x in G.gitignore_patterns(text)]
        fired = False
        for form in ("rg", "grep"):
            d = tmp_path / f"c{n}{form}"
            d.mkdir()
            cmd = ('true "x"' + "".join(f' -g "!{p}"' for p in pats) + ' "."' if form == "rg" else
                   "true -R" + "".join(f' --exclude="{p}" --exclude-dir="{p}"' for p in pats) + ' "x" .')
            subprocess.run(["sh", "-c", cmd], cwd=d, capture_output=True, timeout=20)
            fired |= (d / "M").exists()
        assert fired == bool(G.shell_hits(pats)), text


def test_check_repo_and_cli_switches(tmp_path, monkeypatch, capsys):
    root = _repo(tmp_path, {".gitignore": SUB + "\n"})
    assert _mine(checkrepo.check(root))
    assert not _mine(checkrepo.check(root, gitignore_shell=False))
    assert checkrepo.run([str(root), "--json"]) == 1
    assert any(f["rule"] == RULE for f in json.loads(capsys.readouterr().out)["findings"])
    checkrepo.run([str(root), "--json", "--no-gitignore-shell-substitution"])
    assert not any(f["rule"] == RULE for f in json.loads(capsys.readouterr().out)["findings"])

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(fsutil, "HOME_ONLY", False)
    _repo(home / "code", {".gitignore": SUB + "\n"})
    out = tmp_path / "r.json"
    cli.run(["--home-only", "--repos", str(home / "code"), "--format", "json", "-o", str(out)])
    assert any(f["rule"] == RULE for f in json.loads(out.read_text(encoding="utf-8"))["findings"])
    cli.run(["--home-only", "--repos", str(home / "code"), "--no-gitignore-shell-substitution", "--format", "json",
             "-o", str(out)])
    assert not any(f["rule"] == RULE for f in json.loads(out.read_text(encoding="utf-8"))["findings"])


# ------------------------------------------------------------------ Continue CLI version (CVE-2026-156922)

def _continue_install(tmp_path, version):
    pj = tmp_path / "npm" / "lib" / "node_modules" / "@continuedev" / "cli" / "package.json"
    pj.parent.mkdir(parents=True)
    pj.write_text(json.dumps({"name": "@continuedev/cli", "version": version, "bin": {"cn": "dist/cn.js"}}),
                  encoding="utf-8")
    return agentvers.installed(tmp_path, env={"npm_config_prefix": str(tmp_path / "npm")})


def test_continue_cli_is_found_and_flagged(tmp_path):
    inst = _continue_install(tmp_path, "1.5.47")
    assert [(i["agent"], i["version"]) for i in inst] == [("continue", "1.5.47")]
    fs = agentvers.audit({}, installs=inst)
    assert len(fs) == 1
    f = fs[0]
    assert f.severity == Severity.HIGH and f.title.startswith("Continue CLI 1.5.47 is affected by 1 known")
    assert "CVE-2026-156922" in f.detail
    assert "no fixed release" in f.remediation and "#13597" in f.remediation
    assert "asca check-repo" in f.remediation and "repo.gitignore-shell-substitution" in f.remediation
    assert "Upgrade Continue CLI to" not in f.remediation
    rows = discovery.collect(tmp_path, installs=inst, app_dirs=[])
    discovery.annotate(rows, fs)
    assert [(r["name"], r["known_vulnerabilities"], r["worst"]) for r in rows] == [("Continue CLI", 1, "high")]


@pytest.mark.parametrize("version, hit", [("0.0.1", True), ("1.0.0", True), ("1.5.47", True), ("1.5.47-beta.1", True),
                                          ("1.5.48", False), ("1.6.0", False), ("2.0.0", False)])
def test_continue_range(version, hit):
    assert bool(agentvers.match(version, agentvers.CURATED["continue"])) == hit


def test_unrelated_packages_named_cn_are_not_continue(tmp_path):
    for pkg in ("cn", "continue-cli"):
        pj = tmp_path / "npm" / "lib" / "node_modules" / pkg / "package.json"
        pj.parent.mkdir(parents=True)
        pj.write_text(json.dumps({"name": pkg, "version": "0.0.1"}), encoding="utf-8")
    assert agentvers.installed(tmp_path, env={"npm_config_prefix": str(tmp_path / "npm")}) == []


def test_upgrade_text_unchanged_when_a_fix_exists():
    inst = {"agent": "opencode", "version": "1.1.0", "where": "/x/node_modules/opencode-ai/package.json"}
    rows = [{"id": "X", "cve": "", "severity": "high", "summary": "s", "ranges": ["< 1.2.0"], "fixed": "1.2.0",
             "source": "t", "url": ""}]
    fix = agentvers.finding(inst, rows, "r").remediation
    assert fix.startswith("Upgrade OpenCode to 1.2.0 or later (installed with npm in ")
    assert fix.endswith("`npm install -g opencode-ai@latest`.") and "no fixed release" not in fix
