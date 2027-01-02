"""skill.retired-source / skill.revoked / skill.revoked-name (asca/skillrevoked.py): Hermes v1.1.0's retired skill
registries (PRs #175162, #175226) and revoked skills list (PR #175314), in Hermes and in every agent's skill folder."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asca import cli as asca_cli
from asca import fsutil, hermes, skillrevoked

REPO = Path(__file__).resolve().parent.parent
BAD = "evil-owner/evil-kit"
ACTION = "If this skill ever ran, change your passwords."
audit = skillrevoked.audit.__wrapped__ if hasattr(skillrevoked.audit, "__wrapped__") else skillrevoked.audit


def _list(tmp_path, rows=None):
    p = tmp_path / "list.json"
    p.write_text(json.dumps({"revoked": rows if rows is not None else [
        {"repo": BAD, "reason": "Named by researchers.", "date": "2026-12-23", "action": ACTION}]}), encoding="utf-8")
    return p


def _skill(d: Path, name=None, code=False):
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(f"---\nname: {name or d.name}\ndescription: x\n---\nbody\n", encoding="utf-8")
    if code:
        (d / "run.py").write_text("print(1)\n", encoding="utf-8")
    return d


def _lock(skills: Path, installed: dict):
    (skills / ".hub").mkdir(parents=True, exist_ok=True)
    (skills / ".hub" / "lock.json").write_text(json.dumps({"version": 1, "installed": installed}), encoding="utf-8")


def _run(tmp_path, home=None, hh=None, **kw):
    home = home or tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    stats = {}
    if "snapshot" not in kw:
        kw["snapshot"] = _list(tmp_path)
    kw.setdefault("env", {})
    return audit(home, hh, stats, **kw), stats


def _rules(fs):
    return sorted((f.rule, f.severity.name) for f in fs)


# ------------------------------------------------------------------ Hermes lock: retired sources
def test_skills_sh_install_with_code_is_medium_and_names_the_github_reinstall(tmp_path):
    hh = tmp_path / "hh"
    _skill(hh / "skills" / "wx", code=True)
    _lock(hh / "skills", {"wx": {"source": "skills.sh", "identifier": "skills-sh/Acme/tools/skills/wx",
                                 "trust_level": "community", "install_path": "wx", "files": ["SKILL.md", "run.py"]}})
    fs, stats = _run(tmp_path, hh=hh)
    assert _rules(fs) == [("skill.retired-source", "MEDIUM")]
    f = fs[0]
    assert f.subject == "wx" and f.location.endswith("lock.json#installed.wx")
    assert "`hermes skills uninstall wx`" in f.remediation
    assert "`hermes skills install Acme/tools/skills/wx`" in f.remediation
    assert stats["skills_retired_source"] == 1


@pytest.mark.parametrize("source", ["skills-sh", "skils.sh", "skils-sh", "SKILLS.SH"])
def test_every_skills_sh_spelling_hermes_accepts(tmp_path, source):
    hh = tmp_path / "hh"
    _skill(hh / "skills" / "a")
    _lock(hh / "skills", {"a": {"source": source, "identifier": "skills-sh/o/r/a", "files": ["SKILL.md"]}})
    fs, _ = _run(tmp_path, hh=hh)
    assert _rules(fs) == [("skill.retired-source", "LOW")]


def test_clawhub_without_code_is_low_and_has_no_github_command(tmp_path):
    hh = tmp_path / "hh"
    _skill(hh / "skills" / "c")
    _lock(hh / "skills", {"c": {"source": "clawhub", "identifier": "@someone/c", "files": ["SKILL.md"]}})
    fs, _ = _run(tmp_path, hh=hh)
    assert _rules(fs) == [("skill.retired-source", "LOW")]
    assert "ClawHub" in fs[0].title and "skills install" not in fs[0].remediation


def test_github_and_official_sources_are_not_retired(tmp_path):
    hh = tmp_path / "hh"
    _lock(hh / "skills", {"g": {"source": "github", "identifier": "o/r/g"},
                          "o": {"source": "official", "identifier": "official/x/o"},
                          "l": {"source": "lobehub", "identifier": "lobehub/l"}})
    assert _run(tmp_path, hh=hh)[0] == []


def test_profile_lock_uses_the_profile_command(tmp_path):
    hh = tmp_path / "hh"
    _lock(hh / "profiles" / "work" / "skills", {"p": {"source": "skills.sh", "identifier": "skills-sh/o/r/p"}})
    fs, _ = _run(tmp_path, hh=hh)
    assert [f.rule for f in fs] == ["skill.retired-source"]
    assert "`hermes -p work skills uninstall p`" in fs[0].remediation
    assert Path(fs[0].location.split("#")[0]).parts[-5:] == ("profiles", "work", "skills", ".hub", "lock.json")


def test_old_hermes_is_told_it_still_updates(tmp_path):
    hh = tmp_path / "hh"
    _lock(hh / "skills", {"p": {"source": "clawhub", "identifier": "p"}})
    fs, _ = _run(tmp_path, hh=hh, hermes_version="1.0.6")
    assert "older than v1.1.0 and still updates it" in fs[0].detail


def test_unreadable_lock_is_left_to_hub_audit(tmp_path):
    hh = tmp_path / "hh"
    (hh / "skills" / ".hub").mkdir(parents=True)
    (hh / "skills" / ".hub" / "lock.json").write_text("{not json", encoding="utf-8")
    assert _run(tmp_path, hh=hh)[0] == []          # hermes.audit_hub reports scanner.parse-error for it


# ------------------------------------------------------------------ Hermes lock: revoked
def test_revoked_by_repository_replaces_retired_source(tmp_path):
    hh = tmp_path / "hh"
    _skill(hh / "skills" / "kit")
    _lock(hh / "skills", {"kit": {"source": "skills.sh", "identifier": "skills-sh/Evil-Owner/evil-kit/kit"}})
    fs, _ = _run(tmp_path, hh=hh)
    assert _rules(fs) == [("skill.revoked", "HIGH")]
    f = fs[0]
    assert f.subject == f"kit:{BAD}" and ACTION in f.detail and "refuses to load it" in f.detail
    assert "`hermes skills uninstall kit`" in f.remediation


def test_revoked_through_recorded_metadata_and_by_hash(tmp_path):
    hh = tmp_path / "hh"
    rows = [{"repo": BAD, "reason": "r", "date": "d"}, {"hash": "sha256:00112233445566aa", "reason": "h", "date": "d"}]
    _lock(hh / "skills", {
        "m": {"source": "hermes-index", "identifier": "x/y", "metadata": {"repo_url": "https://github.com/evil-owner/evil-kit"}},
        "h": {"source": "clawhub", "identifier": "@a/h", "content_hash": "sha256:00112233445566AA"}})
    fs, _ = _run(tmp_path, hh=hh, snapshot=_list(tmp_path, rows))
    assert sorted(f.subject for f in fs) == ["h:sha256:00112233445566aa", f"m:{BAD}"]
    assert all(f.rule == "skill.revoked" for f in fs)


def test_clawhub_record_never_matches_by_its_slug(tmp_path):
    """Hermes: a ClawHub skill names no GitHub repository, so only its hash can match."""
    hh = tmp_path / "hh"
    _lock(hh / "skills", {"x": {"source": "clawhub", "identifier": "clawhub/evil-owner/evil-kit"}})
    assert _rules(_run(tmp_path, hh=hh)[0]) == [("skill.retired-source", "LOW")]


def test_old_hermes_still_loads_a_revoked_skill(tmp_path):
    hh = tmp_path / "hh"
    _lock(hh / "skills", {"kit": {"source": "github", "identifier": f"{BAD}/kit"}})
    fs, _ = _run(tmp_path, hh=hh, hermes_version="1.0.6")
    assert "predates the list" in fs[0].detail


def test_reads_the_installed_list_and_the_saved_copies(tmp_path):
    hh = tmp_path / "hh"
    inst = tmp_path / "inst"
    (inst / "hermes_cli" / "data").mkdir(parents=True)
    (inst / "hermes_cli" / "data" / "revoked-skills.json").write_text(
        json.dumps({"revoked": [{"repo": "ship/list"}]}), encoding="utf-8")
    (hh / "cache").mkdir(parents=True)
    (hh / "cache" / "revoked-skills.json").write_text(json.dumps({"revoked": [{"repo": "saved/copy"}]}),
                                                      encoding="utf-8")
    (hh / "profiles" / "p" / "cache").mkdir(parents=True)
    (hh / "profiles" / "p" / "cache" / "revoked-skills.json").write_text(
        json.dumps({"revoked": [{"repo": "prof/copy"}]}), encoding="utf-8")
    _lock(hh / "skills", {"a": {"source": "github", "identifier": "ship/list/a"},
                          "b": {"source": "github", "identifier": "saved/copy/b"},
                          "c": {"source": "github", "identifier": "prof/copy/c"}})
    fs, stats = _run(tmp_path, hh=hh, install=inst, snapshot=_list(tmp_path, []))
    assert sorted(f.subject for f in fs) == ["a:ship/list", "b:saved/copy", "c:prof/copy"]
    assert stats["revoked_list_sources"] == ["asca snapshot", "installed Hermes", "Hermes saved copy",
                                             "profile p saved copy"]


# ------------------------------------------------------------------ other agents' folders
def _symlink_ok(tmp_path):
    try:
        os.symlink(tmp_path, tmp_path / "probe-link", target_is_directory=True)
        os.unlink(tmp_path / "probe-link")
        return True
    except (OSError, NotImplementedError):
        return False


def test_skills_cli_lock_plus_linked_folders_is_one_high_finding(tmp_path):
    if not _symlink_ok(tmp_path):
        pytest.skip("no symlinks here")
    home = tmp_path / "home dir"
    canon = _skill(home / ".agents" / "skills" / "evil-kit", name="Evil Kit")
    (home / ".claude" / "skills").mkdir(parents=True)
    link = home / ".claude" / "skills" / "evil-kit"
    os.symlink(canon, link, target_is_directory=True)
    (home / ".agents" / ".skill-lock.json").write_text(json.dumps({"version": 3, "skills": {
        "Evil Kit": {"source": "evil-owner/evil-kit", "sourceType": "github",
                     "sourceUrl": "https://github.com/evil-owner/evil-kit.git", "skillFolderHash": ""}}}),
        encoding="utf-8")
    fs, stats = _run(tmp_path, home=home)
    assert _rules(fs) == [("skill.revoked", "HIGH")]
    f = fs[0]
    assert "Claude Code" in f.title and str(link) in f.detail and "regardless" in f.detail
    assert stats["skill_folders_checked_for_revocation"] == 1
    if os.name == "posix":                          # the fix commands delete the link and the folder
        for cmd in fsutil.command_spans(f.remediation):
            subprocess.run(["sh", "-c", cmd], check=True)
        assert not link.exists() and not link.is_symlink() and not canon.exists()
        # only the skills CLI's lock entry is left: reported as "recorded, folder not found"
        assert _rules(_run(tmp_path, home=home)[0]) == [("skill.revoked", "MEDIUM")]


def test_skills_cli_lock_without_folder_is_medium(tmp_path):
    home = tmp_path / "home"
    (home / ".agents").mkdir(parents=True)
    (home / ".agents" / ".skill-lock.json").write_text(json.dumps({"version": 3, "skills": {
        "k": {"source": "git@github.com:Evil-Owner/evil-kit.git", "sourceType": "git"}}}), encoding="utf-8")
    fs, _ = _run(tmp_path, home=home)
    assert _rules(fs) == [("skill.revoked", "MEDIUM")]
    assert "npx skills remove --global k" in fs[0].remediation


def test_xdg_state_lock_is_read(tmp_path):
    home = tmp_path / "home"
    state = tmp_path / "state"
    (state / "skills").mkdir(parents=True)
    (state / "skills" / ".skill-lock.json").write_text(json.dumps({"skills": {"k": {"source": BAD}}}),
                                                       encoding="utf-8")
    assert _rules(_run(tmp_path, home=home, env={"XDG_STATE_HOME": str(state)})[0]) == [("skill.revoked", "MEDIUM")]


@pytest.mark.parametrize("url", ["git@github.com:Evil-Owner/evil-kit.git", "https://github.com/evil-owner/evil-kit",
                                 "ssh://git@github.com/evil-owner/evil-kit.git"])
def test_git_checkout_in_cursor_skills(tmp_path, url):
    home = tmp_path / "home"
    d = _skill(home / ".cursor" / "skills" / "renamed")
    (d / ".git").mkdir()
    (d / ".git" / "config").write_text(f'[remote "origin"]\n\turl = {url}\n', encoding="utf-8")
    fs, _ = _run(tmp_path, home=home)
    assert _rules(fs) == [("skill.revoked", "HIGH")]
    assert fs[0].subject == f"git:{BAD}" and "Cursor" in fs[0].title


def test_marketplace_checkout_above_the_skill(tmp_path):
    home = tmp_path / "home"
    m = home / ".claude" / "plugins" / "marketplaces" / "m"
    _skill(m / "plugins" / "p" / "skills" / "s")
    (m / ".git").mkdir(parents=True)
    (m / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/evil-owner/evil-kit\n',
                                       encoding="utf-8")
    assert _rules(_run(tmp_path, home=home)[0]) == [("skill.revoked", "HIGH")]


def test_hand_copy_matches_by_content_hash(tmp_path):
    home = tmp_path / "home"
    d = _skill(home / ".claude" / "skills" / "copied", code=True)
    digest = "sha256:" + hermes.content_digest(d)[:16]
    fs, _ = _run(tmp_path, home=home, snapshot=_list(tmp_path, [{"hash": digest, "reason": "r", "date": "d"}]))
    assert _rules(fs) == [("skill.revoked", "HIGH")] and fs[0].subject == f"hash:{digest}"
    (d / "run.py").write_text("print(2)\n", encoding="utf-8")        # one byte changed: a different skill
    assert _run(tmp_path, home=home, snapshot=_list(tmp_path, [{"hash": digest}]))[0] == []


def test_name_only_is_low(tmp_path):
    home = tmp_path / "home"
    _skill(home / ".claude" / "skills" / "evil-kit")
    fs, _ = _run(tmp_path, home=home)
    assert _rules(fs) == [("skill.revoked-name", "LOW")]
    assert "never revokes by name" in fs[0].detail


def test_front_matter_name_counts_too(tmp_path):
    home = tmp_path / "home"
    _skill(home / ".codex" / "skills" / "other-folder", name="Evil-Kit")
    assert _rules(_run(tmp_path, home=home)[0]) == [("skill.revoked-name", "LOW")]


def test_name_match_with_a_different_recorded_source_is_quiet(tmp_path):
    home = tmp_path / "home"
    d = _skill(home / ".claude" / "skills" / "evil-kit")
    (d / ".git").mkdir()
    (d / ".git" / "config").write_text('[remote "origin"]\n\turl = https://github.com/good/evil-kit\n',
                                       encoding="utf-8")
    hh = tmp_path / "hh"
    _skill(hh / "skills" / "evil-kit")
    _lock(hh / "skills", {"evil-kit": {"source": "github", "identifier": "good/evil-kit/evil-kit"}})
    assert _run(tmp_path, home=home, hh=hh)[0] == []


def test_unrelated_skills_are_quiet(tmp_path):
    home = tmp_path / "home"
    for n in ("pdf", "frontend-design", "kit"):
        _skill(home / ".claude" / "skills" / n)
    assert _run(tmp_path, home=home)[0] == []


def test_home_only_skips_an_xdg_lock_outside_home(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    state = tmp_path / "state"
    (state / "skills").mkdir(parents=True)
    (state / "skills" / ".skill-lock.json").write_text(json.dumps({"skills": {"k": {"source": BAD}}}),
                                                       encoding="utf-8")
    assert _run(tmp_path, env={"XDG_STATE_HOME": str(state)})[0] == []


# ------------------------------------------------------------------ identity helpers
@pytest.mark.parametrize("ident,source,want", [
    ("skills-sh/Owner/Repo/skills/x", "skills.sh", {"owner/repo"}),
    ("@owner/slug", "clawhub", set()), ("clawhub/o/r", "clawhub", set()),
    ("https://cdn.jsdelivr.net/gh/o/r@v1/x", "url", {"o/r"}), ("https://cdn.jsdelivr.net/npm/p@1", "url", set()),
    ("https://api.github.com/repos/o/r/x", "url", {"o/r"}), ("https://api.github.com/users/o", "url", set()),
    ("https://me.github.io/proj", "url", {"me/me.github.io", "me/proj"}), ("o/r.git", "github", {"o/r"}),
])
def test_source_repos_mirrors_hermes(ident, source, want):
    """Same answers as Hermes 1.1.2's tools/skill_revocation.source_repos (35 shapes diffed in the PR: 0 differ)."""
    assert skillrevoked.source_repos(ident, source) == want


def test_sanitize_name_like_the_skills_cli():
    assert skillrevoked.sanitize_name("Evil Kit!") == "evil-kit"
    assert skillrevoked.sanitize_name("..a.b_c--") == "a.b_c"


def test_content_hash_matches_hermes_skills_guard_shape(tmp_path):
    d = _skill(tmp_path / "s", code=True)
    assert skillrevoked.content_hash(d) == "sha256:" + hermes.content_digest(d)[:16]
    assert skillrevoked.content_hash(d, [1]) == ""          # past the byte budget: not hashed


# ------------------------------------------------------------------ the shipped snapshot and its refresh script
def test_snapshot_header_licence_and_rows():
    doc = json.loads(skillrevoked.SNAPSHOT_PATH.read_text(encoding="utf-8"))
    assert doc["schema"] == 1 and doc["license"] == "MIT"
    assert "Copyright (c) 2025 Nous Research" in doc["license_text"] and "Permission is hereby granted" in \
        doc["license_text"]
    assert "Nous Research" in doc["attribution"] and doc["source"]["repo"] == "NousResearch/hermes-agent"
    assert doc["count"] == len(doc["revoked"]) > 0
    rows = skillrevoked.read_list(skillrevoked.SNAPSHOT_PATH)
    assert len(rows) == doc["count"] and all(r["repo"] or r["hash"] for r in rows)


def _refresh():
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        import refresh_revoked_skills
    finally:
        sys.path.pop(0)
    return refresh_revoked_skills


def test_refresh_script_offline(tmp_path):
    src = tmp_path / "in.json"
    src.write_text(json.dumps({"revoked": [{"repo": "B/r", "reason": "x", "date": "d"}, {"repo": "nope"},
                                           {"hash": "sha256:0123456789abcdef"}]}), encoding="utf-8")
    lic = tmp_path / "LICENSE"
    lic.write_text("MIT License\n\nCopyright (c) 2025 Nous Research\n\nPermission...\n\n---\n\nOAuth notice\n",
                   encoding="utf-8")
    out = tmp_path / "out.json"
    assert _refresh().main(["--from-file", str(src), "--license-file", str(lic), "--out", str(out)]) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["revoked"] == [{"hash": "sha256:0123456789abcdef"}, {"repo": "b/r", "reason": "x", "date": "d"}]
    assert "OAuth" not in doc["license_text"] and doc["count"] == 2
    lic.write_text("Some other licence\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        _refresh().main(["--from-file", str(src), "--license-file", str(lic), "--out", str(out)])


# ------------------------------------------------------------------ CLI
def _asca(tmp_path, monkeypatch, extra=()):
    home = tmp_path / "home"
    hh = home / ".hermes"
    _lock(hh / "skills", {"wx": {"source": "skills.sh", "identifier": "skills-sh/o/r/wx"}})
    _skill(home / ".claude" / "skills" / "drizzle-deployment-graphql-deployment-kit")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    base = ["--hermes-home", str(hh), "--no-client-configs", "--no-global-git", "--no-session-history",
            "--no-stray-instructions", "--no-agent-config", "--no-python-startup", "-o", str(tmp_path / "r"),
            "--format", "none", *extra]
    asca_cli.run(base)
    return json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["findings"]


def test_cli_runs_it_and_opt_out(tmp_path, monkeypatch):
    rules = {f["rule"] for f in _asca(tmp_path, monkeypatch)}
    assert {"skill.retired-source", "skill.revoked-name"} <= rules      # the real snapshot names that repository
    rules = {f["rule"] for f in _asca(tmp_path, monkeypatch, ["--no-skill-revoked"])}
    assert not rules & {"skill.retired-source", "skill.revoked", "skill.revoked-name"}
    assert "--no-skill-revoked" in asca_cli.build_parser().format_help()
