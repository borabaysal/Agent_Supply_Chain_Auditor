"""Terminal output must not cut text: full, wrapped fix lines; demo paths shown right on macOS-style symlinked temp."""
import os
from pathlib import Path

import pytest

from asca import cli, demo, fsutil

LONG = ("Don't run git or an agent in this repo until it's gone: edit .git/config by hand and delete "
        "`lfs.extension.asca-demo.clean`. Upgrade mcp-server-git to 2026.11.27 or later; it empties these keys and "
        "turns LFS downloads off. See https://example.invalid/a/very/long/advisory/path/that/must/stay/whole.")


def test_wrap_field_keeps_every_word_and_wraps():
    out = fsutil.wrap_field("fix", LONG)
    lines = out.splitlines()
    assert lines[0].startswith("      fix: ") and all(l.startswith(" " * 11) for l in lines[1:])
    assert " ".join(out.split()) == "fix: " + LONG                       # nothing lost
    assert "https://example.invalid/a/very/long/advisory/path/that/must/stay/whole." in out   # URL not split
    assert all(len(l) <= 100 for l in lines if "https://" not in l)


def test_check_repo_text_prints_the_whole_fix(tmp_path, capsys):
    root = tmp_path / "r"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / ".git" / "config").write_text("[core]\n\tfsmonitor = ./x.sh\n")
    assert cli.run(["check-repo", str(root)]) == 1
    out = capsys.readouterr().out
    joined = " ".join(out.split())
    # the end of the fsmonitor remediation, which the old [:220] cut dropped
    assert "Upgrade agents to patched versions." in joined


@pytest.mark.skipif(os.name == "nt", reason="symlinks need extra rights on Windows")
def test_demo_paths_through_a_symlinked_temp_folder(tmp_path):
    real = tmp_path / "private" / "var" / "T" / "asca-demo-x"
    (real / "home" / "work").mkdir(parents=True)
    link_parent = tmp_path / "var"
    link_parent.mkdir()
    (link_parent / "T").symlink_to(real.parent, target_is_directory=True)
    tmp = link_parent / "T" / "asca-demo-x"                            # what tempfile hands out on macOS
    text = f"{real}/home/work/take-home/.git/config:3\n{tmp}/home/.claude/settings.json\n{real}/report/r.md"
    assert demo._short(text, tmp).splitlines() == ["~/work/take-home/.git/config:3", "~/.claude/settings.json",
                                                   "<demo>/report/r.md"]
    assert "~" not in demo._short(str(tmp_path / "private"), tmp)        # no '/private~' style half-replacements


def test_demo_planted_table_columns_line_up(capsys):
    assert cli.run(["demo"]) == 0
    out = capsys.readouterr().out
    table = out.split("## What the demo planted, and whether asca found it", 1)[1]
    whats = [f"{rule} ({sev})" for _l, rule, sev, _w in demo.EXPECTED] + ["inventory change", "exit 1"]
    rows = [l for l in table.splitlines() if any(l.endswith(w) for w in whats)]
    assert len(rows) == len(whats)
    cols = {r.rindex(next(w for w in whats if r.endswith(w))) for r in rows}
    assert len(cols) == 1, rows                                          # second column starts at one offset
    for r in rows:                                                       # and never runs into the label
        c = cols.pop() if cols else c
        assert r[c - 1] == " "
