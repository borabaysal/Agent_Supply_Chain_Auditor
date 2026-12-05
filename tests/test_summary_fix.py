"""The terminal summary prints each failing finding's fix (it used to be only in the report file)."""
from asca import cli, fsutil


def test_summary_prints_wrapped_fix(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(fsutil, "HOME_ONLY", True)
    home = tmp_path / "home"
    repo = home / "Projects" / "r" / ".git"
    repo.mkdir(parents=True)
    (repo / "config").write_text("[core]\n\tfsmonitor = ./x.sh\n")
    (repo / "HEAD").write_text("ref: refs/heads/main\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    rc = cli.run(["--home-only", "--repos", str(home / "Projects"), "-o", str(tmp_path / "out" / "r")])
    out = capsys.readouterr().out
    assert rc == 1
    lines = out.splitlines()
    i = next(n for n, x in enumerate(lines) if x.startswith("  [CRITICAL] core.fsmonitor"))
    assert lines[i + 2].startswith("      fix: If you did not set this yourself")
    fix = []
    for x in lines[i + 2:]:
        if x.startswith("      fix: ") or x.startswith("           "):
            fix.append(x.strip())
        else:
            break
    text = " ".join(fix)
    assert text.endswith("Upgrade agents to patched versions.")      # whole fix, not cut
    assert all(len(x) <= 100 for x in lines[i + 2:i + 2 + len(fix)])
