"""Packaging: the installed `asca` must be the same program as `git clone` + `python3 -m asca` (Bora's condition)."""
import ast
import re
import subprocess
import sys
from pathlib import Path

import pytest

import asca
from asca import demo, fsutil

REPO = Path(__file__).resolve().parent.parent
tomllib = pytest.importorskip("tomllib")          # 3.11+; the 3.12 CI jobs cover it
PROJECT = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def test_versions_agree_and_no_runtime_dependencies():
    assert PROJECT["project"]["version"] == asca.__version__
    assert PROJECT["project"]["dependencies"] == []
    assert PROJECT["project"]["name"] == "agent-supply-chain-auditor"
    assert PROJECT["project"]["requires-python"] == ">=3.10"
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        import release_check
        assert release_check.main([f"v{asca.__version__}"]) == 0
        assert release_check.main(["v0.0.0-not-it"]) == 1
    finally:
        sys.path.remove(str(REPO / "scripts"))


def test_every_package_and_data_file_is_in_the_wheel():
    pkgs = {p.parent.relative_to(REPO).as_posix().replace("/", ".") for p in (REPO / "asca").rglob("__init__.py")}
    assert set(PROJECT["tool"]["setuptools"]["packages"]) == pkgs
    data = PROJECT["tool"]["setuptools"].get("package-data", {})
    for f in (REPO / "asca").rglob("*"):
        if f.is_file() and f.suffix not in (".py", ".pyc") and "__pycache__" not in f.parts:
            pkg = f.parent.relative_to(REPO).as_posix()
            while pkg.replace("/", ".") not in pkgs:
                pkg = pkg.rsplit("/", 1)[0]
            rel = f.relative_to(REPO / pkg).as_posix()
            pats = data.get(pkg.replace("/", "."), [])
            assert any(Path(rel).match(p) for p in pats), f"{f.relative_to(REPO)} is not in package-data"


def test_every_console_script_has_a_python_m_twin():
    for name, target in PROJECT["project"]["scripts"].items():
        mod, func = target.split(":")
        path = REPO / Path(*mod.split(".")).with_suffix(".py")
        tree = ast.parse(path.read_text(encoding="utf-8"))
        assert any(isinstance(n, ast.FunctionDef) and n.name == func for n in tree.body), target
        pkg = mod.rsplit(".", 1)[0]
        main = REPO / Path(*pkg.split(".")) / "__main__.py"
        assert main.is_file(), f"{name}: no `python -m {pkg}`"
        assert re.search(rf"from \.{mod.rsplit('.', 1)[1]} import {func}|from \.cli import main", main.read_text())


def test_hints_follow_how_asca_was_started(monkeypatch):
    for argv0, want in [("/home/u/.local/bin/asca", "asca"), (r"C:\Users\u\.local\bin\asca.exe", "asca"),
                        ("/src/asca/__main__.py", "python3 -m asca"), ("", "python3 -m asca"),
                        ("/usr/bin/pytest", "python3 -m asca")]:
        monkeypatch.setattr(sys, "argv", [argv0.replace("\\", "/")])
        assert fsutil.command() == want
    monkeypatch.setattr(sys, "argv", ["/x/bin/asca"])
    f = demo.footer()
    assert "python3 -m asca" not in f and "      asca --repos ~/code                  # also" in f
    assert [len(line) for line in f.splitlines()] == [len(line) for line in demo.FOOTER.splitlines()]
    monkeypatch.setattr(sys, "argv", ["/src/asca/__main__.py"])
    assert demo.footer() == demo.FOOTER


def test_parity_script_normalises_only_the_expected_differences():
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        import parity_check as pc
    finally:
        sys.path.remove(str(REPO / "scripts"))
    a = 'asca 0.5.0, Python 3.12.8, Linux\n  python3 -m asca --repos X  # hi\r\n"python": "3.12.8",\n'
    b = 'asca 0.5.0, Python 3.12.11, Linux\n  asca --repos X             # hi\n"python": "3.12.11",\n'
    assert pc.normalise(a) == pc.normalise(b)
    assert pc.normalise("asca 0.5.0") != pc.normalise("asca 0.6.0")
    assert pc.normalise(r"C:\T\asca-demo-qawzsfg6\home") == pc.normalise(r"C:\T\asca-demo-bodrc24l\home")
    assert pc.normalise(r"C:\T\asca-demo-qawzsfg6\home") != pc.normalise(r"C:\T\asca-demo-qawzsfg6\other")
    assert {c[1] for c in pc.CASES} >= {"asca", "asca.egress", "asca.fleet", "asca.skillscan", "asca.inventory"}


@pytest.mark.skipif(sys.version_info < (3, 11), reason="slow; one job is enough")
def test_clone_form_still_works_from_the_checkout():
    out = subprocess.run([sys.executable, "-m", "asca", "--version"], cwd=REPO, capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout.strip() == f"asca {asca.__version__}"
