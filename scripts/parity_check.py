#!/usr/bin/env python3
"""Check that the installed `asca` and the clone form `python3 -m asca` behave the same.

    python scripts/parity_check.py --bin-dir DIR      # DIR holds the installed asca, asca-egress, ... executables

Runs each command twice: from this checkout as `python -m <module> ...` (cwd = the checkout), and as the installed
executable (cwd = an empty temp folder, so it can only import its own installed copy). It compares exit codes and
output. Two differences are expected and normalised before comparing, nothing else:
  - "python3 -m asca" in a hint is printed as "asca" when asca was started as the installed command (the comment
    column after it is re-aligned, so runs of spaces before "#" are collapsed);
  - the Python version in `asca doctor` (the installed tool may run on a different patch release);
  - the demo's random temp folder name (`asca-demo-xxxxxxxx`), which Windows shows in the demo's text output;
  - how long the scan took (`scan took 8s` at the end of the text summary), which depends on the machine's load.
Standard library only. Exits 1 and prints a diff on any other difference.
"""
from __future__ import annotations

import argparse
import difflib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# (installed executable, module for the clone form, arguments). `demo --format json` is left out on purpose: it
# shows the random temp folder and run-time fake keys, so two runs of the same form differ too.
CASES = [
    ("asca", "asca", ["--version"]),
    ("asca", "asca", ["--help"]),
    ("asca", "asca", ["demo"]),
    ("asca", "asca", ["doctor"]),
    ("asca", "asca", ["doctor", "--format", "json"]),
    ("asca", "asca", ["doctor", "--help"]),
    ("asca", "asca", ["check-repo", "--help"]),
    ("asca", "asca", ["post", "--help"]),
    ("asca", "asca", ["spend", "--help"]),
    ("asca", "asca", ["dashboard", "--help"]),
    ("asca-egress", "asca.egress", ["--help"]),
    ("asca-fleet", "asca.fleet", ["--help"]),
    ("asca-skills", "asca.skillscan", ["--help"]),
    ("asca-inventory", "asca.inventory", ["--help"]),
]
_PYVER = re.compile(r'(Python |"python": ")\d+\.\d+\.\d+\S*?(?=[,"\s])')


def normalise(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("python3 -m asca", "asca")
    text = re.sub(r"(?m) {2,}#", " #", text)
    text = re.sub(r"asca-demo-[a-z0-9_]{8}", "asca-demo-X", text)   # random demo temp folder (shown on Windows)
    text = re.sub(r"(?m)^(  scan took )\d+[hms](?: \d+[ms])?$", r"\1X", text)   # duration (asca.progress.elapsed)
    return _PYVER.sub(r"\1X", text)


def run(cmd: list[str], cwd: Path) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=300)
    return p.returncode, p.stdout + p.stderr


def executable(bin_dir: Path, name: str) -> Path:
    for cand in (bin_dir / name, bin_dir / f"{name}.exe"):
        if cand.is_file():
            return cand
    sys.exit(f"parity: {name} not found in {bin_dir}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin-dir", type=Path, required=True, help="folder with the installed asca executables")
    a = ap.parse_args()
    failed = 0
    with tempfile.TemporaryDirectory(prefix="asca-parity-") as tmp:
        for exe, module, args in CASES:
            label = " ".join([exe, *args])
            rc_i, out_i = run([str(executable(a.bin_dir, exe)), *args], Path(tmp))
            rc_c, out_c = run([sys.executable, "-m", module, *args], REPO)
            n_i, n_c = normalise(out_i), normalise(out_c)
            if rc_i == rc_c and n_i == n_c and n_i.strip():
                print(f"same  {label}  (exit {rc_i}, {len(n_i.splitlines())} lines)")
                continue
            failed += 1
            print(f"DIFF  {label}  installed exit {rc_i}, clone exit {rc_c}")
            sys.stdout.writelines(difflib.unified_diff(n_c.splitlines(True), n_i.splitlines(True),
                                                       f"python -m {module}", f"installed {exe}", n=1))
    print(f"parity: {len(CASES) - failed}/{len(CASES)} commands identical")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
