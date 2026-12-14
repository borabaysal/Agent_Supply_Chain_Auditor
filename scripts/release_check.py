#!/usr/bin/env python3
"""Release guard: the pushed tag, pyproject.toml's version and asca.__version__ must be the same, and
docs/releases/<tag>.md must exist (it becomes the GitHub release) and, from v0.13.0 on, say how to upgrade a pinned
install (TESTING.md's checked install pins the version, so `uv tool upgrade` alone prints "Nothing to upgrade").

    python scripts/release_check.py v0.13.0
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def versions() -> tuple[str, str]:
    py = re.search(r'(?m)^version\s*=\s*"([^"]+)"', (REPO / "pyproject.toml").read_text(encoding="utf-8"))
    init = re.search(r'(?m)^__version__\s*=\s*"([^"]+)"', (REPO / "asca" / "__init__.py").read_text(encoding="utf-8"))
    if not py or not init:
        sys.exit("release_check: version not found in pyproject.toml or asca/__init__.py")
    return py.group(1), init.group(1)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        sys.exit(__doc__)
    tag = argv[0]
    py, init = versions()
    if tag != f"v{py}" or py != init:
        print(f"release_check: tag {tag!r}, pyproject {py!r}, asca.__version__ {init!r} must match (tag = v + version)")
        return 1
    sys.path.insert(0, str(REPO / "scripts"))
    import release_notes
    try:
        release_notes.body(tag)
        release_notes.check_upgrade_lines(tag)
    except ValueError as e:
        print(f"release_check: {e}")
        return 1
    print(f"release_check: {tag} OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
