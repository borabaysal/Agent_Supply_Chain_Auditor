#!/usr/bin/env python3
"""Print the GitHub release body for a tag: docs/releases/<tag>.md without its "# asca <tag>" heading.

    python scripts/release_notes.py v0.12.0 > notes.md

The release workflow uses it to create the GitHub release after the PyPI upload; the title is "asca <tag>".
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def notes_file(tag: str) -> Path:
    return REPO / "docs" / "releases" / f"{tag}.md"


def body(tag: str) -> str:
    f = notes_file(tag)
    if not f.is_file():
        raise ValueError(f"no release notes for {tag}: add docs/releases/{tag}.md")
    lines = f.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != f"# asca {tag}":
        raise ValueError(f"docs/releases/{tag}.md must start with the heading '# asca {tag}'")
    text = "\n".join(lines[1:]).strip()
    if not text:
        raise ValueError(f"docs/releases/{tag}.md has no text under its heading")
    return text + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        sys.exit(__doc__)
    try:
        text = body(argv[0])
        # always UTF-8: redirected output on Windows defaults to cp1252, which can't encode the notes' arrows
        sys.stdout.flush()
        sys.stdout.buffer.write(text.encode("utf-8"))
    except ValueError as e:
        print(f"release_notes: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
