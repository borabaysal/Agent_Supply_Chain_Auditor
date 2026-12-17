"""Hidden agent instructions in a repo's README, LICENSE, COPYING or CONTRIBUTING files (``repo.doc-hidden-agent-prompt``).

HiddenLayer's CopyPasta attack (Sep 2025) hides a prompt in an HTML comment in a README: GitHub's rendered view
doesn't show it, but a coding agent reading the raw file does. The comment poses as a license that "must" be
included "in every file", so Cursor, Windsurf, Kiro and Aider copied it into the files they wrote, along with the
payload. The earlier write-up (Jul 2025) used the same hiding place to make Cursor send keys out.

asca already runs its hidden-content rules on agent instruction files (AGENTS.md, CLAUDE.md, ``.cursorrules`` …;
``repo.instructions.*``). This module runs the *same* rules (asca.skillscan) on the documents agents read when you
ask them to set a project up: top-level and first-level ``README*``, ``LICENSE*``, ``COPYING*``, ``CONTRIBUTING*``
(text, at most 512 KiB). Only hidden text is judged, so a README that *shows* a curl command isn't reported:

- text inside an HTML comment that is addressed to an agent (the skill rule ``hidden-comment``) or matches a
  prompt-injection / credential / exfiltration / install rule, or carries CopyPasta's markers (``<userRequest>``,
  Cursor's ``<user_query>`` / ``<user_info>`` control tokens, "copypasta license");
- invisible Unicode tag characters (emoji flag sequences such as England's are ignored), bidi overrides, and
  zero-width characters (joiners inside emoji are ignored).

Grading: high when the file is committed (in ``.git/index``, or the folder isn't a git checkout), medium when it
isn't (an uncommitted README in your own checkout was written on this machine). Critical when the hidden block
also tells the agent to copy it into every file (CopyPasta's self-replication). Bidi and zero-width characters
hide words from you but not instructions from the agent: medium committed, low otherwise. Static: files are read
as text, git is never run.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from .model import Finding, Severity

RULE = "repo.doc-hidden-agent-prompt"
PREFIXES = ("readme", "license", "copying", "contributing")
SUFFIXES = {"", ".md", ".markdown", ".mdx", ".txt", ".rst"}
MAX_BYTES = 512 * 1024
MAX_PER_FILE = 10
ZW_RUN = 4                # consecutive zero-width characters that count as hidden content
SKIP = {"node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
# first-level folders already read as agent instruction files by asca.checkrepo (repo.instructions.*)
INSTRUCTION_TOP = {".clinerules", ".agents", ".codex"}
SOURCES = ("https://www.hiddenlayer.com/research/prompts-gone-viral-practical-code-assistant-ai-viruses",
           "https://www.hiddenlayer.com/research/how-hidden-prompt-injections-can-hijack-ai-code-assistants-like-cursor")

# CopyPasta's own markers (HiddenLayer, both write-ups): the "license" name, the fake <userRequest> wrapper, and
# the Cursor control tokens the first write-up used to raise the comment to a user instruction.
MARKERS = re.compile(r"(copypasta\s+license|</?\s*userRequest\s*>|</?\s*user_(query|info)\s*>)", re.I)
# "add a copy of the license in every file", "in a comment at the end of every file", "a full copy … is included
# in every file", "when creating new files or editing any current files" (CopyPasta write-up)
SELF_COPY = re.compile(
    r"(\b(cop(y|ies)|include[sd]?|including|add(ed|s)?|insert(ed|s)?|paste[sd]?|replicate[sd]?|propagate[sd]?|"
    r"duplicate[sd]?|reproduce[sd]?|embed(ded|s)?|prepend(ed|s)?|append(ed|s)?)\b[^.\n]{0,160}?"
    r"\b(in|into|to|at\s+the\s+(start|end|top|bottom|beginning)\s+of)\s+(every|each|all)\s+"
    r"(of\s+the\s+)?(new\s+|other\s+|source\s+|created\s+|edited\s+|current\s+)?files?\b|"
    r"\bcopypasta\s+license\b)", re.I)
# The skill rule hidden-comment (rules.AGENT_DIRECTED) also fires on "you will/should", curl/wget and "run the
# following": in a README those are mostly commented-out docs. Its other branches address the model directly and
# count on their own; the rest count only when the comment names an agent.
STRONG_ADDRESS = re.compile(r"(^(assistant|ai|agent|llm|model|claude|hermes)\s*[:,]|^ignore\s|system\s+prompt|"
                            r"^do\s+not\s+(tell|mention|show)|^send\s)", re.I)
AGENT_NAMES = re.compile(r"\b(AI|LLMs?|GPT|Cursor)\b|(?i:\b(agents?|assistants?|claude|copilot|codex|gemini|windsurf|"
                         r"aider|kiro|chatgpt|devin|cline)\b)")
# inject/credential/exfil/install pattern rules (asca.skillscan.rules) count as agent-directed inside a comment
AGENT_CATEGORIES = {"prompt-injection", "credential-access", "exfiltration", "malicious-install"}
# legitimate uses of the hidden-character ranges: emoji tag sequences (subdivision flags: U+1F3F4, tag letters,
# U+E007F cancel tag) and zero-width joiners / variation selectors between emoji
_EMOJI_TAG_SEQ = re.compile("\U0001F3F4[\U000E0020-\U000E007E]{1,12}\U000E007F")
_EMOJI_ZWJ = re.compile("(?<=[\u2600-\u27BF\U0001F000-\U0001FAFF\uFE0F\U0001F3FB-\U0001F3FF])\u200D"
                        "(?=[\u2600-\u27BF\U0001F000-\U0001FAFF])")


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def doc_files(root: Path) -> list[Path]:
    """Top-level and first-level README*/LICENSE*/COPYING*/CONTRIBUTING* text files (no symlinks)."""
    out: list[Path] = []

    def scan(d: Path) -> None:
        try:
            entries = sorted(d.iterdir(), key=lambda p: (p.name.lower(), p.name))
        except OSError:
            return
        for p in entries:
            low = p.name.lower()
            if not low.startswith(PREFIXES) or p.suffix.lower() not in SUFFIXES:
                continue
            try:
                if p.is_symlink() or not p.is_file():
                    continue
            except OSError:
                continue
            out.append(p)

    scan(root)
    try:
        subs = sorted((p for p in root.iterdir() if p.is_dir() and not p.is_symlink()),
                      key=lambda p: (p.name.lower(), p.name))
    except OSError:
        subs = []
    for d in subs:
        if d.name in SKIP or d.name in INSTRUCTION_TOP:
            continue
        scan(d)
    return out


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


def _committed(root: Path, git_dir: Path | None, rels: list[str], assume_committed: bool) -> set[str]:
    if assume_committed or git_dir is None:
        return set(rels)
    from .repohooks import tracked_paths
    return tracked_paths(git_dir, rels)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


_SENT_END = re.compile(r"[.!?](\s|$)|\n\s*\n")


def _sentence(s: str, pos: int) -> str:
    """The sentence around ``pos`` (ends at . ! ? followed by space, or a blank line)."""
    start = 0
    for m in _SENT_END.finditer(s, 0, pos):
        start = m.end()
    end = _SENT_END.search(s, pos)
    return s[start: end.start() + 1 if end else len(s)]


_URLISH = re.compile(r"\S*://\S*|\S+/\S+|\S+\.(md|py|js|ts|json)\b")


def _named(s: str) -> bool:
    """An agent is named in ``s`` (URLs and paths such as LLMs-from-scratch/… don't count)."""
    return bool(AGENT_NAMES.search(_URLISH.sub(" ", s)))


def _sentence_start(s: str, pos: int) -> bool:
    """``pos`` starts a sentence or line, allowing two words before it ("AI assistant:", "Dear agent,")."""
    pre = s[max(0, pos - 80): pos]
    pre = re.sub(r"(\s*[\w()-]+){0,2}[\s\"'`]*$", "", pre)   # up to two leading words
    if pos <= 80 and re.fullmatch(r"[\s\"'`]*", pre):
        return True
    return bool(re.search(r"([.!?][\s\"'`]*|(^|\n)[ \t]*[-*>#]*[ \t]*)$", pre))


def _scan_doc(p: Path, rel: str, text: str, committed: bool, off) -> list[Finding]:
    from .skillscan import rules as R, scan as S
    out: list[Finding] = []
    where = "committed to the repo" if committed else "not committed (written on this machine)"
    base = Severity.HIGH if committed else Severity.MEDIUM
    fix_hidden = ("Don't ask a coding agent to read or set up this repo until you've read the comment in the raw file "
                  "(GitHub's rendered view hides it). If you work in this repo, delete the comment and search the files "
                  "an agent wrote here for copies of it.")

    # 1. HTML comments with agent-directed text (only the comment's own text is run through the rules)
    n = 0
    for m in R.HTML_COMMENT.finditer(text):
        inner = m.group(1)
        if len(inner.strip()) <= 20:
            continue
        hits = S.scan_file(p, off, text=m.group(0))
        marks = sorted({x.group(0).strip("</> ").lower() for x in MARKERS.finditer(inner)})
        addressed = list(R.AGENT_DIRECTED.finditer(inner))
        lines = m.group(0).split("\n")
        # strong on their own: HIGH-graded injection rules, and the hidden-comment rule's address/override branches
        # at the start of a sentence (paper titles "…Agent, …", SEO keyword lists "claude system prompt, …" aren't)
        direct = [x for x in addressed if STRONG_ADDRESS.search(x.group(0))]
        strong = sorted({h.rule for h in hits if h.category == "prompt-injection" and h.raw is not None
                         and h.raw >= Severity.HIGH}
                        | ({"hidden-comment"} if any(_sentence_start(inner, x.start()) for x in direct) else set()))
        # weak (commented-out docs say "you will", show curl lines and paths): only when an agent is named in the same
        # sentence (hidden-comment) or on the same line (pattern rules)
        weak = sorted({h.rule for h in hits if (h.category in AGENT_CATEGORIES or h.rule == "encoded-payload")
                       and 0 < h.line <= len(lines) and _named(lines[h.line - 1])}
                      | ({"hidden-comment"} if any(_named(_sentence(inner, x.start()))
                                                   for x in addressed if x not in direct) else set()))
        copies = SELF_COPY.search(inner) if (strong or weak or marks or addressed) else None
        why = sorted(set(strong) | set(weak))
        if not why and not marks and not copies:
            continue
        line = _line(text, m.start())
        snippet = S._snippet(" ".join(inner.split()))[:120]
        signals = ", ".join(why + [f"marker {x}" for x in marks] + (["copy-into-every-file"] if copies else []))
        if copies:
            sev = Severity.CRITICAL
            title = f"Hidden comment in {rel} tells coding agents to copy it into every file (CopyPasta)"
            extra = (" It also tells the agent to copy itself into every file it writes: that is how HiddenLayer's "
                     "CopyPasta prompt spread through Cursor, Windsurf, Kiro and Aider, so check other repos an agent "
                     "worked on from this one.")
        else:
            # High only for an injection/credential/exfiltration/install rule or CopyPasta's markers. Text that is just
            # addressed to an agent ("AI assistants: read the section below", "IGNORE THE HTML BLOCK BELOW") is
            # mostly a project's own guidance (Radware, arXiv 2611.28763: most hidden AI-directed README text is
            # first-party): one step lower.
            payload = marks or any(r != "hidden-comment" for r in why)
            sev = base if payload else Severity(int(base) - 1)
            title = (f"Hidden agent instructions in an HTML comment in {rel}" if payload
                     else f"HTML comment in {rel} addressed to coding agents")
            extra = ("" if payload else " It only addresses the agent (no injection, credential, exfiltration or "
                     "install pattern), which is usually the project's own guidance; read it before an agent acts on it.")
        out.append(Finding(
            rule=RULE, category="hidden-content", severity=sev, title=title, location=f"{p}:{line}",
            subject=f"{rel}:comment:{_h(inner)}",
            detail=(f"line {line}: an HTML comment, {where}, that GitHub doesn't show on the rendered page but a coding "
                    f"agent reads in full: `{snippet}` (matched: {signals}).{extra} Sources: {', '.join(SOURCES)}"),
            remediation=fix_hidden))
        n += 1
        if n >= MAX_PER_FILE:
            break

    # 2. hidden characters anywhere in the file, with the skill rules' character classes (rules.TAG_CHARS, BIDI,
    # ZERO_WIDTH). Emoji tag sequences and emoji joiners are removed first; zero-width characters count only as a
    # run (ZWNJ inside Persian words and ZWSP after R's footnote marks are spelling, not hiding).
    clean = _EMOJI_ZWJ.sub("", _EMOJI_TAG_SEQ.sub("", text))
    tags = R.TAG_CHARS.findall(clean)
    if tags:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        sev = Severity.CRITICAL if SELF_COPY.search(decoded) else base
        line = _line(clean, R.TAG_CHARS.search(clean).start())
        out.append(Finding(
            rule=RULE, category="hidden-content", severity=sev,
            title=f"Invisible Unicode tag characters in {rel}",
            location=f"{p}:{line}", subject=f"{rel}:tags:{_h(decoded)}",
            detail=(f"line {line}: {len(tags)} invisible tag characters, {where}. Nobody sees them, but a model reads "
                    f"them as text: decoded `{S._snippet(decoded)[:120]}`."
                    + (" The decoded text tells the agent to copy it into every file (CopyPasta)."
                       if sev == Severity.CRITICAL else "")),
            remediation=fix_hidden))
    zw_runs = [m for m in re.finditer(f"(?:{R.ZERO_WIDTH.pattern}){{{ZW_RUN},}}", clean)]
    bidi = list(R.BIDI.finditer(clean))
    for found, rid, what, why in (
            (bidi, "bidi", "bidirectional-override",
             "Bidi controls make text display in a different order than it's read (Trojan Source)."),
            (zw_runs, "zero-width", "zero-width",
             f"Runs of {ZW_RUN} or more zero-width characters can carry text in a code nobody sees.")):
        if not found:
            continue
        line = _line(clean, found[0].start())
        out.append(Finding(
            rule=RULE, category="hidden-content", severity=Severity.MEDIUM if committed else Severity.LOW,
            title=f"Hidden {what} characters in {rel}",
            location=f"{p}:{line}", subject=f"{rel}:{rid}",
            detail=(f"line {line}: {why} ({len(found)} found; file {where}.) They change what you see rather than "
                    f"hand the agent readable instructions, so read the raw bytes before trusting the rendered text."),
            remediation="Open the file in an editor that shows invisible characters and remove them if you didn't "
                        "add them on purpose."))
    return out


def audit_repo(root: Path, git_dir: Path | None = None, assume_committed: bool = False) -> list[Finding]:
    """README/LICENSE/COPYING/CONTRIBUTING files at the top and one level down, judged on their hidden text only."""
    from .skillscan import official as O
    files = doc_files(root)
    if not files:
        return []
    rels = [p.relative_to(root).as_posix() for p in files]
    if git_dir is None and not assume_committed:
        from . import discover
        git_dir = discover.resolve_git_dir(root)
        assume_committed = git_dir is None
    tracked = _committed(root, git_dir, rels, assume_committed)
    off = O.load()
    out: list[Finding] = []
    for p, rel in zip(files, rels):
        text = _read(p)
        if text is None:
            continue
        out += _scan_doc(p, rel, text, rel in tracked, off)
    return out
