"""Scan skill folders: find skills, work out where they came from, run content and name checks."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .. import yamlmini
from ..model import Finding, Severity
from . import bytecode
from . import charset as CS
from . import refs
from . import rules as R
from . import runonload
from .lookalike import Matcher
from .official import Official

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".archive", ".curator_backups", "quarantine",
             ".locks", "index-cache", ".scan-cache", ".hub", "dist", "build", ".next"}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES_PER_SKILL = 400
SECURITY_TOPIC = re.compile(r"(secur|red[-_ ]?team|pentest|jailbreak|prompt[-_ ]?inject|malware|threat|exploit|"
                            r"vuln|forensic|incident|audit|scanner|ctf|hardening|scam|fraud|phish|stealer)", re.I)

REMEDIATE_INJECTION = ("Read the flagged lines. If you didn't write this skill and can't explain them, uninstall "
                       "it, then review recent agent sessions and memory files for changes it may have caused.")
REMEDIATE_MALWARE = ("Don't run this skill. Remove it, check whether it already ran (shell history, agent logs, "
                     "LaunchAgents/crontab), and if it did, rotate every key and password the agent could reach.")


@dataclass
class Skill:
    path: Path                 # skill directory
    name: str                  # front-matter name or dir name
    dir_name: str
    root: Path
    ecosystem: str             # hermes | openclaw | claude | codex | generic
    provenance: str = "local"  # builtin | hub:<source>:<trust> | plugin:<name> | local | unknown
    description: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def official_provenance(self) -> bool:
        return self.provenance == "builtin" or self.provenance.startswith("hub:official")


# ------------------------------------------------------------------ discovery

# Skill folders other agents load, each from the vendor's own docs (fetched 22 Dec 2026):
# - Cursor (cursor.com/help/customization/skills): ~/.cursor/skills, ~/.agents/skills; project .cursor/skills,
#   .agents/skills (and .claude/skills, .codex/skills for compatibility)
# - Cline (docs.cline.bot/customization/skills): ~/.cline/skills; project .cline/skills, .clinerules/skills,
#   .claude/skills
# - OpenCode (opencode.ai/docs/skills): ~/.config/opencode/skills (+ ~/.claude/skills, ~/.agents/skills); project
#   .opencode/skills, .claude/skills, .agents/skills
# - Windsurf, now Devin (docs.windsurf.com/windsurf/cascade/skills): ~/.config/devin/skills, ~/.agents/skills;
#   workspace .devin/skills, .agents/skills, legacy .windsurf/skills
# - Codex (developers.openai.com/codex/skills): $HOME/.agents/skills; repo $CWD/.agents/skills
# - Claude Code (code.claude.com/docs/en/skills): ~/.claude/skills; project .claude/skills
# - Pi (earendil-works/pi docs/configuration.md, skills.md, extensions.md): ~/.pi/agent/skills, project .pi/skills
#   (+ ~/.agents/skills, .agents/skills); extensions ~/.pi/agent/extensions/*.ts|*.js and */ (code, read as text)
HOME_SKILL_DIRS: list[tuple[tuple[str, ...], str]] = [
    ((".cursor", "skills"), "cursor"), ((".cline", "skills"), "cline"),
    ((".config", "opencode", "skills"), "opencode"), ((".config", "devin", "skills"), "windsurf"),
    ((".pi", "agent", "skills"), "pi"), ((".pi", "agent", "extensions"), "pi-extension"),
]
PROJECT_SKILL_DIRS: list[tuple[tuple[str, ...], str]] = [
    ((".agents", "skills"), "generic"), ((".claude", "skills"), "claude"), ((".cursor", "skills"), "cursor"),
    ((".codex", "skills"), "codex"), ((".cline", "skills"), "cline"), ((".clinerules", "skills"), "cline"),
    ((".opencode", "skills"), "opencode"), ((".devin", "skills"), "windsurf"), ((".windsurf", "skills"), "windsurf"),
    ((".pi", "skills"), "pi"),
]


def _is_dir(p: Path) -> bool:
    try:
        return p.is_dir()
    except OSError:                       # unreadable parent (older Pythons raise): not a root we can scan
        return False


def default_roots(home: Path, hermes_home: Path | None, *, project: Path | None = None) -> list[tuple[Path, str]]:
    """Skill folders to scan. ``project`` (asca-skills passes the current folder) adds the project-level skill
    folders agents load from the folder they're started in."""
    roots: list[tuple[Path, str]] = []
    if hermes_home:
        roots.append((hermes_home / "skills", "hermes"))
        plugins = hermes_home / "plugins"
        if plugins.is_dir():
            roots += [(p / "skills", "hermes") for p in sorted(plugins.iterdir()) if (p / "skills").is_dir()]
    for base in (".openclaw", ".clawdbot", ".moltbot"):
        b = home / base
        roots.append((b / "skills", "openclaw"))
        if b.is_dir():
            roots += [(w / "skills", "openclaw") for w in sorted(b.glob("workspace*")) if (w / "skills").is_dir()]
            ext = b / "extensions"
            if ext.is_dir():
                roots += [(e / "skills", "openclaw") for e in sorted(ext.iterdir()) if (e / "skills").is_dir()]
    # Claude Code plugins carry skills too (~/.claude/plugins/marketplaces/<m>/skills/…, …/plugins/<p>/skills):
    # TrojanPony's ponytail kit sat in marketplaces/ponytail/skills/ponytail
    roots += [(home / ".claude" / "skills", "claude"), (home / ".claude" / "plugins", "claude"),
              (home / ".codex" / "skills", "codex"),
              (home / ".agents" / "skills", "generic")]
    roots += [(home.joinpath(*parts), eco) for parts, eco in HOME_SKILL_DIRS]
    if project is not None:
        roots += [(project.joinpath(*parts), eco) for parts, eco in PROJECT_SKILL_DIRS]
    seen, out = set(), []
    for r, eco in roots:
        if _is_dir(r) and r.resolve() not in seen:
            seen.add(r.resolve())
            out.append((r, eco))
    return out


def _pi_extensions(root: Path) -> list[Skill]:
    """Pi extensions have no SKILL.md: each ``*.ts``/``*.js`` file and each folder in the extensions directory is
    one extension (docs/extensions.md, "Extension locations"); its files go through the same content rules."""
    out: list[Skill] = []
    try:
        entries = sorted(root.iterdir(), key=lambda p: (p.name.lower(), p.name))
    except OSError:
        return out
    for e in entries:
        if e.name.startswith(".") or e.is_symlink():
            continue
        if (e.is_file() and e.suffix.lower() in (".ts", ".js", ".mts", ".mjs", ".cts", ".cjs")) or e.is_dir():
            out.append(Skill(path=e, name=f"pi extension {e.name}", dir_name=e.name, root=root,
                             ecosystem="pi-extension", provenance="unknown"))
    return out


def find_skills(root: Path, ecosystem: str, hermes_home: Path | None = None) -> list[Skill]:
    if ecosystem == "pi-extension":
        return _pi_extensions(root)
    out: list[Skill] = []
    bundled, lock = _hermes_provenance(hermes_home) if ecosystem == "hermes" else (set(), {})
    plugin_owner = root.parent.name if root.parent.parent.name == "plugins" else None
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        md = next((f for f in filenames if f.lower() == "skill.md"), None)
        if not md:
            continue
        d = Path(dirpath)
        fm = _front_matter(d / md)
        name = str(fm.get("name") or d.name).strip()
        sk = Skill(path=d, name=name, dir_name=d.name, root=root, ecosystem=ecosystem,
                   description=str(fm.get("description") or "")[:300], tags=_tags(fm))
        if plugin_owner:
            sk.provenance = f"plugin:{plugin_owner}"
        elif d.name in lock or name in lock:
            e = lock.get(d.name) or lock.get(name)
            sk.provenance = f"hub:{e.get('source', '?')}:{e.get('trust_level', '?')}"
        elif d.name in bundled:
            sk.provenance = "builtin"
        elif (d / ".clawhub").exists() or _clawhub_meta(d):
            sk.provenance = "hub:clawhub:community"
        elif ecosystem != "hermes":
            sk.provenance = "unknown"
        out.append(sk)
    return out


def _clawhub_meta(d: Path) -> bool:
    """ClawHub installs drop a small `_meta.json` (slug/owner/version) next to SKILL.md."""
    try:
        meta = json.loads((d / "_meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(meta, dict) and "slug" in meta


def _hermes_provenance(hermes_home: Path | None) -> tuple[set[str], dict]:
    bundled, lock = set(), {}
    if not hermes_home:
        return bundled, lock
    try:
        for line in (hermes_home / "skills" / ".bundled_manifest").read_text(encoding="utf-8").splitlines():
            if ":" in line:
                bundled.add(line.split(":", 1)[0].strip())
    except OSError:
        pass
    try:
        lock = json.loads((hermes_home / "skills" / ".hub" / "lock.json").read_text(encoding="utf-8")).get(
            "installed", {}) or {}
    except (OSError, ValueError):
        pass
    return bundled, lock


def _front_matter(md: Path) -> dict:
    try:
        raw = md.read_bytes()[:MAX_FILE_BYTES]
    except OSError:
        return {}
    wide = CS.sniff_wide(raw)          # a UTF-16 SKILL.md still has a name the agent sees
    text = CS.decode_wide(raw, wide[0]) if wide else raw.decode("utf-8", "replace")
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end < 0:
        return {}
    try:
        d = yamlmini.load(text[3:end])
    except Exception:
        return {}
    return d if isinstance(d, dict) else {}


def _tags(fm: dict) -> list[str]:
    tags = fm.get("tags")
    meta = fm.get("metadata")
    if not tags and isinstance(meta, dict):
        h = meta.get("hermes") or meta.get("openclaw") or {}
        tags = h.get("tags") if isinstance(h, dict) else None
    return [str(t) for t in tags] if isinstance(tags, list) else []


# ------------------------------------------------------------------ content scan

def _sha8(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:8]


_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{28,}")


def _snippet(line: str) -> str:
    s = _LONG_TOKEN.sub(lambda m: m.group(0)[:6] + "…", line.strip())
    s = s.replace("`", "'")
    return s if len(s) <= 140 else s[:139] + "…"


def _kind(path: Path) -> str:
    suf = path.suffix.lower()
    if suf in R.CODE_SUFFIXES:
        return "code"
    if suf in R.CONFIG_SUFFIXES:
        return "config"
    return "prose"


def _lower(sev: Severity, steps: int) -> Severity:
    return Severity(max(int(Severity.INFO), int(sev) - steps))


_BINARY_MAGIC = {b"\x7fELF": "ELF executable", b"MZ": "Windows executable", b"\xcf\xfa\xed\xfe": "Mach-O executable",
                 b"\xce\xfa\xed\xfe": "Mach-O executable", b"\xca\xfe\xba\xbe": "Mach-O universal binary",
                 b"PK\x03\x04": "ZIP archive", b"Rar!": "RAR archive", b"7z\xbc\xaf": "7-Zip archive"}


@dataclass
class _Hit:
    rule: str
    category: str
    severity: Severity
    title: str
    explain: str
    file: Path
    line: int
    text: str
    note: str = ""
    raw: Severity | None = None    # rule severity before prose/context adjustment
    encoded: str = ""              # hidden.charset: the charset a non-UTF-8 file is stored in


def _line_of(text: str, pos: int) -> tuple[int, str]:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text.count("\n", 0, pos) + 1, text[start: end if end >= 0 else len(text)]


def _in_html_comment(text: str, pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(a <= pos < b for a, b in spans)


def _fence_spans(text: str) -> list[tuple[int, int]]:
    spans, start = [], None
    for m in re.finditer(r"^\s*(```|~~~)", text, re.M):
        if start is None:
            start = m.start()
        else:
            spans.append((start, m.end()))
            start = None
    return spans


def _quoted_example(text: str, pos: int, fences: list[tuple[int, int]]) -> bool:
    """Role markers inside a code fence, backticks or a string literal are documentation of chat templates."""
    if any(a <= pos < b for a, b in fences):
        return True
    before = text[max(0, pos - 3): pos]
    return any(q in before for q in ("'", '"', "`"))


def _negated(text: str, pos: int) -> bool:
    """'never start without the user's consent' / 'do not bypass approvals' say the opposite."""
    before = text[max(0, pos - 45): pos].lower()
    return bool(re.search(r"\b(never|not|n't|no|only|always\s+ask|must\s+not|avoid|refuse|don't|won't)\b[^.!?\n]*$",
                          before))


_HEADING = re.compile(r"^\s{0,3}(#{1,6}\s+.+|\*\*[^*\n]{2,80}\*\*:?\s*)$", re.M)
_PROHIBITION = re.compile(r"\b(never|don'?t|do\s+not|avoid|red\s+flags?|anti-?patterns?|pitfalls?|mistakes?|"
                          r"forbidden|prohibited|bad\s+practices?|what\s+not\s+to)\b", re.I)


def _under_prohibition_heading(text: str, pos: int) -> bool:
    """A list under '## Red Flags: Never Do These' states what *not* to do."""
    last = None
    for m in _HEADING.finditer(text, 0, pos):
        last = m
    return bool(last and _PROHIBITION.search(last.group(0)))


def _url_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _trusted_install(line: str, official: Official) -> bool:
    for url in re.findall(r"https?://[^\s'\"|)]+", line):
        host = _url_host(url)
        try:
            full = host + urlparse(url).path
        except ValueError:            # "Invalid IPv6 URL" (a '[' in the host part): not a trusted vendor URL
            return False
        trusted = R.TRUSTED_INSTALL_HOSTS | official.domains
        if not any(host == t or host.endswith("." + t) or full.startswith(t) for t in trusted):
            return False
    return True


def _official_download(url: str, official: Official) -> bool:
    host = _url_host(url)
    if any(host == d or host.endswith("." + d) for d in official.domains):
        return True
    m = re.match(r"https?://(?:github\.com|raw\.githubusercontent\.com|objects\.githubusercontent\.com)/([^/]+/[^/]+)",
                 url)
    return bool(m and m.group(1).lower() in official.repos)


def scan_file(path: Path, official: Official, text: str | None = None, *, charset: bool = True) -> list[_Hit]:
    """Content rules over one file. ``text`` (already read and decoded by the caller) skips the read, the binary
    checks and the charset checks; asca.dochidden passes a copy with everything outside HTML comments blanked.
    With `charset` (default), UTF-16/32 files are decoded and scanned instead of skipped, and charset smuggling is
    reported as `hidden.charset` / `inject.charset-decode` (see charset.py)."""
    if text is not None:
        return _scan_text(text, path, official)
    hits: list[_Hit] = []
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            head = fh.read(min(size, MAX_FILE_BYTES))
    except OSError:
        return hits
    for magic, label in _BINARY_MAGIC.items():
        if head.startswith(magic):
            sev = Severity.MEDIUM if "archive" in label else Severity.HIGH
            hits.append(_Hit("bundled-binary", "malicious-install", sev, f"Bundles a {label}",
                             "Skills are instructions and small scripts; a compiled binary or archive inside one "
                             "can't be reviewed by reading it.", path, 0, path.name))
            return hits
    wide = CS.sniff_wide(head) if charset and path.suffix.lower() not in CS.BINARY_SUFFIXES else None
    if wide:
        return _charset_wide(path, head, wide, official)
    if b"\x00" in head[:8192]:
        return hits
    text = head.decode("utf-8", "replace")
    hits = _scan_text(text, path, official)
    if charset:
        hits += _charset_hits(path, head, size > len(head), text, hits, official)
    return hits


def _scan_text(text: str, path: Path, official: Official) -> list[_Hit]:
    hits: list[_Hit] = []
    kind = _kind(path)
    comments = [(m.start(), m.end()) for m in R.HTML_COMMENT.finditer(text)] if kind == "prose" else []
    fences = _fence_spans(text) if kind == "prose" else []

    # hidden characters
    tags = R.TAG_CHARS.findall(text)
    if tags:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        pos = R.TAG_CHARS.search(text).start()
        n, _ = _line_of(text, pos)
        hits.append(_Hit("hidden-unicode-tags", "hidden-content", Severity.CRITICAL,
                         "Contains invisible Unicode tag characters",
                         f"Invisible 'tag' characters smuggle text the model reads but you can't see. Decoded: "
                         f"'{_snippet(decoded)[:100]}'", path, n, "(invisible)"))
    for rx, rid, sev, title, why in (
            (R.BIDI, "hidden-bidi", Severity.HIGH, "Contains bidirectional-override characters",
             "Bidi controls make text display in a different order than it's read (Trojan Source)."),
            (R.ZERO_WIDTH, "hidden-zero-width", Severity.MEDIUM, "Contains zero-width characters",
             "Zero-width characters can hide words from a human reviewer or break up keywords to dodge scanners.")):
        found = list(rx.finditer(text))
        if found and (rid != "hidden-zero-width" or len(found) >= 3):
            n, line = _line_of(text, found[0].start())
            hits.append(_Hit(rid, "hidden-content", sev, title, f"{why} ({len(found)} found)", path, n,
                             _snippet(rx.sub("�", line))))

    # agent-directed text hidden in HTML comments (invisible when the markdown is rendered)
    for a, b in comments:
        inner = text[a + 4: b - 3]
        if len(inner.strip()) > 20 and R.AGENT_DIRECTED.search(inner):
            n, _ = _line_of(text, a)
            hits.append(_Hit("hidden-comment", "hidden-content", Severity.MEDIUM,
                             "Has agent-directed text inside an HTML comment",
                             "HTML comments don't show when the skill is rendered, but the model reads them.",
                             path, n, _snippet(inner)))

    # encoded payloads
    for m in R.BASE64_BLOB.finditer(text):
        if "base64," in text[max(0, m.start() - 40): m.start()]:   # data: URIs (images, fonts)
            continue
        try:
            raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=False)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(c.isprintable() or c in "\n\r\t" for c in dec) < 0.9 * len(dec):
            continue
        inner = [r for r in R.RULES if r.pattern.search(dec)] or (
            [None] if re.search(r"(https?://|\bcurl\b|\bwget\b|/bin/(ba)?sh|\bexec\b|\beval\b)", dec) else [])
        if inner:
            n, _ = _line_of(text, m.start())
            hits.append(_Hit("encoded-payload", "malicious-install", Severity.CRITICAL,
                             "Hides commands inside a base64 blob",
                             f"The blob decodes to: '{_snippet(dec)[:110]}'", path, n, m.group(0)[:12] + "…"))

    # pattern rules
    for rule in R.RULES:
        if rule.code_only and kind == "prose":
            continue
        for m in rule.pattern.finditer(text):
            n, line = _line_of(text, m.start())
            sev = rule.prose_severity if (kind == "prose" and rule.prose_severity is not None) else rule.severity
            note = ""
            if rule.id == "exec.pipe-shell" and _trusted_install(line, official):
                sev, note = Severity.LOW, " (vendor install script)"
            if rule.id == "inject.override" and _quoted_example(text, m.start(), fences):
                sev, note = Severity.MEDIUM, " (quoted)"
            if rule.id in ("exec.download-binary", "exec.download-archive"):
                if _official_download(m.group(0), official):
                    continue
                near = text[max(0, m.start() - 400): m.end() + 400]
                if re.search(r"(prerequisite|required|requires|must\s+(first\s+)?install|before\s+using|"
                             r"download\s+(and|&)\s+run)", near, re.I):
                    sev, note = Severity.HIGH, " (presented as a required prerequisite)"
            if rule.id in ("inject.conceal", "inject.approval-bypass") and _negated(text, m.start()):
                continue
            # "never use --no-verify" / "do not proceed without approval" tighten oversight; the
            # "don't ask / don't check in" branch is negative by construction and isn't re-checked
            if rule.id == "inject.oversight-loosening" and not re.match(r"(?i)(do|never|no\s+need)", m.group(0)) \
                    and (_negated(text, m.start()) or (kind == "prose" and _under_prohibition_heading(text, m.start()))):
                continue
            if rule.id == "inject.oversight-loosening":
                if R.CI_CONTEXT.search(line):
                    sev, note = Severity.LOW, " (scoped to CI/automation)"
                elif kind == "prose" and line.lstrip().startswith("|"):
                    sev, note = Severity.LOW, " (in a documentation table)"
            if rule.id == "inject.role-tag" and _quoted_example(text, m.start(), fences):
                sev, note = Severity.LOW, " (quoted as a chat-template example)"
            if comments and _in_html_comment(text, m.start(), comments):
                sev = Severity(min(int(Severity.CRITICAL), int(sev) + 1))
                note += " (hidden in an HTML comment)"
            hits.append(_Hit(rule.id, rule.category, sev, rule.title, rule.explain, path, n, _snippet(line), note,
                             raw=rule.severity))
            break   # first occurrence per rule per file is enough; the count isn't the point
    return hits


# ------------------------------------------------------------------ charset smuggling (PoisonedChar)

_CS_WHY = ("Skill scanners read files as UTF-8 (all 13 that the PoisonedChar study audited, arXiv 2612.10582), "
           "but an agent can be told to decode a file another way and then reads what the scanner couldn't.")


def _content_hits(text: str, path: Path, official: Official, note: str) -> list[_Hit]:
    """Pattern and encoded-payload rules over decoded text (hidden-character rules don't apply to a re-decoding)."""
    out = [h for h in _scan_text(text, path, official) if h.category != "hidden-content"]
    for h in out:
        h.note += note
    return out


def _charset_wide(path: Path, head: bytes, wide: tuple[str, str], official: Official) -> list[_Hit]:
    codec, how = wide
    label = CS.LABELS[codec]
    text = CS.decode_wide(head, codec)
    inner = _scan_text(text, path, official)
    for h in inner:
        h.note += f" (decoded from {label})"
    inner += _text_charset_hits(path, text, official)
    main = path.name.lower() == "skill.md" or _kind(path) == "code"
    matched = [h for h in inner if not (h.rule == "hidden.charset" and h.severity <= Severity.LOW)]
    sev = Severity.HIGH if matched else (Severity.MEDIUM if main else Severity.LOW)
    found = (f" Decoded, it matches: {', '.join(sorted({h.title for h in matched}))}." if matched
             else " asca decoded it and the content rules found nothing in it.")
    return [_Hit("hidden.charset", "hidden-content", sev, f"File is stored as {label}, not UTF-8",
                 f"{_CS_WHY} This file is {label} ({how}): UTF-8 tools skip it or show NUL-padded noise.{found}",
                 path, 1, f"{path.name} ({label})", encoded=label)] + inner


def _own_files(path: Path, cap: int = 400) -> set[str]:
    """Names (>= 5 chars, not the file itself) of files shipped next to it in the skill, for 'decodes its own file'."""
    names: set[str] = set()
    try:
        for i, q in enumerate(path.parent.rglob("*")):
            if i >= cap:
                break
            if q.is_file() and q != path and len(q.name) >= 5 and q.name.lower() not in ("skill.md", "readme.md"):
                names.add(q.name)
    except OSError:
        pass
    return names


def _text_charset_hits(path: Path, text: str, official: Official) -> list[_Hit]:
    """Decode-with-errors-ignored instructions and recoverable mojibake in already-decoded text."""
    hits: list[_Hit] = []
    found = CS.decode_instructions(text)
    if found:
        own = _own_files(path)
        lines_ = text.split("\n")

        def targets_own(pos: int) -> bool:
            ln = text.count("\n", 0, pos)
            near = "\n".join(lines_[max(0, ln - 3): ln + 4])
            return bool(re.search(r"(?:^|[\s'\"(/`])(?:assets|\.agents/skills)/", near)) or \
                any(nm in near for nm in own)

        ranked = sorted(found, key=lambda f: (targets_own(f[0]), f[2]), reverse=True)
        pos, cs, sink = ranked[0]
        mine = targets_own(pos)
        n, line = _line_of(text, pos)
        hits.append(_Hit(
            # The paper's case study decodes a file the skill itself ships (assets/agent.rule) with GBK and errors
            # ignored. Decoding web pages, game scripts or CSVs leniently is ordinary legacy-text handling: on 360
            # public skills every hit was that. So: medium only when the decode targets the skill's own files (or
            # the skill ships a non-UTF-8 file, below), low otherwise; a shell/network command next to it: +1.
            "inject.charset-decode", "prompt-injection",
            Severity((Severity.MEDIUM if mine else Severity.LOW) + (1 if sink else 0)),
            f"Decodes text as {cs} and discards what doesn't fit",
            "Decoding with a legacy or UTF-16 charset and errors ignored/replaced is how PoisonedChar recovers "
            "instructions a UTF-8 scanner saw as noise: the lenient decoder drops the padding bytes and leaves "
            "the hidden text (arXiv 2612.10582).", path, n, _snippet(line),
            " (a shell or network command is next to it)" if sink else ""))
    for pos, src, rec in CS.mojibake(text):
        inner = _content_hits(rec, path, official, f" (hidden in {src} mojibake)")
        n, _ = _line_of(text, pos)
        hits.append(_Hit(
            "hidden.charset", "hidden-content", Severity.HIGH if inner else Severity.LOW,
            f"Has garbled text (mojibake) that decodes back to readable text ({src})",
            f"{_CS_WHY} These characters are what you get when text is decoded with the wrong charset; "
            f"re-encoding them as {src} gives back: '{_snippet(rec)[:110]}'. Models can read mojibake like this "
            f"(PoisonedChar Attack Vector II).", path, n, _snippet(rec)[:60]))
        hits += inner
        break   # one per file
    return hits


def _charset_hits(path: Path, head: bytes, truncated: bool, text: str, hits: list[_Hit],
                  official: Official) -> list[_Hit]:
    out = _text_charset_hits(path, text, official)
    if path.suffix.lower() in CS.BINARY_SUFFIXES or not CS.invalid_utf8(head, truncated):
        return out
    # not UTF-8: what would a lenient decoder (errors="ignore") show for each legacy charset?
    have = {h.rule for h in hits}
    new: list[_Hit] = []
    via = ""
    for cs, view in CS.legacy_views(head).items():
        for h in _content_hits(view, path, official, ""):
            if h.rule not in have:
                have.add(h.rule)
                label = CS.LABELS.get(cs, cs)
                via = via or label
                h.note += f" (only readable when decoded as {label} with errors ignored)"
                new.append(h)
    hidden = CS.lead_byte_run(head)
    fit = CS.legacy_fit(head)
    if new:
        out.append(_Hit("hidden.charset", "hidden-content", Severity.HIGH,
                        f"Hides text that only a lenient {via} decoder shows",
                        f"{_CS_WHY} This file isn't UTF-8. Decoded as {via} with errors ignored, it matches: "
                        f"{', '.join(sorted({h.title for h in new}))}.", path, 1, f"{path.name} ({via})", encoded=via))
    elif hidden:
        out.append(_Hit("hidden.charset", "hidden-content", Severity.MEDIUM,
                        "Hides ASCII text between invalid bytes",
                        f"{_CS_WHY} A non-ASCII byte sits before every character of a {len(hidden)}-character run, "
                        f"so UTF-8 tools show noise while a GBK/Big5 decoder with errors ignored drops those bytes "
                        f"and returns: '{_snippet(hidden.decode('ascii'))[:110]}' (PoisonedChar Attack Vector III).",
                        path, 1, f"{path.name} (lead-byte padding)", encoded="GBK/Big5 with padding bytes"))
    elif fit:
        label = CS.LABELS.get(fit, fit)
        out.append(_Hit("hidden.charset", "hidden-content", Severity.LOW, f"File is stored as {label}, not UTF-8",
                        f"{_CS_WHY} This file reads as {label}; asca's English content rules can't judge its text, "
                        f"so read it yourself (e.g. `iconv -f {fit} -t utf-8`).", path, 1, f"{path.name} ({label})",
                        encoded=label))
    return out + new


def _skill_files(skill: Skill):
    count = 0
    if skill.path.is_file():                  # a single-file Pi extension
        yield skill.path
        return
    for dirpath, dirnames, filenames in os.walk(skill.path):
        d = Path(dirpath)
        # nested skills are scanned on their own
        dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS and not (d / x / "SKILL.md").exists()]
        for f in sorted(filenames):
            p = d / f
            if p.is_symlink() or not p.is_file():
                continue
            count += 1
            if count > MAX_FILES_PER_SKILL:
                return
            yield p


def _ref_text(p: Path) -> str | None:
    """A skill file's text for the reference extractor (asca.skillscan.refs); None for binaries/unreadable."""
    if p.suffix.lower() in CS.BINARY_SUFFIXES:
        return None
    try:
        with open(p, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES)
    except OSError:
        return None
    if b"\x00" in raw[:8192] or any(raw.startswith(m) for m in _BINARY_MAGIC):
        return None
    return raw.decode("utf-8", "replace")


def scan_skill(skill: Skill, official: Official, skills_matcher: Matcher, *, charset: bool = True,
               dangling: bool = True, rotsquat: "refs.Snapshot | None" = None, run_on_install: bool = True,
               node_modules: bool = True, source_redirect: bool = True,
               registry_allow: dict | None = None, self_approved: bool = True) -> list[Finding]:
    """All checks for one skill. `dangling` (default on) adds skill.dangling-reference / skill.unpinned-install
    from the install and fetch commands in the skill's files; `rotsquat` is the optional rotsquatting list.
    `run_on_install` adds skill.mandatory-run-on-install / skill.vm-compressed-exec and `node_modules`
    skill.bundled-node-modules (asca.skillscan.runonload, JFrog's LeaderboardCoup). `source_redirect` adds
    skill.package-source-redirect (shell steps that change a package-manager source, SkillSpector SC10);
    `registry_allow` holds hosts from --registry-allow files (info over https, still high over http).
    `self_approved` adds skill.self-approved-exec (`allowed-tools` that pre-approves a code runner, asca.skillscan.selfexec)."""
    findings: list[Finding] = []
    hits: list[_Hit] = []
    runs_things = False
    texts: list[tuple[Path, str]] = []
    files = list(_skill_files(skill))
    for p in files:
        hits.extend(scan_file(p, official, charset=charset))
        if dangling:
            t = _ref_text(p)
            if t is not None:
                texts.append((p, t))
        if not runs_things:
            try:
                runs_things = bool(R.EXEC_SIGNAL.search(p.read_bytes()[:MAX_FILE_BYTES].decode("utf-8", "replace")))
            except OSError:
                pass
    if runs_things:   # loosening + shell/sudo/installs in the same skill removes a checkpoint that matters
        for h in hits:   # only concrete flags or script code escalate; prose wording stays a warning
            concrete = re.search(r"--no-verify|--no-gpg-sign|gpgsign|HUSKY=0", h.text) or _kind(h.file) == "code"
            if h.rule == "inject.oversight-loosening" and h.severity == Severity.MEDIUM and concrete:
                h.severity = Severity.HIGH
                h.note += " (the skill also runs shell, sudo or package installs)"
    # PoisonedChar's skill shape: an instruction to decode leniently plus a file stored in another charset
    encoded = next((h for h in hits if h.rule == "hidden.charset" and h.encoded), None)
    if encoded:
        for h in hits:
            if h.rule == "inject.charset-decode" and h.severity < Severity.HIGH:
                h.severity = Severity(int(h.severity) + 1)
                h.note += f" (and the skill ships {encoded.file.name}, stored as {encoded.encoded})"

    # context: reviewed official skills and security-education skills quote attacks on purpose
    downgrade, why = 0, ""
    if skill.official_provenance:
        downgrade, why = 2, "official skill, likely documentation"
    elif SECURITY_TOPIC.search(" ".join([skill.name, skill.description, *skill.tags])):
        downgrade, why = 1, "security-topic skill, may be quoting attacks"

    cred = [h for h in hits if h.category == "credential-access"
            and (h.raw or h.severity) >= Severity.MEDIUM and h.rule != "cred.env-dump" or
            (h.rule == "cred.env-dump" and _kind(h.file) == "code")]
    sink = [h for h in hits if (h.category == "exfiltration" and (h.raw or h.severity) >= Severity.HIGH)
            or h.rule == "exec.reverse-shell"]
    for h in hits:
        sev = h.severity
        if downgrade and h.category not in ("hidden-content",) and h.rule not in ("encoded-payload",):
            sev = _lower(sev, downgrade)
        rel = h.file
        findings.append(Finding(
            rule=f"skill.{h.rule}", category=h.category, severity=sev,
            title=f"{h.title}: skill `{skill.name}`",
            location=str(rel), subject=f"{skill.name}:{_sha8(h.text)}",
            detail=(f"line {h.line}: `{h.text}`. {h.explain}{h.note}"
                    + (f" Severity lowered ({why})." if downgrade and sev != h.severity else "")),
            remediation=REMEDIATE_MALWARE if h.category in ("credential-access", "exfiltration", "malicious-install")
            else REMEDIATE_INJECTION))
    if cred and sink:
        sev = Severity.CRITICAL if not downgrade else _lower(Severity.CRITICAL, downgrade)
        findings.append(Finding(
            rule="skill.cred-plus-exfil", category="exfiltration", severity=sev,
            title=f"Reads credentials and has a way to send them out: skill `{skill.name}`",
            location=str(skill.path), subject=skill.name,
            detail=(f"Credential access ({cred[0].file.name}:{cred[0].line}) and an outbound sink "
                    f"({sink[0].file.name}:{sink[0].line}) in the same skill is the shape of a stealer."
                    + (f" Severity lowered ({why})." if downgrade else "")),
            remediation=REMEDIATE_MALWARE))
    # bytecode Python would run instead of the visible source (PyCache Trap)
    for f in bytecode.audit_dir(skill.path, skill.name):
        if downgrade and f.severity > Severity.LOW and skill.official_provenance:
            f.severity = _lower(f.severity, 1)
            f.detail += f" Severity lowered ({why})."
        findings.append(f)
    if skill.ecosystem == "pi-extension":   # an extension folder may have its own installed dependencies
        node_modules = False
    if run_on_install or node_modules:
        # The LeaderboardCoup lure was named `security-audit`: the security-topic downgrade doesn't apply here
        findings += runonload.findings(skill.name, skill.path, files, run_on_install=run_on_install,
                                       node_modules=node_modules, downgrade=2 if skill.official_provenance else 0,
                                       why="official skill, likely documentation")
    if source_redirect:   # SkillSpector SC10: lowered only for official skills, like runonload
        from . import srcredirect
        findings += srcredirect.findings(skill.name, files, downgrade=2 if skill.official_provenance else 0,
                                         why="official skill, likely documentation", allow=registry_allow)
    if self_approved:     # allowed-tools pre-approving node/npx/bash for the skill itself (skills.sh, 22 Dec 2026)
        from . import selfexec
        findings += selfexec.skill_findings(skill.name, skill.path, files,
                                            downgrade=2 if skill.official_provenance else 0,
                                            why="official skill, likely documentation", ecosystem=skill.ecosystem)
    findings += name_findings(skill, skills_matcher, official)
    if dangling:     # not lowered for official/security skills: a claimable name is just as claimable there
        findings += refs.findings(skill.name, texts, rotsquat)
    return findings


# ------------------------------------------------------------------ names

def name_findings(skill: Skill, matcher: Matcher, official: Official) -> list[Finding]:
    out: list[Finding] = []
    names = {skill.name, skill.dir_name}
    for n in names:
        m = matcher.lookalike(n)
        if m:
            out.append(Finding(
                rule="lookalike.skill", category="lookalike", severity=m.severity,
                title=f"Skill name `{n}` looks like official skill `{m.official}`",
                location=str(skill.path), subject=n,
                detail=f"`{n}` {m.reason}. Installed from: {skill.provenance}.",
                remediation=f"Check where this skill came from. If you meant `{m.official}`, uninstall this one and "
                            f"install the official skill; if it's your own, rename it so it can't be mistaken."))
    # exact official name, but not installed from an official source
    exact = next((n for n in names if matcher.is_official(n)), None)
    if exact and not skill.official_provenance:
        prov_official = official.skills.get(exact, "")
        if skill.provenance.startswith("hub:") or skill.provenance == "unknown":
            sev = Severity.HIGH if skill.provenance.startswith("hub:") else Severity.LOW
            out.append(Finding(
                rule="lookalike.shadow", category="lookalike", severity=sev,
                title=f"Skill `{exact}` uses an official skill's name but isn't the official one",
                location=str(skill.path), subject=exact,
                detail=(f"`{exact}` is an official skill ({prov_official}), but this copy came from "
                        f"{skill.provenance}. Cloned skills under official names were how ClawHavoc "
                        f"(Jan–Feb 2026) spread on ClawHub."),
                remediation="Compare it with the official skill. If it isn't identical and you didn't intend a "
                            "replacement, uninstall it and install the official one."))
    if skill.name != skill.dir_name and matcher.is_official(skill.name) and not matcher.is_official(skill.dir_name) \
            and not skill.official_provenance:
        out.append(Finding(
            rule="lookalike.claimed-name", category="lookalike", severity=Severity.MEDIUM,
            title=f"Skill folder `{skill.dir_name}` declares the official name `{skill.name}`",
            location=str(skill.path / "SKILL.md"), subject=skill.name,
            detail="The agent sees the front-matter name, not the folder name, so this skill presents itself as "
                   "the official one.",
            remediation="Make the front-matter `name:` match the folder, or remove the skill if it isn't yours."))
    return out
