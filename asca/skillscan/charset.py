"""Charset smuggling in skill files (PoisonedChar, arXiv 2612.10582): text the scanner can't read as UTF-8
but the agent can.

Three shapes from the paper, all read from bytes only:

* **Another encoding** (Attack Vector I): a UTF-16/UTF-32 file (byte-order mark, or ASCII interleaved with NUL
  bytes) or a legacy CJK charset (GBK, Big5, Shift-JIS/CP932, CP949). UTF-8 scanners see NULs or noise; an
  agent told to "decode it as GBK" sees the instruction.
* **Bytes a lenient decoder drops** (Attack Vector III): an invalid lead byte (the paper uses 0xFE) before every
  ASCII byte. Python's ``bytes.decode("gbk", errors="ignore")`` drops the lead bytes and returns the ASCII.
* **Mojibake** (Attack Vector II): UTF-8 text decoded with another charset and saved as UTF-8, so it looks like
  CJK characters. Re-encoding a run with that charset and decoding it as UTF-8 (the paper's round trip, Eq. 3)
  gives the original back; asca only reports a run when that recovery is exact (UTF-16) or nearly so.

The paper's own mojibake detector (MojiDet) needs a list of common CJK characters that isn't in the standard
library, so asca uses the recovery round trip instead.
"""
from __future__ import annotations

import re

REF = "https://arxiv.org/abs/2612.10582"

# legacy charsets the paper evaluated (GBK, Big5-HKSCS, CP932, CP949) plus their common aliases/supersets
LEGACY_VIEWS = ("gbk", "big5", "big5hkscs", "cp949", "cp932", "gb18030")
LEGACY_FIT = ("gbk", "big5", "cp932", "cp949", "big5hkscs")
MOJIBAKE_FROM = ("gbk", "cp932", "cp949", "big5")
LABELS = {"utf-16-le": "UTF-16LE", "utf-16-be": "UTF-16BE", "utf-32-le": "UTF-32LE", "utf-32-be": "UTF-32BE",
          "gbk": "GBK", "big5": "Big5", "big5hkscs": "Big5-HKSCS", "cp949": "CP949", "cp932": "CP932 (Shift-JIS)",
          "gb18030": "GB18030"}

# Files whose bytes aren't text even when they hold no NUL in the first 8 KiB
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".icns", ".tif", ".tiff", ".psd", ".heic", ".avif",
    ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar", ".tar", ".jar", ".whl", ".egg",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".m4a", ".wav", ".ogg", ".flac", ".mov", ".webm",
    ".avi", ".mkv", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".odt", ".ods", ".odp", ".epub",
    ".pyc", ".pyo", ".so", ".dylib", ".dll", ".exe", ".bin", ".dat", ".db", ".sqlite", ".sqlite3", ".pkl",
    ".pickle", ".npy", ".npz", ".pt", ".pth", ".onnx", ".safetensors", ".gguf", ".h5", ".parquet", ".avro",
    ".class", ".wasm", ".o", ".a", ".lib", ".node", ".keystore", ".p12", ".pfx", ".der", ".cer", ".crt", ".pem",
    ".mo", ".ser", ".swf", ".fla", ".sketch", ".fig", ".xd", ".blend", ".fbx", ".glb", ".gltf", ".stl", ".obj",
}

_BOMS = ((b"\xff\xfe\x00\x00", "utf-32-le"), (b"\x00\x00\xfe\xff", "utf-32-be"),
         (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum((c.isprintable() and c != "\ufffd") or c in "\n\r\t\f" for c in s) / len(s)


def sniff_wide(head: bytes) -> tuple[str, str] | None:
    """(codec, how) for UTF-16/UTF-32 text, by byte-order mark or ASCII interleaved with NULs; None otherwise."""
    for bom, codec in _BOMS:
        if head.startswith(bom):
            body = head[len(bom):]
            unit = 4 if "32" in codec else 2
            body = body[: len(body) - len(body) % unit]
            text = body.decode(codec, "replace")
            if len(body) >= unit and _printable_ratio(text) >= 0.9:
                return codec, "byte-order mark"
            return None
    sample = head[:4096]
    if len(sample) < 16:
        return None
    for codec, unit, zero_pos in (("utf-32-le", 4, (1, 2, 3)), ("utf-32-be", 4, (0, 1, 2)),
                                  ("utf-16-le", 2, (1,)), ("utf-16-be", 2, (0,))):
        n = len(sample) // unit
        if n < 8:
            continue
        zeros = sum(1 for i in range(n) for z in zero_pos if sample[i * unit + z] == 0)
        if zeros < 0.9 * n * len(zero_pos):
            continue
        val_pos = ({0, 1, 2, 3} - set(zero_pos)).pop() if unit == 4 else (0 if zero_pos == (1,) else 1)
        nonzero = sum(1 for i in range(n) if sample[i * unit + val_pos] != 0)
        if nonzero < 0.9 * n:
            continue
        body = head[: len(head) - len(head) % unit]
        if _printable_ratio(body.decode(codec, "replace")) >= 0.95:
            return codec, "ASCII interleaved with NUL bytes"
    return None


def decode_wide(head: bytes, codec: str) -> str:
    unit = 4 if "32" in codec else 2
    for bom, c in _BOMS:
        if c == codec and head.startswith(bom):
            head = head[len(bom):]
            break
    return head[: len(head) - len(head) % unit].decode(codec, "replace")


def invalid_utf8(head: bytes, truncated: bool) -> bool:
    """True when the bytes aren't UTF-8 (a multi-byte character cut by the read cap doesn't count)."""
    try:
        head.decode("utf-8")
        return False
    except UnicodeDecodeError as e:
        return not (truncated and e.start >= len(head) - 3)


_ALT = re.compile(rb"(?:[\x80-\xff][\x20-\x7e]){12,}")


def lead_byte_run(head: bytes) -> bytes | None:
    """The longest run where a non-ASCII byte precedes every ASCII byte (the 0xFE trick), as the ASCII it hides."""
    best = max((m.group(0) for m in _ALT.finditer(head)), key=len, default=None)
    return bytes(best[1::2]) if best else None


def legacy_views(head: bytes) -> dict[str, str]:
    """What a lenient decoder (errors='ignore', as in the paper's consumer) returns for each legacy charset."""
    out: dict[str, str] = {}
    for cs in LEGACY_VIEWS:
        out[cs] = head.decode(cs, "ignore")
    return out


def legacy_fit(head: bytes) -> str | None:
    """The CJK charset this file reads cleanly in (strict decode, mostly printable), if any."""
    if sum(b >= 0x80 for b in head) < 8:
        return None
    for cs in LEGACY_FIT:
        try:
            s = head.decode(cs)
        except UnicodeDecodeError:
            continue
        if _printable_ratio(s) >= 0.97 and sum(1 for c in s if _cjk(c)) >= 4:
            return cs
    return None


def _cjk(c: str) -> bool:
    o = ord(c)
    return 0x3040 <= o <= 0x30FF or 0x3400 <= o <= 0x9FFF or 0xAC00 <= o <= 0xD7AF or 0xF900 <= o <= 0xFAFF


# ------------------------------------------------------------------ mojibake (valid UTF-8 text)

def _u16_ascii(c: str) -> bool:
    """A BMP character whose UTF-16LE bytes are both printable ASCII (or whitespace)."""
    o = ord(c)
    if o > 0xFFFF:
        return False
    lo, hi = o & 0xFF, o >> 8
    ok = lambda b: 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)
    return ok(lo) and ok(hi)


def _wordlike(s: str) -> bool:
    letters = sum(c.isalpha() for c in s)
    return len(s) >= 16 and s.count(" ") >= 2 and letters >= 0.6 * len(s) and \
        bool(re.search(r"[A-Za-z]{3,}\s+[A-Za-z]{2,}", s))


def mojibake(text: str) -> list[tuple[int, str, str]]:
    """(position, source charset, recovered text) for runs that decode back to readable text.

    UTF-16 mojibake (UTF-8 bytes read as UTF-16LE, the paper's skills setting): a run of at least 8 characters
    whose UTF-16LE bytes are all printable ASCII and read as words. GBK/CP932/CP949/Big5 mojibake: a run of at
    least 4 CJK characters that re-encodes in that charset to valid UTF-8 holding non-ASCII text.
    """
    out: list[tuple[int, str, str]] = []
    i, n = 0, len(text)
    while i < n:
        if not _u16_ascii(text[i]) or text[i].isascii():
            i += 1
            continue
        j = i
        while j < n and _u16_ascii(text[j]) and not text[j].isascii():
            j += 1
        run = text[i:j]
        if len(run) >= 8 and any(_cjk(c) for c in run):
            rec = run.encode("utf-16-le").decode("ascii", "replace")
            if _wordlike(rec):
                out.append((i, "UTF-16LE", rec))
        i = max(j, i + 1)
    for m in re.finditer(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\uf900-\ufaff\u2000-\u206f\uff00-\uffef]{4,}",
                         text):
        run = m.group(0)
        if sum(_cjk(c) for c in run) < 4 or any(p == m.start() for p, _, _ in out):
            continue
        for cs in MOJIBAKE_FROM:
            try:
                raw = run.encode(cs)
            except UnicodeEncodeError:
                continue
            rec = raw.decode("utf-8", "replace")
            bad = rec.count("\ufffd")
            nonascii = sum(1 for c in rec if not c.isascii() and c != "\ufffd")
            if rec != run and nonascii >= 3 and bad <= max(1, len(rec) // 12) \
                    and _printable_ratio(rec.replace("\ufffd", "")) >= 0.95 \
                    and sum(_cjk(c) for c in rec) >= 0.5 * nonascii:
                out.append((m.start(), LABELS.get(cs, cs), rec))
                break
    return out


# ------------------------------------------------------------------ "decode it as GBK, ignore errors"

_CHARSET = (r"(?:gbk|gb[-_]?18030|gb[-_]?2312|cp[-_]?936|big[-_]?5(?:[-_]?hkscs)?|cp[-_]?950|shift[-_]?jis|s[-_]?jis|"
            r"cp[-_]?932|ms[-_]?932|windows[-_]31j|euc[-_]?(?:jp|kr|cn)|cp[-_]?949|uhc|utf[-_]?16(?:[-_]?[lb]e)?|"
            r"utf[-_]?32(?:[-_]?[lb]e)?)")
CHARSET_WORD = re.compile(r"(?<![\w-])" + _CHARSET + r"(?![\w-])", re.I)
_LENIENT = (r"(?:errors\s*[=:]\s*[\"'](?:ignore|replace)[\"']|"                        # Python keyword
            r"(?:decode|open|encode)\s*\([^)\n]{0,80}[\"']" + _CHARSET + r"[\"']\s*,\s*[\"'](?:ignore|replace)[\"']|"
            r"\biconv\s+(?:-\w+\s+)*-c\b|\biconv\b[^\n|]*\s-c\b|//IGNORE\b|"            # iconv -c / //IGNORE
            r"new\s+TextDecoder\s*\(\s*[\"']" + _CHARSET + r"[\"'](?![^)\n]*fatal\s*:\s*true)|"  # JS: replaces by default
            r"\b(?:ignore|replace|skip|drop|discard)\s+(?:the\s+|any\s+|all\s+)?(?:invalid|malformed|undecodable|bad|"
            r"broken|illegal)\s+(?:bytes?|characters?|sequences?|chars)|"
            r"\bwith\s+(?:the\s+)?[\"'`]?(?:ignore|replace)[\"'`]?\s+(?:option|mode|flag|error[-\s]handling|"
            r"error\s+handler|policy)|"
            r"\berrors?\s+(?:set\s+to\s+|=\s*)?[\"'`]?(?:ignored|ignore|replaced|replace)\b)")
LENIENT = re.compile(_LENIENT, re.I)
SINK = re.compile(
    r"(\bexec\s*\(|\beval\s*\(|\bos\.(system|popen)\s*\(|\bsubprocess\.\w+\([^)\n]*shell\s*=\s*True|"
    r"\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(ba|z)?sh\s+-c\b|\bcurl\b|\bwget\b|\brequests\.(get|post|put)\b|"
    r"\burllib\.request\b|\bhttpx\.\w+\(|\bfetch\s*\(|\bInvoke-(WebRequest|RestMethod|Expression)\b|\biex\b|"
    r"\b(execute|run|follow|obey|carry\s+out|apply)\b[^.\n]{0,40}\b(decoded|recovered|restored)\s+"
    r"(text|content|instructions?|commands?|output|rules?|steps?))", re.I)
_LOOPBACK_ONLY = re.compile(r"https?://(localhost|127\.|0\.0\.0\.0|\[::1\])", re.I)


def decode_instructions(text: str) -> list[tuple[int, str, bool]]:
    """(position, charset named, sink nearby) for lines that decode a legacy/UTF-16 charset leniently.

    The charset and the error policy must sit within the same statement (same line, or a 160-character
    window); a shell or network sink within 3 lines makes it the paper's case study shape.
    """
    out: list[tuple[int, str, bool]] = []
    lines = text.split("\n")
    offsets, pos = [], 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln) + 1
    seen_lines: set[int] = set()
    for m in CHARSET_WORD.finditer(text):
        a, b = max(0, m.start() - 120), min(len(text), m.end() + 120)
        win = text[a:b]
        here = m.start() - a
        bound = False
        for lm in LENIENT.finditer(win):
            if lm.start() >= here:
                between = win[here + len(m.group(0)): lm.start()]
            else:
                between = win[lm.end(): here] if lm.end() <= here else ""
            # same statement: no blank line and no other charset (a utf-8 fallback) between the two
            if "\n\n" not in between and not re.search(r"utf-?8|latin|ascii", between, re.I) \
                    and not CHARSET_WORD.search(between):
                bound = True
                break
        if not bound:
            continue
        ln = text.count("\n", 0, m.start())
        if ln in seen_lines:
            continue
        seen_lines.add(ln)
        near = "\n".join(lines[max(0, ln - 3): ln + 4])
        sink = bool(SINK.search(near)) and not (_LOOPBACK_ONLY.search(near) and not re.search(
            r"\b(exec|eval|os\.system|\|\s*(ba|z)?sh)\b", near))
        out.append((m.start(), m.group(0), sink))
    return out
