"""Read the key/value header of a GGUF model file, never its tensors.

Layout (ggml ``docs/gguf.md``): ``GGUF`` magic, ``uint32`` version (2 and 3 use 64-bit counts and string lengths;
version 3 adds big-endian files), ``uint64`` tensor count, ``uint64`` key/value count, then that many key/value pairs:
``gguf_string_t`` key (``uint64`` length + UTF-8 bytes), ``uint32`` value type, value. Types 0-12: u8, i8, u16, i16,
u32, i32, f32, bool, string, array (``uint32`` item type + ``uint64`` count + items), u64, i64, f64.

Only the string values whose keys the caller asks for are kept; every other value is skipped by seeking past it (the
tokenizer's 150k-entry token list costs a length read per entry, no copies). Reading stops at the end of the
key/value table, so the tensor table and weights are never touched. Version 1 files (32-bit lengths, 2023) are
reported as unsupported rather than guessed at.
"""
from __future__ import annotations

import struct
from pathlib import Path

MAGIC = b"GGUF"
MAX_HEADER_BYTES = 256 << 20        # a header that claims more than this is treated as damaged
MAX_KV = 1 << 16
MAX_STRING = 64 << 20               # one string value (chat templates are KBs; token lists are arrays of short ones)
MAX_ARRAY = 1 << 26
_FIXED = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
T_STRING, T_ARRAY = 8, 9


class GGUFError(ValueError):
    pass


class _Reader:
    def __init__(self, f, end: str):
        self.f = f
        self.end = end
        self.pos = 0

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > MAX_HEADER_BYTES:
            raise GGUFError("header larger than the read limit")
        b = self.f.read(n)
        if len(b) != n:
            raise GGUFError("file ends inside the header")
        self.pos += n
        return b

    def skip(self, n: int) -> None:
        if n < 0 or self.pos + n > MAX_HEADER_BYTES:
            raise GGUFError("header larger than the read limit")
        self.f.seek(n, 1)
        self.pos += n

    def u32(self) -> int:
        return struct.unpack(self.end + "I", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack(self.end + "Q", self.read(8))[0]

    def string(self, keep: bool) -> str | None:
        n = self.u64()
        if n > MAX_STRING:
            raise GGUFError("string longer than the read limit")
        if not keep:
            self.skip(n)
            return None
        return self.read(n).decode("utf-8", "replace")

    def skip_value(self, t: int, depth: int = 0) -> None:
        if t in _FIXED:
            self.skip(_FIXED[t])
        elif t == T_STRING:
            self.string(False)
        elif t == T_ARRAY:
            if depth > 4:
                raise GGUFError("arrays nested too deep")
            it, n = self.u32(), self.u64()
            if n > MAX_ARRAY:
                raise GGUFError("array longer than the read limit")
            if it in _FIXED:
                self.skip(_FIXED[it] * n)
            else:
                for _ in range(n):
                    self.skip_value(it, depth + 1)
        else:
            raise GGUFError(f"unknown value type {t}")


def is_gguf(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            return f.read(4) == MAGIC
    except OSError:
        return False


def read_strings(p: Path, want) -> dict[str, str]:
    """String values of the keys ``want(key)`` accepts. Raises GGUFError on a damaged or unsupported header and
    OSError when the file can't be read."""
    with open(p, "rb") as f:
        if f.read(4) != MAGIC:
            raise GGUFError("not a GGUF file")
        raw = f.read(4)
        if len(raw) != 4:
            raise GGUFError("file ends inside the header")
        end = "<"
        ver = struct.unpack("<I", raw)[0]
        if ver > 0xFFFF and struct.unpack(">I", raw)[0] in (2, 3):
            end, ver = ">", struct.unpack(">I", raw)[0]
        if ver not in (2, 3):
            raise GGUFError(f"GGUF version {ver} isn't supported")
        r = _Reader(f, end)
        r.pos = 8
        r.u64()                         # tensor count (tensors are never read)
        nkv = r.u64()
        if nkv > MAX_KV:
            raise GGUFError("too many metadata keys")
        out: dict[str, str] = {}
        for _ in range(nkv):
            key = r.string(True) or ""
            t = r.u32()
            if t == T_STRING and want(key):
                out[key] = r.string(True) or ""
            else:
                r.skip_value(t)
        return out


def chat_templates(p: Path) -> dict[str, str]:
    """``tokenizer.chat_template`` and its named variants (``tokenizer.chat_template.<name>``)."""
    return read_strings(p, lambda k: k == "tokenizer.chat_template" or k.startswith("tokenizer.chat_template."))
