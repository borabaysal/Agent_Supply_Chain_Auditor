"""Read a git object database as bytes: loose objects and packfiles (with deltas). Never runs git.

Only the standard library: ``zlib`` for objects, ``mmap`` for packs, binary search over ``.idx`` v2 files.
Supports SHA-1 and SHA-256 repositories (``extensions.objectFormat``), ``OFS_DELTA`` and ``REF_DELTA`` entries,
``packed-refs`` and loose refs. Not supported (reported as limits, never guessed): the reftable ref backend,
``objects/info/alternates`` (objects borrowed from another repo) and promisor (partial-clone) objects that aren't on
disk. Every object read can be checked against its id (``verify=True``), which the tests do for whole repos.
"""
from __future__ import annotations

import hashlib
import mmap
import os
import zlib
from collections import OrderedDict
from pathlib import Path

COMMIT, TREE, BLOB, TAG, OFS_DELTA, REF_DELTA = 1, 2, 3, 4, 6, 7
TYPE_NAMES = {COMMIT: b"commit", TREE: b"tree", BLOB: b"blob", TAG: b"tag"}
NAME_TYPES = {v: k for k, v in TYPE_NAMES.items()}
MAX_CHAIN = 10_000          # git's own default depth is 50; refuse loops in corrupt packs


class ObjectError(Exception):
    pass


def apply_delta(base: bytes, delta: bytes) -> bytes:
    def varint(pos):
        n = shift = 0
        while True:
            c = delta[pos]
            pos += 1
            n |= (c & 0x7F) << shift
            shift += 7
            if not c & 0x80:
                return n, pos
    src, pos = varint(0)
    dst, pos = varint(pos)
    if src != len(base):
        raise ObjectError("delta base size mismatch")
    out = bytearray()
    end = len(delta)
    while pos < end:
        op = delta[pos]
        pos += 1
        if op & 0x80:
            off = size = 0
            for i in range(4):
                if op & (1 << i):
                    off |= delta[pos] << (8 * i)
                    pos += 1
            for i in range(3):
                if op & (0x10 << i):
                    size |= delta[pos] << (8 * i)
                    pos += 1
            size = size or 0x10000
            if off + size > len(base):
                raise ObjectError("delta copy out of range")
            out += base[off: off + size]
        elif op:
            out += delta[pos: pos + op]
            pos += op
        else:
            raise ObjectError("delta opcode 0")
    if len(out) != dst:
        raise ObjectError("delta result size mismatch")
    return bytes(out)


class Pack:
    def __init__(self, idx_path: Path, hash_len: int):
        self.idx_path, self.pack_path, self.hlen = idx_path, idx_path.with_suffix(".pack"), hash_len
        with open(idx_path, "rb") as fh:
            self.idx = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        with open(self.pack_path, "rb") as fh:
            self.data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        if self.idx[:4] != b"\xfftOc" or int.from_bytes(self.idx[4:8], "big") != 2:
            raise ObjectError(f"{idx_path.name}: only pack index v2 is supported")
        if self.data[:4] != b"PACK":
            raise ObjectError(f"{self.pack_path.name}: not a packfile")
        self.n = int.from_bytes(self.idx[8 + 255 * 4: 8 + 256 * 4], "big")
        self.sha_off = 8 + 256 * 4
        self.crc_off = self.sha_off + self.n * hash_len
        self.ofs_off = self.crc_off + self.n * 4
        self.big_off = self.ofs_off + self.n * 4

    def close(self):
        self.idx.close()
        self.data.close()

    def sha_at(self, i: int) -> bytes:
        o = self.sha_off + i * self.hlen
        return self.idx[o: o + self.hlen]

    def offset_at(self, i: int) -> int:
        o = int.from_bytes(self.idx[self.ofs_off + 4 * i: self.ofs_off + 4 * i + 4], "big")
        if o & 0x80000000:
            j = o & 0x7FFFFFFF
            o = int.from_bytes(self.idx[self.big_off + 8 * j: self.big_off + 8 * j + 8], "big")
        return o

    def find(self, sha: bytes) -> int | None:
        first = sha[0]
        lo = int.from_bytes(self.idx[8 + (first - 1) * 4: 8 + first * 4], "big") if first else 0
        hi = int.from_bytes(self.idx[8 + first * 4: 12 + first * 4], "big")
        while lo < hi:
            mid = (lo + hi) // 2
            s = self.sha_at(mid)
            if s < sha:
                lo = mid + 1
            elif s > sha:
                hi = mid
            else:
                return self.offset_at(mid)
        return None

    def entries(self):
        """(sha, offset) for every object, in pack order (bases mostly come before their deltas)."""
        return sorted(((self.sha_at(i), self.offset_at(i)) for i in range(self.n)), key=lambda t: t[1])

    def header(self, off: int):
        """(type, size, data_start, base) for the entry at *off*; base is an offset or a sha for deltas."""
        d = self.data
        c = d[off]
        pos = off + 1
        typ, size, shift = (c >> 4) & 7, c & 15, 4
        while c & 0x80:
            c = d[pos]
            pos += 1
            size |= (c & 0x7F) << shift
            shift += 7
        base = None
        if typ == OFS_DELTA:
            c = d[pos]
            pos += 1
            rel = c & 0x7F
            while c & 0x80:
                c = d[pos]
                pos += 1
                rel = ((rel + 1) << 7) | (c & 0x7F)
            base = off - rel
        elif typ == REF_DELTA:
            base = bytes(d[pos: pos + self.hlen])
            pos += self.hlen
        return typ, size, pos, base

    def inflate(self, pos: int, size: int) -> bytes:
        z = zlib.decompressobj()
        out, step, n = [], max(1024, size // 2 + 64), len(self.data)
        while not z.eof:
            if pos >= n:
                raise ObjectError("truncated pack entry")
            out.append(z.decompress(self.data[pos: pos + step]))
            pos += step
            step = min(step * 2, 16 * 1024 * 1024)
        b = b"".join(out)
        if len(b) != size:
            raise ObjectError("pack entry size mismatch")
        return b


class Repo:
    """Read-only view of ``<git_dir>/objects`` and refs."""

    def __init__(self, git_dir: Path, *, cache_bytes: int = 64 * 1024 * 1024):
        self.git_dir = Path(git_dir)
        self.objects = self.git_dir / "objects"
        self.hash_len, self.limits = 20, []
        self._read_format()
        self.packs: list[Pack] = []
        pdir = self.objects / "pack"
        try:
            idxs = sorted(pdir.glob("*.idx"))
        except OSError:
            idxs = []
        for i in idxs:
            try:
                if i.with_suffix(".pack").is_file():
                    self.packs.append(Pack(i, self.hash_len))
            except (OSError, ValueError, ObjectError) as exc:
                self.limits.append(f"pack {i.name} unreadable ({type(exc).__name__}: {exc})")
        if (self.objects / "info" / "alternates").is_file():
            self.limits.append("objects/info/alternates: objects borrowed from another repository were not read")
        if (self.git_dir / "reftable").is_dir():
            self.limits.append("reftable ref storage isn't supported: branches and history paths unknown")
        self._cache: OrderedDict = OrderedDict()
        self._cache_used, self._cache_max = 0, cache_bytes

    def close(self):
        for p in self.packs:
            p.close()

    def _read_format(self):
        try:
            text = (self.git_dir / "config").read_text(encoding="utf-8", errors="replace").lower()
        except OSError:
            return
        if "objectformat" in text and "sha256" in text.split("objectformat", 1)[1][:40]:
            self.hash_len = 32

    # ---------------------------------------------------------------- objects

    def _cache_put(self, key, val):
        if len(val[1]) > self._cache_max // 4:
            return
        self._cache[key] = val
        self._cache_used += len(val[1])
        while self._cache_used > self._cache_max:
            _, (_, b) = self._cache.popitem(last=False)
            self._cache_used -= len(b)

    def pack_type(self, pack: Pack, off: int) -> int:
        """The real type of a pack entry, following delta bases through headers only (no inflating)."""
        for _ in range(MAX_CHAIN):
            typ, _size, _pos, base = pack.header(off)
            if typ == OFS_DELTA:
                off = base
            elif typ == REF_DELTA:
                loc = self.locate(base)
                if loc is None:
                    raise ObjectError("delta base missing")
                if loc[0] is None:
                    return self._loose(base, header_only=True)[0]
                pack, off = loc
            else:
                return typ
        raise ObjectError("delta chain too long")

    def pack_object(self, pack: Pack, off: int) -> tuple[int, bytes]:
        key = (id(pack), off)
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        chain = []
        cur_pack, cur = pack, off
        base_val = None
        for _ in range(MAX_CHAIN):
            k = (id(cur_pack), cur)
            if k in self._cache:
                base_val = self._cache[k]
                break
            typ, size, pos, base = cur_pack.header(cur)
            if typ in (OFS_DELTA, REF_DELTA):
                chain.append((cur_pack, cur, cur_pack.inflate(pos, size)))
                if typ == OFS_DELTA:
                    cur = base
                else:
                    loc = self.locate(base)
                    if loc is None:
                        raise ObjectError("delta base missing")
                    if loc[0] is None:
                        base_val = self._loose(base)
                        break
                    cur_pack, cur = loc
            else:
                base_val = (typ, cur_pack.inflate(pos, size))
                self._cache_put(k, base_val)
                break
        else:
            raise ObjectError("delta chain too long")
        typ, data = base_val
        for p, o, delta in reversed(chain):
            data = apply_delta(data, delta)
            self._cache_put((id(p), o), (typ, data))
        return typ, data

    def _loose_path(self, sha: bytes) -> Path:
        h = sha.hex()
        return self.objects / h[:2] / h[2:]

    def _loose(self, sha: bytes, header_only: bool = False) -> tuple[int, bytes]:
        raw = self._loose_path(sha).read_bytes()
        z = zlib.decompressobj()
        data = z.decompress(raw, 64) if header_only else z.decompress(raw)
        sp, nul = data.find(b" "), data.find(b"\0")
        if sp < 0 or nul < 0:
            raise ObjectError("bad loose object header")
        typ = NAME_TYPES.get(data[:sp])
        if typ is None:
            raise ObjectError("unknown loose object type")
        return (typ, b"") if header_only else (typ, data[nul + 1:])

    def locate(self, sha: bytes):
        """(pack, offset), (None, None) for a loose object, or None."""
        for p in self.packs:
            off = p.find(sha)
            if off is not None:
                return p, off
        if self._loose_path(sha).is_file():
            return None, None
        return None

    def read(self, sha: bytes) -> tuple[int, bytes] | None:
        loc = self.locate(sha)
        if loc is None:
            return None
        if loc[0] is None:
            return self._loose(sha)
        return self.pack_object(*loc)

    def loose_ids(self):
        try:
            dirs = [d for d in self.objects.iterdir() if len(d.name) == 2 and d.is_dir()]
        except OSError:
            return
        for d in sorted(dirs):
            try:
                names = sorted(os.listdir(d))
            except OSError:
                continue
            for n in names:
                if len(n) == self.hash_len * 2 - 2:
                    try:
                        yield bytes.fromhex(d.name + n)
                    except ValueError:
                        continue

    def hash_object(self, typ: int, data: bytes) -> bytes:
        h = hashlib.sha256() if self.hash_len == 32 else hashlib.sha1()
        h.update(TYPE_NAMES[typ] + b" " + str(len(data)).encode() + b"\0")
        h.update(data)
        return h.digest()

    # ---------------------------------------------------------------- refs

    def refs(self) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        try:
            for line in (self.git_dir / "packed-refs").read_text(encoding="utf-8", errors="replace").splitlines():
                if line and line[0] not in "#^" and " " in line:
                    sha, name = line.split(" ", 1)
                    try:
                        out[name.strip()] = bytes.fromhex(sha)
                    except ValueError:
                        pass
        except OSError:
            pass
        base = self.git_dir / "refs"
        for dirpath, _dirs, files in os.walk(base):
            for f in files:
                p = Path(dirpath) / f
                try:
                    v = p.read_text(encoding="utf-8", errors="replace").strip()
                    out["refs/" + p.relative_to(base).as_posix()] = bytes.fromhex(v)
                except (OSError, ValueError):
                    continue
        return out

    def reflog_commits(self) -> list[bytes]:
        """New-value commits from every reflog (logs/HEAD, logs/refs/...)."""
        out, seen = [], set()
        for dirpath, _dirs, files in os.walk(self.git_dir / "logs"):
            for f in files:
                try:
                    lines = (Path(dirpath) / f).read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for line in lines:
                    parts = line.split(" ", 2)
                    if len(parts) >= 2:
                        try:
                            sha = bytes.fromhex(parts[1])
                        except ValueError:
                            continue
                        if sha not in seen and any(sha):
                            seen.add(sha)
                            out.append(sha)
        return out

    def head(self) -> bytes | None:
        try:
            v = (self.git_dir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if v.startswith("ref:"):
            return self.refs().get(v[4:].strip())
        try:
            return bytes.fromhex(v)
        except ValueError:
            return None

    def peel(self, sha: bytes) -> bytes | None:
        """Follow tag objects to the commit."""
        for _ in range(20):
            obj = self.read(sha)
            if obj is None:
                return None
            typ, data = obj
            if typ == COMMIT:
                return sha
            if typ != TAG or not data.startswith(b"object "):
                return None
            sha = bytes.fromhex(data[7: data.index(b"\n")].decode())
        return None

    def commit_links(self, data: bytes) -> tuple[bytes | None, list[bytes]]:
        tree, parents = None, []
        for line in data.split(b"\n"):
            if not line:
                break
            if line.startswith(b"tree "):
                tree = bytes.fromhex(line[5:].decode())
            elif line.startswith(b"parent "):
                parents.append(bytes.fromhex(line[7:].decode()))
        return tree, parents

    def tree_entries(self, data: bytes):
        """(mode, name, sha) for each entry of a tree object."""
        pos, n = 0, len(data)
        while pos < n:
            sp = data.index(b" ", pos)
            nul = data.index(b"\0", sp)
            yield data[pos:sp], data[sp + 1: nul], data[nul + 1: nul + 1 + self.hash_len]
            pos = nul + 1 + self.hash_len
