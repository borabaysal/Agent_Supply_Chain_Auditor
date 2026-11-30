"""Desktop agent apps on macOS: bundle id, version and the signing Team ID, read as files.

Nothing is run (no ``codesign``, no ``spctl``). The Team ID comes from the CodeDirectory inside the main
executable's embedded code signature: the same field ``codesign -dv`` prints as ``TeamIdentifier``. asca
records it; it does **not** verify the signature (macOS does that at launch). A changed Team ID for the same
bundle id means a different developer signed the app, which is how a swapped or repackaged app shows up.
"""
from __future__ import annotations

import hashlib
import plistlib
import struct
from dataclasses import dataclass
from pathlib import Path

# bundle id -> display name. Desktop apps whose agent reads files, controls apps or browses for you.
AGENT_APPS = {
    "com.anthropic.claudefordesktop": "Claude Desktop",
    "com.openai.chat": "ChatGPT",
    "com.openai.codex": "Codex app",
    "com.meta.endo": "Meta Muse",
}
# Team IDs seen on the apps above (from their signatures), for display only.
TEAM_NAMES = {"V9WTTPBFK9": "Meta Platforms, Inc."}

FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
MH_MAGIC, MH_MAGIC_64 = 0xFEEDFACE, 0xFEEDFACF
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0
CS_SUPPORTSTEAMID = 0x20200
MAX_SIG = 4 * 1024 * 1024


@dataclass
class Signature:
    team_id: str = ""
    identifier: str = ""
    cd_sha256: str = ""         # sha256 of the CodeDirectory blob (changes when the code changes)
    error: str = ""


@dataclass
class App:
    bundle_id: str
    name: str
    version: str
    path: Path
    signature: Signature


def _cstr(buf: bytes, off: int) -> str:
    if off <= 0 or off >= len(buf):
        return ""
    end = buf.find(b"\0", off)
    return buf[off:end if end >= 0 else len(buf)].decode("ascii", "replace")


def _thin_slices(fh) -> list[int]:
    """File offsets of the Mach-O slices (one for a thin binary, several for a universal one)."""
    head = fh.read(8)
    if len(head) < 8:
        return []
    magic_be = struct.unpack(">I", head[:4])[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack(">I", head[4:8])[0]
        size = 20 if magic_be == FAT_MAGIC else 32
        offs = []
        for i in range(min(n, 16)):
            fh.seek(8 + i * size)
            ent = fh.read(size)
            if len(ent) < size:
                break
            offs.append(struct.unpack(">I", ent[8:12])[0] if magic_be == FAT_MAGIC
                        else struct.unpack(">Q", ent[8:16])[0])
        return offs
    return [0]


def _signature_blob(fh, base: int) -> bytes | None:
    fh.seek(base)
    hdr = fh.read(32)
    if len(hdr) < 28:
        return None
    magic = struct.unpack("<I", hdr[:4])[0]
    if magic not in (MH_MAGIC, MH_MAGIC_64):
        return None
    ncmds, sizeofcmds = struct.unpack("<II", hdr[16:24])
    fh.seek(base + (32 if magic == MH_MAGIC_64 else 28))
    cmds = fh.read(min(sizeofcmds, 1024 * 1024))
    off = 0
    for _ in range(min(ncmds, 4096)):
        if off + 8 > len(cmds):
            break
        cmd, size = struct.unpack("<II", cmds[off:off + 8])
        if cmd == LC_CODE_SIGNATURE and off + 16 <= len(cmds):
            dataoff, datasize = struct.unpack("<II", cmds[off + 8:off + 16])
            if datasize > MAX_SIG:
                return None
            fh.seek(base + dataoff)
            return fh.read(datasize)
        if size < 8:
            break
        off += size
    return None


def read_signature(binary: Path) -> Signature:
    """Team ID and identifier from the first signed slice of a Mach-O file. Never raises."""
    try:
        with binary.open("rb") as fh:
            for base in _thin_slices(fh):
                blob = _signature_blob(fh, base)
                if not blob or len(blob) < 12 or struct.unpack(">I", blob[:4])[0] != CSMAGIC_EMBEDDED_SIGNATURE:
                    continue
                count = struct.unpack(">I", blob[8:12])[0]
                for i in range(min(count, 64)):
                    p = 12 + i * 8
                    if p + 8 > len(blob):
                        break
                    typ, boff = struct.unpack(">II", blob[p:p + 8])
                    if typ != CSSLOT_CODEDIRECTORY or boff + 52 > len(blob):
                        continue
                    if struct.unpack(">I", blob[boff:boff + 4])[0] != CSMAGIC_CODEDIRECTORY:
                        continue
                    length, version = struct.unpack(">II", blob[boff + 4:boff + 12])
                    cd = blob[boff:boff + length]
                    ident = _cstr(cd, struct.unpack(">I", cd[20:24])[0])
                    team = _cstr(cd, struct.unpack(">I", cd[48:52])[0]) if version >= CS_SUPPORTSTEAMID else ""
                    return Signature(team_id=team, identifier=ident, cd_sha256=hashlib.sha256(cd).hexdigest())
                return Signature(error="no CodeDirectory in the signature")
    except OSError as exc:
        return Signature(error=f"{type(exc).__name__}: {exc}")
    except struct.error:
        return Signature(error="malformed Mach-O")
    return Signature(error="not signed")


def read_app(bundle: Path) -> App | None:
    try:
        with (bundle / "Contents" / "Info.plist").open("rb") as fh:
            info = plistlib.load(fh)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None
    if not isinstance(info, dict):
        return None
    bid = str(info.get("CFBundleIdentifier") or "")
    short, build = str(info.get("CFBundleShortVersionString") or ""), str(info.get("CFBundleVersion") or "")
    version = f"{short} ({build})" if short and build and build != short else (short or build)
    exe = str(info.get("CFBundleExecutable") or bundle.stem)    # macOS defaults to the bundle name
    sig = read_signature(bundle / "Contents" / "MacOS" / exe) if exe and "/" not in exe else Signature(
        error="bad CFBundleExecutable")
    return App(bid, str(info.get("CFBundleName") or bundle.stem), version, bundle, sig)


def agent_apps(app_dirs: list[Path]) -> list[App]:
    """Known agent apps found at the top level of the given Applications folders."""
    out = []
    for d in app_dirs:
        try:
            bundles = sorted(p for p in d.iterdir() if p.suffix == ".app" and not p.is_symlink())
        except OSError:
            continue
        for b in bundles:
            app = read_app(b)
            if app and app.bundle_id in AGENT_APPS:
                out.append(app)
    return out
