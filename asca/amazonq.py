"""Amazon Q's downloaded language-server runtime, matched against AWS bulletin 2026-206 (``ide.amazonq-runtime-vulnerable``).

Amazon Q Developer's IDE plugins don't contain the agent: they download "Language Servers for AWS"
(``@aws/lsp-codewhisperer``) separately and run that. AWS bulletin 2026-206 (1 Dec 2026) lists five CVEs in it, two of
which let a changed MCP server configuration run without a new consent prompt, and it says the plugin version "alone
does not show which version of Language Servers for AWS is in use". asca reads the runtime version from disk instead:

- Download location, from the extensions' own code: ``<cache>/aws/toolkits/language-servers/AmazonQ/<version>/``
  (VS Code: ``lspResolver.ts`` ``defaultDir()``; the runtime is ``servers/aws-lsp-codewhisperer.js``) and
  ``…/AmazonQ-JetBrains-temp/<version>/`` (JetBrains ``ArtifactHelper.kt``; the file sits at the top level).
  ``<cache>`` is ``~/Library/Caches`` on macOS, ``%LOCALAPPDATA%`` on Windows and ``~/.cache`` on Linux
  (``fs.getCacheDir()`` / ``LspUtils.kt``; neither honours XDG_CACHE_HOME). ``~/.cache`` is also checked on macOS,
  for VS Code Remote servers.
- Version: the runtime file embeds its own ``version.json`` as ``{"agenticChat":"X.Y.Z"}``; asca streams the file to
  find it (it sits mid-file in a 6-16 MB bundle) and falls back to the folder name, which is what the extension uses.
  A mismatch is reported. Nothing is run.
- The extension keeps the two newest versions and starts the newest; if that fails it runs a copy bundled with the
  VS Code extension (``resources/language-server/servers/aws-lsp-codewhisperer.js``), checked too.

Finding: HIGH when the newest downloaded runtime for an IDE is before 1.81.0 (every version before it is affected by
at least CVE-2026-137933, command injection through the code-review tool, rated high), listing which of the five
CVEs apply; MEDIUM when only the bundled fallback copy of an installed extension is affected.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from .model import Finding, Severity

RULE = "ide.amazonq-runtime-vulnerable"
BULLETIN = "https://aws.amazon.com/security/security-bulletins/2026-206-aws/"
FIXED = (1, 81, 0)
CHUNK = 1 << 20
MAX_READ = 64 << 20                 # the runtime bundle is 6-16 MB; stop well after that
_EMBED = re.compile(rb'\{"agenticChat":"(\d+\.\d+\.\d+)"\}')
_VER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

# (CVE, short name, first affected or None, fixed, CVSS 3.1 severity from the CVE record)
CVES = [
    ("CVE-2026-137931", "MCP consent fingerprint misses env vars/headers (registry mode)", (1, 65, 0), (1, 78, 0), "high"),
    ("CVE-2026-137932", "MCP consent accepts the fingerprint or the workspace instead of both", (1, 65, 0), (1, 71, 0),
     "high"),
    ("CVE-2026-137933", "code-review tool passes file paths to a shell (command injection)", None, (1, 81, 0), "high"),
    ("CVE-2026-137934", "shell tool's workspace check doesn't resolve symlinks (reads outside)", None, (1, 81, 0),
     "medium"),
    ("CVE-2026-137935", "dangling symlink lets file tools write outside the workspace", (1, 69, 0), (1, 74, 0), "high"),
]
# product folder -> (label, path of the runtime inside a version folder)
PRODUCTS = {"AmazonQ": ("VS Code", ("servers", "aws-lsp-codewhisperer.js")),
            "AmazonQ-JetBrains-temp": ("JetBrains", ("aws-lsp-codewhisperer.js",))}
EXT_PREFIX = "amazonwebservices.amazon-q-vscode-"
BUNDLED = ("resources", "language-server", "servers", "aws-lsp-codewhisperer.js")


def parse(v: str) -> tuple[int, int, int] | None:
    m = _VER.match(v or "")
    return tuple(int(x) for x in m.groups()) if m else None  # type: ignore[return-value]


def vstr(v: tuple) -> str:
    return ".".join(map(str, v))


def affected(v: tuple) -> list[tuple]:
    return [c for c in CVES if (c[2] is None or v >= c[2]) and v < c[3]]


def cache_roots(home: Path, platform: str | None = None, env=None) -> list[Path]:
    platform = platform or sys.platform
    env = os.environ if env is None else env
    roots = []
    if platform == "darwin":
        roots.append(home / "Library" / "Caches")
    elif platform.startswith("win"):
        if env.get("LOCALAPPDATA"):
            roots.append(Path(env["LOCALAPPDATA"]))
    if not platform.startswith("win"):
        roots.append(home / ".cache")
    out = []
    for r in roots:
        if r not in out:
            out.append(r)
    return out


def embedded_version(path: Path) -> tuple[int, int, int] | None:
    """{"agenticChat":"X.Y.Z"} from the runtime file, streamed (it sits mid-file). None if absent or unreadable."""
    try:
        with open(path, "rb") as fh:
            tail, read = b"", 0
            while read < MAX_READ:
                chunk = fh.read(CHUNK)
                if not chunk:
                    return None
                read += len(chunk)
                m = _EMBED.search(tail + chunk)
                if m:
                    return parse(m.group(1).decode())
                tail = chunk[-40:]                         # the marker is < 40 bytes: catch it across chunks
    except OSError:
        return None
    return None


def runtimes(home: Path, platform: str | None = None, env=None) -> list[dict]:
    """[{ide, folder, version, source, path, folder_version}] for every downloaded runtime version folder."""
    out = []
    for root in cache_roots(home, platform, env):
        base = root / "aws" / "toolkits" / "language-servers"
        for prod, (label, rel) in PRODUCTS.items():
            try:
                dirs = sorted(d for d in (base / prod).iterdir() if d.is_dir() and not d.is_symlink())
            except OSError:
                continue
            for d in dirs:
                fv = parse(d.name)
                if fv is None:
                    continue
                f = d.joinpath(*rel)
                ev = embedded_version(f) if f.is_file() else None
                out.append({"ide": label, "folder": str(base / prod), "path": str(d), "folder_version": fv,
                            "version": ev or fv, "source": "embedded" if ev else "folder name",
                            "runtime_file": f.is_file()})
    return out


def bundled(home: Path, dirs=None) -> list[dict]:
    """Fallback runtime copies inside installed (current) Amazon Q VS Code extensions."""
    from .ideext import _current
    from .inventory.collect import IDE_DIRS
    out = []
    for editor, rel in (dirs if dirs is not None else IDE_DIRS):
        root = rel if isinstance(rel, Path) and rel.is_absolute() else home / rel
        try:
            entries = sorted(d for d in root.iterdir() if d.name.lower().startswith(EXT_PREFIX) and d.is_dir())
        except OSError:
            continue
        current = _current(root)
        for d in entries:
            if current is not None and d.name not in current:
                continue
            f = d.joinpath(*BUNDLED)
            v = embedded_version(f) if f.is_file() else None
            if v:
                out.append({"editor": editor, "extension": d.name[len(EXT_PREFIX):], "version": v, "path": str(f)})
    return out


def _cve_text(v: tuple) -> str:
    return "; ".join(f"{c[0]} ({c[4]}): {c[1]}, fixed in {vstr(c[3])}" for c in affected(v))


def audit(home: Path, stats: dict | None = None, *, platform: str | None = None, env=None, dirs=None) -> list[Finding]:
    stats = stats if stats is not None else {}
    found = runtimes(home, platform, env)
    stats["amazonq_runtimes"] = len(found)
    out: list[Finding] = []
    by_folder: dict[str, list[dict]] = {}
    for r in found:
        by_folder.setdefault(r["folder"], []).append(r)
    for folder, rs in sorted(by_folder.items()):
        newest = max(rs, key=lambda r: r["version"])
        v = newest["version"]
        if v >= FIXED:
            continue
        others = sorted({vstr(r["version"]) for r in rs if r is not newest})
        mismatch = (f" The folder is named {vstr(newest['folder_version'])} but the runtime inside says {vstr(v)}; "
                    f"asca used the runtime's own version." if newest["folder_version"] != v else "")
        older_note = f" Other cached versions: {', '.join(others)}." if others else ""
        out.append(Finding(
            rule=RULE, category="agent-config", severity=Severity.HIGH,
            title=f"Amazon Q language-server runtime {vstr(v)} ({newest['ide']}) is affected by "
                  f"{len(affected(v))} CVE(s) from AWS bulletin 2026-206",
            location=newest["path"], subject=f"amazonq-runtime:{newest['ide']}:{vstr(v)}",
            detail=(f"The newest Amazon Q runtime downloaded for {newest['ide']} is {vstr(v)} (from the "
                    f"{newest['source']}). Affected by: {_cve_text(v)}. The plugin version doesn't show this "
                    f"(AWS).{mismatch}{older_note}"
                    + (" Versions before 1.65.0 predate the follow-up fixes; also see bulletin 2026-047 "
                       "(CVE-2026-12957, CVE-2026-12958)." if v < (1, 65, 0) else "")
                    + f" Source: {BULLETIN}"),
            remediation=("Update the Amazon Q plugin and restart the IDE with network access, so it downloads the "
                         "latest runtime (1.81.0 or later); then run asca again. If it stays old, check for a pinned "
                         "runtime (VS Code setting aws.dev.amazonqLsp, env var __AMAZONQLSP_PATH) or blocked access to "
                         "aws-toolkit-language-servers.amazonaws.com. Until then, review MCP servers in "
                         "~/.aws/amazonq and .amazonq/ for changes you didn't make, and don't open untrusted "
                         "workspaces with Amazon Q enabled.")))
    for b in bundled(home, dirs):
        v = b["version"]
        if v >= FIXED:
            continue
        out.append(Finding(
            rule=RULE, category="agent-config", severity=Severity.MEDIUM,
            title=f"Amazon Q extension {b['extension']} ({b['editor']}) bundles fallback runtime {vstr(v)}, affected "
                  f"by AWS bulletin 2026-206",
            location=b["path"], subject=f"amazonq-bundled:{b['editor']}:{b['extension']}",
            detail=(f"This copy runs when the downloaded runtime fails to start (or none was downloaded): "
                    f"{_cve_text(v)}. Source: {BULLETIN}"),
            remediation="Update the Amazon Q extension; current versions bundle a fixed runtime."))
    return out
