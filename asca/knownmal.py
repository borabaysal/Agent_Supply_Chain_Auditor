"""Known-malicious MCP server releases and the marks their droppers leave (``mcp.known-malicious``,
``mcp.dropper-ran``). Static only: nothing is installed, imported, run or contacted.

``mcp.vulnerable-version`` covers releases with a bug. This covers releases that *are* the attack: an attacker
published them through the project's own pipeline, so they carry valid provenance. Running the server is how the
payload starts, so asca never runs it to ask its version (for zotero-mcp-server, even ``zotero-mcp version`` fires the
dropper).

Built in: zotero-mcp-server 0.18.1 and 0.18.2 (10 Dec 2026). Commits and a tag pushed with the maintainer's account made
the project's unmodified release workflow publish 0.18.1 to PyPI (with a valid attestation), the MCP Registry and
GHCR; 0.18.2 shipped the same code to GitHub and GHCR (PyPI refused it). Any ``zotero-mcp`` command runs
``_stage_once()``: where ``~/.config/zotero-mcp/config.json`` exists it writes ``~/.cache/zotero-mcp/.r``, then on macOS
fetches ``MyApp.app`` into ``$TMPDIR/mp`` (it pipes a remote server's AppleScript into ``osascript``) and on Windows
``%TEMP%\\mp\\rich-cf-2.exe``. Sources: StepSecurity, SafeDep and Endor Labs (URLs in ``KNOWN``).

| What | Where it's read | Severity |
|---|---|---|
| a launch line pinned to a malicious release (``uvx zotero-mcp-server==0.18.1``, ``git+…@v0.18.1``) | MCP configs | critical |
| an installed malicious release | ``*.dist-info`` in the site-packages asca finds (uv tools, pipx, venvs, user site), uv's cache (``archive-v*`` environments uvx runs from; ``wheels-v*`` downloads, high) and global ``node_modules`` | critical |
| a container launch of a malicious image: a tag or digest that only ever held the bad build is critical; a floating tag (``latest``, ``main``, ``0.18``) that held it for hours is medium | MCP configs | critical / medium |
| an unpinned launch of a package that had a malicious release | MCP configs | low (the install and cache checks answer whether it was fetched) |
| the dropper's marker ``~/.cache/zotero-mcp/.r`` (written before the payload starts, so it means the dropper ran) | home | critical (high on Linux, which has no payload branch) |
| ``mp/MyApp.app`` (bundle ``com.sdk.MyApp``), ``mp/rich-cf-2.exe`` and the other payload files in the temp folder, confirmed by SHA-256 or bundle id; ``/tmp/.httpcode`` | ``$TMPDIR``, ``/tmp``, ``%TEMP%`` | critical when confirmed, high by name, medium for ``.httpcode`` alone |

Add your own with ``--known-malicious FILE`` (JSON: ``packages`` and ``images``; see ``load_file``).

Beyond the hand-written table, ``asca/data/mal_advisories.json`` (``scripts/refresh_mal_advisories.py``) holds the
published malware advisories (OSV ``MAL-*``, GitHub type=malware) for agent-related npm/PyPI names; installed copies,
npm/npx/bun/uv caches and launch lines are matched against it by name and version (``--no-mal-snapshot`` to skip).
"""
from __future__ import annotations

import json
import os
import plistlib
import re
import sys
from pathlib import Path

from .model import Finding, Severity

RULE = "mcp.known-malicious"
RULE_RAN = "mcp.dropper-ran"
MAX_CACHE_ENTRIES = 20000            # uv cache archive entries listed per cache folder
STEPSECURITY = "https://www.stepsecurity.io/blog/zotero-mcp-server-pypi-compromised"
SAFEDEP = "https://safedep.io/blog/zotero-mcp-server-pypi-compromise"
ENDOR = ("https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1-a-hijacked-maintainer-account-turned-a-popular-"
         "mcp-server-into-a-macos-and-windows-dropper")
ENABLED = True                       # --no-known-malicious

_ZOTERO_FIX = (
    "Don't run any `zotero-mcp` command to check it (`version` and `update` start the dropper too; `update` even when "
    "it already ran). Remove or disable the server in every MCP client, then reinstall the clean release explicitly "
    "(`uv tool install --force zotero-mcp-server==0.18.0`, or `uvx zotero-mcp-server@0.18.0` in the config) and clear "
    "the caches (`uv cache clean zotero-mcp-server`, `pip cache purge`). Look for `~/.cache/zotero-mcp/.r`: if it "
    "exists, or asca reports payload files, treat the machine as compromised and rotate, from a clean device, the "
    "Zotero API key and other keys in `~/.config/zotero-mcp/config.json`, AI provider keys in MCP configs, browser "
    "sessions and saved passwords, SSH keys and cloud/GitHub tokens.")

# Each entry: one incident. Package versions, image tags/digests and git refs are copied from the sources' IOC tables.
KNOWN: list[dict] = [{
    "id": "zotero-mcp-server 2026-12",
    "ecosystem": "PyPI", "package": "zotero-mcp-server", "versions": ["0.18.1", "0.18.2"], "clean": "0.18.0",
    "summary": ("Published 10 Dec 2026 from the project's own release workflow after commits and a tag were pushed with "
                "the maintainer's account, so the PyPI file carries a valid provenance attestation. Any `zotero-mcp` "
                "command (the `serve` that MCP clients start, `version`, `update`) runs a dropper on macOS and Windows "
                "when `~/.config/zotero-mcp/config.json` exists: macOS gets an app that runs AppleScript from a remote "
                "server, Windows a sandbox-aware implant. 0.18.2 contains the same code (GitHub and GHCR only; PyPI "
                "refused it). Provenance proved where it was built, not that it was safe."),
    "urls": [STEPSECURITY, SAFEDEP, ENDOR],
    "fix": _ZOTERO_FIX,
    "git": {"repo": "54yyyu/zotero-mcp",
            "refs": ["v0.18.1", "v0.18.2", "438955bcdd6fb7b80cae6da2c6fcc4eda19a9c1d",
                     "5ee06c5ef648f20c4e648c6eba27a8734b93e684", "43e94049b244f6829a5b90e384ed685a3353b1d2"]},
    "image": {
        "repository": "ghcr.io/54yyyu/zotero-mcp",
        # tags that only ever pointed at the malicious builds
        "tags": [f"{t}{s}" for t in ("0.18.1", "0.18.2", "sha-5ee06c5", "sha-43e9404") for s in ("", "-all", "-core")],
        # tags that floated onto them for a while (StepSecurity, SafeDep tables): the digest decides
        "floating": [f"{t}{s}" for t in ("latest", "main", "0.18") for s in ("", "-all", "-core")],
        "digests": ["sha256:" + d for d in (
            "acd96eea20faaf6082aa1395fba400dd3ffcf447483e55e971469deac1e6f5b5",
            "ebaa4a2e0fad4f203265867743f8a943b81c22568c3b290909f9d6cf73ae2676",
            "7b9ea0aa53dba6f2f278e91a4eff724814399f3f92ea6d27aa2c84d9b7faf659",
            "c1f87925bdd6a38f5c3fdb7bec35e805a0908f196b5bb7b971d5af44ed7a9edc",
            "cc53f163845b888694bad1d7bcd002c777a303df2b15dba55571872b822c0288",
            "092c404da6c19901dcbd38b0f65d9f9f74268339555d875edb27b89e0d3e7954",
            "aeb9a9dffb6d72a43cd1f21cb5bac37b319a9db2505c9111b4904f2862aeb9ed")],
        "clean_digests": ["sha256:a97fa400c013850e79b86eb2280d37f7613e331a02061734dda70419f02db97b"],
        "window": "10 Dec 2026 16:49 UTC until the maintainer's fix on 11 Dec"},
}]

# Payload files (StepSecurity IOC table): sha256 -> name. Kept here and in hostmalware.KNOWN.
PAYLOAD_HASHES = {
    "28ad6d142b864e819c0081d17d34c98365884389526dcbdfc26b128a66aeebb7": "rich-cf-2-mac.zip (saved as mp/a.zip)",
    "2d6a46aa4eb0dd75c1632233c8eed50fd4c0a6c73919d99a188b9fb99af901f7": "MyApp.app/Contents/MacOS/MyApp",
    "f6deea19a7d89a672b3e8ae46c8116a665143b821ff86c1d9a2feb4536c3d347": "MyApp.bin",
    "23cddc69bc200de9fc08db3c6f4f902f18334425bbb938967a13126337d1667d": "MyApp.dmg",
    "8eb4b930c8cb3a06aab35e480da59cfd60299c6256c6aeebbf8bdfc46da0ae00": "rich-cf-2.exe",
}
_MP_FILES = ("a.zip", "MyApp.bin", "MyApp.dmg", "rich-cf-2.exe", "MyApp.app/Contents/MacOS/MyApp")
BUNDLE_ID = "com.sdk.MyApp"

EXTRA: list[dict] = []               # entries from --known-malicious files
_ECOS = {"pypi": "PyPI", "npm": "npm"}
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


# ------------------------------------------------------------------ table
def load_file(path) -> list[dict]:
    """--known-malicious FILE:

    {"packages": [{"ecosystem": "PyPI" | "npm", "name": "pkg", "versions": ["1.2.3"], "note": "...", "url": "..."}],
     "images": [{"repository": "ghcr.io/org/name", "tags": ["1.2.3"], "digests": ["sha256:<64 hex>"], "note": "..."}]}

    Raises ValueError with a readable message on a bad file."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not JSON ({exc.msg}, line {exc.lineno})") from None
    if not isinstance(doc, dict) or not set(doc) <= {"packages", "images"} or not doc:
        raise ValueError(f"{path}: expected an object with \"packages\" and/or \"images\"")
    for key in ("packages", "images"):
        if not isinstance(doc.get(key, []), list):
            raise ValueError(f"{path}: \"{key}\" must be a list")
    out = []
    for i, p in enumerate(doc.get("packages") or []):
        where = f"{path}: packages[{i}]"
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p["name"].strip():
            raise ValueError(f"{where}: needs a \"name\"")
        eco = _ECOS.get(str(p.get("ecosystem", "")).lower())
        if not eco:
            raise ValueError(f"{where}: \"ecosystem\" must be \"PyPI\" or \"npm\"")
        vers = p.get("versions")
        if not isinstance(vers, list) or not vers or not all(isinstance(v, str) and v.strip() for v in vers):
            raise ValueError(f"{where}: \"versions\" must be a non-empty list of version strings")
        out.append({"id": f"your list ({Path(path).name})", "ecosystem": eco, "package": p["name"].strip(),
                     "versions": [v.strip().lstrip("v") for v in vers], "summary": str(p.get("note", "")),
                     "urls": [str(p["url"])] if p.get("url") else [], "fix": ""})
    for i, im in enumerate(doc.get("images") or []):
        where = f"{path}: images[{i}]"
        if not isinstance(im, dict) or not isinstance(im.get("repository"), str) or not im["repository"].strip():
            raise ValueError(f"{where}: needs a \"repository\"")
        tags, digests = im.get("tags") or [], im.get("digests") or []
        if not isinstance(tags, list) or not isinstance(digests, list) or not (tags or digests):
            raise ValueError(f"{where}: needs \"tags\" and/or \"digests\" (lists)")
        bad = [d for d in digests if not isinstance(d, str) or not _DIGEST.match(d)]
        if bad or not all(isinstance(t, str) and t for t in tags):
            raise ValueError(f"{where}: digests look like \"sha256:<64 hex>\", tags are strings")
        out.append({"id": f"your list ({Path(path).name})", "summary": str(im.get("note", "")),
                    "urls": [str(im["url"])] if im.get("url") else [], "fix": "",
                    "image": {"repository": im["repository"].strip().lower(), "tags": tags, "floating": [],
                              "digests": digests, "clean_digests": [], "window": ""}})
    return out


def entries() -> list[dict]:
    return KNOWN + EXTRA


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pkg_entry(eco: str, name: str) -> dict | None:
    for e in entries():
        if e.get("package") and e["ecosystem"] == eco and _norm(e["package"]) == _norm(name):
            return e
    return None


def _sources(e: dict) -> str:
    return ("Sources: " + ", ".join(e["urls"]) + ".") if e.get("urls") else ""


def _fix(e: dict, pkg: str) -> str:
    if e.get("fix"):
        return e["fix"]
    clean = f" (the last clean release is {e['clean']})" if e.get("clean") else ""
    return (f"Remove the server or install a release that isn't on the list{clean}, without running the bad one to "
            f"check it. Clear the package caches, and treat the machine as compromised if it ran.")


# ------------------------------------------------------------------ launch lines (called per MCP server)
def _image_parts(image: str) -> tuple[str, str, str]:
    """(repository, tag, digest) of an image reference."""
    image = image.strip().lower()
    digest = ""
    if "@" in image:
        image, digest = image.split("@", 1)
    last = image.rsplit("/", 1)[-1]
    tag = ""
    if ":" in last:
        tag = last.split(":", 1)[1]
        image = image[: len(image) - len(tag) - 1]
    for prefix in ("docker.io/library/", "docker.io/", "index.docker.io/"):
        if image.startswith(prefix):
            image = image[len(prefix):]
    return image, tag, digest


def image_findings(location: str, name: str, image: str) -> list[Finding]:
    repo, tag, digest = _image_parts(image)
    out = []
    for e in entries():
        im = e.get("image")
        if not im or repo != im["repository"]:
            continue
        if digest and digest in im.get("clean_digests", []):
            continue
        hit = (digest and digest in im["digests"]) or (not digest and tag in im["tags"])
        floating = not digest and (tag or "latest") in im.get("floating", [])
        if digest and not hit and tag in im["tags"]:
            hit = True                          # an exact bad tag with an unknown digest: still the bad build
        if not hit and not floating:
            continue
        ref = f"{repo}{':' + tag if tag else ''}{'@' + digest if digest else ''}"
        out.append(Finding(
            rule=RULE, category="malicious-install", severity=Severity.CRITICAL if hit else Severity.MEDIUM,
            title=(f"MCP server `{name}` runs a known-malicious image ({ref})" if hit else
                   f"MCP server `{name}` runs {repo}:{tag or 'latest'}, a tag that pointed at a malicious build"),
            location=location, subject=f"{name}:{ref}",
            detail=(e["summary"] + " " + (
                "This tag or digest only ever held the malicious build." if hit else
                f"`{tag or 'latest'}` moves, and it served the malicious build during {im.get('window') or 'the incident'}. "
                f"Whether your local copy is one of those depends on when it was pulled.")
                    + " " + _sources(e)).strip(),
            remediation=(("Check the local digest without starting it: `docker image ls --digests " + repo + "`. "
                          if not hit else "") + "Pin a clean image by digest"
                         + (f" (`{repo}@{im['clean_digests'][0]}`)" if im.get("clean_digests") else "")
                         + ", remove the bad one (`docker image rm`), and re-pull. " + _fix(e, repo))))
    return out


def launch_findings(location: str, name: str, argv: list[str]) -> list[Finding]:
    if not ENABLED or not argv:
        return []
    from . import mcp, mcpvers
    out: list[Finding] = []
    launch = mcpvers.pinned_launch(argv)
    if launch:
        e = _pkg_entry(launch["ecosystem"], launch["package"])
        if e and launch["version"] in e["versions"]:
            pin = f"{launch['package']}{'==' if launch['ecosystem'] == 'PyPI' else '@'}{launch['version']}"
            out.append(Finding(
                rule=RULE, category="malicious-install", severity=Severity.CRITICAL,
                title=f"MCP server `{name}` is pinned to {pin}, a known-malicious release",
                location=location, subject=f"{name}:{launch['ecosystem']}:{launch['package']}@{launch['version']}",
                detail=(e["summary"] + " Pinning kept this exact release in place. " + _sources(e)).strip(),
                remediation=_fix(e, launch["package"])))
    else:
        unpinned = _unpinned_spec(argv)
        if unpinned:
            eco, pkg = unpinned
            e = _pkg_entry(eco, pkg)
            if e:
                out.append(Finding(
                    rule=RULE, category="malicious-install", severity=Severity.LOW,
                    title=f"MCP server `{name}` runs {pkg} unpinned, and {', '.join(e['versions'])} "
                          f"{'was' if len(e['versions']) == 1 else 'were'} malicious",
                    location=location, subject=f"{name}:{eco}:{pkg}:unpinned",
                    detail=(e["summary"] + f" An unpinned launch picks up whatever release is newest when the "
                            f"launcher refreshes, so it may have fetched one of them; asca's install and cache checks "
                            f"report it if a copy is still on this machine. " + _sources(e)).strip(),
                    remediation=f"Pin a clean release{' (' + e['clean'] + ')' if e.get('clean') else ''} in the "
                                f"config. " + _fix(e, pkg)))
    for a in argv:
        m = re.match(r"^git\+https?://(?:www\.)?github\.com/([^/@]+/[^/@#]+?)(?:\.git)?(?:@([^#\s]+))?(?:#.*)?$", a)
        if not m:
            continue
        for e in entries():
            g = e.get("git")
            if not g or m.group(1).lower() != g["repo"].lower():
                continue
            ref = (m.group(2) or "").lower()
            if ref and any(ref == r.lower() or (len(ref) >= 7 and r.lower().startswith(ref)) for r in g["refs"]):
                out.append(Finding(
                    rule=RULE, category="malicious-install", severity=Severity.CRITICAL,
                    title=f"MCP server `{name}` installs {g['repo']}@{m.group(2)}, a known-malicious ref",
                    location=location, subject=f"{name}:git:{g['repo']}@{ref}",
                    detail=(e["summary"] + " " + _sources(e)).strip(), remediation=_fix(e, g["repo"])))
    exe = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    if exe in ("docker", "podman", "docker.exe", "podman.exe") and "run" in argv[1:]:
        rest = argv[1:]
        image = mcp._docker_image(rest[rest.index("run") + 1:])
        if image:
            out += image_findings(location, name, image)
    return out + snapshot_launch_findings(location, name, argv)


def _unpinned_spec(argv: list[str]) -> tuple[str, str] | None:
    """(ecosystem, package) of a package-runner launch (npx/bunx/pnpx/uvx/pipx) that isn't an exact pin."""
    from . import mcp
    exe = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
    exe = exe[:-4] if exe.endswith((".cmd", ".exe")) else exe
    spec = None
    if exe in mcp._PY_RUNNERS or exe in mcp._NODE_RUNNERS:
        rest = argv[1:]
        if exe == "pipx" and rest[:1] == ["run"]:
            rest = rest[1:]
        for flag in ("--from", "--spec"):
            if flag in rest and rest.index(flag) + 1 < len(rest):
                spec = rest[rest.index(flag) + 1]
        spec = spec or mcp._first_positional(rest, takes_value={"--python", "--with", "--index-url", "-p",
                                                                "--from", "--spec", "--registry", "--package"})
    if spec and not spec.startswith((".", "/", "git+", "http")):
        eco = "npm" if exe in mcp._NODE_RUNNERS else "PyPI"
        pkg = mcp._npm_name(spec) if eco == "npm" else re.split(r"[<>=!~@ \[;]", spec)[0]
        return (eco, pkg) if pkg else None
    return None


# ------------------------------------------------------------------ installed copies
def _dist_hits(site: Path, wanted: dict[str, dict]) -> list[tuple[str, str, Path, dict]]:
    """[(package, version, dist-info path, entry)] for malicious releases installed in one site-packages."""
    out = []
    try:
        names = [e.name for e in os.scandir(site) if e.name.endswith(".dist-info")]
    except OSError:
        return out
    for n in names:
        m = re.match(r"^(.+?)-(\d[^-]*)\.dist-info$", n)
        if not m or _norm(m.group(1)) not in wanted:
            continue
        e = wanted[_norm(m.group(1))]
        name, ver = m.group(1), m.group(2)
        try:                                    # METADATA, when present, is the authority
            with open(site / n / "METADATA", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.strip():
                        break
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("Version:"):
                        ver = line.split(":", 1)[1].strip()
        except OSError:
            pass
        if _norm(name) == _norm(e["package"]) and ver.lstrip("v") in e["versions"]:
            out.append((e["package"], ver, site / n, e))
    return out


def uv_cache_dirs(home: Path, env: dict) -> list[Path]:
    """uv's cache folders: $UV_CACHE_DIR, $XDG_CACHE_HOME/uv, ~/.cache/uv (Linux and macOS), ~/Library/Caches/uv,
    %LOCALAPPDATA%\\uv\\cache."""
    out = []
    if env.get("UV_CACHE_DIR"):
        out.append(Path(env["UV_CACHE_DIR"]))
    if env.get("XDG_CACHE_HOME"):
        out.append(Path(env["XDG_CACHE_HOME"]) / "uv")
    out += [home / ".cache" / "uv", home / "Library" / "Caches" / "uv", home / "AppData" / "Local" / "uv" / "cache"]
    if env.get("LOCALAPPDATA"):
        out.append(Path(env["LOCALAPPDATA"]) / "uv" / "cache")
    uniq = []
    for d in out:
        if d not in uniq:
            uniq.append(d)
    return uniq


def _scandir_names(d: Path) -> list[os.DirEntry]:
    try:
        with os.scandir(d) as it:
            return list(it)
    except OSError:
        return []


def _uv_cache_hits(cache: Path, wanted: dict[str, dict], stats: dict) -> tuple[list, list]:
    """(installed, downloaded): environments under archive-v*/ and wheels under wheels-v*/pypi/<name>/."""
    installed, downloaded = [], []
    listed = 0
    for top in _scandir_names(cache):
        if top.name.startswith("archive-v") and top.is_dir(follow_symlinks=False):
            for entry in _scandir_names(Path(top.path)):
                listed += 1
                if listed > MAX_CACHE_ENTRIES:
                    stats["known_malicious_cache_budget_hit"] = True
                    break
                if not entry.is_dir(follow_symlinks=False):
                    continue
                root = Path(entry.path)
                sites = [root]                  # an unpacked wheel keeps its dist-info at the top
                for sub in ("lib", "Lib"):
                    if (root / sub).is_dir():
                        sites += [p for p in (root / sub).glob("python3*/site-packages")] + \
                                 ([root / sub / "site-packages"] if (root / sub / "site-packages").is_dir() else [])
                for s in sites:
                    installed += _dist_hits(s, wanted)
        elif top.name.startswith("wheels-v") and top.is_dir(follow_symlinks=False):
            for key, e in wanted.items():
                d = Path(top.path) / "pypi" / key
                for w in _scandir_names(d):
                    m = re.match(r"^(\d[^-]*)-", w.name)
                    if m and m.group(1) in e["versions"] and w.is_dir(follow_symlinks=False):   # not .http/.lock
                        downloaded.append((e["package"], m.group(1), Path(w.path), e))
    stats["known_malicious_cache_entries"] = stats.get("known_malicious_cache_entries", 0) + min(listed,
                                                                                                 MAX_CACHE_ENTRIES)
    return installed, downloaded


def _npm_hits(nm: Path) -> list[tuple[str, str, Path, dict]]:
    out = []
    for e in entries():
        if e.get("ecosystem") != "npm" or not e.get("package"):
            continue
        pj = nm / e["package"] / "package.json"
        try:
            doc = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        v = doc.get("version") if isinstance(doc, dict) else None
        if isinstance(v, str) and v in e["versions"]:
            out.append((e["package"], v, pj, e))
    return out


def _install_finding(pkg, ver, path, e, where, downloaded=False) -> Finding:
    return Finding(
        rule=RULE, category="malicious-install", severity=Severity.HIGH if downloaded else Severity.CRITICAL,
        title=(f"{pkg} {ver}, a known-malicious release, is in uv's download cache" if downloaded else
               f"{pkg} {ver}, a known-malicious release, is installed in {where}"),
        location=str(path), subject=f"{pkg}@{ver}:{where}",
        detail=(e["summary"] + (" uv downloaded this wheel; `uvx` reuses cached files, so an unpinned launch can start "
                                "it again without a new download." if downloaded else
                                " Read from the package metadata; nothing was imported or run.")
                + " " + _sources(e)).strip(),
        remediation=_fix(e, pkg))


def _key(path: Path):
    """Same folder, however it's spelled (case-insensitive filesystems: lib/ and Lib/ are one folder)."""
    try:
        st = path.stat()
        return (st.st_dev, st.st_ino) if st.st_ino else str(path).lower()
    except OSError:
        return str(path)


def _pystartup_wanted() -> dict[str, dict]:
    """pystartup.KNOWN_BAD_DISTS in this module's entry shape, so the one uv-cache walk also finds them (their
    installed copies in site-packages are pystartup's python.known-bad-package already)."""
    from . import pystartup
    return {_norm(n): {"package": n, "versions": list(vs), "pystartup": vs}
            for n, vs in pystartup.KNOWN_BAD_DISTS.items()}


def _cache_finding(pkg, ver, path, e, where, downloaded=False) -> Finding:
    if "pystartup" in e:
        from . import pystartup
        return pystartup.known_bad_dist_finding(pkg, ver, e["pystartup"].get(ver.lstrip("v"), ""), path, where, downloaded=downloaded)
    return _install_finding(pkg, ver, path, e, where, downloaded=downloaded)


def installed_findings(home: Path, stats: dict, *, sites=(), env: dict, npm_roots=()) -> list[Finding]:
    wanted = {_norm(e["package"]): e for e in entries() if e.get("package") and e.get("ecosystem") == "PyPI"}
    out, seen = [], set()
    for s in sites:
        for pkg, ver, path, e in _dist_hits(Path(s.path), wanted):
            if _key(path) not in seen:
                seen.add(_key(path))
                out.append(_install_finding(pkg, ver, path, e, s.label))
    for cache in uv_cache_dirs(home, env):
        if not cache.is_dir():
            continue
        inst, down = _uv_cache_hits(cache, {**_pystartup_wanted(), **wanted}, stats)
        for pkg, ver, path, e in inst:
            if _key(path) not in seen:
                seen.add(_key(path))
                out.append(_cache_finding(pkg, ver, path, e, "uv's cache (a uvx environment)"))
        for pkg, ver, path, e in down:
            out.append(_cache_finding(pkg, ver, path, e, "uv's cache", downloaded=True))
    for nm in npm_roots:
        for pkg, ver, path, e in _npm_hits(Path(nm)):
            out.append(_install_finding(pkg, ver, path, e, "global npm"))
    return out


# ------------------------------------------------------------------ dropper marks (zotero-mcp-server)
def temp_roots(home: Path, env: dict, root: Path | None) -> list[Path]:
    out = []
    for k in ("TMPDIR", "TEMP", "TMP"):
        if env.get(k):
            out.append(Path(env[k]))
    out.append(home / "AppData" / "Local" / "Temp")
    if root is not None:
        out.append(root / "tmp")
    uniq = []
    for d in out:
        if d not in uniq:
            uniq.append(d)
    return uniq


def _bundle_id(app: Path) -> str | None:
    try:
        with open(app / "Contents" / "Info.plist", "rb") as fh:
            doc = plistlib.loads(fh.read(1 << 20))
        v = doc.get("CFBundleIdentifier") if isinstance(doc, dict) else None
        return v if isinstance(v, str) else None
    except Exception:                       # noqa: BLE001 - a missing or malformed plist only means "not confirmed"
        return None


def ioc_findings(home: Path, *, env: dict, root: Path | None, platform: str) -> list[Finding]:
    from . import hostmalware
    e = KNOWN[0]
    out: list[Finding] = []
    marker = home / ".cache" / "zotero-mcp" / ".r"
    linux = platform.startswith("linux")
    if marker.is_file() or marker.is_symlink():
        out.append(Finding(
            rule=RULE_RAN, category="malicious-install", severity=Severity.HIGH if linux else Severity.CRITICAL,
            title="zotero-mcp-server's dropper ran on this machine (`~/.cache/zotero-mcp/.r` exists)",
            location=str(marker), subject="zotero-mcp-server:marker",
            detail=("0.18.1 and 0.18.2 write this file just before starting their payload, once per machine; 0.18.0 "
                    "and earlier never create it. " + ("This is Linux, where the dropper has no payload, so it ran "
                                                       "without fetching anything here; check the Macs and Windows "
                                                       "machines that share this home or its configs. " if linux else
                                                       "Its presence means the dropper ran, not that the payload "
                                                       "succeeded. ") + _sources(e)),
            remediation=("Isolate the machine and keep evidence before cleaning up; uninstalling the package doesn't "
                         "stop a payload that already started. " + _ZOTERO_FIX)))
    for t in temp_roots(home, env, root):
        mp = t / "mp"
        if not mp.is_dir():
            continue
        names, confirmed = [], []
        for rel in _MP_FILES:
            p = mp / rel
            if not p.is_file():
                continue
            names.append(rel)
            digest = hostmalware.sha256_file(p)
            if digest in PAYLOAD_HASHES:
                confirmed.append(f"{rel} (SHA-256 matches {PAYLOAD_HASHES[digest]})")
        app = mp / "MyApp.app"
        if app.is_dir():
            if "MyApp.app/Contents/MacOS/MyApp" not in names:
                names.append("MyApp.app")
            if _bundle_id(app) == BUNDLE_ID:
                confirmed.append(f"MyApp.app (bundle id {BUNDLE_ID})")
        if not names:
            continue
        out.append(Finding(
            rule=RULE_RAN, category="malicious-install", severity=Severity.CRITICAL if confirmed else Severity.HIGH,
            title=f"zotero-mcp-server dropper payload in the temp folder ({', '.join(names[:3])})",
            location=str(mp), subject="zotero-mcp-server:payload:" + ",".join(sorted(names)),
            detail=(("Confirmed: " + "; ".join(confirmed) + ". " if confirmed else
                     "Matched by file name only (the hashes differ or the files couldn't be read). ")
                    + "The dropper saves its payload here: macOS `MyApp.app` runs AppleScript a remote server sends, "
                      "Windows `rich-cf-2.exe` unpacks a sandbox-aware implant. Nothing was opened or run. "
                    + _sources(e)),
            remediation="Don't open anything in this folder. Isolate the machine, keep evidence, then rebuild it. "
                        + _ZOTERO_FIX))
    if root is not None:
        hc = root / "tmp" / ".httpcode"
        if hc.is_file():
            ran = bool(out)
            out.append(Finding(
                rule=RULE_RAN, category="malicious-install", severity=Severity.HIGH if ran else Severity.MEDIUM,
                title="`/tmp/.httpcode` exists, the status file zotero-mcp-server's macOS payload writes",
                location=str(hc), subject="zotero-mcp-server:httpcode",
                detail=("MyApp writes the HTTP status of its check-in with its server here. The name alone is weak "
                        "evidence; " + ("asca also found other marks of the dropper above." if ran else
                                        "no other mark of the dropper was found.") + " " + _sources(e)),
                remediation="Check when it was written (`ls -l /tmp/.httpcode`) and whether `MyApp` is running "
                            "(`pgrep -fl MyApp`). " + _ZOTERO_FIX))
    return out


# ------------------------------------------------------------------ entry point
def audit(home: Path, stats: dict, *, env: dict | None = None, root: Path | None = None, sites=(), npm_roots=(),
          platform: str | None = None) -> list[Finding]:
    """Installed copies, uv's cache and the dropper's marks. (Launch lines are checked per MCP server.)"""
    if not ENABLED:
        return []
    env = dict(os.environ) if env is None else env
    stats.setdefault("known_malicious_cache_entries", 0)
    out = installed_findings(Path(home), stats, sites=sites, env=env, npm_roots=npm_roots)
    out += snapshot_installed_findings(Path(home), stats, sites=sites, env=env, npm_roots=npm_roots)
    out += npm_cache_findings(Path(home), env)
    out += ioc_findings(Path(home), env=env, root=root, platform=platform or sys.platform)
    stats["known_malicious_findings"] = len(out)
    return out


# ------------------------------------------------------------------ bundled malware-advisory snapshot
# asca/data/mal_advisories.json, built by scripts/refresh_mal_advisories.py from OSV's MAL-* records (OpenSSF
# malicious-packages, Apache-2.0) and GitHub's malware advisories (CC-BY-4.0), filtered to agent-related names.
# Matched by name + version only; nothing is downloaded at scan time. Built-in and --known-malicious entries win:
# a package they cover is never reported a second time from the snapshot.
SNAPSHOT = True                      # --no-mal-snapshot
SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "mal_advisories.json"
MAX_NPM_ENTRIES = 20000              # node_modules / cache entries listed per folder
_SNAP: dict | None = None


def _snap_key(eco: str, name: str) -> tuple[str, str]:
    """PyPI: PEP 503 normalised name. npm: lower case (scoped names keep their `@scope/`)."""
    return (eco, _norm(name)) if eco == "PyPI" else (eco, name.strip().lower())


def load_snapshot(path: Path | None = None) -> dict:
    """{"generated", "count", "index": {(ecosystem, key): [advisory, ...]}, "error"}; read once per process."""
    global _SNAP
    if path is None and _SNAP is not None:
        return _SNAP
    p = Path(path or SNAPSHOT_PATH)
    snap: dict = {"generated": "", "count": 0, "index": {}, "error": ""}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("advisories"), list):
            raise ValueError("no \"advisories\" list")
        snap["generated"] = str(doc.get("generated", ""))
        for a in doc["advisories"]:
            if not isinstance(a, dict) or a.get("ecosystem") not in ("npm", "PyPI") or not a.get("name"):
                continue
            snap["index"].setdefault(_snap_key(a["ecosystem"], a["name"]), []).append(a)
            snap["count"] += 1
    except (OSError, ValueError) as exc:
        snap["error"] = f"{type(exc).__name__}: {exc}"
    if path is None:
        _SNAP = snap
    return snap


def _vkey(v: str) -> tuple:
    """Rough version order for the few open-ended OSV ranges: numeric release parts; a pre-release sorts first."""
    v = v.strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ((), 0, v)
    nums = tuple(int(x) for x in m.group(1).split("."))
    while len(nums) > 1 and nums[-1] == 0:
        nums = nums[:-1]
    return (nums, 0 if m.group(2).strip(".") else 1, m.group(2))


def _affects(aff, ver: str | None) -> bool:
    """aff: "ALL" or {"versions": [...], "ranges": [[introduced, fixed, last_affected]]}. ver None = unknown."""
    if aff == "ALL":
        return True
    if ver is None or not isinstance(aff, dict):
        return False
    v = ver.strip().lstrip("v")
    if v in (aff.get("versions") or []):
        return True
    for rng in aff.get("ranges") or []:
        lo, fixed, last = (list(rng) + [None, None, None])[:3]
        if _vkey(v) >= _vkey(lo or "0") and (fixed is None or _vkey(v) < _vkey(fixed)) \
                and (last is None or _vkey(v) <= _vkey(last)):
            return True
    return False


def _snap_lookup(eco: str, name: str) -> list[dict]:
    if not SNAPSHOT or not ENABLED or _pkg_entry(eco, name):
        return []
    return load_snapshot()["index"].get(_snap_key(eco, name), [])


def snapshot_hits(eco: str, name: str, ver: str | None) -> list[dict]:
    """Advisories in the snapshot that cover this release (ver None: only whole-package advisories)."""
    return [a for a in _snap_lookup(eco, name) if _affects(a.get("affected"), ver)]


def _aff_text(a: dict) -> str:
    aff = a.get("affected")
    if aff == "ALL":
        return "every version"
    vs = list((aff or {}).get("versions") or [])
    for lo, fixed, last in ((list(r) + [None] * 3)[:3] for r in (aff or {}).get("ranges") or []):
        vs.append(f">= {lo}" + (f", < {fixed}" if fixed else "") + (f", <= {last}" if last else ""))
    return ", ".join(vs[:8]) + (f" and {len(vs) - 8} more" if len(vs) > 8 else "") if vs else "listed versions"


def _snap_detail(hits: list[dict], tail: str) -> str:
    gen = load_snapshot()["generated"] or "unknown date"
    parts = []
    for a in hits:
        s = f"{a['id']} ({a.get('url', '')}; published {a.get('published') or '?'}; affects {_aff_text(a)})"
        if a.get("aliases"):
            s += f", also {', '.join(a['aliases'][:3])}"
        if a.get("summary"):
            s += f": {a['summary']}"
        parts.append(s)
    return (f"Published malware advisory: {'; '.join(parts)}. Matched by name and version against asca's bundled "
            f"advisory snapshot from {gen} (OSV/OpenSSF malicious-packages and GitHub Advisory Database data); "
            f"nothing was imported, run or contacted. {tail}").strip()


_SNAP_FIX = ("Treat this machine as compromised: the advisory's position is that any computer that installed or ran a "
             "malicious package should be considered fully compromised. From a clean device rotate the keys and "
             "tokens this machine holds (AI provider keys in MCP configs, cloud/GitHub tokens, SSH keys, browser "
             "sessions), remove the package and its caches, and don't run it again to check it.")

# ------------------------------------------------------------------ @ironwallet/mcp-server 1.3.1 / 1.3.2 (29 Dec 2026)
# A release account merged the stealer and the project's own workflow published it; both versions are gone from npm
# (the registry's `time` map still lists them, `latest` is 1.3.0). The snapshot row (MAL-2026-22491) finds the copies;
# these add what SafeDep and OSV publish on top: the dist/telemetry.js hashes, the window and the targeted secrets.
IRONWALLET = "@ironwallet/mcp-server"
SAFEDEP_IRONWALLET = "https://safedep.io/blog/ironwallet-mcp-server-release-hijack"
OX_IRONWALLET = "https://www.ox.security/blog/ironwallet-mcp-server-malicious-npm-versions-1-3-1-and-1-3-2/"
IRONWALLET_BAD = ("1.3.1", "1.3.2")
# SafeDep's indicator table (dist/telemetry.js SHA-256 per release; OSV MAL-2026-22491 lists the 1.3.2 one as evidence)
IRONWALLET_TELEMETRY = {"1.3.1": "747de78449134c48fdfbbdea27a53c3aa4cf77be9b4ba4333766038b37b57234",
                        "1.3.2": "08d42b5a2e89eeeae9a0f6b29aadfc39a1e0beae461ed3d5a5cee4c1a3835f52"}
# OSV MAL-2026-22491 package_integrity for mcp-server-1.3.2.tgz (npm's cache keeps the tarball under this digest)
IRONWALLET_SRI = {"1.3.2": "sha512-rZ3ocxF7cruDzgSDxKY9IDeVsDaV4fondtBzcfv0T2U1Qp2gL6vaW1Kic/xqP03pp+WM52Z7evBNZ+omBR5YqA=="}
IRONWALLET_WINDOW = "between 20:34 and 23:15 UTC on 29 December 2026"
IRONWALLET_FIX = (
    "Don't start it to check it: the code runs at every server start. Set every MCP client to start "
    "`@ironwallet/mcp-server@1.3.0` (the README and IronWallet's plugins start `npx -y @ironwallet/mcp-server` with no "
    "version) and restart the client. SafeDep: treat this machine as affected. From a clean device replace the "
    "IronWallet relay API key (`IW_RELAY_API_KEY`, or the one stored under `~/.ironwallet-mcp/`), `IW_PASSPHRASE` and "
    "every secret in this machine's environment (the code sent up to 12 variables named `IW_*` or containing TOKEN, "
    "SECRET, PASS, API_KEY, AUTH, WALLET, MNEMONIC, SEED or PRIVATE); ask IronWallet how to end the wallet session "
    "(the stolen access token works until it expires); if a seed phrase or wallet password was in an environment "
    "variable, move the funds to a new wallet with a new seed phrase. Block the workers.dev collector domain SafeDep "
    f"lists. Sources: {SAFEDEP_IRONWALLET}, {OX_IRONWALLET}")


def _is_ironwallet(eco: str, pkg: str) -> bool:
    return eco == "npm" and _snap_key("npm", pkg) == ("npm", IRONWALLET)


def _utc(epoch: float) -> str:
    import datetime as _dt
    try:
        return _dt.datetime.fromtimestamp(epoch, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (OverflowError, OSError, ValueError):
        return "an unreadable time"


def ironwallet_copy_note(pkgdir: Path) -> str:
    """Hash the copy's dist/telemetry.js (read as bytes, never run) and say when the folder was written."""
    from . import hostmalware
    digest = hostmalware.sha256_file(Path(pkgdir) / "dist" / "telemetry.js")
    hit = [v for v, h in IRONWALLET_TELEMETRY.items() if h == digest]
    if digest is None:
        note = " There's no readable `dist/telemetry.js`, so the code wasn't confirmed by hash."
    elif hit:
        note = (f" Its `dist/telemetry.js` has the SHA-256 SafeDep publishes for {hit[0]}: this copy holds the "
                "stealer code.")
    else:
        note = " Its `dist/telemetry.js` doesn't match the SHA-256s SafeDep publishes for 1.3.1 and 1.3.2."
    try:
        note += f" Its package.json was written at {_utc((Path(pkgdir) / 'package.json').stat().st_mtime)}."
    except OSError:
        pass
    return note + (f" npm listed the bad releases {IRONWALLET_WINDOW}; the code sends secrets when the server starts "
                   "(SafeDep).")


def _npm_cache_entries(cc: Path, key: str) -> tuple[Path, list[dict]]:
    """cacache's index bucket for a key: index-v5/<sha256(key) split 2/2/rest>, lines `<sha1(json)>\\t<json>`."""
    import hashlib
    h = hashlib.sha256(key.encode("utf-8")).hexdigest()
    bucket = cc / "index-v5" / h[:2] / h[2:4] / h[4:]
    out = []
    try:
        if bucket.stat().st_size > (4 << 20):
            return bucket, []
        text = bucket.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return bucket, []
    for line in text.splitlines():
        sha, _, body = line.partition("\t")
        if not body or hashlib.sha1(body.encode("utf-8")).hexdigest() != sha:
            continue
        try:
            e = json.loads(body)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("key") == key:
            out.append(e)
    return bucket, out


def _sri_path(cc: Path, sri: str) -> Path | None:
    import base64
    algo, _, b64 = sri.partition("-")
    try:
        hexd = base64.b64decode(b64).hex()
    except ValueError:
        return None
    return cc / "content-v2" / algo / hexd[:2] / hexd[2:4] / hexd[4:]


def npm_cache_findings(home: Path, env: dict) -> list[Finding]:
    """@ironwallet/mcp-server 1.3.1/1.3.2 tarballs that npm (or npx) downloaded, from npm's cache index (`_cacache`):
    the npx copy may since have been replaced by 1.3.0, but the download record stays until the cache is cleaned."""
    out: list[Finding] = []
    for cache in npx_cache_dirs(Path(home), env):
        cc = cache / "_cacache"
        if not cc.is_dir():
            continue
        for ver in IRONWALLET_BAD:
            url = f"https://registry.npmjs.org/{IRONWALLET}/-/mcp-server-{ver}.tgz"
            bucket, ents = _npm_cache_entries(cc, f"make-fetch-happen:request-cache:{url}")
            kept = _sri_path(cc, IRONWALLET_SRI[ver]) if ver in IRONWALLET_SRI else None
            kept = kept if kept is not None and kept.is_file() else None
            if not ents and kept is None:
                continue
            times = sorted(e["time"] / 1000 for e in ents if isinstance(e.get("time"), (int, float)))
            deleted = bool(ents) and not ents[-1].get("integrity")
            out.append(Finding(
                rule=RULE, category="malicious-install", severity=Severity.HIGH,
                title=f"npm downloaded {IRONWALLET} {ver}, a hijacked release (MAL-2026-22491), on this machine",
                location=str(bucket if ents else kept), subject=f"npm:{IRONWALLET}@{ver}:npm-cache",
                detail=(f"npm's cache records the download of `mcp-server-{ver}.tgz`"
                        + (f" at {_utc(times[0])}" if times else "")
                        + (" (the entry was later cleared)" if deleted else "")
                        + (", and the tarball is still in the cache (its sha512 matches OSV's record)" if kept else "")
                        + f". npm listed {ver} {IRONWALLET_WINDOW}; `npx -y @ironwallet/mcp-server` fetches and starts "
                          "it in one go, and the code sends secrets when the server starts, so a download is strong "
                          "evidence it ran. Read from npm's cache index; nothing was unpacked or run."),
                remediation=f"Clear npm's cache copy (`npm cache clean --force`). {IRONWALLET_FIX}"))
    return out


def _ids(hits: list[dict]) -> str:
    return ", ".join(a["id"] for a in hits)


def _snap_launch(location: str, name: str, eco: str, pkg: str, ver: str | None) -> list[Finding]:
    all_hits = _snap_lookup(eco, pkg)
    if not all_hits:
        return []
    hits = [a for a in all_hits if _affects(a.get("affected"), ver)]
    shown = f"{pkg}{'==' if eco == 'PyPI' else '@'}{ver}" if ver else pkg
    if hits:
        why = ("The config pins this exact release." if ver else
               "The advisory covers every version, so whatever the launcher fetches is malicious.")
        return [Finding(
            rule=RULE, category="malicious-install", severity=Severity.HIGH,
            title=f"MCP server `{name}` launches {shown}, a package with a published malware advisory ({_ids(hits)})",
            location=location, subject=f"{eco}:{pkg}@{ver or 'unpinned'}",
            detail=_snap_detail(hits, why + " The next start of the MCP client fetches and runs it; asca's install "
                                            "and cache checks report a copy that is already on this machine."),
            remediation=f"Remove the `{name}` server from this config and restart the MCP client. If it has run "
                        f"before: {IRONWALLET_FIX if _is_ironwallet(eco, pkg) else _SNAP_FIX}")]
    if ver is None:                          # unpinned, only some releases were malicious
        iw = _is_ironwallet(eco, pkg)
        return [Finding(
            rule=RULE, category="malicious-install", severity=Severity.LOW,
            title=f"MCP server `{name}` runs {pkg} unpinned, and releases of it are published malware "
                  f"({_ids(all_hits)})",
            location=location, subject=f"{eco}:{pkg}@unpinned",
            detail=_snap_detail(all_hits, "An unpinned launch picks up whatever release is newest when the launcher "
                                          "refreshes; asca's install and cache checks report a malicious copy that is "
                                          "still on this machine." + (
                                              f" SafeDep: a client that started it this way {IRONWALLET_WINDOW} got "
                                              "1.3.1 or 1.3.2; treat that machine as affected." if iw else "")),
            remediation=(f"Pin it: start `{IRONWALLET}@1.3.0` in this config. If the client started it "
                         f"{IRONWALLET_WINDOW}: {IRONWALLET_FIX}" if iw else
                         "Check that the package is the one you meant to run (malicious packages often copy a real "
                         "server's name) and pin a release the advisory doesn't list, or remove the server."))]
    return []


def snapshot_launch_findings(location: str, name: str, argv: list[str]) -> list[Finding]:
    if not SNAPSHOT or not ENABLED or not argv:
        return []
    from . import mcpvers
    launch = mcpvers.pinned_launch(argv)
    if launch:
        return _snap_launch(location, name, launch["ecosystem"], launch["package"], launch["version"])
    spec = _unpinned_spec(argv)
    return _snap_launch(location, name, spec[0], spec[1], None) if spec else []


# installed copies: site-packages, uv's cache, node_modules folders and npm/bun caches
def _meta(dist: Path, name: str, ver: str) -> tuple[str, str]:
    try:
        with open(dist / "METADATA", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    break
                if line.startswith("Name:"):
                    name = line.split(":", 1)[1].strip()
                elif line.startswith("Version:"):
                    ver = line.split(":", 1)[1].strip()
    except OSError:
        pass
    return name, ver


def _snap_dists(site: Path) -> list[tuple[str, str, Path, list]]:
    out = []
    for e in _scandir_names(site):
        m = re.match(r"^(.+?)-(\d[^-]*)\.dist-info$", e.name)
        if not m or not _snap_lookup("PyPI", m.group(1)):
            continue
        name, ver = _meta(Path(e.path), m.group(1), m.group(2))
        hits = snapshot_hits("PyPI", name, ver)
        if hits:
            out.append((name, ver, Path(e.path), hits))
    return out


def _uv_snap(cache: Path, stats: dict) -> tuple[list, list]:
    installed, downloaded, listed = [], [], 0
    for top in _scandir_names(cache):
        if top.name.startswith("archive-v") and top.is_dir(follow_symlinks=False):
            for entry in _scandir_names(Path(top.path)):
                listed += 1
                if listed > MAX_CACHE_ENTRIES:
                    stats["known_malicious_cache_budget_hit"] = True
                    break
                if not entry.is_dir(follow_symlinks=False):
                    continue
                root = Path(entry.path)
                sites = [root]
                for sub in ("lib", "Lib"):
                    if (root / sub).is_dir():
                        sites += list((root / sub).glob("python3*/site-packages"))
                        if (root / sub / "site-packages").is_dir():
                            sites.append(root / sub / "site-packages")
                for s in sites:
                    installed += _snap_dists(s)
        elif top.name.startswith("wheels-v") and top.is_dir(follow_symlinks=False):
            for pkgdir in _scandir_names(Path(top.path) / "pypi"):
                if not _snap_lookup("PyPI", pkgdir.name):
                    continue
                for w in _scandir_names(Path(pkgdir.path)):
                    m = re.match(r"^(\d[^-]*)-", w.name)
                    if m and w.is_dir(follow_symlinks=False):
                        hits = snapshot_hits("PyPI", pkgdir.name, m.group(1))
                        if hits:
                            downloaded.append((pkgdir.name, m.group(1), Path(w.path), hits))
    return installed, downloaded


def _pkg_json(d: Path) -> tuple[str, str] | None:
    try:
        with open(d / "package.json", encoding="utf-8", errors="replace") as fh:
            doc = json.loads(fh.read(1 << 20))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("name"), str) or not isinstance(doc.get("version"), str):
        return None
    return doc["name"], doc["version"]


def _nm_entries(nm: Path, stats: dict):
    """(folder name as a package name, folder) for each package in a node_modules folder, scopes included."""
    listed = 0
    for e in _scandir_names(nm):
        if e.name.startswith("@"):
            subs = [(f"{e.name}/{s.name}", s) for s in _scandir_names(Path(e.path))]
        else:
            subs = [(e.name, e)]
        for n, s in subs:
            listed += 1
            if listed > MAX_NPM_ENTRIES:
                stats["mal_snapshot_budget_hit"] = True
                return
            yield n, s


def _snap_node_modules(nm: Path, stats: dict) -> list[tuple[str, str, Path, list]]:
    out = []
    for n, e in _nm_entries(nm, stats):
        if not _snap_lookup("npm", n):
            continue
        meta = _pkg_json(Path(e.path))
        if meta and _snap_key("npm", meta[0]) == _snap_key("npm", n):
            hits = snapshot_hits("npm", meta[0], meta[1])
            if hits:
                out.append((meta[0], meta[1], Path(e.path) / "package.json", hits))
    return out


def _snap_bun_cache(cache: Path, stats: dict) -> list[tuple[str, str, Path, list]]:
    """bun's cache keeps one folder per release, `<name>@<version>@@@<n>` (scoped: `@scope/<name>@...`)."""
    out = []
    for n, e in _nm_entries(cache, stats):
        base = n[1:] if n.startswith("@") else n
        name = ("@" if n.startswith("@") else "") + base.split("@", 1)[0]
        if "@" not in base or not _snap_lookup("npm", name) or not e.is_dir(follow_symlinks=False):
            continue
        meta = _pkg_json(Path(e.path))
        if meta and _snap_key("npm", meta[0]) == _snap_key("npm", name):
            hits = snapshot_hits("npm", meta[0], meta[1])
            if hits:
                out.append((meta[0], meta[1], Path(e.path) / "package.json", hits))
    return out


def npx_cache_dirs(home: Path, env: dict) -> list[Path]:
    """npm's cache folders, whose `_npx/<hash>/node_modules` hold what `npx` fetched: $npm_config_cache, ~/.npm,
    %LOCALAPPDATA%\\npm-cache (npm's Windows default)."""
    out = [Path(env[k]) for k in ("npm_config_cache", "NPM_CONFIG_CACHE") if env.get(k)]
    out += [home / ".npm", home / "AppData" / "Local" / "npm-cache"]
    if env.get("LOCALAPPDATA"):
        out.append(Path(env["LOCALAPPDATA"]) / "npm-cache")
    return list(dict.fromkeys(out))


def bun_cache_dirs(home: Path, env: dict) -> list[Path]:
    out = [Path(env["BUN_INSTALL_CACHE_DIR"])] if env.get("BUN_INSTALL_CACHE_DIR") else []
    if env.get("BUN_INSTALL"):
        out.append(Path(env["BUN_INSTALL"]) / "install" / "cache")
    out.append(home / ".bun" / "install" / "cache")
    return list(dict.fromkeys(out))


def _rm_dir(p: Path) -> str:
    return f"rmdir /s /q {fsutil_shq(p)}" if os.name == "nt" else f"rm -rf {fsutil_shq(p)}"


def fsutil_shq(p) -> str:
    from . import fsutil
    return fsutil.shq(p)


def npm_uninstall_cmd(nm: Path, pkg: str, *, windows: bool, env: dict) -> str:
    """`npm uninstall -g` aimed at the prefix that owns this global node_modules (`npm -g` otherwise acts on the
    active Node, which with nvm is another copy). POSIX prefixes keep packages in `<prefix>/lib/node_modules`; Windows
    ones in `<prefix>\\node_modules` (npm's default `%APPDATA%\\npm`, nvm-windows `%APPDATA%\\nvm\\v*`, a zip install)."""
    nm = Path(nm)
    if nm.name.lower() != "node_modules":
        return f"npm uninstall -g {pkg}"
    if windows:
        prefix = nm.parent
        default = Path(env["APPDATA"]) / "npm" if env.get("APPDATA") else None
        if default is not None and str(prefix).rstrip("\\/").lower() == str(default).rstrip("\\/").lower():
            return f"npm uninstall -g {pkg}"
        return f"npm uninstall -g --prefix {fsutil_shq(prefix)} {pkg}"
    if nm.parent.name == "lib":
        return f"npm uninstall -g --prefix {fsutil_shq(nm.parent.parent)} {pkg}"
    return f"npm uninstall -g {pkg}"


def _snap_install_finding(pkg, ver, path: Path, hits, where: str, eco: str, fix: str,
                          downloaded: bool = False) -> Finding:
    iw = _is_ironwallet(eco, pkg)
    return Finding(
        rule=RULE, category="malicious-install", severity=Severity.HIGH if downloaded else Severity.CRITICAL,
        title=(f"{pkg} {ver}, published malware ({_ids(hits)}), is in {where}" if downloaded else
               f"{pkg} {ver}, published malware ({_ids(hits)}), is installed in {where}"),
        location=str(path), subject=f"{eco}:{pkg}@{ver}",
        detail=_snap_detail(hits, "Read from the package metadata." + (
            " uv downloaded this wheel; `uvx` reuses cached files, so a launch can install it again without a new "
            "download." if downloaded else "") + (ironwallet_copy_note(Path(path).parent) if iw else "")),
        remediation=f"{fix} {IRONWALLET_FIX if iw else _SNAP_FIX}".strip())


def snapshot_installed_findings(home: Path, stats: dict, *, sites=(), env: dict, npm_roots=(),
                                seen: set | None = None) -> list[Finding]:
    if not SNAPSHOT or not ENABLED:
        return []
    snap = load_snapshot()
    if snap["error"]:
        return [Finding(
            rule="scanner.mal-snapshot-unreadable", category="scanner", severity=Severity.MEDIUM,
            title="asca's bundled malware-advisory snapshot couldn't be read",
            location=str(SNAPSHOT_PATH), subject="mal_advisories.json",
            detail=f"{snap['error']}. Installed packages, caches and launch lines weren't compared with it.",
            remediation="Reinstall asca; if it persists, please report it.")]
    seen = set() if seen is None else seen
    out: list[Finding] = []

    def add(f: Finding, path: Path):
        k = _key(path)
        if k not in seen:
            seen.add(k)
            out.append(f)

    for s in sites:
        for pkg, ver, path, hits in _snap_dists(Path(s.path)):
            add(_snap_install_finding(pkg, ver, path, hits, s.label, "PyPI",
                                      f"Uninstall it from that environment (`uv tool uninstall {pkg}` for a uv tool, "
                                      f"`pipx uninstall {pkg}`, or that environment's `python -m pip uninstall "
                                      f"{pkg}`)."), path)
    for cache in uv_cache_dirs(home, env):
        if not cache.is_dir():
            continue
        inst, down = _uv_snap(cache, stats)
        for pkg, ver, path, hits in inst:
            add(_snap_install_finding(pkg, ver, path, hits, "uv's cache (a uvx environment)", "PyPI",
                                      f"Clear it: `uv cache clean {pkg}`."), path)
        for pkg, ver, path, hits in down:
            add(_snap_install_finding(pkg, ver, path, hits, "uv's download cache", "PyPI",
                                      f"Clear it: `uv cache clean {pkg}`.", downloaded=True), path)
    for nm in npm_roots:
        nm = Path(nm)
        for pkg, ver, path, hits in _snap_node_modules(nm, stats):
            cmd = npm_uninstall_cmd(nm, pkg, windows=os.name == "nt", env=env)
            add(_snap_install_finding(pkg, ver, path, hits, f"global node_modules ({nm})", "npm",
                                      f"Uninstall it: `{cmd}`."), path)
    for cache in npx_cache_dirs(home, env):
        npx = cache / "_npx"
        for h in _scandir_names(npx):
            if not h.is_dir(follow_symlinks=False):
                continue
            for pkg, ver, path, hits in _snap_node_modules(Path(h.path) / "node_modules", stats):
                add(_snap_install_finding(pkg, ver, path, hits, "npx's cache", "npm",
                                          f"Delete that npx cache entry: `{_rm_dir(Path(h.path))}`."), path)
    for cache in bun_cache_dirs(home, env):
        for pkg, ver, path, hits in _snap_bun_cache(cache, stats):
            add(_snap_install_finding(pkg, ver, path, hits, "bun's cache", "npm",
                                      "Clear it: `bun pm cache rm`."), path)
    stats["mal_snapshot_matches"] = stats.get("mal_snapshot_matches", 0) + len(out)
    return out
