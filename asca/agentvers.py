"""Known vulnerabilities in the coding agents you have installed, not just Hermes
(``agent.vulnerable-version``; ``--no-agent-versions`` to skip).

Installed versions are read from files only; no agent binary is ever run:

| Agent | Where the version comes from |
|---|---|
| Claude Code | ``@anthropic-ai/claude-code/package.json`` in global npm/pnpm/bun/volta/nvm folders and ``~/.claude/local``; the native installer's ``~/.local/share/claude/versions/<version>`` (the one ``~/.local/bin/claude`` links to) |
| Codex | ``@openai/codex/package.json``; Homebrew ``Cellar``/``Caskroom`` ``codex/<version>`` |
| Gemini CLI | ``@google/gemini-cli/package.json``; Homebrew ``gemini-cli/<version>`` |
| goose | Homebrew ``block-goose-cli/<version>`` (the curl installer leaves no version on disk) |
| Pi | ``@earendil-works/pi-coding-agent/package.json`` (the package name checked on registry.npmjs.org); the old, deprecated ``@mariozechner/pi-coding-agent/package.json`` as its own row |
| OpenCode | ``opencode-ai/package.json`` (1.x) and ``@opencode/cli/package.json`` (2.x); Homebrew ``opencode``/``opencode-v2`` (the curl installer's ``~/.opencode/bin`` has no version on disk) |
| Continue CLI | ``@continuedev/cli/package.json`` (the ``cn`` command) |
| Claude Desktop | ``Claude.app/Contents/Info.plist`` (macOS) |
| Cursor (Grok Build) | ``Cursor.app`` / ``Grok Build.app`` ``Contents/Info.plist`` (macOS, bundle id ``com.todesktop.230313mzl4w4u92``); ``resources/app/product.json`` in ``/usr/share/cursor`` (.deb), ``/opt/Cursor``, ``/opt/cursor``, ``%LOCALAPPDATA%\\Programs\\cursor`` and ``%ProgramFiles%\\cursor``; the file name of ``Cursor-<version>-<arch>.AppImage`` in ``~/Applications``, ``~/.local/bin``, ``~/Downloads`` or home |

Versions are matched against a bundled table (``asca/agentadv_data.py``) built from the GitHub
Advisory Database **and the vendors' own repository advisories**, which don't always reach the
global database or OSV (GHSA-5j29-h97v-84ch for Claude Code and GHSA-r5pp-p5r8-466r for goose
exist only there). With ``--online-advisories`` the same three sources are queried live:
OSV.dev, the GitHub Advisory Database and the vendor's repository advisories.

Cursor's advisories (cursor/cursor repository advisories and CVE-2026-156671) are curated in ``asca/cursor_data.py``:
the vendor's range field is free text (\"1.7.52\", \"<=1.6\"), so the generator doesn't copy it.

One finding per installed agent and version, listing every advisory that affects it.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import urllib.error
from pathlib import Path

from . import advisories as adv
from . import cursor_data, fsutil
from .model import Finding, Severity

AGENTS: dict[str, dict] = {
    "claude-code": {"label": "Claude Code", "npm": "@anthropic-ai/claude-code", "repos": ("anthropics/claude-code",),
                    "repo_packages": {"@anthropic-ai/claude-code", "claude-code"}, "brew": ("claude-code",),
                    "upgrade": "`claude update` (native installer) or `npm install -g @anthropic-ai/claude-code@latest`",
                    "bin": "claude"},
    "codex": {"label": "Codex CLI", "npm": "@openai/codex", "repos": ("openai/codex",),
              "repo_packages": {"@openai/codex", "codex", "codex-cli"}, "brew": ("codex",),
              "upgrade": "`npm install -g @openai/codex@latest` or `brew upgrade codex`", "bin": "codex"},
    "gemini-cli": {"label": "Gemini CLI", "npm": "@google/gemini-cli", "repos": ("google-gemini/gemini-cli",),
                   "repo_packages": {"@google/gemini-cli", "gemini-cli"}, "brew": ("gemini-cli",),
                   "upgrade": "`npm install -g @google/gemini-cli@latest` or `brew upgrade gemini-cli`", "bin": "gemini"},
    "goose": {"label": "goose", "npm": None, "repos": ("block/goose",), "repo_packages": {"goose", "goose-cli"},
              "brew": ("block-goose-cli",), "upgrade": "`goose update` or `brew upgrade block-goose-cli`", "bin": "goose"},
    "pi": {"label": "Pi", "npm": "@earendil-works/pi-coding-agent", "repos": ("earendil-works/pi",),
           "repo_packages": {"@earendil-works/pi-coding-agent"}, "brew": (),
           "upgrade": "`npm install -g @earendil-works/pi-coding-agent@latest`", "bin": "pi"},
    # Pi's old npm name: deprecated on npm ("please use @earendil-works/pi-coding-agent instead going forward"), last
    # release 0.73.1. Its own row (not npm_alt) because the advisories give it its own ranges and no patched version,
    # and GHSA-mqxh-6gq7-558m doesn't list it; the fix is moving to the new name ("renamed_to").
    "pi-mariozechner": {"label": "Pi (@mariozechner/pi-coding-agent)", "npm": "@mariozechner/pi-coding-agent",
                        "repos": ("earendil-works/pi",), "repo_packages": {"@mariozechner/pi-coding-agent"},
                        "brew": (), "renamed_to": "pi", "last_release": "0.73.1",
                        "deprecated": "please use @earendil-works/pi-coding-agent instead going forward",
                        "upgrade": "`npm uninstall -g @mariozechner/pi-coding-agent && "
                                   "npm install -g @earendil-works/pi-coding-agent@latest`", "bin": "pi"},
    "opencode": {"label": "OpenCode", "npm": "opencode-ai", "npm_alt": ("@opencode/cli",),
                 "repos": ("anomalyco/opencode",), "repo_packages": {"opencode-ai", "@opencode/cli", "opencode"},
                 "brew": ("opencode", "opencode-v2"),
                 "upgrade": "`npm install -g @opencode/cli@latest` (or `opencode-ai@latest` for 1.x) or `brew upgrade opencode`",
                 "bin": "opencode"},
    "continue": {"label": "Continue CLI", "npm": "@continuedev/cli", "repos": ("continuedev/continue",),
                 "repo_packages": {"@continuedev/cli"}, "brew": (),
                 "upgrade": "`npm install -g @continuedev/cli@latest`", "bin": "cn"},
    "claude-desktop": {"label": "Claude Desktop", "npm": None, "repos": ("anthropics/claude-code",),
                       "repo_packages": {"Claude Desktop"}, "brew": (),
                       "upgrade": "Claude menu → Check for Updates, or download it again from claude.ai/download"},
    # The Cursor desktop app, renamed Grok Build on 2026-11-30 (same bundle id and product.json, still "Cursor"
    # inside). Its repository advisories give free-text ranges, so the rows are curated (asca/cursor_data.py) and
    # the generator gets no repo ("repos": ()); --online-advisories still reads the vendor's list ("online_repos").
    "cursor": {"label": "Cursor (Grok Build)", "npm": None, "repos": (), "online_repos": ("cursor/cursor",),
               "repo_packages": {"Cursor", "cursor", "Cursor (Desktop App)"}, "brew": (), "app": True,
               "upgrade": "use Check for Updates in the app, or download the newest release from "
                          "https://cursor.com/download"},
}
# Hand-curated: vulnerabilities fixed without a published advisory, so the generated table can't have them.
CURATED: dict[str, list[dict]] = {
    "codex": [{"id": "PLUGIN4SHELL-CODEX", "cve": "", "severity": "high", "ranges": ["< 0.146.0"], "fixed": "0.146.0",
               "summary": "Plugin4Shell: a branch named like the pinned commit replaces the plugin at install and "
                          "auto-update (no advisory published; fix per Air Security and the CSA research note)",
               "source": "Air Security / CSA research note",
               "url": "https://labs.cloudsecurityalliance.org/research/csa-research-note-plugin4shell-ai-coding-agent-supply-chain/"}],
    "opencode": [{"id": "OPENCODE-MCP-OAUTH-RCE", "cve": "", "severity": "critical",
                  "ranges": [">= 1.0.137, <= 1.18.32"], "fixed": "1.18.33", "platforms": ["windows", "wsl"],
                  "summary": "a malicious remote MCP server runs commands during OAuth sign-in on Windows/WSL (its "
                             "authorization URL went unescaped into PowerShell via `open` 10.1.2); fixed in 1.18.33 "
                             "with no CVE or advisory (proposed CVSS 9.8)",
                  "source": "Pillar Security; Aviatrix",
                  "url": "https://www.pillar.security/blog/open-and-shut-remote-code-execution-in-opencode-via-mcp-oauth"}],
    # NVD/VulnCheck only (CNA record, no GitHub advisory): CVE-2026-156922, every release through 1.5.47 (the latest,
    # 2026-06-18) is affected and the fix PR is still open, so there is no fixed version. "mitigation" replaces the
    # upgrade line when no advisory in a finding has a fix.
    "continue": [{"id": "CONTINUE-CLI-SEARCH-EXEC", "cve": "CVE-2026-156922", "severity": "high",
                  "ranges": ["<= 1.5.47"], "fixed": "",
                  "summary": ("Search tool runs shell syntax in .gitignore lines or search patterns; no fixed "
                              "release yet (child_process.exec without confirmation, CVSS 4.0 8.5; fix PR "
                              "continuedev/continue#13597 not merged)"),
                  "mitigation": ("There is no fixed release of Continue CLI yet (the fix, "
                                 "continuedev/continue#13597, isn't merged): don't run `cn` in repos you didn't "
                                 "write and don't let it use its Search tool on untrusted code, and check repos "
                                 "before you open them with `asca check-repo <path>` (its "
                                 "repo.gitignore-shell-substitution rule finds .gitignore lines that would run). "
                                 "Upgrade with `npm install -g @continuedev/cli@latest` once a release newer than "
                                 "1.5.47 ships."),
                  "source": "NVD / VulnCheck",
                  "url": "https://www.vulncheck.com/advisories/continue-cli-through-1.5.47-os-command-injection-via-search-tool"}],
}
CURATED["cursor"] = cursor_data.ROWS   # cursor/cursor repository advisories + CVE-2026-156671, hand-checked
CURSOR_BUNDLE_ID = "com.todesktop.230313mzl4w4u92"
CURSOR_APPS = ("Cursor.app", "Grok Build.app")     # fresh installs of 3.33+ land at /Applications/Grok Build.app
_APPIMAGE = re.compile(r"^(?:Cursor|cursor|Grok[ _-]?Build)-(\d+(?:\.\d+){1,3})-(?:x86_64|aarch64|arm64)\.AppImage$")


def host_platforms() -> set[str]:
    """{"windows"} / {"linux", "wsl"} / {"macos"} / {"linux"}: curated entries can be limited to some."""
    import sys
    if os.name == "nt":
        return {"windows"}
    if sys.platform == "darwin":
        return {"macos"}
    try:
        with open("/proc/version", encoding="utf-8", errors="replace") as fh:
            wsl = "microsoft" in fh.read().lower()
    except OSError:
        wsl = False
    return {"linux", "wsl"} if wsl else {"linux"}


PLATFORMS = host_platforms
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "moderate": Severity.MEDIUM, "medium": Severity.MEDIUM,
        "low": Severity.LOW}
_VER = re.compile(r"^v?(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")
# PEP 440 pre-releases written without a hyphen (PyPI's normal form): 2.0.0a1, 3.3.0b1, 1.2rc1, 1.0.0.beta2
_PEP_PRE = re.compile(r"^v?(\d+(?:\.\d+){0,3})[._]?(a|alpha|b|beta|c|rc|pre|preview)[._-]?(\d*)$", re.I)
_PEP_TAG = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}


# ------------------------------------------------------------------ versions and ranges

def parse(v: str):
    """Comparable key for semver-ish versions; prereleases sort before the release. None if not a version."""
    m = _VER.match(str(v).strip())
    if not m:
        p = _PEP_PRE.match(str(v).strip())
        if not p:
            return None
        core = tuple(int(x) for x in p.group(1).split("."))
        core += (0,) * (4 - len(core))
        tag = p.group(2).lower()
        return core, (0, (1, 0, _PEP_TAG.get(tag, tag)), (0, int(p.group(3) or 0), ""))
    core = tuple(int(x) for x in m.group(1).split("."))
    core += (0,) * (4 - len(core))
    pre = m.group(2)
    if not pre:
        return core, (1,)
    return core, (0, *[(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")])


def in_range(version: str, rng: str) -> bool:
    """GitHub-style range: comparators joined by ',' (all must hold), e.g. '>= 2.0.68, < 2.1.260' or '= 0.40.0-preview.2'."""
    v = parse(version)
    if v is None:
        return False
    for part in [p.strip() for p in str(rng).split(",") if p.strip()]:
        m = re.match(r"^(>=|<=|>|<|=)?\s*(\S+)$", part)
        if not m:
            return False
        op, w = m.group(1) or "=", parse(m.group(2))
        if w is None:
            return False
        if not {">=": v >= w, "<=": v <= w, ">": v > w, "<": v < w, "=": v == w}[op]:
            return False
    return True


def _first_version(text: str) -> str:
    m = re.search(r"\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?", str(text))
    return m.group(0) if m else ""


# ------------------------------------------------------------------ installed versions (files only)

def _npm_roots(home: Path, env: dict) -> list[Path]:
    roots = []
    for var in ("NPM_CONFIG_PREFIX", "npm_config_prefix", "PREFIX"):
        if env.get(var):
            roots += [Path(env[var]) / "lib" / "node_modules", Path(env[var]) / "node_modules"]
    roots += [home / ".npm-global" / "lib" / "node_modules", home / ".local" / "lib" / "node_modules",
              Path("/usr/local/lib/node_modules"), Path("/opt/homebrew/lib/node_modules"), Path("/usr/lib/node_modules"),
              home / ".bun" / "install" / "global" / "node_modules", home / ".claude" / "local" / "node_modules"]
    roots += sorted((home / ".nvm" / "versions" / "node").glob("*/lib/node_modules"))
    roots += sorted((home / ".local" / "share" / "pnpm" / "global").glob("*/node_modules"))
    roots += sorted((home / "Library" / "pnpm" / "global").glob("*/node_modules"))
    roots += sorted((home / ".volta" / "tools" / "image" / "packages").glob("*/lib/node_modules"))
    roots += sorted((home / ".local" / "share" / "fnm" / "node-versions").glob("*/installation/lib/node_modules"))
    if env.get("APPDATA"):
        appdata = Path(env["APPDATA"])
        roots.append(appdata / "npm" / "node_modules")                         # npm's default on Windows
        roots += sorted((appdata / "nvm").glob("v*/node_modules"))              # nvm-windows
        roots += sorted((appdata / "fnm" / "node-versions").glob("*/installation/node_modules"))
    if env.get("LOCALAPPDATA"):
        roots += sorted((Path(env["LOCALAPPDATA"]) / "Volta" / "tools" / "image" / "packages").glob("*/node_modules"))
    # A custom global prefix: `prefix=` in the user's .npmrc (npm reads it with the same meaning on every OS)
    for prefix in _npmrc_prefixes(home, env):
        roots += [prefix / "lib" / "node_modules", prefix / "node_modules"]
    # Node from a zip / tarball: with no prefix configured, npm's global folder is where node itself lives
    # (Windows: <dir>\node_modules next to node.exe; POSIX: <dir>/../lib/node_modules). Found via PATH only.
    for d in _path_dirs(env):
        if (d / "node.exe").is_file():
            roots.append(d / "node_modules")
        elif (d / "node").is_file():
            roots.append(d.parent / "lib" / "node_modules")
    if fsutil.HOME_ONLY:          # --home-only (and `asca demo`): never list the machine's own global installs
        roots = [r for r in roots if fsutil.inside(r, home)]
    seen, uniq = set(), []
    for r in roots:
        k = os.path.normcase(os.path.normpath(str(r)))
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


def _path_dirs(env: dict) -> list[Path]:
    out = []
    for part in (env.get("PATH") or env.get("Path") or "").split(os.pathsep):
        part = part.strip().strip('"')
        if part and os.path.isabs(part):
            out.append(Path(part))
    return out[:64]


def _npmrc_prefixes(home: Path, env: dict) -> list[Path]:
    """`prefix=` lines from ~/.npmrc (or NPM_CONFIG_USERCONFIG); ${VAR} and a leading ~ are expanded."""
    files = [Path(env["NPM_CONFIG_USERCONFIG"])] if env.get("NPM_CONFIG_USERCONFIG") else []
    files.append(home / ".npmrc")
    out = []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            key, sep, val = line.partition("=")
            if sep and key.strip().lower() == "prefix" and val.strip():
                v = re.sub(r"\$\{([^}]+)\}", lambda m: env.get(m.group(1), m.group(0)), val.strip().strip('"'))
                if v.startswith("~"):
                    v = str(home) + v[1:]
                if os.path.isabs(v):
                    out.append(Path(v))
    return out


def _brew_dirs() -> list[Path]:
    return fsutil.system(*[Path(p) for p in ("/opt/homebrew/Cellar", "/opt/homebrew/Caskroom", "/usr/local/Cellar", "/usr/local/Caskroom",
                              "/home/linuxbrew/.linuxbrew/Cellar")])


def _pkg_version(p: Path) -> str | None:
    try:
        d = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    v = d.get("version") if isinstance(d, dict) else None
    return v if isinstance(v, str) and parse(v) else None


def cursor_dirs(home: Path, env: dict) -> list[Path]:
    """Cursor install folders that hold ``resources/app/product.json`` (Linux and Windows).

    Read from the vendor: /usr/share/cursor is what cursor_3.37.9_amd64.deb installs; %LOCALAPPDATA%\\Programs\\cursor
    is the per-user Windows install (Cursor's deployment docs). Inferred: /opt/Cursor and /opt/cursor (where extracted
    tarballs and AppImages usually go) and %ProgramFiles%\\cursor (the machine-wide installer; product.json
    ``win32DirName`` is "cursor")."""
    dirs = fsutil.system(Path("/usr/share/cursor"), Path("/opt/Cursor"), Path("/opt/cursor"))
    if env.get("LOCALAPPDATA"):
        dirs.append(Path(env["LOCALAPPDATA"]) / "Programs" / "cursor")
    if env.get("ProgramFiles"):
        dirs += fsutil.system(Path(env["ProgramFiles"]) / "cursor")
    return dirs


def _cursor_product(app: Path) -> str | None:
    """Cursor's version from <app>/resources/app/product.json (package.json as fallback), only when the file is
    Cursor's own (VS Code and other forks share the layout)."""
    base = app / "resources" / "app"
    try:
        d = json.loads((base / "product.json").read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or not (d.get("darwinBundleIdentifier") == CURSOR_BUNDLE_ID
                                       or (d.get("nameShort") == "Cursor" and d.get("applicationName") == "cursor")):
        return None
    v = d.get("version")
    if isinstance(v, str) and parse(v):
        return v
    return _pkg_version(base / "package.json")


def _cursor_appimages(home: Path) -> list[tuple[str, Path]]:
    out = []
    for d in (home / "Applications", home / ".local" / "bin", home / "Downloads", home):
        try:
            names = sorted(e.name for e in os.scandir(d) if e.name.endswith(".AppImage"))
        except OSError:
            continue
        for n in names[:200]:
            m = _APPIMAGE.match(n)
            if m:
                out.append((m.group(1), d / n))
    return out


def installed(home: Path | None = None, env: dict | None = None, brew_dirs: list[Path] | None = None,
              app_dirs: list[Path] | None = None, cursor_roots: list[Path] | None = None) -> list[dict]:
    """[{agent, version, where}], one per distinct install. Reads files and symlink targets only."""
    home = home or Path.home()
    env = dict(os.environ) if env is None else env
    found: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    def add(agent: str, version: str | None, where: Path) -> None:
        if not version or not parse(version):
            return
        try:
            key = (agent, version, str(where.resolve()))
        except OSError:
            key = (agent, version, str(where))
        if key not in seen:
            seen.add(key)
            found.append({"agent": agent, "version": version, "where": str(where)})

    for root in _npm_roots(home, env):
        for agent, spec in AGENTS.items():
            for pkg in ([spec["npm"]] if spec["npm"] else []) + list(spec.get("npm_alt", ())):
                pj = root / pkg / "package.json"
                if pj.is_file():
                    add(agent, _pkg_version(pj), pj)
    # Claude Code native installer: versions/<version>; the active one is what ~/.local/bin/claude points to
    vdir = home / ".local" / "share" / "claude" / "versions"
    if vdir.is_dir():
        active = None
        link = home / ".local" / "bin" / "claude"
        if link.is_symlink():
            active = Path(os.readlink(link)).name
        names = sorted((p.name for p in vdir.iterdir() if parse(p.name)), key=parse)
        pick = active if active in names else (names[-1] if names else None)
        if pick:
            add("claude-code", pick, vdir / pick)
    for base in (brew_dirs if brew_dirs is not None else _brew_dirs()):
        for agent, spec in AGENTS.items():
            for formula in spec["brew"]:
                d = base / formula
                if d.is_dir():
                    vers = sorted((p.name for p in d.iterdir() if p.is_dir() and parse(p.name.split("_")[0])),
                                  key=lambda n: parse(n.split("_")[0]))
                    if vers:
                        add(agent, vers[-1].split("_")[0], d / vers[-1])
    for apps in (app_dirs if app_dirs is not None else fsutil.system(Path("/Applications")) + [home / "Applications"]):
        plist = apps / "Claude.app" / "Contents" / "Info.plist"
        try:
            with plist.open("rb") as fh:
                info = plistlib.load(fh)
        except (OSError, plistlib.InvalidFileException, ValueError):
            continue
        if info.get("CFBundleIdentifier", "").startswith("com.anthropic"):
            add("claude-desktop", str(info.get("CFBundleShortVersionString") or ""), plist)
    # Cursor (Grok Build) on macOS: Info.plist of Cursor.app or Grok Build.app, checked by bundle id
    for apps in (app_dirs if app_dirs is not None else fsutil.system(Path("/Applications")) + [home / "Applications"]):
        for name in CURSOR_APPS:
            plist = apps / name / "Contents" / "Info.plist"
            try:
                with plist.open("rb") as fh:
                    info = plistlib.load(fh)
            except (OSError, plistlib.InvalidFileException, ValueError):
                continue
            if isinstance(info, dict) and info.get("CFBundleIdentifier") == CURSOR_BUNDLE_ID:
                add("cursor", str(info.get("CFBundleShortVersionString") or ""), plist)
    # Cursor on Linux / Windows: resources/app/product.json; AppImages by their file name (the image isn't unpacked)
    for app in (cursor_roots if cursor_roots is not None else cursor_dirs(home, env)):
        v = _cursor_product(app)
        if v:
            add("cursor", v, app / "resources" / "app" / "product.json")
    for v, p in _cursor_appimages(home):
        add("cursor", v, p)
    # Claude Desktop on Windows, per-user installer: %LOCALAPPDATA%\AnthropicClaude\app-<version>
    # (the Store/MSIX edition lives in WindowsApps, which standard users can't list, so it isn't found)
    if env.get("LOCALAPPDATA"):
        base = Path(env["LOCALAPPDATA"]) / "AnthropicClaude"
        try:
            vers = [d.name[4:] for d in base.iterdir() if d.name.startswith("app-") and parse(d.name[4:])]
        except OSError:
            vers = []
        if vers:
            v = max(vers, key=parse)
            add("claude-desktop", v, base / f"app-{v}")
    return found


# ------------------------------------------------------------------ matching

def bundled() -> tuple[str, dict]:
    from . import agentadv_data
    return agentadv_data.REVIEWED_AT, agentadv_data.ADVISORIES


def _hits(version: str, ranges: list[str], fixed: str) -> bool:
    """in_range, but an open-ended range (">=1.14.30" with no upper bound) stops at a single stated fixed
    version. Vendor repository advisories sometimes leave the bound out: OpenCode's GHSA-632h-h47v-g4x4 says
    ">=1.14.30" and "patched: 1.18.22", which would otherwise flag every later release, 2.x included."""
    if not any(in_range(version, r) for r in ranges):
        return False
    fx = [f.strip() for f in str(fixed or "").split(",") if f.strip()]
    if len(fx) == 1 and parse(fx[0]) and not any("<" in r for r in ranges):
        return not in_range(version, f">= {fx[0]}")
    return True


def match(version: str, table: list[dict]) -> list[dict]:
    return [a for a in table if _hits(version, a.get("ranges") or [], a.get("fixed", ""))]


def query_repo(repo: str, packages: set[str], version: str, timeout: float = 20.0, get=adv._get_json) -> list[dict]:
    headers = {"Accept": "application/vnd.github+json"}
    tok = os.environ.get("ASCA_GITHUB_TOKEN")
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    data = get(f"https://api.github.com/repos/{repo}/security-advisories?per_page=100&state=published", timeout, headers)
    out = []
    for a in data or []:
        vulns = [v for v in a.get("vulnerabilities") or [] if (v.get("package") or {}).get("name") in packages]
        rngs = [v.get("vulnerable_version_range") for v in vulns if v.get("vulnerable_version_range")]
        fixed = ", ".join(sorted({str(v.get("patched_versions") or "").strip() for v in vulns} - {""}))
        if rngs and _hits(version, rngs, fixed):
            out.append({"id": a["ghsa_id"], "cve": a.get("cve_id") or "", "severity": a.get("severity") or "medium",
                        "summary": (a.get("summary") or "")[:200], "ranges": rngs,
                        "fixed": ", ".join(sorted({str(v.get("patched_versions") or "").strip() for v in vulns} - {""})),
                        "source": f"{repo} repository advisory", "url": a.get("html_url", "")})
    return out


def online(agent: str, version: str, *, osv=adv.query_osv, ghsa=adv.query_ghsa, repo=query_repo,
           timeout: float = 20.0) -> tuple[list[dict], list[str]]:
    spec = AGENTS[agent]
    rows, errors = [], []
    calls = []
    if spec["npm"]:
        calls += [("osv.dev", lambda: osv("npm", spec["npm"], version, timeout)),
                  ("GitHub advisories", lambda: ghsa("npm", spec["npm"], version, timeout))]
    for r in spec.get("online_repos", spec["repos"]):
        calls.append((f"{r} advisories", lambda r=r: repo(r, spec["repo_packages"], version, timeout)))
    for label, fn in calls:
        try:
            res = fn()
        except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as exc:
            errors.append(f"{label}: {type(exc).__name__}: {getattr(exc, 'reason', exc)}")
            continue
        for a in res:
            if isinstance(a, adv.Advisory):   # OSV / global GHSA results are already filtered by version
                ids = sorted(a.ids)
                ghsa_id = next((i for i in ids if i.startswith("GHSA-")), a.primary)
                cve = next((i for i in ids if i.startswith("CVE-")), "")
                rows.append({"id": ghsa_id, "cve": cve, "aliases": ids, "severity": a.severity.name.lower(),
                             "summary": a.summary[:200], "fixed": a.fixed, "source": ", ".join(sorted(a.sources)),
                             "url": a.url})
            else:
                rows.append(a)
    return rows, errors


def _merge(rows: list[dict]) -> list[dict]:
    out: list[dict] = []
    for r in rows:
        ids = {r["id"], *(x for x in [r.get("cve")] if x), *r.get("aliases", [])}
        hit = next((o for o in out if o["_ids"] & ids), None)
        if hit is None:
            out.append({**r, "_ids": ids, "sources": {r.get("source", "")}})
            continue
        hit["_ids"] |= ids
        hit["sources"].add(r.get("source", ""))
        if _SEV.get(r.get("severity"), Severity.MEDIUM) > _SEV.get(hit.get("severity"), Severity.MEDIUM):
            hit["severity"] = r["severity"]
        for k in ("cve", "fixed", "url", "summary"):
            hit[k] = hit.get(k) or r.get(k, "")
        if r["id"].startswith("GHSA-") and not hit["id"].startswith("GHSA-"):
            hit["id"] = r["id"]
    return out


def install_method(where: str) -> dict:
    """How this copy was installed, from its path alone: {"how", "upgrade", "remove"} (commands), or {} if unknown.

    Homebrew keeps ``<prefix>/Caskroom/<cask>/<version>`` and ``<prefix>/Cellar/<formula>/<version>``; npm keeps
    ``<root>/node_modules/<package>/package.json``; Claude Code's native installer keeps
    ``~/.local/share/claude/versions/<version>``. The generic upgrade line ("`claude update` or npm ...") doesn't touch
    a Homebrew copy, so a Homebrew install needs Homebrew's own commands.
    """
    p = Path(where)
    parts = p.parts
    if len(parts) >= 3 and parts[-3] == "Caskroom":
        return {"how": "Homebrew cask", "upgrade": f"brew upgrade --cask {parts[-2]}",
                "remove": f"brew uninstall --cask {parts[-2]}"}
    if len(parts) >= 3 and parts[-3] == "Cellar":
        return {"how": "Homebrew formula", "upgrade": f"brew upgrade {parts[-2]}", "remove": f"brew uninstall {parts[-2]}"}
    if p.name == "package.json" and "node_modules" in parts[:-1]:
        i = len(parts) - 1 - parts[::-1].index("node_modules")
        pkg = "/".join(parts[i + 1:-1])
        if pkg:
            # `npm -g` acts on the ACTIVE Node's prefix. With nvm/fnm/volta or a custom prefix the old copy usually
            # lives under another Node (…/node/v18.20.8/lib/node_modules), so a plain `npm uninstall -g` would
            # remove the newer copy instead. On the POSIX layout (<prefix>/lib/node_modules) name the prefix.
            pre = f" --prefix {fsutil.shq(Path(*parts[:i - 1]))}" if i >= 2 and parts[i - 1] == "lib" else ""
            return {"how": f"npm in {Path(*parts[:i + 1])}", "upgrade": f"npm install -g{pre} {pkg}@latest",
                    "remove": f"npm uninstall -g{pre} {pkg}"}
    if len(parts) >= 2 and parts[-2] == "versions" and "claude" in parts[-3:-2]:
        return {"how": "Claude Code native installer", "upgrade": "claude update", "remove": ""}
    return {}


def _fix(spec: dict, inst: dict, target: str, newer: dict | None) -> str:
    m = install_method(inst["where"])
    to = f" to {target} or later" if target else ""
    if newer:
        # Two copies: the old one is usually a leftover from an earlier install method, and `--version` only shows
        # whichever comes first on PATH. Removing it is the fix when the newer one is the one in use.
        which = f" `which -a {spec['bin']}` lists the copies on your PATH in the order they run." if spec.get("bin") else ""
        if m.get("remove"):
            keep = (f" (don't add --zap, which also deletes the app's settings)" if m["how"] == "Homebrew cask" else "")
            return (f"This is an older, second copy of {spec['label']} (installed with {m['how']}); {newer['version']} is also installed "
                    f"at {newer['where']}.{which} If you use the newer one, remove this copy: `{m['remove']}`{keep}. "
                    f"If you use this one, upgrade it{to}: `{m['upgrade']}`.")
        return (f"This is an older, second copy of {spec['label']}; {newer['version']} is also installed at "
                f"{newer['where']}.{which} Upgrade this copy{to} or remove it: "
                + (f"`{m['upgrade']}`." if m else f"{spec['upgrade']}."))
    if m:
        return f"Upgrade {spec['label']}{to} (installed with {m['how']}): `{m['upgrade']}`."
    return f"Upgrade {spec['label']}{to}: {spec['upgrade']}."


def _renamed_fix(spec: dict, inst: dict, newer: dict | None) -> str:
    """Fix for a package that moved to a new npm name and got no patched release under the old one: move to the
    new name, at the newest fixed version across the new name's bundled rows (not only the ones this copy matches)."""
    key = spec["renamed_to"]
    new = AGENTS[key]
    _, table = bundled()
    fixes = [f for f in (_first_version(r.get("fixed", "")) for r in table.get(key, []) + CURATED.get(key, [])) if f]
    target = max(fixes, key=parse) if fixes else ""
    m = install_method(inst["where"])
    remove = m.get("remove") or f"npm uninstall -g {spec['npm']}"
    install = (m["upgrade"].replace(f"{spec['npm']}@latest", f"{new['npm']}@latest") if m.get("upgrade")
               else f"npm install -g {new['npm']}@latest")
    head = (f"{spec['npm']} has no fixed release: Pi moved to {new['npm']}, and npm marks the old name deprecated "
            f"(\"{spec['deprecated']}\"), so its last release, {spec['last_release']}, is still affected.")
    if newer:
        which = f" `which -a {spec['bin']}` lists the copies on your PATH in the order they run." if spec.get("bin") else ""
        return (f"{head} {new['npm']} {newer['version']} is also installed at {newer['where']}.{which} "
                f"Remove this old copy: `{remove}`.")
    to = f" {target} or later" if target else ""
    return f"{head} Move to {new['npm']}{to} (uninstall first, both install a `{spec.get('bin', 'pi')}` command): `{remove} && {install}`."


def finding(inst: dict, rows: list[dict], reviewed: str, newer: dict | None = None) -> Finding:
    spec = AGENTS[inst["agent"]]
    rows = sorted(_merge(rows), key=lambda r: (-int(_SEV.get(r["severity"], Severity.MEDIUM)), r["id"]))
    worst = max(_SEV.get(r["severity"], Severity.MEDIUM) for r in rows)
    counts = {}
    for r in rows:
        counts[r["severity"]] = counts.get(r["severity"], 0) + 1
    fixes = [f for f in (_first_version(r.get("fixed", "")) for r in rows) if f]
    target = max(fixes, key=parse) if fixes else ""
    unfixed = [r["id"] for r in rows if not _first_version(r.get("fixed", ""))]
    no_cve = sum(1 for r in rows if not r.get("cve"))
    lines = "; ".join(f"{r['id']}{' (' + r['cve'] + ')' if r.get('cve') else ' (no CVE)'} {r['severity']}: "
                      f"{r['summary'][:90]}" for r in rows[:8])
    more = f"; … {len(rows) - 8} more" if len(rows) > 8 else ""
    repo_only = sorted(r["id"] for r in rows if all("repository advisory" in s for s in r["sources"] if s))
    ids_key = hashlib.sha256(",".join(sorted(r["id"] for r in rows)).encode()).hexdigest()[:8]
    mitigations = [r["mitigation"] for r in rows if r.get("mitigation") and not _first_version(r.get("fixed", ""))]
    if spec.get("renamed_to"):         # old package name with no patched release: move to the new name
        fix = _renamed_fix(spec, inst, newer)
    elif not target and mitigations:      # nothing to upgrade to yet: the advisories' own mitigations are the fix
        fix = " ".join(dict.fromkeys(mitigations))
    else:
        fix = (_fix(spec, inst, target, newer)
               + (f" No fixed version is listed for {', '.join(unfixed[:4])}; follow those advisories' "
                  f"mitigations." if unfixed else "")
               + "".join(f" {m}" for m in dict.fromkeys(mitigations)))
    return Finding(
        rule="agent.vulnerable-version", category="integrity", severity=worst,
        title=f"{spec['label']} {inst['version']} is affected by {len(rows)} known "
              f"vulnerabilit{'y' if len(rows) == 1 else 'ies'} ("
              + ", ".join(f"{n} {s}" for s, n in sorted(counts.items(), key=lambda x: -int(_SEV.get(x[0], 0)))) + ")",
        location=inst["where"], subject=f"{inst['agent']}@{inst['version']}:{ids_key}",
        detail=(f"{lines}{more}."
                + (f" {no_cve} of them have no CVE ID." if no_cve else "")
                + (f" Only in the vendor's repository advisories, not in OSV or the global database: "
                   f"{', '.join(repo_only)}." if repo_only else "")
                + f" Version read from {inst['where']} (nothing was run). Table reviewed {reviewed}."),
        remediation=fix)


def audit(stats: dict, *, use_online: bool = False, home: Path | None = None, installs: list[dict] | None = None,
          online_fn=online, cursor: bool = True) -> list[Finding]:
    """cursor=False (``--no-cursor-version``) leaves the Cursor app out; the other agents are still checked."""
    installs = installed(home) if installs is None else installs
    if not cursor:
        installs = [i for i in installs if i["agent"] != "cursor"]
    stats["agent_versions"] = {f"{i['agent']}": i["version"] for i in installs}
    reviewed, table = bundled()
    out: list[Finding] = []
    for inst in installs:
        here = PLATFORMS()
        rows = match(inst["version"], table.get(inst["agent"], []) + [
            c for c in CURATED.get(inst["agent"], []) if not c.get("platforms") or here & set(c["platforms"])])
        if use_online:
            live, errors = online_fn(inst["agent"], inst["version"])
            rows += live
            for err in errors:
                out.append(Finding(rule="scanner.feed-unavailable", category="scanner", severity=Severity.LOW,
                                   title="Online advisory feed unavailable", location=err.split(":", 1)[0],
                                   subject=f"{inst['agent']}:{err.split(':', 1)[0]}",
                                   detail=f"{err}. Only the bundled table (reviewed {reviewed}) was used for "
                                          f"{AGENTS[inst['agent']]['label']}.",
                                   remediation="Check network access to osv.dev / api.github.com; set "
                                               "ASCA_GITHUB_TOKEN if rate-limited."))
        if rows:
            moved = AGENTS[inst["agent"]].get("renamed_to")
            if moved:       # any copy under the new name is "newer" than the old name's copy
                newer = max((o for o in installs if o["agent"] == moved and parse(o["version"])),
                            key=lambda o: parse(o["version"]), default=None)
            else:
                newer = max((o for o in installs if o["agent"] == inst["agent"] and o is not inst
                             and parse(o["version"]) and parse(o["version"]) > parse(inst["version"])),
                            key=lambda o: parse(o["version"]), default=None)
            out.append(finding(inst, rows, reviewed, newer))
    return out
