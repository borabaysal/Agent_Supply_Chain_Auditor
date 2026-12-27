"""Pi coding agent (earendil-works/pi): package pins, project auto-trust, and the files Pi keeps keys in.

Paths and behaviour come from Pi's own docs (``packages/coding-agent/docs``: configuration, settings, packages,
providers, models, mcp, sessions, session-format, security) and its source (``src/utils/git.ts``,
``src/core/package-manager.ts``, ``src/core/auth-storage.ts``, ``src/config.ts``):

- The agent directory is ``~/.pi/agent``, or ``$PI_CODING_AGENT_DIR`` (``--agent-dir`` sets the same variable). It
  holds ``settings.json``, ``mcp.json``, ``models.json``, ``auth.json``, ``mcp-auth.json``, ``extensions/``,
  ``skills/`` and ``sessions/``. A project's ``.pi/`` holds ``settings.json``, ``mcp.json``, ``extensions/`` and
  ``skills/``; Pi loads them only after project trust.
- ``settings.json`` ``packages``: strings or ``{"source": ...}`` objects. ``npm:<name>[@<version>]`` is pinned only
  for an exact version ("An npm package is reinstalled when the registry has a newer version that matches the
  specification. A version pinned to an exact number ... is not checked."). ``git:<host>/<path>[@<ref>]`` and
  ``https://``/``ssh://``/``git://`` URLs are git sources; with a ref Pi runs ``git fetch origin <ref>`` and resets to
  it on update ("A ref can name a moving branch"), without one it follows the remote's default branch. Anything
  else is a local path (not fetched). Packages run extension code "with your full system permissions".
- ``defaultProjectTrust``: ``ask`` (default), ``always`` or ``never``, read from the agent directory only. With
  ``always`` every folder's ``.pi`` extensions, packages and settings load without a prompt.

| Finding | Severity |
|---|---|
| ``pin.pi-package``: npm package without an exact version, or git package without a ref / with a branch-like ref | medium |
| ``pin.pi-package``: git package at a version-like tag (Pi treats it as pinned; a tag can be re-pointed) | low |
| ``pin.pi-package`` in a repo's ``.pi/settings.json`` (``--repos``, ``check-repo``): trusting the repo installs it | one level higher |
| ``agent.pi-auto-trust``: ``defaultProjectTrust: "always"`` | medium |
| literal keys in ``models.json`` (``apiKey``, ``headers``): the same ``secret.*`` rules as other config files | as those rules |
| ``auth.json`` / ``mcp-auth.json`` readable by group or others: ``secret.file-permissions`` | as that rule |

Values that are ``$NAME`` / ``${NAME}`` references or ``!command`` (a secret-manager command) are not keys and are
never reported. Nothing is run, no package is resolved, and values are never shown (``redact()`` previews only).
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import fsutil, secrets
from .model import Finding, Severity

AGENT_DIR_ENV = "PI_CODING_AGENT_DIR"
SESSION_DIR_ENV = "PI_CODING_AGENT_SESSION_DIR"
NPM_PACKAGE = "@earendil-works/pi-coding-agent"
RULE_PIN = "pin.pi-package"
RULE_TRUST = "agent.pi-auto-trust"

# semver.valid(): what Pi's isExactNpmVersion() accepts (an optional leading "v")
_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")
_COMMIT = re.compile(r"^[0-9a-f]{7,64}$", re.I)          # package-manager.ts: a ref Pi treats as a commit hash
_TAGLIKE = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$")
_REF_VALUE = re.compile(r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_])")   # resolve-config-value.ts env interpolation


def agent_dir(home: Path, env: dict | None = None) -> Path:
    env = os.environ if env is None else env
    v = env.get(AGENT_DIR_ENV)
    return Path(v).expanduser() if v else home / ".pi" / "agent"


def load(path: Path):
    """settings.json / mcp.json / models.json / auth.json are plain JSON (Pi parses with JSON.parse after stripping a
    BOM). Blank = nothing configured yet."""
    text = path.read_text(encoding="utf-8-sig")
    return json.loads(text) if text.strip() else {}


def _settings(home: Path, env: dict | None) -> tuple[Path, dict | None, str]:
    p = agent_dir(home, env) / "settings.json"
    if not fsutil.is_file(p):
        return p, None, ""
    try:
        doc = load(p)
    except (OSError, ValueError) as exc:
        return p, None, f"{type(exc).__name__}: {exc}"
    return p, doc if isinstance(doc, dict) else None, "" if isinstance(doc, dict) else "not a JSON object"


def session_dirs(home: Path, env: dict | None = None) -> list[Path]:
    """Where Pi keeps session JSONL files: ``$PI_CODING_AGENT_SESSION_DIR``, the agent settings' ``sessionDir``
    (absolute or ``~/`` only: relative values resolve from each run's working directory) and the default
    ``<agent-dir>/sessions``. All three are returned when set, because sessions written before a change stay."""
    env = os.environ if env is None else env
    out: list[Path] = []
    if env.get(SESSION_DIR_ENV):
        out.append(Path(env[SESSION_DIR_ENV]).expanduser())
    _p, doc, _err = _settings(home, env)
    sd = doc.get("sessionDir") if doc else None
    if isinstance(sd, str) and sd.strip():
        s = sd.strip()
        if s == "~" or s.startswith("~/") or s.startswith("~\\"):
            out.append(home / s[2:] if len(s) > 1 else home)
        elif os.path.isabs(s):
            out.append(Path(s))
    out.append(agent_dir(home, env) / "sessions")
    seen, uniq = set(), []
    for p in out:
        k = os.path.normcase(os.path.normpath(str(p)))
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return uniq


# ------------------------------------------------------------------ MCP (~/.pi/agent/mcp.json, .pi/mcp.json)

def is_pi_mcp(path: Path, home: Path | None = None, env: dict | None = None) -> bool:
    """A Pi mcp.json: ``.pi/mcp.json``, ``.pi/agent/mcp.json``, or ``mcp.json`` in ``$PI_CODING_AGENT_DIR``."""
    if path.name != "mcp.json":
        return False
    parent = path.parent
    if parent.name == ".pi" or (parent.name == "agent" and parent.parent.name == ".pi"):
        return True
    env = os.environ if env is None else env
    if env.get(AGENT_DIR_ENV):
        try:
            return os.path.normcase(os.path.abspath(parent)) == os.path.normcase(
                os.path.abspath(Path(env[AGENT_DIR_ENV]).expanduser()))
        except (OSError, ValueError):
            return False
    return False


def mcp_shape_problem(doc) -> str:
    """Pi's mcp.json is ``{"mcpServers": {name: {command, args, env, cwd} | {url, headers, oauth, auth}}}`` plus
    optional ``$schema`` / ``autoEnableCodemode`` (docs/mcp.md). Anything else is a shape asca doesn't know, so it
    is reported as unreadable instead of passing with no servers."""
    if not isinstance(doc, dict):
        return "not a JSON object"
    if not doc:
        return ""
    servers = doc.get("mcpServers")
    if servers is None:
        other = [k for k in ("servers", "mcp_servers", "mcp") if k in doc]
        return f"no `mcpServers` object (has `{other[0]}`, which Pi doesn't read)" if other else ""
    if not isinstance(servers, dict):
        return "`mcpServers` is not an object"
    bad = [str(n) for n, s in servers.items() if not isinstance(s, dict)]
    return f"server entry `{bad[0]}` is not an object" if bad else ""


# ------------------------------------------------------------------ package sources

def parse_source(src: str) -> dict:
    """Pi's parseSource(): {"type": npm|git|local, "name"/"repo", "version"/"ref"}. Text only, nothing resolved."""
    s = src.strip()
    if s.startswith("npm:"):
        spec = s[4:].strip()
        m = re.match(r"^(@?[^@]+(?:/[^@]+)?)(?:@(.+))?$", spec)
        name, version = (m.group(1), m.group(2)) if m else (spec, None)
        return {"type": "npm", "name": name, "version": version or ""}
    if not s.startswith(("git:", "github:", "http:", "https:", "ssh:", "builtin:")):
        return {"type": "local", "path": s}
    if s.startswith("builtin:") or s.startswith("github:"):
        return {"type": "local", "path": s}          # parseGitUrl rejects these without git:; Pi treats them as paths
    url = s[4:].strip() if s.startswith("git:") else s
    if not s.startswith("git:") and not re.match(r"^(https?|ssh|git)://", url, re.I):
        return {"type": "local", "path": s}
    repo, ref = url, ""
    if "#" in url:                                   # hosted-git-info committish: https://host/o/r#<ref>
        repo, ref = url.split("#", 1)
    else:                                            # git.ts splitRef(): the first "@" in the path starts the ref
        m = re.match(r"^(git@[^:]+:)(.+)$", url)
        if m:
            prefix, path = m.group(1), m.group(2)
        elif "://" in url:
            scheme, _, rest = url.partition("://")
            host, _, path = rest.partition("/")
            prefix = f"{scheme}://{host}/"
        else:
            host, _, path = url.partition("/")
            prefix = f"{host}/"
        i = path.find("@")
        if i > 0 and path[i + 1:]:
            repo, ref = prefix + path[:i], path[i + 1:]
    return {"type": "git", "repo": repo.rstrip("/"), "ref": ref.strip()}


def judge(src: str) -> tuple[str, str]:
    """('floating'|'tag'|'', why) for one package source."""
    p = parse_source(src)
    if p["type"] == "npm":
        v = p["version"]
        if _EXACT.match(v):
            return "", ""
        if not v:
            return "floating", "has no version, so Pi installs the newest release and reinstalls whenever a newer one appears"
        return "floating", (f"asks for `{v}`, which isn't an exact version: Pi reinstalls whenever the registry has a "
                            "newer release that matches it")
    if p["type"] == "git":
        ref = p["ref"]
        if not ref:
            return "floating", "has no ref, so Pi follows the repository's default branch and resets to it on update"
        if _COMMIT.match(ref):
            return "", ""
        if _TAGLIKE.match(ref):
            return "tag", (f"is pinned to `{ref}`, which looks like a tag: Pi treats it as pinned, but whoever controls "
                           "the repository can point the tag at other code, and Pi fetches it again on update")
        return "floating", (f"is pinned to `{ref}`, which looks like a branch: Pi runs `git fetch origin {ref}` and "
                            "resets to it on every update, so new commits on that branch install automatically")
    return "", ""


def package_sources(doc) -> list[tuple[int, str]]:
    pk = doc.get("packages") if isinstance(doc, dict) else None
    out = []
    for i, e in enumerate(pk if isinstance(pk, list) else []):
        s = e if isinstance(e, str) else (e.get("source") if isinstance(e, dict) else None)
        if isinstance(s, str) and s.strip():
            out.append((i, s.strip()))
    return out


def identity(src: str) -> str:
    p = parse_source(src)
    return f"npm:{p['name']}" if p["type"] == "npm" else (p.get("repo") or p.get("path") or src)


_SAFE_SRC = re.compile(r"^[A-Za-z0-9@/:._~+#^=<>*-]+$")       # nothing a shell or a code span would interpret
_NPM_NAME = re.compile(r"^(?:@[A-Za-z0-9][\w.-]*/)?[A-Za-z0-9][\w.-]*$")


def publisher(src: str) -> str:
    """npm scope, git repository owner, or "local" (inventory: same name from another publisher alerts)."""
    p = parse_source(src)
    if p["type"] == "npm":
        return p["name"].split("/")[0].lower() if p["name"].startswith("@") else "npm"
    if p["type"] == "git":
        rest = re.sub(r"^[a-z]+://", "", p["repo"], flags=re.I).replace(":", "/")
        parts = [x for x in rest.split("/") if x]
        return parts[1].lower() if len(parts) > 2 else "unknown"
    return "local"


def _pin_fix(path: Path, src: str, project: bool) -> str:
    p = parse_source(src)
    restart = " Then run `pi update` (or restart Pi) so it installs that copy."
    if project:
        restart = (" Commit the change, and don't trust this folder in Pi until the package source is one you've "
                   "reviewed.")
    if not _SAFE_SRC.match(src):           # a hostile settings file must not put text into a command you paste
        return (f"Pin it: in {path}, replace package entry {src[:80]!r} with an exact npm version or a git commit "
                f"you've reviewed.{restart}")
    q = fsutil.shq
    where = f"In {path}, change the package source `{src}`"
    if p["type"] == "npm":
        n = p["name"]
        if not _NPM_NAME.match(n):
            return f"Pin an exact, reviewed version. {where} to an exact version (`@1.2.3`).{restart}"
        lookup = f"npm view {n} version"
        txt = (f"Pin an exact, reviewed version. {where} to `npm:{n}@<version>`; the newest is printed by: "
               f"`{lookup}`.{restart}")
        if os.name == "posix" and not project:
            from .mcpvers import _PIN_EDIT
            old = q('"' + src + '"')
            new = '"\\"npm:' + n + '@$v\\""'
            txt += (f" Or paste this to pin the version npm has now; it saves the original as {path.name}.bak "
                    f"first: `v=$({lookup}) && python3 -c {q(_PIN_EDIT)} {q(path)} {old} {new}`")
        return txt
    repo = p.get("repo", src)
    url = repo if "://" in repo or repo.startswith("git@") else "https://" + repo
    lookup = f"git ls-remote {q(url)} {q(p.get('ref') or 'HEAD')}"
    return (f"Pin a reviewed commit. {where} to `git:{repo.split('://', 1)[-1]}@<40-character commit>`; "
            f"`{lookup}` prints the commit the ref points at now.{restart}")


def _pin_findings(path: Path, doc, *, project: bool) -> list[Finding]:
    out = []
    for i, src in package_sources(doc):
        kind, why = judge(src)
        if not kind:
            continue
        sev = Severity.MEDIUM if kind == "floating" else Severity.LOW
        if project:
            sev = Severity(int(sev) + 1)
        where = "this repo's `.pi/settings.json`" if project else "your Pi settings"
        out.append(Finding(
            rule=RULE_PIN, category="pinning", severity=sev,
            title=f"Pi package `{identity(src)}` in {where} isn't pinned" if kind == "floating"
            else f"Pi package `{identity(src)}` in {where} is pinned to a tag, not a commit",
            location=f"{path}#packages[{i}]", subject=f"pi:{identity(src)}",
            detail=(f"`{src}` {why}. Pi packages load extensions that run with your full system permissions, and "
                    "skills that tell the model to run programs."
                    + (" A project's packages install and run as soon as you trust the folder in Pi (or right away "
                       "when `defaultProjectTrust` is `always`), so whoever controls this repo chooses the code."
                       if project else "")),
            remediation=_pin_fix(path, src, project)))
    return out


# ------------------------------------------------------------------ models.json keys

def _literal(v) -> bool:
    return isinstance(v, str) and bool(v.strip()) and not v.lstrip().startswith("!") and not _REF_VALUE.search(v)


def models_values(doc) -> list[tuple[str, str, str]]:
    """(location suffix, field name, value) for every apiKey and header value in models.json (docs/models.md;
    src/core/model-config.ts: provider ``apiKey``/``headers``, model and override ``headers``)."""
    out = []
    provs = doc.get("providers") if isinstance(doc, dict) else None
    for pid, pr in (provs.items() if isinstance(provs, dict) else []):
        if not isinstance(pr, dict):
            continue
        base = f"providers.{pid}"
        if "apiKey" in pr:
            out.append((f"{base}.apiKey", "apiKey", pr["apiKey"]))
        blocks = [(f"{base}.headers", pr.get("headers"))]
        for j, m in enumerate(pr.get("models") if isinstance(pr.get("models"), list) else []):
            if isinstance(m, dict):
                blocks.append((f"{base}.models[{j}].headers", m.get("headers")))
        for ok in ("modelOverrides", "imageModelOverrides", "classifierModelOverrides"):
            ov = pr.get(ok)
            for mid, m in (ov.items() if isinstance(ov, dict) else []):
                if isinstance(m, dict):
                    blocks.append((f"{base}.{ok}.{mid}.headers", m.get("headers")))
        for loc, h in blocks:
            for k, v in (h.items() if isinstance(h, dict) else []):
                out.append((f"{loc}.{k}", str(k), v))
    return out


def _models_findings(path: Path, doc) -> list[Finding]:
    out: list[Finding] = []
    for loc, k, v in models_values(doc):
        if not _literal(v):
            continue
        location = f"{path}#{loc}"
        text = f"{k}={v}" if k == "apiKey" else f"{k}: {v}"
        ctx = "a Pi models.json provider setting"
        hits = secrets.scan_text(text, location, context=ctx)
        bare = re.sub(r"(?i)^(bearer|token|basic)\s+", "", v.strip())
        if not hits and (k == "apiKey" or re.search(r"(?i)(key|token|secret|authorization|auth|bearer)", k)) \
                and len(bare) >= 16:
            hits = secrets.scan_text(f"api_key={bare}", location, context=ctx)
        for h in hits:
            h.location = h.location.rsplit(":", 1)[0]     # synthetic line numbers mean nothing here
            h.remediation = ("Rotate it, then let Pi store it with `/login` (auth.json, owner-only) or reference an "
                             f"environment variable instead: `\"{k}\": \"$NAME\"`.")
        out += hits
    return out


# ------------------------------------------------------------------ audit

def _parse_error(p: Path, err: str, what: str) -> Finding:
    return Finding(rule="scanner.parse-error", category="scanner", severity=Severity.MEDIUM,
                   title=f"Pi {p.name} unreadable", location=str(p), subject=f"pi:{p.name}",
                   detail=f"{err}. {what} weren't checked (fail closed).",
                   remediation="Fix the file so it can be audited (Pi itself won't load it either).")


def audit(home: Path, stats: dict, env: dict | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    out: list[Finding] = []
    adir = agent_dir(home, env)
    sp, doc, err = _settings(home, env)
    if err:
        out.append(_parse_error(sp, err, "Package pins and project trust"))
    if doc is not None:
        stats["pi_packages"] = len(package_sources(doc))
        out += _pin_findings(sp, doc, project=False)
        if doc.get("defaultProjectTrust") == "always":
            out.append(Finding(
                rule=RULE_TRUST, category="agent-config", severity=Severity.MEDIUM,
                title="Pi trusts every project folder without asking (defaultProjectTrust: \"always\")",
                location=f"{sp}#defaultProjectTrust", subject="pi:defaultProjectTrust:always",
                detail=("Pi loads a folder's `.pi/settings.json`, `.pi/extensions`, project packages, MCP servers and "
                        "system prompt only after you trust the folder. With `always`, any repo you start Pi in, a "
                        "cloned take-home test included, installs its packages and runs its extensions (TypeScript "
                        "with your full permissions) with no prompt. Print, JSON and RPC modes load them too."),
                remediation=("Set `\"defaultProjectTrust\": \"ask\"` in this file (or delete the line: `ask` is the "
                             "default) and trust folders one by one with `/trust`.")))
    mp = adir / "models.json"
    if fsutil.is_file(mp):
        try:
            mdoc = load(mp)
        except (OSError, ValueError) as exc:
            out.append(_parse_error(mp, f"{type(exc).__name__}: {exc}", "Keys in it"))
        else:
            out += _models_findings(mp, mdoc)
    for name in ("auth.json", "mcp-auth.json"):
        out += secrets.audit_permissions(adir / name, label=f"Pi {name}")
    return out


def audit_repo(repo: Path) -> list[Finding]:
    """A repo's ``.pi/settings.json`` packages: they install and run when the folder is trusted in Pi."""
    p = repo / ".pi" / "settings.json"
    if not fsutil.is_file(p) or p.is_symlink():
        return []
    try:
        doc = load(p)
    except (OSError, ValueError) as exc:
        return [_parse_error(p, f"{type(exc).__name__}: {exc}", "Its package sources")]
    return _pin_findings(p, doc, project=True) if isinstance(doc, dict) else []
