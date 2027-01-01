"""``asca access``: execution boundaries. Which of the credentials an agent reaches as you does it still reach inside
the boundary it runs in (dev container, compose service, Claude Code / Codex sandbox, Docker Sandboxes)?

Static only: every boundary is read from files on disk as text. Nothing is started or built (no docker, no
devcontainer CLI, no sbx, no git), and no credential value is read.

Sources (fields used, checked Dec 2026):

- Dev containers, https://containers.dev/implementors/json_reference/: ``mounts`` (``--mount`` strings or
  ``{source, target, type}`` objects), ``workspaceMount``, ``runArgs`` (``-v``/``--volume``/``--mount``/``-e``/
  ``--env``/``--env-file``/``--privileged``), ``containerEnv``, ``remoteEnv`` (``${localEnv:NAME}``),
  ``features``, ``privileged``, ``dockerComposeFile`` + ``service``. Default: the project folder is mounted
  (``${localWorkspaceFolder}``). Feature mounts from each feature's ``devcontainer-feature.json`` in
  github.com/devcontainers/features: only ``docker-outside-of-docker`` binds a host path (``/var/run/docker.sock``);
  ``docker-in-docker`` runs privileged. VS Code's Dev Containers extension also reuses your local git credential
  helper and forwards a running SSH agent (code.visualstudio.com, "Sharing Git credentials with your container").
- Compose (the dev container's ``service``): ``volumes`` (short ``src:dst[:mode]`` and long ``{type, source,
  target}``), ``environment``, ``env_file``, ``privileged``.
- Claude Code, https://code.claude.com/docs/en/sandbox-reference and settings-reference: ``sandbox.enabled``,
  ``sandbox.filesystem.{denyRead, allowRead, allowWrite, disabled}``, ``sandbox.credentials.{preset, files,
  envVars}``, ``sandbox.network.allowedDomains``, ``sandbox.excludedCommands``, ``sandbox.allowUnsandboxedCommands``,
  ``permissions.deny`` ``Read(...)`` rules, ``permissions.blockReadsOutsideWorkingDirectories``. The sandbox covers
  Bash/PowerShell/Monitor commands only: "Claude's file tools, such as Read ... run outside the sandbox", as do hooks
  and local MCP servers, and "Bash sandboxing isn't a security boundary". So it never makes a credential unreachable
  for the agent; asca says which ones sandboxed commands can't read.
- Codex, https://developers.openai.com/codex/config-reference: ``sandbox_mode`` (read-only | workspace-write |
  danger-full-access), ``[sandbox_workspace_write] writable_roots / network_access``, ``profile`` +
  ``[profiles.<name>] sandbox_mode``, ``default_permissions``. The modes limit writes and network, not reads ("read
  accessible files"); custom ``[permissions.<name>.filesystem]`` profiles can deny reads and aren't evaluated, so
  they're "unknown".
- Docker Sandboxes, https://docs.docker.com/sandboxes/security/defaults/ and security/isolation/: blocked for all
  sandboxes "Host filesystem access outside explicitly mounted workspaces"; ``sbx run`` mounts the current folder;
  proxy-managed keys stay outside the VM; SSH agent forwarding is on by default. Installs and stored approvals are
  read with ``asca.sbx``.
- Container runtimes (``asca.sysbox``): under Docker Desktop's Enhanced Container Isolation every container runs on
  Sysbox; on a Sysbox host, containers started with ``--runtime sysbox-runc`` (``runArgs``, compose ``runtime:``) or
  under ``default-runtime: sysbox-runc``. When that Sysbox is affected by CVE-2026-138002 (SyncJack: container to
  host/VM root), the boundary gets a note and "not reachable" becomes "unknown".
"""
from __future__ import annotations

import json
import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import discover, fsutil, yamlmini
from .model import Finding, Severity

RULE = "access.mount-exposes-credentials"
YES, NO, UNK = "yes", "no", "unknown"
MAX_FILE = 1024 * 1024

# credential locations (home-relative) a mount can re-expose
CRED_LOCS = (
    (".aws", "AWS credentials (~/.aws)"),
    (".ssh", "SSH keys (~/.ssh)"),
    (".config/gh", "GitHub CLI login (~/.config/gh)"),
    (".docker/config.json", "Docker registry logins (~/.docker/config.json)"),
    (".kube", "kubeconfig (~/.kube)"),
    (".azure", "Azure CLI tokens (~/.azure)"),
    (".config/gcloud", "gcloud credentials (~/.config/gcloud)"),
    (".git-credentials", "git credentials (~/.git-credentials)"),
    (".netrc", "netrc passwords (~/.netrc)"),
    (".npmrc", "npm token (~/.npmrc)"),
)
# Claude Code: hidden from sandboxed commands by default (sandbox-reference, "Credentials hidden by default", v2.1.341+)
CLAUDE_HIDDEN = (".ssh", ".aws", ".config/gcloud", ".azure", ".okta", ".vault-token",
                 ".terraform.d/credentials.tfrc.json", ".terraformrc", ".gnupg", ".claude/.credentials.json")
# github.com/devcontainers/features/src: none binds a host path except docker-outside-of-docker (docker.sock);
# docker-in-docker runs privileged. Same for anthropics/devcontainer-features claude-code (no mounts).
OFFICIAL_FEATURES = {"anaconda", "aws-cli", "azure-cli", "common-utils", "conda", "copilot-cli", "desktop-lite",
                     "docker-in-docker", "docker-outside-of-docker", "docker-from-docker", "dotnet", "git-lfs", "git",
                     "github-cli", "go", "hugo", "java", "kubectl-helm-minikube", "nix", "node", "nvidia-cuda", "oryx",
                     "php", "powershell", "python", "ruby", "rust", "sshd", "terraform"}
_FEATURE_PREFIXES = ("ghcr.io/devcontainers/features/", "mcr.microsoft.com/devcontainers/features/")
_KNOWN_THIRD_PARTY = {"ghcr.io/anthropics/devcontainer-features/claude-code"}
_DOCKER_SOCK_FEATURES = {"docker-outside-of-docker", "docker-from-docker"}
_AGENT_MARKERS = (("Claude Code", r"claude-code|anthropic\.claude|@anthropic-ai/claude"),
                  ("Codex CLI", r"@openai/codex|openai\.chatgpt|codex-cli"),
                  ("Gemini CLI", r"gemini-cli|@google/gemini"),
                  ("OpenCode", r"opencode-ai|sst/opencode|\bopencode\b"),
                  ("goose", r"block/goose|goose-cli"),
                  ("Hermes Agent", r"hermes-agent"))
_GIT_HELPER = ("~/.git-credentials", "~/.config/gh/hosts.yml")


# ------------------------------------------------------------------ path helpers
_VAR = re.compile(r"\$\{(localEnv|env|containerEnv):([A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}")
_DRIVE = re.compile(r"^[A-Za-z]:/")


def expand(raw: str, project: Path | None, *, compose: bool = False) -> str | None:
    """Fill in the variables a host path can use; None when it depends on one asca can't know."""
    s = str(raw).strip()
    if project is not None:
        s = s.replace("${localWorkspaceFolderBasename}", project.name)
        s = s.replace("${localWorkspaceFolder}", project.as_posix())

    def sub(m):
        if m.group(1) == "containerEnv":
            return "\x00"
        if m.group(2) in ("HOME", "USERPROFILE"):
            return "~"
        if m.group(2) == "SSH_AUTH_SOCK":
            return "<SSH_AUTH_SOCK>"
        return "\x00"
    s = _VAR.sub(sub, s)
    if compose:
        s = re.sub(r"\$\{(?:HOME|USERPROFILE)(?::?[-?][^}]*)?\}|\$(?:HOME|USERPROFILE)\b", "~", s)
        s = re.sub(r"\$\{SSH_AUTH_SOCK(?::?[-?][^}]*)?\}|\$SSH_AUTH_SOCK\b", "<SSH_AUTH_SOCK>", s)
        if re.search(r"\$\{?[A-Za-z_]", s):
            return None
    if "\x00" in s or "${" in s:
        return None
    s = s.replace("\\", "/")
    while "~~" in s:
        s = s.replace("~~", "~")
    return s


def canon(s: str, home: Path, base: Path | None = None) -> str | None:
    """'~' / '~/x' for anything in a home folder (yours or another user's), else an absolute posix path."""
    if not s:
        return None
    if s.startswith("<"):
        return s
    if not (s.startswith(("~", "/")) or _DRIVE.match(s) or re.match(r"^[A-Za-z]:$", s)):
        if base is None:
            return None
        s = base.as_posix().rstrip("/") + "/" + s
    if s.startswith("//") and not s.startswith("//./"):
        s = s[1:]                       # Docker Desktop on Windows: //var/run/docker.sock
    if not s.startswith("~") and not _DRIVE.match(s) and not s.startswith("//"):
        s = posixpath.normpath(s)
    elif _DRIVE.match(s):
        s = s[:2] + posixpath.normpath(s[2:])
    s = s.rstrip("/") or "/"
    hp = home.as_posix().rstrip("/")
    low = s.lower() if _DRIVE.match(s) else s
    hpl = hp.lower() if _DRIVE.match(hp) else hp
    if low == hpl or low.startswith(hpl + "/"):
        s = "~" + s[len(hp):]
    m = re.match(r"^(?:[A-Za-z]:)?/(?:Users|home)/[^/]+(/.*)?$", s, re.I) or re.match(r"^/root(/.*)?$", s)
    if m and not s.startswith("~"):
        s = "~" + (m.group(1) or "")
    if s.startswith("~") and len(s) > 1 and s[1] != "/":
        return None                      # ~otheruser
    return s


def _under(p: str, base: str) -> bool:
    if base in ("/",) or re.fullmatch(r"[A-Za-z]:/?", base):
        return not p.startswith("<")
    return p == base or p.startswith(base.rstrip("/") + "/")


def exposure(src: str) -> list[tuple[Severity, str]]:
    """What a host path mounted into a container re-exposes: [(severity, what)]."""
    if src == "<SSH_AUTH_SOCK>" or src in ("/run/host-services/ssh-auth.sock",):
        return [(Severity.MEDIUM, "your SSH agent (SSH_AUTH_SOCK)")]
    low = src.lower()
    if low.endswith("/docker.sock") or low in ("//./pipe/docker_engine",) or low.endswith("docker_engine"):
        return [(Severity.HIGH, "the Docker socket (host root equivalent)")]
    if src in ("/", "~") or re.fullmatch(r"[A-Za-z]:/?", src) or src.rstrip("/") in ("/home", "/Users", "/root") \
            or re.fullmatch(r"(?i)[a-z]:/users", src):
        return [(Severity.HIGH, "your whole home folder" if src == "~" else f"the host folder {src} (all home folders)")]
    if not src.startswith("~/"):
        return []
    rel = src[2:]
    return [(Severity.MEDIUM, label) for loc, label in CRED_LOCS
            if loc == rel or loc.startswith(rel + "/") or rel.startswith(loc + "/")]


def _line(text: str, needle: str, default: int = 1) -> int:
    for n in (json.dumps(needle)[1:-1], needle):
        i = text.find(n) if n else -1
        if i >= 0:
            return text.count("\n", 0, i) + 1
    return default


def _key_line(text: str, key: str) -> int:
    m = re.search(r'["\']?' + re.escape(key) + r'["\']?\s*:', text)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def _read(p: Path) -> str | None:
    try:
        if not fsutil.is_file(p) or p.stat().st_size > MAX_FILE:
            return None
        return p.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def load_jsonc(text: str):
    if not text.strip():
        return {}
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(discover._strip_jsonc(text))


def _is_cred_name(n: str) -> bool:
    from .access import is_cred_name
    return n != "SSH_AUTH_SOCK" and is_cred_name(n)


# ------------------------------------------------------------------ boundary model
@dataclass
class Mount:
    raw: str
    source: str | None          # canonical host path, "<SSH_AUTH_SOCK>", or None (unknown / named volume)
    target: str
    kind: str                   # bind | volume | unknown
    line: int
    origin: str

    def to_dict(self) -> dict:
        return {"source": self.source or "", "raw": self.raw, "target": self.target, "type": self.kind,
                "line": self.line, "origin": self.origin}


@dataclass
class Boundary:
    type: str                   # devcontainer | compose | claude-sandbox | codex-sandbox | docker-sandboxes
    config: str                 # ~-shortened file
    line: int = 1
    agents: list[str] = field(default_factory=list)     # agents it names; [] = any agent run inside it
    condition: str = ""
    covers: str = ""
    reads: str = ""
    writes: str = ""
    network: str = ""
    project: str = ""
    mounts: list[Mount] = field(default_factory=list)
    env: list[tuple[str, str, int]] = field(default_factory=list)   # (container var, host var, line)
    env_passthrough_all: list[str] = field(default_factory=list)    # host var names passed as-is
    unknown: list[str] = field(default_factory=list)                # why reach can't be decided
    notes: list[str] = field(default_factory=list)
    docker_sock: bool = False
    claude: dict = field(default_factory=dict)
    sbx_bindings: int = 0
    runtime: str = ""            # --runtime / compose runtime: (e.g. sysbox-runc)
    escape: str = ""             # why the container runtime doesn't hold (asca.sysbox.boundary_risk)

    @property
    def id(self) -> str:
        return f"{self.type}:{self.config}"

    def label(self) -> str:
        return {"devcontainer": "dev container", "compose": "dev container (compose)",
                "claude-sandbox": "Claude Code Bash sandbox", "codex-sandbox": "Codex sandbox",
                "docker-sandboxes": "Docker Sandboxes"}[self.type] + f" ({self.config})"


# ------------------------------------------------------------------ dev containers
def _mount_string(s: str) -> dict:
    out: dict = {}
    for part in s.split(","):
        k, _, v = part.partition("=")
        k = k.strip().lower()
        if k in ("source", "src"):
            out["source"] = v.strip()
        elif k in ("target", "destination", "dst"):
            out["target"] = v.strip()
        elif k == "type":
            out["type"] = v.strip().lower()
        elif k in ("readonly", "ro"):
            out["readonly"] = True
    return out


def _short_volume(s: str) -> tuple[str, str]:
    """'src:dst[:mode]' (Windows 'C:\\x:/y' too) -> (src, dst); ('', s) for an anonymous volume."""
    drive = ""
    if re.match(r"^[A-Za-z]:[\\/]", s):
        drive, s = s[:2], s[2:]
    parts = s.split(":")
    if len(parts) == 1:
        return ("", drive + parts[0]) if not drive else (drive + parts[0], "")
    return drive + parts[0], parts[1]


def _looks_path(s: str) -> bool:
    return bool(s) and (s.startswith(("/", ".", "~", "$", "\\")) or bool(re.match(r"^[A-Za-z]:[\\/]", s)))


def _add_mount(b: Boundary, raw_src: str, target: str, kind: str, line: int, origin: str, home: Path, base: Path,
               project: Path, compose: bool = False) -> None:
    if not raw_src:
        return
    if kind == "volume" or (kind == "" and not _looks_path(raw_src)):
        b.mounts.append(Mount(raw_src, None, target, "volume", line, origin))
        return
    e = expand(raw_src, project, compose=compose)
    src = canon(e, home, base) if e is not None else None
    b.mounts.append(Mount(raw_src, src, target, "bind" if kind in ("bind", "") else kind, line, origin))
    if src is None:
        b.unknown.append(f"mount source {raw_src} depends on a variable asca can't resolve")


def _env_value(b: Boundary, name: str, value, line: int) -> None:
    if not isinstance(value, str):
        return
    for m in _VAR.finditer(value):
        if m.group(1) in ("localEnv", "env"):
            b.env.append((name, m.group(2), line))


def _run_args(b: Boundary, args: list, text: str, home: Path, base: Path, project: Path) -> None:
    args = [str(a) for a in args if isinstance(a, (str, int))]
    i = 0
    while i < len(args):
        a = args[i]
        flag, val = (a.split("=", 1) + [""])[:2] if a.startswith("--") and "=" in a else (a, None)
        if a.startswith("-v") and len(a) > 2 and a[2] != "=":
            flag, val = "-v", a[2:]
        elif a.startswith("-v="):
            flag, val = "-v", a[3:]
        elif a.startswith("-e") and len(a) > 2 and a[2] != "=":
            flag, val = "-e", a[2:]
        elif a.startswith("-e="):
            flag, val = "-e", a[3:]
        if flag in ("-v", "--volume", "--mount", "-e", "--env", "--env-file", "--runtime") and val is None:
            val = args[i + 1] if i + 1 < len(args) else ""
            i += 1
        line = _line(text, val or a)
        if flag in ("-v", "--volume"):
            src, dst = _short_volume(val)
            _add_mount(b, src, dst, "", line, "runArgs", home, base, project)
        elif flag == "--mount":
            m = _mount_string(val)
            _add_mount(b, m.get("source", ""), m.get("target", ""), m.get("type", ""), line, "runArgs", home, base,
                       project)
        elif flag in ("-e", "--env"):
            k, eq, v = val.partition("=")
            if eq:
                _env_value(b, k, v, line)
            elif k:
                b.env.append((k, k, line))
                b.env_passthrough_all.append(k)
        elif flag == "--env-file":
            b.unknown.append(f"--env-file {val} passes a file's variables (not read)")
        elif flag == "--privileged":
            b.unknown.append("runs privileged (--privileged): it can reach host devices")
        elif flag == "--runtime":
            b.runtime = val.strip()
        i += 1


def parse_devcontainer(path: Path, home: Path, project: Path, short) -> list[Boundary]:
    text = _read(path)
    if text is None:
        return []
    b = Boundary("devcontainer", short(path), project=short(project))
    try:
        doc = load_jsonc(text)
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        b.unknown.append("devcontainer.json couldn't be parsed")
        b.reads = "unknown (file couldn't be parsed)"
        return [b]
    low = text.lower()
    b.agents = [a for a, rx in _AGENT_MARKERS if re.search(rx, low)]
    base = path.parent
    out = [b]
    compose = doc.get("dockerComposeFile")
    if compose:
        b.type = "compose"
        files = compose if isinstance(compose, list) else [compose]
        svc = doc.get("service")
        for f in files:
            if isinstance(f, str):
                cp = Path(os.path.normpath(str(base / f.replace("\\", "/"))))
                _compose(b, cp, str(svc or ""), home, project, short)
    else:
        wm = doc.get("workspaceMount")
        if isinstance(wm, str) and wm.strip():
            m = _mount_string(wm)
            _add_mount(b, m.get("source", ""), m.get("target", ""), m.get("type", "bind"), _line(text, wm),
                       "workspaceMount", home, base, project)
        else:
            b.mounts.append(Mount("${localWorkspaceFolder}", canon(project.as_posix(), home), "workspace", "bind",
                                  1, "default workspace"))
    for m in doc.get("mounts") or [] if isinstance(doc.get("mounts"), list) else []:
        if isinstance(m, str):
            d = _mount_string(m)
            _add_mount(b, d.get("source", ""), d.get("target", ""), d.get("type", ""), _line(text, m), "mounts",
                       home, base, project)
        elif isinstance(m, dict):
            src = str(m.get("source") or "")
            _add_mount(b, src, str(m.get("target") or ""), str(m.get("type") or "").lower(), _line(text, src),
                       "mounts", home, base, project)
    if isinstance(doc.get("runArgs"), list):
        _run_args(b, doc["runArgs"], text, home, base, project)
    for key in ("containerEnv", "remoteEnv"):
        envd = doc.get(key)
        for k, v in (envd.items() if isinstance(envd, dict) else []):
            _env_value(b, str(k), v, _line(text, v) if isinstance(v, str) else _key_line(text, key))
    if doc.get("privileged") is True:
        b.unknown.append("runs privileged (\"privileged\": true): it can reach host devices")
    feats = doc.get("features")
    for fid in (feats if isinstance(feats, dict) else {}):
        name = re.sub(r"[:@].*$", "", str(fid))
        line = _line(text, str(fid))
        short_name = next((name[len(p):] for p in _FEATURE_PREFIXES if name.startswith(p)),
                          name if name in OFFICIAL_FEATURES else None)   # legacy bare ids ("docker-in-docker")
        if short_name in _DOCKER_SOCK_FEATURES:
            b.mounts.append(Mount("/var/run/docker.sock", "/var/run/docker.sock", "/var/run/docker-host.sock", "bind",
                                  line, f"feature {short_name}"))
        elif short_name == "docker-in-docker":
            b.unknown.append("the docker-in-docker feature runs the container privileged (host devices reachable)")
        elif short_name in OFFICIAL_FEATURES or name in _KNOWN_THIRD_PARTY:
            continue
        else:
            b.unknown.append(f"feature {name} can add mounts asca doesn't read")
    _finish_container(b)
    return out


def _compose(b: Boundary, cp: Path, svc: str, home: Path, project: Path, short) -> None:
    text = _read(cp)
    b.notes.append(f"compose file {short(cp)}" + (f", service {svc}" if svc else ""))
    if text is None:
        b.unknown.append(f"compose file {short(cp)} not found or unreadable")
        return
    try:
        doc = yamlmini.load(text)
    except (ValueError, yamlmini.YamlError):
        b.unknown.append(f"compose file {short(cp)} couldn't be parsed")
        return
    services = doc.get("services") if isinstance(doc, dict) else None
    s = services.get(svc) if isinstance(services, dict) and svc else None
    if not isinstance(s, dict):
        if svc:
            b.unknown.append(f"service {svc} not in {short(cp)}")
        return
    base = cp.parent
    origin = f"{short(cp)} services.{svc}.volumes"
    for v in s.get("volumes") or [] if isinstance(s.get("volumes"), list) else []:
        if isinstance(v, str):
            src, dst = _short_volume(v)
            _add_mount(b, src, dst, "", _line(text, v), origin, home, base, project, compose=True)
        elif isinstance(v, dict):
            src = str(v.get("source") or "")
            _add_mount(b, src, str(v.get("target") or ""), str(v.get("type") or "volume").lower(), _line(text, src),
                       origin, home, base, project, compose=True)
    env = s.get("environment")
    items = env.items() if isinstance(env, dict) else \
        [(str(x).partition("=")[0], str(x).partition("=")[2] if "=" in str(x) else None) for x in env] \
        if isinstance(env, list) else []
    for k, v in items:
        line = _line(text, str(k))
        if v is None:
            b.env.append((str(k), str(k), line))
            b.env_passthrough_all.append(str(k))
            continue
        for m in re.finditer(r"\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|\$([A-Za-z_][A-Za-z0-9_]*)", str(v)):
            b.env.append((str(k), m.group(1) or m.group(2), line))
    if s.get("env_file"):
        b.unknown.append("env_file passes a file's variables into the service (not read)")
    if s.get("privileged") is True:
        b.unknown.append("the service runs privileged: it can reach host devices")
    if isinstance(s.get("runtime"), str):
        b.runtime = s["runtime"].strip()


def _finish_container(b: Boundary) -> None:
    b.docker_sock = any(m.source and exposure(m.source) and "Docker socket" in exposure(m.source)[0][1]
                        for m in b.mounts)
    b.covers = "everything the agent runs inside the container"
    if b.docker_sock:
        b.reads = "everything on the host (the Docker socket is mounted)"
    elif b.unknown:
        b.reads = "the workspace and its mounts; unknown beyond that: " + "; ".join(b.unknown[:3])
    else:
        b.reads = "the workspace and the mounts listed"
    b.writes = b.reads
    b.network = "not limited by the dev container"
    b.notes.append("VS Code's Dev Containers extension also reuses your git credential helper and forwards a running "
                   "SSH agent; other tools may inject their own mounts")


def container_findings(b: Boundary, cfg_path: str) -> list[Finding]:
    out: list[Finding] = []
    seen = set()
    who = ", ".join(b.agents) if b.agents else "any agent run in it"

    def add(sev, what, line, target, detail, fix, loc_file=None):
        loc = f"{loc_file or cfg_path}:{line}"
        subj = f"{b.config}:{target}"
        if (loc, subj) in seen:
            return
        seen.add((loc, subj))
        out.append(Finding(rule=RULE, category="agent-config", severity=sev,
                           title=f"{b.label()} re-exposes {what}", location=loc, subject=subj,
                           detail=detail + f" Applies to: {who}.", remediation=fix))
    for m in b.mounts:
        if not m.source or m.kind == "volume":
            continue
        for sev, what in exposure(m.source):
            loc_file = None
            if m.origin.endswith(".volumes"):
                loc_file = m.origin.split(" services.", 1)[0]
            if "Docker socket" in what:
                fix = ("Remove the Docker socket mount (or the docker-outside-of-docker feature) and use the "
                       "docker-in-docker feature or a rootless remote builder instead; anything that can talk to "
                       "the socket can start a container that mounts / from the host.")
            elif "SSH agent" in what:
                fix = ("Drop the SSH_AUTH_SOCK mount if the agent doesn't need git over SSH; otherwise load only a "
                       "deploy key into a separate agent (`ssh-agent -a /tmp/agent-ci.sock`) and mount that one.")
            elif "home" in what or "host folder" in what:
                fix = ("Mount only the project folder (and named volumes for caches); never the home folder or /.")
            else:
                fix = ("Remove this mount and rebuild the container. If the agent needs the service, give it a scoped, "
                       "short-lived credential for this project (an SSO/role session, a fine-grained token) through "
                       "your secret manager instead of your personal credential folder.")
            add(sev, what, m.line, what.split(" (")[0] if "(" not in what else what,
                f"{m.origin}: {m.raw} -> {m.target or '?'} makes {what} readable inside the container, so the boundary "
                f"doesn't hold for it.", fix, loc_file)
    for k, host, line in b.env:
        if host == "SSH_AUTH_SOCK" or k == "SSH_AUTH_SOCK":
            add(Severity.MEDIUM, "your SSH agent (SSH_AUTH_SOCK)", line, "env SSH_AUTH_SOCK",
                f"{k} is set from the host's SSH_AUTH_SOCK, so processes inside can ask your SSH agent to sign.",
                "Remove the SSH_AUTH_SOCK passthrough unless the agent needs git over SSH; prefer a deploy key.")
        elif _is_cred_name(host) or _is_cred_name(k):
            add(Severity.MEDIUM, f"the credential variable {host}", line, f"env {host}",
                f"{k} inside the container is set from your host variable {host}, so every process in the container "
                f"(and the agent) can read it.",
                f"Remove {k} from the container's environment, or pass a scoped, short-lived token for this project "
                f"instead of your personal {host}.")
    return out


# ------------------------------------------------------------------ Claude Code sandbox settings
def _claude_entry_path(e: str, home: Path, rel_base: Path) -> str | None:
    e = str(e).strip()
    if e.startswith("//"):
        e = e[1:]
    e = re.sub(r"/\*\*$", "", e)
    if e.startswith("~") or e.startswith("/"):
        return canon(e, home)
    return canon(e.lstrip("./") if e not in (".", "./") else ".", home, rel_base) if e else None


def claude_boundaries(home: Path, env: dict, projects: list[Path], short, root: Path) -> list[Boundary]:
    cdir = Path(env["CLAUDE_CONFIG_DIR"]).expanduser() if env.get("CLAUDE_CONFIG_DIR") else home / ".claude"
    managed = [p for p in fsutil.system(root / "Library" / "Application Support" / "ClaudeCode" / "managed-settings.json",
                                        root / "etc" / "claude-code" / "managed-settings.json") if fsutil.is_file(p)]
    user = cdir / "settings.json"

    def load(p: Path):
        t = _read(p)
        try:
            d = load_jsonc(t) if t is not None else None
        except ValueError:
            return None, None
        return (d if isinstance(d, dict) else None), t
    user_doc, user_text = load(user)
    man = [(p, *load(p)) for p in managed]
    scopes_global = [("managed", p, d, t) for p, d, t in man if d] + \
                    ([("user", user, user_doc, user_text)] if user_doc else [])
    out = []
    b = _claude_effective(scopes_global, home, cdir, None, short)
    if b:
        out.append(b)
    for pr in projects:
        proj = []
        for n, kind in (("settings.local.json", "local"), ("settings.json", "project")):
            p = pr / ".claude" / n
            d, t = load(p)
            if d and isinstance(d.get("sandbox"), dict):
                proj.append((kind, p, d, t))
        if proj:
            scopes = [s for s in scopes_global if s[0] == "managed"] + proj + \
                     [s for s in scopes_global if s[0] == "user"]
            b = _claude_effective(scopes, home, cdir, pr, short)
            if b:
                out.append(b)
    return out


def _claude_effective(scopes, home: Path, cdir: Path, project: Path | None, short) -> Boundary | None:
    enabled, src = None, None
    for kind, p, d, t in scopes:
        sb = d.get("sandbox")
        if isinstance(sb, dict) and isinstance(sb.get("enabled"), bool):
            enabled, src = sb["enabled"], (p, t)
            break
    if not enabled:
        return None
    deny, allow, writes, domains, excluded, envdeny = [], [], [], [], [], []
    preset, fs_disabled, block, unsandboxed = None, False, False, True
    for kind, p, d, t in scopes:
        rel = project if kind in ("project", "local") and project else cdir
        sb = d.get("sandbox") if isinstance(d.get("sandbox"), dict) else {}
        fs = sb.get("filesystem") if isinstance(sb.get("filesystem"), dict) else {}
        cr = sb.get("credentials") if isinstance(sb.get("credentials"), dict) else {}
        net = sb.get("network") if isinstance(sb.get("network"), dict) else {}
        for e in fs.get("denyRead") or [] if isinstance(fs.get("denyRead"), list) else []:
            if (x := _claude_entry_path(e, home, rel)):
                deny.append(x)
        for e in fs.get("allowRead") or [] if isinstance(fs.get("allowRead"), list) else []:
            if (x := _claude_entry_path(e, home, rel)):
                allow.append(x)
        for e in fs.get("allowWrite") or [] if isinstance(fs.get("allowWrite"), list) else []:
            if (x := _claude_entry_path(e, home, rel)):
                writes.append(x)
        for e in cr.get("files") or [] if isinstance(cr.get("files"), list) else []:
            if isinstance(e, dict) and e.get("mode") in ("deny", "mask") and (x := _claude_entry_path(
                    e.get("path", ""), home, rel)):
                deny.append(x)
        for e in cr.get("envVars") or [] if isinstance(cr.get("envVars"), list) else []:
            if isinstance(e, dict) and e.get("mode") in ("deny", "mask") and e.get("name"):
                envdeny.append(str(e["name"]))
        if kind in ("managed", "user"):
            if cr.get("preset") in ("standard", "none") and preset is None:
                preset = cr["preset"]          # managed comes first in scopes, so it wins
            if fs.get("disabled") is True:
                fs_disabled = True
        domains += [str(x) for x in net.get("allowedDomains") or [] if isinstance(net.get("allowedDomains"), list)]
        excluded += [str(x) for x in sb.get("excludedCommands") or [] if isinstance(sb.get("excludedCommands"), list)]
        if sb.get("allowUnsandboxedCommands") is False:
            unsandboxed = False
        perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
        if perms.get("blockReadsOutsideWorkingDirectories") is True:
            block = True
        for r in perms.get("deny") or [] if isinstance(perms.get("deny"), list) else []:
            m = re.fullmatch(r"\s*Read\((.+)\)\s*", str(r))
            if m and (x := _claude_entry_path(m.group(1), home, project or home)):
                deny.append(x)
    preset = preset or "standard"
    read_deny = []
    for kind, p, d, t in scopes:
        perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
        for r in perms.get("deny") or [] if isinstance(perms.get("deny"), list) else []:
            m = re.fullmatch(r"\s*Read\((.+)\)\s*", str(r))
            if m and (x := _claude_entry_path(m.group(1), home, project or home)):
                read_deny.append(x)
    p, t = src
    b = Boundary("claude-sandbox", short(p), line=_key_line(t or "", "enabled"), agents=["Claude Code"],
                 project=short(project) if project else "")
    b.condition = f"Claude Code sessions in {short(project)}" if project else "every Claude Code session"
    b.covers = "Bash, PowerShell and Monitor commands only (Read/Edit tools, hooks and MCP servers run outside it)"
    if fs_disabled:
        b.reads = "not limited (sandbox.filesystem.disabled)"
    else:
        b.reads = ("sandboxed commands read most files; hidden: " +
                   ("home folder outside the working directories (blockReadsOutsideWorkingDirectories)"
                    if block else "") +
                   ("" if preset == "none" else ("; " if block else "") + "the default credential locations "
                    "(v2.1.341+)") + (f"; denyRead {len(deny)} path(s)" if deny else ""))
    b.writes = "working directory, temp folder" + (f" and {len(writes)} more (allowWrite)" if writes else "")
    b.network = ("allowed domains: " + ", ".join(domains[:5]) + (" …" if len(domains) > 5 else "")) if domains \
        else "only hosts you approve (allowed list empty)"
    if excluded:
        b.notes.append("excludedCommands run outside the sandbox: " + ", ".join(excluded[:5]))
    if unsandboxed:
        b.notes.append("Claude can retry a blocked command outside the sandbox (allowUnsandboxedCommands is not false)")
    b.claude = {"deny": deny, "allow": allow, "writes": writes, "preset": preset, "fs_disabled": fs_disabled,
                "block": block, "env_deny": envdeny, "read_deny": read_deny}
    return b


def claude_shell(b: Boundary, path: str | None, name: str, in_file: bool) -> tuple[str, str]:
    c = b.claude
    if not in_file:
        if name in c["env_deny"]:
            return "hidden", "removed from sandboxed commands' environment (credentials.envVars)"
        return "readable", "sandboxed commands inherit Claude Code's environment"
    if path is None:
        return "unknown", "asca couldn't tell which file it's in"
    if c["fs_disabled"]:
        return "readable", "filesystem isolation is off (sandbox.filesystem.disabled)"
    if any(path == a for a in c["allow"]):
        return "readable", "re-opened with sandbox.filesystem.allowRead"
    if any(_under(path, d) for d in c["deny"]):
        return "hidden", "denyRead / credentials.files / a Read() deny rule covers it"
    if c["preset"] != "none" and path.startswith("~/") and any(_under(path, "~/" + h) for h in CLAUDE_HIDDEN):
        return "hidden", "a credential location the sandbox hides by default (Claude Code v2.1.341+)"
    if c["block"] and path.startswith("~"):
        return "hidden", "blockReadsOutsideWorkingDirectories denies the home folder to sandboxed commands"
    return "readable", "the sandbox lets commands read most files"


# ------------------------------------------------------------------ Codex
def _uncomment(line: str) -> str:
    q = ""
    for i, ch in enumerate(line):
        if q:
            q = "" if ch == q else q
        elif ch in "\"'":
            q = ch
        elif ch == "#":
            return line[:i]
    return line


def _toml(text: str) -> dict:
    try:
        import tomllib
        return tomllib.loads(text)
    except ImportError:
        pass
    doc: dict = {}
    cur = doc
    for line in text.splitlines():
        s = _uncomment(line).strip()
        if not s:
            continue
        m = re.fullmatch(r"\[([^\[\]]+)\]", s)
        if m:
            cur = doc
            for part in re.findall(r'"([^"]*)"|\'([^\']*)\'|([^.\s]+)', m.group(1)):
                k = next(x for x in part if x)
                cur = cur.setdefault(k, {})
            continue
        m = re.fullmatch(r"""([A-Za-z0-9_\-]+|"[^"]*")\s*=\s*(.+)""", s)
        if m:
            k, v = m.group(1).strip('"'), m.group(2).strip()
            if re.fullmatch(r"""(["']).*\1""", v):
                cur[k] = v[1:-1]
            elif v in ("true", "false"):
                cur[k] = v == "true"
            elif v.startswith("["):
                cur[k] = re.findall(r"""["']([^"']*)["']""", v)
    return doc


def codex_boundary(home: Path, env: dict, short) -> Boundary | None:
    p = (Path(env["CODEX_HOME"]).expanduser() if env.get("CODEX_HOME") else home / ".codex") / "config.toml"
    text = _read(p)
    if text is None:
        return None
    try:
        doc = _toml(text)
    except ValueError:
        b = Boundary("codex-sandbox", short(p), agents=["Codex CLI"])
        b.unknown.append("config.toml couldn't be parsed")
        b.reads = "unknown"
        return b
    mode, key = doc.get("sandbox_mode"), "sandbox_mode"
    prof = doc.get("profile")
    profs = doc.get("profiles") if isinstance(doc.get("profiles"), dict) else {}
    if isinstance(prof, str) and isinstance(profs.get(prof), dict) and profs[prof].get("sandbox_mode"):
        mode, key = profs[prof]["sandbox_mode"], f"profiles.{prof}.sandbox_mode"
    perms = doc.get("default_permissions")
    if not mode and not perms:
        return None
    b = Boundary("codex-sandbox", short(p), line=_key_line(text, "default_permissions" if perms else "sandbox_mode"),
                 agents=["Codex CLI"])
    b.covers = "commands Codex runs (MCP servers run in their own processes, outside it)"
    if isinstance(perms, str) and perms:
        builtin = {":read-only": "read-only", ":workspace": "workspace-write", ":danger-full-access":
                   "danger-full-access"}
        if perms in builtin:
            mode, key = builtin[perms], "default_permissions"
        else:
            b.unknown.append(f"custom permission profile {perms} can deny reads; asca doesn't evaluate profiles")
            b.reads = f"set by permission profile {perms} (not evaluated)"
            b.writes = b.network = "set by the profile"
            b.condition = f"default_permissions = {perms}"
            return b
    b.condition = f"{key} = {mode}"
    sww = doc.get("sandbox_workspace_write") if isinstance(doc.get("sandbox_workspace_write"), dict) else {}
    if mode == "danger-full-access":
        b.reads, b.writes, b.network = "not limited", "not limited", "not limited"
    elif mode in ("read-only", "workspace-write"):
        b.reads = "not limited: Codex's sandbox modes limit writes and network, not reads"
        roots = sww.get("writable_roots") if isinstance(sww.get("writable_roots"), list) else []
        b.writes = "none" if mode == "read-only" else "the workspace" + (f" and {len(roots)} writable_roots"
                                                                       if roots else "")
        b.network = "on (sandbox_workspace_write.network_access)" if mode == "workspace-write" and \
            sww.get("network_access") is True else "off unless approved"
    else:
        b.unknown.append(f"unrecognised sandbox_mode {mode!r}")
        b.reads = "unknown"
    return b


# ------------------------------------------------------------------ Docker Sandboxes
def sbx_boundary(home: Path, env: dict, short, installs: list[dict] | None) -> Boundary | None:
    from . import sbx
    path = sbx.bindings_path(home, env)
    installs = installs or []
    if not installs and not fsutil.is_file(path):
        return None
    b = Boundary("docker-sandboxes", installs[0]["where"] if installs else short(path))
    b.condition = "agents you start with `sbx run`"
    b.covers = "everything the agent runs in the sandbox microVM (local stdio MCP servers run on the host)"
    b.reads = "the workspace you mount (sbx run mounts the current folder) and the shared skills store"
    b.writes = "the mounted workspace (read-only in --clone mode)"
    b.network = "only allowed hosts (sbx policy ls)"
    b.notes.append("SSH agent forwarding is on by default: processes in the sandbox can ask your SSH agent to sign")
    text = _read(path)
    if text:
        try:
            doc = yamlmini.load(text)
            binds = doc.get("bindings") if isinstance(doc, dict) else None
            b.sbx_bindings = len(binds) if isinstance(binds, dict) else 0
        except ValueError:
            pass
    if b.sbx_bindings:
        b.notes.append(f"{b.sbx_bindings} stored key(s) usable through the host proxy (never readable inside)")
    return b


# ------------------------------------------------------------------ discovery + reach
def project_roots(home: Path, env: dict, repos: list[Path]) -> list[Path]:
    out: list[Path] = []
    text = _read(home / ".claude.json")
    try:
        d = json.loads(text) if text else {}
    except ValueError:
        d = {}
    for k in (d.get("projects") or {}) if isinstance(d, dict) and isinstance(d.get("projects"), dict) else {}:
        out.append(Path(k))
    ctext = _read((Path(env["CODEX_HOME"]).expanduser() if env.get("CODEX_HOME") else home / ".codex") / "config.toml")
    if ctext:
        try:
            cd = _toml(ctext)
        except ValueError:
            cd = {}
        for k in cd.get("projects") or {} if isinstance(cd.get("projects"), dict) else {}:
            out.append(Path(k))
    if fsutil.HOME_ONLY:
        out = [p for p in out if fsutil.inside(p, home)]
    if repos:
        out += [r.expanduser() for r in repos] + discover.find_repos(repos)
    seen, uniq = set(), []
    for p in out:
        k = str(p)
        if k not in seen and fsutil.is_dir(p):
            seen.add(k)
            uniq.append(p)
    return uniq


def devcontainer_files(root: Path) -> list[Path]:
    out = [root / ".devcontainer.json", root / ".devcontainer" / "devcontainer.json"]
    try:
        out += sorted(d / "devcontainer.json" for d in (root / ".devcontainer").iterdir() if d.is_dir())
    except OSError:
        pass
    return [p for p in out if fsutil.is_file(p)]


def cred_path(c, home: Path) -> str | None:
    src = c.source
    m = re.search(r" in (\S.*)$", src)
    if m:
        src = m.group(1)
    src = re.sub(r"\s*\(.*\)$", "", src)
    src = re.sub(r":\d+$", "", src)
    src = src.replace("\\", "/")
    if src.startswith(("~", "/")) or _DRIVE.match(src):
        return canon(src, home)
    return None


def verdict(b: Boundary, c, home: Path) -> dict:
    """{inside: yes|no|unknown, why[, sandboxed_shell]} for one credential the agent reaches as you."""
    path = cred_path(c, home) if c.in_file else None
    if b.type == "claude-sandbox":
        shell, why = claude_shell(b, path, c.name, c.in_file)
        rd = c.in_file and path and any(_under(path, d) for d in b.claude.get("read_deny", []))
        return {"inside": YES, "sandboxed_shell": shell,
                "why": {"hidden": "sandboxed Bash can't read it", "readable": "sandboxed Bash can read it too",
                        "unknown": "sandboxed Bash: unknown"}[shell] + f" ({why}); but " +
                       ("while Claude's Read tool is denied it, " if rd else "Claude's Read tool, ") +
                       "hooks and MCP servers run outside the sandbox"}
    if b.type == "codex-sandbox":
        if b.unknown:
            return {"inside": UNK, "why": "; ".join(b.unknown)}
        return {"inside": YES, "why": "Codex's sandbox limits writes and network, not reads"}
    if b.type == "docker-sandboxes":
        if not c.in_file:
            return {"inside": UNK, "why": "whether this shell's variables reach the sandbox depends on how you start it"}
        if path and path.startswith("~"):
            return {"inside": NO, "why": "host files outside the mounted workspace are blocked; unless you start "
                                         "sbx run in a folder that contains it (never in ~)"}
        return {"inside": UNK, "why": "depends on the workspace you mount"}
    v = _container_verdict(b, c, path)
    if b.escape and v["inside"] == NO:
        return {"inside": UNK, "why": f"{v['why']}; but {b.escape}"}
    return v


def _container_verdict(b: Boundary, c, path: str | None) -> dict:
    """dev container / compose"""
    passed = {h for _k, h, _l in b.env} | set(b.env_passthrough_all)
    if c.name in passed:
        return {"inside": YES, "why": "passed into the container's environment"}
    if not c.in_file:
        if b.unknown and any("env" in u for u in b.unknown):
            return {"inside": UNK, "why": "an env file is passed to the container (not read)"}
        return {"inside": NO, "why": "your shell's variables aren't passed into the container"}
    if b.docker_sock:
        return {"inside": YES, "why": "the Docker socket is mounted: the container can start another one that "
                                      "mounts this file"}
    if path is None:
        return {"inside": UNK, "why": "asca couldn't tell which file it's in"}
    for m in b.mounts:
        if m.source and m.kind != "volume" and _under(path, m.source):
            return {"inside": YES, "why": f"mounted into the container ({m.origin})"}
    if path in _GIT_HELPER:
        return {"inside": UNK, "why": "VS Code's Dev Containers extension reuses your local git credential helper "
                                      "inside the container"}
    if b.unknown:
        return {"inside": UNK, "why": "; ".join(b.unknown[:2])}
    return {"inside": NO, "why": "not mounted into the container"}


def apply_runtime_risk(b: Boundary, risk: dict | None) -> None:
    """Mark a container boundary whose runtime is a Sysbox affected by SyncJack (see asca.sysbox.boundary_risk)."""
    if not risk or b.type not in ("devcontainer", "compose"):
        return
    why = risk.get("eci") or ""
    if not why and risk.get("sysbox") and (b.runtime == "sysbox-runc" or (not b.runtime and risk.get("sysbox_default"))):
        why = risk["sysbox"]
    if why:
        b.escape = why
        b.notes.append(why)
    elif risk.get("eci_unknown"):
        b.notes.append(risk["eci_unknown"])


def collect(home: Path, env: dict, short, *, repos: list[Path] | None = None, root: Path = Path("/"),
            sbx_installs: list[dict] | None = None,
            runtime_risk: dict | None = None) -> tuple[list[Boundary], list[Finding]]:
    projects = project_roots(home, env, repos or [])
    bounds: list[Boundary] = []
    findings: list[Finding] = []
    for pr in projects:
        for f in devcontainer_files(pr):
            for b in parse_devcontainer(f, home, pr, short):
                apply_runtime_risk(b, runtime_risk)
                bounds.append(b)
                findings += container_findings(b, short(f))
    bounds += claude_boundaries(home, env, projects, short, root)
    cb = codex_boundary(home, env, short)
    if cb:
        bounds.append(cb)
    sb = sbx_boundary(home, env, short, sbx_installs)
    if sb:
        bounds.append(sb)
    findings.sort(key=lambda f: (-int(f.severity), f.location, f.subject))
    return bounds, findings
