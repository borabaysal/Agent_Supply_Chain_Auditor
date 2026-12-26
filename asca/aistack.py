"""Self-hosted AI gateways and apps next to your agents (the ARTEX playbook), rules ``aistack.*``.

Grounding: Amazon Threat Intelligence (Nov 13 2026) captured the working memory of ARTEX attack agents. They
fingerprint LLM gateways and AI app builders (LiteLLM, One API, New API, Dify, Langflow, RAGFlow, Open WebUI,
LobeChat, Ollama ...), pull the provider keys those apps hold, validate them and spend them on more hunting.
Their playbook: claimable unfinished installs, anonymous management endpoints, default admin credentials such
as "the LiteLLM default master key", Langflow CVE-2025-3248 and RAGFlow CVE-2026-28797.

Everything here is read as text. Nothing is started, nothing is contacted, no container is inspected.

| What | Where it is read | Severity |
|---|---|---|
| LiteLLM ``master_key`` / ``LITELLM_MASTER_KEY`` equal to ``sk-1234``, the value LiteLLM's own example config and ``.env.example`` shipped (v1.72/v1.74 stable tags) | proxy config YAML, ``.env``, compose ``environment`` | high, critical when published on all interfaces |
| LiteLLM proxy config with no master key at all (no auth on the proxy) | proxy config YAML, nothing in ``.env``/compose next to it | low, high when published on all interfaces |
| Open WebUI ``WEBUI_AUTH=False`` (no login) | ``.env``, compose | high, critical when published |
| Open WebUI open sign-up straight to a working role (``DEFAULT_USER_ROLE=user``/``admin``) | ``.env``, compose | medium (admin: high), +1 when published |
| ``OLLAMA_HOST`` bound to all interfaces (Ollama has no authentication) | shell profiles, launchd plists, systemd units, ``/etc/environment``, the environment | high (a specific address: medium) |
| A known AI gateway/app image whose ports compose publishes on all interfaces (Docker's published ports also bypass ufw/firewalld) | compose files | medium (Ollama: high) |
| Langflow < 1.3.0 (CVE-2025-3248, unauthenticated RCE, CISA KEV) and RAGFlow v0.24.0 (CVE-2026-28797) | site-packages metadata, compose image tags | critical |
| MONAI Label < 0.8.6 (CVE-2026-133968, exploited as a zero-day by Cairn agents, CISA KEV) and < 0.8.8 (two more critical RCEs) | ``monailabel`` dist-info, ``projectmonai/monailabel`` image tags | critical |
| MONAI Label without ``MONAI_LABEL_AUTH_ENABLE=True`` (authentication is off by default) | compose service ``environment``, ``.env`` next to it | high, critical when published on all interfaces |
| ARTEX ≤ 0.7.0 (GHSA-9fqx-7xv3-gj58: a target website makes the agent run commands, and ~30 more advisories, fixed in 0.7.1) | ``ghcr.io/baarai/artex`` image tags; for ``artex:local`` (built from a checkout, the default) the top release in the checkout's ``CHANGELOG.md``, when ``go.mod`` is ``github.com/Autumn-27/artex`` | critical |
| ARTEX's panel published on all interfaces (``ARTEX_BIND_ADDR=0.0.0.0`` in ``.env``) | compose + ``.env`` | medium, as for the other apps |
| LiteLLM before 1.108.33 / 1.112.9 / 1.113.7 / 1.114.1 (GHSA-6g5v-v6mm-qqfv: a mixed-case form Content-Type lets any virtual key read the proxy's provider keys and environment) | ``litellm`` dist-info, ``ghcr.io/berriai/litellm*`` image tags (``main-v1.2.3``, ``v1.2.3-stable`` ...; floating tags are skipped) | high, critical when compose publishes that service on all interfaces |
| LiteLLM ``general_settings.parse_request_body_like_route: false`` (brings GHSA-6g5v-v6mm-qqfv back on fixed versions) | proxy config YAML | high |
| Vercel eve >= 0.7.0, < 0.83.0 (GHSA-jhmh-wq24-gp3p: unauthenticated RCE through ``/.well-known/workflow/v1/flow`` when self-hosted with ``eve start``) | ``node_modules/eve/package.json`` in the ``--repos`` repos and global npm folders | high |
| Kiro Crew < 0.8.0 (CVE-2026-149931: crafted content an agent reads runs commands as the gateway account) | ``kirocrew`` dist-info (pipx, or the installer's managed venv ``~/.kiro/crew-venv``), ``ghcr.io/kirodotdev/kirocrew`` image tags | critical |

Compose and ``.env`` files are found under the home folder (depth 4), the ``--repos`` roots and, on POSIX,
``/opt`` and ``/srv`` (depth 3), skipping dependency/cache folders, with a directory budget. Example files
(``*.example``, ``docs/``, ``tests/``) and LiteLLM's own source checkout are skipped.
"""
from __future__ import annotations

import json
import os
import plistlib
import re
from pathlib import Path

from . import agentvers, fsutil, yamlmini
from .model import Finding, Severity, redact

AMAZON = "https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/"
LITELLM_DEFAULT_KEYS = {"sk-1234"}
SYSTEM_DIRS = ["/opt", "/srv"]
DIR_BUDGET = 40000
_SKIP_DIRS = {"node_modules", ".git", ".hg", ".svn", "__pycache__", "site-packages", "dist-packages", ".venv", "venv",
              ".cache", ".npm", ".pnpm-store", ".yarn", ".cargo", ".rustup", ".gradle", ".m2", "go", "Library",
              "AppData", ".Trash", ".local", ".vscode-server", ".cursor-server", ".ollama", "pkgs", ".tox", ".nox",
              "snap", "proc", "sys", ".docker", ".pyenv", ".nvm", ".bun", ".deno", "build", "dist", "target"}
_SKIP_PARTS = {"docs", "doc", "tests", "test", "examples", "example", "cookbook", "fixtures", "samples"}
_COMPOSE = re.compile(r"^(?:docker-)?compose(?:\.[\w.-]+)?\.ya?ml$", re.I)
_ENV = re.compile(r"^\.env(?:\.(?:local|prod|production|docker))?$")
_YAML_CFG = re.compile(r"(?:litellm|config|proxy).*\.ya?ml$", re.I)

# image regex -> product. dify/ragflow-style stacks put nginx in front: see _FRONTED.
PRODUCTS = [
    (re.compile(r"berriai/litellm|(?:^|/)litellm/litellm"), "LiteLLM"),
    (re.compile(r"(?:^|/)ollama/ollama"), "Ollama"),
    (re.compile(r"open-webui/open-webui"), "Open WebUI"),
    (re.compile(r"langflowai/langflow"), "Langflow"),
    (re.compile(r"langgenius/dify-(?:api|web)"), "Dify"),
    (re.compile(r"infiniflow/ragflow"), "RAGFlow"),
    (re.compile(r"(?:justsong|songquanpeng)/one-api"), "One API"),
    (re.compile(r"calciumion/new-api"), "New API"),
    (re.compile(r"labring/fastgpt"), "FastGPT"),
    (re.compile(r"lobehub/lobe-chat"), "LobeChat"),
    (re.compile(r"projectmonai/monailabel"), "MONAI Label"),
    # ARTEX (BaaRai/ARTEX): compose builds `artex:local` from the checkout; 0.7.1 adds ghcr.io images. The
    # runner/worker/egress-proxy images (`artex-runner` …) are its sandbox, not the panel.
    (re.compile(r"(?:^|/)baarai/artex(?=[:@]|$)|^artex(?=[:@]|$)"), "ARTEX"),
    (re.compile(r"(?:^|/)circleci/mcp-server-circleci(?=[:@]|$)"), "CircleCI MCP"),
    (re.compile(r"(?:^|/)kirodotdev/kirocrew(?=[:@]|$)"), "Kiro Crew"),
]
CAIRN = "https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/"
MONAI_RELEASES = "https://github.com/Project-MONAI/MONAILabel/releases"
_FRONTED = {"Dify"}          # its compose publishes the nginx service, not dify-api/dify-web
_PRODUCT_FIX = {
    "LiteLLM": "Set a long random `master_key` and keep the admin UI and `/key/*` routes off the internet.",
    "Ollama": "Ollama has no authentication: publish it on 127.0.0.1 only and put an authenticating proxy in front "
              "if other machines need it.",
    "Open WebUI": "Keep `WEBUI_AUTH` on, set `ENABLE_SIGNUP=False` once your accounts exist.",
    "Dify": "Finish setup before exposing it (the first visitor to /install becomes admin) and set `INIT_PASSWORD`.",
    "One API": "Change the `root` password from the documented default and update past the `isCliRequest` header "
               "bypass Amazon describes.",
    "New API": "Change the default root password and check the `isCliRequest` header bypass Amazon describes.",
    "RAGFlow": "Set `REGISTER_ENABLED=0` once your accounts exist.",
    "MONAI Label": "Set `MONAI_LABEL_AUTH_ENABLE=True` with a Keycloak realm, and run it as an unprivileged user "
                   "that can write only to the datastore.",
    "ARTEX": "Keep `ARTEX_BIND_ADDR=127.0.0.1` (the default) and reach the panel over SSH or Tailscale.",
    "CircleCI MCP": "Keep `REQUIRE_REQUEST_TOKEN=true` (the default) so every request carries a CircleCI token.",
    "Kiro Crew": "Keep the dashboard on 127.0.0.1 (Kiro Crew's advice in CVE-2026-149931) and reach it over SSH or "
                 "Tailscale.",
}
ENDOR_ARTEX = "https://www.endorlabs.com/learn/aartex-ai-pentest-agent-prompt-injection-rce-ghsa-9fqx-7xv3-gj58"
ARTEX_ADVISORIES = "https://github.com/BaaRai/ARTEX/security/advisories"
LITELLM_GHSA = "https://github.com/BerriAI/litellm/security/advisories/GHSA-6g5v-v6mm-qqfv"
EVE_GHSA = "https://github.com/vercel/eve/security/advisories/GHSA-jhmh-wq24-gp3p"
KIROCREW_GHSA = "https://github.com/kirodotdev/KiroCrew/security/advisories/GHSA-gf66-cjq8-86rv"
_LITELLM_SUMMARY = ("a form `Content-Type` written in mixed case makes the proxy's authentication step read the request "
                    "body as empty, so any virtual key (even one limited to a single model) gets past the request-body "
                    "checks: the caller can have the proxy send a model's provider API key to an address the caller "
                    "picks (internal hosts included) and read the proxy's environment variables, including the master "
                    "key, the database URL and cloud credentials (CVSS 9.9)")
VULNS = [  # (product, source, package or image substring, range, ids, summary, fixed)
    ("Langflow", "pypi", "langflow", "< 1.3.0", "CVE-2025-3248",
     "unauthenticated remote code execution via /api/v1/validate/code (CISA KEV)", "1.3.0"),
    ("Langflow", "pypi", "langflow-base", "< 0.3.0", "CVE-2025-3248",
     "unauthenticated remote code execution via /api/v1/validate/code (CISA KEV)", "0.3.0 (langflow 1.3.0)"),
    ("Langflow", "image", "langflowai/langflow", "< 1.3.0", "CVE-2025-3248",
     "unauthenticated remote code execution via /api/v1/validate/code (CISA KEV)", "1.3.0"),
    ("RAGFlow", "image", "infiniflow/ragflow", "= 0.24.0", "CVE-2026-28797",
     "server-side template injection to RCE in the Agent 'Text Processing' component; needs an account, and "
     "self-registration is on by default (REGISTER_ENABLED=1)", None),
    # Amazon (Nov 20 2026): Cairn agents found the datastore path traversal and wrote a reverse shell into
    # sitecustomize.py. 0.8.6 fixed it; 0.8.7 and 0.8.8 (Nov 25) fixed two more critical RCEs (bundle_path on the
    # task PYTHONPATH; request values evaluated in the bundle config), so 0.8.8 is the first safe release.
    ("MONAI Label", "pypi", "monailabel", "< 0.8.6", "CVE-2026-133968",
     "datastore path traversal to arbitrary file write and code execution, exploited as a zero-day by Cairn AI "
     "agents (CISA KEV); 0.8.7 and 0.8.8 fix two more critical RCEs (GHSA-j5c7-p3x5-gw2x, GHSA-gfjg-c3x6-24gw)",
     "0.8.8"),
    ("MONAI Label", "image", "projectmonai/monailabel", "< 0.8.6", "CVE-2026-133968",
     "datastore path traversal to arbitrary file write and code execution, exploited as a zero-day by Cairn AI "
     "agents (CISA KEV); 0.8.7 and 0.8.8 fix two more critical RCEs (GHSA-j5c7-p3x5-gw2x, GHSA-gfjg-c3x6-24gw)",
     "0.8.8"),
    ("MONAI Label", "pypi", "monailabel", ">= 0.8.6, < 0.8.8", "GHSA-j5c7-p3x5-gw2x / GHSA-gfjg-c3x6-24gw",
     "remote code execution through a client-supplied bundle_path (fixed in 0.8.7) and through request values "
     "evaluated in the bundle config (fixed in 0.8.8), both critical", "0.8.8"),
    ("MONAI Label", "image", "projectmonai/monailabel", ">= 0.8.6, < 0.8.8", "GHSA-j5c7-p3x5-gw2x / GHSA-gfjg-c3x6-24gw",
     "remote code execution through a client-supplied bundle_path (fixed in 0.8.7) and through request values "
     "evaluated in the bundle config (fixed in 0.8.8), both critical", "0.8.8"),
    # Endor Labs (Dec 2026): a page ARTEX is pointed at can prompt-inject it into running commands on the host
    # (CVSS 8.2 in Docker, 9.6 native). 0.7.1 (1 Dec) fixed it with ~30 other advisories that affect <= 0.7.0.
    ("ARTEX", "image", "baarai/artex", "< 0.7.1", "GHSA-9fqx-7xv3-gj58",
     "a target website can prompt-inject the agent into running commands on the machine it runs on (CVSS 9.6 "
     "native, 8.2 in Docker), plus about 30 more advisories fixed in the same release", "0.7.1"),
    ("CircleCI MCP", "image", "circleci/mcp-server-circleci", "< 0.19.2",
     "CVE-2026-95854..95858 (GHSA-m9x7-h9px-p447, GHSA-xv5j-cwgj-22r4 and 3 more)",
     "five advisories: command injection in run_evaluation_tests, DNS rebinding, file writes through outputDir, "
     "and shared-token remote mode serving unauthenticated network clients", "0.19.2"),
    # LiteLLM (18 Dec 2026, CVSS 9.9): one row per release line, so the advice names the next fixed release.
    *[("LiteLLM", src, pkg, rng, "GHSA-6g5v-v6mm-qqfv", _LITELLM_SUMMARY, fixed)
      for src, pkg in (("pypi", "litellm"), ("image", "berriai/litellm"))
      for rng, fixed in (("< 1.108.33", "1.108.33"), (">= 1.109.0, < 1.112.9", "1.112.9"),
                         (">= 1.113.0, < 1.113.7", "1.113.7"), (">= 1.114.0, < 1.114.1", "1.114.1"))],
    # Vercel eve (18 Dec 2026): self-hosted `eve start` with the built-in local Workflow world.
    ("eve", "npm", "eve", ">= 0.7.0, < 0.83.0", "GHSA-jhmh-wq24-gp3p",
     "unauthenticated remote code execution: `/.well-known/workflow/v1/flow` accepts forged workflow deliveries, "
     "and one can name a JavaScript module the server then loads and runs", "0.83.0"),
    # Kiro Crew (16 Dec 2026, CVSS 9.6).
    *[("Kiro Crew", src, pkg, "< 0.8.0", "CVE-2026-149931 (GHSA-gf66-cjq8-86rv)",
       "crafted content (a channel message, web page, issue or pull request body) that an agent with the default "
       "tool set processes can make it run a workflow script that escapes the sandbox and runs commands as the "
       "account running the gateway, past the OS sandbox and tool approvals (CVSS 9.6)", "0.8.0")
      for src, pkg in (("pypi", "kirocrew"), ("image", "kirodotdev/kirocrew"))],
]
_VULN_SOURCE = {"MONAI Label": f"Amazon's Cairn report, {CAIRN}; releases: {MONAI_RELEASES}",
                "ARTEX": f"Endor Labs, {ENDOR_ARTEX}; all advisories: {ARTEX_ADVISORIES}",
                "CircleCI MCP": "https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories",
                "LiteLLM": LITELLM_GHSA, "eve": EVE_GHSA, "Kiro Crew": KIROCREW_GHSA}
# Not critical for these. LiteLLM is raised to critical when compose publishes that service on all interfaces; eve is a
# library inside a project, and whether that project is self-hosted with `eve start` can't be read from disk.
_VULN_SEV = {"LiteLLM": Severity.HIGH, "eve": Severity.HIGH}
_VULN_BUMP_PUBLISHED = {"LiteLLM"}
_VULN_NOTE = {
    "LiteLLM": "Images from LiteLLM's private registry from `v1.108.23-lts-enterprise.1` / `v1.112.1-enterprise.1` on "
               "already have the fix and aren't flagged.",
    "eve": "This is Vercel's eve (an older, unrelated npm package of the same name stops at 0.5.x). Only self-hosted "
           "deployments started with `eve start` on the built-in local Workflow world (eve's default outside Vercel) "
           "are affected; apps hosted on Vercel and local `eve dev` aren't. asca can't tell from the files how this "
           "project is deployed.",
}
KIROCREW_AFTER = (
    " Upgrading doesn't undo what happened before, so the advisory also says: stop the gateway (`kirocrew stop`), "
    "delete `token_signing.key` from the Kiro Crew data folder (default `~/.kiro/crew/`), start the gateway again "
    "and sign in with `kirocrew token` (re-pair other devices); `kirocrew logout` alone doesn't replace the signing "
    "key. Rotate the credentials the gateway account can reach (secrets stored in Kiro Crew, Slack and other channel "
    "tokens, model provider keys, cloud, source control, SSH and MCP server credentials), check that account for "
    "unexpected processes, files, scheduled jobs and outbound connections, and run the gateway under an account "
    "with only the permissions Kiro Crew needs.")
_VULN_FIX = {
    "LiteLLM": " Keep `general_settings.parse_request_body_like_route` unset (or `true`): `false` brings the flaw back "
               "on fixed versions. Until you can upgrade, have the reverse proxy or load balancer in front reject "
               "requests whose `Content-Type` media type isn't written in lowercase. If people you don't fully trust "
               "hold virtual keys, rotate the master key and the provider keys behind the proxy.",
    "eve": " Until then, keep untrusted clients away from `/.well-known/workflow/v1/flow` (older eve deploy guides "
           "forwarded `/.well-known/workflow/` through the reverse proxy: treat such a deployment as exposed), and "
           "don't turn off workflow queue authentication after upgrading.",
    "Kiro Crew": KIROCREW_AFTER,
}
# Versions read as their first X.Y.Z when they aren't semver (PyPI `1.113.0rc1`, `1.74.9.post1`).
_CORE_VERSION = {"LiteLLM", "eve", "Kiro Crew"}
_ARTEX_MODULE = re.compile(r"^module\s+github\.com/autumn-27/artex\s*$", re.M | re.I)
_CHANGELOG_RELEASE = re.compile(r"^##\s*\[v?(\d+\.\d+\.\d+)\]", re.M)


def artex_checkout_version(d: Path) -> str | None:
    """Top released version in an ARTEX checkout's CHANGELOG.md, if go.mod says it's ARTEX."""
    try:
        if not _ARTEX_MODULE.search((d / "go.mod").read_text(encoding="utf-8", errors="replace")[:4096]):
            return None
        with open(d / "CHANGELOG.md", encoding="utf-8", errors="replace") as fh:
            m = _CHANGELOG_RELEASE.search(fh.read(65536))
    except OSError:
        return None
    return m.group(1) if m else None
_BUMP = {Severity.LOW: Severity.MEDIUM, Severity.MEDIUM: Severity.HIGH, Severity.HIGH: Severity.CRITICAL,
         Severity.CRITICAL: Severity.CRITICAL}


# ------------------------------------------------------------------ helpers
def _false(v) -> bool:
    return str(v).strip().strip("'\"").lower() in ("false", "0", "no", "off")


def _true(v) -> bool:
    return str(v).strip().strip("'\"").lower() in ("true", "1", "yes", "on")


def read_env(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^export\s+", "", line)
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if v[:1] in "'\"" and v[-1:] == v[:1] and len(v) >= 2:
            v = v[1:-1]
        else:
            v = re.sub(r"\s+#.*$", "", v)
        out[k.strip()] = v
    return out


_VAR = re.compile(r"\$\{([A-Za-z_]\w*)(?:(:?[-?])([^}]*))?\}|\$([A-Za-z_]\w*)")


def interpolate(s, env: dict) -> str:
    """Compose-style ${VAR}, ${VAR:-default}, ${VAR-default}; an unresolved variable becomes '?'."""
    def sub(m):
        name = m.group(1) or m.group(4)
        op, default = m.group(2), m.group(3)
        val = env.get(name)
        if op == ":-" and not val:
            return default or ""
        if op == "-" and val is None:
            return default or ""
        return "?" if val is None else val
    return _VAR.sub(sub, str(s))


def bind_scope(host: str) -> str | None:
    """'all', 'loopback', 'address', or None when unknown."""
    h = host.strip().strip("[]").lower()
    if h == "?":
        return None
    if h in ("", "0.0.0.0", "::", "*"):
        return "all"
    if h in ("localhost", "::1") or h.startswith("127."):
        return "loopback"
    return "address"


def port_scopes(port, env: dict) -> list[tuple[str, str]]:
    """[(scope, shown)] for one compose ports entry (short or long syntax)."""
    if isinstance(port, dict):
        ip = interpolate(port.get("host_ip", ""), env)
        shown = f"{port.get('published', '(random)')}->{port.get('target', '?')}"
        sc = bind_scope(ip)
        return [(sc, shown)] if sc else []
    s = interpolate(port, env).split("/")[0].strip()
    if not s:
        return []
    if s.startswith("["):                      # [::1]:8080:80
        ip, _, rest = s[1:].partition("]")
        return [(sc, s)] if (sc := bind_scope(ip)) else []
    parts = s.split(":")
    if len(parts) >= 3:
        sc = bind_scope(":".join(parts[:-2]))
        return [(sc, s)] if sc else []
    return [("all", s)]                       # "8080:80", "80" (random host port), on 0.0.0.0


COMMAND_PRODUCTS = [(re.compile(r"\bmonailabel\s+start_server\b"), "MONAI Label")]


def product_of(image: str, command="") -> str | None:
    for rx, name in PRODUCTS:
        if rx.search(image.lower()):
            return name
    cmd = " ".join(str(c) for c in command) if isinstance(command, list) else str(command or "")
    for rx, name in COMMAND_PRODUCTS:
        if rx.search(cmd.lower()):
            return name
    return None


def _tag_version(image: str) -> str | None:
    tag = image.rsplit("/", 1)[-1].partition("@")[0]
    if ":" not in tag:
        return None
    m = re.match(r"^v?(\d+\.\d+(?:\.\d+)?)", tag.split(":", 1)[1])
    return m.group(1) if m else None


# LiteLLM's GHCR tags: `v1.82.3`, `1.84.0`, `main-v1.74.0-stable`, `v1.108.1-lts`, `main-v1.73.0.rc.1`,
# `litellm_stable_release_branch-v1.55.8-stable` ... Floating ones (`main-latest`, `main-stable`) carry no version.
_LITELLM_TAG = re.compile(r"(?:^|[-_])v?(\d+\.\d+\.\d+)(?!\d)")


def litellm_tag_version(image: str) -> str | None:
    """X.Y.Z from a LiteLLM image tag; None for floating tags and fixed private-registry (enterprise) images."""
    tag = image.rsplit("/", 1)[-1].partition("@")[0]
    if ":" not in tag:
        return None
    tag = tag.split(":", 1)[1]
    m = _LITELLM_TAG.search(tag)
    if not m:
        return None
    ver = m.group(1)
    e = re.search(r"enterprise\.(\d+)", tag)
    if e:      # GHSA-6g5v-v6mm-qqfv: v1.108.23-lts-enterprise.1, v1.112.1-enterprise.1 or later have the fix
        base = (1, 108, 23) if "-lts-" in tag else (1, 112, 1)
        if (tuple(int(x) for x in ver.split(".")), int(e.group(1))) >= (base, 1):
            return None
    return ver


def _skipped_path(p: Path, base: Path) -> bool:
    try:
        rel = p.relative_to(base).parts[:-1]
    except ValueError:
        rel = p.parts[:-1]
    return any(x.lower() in _SKIP_PARTS for x in rel)


def _in_litellm_checkout(p: Path) -> bool:
    for d in list(p.parents)[:6]:
        cfg = d / ".git" / "config"
        if fsutil.is_file(cfg):
            try:
                return "berriai/litellm" in cfg.read_text(encoding="utf-8", errors="replace").lower()
            except OSError:
                return False
    return False


def find_files(dirs: list[tuple[Path, int]], stats: dict) -> tuple[list[Path], bool]:
    """Candidate compose/.env/config files under (dir, depth) roots, and whether the budget ran out."""
    out, seen, visited = [], set(), 0
    for base, depth in dirs:
        if not fsutil.is_dir(base):
            continue
        stack = [(base, 0)]
        while stack:
            d, lvl = stack.pop()
            visited += 1
            if visited > DIR_BUDGET:
                stats["ai_stack_dirs"] = visited - 1
                return out, True
            try:
                entries = list(os.scandir(d))
            except OSError:
                continue                      # other people's folders: skip, never abort
            for e in entries:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if lvl < depth and e.name not in _SKIP_DIRS:
                            stack.append((Path(e.path), lvl + 1))
                    elif e.is_file(follow_symlinks=False) and (
                            _COMPOSE.match(e.name) or _ENV.match(e.name) or _YAML_CFG.search(e.name)):
                        p = Path(e.path)
                        if p not in seen and not _skipped_path(p, base) and e.stat().st_size < 512 * 1024:
                            seen.add(p)
                            out.append(p)
                except OSError:
                    continue
    stats["ai_stack_dirs"] = visited
    return out, False


# ------------------------------------------------------------------ checks
class _Ctx:
    def __init__(self):
        self.out: list[Finding] = []
        self.keys: set = set()
        self.exposed: dict[Path, set[str]] = {}       # dir -> products published on all interfaces
        self.products: dict[Path, set[str]] = {}      # dir -> products its compose files run

    def add(self, f: Finding):
        k = (f.rule, f.location, f.subject)
        if k not in self.keys:
            self.keys.add(k)
            self.out.append(f)


def _env_checks(ctx: _Ctx, env: dict, where: str, d: Path, service_product: str | None = None) -> None:
    """Auth settings in one environment (a .env file or one compose service)."""
    exposed = ctx.exposed.get(d, set())
    key = env.get("LITELLM_MASTER_KEY")
    if key is not None and key.strip() in LITELLM_DEFAULT_KEYS:
        _default_key(ctx, where, key.strip(), "LITELLM_MASTER_KEY", "LiteLLM" in exposed)
    if "WEBUI_AUTH" in env and _false(env["WEBUI_AUTH"]):
        pub = "Open WebUI" in exposed
        ctx.add(Finding(
            rule="aistack.auth-disabled", category="ai-stack", severity=Severity.CRITICAL if pub else Severity.HIGH,
            title="Open WebUI runs without login (`WEBUI_AUTH=False`)" + (" and is published on all interfaces"
                                                                        if pub else ""),
            location=where, subject="open-webui:WEBUI_AUTH",
            detail="Anyone who reaches it uses your connected models and can read the provider connections it holds "
                   f"(Open WebUI is on the ARTEX agents' target list, {AMAZON}).",
            remediation="Remove `WEBUI_AUTH=False` (it is meant for single-user setups on 127.0.0.1) and recreate the "
                        "container."))
    monai = service_product == "MONAI Label" or (service_product is None and any(
        k.startswith("MONAI_LABEL_") for k in env))
    if monai and not _true(env.get("MONAI_LABEL_AUTH_ENABLE", "False")):
        pub = "MONAI Label" in exposed
        contained = service_product == "MONAI Label" and not pub      # compose: loopback-only or not published
        ctx.add(Finding(
            rule="aistack.auth-disabled", category="ai-stack",
            severity=Severity.CRITICAL if pub else Severity.MEDIUM if contained else Severity.HIGH,
            title="MONAI Label runs without authentication"
                  + (" (`MONAI_LABEL_AUTH_ENABLE` is off)" if "MONAI_LABEL_AUTH_ENABLE" in env else
                     " (`MONAI_LABEL_AUTH_ENABLE` isn't set; the default is off)")
                  + (" and is published on all interfaces" if pub else ""),
            location=where, subject="monailabel:MONAI_LABEL_AUTH_ENABLE",
            detail="With authentication off, every endpoint (uploads, training, bundle inference) is open to anyone "
                   "who can connect. Cairn AI agents went from mapping a MONAI Label API to a root shell in about 11 "
                   f"minutes through its upload endpoint ({CAIRN})."
                   + (" Compose publishes it on loopback only (or not at all), so only this machine and its "
                      "containers reach it." if contained else
                      "" if pub else " Run outside Docker, `monailabel start_server` listens on 0.0.0.0 by default."),
            remediation=_PRODUCT_FIX["MONAI Label"] + " Keep the port on 127.0.0.1 or a VPN address."))
    if service_product is None and "REQUIRE_REQUEST_TOKEN" in env and (
            "CircleCI MCP" in ctx.products.get(d, set()) or any(k.startswith("CIRCLECI_") for k in env)):
        from . import circlecimcp                  # a .env the CircleCI MCP container reads
        cf = circlecimcp.finding(where, "circleci", env, version=None,
                                 exposure="published" if "CircleCI MCP" in exposed else "contained")
        if cf:
            ctx.add(cf)
    role = str(env.get("DEFAULT_USER_ROLE", "")).strip().lower()
    webui = service_product == "Open WebUI" or any(k.startswith("WEBUI_") for k in env)
    if webui and role in ("user", "admin") and not _false(env.get("ENABLE_SIGNUP", "True")) \
            and not _false(env.get("WEBUI_AUTH", "True")):
        sev = Severity.HIGH if role == "admin" else Severity.MEDIUM
        pub = "Open WebUI" in exposed
        if pub:
            sev = _BUMP[sev]
        ctx.add(Finding(
            rule="aistack.open-signup", category="ai-stack", severity=sev,
            title=f"Open WebUI lets anyone sign up straight into the `{role}` role"
                  + (" and is published on all interfaces" if pub else ""),
            location=where, subject="open-webui:signup",
            detail="Sign-up is on (the default) and new accounts skip the `pending` approval step, so anyone who can "
                   "reach the page gets a working account" + (" with admin rights" if role == "admin" else "") + ".",
            remediation="Set `ENABLE_SIGNUP=False` after creating your accounts, and keep `DEFAULT_USER_ROLE=pending`."))


def _default_key(ctx: _Ctx, where: str, value: str, field: str, published: bool) -> None:
    ctx.add(Finding(
        rule="aistack.litellm-default-key", category="ai-stack",
        severity=Severity.CRITICAL if published else Severity.HIGH,
        title="LiteLLM master key is the example value from LiteLLM's own docs"
              + (" and the proxy is published on all interfaces" if published else ""),
        location=where, subject=f"litellm:{field}",
        detail=f"{field} = {redact(value)}, the value LiteLLM's example proxy config and .env.example shipped. The "
               f"master key is admin on the proxy: it lists and creates keys and reads the provider keys behind it. "
               f"\"The LiteLLM default master key\" is in the ARTEX agents' playbook ({AMAZON}).",
        remediation="Generate a long random key (`openssl rand -hex 32`, prefixed `sk-`), set it, restart the proxy, "
                    "and rotate the upstream provider keys if it was ever reachable from outside."))


def _litellm_config(ctx: _Ctx, p: Path, text: str, dir_env: dict, dir_texts: str) -> None:
    if "model_list" not in text or not re.search(r"^(general_settings|litellm_settings|router_settings)\s*:",
                                                 text, re.M) or _in_litellm_checkout(p):
        return
    try:
        doc = yamlmini.load(text)
    except (yamlmini.YamlError, ValueError):
        return
    if not isinstance(doc, dict) or "model_list" not in doc:
        return
    gs = doc.get("general_settings") if isinstance(doc.get("general_settings"), dict) else {}
    mk = gs.get("master_key")
    published = "LiteLLM" in ctx.exposed.get(p.parent, set())
    if "parse_request_body_like_route" in gs and _false(gs["parse_request_body_like_route"]):
        ctx.add(Finding(
            rule="aistack.litellm-body-parsing-off", category="ai-stack", severity=Severity.HIGH,
            title="LiteLLM proxy config sets `parse_request_body_like_route: false`, which brings back "
                  "GHSA-6g5v-v6mm-qqfv",
            location=f"{p}#general_settings.parse_request_body_like_route",
            subject="litellm:parse_request_body_like_route",
            detail="LiteLLM's fix for GHSA-6g5v-v6mm-qqfv (CVSS 9.9) makes authentication read the request body the "
                   "way the route handler does. With this setting at `false` the proxy goes back to the old reading "
                   "on any version, fixed ones included: a mixed-case form `Content-Type` again lets any virtual key "
                   "get past the request-body checks, have the proxy send a provider key to an address the caller "
                   "picks and read its environment (master key, database URL, cloud credentials). Source: "
                   f"{LITELLM_GHSA}.",
            remediation="Remove `parse_request_body_like_route: false` from `general_settings` (the default reads the "
                        "body like the route handler) and restart the proxy."))
    if isinstance(mk, str) and mk.startswith("os.environ/"):
        return              # set from the environment: a default value there is reported on the .env file itself
    if isinstance(mk, str) and mk.strip() in LITELLM_DEFAULT_KEYS:
        _default_key(ctx, f"{p}#general_settings.master_key", mk.strip(), "master_key", published)
    elif mk in (None, "") and "LITELLM_MASTER_KEY" not in dir_texts:
        ctx.add(Finding(
            rule="aistack.litellm-no-master-key", category="ai-stack",
            severity=Severity.HIGH if published else Severity.LOW,
            title="LiteLLM proxy config sets no master key" + (" and the proxy is published on all interfaces"
                                                              if published else ""),
            location=str(p), subject="litellm:no-master-key",
            detail="Without `general_settings.master_key` (or LITELLM_MASTER_KEY) the proxy doesn't authenticate "
                   "callers: anyone who reaches it spends your provider keys. Fine on 127.0.0.1 for one user; not "
                   "once it's reachable." + ("" if published else " Nothing next to this file sets it, but your "
                                             "environment might."),
            remediation="Set `master_key: os.environ/LITELLM_MASTER_KEY` with a long random value."))


def _compose(ctx: _Ctx, p: Path, doc, env: dict) -> list[tuple[str, dict, str | None]]:
    """Port findings; returns [(location, service env, product)] for the auth checks."""
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return []
    found = {n: product_of(interpolate(s.get("image", ""), env), s.get("command") or s.get("entrypoint") or "")
             for n, s in services.items() if isinstance(s, dict)}
    stack = {x for x in found.values() if x}
    ctx.products.setdefault(p.parent, set()).update(stack)
    envs = []
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        image = interpolate(svc.get("image", ""), env)
        prod = found.get(name) or (next(iter(stack & _FRONTED)) if stack & _FRONTED and "nginx" in
                                   (name + image).lower() else None)
        where = f"{p}#services.{name}"
        raw_env = svc.get("environment") or {}
        senv: dict = {}
        if isinstance(raw_env, list):
            senv = {str(x).split("=", 1)[0]: interpolate(str(x).split("=", 1)[1], env) for x in raw_env if "=" in str(x)}
        elif isinstance(raw_env, dict):
            senv = {str(k): interpolate("" if v is None else v, env) for k, v in raw_env.items()}
        if prod == "MONAI Label" and "MONAI_LABEL_AUTH_ENABLE" not in senv:
            # its auth switch may sit in an env_file (other keys there are reported on that file itself)
            ef = svc.get("env_file")
            for e in ([ef] if isinstance(ef, (str, dict)) else ef if isinstance(ef, list) else []):
                rel = e.get("path") if isinstance(e, dict) else e
                try:
                    v = read_env((p.parent / interpolate(rel, env)).read_text(encoding="utf-8-sig",
                                                                              errors="replace")).get(
                        "MONAI_LABEL_AUTH_ENABLE")
                except (OSError, TypeError, ValueError):
                    v = None
                if v is not None:
                    senv["MONAI_LABEL_AUTH_ENABLE"] = v
        envs.append((where, senv, prod))
        if not prod:
            continue
        pubs = []
        if str(svc.get("network_mode", "")).strip() == "host":
            pubs.append("host network")
        for port in svc.get("ports") or []:
            pubs += [shown for sc, shown in port_scopes(port, env) if sc == "all"]
        ver = litellm_tag_version(image) if prod == "LiteLLM" else _tag_version(image)
        for vprod, src, pkg, rng, cve, summary, fixed in VULNS:
            if src == "image" and pkg in image.lower() and ver and agentvers.in_range(ver, rng):
                _vuln(ctx, vprod, f"{pkg}:{ver}", where, cve, summary, fixed, published=bool(pubs),
                      how=(f"Pull a {fixed} or later image (`:stable` follows the current release) and recreate the "
                           "container") if vprod == "Kiro Crew" else None)
        if prod == "ARTEX" and not ver:                 # artex:local: built from this checkout
            cver = artex_checkout_version(p.parent)
            for vprod, src, pkg, rng, cve, summary, fixed in VULNS:
                if vprod == "ARTEX" and cver and agentvers.in_range(cver, rng):
                    _vuln(ctx, vprod, f"ARTEX checkout:{cver}", str(p.parent), cve, summary, fixed)
        if prod == "CircleCI MCP":
            from . import circlecimcp
            cf = circlecimcp.finding(where, name, senv, version=ver, exposure="published" if pubs else "contained")
            if cf:
                ctx.add(cf)
        if not pubs:
            continue
        ctx.exposed.setdefault(p.parent, set()).add(prod)
        ctx.add(Finding(
            rule="aistack.port-exposed", category="ai-stack",
            severity=Severity.HIGH if prod == "Ollama" else Severity.MEDIUM,
            title=f"{prod} (`{name}`) is published on all network interfaces ({', '.join(pubs[:3])})",
            location=where, subject=f"{prod}:{name}:{','.join(sorted(pubs))}",
            detail=f"Docker publishes these ports on 0.0.0.0, past ufw/firewalld, so anything that can reach this "
                   f"machine reaches {prod}. Exposed {prod} instances are what the ARTEX agents scan for ({AMAZON})."
                   + (" Ollama has no authentication at all." if prod == "Ollama" else ""),
            remediation=f"Bind to loopback (`\"127.0.0.1:{pubs[0].split(':')[0] if ':' in pubs[0] else '<port>'}:...\"`) "
                        f"and reach it over SSH/Tailscale or an authenticating reverse proxy. "
                        + _PRODUCT_FIX.get(prod, "")))
    return envs


def _vuln(ctx: _Ctx, prod, what, where, cve, summary, fixed, *, published: bool = False, how: str | None = None) -> None:
    pub = published and prod in _VULN_BUMP_PUBLISHED
    ctx.add(Finding(
        rule="aistack.vulnerable-version", category="ai-stack",
        severity=Severity.CRITICAL if pub else _VULN_SEV.get(prod, Severity.CRITICAL),
        title=f"{prod} {what.split(':', 1)[1]} has {cve}" + (" and is published on all interfaces" if pub else ""),
        location=where, subject=f"{what}:{cve}",
        detail=f"{cve}: {summary}. " + (f"{_VULN_NOTE[prod]} " if prod in _VULN_NOTE else "")
               + (f"Source: {_VULN_SOURCE[prod]}." if prod in _VULN_SOURCE else
                  f"It is in the ARTEX agents' playbook ({AMAZON})."),
        remediation=((how or f"Upgrade to {fixed} or later") if fixed else
                     "The advisory (GHSA-vvwj-fvwh-4whx) lists no patched release; v0.25.0 notes a template-sandbox "
                     "change. Upgrade, keep it off the internet, and turn off self-registration") + "."
                    + _VULN_FIX.get(prod, "")))


_OLLAMA_LINE = re.compile(r"""(?:^|[\s;])(?:export\s+|set\s+-\w+\s+|setenv\s+|launchctl\s+setenv\s+)?OLLAMA_HOST(?:=|\s+)["']?([^"'\s;#]*)""")


def _ollama_value(v: str) -> str | None:
    v = re.sub(r"^\w+://", "", v.strip()).rstrip("/")
    if v.startswith("["):
        host = v[1:].partition("]")[0]
    elif v.count(":") == 1:
        host = v.split(":")[0]
    else:
        host = v
    return bind_scope(host)


def _ollama(ctx: _Ctx, where: str, value: str) -> None:
    sc = _ollama_value(value)
    if sc not in ("all", "address"):
        return
    ctx.add(Finding(
        rule="aistack.ollama-host", category="ai-stack",
        severity=Severity.HIGH if sc == "all" else Severity.MEDIUM,
        title=f"Ollama is set to listen on {'all interfaces' if sc == 'all' else 'a network address'} "
              f"(`OLLAMA_HOST={value}`)",
        location=where, subject=f"ollama:{value}",
        detail="Ollama has no authentication: anyone who reaches port 11434 can run, pull and delete models and "
               f"use your GPU. Exposed Ollama is on the ARTEX agents' target list ({AMAZON}).",
        remediation="Remove the setting (default 127.0.0.1:11434). If other machines need it, put an "
                    "authenticating reverse proxy in front, or bind to a Tailscale/VPN address only."))


def _host_ollama(ctx: _Ctx, home: Path, root: Path, env: dict) -> None:
    def rp(s: str) -> Path:
        return root / s.lstrip("/")
    files = [home / n for n in (".zshrc", ".zshenv", ".zprofile", ".bashrc", ".bash_profile", ".profile",
                                ".config/fish/config.fish")] + [rp("/etc/environment"), rp("/etc/profile")]
    units = [rp("/etc/systemd/system/ollama.service"), home / ".config/systemd/user/ollama.service"]
    for u in list(units):
        try:
            units += sorted(Path(str(u) + ".d").glob("*.conf"))
        except OSError:
            pass
    for p in files + units:
        if not fsutil.is_file(p):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("#") or "OLLAMA_HOST" not in s:
                continue
            if s.startswith("Environment"):
                for m in re.finditer(r"OLLAMA_HOST=([^\s\"']*)", s):
                    _ollama(ctx, str(p), m.group(1))
            elif m := _OLLAMA_LINE.search(s):
                _ollama(ctx, str(p), m.group(1))
    plist_dirs = [home / "Library/LaunchAgents", rp("/Library/LaunchAgents"), rp("/Library/LaunchDaemons")]
    for d in plist_dirs:
        try:
            plists = sorted(d.glob("*.plist")) if fsutil.is_dir(d) else []
        except OSError:
            plists = []
        for p in plists:
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            if b"OLLAMA_HOST" not in raw:
                continue
            try:
                doc = plistlib.loads(raw)
            except Exception:                          # noqa: BLE001 - any malformed plist: skip it
                continue
            ev = doc.get("EnvironmentVariables") if isinstance(doc, dict) else None
            if isinstance(ev, dict) and isinstance(ev.get("OLLAMA_HOST"), str):
                _ollama(ctx, str(p), ev["OLLAMA_HOST"])
            args = doc.get("ProgramArguments") if isinstance(doc, dict) else None
            if isinstance(args, list):
                joined = " ".join(str(a) for a in args)
                if m := re.search(r"setenv\s+OLLAMA_HOST\s+[\"']?([^\"'\s;]+)", joined):
                    _ollama(ctx, str(p), m.group(1))
    if env.get("OLLAMA_HOST"):
        _ollama(ctx, "environment (OLLAMA_HOST)", env["OLLAMA_HOST"])


def _version_for(prod: str, ver: str) -> str:
    if prod in _CORE_VERSION and agentvers._VER.match(ver.strip()) is None:     # not semver (PEP 440 rc too)
        m = re.match(r"v?(\d+\.\d+\.\d+)", ver.strip())
        return m.group(1) if m else ver
    return ver


KIROCREW_SITE = "Kiro Crew managed venv"


def _site_how(prod: str, fixed: str, site) -> str | None:
    if prod != "Kiro Crew":
        return None
    if site.label.startswith("pipx "):
        return f"Upgrade to {fixed} or later (`pipx upgrade {site.label[5:]}`)"
    if site.label == KIROCREW_SITE:
        return (f"Upgrade to {fixed} or later: re-run Kiro Crew's install script (cli.sh from download.crew.kiro.dev), "
                "which rebuilds this managed venv")
    return None


def _sites(ctx: _Ctx, sites) -> None:
    from . import pystartup
    for s in sites:
        for name, ver, d in pystartup._dist_infos(s.path):
            n = re.sub(r"[-_.]+", "-", name).lower()
            for prod, src, pkg, rng, cve, summary, fixed in VULNS:
                if src == "pypi" and n == pkg and agentvers.in_range(_version_for(prod, ver), rng):
                    _vuln(ctx, prod, f"{pkg}:{ver}", str(d), cve, summary, fixed, how=_site_how(prod, fixed, s))


def _kc_path(v, home: Path) -> Path | None:
    """KIROCREW_HOME / KIROCREW_VENV as the installer reads them: ~ is the home folder; relative values (joined to
    the folder the installer ran in, unknown now) are ignored."""
    v = str(v or "").strip()
    if v == "~" or v.startswith("~/"):
        return home / v[2:] if len(v) > 1 else home
    return Path(v) if v and Path(v).is_absolute() else None


def kirocrew_sites(home: Path, env: dict) -> list:
    """site-packages of the venv Kiro Crew's cli.sh installs into when pipx isn't there (pipx venvs are found by
    pystartup.discover): `$KIROCREW_VENV`, else `${KIROCREW_HOME:-~/.kiro/crew}-venv`. When `<venv>-current` (the
    launch link the gateway's own updater re-points) names a venv, that tree is what runs; older installers put the
    venv inside the data home (`<data home>/venv`)."""
    from . import pystartup
    data = _kc_path(env.get("KIROCREW_HOME"), home) or home / ".kiro" / "crew"
    venv = _kc_path(env.get("KIROCREW_VENV"), home) or Path(str(data).rstrip("/\\") + "-venv")
    cur = Path(str(venv).rstrip("/\\") + "-current")
    live = venv
    try:
        if cur.is_symlink() and (cur / "pyvenv.cfg").is_file():
            live = cur.resolve()
    except OSError:
        pass
    out = []
    for tree in (live, data / "venv"):
        out += [pystartup.Site(sp, KIROCREW_SITE) for sp in pystartup._sites_in(tree)]
    return out


def eve_installs(npm_roots, repo_roots) -> list[tuple[str, Path, Path | None]]:
    """[(version, package.json, global npm root or None for a repo)] for Vercel's `eve`."""
    from . import mcpsdk
    nms = [(Path(r), Path(r)) for r in npm_roots] + [(nm, None) for r in repo_roots
                                                       for nm in mcpsdk.node_modules_in(Path(r), want=("eve",))]
    out, seen = [], set()
    for nm, groot in nms:
        pj = nm / "eve" / "package.json"
        if str(pj) in seen:
            continue
        seen.add(str(pj))
        try:
            doc = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict) or doc.get("name") != "eve" or not isinstance(doc.get("version"), str):
            continue
        if "dmitrybaranovskiy" in json.dumps(doc.get("repository") or "").lower():
            continue                         # the older, unrelated `eve` events library (0.2.4 - 0.5.x)
        out.append((doc["version"], pj, groot))
    return out


def default_npm_roots(home: Path, env: dict) -> list[Path]:
    """Global npm folders, the same list and switch the MCP SDK check uses (tests switch mcpsdk.GLOBAL_NPM off)."""
    from . import mcpsdk
    return agentvers._npm_roots(home, env) if mcpsdk.GLOBAL_NPM else []


def _eve(ctx: _Ctx, npm_roots, repo_roots) -> None:
    for ver, pj, groot in eve_installs(npm_roots, repo_roots):
        for prod, src, pkg, rng, cve, summary, fixed in VULNS:
            if src != "npm" or pkg != "eve" or not agentvers.in_range(_version_for(prod, ver), rng):
                continue
            if groot is None:
                how = (f"Upgrade eve to {fixed} or later in that project (set `\"eve\": \"^{fixed}\"` in its "
                       "package.json and reinstall)")
            elif groot.parts[-2:] == ("lib", "node_modules"):
                how = f"Upgrade to {fixed} or later (`npm install -g --prefix {fsutil.shq(groot.parent.parent)} eve@latest`)"
            else:
                how = f"Upgrade to {fixed} or later (`npm install -g eve@latest`)"
            _vuln(ctx, prod, f"{pkg}:{ver}", str(pj), cve, summary, fixed, how=how)


# ------------------------------------------------------------------ entry point
def audit(home: Path, stats: dict, *, repo_roots=(), root: Path = Path("/"), env: dict | None = None,
          sites=None, system_dirs=None, npm_roots=None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    ctx = _Ctx()
    dirs = [(Path(home), 4)] + [(Path(r), 5) for r in repo_roots]
    if system_dirs is not None or os.name == "posix":
        dirs += [(root / d.lstrip("/"), 3) for d in (SYSTEM_DIRS if system_dirs is None else system_dirs)]
    files, ran_out = find_files(dirs, stats)
    by_dir: dict[Path, list[Path]] = {}
    for f in files:
        by_dir.setdefault(f.parent, []).append(f)
    stats["ai_stack_files"] = len(files)
    parse_errors = []
    for d, fs in sorted(by_dir.items()):
        texts = {}
        for f in fs:
            try:
                texts[f] = f.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
        dir_env = {}
        for f in fs:
            if f.name == ".env" and f in texts:
                dir_env = read_env(texts[f])
        envs = []
        for f in fs:                                   # compose first: it decides what's published
            if _COMPOSE.match(f.name) and f in texts:
                if not re.search(r"^services\s*:", texts[f], re.M):
                    continue
                try:
                    doc = yamlmini.load(texts[f])
                except (yamlmini.YamlError, ValueError) as exc:
                    if any(product_of(m) for m in re.findall(r"image:\s*[\"']?([^\s\"']+)", texts[f])):
                        parse_errors.append(f"{f} ({str(exc)[:60]})")
                    continue
                envs += _compose(ctx, f, doc, dir_env)
        for where, senv, prod in envs:
            _env_checks(ctx, senv, where, d, prod)
        dir_texts = "\n".join(texts.values())
        for f in fs:
            if f not in texts:
                continue
            if _ENV.match(f.name):
                _env_checks(ctx, read_env(texts[f]), str(f), d)
            elif _YAML_CFG.search(f.name) and not _COMPOSE.match(f.name):
                _litellm_config(ctx, f, texts[f], dir_env, dir_texts)
    _host_ollama(ctx, Path(home), root, env)
    if sites is None:
        from . import pystartup
        sites = pystartup.discover(Path(home), repo_roots=list(repo_roots), system=root == Path("/"))
    seen_sites = set()
    for s in sites:
        try:
            seen_sites.add(s.path.resolve())
        except OSError:
            pass
    kiro = []
    for s in kirocrew_sites(Path(home), env):
        try:
            k = s.path.resolve()
        except OSError:
            continue
        if k not in seen_sites:
            seen_sites.add(k)
            kiro.append(s)
    _sites(ctx, list(sites) + kiro)
    _eve(ctx, default_npm_roots(Path(home), env) if npm_roots is None else npm_roots, list(repo_roots))
    if parse_errors:
        ctx.add(Finding(
            rule="scanner.parse-error", category="scanner", severity=Severity.LOW,
            title=f"{len(parse_errors)} AI-stack compose file(s) couldn't be parsed", location=parse_errors[0].split(" (")[0],
            subject="aistack.compose", detail="; ".join(parse_errors[:5]) + ". Their ports weren't checked.",
            remediation="Check them by hand, or report the file shape so the parser can learn it."))
    if ran_out:
        ctx.add(Finding(
            rule="aistack.walk-budget", category="scanner", severity=Severity.INFO,
            title=f"AI-stack file search stopped after {DIR_BUDGET} folders", location=str(home), subject="budget",
            detail="Compose and .env files in the folders not reached weren't checked.",
            remediation="Pass the folders that hold your self-hosted stacks with --repos."))
    stats["ai_stack_findings"] = len(ctx.out)
    return ctx.out
