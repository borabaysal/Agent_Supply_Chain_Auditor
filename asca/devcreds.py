"""Developer credential files: what a credential stealer would take from this machine.

The agent-framework PyPI stealer (Elastic Security Labs, Nov 2026) collected the Azure CLI token cache
(``~/.azure``), ``pip.conf``, ``.npmrc``, ``.netrc``, ``.git-credentials``, Docker ``config.json`` and Hugging
Face tokens. asca's key scan covers agent folders; this reads those developer files as text (nothing is run)
and reports, per file:

- ``devcred.plaintext`` (low): the file holds a usable credential in plain text, e.g. an npm ``_authToken``, a
  ``.pypirc``/``.netrc`` password, ``user:pass@`` in a pip index URL, Docker ``auths`` with no credential store,
  a plaintext Azure token cache, a Hugging Face token file, ``.git-credentials`` entries, a Terraform API token
  (``credentials.tfrc.json`` from `terraform login`, ``.terraformrc``). Values are never
  shown, only ``prefix… (len, sha256:tag)``. Low because these files are where those tools keep credentials by
  default; the point is knowing what's exposed and moving long-lived ones to a keychain or an env reference.
- ``secret.file-permissions`` (medium/high): the file is readable by group or everyone (POSIX).
- ``devcred.summary`` (info): one line listing everything a stealer would get.

References such as ``${NPM_TOKEN}`` and ``%(...)`` aren't credentials and aren't counted.
"""
from __future__ import annotations

import configparser
import json
import os
import re
from pathlib import Path

from . import fsutil, secrets
from .model import Finding, Severity, redact

_REF = re.compile(r"^\$\{[^}]+\}$|^%\([^)]+\)s?$|^\$[A-Z_][A-Z0-9_]*$")
_URL_CRED = re.compile(r"[a-z][a-z0-9+.-]*://([^/\s:@]*):([^/\s@]+)@([^/\s:]+)", re.I)

FIX = {
    "npm token": "Reference it instead: `//registry.npmjs.org/:_authToken=${NPM_TOKEN}` with the token in your "
                 "secret manager or CI secrets; use a granular token with an expiry (`npm token list` shows yours).",
    "PyPI token": "Use Trusted Publishing from CI, or store the token in your keychain (twine reads it via "
                  "`keyring`) and delete the password line; use a project-scoped token.",
    "package index password": "Keep the index password in your keychain (pip supports `keyring`) or pass "
                              "PIP_INDEX_URL only for the install, not in pip.conf.",
    "netrc password": "Move these logins to a credential helper or keychain and delete the password entries.",
    "Docker registry credentials": "Set a credential store (`\"credsStore\": \"osxkeychain\"`, `desktop`, `wincred` "
                                   "or `pass`), then `docker logout` and `docker login` again so the base64 "
                                   "`auth` entries disappear.",
    "Azure CLI token cache": "Run `az logout` where you don't need a session (agent and build hosts especially) "
                             "and use a managed identity or short-lived federated credentials for automation.",
    "Hugging Face token": "Use a fine-grained, read-only token, and `huggingface-cli logout` on machines that "
                          "don't need it.",
    "GitHub token": "Switch git to a keychain helper (`git config --global credential.helper osxkeychain`, "
                    "`manager` on Windows, `libsecret` on Linux), re-authenticate, then delete the file.",
    "git credentials": "Switch git to a keychain helper (`osxkeychain`, `manager`, `libsecret`), "
                       "re-authenticate, then delete the file.",
    "Terraform API token": ("Keep it out of files: `terraform logout <host>`, then give Terraform the token per session in "
                "`TF_TOKEN_<host>` (e.g. `TF_TOKEN_app_terraform_io`) from your secret manager, or configure a "
                "`credentials_helper`. Create the new token with the shortest expiry that works. " + "HCP Terraform / Terraform Enterprise: revoke it under User settings → Tokens (HCP Terraform: https://app.terraform.io/app/settings/tokens; Terraform Enterprise: the same page on your own host), then `terraform logout <host>` to delete the local copy. A user token acts with every permission your account has in each organization you belong to, so review the organization's audit trail for runs, state downloads and variable changes you didn't make."),
}


def _first(*paths) -> list[Path]:
    return [Path(p) for p in paths if p]


def targets(home: Path, env: dict | None = None) -> list[tuple[str, Path]]:
    """[(kind, path)] of developer credential files to read; missing ones are skipped later."""
    env = dict(os.environ) if env is None else env
    xdg_cfg = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
    xdg_cache = Path(env.get("XDG_CACHE_HOME") or home / ".cache")
    hf_home = Path(env["HF_HOME"]) if env.get("HF_HOME") else xdg_cache / "huggingface"
    docker = Path(env["DOCKER_CONFIG"]) if env.get("DOCKER_CONFIG") else home / ".docker"
    azure = Path(env["AZURE_CONFIG_DIR"]) if env.get("AZURE_CONFIG_DIR") else home / ".azure"
    out = [("npmrc", p) for p in npmrc_paths(home, env)]
    out += [("pypirc", home / ".pypirc")]
    out += [("pipconf", p) for p in pip_conf_paths(home, env)]
    out += [("netrc", p) for p in _first(env.get("NETRC"), home / ".netrc", home / "_netrc")]
    out += [("docker", docker / "config.json")]
    out += [("azure", azure / n) for n in ("msal_token_cache.json", "accessTokens.json",
                                           "service_principal_entries.json")]
    out += [("hf", p) for p in _first(env.get("HF_TOKEN_PATH"), hf_home / "token", home / ".huggingface" / "token")]
    out += [("gitcreds", p) for p in (home / ".git-credentials", xdg_cfg / "git" / "credentials")]
    out += [("terraform", p) for p in terraform_files(home, env)]
    seen, uniq = set(), []
    for kind, p in out:
        k = os.path.normcase(os.path.normpath(str(p)))
        if k not in seen:
            seen.add(k)
            uniq.append((kind, p))
    return uniq


def npmrc_paths(home: Path, env: dict) -> list[Path]:
    """The user's npm config: ``NPM_CONFIG_USERCONFIG`` (or its lower-case form) and ``~/.npmrc``."""
    return _first(env.get("NPM_CONFIG_USERCONFIG") or env.get("npm_config_userconfig"), home / ".npmrc")


def pip_conf_paths(home: Path, env: dict) -> list[Path]:
    """pip's user config files: ``PIP_CONFIG_FILE``, ``$XDG_CONFIG_HOME/pip/pip.conf``, ``~/.pip/pip.conf``, macOS
    ``~/Library/Application Support/pip/pip.conf`` and Windows ``%APPDATA%\\pip\\pip.ini``."""
    xdg_cfg = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
    return _first(env.get("PIP_CONFIG_FILE"), xdg_cfg / "pip" / "pip.conf", home / ".pip" / "pip.conf",
                  home / "Library" / "Application Support" / "pip" / "pip.conf",
                  Path(env["APPDATA"]) / "pip" / "pip.ini" if env.get("APPDATA") else None)


def terraform_files(home: Path, env: dict) -> list[Path]:
    """Where Terraform reads CLI credentials (internal/command/cliconfig, v1.17): ``credentials.tfrc.json``, which
    `terraform login` writes, and every ``*.tfrc``/``*.tfrc.json`` in the config dir (``~/.terraform.d``, Windows
    ``%APPDATA%\\terraform.d``); the CLI config file (``~/.terraformrc``, Windows ``%APPDATA%\\terraform.rc``); and
    ``TF_CLI_CONFIG_FILE``."""
    dirs = [home / ".terraform.d"]
    files = [home / ".terraformrc"]
    if env.get("APPDATA"):
        dirs.append(Path(env["APPDATA"]) / "terraform.d")
        files.append(Path(env["APPDATA"]) / "terraform.rc")
    if env.get("TF_CLI_CONFIG_FILE"):
        files.append(Path(env["TF_CLI_CONFIG_FILE"]).expanduser())
    out = []
    for d in dirs:
        try:
            out += sorted(p for p in d.iterdir() if p.name.endswith((".tfrc", ".tfrc.json")) and p.is_file())
        except OSError:
            continue
    return out + files


_TF_HCL = re.compile(r'(?m)^\s*credentials\s+"([^"]+)"\s*\{[^}]*?\btoken\s*=\s*"([^"]+)"', re.S)


def terraform_tokens(text: str) -> list[tuple[str, str]]:
    """[(host, token)] from a Terraform CLI config: the JSON form `terraform login` writes
    ({"credentials": {"<host>": {"token": "…"}}}) or HCL ``credentials "<host>" { token = "…" }``."""
    s = text.lstrip()
    if s.startswith("{"):
        d = json.loads(s)
        creds = d.get("credentials") if isinstance(d, dict) else None
        return [(h, v["token"].strip()) for h, v in (creds.items() if isinstance(creds, dict) else [])
                if isinstance(v, dict) and isinstance(v.get("token"), str) and _plain(v["token"])]
    return [(h, t.strip()) for h, t in _TF_HCL.findall(text) if _plain(t)]


def _plain(v: str) -> bool:
    v = v.strip().strip("'\"")
    return bool(v) and not _REF.match(v)


def _npmrc(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        k, v = (x.strip() for x in line.split("=", 1))
        if re.search(r"(^|:)(_authToken|_auth|_password)$", k) and _plain(v):
            out.append(("npm token", v.strip("'\"")))
    return out


def _pypirc(text: str) -> list[tuple[str, str]]:
    cp = configparser.RawConfigParser()
    cp.read_string(text)
    return [("PyPI token", cp.get(s, "password").strip()) for s in cp.sections()
            if cp.has_option(s, "password") and _plain(cp.get(s, "password"))]


def _urls(text: str, label: str) -> list[tuple[str, str]]:
    return [(label, m.group(2)) for m in _URL_CRED.finditer(text) if _plain(m.group(2))]


def _netrc(text: str) -> list[tuple[str, str]]:
    toks = re.sub(r"#[^\n]*", " ", text).split()
    return [("netrc password", toks[i + 1]) for i, t in enumerate(toks[:-1]) if t == "password" and _plain(toks[i + 1])]


def _docker(text: str) -> list[tuple[str, str]]:
    d = json.loads(text)
    if not isinstance(d, dict):
        return []
    helpers = d.get("credHelpers") if isinstance(d.get("credHelpers"), dict) else {}
    out = []
    for reg, e in (d.get("auths") or {}).items() if isinstance(d.get("auths"), dict) else []:
        if not isinstance(e, dict) or reg in helpers:
            continue
        for key in ("auth", "identitytoken", "registrytoken"):
            if isinstance(e.get(key), str) and e[key].strip():
                out.append(("Docker registry credentials", e[key].strip()))
    return out


def _gitcreds(text: str) -> list[tuple[str, str]]:
    out = []
    for m in _URL_CRED.finditer(text):
        if _plain(m.group(2)):
            out.append(("GitHub token" if m.group(3).lower().endswith("github.com") else "git credentials", m.group(2)))
    return out


PARSERS = {"terraform": lambda t: [("Terraform API token", tok) for _h, tok in terraform_tokens(t)], "npmrc": _npmrc, "pypirc": _pypirc, "pipconf": lambda t: _urls(t, "package index password"),
           "netrc": _netrc, "docker": _docker, "gitcreds": _gitcreds}


def audit(home: Path, stats: dict, env: dict | None = None) -> list[Finding]:
    out: list[Finding] = []
    exposed: list[str] = []
    for kind, path in targets(home, env):
        if not fsutil.is_file(path):
            continue
        label = f"~/{path.relative_to(home).as_posix()}" if str(path).startswith(str(home)) else str(path)
        out += secrets.audit_permissions(path, label=label)
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        if kind == "azure":
            creds = [("Azure CLI token cache", text.strip())] if text.strip() not in ("", "{}", "[]") else []
        elif kind == "hf":
            creds = [("Hugging Face token", text.strip())] if text.strip() else []
        else:
            try:
                creds = PARSERS[kind](text)
            except (ValueError, configparser.Error) as exc:
                out.append(Finding(
                    rule="scanner.parse-error", category="scanner", severity=Severity.LOW,
                    title=f"{label} couldn't be parsed", location=str(path), subject=kind,
                    detail=f"{type(exc).__name__}: {exc}"[:200] + ". Not checked for plain-text credentials.",
                    remediation="Fix the file so it can be audited."))
                continue
        if not creds:
            continue
        what = creds[0][0]
        n = len(creds)
        shown = "Azure tokens (a JSON cache)" if kind == "azure" else \
            ", ".join(redact(v) for _, v in creds[:3]) + (f" and {n - 3} more" if n > 3 else "")
        if kind == "terraform":
            hosts = sorted({h for h, _t in terraform_tokens(text)})
            hcp = [h for h in hosts if h.lower().rstrip("/") in ("app.terraform.io", "app.eu.terraform.io")
                   or h.lower().startswith("app.terraform.io/")]
            shown += (f" for {', '.join(hcp)} (HCP Terraform)" if hcp else "") + \
                     (f"{' and' if hcp else ' for'} {len(hosts) - len(hcp)} other host(s) (Terraform Enterprise)"
                      if len(hosts) > len(hcp) else "")
            if hcp:
                shown += (". HashiCorp reported unauthorized access within the HCP Terraform environment on 9 Dec 2026 "
                          "(HCSEC-2026-64) and says it will notify customers if it finds an impact to them or their "
                          "data; it hasn't said user tokens were exposed. A token in this file is also readable by every "
                          "process and agent running as you")
        exposed.append(f"{what} ({label})")
        out.append(Finding(
            rule="devcred.plaintext", category="secrets", severity=Severity.LOW,
            title=f"{what} stored in plain text in {label}" + (f" ({n} entries)" if n > 1 else ""),
            location=str(path), subject=f"{kind}:{what}",
            detail=f"{shown}. Any process running as you can read it; the agent-framework PyPI stealer "
                   f"collected exactly these files (Elastic, Nov 2026)." if kind != "terraform" else
                   f"{shown}. Terraform keeps it here in plain text (`terraform login` writes credentials.tfrc.json); any "
                   f"process or agent running as you can read it and act with your HCP Terraform / Terraform Enterprise "
                   f"permissions.",
            remediation=FIX.get(what, "Move it to a keychain or an environment reference.")))
    stats["dev_credential_files"] = len(exposed)
    if exposed:
        out.append(Finding(
            rule="devcred.summary", category="secrets", severity=Severity.INFO,
            title=f"A credential stealer running as you would get {len(exposed)} developer credential file(s)",
            location=str(home), subject="devcred.summary",
            detail="; ".join(exposed) + ". Rotate the ones you rely on after any compromised package install.",
            remediation="Start with long-lived publish tokens (npm, PyPI) and cloud sessions."))
    return out
