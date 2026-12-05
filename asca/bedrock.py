"""Amazon Bedrock API keys set as ``AWS_BEARER_TOKEN_BEDROCK`` in plain text (``secret.bedrock-bearer-env``).

Grounding: in Perplexity's December 2026 incident report the attack agent's written goal was "an AWS AKIA/ASIA key
pair or Bedrock bearer token (ABSK) that directly invokes bedrock-runtime". AWS documents ``AWS_BEARER_TOKEN_BEDROCK``
as the way to hand a Bedrock API key to SDKs and tools (Claude Code on Bedrock reads it too), so that's where keys
end up: Claude Code ``settings*.json`` ``env``, shell startup files, ``.env`` files.

Only the variable's name and the key's shape are reported, never the value:

| Where | ``ABSK…`` (long-term) | other literal | ``bedrock-api-key-…`` (short-term, <= 12 h) |
|---|---|---|---|
| Claude Code settings ``env``, shell startup files | high | medium | low |
| Hermes ``.env`` (a credential store, expected to hold keys) | medium | low | low |

A value that is a reference (``$VAR``, ``${VAR}``, ``$(command)``) or a placeholder isn't reported. Files are read as
text; nothing is run and AWS isn't called.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import fsutil
from .agentcfg import SHELL_FILES
from .model import Finding, Severity, redact
from .secrets import _PLACEHOLDER, owner_note

VAR = "AWS_BEARER_TOKEN_BEDROCK"
RULE = "secret.bedrock-bearer-env"
LONG, SHORT = "Amazon Bedrock API key", "Amazon Bedrock short-term API key"
_SHELL = re.compile(r"^\s*(?:export\s+|set\s+-gx\s+|setenv\s+)?" + VAR + r"\s*[= ]\s*(['\"]?)([^'\"\s#;]*)\1", re.M)
_DOTENV = re.compile(r"^\s*(?:export\s+)?" + VAR + r"\s*=\s*(['\"]?)([^'\"\s#]*)\1", re.M)


def _kind(v: str) -> str | None:
    v = v.strip()
    if not v or v.startswith("$") or "${" in v or "$(" in v or "`" in v or _PLACEHOLDER.search(v):
        return None
    if v.startswith("ABSK"):
        return "long"
    if v.startswith("bedrock-api-key-"):
        return "short"
    return "other"


def _sev(kind: str, store: bool) -> Severity:
    if kind == "short":
        return Severity.LOW
    if kind == "long":
        return Severity.MEDIUM if store else Severity.HIGH
    return Severity.LOW if store else Severity.MEDIUM


def files(home: Path, hermes_home: Path | None, extra_claude: list[Path] | None = None) -> list[tuple[Path, str]]:
    """(path, kind) with kind "json" (Claude Code settings), "shell" or "dotenv"."""
    out = [(home / ".claude" / n, "json") for n in ("settings.json", "settings.local.json")]
    out += [(p, "json") for p in fsutil.system(Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
                                               Path("/etc/claude-code/managed-settings.json"))]
    out += [(Path(p), "json") for p in (extra_claude or [])]
    out += [(home / rel, "shell") for rel in SHELL_FILES]
    if hermes_home:
        out.append((hermes_home / ".env", "dotenv"))
    return out


def audit(home: Path, hermes_home: Path | None, stats: dict | None = None, *,
          extra_claude: list[Path] | None = None) -> list[Finding]:
    stats = stats if stats is not None else {}
    out: list[Finding] = []
    for p, how in files(home, hermes_home, extra_claude):
        try:
            if not p.is_file():
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hits: list[tuple[int, str]] = []                      # (line, value)
        if how == "json":
            try:
                env = json.loads(text).get("env")
            except (ValueError, AttributeError):
                continue                                       # agentcfg reports unparseable settings
            if isinstance(env, dict) and isinstance(env.get(VAR), str):
                line = next((i for i, ln in enumerate(text.splitlines(), 1) if f'"{VAR}"' in ln), 1)
                hits.append((line, env[VAR]))
        else:
            for m in (_SHELL if how == "shell" else _DOTENV).finditer(text):
                hits.append((text.count("\n", 0, m.start()) + 1, m.group(2)))
        for line, value in hits:
            kind = _kind(value)
            if not kind:
                continue
            store = how == "dotenv"
            label = SHORT if kind == "short" else LONG
            what = {"long": "a long-term key (ABSK…)", "short": "a short-term key (bedrock-api-key-…, 12 h at most)",
                    "other": "a literal value that isn't a known Bedrock key shape"}[kind]
            out.append(Finding(
                rule=RULE, category="secrets", severity=_sev(kind, store),
                title=f"{label} set in plain text as `{VAR}` ({p.name})", location=f"{p}:{line}",
                subject=f"{VAR}:{p}", detail=(
                    f"`{VAR}` holds {what} ({redact(value)}). Any program that runs as you, and any agent that reads "
                    f"this file, can call Bedrock models on your account with it. An autonomous attack agent in "
                    f"Perplexity's Dec 2026 report was told to look for exactly this kind of key (\"Bedrock bearer "
                    f"token (ABSK)\")." + (" It's in Hermes' .env, which is meant to hold keys; it's listed so you know "
                                          "a model-access key sits there." if store else "")
                    + owner_note("secret.bedrock-api-key", value.strip())),
                remediation=("Prefer short-term keys (12 h at most, generated per session) or your AWS SSO login over "
                             "a long-term key in a file. If this one may have been read by someone else, revoke it."
                             if kind != "short" else
                             "It expires on its own; remove the stale line so the next one isn't left here too.")))
    stats["bedrock_bearer_env"] = len(out)
    return out
