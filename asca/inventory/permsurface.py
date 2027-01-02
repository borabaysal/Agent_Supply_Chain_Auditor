"""Each agent's effective permission surface, recorded per version, so an upgrade that changes what runs without
asking shows up (``inventory.upgrade-permission-diff``).

Agent defaults move between releases with no config edit: Codex switched who reviews approval requests three times in
December 2026, Kiro Crew 0.17.0 ships its built-in denied-command rules off, Claude Code 2.1.284 starts every
interactive session in auto mode when no mode is set. The rest of the inventory alerts on edits (deny rules, hooks,
MCP launch lines); this module ties a *version change* to the settings that are in effect before and after it.

For every agent whose version asca already reads (``asca.agentvers``: Claude Code, Codex, Gemini CLI, goose, Pi,
OpenCode, Continue CLI, Claude Desktop; Hermes from its install; Kiro Crew from its ``kirocrew`` dist-info) it records:

| Agent | Recorded |
|---|---|
| Claude Code | ``permissions.defaultMode`` (managed wins; else the version default below), ``disableSkillShellExecution``, allow and deny/ask rules, user/managed hooks (hash of the command), the guard-hook problems ``agent.guard-hook-effective`` reports |
| Codex | ``approval_policy``, ``sandbox_mode`` (active profile wins), ``approvals_reviewer`` (else the version default below) |
| Gemini CLI | user/managed hooks |
| OpenCode | ``permission`` / ``permissions`` rules |
| Hermes | ``approvals.mode``, ``approvals.deny`` (hash of each entry) |
| Kiro Crew | built-in denied-command rules (version default only: asca doesn't read Kiro Crew's settings) |
| every agent | the MCP tools that run without asking, as ``mcp.effective-approval`` reports them |

Defaults come only from :data:`DEFAULTS`, a curated table where every row cites the vendor's own release notes,
changelog, config schema or merged pull request. A version no row covers is "default unknown"; asca never guesses.
The surface is stored in ``state.json`` under ``permissions``; a state file written before this existed has no such
key, and the first run with it learns silently, so upgrading asca never produces upgrade findings by itself.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from ..model import Finding, Severity

RULE = "inventory.upgrade-permission-diff"

CLAUDE_CHANGELOG = "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md"
CODEX_RELEASES = "https://github.com/openai/codex/releases"
KIRO_017 = "https://github.com/kirodotdev/KiroCrew/releases/tag/v0.17.0"

# (agent, setting) -> rows {range, value, source}. ONLY primary sources (vendor changelog / release notes / config
# schema / merged PR); each row cites its URL. Versions outside every row are "default unknown".
DEFAULTS: dict[tuple[str, str], list[dict]] = {
    ("claude-code", "permission mode"): [
        # CHANGELOG 2.1.284: "Changed interactive terminal and VS Code sessions to start in auto mode when no permission
        # mode is configured, on every plan and provider; `permissions.defaultMode` still overrides it". Before 2.1.284
        # the start mode depended on plan, provider and telemetry (2.1.283, 2.1.251 entries), so it stays unknown.
        # https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md#21284
        {"range": ">= 2.1.284", "value": "auto",
         "source": "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md#21284"},
    ],
    ("claude-code", "skill shell execution"): [
        # CHANGELOG 2.1.91: "Added `disableSkillShellExecution` setting to disable inline shell execution in skills,
        # custom slash commands, and plugin commands" (so it runs unless that setting is true).
        # https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md#2191
        {"range": ">= 2.1.91", "value": "on",
         "source": "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md#2191"},
    ],
    ("codex", "approval reviewer"): [
        # config.schema.json at rust-v0.174.0, ApprovalsReviewer: "Defaults to `user`."
        # https://github.com/openai/codex/blob/rust-v0.174.0/codex-rs/core/config.schema.json
        {"range": "< 0.175.0", "value": "user",
         "source": "https://github.com/openai/codex/blob/rust-v0.174.0/codex-rs/core/config.schema.json"},
        # rust-v0.175.0 ships #65236 "Default eligible OpenAI sessions to automatic approval review": unset
        # approvals_reviewer -> auto_review for the OpenAI provider with guardian_approval on, workspace-write and an
        # on-request or granular approval policy. https://github.com/openai/codex/pull/65236
        {"range": ">= 0.175.0, < 0.176.0", "value": "auto_review (eligible sessions)",
         "source": "https://github.com/openai/codex/pull/65236"},
        # rust-v0.176.0 is the first release containing #66480 "Default to manual approval review" ("Route approval
        # requests to the user by default, including for OpenAI sessions with workspace-write permissions").
        # https://github.com/openai/codex/pull/66480
        {"range": ">= 0.176.0, < 0.180.0", "value": "user",
         "source": "https://github.com/openai/codex/pull/66480"},
        # rust-v0.180.0 release notes: "Eligible `workspace-write` sessions now default to automatic approval review,
        # while respecting explicit reviewer choices and managed policies. (#68884)"
        # https://github.com/openai/codex/releases/tag/rust-v0.180.0
        {"range": ">= 0.180.0", "value": "auto_review (eligible sessions)",
         "source": "https://github.com/openai/codex/releases/tag/rust-v0.180.0"},
    ],
    ("kiro-crew", "built-in denied commands"): [
        # v0.17.0 release notes, "Denied commands ship off": "Built-in denied-command rules now ship off, and you turn
        # each one on under Settings > Security > Denied Commands." "now ship off" = they shipped on before 0.17.0.
        # https://github.com/kirodotdev/KiroCrew/releases/tag/v0.17.0
        {"range": "< 0.17.0", "value": "on", "source": "https://github.com/kirodotdev/KiroCrew/releases/tag/v0.17.0"},
        {"range": ">= 0.17.0", "value": "off", "source": "https://github.com/kirodotdev/KiroCrew/releases/tag/v0.17.0"},
    ],
}

UNKNOWN = "default unknown"
NOT_CHECKED = "not checked"

# setting -> (kind, loosens). Scalar: loosens(value) is True when the value lets something run without asking.
# List: loosens(added, removed) is True when the change lets something run without asking (or removes a guard).
_SILENT_MODES = {"auto", "bypassPermissions", "acceptEdits"}


def _added(a, r) -> bool:
    return bool(a)


def _removed(a, r) -> bool:
    return bool(r)


def _opencode_loosens(a, r) -> bool:
    return any(x.endswith("=allow") for x in a) or any(x.endswith(("=ask", "=deny")) for x in r)


FIELDS: dict[str, tuple[str, object]] = {
    "permission mode": ("scalar", lambda v: v in _SILENT_MODES),
    "skill shell execution": ("scalar", lambda v: v == "on"),
    "allow rules": ("list", _added),
    "deny/ask rules": ("list", _removed),
    "hooks": ("list", _removed),
    "guard hooks that won't run": ("list", _added),
    "approval policy": ("scalar", lambda v: v == "never"),
    "sandbox mode": ("scalar", lambda v: v == "danger-full-access"),
    "approval reviewer": ("scalar", lambda v: v.startswith(("auto_review", "guardian_subagent"))),
    "permission rules": ("list", _opencode_loosens),
    # Hermes approval/context.py _VALID_MODES ("manual", "smart", "off"); smart = an auxiliary LLM approves
    # (approval/smart.py), off = no prompts
    "approvals mode": ("scalar", lambda v: v in ("off", "smart")),
    "approval deny rules": ("list", _removed),
    "built-in denied commands": ("scalar", lambda v: v == "off"),
    "MCP tools that run without asking": ("list", _added),
}

FIXES = {
    ("claude-code", "permission mode"): "To be asked again, set `permissions.defaultMode` to `default` in "
                                        "~/.claude/settings.json (or `\"disableAutoMode\": \"disable\"`).",
    ("claude-code", "skill shell execution"): "Set `\"disableSkillShellExecution\": true` in ~/.claude/settings.json "
                                              "if skills and plugin commands shouldn't run inline shell commands.",
    ("codex", "approval reviewer"): "To review approvals yourself, set `approvals_reviewer = \"user\"` in "
                                    "~/.codex/config.toml.",
    ("codex", "approval policy"): "Set `approval_policy = \"on-request\"` in ~/.codex/config.toml.",
    ("codex", "sandbox mode"): "Set `sandbox_mode = \"workspace-write\"` in ~/.codex/config.toml.",
    ("kiro-crew", "built-in denied commands"): "Turn the rules you rely on back on under Settings > Security > "
                                               "Denied Commands before running Kiro Crew unattended.",
}
GENERIC_FIX = ("Read the release notes for the new version and set the setting explicitly if you want the old "
               "behaviour back; if you didn't upgrade or change it yourself, find out what did.")

MCP_LABEL = {"claude-code": "Claude Code", "codex": "Codex", "gemini-cli": "Gemini CLI", "opencode": "OpenCode",
             "hermes": "Hermes"}


# ------------------------------------------------------------------ defaults table

def default_for(agent: str, setting: str, version: str) -> tuple[str, str]:
    """(value, source URL) from :data:`DEFAULTS`, or (UNKNOWN, "") when no row covers this version."""
    from .. import agentvers
    if agentvers.parse(version) is None:
        return UNKNOWN, ""
    for row in DEFAULTS.get((agent, setting), []):
        if agentvers.in_range(version, row["range"]):
            return row["value"], row["source"]
    return UNKNOWN, ""


# ------------------------------------------------------------------ reading the surface (files only)

def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def _entry(value, how: str, source: str = "") -> dict:
    d = {"value": value, "how": how}
    if source:
        d["source"] = source
    return d


def _scalar(agent: str, setting: str, version: str, explicit) -> dict:
    if explicit is not None:
        return _entry(str(explicit), "explicit")
    v, src = default_for(agent, setting, version)
    return _entry(v, "default" if v != UNKNOWN else "unknown", src)


def _load_json(p: Path):
    from .. import mcpapproval
    return mcpapproval._load_json(p) if mcpapproval._is_file(p) else None


def _claude(home: Path, version: str, env: dict, managed: bool, hooks: list[dict], guard: list[Finding]) -> dict:
    from . import collect
    docs = []
    for scope, p in collect.claude_settings_files(home, (), env):
        if scope == "managed" and not managed:
            continue
        d = _load_json(p)
        if isinstance(d, dict):
            docs.append((scope, d))
    mode, mode_managed, no_auto, no_bypass, skill_off = None, False, False, False, None
    allow, block = set(), set()
    for scope, d in docs:
        perms = d.get("permissions") if isinstance(d.get("permissions"), dict) else {}
        allow |= {r for r in perms.get("allow") or [] if isinstance(r, str)}
        block |= {f"{k}:{r}" for k in ("deny", "ask") for r in perms.get(k) or [] if isinstance(r, str)}
        dm = perms.get("defaultMode")
        if isinstance(dm, str) and (mode is None or (scope == "managed" and not mode_managed)):
            mode, mode_managed = dm, scope == "managed"
        no_auto = no_auto or "disable" in (perms.get("disableAutoMode"), d.get("disableAutoMode"))
        no_bypass = no_bypass or perms.get("disableBypassPermissionsMode") == "disable"
        if isinstance(d.get("disableSkillShellExecution"), bool) and (skill_off is None or scope == "managed"):
            skill_off = d["disableSkillShellExecution"]
    m = _scalar("claude-code", "permission mode", version, mode)
    if (m["value"] == "auto" and no_auto) or (m["value"] == "bypassPermissions" and no_bypass):
        m = _entry("default", "explicit")              # the mode is switched off, so sessions start in default mode
    return {
        "permission mode": m,
        "skill shell execution": _entry("off" if skill_off else "on", "explicit") if skill_off is not None
        else _scalar("claude-code", "skill shell execution", version, None),
        "allow rules": _entry(sorted(allow), "explicit"),
        "deny/ask rules": _entry(sorted(block), "explicit"),
        "hooks": _entry(sorted(f"{h['scope']}:{h['loc']}#{_sha(h['cmd'])}" for h in hooks
                               if h["client"] == "Claude Code" and (managed or h["scope"] != "managed")), "explicit"),
        "guard hooks that won't run": _entry(sorted({f.title for f in guard if f.severity > Severity.INFO
                                                     and not f.subject.startswith(("cursor-", "opencode-"))}), "explicit"),
    }


def _codex(home: Path, version: str, env: dict) -> dict:
    from .. import mcpapproval
    p = Path(env.get("CODEX_HOME") or home / ".codex") / "config.toml"
    doc = {}
    if mcpapproval._is_file(p):
        doc = mcpapproval._load_toml(p)
        if not isinstance(doc, dict):                  # Python 3.10 (no tomllib) or a broken file
            return {k: _entry(NOT_CHECKED, "unknown") for k in ("approval policy", "sandbox mode",
                                                                 "approval reviewer")}
    eff = dict(doc)
    prof = doc.get("profile")
    profiles = doc.get("profiles") if isinstance(doc.get("profiles"), dict) else {}
    if isinstance(prof, str) and isinstance(profiles.get(prof), dict):
        eff.update(profiles[prof])
    pol, sb = eff.get("approval_policy"), eff.get("sandbox_mode")
    pol_s = pol if isinstance(pol, str) else ("granular" if isinstance(pol, dict) else None)
    rev = eff.get("approvals_reviewer") if isinstance(eff.get("approvals_reviewer"), str) else None
    r = _scalar("codex", "approval reviewer", version, rev)
    if rev is None and r["value"].startswith("auto_review"):
        feats = eff.get("features") if isinstance(eff.get("features"), dict) else {}
        prov = eff.get("model_provider")
        # #65236/#68884: only the OpenAI provider, guardian_approval on, workspace-write and an approval policy that
        # can escalate are eligible; a config that rules one out keeps the user as reviewer.
        if (isinstance(prov, str) and prov != "openai") or feats.get("guardian_approval") is False \
                or pol_s in ("never", "untrusted") or sb in ("read-only", "danger-full-access"):
            r = _entry("user", "default", r.get("source", ""))
    return {"approval policy": _entry(pol_s, "explicit") if pol_s else _entry("not set", "default"),
            "sandbox mode": _entry(sb, "explicit") if isinstance(sb, str) else _entry("not set", "default"),
            "approval reviewer": r}


def _opencode(home: Path, env: dict) -> dict:
    from .. import mcpapproval, opencode
    rules = set()
    for p in opencode.config_files(home, env):
        doc = _load_json(p)
        if isinstance(doc, dict):
            rules |= {f"{g}={e}" for g, e in mcpapproval.opencode_rules(doc)}
    return {"permission rules": _entry(sorted(rules), "explicit")}


def _hermes(hermes_home: Path | None) -> dict:
    if hermes_home is None or not (Path(hermes_home) / "config.yaml").is_file():
        return {}
    from .. import yamlmini
    try:
        doc = yamlmini.load((Path(hermes_home) / "config.yaml").read_text(encoding="utf-8"))
    except Exception:                                  # noqa: BLE001 - the inventory reports a broken config.yaml
        return {"approvals mode": _entry(NOT_CHECKED, "unknown")}
    ap = doc.get("approvals") if isinstance(doc, dict) and isinstance(doc.get("approvals"), dict) else {}
    mode = ap.get("mode")
    if isinstance(mode, bool):                          # YAML 1.1 reads a bare `off` as false
        mode = "on" if mode else "off"
    deny = ap.get("deny") if isinstance(ap.get("deny"), list) else []
    return {"approvals mode": _entry(str(mode).lower(), "explicit") if mode is not None else _entry(UNKNOWN, "unknown"),
            "approval deny rules": _entry(sorted(_sha(json.dumps(x, sort_keys=True, default=str)) for x in deny),
                                          "explicit")}


def _kiro_installs(home: Path, env: dict) -> list[dict]:
    from .. import aistack, pystartup
    sites = [s.path for s in aistack.kirocrew_sites(home, env)]
    for base in (home / ".local" / "pipx" / "venvs", home / ".local" / "share" / "pipx" / "venvs",
                 home / ".local" / "share" / "uv" / "tools"):
        sites += pystartup._sites_in(base / "kirocrew")
    out, seen = [], set()
    for sp in sites:
        for name, ver, _d in pystartup._dist_infos(sp):
            if name.replace("_", "-").lower() == "kirocrew" and ver and str(sp) not in seen:
                seen.add(str(sp))
                out.append({"agent": "kiro-crew", "version": ver, "where": str(sp)})
    return out


def default_hermes_install() -> Path | None:
    """The Hermes install the main audit would use (conftest isolates this: tests never see the host's)."""
    from ..cli import _default_install
    return _default_install()


def _key(agent: str, version: str, where: str) -> str:
    """Stable across upgrades: a version folder (Claude's native installer, Homebrew Cellar) is dropped."""
    p = Path(where)
    if p.name.split("_")[0] == version:
        p = p.parent
    return f"{agent}|{p}"


def collect(home: Path, hermes_home: Path | None, *, env: dict | None = None, installs: list[dict] | None = None,
            hermes_install: Path | None = None, managed: bool = True) -> dict:
    """{key: {agent, name, version, where, surface: {setting: {value, how[, source]}}}} for every versioned agent."""
    from .. import agentvers, guardhook, mcpapproval, userhooks
    from .. import hermes as hermes_mod
    env = dict(os.environ) if env is None else env
    home = Path(home)
    agents = list(agentvers.installed(home, env) if installs is None else installs)
    agents += _kiro_installs(home, env)
    hv, _ = hermes_mod.detect_hermes_version(hermes_install)
    if hv:
        agents.append({"agent": "hermes", "version": hv, "where": str(hermes_install)})
    if not agents:
        return {}
    mcp = mcpapproval.audit(home, hermes_home, {}, env=env)
    hooks, _ = userhooks.collect(home, env)
    guard = guardhook.audit(home, {}, env=env)
    labels = {**{a: s["label"] for a, s in agentvers.AGENTS.items()}, "hermes": "Hermes Agent",
              "kiro-crew": "Kiro Crew"}
    out: dict[str, dict] = {}
    for a in agents:
        agent, version = a["agent"], str(a["version"])
        s: dict[str, dict] = {}
        if agent == "claude-code":
            s = _claude(home, version, env, managed, hooks, guard)
        elif agent == "codex":
            s = _codex(home, version, env)
        elif agent == "gemini-cli":
            s = {"hooks": _entry(sorted(f"{h['scope']}:{h['loc']}#{_sha(h['cmd'])}" for h in hooks
                                        if h["client"] == "Gemini CLI"), "explicit")}
        elif agent == "opencode":
            s = _opencode(home, env)
        elif agent == "hermes":
            s = _hermes(hermes_home)
        elif agent == "kiro-crew":
            s = {"built-in denied commands": _scalar("kiro-crew", "built-in denied commands", version, None)}
        if agent in MCP_LABEL:
            pre = MCP_LABEL[agent] + ":"
            s["MCP tools that run without asking"] = _entry(sorted({f.subject[len(pre):] for f in mcp
                                                                    if f.subject.startswith(pre)}), "explicit")
        out[_key(agent, version, a["where"])] = {"agent": agent, "name": labels.get(agent, agent), "version": version,
                                                 "where": a["where"], "surface": s}
    return out


# ------------------------------------------------------------------ diff

def _why(old: dict, new: dict) -> str:
    ho, hn = old.get("how"), new.get("how")
    if ho == "default" and hn == "default":
        return "default changed"
    if ho == "explicit" and hn == "explicit":
        return "setting changed"
    if hn == "explicit":
        return "now set in your config"
    if ho == "explicit":
        return "your setting is gone, the default applies"
    return "default unknown before" if ho == "unknown" else "default unknown now"


def _short(items: list[str], n: int = 4) -> str:
    shown = ", ".join(f"`{x}`" for x in items[:n])
    return shown + (f" and {len(items) - n} more" if len(items) > n else "")


def compare(old_s: dict, new_s: dict) -> list[tuple[int, str, str]]:
    """[(level, setting, line)]: level 2 = something now runs without asking (or a guard is gone),
    1 = loosened but the old state is unknown, 0 = changed otherwise. Settings missing on either side are skipped
    (an older asca recorded fewer of them)."""
    out = []
    for name, (kind, loosens) in FIELDS.items():
        if name not in old_s or name not in new_s:
            continue
        o, n = old_s[name], new_s[name]
        ov, nv = o.get("value"), n.get("value")
        if kind == "scalar":
            ov, nv = str(ov), str(nv)
            if ov == nv or NOT_CHECKED in (ov, nv) or (ov == UNKNOWN and nv == UNKNOWN):
                continue
            lo = loosens(nv) and not (ov != UNKNOWN and loosens(ov))
            level = (2 if ov != UNKNOWN else 1) if lo else 0
            out.append((level, name, f"{name} {ov} → {nv} ({_why(o, n)})"))
        else:
            ov, nv = set(ov or []), set(nv or [])
            add, rem = sorted(nv - ov), sorted(ov - nv)
            if not add and not rem:
                continue
            bits = ([f"+{len(add)} ({_short(add)})"] if add else []) + ([f"−{len(rem)} ({_short(rem)})"] if rem else [])
            out.append((2 if loosens(add, rem) else 0, name, f"{name}: " + ", ".join(bits)))
    return sorted(out, key=lambda t: -t[0])


def diff(prev: dict | None, cur: dict) -> list[Finding]:
    """One finding per agent whose version changed since the last run. prev None = the old state had no permission
    surface (written by an older asca): learn silently."""
    if prev is None:
        return []
    out = []
    for key, c in sorted(cur.items()):
        p = prev.get(key)
        if not isinstance(p, dict) or str(p.get("version")) == c["version"]:
            continue                                   # new agent (learned silently) or no upgrade
        old_v, new_v, name = str(p.get("version") or "?"), c["version"], c["name"]
        changes = compare(p.get("surface") or {}, c["surface"])
        subject = f"{key}@{old_v}->{new_v}"
        head = f"{name} {old_v} → {new_v}"
        if not changes:
            out.append(Finding(rule=RULE, category="inventory", severity=Severity.INFO,
                               title=f"{head}: permission settings unchanged", location=c["where"], subject=subject,
                               detail="Every permission setting asca records for this agent is the same as before the "
                                      "upgrade.", remediation=""))
            continue
        level = changes[0][0]
        sev = Severity.MEDIUM if level == 2 else Severity.LOW
        title = f"{head}: {changes[0][2]}" + (f" (+{len(changes) - 1} more)" if len(changes) > 1 else "")
        sources = sorted({e.get("source") for e in (*(p.get("surface") or {}).values(), *c["surface"].values())
                          if isinstance(e, dict) and e.get("source")})
        detail = (f"{name} changed from {old_v} to {new_v} ({c['where']}). What's in effect before → after: "
                  + "; ".join(line for _, _, line in changes) + "."
                  + (" Something now runs without asking you, or a guard that stopped it is gone."
                     if level == 2 else "")
                  + (f" Defaults are from the vendor's release notes ({', '.join(sources)})." if sources else ""))
        if c["agent"] == "kiro-crew":
            detail += (" asca doesn't read Kiro Crew's settings, so rules you turned on yourself aren't seen; the "
                       "value shown is what the version ships with.")
        fixes = []
        for _, setting, _ in changes:
            f = FIXES.get((c["agent"], setting))
            if f and f not in fixes:
                fixes.append(f)
        out.append(Finding(rule=RULE, category="inventory", severity=sev, title=title, location=c["where"],
                           subject=subject, detail=detail, remediation=" ".join(fixes) or GENERIC_FIX))
    return out
