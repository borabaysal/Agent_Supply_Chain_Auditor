"""``asca kill-switch <agent>`` / ``--all``: a PLAN to cut an agent off. asca never revokes, stops or changes anything.

Identity platforms (Okta's agent-identity product, 2026) sell a kill switch: one click and an agent loses its access.
A local agent has no such switch, because it runs as you with standing credentials. This writes the runbook you'd
follow instead, built from what ``asca access`` finds, in blast-radius order:

1. **Revoke** every credential the agent can reach: long-lived ones first (they keep working after you've stopped the
   agent), the ones it's configured to use before the ones it can merely read, AWS keys that can assume roles first
   among equals; short-lived ones last (they expire on their own). Steps per provider come from ``respond.STEPS``
   plus the CLI logout commands for gh, AWS SSO, gcloud, Azure and Docker.
2. **Contain** locally, with commands for you to run: quit it, stop the scheduled jobs that start it
   (``autostart.entries``: LaunchAgents/Daemons, systemd units, cron, XDG autostart, Startup folder, Run keys), disable
   its MCP servers, remove standing allow rules and unsafe modes (``allowlist``, ``agentcfg``), and move its session
   history out of reach (``sessions.default_roots``), *after* rotating, because transcripts can hold secrets it saw.
3. **Verify**: re-run ``asca access``, this plan and the audit.

Every step cites its evidence (file and entry). Values are never shown; allow rules are counted, not quoted (a
saved rule can hold a password). Commands are printed, never run.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import textwrap
from pathlib import Path

from . import __version__, access, agentcfg, allowlist, autostart, doctor, fsutil, mcp, respond, sessions

ORDER = {access.LONG: 0, access.UNKNOWN: 1, access.SHORT: 2}
_DESKTOP = {"Claude Desktop", "Cursor", "VS Code", "Windsurf", "Meta Muse"}
_BIN = {v: k for k, v in access._AGENT_BINS.items()}
_VSCODE_APP = {"Code": "VS Code", "Code - Insiders": "VS Code", "Cursor": "Cursor", "Windsurf": "Windsurf",
               "VSCodium": "VS Code"}
_CFG_AGENT = {"Codex": "Codex CLI", "Claude Code": "Claude Code", "Hermes": "Hermes Agent"}


# ------------------------------------------------------------------ revoke steps
def revoke_step(c: dict) -> str:
    """What to do about one credential from ``asca access`` (a dict as in its JSON)."""
    k, name, src, note = c["kind"], c["name"], c["source"], c.get("note", "")
    if k.startswith("AWS access key (AKIA"):
        return respond.STEPS["AWS access key id"] + f" Then delete `{name}` from {src}."
    if k.startswith("AWS access key (ASIA"):
        return ("Temporary keys expire on their own. To cut them off now, revoke the role's active sessions (IAM "
                f"console → Roles → the role → Revoke active sessions), then delete `{name}` from {src}.")
    if k == "AWS SSO profile":
        return f"`aws sso logout` ends the SSO session and clears cached role credentials ({name})."
    if k == "AWS credential_process":
        return f"Revoke the keys at the source the program reads from; or remove `credential_process` from {name}."
    if k == "AWS web-identity role":
        return f"Expires on its own; remove the token file or the profile ({name}) to stop new sessions."
    if k.startswith("GitHub CLI login") or (k.startswith("GitHub token") and name.startswith("gh login")):
        host = name[len("gh login ("):-1] if name.startswith("gh login (") else "github.com"
        return (f"`gh auth logout --hostname {host}` removes the local copy; to invalidate the token, revoke GitHub CLI "
                "under Authorized OAuth Apps at https://github.com/settings/applications. Then review "
                "https://github.com/settings/security-log.")
    if k.startswith("Docker logins in credsStore") or k.startswith("Docker credential helper"):
        return f"`docker logout <registry>` for each registry ({name}); the helper deletes its stored login."
    if k == "Google user refresh token":
        return "`gcloud auth application-default revoke` revokes and deletes the application-default credentials."
    if k.startswith("gcloud CLI login"):
        return "`gcloud auth revoke --all` revokes every account gcloud is logged in with."
    if k == "Google service-account private key":
        return ("Delete the key: `gcloud iam service-accounts keys delete <KEY_ID> --iam-account <SA_EMAIL>` (both "
                f"are in {src}), then delete the file.")
    if k.startswith("Google workforce refresh token"):
        return "`gcloud auth application-default revoke`, then delete the file."
    if k.startswith("Azure CLI"):
        return "`az logout` signs out every account and deletes the cached tokens."
    if k == "Kubernetes exec plugin":
        return f"Short-lived: the plugin mints tokens from another login ({note}); revoke that login."
    if k == "Kubernetes bearer token":
        return (f"Ask the cluster admin to delete the service-account token (or the account's RoleBindings) for "
                f"user `{name}`, then remove it from {src}.")
    if k == "Kubernetes client certificate":
        return ("Kubernetes can't revoke a client certificate: ask the cluster admin to remove the RoleBindings for "
                f"user `{name}` (or rotate the cluster CA), then remove it from {src}.")
    if k.startswith("npm token"):
        return "`npm token list`, then `npm token revoke <id>` for this token; then delete the line from " + src + "."
    if k.startswith("PyPI"):
        return f"Delete the token under API tokens at https://pypi.org/manage/account/, then remove it from {src}."
    if k == "OAuth refresh token":
        return (f"Sign out ({note.split(';')[0]}): the tool's logout revokes the refresh token where the provider "
                "supports it. Then remove the app under the provider's connected apps. Deleting the file only stops "
                "local use.")
    if k in ("OAuth access token", "JWT (has an expiry)") or k.startswith("JWT"):
        return "Expires on its own" + (f" ({c['expires']})" if c.get("expires") else "") + "; sign out to drop it now."
    if "(reference)" in k:
        return f"The value comes from a variable ({note.split(' at ')[0][6:]}): revoke whatever it holds where it's set."
    if "(from a command)" in k:
        return "Revoke it in the secret manager or account the command reads from."
    if k.startswith("Terraform API token") and name.startswith("terraform login ("):
        host = name[len("terraform login ("):-1]
        return respond.STEPS["Terraform API token"].replace("`terraform logout <host>`", f"`terraform logout {host}`") \
            + f" Then check that {src} no longer lists {host}."
    for label, steps in respond.STEPS.items():
        if k.lower().startswith(label.lower().split(" key")[0].lower()) and label != "AWS access key id":
            return steps + f" Then remove it from {src}."
    if "password" in k.lower() or k.startswith(("Docker registry login", "git credentials", "GitHub credentials")):
        where = f"`{name}`" if "." in name else "the host it's for"
        return f"Change that password (or revoke that token) at {where}, then delete it from {src}."
    return f"Revoke it at the service it belongs to (`{name}` is the hint), then remove it from {src}."


def _prio(c: dict) -> tuple:
    return (ORDER[c["lifetime"]], 0 if c.get("used") else 1, 0 if "assume" in c.get("note", "") else 1,
            c["kind"], c["name"])


# ------------------------------------------------------------------ containment
def _agent_re(agent: str):
    b = _BIN.get(agent)
    return re.compile(rf"(^|[/\s\\]){re.escape(b)}(\s|$|\.)") if b else None


def stop_job(e: autostart.Entry, short) -> str:
    loc, nm = short(e.location), e.name
    if e.kind == "LaunchAgent":
        return f"`launchctl bootout gui/$(id -u) {loc}`, then move {loc} out of ~/Library/LaunchAgents."
    if e.kind in ("LaunchDaemon", "system LaunchAgent"):
        return f"`sudo launchctl bootout system {loc}`, then move {loc} out of its folder."
    if e.kind == "systemd user service":
        return f"`systemctl --user disable --now {nm}`"
    if e.kind == "systemd system service":
        return f"`sudo systemctl disable --now {nm}`"
    if e.kind == "systemd user service (all users)":
        return f"`sudo systemctl --global disable {nm}` and `systemctl --user stop {nm}`"
    if e.kind.startswith("XDG autostart"):
        return f"Move {loc} out of its autostart folder."
    if e.kind.startswith("cron job"):
        f, _, line = loc.rpartition(":")
        return (f"`crontab -e` and delete line {line}." if e.scope == "user" and e.kind == "cron job"
                else f"Delete line {line} of {f} (needs sudo).")
    if e.kind.startswith("Startup folder item"):
        return f"Move {loc} out of the Startup folder."
    if e.kind.startswith("Run key"):
        key, _, val = e.location.rpartition("\\")
        return f'`reg delete "{key}" /v "{val}" /f`'
    return f"Disable {loc}."


def contain(agent: str, home: Path, env: dict, root: Path, short, platform: str = sys.platform) -> list[dict]:
    steps: list[dict] = []

    def add(what, do, evidence):
        st = {"what": what, "do": do, "evidence": evidence}
        if st not in steps:                    # a unit with several Exec lines is one job
            steps.append(st)

    b = _BIN.get(agent)
    if agent in _DESKTOP:
        add("Quit it now", f"Quit {agent} (and check it isn't still running in the menu bar or tray).", "")
    elif b:
        see = f"`tasklist | findstr {b}`" if platform.startswith("win") else f"`pgrep -fl {b}`"
        add("Quit it now", f"{see} shows running sessions; end them (Ctrl-C, or `kill <pid>`).", "")
    rx = _agent_re(agent)
    if rx:
        for e in autostart.entries(home, root=root, run_keys=[] if root == fsutil.NO_ROOT else None):
            cmd = " ".join(e.argv) + " " + e.shell
            if rx.search(cmd):
                add(f"Stop scheduled job: {e.kind} {e.name} ({e.when})", stop_job(e, short), short(e.location))
    spec = access.agent_specs(home, env).get(agent)
    for cfg in (spec.configs if spec else []):
        servers = access._servers(cfg)
        if servers:
            names = sorted({n for _, n, _ in servers})
            add(f"Disable its {len(servers)} MCP server(s)",
                f"Back up {short(cfg)}, then delete these entries from it (or the whole MCP block): "
                + ", ".join(names[:12]) + (" …" if len(names) > 12 else "") + ".", short(cfg))
    for p, kind in allowlist.home_files(home):
        doc, _err = allowlist._load(p, jsonc=(kind == "vscode"))
        if doc is None:
            continue
        if kind == "claude" and agent == "Claude Code":
            n = sum(1 for loc, _ in allowlist.claude_entries(doc) if ".allow[" in loc)
            if n:
                add(f"Remove {n} standing allow rule(s)",
                    f"Empty `permissions.allow` in {short(p)} (rules aren't shown here: a saved rule can hold a "
                    "password; asca's audit reports any that do).", f"{short(p)}#permissions.allow")
        elif kind == "vscode":
            app = next((_VSCODE_APP[x] for x in allowlist.VSCODE_APPS if x in p.parts),
                       {".cursor-server": "Cursor", ".windsurf-server": "Windsurf"}.get(
                           next((x for x in p.parts if x.endswith("-server")), ""), "VS Code"))
            if app == agent:
                keys = sorted({loc.split("[")[0] for loc, _ in allowlist.vscode_entries(doc)})
                if keys:
                    add("Remove auto-approve rules", f"Delete {', '.join(f'`{k}`' for k in keys)} from {short(p)}.",
                        short(p))
    cfg_agents = {n: agentcfg._Agent(n) for n in _CFG_AGENT}
    errs: list = []
    hermes_home = Path(env["HERMES_HOME"]).expanduser() if env.get("HERMES_HOME") else home / ".hermes"
    agentcfg._codex(home, env, cfg_agents["Codex"], errs)
    agentcfg._claude(home, env, cfg_agents["Claude Code"], errs, [])
    agentcfg._hermes(hermes_home if fsutil.is_dir(hermes_home) else None, cfg_agents["Hermes"], errs)
    codex_cfg = spec.configs[0] if spec and agent == "Codex CLI" else None
    if codex_cfg and fsutil.is_file(codex_cfg) and sys.version_info < (3, 11):
        add("Check its sandbox and approval settings yourself",
            "asca couldn't read config.toml (reading TOML needs Python 3.11+): make sure `sandbox_mode` isn't "
            '"danger-full-access" and `approval_policy` isn\'t "never".', short(codex_cfg))
    for n, a in cfg_agents.items():
        if _CFG_AGENT[n] != agent:
            continue
        for loc, what in a.unsafe:
            add(f"Turn off unsafe mode: {what}", _undo(what), short(loc))
    labels = next((d.history for d in doctor.agents_table(home, env) if d.name == agent), [])
    for r in sessions.default_roots(home, hermes_home if fsutil.is_dir(hermes_home) else None, env):
        if any(r.agent.startswith(lb) for lb in labels) and (fsutil.is_dir(r.path) or fsutil.is_file(r.path)):
            add(f"Move history out of reach: {r.agent}",
                f"After rotating (transcripts can hold secrets it saw), move {short(r.path)} to an encrypted volume "
                "or external drive, or delete it. Anything left in your home stays readable to every agent.",
                short(r.path))
    return steps


def _undo(what: str) -> str:
    if "bypassPermissions" in what:
        return "Remove `defaultMode: bypassPermissions` (or set `default`)."
    if "dangerous-mode prompt" in what:
        return "Remove `skipDangerousModePermissionPrompt`."
    if "danger-full-access" in what:
        return 'Set `sandbox_mode = "workspace-write"` (or `read-only`).'
    if "approval_policy" in what:
        return 'Set `approval_policy = "on-request"`.'
    if "apiKeyHelper" in what:
        return "Remove `apiKeyHelper` or point it at a local secret store."
    return "Undo this setting."


# ------------------------------------------------------------------ plan
def plan(home: Path, agents: list[str] | None, *, env: dict, root: Path = Path("/"), include_env: bool = True,
         now=None, platform: str = sys.platform) -> dict:
    """One revoke list (for the named agent, or the union for --all), then containment and checks per agent."""
    d = access.collect(home, env=env, root=root, include_env=include_env, now=now)
    short = access._Short(home)
    rows = {r["agent"]: r for r in d["agents"]}
    names = sorted(rows, key=lambda n: (-rows[n]["reachable_counts"][access.LONG], n)) if agents is None else agents
    file_creds = [c for r in d["agents"] for c in r["uses"] if c["in_file"]]
    reach: dict[tuple, dict] = {}
    for n in names:
        for c in rows[n]["uses"]:
            e = reach.setdefault((c["kind"], c["name"], c["source"]), dict(c, used=True, used_by=[]))
            e["used"] = True
            e["used_by"].append(n)
    for c in d["any_process_as_you"] + file_creds:
        reach.setdefault((c["kind"], c["name"], c["source"]), dict(c, used=False, used_by=[]))
    revoke = [dict(c, do=revoke_step(c)) for c in sorted(reach.values(), key=_prio)]
    out = [{"agent": n, "folder": rows[n]["folder"], "summary": access.summary_line(rows[n]),
            "contain": contain(n, home, env, root, short, platform)} for n in names]
    return {"tool": "asca kill-switch", "version": __version__, "generated": d["generated"], "plan_only": True,
            "agents": out, "revoke": revoke, "verify": verify(names), "limits": d["limits"]}


def verify(agents: list[str]) -> list[str]:
    one = agents[0] if len(agents) == 1 else "each agent"
    again = f'`asca kill-switch "{agents[0]}"`' if len(agents) == 1 else "`asca kill-switch --all`"
    return [f"`asca access`: {one} should show no long-lived credential it uses, and none you didn't mean to keep in "
            "reach.",
            f"{again}: the Contain steps should be gone (no jobs, MCP servers, allow rules, unsafe modes, history).",
            "`asca` (the full audit): no secret findings left in configs or transcripts.",
            "At each provider, check the audit log for use after the time you revoked (CloudTrail, GitHub security "
            "log, the provider's usage page)."]


# ------------------------------------------------------------------ render
HEAD = "PLAN ONLY: asca hasn't revoked, stopped or changed anything. You run these steps."


def _wrap(head: str, body: str, indent: int) -> str:
    return textwrap.fill(body, 100, initial_indent=" " * indent + head + " ", subsequent_indent=" " * (indent + len(head) + 1))


def text(p: dict) -> str:
    out = [f"asca kill-switch. {HEAD}", ""] + [a["summary"] for a in p["agents"]] + [""]
    out.append(f"1. Revoke ({len(p['revoke'])}): long-lived first, the agent's own credentials before the ones it can "
               "merely read")
    for i, c in enumerate(p["revoke"], 1):
        by = f"  (used by {', '.join(c['used_by'])})" if c["used_by"] else ""
        out.append(f"  1.{i} [{c['lifetime']}] {c['kind']}: {c['name']}{by}")
        out.append(fsutil.wrap_field("do", c["do"], indent=8))
        out.append(fsutil.wrap_field("evidence", c["source"] + (f" ({c['note']})" if c.get("note") else ""), indent=8))
    if not p["revoke"]:
        out.append("  nothing found")
    out.append("")
    out.append("2. Contain (commands for you to run; asca runs none of them)")
    for j, a in enumerate(p["agents"], 1):
        pre = f"2.{j}." if len(p["agents"]) > 1 else "2."
        if len(p["agents"]) > 1:
            out.append(f"  {a['agent']}" + (f" ({a['folder']})" if a["folder"] else ""))
        for i, st in enumerate(a["contain"], 1):
            out.append(f"  {pre}{i} {st['what']}")
            out.append(fsutil.wrap_field("do", st["do"], indent=8))
            if st["evidence"]:
                out.append(fsutil.wrap_field("evidence", st["evidence"], indent=8))
        if not a["contain"]:
            out.append("  nothing found")
    out += ["", "3. Verify"] + [_wrap(f"3.{i}", v, 2) for i, v in enumerate(p["verify"], 1)]
    out += ["", "Limits:"] + [_wrap("-", x, 2) for x in p["limits"]]
    return "\n".join(out) + "\n"


def markdown(p: dict) -> str:
    out = [f"# Kill-switch runbook ({p['generated']})", "", f"**{HEAD}**", ""] + [f"- {a['summary']}" for a in p["agents"]]
    out += ["", "## 1. Revoke", ""]
    out += [f"- [ ] **{c['lifetime']}** {c['kind']}: `{c['name']}`"
            + (f" (used by {', '.join(c['used_by'])})" if c["used_by"] else "")
            + f"  \n  {c['do']}  \n  _Evidence:_ {c['source']}" + (f" ({c['note']})" if c.get("note") else "")
            for c in p["revoke"]] or ["Nothing found."]
    out += ["", "## 2. Contain", ""]
    for a in p["agents"]:
        out += [f"### {a['agent']}", ""]
        out += [f"- [ ] **{st['what']}**  \n  {st['do']}" + (f"  \n  _Evidence:_ {st['evidence']}" if st["evidence"] else "")
                for st in a["contain"]] or ["Nothing found."]
        out.append("")
    out += ["## 3. Verify", ""] + [f"- [ ] {v}" for v in p["verify"]] + ["", "## Limits", ""]
    out += [f"- {x}" for x in p["limits"]]
    return "\n".join(out) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="asca kill-switch", description="A plan to cut an agent off: revoke, contain, "
                                 "verify. PLAN ONLY: asca never revokes, stops or changes anything.")
    ap.add_argument("agent", nargs="?", help="agent name as shown by `asca access` (e.g. \"Claude Code\", codex)")
    ap.add_argument("--all", action="store_true", help="every agent found, most long-lived reach first")
    ap.add_argument("--format", choices=("text", "md", "markdown", "json"), default="text")
    ap.add_argument("--no-env", action="store_true", help="leave out credential-looking variables of this shell")
    ap.add_argument("--home-only", action="store_true", help="read only inside your home folder")
    a = ap.parse_args(argv)
    fsutil.HOME_ONLY = bool(a.home_only)
    import os
    env, home = dict(os.environ), Path.home()
    found = [r["agent"] for r in access.collect(home, env=env, include_env=False,
                                                 root=fsutil.NO_ROOT if a.home_only else Path("/"))["agents"]]
    if a.all == bool(a.agent):
        print("asca kill-switch: name one agent or use --all. Found here: " + (", ".join(found) or "none"),
              file=sys.stderr)
        return 2
    agents = None
    if a.agent:
        want = a.agent.lower().replace("-", " ").strip()
        hit = [n for n in found if n.lower() == want] or [n for n in found if _BIN.get(n) == want] or \
              [n for n in found if n.lower().startswith(want)]
        if len(hit) != 1:
            print(f"asca kill-switch: no single agent matches {a.agent!r}. Found here: " + (", ".join(found) or "none"),
                  file=sys.stderr)
            return 2
        agents = hit
    root = fsutil.NO_ROOT if a.home_only else Path("/")
    p = plan(home, agents, env=env, root=root, include_env=not a.no_env)
    sys.stdout.write(json.dumps(p, indent=1) + "\n" if a.format == "json" else
                     markdown(p) if a.format in ("md", "markdown") else text(p))
    return 0
