"""What agents are installed on this host, and which versions (the "Agents on this host" section of every run).

One row per install, read from files only (nothing is run):

- Hermes Agent: the install-stamp / package version asca already reads for its advisory check;
- coding-agent CLIs and Claude Desktop: everything ``asca.agentvers`` finds (Claude Code, Codex, Gemini CLI, goose,
  OpenCode, Continue CLI, Claude Desktop, the Cursor / Grok Build app), including every copy in a different place
  (two npm prefixes = two rows);
- desktop agent apps on macOS (ChatGPT, Codex app, Meta Muse): ``/Applications`` and ``~/Applications``.

Each row says how many known vulnerabilities the run found for that version, so the section doubles as a one-glance
"what's on this machine and what needs an update". A machine with no agents gets an explicit "none found" line.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import agentvers, fsutil, macapp

SYSTEM_APP_DIRS = [Path("/Applications")]      # tests set this to [] so the CI runner's apps never show up
_APP_TO_AGENT = {"com.anthropic.claudefordesktop": "claude-desktop"}   # already reported by agentvers
_AFFECTED = re.compile(r"is affected by (\d+) known vulnerabilit")


def collect(home: Path, *, hermes_install: str | None = None, hermes_version: str | None = None,
            installs: list[dict] | None = None, app_dirs: list[Path] | None = None) -> list[dict]:
    rows: list[dict] = []
    if hermes_install or (hermes_version and hermes_version != "unknown"):
        rows.append({"agent": "hermes", "name": "Hermes Agent", "version": hermes_version or "unknown",
                     "kind": "agent", "where": hermes_install or ""})
    installs = agentvers.installed(home) if installs is None else installs
    for i in installs:
        spec = agentvers.AGENTS.get(i["agent"], {})
        rows.append({"agent": i["agent"], "name": spec.get("label", i["agent"]), "version": i["version"],
                     "kind": "desktop app" if i["agent"] == "claude-desktop" or spec.get("app") else "CLI",
                     "where": i["where"]})
    seen_agents = {r["agent"] for r in rows}
    dirs = app_dirs if app_dirs is not None else fsutil.system(*SYSTEM_APP_DIRS) + [home / "Applications"]
    for a in macapp.agent_apps(dirs):
        if _APP_TO_AGENT.get(a.bundle_id) in seen_agents:
            continue
        rows.append({"agent": a.bundle_id, "name": macapp.AGENT_APPS[a.bundle_id], "version": a.version or "unknown",
                     "kind": "desktop app", "where": str(a.path),
                     "publisher": a.signature.team_id or "unsigned"})
    for r in rows:
        r["known_vulnerabilities"] = 0
        r["worst"] = ""
    return rows


def annotate(rows: list[dict], findings) -> None:
    """Fill in known_vulnerabilities / worst from this run's version findings (bundled tables and, with
    --online-advisories, the live feeds)."""
    for f in findings:
        if f.rule != "agent.vulnerable-version" or f.suppressed:
            continue
        for r in rows:
            if r["agent"] == "hermes":
                hit = f.title.startswith(f"Hermes Agent {r['version']} ")
                n = 1
            else:
                hit = f.subject.startswith(f"{r['agent']}@{r['version']}:") and f.location == r["where"]
                m = _AFFECTED.search(f.title)
                n = int(m.group(1)) if m else 1
            if hit:
                r["known_vulnerabilities"] += n
                sev = f.severity.name.lower()
                order = ["", "info", "low", "medium", "high", "critical"]
                if order.index(sev) > order.index(r["worst"]):
                    r["worst"] = sev


def status(r: dict) -> str:
    n = r.get("known_vulnerabilities", 0)
    if not n:
        return "no known vulnerabilities" if r.get("version") not in ("", "unknown") else "version unknown"
    return f"{n} known vulnerabilit{'y' if n == 1 else 'ies'} (worst: {r['worst']})"


def text_lines(rows: list[dict]) -> list[str]:
    if not rows:
        return ["  agents on this host: none found"]
    out = ["  agents on this host:"]
    for r in rows:
        mark = "⚠️ " if r.get("known_vulnerabilities") else "✅ "
        out.append(f"    {mark}{r['name']} {r['version']} ({r['kind']}): {status(r)}")
    return out


def telegram_line(rows: list[dict], max_items: int = 8) -> str:
    """One HTML line for the Telegram alert: "🤖 Agents: Hermes Agent 0.23.4 ✅ · Claude Code 2.1.128 ⚠️ 6"."""
    import html
    if not rows:
        return "🤖 Agents: none found"
    bits = [f"{html.escape(r['name'])} {html.escape(str(r['version']))} "
            + (f"⚠️ {r['known_vulnerabilities']}" if r.get("known_vulnerabilities") else "✅") for r in rows[:max_items]]
    more = f" · +{len(rows) - max_items} more" if len(rows) > max_items else ""
    return "🤖 Agents: " + " · ".join(bits) + more


def markdown(rows: list[dict]) -> list[str]:
    out = ["## Agents on this host", ""]
    if not rows:
        return out + ["No coding agents or agent apps found (Hermes, Claude Code, Codex, Gemini CLI, goose, "
                      "OpenCode, Claude Desktop, ChatGPT, Codex app, Meta Muse).", ""]
    out += ["| agent | version | kind | status | where |", "|---|---|---|---|---|"]
    for r in rows:
        mark = "⚠️" if r.get("known_vulnerabilities") else "✅"
        out.append(f"| {r['name']} | {r['version']} | {r['kind']} | {mark} {status(r)} | `{r['where']}` |")
    return out + [""]
