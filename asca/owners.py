"""Owners and reviews for agents and MCP servers (``--owners FILE``, ``asca owners``).

Identity platforms (Okta's agent-identity product, 2026) keep a registry: every agent has an owner, a purpose and a
review date. A laptop has none of that, so nobody knows who added the database MCP server or whether anyone still
needs it. This adds a small, optional registry file and checks it against what's actually on the machine:

- ``owners.missing`` (low): an agent or enabled MCP server found here has no entry, or an entry with no owner;
- ``owners.review-overdue`` (low): it has an owner but ``reviewed_at`` is missing, not a date, or older than
  ``review_every_days`` (per entry, else ``default_review_every_days``, else 90);
- ``owners.stale-entry`` (info): the file lists an agent or server that isn't here any more.

**No file, no findings**: nothing changes for anyone who doesn't opt in. ``asca owners --init`` writes a starter
file listing what's here, with empty owners. The file is JSON (or YAML read by asca's own reader)::

    {"version": 1, "default_review_every_days": 90,
     "agents": {"Claude Code": {"owner": "bora", "purpose": "coding", "reviewed_at": "2026-12-01"}},
     "mcp_servers": {"github": {"owner": "bora", "purpose": "PR review", "reviewed_at": "2026-11-20",
                                "review_every_days": 30},
                     "Cursor/github": {"owner": "team-web"}}}

An MCP server key is its name in the config (all agents) or ``Agent/name`` (one agent; wins over the plain name).
Keys starting with ``_`` are notes and ignored. Owners also show up in ``asca inventory`` (columns), in SARIF
(result properties ``owner``, ``purpose``, ``review_due`` for findings about an owned agent or server) and in the
Intune export (``AscaOwnersMissing``, ``AscaReviewsOverdue``).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import access, dates, doctor, fsutil, yamlmini
from .model import Finding, Severity

DEFAULT_DAYS = 90
RULES = ("owners.missing", "owners.review-overdue", "owners.stale-entry")
FIELDS = ("owner", "purpose", "reviewed_at", "review_every_days")


class OwnersError(ValueError):
    pass


def default_path(env: dict | None = None) -> Path:
    env = os.environ if env is None else env
    base = Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else Path.home() / ".config"
    return base / "asca" / "owners.json"


def load(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise OwnersError(f"can't read {path}: {exc.strerror or exc}") from exc
    try:
        doc = yamlmini.load(text) if path.suffix.lower() in (".yaml", ".yml") else json.loads(text)
    except Exception as exc:                                  # noqa: BLE001 - any parse error is a usage error
        raise OwnersError(f"{path} isn't valid {'YAML' if path.suffix in ('.yaml', '.yml') else 'JSON'}: {exc}") \
            from exc
    if not isinstance(doc, dict):
        raise OwnersError(f"{path}: the top level must be an object with 'agents' and 'mcp_servers'")
    for sec in ("agents", "mcp_servers"):
        if not isinstance(doc.get(sec, {}), dict):
            raise OwnersError(f"{path}: '{sec}' must be an object keyed by name")
    days = doc.get("default_review_every_days", DEFAULT_DAYS)
    if not isinstance(days, int) or isinstance(days, bool) or days <= 0:
        raise OwnersError(f"{path}: default_review_every_days must be a positive whole number")
    return doc


@dataclass
class Thing:
    kind: str           # "agent" | "mcp-server"
    name: str           # agent name, or server name
    agent: str          # owning agent (servers) or the agent itself
    location: str       # agent folder, or config#mcpServers.name


def found(home: Path, env: dict) -> list[Thing]:
    """Agents with a folder here, and enabled MCP servers in their configs (same sources as ``asca access``)."""
    out: list[Thing] = []
    for a in doctor.agents_table(home, env):
        folder = next((p for p, _ in a.dirs if fsutil.is_dir(p)), None)
        if folder is not None:
            out.append(Thing("agent", a.name, a.name, str(folder)))
    for agent, spec in access.agent_specs(home, env).items():
        for cfg in spec.configs:
            for loc, name, s in access._servers(cfg):
                if s.get("enabled") is False or s.get("disabled") is True:
                    continue
                if not any(t.kind == "agent" and t.name == agent for t in out):
                    out.append(Thing("agent", agent, agent, str(cfg.parent)))
                out.append(Thing("mcp-server", name, agent, loc))
    return out


def entry(doc: dict, t: Thing) -> tuple[str, dict] | None:
    if t.kind == "agent":
        e = doc.get("agents", {}).get(t.name)
        return (t.name, e) if isinstance(e, dict) else None
    servers = doc.get("mcp_servers", {})
    for key in (f"{t.agent}/{t.name}", t.name):
        if isinstance(servers.get(key), dict):
            return key, servers[key]
    return None


def review_due(doc: dict, e: dict) -> tuple[date | None, str]:
    """(due date, problem) for an entry; problem is "" when reviewed_at parses."""
    days = e.get("review_every_days", doc.get("default_review_every_days", DEFAULT_DAYS))
    if not isinstance(days, int) or isinstance(days, bool) or days <= 0:
        days = DEFAULT_DAYS
    r = e.get("reviewed_at")
    if not r:
        return None, "never reviewed (no reviewed_at)"
    try:
        d = dates.parse_day(r)                    # shared with baseline expiry: UTC days
    except ValueError:
        return None, f"reviewed_at {str(r)[:20]!r} isn't a YYYY-MM-DD date"
    return dates.due(d, days), ""


def info(doc: dict | None, t: Thing) -> dict:
    """Owner columns for one thing (inventory, SARIF): owner, purpose, reviewed_at, review_due."""
    hit = entry(doc, t) if doc else None
    if not hit:
        return {}
    _, e = hit
    due, _ = review_due(doc, e)
    return {"owner": str(e.get("owner") or ""), "purpose": str(e.get("purpose") or ""),
            "reviewed_at": str(e.get("reviewed_at") or ""), "review_due": due.isoformat() if due else ""}


def rows(doc: dict | None, things: list[Thing]) -> list[dict]:
    """One row per agent / MCP server with the owner columns (inventory table, ``asca owners``)."""
    blank = {"owner": "", "purpose": "", "reviewed_at": "", "review_due": ""}
    return [dict(kind=t.kind, name=t.name, agent=t.agent, **(info(doc, t) or blank)) for t in things]


def lookup(doc: dict | None, things: list[Thing]):
    """A function finding -> owner columns, for findings about an owned MCP server or inside an agent's folder."""
    servers = sorted((t for t in things if t.kind == "mcp-server"), key=lambda t: -len(t.location))
    agents = sorted((t for t in things if t.kind == "agent"), key=lambda t: -len(t.location))

    def get(f: Finding) -> dict:
        if not doc:
            return {}
        if f.rule.startswith("owners.") and ":" in f.subject and "/" in f.subject:
            kind, rest = f.subject.split(":", 1)
            agent, name = rest.split("/", 1)
            return info(doc, Thing(kind, name, agent, ""))
        for t in servers:
            if f.location == t.location or f.location.startswith(t.location + "."):
                return info(doc, t)
        for t in agents:
            if f.location.startswith(t.location.rstrip("/\\") + os.sep) or f.location == t.location:
                return info(doc, t)
        return {}
    return get


def audit(doc: dict, path: Path, home: Path, *, env: dict | None = None, today: date | None = None,
          things: list[Thing] | None = None) -> list[Finding]:
    env = dict(os.environ) if env is None else env
    today = today or datetime.now(timezone.utc).date()
    things = found(home, env) if things is None else things
    out: list[Finding] = []
    used: set[tuple[str, str]] = set()
    for t in things:
        what = f"agent {t.name}" if t.kind == "agent" else f"MCP server `{t.name}` ({t.agent})"
        hit = entry(doc, t)
        if hit:
            used.add(("agents" if t.kind == "agent" else "mcp_servers", hit[0]))
        e = hit[1] if hit else {}
        if not str(e.get("owner") or "").strip():
            out.append(Finding(
                "owners.missing", "governance", Severity.LOW, f"No owner recorded for {what}", t.location,
                subject=f"{t.kind}:{t.agent}/{t.name}",
                detail=("It isn't in " if not hit else "Its entry in ") + f"{path.name}" +
                       (" has no owner." if hit else ", so nobody is on record as responsible for what it can reach "
                        "(see `asca access`)."),
                remediation=f"Add an owner and purpose for it in {path} (or remove it if nobody needs it). "
                            "`asca owners --init` writes a starter file."))
            continue
        due, problem = review_due(doc, e)
        if problem or (due and due < today):
            out.append(Finding(
                "owners.review-overdue", "governance", Severity.LOW,
                f"Review overdue for {what} (owner {str(e['owner'])[:40]})", t.location,
                subject=f"{t.kind}:{t.agent}/{t.name}",
                detail=problem or f"Last reviewed {e['reviewed_at']}; the review was due {due.isoformat()}.",
                remediation="Check it's still needed and what it can reach (`asca access`, `asca kill-switch "
                            f"\"{t.agent}\"`), then set reviewed_at to today in {path}."))
    for sec, kind in (("agents", "agent"), ("mcp_servers", "MCP server")):
        for key, e in doc.get(sec, {}).items():
            if str(key).startswith("_") or (sec, key) in used:
                continue
            out.append(Finding(
                "owners.stale-entry", "governance", Severity.INFO, f"{path.name} lists {kind} `{key}`, which isn't here",
                f"{path}#{sec}.{key}", subject=f"{sec}:{key}",
                detail="It may have been removed, renamed, or live on another machine.",
                remediation=f"Remove the entry from {path}, or leave it if the file is shared across machines."))
    return out


def starter(home: Path, env: dict, today: date) -> dict:
    things = found(home, env)
    agents = {t.name: {"owner": "", "purpose": "", "reviewed_at": ""} for t in things if t.kind == "agent"}
    servers: dict[str, dict] = {}
    for t in things:
        if t.kind == "mcp-server":
            e = servers.setdefault(t.name, {"owner": "", "purpose": "", "reviewed_at": "", "_used_by": []})
            if t.agent not in e["_used_by"]:
                e["_used_by"].append(t.agent)
    return {"version": 1, "_note": f"Written by asca owners --init on {today.isoformat()}. Fill in owner and purpose, "
            "set reviewed_at (YYYY-MM-DD) when you've checked each one. Keys starting with _ are ignored.",
            "default_review_every_days": DEFAULT_DAYS, "agents": agents, "mcp_servers": servers}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="asca owners", description="Who owns each agent and MCP server here, and when "
                                 "it was last reviewed. Optional: no owners file, no findings.")
    ap.add_argument("--file", type=Path, help=f"owners file (default {default_path()})")
    ap.add_argument("--init", action="store_true", help="write a starter file listing the agents and MCP servers here")
    ap.add_argument("--force", action="store_true", help="with --init: overwrite an existing file")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    a = ap.parse_args(argv)
    env, home = dict(os.environ), Path.home()
    path = (a.file or default_path(env)).expanduser()
    today = datetime.now(timezone.utc).date()
    if a.init:
        if path.exists() and not a.force:
            print(f"asca owners: {path} already exists (use --force to overwrite)", file=sys.stderr)
            return 2
        doc = starter(home, env, today)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {path}: {len(doc['agents'])} agent(s), {len(doc['mcp_servers'])} MCP server(s). Fill in the "
              f"owners, then run `asca --owners {path}` or `asca owners --file {path}`.")
        return 0
    try:
        doc = load(path)
    except OwnersError as exc:
        print(f"asca owners: {exc}" + ("" if path.exists() else ". Create one with `asca owners --init`."),
              file=sys.stderr)
        return 2
    things = found(home, env)
    findings = audit(doc, path, home, env=env, today=today, things=things)
    table = rows(doc, things)
    if a.format == "json":
        print(json.dumps({"file": str(path), "items": table, "findings": [f.to_dict() for f in findings]}, indent=1))
        return 0
    print(f"asca owners ({path})")
    for r in table:
        label = r["name"] if r["kind"] == "agent" else f"  MCP {r['name']} ({r['agent']})"
        owner = r["owner"] or "NO OWNER"
        due = f"review due {r['review_due']}" if r["review_due"] else ("never reviewed" if r["owner"] else "")
        print(f"  {label:<44} {owner:<20} {due}")
    print("")
    for f in findings:
        print(f"  [{f.severity.name.lower()}] {f.title}")
    if not findings:
        print("  Every agent and MCP server here has an owner and a current review.")
    return 0
