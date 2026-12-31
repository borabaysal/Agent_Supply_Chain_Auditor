"""Access drift for ``asca access --state`` / ``--approved``: what each agent can reach now vs the previous run.

``asca access`` is a snapshot. With ``--state [DIR]`` it saves, per agent, every credential it can reach: name, kind,
where it is, lifetime class and the ``sha256:`` tag (never the value), and the next run reports the difference:

- ``access.reach-added`` (medium; high when the credential is long-lived or an AWS key/profile that can assume
  roles): the agent can reach a credential it couldn't on the previous run (a new key in ``~/.aws``, a new token
  store, a new export in ``~/.zshrc`` …);
- ``access.configured-added`` (same grading for a new credential; medium when the agent could already read it): a
  credential in the agent's *own* config (MCP ``env``/``headers``, settings ``env``, its token store, the environment
  of a job that starts it). It replaces ``reach-added`` for that credential, so one key gives one finding;
- ``access.lifetime-worse`` (medium): the same credential went from short-lived/unknown to long-lived (an ``ASIA…``
  session key replaced by an ``AKIA…`` IAM user key on the same profile);
- ``access.reach-removed`` (info): a credential, or a whole agent, is gone.

``--approved FILE`` takes an owners file (``asca owners``) whose agent entries may list ``allowed_credentials``
(exact names as ``asca access`` prints them) and ``allowed_kinds`` (kind prefixes, case-insensitive). Every reachable
credential not matched is ``access.unapproved-reach`` (medium), on every run and independent of history; agents
without either key aren't checked.

Identity of a credential = agent + name + where + kind family (the kind without its parenthesised detail), so:

- rotating a key's value (the tag changes) is normal and reports nothing;
- a shell export moving to another line of ``~/.zshrc`` is the same credential;
- ``ASIA…`` -> ``AKIA…`` on one profile is ``lifetime-worse``, not removed + added.

Not tracked: variables of the shell that runs asca (``this shell's environment``), because they depend on who
started it (a cron job vs your terminal) and would flip every run. The first run, and the first run that sees a
new agent, learn silently (one info line). Fingerprints are ``sha256(rule, location, subject)`` with location =
where and subject = agent + kind family + name.
"""
from __future__ import annotations

import html
import json
import os
import re
from pathlib import Path

from . import fsutil, report
from .model import Finding, Severity

STATE_VERSION = 1
STATE_FILE = "access-state.json"
RULES = ("access.reach-added", "access.configured-added", "access.lifetime-worse", "access.reach-removed",
         "access.unapproved-reach", "access.agent-learned")
LONG = "LONG-LIVED"


class StateError(OSError):
    """The state folder or file can't be created, read or written (permissions, a file where the folder should be)."""


def default_state_dir(env: dict | None = None) -> Path:
    """Same folder as the scheduled audit and the dashboard: $ASCA_STATE, else $XDG_STATE_HOME/asca, else
    ~/.local/state/asca."""
    env = os.environ if env is None else env
    return Path(env.get("ASCA_STATE") or Path(env.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
                / "asca")


# ------------------------------------------------------------------ entries (what's saved; never values)
def family(kind: str) -> str:
    return re.sub(r"\s*\(.*$", "", kind).strip() or kind


def where(source: str) -> str:
    """Source without a trailing line number (``~/.zshrc:12`` -> ``~/.zshrc``): editing the file mustn't move it."""
    return re.sub(r":\d+$", "", source)


def _roles(note: str) -> int:
    m = re.search(r"can assume (\d+) role", note or "")
    return int(m.group(1)) if m else 0


def entry(c, configured: bool) -> dict:
    return {"name": c.name, "kind": c.kind, "source": where(c.source), "lifetime": c.lifetime, "tag": c.tag,
            "configured": bool(configured), "roles": _roles(c.note)}


def ident(e: dict) -> str:
    return "\x00".join((e["name"], e["source"], family(e["kind"])))


def snapshot(reach: dict) -> dict[str, list[dict]]:
    """{agent: [entry]} from ``access.collect(reach_out=…)``. Only credentials in files: this shell's variables
    depend on who started asca."""
    out: dict[str, list[dict]] = {}
    for agent, d in reach.items():
        own = {c.key() for c in d["uses"]}
        seen: dict[str, dict] = {}
        for c in d["reach"]:
            if not c.in_file:
                continue
            e = entry(c, c.key() in own)
            k = ident(e)
            if k in seen:            # same credential on two lines of one file: keep one, configured if either is
                seen[k]["configured"] |= e["configured"]
                continue
            seen[k] = e
        out[agent] = sorted(seen.values(), key=lambda e: (e["source"], e["name"], e["kind"]))
    return out


# ------------------------------------------------------------------ state file
def load_state(path: Path) -> tuple[dict | None, str]:
    """(state, warning). None = no usable previous run. A corrupt file is a warning and a re-learn, not a crash."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, ""
    except PermissionError as exc:
        raise StateError(f"can't read {path}: {exc.strerror or exc}") from exc
    except OSError as exc:
        return None, f"couldn't read {path} ({exc.strerror or exc}); learning a new baseline"
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return None, f"{path} isn't valid JSON ({exc}); learning a new baseline"
    agents = doc.get("agents") if isinstance(doc, dict) else None
    ok = isinstance(agents, dict) and all(
        isinstance(v, list) and all(isinstance(e, dict) and all(isinstance(e.get(k), str) for k in
                                                                ("name", "kind", "source", "lifetime")) for e in v)
        for v in agents.values())
    if not ok or doc.get("version") != STATE_VERSION:
        return None, f"{path} isn't an asca access state file (version {STATE_VERSION}); learning a new baseline"
    return doc, ""


def prepare_dir(d: Path) -> None:
    try:
        d.mkdir(parents=True, exist_ok=True)
        if not d.is_dir():
            raise NotADirectoryError(20, "not a folder", str(d))
    except OSError as exc:
        raise StateError(f"can't create the state folder {d}: {exc.strerror or exc}") from exc
    if os.name != "nt":          # Windows: chmod only toggles read-only; the user profile is private already
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def save_state(path: Path, snap: dict, alerted: set[str], generated: str) -> None:
    doc = {"version": STATE_VERSION, "tool": "asca access", "generated_at": generated,
           "note": "Names, kinds, paths, lifetimes and sha256 tags only; never credential values.",
           "agents": snap, "alerted": sorted(alerted)}
    tmp = path.with_name(path.name + ".tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        os.replace(tmp, path)
    except OSError as exc:
        raise StateError(f"can't write {path}: {exc.strerror or exc}") from exc


# ------------------------------------------------------------------ findings
def _grade(e: dict) -> Severity:
    return Severity.HIGH if e["lifetime"] == LONG or (e["kind"].startswith("AWS") and e.get("roles")) \
        else Severity.MEDIUM


def _what(e: dict) -> str:
    return f"{e['kind']}: {e['name']}"


def _subject(agent: str, e: dict) -> str:
    return f"{agent}: {family(e['kind'])}: {e['name']}"


def _why(e: dict) -> str:
    bits = [f"lifetime {e['lifetime'].lower()}"]
    if e.get("roles"):
        bits.append(f"can assume {e['roles']} AWS role(s)")
    return ", ".join(bits)


def _ks(agent: str) -> str:
    return f'`asca kill-switch "{agent}"`'


def diff(prev: dict[str, list[dict]], cur: dict[str, list[dict]]) -> list[Finding]:
    out: list[Finding] = []
    for agent in sorted(cur):
        if agent not in prev:
            n = len(cur[agent])
            out.append(Finding("access.agent-learned", "access", Severity.INFO,
                               f"{agent} is new here: what it can reach is now in the baseline ({n} credential(s))",
                               agent, subject=agent,
                               detail="A newly seen agent is learned silently, like the first run; `asca inventory` "
                                      "reports the new agent itself.",
                               remediation="Nothing to do if you installed it. `asca access` lists what it reaches."))
            continue
        before = {ident(e): e for e in prev[agent]}
        for e in cur[agent]:
            old = before.get(ident(e))
            if old is None:
                rule = "access.configured-added" if e["configured"] else "access.reach-added"
                verb = "is now configured with" if e["configured"] else "can now reach"
                out.append(Finding(
                    rule, "access", _grade(e), f"{agent} {verb} {_what(e)}", e["source"], subject=_subject(agent, e),
                    detail=f"Not there on the previous run ({_why(e)}). "
                           + ("It's in the agent's own configuration, so it uses it on every run."
                              if e["configured"] else "Any agent that can read files or run commands as you reads it."),
                    remediation=f"If you didn't add it, find out what wrote {e['source']} and revoke the credential "
                                f"({_ks(agent)} lists the steps). If you did, nothing to do: it's in the baseline now."
                                + (" Prefer a short-lived credential (SSO, a role session) where the service offers "
                                   "one." if e["lifetime"] == LONG else "")))
                continue
            if e["configured"] and not old.get("configured"):
                out.append(Finding(
                    "access.configured-added", "access", Severity.MEDIUM, f"{agent} is now configured with {_what(e)}",
                    e["source"], subject=_subject(agent, e),
                    detail=f"It could already read it; now its own configuration uses it ({_why(e)}).",
                    remediation=f"Check that {agent} needs it; otherwise remove it from {e['source']}."))
            if e["lifetime"] == LONG and old["lifetime"] != LONG:
                out.append(Finding(
                    "access.lifetime-worse", "access", Severity.MEDIUM,
                    f"{agent}: {e['name']} is now long-lived ({old['lifetime'].lower()} -> long-lived)", e["source"],
                    subject=_subject(agent, e),
                    detail=f"Was {old['kind']}, now {e['kind']}. It keeps working until someone revokes it.",
                    remediation=f"Switch back to a short-lived credential if you can, or rotate it on a schedule. "
                                f"{_ks(agent)} lists the revoke steps."))
            # a changed tag alone is a rotated value: normal, nothing to report
        now = {ident(e) for e in cur[agent]}
        for e in prev[agent]:
            if ident(e) not in now:
                out.append(Finding("access.reach-removed", "access", Severity.INFO,
                                   f"{agent} no longer reaches {_what(e)}", e["source"], subject=_subject(agent, e),
                                   detail="Gone since the previous run.",
                                   remediation="Nothing to do; if you removed it to cut access, also revoke it at the "
                                               "provider, since copies may exist."))
    for agent in sorted(set(prev) - set(cur)):
        out.append(Finding("access.reach-removed", "access", Severity.INFO,
                           f"{agent} isn't found any more ({len(prev[agent])} credential(s) left the baseline)", agent,
                           subject=agent, detail="Its folder and configs are gone since the previous run.",
                           remediation="Nothing to do if you uninstalled it."))
    return out


# ------------------------------------------------------------------ approved list (owners-file style)
def load_approved(path: Path) -> dict[str, tuple[set[str], list[str]]]:
    """{agent: (allowed names, allowed kind prefixes)} for agents that have either key. Raises owners.OwnersError."""
    from . import owners
    doc = owners.load(path)
    out = {}
    for agent, e in doc.get("agents", {}).items():
        if str(agent).startswith("_") or not isinstance(e, dict):
            continue
        if "allowed_credentials" not in e and "allowed_kinds" not in e:
            continue
        names, kinds = e.get("allowed_credentials", []), e.get("allowed_kinds", [])
        for key, v in (("allowed_credentials", names), ("allowed_kinds", kinds)):
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise owners.OwnersError(f"{path}: agents.{agent}.{key} must be a list of strings")
        out[str(agent)] = (set(names), [k.lower() for k in kinds if k.strip()])
    return out


def unapproved(approved: dict, cur: dict[str, list[dict]], path: Path) -> list[Finding]:
    out = []
    for agent in sorted(cur):
        if agent not in approved:
            continue
        names, kinds = approved[agent]
        for e in cur[agent]:
            if e["name"] in names or any(e["kind"].lower().startswith(k) for k in kinds):
                continue
            out.append(Finding(
                "access.unapproved-reach", "access", Severity.MEDIUM,
                f"{agent} can reach {_what(e)}, which isn't on its approved list", e["source"],
                subject=_subject(agent, e),
                detail=f"{path.name} lists what {agent} may reach (allowed_credentials / allowed_kinds); this "
                       f"credential matches neither ({_why(e)}).",
                remediation=f"Remove or move the credential out of {agent}'s reach, or add \"{e['name']}\" to "
                            f"agents.\"{agent}\".allowed_credentials in {path}."))
    return out


# ------------------------------------------------------------------ rendering
def _sorted(fs: list[Finding]) -> list[Finding]:
    return sorted(fs, key=lambda f: (-int(f.severity), f.rule, f.title))


def text(drift: dict) -> str:
    out = ["", f"Changes since the last run (state: {drift['state']})" if drift.get("state") else "Approved list"]
    if drift.get("warning"):
        out.append(f"  warning: {drift['warning']}")
    if drift.get("first_run"):
        out.append(f"  First run: baseline saved ({drift['tracked']} credential(s) across {drift['agents']} "
                   "agent(s)); changes are reported from the next run.")
    fs = [f for f in drift["_findings"]]
    for f in _sorted(fs):
        out.append(f"  [{f.severity.name}] {f.title}")
        out.append(fsutil.wrap_field("at", f.location, indent=8))
        out.append(fsutil.wrap_field("fix", f.remediation, indent=8))
    if not fs and not drift.get("first_run"):
        out.append("  No changes since the last run." if drift.get("state") else
                   "  Every credential each listed agent reaches is on its approved list.")
    return "\n".join(out) + "\n"


def markdown(drift: dict) -> str:
    out = ["", "## Changes since the last run" if drift.get("state") else "## Approved list", ""]
    if drift.get("warning"):
        out += [f"_Warning: {drift['warning']}_", ""]
    if drift.get("first_run"):
        out += ["_First run: baseline saved. Changes are reported from the next run._", ""]
    fs = _sorted(drift["_findings"])
    if fs:
        out += ["| severity | rule | what | where |", "|---|---|---|---|"]
        out += [f"| {f.severity.name.lower()} | {f.rule} | {f.title.replace('|', '/')} | `{f.location}` |" for f in fs]
        out.append("")
    elif not drift.get("first_run"):
        out += ["No changes since the last run." if drift.get("state") else "Nothing outside the approved lists.", ""]
    return "\n".join(out)


def telegram(findings: list[Finding], *, host: str, alert_on: Severity, max_items: int = 8,
             custody: list | None = None) -> str:
    e = html.escape
    loud = [f for f in _sorted(findings) if f.severity >= alert_on]
    worst = loud[0].severity.name.lower() if loud else "info"
    parts = [f"🔑 <b>Agent access drift</b>: {len(loud)} change{'s' if len(loud) != 1 else ''} to review",
             f"Host: <code>{e(host)}</code> · worst: {report.ICON[worst]} {worst}", ""]
    parts += [f"{report.ICON[f.severity.name.lower()]} {e(f.title)}" for f in loud[:max_items]]
    if len(loud) > max_items:
        parts.append(f"…and {len(loud) - max_items} more")
    if custody:                              # one context line: third parties holding these keys (keycustody)
        from . import keycustody
        parts += ["", keycustody.telegram_line(custody)]
    parts += ["", "Details: <code>asca access --state</code>"]
    t = "\n".join(parts)
    return report.with_dashboard_tg(t if len(t) <= 4096 else t[:4076] + "\n…(truncated)")
