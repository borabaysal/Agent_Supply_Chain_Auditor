"""``asca doctor``: what asca can see on this machine, safe to paste into a chat. Read-only.

    asca doctor                          agents found / readable / absent, transcript counts, alert setup
    asca doctor --repos ~/Projects       also count the git repos a scan with the same --repos would check
    asca doctor --format json

It answers "why didn't it find anything?" before a tester sends a report. It looks at folder names, permissions and
file counts only: no file is read (permission checks open nothing), nothing is run, nothing goes over the network.

The output is meant to be pasted to someone else, so it never contains a path outside the well-known agent folders,
a username, a hostname, a repo or file name, or a token. Agent folders are shown as ``~/...`` only when they are the
default location under your home; a custom location (``$CLAUDE_CONFIG_DIR``, ``$HERMES_HOME`` ...) is shown as
"custom location". The last line is a one-line summary to copy.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__, discover, sessions

FDA_FIX = ("macOS privacy protection: give your terminal app Full Disk Access (System Settings > Privacy & Security "
           "> Full Disk Access, add Terminal / iTerm / your IDE), then open a new terminal window")
PERM_FIX = "permissions: run asca as the user who uses this agent, or give yourself read access (chmod -R u+rX on it)"
OWNER_FIX = ("owned by another user: run asca as that user (each person's agents are checked from their own "
             "account)")


@dataclass
class Agent:
    name: str
    dirs: list[tuple[Path, str]]                # (folder, env var that overrides it, or "")
    history: list[str] = field(default_factory=list)   # sessions.Root agent labels that hold this agent's history


def agents_table(home: Path, env: dict) -> list[Agent]:
    def over(var: str, default: Path) -> tuple[Path, str]:
        return (Path(env[var]).expanduser(), var) if env.get(var) else (default, "")
    sup = [home / "Library" / "Application Support", home / ".config"]
    if env.get("APPDATA"):
        sup.append(Path(env["APPDATA"]))
    hermes = over("HERMES_HOME", home / ".hermes")
    return [
        Agent("Hermes Agent", [hermes], ["Hermes sessions", "Hermes cron output"]),
        Agent("Claude Code", [over("CLAUDE_CONFIG_DIR", home / ".claude")], ["Claude Code transcripts"]),
        Agent("Claude Desktop", [(s / "Claude", "") for s in sup]),
        Agent("Codex CLI", [over("CODEX_HOME", home / ".codex")], ["Codex sessions", "Codex prompt history"]),
        Agent("Cursor", [(home / ".cursor", "")] + [(s / "Cursor", "") for s in sup], ["Cursor chat store"]),
        Agent("Gemini CLI", [(home / ".gemini", "")]),
        # app/IDE data in ~/.gemini/antigravity, CLI in ~/.gemini/antigravity-cli (antigravity.google/docs/mcp)
        Agent("Antigravity", [(home / ".gemini" / "antigravity", ""), (home / ".gemini" / "antigravity-cli", "")],
              ["Antigravity transcripts"]),
        Agent("goose", [(home / ".config" / "goose", "")]),
        Agent("OpenCode", [(home / ".config" / "opencode", ""), (home / ".local" / "share" / "opencode", "")]),
        Agent("OpenClaw", [(home / ".openclaw", "")]),
        Agent("Pi", [over("PI_CODING_AGENT_DIR", home / ".pi" / "agent")], ["Pi sessions"]),
        Agent("Windsurf", [(home / ".codeium" / "windsurf", "")]),
        Agent("VS Code", [(s / "Code" / "User", "") for s in sup]),
        Agent("Meta Muse", [(home / "Library" / "Application Support" / "Muse", ""),
                            (home / "Library" / "Caches" / "com.meta.endo", "")],
              ["Muse chat cache", "Muse conversation cache"]),
    ]


def shown(p: Path, home: Path, var: str) -> str:
    """A path that is safe to paste: ~/<well-known folder>, or a placeholder."""
    if var:
        return f"custom location (${var})"
    try:
        return "~/" + p.relative_to(home).as_posix()
    except ValueError:
        return "custom location"


def _mine(st) -> bool:
    return not hasattr(os, "getuid") or st.st_uid == os.getuid()


def _listable(d: Path) -> bool:
    try:
        with os.scandir(d) as it:
            next(it, None)
        return True
    except OSError:
        return False


def probe(p: Path, home: Path) -> tuple[str, str]:
    """('found'|'absent'|'unreadable', fix) for one folder. Lists it; reads no file."""
    try:
        st = p.stat()
    except FileNotFoundError:
        return "absent", ""
    except PermissionError:
        # a folder inside another agent's folder that can't be searched (~/.gemini/antigravity when ~/.gemini is
        # chmod 0): asca can't tell whether it exists, and the parent's own row already reports the problem
        if p.parent != home and not _listable(p.parent):
            return "absent", ""
        return "unreadable", _fix(p, home, None)
    except OSError:
        return "absent", ""
    if not stat.S_ISDIR(st.st_mode):
        return "absent", ""
    try:
        with os.scandir(p) as it:
            next(it, None)
    except PermissionError:
        return "unreadable", _fix(p, home, st)
    except OSError:
        return "unreadable", PERM_FIX
    return "found", ""


def _fix(p: Path, home: Path, st) -> str:
    if st is not None and not _mine(st):
        return OWNER_FIX
    if sys.platform == "darwin" and _under(p, home / "Library"):
        return FDA_FIX
    return PERM_FIX


def _under(p: Path, base: Path) -> bool:
    try:
        p.relative_to(base)
        return True
    except ValueError:
        return False


OPEN_CHECKS = 200      # files per history folder whose permission is tested by opening them (0 bytes read)


def openable(fp: Path) -> tuple[bool, int]:
    """Open for reading and close at once, reading nothing. os.access() isn't enough: macOS privacy protection
    (and some mounted filesystems) answer "readable" to access() and then refuse open() with EPERM."""
    try:
        fd = os.open(fp, os.O_RDONLY)
    except OSError as exc:
        return False, exc.errno or 0
    os.close(fd)
    return True, 0


def history_counts(roots: list, labels: list[str], home: Path) -> tuple[int, int, str]:
    """(readable files, unreadable files/folders, fix) over the history roots of one agent. File names are counted;
    up to OPEN_CHECKS files per folder are opened (and closed, 0 bytes read) to test permission."""
    files = bad = 0
    fix = ""
    for r in roots:
        if not any(r.agent.startswith(lbl) for lbl in labels):
            continue
        unreadable: list[str] = []
        checked = 0
        for fp, _size, _mtime in sessions._files(r, unreadable):
            ok = True
            if checked < OPEN_CHECKS:
                checked += 1
                ok, err = openable(fp)
            if ok:
                files += 1
            else:
                bad += 1
                fix = fix or (FDA_FIX if err == 1 and sys.platform == "darwin" else _fix(fp, home, _stat(fp)))
        if unreadable:
            bad += len(unreadable)
            fix = fix or _fix(r.path, home, _stat(r.path))
    return files, bad, fix


def _stat(p: Path):
    try:
        return p.stat()
    except OSError:
        return None


def full_disk_access(home: Path) -> str:
    """macOS only: 'granted' / 'not granted' / 'unknown', from listing a TCC-protected folder of the user's own."""
    if sys.platform != "darwin":
        return "n/a"
    for d in (home / "Library" / "Safari", home / "Library" / "Mail", home / "Library" / "Messages"):
        if d.is_dir() or d.exists():
            try:
                with os.scandir(d) as it:
                    next(it, None)
                return "granted"
            except PermissionError:
                return "not granted"
            except OSError:
                continue
    return "unknown"


def collect(home: Path, *, env: dict | None = None, repos: list[Path] = (), baseline: Path | None = None,
            env_file: Path | None = None, roots: list | None = None) -> dict:
    env = dict(os.environ) if env is None else env
    hermes_dir = Path(env["HERMES_HOME"]).expanduser() if env.get("HERMES_HOME") else home / ".hermes"
    roots = sessions.default_roots(home, hermes_dir if hermes_dir.is_dir() else None, env) if roots is None else roots
    out_agents = []
    for a in agents_table(home, env):
        locs, fixes = [], []
        for p, var in a.dirs:
            st, f = probe(p, home)
            if st == "absent":
                continue
            locs.append({"location": shown(p, home, var), "status": st})
            if f:
                fixes.append(f)
        kinds = {loc["status"] for loc in locs}
        state = ("absent" if not kinds else "found" if kinds == {"found"} else
                 "unreadable" if kinds == {"unreadable"} else "partly readable")
        fix = fixes[0] if fixes else ""
        hist_files, hist_bad, hist_fix = (history_counts(roots, a.history, home) if a.history else (0, 0, ""))
        if state == "found" and hist_bad:
            state, fix = "partly readable", hist_fix
        row = {"agent": a.name, "status": state, "locations": locs}
        if a.history:
            row["history_files"] = hist_files
            if hist_bad:
                row["history_unreadable"] = hist_bad
        if fix:
            row["fix"] = fix
        out_agents.append(row)

    repo_info = {"roots_given": len(repos)}
    if repos:
        roots_ok = [r for r in repos if r.expanduser().is_dir()]
        repo_info["roots_missing"] = len(repos) - len(roots_ok)
        from . import progress
        t0 = time.monotonic()
        repo_info["git_repos"] = len(discover.find_repos(list(roots_ok)))
        repo_info["search_seconds"] = round(time.monotonic() - t0, 1)
        repo_info["broad"] = sorted({k for k in (progress.broad_root(r, home) for r in repos) if k})

    if baseline is not None:
        b = baseline.expanduser()
        base = "given, readable" if b.is_file() and os.access(b, os.R_OK) else \
            ("given, not readable" if b.exists() else "given, not found")
        if base == "given, readable":             # counts only: no fingerprints, titles or reasons
            from . import baseline as _bl
            try:
                base += f", {_bl.summary(b)}"
            except (OSError, ValueError) as exc:
                base = f"given, can't be used ({type(exc).__name__}: {str(exc).split(': ', 1)[-1][:120]})"
    else:
        default = home / ".config" / "asca" / "baseline.json"
        base = "none (found ~/.config/asca/baseline.json: pass it with --baseline)" if default.is_file() else "none"

    inv_dir = Path(env.get("XDG_STATE_HOME") or home / ".local" / "state") / "asca" / "inventory"
    try:
        snaps = sum(1 for p in inv_dir.iterdir() if p.is_file())
    except OSError:
        snaps = 0
    from . import report
    try:                                         # same lookup as report.resolve_telegram; only yes/no is kept
        fileenv = report.load_env_file(env_file) if env_file else {}
    except OSError:
        fileenv = {}
    get = lambda k: env.get(k) or fileenv.get(k)  # noqa: E731
    token = get("ASCA_TELEGRAM_BOT_TOKEN") or get("TELEGRAM_BOT_TOKEN")
    chat = get("ASCA_TELEGRAM_CHAT_ID") or get("TELEGRAM_CHAT_ID") or get("TELEGRAM_HOME_CHANNEL")

    found = [a for a in out_agents if a["status"] != "absent"]
    readable = [a for a in found if a["status"] == "found"]
    transcripts = sum(a.get("history_files", 0) for a in out_agents)
    return {
        "asca": __version__, "python": platform.python_version(), "os": _os_name(),
        "home": "~", "agents": out_agents,
        "repos": repo_info, "baseline": base,
        "inventory": f"{snaps} snapshot file(s)" if snaps else "none",
        "telegram": {"bot_token": bool(token), "chat_id": bool(chat)},
        "full_disk_access": full_disk_access(home),
        "summary": {"agents_found": len(found), "agents_readable": len(readable), "transcripts": transcripts,
                    "repos": repo_info.get("git_repos"), "baseline": base.split(" ", 1)[0].rstrip(",")},
    }


def _os_name() -> str:
    if sys.platform == "darwin":
        return "macOS " + (platform.mac_ver()[0] or "")
    if os.name == "nt":
        return "Windows " + platform.release()
    return platform.system()


def summary_line(d: dict) -> str:
    s = d["summary"]
    repos = "repos not checked (add --repos)" if s["repos"] is None else f"{s['repos']} repos"
    return (f"asca doctor: {s['agents_found']} agents found ({s['agents_readable']} readable), "
            f"{s['transcripts']} transcripts, {repos}, baseline {s['baseline']}")


def text(d: dict) -> str:
    lines = [f"asca doctor: read-only, folder names and counts only (no file contents, no network)",
             f"asca {d['asca']}, Python {d['python']}, {d['os']}".rstrip(), "", "Agents:"]
    width = max(len(a["agent"]) for a in d["agents"])
    for a in d["agents"]:
        st = {"found": "found, readable", "absent": "not found", "unreadable": "found, NOT readable",
              "partly readable": "found, partly readable"}[a["status"]]
        extra = ""
        if "history_files" in a and a["status"] != "absent":
            extra = f"  {a['history_files']} history file(s)"
            if a.get("history_unreadable"):
                extra += f", {a['history_unreadable']} not readable"
        where = ", ".join(loc["location"] for loc in a["locations"])
        lines.append(f"  {a['agent']:<{width}}  {st}{extra}" + (f"  [{where}]" if where else ""))
        if a.get("fix"):
            lines.append(f"  {'':<{width}}  fix: {a['fix']}")
    r = d["repos"]
    lines.append("")
    if not r["roots_given"]:
        lines.append("Repos: not checked. Add --repos <folder with your code> (here and to the scan) to include them.")
    else:
        miss = f", {r['roots_missing']} --repos folder(s) not found" if r.get("roots_missing") else ""
        took = r.get("search_seconds")
        took = f" (finding them took {took:g}s; the scan walks the same folders, then reads each repo)" \
            if took is not None else ""
        lines.append(f"Repos: {r['git_repos']} git repo(s) under {r['roots_given']} --repos folder(s){miss}{took}")
        if r.get("broad"):
            from . import progress
            lines.append("  " + progress.tip_text(set(r["broad"])))
    lines.append(f"Baseline: {d['baseline']}")
    lines.append(f"Inventory history: {d['inventory']}")
    t = d["telegram"]
    lines.append("Telegram alerts: " + ("configured" if t["bot_token"] and t["chat_id"] else
                                         "not configured" if not (t["bot_token"] or t["chat_id"]) else
                                         f"incomplete (bot token: {'yes' if t['bot_token'] else 'no'}, "
                                         f"chat id: {'yes' if t['chat_id'] else 'no'})"))
    if d["full_disk_access"] not in ("n/a",):
        lines.append(f"Full Disk Access for this terminal: {d['full_disk_access']}"
                     + (" (only needed if an agent above is NOT readable)" if d["full_disk_access"] != "granted" else ""))
    if not d["summary"]["agents_found"]:
        lines.append("")
        lines.append("No agent folders found under your home. If you use an agent, run asca as the same user, or "
                     "point asca at a custom location (--hermes-home, $CLAUDE_CONFIG_DIR, $CODEX_HOME).")
    lines += ["", summary_line(d)]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="asca doctor", description="What asca can see on this machine (read-only, "
                                 "safe to paste: no paths, names or tokens).")
    ap.add_argument("--repos", type=Path, action="append", default=[], metavar="DIR",
                    help="count the git repos under DIR, like the scan's --repos (repeatable)")
    ap.add_argument("--baseline", type=Path, help="the baseline file you pass to the scan")
    ap.add_argument("--env-file", type=Path, help="dotenv file with TELEGRAM_* settings (only yes/no is shown)")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    a = ap.parse_args(argv)
    d = collect(Path.home(), repos=a.repos, baseline=a.baseline, env_file=a.env_file)
    sys.stdout.write(json.dumps(d, indent=2) + "\n" if a.format == "json" else text(d))
    return 0
