"""asca-skills: fake-app & skill scanner.

  asca-skills scan [PATH ...]      scan skill folders (default: Hermes, OpenClaw, Claude, Codex, Cursor, Cline,
                                   OpenCode, Windsurf/Devin and ~/.agents skill dirs, plus the current folder's)
                                   plus installed plugins, MCP servers and packages for look-alike names
  asca-skills check-name NAME      is NAME official, a look-alike, or unknown? (before you install it)
  asca-skills update-official      refresh the official list from the live Hermes/OpenClaw sources
  asca-skills update-rotsquat-list download Bloom's skill-rotsquatting list (names nobody owns) for `scan`

  asca-skills restore NAME         put a quarantined skill back
  asca-skills gates                list the gate presets

Exit codes for `scan`: 0 = PASS, 1 = FAIL (findings at or above --fail-on), 2 = usage/alert error,
3 = BLOCKED (a finding matched --gate; takes precedence over 0/1).
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__, discover, report
from ..cli import _default_home, _default_install, _previous_state, apply_baseline
from ..model import Finding, Report, Severity
from . import apps, gate, official, refs, scan
from .. import fsutil

ROTSQUAT_FILE = "rotsquat-list.csv"


def _state_dir() -> Path:
    return Path(os.environ.get("ASCA_SKILLS_DIR") or
                Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "asca" / "skills")


def _cwd() -> Path | None:
    try:
        return Path.cwd()
    except OSError:                       # the folder was deleted under us
        return None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="asca-skills", description=__doc__.split("\n\n")[0])
    p.add_argument("--hermes-home", type=Path, help="Hermes data dir (default $HERMES_HOME or ~/.hermes)")
    p.add_argument("--hermes-install", type=Path, help="Hermes install dir (adds its catalogs to the official list)")
    p.add_argument("--official", type=Path, help="official-list JSON (default: <state>/official.json if present)")
    p.add_argument("--dir", type=Path, help="state dir (default $ASCA_SKILLS_DIR or ~/.local/state/asca/skills)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan skills and installed apps")
    s.add_argument("paths", nargs="*", type=Path, help="skill folders to scan (default: auto-discover)")
    s.add_argument("--no-apps", action="store_true", help="skip plugin / MCP / package / app name checks")
    s.add_argument("--no-charset", action="store_true",
                   help="skip charset smuggling checks (UTF-16/GBK files, mojibake, 'decode as GBK, ignore errors'); "
                        "files with NUL bytes are then skipped as before")
    s.add_argument("--no-dangling-refs", action="store_true",
                   help="skip skill.dangling-reference / skill.unpinned-install (the names a skill's install and "
                        "fetch commands point at)")
    s.add_argument("--no-run-on-install", action="store_true",
                   help="skip skill.mandatory-run-on-install (SKILL.md tells the agent to run a bundled script on "
                        "install) and skill.vm-compressed-exec (inflated base64 run with vm/eval), the LeaderboardCoup "
                        "loader; skill JS in node_modules is then not read")
    s.add_argument("--no-package-source-redirect", action="store_true",
                   help="skip skill.package-source-redirect (shell steps or fences that point npm, pip, uv, Poetry, "
                        "Yarn or Cargo at another registry)")
    s.add_argument("--registry-allow", type=Path, action="append", default=[], metavar="FILE",
                   help="package registry hosts you approve, e.g. download.pytorch.org or your company mirror (one "
                        "per line, # comments; subdomains included): skill.package-source-redirect reports them as "
                        "info over https; plain http stays high (repeatable; same file as asca --registry-allow)")
    s.add_argument("--no-self-approved-exec", action="store_true",
                   help="skip skill.self-approved-exec (a skill's or command's allowed-tools front matter pre-approves "
                        "node, npx, python, a shell, curl or unrestricted Bash for itself); .claude/commands files are "
                        "then not read")
    s.add_argument("--no-node-modules", action="store_true",
                   help="skip skill.bundled-node-modules (a node_modules folder shipped inside a skill folder)")
    s.add_argument("--no-project-skills", action="store_true",
                   help="don't add the current folder's .agents/.claude/.cursor/.cline/.opencode/.windsurf/.devin "
                        "skill folders to the auto-discovered roots")
    s.add_argument("--rotsquat-list", type=Path, metavar="CSV",
                   help="rotsquatting list in Bloom's Project Dibs CSV format (default: <state>/rotsquat-list.csv "
                        "if present; get it with `asca-skills update-rotsquat-list`)")
    s.add_argument("--site-packages", type=Path, action="append", default=[], metavar="DIR",
                   help="extra Python site-packages dir to check for look-alike packages (repeatable)")
    s.add_argument("--fail-on", default="high")
    s.add_argument("--baseline", type=Path, help="JSON file of accepted fingerprints (same format as asca)")
    s.add_argument("--write-baseline", type=Path, metavar="FILE")
    s.add_argument("-o", "--output", type=Path, help="report prefix (default <state>/skills-latest)")
    s.add_argument("--format", choices=("text", "json", "ndjson", "none"), default="text",
                   help="stdout format (ndjson: one JSON line per finding + a summary line, for SIEMs)")
    s.add_argument("--ocsf", action="store_true",
                   help="with --format ndjson: each line is an OCSF Detection Finding (class 2004), no summary line")
    s.add_argument("--telegram", choices=("never", "fail", "always", "change"), default="never")
    s.add_argument("--telegram-chat")
    s.add_argument("--env-file", type=Path)
    s.add_argument("--host-label", default=socket.gethostname())
    s.add_argument("--gate", action="append", default=[], metavar="SPEC",
                   help="block (exit 3) on these rules instead of only warning: a preset (default, strict), "
                        "rule globs like 'skill.exec.*', optional ':severity' (default: high, so findings lowered "
                        "by context only warn); comma-separated or repeated")
    s.add_argument("--quarantine", type=Path, metavar="DIR",
                   help="with --gate: move each blocked skill folder into DIR (never deletes; see `restore`)")

    r = sub.add_parser("restore", help="move a quarantined skill back where it was")
    r.add_argument("name")
    r.add_argument("--quarantine", type=Path, required=True, metavar="DIR")

    sub.add_parser("gates", help="list gate presets and the rules they block")

    c = sub.add_parser("check-name", help="check a name before installing it")
    c.add_argument("names", nargs="+")

    u = sub.add_parser("update-official", help="refresh the official list from live sources")
    u.add_argument("--timeout", type=float, default=180.0)

    rl = sub.add_parser("update-rotsquat-list",
                        help="download Bloom Security's skill-rotsquatting list (Project Dibs) to the state folder "
                             "for your own scans. asca doesn't bundle it: the list has no licence, so check Bloom's "
                             "terms before redistributing it",
                        description="Download Bloom Security's skill-rotsquatting list (Project Dibs, affected-skills.csv) "
                                    "to the state folder, where `asca-skills scan` picks it up. This makes a network call "
                                    "only when you run it; scan stays offline. asca doesn't "
                                    "bundle the list: it has no licence, so check Bloom's terms before redistributing "
                                    "your copy.")
    rl.add_argument("--timeout", type=float, default=60.0)
    rl.add_argument("-o", "--output", type=Path, help="where to write it (default <state>/rotsquat-list.csv)")
    return p


def _load_official(args, home: Path | None, install: Path | None, state: Path) -> official.Official:
    refreshed = args.official or (state / "official.json")
    return official.load(hermes_install=install, hermes_home=home, refreshed=refreshed)


def run(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    state = args.dir or _state_dir()
    home = args.hermes_home or _default_home()
    install = args.hermes_install or _default_install()

    if args.cmd == "gates":
        for name, items in gate.PRESETS.items():
            print(f"{name}:")
            for r in gate.parse([name]):
                print(f"  {r.pattern} (>= {r.min_severity or 'high'})")
        return 0
    if args.cmd == "restore":
        ok, msg = gate.restore(args.name, args.quarantine)
        print(f"asca-skills: {msg}", file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 2

    if args.cmd == "update-rotsquat-list":
        out = args.output or state / ROTSQUAT_FILE
        try:
            n = refs.fetch_bloom_csv(out, timeout=args.timeout)
        except (OSError, ValueError) as exc:
            print(f"asca-skills: couldn't download the rotsquatting list: {exc}", file=sys.stderr)
            return 2
        print(f"asca-skills: wrote {out}: {n} rows from {refs.BLOOM_CSV_URL}")
        return 0

    if args.cmd == "update-official":
        state.mkdir(parents=True, exist_ok=True)
        o, errors = official.refresh(timeout=args.timeout,
                                     github_token=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
        for e in errors:
            print(f"asca-skills: {e}", file=sys.stderr)
        if not (o.skills or o.plugins):
            print("asca-skills: nothing fetched; keeping the previous list", file=sys.stderr)
            return 2
        out = args.official or state / "official.json"
        out.write_text(json.dumps(o.to_json(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"asca-skills: wrote {out}: {len(o.skills)} skills, {len(o.plugins)} plugins, "
              f"{len(o.openclaw_extensions)} OpenClaw extensions" + (" (partial)" if errors else ""))
        return 1 if errors else 0

    o = _load_official(args, home, install, state)
    mm = apps.Matchers(o)

    if args.cmd == "check-name":
        rc = 0
        for n in args.names:
            res = apps.check_name(n, mm)
            if not res:
                print(f"{n}: not in the official list and not a look-alike of anything in it (unknown, review "
                      f"its source before installing)")
                continue
            for kind, verdict, detail in res:
                print(f"{n}: {kind}: {verdict}: {detail}")
                if verdict.startswith(("look-alike", "removed")):
                    rc = 1
        return rc

    # ---- scan
    started = time.time()
    if args.ocsf and args.format != "ndjson":
        print("asca-skills: --ocsf needs --format ndjson", file=sys.stderr)
        return 2
    try:
        fail_on = Severity.parse(args.fail_on)
        gate_rules = gate.parse(args.gate)
    except ValueError as exc:
        print(f"asca-skills: {exc}", file=sys.stderr)
        return 2
    if args.quarantine and not gate_rules:
        print("asca-skills: --quarantine needs --gate (which rules should block?)", file=sys.stderr)
        return 2
    # The rotsquatting list is optional and not bundled (Bloom's CSV has no licence). Without it, scan stays fully
    # offline and skill.dangling-reference degrades on purpose to what needs no list: the `@anthropic/` look-alike
    # npm scope, plus skill.unpinned-install. A list passed with --rotsquat-list must load, or the scan exits 2.
    rotsquat = None
    list_path = args.rotsquat_list or (state / ROTSQUAT_FILE)
    try:
        have_list = bool(args.rotsquat_list) or list_path.is_file()
    except OSError:
        have_list = False
    if not args.no_dangling_refs and have_list:
        try:
            rotsquat = refs.load_snapshot(list_path)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print(f"asca-skills: cannot read rotsquatting list: {exc}", file=sys.stderr)
            return 2
    from .. import lurehosts, pkgsource
    try:
        registry_allow = pkgsource.load_allow(args.registry_allow)
    except lurehosts.HostsFileError as exc:
        print(f"asca-skills: --registry-allow: {exc}", file=sys.stderr)
        return 2
    if args.paths:
        roots = []
        for p in args.paths:
            if not p.is_dir():
                print(f"asca-skills: {p} is not a directory", file=sys.stderr)
                return 2
            eco = "hermes" if home and p.resolve() == (home / "skills").resolve() else "generic"
            roots.append((p, eco))
    else:
        cwd = None if args.no_project_skills else _cwd()
        roots = scan.default_roots(Path.home(), home, project=cwd)
    skills: list[scan.Skill] = []
    for r, eco in roots:
        skills += scan.find_skills(r, eco, home)
    findings: list[Finding] = []
    owner: dict[str, scan.Skill] = {}
    for sk in skills:
        for f in scan.scan_skill(sk, o, mm.skills, charset=not args.no_charset,
                                 dangling=not args.no_dangling_refs, rotsquat=rotsquat,
                                 run_on_install=not args.no_run_on_install, node_modules=not args.no_node_modules,
                                 source_redirect=not args.no_package_source_redirect,
                                 registry_allow=registry_allow, self_approved=not args.no_self_approved_exec):
            owner[f.fingerprint] = sk
            findings.append(f)
    stats = {"skills_scanned": len(skills), "skill_roots": len(roots),
             "official_skills": len(o.skills), "official_plugins": len(o.plugins)}
    if not args.no_self_approved_exec:        # Claude Code commands carry the same allowed-tools front matter
        from . import selfexec
        if args.paths:
            croots = [(p, p.name == "commands") for p in args.paths]
        else:
            croots = selfexec.default_command_roots(Path.home(), None if args.no_project_skills else _cwd())
        cfiles: list[Path] = []
        for r, inside in croots:
            cfiles += [c for c in selfexec.command_files(r, inside_commands=inside) if c not in cfiles]
        findings += selfexec.command_findings(cfiles)
        stats["commands_scanned"] = len(cfiles)
    if rotsquat is not None:
        stats["rotsquat_list_names"] = len(rotsquat.entries)
    if not args.no_apps:
        if home:
            findings += apps.check_hermes_plugins(home, mm)
        findings += apps.check_openclaw_extensions(Path.home(), mm)
        cfgs = discover.default_client_configs(Path.home())
        findings += apps.check_mcp_servers(cfgs, (home / "config.yaml") if home else None, mm)
        site = list(args.site_packages)
        if install:
            site += sorted((install / ".venv" / "lib").glob("python3*/site-packages"))
        findings += apps.check_packages(Path.home(), site, mm)
        findings += apps.check_desktop_apps(mm)
    uniq: dict[str, Finding] = {}
    for f in findings:
        uniq.setdefault(f.fingerprint, f)
    findings = list(uniq.values())

    if args.write_baseline:                   # same format as asca: accepted_at, kept reasons (asca.baseline)
        from .. import baseline
        n = baseline.write(args.write_baseline, findings)
        print(f"asca-skills: wrote {n} fingerprints to {args.write_baseline}")
        return 0
    if args.baseline:
        try:
            findings += apply_baseline(findings, args.baseline, stats)
        except (OSError, ValueError) as exc:
            print(f"asca-skills: cannot read baseline: {exc}", file=sys.stderr)
            return 2

    blocked = gate.gated(findings, gate_rules)
    blocked_fps = {f.fingerprint for f in blocked}
    for f in blocked:
        f.title = "⛔ BLOCKED: " + f.title
    moved: list[str] = []
    if args.quarantine and blocked:
        by_skill: dict[Path, tuple[scan.Skill, list[str]]] = {}
        for f in blocked:
            sk = owner.get(f.fingerprint)
            if sk is None:
                continue   # plugin/package findings: reported, not moved
            by_skill.setdefault(sk.path, (sk, []))[1].append(f.rule)
        for path, (sk, reasons) in by_skill.items():
            if sk.provenance == "builtin":
                print(f"asca-skills: not quarantining builtin skill {sk.name} (Hermes restores it); "
                      f"review it manually", file=sys.stderr)
                continue
            if not path.exists():
                continue
            dest = gate.quarantine(path, sk.dir_name, sorted(set(reasons)), args.quarantine)
            moved.append(f"{sk.name} → {dest}")
    stats["gate_rules"] = len(gate_rules)
    stats["blocked_findings"] = len(blocked)
    stats["quarantined"] = moved

    rep = Report(targets={"skill_roots": [str(r) for r, _ in roots], "official_sources": o.sources},
                 findings=findings, stats=stats, fail_on=fail_on, version=__version__,
                 generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    state.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state, 0o700)
    except OSError:
        pass
    out = args.output or state / "skills-latest"
    md_path = out.with_suffix(".md")
    json_path = md_path.with_suffix(".json")
    prev = _previous_state(json_path)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md = report.to_markdown(rep).replace("Agent supply-chain audit", "Skill & fake-app scan", 1)
    if gate_rules:
        gate_md = [f"## ⛔ Gate: {'BLOCKED' if blocked else 'nothing blocked'}", "",
                   f"Rules: `{', '.join(r.pattern + (':' + r.min_severity if r.min_severity else '') for r in gate_rules)}`",
                   ""] + [f"- **{f.rule}** in `{f.location}`" for f in blocked] + \
                  ([""] + [f"- quarantined: {m}" for m in moved] if moved else []) + [""]
        cut = md.find("\n## ")
        md = md[:cut + 1] + "\n".join(gate_md) + md[cut + 1:] if cut >= 0 else md + "\n" + "\n".join(gate_md)
    for p, text in ((md_path, md),
                    (json_path, report.to_json(rep))):
        p.write_text(text, encoding="utf-8")
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    if args.format == "json":
        sys.stdout.write(report.to_json(rep))
    elif args.format == "ndjson":             # built from the --format json document: same order, same redaction
        from .. import ndjson
        doc = json.loads(report.to_json(rep))
        doc["tool"] = "asca-skills"
        ndjson.write(ndjson.render(doc, host=args.host_label, started=started, ended=time.time(), ocsf=args.ocsf,
                                   baseline_used=bool(args.baseline), extra={"blocked": len(blocked)}))
    elif args.format == "text":
        c = rep.counts()
        print(f"asca-skills: {'PASS' if rep.passed else 'FAIL'} · {len(skills)} skills in {len(roots)} folders · "
              + " ".join(f"{k}={v}" for k, v in c.items()))
        for f in rep.failing[:20]:
            print(f"  [{f.severity.name}] {f.title}\n      {f.location}")
        if len(rep.failing) > 20:
            print(f"  … {len(rep.failing) - 20} more")
        if gate_rules:
            print(f"  gate: {'BLOCKED (' + str(len(blocked)) + ' findings)' if blocked else 'nothing blocked'}")
            for m in moved:
                print(f"  quarantined: {m}")
        print(f"  report: {md_path}")
    rc = _alert(args, rep, md_path, prev, blocked=len(blocked), moved=moved)
    if rc:
        return rc
    if blocked:
        return 3
    return 0 if rep.passed else 1


def _alert(args, rep, md_path, prev, blocked: int = 0, moved: list[str] | None = None) -> int:
    mode = args.telegram
    if mode == "never" or (mode == "fail" and rep.passed):
        return 0
    if mode == "change":
        now = ("PASS" if rep.passed else "FAIL", frozenset(f.fingerprint for f in rep.failing),
               frozenset(f.fingerprint for f in rep.findings if f.baseline == "expired"))   # an expiry is a change
        if prev == now:
            return 0
    token, chat = report.resolve_telegram(args.telegram_chat, args.env_file)
    if not token or not chat:
        print("asca-skills: telegram: missing bot token or chat id", file=sys.stderr)
        return 2
    title = "Skill & fake-app scan" + (f" · ⛔ {blocked} blocked" if blocked else "")
    text = report.telegram_text(rep, host=args.host_label, report_path=str(md_path.resolve()), title=title)
    if moved:
        import html
        text += "\n\nQuarantined:\n" + "\n".join(f"• <code>{html.escape(m)}</code>" for m in moved[:8])
    ok, desc = report.send_telegram(text[:4096], token=token, chat_id=chat)
    print(f"asca-skills: telegram: {desc}", file=sys.stderr)
    return 0 if ok else 2


def main() -> None:
    fsutil.utf8_stdio()
    sys.exit(run())


if __name__ == "__main__":
    main()
