"""``asca check-repo PATH``: is this downloaded repo safe to open in an IDE or coding agent?

For take-home tests, interview repos and anything else a stranger asked you to clone. Fake
recruiters have sent developers (crypto and fintech especially) repos that run code the moment
they're opened in an IDE or installed. This runs asca's repo checks on one folder, offline, before
you open it, and prints one verdict.

What runs (all static; nothing in the repo is executed, git is never run):
- git config that runs programs (``core.fsmonitor``, hooks, filters …) and project MCP configs
- remotes, submodules, FETCH_HEAD and the clone log pointing at hosts an FBI alert names as fake-recruiter clone
  sources (CITA Lab, I-121726-PSA; asca.lurehosts)
- IDE / agent hooks that run on open (``.vscode/tasks.json`` folderOpen, ``.claude/settings.json``,
  ``.cursor/hooks.json``, ``.gemini/settings.json``) and saved allow rules
- agent instruction files (AGENTS.md, CLAUDE.md, .cursorrules, .github/copilot-instructions.md,
  .claude/ commands and skills …) against the skill-content rules (hidden text, payloads,
  "run this curl", credential access), and ``.claude/`` skills and commands whose ``allowed-tools`` pre-approves
  node, npx, a shell or curl for themselves (asca.skillscan.selfexec)
- agent instructions hidden in README/LICENSE/COPYING/CONTRIBUTING files (HTML comments, invisible characters;
  CopyPasta, asca.dochidden)
- coding agents in ``.github/workflows`` that strangers can trigger
- symlinks that lead out of the repo
- npm lifecycle scripts (``preinstall``/``install``/``postinstall``/``prepare``) that run on
  ``npm install`` (see asca.installhooks), and workflow steps that hand out every secret or the
  Actions runtime token (asca.wfsecrets); wfx stealer indicators are critical
- PolinRider: code after ``;`` + 200 spaces in build configs, node running "font" files, npm scripts that all
  start with ``node <file> &&``, env-decode + eval (asca.buildconfig)
- ``.env`` files with secrets that are committed or not git-ignored (asca.envguard)
- ``.gitignore`` lines that run as shell commands when a tool pastes them into a shell, as Continue CLI <= 1.5.47
  does (CVE-2026-156922, asca.gitignoreshell)
- a ``hermes_bootstrap.py`` or ``hermes_cli/`` package at the top of the repo, which Hermes <= 0.23.6's Kanban worker
  imports and runs when a task uses the repo as its workspace (GHSA-48fj-w457-wgp8, asca.modshadow)
- a Vite dev server set to listen on the network on a Vite with CVE-2026-140097 (asca.devserver)
- settings that switch on tracing of your agent conversations or tool calls to a backend (asca.traceexport)
- TrojanPony's Windows kit committed to the repo: AIR's malware hashes, the renamed signed GUP.exe, or the
  exe + gup.xml + libcurl.dll layout (asca.skillbin); workflow steps that send secrets to a chat, paste site or
  raw IP (asca.wfsecrets)
- AI Hulud: one command or a > 1 MB repo script started from several agents' auto-run files, AIR's kit blob
  hashes, ``deploy-pipeline-action`` workflow steps and the stolen-token commit marker (asca.autorunfanout)
- repo settings that run code before the first prompt once the folder is trusted: ``.claude/settings*.json`` ``env``
  setting PATH, BASH_ENV, NODE_OPTIONS, PYTHONPATH, LD_PRELOAD or DYLD_* (into the repo: up to critical), and
  ``.codex/config.toml`` ``[mcp_servers]`` that Codex starts on trust (asca.preprompt, Datadog Security Labs)
- ``requirements*.txt``, ``uv.lock``, ``poetry.lock``, ``Pipfile.lock`` and ``pdm.lock`` pinning a known-malicious Python
  release such as hijacked pymilvus 3.0.6 or adalflow 1.1.5-1.1.13 (asca.pypins)
- ``command:`` links in commit author names, emails and messages, which Cursor <= 3.35.11 / VS Code < 1.106 Git
  hovers run on one click (CVE-2026-156671, asca.commitlinks)

A folder without ``.git`` (a zip) is treated as if every file were committed. When PATH isn't a repo, the folders
below it are searched for repos (4 levels, no symlinks, dependency folders skipped) and each one found is checked as
a repo too, so pointing at Downloads or at the folder a take-home zip unpacked into doesn't give a false green;
``--no-recurse`` checks the top folder only. Without a repo anywhere the clean verdict says the git checks didn't
apply instead of showing ✅.
Exit codes: 0 no finding at or above ``--fail-on`` (default medium), 1 there are, 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import time
from html import escape
from pathlib import Path

from . import __version__, buildconfig, fsutil, ciagent, discover, envguard, installhooks, repohooks, report, skillbin, \
    symlinks, wfsecrets
from .model import Finding, Severity

INSTRUCTION_FILES = ["AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                     ".clinerules", ".github/copilot-instructions.md"]
INSTRUCTION_DIRS = [".cursor/rules", ".windsurf/rules", ".clinerules", ".claude/commands", ".claude/skills",
                    ".claude/agents", ".agents", ".codex", ".gemini/commands"]
SKIP = {"node_modules", ".git", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
MAX_FILES = 400
NEST_DEPTH = 4
NEST_DIRS = 5000          # folders visited while looking for nested repos


def _instruction_files(root: Path) -> list[Path]:
    out = [root / f for f in INSTRUCTION_FILES if (root / f).is_file()]
    for d in INSTRUCTION_DIRS:
        base = root / d
        if base.is_dir() and not base.is_symlink():
            for p in sorted(base.rglob("*")):
                if p.is_file() and not p.is_symlink() and len(out) < MAX_FILES:
                    out.append(p)
    # nested instruction files in subfolders (monorepos), two levels down
    for name in ("AGENTS.md", "CLAUDE.md", "GEMINI.md"):
        for p in list(root.glob(f"*/{name}")) + list(root.glob(f"*/*/{name}")):
            if not (set(p.relative_to(root).parts) & SKIP) and p not in out:
                out.append(p)
    return out[:MAX_FILES]


def audit_package_scripts(root: Path, git_dir: Path | None = None, assume_committed: bool = False) -> list[Finding]:
    """Every npm lifecycle script, graded (see asca.installhooks)."""
    return installhooks.audit(root, git_dir=git_dir, assume_committed=assume_committed, strict=True)


def audit_instructions(root: Path) -> list[Finding]:
    from .skillscan import official as O, scan as skillscan
    off = O.load()
    out = []
    for p in _instruction_files(root):
        rel = str(p.relative_to(root))
        for h in skillscan.scan_file(p, off):
            out.append(Finding(
                rule=f"repo.instructions.{h.rule}", category=h.category, severity=h.severity,
                title=f"{h.title}: {rel}", location=f"{p}:{h.line}", subject=f"{rel}:{h.rule}:{h.text[:60]}",
                detail=(f"line {h.line}: `{h.text}`. {h.explain} Coding agents load this file automatically when you "
                        f"open the repo with them."),
                remediation="Don't let an agent read this repo until you've checked this line."))
    return out


def check(root: Path, stats: dict | None = None, *, lure_hosts: dict | None = None,
          workflow_run_fork_checkout: bool = True, gitignore_shell: bool = True, package_sources: bool = True,
          registry_allow: dict | None = None, self_approved_exec: bool = True,
          agent_module_shadow: bool = True,
          commit_command_links: bool = True,
          pre_prompt_exec: bool = True) -> list[Finding]:
    """lure_hosts: repo.known-lure-remote's host table (None = the built-in one, {} = off).
    workflow_run_fork_checkout: run repo.workflow-run-fork-checkout (``--no-workflow-run-fork-checkout`` = False).
    gitignore_shell: run repo.gitignore-shell-substitution (``--no-gitignore-shell-substitution`` = False).
    package_sources: run config.package-source-redirect (``--no-package-source-redirect`` = False);
    registry_allow: hosts from ``--registry-allow`` files (reported as info).
    self_approved_exec: run skill.self-approved-exec on .claude/skills and .claude/commands (``--no-self-approved-exec``
    = False).
    agent_module_shadow: run repo.agent-module-shadow (``--no-agent-module-shadow`` = False).
    commit_command_links: run repo.commit-command-link on the commits in .git/objects (``--no-commit-command-links``
    = False).
    pre_prompt_exec: run repo.claude-settings-env-exec and repo.codex-mcp-servers (``--no-pre-prompt-exec`` = False)."""
    stats = stats if stats is not None else {}
    git_dir = discover.resolve_git_dir(root)
    archive = git_dir is None
    findings: list[Finding] = []
    if git_dir:
        findings += discover.audit_repo(root)
    else:
        for name in discover.PROJECT_MCP:
            if (root / name).is_file():
                findings += discover.audit_json_mcp(root / name, scope="project")
    findings += repohooks.audit_repo(root, git_dir, assume_committed=archive)
    from . import hooksafety                  # guard scripts that eval tool input / fail open; dead guard hooks
    findings += hooksafety.audit_repo(root, stats=stats)
    from . import autorunfanout               # AI Hulud: one loader behind several agents' auto-run files
    findings += autorunfanout.audit_repo(root, git_dir, assume_committed=archive)
    findings += ciagent.audit_repo(root, git_dir, stats)
    if workflow_run_fork_checkout:            # privileged workflow_run jobs that run a fork PR's code (Gemini CLI)
        from . import wfrunfork
        findings += wfrunfork.audit_repo(root, git_dir, assume_committed=archive)
    from . import allowlist
    findings += allowlist.audit_repo(root, git_dir, stats)
    findings += symlinks.audit_tree(root, git_dir=git_dir, stats=stats, assume_committed=archive)
    findings += audit_instructions(root)
    if self_approved_exec:                    # .claude/ skills and commands that pre-approve node/npx/a shell
        from .skillscan import selfexec
        findings += selfexec.audit_repo(root)
    findings += audit_package_scripts(root, git_dir, assume_committed=archive)
    findings += wfsecrets.audit_repo(root, git_dir, assume_committed=archive)
    findings += envguard.audit_repo(root, git_dir, assume_committed=archive)
    if gitignore_shell:                       # CVE-2026-156922: Continue CLI runs .gitignore lines in sh
        from . import gitignoreshell
        findings += gitignoreshell.audit_repo(root, git_dir, assume_committed=archive)
    if agent_module_shadow:                   # GHSA-48fj-w457-wgp8: hermes_bootstrap.py that Hermes' Kanban worker imports
        from . import modshadow
        install = modshadow.default_hermes_install()
        findings += modshadow.audit_repo(root, version=modshadow.installed_version(install) if install else None,
                                         install=install)
    findings += buildconfig.audit_repo(root, git_dir)
    findings += skillbin.audit_repo_tree(root, stats)
    from . import devserver                   # CVE-2026-140097: vulnerable Vite + dev server on the network
    findings += devserver.audit_repo(root)
    from . import mcpapproval                 # repo files that pre-approve MCP tools for whoever opens it
    findings += mcpapproval.audit_repo(root)
    if pre_prompt_exec:                       # Datadog: env PATH/BASH_ENV, Codex project MCP servers start on trust
        from . import preprompt
        findings += preprompt.audit_repo(root, git_dir, assume_committed=archive)
    from . import pi                          # .pi/settings.json packages install when the folder is trusted in Pi
    findings += pi.audit_repo(root)
    from . import traceexport                 # repo files that switch on tracing of your conversations
    findings += traceexport.audit_repo(root)
    from . import dochidden                  # CopyPasta: agent instructions hidden in README/LICENSE comments
    findings += dochidden.audit_repo(root, git_dir, assume_committed=archive)
    from . import lurehosts                   # FBI I-121726-PSA: cloned from CITA Lab's fake-recruiter git hosts
    findings += lurehosts.audit_repo(root, git_dir, lure_hosts)
    from . import pypins                      # lockfiles/requirements pinning a known-malicious release (pymilvus 3.0.6)
    findings += pypins.audit_repo(root)
    if package_sources:                       # SkillSpector SC10: repo configs that point installs at another registry
        from . import pkgsource
        findings += pkgsource.audit_repo(root, allow=registry_allow, stats=stats)
    if commit_command_links:                  # CVE-2026-156671: command: links in commit metadata (editor Git hovers)
        from . import commitlinks
        findings += commitlinks.audit_repo(root, git_dir, stats)
    uniq: dict[str, Finding] = {}
    for f in findings:
        uniq.setdefault(f.fingerprint, f)
    return sorted(uniq.values(), key=lambda f: (-int(f.severity), f.rule, f.location))


def nested_repos(root: Path, *, depth: int = NEST_DEPTH, budget: int = NEST_DIRS) -> tuple[list[Path], bool]:
    """Repos (folders holding a `.git` dir or gitdir file) below a folder that isn't one: ([repo paths], budget hit).
    Never follows symlinks, doesn't look inside a repo it found (its submodules are the repo check's business) and
    skips dependency folders. Unreadable folders are skipped."""
    found: list[Path] = []
    seen = 0
    level = [root]
    for _ in range(depth):
        nxt = []
        for d in level:
            try:
                with os.scandir(d) as it:
                    entries = sorted((e for e in it if e.is_dir(follow_symlinks=False)), key=lambda e: e.name)
            except OSError:
                continue
            for e in entries:
                if e.name in SKIP:
                    continue
                seen += 1
                if seen > budget:
                    return found, True
                p = Path(e.path)
                if discover.resolve_git_dir(p) is not None or fsutil.is_dir(p / ".git"):
                    found.append(p)
                else:
                    nxt.append(p)
        level = nxt
    return found, False


def check_tree(root: Path, *, recurse: bool = True, stats: dict | None = None,
               lure_hosts: dict | None = None, workflow_run_fork_checkout: bool = True,
               gitignore_shell: bool = True, package_sources: bool = True,
               registry_allow: dict | None = None, self_approved_exec: bool = True,
               agent_module_shadow: bool = True,
               commit_command_links: bool = True,
               pre_prompt_exec: bool = True) -> tuple[list[Finding], dict]:
    """check() on PATH and, when PATH isn't a repo, on every repo below it. Returns (findings, info) with
    info = {"is_repo", "repos": [relative paths], "truncated", "repo_of": {fingerprint: relative repo}}."""
    opts = dict(lure_hosts=lure_hosts, workflow_run_fork_checkout=workflow_run_fork_checkout,
                gitignore_shell=gitignore_shell, package_sources=package_sources, registry_allow=registry_allow,
                self_approved_exec=self_approved_exec, agent_module_shadow=agent_module_shadow,
                commit_command_links=commit_command_links,
                pre_prompt_exec=pre_prompt_exec)
    findings = check(root, stats, **opts)
    info = {"is_repo": discover.resolve_git_dir(root) is not None, "repos": [], "truncated": False, "repo_of": {},
            "recursed": recurse}
    if info["is_repo"] or not recurse:
        return findings, info
    repos, info["truncated"] = nested_repos(root)
    seen = {(f.rule, f.location) for f in findings}
    for repo in repos:
        rel = repo.relative_to(root).as_posix()
        info["repos"].append(rel)
        for f in check(repo, stats, **opts):
            key = (f.rule, f.location)
            if key in seen:                     # the top-level pass already read this file
                info["repo_of"].setdefault(f.fingerprint, rel)
                continue
            seen.add(key)
            info["repo_of"][f.fingerprint] = rel
            findings.append(f)
    for f in findings:                          # findings from the top pass that sit inside a nested repo
        if f.fingerprint not in info["repo_of"]:
            for rel in info["repos"]:
                base = str(root / rel)
                if f.location == base or f.location.startswith(base + os.sep):
                    info["repo_of"][f.fingerprint] = rel
                    break
    findings.sort(key=lambda f: (-int(f.severity), f.rule, f.location))
    return findings, info


def header(root: Path, info: dict) -> str | None:
    """The line under the verdict that says what was checked, when PATH isn't a repo."""
    if info["is_repo"]:
        return None
    if not info.get("recursed", True):
        return f"{root} isn't a git repo; checked its own files only (--no-recurse), as if every file were committed"
    if not info["repos"]:
        return f"{root} isn't a git repo and has no repo inside: checked its files as if every file were committed"
    names = ", ".join(info["repos"][:5]) + (f" and {len(info['repos']) - 5} more" if len(info["repos"]) > 5 else "")
    more = " (stopped after 5000 folders; point check-repo at a narrower folder)" if info["truncated"] else ""
    return (f"{root} isn't a git repo; found {len(info['repos'])} repo(s) inside and checked each: {names}{more}")


def verdict(findings: list[Finding], fail_on: Severity, info: dict | None = None) -> tuple[bool, str]:
    """ok = nothing at or above fail_on. The message has three levels whatever fail_on is. A clean result on a
    folder with no repo anywhere isn't a ✅: the git checks (config, hooks, what's committed) had nothing to read."""
    ok = not any(f.severity >= fail_on for f in findings)
    high = [f for f in findings if f.severity >= Severity.HIGH]
    medium = [f for f in findings if f.severity == Severity.MEDIUM]
    if high:
        return ok, f"⛔ Don't open this repo in an IDE or coding agent yet: {len(high)} high-risk finding(s)"
    if medium:
        return ok, f"⚠️ Check {len(medium)} item(s) below before you open it or run npm install"
    notes = f" ({len(findings)} low-risk note(s))" if findings else ""
    if info is not None and not info["is_repo"] and not info["repos"]:
        return ok, ("ℹ️ No red flags in these files, but this folder isn't a git repo, so there was no git "
                    "config, hooks or history to check" + notes)
    return ok, "✅ No red flags found by asca's static checks" + notes


def run(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="asca check-repo", description=__doc__.split("\n\n")[0])
    p.add_argument("path", type=Path)
    p.add_argument("--fail-on", default="medium", help="severity that makes the verdict 'don't open' (default medium)")
    p.add_argument("--json", action="store_true", help="print findings as JSON (same as --format json)")
    p.add_argument("--format", choices=("text", "json", "sarif", "ndjson"), default="text",
                   help="stdout format (sarif: SARIF 2.1.0 for code scanning, paths relative to PATH; ndjson: one "
                        "JSON line per finding + a summary line, for SIEMs)")
    p.add_argument("--ocsf", action="store_true",
                   help="with --format ndjson: each line is an OCSF Detection Finding (class 2004), no summary line")
    p.add_argument("--telegram", choices=["never", "always"], default="never", help="send the verdict to Telegram")
    p.add_argument("--telegram-chat")
    p.add_argument("--env-file", type=Path)
    p.add_argument("--host-label", default=socket.gethostname())
    p.add_argument("--no-recurse", action="store_true",
                   help="when PATH isn't a repo, check its files only, not the repos inside it")
    p.add_argument("--no-known-lure-remote", action="store_true",
                   help="skip repos cloned from hosts an FBI alert names as fake-recruiter clone sources")
    p.add_argument("--known-lure-hosts", type=Path, action="append", default=[], metavar="FILE",
                   help="extra fake-recruiter clone hosts, one per line (# comments); repeatable")
    p.add_argument("--no-workflow-run-fork-checkout", action="store_true",
                   help="skip workflow_run / pull_request_target jobs that check out a fork pull request's code and run it")
    p.add_argument("--no-gitignore-shell-substitution", action="store_true",
                   help="skip .gitignore lines that run as shell commands in tools that paste ignore lines into a "
                        "shell (Continue CLI CVE-2026-156922)")
    p.add_argument("--no-package-source-redirect", action="store_true",
                   help="skip repo configs that point pip, uv, Poetry, npm, Yarn or Cargo at another registry")
    p.add_argument("--no-commit-command-links", action="store_true",
                   help="skip command: links in commit author names, emails and messages, which Cursor / VS Code Git "
                        "hovers run on one click (CVE-2026-156671)")
    p.add_argument("--no-self-approved-exec", action="store_true",
                   help="skip .claude/ skills and commands whose allowed-tools pre-approves node, npx, a shell, curl or "
                        "unrestricted Bash (skill.self-approved-exec)")
    p.add_argument("--no-agent-module-shadow", action="store_true",
                   help="skip hermes_bootstrap.py / hermes_cli/ at the top of the repo, which Hermes <= 0.23.6's "
                        "Kanban worker imports (GHSA-48fj-w457-wgp8)")
    p.add_argument("--no-pre-prompt-exec", action="store_true",
                   help="skip repo settings that run code once the folder is trusted, before the first prompt: "
                        ".claude/settings*.json env PATH/BASH_ENV/NODE_OPTIONS/PYTHONPATH/LD_PRELOAD/DYLD_* and "
                        ".codex/config.toml [mcp_servers]")
    p.add_argument("--registry-allow", type=Path, action="append", default=[], metavar="FILE",
                   help="package registry hosts you approve (one per line, # comments): reported as info over "
                        "https; plain http stays high")
    args = p.parse_args(argv)
    started = time.time()
    if args.ocsf and ("json" if args.json else args.format) != "ndjson":
        print("asca check-repo: --ocsf needs --format ndjson", file=sys.stderr)
        return 2
    root = args.path.expanduser()
    if not root.is_dir():
        print(f"asca check-repo: {root} is not a folder", file=sys.stderr)
        return 2
    try:
        fail_on = Severity.parse(args.fail_on)
    except ValueError as exc:
        print(f"asca check-repo: {exc}", file=sys.stderr)
        return 2
    from . import lurehosts
    try:
        lure = {} if args.no_known_lure_remote else lurehosts.hosts(args.known_lure_hosts)
    except lurehosts.HostsFileError as exc:
        print(f"asca check-repo: --known-lure-hosts: {exc}", file=sys.stderr)
        return 2
    from . import pkgsource
    try:
        allow = pkgsource.load_allow(args.registry_allow)
    except lurehosts.HostsFileError as exc:
        print(f"asca check-repo: --registry-allow: {exc}", file=sys.stderr)
        return 2
    findings, info = check_tree(root.resolve(), recurse=not args.no_recurse, lure_hosts=lure,
                                workflow_run_fork_checkout=not args.no_workflow_run_fork_checkout,
                                gitignore_shell=not args.no_gitignore_shell_substitution,
                                package_sources=not args.no_package_source_redirect, registry_allow=allow,
                                self_approved_exec=not args.no_self_approved_exec,
                                agent_module_shadow=not args.no_agent_module_shadow,
                                commit_command_links=not args.no_commit_command_links,
                                pre_prompt_exec=not args.no_pre_prompt_exec)
    ok, line = verdict(findings, fail_on, info)
    head = header(root, info)
    fmt = "json" if args.json else args.format
    if fmt == "sarif":
        from . import sarif
        print(json.dumps(sarif.to_sarif(findings, root=root.resolve(), command="asca check-repo"), indent=1))
    elif fmt in ("json", "ndjson"):
        out = {"tool": "asca check-repo", "version": __version__, "path": str(root), "ok": ok, "verdict": line,
               "findings": [f.to_dict() for f in findings]}
        if not info["is_repo"]:                 # keys added only for non-repo folders: repo output is unchanged
            out["is_repo"] = False
            out["repos"] = info["repos"]
            out["truncated"] = info["truncated"]
            for d, f in zip(out["findings"], findings):
                d["repo"] = info["repo_of"].get(f.fingerprint, "")
        if fmt == "json":
            print(json.dumps(out, indent=1))
        else:                                   # NDJSON from the same document: same order, same fields
            from . import ndjson
            out.update(result="PASS" if ok else "FAIL", fail_on=fail_on.name.lower())
            ndjson.write(ndjson.render(out, host=args.host_label, started=started, ended=time.time(),
                                       ocsf=args.ocsf, extra={"path": str(root), "verdict": line}))
    else:
        print(line)
        if head:
            print(head)
        for f in findings[:30]:
            where = info["repo_of"].get(f.fingerprint)
            print(f"  [{f.severity.name}] {f.title}" + (f"  (repo {where})" if where else "")
                  + f"\n      {f.location}")
            if f.remediation:
                print(fsutil.wrap_field("fix", f.remediation))
        if len(findings) > 30:
            print(f"  … {len(findings) - 30} more (use --json)")
    if args.telegram == "always":
        token, chat = report.resolve_telegram(args.telegram_chat, args.env_file)
        if not token or not chat:
            print("asca check-repo: telegram: missing bot token or chat id", file=sys.stderr)
            return 2
        text = (f"<b>{escape(line)}</b>\n<code>{escape(str(root))}</code> on {escape(args.host_label)}\n"
                + (f"{escape(head)}\n" if head else "")
                + "\n".join(f"• [{f.severity.name}] {escape(f.title)}" for f in findings[:8]))
        sent, desc = report.send_telegram(text[:4000], token=token, chat_id=chat)
        if not sent:
            print(f"asca check-repo: telegram: {desc}", file=sys.stderr)
            return 2
    return 0 if ok else 1
