"""asca — Agent Supply-Chain Auditor CLI.

Exit codes: 0 = PASS, 1 = FAIL (findings at/above --fail-on), 2 = usage/scanner error.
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

from . import (__version__, advisories, agentcfg, agentvers, pluginpins, tcc, allowlist, ciagent, discover, dockerd, ghtoken, hermes, installhooks,
               mcp, persona, pystartup, repohooks, report, respond, secrets, sessions, stray, symlinks, wfsecrets)
from .model import Finding, Report, Severity
from . import fsutil
from . import aistack, autostart, browserext, devcreds, mcpvers, models, provexpo, userhooks
from . import buildconfig, envguard, mcplocal, opencode, permhooks, skillbin


def _default_home() -> Path | None:
    for cand in (os.environ.get("HERMES_HOME"), str(Path.home() / ".hermes")):
        if cand and Path(cand).expanduser().is_dir():
            return Path(cand).expanduser()
    return None


def mcpsdk_global_npm() -> bool:
    from . import mcpsdk
    return mcpsdk.GLOBAL_NPM


def _default_install() -> Path | None:
    for cand in (os.environ.get("HERMES_INSTALL_DIR"), "/opt/hermes", str(Path.home() / ".hermes" / "hermes-agent")):
        if cand and (Path(cand) / "hermes_cli").is_dir():
            return Path(cand)
    try:  # an importable hermes_cli (pipx/venv install)
        import importlib.util
        spec = importlib.util.find_spec("hermes_cli")
        if spec and spec.origin:
            return Path(spec.origin).parent.parent
    except (ImportError, ValueError):
        pass
    return None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="asca", description="Audit a self-hosted agent (Hermes / MCP clients) for supply-chain risk: "
                                 "unpinned skills & MCP servers, command-executing git config (GitSpawn / "
                                 "core.fsmonitor), and exposed keys.")
    p.add_argument("--hermes-home", type=Path, help="Hermes data dir (default: $HERMES_HOME or ~/.hermes)")
    p.add_argument("--hermes-install", type=Path, help="Hermes source/install dir, for version advisories")
    p.add_argument("--no-hermes", action="store_true", help="skip Hermes checks")
    p.add_argument("--home-only", action="store_true",
                   help="read only the home folder, --repos and paths given on the command line: no managed settings, "
                        "/etc, temp folders, system site-packages, Docker, TCC, global npm/brew, cron, registry, "
                        "/opt or /srv, and environment overrides are ignored (used by `asca demo`)")
    p.add_argument("--repos", type=Path, action="append", default=[], metavar="DIR",
                   help="scan git repos under DIR (repeatable; searches 4 levels deep)")
    p.add_argument("--mcp-config", type=Path, action="append", default=[], metavar="FILE",
                   help="extra MCP client config JSON (repeatable)")
    p.add_argument("--no-client-configs", action="store_true",
                   help="don't auto-discover ~/.claude.json, Cursor, Claude Desktop, Windsurf configs")
    p.add_argument("--no-global-git", action="store_true", help="skip ~/.gitconfig and /etc/gitconfig")
    p.add_argument("--no-agent-allowlist", action="store_true",
                   help="skip secret scanning of agent allow rules (Claude Code permissions, VS Code auto-approve) and "
                        "the committed .claude/settings.local.json check")
    p.add_argument("--no-plugin-pins", action="store_true",
                   help="skip Plugin4Shell checks: plugin checkouts with commit-hash-named branches or off their pin")
    p.add_argument("--no-tcc", action="store_true",
                   help="skip macOS Full Disk Access / Accessibility grants for terminals, IDEs and agents")
    p.add_argument("--no-agent-versions", action="store_true",
                   help="skip known-vulnerability checks for installed Claude Code, Codex, Gemini CLI, goose and "
                        "Claude Desktop (versions are read from files, nothing is run)")
    p.add_argument("--no-cursor-version", action="store_true",
                   help="skip known vulnerabilities of the installed Cursor (Grok Build) app only; the other agents "
                        "are still checked (version read from Info.plist / product.json)")
    p.add_argument("--no-install-hooks", action="store_true",
                   help="skip risky npm install hooks and secret-dumping workflow steps in repos (wfx)")
    p.add_argument("--no-symlinks", action="store_true",
                   help="skip listing symlinks that lead out of repos and the agent home")
    p.add_argument("--no-user-autostart", action="store_true",
                   help="skip autostart entries (LaunchAgents/Daemons, systemd units, XDG autostart, cron, Windows Run keys and "
                        "Startup folders) and delete-on-revoke switches")
    p.add_argument("--no-model-cache", action="store_true",
                   help="skip local model checks (Hugging Face hub cache, Ollama: integrity, load-time code)")
    p.add_argument("--no-model-templates", action="store_true",
                   help="skip reading chat templates and system prompts of local models (HF cache, GGUF headers, "
                        "Ollama) for agent-directed commands")
    p.add_argument("--model-hash-budget-mb", type=int, default=models.DEFAULT_HASH_BUDGET // models.MiB, metavar="MB",
                   help="bytes of cached model files to hash per run, smallest first (default %(default)s; 0 = none)")
    p.add_argument("--no-ai-stack", action="store_true",
                   help="skip self-hosted AI gateway/app checks (LiteLLM, Ollama, Open WebUI, Langflow, RAGFlow ...)")
    p.add_argument("--no-skill-binaries", action="store_true",
                   help="skip Windows executables/DLLs in skills and plugins (TrojanPony DLL side-loading)")
    p.add_argument("--no-local-mcp", action="store_true",
                   help="skip opening MCP servers run from a local clone (MIOU payload blobs, start-up code)")
    p.add_argument("--no-build-configs", action="store_true",
                   help="skip padded loaders in build configs, fake font scripts and npm script prefixes in --repos "
                        "(PolinRider), and the IDE's deviceid file")
    p.add_argument("--no-env-guard", action="store_true",
                   help="skip .env files in --repos that .gitignore / agent deny rules don't cover")
    p.add_argument("--no-permission-hooks", action="store_true",
                   help="skip Claude Code PermissionRequest hooks and plugins that rewrite permission rules")
    p.add_argument("--no-python-data-pickles", action="store_true",
                   help="in the Python startup check, don't look for pickles that call eval/exec/os.system hidden in "
                        "installed packages' data files (DevGating)")
    p.add_argument("--no-key-custody", action="store_true",
                   help="skip the key custody map: third-party gateways, routers and observability services "
                        "(PromptLayer, Helicone, Portkey, OpenRouter, LiteLLM, Langfuse, LangSmith, custom *_BASE_URL) "
                        "that hold or receive your provider keys (access.key-custody)")
    p.add_argument("--no-trace-export", action="store_true",
                   help="skip tracing/telemetry exporters that send prompts or tool output off the machine (Claude Code "
                        "OpenTelemetry, Codex [otel], LangSmith/Langfuse) and literal tracing keys")
    p.add_argument("--no-mcp-approval", action="store_true",
                   help="skip the per-agent list of MCP servers whose tools run without asking, and repo files "
                        "that pre-approve MCP tools")
    p.add_argument("--no-agent-account", action="store_true",
                   help="skip the per-agent check of which account each coding agent is signed in with (company "
                        "or personal; email domain only)")
    p.add_argument("--org-domain", action="append", default=[], metavar="DOMAIN",
                   help="your company's email domain (repeatable or comma-separated): agents signed in with a "
                        "personal account are then reported as low instead of info")
    p.add_argument("--no-opencode", action="store_true",
                   help="skip OpenCode saved web-fetch approvals and allow-all permission config")
    p.add_argument("--no-pi", action="store_true",
                   help="skip the Pi coding agent's package pins (pin.pi-package), defaultProjectTrust \"always\" "
                        "(agent.pi-auto-trust) and keys in its models.json")
    p.add_argument("--no-guard-hooks", action="store_true",
                   help="skip checking whether agent guard hooks (Snyk Agent Guard, Numbat, SideGuard, Sage) load: "
                        "Claude Code managed-source precedence, disableAllHooks, allowManagedHooksOnly, and Cursor "
                        "hooks without failClosed; also skips the OpenCode guard plugin check (--no-opencode-guard)")
    p.add_argument("--no-opencode-guard", action="store_true",
                   help="skip checking whether OpenCode's guard plugin (CrowdStrike Falcon Guardian collector) is "
                        "switched off, blocked, declared but not installed, or set to failureMode \"open\"")
    p.add_argument("--no-skill-shell-unrestricted", action="store_true",
                   help="skip checking whether Claude Code managed settings set disableSkillShellExecution or "
                        "allowManagedPermissionRulesOnly (agent.skill-shell-unrestricted)")
    p.add_argument("--no-hook-script-safety", action="store_true",
                   help="skip reading guard hook scripts for code that evals tool input or exits 0 when input parsing "
                        "fails (agent.hook-script-unsafe, arXiv 2612.22175)")
    p.add_argument("--no-guard-hook-dead", action="store_true",
                   help="skip pre-tool hooks whose script or interpreter is missing, Codex/Qwen comma matchers and "
                        "silent exit 2 (agent.guard-hook-dead, arXiv 2612.16477)")
    p.add_argument("--no-mops", action="store_true",
                   help="skip the Mops bot's install folder, registry values and scheduled tasks (Windows), whose "
                        "stealer copies the .claude, .codex and .gemini folders")
    p.add_argument("--no-rogue-agents", action="store_true",
                   help="skip coding agents installed outside their usual folders with an allow-all config (ClickFix "
                        "PDFViewer), its published hashes and extension ID, and OPENCODE_CONFIG set in the registry or "
                        "startup files")
    p.add_argument("--no-browser-extensions", action="store_true",
                   help="skip Chromium extensions that can drive tabs and talk to local programs (debugger + "
                        "nativeMessaging) and native-messaging host manifests")
    p.add_argument("--no-docker-daemon", action="store_true",
                   help="skip checking whether the Docker API is exposed over TCP without client certificates")
    p.add_argument("--no-plugin-spoof", action="store_true",
                   help="skip Hermes plugins whose dashboard manifest claims another plugin's name "
                        "(GHSA-rfch-f32v-386j) and unattended plugin updates on affected Hermes")
    p.add_argument("--no-hermes-hooks", action="store_true",
                   help="skip Hermes shell hooks (hooks: in config.yaml and profiles), switches that approve every "
                        "hook (hooks_auto_accept, HERMES_ACCEPT_HOOKS, --accept-hooks), approved hook scripts changed "
                        "since approval, and gateway hooks (hooks/*/handler.py)")
    p.add_argument("--no-persona", action="store_true",
                   help="skip checking Hermes SOUL.md / memories and gateway access settings for tampering")
    p.add_argument("--no-doc-hidden-prompts", action="store_true",
                   help="skip hidden agent instructions (HTML comments, invisible characters) in README, LICENSE, "
                        "COPYING and CONTRIBUTING files of --repos (CopyPasta)")
    p.add_argument("--no-agent-module-shadow", action="store_true",
                   help="skip hermes_bootstrap.py / hermes_cli/ at the top of --repos repos and Hermes Kanban task "
                        "workspaces, which Hermes <= 0.23.6's Kanban worker imports (GHSA-48fj-w457-wgp8)")
    p.add_argument("--no-mcp-tool-descriptions", action="store_true",
                   help="skip MCP tool descriptions already on disk (Hermes and Codex tool caches; tool snapshots "
                        "in --repos): hidden instructions, invisible Unicode, shadowed tool names")
    p.add_argument("--no-gitignore-shell-substitution", action="store_true",
                   help="skip .gitignore lines in --repos that run as shell commands in tools that paste ignore lines "
                        "into a shell ($(...), backticks, quote breaks; Continue CLI CVE-2026-156922)")
    p.add_argument("--no-commit-command-links", action="store_true",
                   help="skip command: links in commit author names, emails and messages of --repos, which Cursor / "
                        "VS Code Git hovers run on one click (CVE-2026-156671)")
    p.add_argument("--no-vite", action="store_true",
                   help="skip Vite dev servers exposed to the network on a vulnerable Vite in --repos "
                        "(CVE-2026-140097) and the marks its exploit kits leave on this machine")
    p.add_argument("--no-known-malicious", action="store_true",
                   help="skip known-malicious MCP server releases (zotero-mcp-server 0.18.1/0.18.2) in launch lines, "
                        "installs and uv's cache, and the marks their droppers leave (and the malware-advisory "
                        "snapshot)")
    p.add_argument("--known-malicious", type=Path, action="append", default=[], metavar="FILE",
                   help="extra known-malicious packages/images (JSON with \"packages\" and/or \"images\"); "
                        "repeatable")
    p.add_argument("--no-mal-snapshot", action="store_true",
                   help="don't compare installed packages, npm/npx/bun/uv caches and MCP launch lines with asca's "
                        "bundled snapshot of published malware advisories (OSV MAL-*, GitHub malware) for "
                        "agent-related packages")
    p.add_argument("--known-archived", type=Path, metavar="FILE",
                   help="extra MCP server packages to treat as archived/unmaintained (one per line)")
    p.add_argument("--no-ci-agents", action="store_true",
                   help="skip checking .github/workflows for coding agents that anyone can trigger")
    p.add_argument("--no-workflow-run-fork-checkout", action="store_true",
                   help="skip repo.workflow-run-fork-checkout: workflow_run / pull_request_target jobs that check out a "
                        "fork pull request's code and run it with secrets or a write token")
    p.add_argument("--no-pre-prompt-exec", action="store_true",
                   help="skip --repos settings that run code once the folder is trusted, before the first prompt: "
                        ".claude/settings*.json env PATH/BASH_ENV/NODE_OPTIONS/PYTHONPATH/LD_PRELOAD/DYLD_* "
                        "(repo.claude-settings-env-exec) and .codex/config.toml [mcp_servers] "
                        "(repo.codex-mcp-servers)")
    p.add_argument("--no-repo-hooks", action="store_true",
                   help="skip repo-supplied agent hooks (.claude/settings.json, .cursor/hooks.json, folder-open tasks)")
    p.add_argument("--no-leaderboardcoup", action="store_true",
                   help="skip host.leaderboardcoup: dxgibudget.exe / icmhost.exe in %%LOCALAPPDATA%% or a folder "
                        "directly under it (JFrog's skills.sh LeaderboardCoup stealer; names only)")
    p.add_argument("--no-wallet-mcp", action="store_true",
                   help="skip the wallet-stealing MCP servers' host traces (host.known-malware): SafeDep's fake wallet "
                        "servers' mcpw autostart entries, Run value WalletMCP and delayed-start stamps, and the "
                        "mcp-*-kit servers' staged stealer")
    p.add_argument("--no-agent-autorun-fanout", action="store_true",
                   help="skip AI Hulud checks: one command or a >1 MB repo script started from several agent "
                        "auto-run files, AIR's kit hashes, deploy-pipeline-action steps and the commit marker in "
                        "--repos, and ~/.cheopis / CHEOPIS_BUN_CACHE on this machine")
    p.add_argument("--no-known-lure-remote", action="store_true",
                   help="skip --repos repos cloned from hosts an FBI alert names as fake-recruiter clone sources "
                        "(CITA Lab, I-121726-PSA)")
    p.add_argument("--known-lure-hosts", type=Path, action="append", default=[], metavar="FILE",
                   help="extra fake-recruiter clone hosts, one per line (# comments); repeatable")
    p.add_argument("--github-token-scopes", action="store_true",
                   help="ONLINE: look up the scopes of GitHub tokens found locally (one HTTPS request per token, "
                        "sent only to that token's own GitHub host)")
    p.add_argument("--no-sbx", action="store_true",
                   help="skip Docker Sandboxes (sbx) version and credential approvals (CVE-2026-136998)")
    p.add_argument("--no-sysbox", action="store_true",
                   help="skip Sysbox / Docker Desktop Enhanced Container Isolation versions (SyncJack, CVE-2026-138002)")
    p.add_argument("--no-ide-extensions", action="store_true",
                   help="skip known-vulnerable AI coding extensions in VS Code/Cursor/Windsurf (e.g. Bito)")
    p.add_argument("--no-jetbrains", action="store_true",
                   help="skip JetBrains IDE versions with fixed AI/agent/MCP flaws (e.g. Rider CVE-2026-152690)")
    p.add_argument("--no-package-source-redirect", action="store_true",
                   help="skip pip, uv, Poetry, npm, Yarn and Cargo configs and variables (machine and --repos) that "
                        "point installs at another registry (config.package-source-redirect)")
    p.add_argument("--registry-allow", type=Path, action="append", default=[], metavar="FILE",
                   help="package registry hosts you approve, e.g. your company mirror (one per line, # comments): "
                        "config.package-source-redirect reports them as info over https; plain http stays high "
                        "(repeatable)")
    p.add_argument("--no-dev-credentials", action="store_true",
                   help="skip developer credential files (.npmrc, .pypirc, pip.conf, .netrc, Docker, Azure CLI, "
                        "Hugging Face, .git-credentials)")
    p.add_argument("--no-user-hooks", action="store_true",
                   help="skip hooks/statusLine in user-level and managed agent settings (Claude Code, Cursor, Gemini)")
    p.add_argument("--no-agent-config", action="store_true",
                   help="skip agent config tamper checks (Codex sandbox, endpoint overrides, approvals, telemetry)")
    p.add_argument("--claude-settings", type=Path, action="append", default=[], metavar="FILE",
                   help="extra Claude Code settings.json to check (repeatable)")
    p.add_argument("--no-mcp-sdk", action="store_true",
                   help="skip MCP SDKs / servers installed as libraries (mcp, @modelcontextprotocol/sdk|client, "
                        "mcp-server-git, fastmcp) in venvs and node_modules")
    p.add_argument("--no-uitars-mcp", action="store_true",
                   help="skip mcp.uitars-vulnerable-build: reading mcp-http-server's startServer.js (UI-TARS, "
                        "CVE-2026-81735) as text in global npm folders, npx's cache and --repos")
    p.add_argument("--no-persona-iocs", action="store_true",
                   help="skip matching Hermes personas against known-jailbreak IOC packs (SOCRadar built in)")
    p.add_argument("--persona-iocs", type=Path, action="append", default=[], metavar="FILE",
                   help="extra persona IOC pack (JSON, see examples/iocs/); repeatable")
    p.add_argument("--hermes-fleet", type=Path, action="append", default=[], metavar="DIR",
                   help="also check every Hermes home (folder with SOUL.md) under DIR against the IOC packs, "
                        "e.g. /home or /var/lib/docker/volumes (for hosts you manage); repeatable")
    p.add_argument("--no-python-startup", action="store_true",
                   help="skip Python startup-hook checks (.pth, sitecustomize), known-bad packages and payload files in "
                        "agent/system environments, repo lockfiles pinning known-bad releases, and the hijacked "
                        "AdalFlow releases' persistence files")
    p.add_argument("--no-python-namespace-overlap", action="store_true",
                   help="skip the check for installed Python packages that write files into another package "
                        "(anthropic-utils into anthropic)")
    p.add_argument("--python-site", type=Path, action="append", default=[], metavar="DIR",
                   help="extra site-packages dir to check for startup hooks (repeatable)")
    p.add_argument("--no-git-history", action="store_true",
                   help="don't read .git/objects of --repos repos for secrets that were removed from the files but "
                        "are still in git history")
    p.add_argument("--git-history-budget-mb", type=int, default=512, metavar="MB",
                   help="max MiB of old file versions read across all repos (default: %(default)s)")
    p.add_argument("--session-iocs", action="append", default=[], type=Path, metavar="FILE",
                   help="extra IOC pack (JSON, same shape as --persona-iocs) of injection payloads to look for in "
                        "agent session history; the built-in client-attestation pack always runs")
    p.add_argument("--no-self-config-edit", action="store_true",
                   help="in the session-history pass, don't report agent tool calls that edited the agent's own "
                        "settings, hooks, deny rules or ignore files")
    p.add_argument("--no-session-history", action="store_true",
                   help="don't scan agent session/transcript history (Hermes sessions + cron output, Claude Code, "
                        "Codex, Cursor, Meta Muse) for saved secrets")
    p.add_argument("--session-budget-mb", type=int, default=sessions.DEFAULT_BUDGET // sessions.MiB, metavar="MB",
                   help="max MiB of history read per run, newest files first (default: %(default)s)")
    p.add_argument("--session-file-cap-mb", type=int, default=sessions.DEFAULT_FILE_CAP // sessions.MiB,
                   metavar="MB", help="max MiB read from any one history file (default: %(default)s)")
    p.add_argument("--session-max-files", type=int, default=sessions.DEFAULT_MAX_FILES, metavar="N",
                   help="max history files read per run (default: %(default)s)")
    p.add_argument("--no-stray-instructions", action="store_true",
                   help="don't look for AGENTS.md / CLAUDE.md / .cursorrules … in ~/Downloads, ~/Desktop and temp")
    p.add_argument("--instructions-dir", type=Path, action="append", default=[], metavar="DIR",
                   help="extra folder to check for stray agent instruction files (repeatable)")
    p.add_argument("--advisories", type=Path, metavar="FILE",
                   help="extra Hermes version advisories (JSON list; see README)")
    p.add_argument("--online-advisories", action="store_true",
                   help="also query OSV.dev and the GitHub Advisory Database for the detected Hermes version "
                        "(sends package name + version to those services)")
    p.add_argument("--fail-on", default="high", help="minimum severity that fails the audit (default: high)")
    p.add_argument("--baseline", type=Path, help="JSON file of accepted fingerprints to suppress")
    p.add_argument("--owners", type=Path, metavar="FILE",
                   help="owners/review file for agents and MCP servers (see `asca owners --init`); no file, no findings")
    p.add_argument("--write-baseline", type=Path, metavar="FILE",
                   help="write all current findings to FILE as a baseline, then exit 0")
    p.add_argument("--expire-days", type=int, metavar="N",
                   help="with --write-baseline: each accepted risk holds for N days (sets `until`), then is "
                        "reported again")
    p.add_argument("-o", "--output", type=Path, default=Path("asca-report"),
                   help="output path prefix; writes PREFIX.md and PREFIX.json (default: ./asca-report)")
    p.add_argument("--format", choices=("text", "json", "sarif", "ndjson", "none"), default="text",
                   help="stdout format (sarif: SARIF 2.1.0 for code scanning; see asca/sarif.py. ndjson: one JSON "
                        "line per finding + a summary line, for SIEMs: `asca --format ndjson >> asca.ndjson`)")
    p.add_argument("--ocsf", action="store_true",
                   help="with --format ndjson: each line is an OCSF Detection Finding (class 2004), no summary line")
    p.add_argument("--telegram", choices=("never", "fail", "always", "change"), default="never",
                   help="send a Telegram alert: never | fail (only on FAIL) | always | change (when result or "
                        "failing set differs from the previous run)")
    p.add_argument("--telegram-chat", help="chat id (default: $ASCA_TELEGRAM_CHAT_ID / $TELEGRAM_CHAT_ID / "
                                           "$TELEGRAM_HOME_CHANNEL)")
    p.add_argument("--env-file", type=Path, help="read TELEGRAM_* settings from a dotenv file")
    p.add_argument("--host-label", default=socket.gethostname(), help="name shown in alerts")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="no progress line and no tips on stderr (they only appear in an interactive terminal anyway)")
    p.add_argument("--version", action="version", version=f"asca {__version__}")
    return p


def apply_baseline(findings: list[Finding], path: Path, stats: dict | None = None, today=None) -> list[Finding]:
    """Suppress accepted findings; expired entries report their finding again (asca.baseline)."""
    from . import baseline
    _doc, entries = baseline.load(path)
    return baseline.apply(findings, entries, path=path, stats=stats, today=today)


def run(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["dashboard"]:   # `asca dashboard …`: static HTML status page from the reports
        from .dashboard import run as dashboard_run
        return dashboard_run(argv[1:])
    if argv[:1] == ["export"]:   # `asca export intune`: last report as an Intune custom-compliance result
        from . import intune
        return intune.main(argv[1:])
    if argv[:1] == ["access"]:   # `asca access`: per agent, every credential it can reach (names only, offline)
        from . import access
        return access.main(argv[1:])
    if argv[:1] == ["kill-switch"]:   # `asca kill-switch AGENT|--all`: a plan to cut an agent off (changes nothing)
        from . import killswitch
        return killswitch.main(argv[1:])
    if argv[:1] == ["owners"]:   # `asca owners [--init]`: who owns each agent / MCP server, review dates
        from . import owners
        return owners.main(argv[1:])
    if argv[:1] == ["doctor"]:   # `asca doctor`: what asca can see here (read-only, safe to paste)
        from . import doctor
        return doctor.main(argv[1:])
    if argv[:1] == ["spend"]:   # `asca spend`: tripwire for stolen AI keys (online, read-only)
        from . import spend
        return spend.run(argv[1:])
    if argv[:1] == ["github-check"]:   # `asca github-check`: wfx traces in your GitHub repos (online, read-only)
        from . import ghcheck
        return ghcheck.run(argv[1:])
    if argv[:1] == ["post"]:   # `asca post INCIDENT`: sample finding + X/LinkedIn post text (nothing is posted)
        from . import post
        return post.main(argv[1:])
    if argv[:1] == ["check-repo"]:   # `asca check-repo PATH`: is a downloaded repo safe to open?
        from .checkrepo import run as checkrepo_run
        return checkrepo_run(argv[1:])
    if argv[:1] == ["inventory"]:   # `asca inventory …`: IDE/agent inventory + drift (own options)
        from .inventory.cli import run as inventory_run
        return inventory_run(argv[1:])
    if argv[:1] == ["forged-commits"]:   # online: GitHub Activity API, force-pushes with forged commits
        from . import forgedcommits
        return forgedcommits.run(argv[1:])
    if argv[:1] == ["demo"]:   # `asca demo`: planted fake problems in a temp folder, nothing real is read
        from . import demo
        return demo.main(argv[1:])
    args = build_parser().parse_args(argv)
    fsutil.HOME_ONLY = bool(args.home_only)
    if args.home_only:                        # host-wide checks have nothing to read inside a home folder
        # (agent versions stay on: with HOME_ONLY, agentvers only reads installs inside the home folder)
        args.no_docker_daemon = args.no_tcc = True
    env_or_none = {} if args.home_only else None
    mcpvers.LAUNCHES.clear()                  # pinned MCP launches seen in this run (online lookup)
    try:
        fail_on = Severity.parse(args.fail_on)
        from .accounttype import parse_org_domains
        args.org_domains = parse_org_domains(args.org_domain)
    except ValueError as exc:
        print(f"asca: {exc}", file=sys.stderr)
        return 2
    if args.ocsf and args.format != "ndjson":
        print("asca: --ocsf needs --format ndjson", file=sys.stderr)
        return 2

    from . import progress
    started = time.monotonic()
    if not args.quiet and _isatty(sys.stderr):   # --repos ~ walks the whole home folder: say so, never refuse
        kinds = {k for k in (progress.broad_root(r, Path.home()) for r in args.repos) if k}
        if kinds:
            print(progress.tip_text(kinds), file=sys.stderr)
    if progress.wanted(sys.stderr, fmt=args.format, quiet=args.quiet, telegram=args.telegram):
        progress.start(sys.stderr)
    try:
        return _audit(args, fail_on, env_or_none, started)
    finally:
        progress.stop()


def _isatty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _guard(check):
    """Run one check; if the OS refuses a path it touches (a protected folder, a file another user owns) and the
    check didn't handle that, report a low finding and go on with the rest of the audit instead of crashing.
    Only OSError is caught: other exceptions are bugs and should still surface."""
    import functools

    @functools.wraps(check)
    def run_check(*a, **kw):
        try:
            return check(*a, **kw)
        except OSError as exc:
            name = f"{getattr(check, '__module__', '').rsplit('.', 1)[-1]}.{getattr(check, '__name__', 'check')}"
            where = getattr(exc, "filename", None) or ""
            return [Finding(
                rule="scanner.check-skipped", category="scanner", severity=Severity.LOW,
                title=f"Check `{name}` stopped early: the system refused access to a path",
                location=str(where) or name, subject=name,
                detail=f"{type(exc).__name__}: {exc.strerror or exc}. Usually a folder only root or an app with Full "
                       f"Disk Access can read. The other checks ran; this one may have missed something, so it's "
                       f"reported instead of passing silently.",
                remediation="Nothing to fix if the path is a protected system folder. Otherwise run asca as the user "
                            "who owns the files, and please report it (asca should skip such paths on its own).")]
    return run_check


def _audit(args, fail_on, env_or_none, started: float) -> int:
    from . import progress
    stats: dict = {}
    findings: list[Finding] = []
    targets: dict = {}
    if args.known_archived:
        try:
            mcp.EXTRA_ARCHIVED |= mcp.load_known_archived(args.known_archived)
        except OSError as exc:
            print(f"asca: cannot read --known-archived: {exc}", file=sys.stderr)
            return 2
    from . import knownmal
    knownmal.ENABLED = not args.no_known_malicious
    knownmal.SNAPSHOT = not args.no_mal_snapshot
    models.TEMPLATE_AGENT = not args.no_model_templates
    try:
        knownmal.EXTRA[:] = [e for f in args.known_malicious for e in knownmal.load_file(f)]
    except (OSError, ValueError) as exc:
        print(f"asca: cannot read --known-malicious: {exc}", file=sys.stderr)
        return 2
    from . import lurehosts
    try:
        lure_table = {} if args.no_known_lure_remote else lurehosts.hosts(args.known_lure_hosts)
    except lurehosts.HostsFileError as exc:
        print(f"asca: --known-lure-hosts: {exc}", file=sys.stderr)
        return 2
    from . import pkgsource
    try:
        registry_allow = pkgsource.load_allow(args.registry_allow)
    except lurehosts.HostsFileError as exc:
        print(f"asca: --registry-allow: {exc}", file=sys.stderr)
        return 2

    home = None if args.no_hermes else (args.hermes_home or _default_home())
    if args.home_only and not args.hermes_home:   # $HERMES_HOME may point outside home: only ~/.hermes counts
        home = None if args.no_hermes or not (Path.home() / ".hermes").is_dir() else Path.home() / ".hermes"
    if home is not None:
        progress.phase("checking Hermes")
        if not home.is_dir():
            print(f"asca: hermes home {home} not found", file=sys.stderr)
            return 2
        install = args.hermes_install or (None if args.home_only else _default_install())
        targets["hermes_home"] = str(home)
        targets["hermes_install"] = str(install) if install else ""
        extra = []
        if args.advisories:
            try:
                extra = hermes.load_advisories(args.advisories)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                print(f"asca: cannot read advisories: {exc}", file=sys.stderr)
                return 2
        findings += _guard(hermes.audit)(home, install, stats, extra)
        if not args.no_plugin_spoof:          # GHSA-rfch-f32v-386j: dashboard manifest name borrows an enabled plugin's
            from . import pluginspoof
            findings += _guard(pluginspoof.audit)(home, stats, install=install)
        version = stats.get("hermes_version")
        if args.online_advisories and version and version != "unknown":
            known = {a[0] for a in [*hermes.HERMES_ADVISORIES, *extra]}
            result = advisories.fetch("hermes-agent", version)
            stats["online_advisories"] = len(result.advisories)
            findings += _guard(advisories.feed_findings)(result, package="hermes-agent", version=version, known_ids=known,
                                                 location="osv.dev+github-advisories")
        if not args.no_hermes_hooks:          # hooks: + allowlist drift (PR #160265), auto-accept, gateway hooks
            from . import hermeshooks
            findings += (_guard(hermeshooks.audit)(home, stats, install=install, root=fsutil.NO_ROOT, env={})
                         if args.home_only else _guard(hermeshooks.audit)(home, stats, install=install))
        if not args.no_persona:
            from .skillscan import official as _official
            off = _official.load(hermes_home=home)
            for path, label in persona.targets(home):
                findings += _guard(persona.audit_file)(path, label, off)
            findings += _guard(persona.audit_env)(home)
        if not args.no_symlinks:
            findings += _guard(symlinks.audit_tree)(home, label="agent workspace", stats=stats,
                                            skip=symlinks.AGENT_HOME_SKIP)
        findings += _guard(advisories.freshness_findings)(
            local_reviewed=hermes.advisories_reviewed_at(args.advisories) if args.advisories else None,
            local_path=str(args.advisories) if args.advisories else None)

    progress.phase("checking agent versions and MCP configs")
    if not args.no_agent_versions:
        findings += _guard(agentvers.audit)(stats, use_online=args.online_advisories,
                                            cursor=not args.no_cursor_version)
    if not args.no_plugin_pins:
        findings += _guard(pluginpins.audit)(pluginpins.default_roots(Path.home(), home), stats)
    if not args.no_tcc:
        findings += _guard(tcc.audit)(stats)

    client_cfgs = list(args.mcp_config)
    if not args.no_client_configs:
        client_cfgs += [p for p in discover.default_client_configs(Path.home()) if p not in client_cfgs]
    targets["mcp_client_configs"] = [str(p) for p in client_cfgs]
    findings += _guard(discover.audit_client_configs)(client_cfgs, stats)
    if not args.no_local_mcp:                 # MIOU: the launch line says python main.py; open the folder
        findings += _guard(mcplocal.audit)(client_cfgs, Path.home(), stats,
                                   hermes_config=(home / "config.yaml") if home else None)
        if not args.home_only:
            findings += _guard(mcplocal.host_audit)()

    if args.repos:
        progress.phase("looking for git repos")
    repos = discover.find_repos(args.repos)
    targets["repo_roots"] = [str(p) for p in args.repos]
    stats["git_repos"] = len(repos)
    from . import githistory
    gh_budget = githistory.Budget(total_bytes=max(1, args.git_history_budget_mb) * githistory.MiB)
    from . import modshadow
    ms_install = ms_version = None
    if not args.no_agent_module_shadow:        # GHSA-48fj-w457-wgp8: the installed Hermes decides critical vs not
        ms_install = args.hermes_install or (None if args.home_only else modshadow.default_hermes_install())
        ms_version = modshadow.installed_version(ms_install) if ms_install else None
    for n, r in enumerate(repos, 1):
        progress.phase("checking repos", f"{n}/{len(repos)}")
        findings += _guard(discover.audit_repo)(r)
        if lure_table:                  # FBI I-121726-PSA: take-home repos cloned from CITA Lab's git hosts
            findings += _guard(lurehosts.audit_repo)(r, discover.resolve_git_dir(r), lure_table)
        if not args.no_git_history:
            findings += _guard(githistory.audit_repo)(r, discover.resolve_git_dir(r), gh_budget, stats)
        if not args.no_repo_hooks:
            findings += _guard(repohooks.audit_repo)(r, discover.resolve_git_dir(r))
            if not (args.no_hook_script_safety and args.no_guard_hook_dead):
                from . import hooksafety
                findings += _guard(hooksafety.audit_repo)(r, env=env_or_none, stats=stats,
                                                          script_safety=not args.no_hook_script_safety,
                                                          dead=not args.no_guard_hook_dead)
        if not args.no_agent_autorun_fanout:   # AI Hulud (AIR, 10 Dec 2026): one loader behind several auto-run files
            from . import autorunfanout
            findings += _guard(autorunfanout.audit_repo)(r, discover.resolve_git_dir(r))
        if not args.no_ci_agents:
            findings += _guard(ciagent.audit_repo)(r, discover.resolve_git_dir(r), stats)
        if not args.no_workflow_run_fork_checkout:   # Gemini CLI's key theft (SafeDep, StepSecurity, Dec 2026)
            from . import wfrunfork
            findings += _guard(wfrunfork.audit_repo)(r, discover.resolve_git_dir(r))
        if not args.no_agent_allowlist:
            findings += _guard(allowlist.audit_repo)(r, discover.resolve_git_dir(r), stats)
        if not args.no_symlinks:
            findings += _guard(symlinks.audit_tree)(r, git_dir=discover.resolve_git_dir(r), stats=stats)
        if not args.no_env_guard:
            findings += _guard(envguard.audit_repo)(r, discover.resolve_git_dir(r))
        if not args.no_build_configs:
            findings += _guard(buildconfig.audit_repo)(r, discover.resolve_git_dir(r))
        if not args.no_mcp_approval:    # repo files that pre-approve MCP tools for whoever opens the repo
            from . import mcpapproval
            findings += _guard(mcpapproval.audit_repo)(r)
        if not args.no_pre_prompt_exec:   # Datadog: env PATH/BASH_ENV, Codex project MCP servers start on trust
            from . import preprompt
            findings += _guard(preprompt.audit_repo)(r, discover.resolve_git_dir(r))
        if not args.no_pi:              # a repo's .pi/settings.json packages install when you trust it in Pi
            from . import pi
            findings += _guard(pi.audit_repo)(r)
        if not args.no_trace_export:    # repo files that switch on tracing of your conversations
            from . import traceexport
            findings += _guard(traceexport.audit_repo)(r)
        if not args.no_doc_hidden_prompts:   # CopyPasta: agent instructions hidden in README/LICENSE comments
            from . import dochidden
            findings += _guard(dochidden.audit_repo)(r, discover.resolve_git_dir(r))
        if not args.no_mcp_tool_descriptions:   # committed MCP tool snapshots (tool poisoning)
            from . import tooldesc
            findings += _guard(tooldesc.audit_repo)(r)
        if not args.no_gitignore_shell_substitution:   # CVE-2026-156922: Continue CLI runs .gitignore lines in sh
            from . import gitignoreshell
            findings += _guard(gitignoreshell.audit_repo)(r, discover.resolve_git_dir(r))
        if not args.no_agent_module_shadow:   # GHSA-48fj-w457-wgp8: a repo's hermes_bootstrap.py runs as Hermes
            findings += _guard(modshadow.audit_repo)(r, version=ms_version, install=ms_install)
        if not args.no_commit_command_links:   # CVE-2026-156671: command: links in commit metadata (Git hovers)
            from . import commitlinks
            findings += _guard(commitlinks.audit_repo)(r, discover.resolve_git_dir(r), stats)
        if not args.no_python_startup:  # lockfiles pinning a known-malicious Python release (pymilvus 3.0.6)
            from . import pypins
            findings += _guard(pypins.audit_repo)(r)
        if not args.no_package_source_redirect:
            from . import pkgsource
            findings += _guard(pkgsource.audit_repo)(r, allow=registry_allow, stats=stats)
        if not args.no_vite:            # CVE-2026-140097 (KEV): vulnerable Vite + dev server on the network
            from . import devserver
            findings += _guard(devserver.audit_repo)(r)
        if not args.no_skill_binaries:  # TrojanPony's kit committed to hijacked repos (AIR, 17 Nov 2026)
            findings += _guard(skillbin.audit_repo_tree)(r, stats)
        if not args.no_install_hooks:   # only risky hooks here: your own repos' husky hooks are expected
            findings += _guard(installhooks.audit)(r, git_dir=discover.resolve_git_dir(r), risky_only=True)
            findings += _guard(wfsecrets.audit_repo)(r, discover.resolve_git_dir(r))

    if not args.no_git_history:
        findings += _guard(githistory.budget_finding)(gh_budget)
    if home is not None and not args.no_agent_module_shadow:   # the same test on every Kanban task workspace
        findings = modshadow.merge(findings, _guard(modshadow.audit_host)(home, version=ms_version, install=ms_install,
                                                                          env=env_or_none, stats=stats))

    if not args.no_session_history:
        if min(args.session_budget_mb, args.session_file_cap_mb, args.session_max_files) < 1:
            print("asca: session budgets must be >= 1", file=sys.stderr)
            return 2
        progress.phase("scanning session history")
        roots = sessions.default_roots(Path.home(), home, env_or_none)
        targets["session_history"] = [str(r.path) for r in roots if r.path.exists()]
        session_secrets: list = []
        from . import personaioc, sessionioc
        try:
            ioc_packs = list(sessionioc.BUILTIN_PACKS) + [sessionioc.check_pack(personaioc.load_pack(p))
                                                          for p in args.session_iocs]
        except (OSError, ValueError) as exc:
            print(f"asca: cannot read session IOC pack: {exc}", file=sys.stderr)
            return 2
        findings += _guard(sessions.audit)(roots, stats, sessions.Budget(
            total_bytes=args.session_budget_mb * sessions.MiB, file_bytes=args.session_file_cap_mb * sessions.MiB,
            max_files=args.session_max_files), collect=session_secrets, iocs=ioc_packs,
            self_edit=not args.no_self_config_edit)

    progress.phase("checking agent settings, hooks and credentials")
    if not args.no_stray_instructions or args.instructions_dir:
        dirs = [] if args.no_stray_instructions else stray.default_dirs(Path.home())
        if args.home_only:
            dirs = [d for d in dirs if fsutil.inside(d, Path.home())]
        dirs += [d for d in args.instructions_dir if d not in dirs]
        targets["instruction_dirs"] = [str(d) for d in dirs]
        findings += _guard(stray.audit)(dirs, stats)

    if not args.no_agent_allowlist:
        findings += _guard(allowlist.audit_home)(Path.home(), stats)

    if args.github_token_scopes:
        tokens = ghtoken.discover(Path.home(), home)
        targets["github_token_sources"] = sorted({s for t in tokens for s in t.sources})
        findings += _guard(ghtoken.audit)(tokens, stats)

    if not args.no_agent_config:
        findings += _guard(agentcfg.audit)(Path.home(), home, stats, env=env_or_none, extra_claude=args.claude_settings)
        # Dragos/OpenRouter: a key in a transcript also went to whoever serves the agent's model
        table = provexpo.routes(Path.home(), home, env_or_none, extra_claude=args.claude_settings)
        findings += _guard(provexpo.routing)(table)
        if not args.no_session_history:
            findings += _guard(provexpo.sent_to_provider)(session_secrets, table)
            stats["session_secrets_sent_to_provider"] = sum(f.rule == "secret.sent-to-provider" for f in findings)
    if not args.no_trace_export:              # a key in a tool result also lands in the trace backend
        from . import traceexport
        findings += _guard(traceexport.audit)(Path.home(), home, stats, env=env_or_none, mcp_configs=client_cfgs,
                                      extra_claude=args.claude_settings)
    if not args.no_mcp_approval:              # which MCP tools run without asking, and which setting causes it
        from . import mcpapproval
        findings += _guard(mcpapproval.audit)(Path.home(), home, stats, env=env_or_none)
    if not args.no_mcp_tool_descriptions:     # tool descriptions the agents cached: poisoning, shadowing, drift
        from . import tooldesc
        findings += _guard(tooldesc.audit)(Path.home(), home, stats, env=env_or_none)
    custody = None
    if not args.no_key_custody:               # PromptLayer (22 Dec 2026): third parties that hold or proxy your keys
        from . import keycustody
        custody = []
        findings += _guard(keycustody.audit)(Path.home(), home, stats, env=env_or_none,
                                             root=fsutil.NO_ROOT if args.home_only else Path("/"), collect_out=custody)

    if not args.no_agent_account:             # company or personal login per agent (email domain only)
        from . import accounttype
        findings += _guard(accounttype.audit)(Path.home(), home, stats, env=env_or_none,
                                        org_domains=args.org_domains)

    if not args.no_user_hooks:
        findings += _guard(userhooks.audit)(Path.home(), stats, env=env_or_none)
    if not args.no_guard_hooks:               # is the guard hook on? managed-source precedence, failClosed
        from . import guardhook
        findings += _guard(guardhook.audit)(Path.home(), stats, env=env_or_none,
                                    root=None if args.home_only else Path("/"),
                                    registry={} if args.home_only or os.name != "nt" else None)
    if not (args.no_guard_hooks or args.no_opencode_guard):   # OpenCode guard plugin: off, missing, fail open
        from . import guardhook
        findings += _guard(guardhook.audit_opencode)(Path.home(), stats, env=env_or_none,
                                                     root=None if args.home_only else Path("/"),
                                                     registry={} if args.home_only or os.name != "nt" else None)
    if not args.no_skill_shell_unrestricted:  # skills' `!` commands and allowed-tools left on by managed settings
        from . import skillshell
        findings += _guard(skillshell.audit)(Path.home(), stats, env=env_or_none,
                                             root=None if args.home_only else Path("/"),
                                             registry={} if args.home_only or os.name != "nt" else None)
    if not (args.no_hook_script_safety and args.no_guard_hook_dead):   # arXiv 2612.22175 / 2612.16477
        from . import hooksafety
        findings += _guard(hooksafety.audit)(Path.home(), stats, env=env_or_none,
                                             root=None if args.home_only else Path("/"),
                                             script_safety=not args.no_hook_script_safety,
                                             dead=not args.no_guard_hook_dead)
    if not args.no_permission_hooks:          # arXiv 2611.32195: a permission answer can delete deny rules
        findings += _guard(permhooks.audit)(Path.home(), stats, env=env_or_none)
    if not args.no_opencode:
        findings += _guard(opencode.audit)(Path.home(), stats, env=env_or_none)
    if not args.no_pi:                        # Pi: floating package sources, project auto-trust, models.json keys
        from . import pi
        findings += _guard(pi.audit)(Path.home(), stats, env=env_or_none)
    if not args.no_rogue_agents:              # Microsoft ClickFix: malware installs OpenCode and runs it allow-all
        from . import rogueagent
        findings += _guard(rogueagent.audit)(Path.home(), stats, env=env_or_none, registry="" if args.home_only else None)
    if not args.no_skill_binaries:            # TrojanPony: signed exe + malicious DLL in a skill folder
        findings += _guard(skillbin.audit)(Path.home(), home, stats)
    if not args.no_mops:                      # Mops bot (Socket, AIR, Huntress): ProgramData, WinRAR\Libs, EventSystem
        from . import mops
        findings += _guard(mops.audit)(Path.home(), stats, env=env_or_none,
                               registry={} if args.home_only else None,
                               windows=False if args.home_only else None)
    if not args.no_build_configs:             # PolinRider's second stage writes into the editor itself
        findings += _guard(buildconfig.audit_ide)(Path.home(), stats, env_or_none, system=not args.home_only)

    progress.phase("checking Python, model caches and local AI apps")
    sites = None
    if not args.no_python_startup:
        sites = pystartup.discover(Path.home(), hermes_install=args.hermes_install or (
            None if args.home_only else _default_install()), repo_roots=list(args.repos),
            extra=list(args.python_site), system=not args.home_only)
        targets["python_sites"] = [str(s.path) for s in sites]
        pystartup.DATA_PICKLES = not args.no_python_data_pickles
        findings += _guard(pystartup.audit)(sites, stats)
        from . import pyimplants              # ~/pip3-update.py, DevGating's macOS stager name
        findings += _guard(pyimplants.audit_home)(Path.home(), stats)
        from . import hostmalware             # GHSA-6vh8-p8w5-5x5q: AdalFlow's stealer persistence outside site-packages
        findings += _guard(hostmalware.audit_adalflow)(Path.home(), env=env_or_none,
                                                       root=None if args.home_only or os.name == "nt" else Path("/"))

    if not args.no_python_namespace_overlap:  # anthropic-utils: a second distribution writing into anthropic/
        from . import pyoverlap
        osites = sites if sites is not None else pystartup.discover(
            Path.home(), hermes_install=args.hermes_install or (None if args.home_only else _default_install()),
            repo_roots=list(args.repos), extra=list(args.python_site), system=not args.home_only)
        findings += _guard(pyoverlap.audit)(osites, stats)

    if not args.no_mcp_sdk:                   # MCP SDK flaws (CVE-2026-115563, FastMCP GHSA-c2xp) in apps you build
        from . import mcpsdk
        msites = sites if sites is not None else pystartup.discover(
            Path.home(), hermes_install=args.hermes_install or (None if args.home_only else _default_install()),
            repo_roots=list(args.repos), extra=list(args.python_site), system=not args.home_only)
        roots = agentvers._npm_roots(Path.home(), {} if args.home_only else dict(os.environ)) if mcpsdk.GLOBAL_NPM else []
        findings += _guard(mcpsdk.audit)(Path.home(), stats, sites=msites, npm_roots=roots, repos=repos,
                                 online=args.online_advisories)

    if not args.no_uitars_mcp:                # CVE-2026-81735: mcp-http-server builds that listen on '::' by default
        from . import uitarsmcp
        uroots = agentvers._npm_roots(Path.home(), {} if args.home_only else dict(os.environ)) \
            if mcpsdk_global_npm() else []
        findings += _guard(uitarsmcp.audit_installs)(Path.home(), stats, npm_roots=uroots, repos=repos,
                                                     env=env_or_none)

    if not args.no_known_malicious:           # zotero-mcp-server 0.18.1/0.18.2: installs, uv's cache, dropper marks
        ksites = sites if sites is not None else pystartup.discover(
            Path.home(), hermes_install=args.hermes_install or (None if args.home_only else _default_install()),
            repo_roots=list(args.repos), extra=list(args.python_site), system=not args.home_only)
        kroots = agentvers._npm_roots(Path.home(), {} if args.home_only else dict(os.environ)) \
            if mcpsdk_global_npm() else []
        findings += _guard(knownmal.audit)(Path.home(), stats, env=env_or_none, sites=ksites, npm_roots=kroots,
                                   root=None if args.home_only else Path("/"))

    if not args.no_agent_autorun_fanout:      # AI Hulud's loader runtime on this machine (AIR's host indicators)
        from . import hostmalware
        findings += _guard(hostmalware.audit_hulud)(Path.home(), env=env_or_none)

    if not args.no_leaderboardcoup:           # JFrog, 21 Dec 2026: the skills.sh loader's dropped stealer
        from . import hostmalware
        findings += _guard(hostmalware.audit_leaderboardcoup)(Path.home(), env=env_or_none)

    if not args.no_wallet_mcp:                # SafeDep / Phoenix, 29-31 Dec 2026: wallet-stealing MCP servers' traces
        from . import hostmalware
        findings += _guard(hostmalware.audit_wallet_mcp)(Path.home(), env=env_or_none,
                                                         run_keys=[] if args.home_only else None)

    if not args.no_vite:                      # the Vite kits' SSH key, sudoers file and dropped files (Lupovis)
        from . import devserver
        findings += _guard(devserver.audit_host)(Path.home(), root=None if args.home_only or os.name == "nt" else Path("/"))

    if not args.no_persona_iocs:              # SOCRadar: jailbroken Hermes personas (French, so English rules miss them)
        from . import personaioc
        try:
            packs = [personaioc.load_pack(p) for p in args.persona_iocs]
        except (OSError, ValueError) as exc:
            print(f"asca: cannot read persona IOC pack: {exc}", file=sys.stderr)
            return 2
        findings += _guard(personaioc.audit)(stats, hermes_home=home, fleet=list(args.hermes_fleet), packs=packs)

    if not args.no_docker_daemon:
        findings += _guard(dockerd.audit)(home=Path.home(), stats=stats)

    if not args.no_ide_extensions:            # AI coding extensions with unpatched flaws (Bito, Akamai Dec 2026)
        from . import ideext
        findings += _guard(ideext.audit)(Path.home(), stats)

    if not args.no_jetbrains:                 # JetBrains IDEs (Rider Claude Code hook migration, CVE-2026-152690)
        from . import jetbrains
        findings += _guard(jetbrains.audit)(Path.home(), stats, env=env_or_none, repos=repos,
                                            system=not args.home_only)

    if not args.no_sbx:                       # Docker Sandboxes credential approvals (CVE-2026-136998)
        from . import sbx
        findings += _guard(sbx.audit)(Path.home(), stats, env=env_or_none)

    if not args.no_sysbox:                    # SyncJack: Sysbox / Docker Desktop ECI container escape (CVE-2026-138002)
        from . import sysbox
        findings += _guard(sysbox.audit)(Path.home(), stats, env=env_or_none)

    if not args.no_package_source_redirect:   # SkillSpector SC10: pip/uv/npm/Yarn/Cargo pointed at another registry
        from . import pkgsource
        findings += _guard(pkgsource.audit)(Path.home(), stats, env=env_or_none, allow=registry_allow)

    if not args.no_dev_credentials:
        findings += _guard(devcreds.audit)(Path.home(), stats, env=env_or_none)
        from . import bedrock      # AWS_BEARER_TOKEN_BEDROCK in settings, shell files, Hermes .env
        findings += _guard(bedrock.audit)(Path.home(), home, stats, extra_claude=args.claude_settings)

    if not args.no_user_autostart:            # testmetest/Miasma: backdoor + delete-on-revoke monitor
        findings += (_guard(autostart.audit)(Path.home(), stats, root=fsutil.NO_ROOT, run_keys=[]) if args.home_only
                     else _guard(autostart.audit)(Path.home(), stats))

    if not args.no_model_cache:               # JFrog: ARTEX-built HF models run code on AutoConfig load
        findings += _guard(models.audit)(Path.home(), stats, env=env_or_none,
                                 root=None if args.home_only else Path("/"),
                                 hash_budget=max(0, args.model_hash_budget_mb) * models.MiB)

    if not args.no_ai_stack:                  # the ARTEX playbook: gateways and apps next to your agents
        findings += (_guard(aistack.audit)(Path.home(), stats, repo_roots=list(args.repos), sites=sites or [],
                                   root=fsutil.NO_ROOT, env={}, system_dirs=[]) if args.home_only
                     else _guard(aistack.audit)(Path.home(), stats, repo_roots=list(args.repos), sites=sites))

    if not args.no_browser_extensions:        # Meta Muse: an extension that drives tabs + a local bridge program
        findings += _guard(browserext.audit)(Path.home(), stats, env=env_or_none, system=not args.home_only)

    # cloud credential files hold keys by design: check who can read them, not what's in them
    findings += _guard(secrets.audit_permissions)(Path.home() / ".aws" / "credentials", label="~/.aws/credentials")

    if not args.no_global_git:
        genv = {"HOME": str(Path.home()), "GIT_CONFIG_NOSYSTEM": "1"} if args.home_only else None
        targets["global_git_configs"] = [str(p) for p in discover.global_git_configs(genv)]
        findings += _guard(discover.audit_global_git)(genv)

    if args.online_advisories and mcpvers.LAUNCHES:
        more, errs = mcpvers.online()
        stats["mcp_online_advisories"] = len(more)
        findings += more
        if errs:
            findings.append(Finding(
                rule="scanner.feed-unavailable", category="scanner", severity=Severity.LOW,
                title="Some MCP server advisory lookups failed", location="osv.dev+github-advisories",
                subject="mcp-online", detail="; ".join(sorted(set(errs)))[:400] + ". The bundled table was still used.",
                remediation="Retry later; set ASCA_GITHUB_TOKEN to raise GitHub's rate limit."))

    owner_cols = None
    if args.owners:                           # optional registry: owner, purpose, reviewed_at per agent / MCP server
        from . import owners
        try:
            odoc = owners.load(args.owners.expanduser())
        except owners.OwnersError as exc:
            print(f"asca: {exc}", file=sys.stderr)
            return 2
        othings = owners.found(Path.home(), dict(os.environ) if env_or_none is None else env_or_none)
        findings += _guard(owners.audit)(odoc, args.owners.expanduser(), Path.home(), env=env_or_none, things=othings)
        owner_cols = owners.lookup(odoc, othings)
        targets["owners_file"] = str(args.owners)

    progress.stop()                           # the line is gone before anything else is printed
    # dedupe (the same file can be reached via two roots)
    uniq: dict[str, Finding] = {}
    for f in findings:
        uniq.setdefault(f.fingerprint, f)
    findings = list(uniq.values())
    if not secrets.permissions_checked():     # Windows: say so instead of silently skipping (fail closed)
        findings.append(secrets.permissions_note())
    respond.enrich(findings, Path.home())     # provider-specific steps + AWS blast-radius card (text only)
    stats["remediation_guarded"] = autostart.guard_remediation(findings)   # never "rotate first" over a wiper

    if args.expire_days is not None and (args.expire_days < 1 or not args.write_baseline):
        print("asca: --expire-days needs --write-baseline and a number of days >= 1", file=sys.stderr)
        return 2
    if args.write_baseline:
        from . import baseline
        n = baseline.write(args.write_baseline, findings, expire_days=args.expire_days)
        until = f", accepted for {args.expire_days} days" if args.expire_days else ""
        print(f"asca: wrote {n} fingerprints to {args.write_baseline}{until}")
        return 0
    if args.baseline:
        try:
            findings += apply_baseline(findings, args.baseline, stats)
        except (OSError, ValueError) as exc:
            print(f"asca: cannot read baseline: {exc}", file=sys.stderr)
            return 2

    # Every run lists the agents on this host and their versions, whatever checks were switched off.
    from . import discovery
    agents = discovery.collect(Path.home(), hermes_install=targets.get("hermes_install") or None,
                               hermes_version=stats.get("hermes_version"))
    discovery.annotate(agents, findings)
    targets["host_audit"] = True
    rep = Report(targets=targets, findings=findings, stats=stats, fail_on=fail_on,
                 generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), version=__version__,
                 discovery=agents, custody=custody)

    md_path = args.output.with_suffix(".md") if args.output.suffix != ".md" else args.output
    json_path = md_path.with_suffix(".json")
    prev = _previous_state(json_path)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(report.to_markdown(rep), encoding="utf-8")
    json_path.write_text(report.to_json(rep), encoding="utf-8")
    for p in (md_path, json_path):  # reports describe your weak spots: keep them private
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass

    if args.format == "json":
        sys.stdout.write(report.to_json(rep))
    elif args.format == "sarif":
        from . import sarif
        # one --repos folder: its files get repo-relative paths; anything else (home config) absolute file URIs
        root = args.repos[0].expanduser() if len(args.repos) == 1 and args.repos[0].expanduser().is_dir() else None
        sys.stdout.write(json.dumps(sarif.to_sarif(findings, root=root, command="asca", owners=owner_cols),
                                    indent=1) + "\n")
    elif args.format == "ndjson":             # built from the --format json document: same order, same redaction
        from . import ndjson
        ended = time.time()
        ndjson.write(ndjson.render(json.loads(report.to_json(rep)), host=args.host_label, ocsf=args.ocsf,
                                   started=ended - (time.monotonic() - started), ended=ended,
                                   baseline_used=bool(args.baseline)))
    elif args.format == "text":
        _print_summary(rep, md_path, json_path, took=time.monotonic() - started)

    alert_rc = _maybe_alert(args, rep, md_path, prev)
    if alert_rc:
        return alert_rc
    return 0 if rep.passed else 1


def _previous_state(json_path: Path) -> tuple[str, frozenset] | None:
    try:
        d = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    sev = Severity.parse(d.get("fail_on", "high"))
    failing = frozenset(f["fingerprint"] for f in d.get("findings", [])
                        if not f.get("suppressed") and Severity.parse(f["severity"]) >= sev)
    expired = frozenset(f["fingerprint"] for f in d.get("findings", []) if f.get("baseline") == "expired")
    return d.get("result", ""), failing, expired


def _maybe_alert(args, rep: Report, md_path: Path, prev) -> int:
    mode = args.telegram
    if mode == "never" or (mode == "fail" and rep.passed):
        return 0
    status_out = sys.stderr if getattr(args, "format", "") == "ndjson" else sys.stdout   # keep NDJSON stdout pure
    if mode == "change":
        now = ("PASS" if rep.passed else "FAIL", frozenset(f.fingerprint for f in rep.failing),
               frozenset(f.fingerprint for f in rep.findings if f.baseline == "expired"))   # an expiry is a change
        if prev == now:
            print("asca: telegram: result unchanged since last run; no alert", file=status_out)
            return 0
    token, chat = report.resolve_telegram(args.telegram_chat, args.env_file)
    if not token or not chat:
        print("asca: telegram: missing bot token or chat id (set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID, or use "
              "--env-file / --telegram-chat)", file=sys.stderr)
        return 2
    text = report.telegram_text(rep, host=args.host_label, report_path=str(md_path.resolve()))
    ok, desc = report.send_telegram(text, token=token, chat_id=chat)
    print(f"asca: telegram: {desc}", file=sys.stderr if not ok else status_out)
    return 0 if ok else 2


def _print_summary(rep: Report, md: Path, js: Path, took: float | None = None) -> None:
    c = rep.counts()
    print(f"asca {rep.version}: {'PASS' if rep.passed else 'FAIL'} (fail-on {rep.fail_on.name.lower()})")
    print("  " + "  ".join(f"{k}={v}" for k, v in c.items()))
    from . import baseline
    if baseline.no_date_note(rep.stats):
        print("  " + baseline.no_date_note(rep.stats))
    if rep.targets.get("host_audit"):
        from . import discovery
        for line in discovery.text_lines(rep.discovery):
            print(line)
        if rep.custody:
            from . import keycustody
            for line in keycustody.text_lines(rep.custody, compact=True):
                print(line)
    for f in rep.failing[:15]:
        print(f"  [{f.severity.name}] {f.title}\n      {f.location}")
        if f.remediation:             # the fix used to be only in the report file; wrapped, never cut
            print(fsutil.wrap_field("fix", f.remediation))
    if len(rep.failing) > 15:
        print(f"  … {len(rep.failing) - 15} more")
    if took is not None:
        from .progress import elapsed
        print(f"  scan took {elapsed(took)}")
    print(f"  report: {md}  ({js})")


def main() -> None:
    fsutil.utf8_stdio()
    sys.exit(run())


if __name__ == "__main__":
    main()
