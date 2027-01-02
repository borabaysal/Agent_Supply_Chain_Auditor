"""Shared test setup.

- The host's real macOS privacy database is never read (CI's macOS runners have Full Disk Access grants).
- On Windows: tests point HOME at a temp dir, but Python takes the home folder from USERPROFILE there, so
  Path.home()/expanduser follow HOME while a test sets it. And the test fixtures read and write their files as
  UTF-8 (Windows defaults to cp1252). asca's own code passes encoding= explicitly; test_encoding.py enforces it,
  so this shim can't hide a bug in asca.
"""
import os
import pathlib

import pytest

from asca import (agentvers, aistack, autostart, browserext, buildconfig, devcreds, mcplocal, models, opencode,
                  permhooks, pi, pthtargets, pystartup, secrets, skillbin, tcc, userhooks)
from asca.inventory import collect as inv_collect

REAL_HOME = pathlib.Path.home().resolve()     # captured before any test changes HOME
_REAL_HERMES = os.environ.get("HERMES_HOME")   # likewise for the Hermes home

# Module-level switches that asca's CLI sets from its flags (cli.py: --home-only, --no-known-malicious,
# --no-mal-snapshot, --no-model-templates, --no-python-data-pickles; also access.py and killswitch.py).
# A test that runs the CLI leaves them set, so without this a later test sees e.g. HOME_ONLY=True and silently
# skips managed/system files. That only showed when tests ran in a different order or as a subset.
from asca import fsutil as _fsutil, knownmal as _knownmal  # noqa: E402
_CLI_SWITCHES = [(_fsutil, "HOME_ONLY"), (_knownmal, "ENABLED"), (_knownmal, "SNAPSHOT"),
                 (models, "TEMPLATE_AGENT"), (pystartup, "DATA_PICKLES")]
_CLI_SWITCH_DEFAULTS = [(m, n, getattr(m, n)) for m, n in _CLI_SWITCHES]   # captured before any test runs


@pytest.fixture(autouse=True)
def _reset_cli_switches(monkeypatch):
    """Every test starts with the CLI switches at their module defaults; monkeypatch restores them afterwards
    even when the test (or the CLI it calls) assigns them directly."""
    for mod, name, default in _CLI_SWITCH_DEFAULTS:
        monkeypatch.setattr(mod, name, default)


@pytest.fixture(autouse=True)
def _no_host_jetbrains(monkeypatch):
    """System-wide JetBrains roots (/Applications, /opt, /snap, Program Files) are never read in tests."""
    from asca import jetbrains
    monkeypatch.setattr(jetbrains, "HOST_ROOTS", False)


@pytest.fixture(autouse=True)
def _no_host_tcc(monkeypatch):
    monkeypatch.setattr(tcc, "ENABLED", False)


@pytest.fixture(autouse=True)
def _no_host_agent_installs(monkeypatch):
    """Agent-version detection reads PATH, APPDATA, LOCALAPPDATA, Homebrew and /Applications, so a test run on a
    machine with a real (old) Claude Code would see it. Tests get an empty host unless they pass their own."""
    real = agentvers.installed

    def isolated(home=None, env=None, brew_dirs=None, app_dirs=None, cursor_roots=None):
        return real(home, env={} if env is None else env, brew_dirs=[] if brew_dirs is None else brew_dirs,
                    app_dirs=[] if app_dirs is None else app_dirs,
                    cursor_roots=[] if cursor_roots is None else cursor_roots)   # /usr/share/cursor, /opt/Cursor

    monkeypatch.setattr(agentvers, "installed", isolated)


@pytest.fixture(autouse=True)
def _no_real_home_files(monkeypatch):
    """Checks that read the user's own files (credential files, agent hooks) see nothing in the real home of
    the machine running the tests; tests that point HOME at a temp dir are unaffected."""
    for mod in (devcreds, userhooks):
        real = mod.audit

        def isolated(home, stats, env=None, _real=real):
            if pathlib.Path(home).resolve() == REAL_HOME:
                return []
            return _real(home, stats, env=env)

        monkeypatch.setattr(mod, "audit", isolated)
    real_collect = userhooks.collect
    monkeypatch.setattr(userhooks, "collect", lambda home, env=None: ([], []) if pathlib.Path(home).resolve() ==
                        REAL_HOME else real_collect(home, env))


@pytest.fixture(autouse=True)
def _no_host_package_sources(monkeypatch):
    """config.package-source-redirect reads pip/npm/Yarn/uv/Cargo configs under the home folder, shell startup files,
    agent/MCP env blocks and this process's environment (PIP_INDEX_URL, NPM_CONFIG_REGISTRY ...): tests see neither
    the real home nor the machine's environment unless they pass their own."""
    from asca import pkgsource
    real = pkgsource.audit

    def isolated(home, stats, *, env=None, allow=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, env={} if env is None else env, allow=allow)

    monkeypatch.setattr(pkgsource, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_agent_accounts(monkeypatch):
    """agent.account-type reads the agents' login files under the home folder and $CLAUDE_CONFIG_DIR, $CODEX_HOME,
    $GEMINI_CLI_HOME, $XDG_* ...: tests see neither the real home nor the machine's environment."""
    from asca import accounttype
    real = accounttype.audit

    def isolated(home, hermes_home, stats, *, env=None, org_domains=()):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        real_hermes = {REAL_HOME / ".hermes"} | ({pathlib.Path(_REAL_HERMES).resolve()} if _REAL_HERMES else set())
        if hermes_home is not None and pathlib.Path(hermes_home).resolve() in real_hermes:
            hermes_home = None                          # the machine's own Hermes login, via $HERMES_HOME
        return real(home, hermes_home, stats, env={} if env is None else env, org_domains=org_domains)

    monkeypatch.setattr(accounttype, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_tool_caches(monkeypatch):
    """mcp.tool-description-* reads the Hermes and Codex ($CODEX_HOME) tool caches: tests see neither the real home,
    the machine's own Hermes home nor the machine's environment unless they pass their own."""
    from asca import tooldesc
    real = tooldesc.audit

    def isolated(home, hermes_home, stats, *, env=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        real_hermes = {REAL_HOME / ".hermes"} | ({pathlib.Path(_REAL_HERMES).resolve()} if _REAL_HERMES else set())
        if hermes_home is not None and pathlib.Path(hermes_home).resolve() in real_hermes:
            hermes_home = None
        return real(home, hermes_home, stats, env={} if env is None else env)

    isolated.__wrapped__ = real
    monkeypatch.setattr(tooldesc, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_vite_kit(monkeypatch, tmp_path_factory):
    """host.vite-kit reads /root, /home, /etc/sudoers.d, /tmp and /dev/shm: tests see an empty root and no real home
    unless they pass their own."""
    from asca import devserver
    real = devserver.audit_host
    empty = tmp_path_factory.mktemp("no-host-root-vite")

    def isolated(home, *, root=pathlib.Path("/"), user=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, root=empty if root == pathlib.Path("/") else root, user=user)

    monkeypatch.setattr(devserver, "audit_host", isolated)


@pytest.fixture(autouse=True)
def _no_host_adalflow(monkeypatch, tmp_path_factory):
    """AdalFlow's persistence check reads /etc, /usr/lib, /usr/share/doc, cron spools and the temp folder: tests see
    an empty root, no environment and no real home unless they pass their own."""
    from asca import hostmalware
    real = hostmalware.audit_adalflow
    empty = tmp_path_factory.mktemp("no-host-root-adalflow")

    def isolated(home, *, env=None, root=pathlib.Path("/")):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, env={} if env is None else env, root=empty if root == pathlib.Path("/") else root)

    monkeypatch.setattr(hostmalware, "audit_adalflow", isolated)


@pytest.fixture(autouse=True)
def _no_host_mops(monkeypatch):
    """host.mops-bot reads %ProgramData%, HKCU and System32\\Tasks: tests see none of the machine's unless they pass
    their own env/registry."""
    from asca import mops
    real = mops.audit

    def isolated(home, stats, *, env=None, registry=None, windows=None):
        return real(home, stats, env={} if env is None else env, registry={} if registry is None else registry,
                    windows=False if windows is None else windows)

    monkeypatch.setattr(mops, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_trace_export(monkeypatch):
    """agent.trace-export reads the process environment and managed settings: tests see neither unless they pass env,
    and nothing from the real home."""
    from asca import traceexport
    real = traceexport.audit

    def isolated(home, hermes_home, stats, *, env=None, mcp_configs=(), extra_claude=(), managed_files=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, hermes_home, stats, env={} if env is None else env, mcp_configs=mcp_configs,
                    extra_claude=extra_claude, managed_files=[] if managed_files is None else managed_files)

    monkeypatch.setattr(traceexport, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_guard_hooks(monkeypatch, tmp_path_factory):
    """agent.guard-hook-effective reads /Library/Managed Preferences, /etc/claude-code, /etc/cursor, %ProgramFiles%,
    %ProgramData% and the registry: tests see an empty root, no registry and no real home unless they pass their own."""
    from asca import guardhook
    real = guardhook.audit
    empty = tmp_path_factory.mktemp("no-host-root-guard")

    def isolated(home, stats, *, env=None, root=None, platform=None, registry=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, env={} if env is None else env,
                    root=empty if root == pathlib.Path("/") else root, platform=platform,
                    registry={} if registry is None else registry)

    monkeypatch.setattr(guardhook, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_skill_shell(monkeypatch):
    """agent.skill-shell-unrestricted reads the same managed sources as guardhook (/Library, /etc/claude-code,
    %ProgramFiles%, the registry). A CLI run (root "/") reports nothing in tests: on an empty root the check would add
    an info finding ("neither key set") to every exact-list CLI test with a ~/.claude folder. Tests that pass their
    own root get the real check, with no registry and never the real home."""
    from asca import skillshell
    real = skillshell.audit

    def isolated(home, stats, *, env=None, root=None, platform=None, registry=None):
        if pathlib.Path(home).resolve() == REAL_HOME or root == pathlib.Path("/"):
            return []
        return real(home, stats, env={} if env is None else env, root=root, platform=platform,
                    registry={} if registry is None else registry)

    monkeypatch.setattr(skillshell, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_hook_safety(monkeypatch, tmp_path_factory):
    """agent.hook-script-unsafe / agent.guard-hook-dead read /etc/codex, /etc/qwen-code, managed Claude/Cursor/Gemini
    settings and look interpreters up on the process PATH: tests see an empty root, no PATH and no real home unless they
    pass their own."""
    from asca import hooksafety
    real, real_repo = hooksafety.audit, hooksafety.audit_repo
    empty = tmp_path_factory.mktemp("no-host-root-hooksafety")

    def isolated(home, stats, *, env=None, root=None, platform=None, script_safety=True, dead=True):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, env={} if env is None else env, root=empty if root == pathlib.Path("/") else root,
                    platform=platform, script_safety=script_safety, dead=dead)

    def isolated_repo(repo, *, home=None, env=None, stats=None, script_safety=True, dead=True):
        return real_repo(repo, home=home, env={} if env is None else env, stats=stats, script_safety=script_safety,
                         dead=dead)

    monkeypatch.setattr(hooksafety, "audit", isolated)
    monkeypatch.setattr(hooksafety, "audit_repo", isolated_repo)


@pytest.fixture(autouse=True)
def _no_host_plugin_spoof(monkeypatch, tmp_path_factory):
    """plugin.manifest-name-spoof reads the Hermes install's version and bundled plugins/ (the CLI finds /opt/hermes
    on its own): tests see only an install they planted under the pytest temp dir."""
    from asca import pluginspoof
    real = pluginspoof.audit
    base = pathlib.Path(tmp_path_factory.getbasetemp()).resolve()

    def isolated(home, stats, *, install=None):
        if install is not None:
            try:
                pathlib.Path(install).resolve().relative_to(base)
            except ValueError:
                install = None
        return real(home, stats, install=install)

    monkeypatch.setattr(pluginspoof, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_known_malicious(monkeypatch, tmp_path_factory):
    """The known-malicious check reads uv's cache, TMPDIR/TEMP and /tmp. Tests see none of the host's unless they
    pass their own env/root; the CLI's module switches are restored after each test."""
    from asca import knownmal
    real = knownmal.audit
    empty = tmp_path_factory.mktemp("no-host-root")

    def isolated(home, stats, *, env=None, root=None, sites=(), npm_roots=(), platform=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, env={} if env is None else env, root=empty if root is None else root,
                    sites=sites, npm_roots=npm_roots, platform=platform)

    monkeypatch.setattr(knownmal, "audit", isolated)
    monkeypatch.setattr(knownmal, "ENABLED", True)
    monkeypatch.setattr(knownmal, "SNAPSHOT", True)
    monkeypatch.setattr(knownmal, "EXTRA", [])


@pytest.fixture(autouse=True)
def _no_host_uitars_copies(monkeypatch):
    """mcp.uitars-vulnerable-build reads npx's cache under the home folder and $npm_config_cache / LOCALAPPDATA:
    tests see neither the real home nor the machine's environment unless they pass their own."""
    from asca import uitarsmcp
    real = uitarsmcp.audit_installs

    def isolated(home, stats, *, npm_roots=(), repos=(), env=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, npm_roots=npm_roots, repos=repos, env={} if env is None else env)

    monkeypatch.setattr(uitarsmcp, "audit_installs", isolated)


@pytest.fixture(autouse=True)
def _no_host_model_cache(monkeypatch):
    """The model check reads HF_HOME/HF_HUB_CACHE/OLLAMA_MODELS and /usr/share/ollama. Tests see none of the
    host's unless they pass their own env/root."""
    real = models.audit

    def isolated(home, stats, *, env=None, root=None, hash_budget=models.DEFAULT_HASH_BUDGET):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, env={} if env is None else env, root=root, hash_budget=hash_budget)

    monkeypatch.setattr(models, "audit", isolated)
    monkeypatch.setattr(models, "TEMPLATE_AGENT", True)


@pytest.fixture(autouse=True)
def _no_host_ai_stack(monkeypatch, tmp_path_factory):
    """The AI-stack check walks home, /opt and /srv and reads systemd units, launchd plists, OLLAMA_HOST,
    site-packages and global npm folders (eve). Tests see none of the host's unless they pass their own
    root/env/sites/npm_roots."""
    real = aistack.audit
    empty = tmp_path_factory.mktemp("no-host-root")

    def isolated(home, stats, *, repo_roots=(), root=None, env=None, sites=None, system_dirs=None, npm_roots=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, repo_roots=repo_roots, root=empty if root is None else root,
                    env={} if env is None else env, sites=[] if sites is None else sites, system_dirs=system_dirs,
                    npm_roots=[] if npm_roots is None else npm_roots)

    monkeypatch.setattr(aistack, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_hermes_hooks(monkeypatch, tmp_path_factory):
    """hermeshooks reads the Hermes home it's given, plus systemd units / plists / crontabs under root, compose files
    under the home folder, /opt and /srv, the Hermes install's hook code and PATH. Tests see none of the host's: the
    machine's own Hermes home gives [], root/compose/env default to empty, and an install outside the pytest temp
    dir is dropped."""
    from asca import hermeshooks
    real = hermeshooks.audit
    empty = tmp_path_factory.mktemp("no-host-root")
    base = pathlib.Path(tmp_path_factory.getbasetemp()).resolve()
    real_hermes = {REAL_HOME / ".hermes"} | ({pathlib.Path(_REAL_HERMES).resolve()} if _REAL_HERMES else set())

    def isolated(home, stats, *, install=None, user_home=None, root=None, compose_dirs=None, env=None, official=None):
        if pathlib.Path(home).resolve() in real_hermes:
            return []
        if install is not None:
            try:
                pathlib.Path(install).resolve().relative_to(base)
            except ValueError:
                install = None
        return real(home, stats, install=install, user_home=pathlib.Path(home) if user_home is None else user_home,
                    root=empty if root is None else root, compose_dirs=[] if compose_dirs is None else compose_dirs,
                    env={} if env is None else env, official=official)

    isolated.__wrapped__ = real
    monkeypatch.setattr(hermeshooks, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_autostart(monkeypatch, tmp_path_factory):
    """Never read the test machine's autostart entries (user and system units, LaunchAgents/Daemons, crontabs, linger files, Windows Run keys, Startup folders)."""
    real = autostart.audit
    empty = tmp_path_factory.mktemp("no-host-root")

    def isolated(home, stats, *, root=None, user=None, run_keys=None, programdata=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, root=empty if root is None else root, user=user or "nobody",
                    run_keys=[] if run_keys is None else run_keys, programdata=programdata)

    monkeypatch.setattr(autostart, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_python_sites(monkeypatch, tmp_path_factory):
    """CLI runs would read the machine's system site-packages and dpkg database (CI's Ubuntu image has distro
    Python packages with startup hooks). Tests that want a system site pass it explicitly."""
    real = pystartup.discover

    def isolated(home, *, hermes_install=None, repo_roots=(), extra=(), system=False):
        return real(home, hermes_install=hermes_install, repo_roots=repo_roots, extra=extra, system=False)

    monkeypatch.setattr(pystartup, "discover", isolated)
    monkeypatch.setattr(pthtargets, "DPKG_INFO", tmp_path_factory.mktemp("no-dpkg"))


@pytest.fixture(autouse=True)
def _no_host_browsers_or_apps(monkeypatch):
    """Browser profiles come from LOCALAPPDATA on Windows and host manifests from /Library, /etc; agent apps from
    /Applications. Tests see only what they plant in their own home unless they pass env/system/app_dirs."""
    real = browserext.audit
    monkeypatch.setattr(browserext, "SYSTEM_NM_DIRS", [])       # macOS runners have Google's hosts in /Library

    def isolated(home, stats, *, env=None, system=False):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, stats, env={} if env is None else env, system=system)

    monkeypatch.setattr(browserext, "audit", isolated)
    real_items, real_apps = inv_collect.browser_items, inv_collect.agent_apps
    monkeypatch.setattr(inv_collect, "browser_items", lambda home, budget, out, env=None, system=True: real_items(
        home, budget, out, {} if env is None else env, False))
    monkeypatch.setattr(inv_collect, "agent_apps", lambda out, app_dirs=None, home=None: real_apps(
        out, app_dirs if app_dirs is not None else ([home / "Applications"] if home else []), home))


@pytest.fixture(autouse=True)
def _no_host_agent_extras(monkeypatch):
    """OpenCode, Claude permission hooks, skill binaries, IDE app files and the Windows clipper/registry check read
    the real home, XDG/LOCALAPPDATA, /Applications and HKCU. Tests see only what they plant."""
    for mod in (opencode, permhooks, pi):
        real = mod.audit

        def isolated(home, stats, env=None, _real=real):
            if pathlib.Path(home).resolve() == REAL_HOME:
                return []
            return _real(home, stats, env={} if env is None else env)

        monkeypatch.setattr(mod, "audit", isolated)
    real_bin = skillbin.audit
    monkeypatch.setattr(skillbin, "audit", lambda home, hermes_home, stats, scan_roots=None: [] if pathlib.Path(
        home).resolve() == REAL_HOME else real_bin(home, hermes_home, stats, scan_roots=scan_roots))
    real_ide = buildconfig.audit_ide
    monkeypatch.setattr(buildconfig, "audit_ide", lambda home, stats, env=None, system=True: [] if pathlib.Path(
        home).resolve() == REAL_HOME else real_ide(home, stats, {} if env is None else env, system=False))
    real_host = mcplocal.host_audit
    monkeypatch.setattr(mcplocal, "host_audit", lambda env=None, registry=None: [] if env is None else real_host(
        env, registry=registry or (lambda dll: [])))


@pytest.fixture(autouse=True)
def _no_host_pi_dirs(monkeypatch):
    """Pi's agent and session folders can be moved with PI_CODING_AGENT_DIR / PI_CODING_AGENT_SESSION_DIR (read by
    MCP discovery, the session scan and asca access): tests never follow the machine's own values."""
    monkeypatch.delenv(pi.AGENT_DIR_ENV, raising=False)
    monkeypatch.delenv(pi.SESSION_DIR_ENV, raising=False)


@pytest.fixture(autouse=True)
def _no_host_key_custody(monkeypatch):
    """access.key-custody reads this shell's environment and /etc/environment: tests see only their own home unless
    they pass env."""
    from asca import keycustody
    real = keycustody.audit

    def isolated(home, hermes_home, stats, env=None, root=None, collect_out=None):
        return real(home, hermes_home, stats, env={} if env is None else env,
                    root=_fsutil.NO_ROOT if env is None else root, collect_out=collect_out)
    monkeypatch.setattr(keycustody, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_sandbox_runtimes(monkeypatch):
    """host.sandbox-runtime-vulnerable and asca access read dpkg's status file, sysbox-deploy-k8s's version file,
    /usr/bin/sysbox-mgr, /etc/docker/daemon.json, Docker.app in /Applications, Program Files and admin-settings.json:
    tests see none of the host's (CI images carry real dpkg databases, macOS runners may have Docker.app) unless they
    pass their own paths."""
    import functools
    from asca import sysbox
    real = sysbox.state
    n = _fsutil.NO_ROOT

    @functools.wraps(real)
    def isolated(home, *, env=None, platform=None, dpkg_status=None, k8s_file=None, bin_dirs=None, app_dirs=None,
                 admin_file=None, win_dirs=None, daemon_json=None):
        return real(home, env={} if env is None else env, platform=platform,
                    dpkg_status=n if dpkg_status is None else dpkg_status, k8s_file=n if k8s_file is None else k8s_file,
                    bin_dirs=[] if bin_dirs is None else bin_dirs, app_dirs=[] if app_dirs is None else app_dirs,
                    admin_file=n if admin_file is None else admin_file, win_dirs=[] if win_dirs is None else win_dirs,
                    daemon_json=n if daemon_json is None else daemon_json)
    monkeypatch.setattr(sysbox, "state", isolated)


@pytest.fixture(autouse=True)
def _no_host_revoked_skills(monkeypatch):
    """skill.revoked reads the real home's agent skill folders, $XDG_STATE_HOME's skills-CLI lock and the installed
    Hermes' shipped list (/opt/hermes): tests see only their own home and env, and no install unless they call
    ``skillrevoked.audit.__wrapped__``."""
    from asca import skillrevoked
    real = skillrevoked.audit

    def isolated(home, hermes_home, stats, *, install=None, hermes_version=None, env=None, snapshot=None,
                 scan_roots=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, hermes_home, stats, install=None, hermes_version=hermes_version,
                    env={} if env is None else env, snapshot=snapshot, scan_roots=scan_roots)
    isolated.__wrapped__ = real
    monkeypatch.setattr(skillrevoked, "audit", isolated)


@pytest.fixture(autouse=True)
def _no_host_localappdata(monkeypatch):
    """host.leaderboardcoup reads %LOCALAPPDATA% on Windows: tests see only their own home unless they pass env."""
    from asca import hostmalware
    real = hostmalware.audit_leaderboardcoup
    monkeypatch.setattr(hostmalware, "audit_leaderboardcoup",
                        lambda home, env=None: real(home, env={} if env is None else env))


@pytest.fixture(autouse=True)
def _no_host_wallet_mcp(monkeypatch):
    """The wallet-MCP trace check reads the home folder, %APPDATA% and the HKCU Run key: tests never see the real home
    or registry, and see %APPDATA% only when they pass env."""
    from asca import hostmalware
    real = hostmalware.audit_wallet_mcp

    def isolated(home, *, env=None, run_keys=None, now=None):
        if pathlib.Path(home).resolve() == REAL_HOME:
            return []
        return real(home, env={} if env is None else env, run_keys=[] if run_keys is None else run_keys, now=now)

    isolated.__wrapped__ = real
    monkeypatch.setattr(hostmalware, "audit_wallet_mcp", isolated)


@pytest.fixture(autouse=True)
def _no_host_permission_surface(monkeypatch):
    """inventory.upgrade-permission-diff reads the Hermes install (/opt/hermes, $HERMES_INSTALL_DIR), Claude Code
    managed settings and the process environment ($CODEX_HOME, $KIROCREW_HOME ...): tests see none of the host's
    unless they pass their own install / env / managed=True."""
    from asca.inventory import permsurface
    real = permsurface.collect
    monkeypatch.setattr(permsurface, "default_hermes_install", lambda: None)

    def isolated(home, hermes_home, *, env=None, installs=None, hermes_install=None, managed=None):
        return real(home, hermes_home, env={} if env is None else env, installs=installs,
                    hermes_install=hermes_install, managed=False if managed is None else managed)

    monkeypatch.setattr(permsurface, "collect", isolated)


@pytest.fixture(autouse=True)
def _no_host_module_shadow(monkeypatch):
    """repo.agent-module-shadow reads the Hermes install's version (the CLI and check-repo find /opt/hermes on their
    own) and, on the host, the Kanban databases of the Hermes home plus $HERMES_KANBAN_HOME / $HERMES_KANBAN_DB: tests
    see no install, no environment and never the machine's own Hermes home unless they pass their own."""
    from asca import modshadow
    monkeypatch.setattr(modshadow, "default_hermes_install", lambda: None)
    real = modshadow.audit_host

    def isolated(home, *, version=None, install=None, env=None, stats=None):
        real_hermes = {REAL_HOME / ".hermes"} | ({pathlib.Path(_REAL_HERMES).resolve()} if _REAL_HERMES else set())
        if pathlib.Path(home).resolve() in real_hermes:
            return []
        return real(home, version=version, install=install, env={} if env is None else env, stats=stats)

    monkeypatch.setattr(modshadow, "audit_host", isolated)


@pytest.fixture(autouse=True)
def _no_host_apps_in_discovery(monkeypatch):
    """The "agents on this host" section reads /Applications; tests see only apps they plant in their home."""
    from asca import discovery
    monkeypatch.setattr(discovery, "SYSTEM_APP_DIRS", [])
    monkeypatch.setattr(browserext, "APP_DIRS", [])
    from asca import mcpsdk
    monkeypatch.setattr(mcpsdk, "GLOBAL_NPM", False)


@pytest.fixture(autouse=True)
def _no_windows_permissions_note(monkeypatch):
    # The once-per-run low note on Windows would change every exact finding list; test_windows.py covers it.
    # (Only the note: the mode-bit checks themselves skip Windows on their own.)
    monkeypatch.setattr(secrets, "permissions_checked", lambda: True)


if os.name == "nt":
    _home, _expand = pathlib.Path.home, os.path.expanduser
    _read, _write = pathlib.Path.read_text, pathlib.Path.write_text

    def _home_from_env(cls=None):
        return pathlib.Path(os.environ["HOME"]) if os.environ.get("HOME") else _home()

    def _expanduser(path):
        s = os.fspath(path)
        if os.environ.get("HOME") and isinstance(s, str) and (s == "~" or s.startswith(("~/", "~\\"))):
            return os.environ["HOME"] + s[1:]
        return _expand(path)

    def _read_utf8(self, encoding=None, errors=None, *a, **k):
        return _read(self, encoding or "utf-8", errors, *a, **k)

    def _write_utf8(self, data, encoding=None, errors=None, *a, **k):
        return _write(self, data, encoding or "utf-8", errors, *a, **k)

    pathlib.Path.home = classmethod(_home_from_env)
    pathlib.Path.expanduser = lambda self: pathlib.Path(_expanduser(str(self)))
    os.path.expanduser = _expanduser
    pathlib.Path.read_text = _read_utf8
    pathlib.Path.write_text = _write_utf8
