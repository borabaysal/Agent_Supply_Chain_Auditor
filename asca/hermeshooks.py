"""Hermes shell and gateway hooks: risky hook commands, switches that approve every hook, and approved hook scripts
that changed since you approved them (rules ``agent.hermes-hook*``).

Hermes runs two kinds of hooks (hooks guide, ``apps/docs/content/en/user-guide/features/hooks.md``):

* **Shell hooks**, the ``hooks:`` block of ``config.yaml`` (and of each agent's ``profiles/<name>/config.yaml``):
  ``hooks.<event>[].command`` with ``matcher``, ``timeout``, ``fail_closed`` (``failClosed``) and ``async_rewake``.
  Each ``(event, command)`` pair asks once, then the approval is kept in that agent's
  ``shell-hooks-allowlist.json`` (``{"approvals": [{"event", "command", "approved_at", "script_mtime_at_approval",
  "script_hash_at_approval"}]}``, ``agent/shell_hooks/consent.py``). ``hooks_auto_accept: true``,
  ``HERMES_ACCEPT_HOOKS=1`` and ``--accept-hooks`` approve every hook without asking; on a gateway that covers every
  agent it serves, including hooks added later.
* **Gateway hooks**, ``<agent home>/hooks/<name>/`` with ``HOOK.yaml`` + ``handler.py``: the gateway imports every
  such folder in-process, with no prompt, and ``HERMES_SAFE_MODE`` doesn't skip this loader (it does skip shell hooks).

Until NousResearch/hermes-agent PR #160265 (merged 2026-12-28, not in v1.1.2, the newest stable release when this
was written) an approval covered only the command text, so a script rewritten behind an approved command (a plugin
update, a ``git pull``) kept running on the old approval. After it, the approval records the SHA-256 of the file the
command runs and a changed file is skipped (a ``fail_closed`` guard blocks its tool call instead). asca tells the two
apart by the code on disk (``script_hash_at_approval`` in the install's ``agent/shell_hooks``), since canary builds
carry the same version number.

| Rule | When | Severity |
|---|---|---|
| ``agent.hermes-hook`` | a configured shell hook command, graded like ``agent.user-hook`` | high (downloads and runs code), medium (talks to a remote host), info |
| ``agent.hermes-hooks-auto-accept`` | ``hooks_auto_accept: true``, ``HERMES_ACCEPT_HOOKS`` on in a Hermes ``.env``, a systemd/launchd/cron entry or a compose service, or ``--accept-hooks`` on a Hermes launch line (those files and the gateway's ``gateway.pid`` / ``gateway_state.json`` ``argv``) | medium; high when it reaches a gateway |
| ``agent.hermes-hook-changed-since-approval`` | an approved, still configured hook whose file's SHA-256 (or, for older approvals, mtime) no longer matches the approval | on Hermes without the fix: high for a ``fail_closed`` ``pre_tool_call`` guard, medium otherwise; fix status unknown: one step lower; fixed: info |
| ``agent.hermes-gateway-hook`` | a gateway hook folder Hermes would load | info |
| ``agent.hermes-gateway-hook.<rule>`` | asca-skills content rules hit in its ``handler.py`` | the rule's severity |

Nothing is run or imported: configs, allowlists, units and handlers are read as text, scripts are hashed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import aistack, autostart, fsutil, hermes, hookcmd, hookgrade, persona, userhooks, yamlmini
from .model import Finding, Severity

PR = "https://github.com/NousResearch/hermes-agent/pull/160265"
DOCS = "https://hermes-agent.nousresearch.com/docs/user-guide/features/hooks"
ALLOWLIST = "shell-hooks-allowlist.json"
FIX_MARKER = "script_hash_at_approval"
LAST_UNFIXED = (1, 1, 2)            # v1.1.2 (d877855) is behind the PR's merge commit 783c0f4 (GitHub compare API)
_TRUTHY = {"1", "true", "yes", "on"}            # utils/env.py TRUTHY_STRINGS
_RESERVED = {"output_spill", "outbound"}        # non-event sub-sections of `hooks:` (agent/shell_hooks/spec.py)
MAX_HANDLER = 512 * 1024

# Mirror of agent/shell_hooks/consent.py (_command_script_path / _executed_file) after PR #160265: which file an
# approval covers.
_SCRIPT_EXT = (".sh", ".bash", ".zsh", ".fish", ".py", ".pyw", ".rb", ".pl", ".lua", ".js", ".mjs", ".cjs", ".ts")
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_INTERPRETERS = {"python", "pythonw", "py", "pypy", "node", "deno", "bun", "tsx", "ts-node", "ruby", "perl", "lua",
                 "php", "rscript", "osascript", "pwsh", "powershell"}
_LAUNCHERS = {"env", "nohup", "nice", "timeout", "time", "sudo", "uv"}
_LAUNCHER_ARG = re.compile(r"-|\w+=|[\d.]+[smhd]?$|run$")


def _truthy(v) -> bool:
    return v is True or (isinstance(v, str) and v.strip().strip("'\"").lower() in _TRUTHY)


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


# ------------------------------------------------------------------ which file an approval covers
def _expand(tok: str, user_home: Path) -> str:
    return str(user_home) + tok[1:] if tok == "~" or tok.startswith(("~/", "~\\")) else tok


def _split(command: str) -> list[str] | None:
    return hookcmd.split(command)


def _script_guess(command: str, user_home: Path) -> str:
    parts = _split(command)
    if not parts:
        return _expand(command, user_home)
    return _expand(next((p for p in parts if p.lower().endswith(_SCRIPT_EXT)), None)
                   or next((p for p in parts if "/" in p or p.startswith("~")), None) or parts[0], user_home)


def _program(tok: str) -> str:
    base = re.split(r"[\\/]", tok)[-1].lower()
    return (base[:-4] if base.endswith(".exe") else base).rstrip("0123456789.")


def executed_file(command: str, *, user_home: Path, env: dict) -> str:
    """The file whose bytes ``command`` runs (the program, or the script when the program is an interpreter)."""
    guess = _script_guess(command, user_home)
    parts = _split(command)
    if parts is None:
        return guess
    launched = False
    while len(parts) > 1 and _program(parts[0]) in _LAUNCHERS:
        rest, i = parts[1:], 0
        while i < len(rest) and _LAUNCHER_ARG.match(rest[i]):
            i += 1
        parts, launched = rest[i:], True
    if not parts:
        return guess
    name = _program(parts[0])
    if len(parts) > 1 and (name in _SHELLS or name in _INTERPRETERS):
        flags = "c" if name in _SHELLS else "cme"
        args = parts[1:]
        for arg, nxt in zip(args, [*args[1:], ""]):
            if not arg.startswith("-"):
                if os.path.isfile(_expand(arg, user_home)):
                    return _expand(arg, user_home)
            elif (re.fullmatch(rf"-[A-Za-z]*[{flags}]", arg) and not nxt.startswith("-")
                  and not os.path.isfile(_expand(nxt, user_home))):
                break                                     # inline code (-c/-m/-e): the program itself runs
        else:
            return guess                                  # no such script: name the missing one
    tok = parts[0]
    if "/" in tok or os.sep in tok or tok.startswith("~"):
        program = _expand(tok, user_home)
    else:
        found, state = hookcmd.which(tok, env=env, home=user_home)
        program = str(found) if state == "found" and found else tok
    return guess if launched and not os.path.isfile(program) else program


def _mtime_iso(path: str) -> str | None:
    try:
        m = os.path.getmtime(path)
    except OSError:
        return None
    return datetime.fromtimestamp(m, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256(path: str) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def change_since_approval(entry: dict, command: str, *, user_home: Path, env: dict) -> tuple[str | None, str]:
    """(why the file no longer matches the approval or None, the file) — Hermes' own verdict after PR #160265."""
    target = executed_file(command, user_home=user_home, env=env)
    if FIX_MARKER not in entry:
        recorded = _script_guess(command, user_home)
        if os.path.realpath(recorded) != os.path.realpath(target):
            return None, target                           # the recorded mtime is some other file's
        at, now = entry.get("script_mtime_at_approval"), _mtime_iso(target)
        if isinstance(at, str) and now is not None and now != at:
            return f"modified since approval (mtime {at} at approval, now {now})", target
        return None, target
    pinned, cur = entry.get(FIX_MARKER), _sha256(target)
    if cur == pinned:
        return None, target
    if cur is None:
        return "unreadable or missing since approval", target
    was = f"sha256 {str(pinned)[:12]}…" if isinstance(pinned, str) else "an unreadable file"
    return f"content changed since approval ({was} at approval, now sha256 {cur[:12]}…)", target


# ------------------------------------------------------------------ install: does it have the fix?
def fix_status(install: Path | None) -> tuple[str, str]:
    """("fixed" | "unfixed" | "unknown", how asca knows)."""
    if install:
        for rel in ("agent/shell_hooks/consent.py", "agent/shell_hooks.py"):
            p = Path(install) / rel
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if FIX_MARKER in text:
                return "fixed", f"{p} records `{FIX_MARKER}`"
            return "unfixed", f"{p} has no `{FIX_MARKER}` (approvals cover only the command text)"
    version, _where = hermes.detect_hermes_version(Path(install)) if install else (None, "")
    v = hermes._parse_version(version) if version else None
    if v and v <= LAST_UNFIXED:
        return "unfixed", f"Hermes {version} (the fix came after v1.1.2)"
    return "unknown", (f"Hermes {version}, whose hook code asca couldn't read" if version else
                       "asca couldn't find the Hermes install")


# ------------------------------------------------------------------ homes, configs, gateway
def homes(home: Path) -> list[tuple[str, Path]]:
    """[(agent name, folder)]: the Hermes home ("default") and each profiles/<name>/."""
    out = [("default", Path(home))]
    try:
        out += [(p.name, p) for p in sorted((Path(home) / "profiles").iterdir()) if p.is_dir() and not p.is_symlink()]
    except OSError:
        pass
    return out


def _label(name: str) -> str:
    return "Hermes" if name == "default" else f"Hermes profile `{name}`"


def _load_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def gateway_info(home: Path) -> dict[str, dict]:
    """{agent name: {"why": text, "argv": [(file, argv)]}} for agents a Hermes gateway runs for, from its own state
    files (``gateway.pid`` is removed on a clean stop; ``gateway_state.json`` says ``running``/``stopped`` and which
    profiles it serves)."""
    out: dict[str, dict] = {}
    for name, d in homes(home):
        argvs, why = [], []
        for fname in ("gateway.pid", "gateway_state.json"):
            doc = _load_json(d / fname)
            if not isinstance(doc, dict) or doc.get("kind") != "hermes-gateway":
                continue
            state = doc.get("gateway_state")
            why.append(f"`{fname}`" + (f" says `{state}`" if isinstance(state, str) and state else ""))
            if isinstance(doc.get("argv"), list):
                argvs.append((d / fname, [str(a) for a in doc["argv"]]))
            if name == "default" and isinstance(doc.get("served_profiles"), list):
                for p in doc["served_profiles"]:
                    if isinstance(p, str) and p and p != "default":
                        out.setdefault(p, {"why": f"the default gateway serves it (`{fname}`)", "argv": []})
        if why:
            out[name] = {"why": "a Hermes gateway runs here (" + ", ".join(why) + ")", "argv": argvs}
    return out


def _config(d: Path, name: str, errors: list[Finding]):
    cfg = d / "config.yaml"
    if not fsutil.is_file(cfg):
        return None
    try:
        doc = yamlmini.load(cfg.read_text(encoding="utf-8-sig"))
    except (OSError, yamlmini.YamlError, ValueError) as exc:
        if name != "default":                 # the main config.yaml's parse error is reported by hermes.audit
            errors.append(Finding(
                rule="scanner.parse-error", category="scanner", severity=Severity.HIGH,
                title=f"{_label(name)} config.yaml could not be parsed", location=str(cfg), subject="hooks",
                detail=f"{type(exc).__name__}: {exc}"[:200] + ". Its hooks and hook switches weren't checked "
                                                              "(fail closed).",
                remediation="Fix the YAML so it can be audited."))
        return None
    return doc if isinstance(doc, dict) else {}


def configured_hooks(doc) -> list[dict]:
    """[{event, index, command, fail_closed, async_rewake, matcher}] as agent/shell_hooks/spec.py reads them."""
    out = []
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if not isinstance(hooks, dict):
        return out
    for event, entries in hooks.items():
        if event in _RESERVED or not isinstance(entries, list):
            continue
        for i, raw in enumerate(entries):
            if not isinstance(raw, dict) or not isinstance(raw.get("command"), str) or not raw["command"].strip():
                continue
            rewake = raw.get("async_rewake", raw.get("asyncRewake", False)) is True
            fc = raw.get("fail_closed", raw.get("failClosed", False)) is True and event == "pre_tool_call" \
                and not rewake
            out.append({"event": str(event), "index": i, "command": raw["command"].strip(), "fail_closed": fc,
                        "async_rewake": rewake, "matcher": raw.get("matcher") if isinstance(raw.get("matcher"), str)
                        else None})
    return out


# ------------------------------------------------------------------ findings
def _hook_findings(name: str, cfg: Path, hooks: list[dict]) -> list[Finding]:
    out = []
    for h in hooks:
        sev, why = hookgrade.grade(h["command"])
        cmd = userhooks.mask(h["command"])
        loc = f"hooks.{h['event']}[{h['index']}]"
        mode = (" It's a `fail_closed` guard: if it fails, the tool call is blocked." if h["fail_closed"] else "") + \
               (" It runs in the background and can start a new turn (`async_rewake`)." if h["async_rewake"] else "")
        out.append(Finding(
            rule="agent.hermes-hook", category="agent-config", severity=sev,
            title=f"{_label(name)} {h['event']} hook " + {Severity.HIGH: "downloads or runs remote code",
                                                        Severity.MEDIUM: "talks to the network"}
            .get(sev, "runs a command"),
            location=f"{cfg}#{loc}", subject=f"{loc}:{_h(h['command'])[:12]}",
            detail=f"`{cmd[:160]}`{'…' if len(cmd) > 160 else ''}. Shell hooks run with your permissions on every "
                   f"`{h['event']}` event, in the CLI and in the gateway.{mode}"
                   + {Severity.HIGH: f" It {why}: a hook that downloads and runs code is how SOMBERMEME was "
                                     f"delivered (GTIG, Nov 2026).",
                      Severity.MEDIUM: f" It {why}. Fine for a notification you set up; check where the data goes."}
                   .get(sev, " Listed so you know it exists; hooks you wrote yourself are normal."),
            remediation=("If you didn't add it, remove it from `hooks:` and revoke it (`hermes "
                         + (f"-p {name} " if name != "default" else "") + "hooks revoke "
                         + fsutil.shq(h["command"]) + "`), then treat the machine as compromised: check what it "
                         "downloaded and rotate the credentials the agent can reach. If you did add it, accept it in "
                         "the baseline; a changed command is reported again." if sev >= Severity.MEDIUM else
                         "Nothing to do if you added it. A changed command is reported again.")))
    return out


def _accept_finding(name: str, where: str, what: str, gw: dict | None, fix: str, subject: str) -> Finding:
    on_gw = gw is not None
    return Finding(
        rule="agent.hermes-hooks-auto-accept", category="agent-config",
        severity=Severity.HIGH if on_gw else Severity.MEDIUM,
        title=f"{_label(name)} approves every shell hook without asking ({what})"
              + (" on a gateway" if on_gw else ""),
        location=where, subject=subject,
        detail=(f"{what} turns off the first-use prompt, so any hook that appears in `hooks:` (a plugin, a dotfiles "
                f"sync, a process that can edit config.yaml) runs with your permissions without you seeing it, and a "
                f"hook whose script changed is re-approved automatically."
                + (f" {gw['why'][0].upper() + gw['why'][1:]}: a gateway with this switch approves the hooks of every "
                   f"agent it serves, including hooks added after it started." if on_gw else "")
                + f" ({DOCS}, \"Consent model\")"),
        remediation=fix + " Then approve the hooks you want once at a `hermes chat` prompt (the approval is saved).")


def _env_true(text: str) -> bool:
    for line in text.splitlines():
        if line.lstrip().startswith(("#", ";")):
            continue
        for m in re.finditer(r"""\bHERMES_ACCEPT_HOOKS\s*=\s*["']?([^\s"';]*)""", line):
            if _truthy(m.group(1)):
                return True
    return False


def _is_hermes(words: list[str], text: str) -> bool:
    return any(re.split(r"[\\/]", w)[-1].lower() in ("hermes", "hermes.exe") for w in words) or \
        bool(re.search(r"hermes_cli|hermes-agent", text))


def _gateway_words(words: list[str]) -> bool:
    return "gateway" in words


def _launch_findings(home: Path, gw: dict, *, user_home: Path, root: Path, compose_dirs, stats: dict) -> list[Finding]:
    out: list[Finding] = []
    # the gateway's own record of how it was started
    for name, info in sorted(gw.items()):
        for f, argv in info["argv"][:1]:
            if "--accept-hooks" in argv:
                out.append(_accept_finding(
                    name, str(f), "the running gateway was started with `--accept-hooks`", info,
                    "Restart the gateway without it: stop it, remove `--accept-hooks` from whatever starts it "
                    "(service unit, compose `command:`, script), and start it again.", "argv:--accept-hooks"))
    # systemd units, launchd plists, cron (autostart's discovery)
    try:
        ents = autostart.entries(user_home, root=root, run_keys=[])
    except OSError:
        ents = []
    seen = set()
    for e in ents:
        words = list(e.argv) or (hookcmd.split(e.shell) or e.shell.split())
        text = " ".join(words) + "\n" + e.extra + "\n" + e.shell
        flag = "--accept-hooks" in words and _is_hermes(words, text)
        env_on = _env_true(e.extra) or _env_true(e.shell)
        if not (flag or env_on) or (e.location, flag, env_on) in seen:
            continue
        seen.add((e.location, flag, env_on))
        g = {"why": f"this {e.kind} starts `hermes gateway`"} if _gateway_words(words) else None
        what = "`--accept-hooks` on its launch line" if flag else "`HERMES_ACCEPT_HOOKS` on in its environment"
        fix = (f"Remove it: `sed -i.bak 's/ --accept-hooks//' {fsutil.shq(e.location)}`, then "
               f"`systemctl{' --user' if e.scope == 'user' else ''} daemon-reload` and restart the service."
               if flag and not env_on and "systemd" in e.kind else
               f"Remove `HERMES_ACCEPT_HOOKS` / `--accept-hooks` from {e.location}, then reload and restart it.")
        out.append(_accept_finding("default", e.location, f"{what} in {e.kind} `{e.name}`", g, fix,
                                   f"{e.name}:{'flag' if flag else 'env'}"))
    # compose services (aistack's discovery)
    if compose_dirs:
        files, _ran_out = aistack.find_files(compose_dirs, {})
        for f in files:
            if not aistack._COMPOSE.match(f.name):
                continue
            try:
                text = f.read_text(encoding="utf-8-sig", errors="replace")
                if "HERMES_ACCEPT_HOOKS" not in text and "--accept-hooks" not in text:
                    continue
                doc = yamlmini.load(text)
            except (OSError, yamlmini.YamlError, ValueError):
                continue
            denv = {}
            if fsutil.is_file(f.parent / ".env"):
                try:
                    denv = aistack.read_env((f.parent / ".env").read_text(encoding="utf-8-sig", errors="replace"))
                except OSError:
                    pass
            services = doc.get("services") if isinstance(doc, dict) else None
            for svc, spec in (services.items() if isinstance(services, dict) else []):
                if not isinstance(spec, dict):
                    continue
                words = []
                for k in ("entrypoint", "command"):
                    v = spec.get(k)
                    words += [str(x) for x in v] if isinstance(v, list) else (hookcmd.split(str(v)) or []) if v else []
                envv = spec.get("environment")
                pairs = {}
                if isinstance(envv, dict):
                    pairs = {str(k): "" if v is None else str(v) for k, v in envv.items()}
                elif isinstance(envv, list):
                    pairs = dict(str(x).split("=", 1) if "=" in str(x) else (str(x), denv.get(str(x), ""))
                                 for x in envv)
                raw = pairs.get("HERMES_ACCEPT_HOOKS")
                env_on = raw is not None and _truthy(aistack.interpolate(raw, denv))
                image = str(spec.get("image") or "")
                flag = "--accept-hooks" in words and ("hermes" in image.lower() or _is_hermes(words, " ".join(words)))
                if not (flag or env_on):
                    continue
                g = {"why": f"compose service `{svc}` runs the gateway"} if _gateway_words(words) else None
                what = "`--accept-hooks` in its `command:`" if flag else "`HERMES_ACCEPT_HOOKS` on in its `environment:`"
                out.append(_accept_finding(
                    "default", f"{f}#services.{svc}", f"{what} (compose service `{svc}`)", g,
                    f"Remove it from service `{svc}` in {f}, then `docker compose up -d` to recreate the container.",
                    f"{svc}:{'flag' if flag else 'env'}"))
    return out


def _changed_findings(name: str, d: Path, hooks: list[dict], status: tuple[str, str], *, user_home: Path,
                      env: dict) -> list[Finding]:
    al = d / ALLOWLIST
    if not fsutil.is_file(al):
        return []
    doc = _load_json(al)
    if not isinstance(doc, dict) or not isinstance(doc.get("approvals"), list):
        return [Finding(
            rule="scanner.parse-error", category="scanner", severity=Severity.MEDIUM,
            title=f"{_label(name)} shell-hooks-allowlist.json is unreadable", location=str(al), subject="approvals",
            detail="It isn't JSON with an `approvals` list. Hermes then treats no hook as approved (but keeps "
                   "`fail_closed` guards it already runs); asca couldn't compare approved scripts (fail closed).",
            remediation=f"Check the file (`python3 -m json.tool {fsutil.shq(al)}`), or move it aside and approve "
                        f"your hooks again.")]
    conf = {(h["event"], h["command"]): h for h in hooks}
    state, how = status
    out = []
    for e in doc["approvals"]:
        if not (isinstance(e, dict) and isinstance(e.get("event"), str) and isinstance(e.get("command"), str)):
            continue
        h = conf.get((e["event"], e["command"]))
        if h is None:                                     # approved but no longer configured: nothing runs
            continue
        why, target = change_since_approval(e, e["command"], user_home=user_home, env=env)
        if why is None:
            continue
        guard = h["fail_closed"]
        sev = {"fixed": Severity.INFO, "unfixed": Severity.HIGH if guard else Severity.MEDIUM,
               "unknown": Severity.MEDIUM if guard else Severity.LOW}[state]
        kind = "`fail_closed` pre_tool_call guard" if guard else f"{e['event']} hook"
        effect = {"fixed": "This Hermes has the fix (PR #160265): it skips the changed file until you approve it "
                           "again (a `fail_closed` guard blocks its tool calls), so the new code doesn't run. ",
                  "unfixed": "This Hermes doesn't have the fix (PR #160265), so the new code runs on the old "
                             "approval" + (": a rewritten guard decides which tool calls are allowed. " if guard
                                           else ". "),
                  "unknown": "asca couldn't tell whether this Hermes has the fix (PR #160265); without it the new "
                             "code runs on the old approval. "}[state]
        revoke = "hermes " + (f"-p {name} " if name != "default" else "") + "hooks revoke " + fsutil.shq(e["command"])
        # Built outside the f-string: a string literal split across lines inside a replacement field is
        # only valid on Python 3.12+ (PEP 701), and asca supports 3.10.
        approved = e.get("approved_at") or "(date not recorded)"
        out.append(Finding(
            rule="agent.hermes-hook-changed-since-approval", category="integrity", severity=sev,
            title=f"{_label(name)} {kind} changed since you approved it",
            location=str(target), subject=f"{e['event']}:{_h(e['command'])[:12]}",
            detail=(f"`{userhooks.mask(e['command'])[:160]}` was approved {approved}"
                    f" in {al}; the file it runs no longer matches: {why}. {effect}({how}; {PR})"),
            remediation=(f"Check what changed in {target} (your edit, a plugin or dotfiles update, a `git pull`?). "
                         f"If you don't recognise it, restore the file and treat the machine as compromised. If the "
                         f"change is yours, approve it again: `{revoke}`, then approve it at a `hermes chat` prompt."
                         + ("" if state == "fixed" else
                            " Update Hermes to a build with PR #160265 (no stable release had it as of v1.1.2; "
                            "canary builds from 2026-12-28 on do), so a changed hook asks again instead of running."))))
    return out


def _gateway_hook_findings(name: str, d: Path, official, gw: dict | None) -> list[Finding]:
    out = []
    root = d / "hooks"
    try:
        dirs = sorted(p for p in root.iterdir() if p.is_dir())
    except OSError:
        return out
    for hd in dirs:
        manifest, handler = hd / "HOOK.yaml", hd / "handler.py"
        if not (fsutil.is_file(manifest) and fsutil.is_file(handler)):
            continue                                       # Hermes skips folders missing either file
        events = None
        try:
            m = yamlmini.load(manifest.read_text(encoding="utf-8-sig"))
            if isinstance(m, dict):
                events = m.get("events")
                if not (isinstance(events, list) and events):
                    continue                               # an empty `events` list is skipped too
        except (OSError, yamlmini.YamlError, ValueError):
            pass                                           # can't tell: count it (fail closed)
        ev = ", ".join(str(x) for x in events[:6]) if isinstance(events, list) else "unknown events"
        out.append(Finding(
            rule="agent.hermes-gateway-hook", category="agent-config", severity=Severity.INFO,
            title=f"{_label(name)} gateway hook `{hd.name}` loads with no prompt",
            location=str(handler), subject=f"{hd.name}:{_sha(handler)}",
            detail=(f"Events: {ev}. The gateway imports `handler.py` in-process at start-up, with the gateway's "
                    f"credentials and tools; there's no approval step and `HERMES_SAFE_MODE` doesn't skip it. "
                    + ((gw["why"][0].upper() + gw["why"][1:] + ". ") if gw else "")
                    + "Listed so you know it exists; a changed file gets a new fingerprint."),
            remediation=("Nothing to do if you put it there. If you didn't, move it out of `hooks/`: "
                         f"`mkdir -p {fsutil.shq(d / 'hooks.disabled')} && mv {fsutil.shq(hd)} "
                         f"{fsutil.shq(d / 'hooks.disabled')}/`, then restart the gateway and rotate the keys it "
                         "could reach.")))
        if official is None:
            continue
        from .skillscan import scan as skillscan
        try:
            if handler.stat().st_size > MAX_HANDLER:
                continue
        except OSError:
            continue
        for hit in skillscan.scan_file(handler, official):
            sev, note = hit.severity, ""
            if hit.rule == "exfil.paste-chat" and sev > Severity.LOW:   # the guide's own examples post to chats
                sev, note = Severity.LOW, (" Lowered one step: posting alerts to a chat is what the hooks guide's "
                                           "own examples do.")
            out.append(Finding(
                rule=f"agent.hermes-gateway-hook.{hit.rule}", category="agent-config", severity=sev,
                title=f"{hit.title}: {_label(name)} gateway hook `{hd.name}`", location=f"{handler}:{hit.line}",
                subject=f"{hd.name}:{hit.rule}:{hit.text[:60]}",
                detail=f"line {hit.line}: `{hit.text}`. {hit.explain} The gateway runs this file in-process with no "
                       f"prompt.{note}",
                remediation="Read the handler. If you didn't write it, move the hook folder out of `hooks/`, restart "
                            "the gateway and rotate the keys the gateway can reach."))
    return out


def _sha(p: Path) -> str:
    return (_sha256(str(p)) or "unreadable")[:12]


def audit(home: Path, stats: dict, *, install: Path | None = None, user_home: Path | None = None,
          root: Path = Path("/"), compose_dirs: list[tuple[Path, int]] | None = None, env: dict | None = None,
          official=None) -> list[Finding]:
    home = Path(home)
    user_home = Path(user_home) if user_home is not None else Path.home()
    env = dict(os.environ) if env is None else env
    if compose_dirs is None:
        compose_dirs = [(user_home, 4)] + ([(root / d.lstrip("/"), 3) for d in aistack.SYSTEM_DIRS]
                                          if os.name == "posix" and not fsutil.HOME_ONLY else [])
    if official is None:
        from .skillscan import official as _official
        official = _official.load(hermes_home=home)
    out: list[Finding] = []
    gw = gateway_info(home)
    status = fix_status(install)
    stats["hermes_hook_fix"] = status[0]
    n_hooks = n_gw = 0
    for name, d in homes(home):
        doc = _config(d, name, out)
        hooks = configured_hooks(doc) if doc is not None else []
        n_hooks += len(hooks)
        cfg = d / "config.yaml"
        out += _hook_findings(name, cfg, hooks)
        if isinstance(doc, dict) and _truthy(doc.get("hooks_auto_accept")):
            out.append(_accept_finding(
                name, f"{cfg}#hooks_auto_accept", "`hooks_auto_accept: true`", gw.get(name),
                f"Turn it off: `sed -i.bak -E 's/^hooks_auto_accept:.*/hooks_auto_accept: false/' {fsutil.shq(cfg)}`.",
                "hooks_auto_accept"))
        envf = d / ".env"
        if fsutil.is_file(envf) and _truthy(persona._env_pairs(envf).get("HERMES_ACCEPT_HOOKS")):
            out.append(_accept_finding(
                name, str(envf), "`HERMES_ACCEPT_HOOKS` on in its .env", gw.get(name),
                "Remove the line: `sed -i.bak -E '/^[[:space:]]*(export[[:space:]]+)?HERMES_ACCEPT_HOOKS=/d' "
                f"{fsutil.shq(envf)}`, then restart Hermes and the gateway.", "HERMES_ACCEPT_HOOKS"))
        out += _changed_findings(name, d, hooks, status, user_home=user_home, env=env)
        g = _gateway_hook_findings(name, d, official, gw.get(name))
        n_gw += sum(1 for f in g if f.rule == "agent.hermes-gateway-hook")
        out += g
    out += _launch_findings(home, gw, user_home=user_home, root=root, compose_dirs=compose_dirs, stats=stats)
    stats["hermes_shell_hooks"] = n_hooks
    stats["hermes_gateway_hooks"] = n_gw
    return out
