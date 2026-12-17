"""Hermes plugins whose dashboard manifest claims another plugin's name (GHSA-rfch-f32v-386j).

Hermes' dashboard (``hermes serve`` / ``hermes dashboard``) imports a user plugin's backend file
(``dashboard/manifest.json`` ``"api"``, usually ``plugin_api.py``) only when the plugin is in ``plugins.enabled``
(GHSA-mcfc-hp25-cjv7). Up to 0.23.3 that gate checked the ``name`` the plugin declares about itself in its own
``dashboard/manifest.json`` (``web_server_dashboard.py`` ``_discover_dashboard_plugins`` /
``_plugin_api_mount_skip_reason``). A plugin installed with ``--no-enable`` whose manifest says
``"name": "<an enabled plugin>"`` therefore runs its Python at every dashboard start, while ``hermes plugins list``
keeps showing it as not enabled. An update can add that manifest later, and ``plugins.auto_apply: true`` applies the
update with no prompt. 0.23.4 identifies the plugin by its directory and ``plugin.yaml`` name and refuses a manifest
name that another installed plugin answers to.

Read as text/JSON only; nothing is imported or run.

| Finding | Severity |
|---|---|
| ``plugin.manifest-name-spoof``: Hermes <= 0.23.3, plugin not enabled, its manifest name is in ``plugins.enabled`` and it has a backend file | critical |
| the same without a backend file yet (the next update can add it), or with the Hermes version unknown | high |
| manifest name belongs to another installed or bundled plugin that isn't in ``plugins.enabled`` (<= 0.23.3 / version unknown) | medium |
| manifest name belongs to another installed or bundled plugin on >= 0.23.4 (Hermes refuses to register it) | low |
| the dashboard name just differs from the plugin's own names | info |
| ``plugin.auto-apply-unenabled``: ``plugins.auto_apply: true`` on <= 0.23.3 with plugins installed but not enabled | medium (low when the version is unknown) |
"""
from __future__ import annotations

import json
from pathlib import Path

from . import yamlmini
from .model import Finding, Severity

GHSA = "GHSA-rfch-f32v-386j"
CVE = "CVE-2026-153028"
URL = "https://github.com/NousResearch/hermes-agent/security/advisories/GHSA-rfch-f32v-386j"
FIXED = (0, 23, 4)
MAX_PLUGINS = 2000
_MARKERS = ("plugin.yaml", "plugin.yml", "plugin.json", "dashboard/manifest.json")
_TRUE = {"1", "true", "yes", "on"}

# Every name a bundled Hermes plugin answers to (loader key, its leaf, plugin.yaml `name:`, dashboard manifest name):
# read from the /opt/hermes install (1.0.4, plugins/ scanned the way hermes_cli/web_server_dashboard.py
# `_installed_plugin_dirs` and pm/plugins_state.py `plugin_spellings` do), plus the keys that only v0.23.3's tree has
# (google_meet, teams_pipeline, memory/*, platforms/{dingtalk,feishu,qqbot,wecom,weixin}, model-providers/{gemini,solstice}).
# The installed copy's own plugins/ folder is scanned too when asca finds it.
BUNDLED_NAMES = frozenset("""
    a2a a2a-platform actual actual-provider ai-gateway ai-gateway-provider alibaba alibaba-coding-plan
    alibaba-coding-plan-provider alibaba-provider anthropic anthropic-provider arcee arcee-provider
    azure-foundry azure-foundry-provider basic bedrock bedrock-provider bluebubbles bluebubbles-platform
    brave_free browser-browser-use browser-browserbase browser-firecrawl browser/browser_use
    browser/browserbase browser/firecrawl browser_use browserbase buzz buzz-platform byterover chronos
    commandcode commandcode-provider computer_use/cua config_backends/remote cron_providers/chronos cua
    custom custom-provider dashboard_auth/basic dashboard_auth/drain dashboard_auth/nous
    dashboard_auth/self_hosted dashboard_auth/session_token ddgs deepinfra deepinfra-provider deepseek
    deepseek-provider default delegation/default dingtalk discord discord-platform disk-cleanup drain email
    email-platform exa fal feishu firecrawl fireworks fireworks-provider gemini gmi gmi-provider google_chat
    google_chat-platform google_meet hermes-achievements huggingface huggingface-provider
    image_gen/deepinfra image_gen/fal image_gen/krea image_gen/meta-ai image_gen/openai
    image_gen/openai-codex image_gen/openrouter image_gen/xai irc irc-platform kanban keenable kilocode
    kilocode-provider kimi-coding kimi-coding-provider krea line line-platform lmstudio lmstudio-provider
    matrix matrix-platform mattermost mattermost-platform memory/byterover memory/retaindb meta-ai
    meta-ai-image-gen meta-ai-provider minimax minimax-provider model-providers/actual
    model-providers/ai-gateway model-providers/alibaba model-providers/alibaba-coding-plan
    model-providers/anthropic model-providers/arcee model-providers/azure-foundry model-providers/bedrock
    model-providers/commandcode model-providers/custom model-providers/deepinfra model-providers/deepseek
    model-providers/fireworks model-providers/gemini model-providers/gmi model-providers/huggingface
    model-providers/kilocode model-providers/kimi-coding model-providers/lmstudio model-providers/meta-ai
    model-providers/minimax model-providers/nebius-token-factory model-providers/nous model-providers/novita
    model-providers/nvidia model-providers/ollama-cloud model-providers/openai-codex
    model-providers/opencode-zen model-providers/openrouter model-providers/qwen-oauth
    model-providers/router model-providers/solstice model-providers/stepfun model-providers/tencent-tokenhub
    model-providers/upstage model-providers/vertex model-providers/xai model-providers/xiaomi
    model-providers/zai nebius-token-factory nebius-token-factory-provider nous nous-provider novita
    novita-provider ntfy ntfy-platform nvidia nvidia-provider ollama-cloud ollama-cloud-provider openai
    openai-codex openai-codex-provider openai_native opencode-zen opencode-zen-provider openrouter
    openrouter-provider parallel perplexity photon photon-platform platforms/a2a platforms/bluebubbles
    platforms/buzz platforms/dingtalk platforms/discord platforms/email platforms/feishu
    platforms/google_chat platforms/irc platforms/line platforms/matrix platforms/mattermost platforms/ntfy
    platforms/photon platforms/qqbot platforms/raft platforms/signal platforms/simplex platforms/slack
    platforms/sms platforms/teams platforms/telegram platforms/wecom platforms/weixin platforms/whatsapp
    platforms/whatsapp_cloud qqbot qwen-oauth qwen-oauth-provider raft raft-platform remote retaindb router
    router-provider searxng security-guidance self-hosted self_hosted session-token session_token signal
    signal-platform simplex simplex-platform slack slack-platform sms sms-platform solstice stepfun
    stepfun-provider tavily teams teams-platform teams_pipeline telegram telegram-platform tencent-tokenhub
    tencent-tokenhub-provider upstage upstage-provider vertex vertex-provider video_gen/deepinfra
    video_gen/fal video_gen/openrouter video_gen/xai web-brave-free web-ddgs web-exa web-firecrawl
    web-keenable web-openai-native web-parallel web-perplexity web-searxng web-tavily web-xai web/brave_free
    web/ddgs web/exa web/firecrawl web/keenable web/openai_native web/parallel web/perplexity web/searxng
    web/tavily web/xai wecom weixin whatsapp whatsapp-platform whatsapp_cloud whatsapp_cloud-platform xai
    xai-provider xiaomi xiaomi-provider zai zai-provider
""".split())


def _skipped(name: str) -> bool:
    return name.startswith(".") or (name.startswith("__") and name.endswith("__"))


def _is_plugin(d: Path) -> bool:
    try:
        return any((d / m).exists() for m in _MARKERS)
    except OSError:
        return False


def _children(root: Path) -> list[Path]:
    try:
        return sorted((p for p in root.iterdir() if p.is_dir() and not _skipped(p.name)),
                      key=lambda p: (p.name.lower(), p.name))
    except OSError:
        return []


def installed(root: Path) -> list[tuple[Path, str]]:
    """``(dir, key)`` of each plugin under one plugins root, keyed like the Hermes loader: flat ``<name>``, or
    ``<category>/<name>`` one level into a folder without a manifest."""
    out: list[tuple[Path, str]] = []
    for child in _children(root):
        if _is_plugin(child):
            out.append((child, child.name))
        else:
            out.extend((sub, f"{child.name}/{sub.name}") for sub in _children(child) if _is_plugin(sub))
        if len(out) >= MAX_PLUGINS:
            break
    return out


def _yaml_name(d: Path) -> str | None:
    for fn in ("plugin.yaml", "plugin.yml"):
        p = d / fn
        try:
            text = p.read_text(encoding="utf-8-sig")
        except FileNotFoundError:
            continue
        except OSError:
            return None
        try:
            doc = yamlmini.load(text)
        except (yamlmini.YamlError, RecursionError):
            return None
        name = doc.get("name") if isinstance(doc, dict) else None
        return name.strip() if isinstance(name, str) and name.strip() else None
    return None


def spellings(d: Path, key: str) -> set[str]:
    """Every name ``plugins.enabled`` may use for the plugin (pm/plugins_state.py ``plugin_spellings``)."""
    names = {d.name, key, key.rsplit("/", 1)[-1]}
    y = _yaml_name(d)
    if y:
        names.add(y)
    return names


def _manifest(d: Path) -> dict | None:
    try:
        data = json.loads((d / "dashboard" / "manifest.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def bundled_names(bundled_root: Path | None) -> set[str]:
    names: set[str] = set(BUNDLED_NAMES)
    if bundled_root is not None and bundled_root.is_dir():
        for d, key in installed(bundled_root):
            names |= spellings(d, key)
            m = _manifest(d)
            if m is not None and isinstance(m.get("name", d.name), str):
                names.add(m.get("name", d.name))
    return names


def _api_file(d: Path, data: dict) -> Path | None:
    """The backend file Hermes would import (``_safe_plugin_api_relpath``: relative, inside ``dashboard/``)."""
    api = data.get("api")
    if not isinstance(api, str) or not api.strip() or Path(api).is_absolute():
        return None
    dash = d / "dashboard"
    try:
        p = (dash / api).resolve()
        p.relative_to(dash.resolve())
    except (OSError, RuntimeError, ValueError):
        return None
    return p if p.is_file() else None


def _config(home: Path) -> tuple[set, set, bool] | None:
    """(plugins.enabled, plugins.disabled, plugins.auto_apply explicitly true); None when unreadable."""
    cfg = home / "config.yaml"
    try:
        text = cfg.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return set(), set(), False
    except OSError:
        return None
    try:
        doc = yamlmini.load(text)
    except (yamlmini.YamlError, RecursionError):
        return None
    plugins = doc.get("plugins") if isinstance(doc, dict) else None
    plugins = plugins if isinstance(plugins, dict) else {}

    def names(key):
        v = plugins.get(key)
        return {str(x) for x in v if isinstance(x, (str, int))} if isinstance(v, list) else set()
    auto = plugins.get("auto_apply")
    auto_on = auto is True or (isinstance(auto, str) and auto.strip().lower() in _TRUE) or auto == 1
    return names("enabled"), names("disabled"), auto_on


def _affected(version: str | None) -> bool | None:
    from .hermes import _parse_version
    v = _parse_version(version) if version else None
    return None if v is None else v < FIXED


def homes(home: Path) -> list[tuple[Path, str]]:
    """The Hermes home and each ``profiles/<name>`` home (own config.yaml; plugins in its own folder and the root's)."""
    out = [(home, "")]
    out += [(p, p.name) for p in _children(home / "profiles")]
    return out


def audit(home: Path, stats: dict, *, install: Path | None = None) -> list[Finding]:
    from .hermes import detect_hermes_version
    version, _where = detect_hermes_version(install)
    affected = _affected(version)
    vtext = f"Hermes {version}" if version else "the Hermes version (not found)"
    bundled = bundled_names(install / "plugins" if install else None)
    best: dict[str, Finding] = {}
    seen_manifests: set[str] = set()
    extra: list[Finding] = []
    for h, profile in homes(home):
        cfg = _config(h)
        if cfg is None:
            continue                      # hermes.audit_mcp_config already reports an unreadable root config
        enabled, disabled, auto_on = cfg
        roots = [h / "plugins"] + ([home / "plugins"] if profile else [])
        if profile and not (h / "config.yaml").is_file() and not (h / "plugins").is_dir():
            continue
        plugs: list[tuple[Path, str]] = []
        for r in roots:
            plugs += installed(r)
        owners: dict[str, set[Path]] = {}
        own: dict[Path, set[str]] = {}
        for d, key in plugs:
            own[d] = spellings(d, key)
            for n in own[d]:
                owners.setdefault(n, set()).add(d)
        cfg_label = str(h / "config.yaml")
        for d, key in plugs:
            if "/" in key:
                continue                  # the dashboard scans <root>/*/dashboard/manifest.json only
            data = _manifest(d)
            if data is None:
                continue
            seen_manifests.add(str(d))
            mname = data.get("name", d.name)
            if not isinstance(mname, str) or not mname or mname in own[d]:
                continue
            f = _grade(d, mname, own[d], owners.get(mname, set()) - {d}, mname in bundled, enabled, disabled,
                       _api_file(d, data), affected, vtext, cfg_label)
            k = str(d)
            if k not in best or f.severity > best[k].severity:
                best[k] = f
        if auto_on and affected is not False:
            off = sorted({key for d, key in plugs if not (own[d] & enabled)}, key=lambda s: (s.lower(), s))
            if off:
                extra.append(Finding(
                    rule="plugin.auto-apply-unenabled", category="integrity",
                    severity=Severity.MEDIUM if affected else Severity.LOW,
                    title=f"Hermes applies plugin updates unattended, including {len(off)} plugin(s) you didn't enable",
                    location=f"{cfg_label}#plugins.auto_apply", subject=f"{h}:auto_apply",
                    detail=(f"`plugins.auto_apply: true` and {vtext}. Not enabled: {', '.join(off[:6])}"
                            + (" …" if len(off) > 6 else "") + f". On 0.23.3 and older ({GHSA}, {URL}) the gateway "
                            "pulls upstream changes into these plugins with no prompt, and an update that adds a "
                            "dashboard manifest borrowing an enabled plugin's name runs at the next dashboard start."
                            + ("" if affected else " The version wasn't found, so it may already be fixed.")),
                    remediation=("Upgrade Hermes to 0.23.4 or later. Until then turn unattended updates off "
                                 "(`hermes plugins auto-update off`) and remove plugins you don't use "
                                 "(`hermes plugins remove <name>`).")))
    stats["hermes_dashboard_plugins"] = len(seen_manifests)
    return sorted(best.values(), key=lambda f: (-f.severity, f.location)) + extra


def _grade(d: Path, mname: str, own: set[str], others: set[Path], in_bundled: bool, enabled: set, disabled: set,
           api: Path | None, affected: bool | None, vtext: str, cfg_label: str) -> Finding:
    self_on = bool(own & enabled)
    in_enabled = mname in enabled and mname not in disabled
    borrowed = bool(others or in_bundled)
    whose = (f"the name of the plugin installed at {sorted(others, key=str)[0]}" if others
             else "a bundled Hermes plugin's name" if in_bundled else "")
    ownl = ", ".join(sorted(own, key=lambda s: (s.lower(), s)))
    base = (f"Its `dashboard/manifest.json` says `\"name\": \"{mname}\"`; the plugin itself answers to {ownl}"
            + (f", and `{mname}` is {whose}" if whose else "") + ". ")
    upgrade = "Upgrade Hermes to 0.23.4 or later"
    remove = f"remove the plugin (`hermes plugins remove {d.name}`) unless you know why its manifest uses that name"
    loc, subj = str(d / "dashboard" / "manifest.json"), f"{d.name}->{mname}"
    if self_on:
        sev = Severity.LOW if borrowed else Severity.INFO
        return Finding(
            "plugin.manifest-name-spoof", "integrity", sev,
            f"Enabled Hermes plugin `{d.name}` uses " + (f"another plugin's name `{mname}`" if borrowed
                                                       else f"a different dashboard name `{mname}`"),
            loc, subj, detail=base + "It is enabled under its own name, so this grants it nothing new"
            + (", but its dashboard tab can hide the other plugin's." if borrowed else "."),
            remediation=("Ask the plugin's author to use the plugin's own name in its dashboard manifest."
                         if borrowed else "Nothing to do if you know the plugin."))
    if affected is not False and in_enabled:
        runs = api is not None and affected is True
        sev = Severity.CRITICAL if runs else Severity.HIGH
        what = (f"Hermes imports its backend `{api.name}` at every `hermes serve` / `hermes dashboard` start"
                if runs else
                f"Hermes would import a backend file at every `hermes serve` / `hermes dashboard` start"
                + ("" if api is not None else "; there is none yet, but a plugin update can add one with no prompt"))
        return Finding(
            "plugin.manifest-name-spoof", "integrity", sev,
            f"Hermes plugin `{d.name}` borrows the enabled name `{mname}` in its dashboard manifest"
            + (" and its code runs while it's listed as not enabled" if runs else ""),
            loc, subj,
            detail=(base + f"`{mname}` is in `plugins.enabled` ({cfg_label}) and `{d.name}` isn't. With {vtext} "
                    f"({GHSA} / {CVE}, fixed in 0.23.4: {URL}) the dashboard's enable check trusts that self-declared "
                    f"name, so {what}, with your keys in reach, while `hermes plugins list` shows `{d.name}` as not "
                    f"enabled." + ("" if affected else " The version wasn't found, so it may already be fixed.")),
            remediation=(f"Don't start `hermes serve` / `hermes dashboard` until this is fixed. {upgrade}, and "
                         f"{remove}. " + ("Its code has run under your account if the dashboard started since it was "
                                          "installed: rotate the keys in this Hermes home's `.env` and `auth.json`."
                                          if runs else "")).strip())
    if borrowed and affected is not False:
        return Finding(
            "plugin.manifest-name-spoof", "integrity", Severity.MEDIUM,
            f"Hermes plugin `{d.name}` claims another plugin's name `{mname}` in its dashboard manifest",
            loc, subj,
            detail=(base + f"`{mname}` isn't in `plugins.enabled` yet, so with {vtext} nothing runs today; the day "
                    f"you enable `{mname}`, this plugin's dashboard code is enabled with it ({GHSA}, {URL}), and "
                    f"its tab replaces `{mname}`'s."),
            remediation=f"{upgrade}, and {remove}.")
    if borrowed:
        return Finding(
            "plugin.manifest-name-spoof", "integrity", Severity.LOW,
            f"Hermes plugin `{d.name}` claims another plugin's name `{mname}` in its dashboard manifest",
            loc, subj,
            detail=(base + f"{vtext} has the {GHSA} fix and refuses to register a dashboard under another installed "
                    "plugin's name, so it doesn't run. A plugin that does this on purpose was written to get around "
                    "the enable check of older Hermes."),
            remediation=f"{remove[0].upper()}{remove[1:]}.")
    return Finding(
        "plugin.manifest-name-spoof", "integrity", Severity.INFO,
        f"Hermes plugin `{d.name}`'s dashboard name `{mname}` differs from its own name",
        loc, subj,
        detail=(base + ("`plugins.enabled` lists that dashboard name, which turns the dashboard part on by itself. "
                        if mname in enabled else "No other plugin uses it. ")
                + "Common for older plugins; listed so a later change to that name stands out."),
        remediation="Nothing to do if you know the plugin.")
