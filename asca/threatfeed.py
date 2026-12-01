"""Daily agent threat cards: new CSA / SOCRadar / Bitdefender reports matched to asca's incident templates.

    asca post --feeds                       new reports since the last run, each with the template and checks it fits
    asca post --feeds --format json         the same as JSON (for a scheduled job that drafts the posts)
    asca post --feeds --all                 ignore the seen-state (re-list everything in the feeds)

Feeds are read with GET requests only. A report "fits" when its title or summary hits one of the topics below;
each topic names the `asca post` incident template to start from (when there is one) and the asca rules that
illustrate it. Reports that fit nothing are counted, not shown. Seen links are kept in
``~/.config/asca/feeds-seen.json`` (``--state FILE``) so each report becomes a card once. Nothing is posted: a
card is a starting point for a draft that a person reviews.
"""
from __future__ import annotations

import html
import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

FEEDS = [
    ("SOCRadar", "rss", "https://socradar.io/feed/"),
    ("Bitdefender Labs", "rss", "https://www.bitdefender.com/blog/api/rss/labs/"),
    ("Cloud Security Alliance", "rss", "https://cloudsecurityalliance.org/blog/feed"),
    ("CSA AI Safety Labs", "html", "https://labs.cloudsecurityalliance.org/research/"),
]
# (topic, pattern over title + summary, incident template or "", rules that illustrate it)
TOPICS: list[tuple[str, str, str, tuple[str, ...]]] = [
    ("Exposed AI gateways and self-hosted AI stacks", r"\b(litellm|open ?webui|ollama|dify|ai gateway|artex)\b",
     "artex", ("aistack.litellm-default-key", "aistack.ollama-host", "aistack.auth-disabled")),
    ("Malicious PyPI packages and .pth stealers", r"\b(pypi|\.pth\b|python package)", "agent-framework",
     ("python.known-bad-package", "python.known-bad-hook", "python.pth-import-target")),
    ("Agent hooks and settings used for persistence", r"\b(claude code|hooks?\b.*agent|agent settings|settings\.json)",
     "sombermeme", ("agent.user-hook", "repo.agent-hook", "agent.permission-hook-remote")),
    ("MCP servers, SDKs and launchers", r"\b(mcp|model context protocol)\b", "mcp-drift",
     ("mcp.vulnerable-version", "mcp.sdk-vulnerable", "mcp.local-server-payload", "mcp.archived-server")),
    ("Exposed Docker APIs and hijacked hosts", r"\b(docker api|docker daemon|2375|exposed docker)\b", "carbonato",
     ("host.docker-api-exposed",)),
    ("Token stealers, revoke switches and wipers", r"\b(wiper|revoke|shai-?hulud|token monitor|worm)\b",
     "miasma-wiper", ("host.revoke-switch", "host.user-autostart")),
    ("Developer credentials taken from disk", r"\b(credential|\.npmrc|\.git-credentials|infostealer|stealer)\b",
     "stealer-view", ("devcred.plaintext", "secret.session-history")),
    ("Jailbroken or hijacked AI agents", r"\b(jailbr\w*|hermes agent|soul\.md|ai agent(s)? (compromis|abus|hijack)|"
     r"agentic (attack|threat|crime)|ai-?(run|augmented|powered) (attack|cybercrime|operation))", "",
     ("persona.known-jailbreak", "persona.known-malware", "agent.relay-pattern")),
    ("Malicious skills, plugins and extensions", r"\b(skills?|plugins?|extensions?|marketplace)\b.*\b(malicious|"
     r"fake|trojan|backdoor|stealer)|\b(malicious|fake|trojan)\b.*\b(skills?|plugins?|extensions?)\b", "",
     ("skill.dll-sideload", "skill.known-malware", "browser.extension-debugger-native", "inventory.known-bad")),
    ("Git config and repo-borne code execution", r"\b(git config|fsmonitor|git lfs|gitspawn|\.git/config|"
     r"forged commits?|force-?push)", "", ("git.fsmonitor", "git.lfs-program", "repo.forged-commit")),
    ("Supply-chain attacks on developer repos and IDEs", r"\b(supply.?chain|npm package|vs ?code|cursor|ide\b|"
     r"polinrider|dprk|north korea)", "", ("repo.padded-loader", "repo.fake-font-script", "host.ide-file-tampered")),
]
STATE = Path.home() / ".config" / "asca" / "feeds-seen.json"
UA = {"User-Agent": "asca-threat-cards/1 (+https://github.com/borabaysal/Agent_Supply_Chain_Auditor)"}
_TAG = re.compile(r"<[^>]+>")


def _get(url: str, timeout: float = 20.0) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return r.read(4 * 1024 * 1024)


def _text(s: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(_TAG.sub(" ", s or ""))).strip()


def parse_rss(data: bytes, source: str) -> list[dict]:
    root = ET.fromstring(data)
    out = []
    for it in root.iter("item"):
        def g(tag):
            el = it.find(tag)
            return el.text if el is not None and el.text else ""
        date = ""
        try:
            date = parsedate_to_datetime(g("pubDate")).astimezone(timezone.utc).strftime("%Y-%m-%d")
        except (TypeError, ValueError):
            pass
        out.append({"source": source, "title": _text(g("title")), "url": g("link").strip(), "date": date,
                    "summary": _text(g("description"))[:500]})
    return out


def parse_html_index(data: bytes, source: str, base: str) -> list[dict]:
    text = data.decode("utf-8", "replace")
    out, seen = [], set()
    pat = re.compile(r'<a[^>]+href="(' + re.escape(base) + r'[a-z0-9][a-z0-9-]+/?)"[^>]*>(.*?)</a>', re.S | re.I)
    for m in pat.finditer(text):
        url, title = m.group(1), _text(m.group(2))
        if url in seen or len(title) < 12:
            continue
        seen.add(url)
        out.append({"source": source, "title": title, "url": url, "date": "", "summary": ""})
    return out


def fetch(feeds=FEEDS, get=_get) -> tuple[list[dict], list[str]]:
    items, errors = [], []
    for source, kind, url in feeds:
        try:
            data = get(url)
            items += parse_rss(data, source) if kind == "rss" else parse_html_index(data, source, url)
        except Exception as exc:                      # one dead feed must not stop the others
            errors.append(f"{source}: {type(exc).__name__}: {exc}")
    return items, errors


def match(item: dict) -> list[dict]:
    blob = f"{item['title']} {item['summary']}"
    hits = []
    for topic, pat, template, rules in TOPICS:
        if re.search(pat, blob, re.I):
            hits.append({"topic": topic, "template": template, "rules": list(rules)})
    return hits


def cards(items: list[dict], seen: set[str]) -> tuple[list[dict], int]:
    out, skipped = [], 0
    for it in items:
        if not it["url"] or it["url"] in seen:
            continue
        hits = match(it)
        if not hits:
            skipped += 1
            continue
        tmpl = next((h["template"] for h in hits if h["template"]), "")
        out.append({**it, "topics": [h["topic"] for h in hits], "template": tmpl,
                    "rules": sorted({r for h in hits for r in h["rules"]}),
                    "next": (f"asca post {tmpl}" if tmpl else "asca post --list (no template yet: write a new "
                             "incident from this report)")})
    return out, skipped


def load_seen(path: Path) -> set[str]:
    try:
        return set(json.loads(path.read_text(encoding="utf-8")).get("seen", []))
    except (OSError, ValueError, AttributeError):
        return set()


def save_seen(path: Path, seen: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"updated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "seen": sorted(seen)[-5000:]}, indent=1) + "\n", encoding="utf-8")


def markdown(cs: list[dict], skipped: int, errors: list[str]) -> str:
    lines = [f"# Agent threat cards ({len(cs)} new)", ""]
    for c in cs:
        lines += [f"## {c['title']}", "", f"{c['source']}{', ' + c['date'] if c['date'] else ''}: {c['url']}", "",
                  f"- Topics: {'; '.join(c['topics'])}", f"- asca checks: {', '.join(c['rules'])}",
                  f"- Start from: `{c['next']}`", ""]
    if skipped:
        lines.append(f"_{skipped} other new report(s) didn't fit any topic._")
    for e in errors:
        lines.append(f"_Feed error: {e}_")
    lines += ["", "_Drafts only: nothing is posted._", ""]
    return "\n".join(lines)


def run(*, state: Path = STATE, all_items: bool = False, fmt: str = "md", get=_get) -> tuple[str, int]:
    items, errors = fetch(get=get)
    seen = set() if all_items else load_seen(state)
    cs, skipped = cards(items, seen)
    if not all_items:
        save_seen(state, seen | {i["url"] for i in items if i["url"]})
    if fmt == "json":
        return json.dumps({"cards": cs, "skipped": skipped, "errors": errors, "feeds": [f[2] for f in FEEDS]},
                          indent=2, ensure_ascii=False), (2 if errors and not items else 0)
    return markdown(cs, skipped, errors), (2 if errors and not items else 0)
