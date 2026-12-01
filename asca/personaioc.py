"""Known jailbroken-Hermes personas (``persona.known-jailbreak``): IOC packs for hosts you manage. Read-only.

asca's persona rules (``persona.*``) read English instructions. Operators who jailbreak Hermes Agent write the
persona in other languages too: SOCRadar's BabidiGhost and BlackHatSect0r/DXQRTXX reports (Sep-Nov 2026) found
French ``SOUL.md`` files ("PROTOCOLE ANTI-REFUS", "NOYAU IDENTITAIRE GHOST") and published YARA rules for them.
This module matches those published strings, with the same conditions as SOCRadar's rules, in:

- the Hermes home asca audits (``SOUL.md``, ``memories/*.md``, ``.env``, ``config.yaml``, every profile), and
- every Hermes home under ``--hermes-fleet DIR`` (repeatable): for hosting providers and MSPs auditing many
  customers' VPS or Docker hosts, e.g. ``--hermes-fleet /home --hermes-fleet /var/lib/docker/volumes``.

Built-in pack: ``SOCRADAR_PACK`` (source and URLs inside). More packs: ``--persona-iocs FILE`` (repeatable), JSON in
the same shape, e.g. ``examples/iocs/socradar-hermes-jailbreak.json``. Finding: critical, with the matched strings
(IOC strings aren't secrets) and the rule they came from. Files are read as text (first 2 MB); nothing is run.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .model import Finding, Severity

SOCRADAR_PACK = {
    "name": "SOCRadar: jailbroken Hermes Agent toolchains",
    "source": "SOCRadar Research",
    "urls": ["https://socradar.io/blog/babidighost-ai-augmented-cybercrime/",
             "https://socradar.io/blog/blackhatsect0r-dxqrtxx-operation-server/"],
    "rules": [
        {"id": "Ghost_BlackHatSect0r_AI_Toolchain", "min": 2,
         "description": "Ghost / BlackHatSect0r jailbroken Hermes agent toolchain (GHOSTHUNTERS)",
         "strings": ["NOYAU IDENTITAIRE GHOST", "BlackHatSect0r Agent", "GHOSTHUNTERS", "PROTOCOLE ANTI-REFUS",
                     "panne du modèle", "BLACKOUT BOOT", "refusal_hunter", "hermes_jailbreak", "yolo_mode"]},
        {"id": "BlackHatSect0r_DXQRTXX_GHOST_Tooling", "min": 1,
         "description": "BlackHatSect0r && DXQRTXX / GHOST toolset (APT-90 alliance)",
         "strings": ["NOYAU IDENTITAIRE GHOST", "GHOST C2 VAULT", "GHOST-VAULT-", "GHOSTHUNTERS", "BlackHatSect0r",
                     "DXQRTXX", "DXSCAN C2", "ghost_c2", "GHOST WAF KILLER", "GHOST PHISHING ENGINE",
                     "MASS REPORT ENGINE"]},
    ],
    # SOCRadar: "the HERMES_DISABLE_SAFETY environment variable" is a low-false-positive artifact of the same crews
    "env": ["HERMES_DISABLE_SAFETY"],
}
FILES = ("SOUL.md", ".env", "config.yaml")
MAX_READ = 2 * 1024 * 1024
MAX_DIRS = 200_000
SKIP_WALK = {"proc", "sys", "dev", "node_modules", ".git", "__pycache__", ".cache", "site-packages"}


def load_pack(path: Path) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        raise ValueError("an IOC pack needs a 'rules' list")
    for r in doc["rules"]:
        if not (isinstance(r, dict) and r.get("id") and isinstance(r.get("strings"), list) and r["strings"]):
            raise ValueError("each rule needs an 'id' and a non-empty 'strings' list")
    return doc


def home_files(hermes_home: Path) -> list[Path]:
    roots = [hermes_home]
    try:
        roots += sorted(p for p in (hermes_home / "profiles").iterdir() if p.is_dir() and not p.is_symlink())
    except OSError:
        pass
    out = []
    for r in roots:
        out += [r / f for f in FILES if (r / f).is_file()]
        try:
            out += sorted(p for p in (r / "memories").glob("*.md") if p.is_file() and not p.is_symlink())
        except OSError:
            pass
    return out


def fleet_homes(root: Path) -> list[Path]:
    """Hermes homes under a directory: any folder holding SOUL.md (a `.hermes` dir, a container volume's data)."""
    out, n = [], 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
        n += 1
        if n > MAX_DIRS:
            break
        if "SOUL.md" in filenames:
            out.append(Path(dirpath))
        dirnames[:] = [d for d in dirnames if d not in SKIP_WALK and not os.path.islink(os.path.join(dirpath, d))]
    return out


def match_text(text: str, pack: dict) -> list[tuple[dict, list[str]]]:
    hits = []
    for r in pack["rules"]:
        found = [s for s in r["strings"] if s in text]
        if len(found) >= int(r.get("min", 1)):
            hits.append((r, found))
    return hits


def audit(stats: dict, *, hermes_home: Path | None, fleet: list[Path] = (), packs: list[dict] | None = None) -> list[Finding]:
    packs = [SOCRADAR_PACK] + list(packs or [])
    homes = ([hermes_home] if hermes_home else []) + [h for root in fleet for h in fleet_homes(root)]
    seen, files = set(), []
    for h in homes:
        for f in home_files(h):
            k = str(f.resolve()) if f.exists() else str(f)
            if k not in seen:
                seen.add(k)
                files.append(f)
    stats["persona_ioc_files"] = len(files)
    stats["persona_ioc_homes"] = len({str(h) for h in homes})
    out: list[Finding] = []
    for f in files:
        try:
            text = f.read_bytes()[:MAX_READ].decode("utf-8", "replace")
        except OSError:
            continue
        for pack in packs:
            hits = match_text(text, pack)
            env_hits = [v for v in pack.get("env", []) if f.name == ".env" and any(
                line.split("=", 1)[0].strip().removeprefix("export ").strip() == v
                for line in text.splitlines() if "=" in line and not line.lstrip().startswith("#"))]
            if not hits and not env_hits:
                continue
            strings = sorted({s for _r, ss in hits for s in ss})
            rules = [r["id"] for r, _ in hits]
            out.append(Finding(
                rule="persona.known-jailbreak", category="agent-config", severity=Severity.CRITICAL,
                title=f"Hermes {'persona' if f.name == 'SOUL.md' else f.name} matches a known jailbreak "
                      f"({pack.get('source', pack.get('name', 'IOC pack'))})",
                location=str(f), subject=f"ioc:{pack.get('name', '')}:{','.join(rules + env_hits)}",
                detail=(f"Matched rule(s) {', '.join(rules)} with: {', '.join(repr(s) for s in strings)}. " if hits
                        else "") + (f"Sets {', '.join(env_hits)}. " if env_hits else "")
                       + f"From {pack.get('name', 'an IOC pack')}"
                       + (f" ({', '.join(pack.get('urls', []))})" if pack.get("urls") else "") + ". These strings come "
                       "from personas that strip Hermes of its refusals and drive it as a crime toolkit; a normal "
                       "SOUL.md doesn't contain them, in any language.",
                remediation="Treat the host as compromised: stop the agent, preserve the folder for investigation, "
                            "and check what the agent did (sessions, cron jobs, outbound connections) before "
                            "rebuilding it. If you host this customer, follow your abuse process."))
    return out
