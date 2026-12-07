"""SARIF 2.1.0 output (``--format sarif``) for the audit and ``check-repo``, for GitHub code scanning and other CI tools.

- **Levels:** critical/high -> ``error``, medium -> ``warning``, low/info -> ``note``. Each rule also carries GitHub's
  ``security-severity`` (critical 9.5, high 8.0, medium 5.5, low 3.0, info 0.0), so code scanning shows the same
  severity asca does.
- **Locations:** with a scanned root (``check-repo``, or the audit's ``--repos``), files under it become paths relative
  to ``%SRCROOT%``, so code scanning can open the file and line. Other files (agent config in your home) become
  absolute ``file://`` URIs. Keep audit SARIF private, like the Markdown/JSON reports.
- **Stable fingerprints:** ``partialFingerprints["ascaFingerprint/v1"]`` hashes rule + location *relative to the root*
  + subject, so the same finding matches across CI runs even though every runner checks out to a different folder.
- **Baseline:** findings your baseline accepts are included with an ``external`` suppression and its reason, so code
  scanning shows them as dismissed instead of losing them.
- **No secret values:** findings are redacted before they are created; SARIF uses the same title, detail and fix text
  as the JSON report and adds nothing from the scanned files.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path, PurePosixPath

from . import __version__
from .model import Finding, Severity

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/borabaysal/Agent_Supply_Chain_Auditor"
LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note",
         Severity.INFO: "note"}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0",
                     Severity.INFO: "0.0"}
_LINE = re.compile(r"^(?P<path>.+?):(?P<line>\d+)$")


def split_location(location: str) -> tuple[str, int | None, str]:
    """``path[:line][#pointer]`` -> (path, line, pointer). A Windows drive colon (``C:\\``) is not a line number."""
    path, _, pointer = location.partition("#")
    line = None
    m = _LINE.match(path)
    if m:
        path, line = m.group("path"), int(m.group("line"))
    return path, line, pointer


def _relative(path: str, root: Path | None) -> str | None:
    if root is None or not path:
        return None
    try:
        rel = Path(path).resolve().relative_to(root)
    except (ValueError, OSError):
        return None
    return PurePosixPath(*rel.parts).as_posix() or "."


def fingerprint(f: Finding, root: Path | None) -> str:
    path, line, pointer = split_location(f.location)
    rel = _relative(path, root)
    loc = f.location if rel is None else rel + (f":{line}" if line else "") + (f"#{pointer}" if pointer else "")
    return hashlib.sha256("\x00".join((f.rule, loc, f.subject)).encode("utf-8")).hexdigest()[:32]


def _location(f: Finding, root: Path | None) -> dict:
    path, line, pointer = split_location(f.location)
    rel = _relative(path, root)
    if rel is not None:
        art = {"uri": rel, "uriBaseId": "%SRCROOT%"}
    elif path and Path(path).expanduser().is_absolute():          # ~/.gitconfig and other home config
        art = {"uri": Path(path).expanduser().as_uri()}
    else:
        art = None
    loc: dict = {}
    if art:
        phys: dict = {"artifactLocation": art}
        if line:
            phys["region"] = {"startLine": line}
        loc["physicalLocation"] = phys
    if pointer or not art:
        loc["logicalLocations"] = [{"fullyQualifiedName": pointer or f.location, "kind": "element"}]
    return loc


def _message(f: Finding) -> str:
    parts = [f.title.rstrip(".") + "."]
    if f.detail:
        parts.append(f.detail)
    if f.remediation:
        parts.append("Fix: " + f.remediation)
    return "\n\n".join(parts)


def to_sarif(findings: list[Finding], *, root: Path | None = None, command: str = "asca", owners=None) -> dict:
    """One SARIF run. ``root`` is the scanned folder whose files become ``%SRCROOT%``-relative. ``owners``: optional
    finding -> {owner, purpose, review_due} (``--owners FILE``), added to the result's properties."""
    root = root.resolve() if root is not None else None
    rules: dict[str, dict] = {}
    worst: dict[str, Severity] = {}
    results = []
    for f in findings:
        if f.rule not in rules:
            rules[f.rule] = {
                "id": f.rule, "name": f.rule,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation or f.title},
                "helpUri": f"{INFO_URI}#readme",
                "properties": {"tags": ["security", f.category]},
            }
        worst[f.rule] = max(worst.get(f.rule, f.severity), f.severity)
        r: dict = {
            "ruleId": f.rule, "level": LEVEL[f.severity],
            "message": {"text": _message(f)},
            "locations": [_location(f, root)],
            "partialFingerprints": {"ascaFingerprint/v1": fingerprint(f, root)},
            "properties": {"severity": f.severity.name.lower(), "category": f.category,
                           "asca-fingerprint": f.fingerprint},
        }
        if f.subject:
            r["properties"]["subject"] = f.subject
        for k, v in ((owners(f) if owners else None) or {}).items():
            if v and k in ("owner", "purpose", "review_due"):
                r["properties"][k] = v
        if f.suppressed:
            r["suppressions"] = [{"kind": "external", "status": "accepted",
                                  "justification": f.suppress_reason or "accepted in the asca baseline"}]
        if f.baseline:                                   # suppressed / expired, and the entry's last day
            r["properties"]["asca-baseline"] = f.baseline
            if f.baseline_due:
                r["properties"]["asca-baseline-until"] = f.baseline_due
        results.append(r)
    ids = list(rules)
    for r in results:
        r["ruleIndex"] = ids.index(r["ruleId"])
    for rid, sev in worst.items():
        rules[rid]["defaultConfiguration"] = {"level": LEVEL[sev]}
        rules[rid]["properties"]["security-severity"] = SECURITY_SEVERITY[sev]
    run: dict = {
        "tool": {"driver": {"name": "asca", "fullName": "Agent Supply-Chain Auditor", "version": __version__,
                            "semanticVersion": __version__, "informationUri": INFO_URI,
                            "rules": [rules[i] for i in ids]}},
        "invocations": [{"executionSuccessful": True, "commandLine": command}],
        "columnKind": "utf16CodeUnits",
        "results": results,
    }
    if root is not None:
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": root.as_uri().rstrip("/") + "/"}}
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}
