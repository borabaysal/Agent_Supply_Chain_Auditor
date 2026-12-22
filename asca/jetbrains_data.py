"""JetBrains IDE security fixes that involve AI agents, MCP or Claude Code (``ide.jetbrains-vulnerable``).

Hand-curated from JetBrains' own bulletin (https://www.jetbrains.com/privacy-security/issues-fixed/), one row per
CVE, with the bulletin's "Resolved In" versions and severity. The CVE text (Rapid7's copy of the CVE record) is quoted
for the affected range. Only rows whose product and fixed version the bulletin states are listed; Junie (a plugin with
its own version numbers) and Junie CLI aren't IDE installs, so they aren't matched here.

Each row:
- ``codes``: JetBrains ``productCode`` values (``product-info.json`` / ``build.txt``) the row applies to;
- ``ranges``: affected versions, comparators joined by ``,`` (any range may match);
- ``fixed``: the bulletin's "Resolved In" versions, one per release line;
- ``severity``: the bulletin's severity (CVSS 3.1 base score where published, mapped as other version checks do).
"""

REVIEWED_AT = "2026-12-22"
BULLETIN = "https://www.jetbrains.com/privacy-security/issues-fixed/"

# IntelliJ-based IDEs from JetBrains (product codes). Android Studio ("AI") is Google's build with its own version
# numbers, and Gateway/clients/Fleet aren't the IDE, so they're left out.
PLATFORM_CODES = ("IU", "IC", "IE", "PY", "PC", "PE", "WS", "GO", "PS", "RM", "CL", "RD", "DB", "RR", "QA", "DS")

ADVISORIES = [
    {"id": "CVE-2026-152690", "product": "Rider", "codes": ["RD"], "severity": "high", "cvss": 7.8,
     "ranges": ["< 2026.3.2"], "fixed": ["2026.3.2"], "claude_hooks": True,
     "summary": "code execution was possible in untrusted projects via Claude Code hook migration (RIDER-145834)",
     "quote": "In JetBrains Rider before 2026.3.2 code execution was possible in untrusted projects via Claude Code "
              "hook migration",
     "url": "https://www.rapid7.com/db/vulnerabilities/cve-2026-152690/", "source": BULLETIN,
     "reviewed": "2026-12-22"},
    {"id": "CVE-2026-152692", "product": "IntelliJ Platform", "codes": list(PLATFORM_CODES), "severity": "high",
     "cvss": 7.8, "ranges": ["< 2026.1.5.3", ">= 2026.2, < 2026.2.7", ">= 2026.3, < 2026.3.2"],
     "fixed": ["2026.1.5.3", "2026.2.7", "2026.3.2"],
     "summary": "code execution was possible in untrusted projects via MCP server debugger tools (IJPL-249202)",
     "quote": "In JetBrains IntelliJ Platform before 2026.1.5.3, 2026.2.7, 2026.3.2 code execution was possible in "
              "untrusted projects via MCP server debugger tools",
     "url": "https://www.rapid7.com/db/vulnerabilities/cve-2026-152692/", "source": BULLETIN,
     "reviewed": "2026-12-22"},
    {"id": "CVE-2026-154229", "product": "DataGrip", "codes": ["DB"], "severity": "medium", "cvss": None,
     "ranges": ["< 2026.3.2"], "fixed": ["2026.3.2"],
     "summary": "stored database credentials could be sent to another host via the MCP connection editing tool "
                "(DBE-27982)",
     "quote": "In JetBrains DataGrip before 2026.3.2 stored database credentials could be sent to another host via "
              "the MCP connection editing tool",
     "url": "https://www.rapid7.com/db/vulnerabilities/cve-2026-154229/", "source": BULLETIN,
     "reviewed": "2026-12-22"},
]
