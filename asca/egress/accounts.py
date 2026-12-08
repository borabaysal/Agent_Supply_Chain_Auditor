"""Cloud account / tenant identifiers that are visible in a destination HOSTNAME.

"Same domain, different account" is a classic exfiltration path: an agent holding a valid token writes to an
attacker's S3 bucket or storage account on the same trusted cloud domain. A domain allow-list can't see it, and in the
egress diff it only showed as a low-signal "new host under a known domain". This table pulls the account out of the
host name so the diff can report a first-seen account per agent.

asca-egress never intercepts TLS (an HTTPS request is an opaque CONNECT tunnel: host, port, timing), so only accounts
encoded in the host name are visible. Path-style S3/GCS URLs (``s3.amazonaws.com/<bucket>``), the Microsoft tenant in a
login URL path and account IDs in API parameters are not; see the README's limits.

Each pattern is anchored at both ends, so a look-alike such as ``x.s3.amazonaws.com.evil.xyz`` never matches (it is a
new registrable domain, which the diff already reports). Formats are from the vendors' own docs (``doc``).
Bump ``TABLE_VERSION`` when patterns change.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

TABLE_VERSION = 1

# id, what the account is called, anchored regex with group "acct", vendor doc for the host format
PATTERNS: list[dict] = [
    {"id": "s3-accesspoint", "label": "S3 access point",
     "regex": r"(?P<acct>[a-z0-9][a-z0-9-]*-\d{12})\.s3-accesspoint(?:\.dualstack)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?",
     "doc": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-naming.html"},
    {"id": "s3-control", "label": "AWS account (S3 Control)",
     "regex": r"(?P<acct>\d{12})\.s3-control(?:-fips)?(?:\.dualstack)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?",
     "doc": "https://docs.aws.amazon.com/AmazonS3/latest/API/API_Operations_AWS_S3_Control.html"},
    {"id": "s3", "label": "S3 bucket",
     # bucket.s3.amazonaws.com, bucket.s3.<region>…, legacy bucket.s3-<region>…, dualstack, accelerate, website
     "regex": r"(?P<acct>[a-z0-9][a-z0-9.-]*?)\.s3(?:[.-][a-z0-9-]+){0,3}\.amazonaws\.com(?:\.cn)?",
     "doc": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html"},
    {"id": "azure-storage", "label": "Azure storage account",
     "regex": r"(?P<acct>[a-z0-9]{3,24})(?:-secondary)?\.(?:z\d+\.)?(?:blob|file|queue|table|dfs|web)\.core\.windows\.net",
     "doc": "https://learn.microsoft.com/en-us/azure/storage/common/storage-account-overview"},
    {"id": "azure-keyvault", "label": "Azure Key Vault",
     "regex": r"(?P<acct>[a-z0-9-]{3,24})\.vault\.azure\.net",
     "doc": "https://learn.microsoft.com/en-us/azure/key-vault/general/about-keys-secrets-certificates"},
    {"id": "azure-webapp", "label": "Azure App Service app",
     "regex": r"(?P<acct>[a-z0-9-]+)(?:\.scm)?\.azurewebsites\.net",
     "doc": "https://learn.microsoft.com/en-us/azure/app-service/overview"},
    {"id": "gcs", "label": "Google Cloud Storage bucket",
     "regex": r"(?P<acct>[a-z0-9][a-z0-9._-]*)\.storage\.googleapis\.com",
     "doc": "https://cloud.google.com/storage/docs/request-endpoints"},
    {"id": "r2", "label": "Cloudflare R2 account",
     "regex": r"(?:[a-z0-9][a-z0-9.-]*\.)?(?P<acct>[a-f0-9]{32})(?:\.(?:eu|fedramp))?\.r2\.cloudflarestorage\.com",
     "doc": "https://developers.cloudflare.com/r2/api/s3/api/"},
    {"id": "supabase", "label": "Supabase project",
     "regex": r"(?P<acct>[a-z0-9]{8,40})\.supabase\.co",
     "doc": "https://supabase.com/docs/guides/api"},
    {"id": "firebase-rtdb", "label": "Firebase database",
     "regex": r"(?P<acct>[a-z0-9-]+)(?:\.firebaseio\.com|\.[a-z0-9-]+\.firebasedatabase\.app)",
     "doc": "https://firebase.google.com/docs/database/rest/start"},
    {"id": "snowflake", "label": "Snowflake account",
     "regex": r"(?P<acct>[a-z0-9_-]+(?:\.[a-z0-9-]+){0,2}?)(?:\.privatelink)?\.snowflakecomputing\.com",
     "doc": "https://docs.snowflake.com/en/user-guide/admin-account-identifier"},
    {"id": "databricks", "label": "Databricks workspace",
     "regex": r"(?P<acct>[a-z0-9-]+)\.cloud\.databricks\.com|(?P<acct2>adb-\d+\.\d+)\.azuredatabricks\.net"
              r"|(?P<acct3>\d+\.\d+)\.gcp\.databricks\.com",
     "doc": "https://docs.databricks.com/aws/en/workspace/workspace-details"},
    {"id": "tunnel", "label": "tunnel",
     "regex": r"(?P<acct>[a-z0-9-]+)\.(?:ngrok\.io|ngrok\.app|ngrok\.dev|ngrok-free\.app|ngrok-free\.dev"
              r"|trycloudflare\.com)",
     "doc": "https://ngrok.com/docs/"},
]
_COMPILED = [(p, re.compile(rf"(?:{p['regex']})")) for p in PATTERNS]
IDS = [p["id"] for p in PATTERNS]


@dataclass(frozen=True)
class Account:
    provider: str          # pattern id, e.g. "s3"
    label: str             # "S3 bucket"
    account: str           # "acme-exports"

    @property
    def key(self) -> str:
        return f"{self.provider}:{self.account}"

    def describe(self) -> str:
        return f"{self.label} {self.account}"


def account_of(host: str) -> Account | None:
    """The cloud account a host name belongs to, or None (unknown provider, IP, path-style or look-alike host)."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or len(h) > 253:
        return None
    for p, rx in _COMPILED:
        m = rx.fullmatch(h)
        if m:
            acct = next(v for k, v in m.groupdict().items() if k.startswith("acct") and v)
            return Account(p["id"], p["label"], acct)
    return None


class AllowList:
    """Your own accounts (``--accounts FILE``): one ``[provider:]pattern`` per line, ``*``/``?`` wildcards, ``#``
    comments. ``s3:acme-*`` covers your buckets; a bare ``acme-*`` matches that name under any provider."""

    def __init__(self, entries: list[tuple[str | None, str]], source: str = ""):
        self.entries = entries
        self.source = source

    @classmethod
    def load(cls, path: Path) -> "AllowList":
        """Raises ValueError (with the line number) on an unknown provider or an empty pattern; OSError if unreadable."""
        entries: list[tuple[str | None, str]] = []
        for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            prov, pat = (line.split(":", 1) if ":" in line else (None, line))
            prov = prov.strip().lower() if prov is not None else None
            pat = pat.strip().lower()
            if prov is not None and prov not in IDS:
                raise ValueError(f"{path}:{n}: unknown provider {prov!r} (known: {', '.join(IDS)})")
            if not pat:
                raise ValueError(f"{path}:{n}: empty account pattern")
            entries.append((prov, pat))
        return cls(entries, str(path))

    def allows(self, acc: Account) -> bool:
        name = acc.account.lower()
        return any((prov is None or prov == acc.provider) and fnmatch.fnmatchcase(name, pat)
                   for prov, pat in self.entries)
