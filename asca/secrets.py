"""Secret detection (patterns + file permissions). Never returns raw secret values."""
from __future__ import annotations

import os
import hashlib
import re
import stat
from pathlib import Path

from . import fsutil
from .model import Finding, Severity, redact

# (rule id, regex, severity, label). Group 1 (if present) is the secret itself.
PATTERNS: list[tuple[str, re.Pattern, Severity, str]] = [
    ("secret.private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
     Severity.CRITICAL, "Private key"),
    ("secret.aws-access-key", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), Severity.HIGH, "AWS access key id"),
    # Amazon Bedrock API keys. Long-term: "ABSK" + base64("BedrockAPIKey-<id>-at-<account>:<secret>"), 132 chars
    # (Wiz, BeyondTrust; gitleaks rule aws-amazon-bedrock-api-key-long-lived). Short-term (<= 12 h, AWS's token
    # generator): "bedrock-api-key-" + base64 of a presigned bedrock.amazonaws.com URL. The attack agent in
    # Perplexity's Dec 2026 report was told to find "an AWS AKIA/ASIA key pair or Bedrock bearer token (ABSK)".
    ("secret.bedrock-api-key", re.compile(r"\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?![A-Za-z0-9+/=])"), Severity.HIGH,
     "Amazon Bedrock API key"),
    ("secret.bedrock-short-term-key", re.compile(r"\b(bedrock-api-key-[A-Za-z0-9+/]{40,}={0,2}(?:&Version=\d+)?)"),
     Severity.MEDIUM, "Amazon Bedrock short-term API key"),
    ("secret.github-token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
     Severity.HIGH, "GitHub token"),
    ("secret.anthropic-key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})"), Severity.HIGH, "Anthropic API key"),
    ("secret.openrouter-key", re.compile(r"\b(sk-or-v1-[a-f0-9]{48,})"), Severity.HIGH, "OpenRouter API key"),
    # Cynos (Averlon) keys: `sk-cy-` (their README) + 36 of [a-z0-9-], 42 in all (shape of a real key Bora created
    # and deleted, 2026-12-03). An `sk-cy-` string of another shape still falls through to the OpenAI-style rule.
    ("secret.cynos-key", re.compile(r"\b(sk-cy-[a-z0-9-]{36})(?![A-Za-z0-9_-])"), Severity.HIGH, "Cynos API key"),
    ("secret.openai-key", re.compile(r"\b(sk-(?:proj-|svcacct-)?(?!ant-|or-v1-)[A-Za-z0-9_-]{32,})"), Severity.HIGH,
     "OpenAI-style API key"),
    ("secret.slack-token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})"), Severity.HIGH, "Slack token"),
    ("secret.telegram-bot-token", re.compile(r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b"), Severity.HIGH,
     "Telegram bot token"),
    ("secret.google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), Severity.HIGH, "Google API key"),
    ("secret.stripe-live-key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})"), Severity.HIGH, "Stripe live key"),
    ("secret.hf-token", re.compile(r"\b(hf_[A-Za-z0-9]{34,})\b"), Severity.HIGH, "Hugging Face token"),
    # HCP Terraform / Terraform Enterprise user and team tokens: <14 alnum>.atlasv1.<60-70> (Terraform docs show the
    # shape "xxxxxx.atlasv1.zzzz"; length from the gitleaks hashicorp-tf-api-token rule)
    ("secret.terraform-token", re.compile(r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70})(?![A-Za-z0-9_=-])"),
     Severity.HIGH, "Terraform API token"),
    ("secret.eth-private-key", re.compile(
        r"(?i)(?:private[_-]?key|priv[_-]?key|wallet[_-]?key)\s*[:=]\s*['\"]?(0x[a-f0-9]{64})\b"),
     Severity.CRITICAL, "Wallet private key"),
    ("secret.generic-assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)"
        r"\b['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+=.]{24,})"),  # also JSON: "api_key": "…"
     Severity.MEDIUM, "Hard-coded credential assignment"),
]

_PLACEHOLDER = re.compile(r"(?i)(x{6,}|your[_-]|example|placeholder|changeme|dummy|redacted|<|\$\{|\{\{|\*{4,}|test(?:ing)?_?key)")

TEXT_SUFFIX_SKIP = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".whl",
                    ".so", ".dylib", ".dll", ".exe", ".bin", ".pyc", ".db", ".sqlite", ".mp3", ".mp4", ".woff",
                    ".woff2", ".ttf", ".parquet", ".lock"}
MAX_FILE_BYTES = 512 * 1024


# Text that may sit between a PEM header and its body: newlines (real or JSON-escaped), quotes and
# string concatenation in source code ("MIIE..."\n "..."), whitespace.
_PEM_GLUE = re.compile(r"""(?:\\[nr]|[\s"'+,;\\])+""")
_PEM_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}")


def has_key_body(after: str) -> bool:
    """True when real key material follows a ``-----BEGIN … PRIVATE KEY-----`` header.

    A header alone is how documentation, secret-scanner regexes and checklists *mention* keys
    (e.g. ``(RSA|OPENSSH|EC|DSA) PRIVATE KEY``); only a base64 body is a key.
    """
    m = _PEM_GLUE.match(after)
    rest = after[m.end():] if m else after
    # encrypted legacy PEM: "Proc-Type: …" / "DEK-Info: …" header lines, then the body
    while rest.startswith(("Proc-Type:", "DEK-Info:")):
        nl = re.search(r"\\[nr]|\n", rest)
        if not nl:
            return False
        rest = rest[nl.end():]
        g = _PEM_GLUE.match(rest)
        rest = rest[g.end():] if g else rest
    return bool(_PEM_BODY.match(rest))


_PRESIGNED = re.compile(r"(?:AWSAccessKeyId=|X-Amz-Credential=|Credential=)$", re.I)


def iter_line_secrets(line: str, seen: set[str], after: str | None = None):
    """Yield ``(rule, severity, label, value, end)`` for each distinct secret on one line.

    ``seen`` holds values already reported by the caller; overlapping values are skipped
    (``sk-or-v1-…`` also satisfies the broader OpenAI pattern and the more specific rule,
    listed first, wins). Provider-key patterns run first, then passwords typed into commands
    (PGPASSWORD=, sshpass -p, user:pass@host, Bearer …), and the generic assignment rule is a
    fallback for lines nothing else explained. Callers must redact ``value`` before it
    reaches a Finding. ``after`` is the text following this line (the next lines of a file);
    it lets a PEM header on its own line be checked for a key body.
    """
    specific_hit = False

    def fresh(value: str) -> bool:
        nonlocal specific_hit
        if any(value in s or s in value for s in seen):
            specific_hit = True
            return False
        seen.add(value)
        specific_hit = True
        return True

    for rule, rx, sev, label in PATTERNS:
        if rule == "secret.generic-assignment":
            for hit in iter_command_secrets(line):
                if fresh(hit[3]):
                    yield hit
            if specific_hit:
                continue
        for m in rx.finditer(line):
            value = m.group(1) if m.groups() else m.group(0)
            if rule == "secret.private-key" and not has_key_body(line[m.end():] + "\n" + (after or "")):
                continue
            if rule == "secret.aws-access-key" and _PRESIGNED.search(line[max(0, m.start() - 20):m.start()]):
                continue        # key *ID* inside a pre-signed URL: public by design, the URL's signature expires
            if rule != "secret.private-key" and _PLACEHOLDER.search(value):
                continue
            if rule == "secret.generic-assignment" and _looks_low_entropy(value):
                continue
            if rule != "secret.private-key" and (_looks_like_words(value) or _looks_sequential(value)):
                continue
            if rule == "secret.eth-private-key" and public_test_wallet(value):
                continue
            if fresh(value):
                yield rule, sev, label, value, m.end()


def bedrock_owner(value: str) -> tuple[str, str] | None:
    """(IAM user, account ID) decoded from a long-term Bedrock key (``ABSK`` + base64 of
    ``BedrockAPIKey-<id>-at-<account>:<secret>``). Neither is secret; the part after ``:`` is never returned."""
    import base64
    import binascii
    if not value.startswith("ABSK"):
        return None
    body = value[4:]
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None
    m = re.match(r"(BedrockAPIKey-[A-Za-z0-9+_.-]+)-at-(\d{12}):", raw)
    return (m.group(1), m.group(2)) if m else None


# Hardhat / Anvil default accounts #0-#2: printed by `npx hardhat node` and `anvil` and in countless tutorials and test
# suites, so they are public test keys, not anyone's wallet. Stored as sha256 of the lowercase hex (no key-shaped
# strings in asca's source).
_PUBLIC_TEST_WALLETS = {"bc1a50966c9e6486bc4ebf880b51611a2a97fcb8e7a6976e9b81a9e3e8ca0e3c", "8335c55334821eefd4334369ff9c04a8594f161013cf9d87f58802d87297837e", "b26ab6529d20ebebb4192256f202984754f785481c64b1a1aed58cac93b3617e"}


def public_test_wallet(value: str) -> bool:
    h = value.lower().removeprefix("0x")
    return len(h) == 64 and hashlib.sha256(h.encode()).hexdigest() in _PUBLIC_TEST_WALLETS


def owner_note(rule: str, value: str) -> str:
    """Extra detail for a finding: which IAM user / account a Bedrock key belongs to (decoded locally)."""
    if rule == "secret.stripe-live-key" and value.startswith("sk_live_"):
        return " Simmer API keys use the same `sk_live_` prefix, so this may be a Simmer key."
    if rule != "secret.bedrock-api-key":
        return ""
    o = bedrock_owner(value)
    return (f" Decoded locally (AWS wasn't called): IAM user `{o[0]}` in account {o[1]}, the user Bedrock created "
            f"for this key." if o else "")


def scan_text(text: str, location: str, *, context: str) -> list[Finding]:
    found: list[Finding] = []
    seen: set[str] = set()
    lines = text.splitlines()
    test = in_test_code(location)
    for lineno, line in enumerate(lines, 1):
        if len(line) > 4000:
            line = line[:4000]
        after = "\n".join(lines[lineno:lineno + 6]) if "PRIVATE KEY" in line else None   # encrypted PEM: 3 header lines
        for rule, sev, label, value, _end in iter_line_secrets(line, seen, after):
            preview = "" if rule == "secret.private-key" else f" ({redact(value)})"
            # A realistic-looking key in test code is usually a fixture too: still shown, so a real key pasted into
            # a test (or a recorded HTTP cassette) isn't missed, but low, so it doesn't fail the run.
            found.append(Finding(
                rule=rule, category="secrets", severity=min(sev, Severity.LOW) if test else sev,
                title=f"{label} in {context}" + (" (test code)" if test else ""), location=f"{location}:{lineno}",
                subject=label,
                detail=f"Literal secret material{preview}. Anything that reads this file — backups, "
                       f"git history, an agent's context — gets the credential." + owner_note(rule, value)
                       + (" It's in test code, where keys are usually made up, so asca rates it low; if it's a real "
                          "key, rotate it." if test else ""),
                remediation="Rotate the credential, move it to an env file with 0600 permissions "
                            "(or a secrets manager), and reference it by variable name.",
            ))
    return found


_KNOWN_PREFIX = re.compile(r"^(sk-ant-(?:api\d\d-|admin\d\d-)?|sk-or-v1-|sk-cy-|sk-proj-|sk-svcacct-|sk-|ghp_|github_pat_|"
                           r"ABSK|bedrock-api-key-|"
                           r"xox[abprs]-|hf_|AIza|(?:sk|rk)_live_)")


def _looks_like_words(v: str) -> bool:
    """Fixture keys such as ``sk-ant-local-dummy-value`` are lowercase words joined by
    separators; real keys are random base62/hex and virtually always mix case or digits."""
    body = _KNOWN_PREFIX.sub("", v)
    return bool(re.fullmatch(r"[a-z]+(?:[-_][a-z]+)*", body))


def _looks_sequential(v: str) -> bool:
    """Made-up keys such as ``sk-abcdefghijklmnopqrstuvwxyz123456`` or ``sk-proj-000000000000…``: a run of 8+
    consecutive characters (abcdefgh, 12345678, hgfedcba) or a short unit repeated over 12+ characters. Measured on
    1,000,000 random base62 and hex keys: none matched."""
    if not _KNOWN_PREFIX.match(v):     # number-based tokens (Telegram bot IDs) aren't judged by their digits
        return False
    body = _KNOWN_PREFIX.sub("", v)
    up = down = 1
    for a, b in zip(body, body[1:]):
        d = ord(b) - ord(a)
        up = up + 1 if d == 1 else 1
        down = down + 1 if d == -1 else 1
        if up >= 8 or down >= 8:
            return True
    # a unit of 1-4 characters repeated over 12+ characters (0000…, abab…, sk-test-test-test): 5 equal hex digits
    # in a row happen by chance (0.03% of random keys), 12 don't
    return bool(re.search(r"(.)\1{11,}|(..)\2{5,}|(...)\3{3,}|(....)\4{2,}", body))


# Test code: keys there are usually fixtures. Folder names and file names (test_x.py, x_test.go, x.spec.ts).
_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|specs?|fixtures?|__fixtures__|testdata|test[_-]data|mocks?)/"
                        r"|(?:^|/)(?:test_[^/]*|[^/]*_test\.[a-z]+|[^/]*\.(?:test|spec)\.[a-z]+|conftest\.py)$")


def in_test_code(location: str) -> bool:
    return bool(_TEST_PATH.search(location.replace("\\", "/")))


def _looks_low_entropy(v: str) -> bool:
    if len(set(v)) < 8:
        return True
    # code references, not literals: settings.bybit_api_secret, os.environ.get, self.cfg.token
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\.?", v):
        return True
    # type names like "client_secret: RealtimeSessionClientSecret" (generated SDK models) are not secrets
    if re.fullmatch(r"(?:[A-Z][a-z]+){2,}", v):
        return True
    # identifiers like "some_function_name_here" are not secrets
    return bool(re.fullmatch(r"[a-z_]+", v)) or bool(re.fullmatch(r"[A-Z_]+", v))


# ---------------------------------------------------------------- passwords typed into commands
# Coding agents save the literal command they were allowed to run ("don't ask again"), and
# transcripts keep every command. Provider keys are caught by PATTERNS above; these catch the
# passwords and tokens that have no recognisable prefix (Apiiro, Nov 2026: 743 of 1,379 leaked
# secrets in Claude Code allow rules were passwords/tokens next to a host, mostly DB logins).
_V = r"""(['"]?)([^\s'"`;|&<>]{3,128})\1"""          # optional quotes, then the value (group 2 of the pair)
CMD_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("env", re.compile(r"\b(?:PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH|SSHPASS|MONGO(?:DB)?_PASSWORD)\s*=\s*" + _V),
     "Database password in a command"),
    ("mysql", re.compile(r"\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n|;&]*?\s-p(?!\s)" + _V),
     "MySQL password in a command (-p)"),
    ("opt", re.compile(r"(?<![\w-])--password[= ](?!-)" + _V), "Password option in a command (--password)"),
    ("sshpass", re.compile(r"\bsshpass\s+-p\s*" + _V), "SSH password in a command (sshpass -p)"),
    ("curl", re.compile(r"\bcurl\b[^\n|;&]*?\s(?:-u|--user)(?:\s+|(?=['\"]))(['\"]?)[^\s:'\"()]{1,64}:"
                        r"([^\s'\"`;|&<>()]{3,128})\1"),
     "HTTP basic-auth password in a command (curl -u)"),
    ("url", re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?|ftps?|smtps?|ldaps?)"
                       r"://[^\s:/@'\"<>]{1,64}:()([^\s@/'\"<>]{3,128})@"), "Password in a connection URL"),
    ("bearer", re.compile(r"(?i)\bbearer\s+()([A-Za-z0-9._~+/-]{20,}=*)"), "Bearer token in a command"),
]
_CMD_FAKE = {"password", "passwd", "pass", "pwd", "secret", "changeme", "mypassword", "yourpassword", "your_password",
             "password123", "pass123", "secret123", "mysecretpassword", "foo", "bar", "foobar", "test", "testing",
             "example", "admin", "root", "postgres", "mysql", "user", "username", "guest", "token", "hunter2",
             "xxx", "xxxx", "abc123", "123456", "12345678", "qwerty", "letmein", "pa55word", "p@ssw0rd", "dbpass",
             "db_password", "db_pass", "mypass", "yourpass", "apikey", "api_key", "your_token", "mytoken", "access_token",
             "tok", "pat", "key", "pw", "pwd123", "s3cret", "secret!", "passw0rd", "pa$$word"}
_HOST_RXS = (re.compile(r"(?:^|\s)(?:-h|--host[= ]|-H(?=\s+\d))\s*['\"]?([A-Za-z0-9.\-]+|\[[0-9a-f:]+\])"),
             re.compile(r"\bhost\s*=\s*['\"]?([A-Za-z0-9.\-]+)"),
             re.compile(r"[@/]([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|localhost)\b"))
PRIVATE_SUFFIXES = (".local", ".internal", ".lan", ".home", ".localdomain", ".test", ".example", ".invalid",
                    ".localhost", ".svc", ".cluster.local")
DOC_HOSTS = ("example.com", "example.org", "example.net")


def classify_host(host: str | None) -> str:
    """public | private (loopback, RFC1918, link-local, *.local, docker names, documentation hosts) | none"""
    if not host:
        return "none"
    h = host.strip("[]").lower().rstrip(".")
    if h in ("localhost", "host.docker.internal") or h.endswith(PRIVATE_SUFFIXES) or "." not in h and ":" not in h:
        return "private"            # bare names (db, postgres, redis) are compose/k8s service names
    if any(h == d or h.endswith("." + d) for d in DOC_HOSTS):
        return "private"
    try:
        import ipaddress
        ip = ipaddress.ip_address(h)
        return "private" if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified) else "public"
    except ValueError:
        return "public"


def _cmd_host(line: str, kind: str, m: re.Match) -> str | None:
    if kind == "url":
        hm = re.match(r"([A-Za-z0-9.\-]+|\[[0-9a-fA-F:]+\])", line[m.end():])
        return hm.group(1) if hm else None
    for rx in _HOST_RXS:
        hm = rx.search(line)
        if hm:
            return hm.group(1)
    return None


def _fake_value(v: str) -> bool:
    """Placeholders, variables and benchmarked look-alikes that aren't real passwords."""
    from urllib.parse import unquote
    lv = v.lower()
    if lv in _CMD_FAKE or _PLACEHOLDER.search(v) or v[0] in "$%{(*<[" or "$(" in v or \
            (len(lv) >= 4 and any(w.startswith(lv) for w in ("password", "passwd", "passphrase", "secret"))):
        return True
    if "\\" in v or "[^" in v or "," in v:                      # regex/sed fragments, port lists
        return True
    if any(c.isspace() for c in unquote(v)):                    # a%20secret: a phrase, not a password
        return True
    if re.fullmatch(r"[*x.\-_]+|[A-Z][A-Z0-9_]*", v):          # ****, xxx, DB_PASSWORD (a variable name)
        return True
    return bool(re.fullmatch(r"(?i)(my|your|the|some)?_?(db|database|mysql|pg|redis|ssh|root|admin|user)?_?"
                             r"(pass(word|wd)?|pwd|secret|token)s?_?(here|123)?", v))


def iter_command_secrets(line: str):
    """Yield ``(rule, severity, label, value, end)`` for passwords/tokens typed into commands."""
    for kind, rx, label in CMD_PATTERNS:
        for m in rx.finditer(line):
            value = m.group(2)
            # bearer values have no prefix: require some randomness (JWTs look like a.b.c, so not _looks_low_entropy)
            if _fake_value(value) or (kind == "bearer" and (len(set(value)) < 10 or _looks_like_words(value)
                                                             or not re.search(r"\d", value))):
                continue
            if kind == "url" and value.lower() in ("x-oauth-basic", ""):
                continue
            host = _cmd_host(line, kind, m)
            if kind == "url" and not host:
                continue                # "https://user:tok@" in prose: no host, nothing to log in to
            where = classify_host(host)
            if kind in ("env", "mysql", "opt") and where == "none":
                where = "private"       # no host given: local socket
            if where == "private":
                yield "secret.command-password-private", Severity.LOW, label + " (local or private host)", value, m.end()
            else:
                yield "secret.command-password", Severity.HIGH, label, value, m.end()


RULE_SEVERITY = {"secret.command-password": Severity.HIGH, "secret.command-password-private": Severity.LOW,
                 "secret.generic-assignment": Severity.MEDIUM}


def scan_file(path: Path, *, context: str, display: str | None = None) -> list[Finding]:
    try:
        if path.suffix.lower() in TEXT_SUFFIX_SKIP or path.stat().st_size > MAX_FILE_BYTES:
            return []
        data = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in data[:4096]:
        return []
    return scan_text(data.decode("utf-8", "replace"), display or str(path), context=context)


SENSITIVE_FILES = [".env", "auth.json", ".git-credentials", ".netrc", "credentials.json", ".credentials.json",
                   "id_rsa", "id_ed25519", "id_ecdsa"]


def permissions_checked() -> bool:
    """POSIX mode bits mean something; on Windows (NTFS ACLs) Python reports nearly every file as 0o666."""
    return os.name == "posix"


def permissions_note() -> Finding:
    """One explicit note per run instead of silently skipping permission checks (fail closed)."""
    return Finding(
        rule="scanner.permissions-not-checked", category="scanner", severity=Severity.LOW,
        title="File permissions weren't checked (Windows)",
        location=os.environ.get("USERPROFILE", str(Path.home())), subject="permissions",
        detail="On Windows, access is controlled by NTFS ACLs, which asca (standard library only) can't read; the "
               "POSIX mode bits Python reports are meaningless there. So 'credential file / transcripts readable by "
               "other users' isn't checked on this machine.",
        remediation="Keep credential files and agent history inside your user profile (C:\\Users\\<you>), which "
                    "other standard users can't read by default; check a file with `icacls <file>` and remove "
                    "entries for Everyone, Users or Authenticated Users.")


def audit_permissions(path: Path, *, label: str) -> list[Finding]:
    """Flag credential files readable by group/other (POSIX only)."""
    if os.name != "posix" or not path.exists() or path.is_symlink():
        return []
    try:
        mode = path.stat().st_mode
    except OSError:
        return []
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        world = bool(mode & stat.S_IROTH)
        return [Finding(
            rule="secret.file-permissions", category="secrets",
            severity=Severity.HIGH if world else Severity.MEDIUM,
            title=f"{label} is readable by {'everyone' if world else 'group'}",
            location=str(path), subject=label,
            detail=f"Mode {stat.filemode(mode)} ({oct(mode & 0o777)}). Other local users or processes "
                   f"(including other containers sharing the volume) can read the credentials.",
            remediation=f"`{fsutil.cmd_chmod('600', [path])}`",
        )]
    return []
