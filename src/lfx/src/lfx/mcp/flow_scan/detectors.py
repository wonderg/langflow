"""Find secrets, personal data and risky URLs in the text of a flow's fields.

Every sample that leaves this module is masked: a scan report must not become a
second copy of the secret it found. Each pattern starts with a lookbehind on its
own character class, so a match can only begin where a run of such characters
begins; that keeps a long hostile string linear instead of quadratic. Each field
is read up to ``MAX_SCAN_CHARS``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote_plus, urlsplit

from lfx.mcp.redact import is_sensitive_field

MAX_SCAN_CHARS = 200_000
MAX_HITS_PER_FIELD = 20

CREDENTIAL = "credential"
PII = "pii"

_RUN_START = r"(?<![A-Za-z0-9_-])"
_SHOW_ENDS_FROM = 16


@dataclass(frozen=True)
class Hit:
    kind: str
    category: str
    sample: str


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Anthropic API key", re.compile(_RUN_START + r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI-style API key", re.compile(_RUN_START + r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}")),
    ("AWS access key", re.compile(r"(?<![0-9A-Z])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])")),
    ("GitHub token", re.compile(_RUN_START + r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("Slack token", re.compile(_RUN_START + r"xox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(_RUN_START + r"AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
    ("Stripe live key", re.compile(_RUN_START + r"(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("Hugging Face token", re.compile(_RUN_START + r"hf_[A-Za-z0-9]{30,}")),
    ("Groq API key", re.compile(_RUN_START + r"gsk_[A-Za-z0-9]{30,}")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    (
        "JSON Web Token",
        re.compile(_RUN_START + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ),
)
# password: x, "apiKey": "x", client_secret=x, aws_secret_access_key=x, token: x
_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)"
    r"(?:[_-][A-Za-z0-9_-]{0,30})?[\"']?[ \t]{0,8}[:=][ \t]{0,8}[\"']?([^\s\"'{}<>]{8,})"
)
# Authorization: Bearer x / Token x / Basic x
_SCHEME = re.compile(r"(?i)(?<![A-Za-z0-9])(?:bearer|token|basic)[ \t]{1,8}([A-Za-z0-9._~+/=-]{12,})")
# Variable names, template slots and masks are not secrets.
_PLACEHOLDER = re.compile(r"^[A-Z][A-Z0-9_]*$|^\$|^\*+$|^[xX]{4,}$|^<[^>]*>$")
_LETTER = re.compile(r"[A-Za-z]")
_DIGIT = re.compile(r"\d")
_CREDENTIAL_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
    "ocp-apim-subscription-key",
}

_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,4}\.[A-Za-z]{2,24}\b")
_EXAMPLE_DOMAINS = re.compile(
    r"(^|\.)(example\.(com|org|net)|test\.com|domain\.com|email\.com|company\.com|yourcompany\.com|acme\.com|"
    r"sample\.com|localhost)$",
    re.IGNORECASE,
)
# Shared mailboxes name a role, not a person.
_ROLE_MAILBOX = re.compile(
    r"^(support|suporte|info|contact|contato|help|ajuda|hello|sales|vendas|team|admin|noreply|no-reply|"
    r"security|privacy|privacidade|billing|financeiro|careers|jobs|press|marketing|atendimento|sac)$",
    re.IGNORECASE,
)
# A separator only joins numbers when a digit follows it, so a sentence's final period still ends a match.
_NUMBER_START = r"(?<!\d)(?<!\d[./-])"
_NUMBER_END = r"(?!\d)(?![./-]\d)"
_CPF = re.compile(_NUMBER_START + r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}" + _NUMBER_END)
_CNPJ = re.compile(_NUMBER_START + r"\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}" + _NUMBER_END)
_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
_SSN = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])")
_PHONE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[ -]?)?\(?\d{2,3}\)?[ -]?9?\d{4}[ -]\d{4}(?![\d-])")

_URL = re.compile(r"(?<![A-Za-z0-9+.-])https?://[^\s\"'<>`]+", re.IGNORECASE)
_SECRET_PARAMS = {
    "api_key",
    "apikey",
    "key",
    "token",
    "access_token",
    "auth",
    "secret",
    "client_secret",
    "password",
    "sig",
    "signature",
}
_INTERNAL_NAMES = ("localhost", "metadata.google.internal", "metadata")


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def cpf_is_valid(text: str) -> bool:
    digits = _digits(text)
    if len(digits) != 11 or len(set(digits)) == 1:  # noqa: PLR2004
        return False
    for size in (9, 10):
        total = sum(int(d) * (size + 1 - i) for i, d in enumerate(digits[:size]))
        if (total * 10 % 11) % 10 != int(digits[size]):
            return False
    return True


def cnpj_is_valid(text: str) -> bool:
    digits = _digits(text)
    if len(digits) != 14 or len(set(digits)) == 1:  # noqa: PLR2004
        return False
    for size in (12, 13):
        weights = list(range(size - 7, 1, -1)) + list(range(9, 1, -1))
        remainder = sum(int(d) * w for d, w in zip(digits[:size], weights, strict=True)) % 11
        if (0 if remainder < 2 else 11 - remainder) != int(digits[size]):  # noqa: PLR2004
            return False
    return True


def card_is_valid(text: str) -> bool:
    """Luhn checksum plus a major-network prefix, so order and invoice numbers rarely pass."""
    digits = _digits(text)
    if not 13 <= len(digits) <= 19 or digits[0] not in "23456":  # noqa: PLR2004
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2:
            value = value * 2 - 9 if value > 4 else value * 2  # noqa: PLR2004
        total += value
    return total % 10 == 0


def mask(value: str, *, show_ends: bool = True) -> str:
    """Hide a secret; long keys keep their first 4 and last 2 characters, which name the key type."""
    if not show_ends or len(value) < _SHOW_ENDS_FROM:
        return f"[hidden, {len(value)} chars]"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    tld = domain.rsplit(".", 1)[-1]
    return f"{local[:1]}***@{domain[:1]}***.{tld}"


def _mask_tail(value: str, keep: int = 2) -> str:
    return f"***{_digits(value)[-keep:]}"


def field_text(value: Any, limit: int = MAX_SCAN_CHARS) -> str:
    """Flatten a field value (text, table rows, dicts) into one string of at most ``limit`` characters."""
    parts: list[str] = []
    size = 0
    stack: list[Any] = [value]
    while stack and size < limit:
        item = stack.pop()
        if isinstance(item, str):
            parts.append(item)
            size += len(item) + 1
        elif isinstance(item, dict):
            stack.extend(reversed(list(item.values())))
        elif isinstance(item, (list, tuple)):
            stack.extend(reversed(item))
    return "\n".join(parts)[:limit]


def _looks_like_password(value: str) -> bool:
    return not _PLACEHOLDER.search(value) and bool(_LETTER.search(value)) and bool(_DIGIT.search(value))


def _looks_like_token(value: str) -> bool:
    """Opaque tokens, base64 included, mix digits or letter cases; prose words do not."""
    mixed_case = any(char.isupper() for char in value) and any(char.islower() for char in value)
    return _looks_like_password(value) or (not _PLACEHOLDER.search(value) and mixed_case)


def find_secrets(text: str) -> list[Hit]:
    hits: list[Hit] = []
    starts: set[int] = set()
    for kind, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            if match.start() in starts:
                continue
            starts.add(match.start())
            hits.append(Hit(kind, CREDENTIAL, mask(match.group(0))))
            if len(hits) >= MAX_HITS_PER_FIELD:
                return hits
    covered = [(match.start(), match.end()) for _, pattern in _SECRET_PATTERNS for match in pattern.finditer(text)]
    checks = (
        ("password or key in plain text", _ASSIGNMENT, _looks_like_password),
        ("bearer token", _SCHEME, _looks_like_token),
    )
    for kind, pattern, plausible in checks:
        for match in pattern.finditer(text):
            value = match.group(1)
            if any(start <= match.start(1) < end for start, end in covered) or not plausible(value):
                continue
            covered.append(match.span(1))
            hits.append(Hit(kind, CREDENTIAL, mask(value, show_ends=False)))
            if len(hits) >= MAX_HITS_PER_FIELD:
                return hits
    return hits


def header_credentials(value: Any) -> list[Hit]:
    """Credentials typed into header rows such as ``{"key": "X-API-Key", "value": "..."}``."""
    pairs: list[tuple[str, Any]] = []
    if isinstance(value, dict):
        pairs.extend((str(name), item) for name, item in value.items())
    elif isinstance(value, list):
        for row in value:
            if isinstance(row, dict):
                name = row.get("key") or row.get("name") or row.get("header")
                pairs.append((str(name or ""), row.get("value")))
    hits = []
    for name, item in pairs:
        sensitive = name.strip().lower() in _CREDENTIAL_HEADERS or is_sensitive_field(name.strip())
        if not sensitive or not isinstance(item, str):
            continue
        secret = item.strip().rsplit(" ", 1)[-1]
        if len(secret) >= 8 and _looks_like_token(secret) and not secret.startswith("{"):  # noqa: PLR2004
            hits.append(Hit(f"credential in the {name.strip()} header", CREDENTIAL, mask(secret, show_ends=False)))
    return hits[:MAX_HITS_PER_FIELD]


def _personal_matches(text: str, *, limit: int | None) -> list[tuple[re.Match[str], str, str]]:
    """Personal data in ``text``; a finding counts each number once, redaction needs every copy."""
    found: list[tuple[re.Match[str], str, str]] = []
    for match in _EMAIL.finditer(text):
        local, _, domain = match.group(0).rpartition("@")
        if limit is None or (not _EXAMPLE_DOMAINS.search(domain) and not _ROLE_MAILBOX.match(local)):
            found.append((match, "email address", _mask_email(match.group(0))))
    seen: set[str] = set()
    checks = (
        (_CNPJ, "CNPJ", cnpj_is_valid, 2),
        (_CPF, "CPF", cpf_is_valid, 2),
        (_CARD, "payment card number", card_is_valid, 4),
        (_SSN, "US Social Security number", None, 4),
        (_PHONE, "phone number", None, 2),
    )
    taken: list[tuple[int, int]] = []
    for pattern, kind, valid, keep in checks:
        for match in pattern.finditer(text):
            digits = _digits(match.group(0))
            if any(start <= match.start() < end for start, end in taken):
                continue
            if valid is not None and not valid(match.group(0)):
                continue
            taken.append(match.span())
            if limit is not None and digits in seen:
                continue
            seen.add(digits)
            found.append((match, kind, _mask_tail(match.group(0), keep)))
    return found if limit is None else found[:limit]


def find_personal_data(text: str) -> list[Hit]:
    return [Hit(kind, PII, sample) for _, kind, sample in _personal_matches(text, limit=MAX_HITS_PER_FIELD)]


def _secret_query_pairs(query: str) -> list[tuple[str, str, str]]:
    """Raw ``name=value`` pairs whose name is a credential; ``&amp;`` from HTML text counts as ``&``."""
    pairs = []
    for raw in query.split("&"):
        name, sep, value = raw.partition("=")
        clean = unquote_plus(name.rsplit(";", 1)[-1]).strip().lower()
        if sep and value and clean in _SECRET_PARAMS:
            pairs.append((raw, clean, value))
    return pairs


def _redact_url(match: re.Match[str]) -> str:
    url = match.group(0)
    try:
        parts = urlsplit(url)
        password = parts.password
    except ValueError:
        return url
    if password:
        url = url.replace(f":{password}@", ":[hidden]@", 1)
    for raw, _, value in _secret_query_pairs(parts.query):
        url = url.replace(raw, raw[: len(raw) - len(value)] + "[hidden]", 1)
    return url


def redact_sensitive_text(text: str) -> str:
    """Replace every secret and every copy of personal data in ``text`` with its masked form."""
    for _, pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: mask(m.group(0)), text)
    text = _URL.sub(_redact_url, text)
    for pattern, plausible in ((_ASSIGNMENT, _looks_like_password), (_SCHEME, _looks_like_token)):
        text = pattern.sub(
            lambda m, plausible=plausible: m.group(0).replace(m.group(1), mask(m.group(1), show_ends=False))
            if plausible(m.group(1))
            else m.group(0),
            text,
        )
    spans = sorted(((m.start(), m.end(), sample) for m, _, sample in _personal_matches(text, limit=None)), reverse=True)
    for start, end, sample in spans:
        text = text[:start] + sample + text[end:]
    return text


def urls_in(text: str) -> list[str]:
    return [match.group(0).rstrip(".,;)]}") for match in _URL.finditer(text)][:MAX_HITS_PER_FIELD]


def url_credentials(url: str) -> str:
    """The kind of credential a URL carries in its user info or query, or ``""``."""
    try:
        parts = urlsplit(url)
        password = parts.password
    except ValueError:
        return ""
    if password:
        return "user and password in the URL"
    for _, name, value in _secret_query_pairs(parts.query):
        if len(value) >= 8 and not value.startswith(("{", "%7B")):  # noqa: PLR2004
            return f"'{name}' query parameter"
    return ""


def internal_host(url: str) -> str:
    """The host if the URL points at this machine, a private network or a cloud metadata service."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    if not host:
        return ""
    if host in _INTERNAL_NAMES or host.endswith((".internal", ".local", ".localhost")):
        return host
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
        return host
    return ""
