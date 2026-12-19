"""WO-01: Strict 6-commons domain allowlist, zero-credential assertion, and outbound PII scrubber.

Enforces OD-WEB-01:
- Zero personal accounts, zero API keys / cookies / Authorization headers.
- Zero Google/Scholar/YouTube/social/video scraping.
- Exact host-level allowlist matching (never `.endswith(...)` suffix bypass).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import re
from typing import Iterable, Mapping
from urllib.parse import parse_qsl, urlparse

POLITE_USER_AGENT = "XuanwuPublicKnowledgeReader/1.0 (+local-readonly-commons)"

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})

# Six global public commons knowledge bases (official unauthenticated APIs & static docs).
ALLOWED_PUBLIC_COMMONS_HOSTS: frozenset[str] = frozenset({
    # Base 1: Comprehensive encyclopedia & ArchWiki
    "en.wikipedia.org",
    "zh.wikipedia.org",
    "www.wikidata.org",
    "wiki.archlinux.org",
    # Base 2: Computer science / AI preprints
    "export.arxiv.org",
    "arxiv.org",
    # Base 3: Open academic catalog (CC0)
    "api.openalex.org",
    # Base 4: Official public engineering Q&A and tech community APIs
    "api.stackexchange.com",
    "hn.algolia.com",
    # Base 5: Language package registries
    "pypi.org",
    "registry.npmjs.org",
    "crates.io",
    "proxy.golang.org",
    # Base 6: Authoritative technical standards & official static docs (including studio core stacks)
    "www.rfc-editor.org",
    "developer.mozilla.org",
    "docs.python.org",
    "doc.rust-lang.org",
    "raw.githubusercontent.com",
    "api.github.com",
    # Studio game/3D engines & AI/ML/systems official unauthenticated documentation (RET-04)
    "docs.unity3d.com",
    "docs.blender.org",
    "docs.godotengine.org",
    "huggingface.co",
    "pytorch.org",
    "docs.pytorch.org",
    "developer.apple.com",
    "learn.microsoft.com",
    "sqlite.org",
    "www.sqlite.org",
    "cmake.org",
    "go.dev",
    "pkg.go.dev",
    "docs.rs",
})

# Exact static CDN subresource allowlist shared with the dual-kernel container (SEC-03 / RET-04).
ALLOWED_STATIC_CDN_HOSTS: frozenset[str] = frozenset({
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "pypi.org",
    "files.pythonhosted.org",
    "static.rust-lang.org",
    "mdnplay.dev",
    "wikimedia.org",
    "upload.wikimedia.org",
})

# Restricted read-only path prefixes for multi-purpose public hubs (zero account/auth pages).
_HUGGINGFACE_FORBIDDEN_PATH_PREFIXES: tuple[str, ...] = (
    "/login",
    "/join",
    "/oauth",
    "/settings",
    "/new",
    "/api/whoami",
    "/api/settings",
)

# Explicit deny-list suffixes for commercial search, video, social, and internal domains.
FORBIDDEN_PLATFORM_ROOTS: frozenset[str] = frozenset({
    "google.com",
    "googleapis.com",
    "youtube.com",
    "youtu.be",
    "zhihu.com",
    "bilibili.com",
    "xiaohongshu.com",
    "weibo.com",
    "douyin.com",
    "qq.com",
    "weixin.qq.com",
    "reddit.com",
    "x.com",
    "twitter.com",
    "facebook.com",
    "instagram.com",
    "tiktok.com",
    "linkedin.com",
    "localhost",
    "local",
    "internal",
    "lan",
    "home.arpa",
})

FORBIDDEN_AUTH_HEADERS: frozenset[str] = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-session-token",
})

FORBIDDEN_AUTH_QUERY_KEYS: frozenset[str] = frozenset({
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "auth_token",
    "id_token",
    "key",
    "session",
    "session_id",
    "sid",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "jwt",
    "bearer",
    "auth",
})


class PublicWebPolicyError(ValueError):
    """Base error for outbound public web policy violations."""

    code: str = "PUBLIC_WEB_POLICY_ERROR"

    def __init__(self, message: str, *, code: str | None = None):
        super().__init__(message)
        if code is not None:
            self.code = code


class DomainNotAllowlistedError(PublicWebPolicyError):
    """Raised when URL scheme, port, or host violates the strict 6-commons allowlist."""

    code = "DOMAIN_NOT_ALLOWLISTED"


class ZeroAuthViolationError(PublicWebPolicyError):
    """Raised when any Cookie, Authorization, API key, or URL credential is present."""

    code = "ZERO_AUTH_VIOLATION"


class OutboundQueryRejectedError(PublicWebPolicyError):
    """Raised when an outbound query is empty or strictly internal PII after scrubbing."""

    code = "QUERY_CONTAINS_INTERNAL_PII"


@dataclass(frozen=True)
class ValidatedPublicUrl:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    is_llms_txt_extra: bool = False


def _normalize_host(raw_host: str | None) -> str:
    if not raw_host or not isinstance(raw_host, str):
        return ""
    host = raw_host.strip().lower().rstrip(".")
    # Reject whitespace, control chars, or embedded slashes/backslashes.
    if not host or any(ord(ch) <= 32 or ch in "/\\@" for ch in host):
        return ""
    return host


def _is_ip_literal(host: str) -> bool:
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _matches_forbidden_root(host: str) -> bool:
    labels = host.split(".")
    if host == "host.docker.internal":
        return True
    for i in range(len(labels)):
        tail = ".".join(labels[i:])
        if tail in FORBIDDEN_PLATFORM_ROOTS:
            return True
    return False


class AllowlistPolicy:
    """Deterministic exact-host allowlist and zero-credential gate."""

    def __init__(
        self,
        *,
        allowed_hosts: Iterable[str] | None = None,
        extra_llms_txt_hosts: Iterable[str] = (),
    ):
        base = ALLOWED_PUBLIC_COMMONS_HOSTS if allowed_hosts is None else frozenset(
            _normalize_host(h) for h in allowed_hosts if _normalize_host(h)
        )
        extras: set[str] = set()
        for raw in extra_llms_txt_hosts:
            h = _normalize_host(raw)
            if not h or _is_ip_literal(h) or _matches_forbidden_root(h):
                raise DomainNotAllowlistedError(
                    f"Refused unsafe extra llms.txt host: {raw!r}",
                    code="FORBIDDEN_EXTRA_HOST",
                )
            extras.add(h)
        self.allowed_hosts: frozenset[str] = base
        self.extra_llms_txt_hosts: frozenset[str] = frozenset(extras)

    def validate_url(
        self,
        raw_url: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> ValidatedPublicUrl:
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise DomainNotAllowlistedError("Empty URL rejected", code="EMPTY_URL")
        candidate = raw_url.strip()
        if any(ch in candidate for ch in ("\r", "\n", "\x00")):
            raise DomainNotAllowlistedError("Control characters in URL rejected", code="INVALID_URL_CONTROL_CHAR")

        parsed = urlparse(candidate)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            raise DomainNotAllowlistedError(
                f"Disallowed URL scheme {scheme!r}; only http/https permitted",
                code=f"SCHEME_BLOCKED:{scheme}",
            )

        if parsed.username is not None or parsed.password is not None:
            raise ZeroAuthViolationError(
                "Embedded credentials in URL userinfo are strictly forbidden",
                code="URL_CREDENTIALS_FORBIDDEN",
            )

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise DomainNotAllowlistedError(f"Malformed URL port: {exc}", code="PORT_MALFORMED") from exc

        port = explicit_port or (443 if scheme == "https" else 80)
        if port not in ALLOWED_PORTS:
            raise DomainNotAllowlistedError(
                f"Disallowed port {port}; only 80/443 permitted",
                code=f"PORT_BLOCKED:{port}",
            )

        host = _normalize_host(parsed.hostname)
        if not host:
            raise DomainNotAllowlistedError("Missing or malformed host", code="EMPTY_HOST")

        if _is_ip_literal(host):
            raise DomainNotAllowlistedError(
                f"Direct IP literal host {host!r} is forbidden",
                code="IP_LITERAL_BLOCKED",
            )

        if _matches_forbidden_root(host):
            raise DomainNotAllowlistedError(
                f"Host {host!r} belongs to forbidden commercial/internal platform",
                code=f"FORBIDDEN_PLATFORM:{host}",
            )

        # Strict exact-host membership check (never `.endswith(...)`!).
        is_extra = False
        if host in self.allowed_hosts:
            is_extra = False
            if host == "huggingface.co":
                path_low = (parsed.path or "/").strip().lower()
                if any(path_low.startswith(pref) for pref in _HUGGINGFACE_FORBIDDEN_PATH_PREFIXES):
                    raise DomainNotAllowlistedError(
                        f"Disallowed account/auth path on huggingface.co: {parsed.path!r}",
                        code="HUGGINGFACE_AUTH_PATH_BLOCKED",
                    )
        elif host in self.extra_llms_txt_hosts:
            is_extra = True
            # Extra registered doc hosts are restricted to /llms.txt or /llms-full.txt static docs.
            path_norm = (parsed.path or "/").strip()
            if path_norm not in ("/llms.txt", "/llms-full.txt"):
                raise DomainNotAllowlistedError(
                    f"Extra llms.txt host {host!r} only permits /llms.txt paths, got {path_norm!r}",
                    code="EXTRA_HOST_NON_LLMS_TXT_PATH",
                )
        else:
            raise DomainNotAllowlistedError(
                f"Host {host!r} is not in the 6 public commons allowlist",
                code=f"DOMAIN_NOT_ALLOWLISTED:{host}",
            )

        # Zero-auth query parameter audit.
        for q_key, _q_val in parse_qsl(parsed.query, keep_blank_values=True):
            norm_key = q_key.strip().lower()
            if norm_key in FORBIDDEN_AUTH_QUERY_KEYS:
                raise ZeroAuthViolationError(
                    f"Forbidden credential-like query parameter {q_key!r}",
                    code=f"FORBIDDEN_QUERY_CREDENTIAL:{norm_key}",
                )

        # Zero-auth header audit.
        if headers is not None:
            self.sanitize_headers(headers)

        return ValidatedPublicUrl(
            url=candidate,
            scheme=scheme,
            host=host,
            port=port,
            path=parsed.path or "/",
            query=parsed.query or "",
            is_llms_txt_extra=is_extra,
        )

    def sanitize_headers(self, headers: Mapping[str, str] | None = None) -> dict[str, str]:
        """Validate zero-auth headers and inject compliant polite User-Agent."""
        clean: dict[str, str] = {}
        for k, v in (headers or {}).items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ZeroAuthViolationError("Header keys and values must be strings", code="INVALID_HEADER_TYPE")
            if any(ch in k or ch in v for ch in ("\r", "\n", "\x00")):
                raise ZeroAuthViolationError("Header CRLF injection rejected", code="HEADER_CRLF_REJECTED")
            lower_k = k.strip().lower()
            if lower_k in FORBIDDEN_AUTH_HEADERS or "cookie" in lower_k or "auth" in lower_k:
                raise ZeroAuthViolationError(
                    f"Forbidden authentication/cookie header {k!r} blocked by OD-WEB-01",
                    code=f"FORBIDDEN_HEADER:{lower_k}",
                )
            if lower_k == "user-agent":
                continue
            clean[k.strip()] = v.strip()

        clean["User-Agent"] = POLITE_USER_AGENT
        clean.setdefault("Accept-Encoding", "gzip, deflate")
        return clean


# Outbound query PII & secret patterns
_FEISHU_ID_RE = re.compile(r"\b(?:ou|oc|om|on|cli|cmt|evt)_[A-Za-z0-9_-]{4,}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CN_PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)")
_INTL_PHONE_RE = re.compile(r"(?<!\d)\+\d{1,3}[-.\s]?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d)")
_LOCAL_UNIX_PATH_RE = re.compile(r"(?:/Users/|/private/|/home/|/var/folders/|/Volumes/)[^\s'\"<>|]+")
_LOCAL_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\(?:[^\s'\"<>|]+\\)*[^\s'\"<>|]+")
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|xox[baprs]-[0-9A-Za-z-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{10,}"
    r"|[0-9a-fA-F]{40,}"
    r")\b"
)


@dataclass(frozen=True)
class ScrubbedQuery:
    cleaned_query: str
    redacted_categories: tuple[str, ...]
    original_sha256: str
    had_redactions: bool


class OutboundQueryScrubber:
    """Strips internal Feishu IDs, PII, local paths, secrets, and studio member names before egress."""

    def __init__(self, *, internal_member_names: Iterable[str] = ()):
        names = [n.strip() for n in internal_member_names if isinstance(n, str) and len(n.strip()) >= 2]
        # Sort longest-first to avoid partial overlaps.
        self._member_names: tuple[str, ...] = tuple(sorted(set(names), key=len, reverse=True))
        if self._member_names:
            escaped = "|".join(re.escape(n) for n in self._member_names)
            self._member_re: re.Pattern[str] | None = re.compile(escaped, re.IGNORECASE)
        else:
            self._member_re = None

    def scrub(self, query: str) -> ScrubbedQuery:
        if not isinstance(query, str):
            raise OutboundQueryRejectedError("Query must be a string", code="INVALID_QUERY_TYPE")
        original_sha = hashlib.sha256(query.encode("utf-8")).hexdigest()
        text = query
        categories: list[str] = []

        rules: list[tuple[str, re.Pattern[str]]] = [
            ("FEISHU_ID", _FEISHU_ID_RE),
            ("EMAIL", _EMAIL_RE),
            ("PHONE", _CN_PHONE_RE),
            ("PHONE", _INTL_PHONE_RE),
            ("LOCAL_PATH", _LOCAL_UNIX_PATH_RE),
            ("LOCAL_PATH", _LOCAL_WIN_PATH_RE),
            ("SECRET_TOKEN", _SECRET_TOKEN_RE),
        ]
        for cat, pat in rules:
            new_text, count = pat.subn(" ", text)
            if count > 0:
                text = new_text
                if cat not in categories:
                    categories.append(cat)

        if self._member_re is not None:
            new_text, count = self._member_re.subn(" ", text)
            if count > 0:
                text = new_text
                if "INTERNAL_MEMBER_NAME" not in categories:
                    categories.append("INTERNAL_MEMBER_NAME")

        cleaned = re.sub(r"\s+", " ", text).strip()
        return ScrubbedQuery(
            cleaned_query=cleaned,
            redacted_categories=tuple(categories),
            original_sha256=original_sha,
            had_redactions=bool(categories),
        )

    def scrub_or_raise(self, query: str, *, strict_reject_on_pii: bool = False) -> ScrubbedQuery:
        result = self.scrub(query)
        if strict_reject_on_pii and result.had_redactions:
            raise OutboundQueryRejectedError(
                f"Outbound query contained internal PII/secrets: {', '.join(result.redacted_categories)}",
                code="QUERY_CONTAINS_INTERNAL_PII",
            )
        if not result.cleaned_query:
            raise OutboundQueryRejectedError(
                "Outbound query became empty after PII/secret scrubbing",
                code="EMPTY_AFTER_PII_SCRUB",
            )
        return result
