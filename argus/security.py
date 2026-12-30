"""Unified security controls for ARGUS.

Provides:
- Process hardening (core dump suppression) and secret redaction.
- Strict 0600 file permission enforcement for local secret files.
- Strict OpenAI-compatible LLM endpoint allowlisting (HTTPS + SSRF-safe hosts + optional `ARGUS_ALLOWED_LLM_HOSTS`).
- OWASP-aligned SSRF-safe HTTP(S) validation and transport:
  * Scheme/port/userinfo/hostname checks.
  * IPv4/IPv6 + IPv4-mapped IPv6 non-global IP blocking (loopback, RFC1918,
    link-local/cloud metadata, CGNAT, 198.18.0.0/15 fake-IP, ULA, multicast).
  * Fail-closed complete A+AAAA DNS-over-HTTPS (Status==0) verification when
    system DNS returns synthetic TUN fake-IP (198.18.0.0/15).
  * Unconditional actual IP pinning with preserved Host header and TLS SNI
    (trust_env=False) to eliminate DNS rebinding and ambient proxy bypasses.
  * Streaming byte limit enforced inside SafeAsyncTransport for ALL callers
    (including upstream Horizon scrapers).
  * Manual per-hop redirect validation with cross-origin credential stripping.
- Untrusted input sanitization for prompt-injection structural boundaries.
"""

from __future__ import annotations

import asyncio
import html
import ipaddress
import logging
import os
import re
import resource
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

logger = logging.getLogger(__name__)

DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB
DEFAULT_MAX_REDIRECTS = 5
USER_AGENT = "ARGUS/1.0 (+personal-intelligence; strict-ssrf-safe)"

_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.google",
    "metadata.azure.com",
    "instance-data",
}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".localdomain")

_SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"(?i)(https?://[^/\s:@]+:)[^/\s@]+(@)"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?)[^\s'\",;]{8,}"),
]

_DEFAULT_ALLOWED_LLM_HOSTS = frozenset({
    "api.openai.com",
    "api.deepseek.com",
    "openrouter.ai",
    "api.groq.com",
    "api.together.xyz",
    "api.mistral.ai",
    "api.siliconflow.cn",
    "generativelanguage.googleapis.com",
    "api.anthropic.com",
    "api.x.ai",
    "dashscope.aliyuncs.com",
    "ark.cn-beijing.volces.com",
    "api.moonshot.cn",
    "open.bigmodel.cn",
    "aurelisapi.com",
})
_ALLOWED_AURELIS_HOSTS = _DEFAULT_ALLOWED_LLM_HOSTS


class SecurityError(RuntimeError):
    """Base error for ARGUS security guard violations."""


class UnsafeURLError(SecurityError):
    """Raised when a URL fails SSRF / protocol / destination checks."""


class ResponseTooLargeError(SecurityError):
    """Raised when a streamed HTTP response exceeds max_bytes."""


def harden_process() -> None:
    """Disable core dumps to prevent in-memory secrets leaking to disk."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError):
        pass


def sanitize_stored_url(raw_url: str, max_len: int = 1200) -> str:
    """Strip control characters, embedded credentials (userinfo), and non-HTTP(S) schemes before storing URLs."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw_url or "")).strip()
    if not cleaned:
        return ""
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        return ""
    default_port = 80 if scheme == "http" else 443
    netloc = f"{host}:{port}" if (port is not None and port != default_port) else host
    return urlunsplit((scheme, netloc, parsed.path, parsed.query, parsed.fragment))[:max_len]


def xml_attr_escape(text: str, max_chars: int = 500) -> str:
    """Sanitize untrusted text and XML-escape quotes/brackets for safe embedding in XML-like prompt attributes."""
    safe = sanitize_untrusted_text(text, max_chars=max_chars)
    return html.escape(safe, quote=True)


def xml_text_escape(text: str, max_chars: int = 6000) -> str:
    """Sanitize untrusted text and escape angle brackets/ampersands so content cannot break <untrusted_source_data> bounds."""
    safe = sanitize_untrusted_text(text, max_chars=max_chars)
    return html.escape(safe, quote=False)


def write_secret_file_0600(path: str | Path, content: str) -> Path:
    """Atomically write sensitive local credentials with mkstemp (O_EXCL), 0600 mode, and fsync."""
    import os
    import tempfile

    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(target))
        os.chmod(str(target), 0o600)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def redact_secrets(text: str) -> str:
    """Scrub Bearer tokens, API keys, and embedded URL credentials from logs/errors."""
    if not text:
        return ""
    cleaned = str(text)
    for rx in _SECRET_PATTERNS:
        if rx.groups == 2:
            cleaned = rx.sub(r"\1<REDACTED>\2", cleaned)
        elif rx.groups == 1:
            cleaned = rx.sub(r"\1<REDACTED>", cleaned)
        else:
            cleaned = rx.sub("<REDACTED>", cleaned)
    return cleaned


def sanitize_untrusted_text(text: str, max_chars: int = 12_000) -> str:
    """Strip control characters and neutralize boundary tags in untrusted source content."""
    if not text:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", str(text))
    cleaned = re.sub(r"</?\s*untrusted_source_data[^>]*>", "[tag-removed]", cleaned, flags=re.I)
    cleaned = re.sub(r"</?\s*system[^>]*>", "[tag-removed]", cleaned, flags=re.I)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_chars]


def read_secret_file(path: str | Path, *, require_strict_mode: bool = True) -> str:
    """Read a secret file strictly enforcing exact 0600 permissions by default."""
    p = Path(path).expanduser()
    if not p.is_file():
        return ""
    st = p.stat()
    mode = st.st_mode & 0o777
    if require_strict_mode and mode != 0o600:
        raise SecurityError(f"Secret file {p.name} has mode {oct(mode)}; strictly require 0600")
    return p.read_text(encoding="utf-8").strip()


_RFC_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _normalize_llm_hostname(host: str) -> str:
    """Normalize a hostname via IDNA ASCII and lowercase; return empty string if invalid."""
    raw = (host or "").strip().rstrip(".")
    if not raw or "://" in raw or "/" in raw or ":" in raw or "@" in raw or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw):
        return ""
    try:
        ipaddress.ip_address(raw)
        return raw.lower()
    except ValueError:
        pass
    try:
        ascii_host = raw.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return ""
    if not ascii_host or len(ascii_host) > 253:
        return ""
    return ascii_host


def _is_safe_llm_hostname(host: str) -> bool:
    """Validate that a configured LLM hostname is a strict RFC-compliant, non-local public host."""
    h = _normalize_llm_hostname(host)
    if not h:
        return False
    if h in _BLOCKED_HOSTNAMES or any(h.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(h)
    except ValueError:
        labels = h.split(".")
        if len(labels) < 2:
            return False
        if not all(_RFC_LABEL_RE.fullmatch(lbl) for lbl in labels):
            return False
        if labels[-1].isdigit():
            return False
        return True
    else:
        return is_public_ip(h)


def get_allowed_llm_hosts() -> set[str]:
    """Return built-in HTTPS OpenAI-compatible hosts plus validated ARGUS_ALLOWED_LLM_HOSTS entries."""
    hosts = set(_DEFAULT_ALLOWED_LLM_HOSTS)
    raw_extra = os.getenv("ARGUS_ALLOWED_LLM_HOSTS", "")
    for item in raw_extra.split(","):
        norm = _normalize_llm_hostname(item)
        if norm and _is_safe_llm_hostname(norm):
            hosts.add(norm)
    return hosts


def validate_aurelis_base_url(url: str, *, allow_hosts: set[str] | None = None) -> str:
    """Enforce HTTPS, strict URL structure (port 443, no query/fragment/creds), and host allowlist."""
    raw = (url or "").strip()
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise UnsafeURLError("LLM base URL contains disallowed control characters")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeURLError(f"Invalid LLM base URL syntax: {exc}") from exc

    allowed = (
        {norm for h in allow_hosts if (norm := _normalize_llm_hostname(h))}
        if allow_hosts is not None
        else get_allowed_llm_hosts()
    )
    if parsed.scheme.lower() != "https":
        raise UnsafeURLError("LLM base URL must use https")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeURLError("LLM base URL must not contain embedded credentials")
    if port is not None and port != 443:
        raise UnsafeURLError(f"LLM base URL port {port} is disallowed (only standard HTTPS port 443 is permitted)")
    if parsed.query or parsed.fragment:
        raise UnsafeURLError("LLM base URL must not include query string or fragment")
    path_parts = [p for p in (parsed.path or "").split("/") if p]
    if any(p in {".", ".."} for p in path_parts):
        raise UnsafeURLError("LLM base URL path must not contain dot traversal segments")

    host = _normalize_llm_hostname(parsed.hostname or "")
    if not host or not _is_safe_llm_hostname(host):
        raise UnsafeURLError(f"LLM host '{parsed.hostname or ''}' is blocked as local/internal/invalid")
    if host not in allowed:
        raise UnsafeURLError(f"LLM host '{host}' is not in allowlist (set ARGUS_ALLOWED_LLM_HOSTS to extend)")
    clean_path = (parsed.path or "").rstrip("/")
    return f"https://{host}{clean_path}"


validate_llm_base_url = validate_aurelis_base_url


def is_public_ip(raw_ip: str) -> bool:
    """Return True iff raw_ip (including unwrapped IPv4-mapped IPv6) is globally routable."""
    try:
        ip = ipaddress.ip_address(raw_ip.split("%", 1)[0].strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _FAKE_IP_NET or ip in _CGNAT_NET:
            return False
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return True


def validate_http_url_syntax(url: str, *, allow_localhost_ports: set[tuple[str, int]] | None = None) -> tuple[str, str, int]:
    """Validate URL scheme, credentials, port, and hostname syntax."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeURLError(f"Invalid URL syntax: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeURLError(f"Unsupported URL scheme: {scheme!r}")
    if not parsed.hostname:
        raise UnsafeURLError("URL has no hostname")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeURLError("URL must not contain embedded credentials")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if not 1 <= effective_port <= 65535:
        raise UnsafeURLError(f"URL port out of range: {effective_port}")

    hostname = parsed.hostname.rstrip(".").lower()
    if allow_localhost_ports and (hostname, effective_port) in allow_localhost_ports:
        return scheme, hostname, effective_port

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        raise UnsafeURLError(f"Blocked internal/local hostname: {hostname}")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not is_public_ip(hostname):
            raise UnsafeURLError(f"Literal IP address is not globally routable: {hostname}")

    return scheme, hostname, effective_port


@dataclass(slots=True)
class ResolvedDestination:
    hostname: str
    port: int
    ips: list[str]
    via_doh_verification: bool = False


class _DoHCache:
    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._host_locks: dict[str, threading.Lock] = {}
        self._cache: dict[str, tuple[float, list[str]]] = {}

    def host_lock(self, host: str) -> threading.Lock:
        with self._lock:
            lk = self._host_locks.get(host)
            if lk is None:
                if len(self._host_locks) > 512:
                    self._host_locks.clear()
                lk = threading.Lock()
                self._host_locks[host] = lk
            return lk

    def get(self, host: str) -> list[str] | None:
        with self._lock:
            entry = self._cache.get(host)
            if not entry:
                return None
            expires_at, ips = entry
            if time.monotonic() > expires_at:
                self._cache.pop(host, None)
                return None
            return list(ips)

    def set(self, host: str, ips: list[str]) -> None:
        with self._lock:
            if len(self._cache) > 512:
                self._cache.clear()
            self._cache[host] = (time.monotonic() + self.ttl, list(ips))


_DOH_CACHE = _DoHCache(ttl_seconds=300.0)


def _prefer_ipv4_order(ips: list[str]) -> list[str]:
    v4 = [ip for ip in ips if ":" not in ip]
    v6 = [ip for ip in ips if ":" in ip]
    return sorted(set(v4)) + sorted(set(v6))


def _doh_resolve_sync(hostname: str, timeout: float = 4.5) -> list[str]:
    """Fail-closed complete A + AAAA resolution via TLS DoH (requires Status==0 on BOTH) with singleflight cache."""
    cached = _DOH_CACHE.get(hostname)
    if cached is not None:
        return cached
    with _DOH_CACHE.host_lock(hostname):
        cached = _DOH_CACHE.get(hostname)
        if cached is not None:
            return cached
        endpoints = [
            "https://223.5.5.5/resolve",
            "https://doh.pub/dns-query",
            "https://dns.google/resolve",
            "https://1.1.1.1/dns-query",
        ]
        last_err: str = "no DoH endpoint succeeded"
        with httpx.Client(timeout=timeout, verify=True, follow_redirects=False, trust_env=False) as client:
            for ep in endpoints:
                found_here: list[str] = []
                complete = True
                for rtype in ("A", "AAAA"):
                    try:
                        resp = client.get(
                            ep,
                            params={"name": hostname, "type": rtype},
                            headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
                        )
                        if resp.status_code != 200:
                            complete = False
                            last_err = f"{ep} {rtype} HTTP {resp.status_code}"
                            break
                        payload = resp.json()
                        dns_status = payload.get("Status")
                        if dns_status != 0:
                            complete = False
                            last_err = f"{ep} {rtype} DNS Status={dns_status}"
                            break
                        for ans in payload.get("Answer", []) or []:
                            if ans.get("type") in (1, 28) and isinstance(ans.get("data"), str):
                                data = ans["data"].strip()
                                try:
                                    ipaddress.ip_address(data)
                                    found_here.append(data)
                                except ValueError:
                                    continue
                    except Exception as exc:
                        complete = False
                        last_err = f"{ep} {rtype} {type(exc).__name__}"
                        break
                if complete:
                    ordered = _prefer_ipv4_order(found_here)
                    if not ordered:
                        raise UnsafeURLError(f"DoH DNS returned zero A/AAAA records for {hostname}")
                    _DOH_CACHE.set(hostname, ordered)
                    return ordered

        raise UnsafeURLError(f"Fail-closed DoH verification incomplete for {hostname}: {last_err}")


def resolve_and_validate_host_sync(
    hostname: str,
    port: int,
    *,
    system_resolver: Callable[[str, int], list[str]] | None = None,
    doh_resolver: Callable[[str], list[str]] | None = None,
) -> ResolvedDestination:
    """Resolve hostname once and validate EVERY returned IP is globally routable."""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not is_public_ip(hostname):
            raise UnsafeURLError(f"Destination IP is non-public: {hostname}")
        return ResolvedDestination(hostname=hostname, port=port, ips=[hostname], via_doh_verification=False)

    if system_resolver is not None:
        sys_ips = list(system_resolver(hostname, port))
    else:
        try:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise UnsafeURLError(f"Could not resolve hostname {hostname}: {exc}") from exc
        sys_ips = _prefer_ipv4_order([str(info[4][0]).split("%", 1)[0] for info in infos])

    if not sys_ips:
        raise UnsafeURLError(f"Hostname resolved to zero addresses: {hostname}")

    has_fake_ip = False
    for raw in sys_ips:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise UnsafeURLError(f"Invalid IP returned by resolver: {raw}") from exc
        if isinstance(ip, ipaddress.IPv4Address) and ip in _FAKE_IP_NET:
            has_fake_ip = True
        elif not is_public_ip(raw):
            raise UnsafeURLError(f"Destination {hostname} resolves to non-public address: {raw}")

    if has_fake_ip:
        real_ips = _prefer_ipv4_order((doh_resolver or _doh_resolve_sync)(hostname))
        if not real_ips:
            raise UnsafeURLError(f"Authentic DoH DNS returned no public addresses for {hostname}")
        for raw in real_ips:
            if not is_public_ip(raw):
                raise UnsafeURLError(f"Authentic DoH record for {hostname} contains non-public address: {raw}")
        return ResolvedDestination(hostname=hostname, port=port, ips=real_ips, via_doh_verification=True)

    return ResolvedDestination(hostname=hostname, port=port, ips=_prefer_ipv4_order(sys_ips), via_doh_verification=False)


async def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    system_resolver: Callable[[str, int], list[str]] | None = None,
    doh_resolver: Callable[[str], list[str]] | None = None,
) -> ResolvedDestination:
    return await asyncio.to_thread(
        resolve_and_validate_host_sync,
        hostname,
        port,
        system_resolver=system_resolver,
        doh_resolver=doh_resolver,
    )


def _strip_cross_origin_headers(headers: httpx.Headers, prev_url: httpx.URL, next_url: httpx.URL) -> httpx.Headers:
    cleaned = httpx.Headers(headers)
    if (prev_url.scheme, prev_url.host, prev_url.port) != (next_url.scheme, next_url.host, next_url.port):
        for h in ("authorization", "proxy-authorization", "cookie"):
            cleaned.pop(h, None)
    return cleaned


def _format_pinned_url(url: httpx.URL, ip: str) -> httpx.URL:
    host = f"[{ip}]" if ":" in ip else ip
    return url.copy_with(host=host)


class _BoundedAsyncByteStream(httpx.AsyncByteStream):
    """Wraps an httpx response stream to enforce max_bytes inside SafeAsyncTransport."""

    def __init__(self, inner: httpx.AsyncByteStream, max_bytes: int) -> None:
        self._inner = inner
        self._max_bytes = max_bytes

    async def __aiter__(self) -> AsyncIterator[bytes]:
        total = 0
        async for chunk in self._inner:
            total += len(chunk)
            if total > self._max_bytes:
                await self._inner.aclose()
                raise ResponseTooLargeError(f"Streamed response exceeded {self._max_bytes} byte limit")
            yield chunk

    async def aclose(self) -> None:
        await self._inner.aclose()


class SafeAsyncTransport(httpx.AsyncBaseTransport):
    """httpx AsyncTransport enforcing unconditional IP pinning, DoH verification, and streaming byte cap."""

    def __init__(
        self,
        *,
        inner: httpx.AsyncBaseTransport | None = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        allow_localhost_ports: set[tuple[str, int]] | None = None,
        system_resolver: Callable[[str, int], list[str]] | None = None,
        doh_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self._inner = inner or httpx.AsyncHTTPTransport(verify=True, trust_env=False)
        self.max_bytes = max_bytes
        self.allow_localhost_ports = allow_localhost_ports or set()
        self.system_resolver = system_resolver
        self.doh_resolver = doh_resolver

    def _wrap_response_with_limit(self, resp: httpx.Response, request: httpx.Request) -> httpx.Response:
        raw_cl = resp.headers.get("content-length")
        if raw_cl is not None:
            try:
                if int(raw_cl) > self.max_bytes:
                    raise ResponseTooLargeError(f"Content-Length {raw_cl} exceeds {self.max_bytes} bytes")
            except ValueError:
                pass
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            stream=_BoundedAsyncByteStream(resp.stream, self.max_bytes),
            request=request,
            extensions=resp.extensions,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        scheme, hostname, port = validate_http_url_syntax(
            url_str, allow_localhost_ports=self.allow_localhost_ports
        )

        # Explicitly allowlisted local endpoints (e.g. authenticated ntfy container)
        if (hostname, port) in self.allow_localhost_ports:
            resp = await self._inner.handle_async_request(request)
            try:
                return self._wrap_response_with_limit(resp, request)
            except ResponseTooLargeError:
                await resp.aclose()
                raise

        resolved = await resolve_and_validate_host(
            hostname,
            port,
            system_resolver=self.system_resolver,
            doh_resolver=self.doh_resolver,
        )
        if not resolved.ips:
            raise UnsafeURLError(f"No validated IP addresses available for {hostname}")

        # ALWAYS pin actual socket connection to a validated public IP (preserving Host & TLS SNI);
        # try up to 2 validated public IPs on connect timeout/error for single-edge CDN resilience.
        candidate_ips = resolved.ips[:2] if request.method.upper() in {"GET", "HEAD"} else resolved.ips[:1]
        last_conn_exc: Exception | None = None
        resp: httpx.Response | None = None
        for idx, pinned_ip in enumerate(candidate_ips):
            pinned_url = _format_pinned_url(request.url, pinned_ip)
            headers = httpx.Headers(request.headers)
            default_port = 443 if scheme == "https" else 80
            headers["host"] = hostname if port == default_port else f"{hostname}:{port}"
            extensions = dict(request.extensions)
            if scheme == "https":
                extensions["sni_hostname"] = hostname
            pinned_req = httpx.Request(
                method=request.method,
                url=pinned_url,
                headers=headers,
                stream=request.stream,
                extensions=extensions,
            )
            try:
                resp = await self._inner.handle_async_request(pinned_req)
                break
            except (httpx.ConnectTimeout, httpx.ConnectError) as exc:
                last_conn_exc = exc
                if idx + 1 < len(candidate_ips):
                    continue
                raise
        if resp is None:
            raise last_conn_exc or httpx.ConnectError(f"Failed to connect to {hostname}")
        try:
            return self._wrap_response_with_limit(resp, request)
        except ResponseTooLargeError:
            await resp.aclose()
            raise

    async def aclose(self) -> None:
        await self._inner.aclose()


async def safe_async_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_bytes: int = DEFAULT_MAX_BYTES,
    allow_localhost_ports: set[tuple[str, int]] | None = None,
    system_resolver: Callable[[str, int], list[str]] | None = None,
    doh_resolver: Callable[[str], list[str]] | None = None,
    **kwargs: Any,
) -> httpx.Response:
    """Execute an async HTTP(S) request with per-hop SSRF validation and bounded body read."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    current_url = url
    headers = httpx.Headers(kwargs.pop("headers", None) or {})
    headers.setdefault("User-Agent", USER_AGENT)

    for hop in range(max_redirects + 1):
        scheme, hostname, port = validate_http_url_syntax(
            current_url, allow_localhost_ports=allow_localhost_ports
        )
        if not (allow_localhost_ports and (hostname, port) in allow_localhost_ports):
            await resolve_and_validate_host(
                hostname, port, system_resolver=system_resolver, doh_resolver=doh_resolver
            )

        req = client.build_request(method, current_url, headers=headers, **kwargs)
        resp = await client.send(req, stream=True, follow_redirects=False)
        try:
            if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                if hop == max_redirects:
                    raise UnsafeURLError(f"Too many redirects (>{max_redirects})")
                next_url_str = urljoin(current_url, resp.headers["location"])
                headers = _strip_cross_origin_headers(headers, httpx.URL(current_url), httpx.URL(next_url_str))
                if resp.status_code == 303 and method.upper() not in {"GET", "HEAD"}:
                    method = "GET"
                    kwargs.pop("content", None)
                    kwargs.pop("data", None)
                    kwargs.pop("json", None)
                current_url = next_url_str
                continue

            raw_cl = resp.headers.get("content-length")
            if raw_cl is not None:
                try:
                    if int(raw_cl) > max_bytes:
                        raise ResponseTooLargeError(f"Content-Length {raw_cl} exceeds {max_bytes} bytes")
                except ValueError:
                    pass

            buf = bytearray()
            async for chunk in resp.aiter_bytes():
                if len(buf) + len(chunk) > max_bytes:
                    raise ResponseTooLargeError(f"Streamed body exceeds {max_bytes} bytes")
                buf.extend(chunk)

            out_headers = httpx.Headers(resp.headers)
            out_headers.pop("content-encoding", None)
            out_headers["content-length"] = str(len(buf))
            return httpx.Response(
                status_code=resp.status_code,
                headers=out_headers,
                content=bytes(buf),
                request=resp.request,
            )
        finally:
            await resp.aclose()

    raise UnsafeURLError("Redirect loop aborted")


def create_safe_async_client(
    *,
    timeout: float = 20.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    allow_localhost_ports: set[tuple[str, int]] | None = None,
    headers: dict[str, str] | None = None,
    follow_redirects: bool = False,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
) -> httpx.AsyncClient:
    """Build an httpx.AsyncClient backed strictly by SafeAsyncTransport with trust_env=False."""
    base_headers = {"User-Agent": USER_AGENT}
    if headers:
        base_headers.update(headers)
    transport = SafeAsyncTransport(
        max_bytes=max_bytes,
        allow_localhost_ports=allow_localhost_ports,
    )
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout, connect=10.0),
        follow_redirects=follow_redirects,
        max_redirects=max_redirects,
        headers=base_headers,
        trust_env=False,
    )


def safe_sync_get(
    url: str,
    *,
    timeout: float = 20.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    headers: dict[str, str] | None = None,
    allow_localhost_ports: set[tuple[str, int]] | None = None,
) -> httpx.Response:
    """Synchronous convenience wrapper around safe_async_request."""
    async def _run() -> httpx.Response:
        async with create_safe_async_client(
            timeout=timeout,
            max_bytes=max_bytes,
            allow_localhost_ports=allow_localhost_ports,
        ) as client:
            return await safe_async_request(
                client,
                "GET",
                url,
                max_redirects=max_redirects,
                max_bytes=max_bytes,
                headers=headers,
                allow_localhost_ports=allow_localhost_ports,
            )

    return asyncio.run(_run())
