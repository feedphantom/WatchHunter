"""User-defined RSS/Atom feeds with SSRF defences and hard limits.

Only HTTPS feeds on public hosts are fetched. The hostname is resolved and
every resolved address must be globally routable before each request hop, so
localhost, private, link-local, reserved and multicast targets are refused,
including through redirects. Residual limit: the HTTP client resolves DNS
again when connecting, so a hostile DNS server could in principle rebind
between the check and the connection (TOCTOU); feeds are analyst-configured,
and no credentials or local data are ever sent.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from .sources import ParseError, parse_rss, public_url

MAX_USER_FEEDS = 20
MAX_FEED_BYTES = 2 * 1024 * 1024
MAX_FEED_ENTRIES = 200
MAX_REDIRECTS = 2
FEED_TIMEOUT = (5, 15)
USER_FEED_PREFIX = "user_feed:"
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".onion")
Resolver = Callable[[str], list[str]]


def feed_source_id(feed_id: int) -> str:
    return f"{USER_FEED_PREFIX}{int(feed_id)}"


def is_user_feed_source(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"user_feed:\d{1,10}", value) is not None


def _resolve(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def _check_public_host(hostname: str, resolver: Resolver | None) -> None:
    host = hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError("Host local o interno no permitido / Local or internal host is not allowed.")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not literal.is_global:
            raise ValueError("Dirección IP no pública no permitida / Non-public IP address is not allowed.")
        return
    if resolver is None:
        return  # syntax-only validation when saving; DNS is checked at fetch
    try:
        addresses = resolver(host)
    except (OSError, UnicodeError) as error:
        raise ParseError(f"Feed host cannot be resolved: {host}") from error
    if not addresses:
        raise ParseError(f"Feed host cannot be resolved: {host}")
    for value in addresses:
        try:
            address = ipaddress.ip_address(str(value).split("%", 1)[0])
        except ValueError:
            raise ParseError(f"Feed host resolved to an invalid address: {host}") from None
        if not address.is_global:
            raise ValueError(
                "El feed resuelve a una dirección no pública; bloqueado por SSRF / "
                "Feed resolves to a non-public address; blocked as SSRF."
            )


def validate_feed_url(value: Any, resolver: Resolver | None = None) -> str:
    """Return the normalized feed URL or raise ValueError with a bilingual reason."""
    url = str(value or "").strip()
    if not url or len(url) > 2048 or any(ord(char) < 33 for char in url):
        raise ValueError("URL de feed no válida / Invalid feed URL.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise ValueError("URL de feed no válida / Invalid feed URL.") from None
    if parsed.scheme.lower() != "https":
        raise ValueError("Solo feeds HTTPS / Only HTTPS feeds are allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL con credenciales no permitida / URLs with credentials are not allowed.")
    if port not in (None, 443):
        raise ValueError("Solo el puerto 443 / Only port 443 is allowed.")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname or "_" in hostname or ".." in hostname:
        raise ValueError("Host de feed no válido / Invalid feed host.")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Host de feed no válido / Invalid feed host.") from None
    if "." not in hostname and _is_ip(hostname) is None:
        raise ValueError("Host de feed no válido / Invalid feed host.")
    _check_public_host(hostname, resolver)
    netloc = f"[{hostname}]" if ":" in hostname else hostname
    return urlunsplit(("https", netloc, parsed.path or "/", parsed.query, ""))


def _is_ip(hostname: str):
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return None


def clean_feed_name(value: Any) -> str:
    name = " ".join(str(value or "").strip().split())
    if not name or len(name) > 100:
        raise ValueError("Nombre requerido, máximo 100 caracteres / Name required, maximum 100 characters.")
    return name


def fetch_user_feed(feed: dict[str, Any], session=None, resolver: Resolver | None = None) -> list[dict]:
    """Fetch one user feed under the same bounded-parser rules as fixed sources."""
    resolve = resolver if resolver is not None else _resolve
    client = session or requests
    requested_url = validate_feed_url(feed["url"], resolver=resolve)
    source_id = feed_source_id(feed["id"])
    raw = b""
    for hop in range(MAX_REDIRECTS + 1):
        with client.get(
            requested_url,
            headers={"User-Agent": "WatchHunter/1.0 (+public-feed-monitor)",
                     "Accept": "application/rss+xml,application/atom+xml,application/xml,text/xml"},
            timeout=FEED_TIMEOUT, stream=True, verify=True, allow_redirects=False,
        ) as response:
            response.raise_for_status()
            if 300 <= response.status_code < 400:
                if hop >= MAX_REDIRECTS:
                    raise ParseError("User feed redirect limit exceeded")
                target = public_url(urljoin(requested_url, response.headers.get("Location", "")))
                # Every hop is revalidated, including DNS, before following it.
                requested_url = validate_feed_url(target, resolver=resolve)
                continue
            try:
                length = int(response.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                length = 0
            if length > MAX_FEED_BYTES:
                raise ParseError("User feed exceeds 2 MiB limit")
            parts, size = [], 0
            for chunk in response.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > MAX_FEED_BYTES:
                    raise ParseError("User feed exceeds 2 MiB limit")
                parts.append(chunk)
            raw = b"".join(parts)
            break
    events = parse_rss(raw, source_id, max_items=MAX_FEED_ENTRIES, max_bytes=MAX_FEED_BYTES)
    for event in events:
        event["evidence"]["user_feed"] = {"id": int(feed["id"]), "name": str(feed.get("name", "")),
                                          "url": str(feed["url"])}
        event["evidence"]["retrieved_from"] = requested_url
        event["evidence"]["trust_note"] = (
            "Analyst-configured feed; content is untrusted and mentions "
            "require corroboration."
        )
    return events
