"""
[INPUT]: Takes a bounded HTTP or HTTPS URL and uses local URL, IP, and IDNA parsers.
[OUTPUT]: Returns redacted lexical observations or raises a fixed validation error.
[POS]: Supplies desktop URL Trust observations with reputation and reachability unavailable.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import re
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import SplitResult, urlsplit

import idna

MAX_URL_LENGTH = 2048

_INVALID_URL = re.compile(r"[\s\\\x00-\x1f\x7f-\x9f\ud800-\udfff]|%(?![0-9a-fA-F]{2})")
_HOST_PORT = re.compile(r"(\[[^\[\]]+\]|[^\[\]:]+)(?::([0-9]+))?")
_LABEL_SEPARATOR = re.compile(r"[.\u3002\uff0e\uff61]")
_NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)")


class InvalidOfflineUrl(ValueError):
    """The submitted URL is outside the offline analyzer's input contract."""


def _split_url(url: str) -> SplitResult:
    try:
        return urlsplit(url)
    except ValueError:
        pass
    raise InvalidOfflineUrl("Invalid URL authority.")


def _canonical_host(host: str) -> tuple[str, int | None]:
    if host.startswith("["):
        if "%" not in host:
            try:
                return IPv6Address(host[1:-1]).compressed, 6
            except ValueError:
                pass
        raise InvalidOfflineUrl("Invalid URL host.")

    try:
        return str(IPv4Address(host)), 4
    except ValueError:
        pass

    try:
        canonical = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").removesuffix(".")
    except UnicodeError:
        pass
    else:
        # Web URL parsers can interpret a numeric final label as IPv4 syntax.
        if not _NUMERIC_LABEL.fullmatch(canonical.rsplit(".", 1)[-1]):
            return canonical, None
    raise InvalidOfflineUrl("Invalid URL host.")


def analyze_offline_url(url: object) -> dict:
    """Analyze an explicit HTTP(S) URL and return host facts without echoing the URL."""
    if type(url) is not str or not 1 <= len(url) <= MAX_URL_LENGTH:
        raise InvalidOfflineUrl("Enter a URL of at most 2048 characters.")
    if _INVALID_URL.search(url):
        raise InvalidOfflineUrl("Invalid URL characters or escape sequence.")

    parts = _split_url(url)
    if parts.scheme not in {"http", "https"}:
        raise InvalidOfflineUrl("Only HTTP and HTTPS URLs can be analyzed.")

    userinfo, separator, host_port = parts.netloc.rpartition("@")
    authority = _HOST_PORT.fullmatch(host_port)
    if authority is None or any(character in userinfo for character in "@[]"):
        raise InvalidOfflineUrl("Invalid URL authority.")

    host, port_text = authority.groups()
    port = None
    if port_text is not None:
        digits = port_text.lstrip("0")
        port = int(digits) if 1 <= len(digits) <= 5 else 0
        if not 1 <= port <= 65_535:
            raise InvalidOfflineUrl("Invalid URL port.")

    canonical_host, ip_version = _canonical_host(host)
    labels = _LABEL_SEPARATOR.split(host)
    return {
        "scheme": parts.scheme,
        "canonical_host": canonical_host,
        "port": port,
        "ip_version": ip_version,
        "has_unicode_labels": any(not label.isascii() for label in labels),
        "has_punycode_labels": any(label.lower().startswith("xn--") for label in labels),
        "has_userinfo": bool(separator),
        "reputation": "unavailable",
        "destination_reachability": "unavailable",
    }
