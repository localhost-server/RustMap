#!/usr/bin/env python3

"""Normalize pasted URLs in Zenmap targets down to Nmap-compatible hosts while
preserving valid Nmap target specifications (IPs, CIDR ranges, IP ranges, IPv6)."""

from typing import Iterable, List, Tuple
from urllib.parse import urlsplit


def _is_ipv4_cidr_suffix(suffix: str) -> bool:
    if not suffix.isdigit():
        return False
    return 0 <= int(suffix) <= 32


def normalize_target(token: str) -> str:
    """Extract a clean host/domain/IP from a URL-like target token.

    Valid Nmap targets such as plain hostnames, IPv4/IPv6 addresses, IP ranges
    (192.168.1.1-50), and CIDR blocks (192.168.1.0/24, 2001:db8::/32) are
    returned unchanged.
    """
    raw = (token or "").strip()
    if not raw or raw.startswith("-"):
        return raw

    # Case 1: Explicit URL scheme (e.g. https://github.com/termux/termux-docker).
    if "://" in raw:
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return raw
        if parsed.hostname:
            return parsed.hostname
        return raw

    # Case 2: Bracketed IPv6 with optional port/path (e.g. [2001:db8::1]:8080/path).
    if raw.startswith("[") and "]" in raw:
        try:
            parsed = urlsplit("http://" + raw)
        except ValueError:
            return raw
        if parsed.hostname:
            return parsed.hostname
        return raw

    # Case 3: Plain IPv6 address or IPv6 CIDR (multiple colons, no scheme).
    if raw.count(":") >= 2:
        return raw

    # Case 4: Valid IPv4/hostname CIDR block (e.g. 192.168.1.0/24 or example.com/24).
    if "/" in raw and "?" not in raw and "#" not in raw and ":" not in raw:
        parts = raw.split("/")
        if len(parts) == 2 and parts[0] and _is_ipv4_cidr_suffix(parts[1]):
            return raw

    # Case 5: Scheme-less URL containing path, query, fragment, or host:port.
    has_url_delims = any(ch in raw for ch in ("/", "?", "#"))
    has_host_port = False
    if ":" in raw:
        host_part, port_part = raw.split(":", 1)
        port_digits = port_part.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if host_part and port_digits.isdigit():
            has_host_port = True

    if has_url_delims or has_host_port:
        try:
            parsed = urlsplit("http://" + raw)
        except ValueError:
            return raw
        if parsed.hostname:
            return parsed.hostname

    return raw


def normalize_targets(targets: Iterable[str]) -> Tuple[List[str], List[Tuple[str, str]]]:
    """Normalize a sequence of target specs and return (normalized, changes)."""
    normalized: List[str] = []
    changes: List[Tuple[str, str]] = []
    for target in targets:
        cleaned = normalize_target(target)
        normalized.append(cleaned)
        if cleaned != target:
            changes.append((target, cleaned))
    return normalized, changes
