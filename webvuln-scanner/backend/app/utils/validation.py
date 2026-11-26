"""Explicitly allowlisted, isolated lab targets only; fail closed on DNS errors."""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.config import settings

BLOCKED_HOSTS = {"169.254.169.254", "169.254.170.2", "metadata.google.internal", "metadata.goog"}
LAB_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7",
))


@dataclass
class ValidationResult:
    allowed: bool
    reason: str
    resolved_ips: list[str]


def _resolve_all(hostname: str) -> list[str]:
    try:
        return [str(ipaddress.ip_address(hostname))]
    except ValueError:
        try:
            return sorted({info[4][0] for info in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)})
        except (OSError, UnicodeError):
            return []


def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr.version == network.version and addr in network for network in LAB_NETWORKS)
    except ValueError:
        return False


def validate_target_url(url: str) -> ValidationResult:
    try:
        if any(ord(c) < 33 for c in url) or "\\" in url:
            raise ValueError
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
        if parsed.scheme not in {"http", "https"} or not hostname or port == 0:
            raise ValueError
        if parsed.username is not None or parsed.password is not None or "%" in hostname:
            raise ValueError
    except (ValueError, TypeError):
        return ValidationResult(False, "Malformed target: use an HTTP(S) URL without credentials and with a valid port.", [])
    hostname = hostname.lower().rstrip(".")
    if hostname in BLOCKED_HOSTS:
        return ValidationResult(False, "Blocked metadata/sensitive endpoint.", [])
    if hostname not in settings.authorized_targets_list:
        return ValidationResult(False, "Host is outside the explicitly approved AUTHORIZED_TARGETS lab allowlist.", [])
    ips = _resolve_all(hostname)
    if not ips:
        return ValidationResult(False, "Authorized host could not be resolved.", [])
    if not all(_is_private_ip(ip) for ip in ips):
        return ValidationResult(False, "Target must resolve only to isolated lab addresses; public, metadata and special-use addresses are blocked.", ips)
    return ValidationResult(True, "Explicitly authorized isolated lab target.", ips)
