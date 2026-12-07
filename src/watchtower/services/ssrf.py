from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

from watchtower.services.exceptions import UnsafeURLError

ALLOWED_SCHEMES = frozenset({"http", "https"})


def _is_disallowed_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_local: bool,
) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if allow_local and ip.is_loopback:
        return False

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


async def validate_url_safe(url: str, *, allow_local: bool = False) -> None:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError(f"URL scheme {parsed.scheme!r} is not allowed")

    hostname = parsed.hostname
    if not hostname:
        raise UnsafeURLError("URL must include a non-empty hostname")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeURLError(f"Invalid port in URL: {url!r}") from exc

    try:
        addr_infos = await asyncio.to_thread(socket.getaddrinfo, hostname, port)
    except OSError as exc:
        raise UnsafeURLError(f"DNS resolution failed for host {hostname!r}") from exc

    if not addr_infos:
        raise UnsafeURLError(f"No IP addresses resolved for host {hostname!r}")

    for addr_info in addr_infos:
        sockaddr = addr_info[4]
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise UnsafeURLError(f"Invalid resolved IP address {raw_ip!r}") from exc

        if _is_disallowed_ip(ip, allow_local=allow_local):
            raise UnsafeURLError(
                f"URL host {hostname!r} resolved to disallowed IP address {ip}"
            )
