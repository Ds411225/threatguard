"""Proteção contra SSRF no cadastro de webhooks."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from .settings import insecure

ALLOWED_HOST_SUFFIXES = (".hooks.slack.com", ".webhook.office.com", ".example-partner.com")


class EgressDenied(Exception):
    pass


def _resolve(host: str) -> list[str]:
    try:
        return [info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)]
    except socket.gaierror as exc:
        raise EgressDenied("host não resolve") from exc


def validate_webhook_url(url: str, resolver=_resolve) -> str:
    if insecure("ssrf"):
        return url
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise EgressDenied("apenas https")
    host = (parsed.hostname or "").lower()
    if not host or parsed.username or parsed.password:
        raise EgressDenied("URL inválida")
    if not any(host == s.lstrip(".") or host.endswith(s) for s in ALLOWED_HOST_SUFFIXES):
        raise EgressDenied("host fora da allowlist")
    for addr in resolver(host):
        ip = ipaddress.ip_address(addr)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise EgressDenied("destino interno bloqueado")
    return url
