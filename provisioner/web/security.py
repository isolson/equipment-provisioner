"""HTTP and WebSocket security helpers for the provisioner web surface."""

import hmac
import os
from typing import Mapping, Optional, Tuple
from urllib.parse import urlparse

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' ws: wss:; "
        "frame-ancestors 'none'"
    ),
}

MUTATING_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})


def is_loopback_host(host: Optional[str]) -> bool:
    """Return True only for literal IPv4/IPv6 loopback client addresses."""
    return host in ("127.0.0.1", "::1")


def _normalize_netloc(netloc: str, scheme: str) -> str:
    value = netloc.strip().lower()
    if scheme == "http" and value.endswith(":80"):
        return value[:-3]
    if scheme == "https" and value.endswith(":443"):
        return value[:-4]
    return value


def origin_matches_host(origin: Optional[str], host: Optional[str]) -> bool:
    """Verify that an Origin header matches the request Host header."""
    if not origin:
        return True
    parsed = urlparse(origin.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    if not host:
        return False
    return _normalize_netloc(parsed.netloc, parsed.scheme) == _normalize_netloc(
        host, parsed.scheme
    )


def extract_token(headers: Mapping[str, str]) -> str:
    """Extract a bearer or X-API-Key token from request headers."""
    auth = headers.get("authorization") or headers.get("Authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (headers.get("x-api-key") or headers.get("X-API-Key") or "").strip()


def token_matches(provided: str, expected: str) -> bool:
    """Constant-time token comparison."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided, expected)


def resolve_web_security(app) -> Tuple[str, str, bool, Optional[str]]:
    """Resolve (api_token, webhook_token, allow_loopback, switch_ip)."""
    provisioner = getattr(app.state, "provisioner", None)
    config = getattr(provisioner, "config", None) if provisioner is not None else None
    web_cfg = getattr(config, "web", None) if config is not None else None

    api_token = (getattr(web_cfg, "api_token", "") or "").strip() if web_cfg is not None else ""
    if not api_token:
        api_token = os.getenv("PROVISIONER_API_TOKEN", "").strip()

    webhook_token = (
        (getattr(web_cfg, "webhook_token", "") or "").strip() if web_cfg is not None else ""
    )
    if not webhook_token:
        webhook_token = os.getenv("PROVISIONER_SWITCH_WEBHOOK_TOKEN", "").strip()

    allow_loopback = (
        bool(getattr(web_cfg, "allow_loopback_without_token", True))
        if web_cfg is not None
        else True
    )

    network_cfg = getattr(config, "network", None) if config is not None else None
    mgmt_cfg = getattr(network_cfg, "management", None) if network_cfg is not None else None
    switch_ip = getattr(mgmt_cfg, "switch_ip", None) if mgmt_cfg is not None else None

    return api_token, webhook_token, allow_loopback, switch_ip
