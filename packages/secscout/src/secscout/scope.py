"""Scope guard: dynamic checks only ever touch explicitly allowed hosts."""

from __future__ import annotations

from urllib.parse import SplitResult, urlsplit

DEFAULT_ALLOW_HOSTS: tuple[str, ...] = ("localhost", "127.0.0.1", "::1")


class ScopeViolation(ValueError):
    """The requested dynamic target is outside the allow-list."""


def check_scope(url: str, allow_hosts: tuple[str, ...] | list[str] = DEFAULT_ALLOW_HOSTS) -> SplitResult:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ScopeViolation(f"unsupported URL scheme {parts.scheme!r}: only http and https")
    if parts.username or parts.password:
        raise ScopeViolation("URLs with embedded credentials are refused")
    host = (parts.hostname or "").lower()
    if not host:
        raise ScopeViolation("URL has no host")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ScopeViolation(f"invalid port in URL: {exc}") from exc
    allowed = {h.lower().strip("[]") for h in allow_hosts}
    ok = host in allowed or any(a.startswith("*.") and host.endswith(a[1:]) for a in allowed)
    if not ok:
        raise ScopeViolation(
            f"refusing to probe {host!r}: not in the allow-list {sorted(allowed)}. "
            "Dynamic checks only run against hosts you explicitly allow (default: localhost)."
        )
    return parts
