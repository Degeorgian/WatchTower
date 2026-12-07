from __future__ import annotations


class WatchtowerError(Exception):
    """Base exception for Watchtower service-layer errors."""


class UnsafeURLError(WatchtowerError):
    """Raised when a URL fails SSRF validation or DNS resolution."""


class FetchError(WatchtowerError):
    """Raised when fetching a remote page fails."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ResponseTooLargeError(FetchError):
    """Raised when a streamed HTTP response exceeds the configured byte limit."""


class SelectorNotFoundError(WatchtowerError):
    """Raised when a CSS selector matches no nodes or has invalid syntax."""
