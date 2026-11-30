"""Exception types raised on purpose by the core."""

from __future__ import annotations

__all__ = ["LibFingerprintError", "ParseError", "SignatureError"]


class LibFingerprintError(Exception):
    """Base class of every error this package raises deliberately."""


class ParseError(LibFingerprintError, ValueError):
    """Malformed, truncated or oversized input (binary data, JSON, hex, settings)."""


class SignatureError(ParseError):
    """A library signature or one of its version patterns is invalid."""
