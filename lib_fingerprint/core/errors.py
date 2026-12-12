"""Exception types raised on purpose by the core."""

from __future__ import annotations

__all__ = ["LibFingerprintError", "NewerFormatError", "ParseError", "SignatureError"]


class LibFingerprintError(Exception):
    """Base class of every error this package raises deliberately."""


class ParseError(LibFingerprintError, ValueError):
    """Malformed, truncated or oversized input (binary data, JSON, hex, settings)."""


class SignatureError(ParseError):
    """A library signature or one of its version patterns is invalid."""


class NewerFormatError(ParseError):
    """A document in a format version newer than this version of the plugin reads (written by a later release)."""
