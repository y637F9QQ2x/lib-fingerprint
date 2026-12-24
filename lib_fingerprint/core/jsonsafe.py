"""Bounded JSON parsing and canonical JSON output.

:func:`loads` refuses oversized documents, deep nesting, huge integers,
``NaN``/``Infinity`` and duplicate object keys, and turns every failure
(including ``RecursionError``) into :class:`~.errors.ParseError`.
"""

from __future__ import annotations

import json
import math
from typing import Any

from .errors import ParseError

__all__ = ["MAX_DEPTH", "MAX_INT_DIGITS", "dumps", "loads"]

MAX_DEPTH = 32
MAX_INT_DIGITS = 20


def _reject_constant(name: str) -> Any:
    raise ParseError(f"JSON constant {name} is not allowed")


def _bounded_int(text: str) -> int:
    digits = text.lstrip("-")
    if len(digits) > MAX_INT_DIGITS:
        raise ParseError(f"JSON integer with more than {MAX_INT_DIGITS} digits")
    return int(text)


def _bounded_float(text: str) -> float:
    if len(text) > 64:
        raise ParseError("JSON number is too long")
    value = float(text)
    if not math.isfinite(value):
        # ``1e400`` overflows to infinity without ever reaching ``parse_constant``.
        raise ParseError("JSON number is out of range")
    return value


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate JSON key {key[:40]!r}")
        result[key] = value
    return result


def _check_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                raise ParseError(f"JSON nesting deeper than {max_depth}")
        elif ch in "]}":
            depth -= 1


def loads(text: str | bytes | bytearray, *, max_bytes: int, max_depth: int = MAX_DEPTH) -> Any:
    """Parse ``text`` as JSON within the given limits."""
    if isinstance(text, (bytes, bytearray)):
        if len(text) > max_bytes:
            raise ParseError(f"JSON document is larger than {max_bytes} bytes")
        try:
            text = bytes(text).decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ParseError("JSON document is not valid UTF-8") from None
    if not isinstance(text, str):
        raise ParseError(f"JSON document must be str or bytes, not {type(text).__name__}")
    if len(text) > max_bytes:
        raise ParseError(f"JSON document is larger than {max_bytes} characters")
    if text.startswith("\ufeff"):
        text = text[1:]
    _check_depth(text, max_depth)
    try:
        return json.loads(
            text,
            parse_constant=_reject_constant,
            parse_int=_bounded_int,
            parse_float=_bounded_float,
            object_pairs_hook=_no_duplicates,
        )
    except ParseError:
        raise
    except (ValueError, TypeError, RecursionError, MemoryError) as exc:
        raise ParseError(f"invalid JSON: {exc}") from None


def dumps(value: Any) -> str:
    """Deterministic JSON text (sorted keys, ASCII only, two-space indent, trailing newline)."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False) + "\n"
