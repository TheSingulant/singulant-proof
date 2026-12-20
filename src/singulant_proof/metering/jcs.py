"""Independent RFC 8785 (JSON Canonicalization Scheme) implementation.

This module is the *second* serializer required by Milestone 1, item 1. It is
written against the text of RFC 8785 and shares no code with the primary
path in :mod:`singulant_proof.metering.canonical`: it imports nothing from
``rfc8785``, and nothing in this package calls one serializer from the other.
Its only purpose is to cross-check the primary in tests; it is never used to
produce signed bytes.

RFC 8785 sections relied on:

- 3.2.1   Whitespace: none between tokens.
- 3.2.2.1 Literals: ``null``, ``true``, ``false``.
- 3.2.2.2 Strings: escape ``"`` and ``\\``; ``\\b \\f \\n \\r \\t`` for those
          controls; every other control below U+0020 as ``\\u`` + four lowercase
          hex digits; all other code points literal (including U+007F and all
          non-ASCII), encoded as UTF-8 on output.
- 3.2.2.3 Numbers: ECMAScript ``Number::toString`` (ES2019 7.1.12.1) with the
          shortest round-trip digit string; ``-0`` serializes as ``0``;
          NaN and Infinity are errors.
- 3.2.3   Objects: members sorted by key, compared as sequences of UTF-16 code
          units; arrays keep their order.
- Appendix B: number serialization samples (transcribed into the test suite).
"""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Any


class JCSError(ValueError):
    """The value cannot be represented under RFC 8785."""


_SHORT_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _escape_string(text: str) -> str:
    """RFC 8785 3.2.2.2."""
    out: list[str] = ['"']
    for ch in text:
        cp = ord(ch)
        if cp in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[cp])
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_units(text: str) -> bytes:
    """Sort key for object members (RFC 8785 3.2.3).

    UTF-16BE encoding compared bytewise orders exactly as the sequence of
    16-bit code units would, because each unit is two big-endian bytes.
    """
    return text.encode("utf-16-be", "surrogatepass")


def _format_float(value: float) -> str:
    """RFC 8785 3.2.2.3: ECMAScript Number::toString for a finite double."""
    if math.isnan(value) or math.isinf(value):
        raise JCSError("NaN and Infinity are not representable in JCS")
    if value == 0.0:
        return "0"  # covers -0.0 as well; ES prints "0" for negative zero
    sign = "-" if value < 0 else ""
    # repr() yields the shortest digit string that round-trips, which is what
    # ES2019 7.1.12.1 requires for the digit sequence. Decimal re-derives the
    # digits and exponent from that string without any floating arithmetic.
    dec = Decimal(repr(abs(value))).normalize()
    digits = "".join(str(d) for d in dec.as_tuple().digits)
    exponent = dec.as_tuple().exponent
    assert isinstance(exponent, int)
    k = len(digits)
    n = exponent + k  # value = digits * 10**(n-k)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        exp = n - 1
        exp_str = f"e{'+' if exp >= 0 else '-'}{abs(exp)}"
        body = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
        body += exp_str
    return sign + body


def _serialize(value: Any, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        # JSON numbers are IEEE-754 doubles; RFC 8785 inherits that domain.
        if abs(value) > 2**53 - 1:
            raise JCSError("integer outside the IEEE-754 safe integer range")
        out.append(str(value))
    elif isinstance(value, float):
        out.append(_format_float(value))
    elif isinstance(value, str):
        out.append(_escape_string(value))
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _serialize(item, out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise JCSError("object keys must be strings")
        out.append("{")
        for index, key in enumerate(sorted(value, key=_utf16_units)):
            if index:
                out.append(",")
            out.append(_escape_string(key))
            out.append(":")
            _serialize(value[key], out)
        out.append("}")
    else:
        raise JCSError(f"unsupported type {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of a JSON-compatible value."""
    out: list[str] = []
    _serialize(value, out)
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise JCSError("string contains a lone surrogate; not valid Unicode") from exc
