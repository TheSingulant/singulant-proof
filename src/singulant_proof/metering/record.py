"""Metering record validation.

A metering record is a JSON object. Before it is canonicalized or signed it
must satisfy the data format rules fixed for Milestone 1:

1. Money is a JSON *string* holding the canonical decimal form of a signed
   integer count of USD cents: ``(0|-?[1-9][0-9]*)`` matched against the whole
   ASCII string. No ``+``, no leading zeros, no ``-0``, no decimal point, no
   exponent, no whitespace. Nothing is rounded or coerced.
2. Every other integer is a JSON number within ``[-(2**53-1), 2**53-1]``.
   ``bool`` is not an integer for this rule.
3. No floats anywhere in a signed record.
4. Strings must be valid Unicode (encodable as UTF-8; no lone surrogates).
5. Object keys are strings; JSON text with a duplicate key is rejected.

Proposed Task 1 schema (open for Principal review, see IMPLEMENTATION_SUMMARY):

===========  ========  ==========================================================
field        required  form
===========  ========  ==========================================================
event_id     yes       non-empty string
subject      yes       non-empty string
amount       yes       money string (USD cents)
issued_at    no        RFC 3339 UTC timestamp string, ``Z`` suffix
expires_at   no        RFC 3339 UTC timestamp string, ``Z`` suffix
details      no        JSON object; any nesting; subject to rules 2 to 5
===========  ========  ==========================================================

Unknown top-level fields are rejected so that a record cannot smuggle data
past the money rule under another name.
"""

from __future__ import annotations

import json
import re
from typing import Any

SAFE_INT_MAX = 2**53 - 1
SAFE_INT_MIN = -SAFE_INT_MAX

# fullmatch is used, not search with ``$``: ``$`` alone would accept a trailing
# newline. ``[0-9]`` is an ASCII range; the isascii() check guards the rest.
MONEY_PATTERN = re.compile(r"(0|-?[1-9][0-9]*)")

# RFC 3339 "date-time" restricted to UTC with the literal ``Z`` designator and
# an optional fractional-second part. Calendar validity is checked separately.
_RFC3339_UTC = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?Z"
)

_REQUIRED_FIELDS = ("event_id", "subject", "amount")
_OPTIONAL_FIELDS = ("issued_at", "expires_at", "details")
_MONEY_FIELDS = frozenset({"amount"})
_TIME_FIELDS = frozenset({"issued_at", "expires_at"})

_MAX_DEPTH = 32


class RecordValidationError(ValueError):
    """A metering record violates the Task 1 data format rules.

    ``path`` names the offending location (``"amount"``, ``"details.x[2]"``).
    This is a local validation error type; reason codes for the verifier and
    the tamper suite are defined in later tasks, not here.
    """

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}")


def is_money_string(value: Any) -> bool:
    """True if ``value`` is a canonical USD-cents string under rule 1."""
    return (
        isinstance(value, str)
        and value.isascii()
        and MONEY_PATTERN.fullmatch(value) is not None
    )


def _check_string(value: str, path: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise RecordValidationError(path, "string is not valid Unicode") from exc


def _check_value(value: Any, path: str, depth: int) -> None:
    """Apply rules 2 to 5 recursively to an arbitrary JSON value."""
    if depth > _MAX_DEPTH:
        raise RecordValidationError(path, f"nesting deeper than {_MAX_DEPTH}")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < SAFE_INT_MIN or value > SAFE_INT_MAX:
            raise RecordValidationError(path, "integer outside +/-(2**53-1)")
        return
    if isinstance(value, float):
        raise RecordValidationError(path, "floats are not permitted in signed records")
    if isinstance(value, str):
        _check_string(value, path)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise RecordValidationError(path, "object key is not a string")
            _check_string(key, f"{path}.{key}")
            _check_value(item, f"{path}.{key}", depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _check_value(item, f"{path}[{index}]", depth + 1)
        return
    raise RecordValidationError(path, f"unsupported type {type(value).__name__}")


def _is_leap_year(year: int) -> bool:
    """Proleptic Gregorian rule: divisible by 4, except centuries not by 400."""
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        return 29 if _is_leap_year(year) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def _check_timestamp(value: Any, path: str) -> None:
    """Full Gregorian validation of an RFC 3339 UTC ``Z`` timestamp.

    Rejects impossible dates (Feb 30, Apr 31, Feb 29 in a non-leap year),
    out-of-range time fields, and leap seconds: RFC 3339 permits ``:60`` but a
    signed record must not carry a second value that a verifier's clock
    library may refuse or normalize, so ``second`` is limited to 0 to 59.
    Fractional seconds are accepted at any precision.
    """
    if not isinstance(value, str) or not value.isascii():
        raise RecordValidationError(path, "timestamp must be an ASCII string")
    match = _RFC3339_UTC.fullmatch(value)
    if match is None:
        raise RecordValidationError(path, "timestamp is not RFC 3339 UTC with Z")
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    if year == 0:
        raise RecordValidationError(path, "timestamp year out of range")
    if not 1 <= month <= 12:
        raise RecordValidationError(path, "timestamp month out of range")
    if not 1 <= day <= _days_in_month(year, month):
        raise RecordValidationError(path, "timestamp day is not a valid calendar date")
    if hour > 23 or minute > 59:
        raise RecordValidationError(path, "timestamp time field out of range")
    if second > 59:
        raise RecordValidationError(path, "timestamp leap second not supported in signed records")


def validate_record(record: Any) -> dict[str, Any]:
    """Validate a metering record and return it unchanged.

    Raises :class:`RecordValidationError` on the first violation. Nothing is
    coerced, rounded or normalized: a record either satisfies the rules as
    given or it is rejected.
    """
    if not isinstance(record, dict):
        raise RecordValidationError("$", "record must be a JSON object")
    for key in record:
        if not isinstance(key, str):
            raise RecordValidationError("$", "object key is not a string")
        if key not in _REQUIRED_FIELDS and key not in _OPTIONAL_FIELDS:
            raise RecordValidationError(key, "unknown field")
    for key in _REQUIRED_FIELDS:
        if key not in record:
            raise RecordValidationError(key, "required field missing")

    for key in ("event_id", "subject"):
        value = record[key]
        if not isinstance(value, str) or value == "":
            raise RecordValidationError(key, "must be a non-empty string")
        _check_string(value, key)

    for key in _MONEY_FIELDS:
        if key in record and not is_money_string(record[key]):
            raise RecordValidationError(key, "money must be a canonical USD-cents string")

    for key in _TIME_FIELDS:
        if key in record:
            _check_timestamp(record[key], key)

    if "details" in record:
        details = record["details"]
        if not isinstance(details, dict):
            raise RecordValidationError("details", "must be a JSON object")
        _check_value(details, "details", 1)

    return record


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RecordValidationError(key, "duplicate object key in JSON text")
        out[key] = value
    return out


def _reject_float_constant(token: str) -> Any:
    raise RecordValidationError("$", f"non-finite number {token!r} in JSON text")


def _reject_float(token: str) -> Any:
    raise RecordValidationError("$", f"float {token!r} in JSON text")


def parse_record_json(text: str | bytes) -> dict[str, Any]:
    """Parse JSON text into a validated metering record.

    Duplicate keys, any float literal (including exponents) and NaN/Infinity
    are rejected during parsing, before :func:`validate_record` runs.
    """
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RecordValidationError("$", "JSON text is not valid UTF-8") from exc
    try:
        loaded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_reject_float,
            parse_constant=_reject_float_constant,
        )
    except json.JSONDecodeError as exc:
        raise RecordValidationError("$", f"invalid JSON: {exc.msg}") from exc
    return validate_record(loaded)
