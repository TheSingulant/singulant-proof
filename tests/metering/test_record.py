"""Data format rules for metering records: every rejection is a rejection,
never a coercion. Covers the negative cases listed for item 1."""

from __future__ import annotations

import json

import pytest

from singulant_proof.metering import (
    SAFE_INT_MAX,
    SAFE_INT_MIN,
    RecordValidationError,
    parse_record_json,
    validate_record,
)
from singulant_proof.metering.record import is_money_string


def good() -> dict:
    return {
        "event_id": "evt-0001",
        "subject": "proof.verify",
        "amount": "1250",
        "issued_at": "2026-10-19T18:00:00Z",
        "expires_at": "2026-11-19T18:00:00.250Z",
        "details": {"n": 3, "ok": True, "none": None, "list": [1, "x", {"k": "v"}]},
    }


def test_valid_record_passes_and_is_unchanged() -> None:
    record = good()
    snapshot = json.dumps(record, sort_keys=True)
    assert validate_record(record) is record
    assert json.dumps(record, sort_keys=True) == snapshot


# --- money rule ---------------------------------------------------------------
@pytest.mark.parametrize("value", ["0", "1", "-1", "99", "123456789", "-987654321", "9" * 30])
def test_money_accepts_canonical_cents(value: str) -> None:
    assert is_money_string(value)
    validate_record({**good(), "amount": value})


@pytest.mark.parametrize(
    "value",
    [
        "+1", "01", "-0", "-01", "1.0", "1.", ".5", "1e2", "1E2", " 1", "1 ", "1\n", "\n1",
        "1_000", "1,000", "", "-", "--1", "0x10", "١٢٣",  # Arabic-Indic digits
        "１２３",  # fullwidth digits
        "1​", "NaN", "Infinity", "$1", "1 USD",
    ],
)
def test_money_rejects_non_canonical_strings(value: str) -> None:
    assert not is_money_string(value)
    with pytest.raises(RecordValidationError) as info:
        validate_record({**good(), "amount": value})
    assert info.value.path == "amount"


@pytest.mark.parametrize("value", [1, 100, 1.0, 12.5, True, None, [], {}, b"1"])
def test_money_rejects_non_strings(value) -> None:
    with pytest.raises(RecordValidationError) as info:
        validate_record({**good(), "amount": value})
    assert info.value.path == "amount"


def test_money_in_json_text_as_number_is_rejected_not_coerced() -> None:
    text = json.dumps({**good(), "amount": 1250})
    with pytest.raises(RecordValidationError) as info:
        parse_record_json(text)
    assert info.value.path == "amount"


# --- integer rule -------------------------------------------------------------
@pytest.mark.parametrize("value", [0, 1, -1, SAFE_INT_MAX, SAFE_INT_MIN, 2**52, -(2**52)])
def test_integers_within_safe_range_accepted(value: int) -> None:
    validate_record({**good(), "details": {"n": value, "arr": [value]}})


@pytest.mark.parametrize("value", [SAFE_INT_MAX + 1, SAFE_INT_MIN - 1, 2**53, -(2**53), 2**64, -(2**70)])
def test_integers_outside_safe_range_rejected(value: int) -> None:
    with pytest.raises(RecordValidationError) as info:
        validate_record({**good(), "details": {"n": value}})
    assert info.value.path == "details.n"
    with pytest.raises(RecordValidationError) as info:
        validate_record({**good(), "details": {"arr": [0, value]}})
    assert info.value.path == "details.arr[1]"


def test_bool_is_not_an_integer_for_the_range_rule() -> None:
    # bool is a subclass of int in Python; it must still be accepted as a
    # literal and never be reinterpreted.
    record = validate_record({**good(), "details": {"flag": True, "other": False}})
    assert record["details"]["flag"] is True


# --- float rule ---------------------------------------------------------------
@pytest.mark.parametrize("value", [0.0, 1.0, -0.0, 1.5, 1e300, 5e-324])
def test_floats_rejected_anywhere(value: float) -> None:
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "details": {"f": value}})
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "details": {"deep": [[{"f": value}]]}})


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_floats_rejected(value: float) -> None:
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "details": {"f": value}})


@pytest.mark.parametrize("literal", ["1.0", "1e2", "2.5", "0.0", "1E-3"])
def test_float_literals_in_json_text_rejected(literal: str) -> None:
    text = '{"event_id":"e","subject":"s","amount":"1","details":{"f":' + literal + "}}"
    with pytest.raises(RecordValidationError):
        parse_record_json(text)


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_json_constants_rejected(literal: str) -> None:
    text = '{"event_id":"e","subject":"s","amount":"1","details":{"f":' + literal + "}}"
    with pytest.raises(RecordValidationError):
        parse_record_json(text)


# --- string and key rules -----------------------------------------------------
def test_lone_surrogates_rejected() -> None:
    for bad in ("\ud800", "a\udfffb", "\ud83d"):
        with pytest.raises(RecordValidationError):
            validate_record({**good(), "subject": bad})
        with pytest.raises(RecordValidationError):
            validate_record({**good(), "details": {"s": bad}})
        with pytest.raises(RecordValidationError):
            validate_record({**good(), "details": {bad: "v"}})


def test_paired_surrogates_in_json_text_accepted_as_one_code_point() -> None:
    text = '{"event_id":"e","subject":"\\ud83d\\ude02","amount":"1"}'
    assert parse_record_json(text)["subject"] == "\U0001f602"


def test_non_string_keys_rejected() -> None:
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "details": {1: "x"}})
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "details": {"ok": {None: "x"}}})


def test_duplicate_keys_in_json_text_rejected() -> None:
    text = '{"event_id":"e","subject":"s","amount":"1","amount":"2"}'
    with pytest.raises(RecordValidationError) as info:
        parse_record_json(text)
    assert "duplicate" in str(info.value)
    nested = '{"event_id":"e","subject":"s","amount":"1","details":{"k":1,"k":2}}'
    with pytest.raises(RecordValidationError):
        parse_record_json(nested)


def test_invalid_utf8_and_invalid_json_rejected() -> None:
    with pytest.raises(RecordValidationError):
        parse_record_json(b'{"event_id":"\xff"}')
    with pytest.raises(RecordValidationError):
        parse_record_json("{not json")


# --- schema shape -------------------------------------------------------------
@pytest.mark.parametrize("missing", ["event_id", "subject", "amount"])
def test_required_fields(missing: str) -> None:
    record = good()
    del record[missing]
    with pytest.raises(RecordValidationError) as info:
        validate_record(record)
    assert info.value.path == missing


def test_unknown_top_level_field_rejected() -> None:
    with pytest.raises(RecordValidationError) as info:
        validate_record({**good(), "fee": "100"})
    assert info.value.path == "fee"


@pytest.mark.parametrize("value", ["", 1, None, ["x"]])
def test_event_id_and_subject_must_be_non_empty_strings(value) -> None:
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "event_id": value})
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "subject": value})


@pytest.mark.parametrize(
    "value",
    [
        "2026-10-19T18:00:00+00:00", "2026-10-19 18:00:00Z", "2026-10-19T18:00Z",
        "2026-10-19T18:00:00", "2026-13-01T00:00:00Z", "2026-10-32T00:00:00Z",
        "2026-10-19T24:00:00Z", "2026-10-19T18:00:00z", "0000-01-01T00:00:00Z",
        1700000000, None, "2026-10-19T18:00:00Z\n", "٢٠٢٦-10-19T18:00:00Z",
    ],
)
def test_timestamps_must_be_rfc3339_utc_z(value) -> None:
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "issued_at": value})


@pytest.mark.parametrize(
    "value",
    [
        "2026-02-30T00:00:00Z", "2026-04-31T00:00:00Z", "2026-06-31T00:00:00Z",
        "2026-09-31T00:00:00Z", "2026-11-31T00:00:00Z", "2026-02-29T00:00:00Z",
        "2023-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2100-02-29T00:00:00Z",
        "2026-00-10T00:00:00Z", "2026-01-00T00:00:00Z", "2026-01-32T00:00:00Z",
    ],
)
def test_impossible_calendar_dates_rejected(value: str) -> None:
    with pytest.raises(RecordValidationError) as info:
        validate_record({**good(), "issued_at": value})
    assert info.value.path == "issued_at"
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "expires_at": value})


@pytest.mark.parametrize(
    "value",
    [
        "2024-02-29T00:00:00Z",  # leap year
        "2000-02-29T00:00:00Z",  # century divisible by 400
        "2026-02-28T23:59:59Z", "2026-04-30T12:00:00Z", "2026-12-31T23:59:59.999999Z",
        "2026-01-31T00:00:00Z", "2026-03-31T00:00:00Z", "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59Z", "2026-10-19T18:00:00.5Z",
    ],
)
def test_valid_utc_timestamps_accepted(value: str) -> None:
    validate_record({**good(), "issued_at": value, "expires_at": value})


@pytest.mark.parametrize("value", ["2026-06-30T23:59:60Z", "2016-12-31T23:59:60Z", "2026-01-01T00:00:61Z"])
def test_leap_second_representations_rejected(value: str) -> None:
    with pytest.raises(RecordValidationError, match="leap second|out of range"):
        validate_record({**good(), "issued_at": value})


def test_details_must_be_object_and_depth_bounded() -> None:
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "details": [1, 2]})
    deep: dict = {"x": 1}
    for _ in range(40):
        deep = {"x": deep}
    with pytest.raises(RecordValidationError):
        validate_record({**good(), "details": deep})


def test_record_must_be_object() -> None:
    for value in ([], "s", 1, None):
        with pytest.raises(RecordValidationError):
            validate_record(value)
