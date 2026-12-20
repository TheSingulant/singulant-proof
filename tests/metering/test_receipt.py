"""Receipt structure and integrity (M1 Task 2).

Every wrapper field is recomputed or checked against the key, so altering
any of them, or either signed timestamp, is detected.
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.receipt import (
    RECEIPT_FIELDS,
    ReceiptValidationError,
    build_receipt,
    decode_signature,
    receipt_bytes,
    strip_service_fields,
    submitted_digest,
    timestamp_key,
    validate_receipt,
)
from singulant_proof.metering.record import RecordValidationError
from singulant_proof.metering.signing import generate_private_key, key_fingerprint, sign_record

STAMPED = {
    "event_id": "evt-r-0001",
    "subject": "proof.verify",
    "amount": "1250",
    "issued_at": "2026-10-20T07:00:00.000000Z",
    "expires_at": "2026-11-19T07:00:00.000000Z",
    "details": {"calls": 2, "note": "café"},
}


@pytest.fixture(scope="module")
def keypair():
    private = generate_private_key()
    return private, private.public_key()


@pytest.fixture(scope="module")
def receipt(keypair):
    private, public = keypair
    return build_receipt(STAMPED, sign_record(STAMPED, private), public)


def test_build_and_validate(receipt, keypair) -> None:
    _, public = keypair
    assert set(receipt) == RECEIPT_FIELDS
    assert validate_receipt(receipt) is receipt
    assert validate_receipt(receipt, public) is receipt
    assert receipt["signer_fingerprint"] == key_fingerprint(public)
    assert receipt["record"] is STAMPED


def test_submitted_digest_excludes_service_timestamps() -> None:
    bare = strip_service_fields(STAMPED)
    assert "issued_at" not in bare and "expires_at" not in bare
    assert submitted_digest(STAMPED) == submitted_digest(bare)
    later = {**STAMPED, "issued_at": "2027-01-01T00:00:00.000000Z", "expires_at": "2027-02-01T00:00:00.000000Z"}
    assert submitted_digest(later) == submitted_digest(STAMPED)
    assert submitted_digest({**STAMPED, "amount": "1251"}) != submitted_digest(STAMPED)


def test_receipt_bytes_are_canonical_and_deterministic(receipt) -> None:
    data = receipt_bytes(receipt)
    assert data == canonical_bytes(receipt)
    assert json.loads(data) == receipt
    reordered = {k: receipt[k] for k in reversed(list(receipt))}
    assert receipt_bytes(reordered) == data


def test_signature_is_strict_base64(receipt) -> None:
    sig = receipt["signature_b64"]
    raw = decode_signature(sig)
    assert len(raw) == 64 and base64.b64encode(raw).decode() == sig
    for bad in (
        sig.rstrip("="),  # missing padding
        sig.replace("+", "-").replace("/", "_") if ("+" in sig or "/" in sig) else sig + "=",
        sig[:-1] + " ",
        " " + sig,
        sig + "\n",
        sig[:-4] + "A===",
        base64.b64encode(b"x" * 63).decode(),
        base64.b64encode(b"x" * 65).decode(),
        sig[:-2] + "x=",  # non-canonical trailing bits
        "",
        123,
    ):
        with pytest.raises(ReceiptValidationError):
            decode_signature(bad)


def _mutated(receipt, **changes):
    out = dict(receipt)
    out.update(changes)
    return out


def test_every_wrapper_field_is_integrity_checked(receipt, keypair) -> None:
    _, public = keypair
    other = key_fingerprint(generate_private_key().public_key())

    def with_fixed_id(r):
        body = {k: v for k, v in r.items() if k != "receipt_id"}
        return {**r, "receipt_id": hashlib.sha256(canonical_bytes(body)).hexdigest()}

    cases = {
        "record_sha256": _mutated(receipt, record_sha256="0" * 64),
        "submitted_sha256": _mutated(receipt, submitted_sha256="0" * 64),
        "receipt_id": _mutated(receipt, receipt_id="0" * 64),
        # Changing the fingerprint alone breaks receipt_id first (that is the
        # structural check); with receipt_id recomputed, the key check fires.
        "signer_fingerprint": with_fixed_id(_mutated(receipt, signer_fingerprint=other)),
        "signature_b64": with_fixed_id(
            _mutated(receipt, signature_b64=base64.b64encode(bytes(64)).decode())
        ),
    }
    for path, bad in cases.items():
        with pytest.raises(ReceiptValidationError) as info:
            validate_receipt(bad, public)
        assert info.value.path == path, path
    # And the naive single-field edits are still rejected (by receipt_id).
    for name in ("signer_fingerprint", "signature_b64"):
        with pytest.raises(ReceiptValidationError) as info:
            validate_receipt(_mutated(receipt, **{name: cases[name][name]}), public)
        assert info.value.path == "receipt_id"


def test_signed_timestamps_cannot_be_altered(receipt, keypair) -> None:
    _, public = keypair
    for field_name, value in (
        ("issued_at", "2026-10-20T07:00:01.000000Z"),
        ("expires_at", "2030-01-01T00:00:00.000000Z"),
    ):
        tampered_record = {**receipt["record"], field_name: value}
        bad = _mutated(receipt, record=tampered_record)
        # Without the key, the recomputed record_sha256 no longer matches.
        with pytest.raises(ReceiptValidationError) as info:
            validate_receipt(bad)
        assert info.value.path == "record_sha256"
        # If an attacker also fixes the hashes, the signature catches it.
        fixed = dict(bad)
        fixed["record_sha256"] = hashlib.sha256(canonical_bytes(tampered_record)).hexdigest()
        fixed["submitted_sha256"] = submitted_digest(tampered_record)
        body = {k: v for k, v in fixed.items() if k != "receipt_id"}
        fixed["receipt_id"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
        assert validate_receipt(fixed) is fixed  # structurally consistent...
        with pytest.raises(ReceiptValidationError) as info:
            validate_receipt(fixed, public)  # ...but not signed by the key
        assert info.value.path == "signature_b64"


def test_record_level_tampering_detected(receipt, keypair) -> None:
    _, public = keypair
    for change in ({"amount": "1251"}, {"subject": "other"}, {"details": {"calls": 3}}):
        bad = _mutated(receipt, record={**receipt["record"], **change})
        with pytest.raises(ReceiptValidationError):
            validate_receipt(bad, public)


def test_timestamps_required_and_ordered(keypair) -> None:
    private, public = keypair
    for missing in ("issued_at", "expires_at"):
        rec = {k: v for k, v in STAMPED.items() if k != missing}
        r = build_receipt(rec, sign_record(rec, private), public)
        with pytest.raises(ReceiptValidationError) as info:
            validate_receipt(r, public)
        assert info.value.path == f"record.{missing}"
    for issued, expires in (
        ("2026-10-20T07:00:00Z", "2026-10-20T07:00:00Z"),
        ("2026-10-20T07:00:00.5Z", "2026-10-20T07:00:00.500000Z"),  # equal
        ("2026-10-20T07:00:00Z", "2026-10-20T06:59:59.999999Z"),
    ):
        rec = {**STAMPED, "issued_at": issued, "expires_at": expires}
        r = build_receipt(rec, sign_record(rec, private), public)
        with pytest.raises(ReceiptValidationError) as info:
            validate_receipt(r, public)
        assert info.value.path == "record.expires_at"
    rec = {**STAMPED, "issued_at": "2026-10-20T07:00:00.50Z", "expires_at": "2026-10-20T07:00:00.501Z"}
    validate_receipt(build_receipt(rec, sign_record(rec, private), public), public)


def test_timestamp_key_fraction_padding() -> None:
    assert timestamp_key("2026-01-01T00:00:00.5Z") == timestamp_key("2026-01-01T00:00:00.500000Z")
    assert timestamp_key("2026-01-01T00:00:00.50Z") < timestamp_key("2026-01-01T00:00:00.501Z")
    assert timestamp_key("2026-01-01T00:00:00Z") < timestamp_key("2026-01-01T00:00:00.000001Z")


_BASE = "2026-01-01T00:00:00"


@pytest.mark.parametrize(
    ("a", "b"),
    [
        (".1", ".1" + "0" * 40),
        (".1" + "0" * 31, ".1" + "0" * 33),
        ("", ".0"),
        ("", "." + "0" * 64),
        (".5", ".50000000000000000000000000000000000000000000000000"),
        ("." + "0" * 40 + "1" + "0" * 5, "." + "0" * 40 + "1"),
    ],
)
def test_timestamp_key_equal_instants_at_any_precision(a: str, b: str) -> None:
    assert timestamp_key(f"{_BASE}{a}Z") == timestamp_key(f"{_BASE}{b}Z")


@pytest.mark.parametrize(
    ("earlier", "later"),
    [
        (f"{_BASE}.1Z", f"{_BASE}.1{'0' * 40}1Z"),  # differs only at digit 42
        (f"{_BASE}.{'9' * 40}Z", f"{_BASE}.{'9' * 40}1Z"),  # longer and larger
        (f"{_BASE}.{'0' * 35}1Z", f"{_BASE}.{'0' * 34}1Z"),  # leading zeros beyond 32
        (f"{_BASE}.05Z", f"{_BASE}.1Z"),
        (f"{_BASE}Z", f"{_BASE}.{'0' * 60}1Z"),  # no fraction vs tiny fraction
        (f"{_BASE}.{'9' * 50}Z", "2026-01-01T00:00:01Z"),  # next second wins
        (f"{_BASE}.12345678901234567890123456789012345Z", f"{_BASE}.12345678901234567890123456789012346Z"),
    ],
)
def test_timestamp_key_strict_order_beyond_32_digits(earlier: str, later: str) -> None:
    assert timestamp_key(earlier) < timestamp_key(later)
    assert timestamp_key(later) > timestamp_key(earlier)


def test_timestamp_key_matches_exact_decimal_ordering() -> None:
    from decimal import Decimal, getcontext
    import random as _r

    getcontext().prec = 200
    rng = _r.Random(32)
    fracs = ["", ".0", ".1", ".1" + "0" * 40]
    for _ in range(400):
        n = rng.choice([1, 3, 6, 9, 31, 32, 33, 40, 64, 90])
        digits = "".join(rng.choice("0123456789") for _ in range(n))
        if rng.random() < 0.3:
            digits = digits[: n // 2] + "0" * (n - n // 2)
        fracs.append("." + digits)
    for a in fracs:
        for b in rng.sample(fracs, 12):
            da, db = Decimal("0" + (a or ".0")), Decimal("0" + (b or ".0"))
            ka, kb = timestamp_key(f"{_BASE}{a}Z"), timestamp_key(f"{_BASE}{b}Z")
            assert (ka < kb) == (da < db) and (ka == kb) == (da == db), (a, b)


def test_receipt_with_numerically_equal_timestamps_is_rejected(keypair) -> None:
    private, public = keypair
    rec = {**STAMPED, "issued_at": "2026-01-01T00:00:00.1Z",
           "expires_at": "2026-01-01T00:00:00.1" + "0" * 40 + "Z"}
    r = build_receipt(rec, sign_record(rec, private), public)
    with pytest.raises(ReceiptValidationError) as info:
        validate_receipt(r, public)
    assert info.value.path == "record.expires_at"


def test_receipt_with_later_expiry_beyond_32_digits_is_accepted(keypair) -> None:
    private, public = keypair
    rec = {**STAMPED, "issued_at": "2026-01-01T00:00:00.1Z",
           "expires_at": "2026-01-01T00:00:00.1" + "0" * 40 + "1Z"}
    validate_receipt(build_receipt(rec, sign_record(rec, private), public), public)
    rec = {**STAMPED, "issued_at": "2026-01-01T00:00:00.1" + "0" * 40 + "1Z",
           "expires_at": "2026-01-01T00:00:00.1Z"}
    with pytest.raises(ReceiptValidationError):
        validate_receipt(build_receipt(rec, sign_record(rec, private), public), public)


def test_field_set_is_exact(receipt) -> None:
    with pytest.raises(ReceiptValidationError):
        validate_receipt(_mutated(receipt, extra="x"))
    for missing in RECEIPT_FIELDS:
        with pytest.raises(ReceiptValidationError):
            validate_receipt({k: v for k, v in receipt.items() if k != missing})
    with pytest.raises(ReceiptValidationError):
        validate_receipt([receipt])


def test_hex_fields_must_be_lowercase_hex(receipt) -> None:
    for name in ("record_sha256", "submitted_sha256", "signer_fingerprint", "receipt_id"):
        for bad in (receipt[name].upper(), receipt[name][:-1], receipt[name] + "0", 42):
            with pytest.raises(ReceiptValidationError) as info:
                validate_receipt(_mutated(receipt, **{name: bad}))
            assert info.value.path == name


def test_record_inside_receipt_must_pass_task1_rules(receipt) -> None:
    for bad_record in (
        {**receipt["record"], "amount": 1250},
        {**receipt["record"], "details": {"f": 1.5}},
        {**receipt["record"], "unknown": "x"},
    ):
        with pytest.raises(RecordValidationError):
            validate_receipt(_mutated(receipt, record=bad_record))


def test_build_rejects_wrong_signature_length(keypair) -> None:
    _, public = keypair
    with pytest.raises(ReceiptValidationError):
        build_receipt(STAMPED, b"\x00" * 63, public)
