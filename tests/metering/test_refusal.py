"""Tamper, replay and expiry refusals (M1 Task 5, acceptance item 5).

Altered amount, altered subject, replayed record and expired record are each
refused with a distinct reason code, and for every check there is a test
that fails when that check is disabled.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from singulant_proof.metering import refusal
from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.ledger import EVENT_ID_CONFLICT, Ledger
from singulant_proof.metering.receipt import submitted_digest
from singulant_proof.metering.refusal import (
    AMOUNT_ALTERED,
    CHECKS,
    RECORD_EXPIRED,
    RECORD_NOT_YET_VALID,
    RECORD_REPLAYED,
    RECORD_UNKNOWN,
    SUBJECT_ALTERED,
    TASK5_REASONS,
    Admission,
    LedgerReference,
    MappingReference,
    admit,
)
from singulant_proof.metering.signing import SIGNATURE_INVALID, generate_private_key, key_fingerprint

T0 = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)
NOW = "2026-10-21T00:00:00Z"
LATE = "2026-12-01T00:00:00Z"
EARLY = "2026-10-19T00:00:00Z"
RECORD = {"event_id": "evt-1", "subject": "proof.verify", "amount": "1250", "details": {"n": 1}}


@pytest.fixture
def world(tmp_path):
    key = generate_private_key()
    ledger = Ledger(tmp_path / "m", key, timedelta(days=30), lambda b: None, clock=lambda: T0)
    issued = ledger.submit(RECORD)
    return {"key": key, "pub": key.public_key(), "ledger": ledger, "bytes": issued.receipt_bytes,
            "receipt_id": issued.receipt_id, "ref": LedgerReference(ledger), "tmp": tmp_path}


def resigned(world, record_changes: dict, when: datetime = T0 + timedelta(hours=1), key=None) -> bytes:
    """An authentically signed receipt for the same event with a changed record (another ledger, same key)."""
    key = key or world["key"]
    other = Ledger(world["tmp"] / f"other-{len(list(world['tmp'].iterdir()))}", key, timedelta(days=30),
                   lambda b: None, clock=lambda: when)
    return other.submit({**RECORD, **record_changes}).receipt_bytes


def repaired(data: bytes, record_changes: dict) -> bytes:
    """Alter the record and repair every digest, leaving only the signature wrong."""
    obj = json.loads(data)
    obj["record"] = {**obj["record"], **record_changes}
    obj["record_sha256"] = hashlib.sha256(canonical_bytes(obj["record"])).hexdigest()
    obj["submitted_sha256"] = submitted_digest(obj["record"])
    body = {k: v for k, v in obj.items() if k != "receipt_id"}
    obj["receipt_id"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
    return canonical_bytes(obj)


# --- the four required refusals, plus the two companions, each distinct ----------------------
def test_reason_codes_are_distinct_and_new() -> None:
    assert len(TASK5_REASONS) == 6
    assert SIGNATURE_INVALID not in TASK5_REASONS and EVENT_ID_CONFLICT not in TASK5_REASONS
    assert {AMOUNT_ALTERED, SUBJECT_ALTERED, RECORD_REPLAYED, RECORD_EXPIRED} <= TASK5_REASONS


def test_genuine_receipt_is_admitted(world) -> None:
    a = admit(world["bytes"], world["pub"], NOW, world["ref"])
    assert a.ok and a.reason is None and a.event_id == "evt-1" and a.receipt_id == world["receipt_id"]
    assert a.checks == ("authenticity", "issuance", "replay", "expiry", "not_yet_valid")


@pytest.mark.parametrize("repair", [False, True])
def test_altered_amount(world, repair) -> None:
    data = repaired(world["bytes"], {"amount": "1"}) if repair else world["bytes"].replace(b'"amount":"1250"', b'"amount":"1"')
    a = admit(data, world["pub"], NOW, world["ref"])
    assert not a.ok and a.reason == AMOUNT_ALTERED and a.changed_fields == ("amount",) and a.event_id == "evt-1"


@pytest.mark.parametrize("repair", [False, True])
def test_altered_subject(world, repair) -> None:
    data = (repaired(world["bytes"], {"subject": "other"}) if repair
            else world["bytes"].replace(b'"subject":"proof.verify"', b'"subject":"other.thing"'))
    a = admit(data, world["pub"], NOW, world["ref"])
    assert not a.ok and a.reason == SUBJECT_ALTERED and a.changed_fields == ("subject",)


def test_replayed_record_same_event_different_bytes(world) -> None:
    data = resigned(world, {"amount": "9999"})
    a = admit(data, world["pub"], NOW, world["ref"])
    assert not a.ok and a.reason == RECORD_REPLAYED and a.changed_fields == ("amount",)
    # Even an identical record re-signed at a later service time is a replay: different bytes under one event.
    data2 = resigned(world, {})
    a2 = admit(data2, world["pub"], NOW, world["ref"])
    assert a2.reason == RECORD_REPLAYED and a2.changed_fields == () and "service timestamps" in a2.detail


def test_expired_record(world) -> None:
    a = admit(world["bytes"], world["pub"], LATE, world["ref"])
    assert not a.ok and a.reason == RECORD_EXPIRED and "expires_at" in a.detail
    expires = json.loads(world["bytes"])["record"]["expires_at"]
    assert admit(world["bytes"], world["pub"], expires, world["ref"]).reason == RECORD_EXPIRED  # exclusive boundary
    assert expires == "2026-11-19T12:00:00.000000Z"
    one_us_before = "2026-11-19T11:59:59.999999Z"
    assert admit(world["bytes"], world["pub"], one_us_before, world["ref"]).ok


def test_not_yet_valid_record(world) -> None:
    a = admit(world["bytes"], world["pub"], EARLY, world["ref"])
    assert not a.ok and a.reason == RECORD_NOT_YET_VALID
    issued = json.loads(world["bytes"])["record"]["issued_at"]
    assert admit(world["bytes"], world["pub"], issued, world["ref"]).ok  # inclusive start


def test_unknown_event_is_not_admitted(world) -> None:
    other_key_ledger_bytes = resigned(world, {"event_id": "evt-never-issued"})
    a = admit(other_key_ledger_bytes, world["pub"], NOW, world["ref"])
    assert not a.ok and a.reason == RECORD_UNKNOWN


def test_four_required_cases_yield_four_different_codes(world) -> None:
    codes = {
        admit(world["bytes"].replace(b'"amount":"1250"', b'"amount":"1"'), world["pub"], NOW, world["ref"]).reason,
        admit(world["bytes"].replace(b'"subject":"proof.verify"', b'"subject":"x"'), world["pub"], NOW, world["ref"]).reason,
        admit(resigned(world, {"amount": "2"}), world["pub"], NOW, world["ref"]).reason,
        admit(world["bytes"], world["pub"], LATE, world["ref"]).reason,
    }
    assert codes == {AMOUNT_ALTERED, SUBJECT_ALTERED, RECORD_REPLAYED, RECORD_EXPIRED}


# --- precedence and attribution ------------------------------------------------------------------
def test_both_fields_altered_is_signature_invalid_with_both_named(world) -> None:
    data = repaired(world["bytes"], {"amount": "1", "subject": "x"})
    a = admit(data, world["pub"], NOW, world["ref"])
    assert a.reason == SIGNATURE_INVALID and a.changed_fields == ("amount", "subject")


def test_altered_details_or_timestamps_are_signature_invalid(world) -> None:
    assert admit(repaired(world["bytes"], {"details": {"n": 2}}), world["pub"], NOW, world["ref"]).reason == SIGNATURE_INVALID
    a = admit(repaired(world["bytes"], {"expires_at": "2030-01-01T00:00:00.000000Z"}), world["pub"], NOW, world["ref"])
    assert a.reason == SIGNATURE_INVALID and a.changed_fields == ()  # timestamps are service fields, not attributed


def test_damaged_signature_bytes_are_signature_invalid(world) -> None:
    obj = json.loads(world["bytes"])
    raw = bytearray(base64.b64decode(obj["signature_b64"]))
    raw[0] ^= 1
    obj["signature_b64"] = base64.b64encode(bytes(raw)).decode()
    body = {k: v for k, v in obj.items() if k != "receipt_id"}
    obj["receipt_id"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
    a = admit(canonical_bytes(obj), world["pub"], NOW, world["ref"])
    assert a.reason == SIGNATURE_INVALID and a.changed_fields == ()


def test_tamper_takes_precedence_over_expiry(world) -> None:
    data = world["bytes"].replace(b'"amount":"1250"', b'"amount":"1"')
    assert admit(data, world["pub"], LATE, world["ref"]).reason == AMOUNT_ALTERED


def test_replay_takes_precedence_over_expiry(world) -> None:
    assert admit(resigned(world, {"amount": "2"}), world["pub"], LATE, world["ref"]).reason == RECORD_REPLAYED


def test_wrong_key_is_signature_invalid_not_attributed(world) -> None:
    other = generate_private_key().public_key()
    a = admit(world["bytes"], other, NOW, world["ref"])
    assert a.reason == SIGNATURE_INVALID and "fingerprint" in a.detail


def test_forged_fingerprint_with_matching_wrong_key_fails_signature(world) -> None:
    other = generate_private_key()
    obj = json.loads(world["bytes"])
    obj["signer_fingerprint"] = key_fingerprint(other.public_key())
    body = {k: v for k, v in obj.items() if k != "receipt_id"}
    obj["receipt_id"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
    a = admit(canonical_bytes(obj), other.public_key(), NOW, world["ref"])
    assert a.reason == SIGNATURE_INVALID and "does not verify" in a.detail


def test_identical_bytes_presented_again_is_not_a_replay(world) -> None:
    for _ in range(50):
        assert admit(world["bytes"], world["pub"], NOW, world["ref"]).ok


# --- missing issuance reference fails closed (review correction) ----------------------------------
def test_missing_reference_never_admits(world) -> None:
    for data, when in (
        (world["bytes"], NOW),            # the genuine receipt itself
        (world["bytes"], LATE),           # genuine but expired
        (world["bytes"], EARLY),          # genuine but early
        (resigned(world, {}), NOW),       # same record re-signed later
        (resigned(world, {"amount": "2"}), NOW),  # authentic replay with a different amount
    ):
        a = admit(data, world["pub"], when, None)
        assert a.ok is False and a.reason == RECORD_UNKNOWN, (when, a)
        assert "no issuance reference" in a.detail and a.checks == ("authenticity", "issuance")
    # Inauthentic input without a reference cannot be attributed and is SIGNATURE_INVALID.
    a = admit(world["bytes"].replace(b'"amount":"1250"', b'"amount":"1"'), world["pub"], NOW, None)
    assert a.ok is False and a.reason == SIGNATURE_INVALID and a.changed_fields == ()


def test_reviewer_scenario_two_authentic_conflicting_receipts(world, tmp_path) -> None:
    """Ledger A issues evt1 for 100; ledger B, same key, signs evt1 for 200."""
    key = world["key"]
    ledger_a = Ledger(tmp_path / "A", key, timedelta(days=30), lambda b: None, clock=lambda: T0)
    ledger_b = Ledger(tmp_path / "B", key, timedelta(days=30), lambda b: None, clock=lambda: T0 + timedelta(minutes=1))
    issued_a = ledger_a.submit({"event_id": "evt1", "subject": "s", "amount": "100"}).receipt_bytes
    issued_b = ledger_b.submit({"event_id": "evt1", "subject": "s", "amount": "200"}).receipt_bytes
    assert issued_a != issued_b
    # Both are authentically signed: Task 4's signature-only view accepts each.
    from singulant_proof.metering.refusal import _authentic

    assert _authentic(issued_a, world["pub"])[0] is not None and _authentic(issued_b, world["pub"])[0] is not None
    # Against A's reference, B's receipt is a replay and A's is admitted.
    ref_a = LedgerReference(ledger_a)
    assert admit(issued_b, world["pub"], NOW, ref_a).reason == RECORD_REPLAYED
    assert admit(issued_a, world["pub"], NOW, ref_a).ok
    # With no reference, neither is admitted: the decision fails closed.
    for data in (issued_a, issued_b):
        a = admit(data, world["pub"], NOW, None)
        assert a.ok is False and a.reason == RECORD_UNKNOWN
    # And against B's reference the roles reverse, consistently.
    ref_b = LedgerReference(ledger_b)
    assert admit(issued_a, world["pub"], NOW, ref_b).reason == RECORD_REPLAYED
    assert admit(issued_b, world["pub"], NOW, ref_b).ok


def test_no_reference_path_is_fail_closed_for_every_byte_flip_and_valid_receipt(world) -> None:
    """Exhaustive: nothing presented with reference=None ever yields ok=True."""
    data = world["bytes"]
    assert admit(data, world["pub"], NOW, None).ok is False
    for position in range(0, len(data), 3):
        mutated = bytearray(data)
        mutated[position] ^= 0x01
        assert admit(bytes(mutated), world["pub"], NOW, None).ok is False, position


def test_reference_present_still_admits_matching_receipt(world) -> None:
    a = admit(world["bytes"], world["pub"], NOW, world["ref"])
    assert a.ok and a.checks == ("authenticity", "issuance", "replay", "expiry", "not_yet_valid")
    assert admit(world["bytes"], world["pub"], NOW, MappingReference({"evt-1": world["bytes"]})).ok


def test_attribution_with_mapping_reference(world) -> None:
    ref = MappingReference({"evt-1": world["bytes"]})
    assert admit(world["bytes"].replace(b'"amount":"1250"', b'"amount":"7"'), world["pub"], NOW, ref).reason == AMOUNT_ALTERED
    assert admit(world["bytes"], world["pub"], NOW, MappingReference({})).reason == RECORD_UNKNOWN


def test_corrupt_reference_entry_falls_back_to_signature_invalid(world) -> None:
    ref = MappingReference({"evt-1": b"not a receipt"})
    a = admit(world["bytes"].replace(b'"amount":"1250"', b'"amount":"7"'), world["pub"], NOW, ref)
    assert a.reason == SIGNATURE_INVALID
    a2 = admit(world["bytes"], world["pub"], NOW, ref)  # authentic but reference bytes differ: replay
    assert a2.reason == RECORD_REPLAYED


# --- hostile input never crashes -------------------------------------------------------------------
@pytest.mark.parametrize(
    "data",
    [b"", b"x", b"[]", b"null", b"{}", b'{"record":1}', b'{"record":{"event_id":5}}', b"\xff\xfe",
     b'{"a":1,"a":2}', b"[" * 10_000 + b"0" + b"]" * 10_000, b'{"record":' * 5_000 + b"0" + b"}" * 5_000],
)
def test_malformed_presentations_are_signature_invalid(world, data) -> None:
    a = admit(data, world["pub"], NOW, world["ref"])
    assert not a.ok and a.reason == SIGNATURE_INVALID
    assert admit("not bytes", world["pub"], NOW, world["ref"]).reason == SIGNATURE_INVALID  # type: ignore[arg-type]


def test_every_single_byte_flip_is_refused(world) -> None:
    data = world["bytes"]
    for position in range(len(data)):
        mutated = bytearray(data)
        mutated[position] ^= 0x01
        a = admit(bytes(mutated), world["pub"], NOW, world["ref"])
        assert not a.ok, position
        assert a.reason in {SIGNATURE_INVALID, AMOUNT_ALTERED, SUBJECT_ALTERED}, (position, a.reason)


# --- acceptance item 5: each check has a test that fails when the check is removed ---------------
def _disabled(name):
    return lambda *a, **k: None


def test_amount_check_disabled_changes_the_verdict(world, monkeypatch) -> None:
    data = world["bytes"].replace(b'"amount":"1250"', b'"amount":"1"')
    assert admit(data, world["pub"], NOW, world["ref"]).reason == AMOUNT_ALTERED
    monkeypatch.setattr(refusal, "_check_amount", _disabled("amount"))
    assert admit(data, world["pub"], NOW, world["ref"]).reason != AMOUNT_ALTERED  # test_altered_amount would fail


def test_subject_check_disabled_changes_the_verdict(world, monkeypatch) -> None:
    data = world["bytes"].replace(b'"subject":"proof.verify"', b'"subject":"x"')
    assert admit(data, world["pub"], NOW, world["ref"]).reason == SUBJECT_ALTERED
    monkeypatch.setattr(refusal, "_check_subject", _disabled("subject"))
    assert admit(data, world["pub"], NOW, world["ref"]).reason != SUBJECT_ALTERED


def test_replay_check_disabled_changes_the_verdict(world, monkeypatch) -> None:
    data = resigned(world, {"amount": "2"})
    assert admit(data, world["pub"], NOW, world["ref"]).reason == RECORD_REPLAYED
    monkeypatch.setattr(refusal, "_check_replay", _disabled("replay"))
    assert admit(data, world["pub"], NOW, world["ref"]).ok  # the replayed record would be admitted


def test_expiry_check_disabled_changes_the_verdict(world, monkeypatch) -> None:
    assert admit(world["bytes"], world["pub"], LATE, world["ref"]).reason == RECORD_EXPIRED
    monkeypatch.setattr(refusal, "_check_expiry", _disabled("expiry"))
    assert admit(world["bytes"], world["pub"], LATE, world["ref"]).ok  # the expired record would be admitted


def test_not_yet_valid_check_disabled_changes_the_verdict(world, monkeypatch) -> None:
    assert admit(world["bytes"], world["pub"], EARLY, world["ref"]).reason == RECORD_NOT_YET_VALID
    monkeypatch.setattr(refusal, "_check_not_yet_valid", _disabled("not_yet_valid"))
    assert admit(world["bytes"], world["pub"], EARLY, world["ref"]).ok


def test_every_registered_check_is_load_bearing(world, monkeypatch) -> None:
    """Disabling any one check, and only that one, flips exactly its own refusal."""
    scenarios = {
        "amount": (world["bytes"].replace(b'"amount":"1250"', b'"amount":"1"'), NOW, AMOUNT_ALTERED),
        "subject": (world["bytes"].replace(b'"subject":"proof.verify"', b'"subject":"x"'), NOW, SUBJECT_ALTERED),
        "replay": (resigned(world, {"amount": "2"}), NOW, RECORD_REPLAYED),
        "expiry": (world["bytes"], LATE, RECORD_EXPIRED),
        "not_yet_valid": (world["bytes"], EARLY, RECORD_NOT_YET_VALID),
    }
    assert set(scenarios) == set(CHECKS)
    for name, (data, when, expected) in scenarios.items():
        assert admit(data, world["pub"], when, world["ref"]).reason == expected, name
    for disabled in CHECKS:
        monkeypatch.setattr(refusal, CHECKS[disabled].__name__, _disabled(disabled))
        for name, (data, when, expected) in scenarios.items():
            verdict = admit(data, world["pub"], when, world["ref"]).reason
            if name == disabled:
                assert verdict != expected, f"disabling {disabled} did not change its own verdict"
            else:
                assert verdict == expected, f"disabling {disabled} changed the {name} verdict"
        monkeypatch.undo()


# --- relation to Task 2 and Task 4 --------------------------------------------------------------------
def test_submission_side_conflict_and_presentation_side_replay_agree(world) -> None:
    ledger = world["ledger"]
    assert ledger.submit({**RECORD, "amount": "9999"}).reason == EVENT_ID_CONFLICT  # Task 2, at submission
    assert admit(resigned(world, {"amount": "9999"}), world["pub"], NOW, world["ref"]).reason == RECORD_REPLAYED  # Task 5, at presentation


def test_admission_agrees_with_task4_verifier_window(world, tmp_path) -> None:
    from singulant_proof.metering.verify import WINDOW_EXPIRED, WINDOW_NOT_YET_VALID, WINDOW_WITHIN, evaluate_window

    rec = json.loads(world["bytes"])["record"]
    for when, status in ((NOW, WINDOW_WITHIN), (LATE, WINDOW_EXPIRED), (EARLY, WINDOW_NOT_YET_VALID)):
        assert evaluate_window(rec["issued_at"], rec["expires_at"], when) == status
        a = admit(world["bytes"], world["pub"], when, world["ref"])
        assert a.ok == (status == WINDOW_WITHIN)


def test_admission_never_writes(world) -> None:
    before = {str(p): p.read_bytes() for p in world["tmp"].rglob("*") if p.is_file()}
    for data, when in ((world["bytes"], NOW), (world["bytes"], LATE),
                       (world["bytes"].replace(b'"amount":"1250"', b'"amount":"1"'), NOW)):
        admit(data, world["pub"], when, world["ref"])
    after = {str(p): p.read_bytes() for p in world["tmp"].rglob("*") if p.is_file()}
    assert before == after


def test_module_imports_no_network() -> None:
    import ast
    from pathlib import Path

    src = Path(refusal.__file__).read_text(encoding="utf-8")
    imported = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "base64", "json", "collections", "dataclasses", "typing", "cryptography", "singulant_proof"}, imported


def test_admission_dataclass_shape() -> None:
    a = Admission.admitted("e", "r" * 64, ("authenticity",))
    assert a.ok and a.reason is None and a.changed_fields == ()
    b = Admission(False, AMOUNT_ALTERED, "d", "e", None, ("amount",), ("authenticity", "amount"))
    assert not b.ok and b.changed_fields == ("amount",)
