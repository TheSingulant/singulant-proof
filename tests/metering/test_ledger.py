"""Durable, idempotent ledger (M1 Task 2, acceptance item 2).

Idempotent retry returns the committed receipt bytes and writes nothing;
conflicting reuse is refused with EVENT_ID_CONFLICT and logged; the
acknowledgement is an externally observable call made exactly once after the
fsynced ledger line; the five frozen crash checkpoints recover to exactly one
entry and one receipt where a line was written and to absence where it was
not; inconsistent artifacts make recovery raise without changing anything.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.ledger import (
    CP1_BEFORE_WRITE,
    CP2_MID_WRITE,
    CP3_AFTER_WRITE_BEFORE_ACK,
    CP4_AFTER_ACK_BEFORE_PERSIST,
    CP5_AFTER_PERSIST,
    EVENT_ID_CONFLICT,
    STATUS_DUPLICATE,
    STATUS_RECORDED,
    STATUS_REFUSED,
    Ledger,
    LedgerIntegrityError,
    format_utc,
)
from singulant_proof.metering.receipt import validate_receipt
from singulant_proof.metering.record import RecordValidationError
from singulant_proof.metering.signing import (
    generate_private_key,
    key_fingerprint,
    public_key_pem,
    verify_record,
)

VALIDITY = timedelta(days=30)  # test fixture value only; no production default
T0 = datetime(2026, 10, 20, 7, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, start: datetime = T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now += timedelta(**kwargs)


class Sink:
    """Acknowledgement sink living outside the ledger directory."""

    def __init__(self) -> None:
        self.calls: list[bytes] = []

    def __call__(self, data: bytes) -> None:
        self.calls.append(data)


class Boom(RuntimeError):
    """Injected crash."""


def _raise() -> None:
    raise Boom()


def record(i: int = 1, **extra) -> dict:
    return {"event_id": f"evt-{i:04d}", "subject": "proof.verify", "amount": str(1000 + i), **extra}


@pytest.fixture
def key():
    return generate_private_key()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def sink():
    return Sink()


def open_ledger(root: Path, key, clock, sink, hooks=None) -> Ledger:
    return Ledger(root, key, VALIDITY, sink, clock=clock, hooks=hooks)


@pytest.fixture
def ledger(tmp_path, key, clock, sink):
    return open_ledger(tmp_path / "ledger", key, clock, sink)


def ledger_lines(led: Ledger) -> list[dict]:
    data = led.ledger_path.read_bytes() if led.ledger_path.exists() else b""
    return [json.loads(ln) for ln in data.split(b"\n") if ln]


def receipt_files(led: Ledger) -> list[Path]:
    return sorted(p for p in led.receipts_dir.iterdir())


def snapshot(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


# --- construction ------------------------------------------------------------
def test_constructor_requirements(tmp_path, key, sink) -> None:
    with pytest.raises(TypeError):
        Ledger(tmp_path / "a", key, VALIDITY)  # type: ignore[call-arg]  # validity+ack required
    with pytest.raises(ValueError):
        Ledger(tmp_path / "b", key, timedelta(0), sink)
    with pytest.raises(ValueError):
        Ledger(tmp_path / "c", key, timedelta(days=-1), sink)
    with pytest.raises(ValueError):
        Ledger(tmp_path / "d", key, 30, sink)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Ledger(tmp_path / "e", key.public_key(), VALIDITY, sink)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Ledger(tmp_path / "f", key, VALIDITY, "not callable")  # type: ignore[arg-type]
    led = Ledger(tmp_path / "g", key, VALIDITY, sink)  # default clock
    assert led.entries() == [] and sink.calls == []


def test_format_utc_requires_aware_and_converts() -> None:
    assert format_utc(T0) == "2026-10-20T07:00:00.000000Z"
    pst = datetime(2026, 10, 20, 0, 0, 0, 123456, tzinfo=timezone(timedelta(hours=-7)))
    assert format_utc(pst) == "2026-10-20T07:00:00.123456Z"
    with pytest.raises(ValueError):
        format_utc(datetime(2026, 1, 1))


# --- record, stamp, acknowledge, persist ------------------------------------------
def test_record_stamps_timestamps_acknowledges_once_and_persists(ledger, key, sink) -> None:
    res = ledger.submit(record())
    assert res.status == STATUS_RECORDED and res.ok
    receipt = json.loads(res.receipt_bytes)
    assert receipt["record"]["issued_at"] == "2026-10-20T07:00:00.000000Z"
    assert receipt["record"]["expires_at"] == format_utc(T0 + VALIDITY)
    assert receipt["signer_fingerprint"] == key_fingerprint(key.public_key())
    validate_receipt(receipt, key.public_key())
    assert sink.calls == [res.receipt_bytes]
    files = receipt_files(ledger)
    assert len(files) == 1 and files[0].name == f"{res.receipt_id}.json"
    assert files[0].read_bytes() == res.receipt_bytes
    line = ledger_lines(ledger)[0]
    assert set(line) == {"event_id", "submitted_sha256", "record_sha256", "receipt_id", "receipt_b64"}
    assert base64.b64decode(line["receipt_b64"], validate=True) == res.receipt_bytes
    assert line["event_id"] == "evt-0001" and line["receipt_id"] == res.receipt_id
    assert line["record_sha256"] == receipt["record_sha256"]
    assert line["submitted_sha256"] == receipt["submitted_sha256"]
    assert ledger.receipt_bytes("evt-0001") == res.receipt_bytes


def test_submitter_may_not_supply_service_timestamps(ledger, sink) -> None:
    for fld in ("issued_at", "expires_at"):
        with pytest.raises(RecordValidationError) as info:
            ledger.submit(record(**{fld: "2026-01-01T00:00:00Z"}))
        assert info.value.path == fld
    assert ledger.entries() == [] and not ledger.ledger_path.exists() and sink.calls == []


def test_invalid_records_write_nothing(ledger, sink) -> None:
    for bad in ({**record(), "amount": "12.5"}, {**record(), "x": 1}, "nope", {}):
        with pytest.raises(RecordValidationError):
            ledger.submit(bad)
    assert not ledger.ledger_path.exists() and receipt_files(ledger) == [] and sink.calls == []


def test_acknowledge_exception_propagates_but_event_is_committed(tmp_path, key, clock) -> None:
    def failing(_: bytes) -> None:
        raise Boom()

    led = Ledger(tmp_path / "l", key, VALIDITY, failing, clock=clock)
    with pytest.raises(Boom):
        led.submit(record())
    assert len(ledger_lines(led)) == 1 and receipt_files(led) == []  # committed, not persisted
    dup = led.submit(record())  # same ledger object: no new ack attempt, no new line
    assert dup.status == STATUS_DUPLICATE
    assert dup.receipt_bytes == base64.b64decode(ledger_lines(led)[0]["receipt_b64"])
    sink = Sink()
    re = open_ledger(led.root, key, clock, sink)
    assert len(re.entries()) == 1 and len(receipt_files(re)) == 1 and sink.calls == []


# --- idempotent retry -----------------------------------------------------------
def test_retry_returns_committed_bytes_without_new_timestamp_signature_or_ack(
    ledger, clock, sink, monkeypatch
) -> None:
    import singulant_proof.metering.ledger as ledger_module

    calls = {"sign": 0}
    real = ledger_module.sign_record

    def spy(rec, private_key):
        calls["sign"] += 1
        return real(rec, private_key)

    monkeypatch.setattr(ledger_module, "sign_record", spy)
    first = ledger.submit(record())
    assert calls["sign"] == 1 and len(sink.calls) == 1
    on_disk = receipt_files(ledger)[0].read_bytes()
    from_line = base64.b64decode(ledger_lines(ledger)[0]["receipt_b64"], validate=True)
    for _ in range(50):
        clock.advance(hours=3)
        again = ledger.submit(record())
        assert again.status == STATUS_DUPLICATE and again.ok
        assert again.receipt_bytes == first.receipt_bytes == on_disk == from_line
        assert again.receipt_id == first.receipt_id
    assert calls["sign"] == 1 and len(sink.calls) == 1
    assert len(ledger_lines(ledger)) == 1 and len(receipt_files(ledger)) == 1
    rec = json.loads(again.receipt_bytes)["record"]
    assert rec["issued_at"] == "2026-10-20T07:00:00.000000Z"
    assert rec["expires_at"] == format_utc(T0 + timedelta(days=30))


def test_logically_equal_submission_is_duplicate_not_conflict(ledger) -> None:
    base = record(details={"b": [1, {"y": None, "x": True}], "a": "\u20ac"})
    first = ledger.submit(base)
    reordered = {k: base[k] for k in reversed(list(base))}
    reordered["details"] = json.loads(json.dumps(base["details"], ensure_ascii=True))
    again = ledger.submit(reordered)
    assert again.status == STATUS_DUPLICATE and again.receipt_bytes == first.receipt_bytes
    assert not ledger.conflicts_path.exists()


def test_thousand_retries_one_entry(ledger, sink) -> None:
    first = ledger.submit(record(7))
    for _ in range(1000):
        assert ledger.submit(record(7)).receipt_bytes == first.receipt_bytes
    assert len(ledger_lines(ledger)) == 1 and len(sink.calls) == 1


def test_retry_after_reopen_returns_same_bytes(ledger, key, clock) -> None:
    first = ledger.submit(record())
    clock.advance(days=2)
    sink = Sink()
    re = open_ledger(ledger.root, key, clock, sink)
    again = re.submit(record())
    assert again.status == STATUS_DUPLICATE and again.receipt_bytes == first.receipt_bytes
    assert sink.calls == []


# --- conflicting reuse ----------------------------------------------------------
def test_conflicting_reuse_refused_and_logged(ledger, clock, sink) -> None:
    first = ledger.submit(record())
    clock.advance(minutes=1)
    for change in ({"amount": "9999"}, {"subject": "other"}, {"details": {"k": 1}}):
        res = ledger.submit({**record(), **change})
        assert res.status == STATUS_REFUSED and not res.ok
        assert res.reason == EVENT_ID_CONFLICT and res.receipt_bytes is None
    assert len(ledger_lines(ledger)) == 1 and len(receipt_files(ledger)) == 1 and len(sink.calls) == 1
    assert ledger.receipt_bytes("evt-0001") == first.receipt_bytes
    conflicts = [json.loads(ln) for ln in ledger.conflicts_path.read_bytes().split(b"\n") if ln]
    assert len(conflicts) == 3
    assert conflicts[0]["event_id"] == "evt-0001"
    assert conflicts[0]["stored_submitted_sha256"] == json.loads(first.receipt_bytes)["submitted_sha256"]
    assert conflicts[0]["offending_submitted_sha256"] != conflicts[0]["stored_submitted_sha256"]
    assert conflicts[0]["logged_at"] == "2026-10-20T07:01:00.000000Z"


# --- five crash checkpoints -----------------------------------------------------
def test_checkpoint_1_before_write(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink, hooks={CP1_BEFORE_WRITE: _raise})
    with pytest.raises(Boom):
        led.submit(record())
    assert not led.ledger_path.exists() and receipt_files(led) == [] and sink.calls == []
    re = open_ledger(led.root, key, clock, sink)
    assert re.entries() == []
    assert re.submit(record()).status == STATUS_RECORDED and len(sink.calls) == 1


def test_checkpoint_2_mid_write_torn_line(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    good = led.submit(record(1))
    size_before = led.ledger_path.stat().st_size
    led._hooks[CP2_MID_WRITE] = _raise  # deterministic C2 injection point
    with pytest.raises(Boom):
        led.submit(record(2))
    raw = led.ledger_path.read_bytes()
    assert not raw.endswith(b"\n") and len(raw) > size_before  # torn: half a line on disk
    assert len(sink.calls) == 1  # record 2 never acknowledged
    assert len(receipt_files(led)) == 1
    re = open_ledger(led.root, key, clock, sink)
    assert [e.event_id for e in re.entries()] == ["evt-0001"]
    assert re.ledger_path.stat().st_size == size_before  # truncated to last complete line
    assert len(receipt_files(re)) == 1 and len(sink.calls) == 1
    assert re.submit(record(2)).status == STATUS_RECORDED
    assert re.submit(record(1)).receipt_bytes == good.receipt_bytes


def test_checkpoint_2_on_first_line_leaves_no_entry(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink, hooks={CP2_MID_WRITE: _raise})
    with pytest.raises(Boom):
        led.submit(record())
    assert led.ledger_path.exists() and not led.ledger_path.read_bytes().endswith(b"\n")
    re = open_ledger(led.root, key, clock, sink)
    assert re.entries() == [] and re.ledger_path.read_bytes() == b"" and sink.calls == []


def test_checkpoint_2_hook_runs_mid_line_without_changing_committed_bytes(tmp_path, key, clock, sink) -> None:
    observed: list[int] = []
    led_ref: list[Ledger] = []

    def observe() -> None:
        observed.append(led_ref[0].ledger_path.stat().st_size)

    led = open_ledger(tmp_path / "l", key, clock, sink, hooks={CP2_MID_WRITE: observe})
    led_ref.append(led)
    res = led.submit(record())
    full = led.ledger_path.read_bytes()
    assert len(observed) == 1 and 0 < observed[0] < len(full)  # hook saw a partial line
    assert full.endswith(b"\n") and len(ledger_lines(led)) == 1
    plain = open_ledger(tmp_path / "m", key, Clock(), Sink())
    assert plain.submit(record()).receipt_bytes == res.receipt_bytes  # same bytes with or without hook
    assert plain.ledger_path.read_bytes() == full


def test_all_five_checkpoints_fire_in_order(tmp_path, key, clock, sink) -> None:
    order: list[str] = []
    hooks = {
        name: (lambda n=name: order.append(n))
        for name in (CP1_BEFORE_WRITE, CP2_MID_WRITE, CP3_AFTER_WRITE_BEFORE_ACK,
                     CP4_AFTER_ACK_BEFORE_PERSIST, CP5_AFTER_PERSIST)
    }
    led = open_ledger(tmp_path / "l", key, clock, sink, hooks=hooks)
    led.submit(record())
    assert order == [CP1_BEFORE_WRITE, CP2_MID_WRITE, CP3_AFTER_WRITE_BEFORE_ACK,
                     CP4_AFTER_ACK_BEFORE_PERSIST, CP5_AFTER_PERSIST]
    order.clear()
    led.submit(record())  # duplicate: no checkpoint fires
    led.submit({**record(), "amount": "1"})  # conflict: no ledger checkpoint fires
    assert order == []


def test_checkpoint_3_after_write_before_ack(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink, hooks={CP3_AFTER_WRITE_BEFORE_ACK: _raise})
    with pytest.raises(Boom):
        led.submit(record())
    assert len(ledger_lines(led)) == 1 and receipt_files(led) == []
    assert sink.calls == []  # not acknowledged
    re = open_ledger(led.root, key, clock, sink)
    assert len(re.entries()) == 1 and len(ledger_lines(re)) == 1
    files = receipt_files(re)
    assert len(files) == 1  # exactly one entry and one receipt, not zero
    stored = re.receipt_bytes("evt-0001")
    assert files[0].read_bytes() == stored == base64.b64decode(ledger_lines(re)[0]["receipt_b64"])
    receipt = json.loads(stored)
    validate_receipt(receipt, key.public_key())
    assert verify_record(
        receipt["record"], base64.b64decode(receipt["signature_b64"]), key.public_key()
    ).ok
    clock.advance(days=1)
    again = re.submit(record())
    assert again.status == STATUS_DUPLICATE and again.receipt_bytes == stored
    assert sink.calls == []  # still never acknowledged; recovery does not acknowledge


def test_checkpoint_4_after_ack_before_persist(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink, hooks={CP4_AFTER_ACK_BEFORE_PERSIST: _raise})
    with pytest.raises(Boom):
        led.submit(record())
    assert len(sink.calls) == 1  # acknowledged exactly once
    assert len(ledger_lines(led)) == 1 and receipt_files(led) == []
    re = open_ledger(led.root, key, clock, sink)
    assert len(re.entries()) == 1
    files = receipt_files(re)
    assert len(files) == 1 and files[0].read_bytes() == sink.calls[0]
    assert re.submit(record()).receipt_bytes == sink.calls[0]
    assert len(sink.calls) == 1


def test_checkpoint_5_after_persist_is_stable(tmp_path, key, clock, sink) -> None:
    seen = {"n": 0}

    def count() -> None:
        seen["n"] += 1

    led = open_ledger(tmp_path / "l", key, clock, sink, hooks={CP5_AFTER_PERSIST: count})
    led.submit(record())
    assert seen["n"] == 1 and len(sink.calls) == 1
    before = snapshot(led.root)
    re = open_ledger(led.root, key, clock, sink)
    assert snapshot(re.root) == before and len(re.entries()) == 1 and len(sink.calls) == 1


def test_recovery_recreates_missing_receipt_file_only(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    res = led.submit(record())
    receipt_files(led)[0].unlink()
    re = open_ledger(led.root, key, clock, sink)
    assert receipt_files(re)[0].read_bytes() == res.receipt_bytes and len(sink.calls) == 1


def test_recovery_removes_leftover_tmp_file(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    (led.receipts_dir / (".tmp-" + "a" * 64)).write_bytes(b"partial")
    re = open_ledger(led.root, key, clock, sink)
    assert [p.name for p in receipt_files(re)] == [f"{re.entries()[0].receipt_id}.json"]


def test_recovery_is_idempotent(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    for i in range(5):
        led.submit(record(i))
    before = snapshot(led.root)
    for _ in range(3):
        led.recover()
    assert snapshot(led.root) == before and len(sink.calls) == 5
    assert [e.event_id for e in led.entries()] == [f"evt-{i:04d}" for i in range(5)]


# --- integrity: recover() raises and changes nothing ------------------------------
def _rewrite_line(led: Ledger, index: int, mutate) -> None:
    raw = [ln for ln in led.ledger_path.read_bytes().split(b"\n") if ln]
    obj = json.loads(raw[index])
    mutate(obj)
    raw[index] = canonical_bytes(obj)
    led.ledger_path.write_bytes(b"\n".join(raw) + b"\n")


def _set_receipt(obj: dict, mutate_receipt) -> None:
    receipt = json.loads(base64.b64decode(obj["receipt_b64"]))
    mutate_receipt(receipt)
    obj["receipt_b64"] = base64.b64encode(canonical_bytes(receipt)).decode()


def assert_raises_unchanged(root: Path, key, clock) -> None:
    before = snapshot(root)
    with pytest.raises(LedgerIntegrityError):
        open_ledger(root, key, clock, Sink())
    assert snapshot(root) == before, "recovery mutated the store on an integrity failure"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o.__setitem__("event_id", "evt-9999"),
        lambda o: o.__setitem__("submitted_sha256", "0" * 64),
        lambda o: o.__setitem__("record_sha256", "0" * 64),
        lambda o: o.__setitem__("receipt_id", "0" * 64),
        lambda o: o.__setitem__("extra", "x"),
        lambda o: o.__delitem__("record_sha256"),
        lambda o: o.__setitem__("receipt_b64", o["receipt_b64"].rstrip("=")),
        lambda o: o.__setitem__("receipt_b64", base64.b64encode(b"{}").decode()),
        lambda o: _set_receipt(o, lambda r: r["record"].__setitem__("amount", "1")),
        lambda o: _set_receipt(o, lambda r: r["record"].__setitem__("expires_at", "2030-01-01T00:00:00.000000Z")),
        lambda o: _set_receipt(o, lambda r: r.__setitem__("submitted_sha256", "0" * 64)),
        lambda o: _set_receipt(o, lambda r: r.__setitem__("signer_fingerprint", "0" * 64)),
        lambda o: _set_receipt(o, lambda r: r.__setitem__("signature_b64", base64.b64encode(bytes(64)).decode())),
    ],
)
def test_inconsistent_complete_line_raises_without_change(tmp_path, key, clock, sink, mutate) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    _rewrite_line(led, 0, mutate)
    assert_raises_unchanged(led.root, key, clock)


def test_submitted_digest_mismatch_with_recomputation_raises(tmp_path, key, clock, sink) -> None:
    # Outer and inner digests agree with each other but not with the record.
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())

    def mutate(o):
        _set_receipt(o, lambda r: r.__setitem__("submitted_sha256", "f" * 64))
        o["submitted_sha256"] = "f" * 64

    _rewrite_line(led, 0, mutate)
    assert_raises_unchanged(led.root, key, clock)


def test_line_signed_by_other_key_raises(tmp_path, clock, sink) -> None:
    k1, k2 = generate_private_key(), generate_private_key()
    led = Ledger(tmp_path / "l", k1, VALIDITY, sink, clock=clock)
    led.submit(record())
    before = snapshot(led.root)
    with pytest.raises(LedgerIntegrityError):
        Ledger(led.root, k2, VALIDITY, Sink(), clock=clock)
    assert snapshot(led.root) == before


def test_duplicate_event_lines_raise(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    line = led.ledger_path.read_bytes()
    led.ledger_path.write_bytes(line + line)
    assert_raises_unchanged(led.root, key, clock)


def test_non_canonical_line_raises(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    obj = ledger_lines(led)[0]
    led.ledger_path.write_bytes(json.dumps(obj, indent=1).encode() + b"\n")
    assert_raises_unchanged(led.root, key, clock)


def test_receipt_file_differing_from_ledger_raises(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    path = receipt_files(led)[0]
    path.write_bytes(path.read_bytes()[:-1] + b" ")
    assert_raises_unchanged(led.root, key, clock)
    path.write_bytes(b"{}")
    assert_raises_unchanged(led.root, key, clock)


def test_orphan_receipt_file_raises_and_is_not_deleted(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    orphan = led.receipts_dir / ("f" * 64 + ".json")
    orphan.write_bytes(b"{}")
    assert_raises_unchanged(led.root, key, clock)
    assert orphan.exists()
    stray = led.receipts_dir / "stray.txt"
    stray.write_bytes(b"x")
    orphan.unlink()
    assert_raises_unchanged(led.root, key, clock)
    assert stray.exists()


def test_corrupt_complete_line_before_torn_tail_raises_without_truncating(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record(1))
    _rewrite_line(led, 0, lambda o: o.__setitem__("event_id", "evt-9999"))
    with open(led.ledger_path, "ab") as fh:
        fh.write(b'{"event_id":"evt-0002","torn')  # torn tail after the corrupt line
    assert_raises_unchanged(led.root, key, clock)  # torn tail still present afterwards


def test_integrity_failure_does_not_recreate_missing_file(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record(1))
    led.submit(record(2))
    receipt_files(led)[0].unlink()  # would be re-created on a clean recovery...
    _rewrite_line(led, 1, lambda o: o.__setitem__("event_id", "evt-9999"))  # ...but line 2 is corrupt
    assert_raises_unchanged(led.root, key, clock)


def test_lone_surrogate_in_committed_line_raises_integrity_error_unchanged(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    raw = led.ledger_path.read_bytes()
    # Replace the event_id value with a JSON-escaped lone surrogate: valid JSON
    # text, but canonicalization of the parsed value must fail.
    tampered = raw.replace(b'"event_id":"evt-0001"', b'"event_id":"\\ud800"', 1)
    assert tampered != raw
    led.ledger_path.write_bytes(tampered)
    before = snapshot(led.root)
    with pytest.raises(LedgerIntegrityError) as info:
        open_ledger(led.root, key, clock, Sink())
    assert type(info.value) is LedgerIntegrityError
    assert snapshot(led.root) == before


@pytest.mark.parametrize(
    "payload",
    [
        b'{"event_id":"\\udfff","receipt_b64":"","receipt_id":"","record_sha256":"","submitted_sha256":""}',
        b'{"event_id":1,"receipt_b64":"","receipt_id":"","record_sha256":"","submitted_sha256":""}',
        b'["not","an","object"]',
        b'\xff\xfe',
        b'{"a":1,"a":2}',
        b'null',
    ],
)
def test_malformed_committed_lines_raise_integrity_error_unchanged(tmp_path, key, clock, sink, payload) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    with open(led.ledger_path, "ab") as fh:
        fh.write(payload + b"\n")
    before = snapshot(led.root)
    with pytest.raises(LedgerIntegrityError):
        open_ledger(led.root, key, clock, Sink())
    assert snapshot(led.root) == before


def test_receipt_b64_with_surrogate_bearing_receipt_raises_integrity_error(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    obj = ledger_lines(led)[0]
    bad_receipt = b'{"record":{"event_id":"\\ud800"}}'
    obj["receipt_b64"] = base64.b64encode(bad_receipt).decode()
    led.ledger_path.write_bytes(canonical_bytes(obj) + b"\n")
    before = snapshot(led.root)
    with pytest.raises(LedgerIntegrityError):
        open_ledger(led.root, key, clock, Sink())
    assert snapshot(led.root) == before


def test_single_byte_corruption_anywhere_in_committed_line(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    led.submit(record())
    original = led.ledger_path.read_bytes()
    for position in range(0, len(original) - 1, 7):  # every 7th byte, never the final newline
        for flip in (0x01, 0x20):
            mutated = bytearray(original)
            mutated[position] ^= flip
            if bytes(mutated) == original:
                continue
            led.ledger_path.write_bytes(bytes(mutated))
            before = snapshot(led.root)
            try:
                open_ledger(led.root, key, clock, Sink())
            except LedgerIntegrityError:
                pass
            else:
                # Only a mutation that produced a newline (torn tail) may open;
                # then the tampered event must be gone, never silently accepted.
                assert b"\n" in bytes(mutated)[:-1]
                continue
            assert snapshot(led.root) == before, position
    led.ledger_path.write_bytes(original)


# --- paths and key material -------------------------------------------------------
@pytest.mark.parametrize(
    "event_id",
    ["../../etc/passwd", "a/b/c", "evt\x00null", "x" * 300, "..", ".", "C:\\\\win", "\u20ac/\U0001f602"],
)
def test_event_ids_never_become_paths(tmp_path, key, clock, sink, event_id) -> None:
    root = tmp_path / "root"
    led = open_ledger(root / "l", key, clock, sink)
    before = set(tmp_path.rglob("*"))
    res = led.submit({**record(), "event_id": event_id})
    created = set(tmp_path.rglob("*")) - before
    assert created == {led.ledger_path, led.receipts_dir / f"{res.receipt_id}.json"}
    assert all(str(p).startswith(str(led.root)) for p in created)


def test_no_key_material_on_disk(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    for i in range(3):
        led.submit(record(i))
    led.submit({**record(1), "amount": "1"})  # a conflict line too
    raw_private = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    pem_private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pem_public_body = b"".join(public_key_pem(key.public_key()).split(b"\n")[1:-2])
    for path in led.root.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert raw_private not in data and pem_private not in data
            assert pem_public_body not in data
            # Base64-encoded receipts could hide bytes; check the decoded receipts too.
            if path.name == "ledger.jsonl":
                for ln in data.split(b"\n"):
                    if ln:
                        decoded = base64.b64decode(json.loads(ln)["receipt_b64"])
                        assert raw_private not in decoded and pem_private not in decoded


def test_every_stored_receipt_reverifies_after_recovery(tmp_path, key, clock, sink) -> None:
    led = open_ledger(tmp_path / "l", key, clock, sink)
    for i in range(10):
        clock.advance(seconds=1)
        led.submit(record(i, details={"i": i}))
    re = open_ledger(led.root, key, clock, sink)
    for entry in re.entries():
        receipt = json.loads(entry.receipt_bytes)
        validate_receipt(receipt, key.public_key())
        assert verify_record(
            receipt["record"], base64.b64decode(receipt["signature_b64"]), key.public_key()
        ).ok
        assert (re.receipts_dir / f"{entry.receipt_id}.json").read_bytes() == entry.receipt_bytes
