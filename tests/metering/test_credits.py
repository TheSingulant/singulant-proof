"""Synthetic USD credit accounting (M1 Task 3).

Exact integer-cent arithmetic, the no-negative and refund policy, idempotent
op_ids, once-per-receipt usage debits, crash checkpoints, read-only
validation before recovery, and reconciliation against the metering ledger.
"""

from __future__ import annotations

import ast
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.credits import (
    CR1_BEFORE_WRITE,
    CR2_MID_WRITE,
    CR3_AFTER_WRITE,
    GENESIS_SHA256,
    INSUFFICIENT_CREDIT,
    KIND_DEBIT,
    KIND_PURCHASE,
    KIND_REFUND,
    KIND_USAGE_DEBIT,
    METERING_PREFIX,
    OP_ID_CONFLICT,
    REFUND_ACCOUNT_MISMATCH,
    REFUND_EXCEEDS_DEBIT,
    STATUS_DUPLICATE,
    STATUS_RECORDED,
    STATUS_REFUSED,
    UNKNOWN_DEBIT,
    CreditIntegrityError,
    CreditLedger,
    CreditValidationError,
    parse_cents,
)
from singulant_proof.metering.ledger import Ledger
from singulant_proof.metering.signing import generate_private_key

SRC = Path(__file__).resolve().parents[2] / "src" / "singulant_proof" / "metering" / "credits.py"
T0 = datetime(2026, 10, 20, 8, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        self.now += timedelta(milliseconds=1)
        return self.now


class Boom(RuntimeError):
    pass


def _raise() -> None:
    raise Boom()


@pytest.fixture
def key():
    return generate_private_key()


@pytest.fixture
def credits(tmp_path, key):
    return CreditLedger(tmp_path / "c", metering_public_key=key.public_key(), clock=Clock())


@pytest.fixture
def metering(tmp_path, key):
    return Ledger(tmp_path / "m", key, timedelta(days=30), lambda b: None, clock=Clock())


def lines(c: CreditLedger) -> list[bytes]:
    data = c.journal_path.read_bytes() if c.journal_path.exists() else b""
    return [ln for ln in data.split(b"\n") if ln]


def snapshot(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def reopen(c: CreditLedger, key, **kw) -> CreditLedger:
    return CreditLedger(c.root, metering_public_key=key.public_key(), clock=Clock(), **kw)


# --- amounts and validation ------------------------------------------------------
@pytest.mark.parametrize("value", ["1", "99", "100", "123456789", "9" * 40])
def test_parse_cents_accepts_positive_canonical(value: str) -> None:
    assert parse_cents(value) == int(value)


@pytest.mark.parametrize(
    "value",
    ["0", "-1", "-0", "01", "+1", "1.0", "1e2", " 1", "1\n", "", "١", "１", 1, 1.0, None, True, b"1"],
)
def test_parse_cents_rejects(value) -> None:
    with pytest.raises(CreditValidationError):
        parse_cents(value)


def test_malformed_requests_raise_and_write_nothing(credits) -> None:
    bad_calls = [
        lambda: credits.purchase("p", "a", "0"),
        lambda: credits.purchase("p", "a", "1.50"),
        lambda: credits.purchase("p", "a", 150),  # type: ignore[arg-type]
        lambda: credits.purchase("", "a", "1"),
        lambda: credits.purchase("p", "", "1"),
        lambda: credits.purchase("p", "\ud800", "1"),
        lambda: credits.purchase("x" * 513, "a", "1"),
        lambda: credits.purchase(METERING_PREFIX + "evt", "a", "1"),
        lambda: credits.debit(METERING_PREFIX + "evt", "a", "1"),
        lambda: credits.refund("r", "a", "1", ""),
        lambda: credits.debit_for_receipt("a", "not bytes"),  # type: ignore[arg-type]
    ]
    for call in bad_calls:
        with pytest.raises(CreditValidationError):
            call()
    assert not credits.journal_path.exists() and not credits.refusals_path.exists()


def test_huge_amounts_are_exact(credits) -> None:
    big = "9" * 60
    credits.purchase("p1", "a", big)
    credits.purchase("p2", "a", "1")
    assert credits.balance("a") == 10**60
    credits.debit("d1", "a", big)
    assert credits.balance("a") == 1
    assert credits.reconcile().residual == 0


def test_no_float_or_decimal_in_source() -> None:
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            assert not isinstance(node.value, float), node.value
        if isinstance(node, ast.Name):
            assert node.id not in ("float", "Decimal"), node.id
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
            assert not any(n.split(".")[0] in ("decimal", "fractions", "socket", "http", "urllib", "requests", "httpx")
                           for n in names), names


# --- basic operations and policy -------------------------------------------------
def test_purchase_debit_refund_balances(credits) -> None:
    r = credits.purchase("p1", "acct", "1000")
    assert r.status == STATUS_RECORDED and r.balance == 1000
    assert credits.debit("d1", "acct", "400").balance == 600
    assert credits.refund("r1", "acct", "150", "d1").balance == 750
    assert credits.balance("acct") == 750 and credits.balance("other") == 0
    kinds = [json.loads(ln)["kind"] for ln in lines(credits)]
    assert kinds == [KIND_PURCHASE, KIND_DEBIT, KIND_REFUND]


def test_debit_to_exactly_zero_allowed_one_cent_more_refused(credits) -> None:
    credits.purchase("p1", "a", "500")
    assert credits.debit("d1", "a", "501").reason == INSUFFICIENT_CREDIT
    assert credits.debit("d1", "a", "500").status == STATUS_RECORDED
    assert credits.balance("a") == 0
    assert credits.debit("d2", "a", "1").reason == INSUFFICIENT_CREDIT


def test_debit_on_empty_account_refused(credits) -> None:
    r = credits.debit("d1", "nobody", "1")
    assert r.status == STATUS_REFUSED and r.reason == INSUFFICIENT_CREDIT and r.balance == 0
    assert not credits.journal_path.exists()


def test_refused_op_id_stays_free_for_later_success(credits) -> None:
    assert credits.debit("d1", "a", "100").reason == INSUFFICIENT_CREDIT
    credits.purchase("p1", "a", "100")
    assert credits.debit("d1", "a", "100").status == STATUS_RECORDED


def test_refund_policy(credits) -> None:
    credits.purchase("p1", "a", "1000")
    credits.purchase("p2", "b", "1000")
    credits.debit("d1", "a", "300")
    assert credits.refund("r0", "a", "1", "missing").reason == UNKNOWN_DEBIT
    assert credits.refund("r0", "a", "1", "p1").reason == UNKNOWN_DEBIT  # cannot refund a purchase
    assert credits.refund("r0", "b", "1", "d1").reason == REFUND_ACCOUNT_MISMATCH
    assert credits.refund("r0", "a", "301", "d1").reason == REFUND_EXCEEDS_DEBIT
    assert credits.refund("r1", "a", "200", "d1").status == STATUS_RECORDED
    assert credits.refund("r2", "a", "101", "d1").reason == REFUND_EXCEEDS_DEBIT
    assert credits.refund("r2", "a", "100", "d1").status == STATUS_RECORDED
    assert credits.refund("r3", "a", "1", "d1").reason == REFUND_EXCEEDS_DEBIT
    assert credits.refund("r3", "a", "1", "r1").reason == UNKNOWN_DEBIT  # cannot refund a refund
    assert credits.balance("a") == 1000


def test_refusals_are_logged_and_change_nothing(credits) -> None:
    credits.purchase("p1", "a", "10")
    before = credits.journal_path.read_bytes()
    for call in (
        lambda: credits.debit("d1", "a", "11"),
        lambda: credits.refund("r1", "a", "1", "zz"),
        lambda: credits.purchase("p1", "a", "11"),
    ):
        assert call().status == STATUS_REFUSED
    assert credits.journal_path.read_bytes() == before and credits.balance("a") == 10
    logged = [json.loads(ln) for ln in credits.refusals_path.read_bytes().split(b"\n") if ln]
    assert [x["reason"] for x in logged] == [INSUFFICIENT_CREDIT, UNKNOWN_DEBIT, OP_ID_CONFLICT]


# --- idempotency ------------------------------------------------------------------
def test_duplicate_returns_stored_line_bytes_and_applies_once(credits) -> None:
    first = credits.purchase("p1", "a", "500")
    for _ in range(200):
        again = credits.purchase("p1", "a", "500")
        assert again.status == STATUS_DUPLICATE and again.entry_bytes == first.entry_bytes
    assert credits.balance("a") == 500 and len(lines(credits)) == 1


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.purchase("x", "a", "501"),
        lambda c: c.purchase("x", "b", "500"),
        lambda c: c.debit("x", "a", "500"),
        lambda c: c.refund("x", "a", "1", "d"),
    ],
)
def test_op_id_reuse_with_different_request_conflicts(credits, call) -> None:
    credits.purchase("x", "a", "500")
    credits.purchase("seed", "a", "1000")
    credits.debit("d", "a", "10")
    r = call(credits)
    assert r.status == STATUS_REFUSED and r.reason == OP_ID_CONFLICT
    assert credits.balance("a") == 1490


def test_duplicates_survive_reopen(credits, key) -> None:
    first = credits.purchase("p1", "a", "500")
    re = reopen(credits, key)
    again = re.purchase("p1", "a", "500")
    assert again.status == STATUS_DUPLICATE and again.entry_bytes == first.entry_bytes
    assert re.balance("a") == 500


# --- metering integration -----------------------------------------------------------
def test_receipt_debit_applies_once_per_event(credits, metering) -> None:
    credits.purchase("p1", "acct", "1000")
    res = metering.submit({"event_id": "evt-1", "subject": "proof.verify", "amount": "250"})
    first = credits.debit_for_receipt("acct", res.receipt_bytes)
    assert first.status == STATUS_RECORDED and credits.balance("acct") == 750
    for _ in range(100):
        again = credits.debit_for_receipt("acct", metering.submit(
            {"event_id": "evt-1", "subject": "proof.verify", "amount": "250"}).receipt_bytes)
        assert again.status == STATUS_DUPLICATE and again.entry_bytes == first.entry_bytes
    assert credits.balance("acct") == 750
    entry = credits.entry(METERING_PREFIX + "evt-1")
    assert entry.kind == KIND_USAGE_DEBIT and entry.receipt_id == res.receipt_id and entry.event_id == "evt-1"


def test_same_receipt_on_other_account_conflicts(credits, metering) -> None:
    credits.purchase("p1", "a", "1000")
    credits.purchase("p2", "b", "1000")
    res = metering.submit({"event_id": "evt-1", "subject": "s", "amount": "10"})
    credits.debit_for_receipt("a", res.receipt_bytes)
    r = credits.debit_for_receipt("b", res.receipt_bytes)
    assert r.reason == OP_ID_CONFLICT and credits.balance("b") == 1000


def test_receipt_debit_insufficient_then_succeeds(credits, metering) -> None:
    res = metering.submit({"event_id": "evt-1", "subject": "s", "amount": "10"})
    assert credits.debit_for_receipt("a", res.receipt_bytes).reason == INSUFFICIENT_CREDIT
    credits.purchase("p1", "a", "10")
    assert credits.debit_for_receipt("a", res.receipt_bytes).status == STATUS_RECORDED
    assert credits.balance("a") == 0


def test_refund_of_usage_debit(credits, metering) -> None:
    credits.purchase("p1", "a", "100")
    res = metering.submit({"event_id": "evt-1", "subject": "s", "amount": "40"})
    credits.debit_for_receipt("a", res.receipt_bytes)
    assert credits.refund("r1", "a", "40", METERING_PREFIX + "evt-1").status == STATUS_RECORDED
    assert credits.refund("r2", "a", "1", METERING_PREFIX + "evt-1").reason == REFUND_EXCEEDS_DEBIT
    assert credits.balance("a") == 100


def test_invalid_receipts_rejected(credits, metering, key) -> None:
    credits.purchase("p1", "a", "1000")
    res = metering.submit({"event_id": "evt-1", "subject": "s", "amount": "10"})
    good = res.receipt_bytes
    obj = json.loads(good)
    tampered = dict(obj)
    tampered["record"] = {**obj["record"], "amount": "1"}
    other_key = generate_private_key()
    foreign = Ledger(metering.root.parent / "m2", other_key, timedelta(days=30), lambda b: None)
    for bad in (
        good + b" ",
        json.dumps(obj, indent=1).encode(),
        canonical_bytes(tampered),
        b"{}",
        b"\xff",
        foreign.submit({"event_id": "evt-9", "subject": "s", "amount": "10"}).receipt_bytes,
    ):
        with pytest.raises(CreditValidationError):
            credits.debit_for_receipt("a", bad)
    assert credits.balance("a") == 1000


@pytest.mark.parametrize("amount", ["0", "-5"])
def test_non_positive_metered_amounts_rejected(credits, metering, amount) -> None:
    credits.purchase("p1", "a", "1000")
    res = metering.submit({"event_id": f"evt-{amount}", "subject": "s", "amount": amount})
    with pytest.raises(CreditValidationError):
        credits.debit_for_receipt("a", res.receipt_bytes)


def test_receipt_debit_requires_metering_key(tmp_path, metering) -> None:
    c = CreditLedger(tmp_path / "nokey")
    res = metering.submit({"event_id": "evt-1", "subject": "s", "amount": "1"})
    with pytest.raises(CreditValidationError):
        c.debit_for_receipt("a", res.receipt_bytes)
    with pytest.raises(TypeError):
        CreditLedger(tmp_path / "bad", metering_public_key=b"key")  # type: ignore[arg-type]


def test_reconcile_with_metering_reports_unbilled_and_mismatches(credits, metering, key, tmp_path) -> None:
    credits.purchase("p1", "a", "1000")
    r1 = metering.submit({"event_id": "evt-1", "subject": "s", "amount": "10"})
    metering.submit({"event_id": "evt-2", "subject": "s", "amount": "20"})  # interrupted before debit
    credits.debit_for_receipt("a", r1.receipt_bytes)
    rec = credits.reconcile_with_metering(metering.entries())
    assert rec.ok and rec.matched == 1 and rec.unbilled_event_ids == ("evt-2",)
    # Against a different metering ledger with the same key, the debit has no match.
    other = Ledger(tmp_path / "m-other", key, timedelta(days=30), lambda b: None)
    other.submit({"event_id": "evt-1", "subject": "s", "amount": "10"})  # different receipt_id
    bad = credits.reconcile_with_metering(other.entries())
    assert not bad.ok and "receipt_id" in bad.mismatches[0]
    assert not credits.reconcile_with_metering([]).ok


def test_interrupted_between_metering_and_debit_completes_once(credits, metering, key) -> None:
    credits.purchase("p1", "a", "1000")
    res = metering.submit({"event_id": "evt-1", "subject": "s", "amount": "75"})
    # process dies here, before the debit; on restart both ledgers reopen
    m2 = Ledger(metering.root, key, timedelta(days=30), lambda b: None)
    c2 = reopen(credits, key)
    assert c2.reconcile_with_metering(m2.entries()).unbilled_event_ids == ("evt-1",)
    for entry in m2.entries():
        if entry.event_id in c2.reconcile_with_metering(m2.entries()).unbilled_event_ids:
            assert c2.debit_for_receipt("a", entry.receipt_bytes).status == STATUS_RECORDED
    assert c2.debit_for_receipt("a", res.receipt_bytes).status == STATUS_DUPLICATE
    assert c2.balance("a") == 925
    final = c2.reconcile_with_metering(m2.entries())
    assert final.ok and final.unbilled_event_ids == () and final.matched == 1


# --- crash checkpoints ----------------------------------------------------------------
def test_cr1_before_write(tmp_path, key) -> None:
    c = CreditLedger(tmp_path / "c", hooks={CR1_BEFORE_WRITE: _raise})
    with pytest.raises(Boom):
        c.purchase("p1", "a", "100")
    assert not c.journal_path.exists()
    re = reopen(c, key)
    assert re.balance("a") == 0 and re.purchase("p1", "a", "100").status == STATUS_RECORDED


def test_cr2_mid_write_torn_line_truncated(tmp_path, key) -> None:
    c = CreditLedger(tmp_path / "c")
    c.purchase("p0", "a", "50")
    size = c.journal_path.stat().st_size
    c._hooks[CR2_MID_WRITE] = _raise
    with pytest.raises(Boom):
        c.purchase("p1", "a", "100")
    assert c.journal_path.stat().st_size > size and not c.journal_path.read_bytes().endswith(b"\n")
    re = reopen(c, key)
    assert re.journal_path.stat().st_size == size and re.balance("a") == 50
    assert re.purchase("p1", "a", "100").status == STATUS_RECORDED and re.balance("a") == 150


def test_cr3_after_write_retry_is_duplicate(tmp_path, key) -> None:
    c = CreditLedger(tmp_path / "c", hooks={CR3_AFTER_WRITE: _raise})
    with pytest.raises(Boom):
        c.purchase("p1", "a", "100")
    re = reopen(c, key)
    assert re.balance("a") == 100
    assert re.purchase("p1", "a", "100").status == STATUS_DUPLICATE and re.balance("a") == 100


def test_cr_hooks_fire_in_order_and_not_on_duplicate(tmp_path) -> None:
    order: list[str] = []
    hooks = {n: (lambda n=n: order.append(n)) for n in (CR1_BEFORE_WRITE, CR2_MID_WRITE, CR3_AFTER_WRITE)}
    c = CreditLedger(tmp_path / "c", hooks=hooks)
    c.purchase("p1", "a", "1")
    assert order == [CR1_BEFORE_WRITE, CR2_MID_WRITE, CR3_AFTER_WRITE]
    order.clear()
    c.purchase("p1", "a", "1")
    c.debit("d1", "a", "5")
    assert order == []


def test_recover_idempotent(credits, key) -> None:
    for i in range(10):
        credits.purchase(f"p{i}", "a", str(i + 1))
    before = snapshot(credits.root)
    for _ in range(3):
        credits.recover()
    assert snapshot(credits.root) == before and credits.balance("a") == 55


# --- journal integrity -------------------------------------------------------------------
def _rewrite(c: CreditLedger, index: int, mutate) -> None:
    raw = lines(c)
    obj = json.loads(raw[index])
    mutate(obj)
    raw[index] = canonical_bytes(obj)
    c.journal_path.write_bytes(b"\n".join(raw) + b"\n")


def _assert_refuses_unchanged(c: CreditLedger, key) -> None:
    before = snapshot(c.root)
    with pytest.raises(CreditIntegrityError):
        reopen(c, key)
    assert snapshot(c.root) == before


def _assert_refuses_unchanged_anchored(c: CreditLedger, key, head: str) -> None:
    before = snapshot(c.root)
    with pytest.raises(CreditIntegrityError):
        reopen(c, key, expected_head=head)
    assert snapshot(c.root) == before


def _populate(c: CreditLedger) -> None:
    c.purchase("p1", "a", "1000")
    c.debit("d1", "a", "300")
    c.refund("r1", "a", "100", "d1")
    c.purchase("p2", "b", "50")


@pytest.mark.parametrize(
    ("index", "mutate"),
    [
        (0, lambda o: o.__setitem__("amount", "2000")),  # balance_after no longer replays
        (1, lambda o: o.__setitem__("balance_after", "701")),
        (1, lambda o: o.__setitem__("seq", 5)),
        (2, lambda o: o.__setitem__("prev_sha256", "0" * 64)),
        (1, lambda o: (o.__setitem__("amount", "2000"), o.__setitem__("balance_after", "-1000"))),
        (2, lambda o: o.__setitem__("refers_to", "p1")),  # refund of a purchase
        (2, lambda o: (o.__setitem__("amount", "301"), o.__setitem__("balance_after", "1001"))),
        (0, lambda o: o.__setitem__("kind", "gift")),
        (0, lambda o: o.__setitem__("amount", "0")),
        (0, lambda o: o.__setitem__("amount", 1000)),
        (0, lambda o: o.__setitem__("seq", True)),
        (0, lambda o: o.__setitem__("extra", 1)),
        (0, lambda o: o.__delitem__("recorded_at")),
        (0, lambda o: o.__setitem__("event_id", "evt")),
        (0, lambda o: o.__setitem__("op_id", METERING_PREFIX + "p1")),
        (3, lambda o: o.__setitem__("op_id", "p1")),
        (1, lambda o: o.__setitem__("prev_sha256", o["prev_sha256"].upper())),
    ],
)
def test_inconsistent_journal_raises_without_change(credits, key, index, mutate) -> None:
    _populate(credits)
    _rewrite(credits, index, mutate)
    _assert_refuses_unchanged(credits, key)


def test_reordered_lines_raise(credits, key) -> None:
    _populate(credits)
    raw = lines(credits)
    raw[0], raw[1] = raw[1], raw[0]
    credits.journal_path.write_bytes(b"\n".join(raw) + b"\n")
    _assert_refuses_unchanged(credits, key)


def test_deleted_middle_line_raises(credits, key) -> None:
    _populate(credits)
    raw = lines(credits)
    del raw[1]
    credits.journal_path.write_bytes(b"\n".join(raw) + b"\n")
    _assert_refuses_unchanged(credits, key)


def test_non_canonical_line_raises(credits, key) -> None:
    _populate(credits)
    raw = lines(credits)
    raw[0] = json.dumps(json.loads(raw[0]), indent=1).replace("\n", " ").encode()
    credits.journal_path.write_bytes(b"\n".join(raw) + b"\n")
    _assert_refuses_unchanged(credits, key)


def test_corrupt_line_before_torn_tail_raises_and_keeps_tail(credits, key) -> None:
    _populate(credits)
    _rewrite(credits, 1, lambda o: o.__setitem__("balance_after", "1"))
    with open(credits.journal_path, "ab") as fh:
        fh.write(b'{"seq":5,"torn')
    _assert_refuses_unchanged(credits, key)


@pytest.mark.parametrize("payload", [b"null", b"[]", b"\xff\xfe", b'{"a":1,"a":2}', b'{"seq":"\\ud800"}'])
def test_malformed_lines_raise(credits, key, payload) -> None:
    _populate(credits)
    with open(credits.journal_path, "ab") as fh:
        fh.write(payload + b"\n")
    _assert_refuses_unchanged(credits, key)


def test_lone_surrogate_in_journal_raises_unchanged(credits, key) -> None:
    _populate(credits)
    raw = credits.journal_path.read_bytes()
    tampered = raw.replace(b'"account":"b"', b'"account":"\\ud800"', 1)
    assert tampered != raw
    credits.journal_path.write_bytes(tampered)
    _assert_refuses_unchanged(credits, key)


def test_single_byte_corruption_sweep_unanchored_covers_all_but_head(credits, key) -> None:
    """Without an anchor, every byte of every line except the newest is protected."""
    _populate(credits)
    original = credits.journal_path.read_bytes()
    head_start = original.rstrip(b"\n").rfind(b"\n") + 1
    for position in range(0, head_start - 1):
        mutated = bytearray(original)
        mutated[position] ^= 0x01
        credits.journal_path.write_bytes(bytes(mutated))
        before = snapshot(credits.root)
        with pytest.raises(CreditIntegrityError):
            reopen(credits, key)
        assert snapshot(credits.root) == before, position
    credits.journal_path.write_bytes(original)
    assert reopen(credits, key).balance("a") == 800


def test_single_byte_corruption_sweep_anchored_covers_every_byte(credits, key) -> None:
    """With the head anchored, every byte of every line, the newest included, is protected."""
    _populate(credits)
    head = credits.head_sha256
    original = credits.journal_path.read_bytes()
    for position in range(0, len(original) - 1):
        mutated = bytearray(original)
        mutated[position] ^= 0x01
        credits.journal_path.write_bytes(bytes(mutated))
        before = snapshot(credits.root)
        with pytest.raises(CreditIntegrityError):
            reopen(credits, key, expected_head=head)
        assert snapshot(credits.root) == before, position
    credits.journal_path.write_bytes(original)
    assert reopen(credits, key, expected_head=head).balance("a") == 800


def test_head_tampering_detected_only_with_anchor(credits, key) -> None:
    _populate(credits)
    head = credits.head_sha256
    _rewrite(credits, 3, lambda o: o.__setitem__("account", "c"))  # replays cleanly on its own
    assert reopen(credits, key).balance("c") == 50  # undetectable without an anchor
    _rewrite(credits, 3, lambda o: o.__setitem__("account", "b"))
    assert reopen(credits, key, expected_head=head).balance("b") == 50  # restored: anchor matches
    _rewrite(credits, 3, lambda o: o.__setitem__("account", "c"))
    _assert_refuses_unchanged_anchored(credits, key, head)


def test_anchor_detects_truncation_and_appends(credits, key) -> None:
    _populate(credits)
    head = credits.head_sha256
    raw = credits.journal_path.read_bytes()
    credits.journal_path.write_bytes(raw[: raw.rstrip(b"\n").rfind(b"\n") + 1])  # drop newest line
    _assert_refuses_unchanged_anchored(credits, key, head)
    credits.journal_path.write_bytes(raw)
    c2 = reopen(credits, key)
    c2.purchase("p9", "z", "1")  # an extra line beyond the anchor
    _assert_refuses_unchanged_anchored(credits, key, head)


def test_anchor_matches_on_clean_reopen_and_after_torn_tail(credits, key) -> None:
    _populate(credits)
    head = credits.head_sha256
    with open(credits.journal_path, "ab") as fh:
        fh.write(b'{"seq":5,"to')  # torn tail: not part of the anchored chain
    re = reopen(credits, key, expected_head=head)
    assert re.head_sha256 == head and re.balance("a") == 800
    assert re.journal_path.read_bytes().endswith(b"\n")


def test_expected_head_must_be_hex(tmp_path) -> None:
    for bad in ("", "0" * 63, "G" * 64, "A" * 64, 5):
        with pytest.raises(ValueError):
            CreditLedger(tmp_path / "x", expected_head=bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["2026-10-20T08:00:00Z", "2026-02-30T00:00:00.000000Z", "nope", "2026-10-20T08:00:00.000000+00:00"])
def test_recorded_at_validated(credits, key, value) -> None:
    _populate(credits)
    _rewrite(credits, 0, lambda o: o.__setitem__("recorded_at", value))
    _assert_refuses_unchanged(credits, key)


def test_reconcile_detects_disk_tampering_after_open(credits) -> None:
    _populate(credits)
    assert credits.reconcile().residual == 0
    _rewrite(credits, 3, lambda o: o.__setitem__("account", "c"))  # still a valid journal on its own
    with pytest.raises(CreditIntegrityError):
        credits.reconcile()


def test_genesis_and_chain(credits) -> None:
    _populate(credits)
    import hashlib

    raw = lines(credits)
    assert json.loads(raw[0])["prev_sha256"] == GENESIS_SHA256
    for prev, cur in zip(raw, raw[1:]):
        assert json.loads(cur)["prev_sha256"] == hashlib.sha256(prev).hexdigest()
    assert credits.head_sha256 == hashlib.sha256(raw[-1]).hexdigest()


# --- reconciliation ------------------------------------------------------------------------
def test_reconcile_report_exact(credits) -> None:
    _populate(credits)
    rep = credits.reconcile()
    assert rep.ok and rep.residual == 0
    assert (rep.total_purchased, rep.total_debited, rep.total_usage_debited, rep.total_refunded) == (1050, 300, 0, 100)
    assert rep.sum_of_balances == 850 and rep.balances == {"a": 800, "b": 50}
    assert rep.counts == {KIND_PURCHASE: 2, KIND_DEBIT: 1, KIND_USAGE_DEBIT: 0, KIND_REFUND: 1}
    d = rep.as_dict()
    assert d["residual_cents"] == "0" and all(isinstance(v, str) for k, v in d.items() if k.endswith("_cents"))


# --- paths -----------------------------------------------------------------------------------
@pytest.mark.parametrize("ident", ["../../x", "a/b", "nul\x00", "..", "€/\U0001f602", "x" * 512])
def test_ids_never_become_paths(tmp_path, ident) -> None:
    c = CreditLedger(tmp_path / "root" / "c")
    before = set(tmp_path.rglob("*"))
    c.purchase(ident, ident, "1")
    c.debit("d-" + ident[:500], ident, "2")  # refused -> refusal log
    created = set(tmp_path.rglob("*")) - before
    assert created == {c.journal_path, c.refusals_path}


def test_metering_sources_pass_isolation_scan_without_exemption() -> None:
    """tests/test_isolation.py skips any file containing "zero"; metering code must pass without that."""
    tokens = ("ai4", "telegram", "authorize", "consume", "handoff", "v07", " r3", "r3.")
    hits = [
        f"{path.name}:{token}"
        for path in sorted(SRC.parent.glob("*.py"))
        for token in tokens
        if token in path.read_text(encoding="utf-8").lower()
    ]
    assert hits == []


# --- derived op_id length (review correction) ------------------------------------------
_EVENT_LIMIT = 512 - len(METERING_PREFIX)  # 503: longest event_id whose derived op_id fits


def _receipt_for(metering: Ledger, event_id: str, amount: str = "10") -> bytes:
    res = metering.submit({"event_id": event_id, "subject": "s", "amount": amount})
    assert res.status == STATUS_RECORDED
    return res.receipt_bytes


def test_generated_op_id_exactly_512_is_accepted_and_recoverable(credits, metering, key) -> None:
    credits.purchase("buy", "account", "500")
    receipt = _receipt_for(metering, "E" * _EVENT_LIMIT)
    res = credits.debit_for_receipt("account", receipt)
    assert res.status == STATUS_RECORDED and len(res.op_id) == 512 and credits.balance("account") == 490
    re = reopen(credits, key)
    assert re.balance("account") == 490 and re.entry(res.op_id) is not None
    assert re.debit_for_receipt("account", receipt).status == STATUS_DUPLICATE
    assert re.reconcile().residual == 0


def test_generated_op_id_513_is_rejected_with_no_mutation(credits, metering, key) -> None:
    credits.purchase("buy", "account", "500")
    before = snapshot(credits.root)
    receipt = _receipt_for(metering, "E" * (_EVENT_LIMIT + 1))  # a valid, signed Task 2 receipt
    with pytest.raises(CreditValidationError) as info:
        credits.debit_for_receipt("account", receipt)
    assert info.value.path == "receipt.record.event_id" and "513" in str(info.value)
    assert snapshot(credits.root) == before  # journal untouched, no refusal logged
    assert credits.balance("account") == 500
    assert reopen(credits, key).balance("account") == 500


def test_reviewer_reproduction_510_char_event_id(credits, metering, key) -> None:
    credits.purchase("buy", "account", "500")
    receipt = _receipt_for(metering, "E" * 510)
    before = snapshot(credits.root)
    with pytest.raises(CreditValidationError):
        credits.debit_for_receipt("account", receipt)
    assert snapshot(credits.root) == before and credits.balance("account") == 500
    assert reopen(credits, key).balance("account") == 500  # the defect raised CreditIntegrityError here


@pytest.mark.parametrize("length", [1, 100, 502, 503])
def test_event_id_lengths_up_to_limit_recover(credits, metering, key, length) -> None:
    credits.purchase("buy", "account", "1000")
    credits.debit_for_receipt("account", _receipt_for(metering, "x" * length))
    assert reopen(credits, key).balance("account") == 990


@pytest.mark.parametrize("length", [504, 505, 512, 600, 2000])
def test_event_id_lengths_over_limit_rejected(credits, metering, key, length) -> None:
    credits.purchase("buy", "account", "1000")
    with pytest.raises(CreditValidationError):
        credits.debit_for_receipt("account", _receipt_for(metering, "x" * length))
    assert credits.balance("account") == 1000 and reopen(credits, key).balance("account") == 1000


def test_manual_op_ids_at_boundary(credits, key) -> None:
    assert credits.purchase("p" * 512, "a", "1").status == STATUS_RECORDED
    with pytest.raises(CreditValidationError):
        credits.purchase("p" * 513, "a", "1")
    with pytest.raises(CreditValidationError):
        credits.refund("r", "a", "1", "d" * 513)
    assert reopen(credits, key).balance("a") == 1


def test_every_accepted_operation_is_recoverable(credits, metering, key) -> None:
    """Write and recovery share one id rule: whatever commits must reopen."""
    credits.purchase("buy", "a", "100000")
    accepted = []
    for length in (1, 7, 64, 255, 256, 400, 503):
        accepted.append(credits.debit_for_receipt("a", _receipt_for(metering, "e" * length, "1")))
        accepted.append(credits.purchase("m" * length, "a", "1"))
    assert all(r.status == STATUS_RECORDED for r in accepted)
    re = reopen(credits, key)
    assert len(re.entries()) == len(accepted) + 1
    for r in accepted:
        assert re.entry(r.op_id) is not None and re.entry(r.op_id).line_bytes == r.entry_bytes
    assert re.reconcile().residual == 0
