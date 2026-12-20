"""Independently retained journal-head anchor (M1 Task 7).

An altered newest journal line, which the accepted Task 3 journal cannot
detect without an independently retained head, is refused when the anchor is
present; a crash between the journal commit and the anchor update never makes
a legitimately committed journal unrecoverable; a missing, malformed or
disagreeing anchor fails closed and changes nothing.
"""

from __future__ import annotations

import ast
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from singulant_proof.metering.anchor import (
    AN1_AFTER_PENDING,
    AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT,
    AN3_AFTER_ANCHOR_COMMIT,
    ANCHOR_MALFORMED,
    ANCHOR_MISSING,
    JOURNAL_HEAD_MISMATCH,
    AnchoredCreditLedger,
    AnchorError,
    AnchorStore,
    journal_head_from_bytes,
    sha256_hex,
)
from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.credits import (
    CR1_BEFORE_WRITE,
    CR2_MID_WRITE,
    CR3_AFTER_WRITE,
    GENESIS_SHA256,
    STATUS_DUPLICATE,
    STATUS_RECORDED,
    STATUS_REFUSED,
    CreditIntegrityError,
    CreditLedger,
)

T0 = datetime(2026, 10, 1, 12, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def tick(self) -> None:
        self.now += timedelta(seconds=1)


class Boom(RuntimeError):
    pass


def _raise() -> None:
    raise Boom()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path):
    return AnchorStore.initialize(tmp_path / "anchors" / "credits.anchor")


def open_anchored(tmp_path, store, clock, hooks=None) -> AnchoredCreditLedger:
    return AnchoredCreditLedger(tmp_path / "journal", store, clock=clock, hooks=hooks)


def snapshot(*paths: Path) -> dict[str, bytes]:
    out = {}
    for root in paths:
        for p in sorted(root.rglob("*")) if root.is_dir() else [root]:
            if p.is_file():
                out[str(p)] = p.read_bytes()
    return out


def journal_lines(led: CreditLedger) -> list[bytes]:
    return led.journal_path.read_bytes().split(b"\n")[:-1]


def rewrite_newest(led: CreditLedger, old: bytes, new: bytes) -> bytes:
    """Replace bytes in the newest journal line, keeping prev_sha256 and all earlier lines."""
    lines = journal_lines(led)
    assert old in lines[-1]
    lines[-1] = lines[-1].replace(old, new)
    data = b"\n".join(lines) + b"\n"
    led.journal_path.write_bytes(data)
    return data


# --- anchor file -------------------------------------------------------------------


def test_initialize_writes_a_canonical_genesis_anchor_and_refuses_to_overwrite(tmp_path) -> None:
    path = tmp_path / "a" / "credits.anchor"
    store = AnchorStore.initialize(path)
    data = path.read_bytes()
    obj = json.loads(data)
    assert obj == {"version": 1, "head_sha256": GENESIS_SHA256, "entries": 0, "pending_sha256": None, "pending_entries": None}
    assert data == canonical_bytes(obj) + b"\n"
    assert store.load().head_sha256 == GENESIS_SHA256
    with pytest.raises(AnchorError) as exc:
        AnchorStore.initialize(path)
    assert exc.value.reason == ANCHOR_MALFORMED
    assert path.read_bytes() == data


def test_missing_anchor_refuses_to_open_and_creates_nothing(tmp_path, clock) -> None:
    CreditLedger(tmp_path / "journal", clock=clock).purchase("p1", "acct", "500")
    store = AnchorStore(tmp_path / "nowhere" / "credits.anchor")
    before = snapshot(tmp_path / "journal")
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == ANCHOR_MISSING
    assert not store.exists()
    assert snapshot(tmp_path / "journal") == before


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: {**o, "extra": 1},
        lambda o: {k: v for k, v in o.items() if k != "entries"},
        lambda o: {**o, "head_sha256": "zz" * 32},
        lambda o: {**o, "head_sha256": "AB" * 32, "entries": 1},  # uppercase hex
        lambda o: {**o, "entries": -1},
        lambda o: {**o, "entries": True},
        lambda o: {**o, "version": 2},
        lambda o: {**o, "pending_sha256": "ab" * 32},  # pending without pending_entries
        lambda o: {**o, "pending_sha256": "ab" * 32, "pending_entries": 5},  # not entries + 1
        lambda o: {**o, "pending_sha256": o["head_sha256"], "pending_entries": o["entries"] + 1},
        lambda o: {**o, "entries": 3},  # genesis head with entries
    ],
)
def test_malformed_anchor_is_refused(tmp_path, clock, store, mutate) -> None:
    obj = json.loads(store.path.read_bytes())
    store.path.write_bytes(canonical_bytes(mutate(obj)) + b"\n")
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == ANCHOR_MALFORMED


@pytest.mark.parametrize("payload", [b"", b"{", b"\xff\xfe", b'{"version": 1}', b'{"version":1,"head_sha256":"' + b"0" * 64 + b'","entries":0,"pending_sha256":null,"pending_entries":null}'])
def test_non_canonical_or_broken_anchor_bytes_are_refused(tmp_path, clock, store, payload) -> None:
    store.path.write_bytes(payload)  # the last payload lacks the trailing newline, so it is not canonical
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == ANCHOR_MALFORMED


def test_anchor_inside_the_journal_directory_is_rejected(tmp_path, clock) -> None:
    (tmp_path / "journal").mkdir()
    store = AnchorStore.initialize(tmp_path / "journal" / "credits.anchor")
    with pytest.raises(ValueError):
        open_anchored(tmp_path, store, clock)
    with pytest.raises(TypeError):
        AnchoredCreditLedger(tmp_path / "journal", "not a store")  # type: ignore[arg-type]


def test_journal_head_from_bytes_matches_the_task3_definition(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    assert journal_head_from_bytes(b"") == (GENESIS_SHA256, 0, False)
    led.purchase("p1", "acct", "100")
    led.debit("d1", "acct", "40")
    raw = led.journal_path.read_bytes()
    assert journal_head_from_bytes(raw) == (led.head_sha256, 2, False)
    assert journal_head_from_bytes(raw + b"torn") == (led.head_sha256, 2, True)


# --- normal operation --------------------------------------------------------------


def test_anchor_advances_with_every_committed_line_and_not_with_refusals(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    assert store.load().head_sha256 == GENESIS_SHA256 == led.head_sha256
    for i, (op, amount) in enumerate([("purchase", "1000"), ("debit", "250"), ("debit", "250")], start=1):
        res = getattr(led, op)(f"op{i}", "acct", amount)
        assert res.status == STATUS_RECORDED
        a = store.load()
        assert (a.head_sha256, a.entries, a.pending_sha256) == (led.head_sha256, i, None)
        assert a.head_sha256 == sha256_hex(journal_lines(led)[-1])
    before = store.path.read_bytes()
    assert led.debit("op9", "acct", "999999").status == STATUS_REFUSED  # insufficient credit: refusal logged, no line
    assert led.debit("op1", "acct", "1").status == STATUS_REFUSED  # op_id conflict
    assert led.debit("op2", "acct", "250").status == STATUS_DUPLICATE
    assert store.path.read_bytes() == before
    assert led.reconcile().ok and led.balance("acct") == 500


def test_reopen_consistent_journal_changes_nothing(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "100")
    before = snapshot(tmp_path / "journal", store.path)
    again = open_anchored(tmp_path, store, clock)
    assert snapshot(tmp_path / "journal", store.path) == before
    assert again.balance("acct") == 100 and again.anchor is store


def test_task3_checkpoint_hooks_still_fire_in_order_around_the_anchor_hooks(tmp_path, clock, store) -> None:
    order: list[str] = []
    names = (CR1_BEFORE_WRITE, AN1_AFTER_PENDING, CR2_MID_WRITE, AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT, AN3_AFTER_ANCHOR_COMMIT, CR3_AFTER_WRITE)
    led = open_anchored(tmp_path, store, clock, hooks={n: (lambda n=n: order.append(n)) for n in names})
    led.purchase("p1", "acct", "100")
    assert order == list(names)


def test_receipt_debits_work_through_the_anchored_ledger(tmp_path, clock) -> None:
    from singulant_proof.metering.ledger import Ledger
    from singulant_proof.metering.signing import generate_private_key

    key = generate_private_key()
    metering = Ledger(tmp_path / "metering", key, timedelta(days=30), lambda b: None, clock=clock)
    receipt = metering.submit({"event_id": "e1", "subject": "proof.verify", "amount": "70"}).receipt_bytes
    store = AnchorStore.initialize(tmp_path / "a" / "credits.anchor")
    led = AnchoredCreditLedger(tmp_path / "journal", store, metering_public_key=key.public_key(), clock=clock)
    led.purchase("p1", "acct", "100")
    assert led.debit_for_receipt("acct", receipt).status == STATUS_RECORDED
    assert led.debit_for_receipt("acct", receipt).status == STATUS_DUPLICATE
    assert store.load().head_sha256 == led.head_sha256 and store.load().entries == 2
    assert led.reconcile_with_metering(metering.entries()).ok


# --- the closed vulnerability ----------------------------------------------------------


def test_altered_newest_line_is_refused_with_anchor_but_accepted_by_the_unanchored_task3_open(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    led.debit("d1", "acct", "300")
    tampered = rewrite_newest(led, b'"amount":"300"', b'"amount":"200"')
    tampered = rewrite_newest(led, b'"balance_after":"700"', b'"balance_after":"800"')
    # The accepted Task 3 journal, opened without an independently retained head, replays this as valid:
    assert CreditLedger(tmp_path / "journal", clock=clock).balance("acct") == 800
    before = snapshot(tmp_path / "journal", store.path)
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH
    assert snapshot(tmp_path / "journal", store.path) == before
    assert led.journal_path.read_bytes() == tampered  # evidence left exactly as found


def test_newest_line_removed_is_refused(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    led.debit("d1", "acct", "300")
    led.journal_path.write_bytes(b"\n".join(journal_lines(led)[:-1]) + b"\n")
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH
    assert len(journal_lines(led)) == 1


def test_line_appended_without_the_anchor_is_refused(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    CreditLedger(tmp_path / "journal", clock=clock).debit("sneaky", "acct", "1")  # valid chain, no anchor
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH


def test_journal_replaced_by_another_valid_journal_is_refused(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    other = CreditLedger(tmp_path / "other", clock=clock)
    other.purchase("p1", "acct", "5000")
    led.journal_path.write_bytes(other.journal_path.read_bytes())
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH


def test_altered_anchor_head_is_refused(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    obj = json.loads(store.path.read_bytes())
    obj["head_sha256"] = sha256_hex(b"somebody else's head")
    store.path.write_bytes(canonical_bytes(obj) + b"\n")
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH


def test_entries_count_disagreement_is_refused_even_when_head_matches(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    obj = json.loads(store.path.read_bytes())
    obj["entries"] = 2
    store.path.write_bytes(canonical_bytes(obj) + b"\n")
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH


def test_the_accepted_expected_head_check_also_runs(tmp_path, clock, store, monkeypatch) -> None:
    """The decided head is handed to Task 3's own expected_head check (defense in depth)."""
    seen = {}
    original = CreditLedger.__init__

    def spy(self, path, **kwargs):
        seen["expected_head"] = kwargs.get("expected_head")
        original(self, path, **kwargs)

    monkeypatch.setattr(CreditLedger, "__init__", spy)
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1")
    open_anchored(tmp_path, store, clock)
    assert seen["expected_head"] == led.head_sha256


# --- crash windows (exception-injected here; real SIGKILL in test_task7_crashes.py) -------------


def test_crash_after_pending_before_journal_write_recovers_and_clears_pending(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock, hooks={AN1_AFTER_PENDING: _raise})
    with pytest.raises(Boom):
        led.purchase("p1", "acct", "1000")  # raises after the pending mark, before any journal byte
    # Nothing in the journal, pending recorded in the anchor.
    assert not led.journal_path.exists() or led.journal_path.read_bytes() == b""
    a = store.load()
    assert a.pending_sha256 is not None and a.head_sha256 == GENESIS_SHA256
    reopened = open_anchored(tmp_path, store, clock)
    assert reopened.entries() == []
    a = store.load()
    assert (a.head_sha256, a.entries, a.pending_sha256) == (GENESIS_SHA256, 0, None)
    assert reopened.purchase("p1", "acct", "1000").status == STATUS_RECORDED
    assert store.load().head_sha256 == reopened.head_sha256


def test_crash_mid_write_leaves_torn_tail_and_pending_both_cleaned(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    led._hooks[CR2_MID_WRITE] = _raise
    with pytest.raises(Boom):
        led.debit("d1", "acct", "10")
    raw = led.journal_path.read_bytes()
    assert not raw.endswith(b"\n")  # torn
    assert store.load().pending_sha256 is not None
    reopened = open_anchored(tmp_path, store, clock)
    assert len(reopened.entries()) == 1 and reopened.balance("acct") == 1000
    assert reopened.journal_path.read_bytes() == raw[: raw.rfind(b"\n") + 1]
    a = store.load()
    assert (a.head_sha256, a.entries, a.pending_sha256) == (reopened.head_sha256, 1, None)
    assert reopened.debit("d1", "acct", "10").status == STATUS_RECORDED


def test_crash_after_journal_commit_before_anchor_commit_is_recoverable_and_finalized(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    led._hooks[AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT] = _raise
    with pytest.raises(Boom):
        led.debit("d1", "acct", "10")
    raw = led.journal_path.read_bytes()
    assert raw.count(b"\n") == 2  # the debit line is durable
    a = store.load()
    assert a.entries == 1 and a.pending_sha256 == sha256_hex(journal_lines(led)[-1])
    reopened = open_anchored(tmp_path, store, clock)
    assert len(reopened.entries()) == 2 and reopened.balance("acct") == 990
    assert reopened.journal_path.read_bytes() == raw  # journal untouched
    a = store.load()
    assert (a.head_sha256, a.entries, a.pending_sha256) == (reopened.head_sha256, 2, None)
    assert reopened.debit("d1", "acct", "10").status == STATUS_DUPLICATE  # no second debit
    assert reopened.balance("acct") == 990


def test_crash_window_cannot_be_used_to_smuggle_a_different_newest_line(tmp_path, clock, store) -> None:
    """Pending set, line committed, anchor not advanced; then the newest line is altered. Refused."""
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    led._hooks[AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT] = _raise
    with pytest.raises(Boom):
        led.debit("d1", "acct", "10")
    rewrite_newest(led, b'"amount":"10"', b'"amount":"20"')
    rewrite_newest(led, b'"balance_after":"990"', b'"balance_after":"980"')
    before = snapshot(tmp_path / "journal", store.path)
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH
    assert snapshot(tmp_path / "journal", store.path) == before


def test_pending_hash_matching_but_line_count_wrong_is_refused_by_the_anchor_before_task3_runs(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    led._hooks[AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT] = _raise
    with pytest.raises(Boom):
        led.debit("d1", "acct", "10")
    pending_line = journal_lines(led)[-1]
    # Duplicate the committed line and add a torn tail: head == pending but three lines, not two. The
    # anchor decision must refuse before Task 3 recovery runs, so the torn tail is still there afterwards.
    forged = led.journal_path.read_bytes() + pending_line + b"\n" + b'{"torn'
    led.journal_path.write_bytes(forged)
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH
    assert led.journal_path.read_bytes() == forged


def test_entries_count_disagreement_with_torn_tail_is_refused_before_any_truncation(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    led.purchase("p1", "acct", "1000")
    obj = json.loads(store.path.read_bytes())
    obj["entries"] = 2
    store.path.write_bytes(canonical_bytes(obj) + b"\n")
    torn = led.journal_path.read_bytes() + b'{"torn'
    led.journal_path.write_bytes(torn)
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH
    assert led.journal_path.read_bytes() == torn  # the torn tail was not truncated: nothing changed


def test_crash_after_anchor_commit_is_consistent(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock, hooks={AN3_AFTER_ANCHOR_COMMIT: _raise})
    with pytest.raises(Boom):
        led.purchase("p1", "acct", "1000")
    reopened = open_anchored(tmp_path, store, clock)
    assert reopened.balance("acct") == 1000
    assert reopened.purchase("p1", "acct", "1000").status == STATUS_DUPLICATE


def test_anchor_file_write_is_atomic_and_leaves_no_debris(tmp_path, clock, store) -> None:
    led = open_anchored(tmp_path, store, clock)
    for i in range(5):
        led.purchase(f"p{i}", "acct", "1")
    assert sorted(p.name for p in store.path.parent.iterdir()) == ["credits.anchor"]


# --- hygiene -----------------------------------------------------------------------------


def test_anchor_module_imports_no_network_modules() -> None:
    import singulant_proof.metering.anchor as mod

    tree = ast.parse(Path(mod.__file__).read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    assert not names & {"socket", "http", "urllib", "ssl", "requests", "httpx", "subprocess"}


def test_reason_codes_are_new_and_distinct() -> None:
    from singulant_proof.metering import credits, ledger, refusal

    new = {ANCHOR_MISSING, ANCHOR_MALFORMED, JOURNAL_HEAD_MISMATCH}
    assert len(new) == 3
    existing = {
        credits.INSUFFICIENT_CREDIT, credits.OP_ID_CONFLICT, credits.UNKNOWN_DEBIT,
        credits.REFUND_ACCOUNT_MISMATCH, credits.REFUND_EXCEEDS_DEBIT, ledger.EVENT_ID_CONFLICT,
        refusal.AMOUNT_ALTERED, refusal.SUBJECT_ALTERED, refusal.RECORD_REPLAYED,
        refusal.RECORD_EXPIRED, refusal.RECORD_NOT_YET_VALID, refusal.RECORD_UNKNOWN,
    }
    assert not new & existing


@pytest.mark.parametrize(
    "payload",
    [b"[" * 10_000 + b"0" + b"]" * 10_000, b"{" * 5_000, b'{"version":' + b"[" * 200 + b"]" * 200 + b"}\n",
     b"[" * 2_000 + b"0" + b"]" * 2_000],  # 4,001 bytes: within the size bound, beyond the recursion limit
    ids=["10000-nested-arrays", "5000-open-braces", "nested-inside-object", "2000-nested-within-size-bound"],
)
def test_hostile_nesting_in_the_anchor_file_is_a_structured_refusal(tmp_path, clock, store, payload) -> None:
    store.path.write_bytes(payload)
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == ANCHOR_MALFORMED


def test_symlinked_anchor_file_is_refused(tmp_path, clock, store) -> None:
    outside = tmp_path / "outside.anchor"
    outside.write_bytes(store.path.read_bytes())
    store.path.unlink()
    store.path.symlink_to(outside)
    with pytest.raises(AnchorError) as exc:
        open_anchored(tmp_path, store, clock)
    assert exc.value.reason == ANCHOR_MALFORMED
