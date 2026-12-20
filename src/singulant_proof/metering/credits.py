"""Synthetic USD credit accounting (Milestone 1, Task 3).

An offline, append-only, hash-chained journal of USD credit movements in
exact integer cents. No floats, no ``Decimal`` rounding, no payment rail, no
network, no wallet, no chain. Every amount crosses the API as a Task 1
canonical money string (``is_money_string``) and is held internally as a
Python ``int``.

Operations (``kind`` on the journal line):

==============  ===============================================  ============
kind            effect on the account balance                    who calls it
==============  ===============================================  ============
purchase        ``+ amount``                                     ``purchase``
debit           ``- amount``                                     ``debit``
usage_debit     ``- amount`` for one accepted metering receipt   ``debit_for_receipt``
refund          ``+ amount`` against an earlier debit            ``refund``
==============  ===============================================  ============

Synthetic accounting policy (enforced on every new operation and re-checked
on every replay of the journal):

1. Every operation amount is a positive integer number of cents (>= 1).
2. A balance is never negative: a ``debit`` or ``usage_debit`` larger than
   the current balance is refused with ``INSUFFICIENT_CREDIT``.
3. A ``refund`` names an earlier ``debit`` or ``usage_debit`` on the same
   account (``refers_to``) and the total refunded against it never exceeds
   its amount; otherwise ``UNKNOWN_DEBIT``, ``REFUND_ACCOUNT_MISMATCH`` or
   ``REFUND_EXCEEDS_DEBIT``.
4. ``op_id`` is the idempotency key. The same ``op_id`` with the same
   request returns the stored line byte-for-byte (``DUPLICATE``); with a
   different request it is refused with ``OP_ID_CONFLICT``. A refused
   operation writes nothing to the journal, so its ``op_id`` stays free and
   a later retry (for example after a purchase) can succeed.
5. A metering receipt is debited at most once: ``debit_for_receipt`` uses
   ``op_id = "metering:" + event_id``; that prefix is reserved and refused
   for every other operation. The derived id is subject to the same 512
   character limit as every other id, checked before any write, so a Task 2
   ``event_id`` longer than 503 characters cannot be debited (the receipt is
   still valid; the credit request is refused with ``CreditValidationError``
   and nothing is written or logged). The receipt is fully re-validated against the
   metering public key before any effect.

Refusals are appended to ``credit_refusals.jsonl`` for audit; they never
change balances.

Storage, under one caller-supplied directory: ``credits.jsonl`` (one
canonical JSON line per accepted operation, each carrying ``seq``,
``prev_sha256`` = SHA-256 of the previous line's bytes, and the resulting
``balance_after``) and ``credit_refusals.jsonl``. Raw ``op_id`` and account
values never appear in a path.

Head anchoring: the hash chain proves every line except the newest, because
only a line's successor commits to its hash. The newest line is proven by
the head hash (``head_sha256``, also in every reconciliation report). A
caller that records the head externally passes it back as ``expected_head``
when reopening, and ``recover()`` then refuses a journal whose head differs.
Without an anchor, tampering with the newest line's non-arithmetic fields
(``op_id``, ``account``, ``recorded_at``) is not detectable offline; every
field that affects balances is still checked by replay.

Crash checkpoints for the journal write (hook names below): CR1 before
write, CR2 mid-write (first half of the line written and flushed, before
the rest and before fsync), CR3 after the fsynced line. A line is committed
only when its fsync returns. ``recover()`` runs on open, validates the whole
journal read-only first (chain, sequence, canonical form, field rules,
policy replay, stored ``balance_after``), and only then truncates a torn
trailing line; anything else inconsistent raises
:class:`CreditIntegrityError` and changes nothing.

What this establishes: arithmetic over the synthetic journal is exact and
reproducible, and each accepted operation or metering receipt affects
balances exactly once. It does not move money, does not prove any purchase
was paid for, and does not prove any metered service was delivered.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.receipt import (
    ReceiptValidationError,
    receipt_bytes,
    validate_receipt,
)
from singulant_proof.metering.record import RecordValidationError, is_money_string

# --- reason codes (Task 3 accounting refusals) -------------------------------
INSUFFICIENT_CREDIT = "INSUFFICIENT_CREDIT"
OP_ID_CONFLICT = "OP_ID_CONFLICT"
UNKNOWN_DEBIT = "UNKNOWN_DEBIT"
REFUND_ACCOUNT_MISMATCH = "REFUND_ACCOUNT_MISMATCH"
REFUND_EXCEEDS_DEBIT = "REFUND_EXCEEDS_DEBIT"

STATUS_RECORDED = "RECORDED"
STATUS_DUPLICATE = "DUPLICATE"
STATUS_REFUSED = "REFUSED"

KIND_PURCHASE = "purchase"
KIND_DEBIT = "debit"
KIND_USAGE_DEBIT = "usage_debit"
KIND_REFUND = "refund"
_KINDS = (KIND_PURCHASE, KIND_DEBIT, KIND_USAGE_DEBIT, KIND_REFUND)
_DEBIT_KINDS = (KIND_DEBIT, KIND_USAGE_DEBIT)

JOURNAL_FILE = "credits.jsonl"
REFUSALS_FILE = "credit_refusals.jsonl"
METERING_PREFIX = "metering:"
GENESIS_SHA256 = "0" * 64

_RECORDED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
_MAX_ID_LEN = 512
_SAFE_SEQ_MAX = 2**53 - 1
_HEX = frozenset("0123456789abcdef")
_LINE_FIELDS = frozenset(
    {
        "seq", "op_id", "kind", "account", "amount", "refers_to", "event_id",
        "receipt_id", "balance_after", "recorded_at", "prev_sha256",
    }
)

CR1_BEFORE_WRITE = "CR1_before_write"
CR2_MID_WRITE = "CR2_mid_write"
CR3_AFTER_WRITE = "CR3_after_write"

Clock = Callable[[], datetime]


class CreditValidationError(ValueError):
    """A credit request is malformed; nothing was written or logged."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}")


class CreditIntegrityError(RuntimeError):
    """The credit journal is inconsistent; nothing was changed."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc(moment: datetime) -> str:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("clock must return an aware datetime")
    u = moment.astimezone(timezone.utc)
    return u.strftime("%Y-%m-%dT%H:%M:%S") + f".{u.microsecond:06d}Z"


def parse_cents(value: Any, path: str = "amount") -> int:
    """Canonical money string to ``int`` cents, requiring a positive amount."""
    if not is_money_string(value):
        raise CreditValidationError(path, "must be a canonical USD-cents string")
    cents = int(value)
    if cents <= 0:
        raise CreditValidationError(path, "must be a positive number of cents")
    return cents


def _check_id(value: Any, path: str) -> str:
    if not isinstance(value, str) or value == "":
        raise CreditValidationError(path, "must be a non-empty string")
    if len(value) > _MAX_ID_LEN:
        raise CreditValidationError(path, f"longer than {_MAX_ID_LEN} characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CreditValidationError(path, "not valid Unicode") from exc
    return value


@dataclass(frozen=True)
class CreditEntry:
    """One committed journal line, decoded."""

    seq: int
    op_id: str
    kind: str
    account: str
    amount: int
    refers_to: str | None
    event_id: str | None
    receipt_id: str | None
    balance_after: int
    recorded_at: str
    prev_sha256: str
    line_bytes: bytes = field(repr=False)

    def request_key(self) -> tuple[Any, ...]:
        return (self.kind, self.account, self.amount, self.refers_to, self.event_id, self.receipt_id)


@dataclass(frozen=True)
class CreditResult:
    status: str
    op_id: str
    reason: str | None = None
    entry_bytes: bytes | None = None  # the committed line (without newline)
    balance: int | None = None  # balance of the account after the operation

    @property
    def ok(self) -> bool:
        return self.status != STATUS_REFUSED


@dataclass(frozen=True)
class ReconciliationReport:
    entries: int
    head_sha256: str
    total_purchased: int
    total_debited: int
    total_usage_debited: int
    total_refunded: int
    sum_of_balances: int
    residual: int  # purchased - debited - usage_debited + refunded - sum_of_balances
    balances: dict[str, int]
    counts: dict[str, int]

    @property
    def ok(self) -> bool:
        return self.residual == 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "entries": self.entries,
            "head_sha256": self.head_sha256,
            "total_purchased_cents": str(self.total_purchased),
            "total_debited_cents": str(self.total_debited),
            "total_usage_debited_cents": str(self.total_usage_debited),
            "total_refunded_cents": str(self.total_refunded),
            "sum_of_balances_cents": str(self.sum_of_balances),
            "residual_cents": str(self.residual),
            "counts": dict(self.counts),
            "accounts": len(self.balances),
        }


@dataclass(frozen=True)
class MeteringReconciliation:
    matched: int
    unbilled_event_ids: tuple[str, ...]  # recorded in metering, not yet debited
    mismatches: tuple[str, ...]  # debits that do not match a metering receipt

    @property
    def ok(self) -> bool:
        return not self.mismatches


class _State:
    """Balances and refund headroom derived by replaying entries."""

    def __init__(self) -> None:
        self.balances: dict[str, int] = {}
        self.by_op: dict[str, CreditEntry] = {}
        self.refunded: dict[str, int] = {}  # debit op_id -> total refunded
        self.order: list[CreditEntry] = []

    def check(self, kind: str, account: str, amount: int, refers_to: str | None) -> str | None:
        """Policy check for a new operation; returns a refusal code or None."""
        balance = self.balances.get(account, 0)
        if kind in _DEBIT_KINDS and amount > balance:
            return INSUFFICIENT_CREDIT
        if kind == KIND_REFUND:
            target = self.by_op.get(refers_to or "")
            if target is None or target.kind not in _DEBIT_KINDS:
                return UNKNOWN_DEBIT
            if target.account != account:
                return REFUND_ACCOUNT_MISMATCH
            if self.refunded.get(target.op_id, 0) + amount > target.amount:
                return REFUND_EXCEEDS_DEBIT
        return None

    def after(self, kind: str, account: str, amount: int) -> int:
        balance = self.balances.get(account, 0)
        return balance + amount if kind in (KIND_PURCHASE, KIND_REFUND) else balance - amount

    def apply(self, entry: CreditEntry) -> None:
        self.balances[entry.account] = entry.balance_after
        self.by_op[entry.op_id] = entry
        if entry.kind == KIND_REFUND and entry.refers_to is not None:
            self.refunded[entry.refers_to] = self.refunded.get(entry.refers_to, 0) + entry.amount
        self.order.append(entry)


class CreditLedger:
    """Single-writer, append-only synthetic credit ledger."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        metering_public_key: Ed25519PublicKey | None = None,
        clock: Clock | None = None,
        hooks: dict[str, Callable[[], None]] | None = None,
        expected_head: str | None = None,
    ) -> None:
        if expected_head is not None and (
            not isinstance(expected_head, str) or len(expected_head) != 64
            or any(c not in _HEX for c in expected_head)
        ):
            raise ValueError("expected_head must be 64 lowercase hex characters")
        self._expected_head = expected_head
        if metering_public_key is not None and not isinstance(metering_public_key, Ed25519PublicKey):
            raise TypeError("metering_public_key must be an Ed25519PublicKey")
        self._root = Path(path)
        self._metering_key = metering_public_key
        self._clock: Clock = clock or (lambda: datetime.now(timezone.utc))
        self._hooks = dict(hooks or {})
        self._state = _State()
        self._head = GENESIS_SHA256
        self._root.mkdir(parents=True, exist_ok=True)
        self.recover()

    # --- paths ---------------------------------------------------------------
    @property
    def root(self) -> Path:
        return self._root

    @property
    def journal_path(self) -> Path:
        return self._root / JOURNAL_FILE

    @property
    def refusals_path(self) -> Path:
        return self._root / REFUSALS_FILE

    def _checkpoint(self, name: str) -> None:
        hook = self._hooks.get(name)
        if hook is not None:
            hook()

    # --- operations ----------------------------------------------------------
    def purchase(self, op_id: str, account: str, amount: str) -> CreditResult:
        """Add synthetic credit to ``account``."""
        return self._submit(self._manual_op_id(op_id), KIND_PURCHASE, account, amount)

    def debit(self, op_id: str, account: str, amount: str) -> CreditResult:
        """Remove credit from ``account`` without a metering receipt."""
        return self._submit(self._manual_op_id(op_id), KIND_DEBIT, account, amount)

    def refund(self, op_id: str, account: str, amount: str, refers_to: str) -> CreditResult:
        """Return credit to ``account`` against an earlier debit ``refers_to``."""
        _check_id(refers_to, "refers_to")
        return self._submit(self._manual_op_id(op_id), KIND_REFUND, account, amount, refers_to=refers_to)

    def debit_for_receipt(self, account: str, receipt: bytes) -> CreditResult:
        """Debit ``account`` once for one accepted Task 2 metering receipt.

        The receipt bytes must be canonical, must pass ``validate_receipt``
        against the metering public key given at construction, and must carry
        a positive amount. The debit is keyed by the receipt's event, so the
        same receipt, or any later receipt for the same event, has effect at
        most once.
        """
        if self._metering_key is None:
            raise CreditValidationError("receipt", "no metering public key configured")
        if not isinstance(receipt, (bytes, bytearray)):
            raise CreditValidationError("receipt", "must be bytes")
        data = bytes(receipt)
        try:
            obj = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
            if receipt_bytes(obj) != data:
                raise CreditValidationError("receipt", "receipt bytes are not canonical")
            validate_receipt(obj, self._metering_key)
        except CreditValidationError:
            raise
        except (ReceiptValidationError, RecordValidationError, CanonicalizationError,
                UnicodeError, ValueError, TypeError) as exc:
            raise CreditValidationError("receipt", f"invalid receipt: {exc}") from exc
        record = obj["record"]
        event_id = record["event_id"]
        derived = METERING_PREFIX + event_id
        if len(derived) > _MAX_ID_LEN:
            raise CreditValidationError(
                "receipt.record.event_id",
                f"derived credit op_id {METERING_PREFIX!r} + event_id is {len(derived)} characters; "
                f"the limit is {_MAX_ID_LEN}, so the event_id may be at most "
                f"{_MAX_ID_LEN - len(METERING_PREFIX)} characters",
            )
        return self._submit(
            derived,
            KIND_USAGE_DEBIT,
            account,
            record["amount"],
            event_id=event_id,
            receipt_id=obj["receipt_id"],
        )

    # --- queries -------------------------------------------------------------
    def balance(self, account: str) -> int:
        return self._state.balances.get(account, 0)

    def balances(self) -> dict[str, int]:
        return dict(self._state.balances)

    def entries(self) -> list[CreditEntry]:
        return list(self._state.order)

    def entry(self, op_id: str) -> CreditEntry | None:
        return self._state.by_op.get(op_id)

    @property
    def head_sha256(self) -> str:
        return self._head

    def reconcile(self) -> ReconciliationReport:
        """Re-read the journal from disk, re-validate it, and reconcile exactly.

        Raises :class:`CreditIntegrityError` if the on-disk journal does not
        validate or disagrees with the in-memory state. Otherwise returns a
        report whose ``residual`` is zero by construction of the checks; it is
        computed independently from per-kind sums so a defect would show.
        """
        state, head, _torn = self._load_journal()
        if head != self._head or [e.line_bytes for e in state.order] != [e.line_bytes for e in self._state.order]:
            raise CreditIntegrityError("on-disk journal differs from in-memory state")
        totals = {k: 0 for k in _KINDS}
        counts = {k: 0 for k in _KINDS}
        for e in state.order:
            totals[e.kind] += e.amount
            counts[e.kind] += 1
        balances = dict(state.balances)
        if balances != self._state.balances:
            raise CreditIntegrityError("replayed balances differ from in-memory balances")
        if any(v < 0 for v in balances.values()):
            raise CreditIntegrityError("negative balance after replay")
        for debit_op, refunded in state.refunded.items():
            if refunded > state.by_op[debit_op].amount:
                raise CreditIntegrityError(f"refunds exceed debit {debit_op!r}")
        sum_bal = sum(balances.values())
        residual = (
            totals[KIND_PURCHASE] - totals[KIND_DEBIT] - totals[KIND_USAGE_DEBIT]
            + totals[KIND_REFUND] - sum_bal
        )
        return ReconciliationReport(
            entries=len(state.order),
            head_sha256=head,
            total_purchased=totals[KIND_PURCHASE],
            total_debited=totals[KIND_DEBIT],
            total_usage_debited=totals[KIND_USAGE_DEBIT],
            total_refunded=totals[KIND_REFUND],
            sum_of_balances=sum_bal,
            residual=residual,
            balances=balances,
            counts=counts,
        )

    def reconcile_with_metering(self, metering_entries: Iterable[Any]) -> MeteringReconciliation:
        """Cross-check usage debits against Task 2 ledger entries (read-only).

        ``metering_entries`` is ``Ledger.entries()`` from the accepted metering
        ledger. Every ``usage_debit`` must match a metering entry by
        ``event_id`` with the same ``receipt_id`` and the receipt's amount.
        Metering entries with no debit yet are reported as unbilled (for
        example, an interruption between recording usage and debiting it);
        they are not a mismatch.
        """
        by_event: dict[str, Any] = {}
        for m in metering_entries:
            by_event[m.event_id] = m
        mismatches: list[str] = []
        debited: set[str] = set()
        for e in self._state.order:
            if e.kind != KIND_USAGE_DEBIT:
                continue
            assert e.event_id is not None
            debited.add(e.event_id)
            m = by_event.get(e.event_id)
            if m is None:
                mismatches.append(f"{e.op_id}: no metering entry for event")
                continue
            if m.receipt_id != e.receipt_id:
                mismatches.append(f"{e.op_id}: receipt_id differs from metering ledger")
                continue
            amount = json.loads(m.receipt_bytes)["record"]["amount"]
            if int(amount) != e.amount:
                mismatches.append(f"{e.op_id}: amount differs from metering receipt")
        unbilled = tuple(ev for ev in by_event if ev not in debited)
        return MeteringReconciliation(
            matched=len(debited) - len(mismatches),
            unbilled_event_ids=unbilled,
            mismatches=tuple(mismatches),
        )

    # --- recovery ------------------------------------------------------------
    def recover(self) -> None:
        """Validate the journal read-only; then truncate a torn tail, if any.

        With ``expected_head`` set at construction, the validated head must
        equal it (checked before any mutation). The anchor is used once, on the
        first successful recovery; the ledger then tracks its own head.
        """
        state, head, torn_from = self._load_journal()
        if self._expected_head is not None and head != self._expected_head:
            raise CreditIntegrityError(
                "journal head does not match expected_head: the newest line was "
                "altered, removed, or lines were appended; nothing changed"
            )
        self._expected_head = None
        if torn_from is not None:
            with open(self.journal_path, "r+b") as fh:
                fh.truncate(torn_from)
                fh.flush()
                os.fsync(fh.fileno())
            self._fsync_dir(self._root)
        self._state = state
        self._head = head

    # --- internals -----------------------------------------------------------
    def _manual_op_id(self, op_id: str) -> str:
        _check_id(op_id, "op_id")
        if op_id.startswith(METERING_PREFIX):
            raise CreditValidationError("op_id", f"prefix {METERING_PREFIX!r} is reserved for receipts")
        return op_id

    def _submit(
        self,
        op_id: str,
        kind: str,
        account: str,
        amount: str,
        *,
        refers_to: str | None = None,
        event_id: str | None = None,
        receipt_id: str | None = None,
    ) -> CreditResult:
        # Every operation, manual or receipt-derived, passes through here. The
        # derived id is validated with the same rule recovery applies, so an
        # accepted operation can never be one recovery refuses to replay.
        _check_id(op_id, "op_id")
        _check_id(account, "account")
        cents = parse_cents(amount)
        request = (kind, account, cents, refers_to, event_id, receipt_id)

        existing = self._state.by_op.get(op_id)
        if existing is not None:
            if existing.request_key() == request:
                return CreditResult(
                    STATUS_DUPLICATE, op_id, entry_bytes=existing.line_bytes,
                    balance=self._state.balances.get(account, 0),
                )
            self._log_refusal(op_id, kind, account, cents, OP_ID_CONFLICT)
            return CreditResult(STATUS_REFUSED, op_id, reason=OP_ID_CONFLICT,
                                balance=self._state.balances.get(account, 0))

        reason = self._state.check(kind, account, cents, refers_to)
        if reason is not None:
            self._log_refusal(op_id, kind, account, cents, reason)
            return CreditResult(STATUS_REFUSED, op_id, reason=reason,
                                balance=self._state.balances.get(account, 0))

        balance_after = self._state.after(kind, account, cents)
        line_obj = {
            "seq": len(self._state.order) + 1,
            "op_id": op_id,
            "kind": kind,
            "account": account,
            "amount": str(cents),
            "refers_to": refers_to,
            "event_id": event_id,
            "receipt_id": receipt_id,
            "balance_after": str(balance_after),
            "recorded_at": _utc(self._clock()),
            "prev_sha256": self._head,
        }
        line = canonical_bytes(line_obj)
        entry = _entry_from(line_obj, line)
        self._checkpoint(CR1_BEFORE_WRITE)
        self._append(self.journal_path, line + b"\n", mid_write=CR2_MID_WRITE)
        self._state.apply(entry)
        self._head = _sha256(line)
        self._checkpoint(CR3_AFTER_WRITE)
        return CreditResult(STATUS_RECORDED, op_id, entry_bytes=line, balance=balance_after)

    def _load_journal(self) -> tuple[_State, str, int | None]:
        """Read and fully validate the journal. No writes. Returns torn offset."""
        data = self.journal_path.read_bytes() if self.journal_path.exists() else b""
        complete_len = data.rfind(b"\n") + 1
        torn_from = complete_len if complete_len != len(data) else None
        state = _State()
        head = GENESIS_SHA256
        lines = data[:complete_len].split(b"\n")[:-1] if complete_len else []
        for number, raw in enumerate(lines, start=1):
            try:
                entry = self._decode(number, raw)
            except CreditIntegrityError:
                raise
            except (CanonicalizationError, CreditValidationError, UnicodeError,
                    ValueError, TypeError, KeyError) as exc:
                raise CreditIntegrityError(
                    f"journal line {number}: malformed: {type(exc).__name__}: {exc}"
                ) from exc
            where = f"journal line {number}"
            if entry.seq != number:
                raise CreditIntegrityError(f"{where}: seq {entry.seq} out of order")
            if entry.prev_sha256 != head:
                raise CreditIntegrityError(f"{where}: hash chain broken")
            if entry.op_id in state.by_op:
                raise CreditIntegrityError(f"{where}: op_id recorded twice")
            reason = state.check(entry.kind, entry.account, entry.amount, entry.refers_to)
            if reason is not None:
                raise CreditIntegrityError(f"{where}: violates policy ({reason})")
            if state.after(entry.kind, entry.account, entry.amount) != entry.balance_after:
                raise CreditIntegrityError(f"{where}: balance_after does not replay")
            state.apply(entry)
            head = _sha256(raw)
        return state, head, torn_from

    def _decode(self, number: int, raw: bytes) -> CreditEntry:
        where = f"journal line {number}"
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)
        if not isinstance(obj, dict) or set(obj) != _LINE_FIELDS:
            raise CreditIntegrityError(f"{where}: unexpected field set")
        if canonical_bytes(obj) != raw:
            raise CreditIntegrityError(f"{where}: not in canonical form")
        seq = obj["seq"]
        if isinstance(seq, bool) or not isinstance(seq, int) or not 1 <= seq <= _SAFE_SEQ_MAX:
            raise CreditIntegrityError(f"{where}: bad seq")
        if obj["kind"] not in _KINDS:
            raise CreditIntegrityError(f"{where}: unknown kind")
        for name in ("op_id", "account", "recorded_at", "prev_sha256"):
            if not isinstance(obj[name], str):
                raise CreditIntegrityError(f"{where}: {name} must be a string")
        if _RECORDED_AT.fullmatch(obj["recorded_at"]) is None:
            raise CreditIntegrityError(f"{where}: recorded_at is not RFC 3339 UTC with microseconds")
        try:
            datetime.strptime(obj["recorded_at"], "%Y-%m-%dT%H:%M:%S.%fZ")
        except ValueError as exc:
            raise CreditIntegrityError(f"{where}: recorded_at is not a valid date") from exc
        _check_id(obj["op_id"], "op_id")
        _check_id(obj["account"], "account")
        parse_cents(obj["amount"])
        if not is_money_string(obj["balance_after"]) or int(obj["balance_after"]) < 0:
            raise CreditIntegrityError(f"{where}: balance_after must be a non-negative money string")
        if len(obj["prev_sha256"]) != 64 or any(c not in _HEX for c in obj["prev_sha256"]):
            raise CreditIntegrityError(f"{where}: prev_sha256 must be 64 lowercase hex")
        kind = obj["kind"]
        usage = kind == KIND_USAGE_DEBIT
        if usage != obj["op_id"].startswith(METERING_PREFIX):
            raise CreditIntegrityError(f"{where}: op_id prefix does not match kind")
        if usage:
            if not isinstance(obj["event_id"], str) or obj["op_id"] != METERING_PREFIX + obj["event_id"]:
                raise CreditIntegrityError(f"{where}: usage_debit op_id/event_id mismatch")
            rid = obj["receipt_id"]
            if not isinstance(rid, str) or len(rid) != 64 or any(c not in _HEX for c in rid):
                raise CreditIntegrityError(f"{where}: usage_debit receipt_id must be 64 lowercase hex")
        elif obj["event_id"] is not None or obj["receipt_id"] is not None:
            raise CreditIntegrityError(f"{where}: event_id/receipt_id only allowed on usage_debit")
        if (kind == KIND_REFUND) != (obj["refers_to"] is not None):
            raise CreditIntegrityError(f"{where}: refers_to required on refund and only on refund")
        if kind == KIND_REFUND:
            _check_id(obj["refers_to"], "refers_to")
        return _entry_from(obj, raw)

    def _append(self, path: Path, data: bytes, mid_write: str | None = None) -> None:
        existed = path.exists()
        with open(path, "ab") as fh:
            if mid_write is None:
                fh.write(data)
            else:
                split = len(data) // 2
                fh.write(data[:split])
                fh.flush()
                self._checkpoint(mid_write)
                fh.write(data[split:])
            fh.flush()
            os.fsync(fh.fileno())
        if not existed:
            self._fsync_dir(path.parent)

    def _log_refusal(self, op_id: str, kind: str, account: str, cents: int, reason: str) -> None:
        line = canonical_bytes(
            {
                "logged_at": _utc(self._clock()),
                "op_id": op_id,
                "kind": kind,
                "account": account,
                "amount": str(cents),
                "reason": reason,
            }
        )
        self._append(self.refusals_path, line + b"\n")

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _entry_from(obj: dict[str, Any], raw: bytes) -> CreditEntry:
    return CreditEntry(
        seq=obj["seq"],
        op_id=obj["op_id"],
        kind=obj["kind"],
        account=obj["account"],
        amount=int(obj["amount"]),
        refers_to=obj["refers_to"],
        event_id=obj["event_id"],
        receipt_id=obj["receipt_id"],
        balance_after=int(obj["balance_after"]),
        recorded_at=obj["recorded_at"],
        prev_sha256=obj["prev_sha256"],
        line_bytes=raw,
    )


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out
