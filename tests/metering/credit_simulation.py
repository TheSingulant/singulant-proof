"""Model-based synthetic accounting simulation for M1 Task 3.

``run(seed, operations, root)`` drives a ``CreditLedger`` and a Task 2
metering ``Ledger`` with a reproducible random stream of operations, and
checks every result against an independent in-memory model that predicts the
outcome before the call is made. Each loop iteration is one operation
attempt; injected crashes are followed by a reopen and a retry of the same
operation, which still counts as that one operation.

Operation mix (approximate weights): new purchase, new debit, metered usage
(record on the metering ledger, then debit for its receipt), refund of an
earlier debit (sometimes over the remaining refundable amount), exact replay
of an accepted operation, op_id reuse with a different request, debit beyond
the balance, malformed amount, crash at a credit checkpoint then retry, and
an interruption between recording usage and debiting it. Crashes are
scheduled every ``CRASH_EVERY`` operations (cycling through the three credit
checkpoints) and interruptions every ``INTERRUPT_EVERY`` operations; the rest
of the mix is drawn from ``WEIGHTS``.

Synthetic accounts, synthetic keys, no network, no real money.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from singulant_proof.metering.credits import (
    CR1_BEFORE_WRITE,
    CR2_MID_WRITE,
    CR3_AFTER_WRITE,
    INSUFFICIENT_CREDIT,
    METERING_PREFIX,
    OP_ID_CONFLICT,
    REFUND_EXCEEDS_DEBIT,
    STATUS_DUPLICATE,
    STATUS_RECORDED,
    STATUS_REFUSED,
    CreditLedger,
    CreditValidationError,
)
from singulant_proof.metering.ledger import Ledger
from singulant_proof.metering.signing import generate_private_key

VALIDITY = timedelta(days=30)
ACCOUNTS = [f"acct-{i:02d}" for i in range(12)]
WEIGHTS = [
    ("purchase", 24),
    ("debit", 18),
    ("usage", 18),
    ("refund", 10),
    ("replay", 9),
    ("conflict", 5),
    ("overdraw", 5),
    ("malformed", 4),
]
# Recovery re-validates the whole journal on every reopen, so crashes and
# usage interruptions are scheduled at fixed intervals rather than drawn at
# random: reproducible counts, and a run cost that stays near-linear.
CRASH_EVERY = 400  # cycles CR1, CR2, CR3
INTERRUPT_EVERY = 1000


class _Crash(RuntimeError):
    pass


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 10, 1, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        self.now += timedelta(milliseconds=7)
        return self.now


@dataclass
class _Model:
    balances: dict[str, int] = field(default_factory=dict)
    accepted: dict[str, tuple[Any, ...]] = field(default_factory=dict)  # op_id -> request
    debits: dict[str, list[Any]] = field(default_factory=dict)  # op_id -> [account, amount, refunded]
    totals: dict[str, int] = field(default_factory=lambda: {"purchase": 0, "debit": 0, "usage_debit": 0, "refund": 0})

    def bal(self, account: str) -> int:
        return self.balances.get(account, 0)


@dataclass
class SimulationResult:
    seed: int
    operations: int
    outcomes: dict[str, int]
    crashes: dict[str, int]
    usage_interruptions: int
    report: dict[str, Any]
    model_totals: dict[str, str]
    model_sum_of_balances: str
    metering_entries: int
    metering_matched: int
    metering_unbilled: int
    anchored_reopen_ok: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "operations_attempted": self.operations,
            "outcomes": self.outcomes,
            "injected_crashes": self.crashes,
            "usage_interruptions": self.usage_interruptions,
            "ledger_reconciliation": self.report,
            "independent_model_totals_cents": self.model_totals,
            "independent_model_sum_of_balances_cents": self.model_sum_of_balances,
            "metering_entries": self.metering_entries,
            "metering_matched_usage_debits": self.metering_matched,
            "metering_unbilled_at_end": self.metering_unbilled,
            "anchored_reopen_ok": self.anchored_reopen_ok,
        }


def _amount(rng: random.Random, balance: int | None = None) -> int:
    roll = rng.random()
    if balance and roll < 0.12:
        return balance  # exactly drain the account
    if roll < 0.25:
        return 1
    if roll < 0.85:
        return rng.randint(1, 50_000)
    if roll < 0.97:
        return rng.randint(50_000, 10**9)
    return rng.randint(10**9, 10**15)


def run(seed: int, operations: int, root: Path) -> SimulationResult:
    rng = random.Random(seed)
    key = generate_private_key()
    clock_c, clock_m = _Clock(), _Clock()
    acks: list[bytes] = []

    def open_metering() -> Ledger:
        return Ledger(root / "metering", key, VALIDITY, acks.append, clock=clock_m)

    def open_credits(hooks: dict | None = None) -> CreditLedger:
        return CreditLedger(root / "credits", metering_public_key=key.public_key(), clock=clock_c, hooks=hooks)

    metering = open_metering()
    credits = open_credits()
    model = _Model()
    outcomes = {"RECORDED": 0, "DUPLICATE": 0, "REFUSED": 0, "MALFORMED": 0}
    refusal_reasons: dict[str, int] = {}
    crashes = {CR1_BEFORE_WRITE: 0, CR2_MID_WRITE: 0, CR3_AFTER_WRITE: 0}
    interruptions = 0
    counter = 0
    names = [n for n, _ in WEIGHTS]
    weights = [w for _, w in WEIGHTS]

    def fresh(prefix: str) -> str:
        nonlocal counter
        counter += 1
        return f"{prefix}-{seed}-{counter:06d}"

    def expect(result, status: str, reason: str | None = None) -> None:
        assert result.status == status, (result, status, reason)
        if reason is not None:
            assert result.reason == reason, (result, reason)
        outcomes[status] += 1
        if status == STATUS_REFUSED:
            refusal_reasons[result.reason] = refusal_reasons.get(result.reason, 0) + 1

    def accept(op_id: str, request: tuple[Any, ...]) -> None:
        kind, account, amount = request[0], request[1], request[2]
        model.accepted[op_id] = request
        model.totals[kind] += amount
        if kind in ("purchase", "refund"):
            model.balances[account] = model.bal(account) + amount
        else:
            model.balances[account] = model.bal(account) - amount
            model.debits[op_id] = [account, amount, 0]
        if kind == "refund":
            model.debits[request[3]][2] += amount

    def call(ledger: CreditLedger, request: tuple[Any, ...], op_id: str):
        kind, account, amount = request[0], request[1], request[2]
        if kind == "purchase":
            return ledger.purchase(op_id, account, str(amount))
        if kind == "debit":
            return ledger.debit(op_id, account, str(amount))
        if kind == "refund":
            return ledger.refund(op_id, account, str(amount), request[3])
        raise AssertionError(kind)

    def predict(op_id: str, request: tuple[Any, ...]) -> tuple[str, str | None]:
        prior = model.accepted.get(op_id)
        if prior is not None:
            return (STATUS_DUPLICATE, None) if prior == request else (STATUS_REFUSED, OP_ID_CONFLICT)
        kind, account, amount = request[0], request[1], request[2]
        if kind in ("debit", "usage_debit") and amount > model.bal(account):
            return STATUS_REFUSED, INSUFFICIENT_CREDIT
        if kind == "refund":
            target = model.debits[request[3]]
            if target[2] + amount > target[1]:
                return STATUS_REFUSED, REFUND_EXCEEDS_DEBIT
        return STATUS_RECORDED, None

    def submit(op_id: str, request: tuple[Any, ...]) -> None:
        status, reason = predict(op_id, request)
        result = call(credits, request, op_id)
        expect(result, status, reason)
        if status == STATUS_RECORDED:
            accept(op_id, request)
        assert result.balance == model.bal(request[1])

    def usage(account: str, amount: int, interrupted: bool) -> None:
        nonlocal metering, credits, interruptions
        event_id = fresh("evt")
        recorded = metering.submit({"event_id": event_id, "subject": "proof.verify", "amount": str(amount),
                                    "details": {"account": account}})
        assert recorded.status == STATUS_RECORDED
        if interrupted:
            interruptions += 1
            metering = open_metering()
            credits = open_credits()
            pending = credits.reconcile_with_metering(metering.entries()).unbilled_event_ids
            assert event_id in pending
        request = ("usage_debit", account, amount, None, event_id, recorded.receipt_id)
        status, reason = predict(METERING_PREFIX + event_id, request)
        result = credits.debit_for_receipt(account, recorded.receipt_bytes)
        expect(result, status, reason)
        if status == STATUS_RECORDED:
            accept(METERING_PREFIX + event_id, request)
        # A retry of the same receipt never applies twice.
        again = credits.debit_for_receipt(account, recorded.receipt_bytes)
        if status == STATUS_RECORDED:
            assert again.status == STATUS_DUPLICATE and again.entry_bytes == result.entry_bytes

    crash_points = [CR1_BEFORE_WRITE, CR2_MID_WRITE, CR3_AFTER_WRITE]
    for i in range(operations):
        if i % CRASH_EVERY == CRASH_EVERY // 2:
            action = "crash"
        elif i % INTERRUPT_EVERY == INTERRUPT_EVERY - 1:
            action = "usage_interrupted"
        else:
            action = rng.choices(names, weights)[0]
        account = rng.choice(ACCOUNTS)
        if action == "purchase":
            submit(fresh("buy"), ("purchase", account, _amount(rng), None, None, None))
        elif action == "debit":
            submit(fresh("use"), ("debit", account, _amount(rng, model.bal(account)), None, None, None))
        elif action == "overdraw":
            submit(fresh("over"), ("debit", account, model.bal(account) + rng.randint(1, 10**6), None, None, None))
        elif action == "usage":
            usage(account, _amount(rng, model.bal(account)), interrupted=False)
        elif action == "usage_interrupted":
            usage(account, _amount(rng, model.bal(account)), interrupted=True)
        elif action == "refund":
            if not model.debits:
                submit(fresh("buy"), ("purchase", account, _amount(rng), None, None, None))
                continue
            target = rng.choice(sorted(model.debits))
            acct, amt, refunded = model.debits[target]
            remaining = amt - refunded
            if remaining > 0 and rng.random() < 0.75:
                value = rng.randint(1, remaining)
            else:
                value = remaining + rng.randint(1, 1000)
            submit(fresh("refund"), ("refund", acct, value, target, None, None))
        elif action == "replay":
            manual = [op for op, req in model.accepted.items() if req[0] != "usage_debit"]
            if not manual:
                submit(fresh("buy"), ("purchase", account, _amount(rng), None, None, None))
                continue
            op_id = rng.choice(manual)
            submit(op_id, model.accepted[op_id])
        elif action == "conflict":
            manual = [op for op, req in model.accepted.items() if req[0] == "purchase"]
            if not manual:
                submit(fresh("buy"), ("purchase", account, _amount(rng), None, None, None))
                continue
            op_id = rng.choice(manual)
            req = model.accepted[op_id]
            submit(op_id, (req[0], req[1], req[2] + 1, None, None, None))
        elif action == "malformed":
            bad = rng.choice(["0", "-5", "1.5", "01", "+3", "1e3", " 7", "", "１"])
            try:
                credits.purchase(fresh("bad"), account, bad)
            except CreditValidationError:
                outcomes["MALFORMED"] += 1
            else:
                raise AssertionError(f"malformed amount {bad!r} accepted")
        elif action == "crash":
            point = crash_points[(i // CRASH_EVERY) % 3]
            crashes[point] += 1
            op_id = fresh("crash")
            request = ("purchase", account, _amount(rng), None, None, None)

            def boom() -> None:
                raise _Crash()

            crashing = open_credits(hooks={point: boom})
            try:
                crashing.purchase(op_id, account, str(request[2]))
            except _Crash:
                pass
            else:
                raise AssertionError("hook did not fire")
            credits = open_credits()  # restart: recovery
            if point == CR3_AFTER_WRITE:
                accept(op_id, request)  # committed before the crash
                expect(call(credits, request, op_id), STATUS_DUPLICATE)
            else:
                expect(call(credits, request, op_id), STATUS_RECORDED)
                accept(op_id, request)
            assert credits.balance(account) == model.bal(account)

    report = credits.reconcile()
    model_balances = {a: b for a, b in model.balances.items() if a in report.balances or b != 0}
    assert report.balances == model_balances, "ledger balances differ from the independent model"
    assert report.residual == 0
    assert report.total_purchased == model.totals["purchase"]
    assert report.total_debited == model.totals["debit"]
    assert report.total_usage_debited == model.totals["usage_debit"]
    assert report.total_refunded == model.totals["refund"]
    assert all(v >= 0 for v in report.balances.values())
    for op_id, (_a, amt, refunded) in model.debits.items():
        assert credits.entry(op_id) is not None and refunded <= amt
    met = credits.reconcile_with_metering(metering.entries())
    assert met.ok, met.mismatches
    usage_accepted = sum(1 for r in model.accepted.values() if r[0] == "usage_debit")
    assert met.matched == usage_accepted
    # Every metering event either was debited or was refused for insufficient credit.
    assert len(met.unbilled_event_ids) == len(metering.entries()) - usage_accepted
    anchored = CreditLedger(root / "credits", metering_public_key=key.public_key(),
                            expected_head=report.head_sha256)
    anchored_ok = anchored.balances() == report.balances
    outcomes_full = dict(outcomes)
    outcomes_full["refusal_reasons"] = dict(sorted(refusal_reasons.items()))
    return SimulationResult(
        seed=seed,
        operations=operations,
        outcomes=outcomes_full,
        crashes=dict(crashes),
        usage_interruptions=interruptions,
        report=report.as_dict(),
        model_totals={k: str(v) for k, v in model.totals.items()},
        model_sum_of_balances=str(sum(model.balances.values())),
        metering_entries=len(metering.entries()),
        metering_matched=met.matched,
        metering_unbilled=len(met.unbilled_event_ids),
        anchored_reopen_ok=anchored_ok,
    )


def main() -> None:  # pragma: no cover - report generation helper
    import sys
    import tempfile

    seeds = [int(s) for s in sys.argv[1:]] or [20261020, 8785, 25519]
    results = []
    for seed in seeds:
        with tempfile.TemporaryDirectory() as tmp:
            results.append(run(seed, 10_000, Path(tmp)).as_dict())
    print(json.dumps({"operations_per_seed": 10_000, "runs": results}, indent=2))


if __name__ == "__main__":  # pragma: no cover
    main()
