"""M1 Task 3 acceptance: exact reconciliation across 10,000 randomized synthetic operations.

Every operation's outcome is predicted by an independent model before the
call; any disagreement fails inside the run. At the end the ledger's totals,
per-account balances and residual are compared with the model, usage debits
are matched against the metering ledger, and the journal reopens cleanly
against its anchored head.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tests.metering.credit_simulation import run

SRC = Path(__file__).resolve().parents[2] / "src" / "singulant_proof" / "metering" / "credits.py"


def _check(result) -> None:
    rep = result.report
    assert result.operations == 10_000 or result.operations > 0
    assert rep["residual_cents"] == "0"
    assert rep["total_purchased_cents"] == result.model_totals["purchase"]
    assert rep["total_debited_cents"] == result.model_totals["debit"]
    assert rep["total_usage_debited_cents"] == result.model_totals["usage_debit"]
    assert rep["total_refunded_cents"] == result.model_totals["refund"]
    assert rep["sum_of_balances_cents"] == result.model_sum_of_balances
    lhs = (int(rep["total_purchased_cents"]) - int(rep["total_debited_cents"])
           - int(rep["total_usage_debited_cents"]) + int(rep["total_refunded_cents"]))
    assert lhs == int(rep["sum_of_balances_cents"])
    assert result.anchored_reopen_ok
    assert result.metering_matched + result.metering_unbilled == result.metering_entries


def test_ten_thousand_operations_reconcile_exactly(tmp_path) -> None:
    result = run(20261020, 10_000, tmp_path)
    _check(result)
    assert result.operations == 10_000
    o = result.outcomes
    assert o["RECORDED"] + o["DUPLICATE"] + o["REFUSED"] + o["MALFORMED"] >= 10_000
    # Every behaviour the mix is meant to exercise actually occurred.
    reasons = o["refusal_reasons"]
    for code in ("INSUFFICIENT_CREDIT", "OP_ID_CONFLICT", "REFUND_EXCEEDS_DEBIT"):
        assert reasons.get(code, 0) > 50, code
    assert o["DUPLICATE"] > 500 and o["MALFORMED"] > 100
    assert all(n >= 8 for n in result.crashes.values()), result.crashes
    assert result.usage_interruptions == 10
    counts = result.report["counts"]
    assert all(counts[k] > 500 for k in ("purchase", "debit", "usage_debit", "refund")), counts


@pytest.mark.parametrize("seed", [1, 2, 3, 8785, 25519])
def test_other_seeds_reconcile(tmp_path, seed) -> None:
    _check(run(seed, 2_000, tmp_path))


def test_simulation_is_reproducible(tmp_path) -> None:
    a = run(77, 1_500, tmp_path / "a").as_dict()
    b = run(77, 1_500, tmp_path / "b").as_dict()
    # The synthetic metering key is fresh per run, so receipt ids and the head
    # differ; every amount, count and outcome is identical.
    for d in (a, b):
        d["ledger_reconciliation"].pop("head_sha256")
    assert a == b


def test_credit_code_has_no_payment_rail_or_network_client() -> None:
    tree = ast.parse(SRC.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "hashlib", "json", "os", "re", "collections", "dataclasses",
                        "datetime", "pathlib", "typing", "cryptography", "singulant_proof"}, imported
