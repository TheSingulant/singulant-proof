"""Child-process entry points for the Task 7 real-termination tests.

Run by ``test_task7_crashes.py`` through the Task 6 harness helpers
(``crash_harness.child_env``, marker protocol, SIGKILL). Modes:

- ``anchor-child``: build a synthetic metering receipt and an anchored credit
  journal, then debit the receipt and halt at one anchor-protocol checkpoint
  (``AN1``, ``CR2``, ``AN2``, ``AN3``) so the parent can kill the process.
- ``anchor-reopen``: in a fresh process, reopen the anchored journal (or report
  the refusal), then retry the same debit and report the outcome.
- ``export-child``: build complete synthetic stores, then generate the monthly
  export and halt at ``EX1`` or ``EX2`` inside generation.
- ``export-finish``: in a fresh process, report what the interrupted run left,
  then generate the export properly and verify it.

Everything is deterministic from the seed. No network, synthetic key only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[2]))  # repo root, so ``tests.metering`` imports in the child

from tests.metering import crash_harness as H  # noqa: E402

ACCOUNT = "acct-task7-synthetic"
FUND = "500000"
EXPORT_YEAR, EXPORT_MONTH = 2026, 10
GENERATED_AT = "2026-11-01T00:00:00Z"
T_META = datetime(2026, 10, 10, 10, 0, 0, tzinfo=timezone.utc)


def _key(seed: int):
    return H.derive_private_key(seed)


def _clock(seed: int):
    moment = T_META + timedelta(seconds=seed)
    return lambda: moment


def _receipt_bytes(work: Path, seed: int) -> bytes:
    from singulant_proof.metering.ledger import Ledger

    ledger = Ledger(work / "metering", _key(seed), timedelta(days=30), lambda b: None, clock=_clock(seed))
    res = ledger.submit(H.make_record(seed, 0))
    assert res.receipt_bytes is not None
    return res.receipt_bytes


def anchor_child(work: Path, checkpoint: str, seed: int) -> int:
    from singulant_proof.metering import anchor as A
    from singulant_proof.metering.credits import CR2_MID_WRITE

    trace = H._Trace(work / "trace.log")
    H.install_tracing(trace)
    trace("child_start", str(os.getpid()), "anchor", checkpoint, str(seed))
    receipt = _receipt_bytes(work, seed)
    store_path = work / "anchors" / "credits.anchor"
    store = A.AnchorStore(store_path) if store_path.exists() else A.AnchorStore.initialize(store_path)
    armed = {"on": False}
    names = {
        "AN1": A.AN1_AFTER_PENDING, "CR2": CR2_MID_WRITE,
        "AN2": A.AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT, "AN3": A.AN3_AFTER_ANCHOR_COMMIT,
    }

    def make(short: str):
        def hook() -> None:
            trace("checkpoint", short)
            if short == checkpoint and armed["on"]:
                H._halt(short)
        return hook

    hooks = {hook_name: make(short) for short, hook_name in names.items()}
    credits = A.AnchoredCreditLedger(
        work / "credits", store, metering_public_key=_key(seed).public_key(), clock=_clock(seed), hooks=hooks
    )
    credits.purchase(f"fund-s{seed}", ACCOUNT, FUND)
    armed["on"] = True
    res = credits.debit_for_receipt(ACCOUNT, receipt)
    os.write(1, f"{H.DONE_MARKER}{res.status}\n".encode())
    return 0


def anchor_reopen(work: Path, seed: int) -> int:
    from singulant_proof.metering import anchor as A

    store = A.AnchorStore(work / "anchors" / "credits.anchor")
    report: dict = {"pid": os.getpid(), "env_names": sorted(os.environ)}
    before = store.load()
    report["anchor_before"] = {"head": before.head_sha256, "entries": before.entries, "pending": before.pending_sha256}
    try:
        credits = A.AnchoredCreditLedger(work / "credits", store, metering_public_key=_key(seed).public_key(), clock=_clock(seed))
    except A.AnchorError as exc:
        report["anchor_error"] = {"reason": exc.reason, "message": str(exc)}
        print(json.dumps(report))
        return 0
    after = store.load()
    report["anchor_error"] = None
    report["entries"] = len(credits.entries())
    report["balance"] = credits.balance(ACCOUNT)
    report["head"] = credits.head_sha256
    report["anchor_after_open"] = {"head": after.head_sha256, "entries": after.entries, "pending": after.pending_sha256}
    receipt = _receipt_bytes(work, seed)  # reopening the metering ledger returns the committed receipt (DUPLICATE)
    res = credits.debit_for_receipt(ACCOUNT, receipt)
    again = credits.debit_for_receipt(ACCOUNT, receipt)
    final = store.load()
    report["retry"] = {"status": res.status, "second": again.status, "balance": credits.balance(ACCOUNT),
                       "entries": len(credits.entries()), "residual": credits.reconcile().residual}
    report["anchor_final"] = {"head": final.head_sha256, "entries": final.entries, "pending": final.pending_sha256}
    report["anchor_matches_head"] = final.head_sha256 == credits.head_sha256 and final.pending_sha256 is None
    print(json.dumps(report))
    return 0


def build_stores(work: Path, seed: int) -> None:
    """Deterministic stores for the export scenarios: three receipts, purchase, two usage debits, one refund."""
    from singulant_proof.metering import anchor as A
    from singulant_proof.metering.ledger import Ledger

    key = _key(seed)
    moment = {"now": datetime(2026, 10, 2, 0, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=seed)}
    clock = lambda: moment["now"]  # noqa: E731
    ledger = Ledger(work / "metering", key, timedelta(days=30), lambda b: None, clock=clock)
    store = A.AnchorStore.initialize(work / "anchors" / "credits.anchor")
    credits = A.AnchoredCreditLedger(work / "credits", store, metering_public_key=key.public_key(), clock=clock)
    credits.purchase(f"fund-s{seed}", ACCOUNT, FUND)
    receipts = []
    for i in range(3):
        moment["now"] += timedelta(days=1)
        receipts.append(ledger.submit(H.make_record(seed, i)).receipt_bytes)
    credits.debit_for_receipt(ACCOUNT, receipts[0])
    credits.debit_for_receipt(ACCOUNT, receipts[1])
    credits.refund(f"refund-s{seed}", ACCOUNT, "1", f"metering:{H.make_record(seed, 0)['event_id']}")


def export_child(work: Path, checkpoint: str, seed: int) -> int:
    from singulant_proof.metering import export as X

    trace = H._Trace(work / "trace.log")
    H.install_tracing(trace)
    trace("child_start", str(os.getpid()), "export", checkpoint, str(seed))
    build_stores(work, seed)
    names = {"EX1": X.EX1_AFTER_RECORDS_BEFORE_MANIFEST, "EX2": X.EX2_AFTER_MANIFEST_BEFORE_RENAME}
    hooks = {names[checkpoint]: (lambda: H._halt(checkpoint))} if checkpoint in names else {}
    res = X.generate_export(
        metering_root=work / "metering", credits_root=work / "credits", anchor_path=work / "anchors" / "credits.anchor",
        public_key=_key(seed).public_key(), year=EXPORT_YEAR, month=EXPORT_MONTH, out_dir=work / "out",
        generated_at=GENERATED_AT, hooks=hooks,
    )
    os.write(1, f"{H.DONE_MARKER}{res.manifest_sha256}\n".encode())
    return 0


def export_finish(work: Path, seed: int) -> int:
    from singulant_proof.metering import export as X

    out = work / "out"
    final = out / X.export_dir_name(EXPORT_YEAR, EXPORT_MONTH)
    tmp = out / f".tmp-{final.name}"
    report: dict = {
        "pid": os.getpid(), "env_names": sorted(os.environ),
        "final_existed": final.exists(), "tmp_existed": tmp.exists(),
        "tmp_had_manifest": (tmp / X.MANIFEST_FILE).exists(),
        "partial_verification": X.verify_export(tmp, _key(seed).public_key()).as_dict() if tmp.exists() else None,
    }
    stores_before = H._snapshot_dir(work / "metering") | H._snapshot_dir(work / "credits") | H._snapshot_dir(work / "anchors")
    res = X.generate_export(
        metering_root=work / "metering", credits_root=work / "credits", anchor_path=work / "anchors" / "credits.anchor",
        public_key=_key(seed).public_key(), year=EXPORT_YEAR, month=EXPORT_MONTH, out_dir=out, generated_at=GENERATED_AT,
    )
    stores_after = H._snapshot_dir(work / "metering") | H._snapshot_dir(work / "credits") | H._snapshot_dir(work / "anchors")
    report["stores_unchanged"] = stores_before == stores_after
    report["tmp_gone"] = not tmp.exists()
    report["manifest_sha256"] = res.manifest_sha256
    report["files"] = H._snapshot_dir(res.path)
    report["verification"] = X.verify_export(res.path, _key(seed).public_key(), expected_manifest_sha256=res.manifest_sha256).as_dict()
    print(json.dumps(report))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("anchor-child", "anchor-reopen", "export-child", "export-finish"))
    parser.add_argument("--work", required=True)
    parser.add_argument("--checkpoint", default=H.NO_CRASH)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    if args.mode == "anchor-child":
        return anchor_child(work, args.checkpoint, args.seed)
    if args.mode == "anchor-reopen":
        return anchor_reopen(work, args.seed)
    if args.mode == "export-child":
        return export_child(work, args.checkpoint, args.seed)
    return export_finish(work, args.seed)


if __name__ == "__main__":
    sys.exit(main())
