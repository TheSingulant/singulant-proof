"""Reconciled monthly usage export (M1 Task 7, acceptance item 7).

Export totals equal the ledger to the unit for a synthetic month; the export is
deterministic, read-only on the stores and atomic on disk; verification with
the public key alone catches tampered files, altered totals, duplicated and
out-of-period records, broken chains and altered heads, each with a reason
code; stores with crash residue, missing anchors or altered journal heads are
refused before anything is written. Fixtures are synthetic throughout.
"""

from __future__ import annotations

import ast
import io
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from singulant_proof.metering import export as X
from singulant_proof.metering import verify as V
from singulant_proof.metering.anchor import JOURNAL_HEAD_MISMATCH, ANCHOR_MISSING, AnchoredCreditLedger, AnchorError, AnchorStore
from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.credits import CR2_MID_WRITE, KIND_USAGE_DEBIT
from singulant_proof.metering.anchor import AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT
from singulant_proof.metering.ledger import CP2_MID_WRITE, Ledger
from singulant_proof.metering.signing import SIGNATURE_INVALID, generate_private_key, key_fingerprint, public_key_pem

VALIDITY = timedelta(days=30)
GENERATED_AT = "2026-11-02T09:00:00Z"


class Clock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def set(self, *args) -> None:
        self.now = datetime(*args, tzinfo=timezone.utc)


class Boom(RuntimeError):
    pass


class Stores:
    """Synthetic stores spanning September to November 2026, two accounts, every operation kind."""

    def __init__(self, root: Path, seed: int = 1) -> None:
        self.root = root
        self.key = generate_private_key()
        self.public_key = self.key.public_key()
        self.clock = Clock(datetime(2026, 9, 1, 8, 0, 0, tzinfo=timezone.utc))
        self.acks: list[bytes] = []
        self.ledger = Ledger(root / "metering", self.key, VALIDITY, self.acks.append, clock=self.clock)
        self.store = AnchorStore.initialize(root / "anchors" / "credits.anchor")
        self.credits = AnchoredCreditLedger(root / "credits", self.store, metering_public_key=self.public_key, clock=self.clock)
        self.receipts: dict[str, bytes] = {}
        self.pem = root / "public.pem"
        self.pem.write_bytes(public_key_pem(self.public_key))

    def meter(self, event_id: str, subject: str, amount: str) -> bytes:
        res = self.ledger.submit({"event_id": event_id, "subject": subject, "amount": amount, "details": {"synthetic": True}})
        assert res.ok and res.receipt_bytes is not None
        self.receipts[event_id] = res.receipt_bytes
        return res.receipt_bytes

    def populate(self) -> None:
        c, cr = self.clock, self.credits
        c.set(2026, 9, 1, 8, 0, 0); cr.purchase("buy-a-1", "acct-a", "50000")
        c.set(2026, 9, 1, 8, 0, 1); cr.purchase("buy-b-1", "acct-b", "20000")
        c.set(2026, 9, 15, 12, 0, 0); cr.debit_for_receipt("acct-a", self.meter("sep-1", "proof.verify", "1200"))
        c.set(2026, 9, 30, 23, 59, 59, 999999); sep_late = self.meter("sep-2", "proof.challenge", "333")  # last microsecond of September
        c.set(2026, 10, 1, 0, 0, 0); cr.debit_for_receipt("acct-a", sep_late)  # September receipt debited in October
        c.set(2026, 10, 1, 0, 0, 0); oct_first = self.meter("oct-1", "proof.verify", "1000")  # first instant of October
        c.set(2026, 10, 1, 0, 0, 1); cr.debit_for_receipt("acct-a", oct_first)
        c.set(2026, 10, 5, 9, 0, 0); cr.debit_for_receipt("acct-b", self.meter("oct-2", "proof.verify", "2500"))
        c.set(2026, 10, 9, 9, 0, 0); cr.debit("manual-1", "acct-b", "700")
        c.set(2026, 10, 12, 9, 0, 0); cr.refund("refund-1", "acct-b", "500", "metering:oct-2")
        c.set(2026, 10, 20, 9, 0, 0); cr.purchase("buy-c-1", "acct-c", "999")
        c.set(2026, 10, 25, 9, 0, 0); self.meter("oct-3", "proof.challenge", "45")  # not yet debited
        c.set(2026, 10, 31, 23, 59, 59, 999999); cr.debit_for_receipt("acct-c", self.meter("oct-4", "proof.challenge", "99"))
        c.set(2026, 11, 1, 0, 0, 0); self.meter("nov-1", "proof.verify", "5")  # first instant of November: excluded
        c.set(2026, 11, 3, 0, 0, 0); cr.debit_for_receipt("acct-a", self.receipts["oct-3"])  # October receipt debited in November

    def generate(self, year: int, month: int, out: Path, **kwargs) -> X.ExportResult:
        return X.generate_export(
            metering_root=self.root / "metering", credits_root=self.root / "credits", anchor_path=self.store.path,
            public_key=self.public_key, year=year, month=month, out_dir=out, generated_at=GENERATED_AT, **kwargs,
        )

    def verify(self, export_dir: Path, **kwargs) -> X.Verification:
        return X.verify_export(export_dir, self.public_key, **kwargs)

    def store_snapshot(self) -> dict[str, bytes]:
        return {str(p): p.read_bytes() for p in sorted(self.root.rglob("*")) if p.is_file() and "out" not in p.parts}


@pytest.fixture
def stores(tmp_path) -> Stores:
    s = Stores(tmp_path)
    s.populate()
    return s


def files_of(export_dir: Path) -> dict[str, bytes]:
    return {p.relative_to(export_dir).as_posix(): p.read_bytes() for p in sorted(export_dir.rglob("*")) if p.is_file()}


def rewrite_manifest(export_dir: Path, mutate) -> None:
    """Apply ``mutate`` to the manifest object and write it back canonically (digests of other files untouched)."""
    manifest = json.loads((export_dir / X.MANIFEST_FILE).read_bytes())
    mutate(manifest)
    (export_dir / X.MANIFEST_FILE).write_bytes(canonical_bytes(manifest) + b"\n")


def refresh_digest(export_dir: Path, name: str) -> None:
    """After editing a listed file, make the manifest's digest for it agree again (tests the content checks)."""
    def fix(m):
        m["files"][name] = X.sha256_hex((export_dir / name).read_bytes())
    rewrite_manifest(export_dir, fix)


# --- totals equal the ledger to the unit ---------------------------------------------------------


def test_october_export_totals_equal_the_stores_to_the_unit(stores, tmp_path) -> None:
    res = stores.generate(2026, 10, tmp_path / "out")
    m = res.manifest
    start, end = X.month_bounds(2026, 10)
    # Independent recomputation straight from the live stores.
    oct_receipts = [json.loads(e.receipt_bytes) for e in stores.ledger.entries() if X.in_period(json.loads(e.receipt_bytes)["record"]["issued_at"], start, end)]
    assert [r["record"]["event_id"] for r in oct_receipts] == ["oct-1", "oct-2", "oct-3", "oct-4"]
    assert m["metering"]["entries"] == 4
    assert int(m["metering"]["total_amount_cents"]) == sum(int(r["record"]["amount"]) for r in oct_receipts) == 1000 + 2500 + 45 + 99
    assert m["metering"]["by_subject_cents"] == {"proof.challenge": str(45 + 99), "proof.verify": str(1000 + 2500)}
    oct_lines = [e for e in stores.credits.entries() if X.in_period(e.recorded_at, start, end)]
    assert m["credits"]["entries"] == len(oct_lines) == 7
    assert int(m["credits"]["total_usage_debited_cents"]) == sum(e.amount for e in oct_lines if e.kind == KIND_USAGE_DEBIT) == 333 + 1000 + 2500 + 99
    assert m["credits"]["total_purchased_cents"] == "999" and m["credits"]["total_debited_cents"] == "700" and m["credits"]["total_refunded_cents"] == "500"
    assert m["credits"]["residual_cents"] == "0"
    assert m["credits"]["start_balances_cents"] == {"acct-a": str(50000 - 1200), "acct-b": "20000", "acct-c": "0"}
    assert m["credits"]["end_balances_cents"] == {"acct-a": str(50000 - 1200 - 333 - 1000), "acct-b": str(20000 - 2500 - 700 + 500), "acct-c": str(999 - 99)}
    # Identity to the unit: purchases - debits - usage + refunds == sum(end - start)
    delta = sum(int(m["credits"]["end_balances_cents"][a]) - int(m["credits"]["start_balances_cents"][a]) for a in m["credits"]["end_balances_cents"])
    assert 999 - 700 - (333 + 1000 + 2500 + 99) + 500 == delta
    assert m["reconciliation"] == {
        "usage_debits_matched_in_period": 3,  # oct-1, oct-2, oct-4
        "exported_events_debited_in_other_periods": ["oct-3"],  # debited in November
        "exported_events_unbilled": [],
        "usage_debits_for_events_outside_period": ["sep-2"],  # September receipt debited in October
    }
    assert m["credits"]["store_journal_head_sha256"] == stores.credits.head_sha256 == m["credits"]["anchor"]["head_sha256"]
    assert m["credits"]["anchor"]["file_sha256"] == X.sha256_hex(stores.store.path.read_bytes())
    assert m["signer_fingerprint"] == key_fingerprint(stores.public_key)
    assert m["disclaimer"] == X.DISCLAIMER
    v = stores.verify(res.path, expected_manifest_sha256=res.manifest_sha256, expected_journal_head=stores.credits.head_sha256)
    assert v.ok, v.message


def test_september_export_shows_a_receipt_debited_in_a_later_month_and_november_is_partial(stores, tmp_path) -> None:
    sep = stores.generate(2026, 9, tmp_path / "out")
    assert sep.manifest["metering"]["entries"] == 2  # sep-1, sep-2 (last microsecond of the month)
    assert sep.manifest["reconciliation"]["exported_events_debited_in_other_periods"] == ["sep-2"]
    assert sep.manifest["credits"]["first_seq"] == 1 and sep.manifest["credits"]["chain_start_prev_sha256"] == "0" * 64
    assert sep.manifest["credits"]["start_balances_cents"] == {"acct-a": "0", "acct-b": "0"}
    assert stores.verify(sep.path).ok
    nov = stores.generate(2026, 11, tmp_path / "out")
    assert nov.manifest["metering"]["entries"] == 1  # nov-1 at the first instant of November
    assert nov.manifest["reconciliation"]["exported_events_unbilled"] == ["nov-1"]
    assert nov.manifest["reconciliation"]["usage_debits_for_events_outside_period"] == ["oct-3"]
    assert nov.manifest["credits"]["chain_end_sha256"] == stores.credits.head_sha256  # export reaches the journal head
    assert stores.verify(nov.path, expected_journal_head=stores.credits.head_sha256).ok


def test_exported_files_are_exact_store_bytes(stores, tmp_path) -> None:
    res = stores.generate(2026, 10, tmp_path / "out")
    store_lines = (stores.root / "metering" / "ledger.jsonl").read_bytes().split(b"\n")[:-1]
    exported = (res.path / X.METERING_FILE).read_bytes().split(b"\n")[:-1]
    assert all(line in store_lines for line in exported) and len(exported) == 4
    for e in stores.ledger.entries():
        if e.event_id.startswith("oct"):
            assert (res.path / "receipts" / f"{e.receipt_id}.json").read_bytes() == e.receipt_bytes
    journal_lines = (stores.root / "credits" / "credits.jsonl").read_bytes().split(b"\n")[:-1]
    exported_credits = (res.path / X.CREDITS_FILE).read_bytes().split(b"\n")[:-1]
    assert exported_credits == journal_lines[3:10]  # contiguous slice of the journal


def test_every_exported_receipt_passes_the_task4_verifier(stores, tmp_path) -> None:
    res = stores.generate(2026, 10, tmp_path / "out")
    for path in sorted((res.path / "receipts").iterdir()):
        report = V.verify_files(str(path), str(stores.pem), now="2026-10-15T00:00:00Z")
        assert report.signature == "VALID" and report.exit_code in (0, 2)  # oct-4 issued 31 Oct is NOT_YET_VALID at 15 Oct


# --- determinism, read-only, atomic ----------------------------------------------------------------


def test_generation_is_deterministic_byte_for_byte(stores, tmp_path) -> None:
    a = stores.generate(2026, 10, tmp_path / "out-a")
    b = stores.generate(2026, 10, tmp_path / "out-b")
    assert files_of(a.path) == files_of(b.path)
    assert a.manifest_sha256 == b.manifest_sha256


def test_generation_does_not_change_any_store_byte(stores, tmp_path) -> None:
    before = stores.store_snapshot()
    stores.generate(2026, 10, tmp_path / "out")
    assert stores.store_snapshot() == before


def test_export_is_never_overwritten(stores, tmp_path) -> None:
    stores.generate(2026, 10, tmp_path / "out")
    with pytest.raises(X.ExportError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == X.EXPORT_EXISTS


@pytest.mark.parametrize("year,month", [(2026, 0), (2026, 13), (0, 1), (10000, 1)])
def test_invalid_period_is_rejected(stores, tmp_path, year, month) -> None:
    with pytest.raises(ValueError):
        stores.generate(year, month, tmp_path / "out")


def test_month_bounds_and_period_membership() -> None:
    assert X.month_bounds(2026, 12) == ("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")
    assert X.month_bounds(2026, 2) == ("2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z")
    s, e = X.month_bounds(2026, 10)
    assert X.in_period("2026-10-01T00:00:00Z", s, e)
    assert X.in_period("2026-10-31T23:59:59.999999999Z", s, e)
    assert not X.in_period("2026-11-01T00:00:00Z", s, e)
    assert not X.in_period("2026-09-30T23:59:59.999999Z", s, e)
    assert X.in_period("2026-10-01T00:00:00.0000Z", s, e)


def test_month_with_no_records_exports_zero_totals_and_verifies(stores, tmp_path) -> None:
    res = stores.generate(2027, 3, tmp_path / "out")
    m = res.manifest
    assert m["metering"]["entries"] == 0 and m["metering"]["total_amount_cents"] == "0" and m["metering"]["by_subject_cents"] == {}
    assert m["credits"]["entries"] == 0 and m["credits"]["first_seq"] is None and m["credits"]["chain_end_sha256"] is None
    assert m["credits"]["start_balances_cents"] == m["credits"]["end_balances_cents"]  # balances carried, unchanged
    assert m["credits"]["end_balances_cents"] == {a: str(b) for a, b in stores.credits.balances().items()}
    assert (res.path / X.METERING_FILE).read_bytes() == b"" and (res.path / X.CREDITS_FILE).read_bytes() == b""
    assert list((res.path / "receipts").iterdir()) == []
    assert stores.verify(res.path, expected_journal_head=stores.credits.head_sha256).ok


def test_generated_at_must_be_rfc3339_utc(stores, tmp_path) -> None:
    for bad in ("2026-11-02 09:00:00", "2026-11-02T09:00:00+00:00", "", 5):
        with pytest.raises((X.ExportError, ValueError, Exception)):
            X.generate_export(
                metering_root=stores.root / "metering", credits_root=stores.root / "credits", anchor_path=stores.store.path,
                public_key=stores.public_key, year=2026, month=10, out_dir=tmp_path / "out", generated_at=bad,  # type: ignore[arg-type]
            )
    assert not (tmp_path / "out" / "export-2026-10").exists()


# --- interrupted generation ------------------------------------------------------------------------


def _raise() -> None:
    raise Boom()


def test_interrupted_before_manifest_leaves_no_export_and_the_rerun_is_identical(stores, tmp_path) -> None:
    out = tmp_path / "out"
    with pytest.raises(Boom):
        stores.generate(2026, 10, out, hooks={X.EX1_AFTER_RECORDS_BEFORE_MANIFEST: _raise})
    assert not (out / "export-2026-10").exists()
    debris = out / ".tmp-export-2026-10"
    assert debris.is_dir() and not (debris / X.MANIFEST_FILE).exists()
    v = stores.verify(debris)
    assert not v.ok and v.reason == X.EXPORT_FILE_MISSING  # a partial export is not an export
    res = stores.generate(2026, 10, out)
    assert not debris.exists()
    reference = stores.generate(2026, 10, tmp_path / "reference")
    assert files_of(res.path) == files_of(reference.path)


def test_interrupted_after_manifest_before_rename_leaves_no_export(stores, tmp_path) -> None:
    out = tmp_path / "out"
    with pytest.raises(Boom):
        stores.generate(2026, 10, out, hooks={X.EX2_AFTER_MANIFEST_BEFORE_RENAME: _raise})
    assert not (out / "export-2026-10").exists()
    assert (out / ".tmp-export-2026-10" / X.MANIFEST_FILE).exists()
    assert stores.generate(2026, 10, out).path.exists()
    assert not (out / ".tmp-export-2026-10").exists()


# --- stores that must be refused before anything is written -------------------------------------------


def _assert_nothing_written(out: Path) -> None:
    assert not out.exists() or list(out.iterdir()) == []


def test_torn_metering_ledger_is_refused_not_repaired(stores, tmp_path) -> None:
    stores.ledger._hooks[CP2_MID_WRITE] = _raise
    with pytest.raises(Boom):
        stores.ledger.submit({"event_id": "torn", "subject": "proof.verify", "amount": "1"})
    before = stores.store_snapshot()
    with pytest.raises(X.ExportError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == X.STORE_UNRECOVERED
    assert stores.store_snapshot() == before
    _assert_nothing_written(tmp_path / "out")


def test_torn_credit_journal_is_refused_not_repaired(stores, tmp_path) -> None:
    stores.credits._hooks[CR2_MID_WRITE] = _raise
    with pytest.raises(Boom):
        stores.credits.debit("torn", "acct-a", "1")
    before = stores.store_snapshot()
    with pytest.raises(X.ExportError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == X.STORE_UNRECOVERED
    assert stores.store_snapshot() == before


def test_pending_anchor_is_refused_not_finalized(stores, tmp_path) -> None:
    stores.credits._hooks[AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT] = _raise
    with pytest.raises(Boom):
        stores.credits.debit("pending", "acct-a", "1")
    before = stores.store_snapshot()
    with pytest.raises(X.ExportError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == X.STORE_UNRECOVERED
    assert stores.store_snapshot() == before


def test_missing_anchor_is_refused(stores, tmp_path) -> None:
    stores.store.path.unlink()
    with pytest.raises(AnchorError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == ANCHOR_MISSING
    _assert_nothing_written(tmp_path / "out")


def test_altered_newest_journal_line_is_refused_before_export(stores, tmp_path) -> None:
    journal = stores.root / "credits" / "credits.jsonl"
    lines = journal.read_bytes().split(b"\n")[:-1]
    lines[-1] = lines[-1].replace(b'"amount":"45"', b'"amount":"44"').replace(b'"balance_after":"47422"', b'"balance_after":"47423"')
    journal.write_bytes(b"\n".join(lines) + b"\n")
    before = stores.store_snapshot()
    with pytest.raises(AnchorError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == JOURNAL_HEAD_MISMATCH
    assert stores.store_snapshot() == before
    _assert_nothing_written(tmp_path / "out")


def test_missing_receipt_file_in_store_is_refused(stores, tmp_path) -> None:
    (next((stores.root / "metering" / "receipts").iterdir())).unlink()
    with pytest.raises(X.ExportError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == X.STORE_UNRECOVERED


def test_wrong_public_key_for_the_store_is_refused(stores, tmp_path) -> None:
    other = generate_private_key().public_key()
    with pytest.raises(X.ExportError) as exc:
        X.generate_export(
            metering_root=stores.root / "metering", credits_root=stores.root / "credits", anchor_path=stores.store.path,
            public_key=other, year=2026, month=10, out_dir=tmp_path / "out", generated_at=GENERATED_AT,
        )
    assert exc.value.reason == SIGNATURE_INVALID


# --- tampered exports --------------------------------------------------------------------------


@pytest.fixture
def export(stores, tmp_path):
    res = stores.generate(2026, 10, tmp_path / "out")
    assert stores.verify(res.path, expected_manifest_sha256=res.manifest_sha256).ok
    return res


def _flip_file(path: Path, offset: int = 20) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


def test_altered_receipt_file_is_detected(stores, export) -> None:
    rfile = next((export.path / "receipts").iterdir())
    _flip_file(rfile)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_DIGEST_MISMATCH)
    refresh_digest(export.path, f"receipts/{rfile.name}")  # digest "repaired": the content check still catches it
    v = stores.verify(export.path)
    assert not v.ok and v.reason in (X.EXPORT_DIGEST_MISMATCH, SIGNATURE_INVALID)


def test_altered_total_in_manifest_is_detected(stores, export) -> None:
    rewrite_manifest(export.path, lambda m: m["metering"].__setitem__("total_amount_cents", "3645"))
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_TOTALS_MISMATCH)
    v = stores.verify(export.path, expected_manifest_sha256=export.manifest_sha256)
    assert (v.ok, v.reason) == (False, X.EXPORT_MANIFEST_MISMATCH)


@pytest.mark.parametrize("field", ["total_purchased_cents", "total_debited_cents", "total_usage_debited_cents", "total_refunded_cents", "residual_cents"])
def test_altered_credit_total_is_detected(stores, export, field) -> None:
    rewrite_manifest(export.path, lambda m: m["credits"].__setitem__(field, "1"))
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_TOTALS_MISMATCH)


def test_altered_balances_are_detected(stores, export) -> None:
    rewrite_manifest(export.path, lambda m: m["credits"]["end_balances_cents"].__setitem__("acct-c", "901"))
    assert stores.verify(export.path).reason == X.EXPORT_TOTALS_MISMATCH
    rewrite_manifest(export.path, lambda m: m["credits"]["end_balances_cents"].__setitem__("acct-c", "900"))
    rewrite_manifest(export.path, lambda m: m["credits"]["start_balances_cents"].__setitem__("acct-c", "1"))
    assert stores.verify(export.path).reason == X.EXPORT_TOTALS_MISMATCH


def test_missing_receipt_file_is_detected(stores, export) -> None:
    next((export.path / "receipts").iterdir()).unlink()
    assert stores.verify(export.path).reason == X.EXPORT_FILE_MISSING


def test_missing_manifest_or_directory_is_detected(stores, export, tmp_path) -> None:
    assert stores.verify(tmp_path / "does-not-exist").reason == X.EXPORT_FILE_MISSING
    (export.path / X.MANIFEST_FILE).unlink()
    assert stores.verify(export.path).reason == X.EXPORT_FILE_MISSING


def test_unlisted_file_is_detected(stores, export) -> None:
    (export.path / "notes.txt").write_bytes(b"added later")
    assert stores.verify(export.path).reason == X.EXPORT_UNLISTED_FILE


def test_duplicated_metering_line_is_detected(stores, export) -> None:
    path = export.path / X.METERING_FILE
    first = path.read_bytes().split(b"\n")[0] + b"\n"
    path.write_bytes(path.read_bytes() + first)
    assert stores.verify(export.path).reason == X.EXPORT_DIGEST_MISMATCH
    refresh_digest(export.path, X.METERING_FILE)
    assert stores.verify(export.path).reason == X.EXPORT_DUPLICATE_ENTRY


def test_duplicated_credit_line_is_detected(stores, export) -> None:
    path = export.path / X.CREDITS_FILE
    lines = path.read_bytes().split(b"\n")[:-1]
    path.write_bytes(b"\n".join(lines + [lines[-1]]) + b"\n")
    refresh_digest(export.path, X.CREDITS_FILE)
    assert stores.verify(export.path).reason == X.EXPORT_DUPLICATE_ENTRY


def test_removed_credit_line_breaks_the_chain(stores, export) -> None:
    path = export.path / X.CREDITS_FILE
    lines = path.read_bytes().split(b"\n")[:-1]
    path.write_bytes(b"\n".join(lines[:3] + lines[4:]) + b"\n")
    refresh_digest(export.path, X.CREDITS_FILE)
    assert stores.verify(export.path).reason == X.EXPORT_CHAIN_BROKEN


def test_altered_credit_amount_with_repaired_digest_is_detected(stores, export) -> None:
    path = export.path / X.CREDITS_FILE
    data = path.read_bytes().replace(b'"amount":"700"', b'"amount":"600"', 1)
    path.write_bytes(data)
    refresh_digest(export.path, X.CREDITS_FILE)
    v = stores.verify(export.path)
    assert not v.ok and v.reason in (X.EXPORT_CHAIN_BROKEN, X.EXPORT_TOTALS_MISMATCH)


def test_altered_middle_balance_with_rechained_lines_is_detected(stores, export) -> None:
    """Only per-account balance continuity catches this: amounts, totals, end balances and the chain all agree."""
    path = export.path / X.CREDITS_FILE
    lines = path.read_bytes().split(b"\n")[:-1]
    objs = [json.loads(ln) for ln in lines]
    target = next(i for i, o in enumerate(objs) if o["kind"] == "debit")  # manual-1 on acct-b, not the last acct-b line
    objs[target]["balance_after"] = str(int(objs[target]["balance_after"]) + 1)
    rebuilt = [canonical_bytes(objs[0])]
    for o in objs[1:]:
        o["prev_sha256"] = X.sha256_hex(rebuilt[-1])
        rebuilt.append(canonical_bytes(o))
    path.write_bytes(b"\n".join(rebuilt) + b"\n")

    def fix(m):
        m["files"][X.CREDITS_FILE] = X.sha256_hex(path.read_bytes())
        m["credits"]["chain_end_sha256"] = X.sha256_hex(rebuilt[-1])
    rewrite_manifest(export.path, fix)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_TOTALS_MISMATCH)


def test_record_from_another_month_is_detected(stores, export, tmp_path) -> None:
    sep_line = [ln for ln in (stores.root / "metering" / "ledger.jsonl").read_bytes().split(b"\n") if b'"sep-1"' in ln][0]
    sep_receipt = json.loads(sep_line)
    import base64
    receipt_bytes = base64.b64decode(sep_receipt["receipt_b64"])
    path = export.path / X.METERING_FILE
    path.write_bytes(path.read_bytes() + sep_line + b"\n")
    (export.path / "receipts" / f"{sep_receipt['receipt_id']}.json").write_bytes(receipt_bytes)
    def fix(m):
        m["files"][X.METERING_FILE] = X.sha256_hex(path.read_bytes())
        m["files"][f"receipts/{sep_receipt['receipt_id']}.json"] = X.sha256_hex(receipt_bytes)
    rewrite_manifest(export.path, fix)
    assert stores.verify(export.path).reason == X.EXPORT_RECORD_OUTSIDE_PERIOD


def test_forged_signature_with_consistent_digests_is_detected(stores, export) -> None:
    """Re-sign nothing: swap the signature for another key's, recompute receipt_id and all digests. Only the
    Ed25519 check can catch this."""
    import base64
    from singulant_proof.metering.receipt import sha256_hex as rsha
    from singulant_proof.metering.signing import sign_record

    path = export.path / X.METERING_FILE
    lines = path.read_bytes().split(b"\n")[:-1]
    outer = json.loads(lines[0])
    receipt = json.loads(base64.b64decode(outer["receipt_b64"]))
    forged_sig = sign_record(receipt["record"], generate_private_key())  # valid Ed25519 signature, wrong key
    receipt["signature_b64"] = base64.b64encode(forged_sig).decode("ascii")
    receipt_wo_id = {k: v for k, v in receipt.items() if k != "receipt_id"}
    receipt["receipt_id"] = rsha(canonical_bytes(receipt_wo_id))
    new_bytes = canonical_bytes(receipt)
    old_receipt_id = outer["receipt_id"]
    outer["receipt_id"] = receipt["receipt_id"]
    outer["receipt_b64"] = base64.b64encode(new_bytes).decode("ascii")
    lines[0] = canonical_bytes(outer)
    path.write_bytes(b"\n".join(lines) + b"\n")
    (export.path / "receipts" / f"{old_receipt_id}.json").unlink()
    (export.path / "receipts" / f"{receipt['receipt_id']}.json").write_bytes(new_bytes)

    def fix(m):
        m["files"][X.METERING_FILE] = X.sha256_hex(path.read_bytes())
        del m["files"][f"receipts/{old_receipt_id}.json"]
        m["files"][f"receipts/{receipt['receipt_id']}.json"] = X.sha256_hex(new_bytes)
    rewrite_manifest(export.path, fix)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, SIGNATURE_INVALID)


def test_wrong_key_is_detected(stores, export) -> None:
    v = X.verify_export(export.path, generate_private_key().public_key())
    assert (v.ok, v.reason) == (False, SIGNATURE_INVALID)


def test_altered_journal_head_in_manifest_is_detected(stores, export) -> None:
    rewrite_manifest(export.path, lambda m: m["credits"].__setitem__("store_journal_head_sha256", "ab" * 32))
    assert stores.verify(export.path).reason == X.EXPORT_ANCHOR_MISMATCH  # anchor in manifest disagrees
    rewrite_manifest(export.path, lambda m: m["credits"]["anchor"].__setitem__("head_sha256", "ab" * 32))
    assert stores.verify(export.path, expected_journal_head=stores.credits.head_sha256).reason == X.EXPORT_ANCHOR_MISMATCH
    assert stores.verify(export.path).reason == X.EXPORT_ANCHOR_MISMATCH or stores.verify(export.path).ok is False


def test_altered_reconciliation_lists_are_detected(stores, export) -> None:
    rewrite_manifest(export.path, lambda m: m["reconciliation"].__setitem__("exported_events_unbilled", ["oct-3"]))
    assert stores.verify(export.path).reason == X.EXPORT_TOTALS_MISMATCH


def test_altered_summary_is_detected(stores, export) -> None:
    path = export.path / X.SUMMARY_FILE
    assert b"total 3644 cents" in path.read_bytes()
    path.write_bytes(path.read_bytes().replace(b"total 3644 cents", b"total 3600 cents"))
    assert stores.verify(export.path).reason == X.EXPORT_DIGEST_MISMATCH
    refresh_digest(export.path, X.SUMMARY_FILE)
    assert stores.verify(export.path).reason == X.EXPORT_DIGEST_MISMATCH  # does not render from the manifest


def test_non_canonical_or_altered_disclaimer_manifest_is_detected(stores, export) -> None:
    path = export.path / X.MANIFEST_FILE
    original = path.read_bytes()
    path.write_bytes(json.dumps(json.loads(original), indent=2).encode())
    assert stores.verify(export.path).reason == X.EXPORT_MALFORMED
    path.write_bytes(original)
    rewrite_manifest(export.path, lambda m: m.__setitem__("disclaimer", "verified and paid"))
    assert stores.verify(export.path).reason == X.EXPORT_MALFORMED


def test_every_single_byte_flip_of_the_manifest_is_refused(stores, export) -> None:
    path = export.path / X.MANIFEST_FILE
    original = path.read_bytes()
    for offset in range(len(original)):
        data = bytearray(original)
        data[offset] ^= 0x01
        path.write_bytes(bytes(data))
        v = stores.verify(export.path, expected_manifest_sha256=export.manifest_sha256)
        assert not v.ok, offset
    path.write_bytes(original)
    assert stores.verify(export.path, expected_manifest_sha256=export.manifest_sha256).ok


def test_single_byte_flips_in_records_are_refused(stores, export) -> None:
    for name in (X.METERING_FILE, X.CREDITS_FILE):
        path = export.path / name
        original = path.read_bytes()
        for offset in range(0, len(original), 97):
            data = bytearray(original)
            data[offset] ^= 0x01
            path.write_bytes(bytes(data))
            refresh_digest(export.path, name)
            assert not stores.verify(export.path).ok, (name, offset)
        path.write_bytes(original)
        refresh_digest(export.path, name)
    assert stores.verify(export.path).ok


# --- CLI --------------------------------------------------------------------------------------


def test_cli_generate_and_verify(stores, tmp_path) -> None:
    out, err = io.StringIO(), io.StringIO()
    code = X.main([
        "generate", "--metering", str(stores.root / "metering"), "--credits", str(stores.root / "credits"),
        "--anchor", str(stores.store.path), "--key", str(stores.pem), "--year", "2026", "--month", "10",
        "--out", str(tmp_path / "out"), "--generated-at", GENERATED_AT,
    ], out=out, err=err)
    assert code == 0, err.getvalue()
    text = out.getvalue()
    manifest_sha = [ln.split(": ")[1] for ln in text.splitlines() if ln.startswith("manifest sha256")][0]
    export_dir = tmp_path / "out" / "export-2026-10"
    assert manifest_sha == X.sha256_hex((export_dir / X.MANIFEST_FILE).read_bytes())
    out2 = io.StringIO()
    assert X.main(["verify", str(export_dir), "--key", str(stores.pem), "--expected-manifest-sha256", manifest_sha,
                   "--expected-journal-head", stores.credits.head_sha256], out=out2) == 0
    assert out2.getvalue().startswith("VERIFIED")
    out3 = io.StringIO()
    assert X.main(["verify", str(export_dir), "--key", str(stores.pem), "--json"], out=out3) == 0
    assert json.loads(out3.getvalue())["ok"] is True
    # second generate refused; verify of a tampered export exits 1; bad key exits 3
    err2 = io.StringIO()
    assert X.main(["generate", "--metering", str(stores.root / "metering"), "--credits", str(stores.root / "credits"),
                   "--anchor", str(stores.store.path), "--key", str(stores.pem), "--year", "2026", "--month", "10",
                   "--out", str(tmp_path / "out"), "--generated-at", GENERATED_AT], out=io.StringIO(), err=err2) == 1
    assert X.EXPORT_EXISTS in err2.getvalue()
    _flip_file(export_dir / X.SUMMARY_FILE)
    out4 = io.StringIO()
    assert X.main(["verify", str(export_dir), "--key", str(stores.pem)], out=out4) == 1
    assert out4.getvalue().startswith("REFUSED " + X.EXPORT_DIGEST_MISMATCH)
    (tmp_path / "bad.pem").write_bytes(b"not a key")
    assert X.main(["verify", str(export_dir), "--key", str(tmp_path / "bad.pem")], out=io.StringIO(), err=io.StringIO()) == 3


# --- hygiene ------------------------------------------------------------------------------------


def test_export_module_imports_no_network_modules() -> None:
    tree = ast.parse(Path(X.__file__).read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    assert not names & {"socket", "http", "urllib", "ssl", "requests", "httpx", "subprocess"}


def test_reason_codes_are_distinct_and_new() -> None:
    from singulant_proof.metering import credits, ledger, refusal

    codes = {
        X.STORE_UNRECOVERED, X.EXPORT_EXISTS, X.EXPORT_FILE_MISSING, X.EXPORT_MALFORMED, X.EXPORT_MANIFEST_MISMATCH,
        X.EXPORT_DIGEST_MISMATCH, X.EXPORT_UNLISTED_FILE, X.EXPORT_RECORD_OUTSIDE_PERIOD, X.EXPORT_DUPLICATE_ENTRY,
        X.EXPORT_CHAIN_BROKEN, X.EXPORT_TOTALS_MISMATCH, X.EXPORT_ANCHOR_MISMATCH,
    }
    assert len(codes) == 12
    existing = {credits.INSUFFICIENT_CREDIT, credits.OP_ID_CONFLICT, credits.UNKNOWN_DEBIT, credits.REFUND_ACCOUNT_MISMATCH,
                credits.REFUND_EXCEEDS_DEBIT, ledger.EVENT_ID_CONFLICT, refusal.AMOUNT_ALTERED, refusal.SUBJECT_ALTERED,
                refusal.RECORD_REPLAYED, refusal.RECORD_EXPIRED, refusal.RECORD_NOT_YET_VALID, refusal.RECORD_UNKNOWN, SIGNATURE_INVALID}
    assert not codes & existing


def test_fixtures_contain_no_customer_data(stores, tmp_path) -> None:
    """Scan the human-meaningful content (not Base64 signatures, whose random bytes can spell anything)."""
    res = stores.generate(2026, 10, tmp_path / "out")
    texts = [(res.path / X.SUMMARY_FILE).read_text(), (res.path / X.MANIFEST_FILE).read_text()]
    for rfile in (res.path / "receipts").iterdir():
        receipt = json.loads(rfile.read_bytes())
        texts.append(json.dumps(receipt["record"]))
    for line in (res.path / X.CREDITS_FILE).read_bytes().split(b"\n"):
        if line:
            texts.append(line.decode())
    text = "\n".join(texts).lower()
    for token in ("@", "exampleperson", "examplecity", "gmail", "phone", "ssn", "card", "customer"):
        assert token not in text, token
    assert all(acct.startswith("acct-") for acct in res.manifest["credits"]["end_balances_cents"])
    assert all(e.startswith(("sep-", "oct-", "nov-")) for e in json.loads((res.path / X.MANIFEST_FILE).read_bytes())["reconciliation"]["exported_events_debited_in_other_periods"] + ["oct-x"])


# --- review corrections: hostile nesting and manifest path confinement ------------------------------------

import os
import subprocess
import sys

DEEP = b"[" * 10_000 + b"0" + b"]" * 10_000  # 20,001 bytes, 10,000 nested arrays


def _env_for_cli() -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(Path(X.__file__).resolve().parents[2]),
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    return env


def _cli_verify(export_dir: Path, pem: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "singulant_proof.metering.export", "verify", str(export_dir), "--key", str(pem)],
        capture_output=True, text=True, env=_env_for_cli(), timeout=120,
    )


def test_deeply_nested_manifest_is_a_structured_refusal_in_api_and_cli(stores, export) -> None:
    (export.path / X.MANIFEST_FILE).write_bytes(DEEP)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED)
    assert "nested deeper" in v.message
    done = _cli_verify(export.path, stores.pem)
    assert done.returncode == 1
    assert done.stdout.startswith("REFUSED " + X.EXPORT_MALFORMED)
    assert "Traceback" not in done.stderr and "RecursionError" not in done.stderr and done.stderr == ""


@pytest.mark.parametrize(
    "payload", [DEEP, b"{" * 10_000, b"[" * 100_000, DEEP + b"\n", b'{"version":' + DEEP + b"}"],
    ids=["deep-arrays", "open-braces", "100k-open-brackets", "deep-arrays-newline", "deep-inside-object"],
)
def test_hostile_manifest_shapes_never_raise(stores, export, payload) -> None:
    (export.path / X.MANIFEST_FILE).write_bytes(payload)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED)


def test_deep_nesting_inside_a_valid_manifest_is_refused_at_the_bound(stores, export) -> None:
    """A manifest that parses but nests beyond the bound is refused before any recursive step."""
    rewrite_manifest(export.path, lambda m: m.__setitem__("files", {**m["files"], "x": json.loads("[" * 70 + "]" * 70)}))
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED)


def test_deeply_nested_metering_or_credit_line_is_refused_without_traceback(stores, export) -> None:
    for name in (X.METERING_FILE, X.CREDITS_FILE):
        path = export.path / name
        original = path.read_bytes()
        path.write_bytes(original + DEEP + b"\n")
        refresh_digest(export.path, name)
        v = stores.verify(export.path)
        assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED), name
        done = _cli_verify(export.path, stores.pem)
        assert done.returncode == 1 and "Traceback" not in done.stderr, name
        path.write_bytes(original)
        refresh_digest(export.path, name)
    assert stores.verify(export.path).ok


def test_deeply_nested_receipt_bytes_inside_a_ledger_line_are_refused(stores, export) -> None:
    import base64
    path = export.path / X.METERING_FILE
    line = {"event_id": "deep", "submitted_sha256": "0" * 64, "record_sha256": "0" * 64, "receipt_id": "0" * 64,
            "receipt_b64": base64.b64encode(DEEP).decode("ascii")}
    path.write_bytes(path.read_bytes() + canonical_bytes(line) + b"\n")
    refresh_digest(export.path, X.METERING_FILE)
    v = stores.verify(export.path)
    assert not v.ok and v.reason in (X.EXPORT_MALFORMED, SIGNATURE_INVALID)


def test_deeply_nested_store_line_is_refused_by_generation(stores, tmp_path) -> None:
    ledger = stores.root / "metering" / "ledger.jsonl"
    ledger.write_bytes(ledger.read_bytes() + DEEP + b"\n")
    with pytest.raises(X.ExportError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == X.EXPORT_MALFORMED


def test_deeply_nested_anchor_file_is_refused(stores, tmp_path) -> None:
    stores.store.path.write_bytes(DEEP + b"\n")
    with pytest.raises(AnchorError) as exc:
        stores.generate(2026, 10, tmp_path / "out")
    assert exc.value.reason == "ANCHOR_MALFORMED"
    with pytest.raises(AnchorError):
        AnchoredCreditLedger(stores.root / "credits", stores.store)


def test_legitimate_export_still_verifies_through_the_cli_after_the_corrections(stores, export) -> None:
    done = _cli_verify(export.path, stores.pem)
    assert done.returncode == 0 and done.stdout.startswith("VERIFIED") and done.stderr == ""


# path confinement


class _ReadSpy:
    """Records every path the verifier reads, by wrapping the verifier's single read helper."""

    def __init__(self, monkeypatch) -> None:
        self.paths: list[Path] = []
        original = X._read_limited

        def spy(path: Path) -> bytes:
            self.paths.append(Path(path).resolve())
            return original(path)

        monkeypatch.setattr(X, "_read_limited", spy)

    def read_outside(self, export_dir: Path) -> list[Path]:
        root = export_dir.resolve()
        return [p for p in self.paths if not p.is_relative_to(root)]


def _plant_sentinel(export_dir: Path, rel: str = "../outside.txt") -> tuple[Path, bytes]:
    data = b"SYNTHETIC SENTINEL: this file lives outside the export and must never be read by the verifier\n"
    target = (export_dir / rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return target, data


def test_manifest_path_traversal_is_refused_and_the_outside_file_is_never_read(stores, export, monkeypatch) -> None:
    sentinel, data = _plant_sentinel(export.path)
    rewrite_manifest(export.path, lambda m: m["files"].__setitem__("../outside.txt", X.sha256_hex(data)))
    spy = _ReadSpy(monkeypatch)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED)
    assert "not an export file" in v.message
    assert spy.read_outside(export.path) == []
    assert sentinel.resolve() not in spy.paths
    assert spy.paths == [(export.path / X.MANIFEST_FILE).resolve()]  # only the manifest was opened before refusal


@pytest.mark.parametrize(
    "name",
    [
        "../outside.txt", "/etc/hostname", "receipts/../../outside.txt", "receipts/../summary.txt", "./metering.jsonl",
        "metering.jsonl/", "receipts/notes.txt", "receipts/" + "A" * 64 + ".json", "receipts/" + "a" * 63 + ".json",
        "receipts/" + "a" * 64 + ".JSON", "receipts/sub/" + "a" * 64 + ".json", "receipts", "", "manifest.json",
        "summary.txt\x00", "..\\outside.txt", "receipts/" + "a" * 64 + ".json/",
    ],
)
def test_every_non_export_path_in_the_manifest_is_refused_before_any_read(stores, export, monkeypatch, name) -> None:
    sentinel, data = _plant_sentinel(export.path)
    rewrite_manifest(export.path, lambda m: m["files"].__setitem__(name, X.sha256_hex(data)))
    spy = _ReadSpy(monkeypatch)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED), name
    assert spy.read_outside(export.path) == [], name
    assert len(spy.paths) == 1, name  # the manifest only


def test_listed_path_rule_is_exact() -> None:
    assert X.listed_path_is_allowed("metering.jsonl") and X.listed_path_is_allowed("receipts/" + "0" * 64 + ".json")
    for bad in ("manifest.json", "receipts/" + "0" * 64, "receipts/" + "g" * 64 + ".json", 5, None, "receipts/" + "0" * 64 + ".json\n"):
        assert not X.listed_path_is_allowed(bad), bad


def test_symlinked_receipt_pointing_outside_is_refused_even_with_matching_bytes(stores, export, monkeypatch) -> None:
    """The classic escape: a correctly named receipt entry that is a link to a file outside the export."""
    rfile = next((export.path / "receipts").iterdir())
    outside = export.path.parent / "outside-receipt.json"
    outside.write_bytes(rfile.read_bytes())  # identical bytes, so the digest check alone would pass
    rfile.unlink()
    os.symlink(outside, rfile)
    spy = _ReadSpy(monkeypatch)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED)
    assert "symbolic link" in v.message
    assert outside.resolve() not in spy.paths


def test_symlinked_receipts_directory_is_refused(stores, export, monkeypatch) -> None:
    receipts = export.path / "receipts"
    outside_dir = export.path.parent / "outside-receipts"
    shutil.move(str(receipts), str(outside_dir))
    os.symlink(outside_dir, receipts, target_is_directory=True)
    spy = _ReadSpy(monkeypatch)
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED)
    assert not any(p.is_relative_to(outside_dir.resolve()) for p in spy.paths)


def test_symlinked_root_file_and_manifest_are_refused(stores, export) -> None:
    summary = export.path / X.SUMMARY_FILE
    outside = export.path.parent / "outside-summary.txt"
    outside.write_bytes(summary.read_bytes())
    summary.unlink()
    os.symlink(outside, summary)
    assert stores.verify(export.path).reason == X.EXPORT_MALFORMED
    summary.unlink()
    shutil.copy(outside, summary)
    assert stores.verify(export.path).ok
    manifest = export.path / X.MANIFEST_FILE
    outside_manifest = export.path.parent / "outside-manifest.json"
    outside_manifest.write_bytes(manifest.read_bytes())
    manifest.unlink()
    os.symlink(outside_manifest, manifest)
    assert stores.verify(export.path).reason == X.EXPORT_MALFORMED


def test_unlisted_symlink_or_subdirectory_inside_the_export_is_refused(stores, export) -> None:
    os.symlink(export.path / X.SUMMARY_FILE, export.path / "alias.txt")
    assert stores.verify(export.path).reason in (X.EXPORT_MALFORMED, X.EXPORT_UNLISTED_FILE)
    (export.path / "alias.txt").unlink()
    (export.path / "extra").mkdir()
    (export.path / "extra" / "x").write_bytes(b"x")
    assert stores.verify(export.path).reason == X.EXPORT_UNLISTED_FILE


def test_cli_refuses_traversal_without_reading_outside(stores, export) -> None:
    sentinel, data = _plant_sentinel(export.path)
    rewrite_manifest(export.path, lambda m: m["files"].__setitem__("../outside.txt", X.sha256_hex(data)))
    os.chmod(sentinel, 0)  # unreadable: an attempt to open it would fail loudly rather than silently pass
    try:
        done = _cli_verify(export.path, stores.pem)
    finally:
        os.chmod(sentinel, 0o644)
    assert done.returncode == 1 and done.stdout.startswith("REFUSED " + X.EXPORT_MALFORMED) and "Traceback" not in done.stderr


# --- review correction: nested manifest schema -----------------------------------------------------------

ALTERNATIVES = [None, True, False, 0, 1, -1, 2**60, "x", "", "0", [], {}, [None], [1], ["a", "a"], {"k": 1}]
# Fields describing the stores at generation time; not checkable from the export alone, bound by the retained digest.
INFORMATIONAL = {"store_ledger_entries", "store_ledger_file_sha256", "store_journal_entries", "generated_at", "file_sha256"}


def _paths(obj, prefix=()):
    """Every path to a value inside a JSON object, sections included."""
    yield prefix
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _paths(v, prefix + (i,))


def _set_path(obj, path, value):
    target = obj
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value


def _del_path(obj, path):
    target = obj
    for key in path[:-1]:
        target = target[key]
    del target[path[-1]]


def test_reviewer_reproductions_credits_null_and_reconciliation_list_null(stores, export) -> None:
    for mutate in (
        lambda m: m.__setitem__("credits", None),
        lambda m: m["reconciliation"].__setitem__("exported_events_debited_in_other_periods", None),
    ):
        original = (export.path / X.MANIFEST_FILE).read_bytes()
        rewrite_manifest(export.path, mutate)
        v = stores.verify(export.path)
        assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED)
        done = _cli_verify(export.path, stores.pem)
        assert done.returncode == 1
        assert done.stdout.startswith("REFUSED " + X.EXPORT_MALFORMED), done.stdout
        assert done.stderr == "" and "Traceback" not in done.stderr
        (export.path / X.MANIFEST_FILE).write_bytes(original)
    assert stores.verify(export.path).ok


def test_every_manifest_value_replaced_by_every_alternative_type_is_a_structured_refusal(stores, export) -> None:
    """Systematic probe: each nested value (sections included) replaced by each alternative JSON value.
    No case may raise; every case must be refused, and a wrong shape must be named EXPORT_MALFORMED."""
    original = (export.path / X.MANIFEST_FILE).read_bytes()
    base = json.loads(original)
    cases = malformed = informational = 0
    for path in list(_paths(base)):
        if not path or path[0] == "files" and len(path) == 2:
            continue  # file digests are covered by the digest tests; root replacement by the shape tests
        for alt in ALTERNATIVES:
            m = json.loads(original)
            _set_path(m, path, alt)
            try:
                mutated = canonical_bytes(m) + b"\n"
            except Exception:  # a value the canonicalizer refuses is not a manifest at all
                continue
            if mutated == original:
                continue  # the alternative happens to equal the legitimate value (e.g. a count that is already 1)
            (export.path / X.MANIFEST_FILE).write_bytes(mutated)
            cases += 1
            v = stores.verify(export.path)  # must not raise
            assert isinstance(v, X.Verification), (path, alt)
            if v.ok:
                # Only a well-typed change to a store-level informational field (e.g. the store's line count at
                # generation) can pass without the retained digest; the retained digest must then catch it.
                assert path[-1] in INFORMATIONAL, (path, alt)
                with_digest = stores.verify(export.path, expected_manifest_sha256=export.manifest_sha256)
                assert (with_digest.ok, with_digest.reason) == (False, X.EXPORT_MANIFEST_MISMATCH), (path, alt)
                informational += 1
            elif v.reason == X.EXPORT_MALFORMED:
                malformed += 1
    (export.path / X.MANIFEST_FILE).write_bytes(original)
    assert cases > 600 and malformed > cases // 2 and informational < 20, (cases, malformed, informational)
    assert stores.verify(export.path).ok
    print(f"probe: {cases} cases, {malformed} EXPORT_MALFORMED, {informational} informational caught by retained digest")


def test_every_missing_manifest_key_is_refused_as_malformed(stores, export) -> None:
    original = (export.path / X.MANIFEST_FILE).read_bytes()
    base = json.loads(original)
    removed = 0
    for path in list(_paths(base)):
        if not path or not isinstance(path[-1], str) or path[0] == "files" or (len(path) >= 2 and path[-2] in ("by_subject_cents", "start_balances_cents", "end_balances_cents")):
            continue
        m = json.loads(original)
        _del_path(m, path)
        (export.path / X.MANIFEST_FILE).write_bytes(canonical_bytes(m) + b"\n")
        v = stores.verify(export.path)
        assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED), path
        removed += 1
    (export.path / X.MANIFEST_FILE).write_bytes(original)
    assert removed >= 40, removed


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m["metering"].__setitem__("by_subject_cents", [["proof.verify", "1"]]),
        lambda m: m["metering"]["by_subject_cents"].__setitem__("proof.verify", 3500),
        lambda m: m["credits"].__setitem__("counts", {"purchase": 1}),
        lambda m: m["credits"]["counts"].__setitem__("debit", "1"),
        lambda m: m["credits"].__setitem__("start_balances_cents", None),
        lambda m: m["credits"]["end_balances_cents"].__setitem__("acct-a", None),
        lambda m: m["credits"].__setitem__("anchor", {"head_sha256": "x"}),
        lambda m: m["credits"]["anchor"].__setitem__("entries", "11"),
        lambda m: m["credits"].__setitem__("first_seq", "4"),
        lambda m: m["credits"].__setitem__("residual_cents", 0),
        lambda m: m["reconciliation"].__setitem__("usage_debits_matched_in_period", True),
        lambda m: m["reconciliation"].__setitem__("exported_events_unbilled", [1]),
        lambda m: m["reconciliation"].__setitem__("exported_events_unbilled", "oct-3"),
        lambda m: m["period"].__setitem__("month", "10"),
        lambda m: m["period"].__setitem__("year", "2026"),
        lambda m: m.__setitem__("signer_fingerprint", 7),
        lambda m: m.__setitem__("files", []),
        lambda m: m["files"].__setitem__("metering.jsonl", 1),
    ],
    ids=["subject-map-as-list", "subject-cents-int", "counts-missing-kinds", "count-string", "start-balances-null",
         "end-balance-null", "anchor-partial", "anchor-entries-string", "first-seq-string", "residual-int",
         "matched-bool", "unbilled-int-member", "unbilled-string", "month-string", "year-string", "fingerprint-int",
         "files-list", "digest-int"],
)
def test_representative_wrong_types_are_refused_via_api_and_cli(stores, export, mutate) -> None:
    try:
        rewrite_manifest(export.path, mutate)
    except Exception:
        pytest.skip("value not representable in canonical JSON")
    v = stores.verify(export.path)
    assert (v.ok, v.reason) == (False, X.EXPORT_MALFORMED), v.message
    done = _cli_verify(export.path, stores.pem)
    assert done.returncode == 1 and done.stdout.startswith("REFUSED " + X.EXPORT_MALFORMED) and done.stderr == ""


def test_manifest_shape_checker_accepts_a_legitimate_manifest_and_names_the_offending_field(stores, export) -> None:
    manifest = json.loads((export.path / X.MANIFEST_FILE).read_bytes())
    X.check_manifest_shape(manifest)  # no exception
    manifest["credits"]["anchor"]["entries"] = -1
    with pytest.raises(X.ExportError) as exc:
        X.check_manifest_shape(manifest)
    assert exc.value.reason == X.EXPORT_MALFORMED and "credits.anchor.entries" in str(exc.value)
