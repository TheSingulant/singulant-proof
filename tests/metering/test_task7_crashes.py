"""Real process termination for the Task 7 anchor protocol and export generation.

A child is killed with SIGKILL at each anchor-protocol checkpoint (after the
pending mark, mid journal write, after the journal commit but before the
anchor advances, after the anchor advances) and inside export generation
(before the manifest, after it but before the rename). Recovery, retry and
re-generation happen in fresh processes. The Task 6 harness supplies the
allowlisted child environment, the marker protocol and the kill.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from singulant_proof.metering import anchor as A
from singulant_proof.metering import export as X
from tests.metering import crash_harness as H
from tests.metering import task7_crash_child as C

pytestmark = pytest.mark.skipif(os.name != "posix", reason="SIGKILL-based tests; not approximated elsewhere")

CHILD = Path(C.__file__).resolve()
ANCHOR_CHECKPOINTS = ("AN1", "CR2", "AN2", "AN3")


def _spawn_and_kill(work: Path, mode: str, checkpoint: str, seed: int) -> dict:
    cmd = [sys.executable, str(CHILD), mode, "--work", str(work), "--checkpoint", checkpoint, "--seed", str(seed)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=H.child_env())
    try:
        marker = H._read_marker(proc, 60)
    except TimeoutError:
        proc.kill()
        proc.wait()
        raise AssertionError(proc.stderr.read().decode(errors="replace") if proc.stderr else "no marker")
    assert marker == f"{H.HALT_MARKER}{checkpoint}", marker
    info = H._proc_info(proc.pid)
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait(timeout=30)
    assert proc.returncode == -signal.SIGKILL
    with pytest.raises(ProcessLookupError):
        os.kill(proc.pid, 0)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            stream.close()
    return {"pid": proc.pid, "returncode": proc.returncode, "before_kill": info}


def _fresh(work: Path, mode: str, seed: int) -> dict:
    cmd = [sys.executable, str(CHILD), mode, "--work", str(work), "--seed", str(seed)]
    done = subprocess.run(cmd, capture_output=True, env=H.child_env(), timeout=120)
    assert done.returncode == 0, done.stderr.decode(errors="replace")
    return json.loads(done.stdout.decode())


def _anchor_oracle(tmp_path: Path, seed: int) -> tuple[bytes, dict]:
    """Journal bytes and anchor state after an uninterrupted fund + debit, built in this process."""
    work = tmp_path / "oracle"
    work.mkdir()
    receipt = C._receipt_bytes(work, seed)
    store = A.AnchorStore.initialize(work / "anchors" / "credits.anchor")
    credits = A.AnchoredCreditLedger(work / "credits", store, metering_public_key=C._key(seed).public_key(), clock=C._clock(seed))
    credits.purchase(f"fund-s{seed}", C.ACCOUNT, C.FUND)
    credits.debit_for_receipt(C.ACCOUNT, receipt)
    a = store.load()
    return credits.journal_path.read_bytes(), {"head": a.head_sha256, "entries": a.entries, "pending": a.pending_sha256}


# --- anchor protocol under SIGKILL -------------------------------------------------------------


@pytest.mark.parametrize("seed", (1, 2))
@pytest.mark.parametrize("checkpoint", ANCHOR_CHECKPOINTS)
def test_anchor_protocol_recovers_after_sigkill_at_every_window(tmp_path, checkpoint, seed) -> None:
    work = tmp_path / "w"
    work.mkdir()
    oracle_journal, oracle_anchor = _anchor_oracle(tmp_path, seed)
    oracle_lines = oracle_journal.split(b"\n")[:-1]
    debit_amount = int(H.make_record(seed, 0)["amount"])

    kill = _spawn_and_kill(work, "anchor-child", checkpoint, seed)
    journal = (work / "credits" / "credits.jsonl").read_bytes()
    anchor = A.AnchorStore(work / "anchors" / "credits.anchor").load()

    # Durable state immediately after the kill, by window.
    if checkpoint == "AN1":
        assert journal == oracle_lines[0] + b"\n"
        assert anchor.pending_sha256 == A.sha256_hex(oracle_lines[1]) and anchor.entries == 1
    elif checkpoint == "CR2":
        assert journal == oracle_lines[0] + b"\n" + oracle_lines[1][: (len(oracle_lines[1]) + 1) // 2]
        assert not journal.endswith(b"\n")
        assert anchor.pending_sha256 == A.sha256_hex(oracle_lines[1])
        assert any(f.endswith("credits/credits.jsonl") for f in kill["before_kill"].get("open_files", []))
    elif checkpoint == "AN2":
        assert journal == oracle_journal  # committed
        assert anchor.head_sha256 == A.sha256_hex(oracle_lines[0]) and anchor.pending_sha256 == A.sha256_hex(oracle_lines[1])
    else:
        assert journal == oracle_journal
        assert (anchor.head_sha256, anchor.entries, anchor.pending_sha256) == (oracle_anchor["head"], 2, None)

    # Fresh-process recovery, then retry.
    rep = _fresh(work, "anchor-reopen", seed)
    assert rep["pid"] not in (os.getpid(), kill["pid"])
    assert rep["anchor_error"] is None, rep["anchor_error"]
    assert rep["anchor_after_open"]["pending"] is None
    if checkpoint in ("AN1", "CR2"):
        assert rep["entries"] == 1 and rep["balance"] == int(C.FUND)
        assert rep["retry"]["status"] == "RECORDED"
    else:
        assert rep["entries"] == 2 and rep["balance"] == int(C.FUND) - debit_amount
        assert rep["retry"]["status"] == "DUPLICATE"
    assert rep["retry"]["second"] == "DUPLICATE"
    assert rep["retry"]["balance"] == int(C.FUND) - debit_amount  # debited exactly once in every window
    assert rep["retry"]["entries"] == 2 and rep["retry"]["residual"] == 0
    assert rep["anchor_matches_head"]
    assert (work / "credits" / "credits.jsonl").read_bytes() == oracle_journal  # final bytes identical to oracle
    final = A.AnchorStore(work / "anchors" / "credits.anchor").load()
    assert (final.head_sha256, final.entries, final.pending_sha256) == (oracle_anchor["head"], 2, None)
    assert not set(rep["env_names"]) & {"GITHUB_TOKEN", "GH_TOKEN", "AWS_SECRET_ACCESS_KEY"}


def test_tampering_in_the_an2_window_is_refused_by_the_fresh_process(tmp_path) -> None:
    work = tmp_path / "w"
    work.mkdir()
    _spawn_and_kill(work, "anchor-child", "AN2", 3)
    journal = work / "credits" / "credits.jsonl"
    lines = journal.read_bytes().split(b"\n")[:-1]
    amount = H.make_record(3, 0)["amount"].encode()
    assert b'"amount":"' + amount + b'"' in lines[-1]
    lines[-1] = lines[-1].replace(b'"amount":"' + amount + b'"', b'"amount":"1"')
    journal.write_bytes(b"\n".join(lines) + b"\n")
    before = journal.read_bytes()
    rep = _fresh(work, "anchor-reopen", 3)
    assert rep["anchor_error"]["reason"] == A.JOURNAL_HEAD_MISMATCH
    assert journal.read_bytes() == before
    assert A.AnchorStore(work / "anchors" / "credits.anchor").load().pending_sha256 is not None  # untouched


# --- export generation under SIGKILL -----------------------------------------------------------------


def _export_oracle(tmp_path: Path, seed: int) -> dict:
    work = tmp_path / "oracle"
    work.mkdir()
    C.build_stores(work, seed)
    res = X.generate_export(
        metering_root=work / "metering", credits_root=work / "credits", anchor_path=work / "anchors" / "credits.anchor",
        public_key=C._key(seed).public_key(), year=C.EXPORT_YEAR, month=C.EXPORT_MONTH, out_dir=work / "out",
        generated_at=C.GENERATED_AT,
    )
    return {"manifest_sha256": res.manifest_sha256, "files": H._snapshot_dir(res.path)}


@pytest.mark.parametrize("checkpoint", ("EX1", "EX2"))
def test_export_interrupted_by_sigkill_leaves_no_export_and_regenerates_identically(tmp_path, checkpoint) -> None:
    seed = 2
    work = tmp_path / "w"
    work.mkdir()
    oracle = _export_oracle(tmp_path, seed)
    _spawn_and_kill(work, "export-child", checkpoint, seed)
    out = work / "out"
    final = out / X.export_dir_name(C.EXPORT_YEAR, C.EXPORT_MONTH)
    tmp = out / f".tmp-{final.name}"
    assert not final.exists() and tmp.is_dir()
    assert (tmp / X.MANIFEST_FILE).exists() == (checkpoint == "EX2")
    rep = _fresh(work, "export-finish", seed)
    assert rep["final_existed"] is False and rep["tmp_existed"] is True
    if checkpoint == "EX1":
        assert rep["partial_verification"]["reason"] == X.EXPORT_FILE_MISSING
    else:
        assert rep["partial_verification"]["ok"] is True  # complete contents, only the rename was missing
    assert rep["stores_unchanged"] and rep["tmp_gone"]
    assert rep["manifest_sha256"] == oracle["manifest_sha256"]
    assert rep["files"] == oracle["files"]
    assert rep["verification"]["ok"] is True
    assert final.is_dir()


def test_export_completes_without_a_crash_too(tmp_path) -> None:
    work = tmp_path / "w"
    work.mkdir()
    cmd = [sys.executable, str(CHILD), "export-child", "--work", str(work), "--checkpoint", H.NO_CRASH, "--seed", "5"]
    done = subprocess.run(cmd, capture_output=True, env=H.child_env(), timeout=120)
    assert done.returncode == 0, done.stderr.decode(errors="replace")
    sha = done.stdout.decode().strip()[len(H.DONE_MARKER):]
    export_dir = work / "out" / X.export_dir_name(C.EXPORT_YEAR, C.EXPORT_MONTH)
    assert X.verify_export(export_dir, C._key(5).public_key(), expected_manifest_sha256=sha).ok
