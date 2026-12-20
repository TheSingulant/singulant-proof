"""Five-checkpoint crash and recovery verification with real process termination (M1 Task 6).

Every test here kills a child process with SIGKILL at a named checkpoint of
the accepted Task 2 ledger or Task 3 credit journal and judges the on-disk
state from processes that never shared memory with it. See
``crash_harness.py`` for the protocol. A raised exception is never used as a
stand-in for termination in this module.

Platform note: the harness needs POSIX signals and is run on Linux, where
``/proc`` also supplies evidence (process state and open files at the halt).
On other platforms the module is skipped with the reason stated rather than
approximated.
"""

from __future__ import annotations

import ast
import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from tests.metering import crash_harness as H

pytestmark = pytest.mark.skipif(
    os.name != "posix",
    reason="Task 6 terminates children with SIGKILL and inspects /proc; not approximated on non-POSIX platforms",
)

SEEDS = (1, 2, 3)
PRIORS = (0, 2)


def _explain(out: H.Outcome) -> str:
    return "\n".join(f"{c.name}: expected {c.expected} actual {c.actual}" for c in out.failures())


def _run(tmp_path: Path, sc: H.Scenario) -> H.Outcome:
    return H.run_scenario(tmp_path / sc.label.replace(":", "_"), sc)


# --- the matrix ------------------------------------------------------------------


@pytest.mark.parametrize("prior", PRIORS)
@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("checkpoint", H.LEDGER_CHECKPOINTS)
def test_ledger_checkpoint_survives_process_kill(tmp_path, checkpoint, seed, prior) -> None:
    out = _run(tmp_path, H.Scenario("ledger", checkpoint, seed, prior))
    assert out.child["halted_at"] == checkpoint
    assert out.child["returncode"] == -signal.SIGKILL
    assert out.ok, _explain(out)


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("checkpoint", H.CREDIT_CHECKPOINTS)
def test_usage_to_credit_checkpoint_debits_exactly_once(tmp_path, checkpoint, seed) -> None:
    out = _run(tmp_path, H.Scenario("credit", checkpoint, seed, 1))
    assert out.child["halted_at"] == checkpoint
    assert out.child["returncode"] == -signal.SIGKILL
    assert out.ok, _explain(out)
    # The one recorded usage event is debited exactly once across crash, recovery and two retries.
    assert out.retry["credits"]["usage_debits"].count(H.make_record(seed, 1)["event_id"]) == 1
    assert out.retry["credits"]["second_retry_status"] == "DUPLICATE"


def test_no_crash_run_passes_the_same_judgement(tmp_path) -> None:
    """The judgement is not tuned to crashes: an uninterrupted run satisfies it too."""
    for kind in ("ledger", "credit"):
        out = _run(tmp_path, H.Scenario(kind, H.NO_CRASH, 1, 1))
        assert out.child.get("completed") == "RECORDED"
        assert out.ok, _explain(out)


# --- the termination is real ------------------------------------------------------


def test_child_is_a_separate_process_killed_by_sigkill_while_holding_the_ledger_open(tmp_path) -> None:
    out = _run(tmp_path, H.Scenario("ledger", "C2", 1, 0))
    assert out.child["pid"] != os.getpid()
    assert out.child["signal"] == "SIGKILL"
    assert out.child["returncode"] == -signal.SIGKILL
    assert out.child["process_gone"] is True
    assert out.recover["pid"] not in (os.getpid(), out.child["pid"])
    assert out.retry["pid"] not in (os.getpid(), out.child["pid"], out.recover["pid"])
    if Path("/proc").exists():
        before = out.child["before_kill"]
        assert "sleeping" in before["state"].lower()
        # At C2 the child is mid-line: the ledger file is open for append when it is killed.
        assert any(f.endswith("ledger/ledger.jsonl") for f in before["open_files"]), before["open_files"]


def test_recovery_process_has_no_memory_of_the_child(tmp_path) -> None:
    """The recovering process learns the event only from disk: it never acknowledges and never signs."""
    out = _run(tmp_path, H.Scenario("ledger", "C3", 2, 1))
    assert out.ok, _explain(out)
    trace = H.read_trace(tmp_path / out.scenario.label.replace(":", "_"))
    # The child traced its own fsyncs; the recovery and retry processes are not instrumented and
    # must not have added an acknowledgement (ack.log is the external record).
    acks = [e for e in trace if e["kind"] == "ack"]
    assert len(acks) == 1  # only the prior event, acknowledged by the child before the crash
    assert len(out.after_retry["acks"]) == 1
    assert out.recover["ledger"]["acks_during_recovery"] == 0


# --- determinism -------------------------------------------------------------------


@pytest.mark.parametrize("checkpoint", ("C2", "C4"))
def test_runs_are_reproducible(tmp_path, checkpoint) -> None:
    a = H.run_scenario(tmp_path / "a", H.Scenario("ledger", checkpoint, 3, 1))
    b = H.run_scenario(tmp_path / "b", H.Scenario("ledger", checkpoint, 3, 1))
    assert a.ok and b.ok, _explain(a) + _explain(b)
    assert a.after_kill["ledger_bytes"] == b.after_kill["ledger_bytes"]
    assert a.after_retry["ledger_bytes"] == b.after_retry["ledger_bytes"]
    assert a.after_retry["receipts"] == b.after_retry["receipts"]
    assert a.after_kill["acks"] == b.after_kill["acks"]


def test_torn_tail_is_a_prefix_of_the_line_eventually_committed(tmp_path) -> None:
    out = _run(tmp_path, H.Scenario("ledger", "C2", 1, 2))
    assert out.ok, _explain(out)
    torn = out.after_kill["ledger_bytes"]
    final = out.after_retry["ledger_bytes"]
    assert len(torn) < len(final)
    assert final.startswith(torn)
    assert not torn.endswith(b"\n")
    assert final.count(b"\n") == 3
    # After recovery alone the torn bytes are gone and only the two prior lines remain.
    assert out.after_recover["ledger_bytes"] == b"".join(
        ln + b"\n" for ln in final.split(b"\n")[:2]
    )


# --- durable-write ordering ------------------------------------------------------------


def _index(trace, kind, needle=None):
    hits = [
        i for i, e in enumerate(trace)
        if e["kind"] == kind and (needle is None or any(needle in f for f in e["fields"]))
    ]
    assert hits, f"no trace event {kind} {needle}"
    return hits


def test_fsync_before_acknowledgement_before_receipt_file(tmp_path) -> None:
    """The protocol order the contract promises, observed from the child's own syscalls."""
    work = tmp_path / "w"
    out = H.run_scenario(work, H.Scenario("ledger", H.NO_CRASH, 1, 0))
    assert out.ok, _explain(out)
    trace = H.read_trace(work)
    c1, c2, c3, c4, c5 = (_index(trace, "checkpoint", c)[0] for c in ("C1", "C2", "C3", "C4", "C5"))
    ledger_fsync = _index(trace, "fsync", "ledger/ledger.jsonl")
    ack = _index(trace, "ack")[0]
    tmp_fsync = _index(trace, "fsync", "receipts/.tmp-")[0]
    replace = _index(trace, "replace")[0]
    receipts_dir_fsync = _index(trace, "fsync", "ledger/receipts")
    receipts_dir_fsync = [i for i in receipts_dir_fsync if trace[i]["fields"][0].endswith("/receipts")][0]

    assert c1 < c2 < ledger_fsync[0] < c3 < ack < c4 < tmp_fsync < replace < receipts_dir_fsync < c5
    assert len(ledger_fsync) == 1, "exactly one fsync of the ledger line"
    # Nothing is fsynced before C2 ends: the first durable step is the ledger line itself.
    assert min(_index(trace, "fsync")) > c2
    # The acknowledgement follows the fsync of the ledger line, never precedes it.
    assert ledger_fsync[0] < ack
    # The receipt file is renamed into place only after its temp file is fsynced.
    assert tmp_fsync < replace


def test_credit_journal_line_is_fsynced_before_cr3(tmp_path) -> None:
    work = tmp_path / "w"
    out = H.run_scenario(work, H.Scenario("credit", H.NO_CRASH, 1, 0))
    assert out.ok, _explain(out)
    trace = H.read_trace(work)
    cr1 = _index(trace, "checkpoint", "CR1")
    cr2 = _index(trace, "checkpoint", "CR2")
    cr3 = _index(trace, "checkpoint", "CR3")
    journal_fsync = _index(trace, "fsync", "credits/credits.jsonl")
    # purchase + one usage debit: two journal lines, each CR1 < CR2 < fsync < CR3
    assert len(cr1) == len(cr2) == len(cr3) == len(journal_fsync) == 2
    for a, b, f, c in zip(cr1, cr2, journal_fsync, cr3):
        assert a < b < f < c


# --- repeated crashes -----------------------------------------------------------------


def test_three_consecutive_crashes_leave_each_event_exactly_once(tmp_path) -> None:
    """C2 on e0, then C3 on e0 (after in-process recovery), then C4 on e1, then fresh recovery."""
    work = tmp_path / "w"
    seed = 2
    oracle = H.compute_oracle(work / "oracle", H.Scenario("ledger", "C4", seed, 1))
    first = H.spawn_child(work, H.Scenario("ledger", "C2", seed, 0))
    assert first["halted_at"] == "C2" and first["returncode"] == -signal.SIGKILL
    assert not H.capture(work)["ledger_bytes"].endswith(b"\n")  # torn
    second = H.spawn_child(work, H.Scenario("ledger", "C3", seed, 0))
    assert second["halted_at"] == "C3" and second["returncode"] == -signal.SIGKILL
    mid = H.capture(work)
    assert mid["ledger_bytes"] == oracle.ledger_lines[0]  # torn tail gone, e0 committed, not acked
    assert mid["acks"] == []
    third = H.spawn_child(work, H.Scenario("ledger", "C4", seed, 1))
    assert third["halted_at"] == "C4" and third["returncode"] == -signal.SIGKILL
    after = H.capture(work)
    assert after["ledger_bytes"] == b"".join(oracle.ledger_lines)
    assert len(after["acks"]) == 1 and after["acks"][0] == list(oracle.receipts.values())[1]

    sc = H.Scenario("ledger", "C4", seed, 1)
    rec = H.fresh_recover(work, sc)
    assert rec["ledger"]["integrity_error"] is None
    assert [e["event_id"] for e in rec["ledger"]["entries"]] == oracle.event_ids
    assert rec["ledger"]["acks_during_recovery"] == 0
    final = H.capture(work)
    assert final["receipts"] == {f"{rid}.json": data for rid, data in oracle.receipts.items()}
    retry = H.fresh_retry(work, sc)
    assert retry["retry"]["status"] == "DUPLICATE" and retry["retry"]["identical_to_committed_before_retry"]
    assert retry["entries"] == oracle.event_ids
    assert len(H.capture(work)["acks"]) == 1  # e0 stays unacknowledged; e1 acknowledged once
    for v in H.verify_receipts(work, seed):
        assert (v["exit"], v["signature"], v["validity"]) == (0, "VALID", "WITHIN_VALIDITY"), v


def test_same_event_retried_from_two_more_fresh_processes_changes_nothing(tmp_path) -> None:
    work = tmp_path / "w"
    sc = H.Scenario("ledger", "C4", 1, 1)
    out = H.run_scenario(work, sc)
    assert out.ok, _explain(out)
    before = H.capture(work)
    for _ in range(2):
        r = H.fresh_retry(work, sc)
        assert r["retry"]["status"] == "DUPLICATE" and r["retry"]["acks_during_retry"] == 0
        assert r["conflict"] == {"status": "REFUSED", "reason": "EVENT_ID_CONFLICT"}
    after = H.capture(work)
    assert after["ledger_bytes"] == before["ledger_bytes"]
    assert after["receipts"] == before["receipts"]
    assert after["acks"] == before["acks"]
    assert after["conflict_lines"] == before["conflict_lines"] + 2  # refusals are logged, nothing else moves


# --- adversarial: interference after a real crash ---------------------------------------


def _flip(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


def _crash(tmp_path: Path, sc: H.Scenario) -> Path:
    work = tmp_path / "w"
    work.mkdir()
    ev = H.spawn_child(work, sc)
    assert ev["halted_at"] == sc.checkpoint and ev["returncode"] == -signal.SIGKILL
    return work


def _assert_rejected_unchanged(work: Path, sc: H.Scenario, before: dict) -> str:
    rec = H.fresh_recover(work, sc)
    err = rec["ledger"]["integrity_error"]
    assert err, "recovery accepted an inconsistent store"
    after = H.capture(work)
    assert after["ledger_bytes"] == before["ledger_bytes"]
    assert after["receipts"] == before["receipts"]
    assert after["acks"] == before["acks"]
    assert rec["ledger"]["acks_during_recovery"] == 0
    return err


def test_corrupted_complete_line_after_crash_is_rejected_without_change(tmp_path) -> None:
    sc = H.Scenario("ledger", "C5", 1, 1)
    work = _crash(tmp_path, sc)
    ledger = work / "ledger" / "ledger.jsonl"
    first_line_len = ledger.read_bytes().index(b"\n")
    _flip(ledger, first_line_len // 3)  # inside the first (complete, prior) line
    before = H.capture(work)
    err = _assert_rejected_unchanged(work, sc, before)
    assert "ledger line 1" in err


def test_corrupt_line_plus_torn_tail_leaves_the_torn_tail_in_place(tmp_path) -> None:
    sc = H.Scenario("ledger", "C2", 1, 1)
    work = _crash(tmp_path, sc)
    ledger = work / "ledger" / "ledger.jsonl"
    raw = ledger.read_bytes()
    assert not raw.endswith(b"\n")  # torn
    _flip(ledger, 10)  # corrupt the complete line 1 (the "event_id" key region)
    before = H.capture(work)
    _assert_rejected_unchanged(work, sc, before)
    assert H.capture(work)["ledger_bytes"] == before["ledger_bytes"]  # torn tail not truncated


def test_altered_receipt_file_after_crash_is_not_repaired(tmp_path) -> None:
    sc = H.Scenario("ledger", "C5", 2, 0)
    work = _crash(tmp_path, sc)
    (rfile,) = (work / "ledger" / "receipts").iterdir()
    _flip(rfile, 40)
    before = H.capture(work)
    err = _assert_rejected_unchanged(work, sc, before)
    assert "differs from its ledger line" in err


def test_pretty_printed_receipt_file_is_an_integrity_failure(tmp_path) -> None:
    sc = H.Scenario("ledger", "C5", 2, 0)
    work = _crash(tmp_path, sc)
    (rfile,) = (work / "ledger" / "receipts").iterdir()
    rfile.write_bytes(json.dumps(json.loads(rfile.read_bytes()), indent=2).encode())
    before = H.capture(work)
    _assert_rejected_unchanged(work, sc, before)


def test_orphan_receipt_file_is_rejected_and_kept(tmp_path) -> None:
    sc = H.Scenario("ledger", "C5", 3, 0)
    work = _crash(tmp_path, sc)
    orphan = work / "ledger" / "receipts" / ("ab" * 32 + ".json")
    orphan.write_bytes(b'{"not":"recorded"}')
    before = H.capture(work)
    err = _assert_rejected_unchanged(work, sc, before)
    assert "no ledger line" in err and orphan.exists()


def test_duplicated_committed_line_is_rejected(tmp_path) -> None:
    sc = H.Scenario("ledger", "C5", 1, 0)
    work = _crash(tmp_path, sc)
    ledger = work / "ledger" / "ledger.jsonl"
    ledger.write_bytes(ledger.read_bytes() * 2)
    before = H.capture(work)
    err = _assert_rejected_unchanged(work, sc, before)
    assert "recorded twice" in err


def test_tmp_debris_is_removed_and_nothing_else_is_touched(tmp_path) -> None:
    sc = H.Scenario("ledger", "C3", 1, 1)
    work = _crash(tmp_path, sc)
    receipts = work / "ledger" / "receipts"
    committed = H.capture(work)
    (target_rid,) = [
        json.loads(ln)["receipt_id"] for ln in committed["ledger_bytes"].split(b"\n")[1:2] if ln
    ]
    debris_a = receipts / f".tmp-{target_rid}"
    debris_b = receipts / ".tmp-unrelated-garbage"
    debris_a.write_bytes(b"partial")
    debris_b.write_bytes(b"\x00\xff")
    rec = H.fresh_recover(work, sc)
    assert rec["ledger"]["integrity_error"] is None
    assert not debris_a.exists() and not debris_b.exists()
    after = H.capture(work)
    assert after["ledger_bytes"] == committed["ledger_bytes"]
    assert set(after["receipts"]) == {p for p in committed["receipts"]} | {f"{target_rid}.json"}
    oracle = H.compute_oracle(work / "oracle", sc)
    assert after["receipts"][f"{target_rid}.json"] == oracle.receipts[target_rid]
    assert after["acks"] == committed["acks"]


def test_corrupted_credit_journal_after_crash_is_rejected_without_change(tmp_path) -> None:
    sc = H.Scenario("credit", "CR3", 1, 1)
    work = _crash(tmp_path, sc)
    journal = work / "credits" / "credits.jsonl"
    raw = journal.read_bytes()
    assert raw.count(b"\n") == 3  # purchase, prior debit, target debit
    _flip(journal, raw.rindex(b'"amount"') + 12)  # inside the newest line's amount
    before = H.capture(work)
    rec = H.fresh_recover(work, sc)
    assert rec["credits"]["integrity_error"]
    assert rec["ledger"]["integrity_error"] is None  # the metering ledger is independent and intact
    after = H.capture(work)
    assert after["journal_bytes"] == before["journal_bytes"]
    assert after["ledger_bytes"] == before["ledger_bytes"]


def test_torn_credit_line_plus_corrupt_purchase_is_rejected_with_tail_kept(tmp_path) -> None:
    sc = H.Scenario("credit", "CR2", 2, 0)
    work = _crash(tmp_path, sc)
    journal = work / "credits" / "credits.jsonl"
    raw = journal.read_bytes()
    assert not raw.endswith(b"\n")
    _flip(journal, raw.index(b'"balance_after"') + 18)
    before = H.capture(work)
    rec = H.fresh_recover(work, sc)
    assert rec["credits"]["integrity_error"]
    assert H.capture(work)["journal_bytes"] == before["journal_bytes"]


# --- harness hygiene ------------------------------------------------------------------

TASK6_FILES = (Path(H.__file__), Path(__file__))


def test_task6_files_carry_no_isolation_tokens() -> None:
    """Every token the repository's isolation test forbids is absent as a substring, with no
    exemption, and the stricter standalone-token form of the two-character token is absent too."""
    from tests.test_isolation import FORBIDDEN

    standalone = re.compile("(?<![a-z0-9_])" + "r" + "3" + "(?![a-z0-9_])")
    for path in TASK6_FILES:
        text = path.read_text(encoding="utf-8").lower()
        for token in FORBIDDEN:
            assert token not in text, f"{path.name} contains {token!r}"
        assert standalone.search(text) is None, f"{path.name} contains the standalone two-character token"


def test_harness_imports_no_network_modules() -> None:
    tree = ast.parse(Path(H.__file__).read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    assert not names & {"socket", "http", "urllib", "ssl", "requests", "httpx", "asyncio"}
    assert "singulant_proof" in names


PLACEHOLDER_SECRETS = {
    "GITHUB_TOKEN": "ghp_synthetic_placeholder_not_a_token",
    "GH_TOKEN": "gho_synthetic_placeholder_not_a_token",
    "AWS_ACCESS_KEY_ID": "AKIASYNTHETICPLACEHOLDER",
    "AWS_SECRET_ACCESS_KEY": "synthetic/placeholder/secret/not/real",
    "AWS_SESSION_TOKEN": "synthetic-session-placeholder",
    "SYNTHETIC_TEST_API_KEY": "not-a-real-key",
    "LD_PRELOAD": "/nonexistent/synthetic-placeholder.so",
    "UNRELATED_INJECTED_RUNTIME_VAR": "should-not-propagate",
}
EXPLICIT_PYTHON_SETTINGS = {"PYTHONPATH", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE", "PYTHONUTF8", "PYTHONHASHSEED"}
PERMITTED_NAMES = set(H.ENV_ALLOWLIST) | EXPLICIT_PYTHON_SETTINGS


def _plant_placeholders(monkeypatch) -> None:
    for name, value in PLACEHOLDER_SECRETS.items():
        monkeypatch.setenv(name, value)


def test_child_env_is_an_explicit_allowlist_not_a_copy_of_the_runner_environment(monkeypatch) -> None:
    _plant_placeholders(monkeypatch)
    env = H.child_env()
    assert not set(env) & set(PLACEHOLDER_SECRETS), set(env) & set(PLACEHOLDER_SECRETS)
    assert set(env) <= PERMITTED_NAMES, set(env) - PERMITTED_NAMES
    assert env["PYTHONPATH"] == str(H.SRC_DIR)  # constructed, not inherited
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    for value in env.values():
        assert "placeholder" not in value and "synthetic" not in value.lower()


def test_every_subprocess_in_the_harness_is_started_with_child_env() -> None:
    """No Popen or run call in the harness can inherit the runner's environment."""
    tree = ast.parse(Path(H.__file__).read_text(encoding="utf-8"))
    calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
        and node.func.attr in ("Popen", "run", "call", "check_output", "check_call")
    ]
    assert len(calls) >= 3  # child, recover/retry, verifier
    for call in calls:
        env_kw = [kw for kw in call.keywords if kw.arg == "env"]
        assert env_kw, f"subprocess call at line {call.lineno} has no env="
        value = env_kw[0].value
        assert isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "child_env", (
            f"subprocess call at line {call.lineno} does not use child_env()"
        )
    # And the environment is never copied wholesale: no dict(os.environ) / os.environ.copy() anywhere.
    source = Path(H.__file__).read_text(encoding="utf-8")
    assert "dict(os.environ)" not in source and "os.environ.copy()" not in source


def test_probe_subprocess_sees_only_the_allowlisted_environment(monkeypatch) -> None:
    _plant_placeholders(monkeypatch)
    done = subprocess.run(
        [sys.executable, "-c", "import json, os; print(json.dumps(sorted(os.environ)))"],
        capture_output=True, env=H.child_env(), timeout=60, check=True,
    )
    names = set(json.loads(done.stdout))
    assert not names & set(PLACEHOLDER_SECRETS)
    assert names <= PERMITTED_NAMES, names - PERMITTED_NAMES


def test_no_inherited_secret_reaches_child_recovery_retry_or_verifier_during_a_real_kill(tmp_path, monkeypatch) -> None:
    """Placeholders planted in the runner; a real SIGKILL scenario runs; every process reports its
    environment names (the child also from the kernel's /proc view at the halt) and none carries them."""
    _plant_placeholders(monkeypatch)
    work = tmp_path / "w"
    out = H.run_scenario(work, H.Scenario("credit", "CR2", 4, 1))
    assert out.child["returncode"] == -signal.SIGKILL
    assert out.ok, _explain(out)

    seen: dict[str, set[str]] = {}
    trace = H.read_trace(work)
    (child_names,) = [set(e["fields"]) for e in trace if e["kind"] == "child_env_names"]
    seen["child (self-reported)"] = child_names
    if "env_names" in out.child.get("before_kill", {}):
        seen["child (/proc at halt)"] = set(out.child["before_kill"]["env_names"])
    seen["recover"] = set(out.recover["env_names"])
    seen["retry"] = set(out.retry["env_names"])
    probe = subprocess.run(
        [sys.executable, "-c", "import json, os; print(json.dumps(sorted(os.environ)))"],
        capture_output=True, env=H.child_env(), timeout=60, check=True,
    )
    seen["verifier-equivalent probe"] = set(json.loads(probe.stdout))
    for who, names in seen.items():
        assert not names & set(PLACEHOLDER_SECRETS), (who, names & set(PLACEHOLDER_SECRETS))
        assert names <= PERMITTED_NAMES, (who, names - PERMITTED_NAMES)
    assert "PYTHONPATH" in seen["recover"] and "PYTHONPATH" in seen["retry"]
    for v in out.verifier:
        assert (v["exit"], v["signature"]) == (0, "VALID")


def test_crash_scenarios_still_pass_with_a_poisoned_runner_environment(tmp_path, monkeypatch) -> None:
    _plant_placeholders(monkeypatch)
    for cp in ("C2", "C4"):
        out = _run(tmp_path, H.Scenario("ledger", cp, 5, 0))
        assert out.child["returncode"] == -signal.SIGKILL
        assert out.ok, _explain(out)
