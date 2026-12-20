"""Process-level crash and recovery harness (Milestone 1, Task 6).

Task 2 and Task 3 verify their crash checkpoints with an exception raised
from a hook. This harness verifies them with actual process termination: a
child process runs the genuine ``Ledger`` and ``CreditLedger`` code, stops
at one named checkpoint, is killed with ``SIGKILL`` by its parent, and the
on-disk state is then judged by processes that never shared memory with it.

Every scenario is deterministic from ``(kind, checkpoint, seed, prior)``:

- the Ed25519 signing key is derived from the seed (synthetic, labelled,
  never written to disk; the public key alone is written for the verifier);
- the records, the fixed clock and the credit operations are derived from
  the seed, so the receipt bytes, ledger lines and journal lines a run
  commits are reproducible, and an *oracle* run of the same production code
  in a scratch directory gives the expected bytes independently.

Processes per run (``run_scenario``):

1. ``child``    opens the store(s), submits ``prior`` events, then the target
                event, and halts at the target checkpoint by writing
                ``HALTED_AT <name>`` to stdout and sleeping. The parent sends
                ``SIGKILL``. The child's acknowledgement sink is a durable
                file outside the store (``ack.log``), so "acknowledged" is an
                externally observable fact and not an in-memory flag. The
                child also traces every ``os.fsync`` and ``os.replace`` to
                ``trace.log`` so the ordering of the durable-write protocol
                can be checked.
2. ``recover``  a fresh process opens the store(s): ``recover()`` runs; the
                process reports what it found (or the integrity error) and
                exits. It performs no submissions.
3. ``retry``    another fresh process opens the store(s) again and performs
                the retry of the target event, a conflicting reuse of its
                event id, and (credit kind) the retry of the usage debit and
                both reconciliations.
4. the Task 4 verifier CLI, one process per receipt file, with the public
   key written by the parent and a fixed ``--now``.

The parent judges each run against the frozen durability contract
(``ledger.py`` module docstring; ``credits.py`` module docstring) and
returns a row for the checkpoint matrix. ``python crash_harness.py matrix``
runs every checkpoint over several seeds and writes the matrix.

Nothing here is production code and nothing here changes the accepted
modules. No network, no real keys, no customer data: every account, event
and amount is synthetic.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import select
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
REPO_ROOT = HERE.parents[2]
SRC_DIR = REPO_ROOT / "src"

# --- deterministic synthetic material ---------------------------------------

VALIDITY = timedelta(days=30)  # harness value only; the ledger has no default
T0 = datetime(2026, 10, 20, 7, 0, 0, tzinfo=timezone.utc)
ACCOUNT = "acct-task6-synthetic"
FUND_CENTS = 1_000_000  # synthetic purchase that funds every debit in a run
VERIFY_NOW = "2026-10-20T08:00:00Z"  # inside every validity window (clocks are T0 + seed % 1000 seconds)

LEDGER_CHECKPOINTS = ("C1", "C2", "C3", "C4", "C5")
CREDIT_CHECKPOINTS = ("CREDIT_BEFORE_DEBIT", "CR1", "CR2", "CR3")
NO_CRASH = "NONE"
HALT_MARKER = "HALTED_AT "
DONE_MARKER = "COMPLETED "


def derive_private_key(seed: int):
    """Synthetic Ed25519 key, deterministic from the seed. Never a real key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    material = hashlib.sha256(f"singulant-proof task6 synthetic key seed {seed}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(material)


def fixed_clock(seed: int):
    moment = T0 + timedelta(seconds=seed % 1000)
    return lambda: moment


def make_record(seed: int, index: int) -> dict[str, Any]:
    amount = 100 + (seed * 37 + index * 11) % 900
    return {
        "event_id": f"t6-s{seed}-e{index:03d}",
        "subject": "proof.verify",
        "amount": str(amount),
        "details": {"seed": seed, "index": index, "synthetic": True},
    }


def conflicting_record(seed: int, index: int) -> dict[str, Any]:
    rec = make_record(seed, index)
    rec["amount"] = str(int(rec["amount"]) + 1)
    return rec


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- child-side instrumentation ------------------------------------------------


class _Trace:
    """Append-only event trace written with ``os.write`` so it survives SIGKILL."""

    def __init__(self, path: Path) -> None:
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)

    def __call__(self, kind: str, *fields: str) -> None:
        line = json.dumps({"t": time.monotonic_ns(), "kind": kind, "fields": list(fields)})
        os.write(self.fd, line.encode() + b"\n")


def _fd_path(fd: int) -> str:
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return f"fd:{fd}"


def install_tracing(trace: _Trace) -> None:
    """Record every fsync and rename the production code performs."""
    real_fsync = os.fsync
    real_replace = os.replace

    def traced_fsync(fd: int) -> None:
        real_fsync(fd)
        trace("fsync", _fd_path(fd))

    def traced_replace(src, dst, *args, **kwargs):
        real_replace(src, dst, *args, **kwargs)
        trace("replace", str(src), str(dst))

    os.fsync = traced_fsync  # type: ignore[assignment]
    os.replace = traced_replace  # type: ignore[assignment]


class DurableAckSink:
    """The external acknowledgement target: one fsynced line per call."""

    def __init__(self, path: Path, trace: _Trace | None = None) -> None:
        self.path = path
        self.trace = trace

    def __call__(self, data: bytes) -> None:
        line = json.dumps(
            {"sha256": sha256_hex(data), "receipt_b64": base64.b64encode(data).decode("ascii")}
        ).encode() + b"\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        if self.trace is not None:
            self.trace("ack", sha256_hex(data))


def read_acks(path: Path) -> list[bytes]:
    if not path.exists():
        return []
    out = []
    for raw in path.read_bytes().split(b"\n"):
        if raw:
            obj = json.loads(raw)
            data = base64.b64decode(obj["receipt_b64"], validate=True)
            if sha256_hex(data) != obj["sha256"]:
                raise ValueError("ack.log line does not hash to its sha256")
            out.append(data)
    return out


def _halt(name: str) -> None:
    """Announce the checkpoint and wait to be killed. Never returns."""
    os.write(1, f"{HALT_MARKER}{name}\n".encode())
    while True:
        time.sleep(3600)


def _ledger_hooks(trace: _Trace, target: str, is_target_event) -> dict:
    from singulant_proof.metering import ledger as L

    names = {
        "C1": L.CP1_BEFORE_WRITE,
        "C2": L.CP2_MID_WRITE,
        "C3": L.CP3_AFTER_WRITE_BEFORE_ACK,
        "C4": L.CP4_AFTER_ACK_BEFORE_PERSIST,
        "C5": L.CP5_AFTER_PERSIST,
    }

    def make(short: str):
        def hook() -> None:
            trace("checkpoint", short)
            if short == target and is_target_event():
                _halt(short)

        return hook

    return {hook_name: make(short) for short, hook_name in names.items()}


def _credit_hooks(trace: _Trace, target: str, armed) -> dict:
    from singulant_proof.metering import credits as C

    names = {"CR1": C.CR1_BEFORE_WRITE, "CR2": C.CR2_MID_WRITE, "CR3": C.CR3_AFTER_WRITE}

    def make(short: str):
        def hook() -> None:
            trace("checkpoint", short)
            if short == target and armed():
                _halt(short)

        return hook

    return {hook_name: make(short) for short, hook_name in names.items()}


def run_child(work: Path, kind: str, checkpoint: str, seed: int, prior: int) -> int:
    """The process that gets killed. Runs production code only."""
    from singulant_proof.metering.credits import CreditLedger
    from singulant_proof.metering.ledger import Ledger

    trace = _Trace(work / "trace.log")
    install_tracing(trace)
    trace("child_start", str(os.getpid()), kind, checkpoint, str(seed), str(prior))
    trace("child_env_names", *sorted(os.environ))
    key = derive_private_key(seed)
    clock = fixed_clock(seed)
    ack = DurableAckSink(work / "ack.log", trace)
    state = {"current": -1}

    def is_target_event() -> bool:
        return state["current"] == prior

    ledger_hooks = _ledger_hooks(trace, checkpoint, is_target_event) if kind == "ledger" else None
    ledger = Ledger(work / "ledger", key, VALIDITY, ack, clock=clock, hooks=ledger_hooks)

    receipts: list[bytes] = []
    for i in range(prior + 1):
        state["current"] = i
        res = ledger.submit(make_record(seed, i))
        if not res.ok or res.receipt_bytes is None:
            raise SystemExit(f"unexpected submit result {res.status}")
        receipts.append(res.receipt_bytes)
    state["current"] = -1

    if kind == "credit":
        armed = {"on": False}
        credits = CreditLedger(
            work / "credits",
            metering_public_key=key.public_key(),
            clock=clock,
            hooks=_credit_hooks(trace, checkpoint, lambda: armed["on"]),
        )
        credits.purchase(f"fund-s{seed}", ACCOUNT, str(FUND_CENTS))
        for i in range(prior):
            credits.debit_for_receipt(ACCOUNT, receipts[i])
        armed["on"] = True
        if checkpoint == "CREDIT_BEFORE_DEBIT":
            # Application-level point: usage recorded, acknowledged and persisted;
            # the debit for it has not been requested yet.
            trace("checkpoint", checkpoint)
            _halt(checkpoint)
        res2 = credits.debit_for_receipt(ACCOUNT, receipts[prior])
        os.write(1, f"{DONE_MARKER}{res2.status}\n".encode())
        return 0

    os.write(1, f"{DONE_MARKER}{res.status}\n".encode())
    return 0


# --- fresh-process recovery and retry -------------------------------------------


def _snapshot_dir(root: Path) -> dict[str, str]:
    """relative path -> sha256 of every file under root (empty if absent)."""
    if not root.exists():
        return {}
    return {
        str(p.relative_to(root)): sha256_hex(p.read_bytes())
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def run_recover(work: Path, kind: str, seed: int) -> dict[str, Any]:
    """Fresh process: open the store(s), let ``recover()`` run, report. No submissions."""
    from singulant_proof.metering.credits import CreditIntegrityError, CreditLedger
    from singulant_proof.metering.ledger import Ledger, LedgerIntegrityError

    key = derive_private_key(seed)
    clock = fixed_clock(seed)
    acks_before = len(read_acks(work / "ack.log"))
    report: dict[str, Any] = {"pid": os.getpid(), "env_names": sorted(os.environ), "ledger": {}, "credits": None}
    try:
        ledger = Ledger(work / "ledger", key, VALIDITY, DurableAckSink(work / "ack.log"), clock=clock)
    except LedgerIntegrityError as exc:
        report["ledger"] = {"integrity_error": str(exc)}
    else:
        report["ledger"] = {
            "integrity_error": None,
            "entries": [
                {"event_id": e.event_id, "receipt_id": e.receipt_id, "receipt_sha256": sha256_hex(e.receipt_bytes)}
                for e in ledger.entries()
            ],
        }
    report["ledger"]["acks_during_recovery"] = len(read_acks(work / "ack.log")) - acks_before
    report["ledger"]["files_after"] = _snapshot_dir(work / "ledger")

    if kind == "credit":
        try:
            credits = CreditLedger(work / "credits", metering_public_key=key.public_key(), clock=clock)
        except CreditIntegrityError as exc:
            report["credits"] = {"integrity_error": str(exc)}
        else:
            rep = credits.reconcile()
            report["credits"] = {
                "integrity_error": None,
                "entries": len(credits.entries()),
                "usage_debits": [e.event_id for e in credits.entries() if e.kind == "usage_debit"],
                "balance": credits.balance(ACCOUNT),
                "head_sha256": credits.head_sha256,
                "residual": rep.residual,
            }
            if report["ledger"].get("integrity_error") is None:
                xm = credits.reconcile_with_metering(ledger.entries())
                report["credits"]["with_metering"] = {
                    "matched": xm.matched,
                    "unbilled": list(xm.unbilled_event_ids),
                    "mismatches": list(xm.mismatches),
                }
        report["credits"]["files_after"] = _snapshot_dir(work / "credits")
    return report


def run_retry(work: Path, kind: str, seed: int, prior: int) -> dict[str, Any]:
    """Fresh process: retry the target event, attempt a conflicting reuse, retry the debit."""
    from singulant_proof.metering.credits import CreditLedger
    from singulant_proof.metering.ledger import Ledger

    key = derive_private_key(seed)
    clock = fixed_clock(seed)
    ack_path = work / "ack.log"
    report: dict[str, Any] = {"pid": os.getpid(), "env_names": sorted(os.environ)}
    ledger = Ledger(work / "ledger", key, VALIDITY, DurableAckSink(ack_path), clock=clock)
    committed = ledger.receipt_bytes(make_record(seed, prior)["event_id"])

    acks0 = len(read_acks(ack_path))
    retry = ledger.submit(make_record(seed, prior))
    acks1 = len(read_acks(ack_path))
    report["retry"] = {
        "status": retry.status,
        "receipt_sha256": sha256_hex(retry.receipt_bytes) if retry.receipt_bytes else None,
        "identical_to_committed_before_retry": (committed is not None and retry.receipt_bytes == committed),
        "acks_during_retry": acks1 - acks0,
    }
    conflict = ledger.submit(conflicting_record(seed, prior))
    report["conflict"] = {"status": conflict.status, "reason": conflict.reason}
    report["entries"] = [e.event_id for e in ledger.entries()]
    report["files_after"] = _snapshot_dir(work / "ledger")

    if kind == "credit":
        credits = CreditLedger(work / "credits", metering_public_key=key.public_key(), clock=clock)
        before = credits.balance(ACCOUNT)
        res = credits.debit_for_receipt(ACCOUNT, ledger.receipt_bytes(make_record(seed, prior)["event_id"]))
        again = credits.debit_for_receipt(ACCOUNT, ledger.receipt_bytes(make_record(seed, prior)["event_id"]))
        rep = credits.reconcile()
        xm = credits.reconcile_with_metering(ledger.entries())
        report["credits"] = {
            "balance_before_retry": before,
            "retry_status": res.status,
            "balance_after_retry": credits.balance(ACCOUNT),
            "second_retry_status": again.status,
            "entries": len(credits.entries()),
            "usage_debits": [e.event_id for e in credits.entries() if e.kind == "usage_debit"],
            "residual": rep.residual,
            "head_sha256": credits.head_sha256,
            "with_metering": {"matched": xm.matched, "unbilled": list(xm.unbilled_event_ids), "mismatches": list(xm.mismatches)},
            "files_after": _snapshot_dir(work / "credits"),
        }
    return report


# --- parent side ---------------------------------------------------------------


@dataclass(frozen=True)
class Scenario:
    kind: str  # "ledger" | "credit"
    checkpoint: str
    seed: int
    prior: int = 0

    @property
    def label(self) -> str:
        return f"{self.kind}:{self.checkpoint}:seed{self.seed}:prior{self.prior}"


@dataclass
class Oracle:
    """Expected bytes, computed by running the production code without crashes."""

    ledger_lines: list[bytes]
    receipts: dict[str, bytes]  # receipt_id -> bytes, in event order
    event_ids: list[str]
    journal_bytes: bytes | None = None
    final_balance: int | None = None


def compute_oracle(scratch: Path, sc: Scenario) -> Oracle:
    from singulant_proof.metering.credits import CreditLedger
    from singulant_proof.metering.ledger import Ledger

    key = derive_private_key(sc.seed)
    clock = fixed_clock(sc.seed)
    acks: list[bytes] = []
    ledger = Ledger(scratch / "ledger", key, VALIDITY, acks.append, clock=clock)
    receipts: dict[str, bytes] = {}
    event_ids: list[str] = []
    for i in range(sc.prior + 1):
        res = ledger.submit(make_record(sc.seed, i))
        assert res.receipt_bytes is not None and res.receipt_id is not None
        receipts[res.receipt_id] = res.receipt_bytes
        event_ids.append(res.event_id)
    data = ledger.ledger_path.read_bytes()
    lines = [ln + b"\n" for ln in data.split(b"\n")[:-1]]
    oracle = Oracle(lines, receipts, event_ids)
    if sc.kind == "credit":
        credits = CreditLedger(scratch / "credits", metering_public_key=key.public_key(), clock=clock)
        credits.purchase(f"fund-s{sc.seed}", ACCOUNT, str(FUND_CENTS))
        for rid in receipts:
            credits.debit_for_receipt(ACCOUNT, receipts[rid])
        oracle.journal_bytes = credits.journal_path.read_bytes()
        oracle.final_balance = credits.balance(ACCOUNT)
    return oracle


# Environment handed to every subprocess (child, recover, retry, verifier). It is
# built from an explicit allowlist, never by copying ``os.environ``: a token or
# credential present in the test runner's environment must not reach a process
# that is about to be killed, traced, or that writes files. The values below
# are the only inherited ones; everything else is constructed here.
ENV_ALLOWLIST = (
    "PATH",       # interpreter helpers; sys.executable itself is absolute
    "TMPDIR", "TEMP", "TMP",  # temporary-directory location, if the runner set one
    "LANG", "LC_ALL", "LC_CTYPE",  # locale for stdio; PYTHONUTF8 below fixes encodings anyway
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",  # required for the interpreter to start on Windows
)


def child_env() -> dict[str, str]:
    """Minimal environment for subprocesses: allowlisted values plus explicit Python settings."""
    env = {name: os.environ[name] for name in ENV_ALLOWLIST if name in os.environ}
    env["PYTHONPATH"] = str(SRC_DIR)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONHASHSEED"] = "0"
    return env


def _proc_state(pid: int) -> str | None:
    status = Path(f"/proc/{pid}/status")
    if not status.exists():
        return None
    for line in status.read_text().splitlines():
        if line.startswith("State:"):
            return line.split(":", 1)[1].strip()
    return None


def _proc_info(pid: int) -> dict[str, Any]:
    """Evidence that the child is alive and what it holds open, from /proc when present.

    The child writes its marker and then sleeps; between the two it is briefly
    runnable, so the state is sampled until it reads as sleeping (up to one
    second) before being recorded. The kill does not depend on this sample.
    """
    info: dict[str, Any] = {"pid": pid}
    state = _proc_state(pid)
    if state is not None:
        deadline = time.monotonic() + 1.0
        while "sleeping" not in state.lower() and time.monotonic() < deadline:
            time.sleep(0.01)
            state = _proc_state(pid) or state
        info["state"] = state
        environ = Path(f"/proc/{pid}/environ")
        try:
            # Names only, read from the kernel's view of the halted child; values are never recorded.
            info["env_names"] = sorted(
                entry.split(b"=", 1)[0].decode(errors="replace")
                for entry in environ.read_bytes().split(b"\0") if entry
            )
        except OSError:
            pass
        fds = Path(f"/proc/{pid}/fd")
        try:
            info["open_files"] = sorted(
                os.readlink(str(p)) for p in fds.iterdir() if not os.readlink(str(p)).startswith(("pipe:", "socket:", "anon_inode:", "/dev/"))
            )
        except OSError:
            pass
    return info


def _read_marker(proc: subprocess.Popen, timeout: float) -> str:
    """Read the child's single stdout line within ``timeout`` seconds."""
    assert proc.stdout is not None
    deadline = time.monotonic() + timeout
    buf = b""
    while time.monotonic() < deadline:
        ready, _, _ = select.select([proc.stdout], [], [], 0.05)
        if ready:
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            buf += chunk
            if b"\n" in buf:
                return buf.split(b"\n", 1)[0].decode()
        if proc.poll() is not None and not ready:
            break
    raise TimeoutError(f"child produced no marker within {timeout}s (stdout={buf!r})")


def spawn_child(work: Path, sc: Scenario, timeout: float = 60.0) -> dict[str, Any]:
    """Start the child, wait for the halt marker, SIGKILL it, and record evidence."""
    cmd = [
        sys.executable, str(HERE), "child", "--work", str(work), "--kind", sc.kind,
        "--checkpoint", sc.checkpoint, "--seed", str(sc.seed), "--prior", str(sc.prior),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env())
    evidence: dict[str, Any] = {"pid": proc.pid, "cmd": cmd[1:]}
    try:
        marker = _read_marker(proc, timeout)
    except TimeoutError:
        proc.kill()
        proc.wait()
        evidence["stderr"] = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        raise
    evidence["marker"] = marker
    if marker.startswith(HALT_MARKER):
        evidence["halted_at"] = marker[len(HALT_MARKER):]
        evidence["before_kill"] = _proc_info(proc.pid)
        if os.name == "posix":
            os.kill(proc.pid, signal.SIGKILL)
            evidence["signal"] = "SIGKILL"
        else:  # pragma: no cover - documented platform limitation
            proc.kill()
            evidence["signal"] = "TerminateProcess"
        proc.wait(timeout=30)
        evidence["returncode"] = proc.returncode
        evidence["killed_by_sigkill"] = proc.returncode == -signal.SIGKILL if os.name == "posix" else None
        try:
            os.kill(proc.pid, 0)
            evidence["process_gone"] = False
        except ProcessLookupError:
            evidence["process_gone"] = True
        except PermissionError:  # pragma: no cover
            evidence["process_gone"] = None
    else:
        proc.wait(timeout=30)
        evidence["completed"] = marker[len(DONE_MARKER):] if marker.startswith(DONE_MARKER) else marker
        evidence["returncode"] = proc.returncode
    if proc.stderr is not None:
        proc.stderr.close()
    if proc.stdout is not None:
        proc.stdout.close()
    return evidence


def _run_json(mode: str, work: Path, sc: Scenario, timeout: float = 60.0) -> dict[str, Any]:
    cmd = [
        sys.executable, str(HERE), mode, "--work", str(work), "--kind", sc.kind,
        "--checkpoint", sc.checkpoint, "--seed", str(sc.seed), "--prior", str(sc.prior),
    ]
    done = subprocess.run(cmd, capture_output=True, env=child_env(), timeout=timeout)
    if done.returncode != 0:
        raise RuntimeError(f"{mode} process failed ({done.returncode}): {done.stderr.decode(errors='replace')}")
    return json.loads(done.stdout.decode())


def fresh_recover(work: Path, sc: Scenario) -> dict[str, Any]:
    return _run_json("recover", work, sc)


def fresh_retry(work: Path, sc: Scenario) -> dict[str, Any]:
    return _run_json("retry", work, sc)


def verify_receipts(work: Path, seed: int) -> list[dict[str, Any]]:
    """Run the Task 4 verifier CLI, a separate process, over every receipt file."""
    from singulant_proof.metering.signing import public_key_pem

    pem_path = work / "public.pem"
    pem_path.write_bytes(public_key_pem(derive_private_key(seed).public_key()))
    results = []
    receipts_dir = work / "ledger" / "receipts"
    files = sorted(receipts_dir.iterdir()) if receipts_dir.exists() else []
    for path in files:
        cmd = [
            sys.executable, "-m", "singulant_proof.metering.verify", str(path),
            "--key", str(pem_path), "--now", VERIFY_NOW, "--json",
        ]
        done = subprocess.run(cmd, capture_output=True, env=child_env(), timeout=60)
        out = json.loads(done.stdout.decode()) if done.stdout.strip().startswith(b"{") else {}
        results.append(
            {
                "file": path.name,
                "exit": done.returncode,
                "signature": out.get("signature"),
                "validity": out.get("validity"),
                "disclaimer_present": "verifies receipt integrity and signer identity only" in done.stdout.decode(),
            }
        )
    return results


# --- state capture and judgement ----------------------------------------------


def capture(work: Path) -> dict[str, Any]:
    ledger_path = work / "ledger" / "ledger.jsonl"
    receipts_dir = work / "ledger" / "receipts"
    journal = work / "credits" / "credits.jsonl"
    conflicts = work / "ledger" / "conflicts.jsonl"
    receipts = {}
    if receipts_dir.exists():
        for p in sorted(receipts_dir.iterdir()):
            receipts[p.name] = p.read_bytes()
    return {
        "ledger_bytes": ledger_path.read_bytes() if ledger_path.exists() else b"",
        "receipts": receipts,
        "acks": read_acks(work / "ack.log"),
        "journal_bytes": journal.read_bytes() if journal.exists() else None,
        "conflict_lines": (conflicts.read_bytes().count(b"\n") if conflicts.exists() else 0),
        "files": {**{f"ledger/{k}": v for k, v in _snapshot_dir(work / "ledger").items()},
                  **{f"credits/{k}": v for k, v in _snapshot_dir(work / "credits").items()}},
    }


@dataclass
class Check:
    name: str
    expected: str
    actual: str
    ok: bool


@dataclass
class Outcome:
    scenario: Scenario
    child: dict[str, Any]
    after_kill: dict[str, Any]
    recover: dict[str, Any]
    after_recover: dict[str, Any]
    retry: dict[str, Any]
    after_retry: dict[str, Any]
    verifier: list[dict[str, Any]]
    checks: list[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    def failures(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]


def _describe_ledger_state(state: dict[str, Any], oracle: Oracle, prior: int) -> str:
    prior_bytes = b"".join(oracle.ledger_lines[:prior])
    full = b"".join(oracle.ledger_lines[: prior + 1])
    line = oracle.ledger_lines[prior]
    lb = state["ledger_bytes"]
    if lb == prior_bytes:
        ledger = f"{prior} committed line(s); target line absent"
    elif lb == prior_bytes + line[: len(line) // 2]:
        ledger = f"{prior} committed line(s) + torn tail ({len(line) // 2} of {len(line)} bytes, no newline)"
    elif lb == full:
        ledger = f"{prior + 1} committed line(s) incl. target"
    else:
        ledger = f"UNEXPECTED ledger bytes ({len(lb)} bytes)"
    target_rid = list(oracle.receipts)[prior]
    rfile = f"{target_rid[:12]}….json " + ("present" if f"{target_rid}.json" in state["receipts"] else "absent")
    acks = len(state["acks"])
    text = f"ledger: {ledger}; receipt file {rfile}; ack.log: {acks} ack(s)"
    journal = state.get("journal_bytes")
    if journal is not None:
        complete = journal.count(b"\n")
        torn = len(journal) - (journal.rfind(b"\n") + 1)
        text += f"; credits.jsonl: {complete} committed line(s)" + (f" + torn tail ({torn} bytes)" if torn else "")
    return text


def judge(sc: Scenario, oracle: Oracle, out: Outcome) -> None:
    """Fill ``out.checks`` from the frozen contract. Appends, never raises."""
    P = sc.prior
    cp = sc.checkpoint
    checks = out.checks

    def add(name: str, expected: Any, actual: Any) -> None:
        checks.append(Check(name, repr(expected), repr(actual), expected == actual))

    prior_bytes = b"".join(oracle.ledger_lines[:P])
    line = oracle.ledger_lines[P]
    full = prior_bytes + line
    target_rid = list(oracle.receipts)[P]
    target_receipt = oracle.receipts[target_rid]
    prior_files = {f"{rid}.json" for rid in list(oracle.receipts)[:P]}

    # 0. The termination really happened.
    add("child.halted_at", cp if cp != NO_CRASH else None, out.child.get("halted_at"))
    if cp != NO_CRASH:
        add("child.killed_by_sigkill", True, out.child.get("killed_by_sigkill"))
        add("child.process_gone", True, out.child.get("process_gone"))
    add("recover.acks_during_recovery", 0, out.recover["ledger"].get("acks_during_recovery"))
    add("recover.integrity_error", None, out.recover["ledger"].get("integrity_error"))

    # 1. Durable state immediately after termination, by checkpoint.
    ak = out.after_kill
    if sc.kind == "ledger":
        expected_ledger = {"C1": prior_bytes, "C2": prior_bytes + line[: len(line) // 2],
                           "C3": full, "C4": full, "C5": full, NO_CRASH: full}[cp]
        add("after_kill.ledger_bytes", sha256_hex(expected_ledger), sha256_hex(ak["ledger_bytes"]))
        expected_files = prior_files | ({f"{target_rid}.json"} if cp in ("C5", NO_CRASH) else set())
        add("after_kill.receipt_files", sorted(expected_files), sorted(ak["receipts"]))
        expected_acks = P + (1 if cp in ("C4", "C5", NO_CRASH) else 0)
        add("after_kill.ack_count", expected_acks, len(ak["acks"]))
        if cp in ("C4", "C5", NO_CRASH):
            add("after_kill.last_ack_is_target_receipt", True, ak["acks"][-1] == target_receipt if ak["acks"] else False)
    else:
        add("after_kill.ledger_bytes", sha256_hex(full), sha256_hex(ak["ledger_bytes"]))
        add("after_kill.ack_count", P + 1, len(ak["acks"]))
        assert oracle.journal_bytes is not None
        jlines = [ln + b"\n" for ln in oracle.journal_bytes.split(b"\n")[:-1]]  # purchase + P+1 debits
        before_debit = b"".join(jlines[: 1 + P])
        debit_line = jlines[1 + P]
        expected_journal = {
            "CREDIT_BEFORE_DEBIT": before_debit,
            "CR1": before_debit,
            "CR2": before_debit + debit_line[: len(debit_line) // 2],
            "CR3": before_debit + debit_line,
            NO_CRASH: before_debit + debit_line,
        }[cp]
        add("after_kill.journal_bytes", sha256_hex(expected_journal), sha256_hex(ak["journal_bytes"] or b""))

    # 2. State after recovery alone (fresh process, no submissions).
    ar = out.after_recover
    add("after_recover.ledger_bytes", sha256_hex(prior_bytes if cp in ("C1", "C2") else full), sha256_hex(ar["ledger_bytes"]))
    recovered_files = prior_files | (set() if cp in ("C1", "C2") else {f"{target_rid}.json"})
    add("after_recover.receipt_files", sorted(recovered_files), sorted(ar["receipts"]))
    for name, data in ar["receipts"].items():
        add(f"after_recover.receipt_bytes[{name[:12]}]", sha256_hex(oracle.receipts[name[:-5]]), sha256_hex(data))
    add("after_recover.entry_count", P if cp in ("C1", "C2") else P + 1,
        len(out.recover["ledger"].get("entries", [])))
    add("after_recover.ack_count_unchanged", len(ak["acks"]), len(ar["acks"]))

    # 3. Retry from another fresh process.
    rt = out.retry["retry"]
    add("retry.status", "RECORDED" if cp in ("C1", "C2") else "DUPLICATE", rt["status"])
    add("retry.receipt_bytes_identical_to_oracle", sha256_hex(target_receipt), rt["receipt_sha256"])
    if cp not in ("C1", "C2"):
        add("retry.identical_to_committed", True, rt["identical_to_committed_before_retry"])
    add("retry.acks_during_retry", 1 if cp in ("C1", "C2") else 0, rt["acks_during_retry"])
    add("conflict.status", "REFUSED", out.retry["conflict"]["status"])
    add("conflict.reason", "EVENT_ID_CONFLICT", out.retry["conflict"]["reason"])

    # 4. Final state: identical for every checkpoint.
    af = out.after_retry
    add("final.ledger_bytes", sha256_hex(full), sha256_hex(af["ledger_bytes"]))
    add("final.entry_count", P + 1, len(out.retry["entries"]))
    add("final.event_ids", oracle.event_ids, out.retry["entries"])
    add("final.receipt_files", sorted(prior_files | {f"{target_rid}.json"}), sorted(af["receipts"]))
    for name, data in af["receipts"].items():
        add(f"final.receipt_bytes[{name[:12]}]", sha256_hex(oracle.receipts[name[:-5]]), sha256_hex(data))
    final_acks = P + (0 if cp == "C3" else 1)
    add("final.ack_count", final_acks, len(af["acks"]))
    add("final.conflict_log_lines", 1, af["conflict_lines"])
    add("verifier.count", P + 1, len(out.verifier))
    for v in out.verifier:
        add(f"verifier[{v['file'][:12]}]", (0, "VALID", "WITHIN_VALIDITY", True),
            (v["exit"], v["signature"], v["validity"], v["disclaimer_present"]))

    # 5. Accounting (credit kind): one usage debit per event, never two.
    if sc.kind == "credit":
        assert oracle.journal_bytes is not None and oracle.final_balance is not None
        rc = out.recover["credits"]
        add("credits.recover.integrity_error", None, rc.get("integrity_error"))
        debited_after_recover = P + (1 if cp in ("CR3", NO_CRASH) else 0)
        add("credits.after_recover.usage_debits", debited_after_recover, len(rc.get("usage_debits", [])))
        add("credits.after_recover.residual", 0, rc.get("residual"))
        if cp in ("CR3", NO_CRASH):
            add("credits.after_recover.balance", oracle.final_balance, rc.get("balance"))
            add("credits.after_recover.unbilled", [], rc.get("with_metering", {}).get("unbilled"))
        else:
            target_amount = int(make_record(sc.seed, P)["amount"])
            add("credits.after_recover.balance", oracle.final_balance + target_amount, rc.get("balance"))
            add("credits.after_recover.unbilled", [oracle.event_ids[P]], rc.get("with_metering", {}).get("unbilled"))
        add("credits.after_recover.mismatches", [], rc.get("with_metering", {}).get("mismatches"))
        cr = out.retry["credits"]
        add("credits.retry.status", "DUPLICATE" if cp in ("CR3", NO_CRASH) else "RECORDED", cr["retry_status"])
        add("credits.second_retry.status", "DUPLICATE", cr["second_retry_status"])
        add("credits.final.balance", oracle.final_balance, cr["balance_after_retry"])
        add("credits.final.usage_debits", oracle.event_ids, cr["usage_debits"])
        add("credits.final.journal_bytes", sha256_hex(oracle.journal_bytes), sha256_hex(af["journal_bytes"] or b""))
        add("credits.final.residual", 0, cr["residual"])
        add("credits.final.with_metering", {"matched": P + 1, "unbilled": [], "mismatches": []}, cr["with_metering"])


def run_scenario(work: Path, sc: Scenario) -> Outcome:
    """One complete crash, recovery, retry and verification cycle with judgement."""
    work.mkdir(parents=True, exist_ok=True)
    oracle = compute_oracle(work / "oracle", sc)
    child = spawn_child(work, sc)
    after_kill = capture(work)
    recover = fresh_recover(work, sc)
    after_recover = capture(work)
    retry = fresh_retry(work, sc)
    after_retry = capture(work)
    verifier = verify_receipts(work, sc.seed)
    out = Outcome(sc, child, after_kill, recover, after_recover, retry, after_retry, verifier)
    judge(sc, oracle, out)
    out.after_kill["description"] = _describe_ledger_state(after_kill, oracle, sc.prior)
    return out


def read_trace(work: Path) -> list[dict[str, Any]]:
    path = work / "trace.log"
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_bytes().split(b"\n") if ln]


# --- matrix --------------------------------------------------------------------

RECOVERY_ACTION = {
    "C1": "none required (nothing written)",
    "C2": "torn tail truncated; event absent",
    "C3": "missing receipt file re-created from the fsynced line",
    "C4": "missing receipt file re-created from the fsynced line",
    "C5": "none required (validated, unchanged)",
    "CREDIT_BEFORE_DEBIT": "none required; metering entry reported unbilled",
    "CR1": "none required (journal unchanged); entry reported unbilled",
    "CR2": "torn journal tail truncated; entry reported unbilled",
    "CR3": "none required (journal validated, chain intact)",
    NO_CRASH: "none",
}

ACK_BEHAVIOUR = {
    "C1": "not acknowledged; acknowledged once on retry",
    "C2": "not acknowledged; acknowledged once on retry",
    "C3": "committed but never acknowledged (recovery never acknowledges; retry is DUPLICATE and does not acknowledge)",
    "C4": "acknowledged exactly once before the crash; no second acknowledgement",
    "C5": "acknowledged exactly once before the crash; no second acknowledgement",
}


def matrix_row(out: Outcome) -> dict[str, Any]:
    sc = out.scenario
    cp = sc.checkpoint
    if sc.kind == "ledger":
        accounting = "n/a (metering only)"
        ack = ACK_BEHAVIOUR[cp]
    else:
        rc = out.recover.get("credits") or {}
        cr = out.retry.get("credits") or {}
        accounting = (
            f"usage debits after recovery: {len(rc.get('usage_debits', []))}; retry of debit: {cr.get('retry_status')}; "
            f"second retry: {cr.get('second_retry_status')}; final balance {cr.get('balance_after_retry')} cents; "
            f"residual {cr.get('residual')}"
        )
        ack = "metering event acknowledged once before the crash (receipt complete); no second acknowledgement"
    rt = out.retry["retry"]
    return {
        "scenario": sc.label,
        "kind": sc.kind,
        "checkpoint": cp,
        "seed": sc.seed,
        "prior": sc.prior,
        "termination": f"{cp}: child pid {out.child.get('pid')} halted ({out.child.get('before_kill', {}).get('state', '?')}), "
                       f"{out.child.get('signal')}, returncode {out.child.get('returncode')}",
        "durable_state_after_termination": out.after_kill.get("description", ""),
        "recovery_action": RECOVERY_ACTION[cp],
        "post_recovery_entry_count": len(out.recover["ledger"].get("entries", [])),
        "final_entry_count": len(out.retry["entries"]),
        "receipt_byte_identity": "identical to oracle" if all(
            c.ok for c in out.checks if "receipt_bytes" in c.name
        ) else "DIFFERS",
        "acknowledgement": ack,
        "accounting_effect": accounting,
        "retry_result": f"{rt['status']}; bytes identical: {rt['receipt_sha256'] is not None and all(c.ok for c in out.checks if c.name.startswith('retry.receipt'))}; "
                        f"acks during retry: {rt['acks_during_retry']}; conflicting reuse: {out.retry['conflict']['status']} {out.retry['conflict']['reason']}",
        "verifier": f"{sum(1 for v in out.verifier if v['exit'] == 0 and v['signature'] == 'VALID')}/{len(out.verifier)} receipts VALID",
        "open_files_at_halt": out.child.get("before_kill", {}).get("open_files", []),
        "pass": out.ok,
        "failures": [asdict(c) for c in out.failures()],
    }


def run_matrix(out_dir: Path, seeds: list[int], priors: list[int]) -> dict[str, Any]:
    import tempfile

    rows = []
    with tempfile.TemporaryDirectory(prefix="task6-matrix-") as tmp:
        base = Path(tmp)
        for seed in seeds:
            for prior in priors:
                for cp in LEDGER_CHECKPOINTS:
                    sc = Scenario("ledger", cp, seed, prior)
                    rows.append(matrix_row(run_scenario(base / sc.label.replace(":", "_"), sc)))
            for cp in CREDIT_CHECKPOINTS:
                sc = Scenario("credit", cp, seed, 1)
                rows.append(matrix_row(run_scenario(base / sc.label.replace(":", "_"), sc)))
    result = {
        "python": sys.version,
        "platform": sys.platform,
        "seeds": seeds,
        "priors": priors,
        "rows": rows,
        "all_pass": all(r["pass"] for r in rows),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "crash_matrix.json").write_text(json.dumps(result, indent=2, sort_keys=True))
    (out_dir / "crash_matrix.md").write_text(render_matrix_md(result))
    return result


def render_matrix_md(result: dict[str, Any]) -> str:
    cols = [
        ("checkpoint", "Termination location"),
        ("durable_state_after_termination", "Durable state immediately after termination"),
        ("recovery_action", "Recovery action"),
        ("post_recovery_entry_count", "Post-recovery entry count"),
        ("receipt_byte_identity", "Receipt-byte identity"),
        ("acknowledgement", "Acknowledgment behavior"),
        ("accounting_effect", "Accounting effect"),
        ("retry_result", "Retry result"),
        ("pass", "Final pass/fail"),
    ]
    lines = [
        "# Task 6 crash and recovery matrix",
        "",
        f"Python {result['python'].split()[0]} on {result['platform']}; seeds {result['seeds']}; "
        f"prior-event counts {result['priors']}; {len(result['rows'])} runs; "
        f"all pass: {result['all_pass']}",
        "",
        "Every row: child killed with SIGKILL at the named checkpoint; recovery and retry in separate fresh processes; "
        "every receipt file re-verified by the Task 4 verifier CLI in its own process.",
        "",
        "| Scenario | " + " | ".join(h for _, h in cols) + " |",
        "|" + "---|" * (len(cols) + 1),
    ]
    for r in result["rows"]:
        cells = [r["scenario"]]
        for key, _ in cols:
            v = r[key]
            cells.append(("PASS" if v else "FAIL") if key == "pass" else str(v).replace("|", "\\|"))
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")
    lines.append("## Termination evidence")
    lines.append("")
    for r in result["rows"]:
        lines.append(f"- {r['scenario']}: {r['termination']}; open files at halt: {r['open_files_at_halt']}; {r['verifier']}")
    return "\n".join(lines) + "\n"


# --- entry point ------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    for mode in ("child", "recover", "retry"):
        p = sub.add_parser(mode)
        p.add_argument("--work", required=True)
        p.add_argument("--kind", choices=("ledger", "credit"), default="ledger")
        p.add_argument("--checkpoint", default=NO_CRASH)
        p.add_argument("--seed", type=int, default=1)
        p.add_argument("--prior", type=int, default=0)
    m = sub.add_parser("matrix")
    m.add_argument("--out", required=True)
    m.add_argument("--seeds", default="1,2,3")
    m.add_argument("--priors", default="0,2")
    args = parser.parse_args(argv)

    if args.mode == "child":
        return run_child(Path(args.work), args.kind, args.checkpoint, args.seed, args.prior)
    if args.mode == "recover":
        print(json.dumps(run_recover(Path(args.work), args.kind, args.seed)))
        return 0
    if args.mode == "retry":
        print(json.dumps(run_retry(Path(args.work), args.kind, args.seed, args.prior)))
        return 0
    result = run_matrix(Path(args.out), [int(s) for s in args.seeds.split(",")], [int(p) for p in args.priors.split(",")])
    print(f"{len(result['rows'])} runs; all pass: {result['all_pass']}")
    return 0 if result["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
