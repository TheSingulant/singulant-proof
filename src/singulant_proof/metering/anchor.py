"""Independently retained credit-journal head anchor (Milestone 1, Task 7).

Why. The Task 3 journal is a hash chain, so every line except the newest is
committed to by its successor. The newest line is proven only by its own
SHA-256, the *head*. Task 3 lets a caller pass that head back as
``expected_head`` when reopening, but something has to retain it
independently of the journal, and it has to stay consistent with the journal
across crashes. This module is that something.

What is retained. An *anchor file*, outside the journal directory, holding
canonical JSON::

    {"version": 1, "head_sha256": H, "entries": n,
     "pending_sha256": P or null, "pending_entries": n+1 or null}

``head_sha256``/``entries`` describe the last journal state the anchor
vouches for. ``pending_sha256`` is the hash of the one line the writer is
about to commit. Every write of the anchor file is atomic (temp file, fsync,
rename, directory fsync), so the file is always one of its previous or its
new contents, never torn.

Protocol (``AnchoredCreditLedger``, a subclass that changes nothing in the
accepted journal format or recovery):

1. The journal line is computed by Task 3 exactly as before.
2. Before any journal byte is written, the anchor records
   ``pending_sha256 = sha256(line)``. Checkpoint ``AN1_after_pending``.
3. Task 3 appends and fsyncs the line (its CR2 mid-write checkpoint fires
   inside). Checkpoint ``AN2_after_journal_before_anchor_commit``.
4. The anchor is rewritten with ``head_sha256 = pending``, ``entries + 1``,
   no pending. Checkpoint ``AN3_after_anchor_commit``.

Opening (``AnchoredCreditLedger.__init__``), before Task 3 recovery runs and
before anything is mutated, the head of the complete journal lines is
compared with the anchor. Exactly three states are legitimate:

=====================================  ==========================================
journal head (complete lines)          meaning and action
=====================================  ==========================================
``== anchor.head``, no pending         consistent; open normally
``== anchor.head``, pending set        crashed before the line was durable (CR1,
                                       CR2, or the torn tail Task 3 truncates);
                                       open normally, then clear the pending mark
``== anchor.pending``                  crashed after the line was durable and
                                       before step 4; the line is exactly the one
                                       the anchor pre-committed to, so open
                                       normally and finalize the anchor
anything else                          refused: :class:`AnchorError`, nothing
                                       changed, the journal does not open
=====================================  ==========================================

So a crash between a journal commit and the anchor update never makes a
legitimately committed journal unrecoverable, and an altered newest line is
still refused: a tampered line n keeps ``prev_sha256`` pointing at line n-1,
but its own hash is neither the anchored head nor the pre-committed pending
hash. The same holds for lines appended without the anchor, lines removed,
and a journal replaced wholesale. A missing or malformed anchor is refused
too: the anchor is created only by the explicit :meth:`AnchorStore.initialize`
call for a journal with no lines, and never silently re-created.

The accepted Task 3 ``expected_head`` check is still used (the decided head
is passed to it), so the accepted replay validation runs on every open
exactly as before.

This proves that the newest journal entry is the one the single writer
committed. It does not protect an anchor file the attacker can also rewrite:
the anchor must be retained where the journal's writer cannot alter it in the
same act, and its own digest belongs in the Principal's independent record
(the Task 7 export manifest carries it for that purpose).
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.credits import GENESIS_SHA256, JOURNAL_FILE, CreditLedger

ANCHOR_VERSION = 1

# Reason codes (new, distinct from every accepted code).
ANCHOR_MISSING = "ANCHOR_MISSING"
ANCHOR_MALFORMED = "ANCHOR_MALFORMED"
JOURNAL_HEAD_MISMATCH = "JOURNAL_HEAD_MISMATCH"

AN1_AFTER_PENDING = "AN1_after_pending"
AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT = "AN2_after_journal_before_anchor_commit"
AN3_AFTER_ANCHOR_COMMIT = "AN3_after_anchor_commit"

_HEX = frozenset("0123456789abcdef")
_FIELDS = frozenset({"version", "head_sha256", "entries", "pending_sha256", "pending_entries"})
_TMP_PREFIX = ".tmp-"
_SAFE_INT_MAX = 2**53 - 1
_MAX_ANCHOR_BYTES = 4096  # a legitimate anchor is well under 300 bytes
_MAX_ANCHOR_NESTING = 8  # total bracket count of a legitimate anchor is 1


class AnchorError(RuntimeError):
    """The anchor is missing, malformed, or disagrees with the journal; nothing was changed."""

    def __init__(self, reason: str, message: str) -> None:
        self.reason = reason
        super().__init__(f"{reason}: {message}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in _HEX for c in value)


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _SAFE_INT_MAX


@dataclass(frozen=True)
class Anchor:
    head_sha256: str
    entries: int
    pending_sha256: str | None
    pending_entries: int | None
    file_sha256: str  # digest of the anchor file bytes as read

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": ANCHOR_VERSION,
            "head_sha256": self.head_sha256,
            "entries": self.entries,
            "pending_sha256": self.pending_sha256,
            "pending_entries": self.pending_entries,
        }


def journal_head_from_bytes(data: bytes) -> tuple[str, int, bool]:
    """``(head, complete_line_count, has_torn_tail)`` of raw journal bytes.

    The head is, by the Task 3 definition, the SHA-256 of the last complete
    line's bytes (without its newline), or the genesis value for no lines.
    This reads nothing but bytes: it is what the anchor is compared against
    before any validation or mutation.
    """
    complete_len = data.rfind(b"\n") + 1
    lines = data[:complete_len].split(b"\n")[:-1] if complete_len else []
    head = sha256_hex(lines[-1]) if lines else GENESIS_SHA256
    return head, len(lines), complete_len != len(data)


class AnchorStore:
    """One anchor file. Reads are strict; writes are atomic."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)

    @property
    def path(self) -> Path:
        return self._path

    @classmethod
    def initialize(cls, path: str | os.PathLike[str]) -> "AnchorStore":
        """Create the anchor for a journal that has no lines yet. Refuses to overwrite."""
        store = cls(path)
        if store._path.exists():
            raise AnchorError(ANCHOR_MALFORMED, f"anchor file already exists at {store._path.name}; not overwritten")
        store._path.parent.mkdir(parents=True, exist_ok=True)
        store._write(Anchor(GENESIS_SHA256, 0, None, None, "").as_dict())
        return store

    def exists(self) -> bool:
        return self._path.exists()

    def load(self) -> Anchor:
        if not self._path.exists():
            raise AnchorError(ANCHOR_MISSING, "no anchor file; the journal cannot be opened without its independently retained head")
        if self._path.is_symlink():
            raise AnchorError(ANCHOR_MALFORMED, "anchor file is a symbolic link")
        data = self._path.read_bytes()
        if len(data) > _MAX_ANCHOR_BYTES:
            raise AnchorError(ANCHOR_MALFORMED, f"anchor file exceeds {_MAX_ANCHOR_BYTES} bytes")
        if data.count(b"{") + data.count(b"[") > _MAX_ANCHOR_NESTING:
            # A legitimate anchor is one flat object; refuse hostile depth before any recursive parser runs.
            raise AnchorError(ANCHOR_MALFORMED, "anchor file nests too deeply")
        try:
            obj = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise AnchorError(ANCHOR_MALFORMED, f"anchor file is not valid JSON: {type(exc).__name__}") from exc
        if not isinstance(obj, dict) or set(obj) != _FIELDS:
            raise AnchorError(ANCHOR_MALFORMED, "anchor file has an unexpected field set")
        try:
            if canonical_bytes(obj) + b"\n" != data:
                raise AnchorError(ANCHOR_MALFORMED, "anchor file is not in canonical form")
        except (CanonicalizationError, RecursionError, ValueError, TypeError) as exc:
            raise AnchorError(ANCHOR_MALFORMED, f"anchor file cannot be canonicalized: {type(exc).__name__}") from exc
        if obj["version"] != ANCHOR_VERSION:
            raise AnchorError(ANCHOR_MALFORMED, "unsupported anchor version")
        if not _is_hex64(obj["head_sha256"]) or not _is_count(obj["entries"]):
            raise AnchorError(ANCHOR_MALFORMED, "head_sha256 or entries malformed")
        pending, pending_entries = obj["pending_sha256"], obj["pending_entries"]
        if (pending is None) != (pending_entries is None):
            raise AnchorError(ANCHOR_MALFORMED, "pending_sha256 and pending_entries must be set together")
        if pending is not None:
            if not _is_hex64(pending) or not _is_count(pending_entries) or pending_entries != obj["entries"] + 1:
                raise AnchorError(ANCHOR_MALFORMED, "pending fields malformed")
            if pending == obj["head_sha256"]:
                raise AnchorError(ANCHOR_MALFORMED, "pending hash equals the anchored head")
        if obj["entries"] == 0 and obj["head_sha256"] != GENESIS_SHA256:
            raise AnchorError(ANCHOR_MALFORMED, "zero entries must anchor the genesis head")
        if obj["entries"] > 0 and obj["head_sha256"] == GENESIS_SHA256:
            raise AnchorError(ANCHOR_MALFORMED, "a non-empty journal cannot anchor the genesis head")
        return Anchor(obj["head_sha256"], obj["entries"], pending, pending_entries, sha256_hex(data))

    # --- writes (each atomic) ---------------------------------------------------
    def set_pending(self, head: str, entries: int, pending: str) -> None:
        self._write(Anchor(head, entries, pending, entries + 1, "").as_dict())

    def commit(self, head: str, entries: int) -> None:
        self._write(Anchor(head, entries, None, None, "").as_dict())

    def _write(self, obj: dict[str, Any]) -> None:
        data = canonical_bytes(obj) + b"\n"
        tmp = self._path.parent / f"{_TMP_PREFIX}{self._path.name}"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path)
        fd = os.open(self._path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


class AnchoredCreditLedger(CreditLedger):
    """Task 3 credit ledger whose head is retained in an :class:`AnchorStore`.

    Opening refuses (``AnchorError``) unless the journal head is the anchored
    head or the anchor's pre-committed pending hash. Every journal line is
    pre-committed to the anchor before it is written and the anchor is
    advanced after the line is fsynced. The accepted journal format, policy
    and recovery are untouched; ``expected_head`` is supplied from the anchor
    decision so the accepted check runs as well.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        anchor: AnchorStore,
        *,
        metering_public_key: Ed25519PublicKey | None = None,
        clock: Callable[[], datetime] | None = None,
        hooks: dict[str, Callable[[], None]] | None = None,
    ) -> None:
        if not isinstance(anchor, AnchorStore):
            raise TypeError("anchor must be an AnchorStore")
        root = Path(path)
        if anchor.path.resolve(strict=False).is_relative_to(root.resolve(strict=False)):
            raise ValueError("the anchor file must live outside the journal directory")
        self._anchor = anchor

        # Read-only decision against the anchor before any validation or mutation.
        journal_path = root / JOURNAL_FILE
        raw = journal_path.read_bytes() if journal_path.exists() else b""
        head, count, _torn = journal_head_from_bytes(raw)
        current = anchor.load()
        self._finalize_after_open: tuple[str, int] | None = None
        self._clear_pending_after_open = False
        if head == current.head_sha256:
            if count != current.entries:
                raise AnchorError(
                    JOURNAL_HEAD_MISMATCH,
                    f"journal has {count} complete lines but the anchor vouches for {current.entries}; nothing changed",
                )
            if current.pending_sha256 is not None:
                self._clear_pending_after_open = True  # crash before the pending line became durable
        elif current.pending_sha256 is not None and head == current.pending_sha256:
            if count != current.pending_entries:
                raise AnchorError(
                    JOURNAL_HEAD_MISMATCH,
                    f"journal head matches the pending line but has {count} lines, not {current.pending_entries}; nothing changed",
                )
            self._finalize_after_open = (head, count)  # crash after commit, before the anchor advanced
        else:
            raise AnchorError(
                JOURNAL_HEAD_MISMATCH,
                "journal head is neither the anchored head nor the pre-committed pending line: the newest "
                "entry was altered, lines were appended or removed without the anchor, or the journal was "
                "replaced; nothing changed",
            )

        super().__init__(
            path, metering_public_key=metering_public_key, clock=clock, hooks=hooks, expected_head=head
        )
        # Task 3 validated the whole journal and truncated a torn tail, if any. Only now touch the anchor.
        if self._finalize_after_open is not None:
            anchor.commit(*self._finalize_after_open)
        elif self._clear_pending_after_open:
            anchor.commit(current.head_sha256, current.entries)
        after = anchor.load()
        if after.head_sha256 != self.head_sha256 or after.entries != len(self.entries()) or after.pending_sha256 is not None:
            raise AnchorError(JOURNAL_HEAD_MISMATCH, "anchor and journal disagree after open")

    @property
    def anchor(self) -> AnchorStore:
        return self._anchor

    # Task 3 writes every journal and refusal line through ``_append``; only
    # journal lines are anchored. Refusals never change balances or the head.
    def _append(self, path: Path, data: bytes, mid_write: str | None = None) -> None:
        if Path(path) != self.journal_path:
            super()._append(path, data, mid_write)
            return
        line = data[:-1] if data.endswith(b"\n") else data
        pending = sha256_hex(line)
        entries = len(self.entries())
        self._anchor.set_pending(self.head_sha256, entries, pending)
        self._checkpoint(AN1_AFTER_PENDING)
        super()._append(path, data, mid_write)
        self._checkpoint(AN2_AFTER_JOURNAL_BEFORE_ANCHOR_COMMIT)
        self._anchor.commit(pending, entries + 1)
        self._checkpoint(AN3_AFTER_ANCHOR_COMMIT)
