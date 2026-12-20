"""Produce a cold-machine verification sample for M1 Task 4.

    python -m tests.metering.make_verifier_sample OUT_DIR [--seed N]

Writes into ``OUT_DIR``:

- ``receipt.json``            a receipt issued by a synthetic metering ledger
- ``receipt-tampered.json``   the same receipt with one byte of the amount changed
- ``public-key.pem``          the synthetic signer's public key (PEM SPKI)
- ``FINGERPRINT.txt``         the key's fingerprint, for recording out of band
- ``README.txt``              the commands to run on the cold machine

The private key is generated in memory and discarded; nothing but the public
key leaves this process. Synthetic data only. The person who verifies on the
cold machine should compute the fingerprint themselves (the README shows the
openssl command) rather than trusting ``FINGERPRINT.txt``.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from singulant_proof.metering.ledger import Ledger
from singulant_proof.metering.signing import generate_private_key, key_fingerprint, public_key_pem

README = """\
Cold-machine verification of a singulant-proof metering receipt
================================================================

1. Copy this directory to a machine with networking disabled, together with
   the singulant-proof source tree (or an installed copy with the 'metering'
   extra: cryptography and rfc8785).

2. Compute the key fingerprint yourself and compare it with the value you
   were given out of band (not with FINGERPRINT.txt in this directory):

       openssl pkey -pubin -in public-key.pem -outform DER | tail -c 32 | sha256sum

3. Verify the receipt, supplying the evaluation time explicitly:

       python -m singulant_proof.metering.verify receipt.json \\
           --key public-key.pem --now {now} \\
           --expected-fingerprint <the fingerprint you were given>

   Expected: "signature: VALID", "validity: WITHIN_VALIDITY", exit code 0.

4. Verify the tampered copy the same way:

       python -m singulant_proof.metering.verify receipt-tampered.json \\
           --key public-key.pem --now {now}

   Expected: "signature: INVALID (receipt structure invalid: record_sha256:
   does not match the record)", exit code 1. The altered amount is caught by
   the digest recomputation before the signature is even checked; a forgery
   that also repaired the digests would instead fail with "SIGNATURE_INVALID".

5. Run step 3 with --now {later} and expect "validity: EXPIRED", exit code 2.

Every report ends with the sentence:
  This verifies receipt integrity and signer identity only. It does not
  verify that the metered service was delivered or that any external action
  occurred.
"""


def make_sample(out_dir: Path, seed: int = 0) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    private = generate_private_key()
    issued = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=seed)
    ledger = Ledger(out_dir / ".ledger", private, timedelta(days=30), lambda b: None, clock=lambda: issued)
    result = ledger.submit(
        {"event_id": f"sample-{seed:04d}", "subject": "proof.verify", "amount": "1250",
         "details": {"purpose": "cold-machine verification sample", "synthetic": True}}
    )
    receipt = result.receipt_bytes
    tampered = receipt.replace(b'"amount":"1250"', b'"amount":"1251"', 1)
    assert tampered != receipt
    (out_dir / "receipt.json").write_bytes(receipt)
    (out_dir / "receipt-tampered.json").write_bytes(tampered)
    (out_dir / "public-key.pem").write_bytes(public_key_pem(private.public_key()))
    fingerprint = key_fingerprint(private.public_key())
    (out_dir / "FINGERPRINT.txt").write_text(fingerprint + "\n", encoding="ascii")
    now = (issued + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    later = (issued + timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ")
    (out_dir / "README.txt").write_text(README.format(now=now, later=later), encoding="utf-8")
    return {"fingerprint": fingerprint, "now": now, "later": later, "receipt_id": result.receipt_id}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out_dir")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)
    info = make_sample(Path(args.out_dir), args.seed)
    print(f"sample written to {args.out_dir}; fingerprint {info['fingerprint']}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
