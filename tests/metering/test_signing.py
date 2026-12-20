"""Ed25519 signing and verification over canonical bytes.

Covers: round-trip with ephemeral keys; every-byte tamper on a canonical
record plus a sample across the fixture set, each failing with
SIGNATURE_INVALID; wrong key; truncated, extended and malformed signatures;
malformed PEM; fingerprint against the openssl method; and that a record
which fails the data rules never verifies.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from singulant_proof.metering import (
    SIGNATURE_INVALID,
    RecordValidationError,
    canonical_bytes,
    generate_private_key,
    key_fingerprint,
    load_public_key_pem,
    public_key_pem,
    sign_record,
    verify_canonical_bytes,
    verify_record,
)
from tests.metering.test_canonical import RECORD_FIXTURES

RECORD = {
    "event_id": "evt-sign-0001",
    "subject": "proof.verify",
    "amount": "1250",
    "issued_at": "2026-10-19T18:00:00Z",
    "expires_at": "2026-11-19T18:00:00Z",
    "details": {"calls": 3, "note": "café \U0001f602", "flags": [True, None]},
}


@pytest.fixture(scope="module")
def keypair():
    private = generate_private_key()
    return private, private.public_key()


# --- round trip -----------------------------------------------------------------
def test_sign_verify_round_trip(keypair) -> None:
    private, public = keypair
    signature = sign_record(RECORD, private)
    assert len(signature) == 64
    result = verify_record(RECORD, signature, public)
    assert result.ok and result.reason is None
    # The signature is over exactly the canonical bytes.
    assert verify_canonical_bytes(canonical_bytes(RECORD), signature, public).ok


@pytest.mark.parametrize("index", range(0, len(RECORD_FIXTURES), 4))
def test_round_trip_across_fixture_set(index: int) -> None:
    private = generate_private_key()
    record = RECORD_FIXTURES[index]
    signature = sign_record(record, private)
    assert verify_record(record, signature, private.public_key()).ok


def test_signing_is_over_canonical_form_not_input_order(keypair) -> None:
    private, public = keypair
    signature = sign_record(RECORD, private)
    reordered = {k: RECORD[k] for k in reversed(list(RECORD))}
    reordered["details"] = {k: RECORD["details"][k] for k in reversed(list(RECORD["details"]))}
    assert verify_record(reordered, signature, public).ok


# --- tamper -------------------------------------------------------------------
def test_every_byte_mutation_fails_with_signature_invalid(keypair) -> None:
    private, public = keypair
    canonical = canonical_bytes(RECORD)
    signature = private.sign(canonical)
    assert verify_canonical_bytes(canonical, signature, public).ok
    for position in range(len(canonical)):
        mutated = bytearray(canonical)
        mutated[position] ^= 0x01
        result = verify_canonical_bytes(bytes(mutated), signature, public)
        assert not result.ok and result.reason == SIGNATURE_INVALID, position
    # Flipping the high bit too, not only the low bit.
    for position in range(0, len(canonical), 7):
        mutated = bytearray(canonical)
        mutated[position] ^= 0x80
        assert verify_canonical_bytes(bytes(mutated), signature, public).reason == SIGNATURE_INVALID


@pytest.mark.parametrize("index", range(0, len(RECORD_FIXTURES), 16))
def test_sampled_byte_mutations_across_fixtures(index: int) -> None:
    private = generate_private_key()
    canonical = canonical_bytes(RECORD_FIXTURES[index])
    signature = private.sign(canonical)
    for position in range(0, len(canonical), max(1, len(canonical) // 12)):
        mutated = bytearray(canonical)
        mutated[position] ^= 0x10
        result = verify_canonical_bytes(bytes(mutated), signature, private.public_key())
        assert result.reason == SIGNATURE_INVALID


def test_altered_record_fields_fail(keypair) -> None:
    private, public = keypair
    signature = sign_record(RECORD, private)
    for altered in (
        {**RECORD, "amount": "1251"},
        {**RECORD, "amount": "-1250"},
        {**RECORD, "subject": "proof.verifx"},
        {**RECORD, "event_id": "evt-sign-0002"},
        {**RECORD, "expires_at": "2027-11-19T18:00:00Z"},
        {**RECORD, "details": {**RECORD["details"], "calls": 4}},
        {k: v for k, v in RECORD.items() if k != "details"},
    ):
        result = verify_record(altered, signature, public)
        assert not result.ok and result.reason == SIGNATURE_INVALID


def test_wrong_key_fails(keypair) -> None:
    private, _ = keypair
    other = generate_private_key().public_key()
    signature = sign_record(RECORD, private)
    assert verify_record(RECORD, signature, other).reason == SIGNATURE_INVALID


def test_truncated_extended_and_malformed_signatures_fail(keypair) -> None:
    private, public = keypair
    signature = sign_record(RECORD, private)
    for bad in (
        signature[:-1], signature[1:], signature + b"\x00", b"", b"\x00" * 64,
        bytes(b ^ 0xFF for b in signature), signature[:32] + signature[:32],
    ):
        result = verify_record(RECORD, bad, public)
        assert not result.ok and result.reason == SIGNATURE_INVALID
    for position in range(64):
        mutated = bytearray(signature)
        mutated[position] ^= 0x01
        assert verify_record(RECORD, bytes(mutated), public).reason == SIGNATURE_INVALID


def test_non_bytes_inputs_are_invalid_not_exceptions(keypair) -> None:
    _, public = keypair
    assert verify_canonical_bytes("text", b"x" * 64, public).reason == SIGNATURE_INVALID  # type: ignore[arg-type]
    assert verify_canonical_bytes(b"x", "sig", public).reason == SIGNATURE_INVALID  # type: ignore[arg-type]
    assert verify_canonical_bytes(b"x", None, public).reason == SIGNATURE_INVALID  # type: ignore[arg-type]


# --- data rules at the signing boundary ----------------------------------------
def test_sign_refuses_invalid_records(keypair) -> None:
    private, _ = keypair
    for bad in (
        {**RECORD, "amount": 1250},
        {**RECORD, "amount": "12.50"},
        {**RECORD, "details": {"f": 0.5}},
        {**RECORD, "details": {"n": 2**53}},
        {**RECORD, "extra": "x"},
    ):
        with pytest.raises(RecordValidationError):
            sign_record(bad, private)


def test_verify_reports_invalid_for_records_breaking_rules(keypair) -> None:
    private, public = keypair
    signature = sign_record(RECORD, private)
    # Even a "signature" that would match the bytes of a float-bearing record
    # is reported invalid, because such a record is never a valid signed record.
    bad = {**RECORD, "details": {"f": 1.5}}
    assert verify_record(bad, signature, public).reason == SIGNATURE_INVALID
    assert verify_record("not a record", signature, public).reason == SIGNATURE_INVALID


# --- keys ---------------------------------------------------------------------
def test_pem_round_trip_and_fingerprint(keypair) -> None:
    _, public = keypair
    pem = public_key_pem(public)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    loaded = load_public_key_pem(pem)
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert loaded.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == raw
    fingerprint = key_fingerprint(loaded)
    assert fingerprint == hashlib.sha256(raw).hexdigest()
    assert len(fingerprint) == 64 and fingerprint == fingerprint.lower()
    # Raw key is the last 32 bytes of the 44-byte DER SPKI.
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert len(der) == 44 and der[-32:] == raw


def test_fingerprint_differs_between_keys() -> None:
    a = key_fingerprint(generate_private_key().public_key())
    b = key_fingerprint(generate_private_key().public_key())
    assert a != b


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not on PATH")
def test_fingerprint_matches_openssl_method(tmp_path, keypair) -> None:
    _, public = keypair
    pem_path = tmp_path / "key.pem"
    pem_path.write_bytes(public_key_pem(public))
    der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(pem_path), "-outform", "DER"],
        capture_output=True, check=True,
    ).stdout
    assert hashlib.sha256(der[-32:]).hexdigest() == key_fingerprint(public)


def test_malformed_pem_rejected() -> None:
    for bad in (
        b"", b"not pem", b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n",
    ):
        with pytest.raises(ValueError):
            load_public_key_pem(bad)
    with pytest.raises(ValueError):
        load_public_key_pem("string not bytes")  # type: ignore[arg-type]


def test_pem_with_trailing_garbage_rejected(keypair) -> None:
    _, public = keypair
    pem = public_key_pem(public)
    for tail in (b"garbage\n", b"\x00", b" ", b"-----BEGIN X-----\n", b"MCowBQYDK2VwAyEA\n", b"\n\nextra"):
        with pytest.raises(ValueError):
            load_public_key_pem(pem + tail)
    for head in (b"comment\n", b" ", b"\n\n"):
        with pytest.raises(ValueError):
            load_public_key_pem(head + pem)


def test_pem_with_two_blocks_rejected(keypair) -> None:
    _, public = keypair
    other = generate_private_key().public_key()
    pem_a, pem_b = public_key_pem(public), public_key_pem(other)
    with pytest.raises(ValueError):
        load_public_key_pem(pem_a + pem_b)
    with pytest.raises(ValueError):
        load_public_key_pem(pem_a + b"\n" + pem_b)
    # A second, non-key block after a valid key is also ambiguous.
    cert_like = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    with pytest.raises(ValueError):
        load_public_key_pem(pem_a + cert_like)
    with pytest.raises(ValueError):
        load_public_key_pem(cert_like + pem_a)


def test_pem_body_tampering_rejected(keypair) -> None:
    _, public = keypair
    pem = public_key_pem(public)
    lines = pem.split(b"\n")
    # Extra base64 line inside the block, an empty line inside, a non-base64 char.
    for mutated in (
        b"\n".join(lines[:2] + [lines[1]] + lines[2:]),
        b"\n".join(lines[:1] + [b""] + lines[1:]),
        b"\n".join(lines[:1] + [lines[1][:-1] + b"*"] + lines[2:]),
        pem.replace(b"PUBLIC KEY-----\n", b"PUBLIC KEY-----\r\r\n", 1),
    ):
        with pytest.raises(ValueError):
            load_public_key_pem(mutated)


def test_pem_crlf_and_final_newline_variants_accepted(keypair) -> None:
    _, public = keypair
    pem = public_key_pem(public)
    expected = key_fingerprint(public)
    assert key_fingerprint(load_public_key_pem(pem.replace(b"\n", b"\r\n"))) == expected
    assert key_fingerprint(load_public_key_pem(pem.rstrip(b"\n"))) == expected
    assert key_fingerprint(load_public_key_pem(pem + b"\n")) == expected


def test_private_key_pem_is_not_accepted_as_public(keypair) -> None:
    private, _ = keypair
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ValueError):
        load_public_key_pem(private_pem)


def test_non_ed25519_public_key_rejected() -> None:
    rsa_public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    pem = rsa_public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with pytest.raises(ValueError, match="not Ed25519"):
        load_public_key_pem(pem)


def test_generated_keys_are_ed25519() -> None:
    assert isinstance(generate_private_key(), Ed25519PrivateKey)
