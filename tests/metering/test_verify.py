"""Independent offline receipt verifier (M1 Task 4, acceptance item 4).

The verifier reads only the two files it is given, never fetches a key,
imports no networking module, and its output states the signature verdict,
the expiry status with the time it was evaluated against (or the untrusted
local-clock label), the fingerprints, and the exact required disclaimer.
"""

from __future__ import annotations

import ast
import base64
import io
import json
import socket
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from singulant_proof.metering import verify
from singulant_proof.metering.canonical import canonical_bytes
from singulant_proof.metering.ledger import Ledger
from singulant_proof.metering.signing import generate_private_key, key_fingerprint, public_key_pem
from singulant_proof.metering.verify import (
    DISCLAIMER,
    EXIT_INVALID,
    EXIT_OUTSIDE_WINDOW,
    EXIT_USAGE,
    EXIT_VALID,
    LOCAL_CLOCK_LABEL,
    WINDOW_EXPIRED,
    WINDOW_NOT_EVALUATED,
    WINDOW_NOT_YET_VALID,
    WINDOW_WITHIN,
    evaluate_window,
    main,
    verify_files,
)
from tests.metering.make_verifier_sample import make_sample

SRC = Path(__file__).resolve().parents[2] / "src"
REQUIRED_SENTENCE = (
    "This verifies receipt integrity and signer identity only. It does not verify that the "
    "metered service was delivered or that any external action occurred."
)
ISSUED = "2026-10-20T12:00:00.000000Z"
IN_WINDOW = "2026-10-21T12:00:00Z"
AFTER = "2026-12-01T00:00:00Z"
BEFORE = "2026-10-20T11:59:59.999999Z"


@pytest.fixture
def sample(tmp_path):
    """receipt.json, public-key.pem and the signing key, issued at ISSUED, valid 30 days."""
    key = generate_private_key()
    from datetime import datetime, timezone

    issued = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)
    ledger = Ledger(tmp_path / "m", key, timedelta(days=30), lambda b: None, clock=lambda: issued)
    res = ledger.submit({"event_id": "evt-sample", "subject": "proof.verify", "amount": "1250",
                         "details": {"n": 1, "u": "café \U0001f602"}})
    receipt = tmp_path / "receipt.json"
    receipt.write_bytes(res.receipt_bytes)
    pem = tmp_path / "key.pem"
    pem.write_bytes(public_key_pem(key.public_key()))
    return {"key": key, "receipt": receipt, "pem": pem, "bytes": res.receipt_bytes,
            "fingerprint": key_fingerprint(key.public_key()), "receipt_id": res.receipt_id}


def run(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main([str(a) for a in args], out=out, err=err)
    return code, out.getvalue(), err.getvalue()


# --- the exact disclaimer -------------------------------------------------------------
def test_disclaimer_is_exactly_the_required_sentence() -> None:
    assert DISCLAIMER == REQUIRED_SENTENCE


@pytest.mark.parametrize("scenario", ["valid", "expired", "tampered", "wrong_key", "garbage", "usage_error"])
def test_every_output_ends_with_the_disclaimer(sample, tmp_path, scenario) -> None:
    other = tmp_path / "other.pem"
    other.write_bytes(public_key_pem(generate_private_key().public_key()))
    garbage = tmp_path / "garbage.json"
    garbage.write_bytes(b"not json")
    tampered = tmp_path / "t.json"
    tampered.write_bytes(sample["bytes"].replace(b'"amount":"1250"', b'"amount":"1251"'))
    args = {
        "valid": [sample["receipt"], "--key", sample["pem"], "--now", IN_WINDOW],
        "expired": [sample["receipt"], "--key", sample["pem"], "--now", AFTER],
        "tampered": [tampered, "--key", sample["pem"], "--now", IN_WINDOW],
        "wrong_key": [sample["receipt"], "--key", other, "--now", IN_WINDOW],
        "garbage": [garbage, "--key", sample["pem"], "--now", IN_WINDOW],
        "usage_error": [sample["receipt"], "--key", tmp_path / "missing.pem"],
    }[scenario]
    code, out, err = run(*args)
    text = out + err
    assert text.rstrip().endswith(REQUIRED_SENTENCE)
    assert text.count(REQUIRED_SENTENCE) == 1
    code_json, out_json, err_json = run(*args, "--json")
    if code_json != EXIT_USAGE:
        assert json.loads(out_json)["disclaimer"] == REQUIRED_SENTENCE


# --- valid receipt -----------------------------------------------------------------------
def test_valid_receipt_with_now(sample) -> None:
    code, out, err = run(sample["receipt"], "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_VALID and err == ""
    assert "signature:           VALID" in out
    assert f"validity:            {WINDOW_WITHIN}" in out
    assert f"evaluated at:        {IN_WINDOW} (--now)" in out
    assert f"key fingerprint:     {sample['fingerprint']}" in out
    assert f"receipt signer:      {sample['fingerprint']} (match)" in out
    assert f"receipt id:          {sample['receipt_id']}" in out
    assert "issued at:           " + ISSUED in out
    assert "amount (USD cents):  1250" in out
    assert LOCAL_CLOCK_LABEL not in out


def test_valid_receipt_json_output(sample) -> None:
    code, out, _ = run(sample["receipt"], "--key", sample["pem"], "--now", IN_WINDOW, "--json")
    assert code == EXIT_VALID
    d = json.loads(out)
    assert d["signature"] == "VALID" and d["signature_reason"] is None
    assert d["validity"] == WINDOW_WITHIN and d["evaluated_at"] == IN_WINDOW and d["time_source"] == "--now"
    assert d["key_fingerprint"] == d["receipt_signer_fingerprint"] == sample["fingerprint"]
    assert d["fingerprint_match"] is True and d["exit_code"] == EXIT_VALID
    assert d["issued_at"] == ISSUED and d["expires_at"].startswith("2026-11-19T12:00:00")
    assert d["disclaimer"] == REQUIRED_SENTENCE


def test_without_now_uses_local_clock_and_labels_it_untrusted(sample, monkeypatch) -> None:
    monkeypatch.setattr(verify, "_now_utc", lambda: "2026-10-22T00:00:00.000000Z")
    code, out, _ = run(sample["receipt"], "--key", sample["pem"])
    assert code == EXIT_VALID
    assert f"evaluated at:        2026-10-22T00:00:00.000000Z ({LOCAL_CLOCK_LABEL})" in out
    assert "note:                no --now supplied" in out
    d = json.loads(run(sample["receipt"], "--key", sample["pem"], "--json")[1])
    assert d["time_source"] == LOCAL_CLOCK_LABEL and d["evaluated_at"] == "2026-10-22T00:00:00.000000Z"


def test_local_clock_real_value_is_rfc3339_utc(sample) -> None:
    d = json.loads(run(sample["receipt"], "--key", sample["pem"], "--json")[1])
    assert verify._RFC3339_UTC.fullmatch(d["evaluated_at"])
    assert d["time_source"] == LOCAL_CLOCK_LABEL


# --- expiry ---------------------------------------------------------------------------------
def test_expired_receipt_exit_2(sample) -> None:
    code, out, _ = run(sample["receipt"], "--key", sample["pem"], "--now", AFTER)
    assert code == EXIT_OUTSIDE_WINDOW
    assert "signature:           VALID" in out and f"validity:            {WINDOW_EXPIRED}" in out
    assert f"evaluated at:        {AFTER} (--now)" in out


def test_not_yet_valid_exit_2(sample) -> None:
    code, out, _ = run(sample["receipt"], "--key", sample["pem"], "--now", BEFORE)
    assert code == EXIT_OUTSIDE_WINDOW and f"validity:            {WINDOW_NOT_YET_VALID}" in out


def test_window_boundaries_are_precision_independent() -> None:
    issued, expires = "2026-01-01T00:00:00Z", "2026-01-31T00:00:00.5Z"
    assert evaluate_window(issued, expires, "2026-01-01T00:00:00.000000000000000000000000000000000000Z") == WINDOW_WITHIN
    assert evaluate_window(issued, expires, "2025-12-31T23:59:59.9999999999999999999999999999999999999Z") == WINDOW_NOT_YET_VALID
    assert evaluate_window(issued, expires, "2026-01-31T00:00:00.49999999999999999999999999999999999999Z") == WINDOW_WITHIN
    assert evaluate_window(issued, expires, "2026-01-31T00:00:00.5" + "0" * 40 + "Z") == WINDOW_EXPIRED  # expiry is exclusive
    assert evaluate_window(issued, expires, "2026-01-31T00:00:00.5" + "0" * 40 + "1Z") == WINDOW_EXPIRED


@pytest.mark.parametrize("bad", ["2026-10-21", "2026-10-21T12:00:00+00:00", "2026-10-21 12:00:00Z", "now", "",
                                 "2026-02-30T00:00:00Z", "2026-10-21T24:00:00Z", "２０２６-10-21T12:00:00Z"])
def test_malformed_now_is_usage_error(sample, bad) -> None:
    code, out, err = run(sample["receipt"], "--key", sample["pem"], "--now", bad)
    assert code == EXIT_USAGE and out == "" and "--now" in err and err.rstrip().endswith(REQUIRED_SENTENCE)


# --- tamper, wrong key, malformed receipt ------------------------------------------------------
def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_altered_amount_is_invalid(sample, tmp_path) -> None:
    f = _write(tmp_path, "a.json", sample["bytes"].replace(b'"amount":"1250"', b'"amount":"1251"'))
    code, out, _ = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_INVALID and "signature:           INVALID" in out
    assert f"validity:            {WINDOW_NOT_EVALUATED}" in out
    assert "receipt structure invalid" in out  # digest mismatch caught before the key is consulted


def test_altered_record_with_repaired_digests_fails_signature(sample, tmp_path) -> None:
    import hashlib

    from singulant_proof.metering.receipt import submitted_digest

    obj = json.loads(sample["bytes"])
    obj["record"] = {**obj["record"], "expires_at": "2030-01-01T00:00:00.000000Z"}
    obj["record_sha256"] = hashlib.sha256(canonical_bytes(obj["record"])).hexdigest()
    obj["submitted_sha256"] = submitted_digest(obj["record"])
    body = {k: v for k, v in obj.items() if k != "receipt_id"}
    obj["receipt_id"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
    f = _write(tmp_path, "r.json", canonical_bytes(obj))
    code, out, _ = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_INVALID and "SIGNATURE_INVALID" in out and "does not verify" in out


def test_every_byte_of_the_receipt_is_covered(sample, tmp_path) -> None:
    data = sample["bytes"]
    for position in range(len(data)):
        mutated = bytearray(data)
        mutated[position] ^= 0x01
        if bytes(mutated) == data:
            continue
        f = _write(tmp_path, "m.json", bytes(mutated))
        code, out, err = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
        assert code == EXIT_INVALID, (position, out, err)
        assert "signature:           INVALID" in out


def test_wrong_key_reports_fingerprint_mismatch(sample, tmp_path) -> None:
    other = generate_private_key().public_key()
    pem = _write(tmp_path, "other.pem", public_key_pem(other))
    code, out, _ = run(sample["receipt"], "--key", pem, "--now", IN_WINDOW)
    assert code == EXIT_INVALID
    assert f"key fingerprint:     {key_fingerprint(other)}" in out
    assert f"receipt signer:      {sample['fingerprint']} (MISMATCH)" in out
    assert "SIGNATURE_INVALID: receipt names a different signer" in out


def test_forged_fingerprint_with_wrong_key_fails_signature(sample, tmp_path) -> None:
    import hashlib

    other = generate_private_key().public_key()
    obj = json.loads(sample["bytes"])
    obj["signer_fingerprint"] = key_fingerprint(other)
    body = {k: v for k, v in obj.items() if k != "receipt_id"}
    obj["receipt_id"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
    f = _write(tmp_path, "f.json", canonical_bytes(obj))
    pem = _write(tmp_path, "other.pem", public_key_pem(other))
    code, out, _ = run(f, "--key", pem, "--now", IN_WINDOW)
    assert code == EXIT_INVALID and "(match)" in out and "does not verify" in out


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("empty", b""),
        ("text", b"not json"),
        ("array", b"[]"),
        ("dup", b'{"a":1,"a":2}'),
        ("utf8", b"\xff\xfe"),
        ("surrogate", b'{"record":{"event_id":"\\ud800"}}'),
        ("fields", b'{"record":{}}'),
    ],
)
def test_malformed_receipt_files_are_invalid_not_crashes(sample, tmp_path, name, data) -> None:
    f = _write(tmp_path, f"{name}.json", data)
    code, out, err = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_INVALID and err == "" and "signature:           INVALID" in out


def test_non_canonical_but_equivalent_receipt_is_invalid(sample, tmp_path) -> None:
    pretty = json.dumps(json.loads(sample["bytes"]), indent=2, ensure_ascii=True).encode()
    f = _write(tmp_path, "pretty.json", pretty)
    code, out, _ = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_INVALID and "not canonical" in out
    f2 = _write(tmp_path, "nl.json", sample["bytes"] + b"\n")
    assert run(f2, "--key", sample["pem"], "--now", IN_WINDOW)[0] == EXIT_INVALID


def test_oversized_receipt_is_usage_error(sample, tmp_path) -> None:
    f = _write(tmp_path, "big.json", b"{" + b" " * verify._MAX_RECEIPT_BYTES + b"}")
    code, out, err = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_USAGE and "larger than" in err


# --- key handling and provenance ---------------------------------------------------------------
@pytest.mark.parametrize(
    "pem",
    [b"", b"garbage", b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"],
)
def test_bad_pem_is_usage_error(sample, tmp_path, pem) -> None:
    f = _write(tmp_path, "bad.pem", pem)
    code, out, err = run(sample["receipt"], "--key", f, "--now", IN_WINDOW)
    assert code == EXIT_USAGE and out == "" and "PEM" in err


def test_two_keys_in_one_file_is_usage_error(sample, tmp_path) -> None:
    pem = sample["pem"].read_bytes() + public_key_pem(generate_private_key().public_key())
    f = _write(tmp_path, "two.pem", pem)
    assert run(sample["receipt"], "--key", f, "--now", IN_WINDOW)[0] == EXIT_USAGE


def test_private_key_file_is_rejected(sample, tmp_path) -> None:
    from cryptography.hazmat.primitives import serialization

    priv = sample["key"].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())
    f = _write(tmp_path, "priv.pem", priv)
    assert run(sample["receipt"], "--key", f, "--now", IN_WINDOW)[0] == EXIT_USAGE


def test_missing_files_are_usage_errors(sample, tmp_path) -> None:
    assert run(tmp_path / "nope.json", "--key", sample["pem"])[0] == EXIT_USAGE
    assert run(sample["receipt"], "--key", tmp_path / "nope.pem")[0] == EXIT_USAGE
    assert run(sample["receipt"], "--key", tmp_path)[0] == EXIT_USAGE  # a directory


def test_key_is_required_argument(sample) -> None:
    assert run(sample["receipt"])[0] == EXIT_USAGE


def test_expected_fingerprint_match_and_mismatch(sample) -> None:
    code, out, _ = run(sample["receipt"], "--key", sample["pem"], "--now", IN_WINDOW,
                       "--expected-fingerprint", sample["fingerprint"])
    assert code == EXIT_VALID and f"expected fingerprint: {sample['fingerprint']} (match)" in out
    wrong = "0" * 64
    code, out, _ = run(sample["receipt"], "--key", sample["pem"], "--now", IN_WINDOW, "--expected-fingerprint", wrong)
    assert code == EXIT_INVALID
    assert f"expected fingerprint: {wrong} (MISMATCH)" in out and "signature:           VALID" in out
    assert "not the one the caller expected" in out
    for bad in ("", "0" * 63, "G" * 64, sample["fingerprint"].upper()):
        assert run(sample["receipt"], "--key", sample["pem"], "--expected-fingerprint", bad)[0] == EXIT_USAGE


def test_fingerprint_equals_openssl_method(sample) -> None:
    import hashlib
    import shutil

    if shutil.which("openssl") is None:
        pytest.skip("openssl not on PATH")
    der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(sample["pem"]), "-outform", "DER"],
                         capture_output=True, check=True).stdout
    d = json.loads(run(sample["receipt"], "--key", sample["pem"], "--json")[1])
    assert d["key_fingerprint"] == hashlib.sha256(der[-32:]).hexdigest()


# --- offline guarantees ----------------------------------------------------------------------------
def test_verifier_imports_no_network_or_key_fetching_modules() -> None:
    src = (SRC / "singulant_proof" / "metering" / "verify.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "argparse", "base64", "json", "re", "sys", "dataclasses",
                        "datetime", "pathlib", "typing", "singulant_proof"}, imported
    for forbidden in ("socket", "http", "urllib", "ssl", "requests", "httpx", "ftplib", "smtplib", "subprocess"):
        assert forbidden not in imported
    assert "importlib" not in src and "__import__" not in src


def test_verifier_runs_with_sockets_disabled(sample, monkeypatch) -> None:
    def no_network(*args, **kwargs):
        raise AssertionError("verifier attempted to open a socket")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    code, out, _ = run(sample["receipt"], "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_VALID and "VALID" in out


def test_verifier_reads_only_the_two_named_files(sample, tmp_path, monkeypatch) -> None:
    opened: list[str] = []
    real_read_bytes = Path.read_bytes

    def spy(self):
        opened.append(str(self))
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", spy)
    run(sample["receipt"], "--key", sample["pem"], "--now", IN_WINDOW)
    assert set(opened) == {str(sample["receipt"]), str(sample["pem"])}


def test_cli_as_subprocess_module(sample) -> None:
    env = {"PYTHONPATH": str(SRC), "PATH": ""}
    base = [sys.executable, "-m", "singulant_proof.metering.verify", str(sample["receipt"]), "--key", str(sample["pem"])]
    ok = subprocess.run([*base, "--now", IN_WINDOW], capture_output=True, text=True, env=env, cwd=str(SRC.parent))
    assert ok.returncode == EXIT_VALID and "VALID" in ok.stdout and ok.stdout.rstrip().endswith(REQUIRED_SENTENCE)
    expired = subprocess.run([*base, "--now", AFTER], capture_output=True, text=True, env=env, cwd=str(SRC.parent))
    assert expired.returncode == EXIT_OUTSIDE_WINDOW and WINDOW_EXPIRED in expired.stdout
    usage = subprocess.run([*base, "--now", "bad"], capture_output=True, text=True, env=env, cwd=str(SRC.parent))
    assert usage.returncode == EXIT_USAGE and REQUIRED_SENTENCE in usage.stderr
    help_ = subprocess.run([*base[:3], "--help"], capture_output=True, text=True, env=env, cwd=str(SRC.parent))
    assert help_.returncode == 0 and "--now" in help_.stdout and "--key" in help_.stdout


# --- cold-machine sample ---------------------------------------------------------------------------
def test_sample_generator_round_trips_through_the_verifier(tmp_path) -> None:
    info = make_sample(tmp_path / "sample", seed=3)
    d = tmp_path / "sample"
    assert {p.name for p in d.iterdir()} >= {"receipt.json", "receipt-tampered.json", "public-key.pem",
                                             "FINGERPRINT.txt", "README.txt"}
    assert (d / "FINGERPRINT.txt").read_text().strip() == info["fingerprint"]
    code, out, _ = run(d / "receipt.json", "--key", d / "public-key.pem", "--now", info["now"],
                       "--expected-fingerprint", info["fingerprint"])
    assert code == EXIT_VALID and f"receipt id:          {info['receipt_id']}" in out
    code, out, _ = run(d / "receipt-tampered.json", "--key", d / "public-key.pem", "--now", info["now"])
    assert code == EXIT_INVALID and "record_sha256: does not match the record" in out
    assert "record_sha256" in readme_text(d)  # README describes the actual output
    assert run(d / "receipt.json", "--key", d / "public-key.pem", "--now", info["later"])[0] == EXIT_OUTSIDE_WINDOW
    readme = (d / "README.txt").read_text()
    assert info["now"] in readme and "openssl pkey -pubin" in readme and REQUIRED_SENTENCE.split(".")[0] in readme
    # No private key material anywhere in the sample directory.
    for p in d.rglob("*"):
        if p.is_file():
            assert b"PRIVATE KEY" not in p.read_bytes()


def readme_text(d: Path) -> str:
    return (d / "README.txt").read_text()


def test_sample_is_deterministic_apart_from_the_key(tmp_path) -> None:
    a = make_sample(tmp_path / "a", seed=5)
    b = make_sample(tmp_path / "b", seed=5)
    ra, rb = json.loads((tmp_path / "a" / "receipt.json").read_bytes()), json.loads((tmp_path / "b" / "receipt.json").read_bytes())
    assert ra["record"] == rb["record"] and a["now"] == b["now"]
    assert a["fingerprint"] != b["fingerprint"]  # fresh synthetic key each time


# --- base64 of the signature inside the receipt must be strict even for the verifier -------------------
def test_verifier_rejects_non_strict_signature_encoding(sample, tmp_path) -> None:
    import hashlib

    obj = json.loads(sample["bytes"])
    sig = obj["signature_b64"]
    assert sig.endswith("==")  # 64 bytes always encode to 86 characters plus two pads
    for variant in (sig.rstrip("="), sig[:-2] + "x=", " " + sig, sig.replace("A", "-", 1) if "A" in sig else sig + "="):
        bad = dict(obj)
        bad["signature_b64"] = variant
        body = {k: v for k, v in bad.items() if k != "receipt_id"}
        bad["receipt_id"] = hashlib.sha256(canonical_bytes(body)).hexdigest()
        f = _write(tmp_path, "u.json", canonical_bytes(bad))
        code, out, _ = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
        assert code == EXIT_INVALID and "signature:           INVALID" in out, variant


# --- hostile nesting (review correction) ----------------------------------------------------------
def _deep_array(n: int) -> bytes:
    return b"[" * n + b"0" + b"]" * n


def _deep_object(n: int) -> bytes:
    return b'{"a":' * n + b"0" + b"}" * n


def _deep_receipt_details(sample, n: int) -> bytes:
    """A real receipt whose details nest n levels: legitimate-looking but hostile.

    Built by splicing bytes, since json.dumps itself cannot encode this depth.
    """
    data = sample["bytes"]
    marker = b'"details":{'
    assert data.count(marker) == 1
    head, tail = data.split(marker, 1)
    return head + marker + b'"deep":' + b"[" * n + b"0" + b"]" * n + b"," + tail


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("arrays_10000", _deep_array(10_000)),
        ("objects_10000", _deep_object(10_000)),
        ("arrays_1100", _deep_array(1_100)),
        ("objects_1100", _deep_object(1_100)),
        ("arrays_65", _deep_array(65)),
        ("mixed_50000", (b"[{" * 25_000) + b"0" + (b"}]" * 25_000)),
        ("unterminated_deep", b"[" * 100_000),
        ("deep_inside_string_then_real_depth", b'["' + b"[" * 100 + b'"' + b"," + _deep_array(200) + b"]"),
    ],
)
def test_deep_nesting_is_invalid_not_a_crash(sample, tmp_path, name, data) -> None:
    assert len(data) <= verify._MAX_RECEIPT_BYTES
    f = _write(tmp_path, f"{name}.json", data)
    code, out, err = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_INVALID
    assert err == "" and "Traceback" not in out
    assert "signature:           INVALID" in out
    assert f"validity:            {WINDOW_NOT_EVALUATED}" in out
    assert out.rstrip().endswith(REQUIRED_SENTENCE)
    d = json.loads(run(f, "--key", sample["pem"], "--now", IN_WINDOW, "--json")[1])
    assert d["signature"] == "INVALID" and d["exit_code"] == EXIT_INVALID and d["disclaimer"] == REQUIRED_SENTENCE


def test_deep_nesting_inside_an_otherwise_valid_receipt(sample, tmp_path) -> None:
    for n in (65, 1_000, 5_000):
        f = _write(tmp_path, f"details_{n}.json", _deep_receipt_details(sample, n))
        code, out, err = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
        assert code == EXIT_INVALID and err == "" and "Traceback" not in out
        assert "signature:           INVALID" in out and out.rstrip().endswith(REQUIRED_SENTENCE)


def test_brackets_inside_strings_do_not_count_as_nesting() -> None:
    assert verify._nesting_depth(b'"' + b"[" * 1000 + b'"') == 0
    assert verify._nesting_depth(b'{"k":"]]]]\\"[[[["}') == 1
    assert verify._nesting_depth(b'["\\\\", [[]]]') == 3
    assert verify._nesting_depth(_deep_array(64)) == 64
    assert verify._nesting_depth(_deep_array(65)) == 65
    assert verify._nesting_depth(_deep_array(10_000)) > verify._MAX_NESTING


def test_legitimate_receipts_are_well_within_the_nesting_bound(sample, tmp_path) -> None:
    from datetime import datetime, timezone

    # Task 1 allows details up to depth 32; a receipt carrying exactly that must still verify.
    key = generate_private_key()
    issued = datetime(2026, 10, 20, 12, 0, 0, tzinfo=timezone.utc)
    ledger = Ledger(tmp_path / "m2", key, timedelta(days=30), lambda b: None, clock=lambda: issued)
    inner: object = "leaf"
    for _ in range(30):
        inner = {"x": inner}
    res = ledger.submit({"event_id": "evt-deep-ok", "subject": "s", "amount": "1", "details": {"d": inner}})
    assert verify._nesting_depth(res.receipt_bytes) <= verify._MAX_NESTING
    receipt = _write(tmp_path, "deepok.json", res.receipt_bytes)
    pem = _write(tmp_path, "k2.pem", public_key_pem(key.public_key()))
    assert run(receipt, "--key", pem, "--now", IN_WINDOW)[0] == EXIT_VALID


def test_recursion_error_at_every_layer_is_reported_not_raised(sample, tmp_path, monkeypatch) -> None:
    f = _write(tmp_path, "ok.json", sample["bytes"])

    def boom(*a, **k):
        raise RecursionError("simulated")

    for target in ("receipt_bytes", "validate_receipt"):
        monkeypatch.setattr(verify, target, boom)
        code, out, err = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
        assert code == EXIT_INVALID and err == "" and "INVALID" in out and out.rstrip().endswith(REQUIRED_SENTENCE)
        monkeypatch.undo()
    monkeypatch.setattr(verify, "_nesting_depth", boom)  # even the pre-check cannot escape as a traceback
    code, out, err = run(f, "--key", sample["pem"], "--now", IN_WINDOW)
    assert code == EXIT_INVALID and "Traceback" not in out + err and out.rstrip().endswith(REQUIRED_SENTENCE)


def test_deep_nesting_via_real_cli_subprocess(sample, tmp_path) -> None:
    env = {"PYTHONPATH": str(SRC), "PATH": ""}
    for name, data in (("arrays", _deep_array(10_000)), ("objects", _deep_object(10_000))):
        f = _write(tmp_path, f"cli_{name}.json", data)
        proc = subprocess.run(
            [sys.executable, "-m", "singulant_proof.metering.verify", str(f), "--key", str(sample["pem"]), "--now", IN_WINDOW],
            capture_output=True, text=True, env=env, cwd=str(SRC.parent),
        )
        assert proc.returncode == EXIT_INVALID, proc.stderr
        assert proc.stderr == "" and "Traceback" not in proc.stdout
        assert "signature:           INVALID" in proc.stdout
        assert proc.stdout.rstrip().endswith(REQUIRED_SENTENCE)
