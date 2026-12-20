"""RFC 8785 canonicalization: primary vs. independent serializer, RFC vectors.

Covers Milestone 1 item 1 clauses: two independent serializers produce
identical bytes across a 200+ record fixture set with Unicode, nesting and
numeric edge cases; the second serializer shares no code with the first; a
test that would fail if canonicalization were bypassed.
"""

from __future__ import annotations

import ast
import json
import random
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from singulant_proof.metering import jcs
from singulant_proof.metering.canonical import CanonicalizationError, canonical_bytes
from singulant_proof.metering.record import SAFE_INT_MAX, SAFE_INT_MIN, validate_record

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "singulant_proof" / "metering"

# ---------------------------------------------------------------------------
# RFC 8785 Appendix B: ES6 number serialization samples
# (IEEE-754 bits in hex, expected JSON text). NaN and Infinity are errors.
# ---------------------------------------------------------------------------
APPENDIX_B = [
    ("0000000000000000", "0"),
    ("8000000000000000", "0"),  # negative zero
    ("0000000000000001", "5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"),
    ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"),
    ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"),
    ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]
APPENDIX_B_ERRORS = ["7fffffffffffffff", "7ff0000000000000", "fff0000000000000"]


def _bits_to_float(hex_bits: str) -> float:
    return struct.unpack(">d", bytes.fromhex(hex_bits))[0]


@pytest.mark.parametrize(("bits", "expected"), APPENDIX_B)
def test_appendix_b_numbers_both_serializers(bits: str, expected: str) -> None:
    value = _bits_to_float(bits)
    assert jcs.canonicalize(value) == expected.encode("ascii")
    assert canonical_bytes(value) == expected.encode("ascii")


@pytest.mark.parametrize("bits", APPENDIX_B_ERRORS)
def test_appendix_b_non_finite_rejected(bits: str) -> None:
    value = _bits_to_float(bits)
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize(value)
    with pytest.raises(CanonicalizationError):
        canonical_bytes(value)


# ---------------------------------------------------------------------------
# RFC 8785 section 3.2.3 worked example (strings, numbers, literals)
# ---------------------------------------------------------------------------
RFC_EXAMPLE_INPUT = (
    "{\n"
    '  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n'
    '  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n'
    '  "literals": [null, true, false]\n'
    "}"
)
RFC_EXAMPLE_OUTPUT = (
    '{"literals":[null,true,false],'
    '"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
    '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
).encode("utf-8")


def test_rfc_worked_example() -> None:
    value = json.loads(RFC_EXAMPLE_INPUT)
    assert jcs.canonicalize(value) == RFC_EXAMPLE_OUTPUT
    assert canonical_bytes(value) == RFC_EXAMPLE_OUTPUT


# RFC 8785 section 3.2.3: property sorting by UTF-16 code units.
RFC_SORT_INPUT = {
    "€": "Euro Sign",
    "\r": "Carriage Return",
    "\u000a": "Newline",
    "1": "One",
    "\u0080": "Control\u007f",
    "\U0001f602": "Smiley",  # surrogate pair D83D DE02 sorts before FB33
    "ö": "Latin Small Letter O With Diaeresis",
    "דּ": "Hebrew Letter Dalet With Dagesh",
    "</script>": "Browser Challenge",
}
RFC_SORT_OUTPUT = (
    '{"\\n":"Newline","\\r":"Carriage Return","1":"One","</script>":"Browser Challenge",'
    '"\u0080":"Control\u007f","ö":"Latin Small Letter O With Diaeresis",'
    '"€":"Euro Sign","\U0001f602":"Smiley","דּ":"Hebrew Letter Dalet With Dagesh"}'
).encode("utf-8")


def test_rfc_sorting_example() -> None:
    assert jcs.canonicalize(RFC_SORT_INPUT) == RFC_SORT_OUTPUT
    assert canonical_bytes(RFC_SORT_INPUT) == RFC_SORT_OUTPUT


def test_string_escaping_rules() -> None:
    # 3.2.2.2: short escapes, \u00xx lowercase for other controls, DEL and
    # non-ASCII literal.
    text = "".join(chr(c) for c in range(0x00, 0x20)) + '"\\\u007fé\U00010000'
    expected = (
        '"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r'
        "\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018"
        '\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f\\"\\\\\u007fé\U00010000"'
    ).encode("utf-8")
    assert jcs.canonicalize(text) == expected
    assert canonical_bytes(text) == expected


def test_lone_surrogate_rejected_by_both() -> None:
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize({"s": "\ud800"})
    with pytest.raises(CanonicalizationError):
        canonical_bytes({"s": "\ud800"})


def test_unsafe_integer_rejected_by_both() -> None:
    for value in (SAFE_INT_MAX + 1, SAFE_INT_MIN - 1, 2**63, -(2**64)):
        with pytest.raises(jcs.JCSError):
            jcs.canonicalize(value)
        with pytest.raises(CanonicalizationError):
            canonical_bytes(value)


# ---------------------------------------------------------------------------
# Cross-serializer fixture set: 200+ records, deterministic seed
# ---------------------------------------------------------------------------
_UNICODE_POOL = [
    "plain", "", " ", "a b", '"quoted"', "back\\slash", "tab\tsep", "nl\n", "cr\r",
    "\u0000\u0001\u001f", "\u007f", "\u0080\u009f", "éöü", "€",
    "رسالة", "דּ", "あいう", "\U0001f602",
    "\U00010000\U0010ffff", "</script>", "﻿", "  ", "é" * 20,
    "mixed é \U0001f600 \u0007 end",
]


def _rand_string(rng: random.Random) -> str:
    if rng.random() < 0.5:
        return rng.choice(_UNICODE_POOL)
    length = rng.randint(0, 24)
    chars: list[str] = []
    for _ in range(length):
        bucket = rng.random()
        if bucket < 0.5:
            cp = rng.randint(0x20, 0x7E)
        elif bucket < 0.65:
            cp = rng.randint(0x00, 0x1F)
        elif bucket < 0.85:
            cp = rng.randint(0x80, 0xD7FF)
        else:
            cp = rng.randint(0x10000, 0x10FFFF)
        chars.append(chr(cp))
    return "".join(chars)


_INT_EDGES = [0, 1, -1, SAFE_INT_MAX, SAFE_INT_MIN, 2**31, -(2**31), 999, -1000]


def _rand_int(rng: random.Random) -> int:
    if rng.random() < 0.4:
        return rng.choice(_INT_EDGES)
    return rng.randint(SAFE_INT_MIN, SAFE_INT_MAX)


def _rand_value(rng: random.Random, depth: int):
    roll = rng.random()
    if depth >= 4 or roll < 0.35:
        return _rand_string(rng)
    if roll < 0.55:
        return _rand_int(rng)
    if roll < 0.62:
        return rng.choice([True, False, None])
    if roll < 0.80:
        return [_rand_value(rng, depth + 1) for _ in range(rng.randint(0, 5))]
    return {_rand_string(rng): _rand_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def _rand_money(rng: random.Random) -> str:
    return str(rng.choice([0, 1, -1, 99, 100, 123456789, -250, 10**15, rng.randint(-10**12, 10**12)]))


def build_record_fixtures(count: int = 256, seed: int = 8785) -> list[dict]:
    rng = random.Random(seed)
    records: list[dict] = []
    for i in range(count):
        record = {
            "event_id": f"evt-{i:04d}-{_rand_string(rng)}" or f"evt-{i}",
            "subject": _rand_string(rng) or "subject",
            "amount": _rand_money(rng),
        }
        if rng.random() < 0.7:
            record["issued_at"] = f"2026-10-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:00:00Z"
        if rng.random() < 0.4:
            record["expires_at"] = "2027-01-01T00:00:00.5Z"
        if rng.random() < 0.85:
            record["details"] = {
                _rand_string(rng) or "k": _rand_value(rng, 1) for _ in range(rng.randint(0, 6))
            }
        records.append(validate_record(record))
    return records


RECORD_FIXTURES = build_record_fixtures()


def test_fixture_set_size_and_coverage() -> None:
    assert len(RECORD_FIXTURES) >= 200
    blob = json.dumps(RECORD_FIXTURES, ensure_ascii=False)
    assert "\U0001f602" in blob or "\U00010000" in blob  # non-BMP present
    assert any(isinstance(r.get("details"), dict) and r["details"] for r in RECORD_FIXTURES)
    ints = [v for r in RECORD_FIXTURES for v in _walk_ints(r)]
    assert SAFE_INT_MAX in ints and SAFE_INT_MIN in ints and 0 in ints


def _walk_ints(value):
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _walk_ints(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk_ints(v)


@pytest.mark.parametrize("index", range(len(RECORD_FIXTURES)))
def test_both_serializers_agree_on_record(index: int) -> None:
    record = RECORD_FIXTURES[index]
    primary = canonical_bytes(record)
    independent = jcs.canonicalize(record)
    assert primary == independent
    # Canonical output is valid JSON that round-trips to the same record.
    assert json.loads(primary.decode("utf-8")) == record
    # And is a fixed point: canonicalizing the parsed output gives the same bytes.
    assert canonical_bytes(json.loads(primary)) == primary


def test_serializer_layer_floats_agree() -> None:
    # Serializer-layer only: floats are rejected from records by validation,
    # but RFC 8785 conformance of both implementations is checked here.
    rng = random.Random(1234)
    values = [_bits_to_float(bits) for bits, _ in APPENDIX_B]
    while len(values) < 300:
        bits = rng.getrandbits(64)
        value = struct.unpack(">d", struct.pack(">Q", bits))[0]
        if value == value and value not in (float("inf"), float("-inf")):
            values.append(value)
    values += [0.5, -2.25, 1e21, 1e-7, 123456789012345680000.0, 0.1 + 0.2, 1 / 3]
    for value in values:
        assert jcs.canonicalize(value) == canonical_bytes(value), repr(value)


# ---------------------------------------------------------------------------
# Independence of the second serializer
# ---------------------------------------------------------------------------
def test_second_serializer_imports_nothing_from_primary() -> None:
    source = (SRC_ROOT / "jcs.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "rfc8785" not in imported
    assert "singulant_proof" not in imported
    assert imported <= {"math", "decimal", "typing", "__future__"}
    # No call into the library by other means either (importlib, __import__).
    assert "importlib" not in source and "__import__" not in source

    # And the primary never calls the independent one: check its imports.
    canonical_tree = ast.parse((SRC_ROOT / "canonical.py").read_text(encoding="utf-8"))
    canonical_imports: set[str] = set()
    for node in ast.walk(canonical_tree):
        if isinstance(node, ast.Import):
            canonical_imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            canonical_imports.add(node.module)
    assert not any("jcs" in name for name in canonical_imports)
    assert "rfc8785" in canonical_imports


def test_second_serializer_loads_without_rfc8785_installed() -> None:
    # Load jcs.py by file path in a fresh interpreter with rfc8785 blocked and
    # the singulant_proof package not on the path at all, so the module must
    # stand entirely on the standard library.
    code = (
        "import sys, importlib.util\n"
        "sys.modules['rfc8785'] = None\n"
        f"spec = importlib.util.spec_from_file_location('jcs_alone', {str(SRC_ROOT / 'jcs.py')!r})\n"
        "jcs = importlib.util.module_from_spec(spec); spec.loader.exec_module(jcs)\n"
        "assert 'rfc8785' not in {m for m in sys.modules if sys.modules[m] is not None}\n"
        "assert jcs.canonicalize({'b': [1, 'x'], 'a': None}) == b'{\"a\":null,\"b\":[1,\"x\"]}'\n"
        "print('ok')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


# ---------------------------------------------------------------------------
# A test that fails if canonicalization is bypassed
# ---------------------------------------------------------------------------
def test_logically_equal_records_give_identical_bytes() -> None:
    base = {
        "event_id": "evt-eq",
        "subject": "sé",
        "amount": "42",
        "details": {"b": [1, {"y": None, "x": True}], "a": "€"},
    }
    variants = [
        # different key insertion order
        {"details": {"a": "€", "b": [1, {"x": True, "y": None}]}, "amount": "42",
         "subject": "sé", "event_id": "evt-eq"},
        # parsed from JSON text with whitespace and \u escapes
        json.loads('{ "event_id" : "evt-eq", "subject": "s\\u00e9", "amount": "42",'
                   ' "details": { "b": [ 1, { "y": null, "x": true } ], "a": "\\u20ac" } }'),
        # parsed from a non-canonical ensure_ascii dump
        json.loads(json.dumps(base, ensure_ascii=True, indent=2)),
    ]
    reference = canonical_bytes(base)
    for variant in variants:
        assert canonical_bytes(variant) == reference
        assert jcs.canonicalize(variant) == reference
    # The non-canonical encodings themselves differ, which is why this test
    # fails if canonical_bytes is replaced by a plain json.dumps.
    plain = {json.dumps(v).encode() for v in [base, *variants]}
    assert len(plain) > 1
