"""Primary RFC 8785 canonicalization.

The signature over a metering record is computed over exactly the bytes this
module returns. It delegates to the pinned library ``rfc8785`` (0.1.4) and
adds nothing of its own, so that the signed bytes are produced by a single,
reviewable code path. The in-repo cross-check lives in
:mod:`singulant_proof.metering.jcs` and is never used for signing.

RFC 8785 (JSON Canonicalization Scheme), section 3.2: no whitespace, members
sorted by UTF-16 code units of the key, strings escaped per 3.2.2.2, numbers
formatted per 3.2.2.3 (ECMAScript ``Number.prototype.toString``), output as
UTF-8 (3.2.1 / 3.2.2.1).
"""

from __future__ import annotations

from typing import Any

import rfc8785


class CanonicalizationError(ValueError):
    """The value cannot be canonicalized under RFC 8785."""


def canonical_bytes(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of ``value``.

    Record-level rules (money strings, no floats, safe integers) are enforced
    by :func:`singulant_proof.metering.record.validate_record`, which callers
    run first; this function only guarantees RFC 8785 conformance for any
    JSON-compatible input the library accepts.
    """
    try:
        return rfc8785.dumps(value)
    except rfc8785.CanonicalizationError as exc:
        raise CanonicalizationError(str(exc)) from exc
    except (TypeError, ValueError) as exc:
        raise CanonicalizationError(str(exc)) from exc
