from pathlib import Path

from fastapi.testclient import TestClient

from singulant_proof.api.app import create_app
from singulant_proof.proof.claim import CLAIM_ID

PRODUCT_CANONICAL = "https://www.thesingulant.ai/proof/"
PRODUCT_TITLE = "Singulant Proof | Adversarial On-Chain Verification"
OG_DESCRIPTION = (
    "Don't ask AI to confirm your thesis. Make it try to break it. "
    "Singulant builds the case for and against an on-chain claim, then issues a "
    "deterministic Evidence Receipt from live Nansen data."
)


def test_healthz() -> None:
    client = TestClient(create_app())
    response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["attribution"] == "Powered by Nansen"
    assert body["cta"] == "ATTEMPT FALSIFICATION"
    assert "nansen_key_configured" not in body          # no hint about third-party keys in public output


def test_verify_demo_returns_full_docket() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/v1/proof/verify",
        json={
            "chain": "ethereum",
            "token_address": "0x7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9",
            "claim": CLAIM_ID,
            "demo": True,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["claim"]["id"] == CLAIM_ID
    assert body["verdict"] in {
        "SUPPORTED",
        "SUPPORTED_BUT_CONTESTED",
        "MIXED",
        "CONTRADICTED",
        "NO_CLEAR_SIGNAL",
        "INSUFFICIENT_DATA",
    }
    assert body["stages_completed"] == [
        "CLAIM",
        "COLLECT",
        "NORMALIZE",
        "SUPPORT",
        "CHALLENGE",
        "QUALITY",
        "ADJUDICATE",
        "RECEIPT",
    ]
    assert body["synthetic"] is True
    assert "SYNTHETIC_EVIDENCE" in " ".join(body["warnings"])
    assert "apikey" not in str(body).lower()
    receipt = body["evidence_receipt"]
    assert receipt["attribution"] == "Powered by Nansen"
    assert receipt["observation_count"] > 0


def test_verify_without_key_is_503() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/v1/proof/verify",
        json={"chain": "ethereum", "token_address": "0xabc", "demo": False},
    )
    assert response.status_code == 503


def test_demo_disabled_without_flag(monkeypatch) -> None:
    monkeypatch.delenv("SINGULANT_PROOF_ALLOW_DEMO", raising=False)
    client = TestClient(create_app())
    response = client.post(
        "/v1/proof/verify",
        json={"chain": "ethereum", "token_address": "0xabc", "demo": True},
    )
    assert response.status_code == 400


def test_rejects_unknown_claim() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/v1/proof/verify",
        json={"chain": "ethereum", "token_address": "0xabc", "claim": "MOON", "demo": True},
    )
    assert response.status_code == 422


def test_app_does_not_emit_cors_headers() -> None:
    """nginx owns CORS. Wildcard middleware stacked ACAO and broke browsers."""
    client = TestClient(create_app())
    for origin in ("https://www.thesingulant.ai", "https://evil.example"):
        response = client.get("/healthz", headers={"Origin": origin})
        assert response.status_code == 200
        assert "access-control-allow-origin" not in response.headers
    preflight = client.options(
        "/v1/proof/verify",
        headers={
            "Origin": "https://www.thesingulant.ai",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in preflight.headers


def test_web_index_served() -> None:
    client = TestClient(create_app())
    response = client.get("/")
    assert response.status_code == 200
    page = response.content
    assert b"SINGULANT PROOF" in page
    assert b"Adversarial on-chain verification" in page
    assert b"Don't ask AI to confirm your thesis. Make it try to break it." in page
    assert b"DETERMINISTIC ADJUDICATOR" in page
    assert b"EVIDENCE RECEIPT" in page
    assert b"Attempt Falsification" in page
    assert b"Enter a token symbol or contract address in the asset field" in page
    assert b"Circular swaps can inflate Smart Money USD inflows" in page
    assert b"Powered by Nansen" in page
    assert b"The LLM cannot choose or override the verdict." in page
    assert PRODUCT_TITLE.encode() in page
    assert f'href="{PRODUCT_CANONICAL}"'.encode() in page
    assert b'property="og:title"' in page and PRODUCT_TITLE.encode() in page
    assert b'property="og:url"' in page and PRODUCT_CANONICAL.encode() in page
    assert b'property="og:type" content="website"' in page
    assert OG_DESCRIPTION.encode() in page
    # The share-preview tags as they are on the live page (added there before this repo had them).
    image = b'content="https://www.thesingulant.ai/wp-content/uploads/2026/11/og-singulant-1200x630-1.png"'
    assert b'name="twitter:card" content="summary_large_image"' in page
    assert b'property="og:image" ' + image in page and b'name="twitter:image" ' + image in page
    assert b'property="og:image:width" content="1200"' in page and b'property="og:image:height" content="630"' in page
    assert b'name="twitter:title"' in page
    assert b'name="twitter:description"' in page
    assert b"github.com/TheSingulant/singulant-proof" not in page
    assert b"Synthetic docket" not in page
    assert b"API base" not in page


def test_readme_judge_path_is_same_origin() -> None:
    readme = Path(__file__).resolve().parents[1].joinpath("README.md").read_text(encoding="utf-8")
    assert PRODUCT_CANONICAL in readme
    assert "127.0.0.1:8000" in readme
    assert "Synthetic docket" not in readme
    assert "API-base" not in readme
    assert "API base" not in readme
    assert "web/index.html" not in readme
    assert "file://" not in readme


def test_a_chain_no_feed_covers_is_refused_up_front() -> None:
    """Probe finding, 2026-11-22: bitcoin came back as HTTP 200 with an empty verdict."""
    client = TestClient(create_app())
    response = client.post(
        "/v1/proof/verify",
        json={"chain": "bitcoin", "token_address": "1111111111111111111114oLvT2", "timeframe": "7d"},
    )
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "'bitcoin' is not covered" in detail and "ethereum" in detail and "solana" in detail
    assert "chains at least one feed covers" in detail
    assert "all," not in detail                                   # "all" is a query word, not a chain
    assert client.post(
        "/v1/proof/verify", json={"chain": "all", "token_address": "0xabc", "timeframe": "7d"}
    ).status_code == 400
