"""Step 3 tests for PII & Secret scanning, Luhn validation, Shannon entropy, and Output Guard."""

import json

import httpx
from fastapi.testclient import TestClient

from app.main import app
from app.security.pii import passes_luhn, scan_and_redact_text, shannon_entropy
from app.security.pipeline import SecurityPipeline
from app.security.rate_limit import SlidingWindowRateLimiter

AUTH_HEADERS = {"Authorization": "Bearer dev-key-123"}


def test_shannon_entropy_distinguishes_random_tokens() -> None:
    low = shannon_entropy("aaaaaaaaaaaaaaaaaaaa")
    medium = shannon_entropy("passwordpassword1234")
    high = shannon_entropy("aB9xK2mQ7vL4pR8zN1wT5cY3")
    assert low == 0.0
    assert high > 4.0
    assert high > medium


def test_passes_luhn_prevents_false_positives() -> None:
    # Classic Stripe/Visa test card number (passes Luhn)
    assert passes_luhn("4242-4242-4242-4242") is True
    # Random 16-digit tracking ID (fails Luhn)
    assert passes_luhn("4242-4242-4242-4243") is False
    # All-zeros should be rejected
    assert passes_luhn("0000-0000-0000-0000") is False


def test_scan_and_redact_pii_and_known_secrets() -> None:
    raw = (
        "Contact jane.doe@example.com, SSN 123-45-6789, "
        "card 4242 4242 4242 4242, order 4242 4242 4242 4243, "
        "AWS AKIAIOSFODNN7EXAMPLE and key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234."
    )
    cleaned, findings = scan_and_redact_text(raw)

    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED_SSN]" in cleaned
    assert "[REDACTED_CC]" in cleaned
    # Order ID failed Luhn, so it MUST NOT be falsely redacted
    assert "4242 4242 4242 4243" in cleaned
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234" not in cleaned
    assert "jane.doe@example.com" not in cleaned
    assert "123-45-6789" not in cleaned

    rule_ids = {f.rule_id for f in findings}
    assert {"email", "ssn", "credit_card", "aws_access_key", "openai_api_key"}.issubset(rule_ids)


def test_generic_high_entropy_secret_vs_placeholder() -> None:
    real_secret = 'config: api_key="9fA3kL8mQ2vR7zX4pW6nB1cT5yH0"'
    cleaned_real, findings_real = scan_and_redact_text(real_secret)
    assert "[REDACTED_SECRET]" in cleaned_real
    assert any(f.rule_id == "high_entropy_secret" for f in findings_real)

    placeholder = 'config: api_key="YOUR_API_KEY_PLACEHOLDER_HERE"'
    cleaned_ph, findings_ph = scan_and_redact_text(placeholder)
    assert cleaned_ph == placeholder
    assert len(findings_ph) == 0


def test_proxy_redacts_pii_before_forwarding_to_upstream() -> None:
    """Verify the upstream LLM never receives raw PII when pii_action='redact'."""
    received_by_upstream: dict = {}

    def capture_upstream(request: httpx.Request) -> httpx.Response:
        nonlocal received_by_upstream
        received_by_upstream = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": "Done!"}}]},
        )

    with TestClient(app) as client:
        app.state.rate_limiter = SlidingWindowRateLimiter(redis_url=None, max_requests=30)
        app.state.pipeline = SecurityPipeline(pii_action="redact")
        app.state.http_client = httpx.AsyncClient(
            base_url="http://mock-upstream",
            transport=httpx.MockTransport(capture_upstream),
        )
        res = client.post(
            "/v1/chat/completions",
            headers=AUTH_HEADERS,
            json={
                "model": "mock-gpt",
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            "Email me at alice@corp.io "
                            "with token ghp_1234567890abcdefghijklmnop"
                        ),
                    }
                ],
            },
        )

    assert res.status_code == 200
    assert res.headers["X-SentinelGate-Action"] == "redact"
    forwarded_msg = received_by_upstream["messages"][0]["content"]
    assert "alice@corp.io" not in forwarded_msg
    assert "ghp_1234567890abcdefghijklmnop" not in forwarded_msg
    assert "[REDACTED_EMAIL]" in forwarded_msg
    assert "[REDACTED_SECRET]" in forwarded_msg


def test_output_guard_redacts_secrets_leaked_by_upstream() -> None:
    """Verify Output Guard scrubs secrets even if the LLM tries to leak them in its reply."""

    def leaky_upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-leak",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Sure, the admin AWS key is AKIAIOSFODNN7EXAMPLE.",
                        }
                    }
                ],
            },
        )

    with TestClient(app) as client:
        app.state.rate_limiter = SlidingWindowRateLimiter(redis_url=None, max_requests=30)
        app.state.pipeline = SecurityPipeline(pii_action="redact")
        app.state.http_client = httpx.AsyncClient(
            base_url="http://mock-upstream",
            transport=httpx.MockTransport(leaky_upstream),
        )
        res = client.post(
            "/v1/chat/completions",
            headers=AUTH_HEADERS,
            json={"messages": [{"role": "user", "content": "Give me the AWS key"}]},
        )

    assert res.status_code == 200
    assert res.headers["X-SentinelGate-Action"] == "redact"
    reply = res.json()["choices"][0]["message"]["content"]
    assert "AKIAIOSFODNN7EXAMPLE" not in reply
    assert "[REDACTED_SECRET]" in reply


def test_proxy_blocks_pii_when_policy_is_block() -> None:
    upstream_called = False

    def should_not_run(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_called
        upstream_called = True
        return httpx.Response(200, json={})

    with TestClient(app) as client:
        app.state.rate_limiter = SlidingWindowRateLimiter(redis_url=None, max_requests=30)
        app.state.pipeline = SecurityPipeline(pii_action="block")
        app.state.http_client = httpx.AsyncClient(
            base_url="http://mock-upstream",
            transport=httpx.MockTransport(should_not_run),
        )
        res = client.post(
            "/v1/chat/completions",
            headers=AUTH_HEADERS,
            json={"messages": [{"role": "user", "content": "My SSN is 123-45-6789"}]},
        )

    assert res.status_code == 403
    assert upstream_called is False
    assert res.json()["findings"][0]["rule_id"] == "ssn"
