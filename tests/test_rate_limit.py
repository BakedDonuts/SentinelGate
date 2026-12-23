"""Step 2 tests for constant-time API key auth and sliding-window rate limiting."""

import asyncio

import httpx
from fastapi.testclient import TestClient

from app.main import app
from app.security.rate_limit import SlidingWindowRateLimiter, verify_api_key


def test_verify_api_key_hashes_client_id() -> None:
    valid = {"secret-key-abc"}
    client_id = verify_api_key("secret-key-abc", valid)
    assert client_id is not None
    assert client_id.startswith("key_")
    assert "secret-key-abc" not in client_id
    assert verify_api_key("wrong-key", valid) is None
    assert verify_api_key(None, valid) is None


def test_missing_or_invalid_api_key_returns_401() -> None:
    with TestClient(app) as client:
        res_missing = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
        )
        res_bad = client.post(
            "/v1/chat/completions",
            headers={"Authorization": "Bearer wrong-key"},
            json={"messages": [{"role": "user", "content": "Hello"}]},
        )

    assert res_missing.status_code == 401
    assert res_bad.status_code == 401


def test_x_api_key_header_works() -> None:
    def ok_upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    with TestClient(app) as client:
        app.state.rate_limiter = SlidingWindowRateLimiter(redis_url=None, max_requests=10)
        app.state.http_client = httpx.AsyncClient(
            base_url="http://mock-upstream",
            transport=httpx.MockTransport(ok_upstream),
        )
        res = client.post(
            "/v1/chat/completions",
            headers={"X-API-Key": "dev-key-123"},
            json={"messages": [{"role": "user", "content": "Hello"}]},
        )

    assert res.status_code == 200


def test_sliding_window_rate_limit_blocks_excess_requests() -> None:
    def ok_upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    with TestClient(app) as client:
        app.state.rate_limiter = SlidingWindowRateLimiter(
            redis_url=None, max_requests=2, window_seconds=60.0
        )
        app.state.http_client = httpx.AsyncClient(
            base_url="http://mock-upstream",
            transport=httpx.MockTransport(ok_upstream),
        )
        headers = {"Authorization": "Bearer dev-key-123"}
        payload = {"messages": [{"role": "user", "content": "ping"}]}

        r1 = client.post("/v1/chat/completions", headers=headers, json=payload)
        r2 = client.post("/v1/chat/completions", headers=headers, json=payload)
        r3 = client.post("/v1/chat/completions", headers=headers, json=payload)

    assert r1.status_code == 200
    assert r1.headers["X-RateLimit-Remaining"] == "1"
    assert r2.status_code == 200
    assert r2.headers["X-RateLimit-Remaining"] == "0"
    assert r3.status_code == 429
    assert r3.json()["error"] == "rate_limit_exceeded"
    assert int(r3.headers["Retry-After"]) >= 1


async def test_sliding_window_recovers_after_expiry() -> None:
    limiter = SlidingWindowRateLimiter(redis_url=None, max_requests=1, window_seconds=0.15)
    first = await limiter.check("key_demo")
    second = await limiter.check("key_demo")
    assert first.allowed is True
    assert second.allowed is False

    await asyncio.sleep(0.2)
    third = await limiter.check("key_demo")
    assert third.allowed is True
