"""Core async reverse proxy with Auth, Rate Limiting, Security Pipeline, and Audit Logging."""

import time
import uuid
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.models import AuditEvent, ThreatFinding
from app.security.rate_limit import RateLimitResult, extract_api_key, verify_api_key

router = APIRouter(tags=["proxy"])


def _build_proxy_headers(
    request_id: str,
    action: str,
    overhead_ms: float,
    total_ms: float,
    rate_limit: RateLimitResult | None = None,
) -> dict[str, str]:
    """Build standard observability & rate-limit headers for every proxied response."""
    headers = {
        "X-SentinelGate-Request-Id": request_id,
        "X-SentinelGate-Action": action,
        "X-SentinelGate-Overhead-Ms": f"{overhead_ms:.3f}",
        "X-SentinelGate-Total-Ms": f"{total_ms:.3f}",
    }
    if rate_limit is not None:
        headers["X-RateLimit-Limit"] = str(rate_limit.limit)
        headers["X-RateLimit-Remaining"] = str(rate_limit.remaining)
        headers["X-RateLimit-Reset"] = str(rate_limit.reset_seconds)
        if not rate_limit.allowed:
            headers["Retry-After"] = str(rate_limit.reset_seconds)
    return headers


def _extract_preview(payload: Any) -> str:
    """Create a short, safe preview string for audit logs (from sanitized payloads)."""
    if isinstance(payload, dict):
        messages = payload.get("messages")
        if isinstance(messages, list):
            for msg in reversed(messages):
                if isinstance(msg, dict) and msg.get("role") == "user":
                    return str(msg.get("content", ""))[:180]
        return str(payload)[:180]
    return str(payload)[:180]


async def _record_audit(
    request: Request,
    *,
    request_id: str,
    client_id: str,
    action: Literal["allow", "redact", "block"],
    status_code: int,
    findings: list[ThreatFinding],
    overhead_ms: float,
    total_ms: float,
    payload_preview: str,
) -> None:
    """Persist an AuditEvent to SQLite and push it to any live WebSocket dashboard clients."""
    event = AuditEvent(
        request_id=request_id,
        client_id=client_id,
        endpoint=request.url.path,
        action=action,
        status_code=status_code,
        findings=findings,
        proxy_overhead_ms=round(overhead_ms, 3),
        total_latency_ms=round(total_ms, 3),
        payload_preview=payload_preview,
    )

    audit_store = getattr(request.app.state, "audit_store", None)
    if audit_store is not None:
        await audit_store.log_event(event)

    broadcaster = getattr(request.app.state, "broadcaster", None)
    if broadcaster is not None:
        await broadcaster.broadcast(event.model_dump(mode="json"))


@router.post("/v1/chat/completions")
async def proxy_chat_completions(request: Request) -> JSONResponse:
    """Authenticate, rate-limit, inspect, forward, and audit OpenAI-compatible chat requests."""
    request_id = str(uuid.uuid4())
    req_start = time.perf_counter()
    settings = get_settings()

    # 1. Authenticate client via constant-time API key check
    provided_key = extract_api_key(request)
    client_id = verify_api_key(provided_key, settings.valid_api_keys)
    if client_id is None:
        total_ms = (time.perf_counter() - req_start) * 1000
        auth_finding = ThreatFinding(
            layer="rate_limit",
            rule_id="unauthorized_api_key",
            severity="medium",
            score=1.0,
            detail="Missing or invalid API key.",
        )
        await _record_audit(
            request,
            request_id=request_id,
            client_id="anonymous",
            action="block",
            status_code=401,
            findings=[auth_finding],
            overhead_ms=total_ms,
            total_ms=total_ms,
            payload_preview="[unauthenticated request]",
        )
        return JSONResponse(
            status_code=401,
            content={"error": "unauthorized", "request_id": request_id},
            headers=_build_proxy_headers(request_id, "block", total_ms, total_ms),
        )

    # 2. Enforce sliding-window rate limit before parsing large bodies or running ML
    rate_limit = await request.app.state.rate_limiter.check(client_id)
    if not rate_limit.allowed:
        total_ms = (time.perf_counter() - req_start) * 1000
        rl_finding = ThreatFinding(
            layer="rate_limit",
            rule_id="rate_limit_exceeded",
            severity="medium",
            score=1.0,
            detail=f"Client exceeded {rate_limit.limit} requests/window.",
        )
        await _record_audit(
            request,
            request_id=request_id,
            client_id=client_id,
            action="block",
            status_code=429,
            findings=[rl_finding],
            overhead_ms=total_ms,
            total_ms=total_ms,
            payload_preview="[rate limited]",
        )
        return JSONResponse(
            status_code=429,
            content={
                "error": "rate_limit_exceeded",
                "request_id": request_id,
                "retry_after_seconds": rate_limit.reset_seconds,
            },
            headers=_build_proxy_headers(request_id, "block", total_ms, total_ms, rate_limit),
        )

    # 3. Parse and validate JSON body
    try:
        payload: Any = await request.json()
    except Exception:
        total_ms = (time.perf_counter() - req_start) * 1000
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_json", "request_id": request_id},
            headers=_build_proxy_headers(request_id, "block", total_ms, total_ms, rate_limit),
        )

    if not isinstance(payload, dict):
        total_ms = (time.perf_counter() - req_start) * 1000
        return JSONResponse(
            status_code=400,
            content={"error": "payload_must_be_json_object", "request_id": request_id},
            headers=_build_proxy_headers(request_id, "block", total_ms, total_ms, rate_limit),
        )

    # 4. Run incoming security pipeline (PII redaction + prompt-injection checks)
    pipeline = request.app.state.pipeline
    decision = await pipeline.inspect_request(payload)

    if decision.action == "block":
        total_ms = (time.perf_counter() - req_start) * 1000
        # Avoid logging raw secrets if blocked on PII
        preview = (
            "[blocked sensitive payload]"
            if any(f.layer == "pii" for f in decision.findings)
            else _extract_preview(payload)
        )
        await _record_audit(
            request,
            request_id=request_id,
            client_id=client_id,
            action="block",
            status_code=403,
            findings=decision.findings,
            overhead_ms=total_ms,
            total_ms=total_ms,
            payload_preview=preview,
        )
        return JSONResponse(
            status_code=403,
            content={
                "error": "blocked_by_sentinelgate",
                "request_id": request_id,
                "findings": [f.model_dump() for f in decision.findings],
            },
            headers=_build_proxy_headers(request_id, "block", total_ms, total_ms, rate_limit),
        )

    forward_payload = (
        decision.sanitized_payload if decision.sanitized_payload is not None else payload
    )

    # 5. Forward to upstream LLM/API using the shared pooled httpx.AsyncClient
    http_client: httpx.AsyncClient = request.app.state.http_client
    upstream_start = time.perf_counter()
    try:
        upstream_res = await http_client.post(
            "/v1/chat/completions",
            json=forward_payload,
        )
    except httpx.TimeoutException:
        total_ms = (time.perf_counter() - req_start) * 1000
        upstream_ms = (time.perf_counter() - upstream_start) * 1000
        overhead_ms = max(0.0, total_ms - upstream_ms)
        await _record_audit(
            request,
            request_id=request_id,
            client_id=client_id,
            action=decision.action,
            status_code=504,
            findings=decision.findings,
            overhead_ms=overhead_ms,
            total_ms=total_ms,
            payload_preview=_extract_preview(forward_payload),
        )
        return JSONResponse(
            status_code=504,
            content={"error": "upstream_timeout", "request_id": request_id},
            headers=_build_proxy_headers(
                request_id, decision.action, overhead_ms, total_ms, rate_limit
            ),
        )
    except httpx.RequestError:
        total_ms = (time.perf_counter() - req_start) * 1000
        upstream_ms = (time.perf_counter() - upstream_start) * 1000
        overhead_ms = max(0.0, total_ms - upstream_ms)
        await _record_audit(
            request,
            request_id=request_id,
            client_id=client_id,
            action=decision.action,
            status_code=502,
            findings=decision.findings,
            overhead_ms=overhead_ms,
            total_ms=total_ms,
            payload_preview=_extract_preview(forward_payload),
        )
        return JSONResponse(
            status_code=502,
            content={"error": "upstream_unreachable", "request_id": request_id},
            headers=_build_proxy_headers(
                request_id, decision.action, overhead_ms, total_ms, rate_limit
            ),
        )
    upstream_ms = (time.perf_counter() - upstream_start) * 1000

    # 6. Parse upstream response and run Output Guard (prevents accidental secret/PII leakage)
    final_action: Literal["allow", "redact", "block"] = decision.action
    all_findings = list(decision.findings)
    try:
        response_data: Any = upstream_res.json()
    except ValueError:
        response_data = {"raw": upstream_res.text}

    if isinstance(response_data, dict):
        output_decision = await pipeline.inspect_response(response_data)
        all_findings.extend(output_decision.findings)
        if output_decision.action == "block":
            total_ms = (time.perf_counter() - req_start) * 1000
            overhead_ms = max(0.0, total_ms - upstream_ms)
            await _record_audit(
                request,
                request_id=request_id,
                client_id=client_id,
                action="block",
                status_code=403,
                findings=all_findings,
                overhead_ms=overhead_ms,
                total_ms=total_ms,
                payload_preview=_extract_preview(forward_payload),
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": "response_blocked_by_output_guard",
                    "request_id": request_id,
                    "findings": [f.model_dump() for f in output_decision.findings],
                },
                headers=_build_proxy_headers(
                    request_id, "block", overhead_ms, total_ms, rate_limit
                ),
            )
        if output_decision.sanitized_payload is not None:
            response_data = output_decision.sanitized_payload
        if output_decision.action == "redact" and final_action == "allow":
            final_action = "redact"

    # 7. Compute exact proxy overhead, record audit event, & return response
    total_ms = (time.perf_counter() - req_start) * 1000
    overhead_ms = max(0.0, total_ms - upstream_ms)

    await _record_audit(
        request,
        request_id=request_id,
        client_id=client_id,
        action=final_action,
        status_code=upstream_res.status_code,
        findings=all_findings,
        overhead_ms=overhead_ms,
        total_ms=total_ms,
        payload_preview=_extract_preview(forward_payload),
    )

    return JSONResponse(
        status_code=upstream_res.status_code,
        content=response_data,
        headers=_build_proxy_headers(request_id, final_action, overhead_ms, total_ms, rate_limit),
    )
