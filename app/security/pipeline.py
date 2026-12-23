"""Orchestrates all SentinelGate security layers and tracks per-stage latency."""

import time
from collections.abc import Callable
from typing import Any, Literal

from app.config import get_settings
from app.models import SecurityDecision, ThreatFinding
from app.security.injection import InjectionDetector
from app.security.pii import scan_and_redact_payload

# Untrusted message roles in OpenAI-style chat payloads (developer 'system' prompts are trusted)
_UNTRUSTED_ROLES = {"user", "tool", "function"}


def _extract_untrusted_texts(payload: dict[str, Any]) -> list[str]:
    """Extract untrusted prompt text for prompt-injection inspection.

    For OpenAI-compatible payloads, inspects `user`/`tool` messages only so the
    application's own `system` instructions are never falsely flagged.
    """
    messages = payload.get("messages")
    if isinstance(messages, list):
        texts: list[str] = []
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role", "user")).lower()
            if role not in _UNTRUSTED_ROLES:
                continue
            content = msg.get("content")
            if isinstance(content, str):
                texts.append(content)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        texts.append(part["text"])
        return texts

    # Fallback for generic JSON prompts (e.g. {"prompt": "..."})
    collected: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            collected.append(node)
        elif isinstance(node, list):
            for item in node:
                _walk(item)
        elif isinstance(node, dict):
            for val in node.values():
                _walk(val)

    _walk(payload)
    return collected


class SecurityPipeline:
    """Runs cheap checks first (fail-fast) and aggregates findings + timings."""

    def __init__(
        self,
        pii_action: Literal["redact", "block", "log"] | None = None,
        injection_threshold: float | None = None,
        enable_ml: bool | None = None,
        ml_scorer: Callable[[str], float] | None = None,
    ) -> None:
        settings = get_settings()
        self.pii_action: Literal["redact", "block", "log"] = pii_action or settings.pii_action
        self.injection_threshold: float = (
            injection_threshold
            if injection_threshold is not None
            else settings.injection_threshold
        )
        self.injection_detector = InjectionDetector(
            threshold=self.injection_threshold,
            enable_ml=settings.enable_ml_detector if enable_ml is None else enable_ml,
            ml_scorer=ml_scorer,
            onnx_model_dir=settings.onnx_model_dir,
        )

    async def inspect_request(self, payload: dict[str, Any]) -> SecurityDecision:
        """Inspect an incoming LLM/API JSON payload before forwarding upstream."""
        findings: list[ThreatFinding] = []
        stage_timings_ms: dict[str, float] = {}
        current_payload: dict[str, Any] = payload
        action: Literal["allow", "redact", "block"] = "allow"

        # Stage 1: PII & Secret Scanner (<1ms regex + Luhn + Shannon entropy)
        t0 = time.perf_counter()
        redacted_payload, pii_findings = scan_and_redact_payload(current_payload, layer="pii")
        stage_timings_ms["pii"] = round((time.perf_counter() - t0) * 1000, 3)

        if pii_findings:
            findings.extend(pii_findings)
            if self.pii_action == "block":
                return SecurityDecision(
                    action="block",
                    findings=findings,
                    sanitized_payload=None,
                    stage_timings_ms=stage_timings_ms,
                )
            if self.pii_action == "redact":
                action = "redact"
                current_payload = redacted_payload

        # Stage 2: Two-tier Prompt-Injection Detector (Heuristics + optional ONNX ML)
        t1 = time.perf_counter()
        untrusted_texts = _extract_untrusted_texts(current_payload)
        injection_findings: list[ThreatFinding] = []
        for text in untrusted_texts:
            injection_findings.extend(self.injection_detector.inspect(text))
        stage_timings_ms["injection"] = round((time.perf_counter() - t1) * 1000, 3)

        if injection_findings:
            findings.extend(injection_findings)
            max_inj_score = max(f.score for f in injection_findings)
            if max_inj_score >= self.injection_threshold:
                return SecurityDecision(
                    action="block",
                    findings=findings,
                    sanitized_payload=None,
                    stage_timings_ms=stage_timings_ms,
                )

        return SecurityDecision(
            action=action,
            findings=findings,
            sanitized_payload=current_payload,
            stage_timings_ms=stage_timings_ms,
        )

    async def inspect_response(self, payload: dict[str, Any]) -> SecurityDecision:
        """Output Guard: scan upstream LLM responses to prevent accidental secret/PII leaks."""
        t0 = time.perf_counter()
        redacted_payload, output_findings = scan_and_redact_payload(payload, layer="output_guard")
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)

        if not output_findings:
            return SecurityDecision(
                action="allow",
                sanitized_payload=payload,
                stage_timings_ms={"output_guard": elapsed_ms},
            )

        if self.pii_action == "block":
            return SecurityDecision(
                action="block",
                findings=output_findings,
                sanitized_payload=None,
                stage_timings_ms={"output_guard": elapsed_ms},
            )

        if self.pii_action == "redact":
            return SecurityDecision(
                action="redact",
                findings=output_findings,
                sanitized_payload=redacted_payload,
                stage_timings_ms={"output_guard": elapsed_ms},
            )

        return SecurityDecision(
            action="allow",
            findings=output_findings,
            sanitized_payload=payload,
            stage_timings_ms={"output_guard": elapsed_ms},
        )
