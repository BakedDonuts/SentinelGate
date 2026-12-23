"""Shared Pydantic schemas used across the proxy, security pipeline, and audit logs."""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field


class ThreatFinding(BaseModel):
    """A single security finding produced by a detector layer."""

    layer: Literal["rate_limit", "pii", "injection_heuristic", "injection_ml", "output_guard"]
    rule_id: str
    severity: Literal["low", "medium", "high", "critical"]
    score: float = Field(ge=0.0, le=1.0, default=1.0)
    detail: str


class SecurityDecision(BaseModel):
    """Aggregate decision returned by the security pipeline."""

    action: Literal["allow", "redact", "block"] = "allow"
    findings: list[ThreatFinding] = Field(default_factory=list)
    sanitized_payload: dict[str, Any] | None = None
    stage_timings_ms: dict[str, float] = Field(default_factory=dict)

    @property
    def total_overhead_ms(self) -> float:
        return round(sum(self.stage_timings_ms.values()), 3)


class AuditEvent(BaseModel):
    """Structured record stored in SQLite and streamed to the live dashboard."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    request_id: str
    client_id: str
    endpoint: str
    action: Literal["allow", "redact", "block"]
    status_code: int
    findings: list[ThreatFinding] = Field(default_factory=list)
    proxy_overhead_ms: float = 0.0
    total_latency_ms: float = 0.0
    payload_preview: str = ""
