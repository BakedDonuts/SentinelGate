"""Step 5: Async SQLite audit logging & security metrics aggregation."""

import asyncio
import json
import math
from collections import Counter
from typing import Any

import aiosqlite

from app.models import AuditEvent


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute the nearest-rank percentile (e.g., 50 or 95) on a sorted list."""
    if not sorted_values:
        return 0.0
    idx = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return round(sorted_values[idx], 3)


class AuditStore:
    """Persists every proxy security decision and serves metrics for the live dashboard.

    Uses SQLite WAL (Write-Ahead Logging) mode + a persistent async connection guarded
    by an asyncio.Lock so high-concurrency proxy traffic never hits SQLite lock errors.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    async def _get_conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            conn = await aiosqlite.connect(self.db_path, timeout=5.0)
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA journal_mode=WAL")
            await conn.execute("PRAGMA synchronous=NORMAL")
            await conn.execute("PRAGMA busy_timeout=5000")
            self._conn = conn
        return self._conn

    async def init_db(self) -> None:
        """Create the `audit_events` table and timestamp index if they don't exist."""
        async with self._lock:
            db = await self._get_conn()
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    findings_json TEXT NOT NULL,
                    proxy_overhead_ms REAL NOT NULL,
                    total_latency_ms REAL NOT NULL,
                    payload_preview TEXT NOT NULL
                )
                """
            )
            await db.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events (timestamp DESC)"
            )
            await db.commit()

    async def close(self) -> None:
        """Close the persistent SQLite connection cleanly on shutdown."""
        async with self._lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None

    async def log_event(self, event: AuditEvent) -> None:
        """Insert a single AuditEvent row using parameterized SQL (prevents SQL injection)."""
        findings_json = json.dumps([f.model_dump() for f in event.findings])
        async with self._lock:
            db = await self._get_conn()
            await db.execute(
                """
                INSERT INTO audit_events (
                    timestamp, request_id, client_id, endpoint, action,
                    status_code, findings_json, proxy_overhead_ms,
                    total_latency_ms, payload_preview
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp.isoformat(),
                    event.request_id,
                    event.client_id,
                    event.endpoint,
                    event.action,
                    event.status_code,
                    findings_json,
                    round(event.proxy_overhead_ms, 3),
                    round(event.total_latency_ms, 3),
                    event.payload_preview[:240],
                ),
            )
            await db.commit()

    async def get_recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return the most recent audit events for the live dashboard feed."""
        safe_limit = max(1, min(limit, 200))
        async with self._lock:
            db = await self._get_conn()
            cursor = await db.execute(
                """
                SELECT timestamp, request_id, client_id, endpoint, action,
                       status_code, findings_json, proxy_overhead_ms,
                       total_latency_ms, payload_preview
                FROM audit_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            )
            rows = await cursor.fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "timestamp": row["timestamp"],
                    "request_id": row["request_id"],
                    "client_id": row["client_id"],
                    "endpoint": row["endpoint"],
                    "action": row["action"],
                    "status_code": row["status_code"],
                    "findings": json.loads(row["findings_json"]),
                    "proxy_overhead_ms": row["proxy_overhead_ms"],
                    "total_latency_ms": row["total_latency_ms"],
                    "payload_preview": row["payload_preview"],
                }
            )
        return results

    async def get_metrics_summary(self) -> dict[str, Any]:
        """Compute total requests, blocked/redacted counts, top rules, and p50/p95 overhead."""
        async with self._lock:
            db = await self._get_conn()
            cursor = await db.execute(
                "SELECT action, findings_json, proxy_overhead_ms FROM audit_events"
            )
            rows = await cursor.fetchall()

        action_counts = Counter(row["action"] for row in rows)
        overheads = sorted(float(row["proxy_overhead_ms"]) for row in rows)
        rule_counts: Counter[str] = Counter()

        for row in rows:
            for finding in json.loads(row["findings_json"]):
                rule_id = finding.get("rule_id")
                if rule_id:
                    rule_counts[rule_id] += 1

        return {
            "total_requests": len(rows),
            "allowed": action_counts.get("allow", 0),
            "redacted": action_counts.get("redact", 0),
            "blocked": action_counts.get("block", 0),
            "p50_overhead_ms": _percentile(overheads, 50),
            "p95_overhead_ms": _percentile(overheads, 95),
            "top_rules": [
                {"rule_id": rule_id, "count": count}
                for rule_id, count in rule_counts.most_common(8)
            ],
        }

    async def clear_events(self) -> int:
        """Delete all stored audit events and return how many rows were removed."""
        async with self._lock:
            db = await self._get_conn()
            cursor = await db.execute("DELETE FROM audit_events")
            deleted = cursor.rowcount if cursor.rowcount is not None else 0
            await db.commit()
        return deleted
