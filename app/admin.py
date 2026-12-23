"""Step 5-6: Admin telemetry REST endpoints and live WebSocket event broadcaster."""

from typing import Any

from fastapi import APIRouter, Query, Request, WebSocket, WebSocketDisconnect

router = APIRouter(tags=["admin"])


class EventBroadcaster:
    """Manages connected dashboard WebSocket clients and pushes live audit events."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections.discard(websocket)

    async def broadcast(self, event_dict: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(event_dict)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)


@router.get("/admin/metrics")
async def get_metrics(request: Request) -> dict[str, Any]:
    """Return aggregate counts, top triggered security rules, and p50/p95 overhead."""
    return await request.app.state.audit_store.get_metrics_summary()


@router.get("/admin/logs")
async def get_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """Return recent security audit events for the dashboard feed."""
    events = await request.app.state.audit_store.get_recent_events(limit=limit)
    return {"events": events}


@router.delete("/admin/logs")
async def clear_logs(request: Request) -> dict[str, int]:
    """Clear stored audit logs and reset dashboard telemetry counters."""
    deleted = await request.app.state.audit_store.clear_events()
    return {"deleted": deleted}


@router.websocket("/ws/events")
async def websocket_events(websocket: WebSocket) -> None:
    """Live event stream consumed by the SentinelGate browser dashboard."""
    broadcaster: EventBroadcaster = websocket.app.state.broadcaster
    await broadcaster.connect(websocket)
    try:
        while True:
            # Keep connection alive; dashboard does not need to send messages
            await websocket.receive_text()
    except WebSocketDisconnect:
        broadcaster.disconnect(websocket)
