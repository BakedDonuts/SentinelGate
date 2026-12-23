"""FastAPI application entrypoint for SentinelGate."""

from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.admin import EventBroadcaster
from app.admin import router as admin_router
from app.config import get_settings
from app.db.audit import AuditStore
from app.proxy import router as proxy_router
from app.security.pipeline import SecurityPipeline
from app.security.rate_limit import SlidingWindowRateLimiter

settings = get_settings()
DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage shared resources across the application's lifetime."""
    live_settings = get_settings()
    app.state.http_client = httpx.AsyncClient(
        base_url=live_settings.upstream_url,
        timeout=httpx.Timeout(30.0, connect=5.0),
    )
    app.state.rate_limiter = SlidingWindowRateLimiter(
        redis_url=live_settings.redis_url,
        max_requests=live_settings.rate_limit_rpm,
        window_seconds=60.0,
    )
    await app.state.rate_limiter.connect()
    app.state.pipeline = SecurityPipeline()
    app.state.audit_store = AuditStore(live_settings.audit_db_path)
    await app.state.audit_store.init_db()
    app.state.broadcaster = EventBroadcaster()
    yield
    await app.state.http_client.aclose()
    await app.state.rate_limiter.close()
    await app.state.audit_store.close()


app = FastAPI(
    title=settings.app_name,
    description="Asynchronous API & LLM Security Reverse Proxy",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(proxy_router)
app.include_router(admin_router)

if DASHBOARD_DIR.exists():
    app.mount("/dashboard", StaticFiles(directory=str(DASHBOARD_DIR), html=True), name="dashboard")


@app.get("/", include_in_schema=False)
async def root_redirect() -> RedirectResponse:
    """Redirect root URL directly to the live security dashboard."""
    return RedirectResponse(url="/dashboard/")


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Basic liveness endpoint to verify the proxy is running."""
    return {
        "status": "ok",
        "service": settings.app_name,
        "upstream": settings.upstream_url,
    }
