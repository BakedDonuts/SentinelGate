"""Step 2: Constant-time API Key auth & Redis/in-memory sliding-window rate limiter."""

import asyncio
import hashlib
import hmac
import math
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError


@dataclass
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int
    backend: str = "memory"


def extract_api_key(request: Request) -> str | None:
    """Extract client API key from `Authorization: Bearer <key>` or `X-API-Key`."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token

    api_key_header = request.headers.get("X-API-Key", "").strip()
    return api_key_header or None


def verify_api_key(provided_key: str | None, valid_keys: set[str]) -> str | None:
    """Verify API key in constant time and return a safe hashed client_id (never raw key).

    Uses hmac.compare_digest to avoid timing side-channel leaks and hashes the key
    with SHA-256 so raw credentials never appear in Redis keys or audit logs.
    """
    if not provided_key or not valid_keys:
        return None

    matched = False
    for candidate in valid_keys:
        if hmac.compare_digest(provided_key, candidate):
            matched = True

    if not matched:
        return None

    digest = hashlib.sha256(provided_key.encode("utf-8")).hexdigest()[:12]
    return f"key_{digest}"


# Atomic Lua script for Redis sliding-window log rate limiting:
# KEYS[1] = sorted set key
# ARGV[1] = now (float seconds)
# ARGV[2] = window_seconds
# ARGV[3] = max_requests
# ARGV[4] = unique member id for this request
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)

if count < limit then
    redis.call('ZADD', key, now, member)
    redis.call('EXPIRE', key, math.ceil(window) + 1)
    return {1, limit - count - 1, math.ceil(window)}
else
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_sec = math.ceil(window)
    if oldest[2] then
        reset_sec = math.max(1, math.ceil(window - (now - tonumber(oldest[2]))))
    end
    return {0, 0, reset_sec}
end
"""


class SlidingWindowRateLimiter:
    """Sliding-window rate limiter backed by Redis (atomic Lua ZSET) with an in-memory fallback.

    Why sliding window?
        Fixed-window counters allow 2x traffic bursts across minute boundaries.
        A sliding-window log enforces the exact RPM cap over any rolling window.
    """

    def __init__(
        self,
        redis_url: str | None = None,
        max_requests: int = 30,
        window_seconds: float = 60.0,
    ) -> None:
        self.redis_url = redis_url
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._redis: Redis | None = None
        self._redis_disabled = False
        self._memory_windows: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

        if redis_url:
            self._redis = Redis.from_url(
                redis_url,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
                decode_responses=True,
            )

    async def connect(self) -> None:
        """Probe Redis once at startup so user requests never pay connection timeout latency."""
        if self._redis is None:
            return
        try:
            await self._redis.ping()
        except RedisError:
            self._redis_disabled = True

    async def close(self) -> None:
        if self._redis is not None:
            await self._redis.aclose()

    async def _check_redis(self, client_id: str, now: float) -> RateLimitResult:
        assert self._redis is not None
        key = f"sentinelgate:rl:{client_id}"
        member = f"{now}:{uuid.uuid4().hex[:8]}"
        allowed, remaining, reset_sec = await self._redis.eval(
            _SLIDING_WINDOW_LUA,
            1,
            key,
            now,
            self.window_seconds,
            self.max_requests,
            member,
        )
        return RateLimitResult(
            allowed=bool(allowed),
            limit=self.max_requests,
            remaining=int(remaining),
            reset_seconds=int(reset_sec),
            backend="redis",
        )

    async def _check_memory(self, client_id: str, now: float) -> RateLimitResult:
        async with self._lock:
            window = self._memory_windows[client_id]
            cutoff = now - self.window_seconds
            while window and window[0] <= cutoff:
                window.popleft()

            if len(window) < self.max_requests:
                window.append(now)
                remaining = self.max_requests - len(window)
                reset_sec = max(1, math.ceil(self.window_seconds - (now - window[0])))
                return RateLimitResult(
                    allowed=True,
                    limit=self.max_requests,
                    remaining=remaining,
                    reset_seconds=reset_sec,
                    backend="memory",
                )

            reset_sec = max(1, math.ceil(self.window_seconds - (now - window[0])))
            return RateLimitResult(
                allowed=False,
                limit=self.max_requests,
                remaining=0,
                reset_seconds=reset_sec,
                backend="memory",
            )

    async def check(self, client_id: str) -> RateLimitResult:
        """Check whether `client_id` is within its rolling window quota."""
        now = time.time()
        if self._redis is not None and not self._redis_disabled:
            try:
                return await self._check_redis(client_id, now)
            except RedisError:
                # Fall back seamlessly to local in-memory limiter if Redis isn't running
                self._redis_disabled = True

        return await self._check_memory(client_id, now)
