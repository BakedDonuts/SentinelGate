"""Lightweight local mock OpenAI-compatible server for free, offline testing & demos.

Run with:
    uvicorn app.mock_upstream:app --port 8001 --reload
"""

import time
import uuid
from typing import Any

from fastapi import FastAPI, Request

app = FastAPI(title="SentinelGate Mock Upstream LLM")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "mock-upstream-llm"}


@app.post("/v1/chat/completions")
async def mock_chat_completions(request: Request) -> dict[str, Any]:
    """Echoes back a realistic OpenAI-compatible chat completion response."""
    body = await request.json()
    messages = body.get("messages", [])
    last_user_msg = ""
    for msg in reversed(messages):
        if msg.get("role") == "user":
            last_user_msg = str(msg.get("content", ""))
            break

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": body.get("model", "mock-gpt-4o-mini"),
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": f"[Mock LLM] Received prompt safely: {last_user_msg[:200]}",
                },
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": max(1, len(last_user_msg.split())),
            "completion_tokens": 12,
            "total_tokens": max(1, len(last_user_msg.split())) + 12,
        },
    }
