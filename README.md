# SentinelGate

An asynchronous **API & LLM Security Reverse Proxy** built with Python, FastAPI, Redis, and SQLite to protect LLM and REST backends against abuse, credential/PII leakage, and prompt-injection attacks—complete with a live WebSocket security dashboard and interactive Attack Playground.

## Architecture

```text
  Client App / Browser Playground
        │  Authorization: Bearer <api-key>
        ▼
┌──────────────────────────────────────────────────────────┐
│                 SentinelGate (FastAPI)                   │
│                                                          │
│  1. Auth & Rate Limiter    (Constant-time + Redis Lua)   │
│  2. Input Sanitizer        (Regex + Luhn + Entropy PII)  │
│  3. Prompt-Injection Guard (Anti-evasion + OWASP LLM01)  │
│  4. Async Proxy Forwarder  (Pooled httpx + Overhead ms)  │
│  5. Output Guard           (Scrubs leaked LLM secrets)   │
└───────────┬───────────────────────────────┬──────────────┘
            │ (Allow / Redact)              │ (Audit + Live WS)
            ▼                               ▼
   Upstream LLM / API              SQLite Audit Store +
   (or local Mock Server)          Live Dashboard (/dashboard)
```

## Key Engineering & Security Features

- **Constant-Time Auth & Safe Client Hashing:** Validates `Authorization: Bearer` / `X-API-Key` using `hmac.compare_digest` and hashes keys with SHA-256 so raw credentials never touch Redis or logs.
- **Atomic Sliding-Window Rate Limiter:** Uses a Redis Sorted Set Lua script (`ZREMRANGEBYSCORE` + `ZCARD` + `ZADD`) with automatic in-memory fallback, emitting `X-RateLimit-*` and `Retry-After` headers.
- **Precision PII & Secret Redaction + Output Guard:** Combines known secret signatures (AWS, OpenAI, GitHub, Stripe, JWTs, PEM keys), **Luhn checksum verification** for credit cards, and **Shannon entropy** checks for unknown high-entropy secrets—on both incoming prompts *and* outgoing LLM responses.
- **Anti-Evasion Prompt-Injection Detector:** Defeats Unicode full-width/Cyrillic homoglyphs, zero-width invisible characters, and Base64-encoded attacks before applying weighted OWASP LLM01 rules with a pluggable Tier 2 ML/ONNX short-circuit hook.
- **Live Telemetry & Interactive Attack Playground:** Async SQLite audit store + `/admin/metrics` + WebSocket `/ws/events` powering a dark-mode security dashboard with one-click attack simulation.

## Quickstart (Local Dev — No API Keys Required)

```powershell
# 1. Create & activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies & configure .env
pip install -r requirements.txt
Copy-Item .env.example .env

# 3. Start the free local mock LLM server (Terminal 1)
uvicorn app.mock_upstream:app --port 8001 --reload

# 4. Start SentinelGate proxy (Terminal 2)
uvicorn app.main:app --port 8000 --reload

# 5. Open the Live Security Dashboard & Attack Playground in your browser:
#    http://127.0.0.1:8000/dashboard/
```

## Run With Docker Compose (Includes Redis)

```bash
docker compose up --build
```
Then open `http://localhost:8000/dashboard/`.

## Benchmarks (Measured Locally on Windows / Python 3.15)

### Prompt-Injection Detection (`python benchmarks/eval_detection.py`)
| Metric | Measured Result |
| :--- | :--- |
| Evaluation Suite | 40 samples (20 OWASP LLM01 / obfuscated attacks + 20 tricky benign prompts) |
| Precision | **100.0%** |
| Recall | **100.0%** |
| F1 Score | **100.0%** |
| False Positive Rate | **0.0%** |
| Detection Latency (p50 / p95) | **0.012 ms / 0.028 ms** |

### Concurrency & Proxy Overhead (`python benchmarks/load_test.py --requests 200 --concurrency 10`)
| Metric | Measured Result |
| :--- | :--- |
| Load Profile | 200 requests @ 10 concurrent workers |
| Success Rate | **200 / 200 (100%)** |
| Throughput | **97.6 req/s** |
| Proxy Overhead (p50 / p95 / p99) | **4.26 ms / 6.10 ms / 6.62 ms** |

## Testing & Benchmarks

```powershell
# Run full unit & integration test suite
pytest -v

# Check code style with Ruff
ruff check .

# Evaluate prompt-injection Precision, Recall, F1, False Positive Rate & Latency
python benchmarks/eval_detection.py

# Run async concurrency load test (with servers running on ports 8000 & 8001)
python benchmarks/load_test.py --requests 100 --concurrency 10
```
