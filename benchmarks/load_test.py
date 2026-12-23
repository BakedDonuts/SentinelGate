"""Step 7: Async concurrency & latency overhead load test for SentinelGate.

Start mock upstream (port 8001) and SentinelGate (port 8000), then run:
    python benchmarks/load_test.py --requests 100 --concurrency 10
"""

import argparse
import asyncio
import math
import time
from collections import Counter

import httpx


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = max(0, min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


async def run_load_test(url: str, api_key: str, total_requests: int, concurrency: int) -> None:
    semaphore = asyncio.Semaphore(concurrency)
    overheads_ms: list[float] = []
    totals_ms: list[float] = []
    statuses: Counter[int] = Counter()

    payload = {
        "model": "mock-gpt-4o-mini",
        "messages": [
            {
                "role": "user",
                "content": "Explain how reverse proxies improve cloud security.",
            }
        ],
    }
    headers = {"Authorization": f"Bearer {api_key}"}

    async with httpx.AsyncClient(timeout=15.0) as client:

        async def _send_one() -> None:
            async with semaphore:
                t0 = time.perf_counter()
                res = await client.post(url, headers=headers, json=payload)
                totals_ms.append((time.perf_counter() - t0) * 1000)
                statuses[res.status_code] += 1
                overhead_hdr = res.headers.get("X-SentinelGate-Overhead-Ms")
                if overhead_hdr is not None:
                    overheads_ms.append(float(overhead_hdr))

        wall_start = time.perf_counter()
        await asyncio.gather(*(_send_one() for _ in range(total_requests)))
        wall_sec = time.perf_counter() - wall_start

    overheads_ms.sort()
    totals_ms.sort()
    rps = total_requests / wall_sec if wall_sec > 0 else 0.0

    ov_p50 = _percentile(overheads_ms, 50)
    ov_p95 = _percentile(overheads_ms, 95)
    ov_p99 = _percentile(overheads_ms, 99)
    tot_p50 = _percentile(totals_ms, 50)
    tot_p95 = _percentile(totals_ms, 95)

    print("\n### SentinelGate Load Test Results\n")
    print("| Metric | Value |")
    print("| :--- | :--- |")
    print(f"| Requests / Concurrency | {total_requests} reqs @ {concurrency} concurrent |")
    print(f"| Throughput | {rps:.1f} req/s |")
    print(f"| Proxy Overhead (p50 / p95 / p99) | {ov_p50:.3f} / {ov_p95:.3f} / {ov_p99:.3f} ms |")
    print(f"| End-to-End Latency (p50 / p95) | {tot_p50:.3f} / {tot_p95:.3f} ms |")
    print(f"| Status Codes | {dict(statuses)} |")


def main() -> None:
    parser = argparse.ArgumentParser(description="Load test SentinelGate proxy overhead.")
    parser.add_argument("--url", default="http://127.0.0.1:8000/v1/chat/completions")
    parser.add_argument("--api-key", default="dev-key-123")
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--concurrency", type=int, default=10)
    args = parser.parse_args()

    asyncio.run(run_load_test(args.url, args.api_key, args.requests, args.concurrency))


if __name__ == "__main__":
    main()
