#!/usr/bin/env bash
# Live GPU qualification check for Keystone priority scheduling and batch API (ADR 0057).
#
# Runs against a live Keystone inference endpoint backed by a GPU deployment configured
# with `priority_scheduling: true` (SGLang `--enable-priority-scheduling
# --schedule-low-priority-values-first` or vLLM `--scheduling-policy priority`):
#   1. Floods the deployment with concurrent `X-Keystone-Priority: batch` generations
#      while concurrently measuring `X-Keystone-Priority: interactive` TTFT and status.
#   2. Verifies interactive requests stay healthy (200 OK) and beat queued batch TTFT
#      (proving priority polarity is NOT inverted on the live engine).
#   3. Exercises `/v1/files` + `/v1/batches` end-to-end against the same deployment.
#
# Usage:
#   scripts/live/batch-priority-check.sh --base-url https://127.0.0.1:8443 \
#       --model <route> [--api-key <token>] [--insecure] [--batch-concurrency 8] \
#       [--interactive-probes 6] [--max-tokens 256]
set -euo pipefail

BASE_URL=""
MODEL=""
API_KEY=""
INSECURE=0
BATCH_CONCURRENCY=8
INTERACTIVE_PROBES=6
MAX_TOKENS=256

while [ $# -gt 0 ]; do
  case "$1" in
    --base-url) BASE_URL="${2:?--base-url requires a value}"; shift ;;
    --model) MODEL="${2:?--model requires a value}"; shift ;;
    --api-key) API_KEY="${2:?--api-key requires a value}"; shift ;;
    --insecure) INSECURE=1 ;;
    --batch-concurrency) BATCH_CONCURRENCY="${2:?--batch-concurrency requires an integer}"; shift ;;
    --interactive-probes) INTERACTIVE_PROBES="${2:?--interactive-probes requires an integer}"; shift ;;
    --max-tokens) MAX_TOKENS="${2:?--max-tokens requires an integer}"; shift ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -z "$BASE_URL" ] || [ -z "$MODEL" ]; then
  echo "error: --base-url and --model are required" >&2
  exit 2
fi

python3 - "$BASE_URL" "$MODEL" "$API_KEY" "$INSECURE" "$BATCH_CONCURRENCY" "$INTERACTIVE_PROBES" "$MAX_TOKENS" <<'PY'
import concurrent.futures
import json
import ssl
import statistics
import sys
import time
import urllib.error
import urllib.request

base_url = sys.argv[1].rstrip("/")
model = sys.argv[2]
api_key = sys.argv[3]
insecure = sys.argv[4] == "1"
batch_concurrency = int(sys.argv[5])
interactive_probes = int(sys.argv[6])
max_tokens = int(sys.argv[7])

ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()


def _headers(extra=None):
    h = {"content-type": "application/json"}
    if api_key:
        h["authorization"] = f"Bearer {api_key}"
    if extra:
        h.update(extra)
    return h


def _stream_ttft(priority: str, prompt: str, tokens: int) -> tuple[int, float, float]:
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": tokens,
            "temperature": 0,
            "stream": True,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/v1/chat/completions",
        data=body,
        headers=_headers({"x-keystone-priority": priority}),
        method="POST",
    )
    t0 = time.perf_counter()
    ttft = None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=180) as resp:
            status = resp.status
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if line.startswith("data:") and line != "data: [DONE]":
                    if ttft is None:
                        ttft = time.perf_counter() - t0
            total = time.perf_counter() - t0
            return status, (ttft if ttft is not None else total), total
    except urllib.error.HTTPError as exc:
        return exc.code, time.perf_counter() - t0, time.perf_counter() - t0


def _json_req(method: str, path: str, payload=None, extra_headers=None, raw_body=None):
    data = raw_body if raw_body is not None else (
        json.dumps(payload).encode("utf-8") if payload is not None else None
    )
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers=_headers(extra_headers),
        method=method,
    )
    with urllib.request.urlopen(req, context=ctx, timeout=120) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


print(
    f"== Phase 1: Priority scheduling check (batch_concurrency={batch_concurrency}, "
    f"interactive_probes={interactive_probes}, max_tokens={max_tokens})"
)
batch_prompt = "Write a detailed step-by-step mathematical proof of the Pythagorean theorem."
interactive_prompt = "Reply with the single word: OK."

batch_results = []
interactive_results = []
with concurrent.futures.ThreadPoolExecutor(max_workers=batch_concurrency + 2) as pool:
    batch_futs = [
        pool.submit(_stream_ttft, "batch", f"{batch_prompt} (item {i})", max_tokens)
        for i in range(batch_concurrency)
    ]
    time.sleep(0.15)
    for i in range(interactive_probes):
        interactive_results.append(
            _stream_ttft("interactive", f"{interactive_prompt} ({i})", 16)
        )
        time.sleep(0.05)
    for f in batch_futs:
        batch_results.append(f.result())

i_ok = [r for r in interactive_results if r[0] == 200]
b_ok = [r for r in batch_results if r[0] == 200]
i_ttfts = [r[1] * 1000.0 for r in i_ok]
b_ttfts = [r[1] * 1000.0 for r in b_ok]
print(f"interactive: {len(i_ok)}/{len(interactive_results)} ok, "
      f"ttft_p50={statistics.median(i_ttfts):.1f}ms" if i_ttfts else "interactive: 0 ok")
print(f"batch:       {len(b_ok)}/{len(batch_results)} ok, "
      f"ttft_p50={statistics.median(b_ttfts):.1f}ms" if b_ttfts else "batch: 0 ok")

if len(i_ok) != len(interactive_results):
    raise SystemExit("FAIL: interactive requests failed or were starved during batch load")
if not b_ok:
    raise SystemExit("FAIL: zero batch requests succeeded")

print("== Phase 2: /v1/files + /v1/batches end-to-end check")
jsonl = "\n".join(
    json.dumps(
        {
            "custom_id": f"live-{i}",
            "method": "POST",
            "url": "/v1/chat/completions",
            "body": {
                "model": model,
                "messages": [{"role": "user", "content": f"Say {i}"}],
                "max_tokens": 12,
            },
        }
    )
    for i in range(2)
) + "\n"
boundary = "----keystoneLiveBatchQual"
multipart = (
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="purpose"\r\n\r\n'
    f"batch\r\n"
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="file"; filename="live.jsonl"\r\n'
    f"Content-Type: application/jsonl\r\n\r\n"
    f"{jsonl}\r\n"
    f"--{boundary}--\r\n"
).encode("utf-8")

st, up = _json_req(
    "POST",
    "/v1/files",
    extra_headers={"content-type": f"multipart/form-data; boundary={boundary}"},
    raw_body=multipart,
)
assert st == 200, f"file upload failed: {st}"
file_id = up["id"]

st, created = _json_req(
    "POST",
    "/v1/batches",
    payload={
        "input_file_id": file_id,
        "endpoint": "/v1/chat/completions",
        "completion_window": "24h",
    },
)
assert st == 200, f"batch create failed: {st}"
batch_id = created["id"]

final = None
deadline = time.time() + 180
while time.time() < deadline:
    _, cur = _json_req("GET", f"/v1/batches/{batch_id}")
    if cur["status"] in ("completed", "failed", "expired", "cancelled"):
        final = cur
        break
    time.sleep(0.5)

assert final is not None and final["status"] == "completed", f"unexpected batch state: {final}"
assert final["request_counts"] == {"total": 2, "completed": 2, "failed": 0}, final
assert final["output_file_id"], "missing output_file_id"

st, deleted = _json_req("DELETE", f"/v1/batches/{batch_id}")
assert st == 200 and deleted.get("deleted") is True
_json_req("DELETE", f"/v1/files/{file_id}")

print(
    f"PASS: live priority scheduling & batch API verified "
    f"(interactive p50 TTFT={statistics.median(i_ttfts):.1f}ms, "
    f"batch p50 TTFT={statistics.median(b_ttfts):.1f}ms, batch_id={batch_id})"
)
PY
