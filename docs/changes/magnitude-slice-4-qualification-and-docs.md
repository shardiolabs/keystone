# Magnitude live discrete-GPU qualification (MG1–MG10), SSE compatibility fix, and operator docs (ADR 0061 Slice 4)

## Summary

Implements Slice 4 of ADR 0061 (`docs/design/adr/0061-magnitude-engine.md`):

- **Live SSE compatibility fix (`crates/keystone-adapters/src/forward.rs`)**:
  caught during live `MG2` qualification — `magnitude-engine` omits `finish_reason`
  on intermediate SSE chunks (`#[serde(skip_serializing_if = "Option::is_none")]`)
  rather than serializing `"finish_reason": null`. Updated `Parser::chunk` to
  accept `None | Some(Value::Null)` on intermediate deltas while continuing to
  require an explicit terminal `finish_reason` before `[DONE]`, with a regression
  unit test (`intermediate_sse_chunks_without_finish_reason_key_are_accepted`).
- **Typed option table & operator guide (`docs/guide/engine-flags.md`, `crates/keystone-config/src/magnitude.rs`, `crates/keystone-config/tests/engine_flag_table.rs`)**:
  added the `## Magnitude 0.1.0` option table (matching `engine_flag_table` and
  `engine_flag_ownership` tests) and aligned `TYPED_FIELDS` with Keystone's
  `engine_config.<field>` convention.

## Live discrete-GPU qualification (`MG1`–`MG10`)

Executed end-to-end through the compiled `keystone` standalone role against
patched `magnitude-engine 0.1.0+1691bf50` (built from pinned upstream commit
`1691bf504ded3b44e77471c876579bf64304a24b`) with bundled CUDA 12.9 NVRTC
(`libnvrtc.so.12`, `libnvrtc-builtins.so.12.9`), `Muse-Glimmer-1.5-30B-EQ2.gguf`,
and `dflash-Muse-Glimmer-1.5-30B-INT4-Q4_K.gguf` on an NVIDIA GeForce RTX 4090
Laptop GPU (`16,376 MiB`, driver `620.70.10`, Linux `7.0.0-48-generic` with
Landlock enabled):

| Row | Result | Observed live evidence |
|---|---|---|
| `MG1` | PASS | `keystone engine detect` discovered `magnitude-engine` via metadata only; `--deep-park enabled` refused `capability_missing`; `engine add --drift refuse` recorded `0.1.0+1691bf50` + combined binary/NVRTC digest (`sha256:fd03dd8f...`); appending 1 byte to `runtime/libnvrtc.so.12` after registration marked the profile `drifted` and refused launch with `installation_drift`. |
| `MG2` | PASS | Cold first-run NVRTC autotune reached Ready in `263.88 s`, populating `1,151` cache files (`3.1 MiB`) inside `<state>/engines/magnitude/0.1.0+1691bf50/kernels`; warm second start reused the cache and reached Ready in `31.81 s` (`8.3×` faster). |
| `MG3` | PASS | Through Keystone's router: `reasoning_effort` `high`/`low`/`none` (`"391"`), `tool_calls` (`get_weather({"city":"Lisbon"})`), strict `json_schema` (`{"city":"Lisbon","temp_c":22}`), and 7,686-token long-context needle retrieval (`AURORA-7391-ZETA` in `5.5 s`). |
| `MG4` | PASS | Multi-tenant `cache_salt` isolation: `tenant-alpha-1` cold TTFT `2.652 s` (`0/2,664` cached) → warm TTFT `0.137 s` (`2,663/2,664` cached, `19.4×` faster); `tenant-beta-2` cold TTFT `2.648 s` (`0/2,664` cached, zero cross-tenant reuse). |
| `MG5` | PASS | Concurrent streaming continuous batching completed `4/4` at C4 (`64.0 agg tok/s`) and `8/8` at C8 (`78.0 agg tok/s`). |
| `MG6` | PASS | Amended ADR 0019 §2 discrete reserve (`max(384 MiB, 5%)`) derived `15.2 GiB` `managed_limit` on `16 GiB` (`5%` reserve). All-GPU `EQ2` (`device_room_bytes: 8800MiB`) allocated `7.39 GiB` (`7,933,526,016 B`), fitting inside an 8 GiB card's `7.60 GiB` limit. Forwarding `--weight-cap 4500MiB` on dense `EQ2` failed closed cleanly (`experts cannot stream: the model routes no experts`) with zero leaked GPU memory (`109 MiB` baseline); `--weight-cap` expert streaming applies to MoE models. |
| `MG7` | PASS | Native DFlash2 speculative decoding (`--draft` + `--method dflash2`) reached **`96.4 tok/s`** single-stream (`59` tokens in `0.612 s`, `11,712 MiB` VRAM, `~2.6×` over non-speculative); `speculation: off` (`--method plain`) booted warm in `34.97 s` and answered `"OK"`. |
| `MG8` | PASS | `keystone stop deployment` drained and terminated in `0.12 s` with zero leftover `magnitude-engine` / `--worker` processes and GPU memory returned to baseline `109 MiB`. |
| `MG9` | PASS | Real Linux 7.0 Landlock `engine_isolation: files` booted warm in `31.79 s` and answered `"CONFINED"` with read-only prefix/checkpoint and writable private `--cache-dir`. |
| `MG10` | PASS | Under `host.retention: zero`, both `RUST_LOG=debug` and `--tuning-trace` were refused at deploy; inference with `cache_salt` echoed the sentinel token and a full byte scan of the state directory found zero leaks (`disk_leaks: []`), returning to `109 MiB` VRAM on stop. |

## Qualification status & remaining boundary

All 10 live rows (`MG1`–`MG10`) passed on discrete CUDA hardware. Per ADR 0061
§13, promoting `0.1.0+1691bf50` into the verified set additionally requires live
verification on a unified-memory host; until that run is recorded, Magnitude
builds remain classified as `custom: true` (runnable with notice).
