# Status: Read-only engine-reported speculation counters in status — 2026-12-21 (branch `feat/speculation-counters-status`)

Owner direction (2026-12-21): surface read-only, engine-reported cumulative
speculation counters on `GET /management/v1/metrics/load` and
`keystone status deployment` where the engine exports them, keeping absent or
unexported counters unknown and never using them for routing or lifecycle
decisions ([SPEC](../SPEC.md#17-observability-and-benchmark-evidence) §17,
§20 T51, §21;
[ADR 0042](../design/adr/0042-drafter-catalog.md#amendment-a2-owner-direction-2026-12-21-read-only-speculation-counters-in-status)
A2;
[ADR 0017](../design/adr/0017-version-skew-and-capability-gating.md)).

What changed:
- Added additive `SpeculationCounters` (`draft_tokens`, `accepted_tokens`,
  `drafts`) on `LoadSample` field 12 in
  `crates/keystone-protocol/proto/keystone/management/v1/management.proto` and
  `crates/keystone-protocol/src/reports.rs`, and declared host-to-server
  capability `load_speculation` in `crates/keystone-protocol/src/capabilities.rs`
  (never required for placement or server-to-host commands; older servers
  ignore field 12, older hosts omit it). Wire validation refuses counters on a
  failed scrape (`!scrape_ok`), decodes a `SpeculationCounters` message with
  fields 1–3 absent as `None` (forward-compatible with future additive fields),
  and tolerates `accepted_tokens > draft_tokens` so concurrent un-locked
  multi-core counter scrapes never terminate a host control session.
- Added strict integer Prometheus counter parsing
  (`parse_speculation_counters`) in `crates/keystone-agent/src/load.rs` for
  audited per-engine names only, summing across labels without keeping any
  label and rejecting negative, `-0.0`, fractional, non-finite, or
  out-of-range values:
  - vLLM (`v0.35.0`, `vllm/v1/spec_decode/metrics.py`):
    `vllm:spec_decode_num_draft_tokens_total`,
    `vllm:spec_decode_num_accepted_tokens_total`,
    `vllm:spec_decode_num_drafts_total`.
  - llama.cpp (`v1.1.0`, commit `17152752`, `tools/server/server-task.cpp:1605-1616`):
    `llamacpp:spec_decode_num_draft_tokens_total`,
    `llamacpp:spec_decode_num_accepted_tokens_total`,
    `llamacpp:spec_decode_num_drafts_total`.
  - TensorFold native (`v1.3.7` / `v1.4.7`, `zig/src/server/metrics.zig:153-154, 228-229, 254-255`):
    `tensorfold:mtp_drafted_total` and `tensorfold:mtp_accepted_total` with
    mirror fallback (`tensorfold:spec_decode_num_*_total`) only when the
    primary metric is absent (never double-counted); `drafts` remains `None`.
  - SGLang (`v1.0.0`, `python/sglang/srt/observability/metrics_collector.py`)
    exports no cumulative draft/accepted token counters (only gauges and
    verify-call counts), so it returns `None`. TensorFold 0.6 (Python line),
    custom engines, and failed scrapes return `None`.
  - Wired into `LoadReporter::reports` (shared by remote hosts and standalone
    `EmbeddedLoad`); multi-member deduplication keeps one member's counters
    without summing duplicate scrapes of one engine and never attaches counters
    to a failed scrape.
- Carried `SpeculationView` through `LoadTable`
  (`crates/keystone-controller/src/load_table.rs`) under the existing
  generation-fencing, host-ownership, freshness (`3 s`), and retention (`30 s`)
  rules without persisting it or touching quiescence or routing scores.
- Emitted `sample.speculation` on `GET /management/v1/metrics/load`
  (`crates/keystone-router/src/capacity.rs`) only when at least one counter was
  reported (explicit `null` for an unexported subfield, omitted completely when
  none were reported).
- Updated `keystone status deployment <name>`
  (`crates/keystone-cli/src/client.rs` and `crates/keystone-cli/src/table.rs`)
  to fetch `/metrics/load?deployment=<id>` when a deployment has LMCache on or
  a Ready instance, merge matching `(index, generation)` speculation counters,
  and render `Speculation  instance <idx>: ...` beneath `LMCache` only when
  reported (`(rate unknown)` on `0` drafted, rate omitted if
  `accepted > drafted`, ` (stale)` when `fresh` is `false`, sanitized index).
- Updated `docs/design/adr/0017-version-skew-and-capability-gating.md`,
  `docs/design/adr/0042-drafter-catalog.md` (Amendment A2), `docs/SPEC.md`
  (§17, §20 T51, §21), and `docs/guide/parking.md`.
- Added T51 unit and integration tests across `keystone-protocol`,
  `keystone-agent`, `keystone-controller`, `keystone-router`, and
  `keystone-cli`. Before this change, `LoadSample`, `LoadTable`,
  `/metrics/load`, and `keystone status deployment` carried no speculation
  counters; all new tests pass on this branch.

Verification (CPU and Fake-engine tests only; not qualification):
- `scripts/ci-local.sh --deep` passed all 11 steps with zero failures on
  `e2d1d510`: fast CI gate (9 steps, `unit`: 2,622 passed, 0 failed, 5
  ignored), `core` (2,522 passed, 0 failed, 0 ignored), and `workspace`
  (3,125 passed, 0 failed, 5 ignored) — 5,647 passed, 0 failed, 5 ignored
  across the full workspace.
- After applying the review fixes (forward-compatible empty
  `SpeculationCounters` decode and TensorFold 0.6 exclusion),
  `scripts/ci-local.sh` passed all 9 steps and every touched integration suite
  re-ran cleanly: `keystone-protocol` (`protocol_v2` 28, `version_skew` 32),
  `keystone-agent` (`load` 26), `keystone-controller` (`agent_sessions` 27,
  `version_skew` 21), `keystone-router` (`capacity` 5), and `keystone-cli`
  (`wording_gate` 5).
- CPU and Fake-engine tests are not qualification. Live checks remain owed on
  real GPU hosts running speculative vLLM (`v0.35.0`), llama.cpp (`v1.1.0`),
  and native TensorFold (`v1.4.7`) deployments to confirm live `/metrics`
  counter visibility on `GET /management/v1/metrics/load` and
  `keystone status deployment`.

# Release note: Engines

- **Read-only speculation counters in deployment status and load metrics.**
  When a vLLM, llama.cpp, or native TensorFold launch exports cumulative
  speculative decoding counters on its loopback `/metrics`,
  `GET /management/v1/metrics/load` now includes `sample.speculation`
  (`draft_tokens`, `accepted_tokens`, `drafts`) and
  `keystone status deployment` displays a per-instance `Speculation` summary
  line. Engines that do not export cumulative speculation counters (including
  SGLang and custom engines) keep the field absent rather than showing zero.
