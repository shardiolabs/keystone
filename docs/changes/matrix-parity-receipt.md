# Status: Structured parity and stability receipt tool for the live matrix harness — 2026-12-21 (branch `feat/matrix-parity-receipt`)

Added `scripts/live/matrix/parity.py` and its standard-library unit/fake-router
suite `scripts/live/matrix/tests/test_parity.py` to produce structured,
integrity-checked parity receipts for TF3 (drafted vs plain token equality,
[ADR 0039](../design/adr/0039-tensorfold-1.md)),
[ADR 0042](../design/adr/0042-drafter-catalog.md) drafter comparisons, and
pre-park vs post-wake checks (T16/T17).

What changed:
- Added `scripts/live/matrix/parity.py` (standard library only, using
  `matrixhttp` with `KEYSTONE_API_KEY` never recorded):
  - `run`: interleaved ABBA execution across `--reference-route` and
    `--candidate-route` requiring `--repeats >= 2` so reference and candidate
    nondeterminism (`unstable_baseline`, `unstable_candidate`) are separated
    from genuine divergence.
  - `capture` and `compare`: two-phase capture and offline comparison for
    single-route pre-park vs post-wake fidelity checks, with `capture_sha256`
    verification, request-setting matching, and overlapping-marker refusal
    (capture files store model outputs/tokens for offline comparison; receipts
    keep only prompt hashes, closed error classes, and aggregate/step metadata).
  - `verify`: validates unkeyed `receipt_sha256` integrity, count/verdict
    rollups, finite bounds, and per-verdict invariants.
  - Closed verdict taxonomy (`exact_tokens`, `exact_text_only`,
    `tie_divergence`, `diverged`, `unstable_baseline`, `unstable_candidate`,
    `unavailable`) enforcing greedy argmax emission, `(token, bytes)` identity,
    `content`/`finish_reason` agreement, non-empty completions, and keeping
    mutual top-2 near-ties and text-only fallbacks distinct from `exact_tokens`.
- Added `scripts/live/matrix/tests/test_parity.py` covering ABBA scheduling
  (even and odd repeats), all verdict classes, non-argmax emission detection,
  `content`/`finish_reason` mismatches, empty completions, `(token, bytes)`
  comparison, `top_logprobs` deduplication, mixed-basis handling, capture
  integrity/setting/self-compare guards, receipt verification invariants, and
  secret/prompt non-persistence.
- Documented `parity.py` in `scripts/live/matrix/README.md`.

Verification (CPU and Fake-engine tests only; not live qualification):
- `python3 -W error -m unittest discover -s scripts/live/matrix/tests -v`: all
  41 matrix harness tests pass with zero warnings (note: `scripts/live/matrix/tests`
  is run separately from `scripts/ci-local.sh`).
- `scripts/ci-local.sh` fast checks (`fmt`, `name`, `clippy`, `unit`, `runtime`,
  `shellcheck`, `installer`, `changes`, `web`): passed.
- Fake-router and unit tests are not live qualification; live paired GPU runs
  remain required for TF3, ADR 0042 drafter comparisons, and T16/T17.

# Release note: none
