# Shardio Keystone 0.5.2

Shardio Keystone 0.5.2 is a patch release on the `0.5` line adding launch-time
`cache_salt` capability detection and forwarding for native TensorFold
deployments (ADR 0039 Amendment A3, PR #493).

## Remarks for people upgrading to 0.5.2

- **Store schema and wire formats unchanged from `0.5.0` and `0.5.1`.** No store
  migrations were added (`git diff v0.5.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty); `0.5.0`, `0.5.1`, and `0.5.2` open each other's state directories
  cleanly.
- **Behavior change for native TensorFold launches.** Native TensorFold
  deployments whose served model advertises `capabilities.cache_salt: true` on
  `GET /v1/models` (TensorFold 1.3.4 and later with prompt caching enabled) now
  accept chat requests carrying `cache_salt`, hashed into Keystone's effective
  salt before forwarding. TensorFold 0.6 and native launches without explicit
  boolean `true` remain fail-closed and reject salted requests with HTTP
  `400 cache_salt_unsupported`.
- **Residual limit.** Capability support is probed once at launch readiness; if
  an engine later changes to a backend without salt isolation, only the
  engine's own HTTP 400 protects salted requests.
- **Verification scope.** Verified by all hosted CPU, lint, runtime, shellcheck,
  installer, change-file, and web checks (`scripts/ci-local.sh`), targeted unit
  and integration tests across `keystone-adapters`, `keystone-controller`,
  `keystone-router`, `keystone-store`, and `keystone-protocol`, plus live
  standalone GPU qualification on an NVIDIA RTX 4090 Laptop GPU (`sm_89`, CUDA)
  with native TensorFold `1.4.7` and `mlx-community/Qwen3.5-0.8B-4bit`
  (`da28692b5f13`):
  - Prompt cache enabled (`--prompt-cache-gib=4`, `capabilities.cache_salt: true`,
    `launch_cache_salt.supported = 1`): same-salt multi-turn prompt hit the
    prefix cache (`cached_tokens = 4096` of `6710`), while a different salt and
    an unsalted request missed (`cached_tokens = 0`) and returning to the first
    salt hit again (`cached_tokens = 4096`).
  - Prompt cache disabled (`--prompt-cache-gib=0`, `capabilities.cache_salt: false`,
    `launch_cache_salt.supported = 0`): Keystone rejected a salted request with
    HTTP `400 cache_salt_unsupported` before forwarding and served an unsalted
    request (`HTTP 200`).
  - Report any regressions on GitHub Issues.

## Requests

- **Native TensorFold can now isolate prompt caches by `cache_salt`.** Keystone
  accepts salted chat requests when the served model advertises support at
  launch. TensorFold 0.6 and native launches without verified support still
  reject these requests with `400 cache_salt_unsupported`.
