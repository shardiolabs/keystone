# Shardio Keystone 0.5.4

Shardio Keystone 0.5.4 is a patch release on the `0.5` line that bounds
built-in `llama.cpp` thread pools (`--threads`, `--threads-batch`, and
`--threads-http`) to the container's effective cgroup v2 CPU quota so
containerized GPU hosts no longer suffer Linux CFS CPU throttling under
concurrent load (PR #498).

## Remarks for people upgrading to 0.5.4

- **Store schema and wire formats unchanged from `0.5.0` through `0.5.3`.**
  No store migrations were added (`git diff v0.5.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty); `0.5.0` through `0.5.4` open each other's state directories cleanly.
- **Behavior change for built-in `llamacpp` launches in CPU-quota containers.**
  - Keystone now reads `/proc/self/cgroup` and the corresponding cgroup v2
    `cpu.max` quota (with fallback to `cpuset.cpus.effective` / host online
    CPUs) via `keystone_adapters::host_cpu`.
  - When a container has a finite CPU quota strictly below the host's reported
    CPU count (e.g., 7–8 vCPU container on a 128-thread host), `llama-server`
    launches receive bounded `--threads`, `--threads-batch`, and
    `--threads-http` defaults instead of spawning `nproc` worker threads and
    thrashing the CFS quota.
  - Operator-supplied `--threads`, `--threads-batch`, or `--threads-http` flags
    in `extra_args` remain preserved without duplication.
  - Bare-metal hosts with `max` (unconstrained) CPU quota keep existing default
    behavior unchanged.
- **Verification scope.** Verified by hosted CI (`Web checks`, `CPU checks`),
  unit and integration tests in `keystone-adapters` (`host_cpu`,
  `llamacpp_args`), `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  and live A/B verification on containerized RTX A6000 (eliminating CFS CPU
  throttling from 56.96 s to 0.00 s under C=4 load).

## Engines

- **`llama.cpp` thread pools are now cgroup v2 CPU-quota aware.** Containerized
  GPU deployments automatically bound `--threads`, `--threads-batch`, and
  `--threads-http` to the container's effective CPU quota when not explicitly
  overridden.
