# Shardio Keystone 0.5.6

Shardio Keystone 0.5.6 is a patch release on the `0.5` line that fixes
built-in `llama.cpp` container CPU-quota detection so the cgroup CPU quota
is compared against **host online CPUs** (`/sys/devices/system/cpu/online`,
matching C++ `std::thread::hardware_concurrency()` / `sysconf(_SC_NPROCESSORS_ONLN)`)
rather than Rust's `std::thread::available_parallelism()` (PR #504).

## Remarks for people upgrading to 0.5.6

- **Store schema and wire formats unchanged from `0.5.0` through `0.5.5`.**
  No store migrations were added (`git diff v0.5.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty); `0.5.0` through `0.5.6` open each other's state directories cleanly.
- **Bug fix for built-in `llamacpp` launches in CPU-quota containers (both cgroup v1 and v2).**
  - On Linux, Rust's `std::thread::available_parallelism()` already clamps its
    return value to the container's cgroup v1/v2 CPU quota, which caused
    `limit < host_cpus` to evaluate `false` (`8 < 8`) and omit `--threads`
    while `llama-server` still saw all host online CPUs (`64`) and spawned
    dozens of worker threads.
  - `keystone_adapters::host_cpu` now reads `/sys/devices/system/cpu/online`
    (with fallback to `available_parallelism()`), ensuring `--threads`,
    `--threads-batch`, and `--threads-http` are emitted whenever the container's
    cgroup v1 or v2 CPU quota (or cpuset) is tighter than host online CPUs.
  - Operator-supplied thread flags in `extra_args` remain preserved without
    duplication; unconstrained bare-metal hosts keep native defaults unchanged.
- **Verification scope.** Verified by hosted CI (`Web checks`, `CPU checks`),
  unit and integration tests in `keystone-adapters` (`host_cpu` 11/11,
  `llamacpp_args` 19/19), `cargo fmt --check`, and `cargo clippy --all-targets
  -- -D warnings`.

## Engines

- **`llama.cpp` cgroup CPU-quota thread bounding now activates reliably on both
  cgroup v1 and cgroup v2 containers.**
