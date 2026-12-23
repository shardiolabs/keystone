# Shardio Keystone 0.5.5

Shardio Keystone 0.5.5 is a patch release on the `0.5` line that extends
built-in `llama.cpp` container CPU-quota thread bounding (introduced in `0.5.4`
for cgroup v2) to also observe **cgroup v1** CPU quotas (`cpu.cfs_quota_us` /
`cpu.cfs_period_us`) and `cpuset.cpus` across nested and Docker/containerd
bind-mounted container layouts, including hybrid v1+v2 hosts (PR #501).

## Remarks for people upgrading to 0.5.5

- **Store schema and wire formats unchanged from `0.5.0` through `0.5.4`.**
  No store migrations were added (`git diff v0.5.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty); `0.5.0` through `0.5.5` open each other's state directories cleanly.
- **Behavior change for built-in `llamacpp` launches in cgroup v1 / hybrid containers.**
  - `keystone_adapters::host_cpu` now reads both cgroup v2 (`cpu.max`,
    `cpuset.cpus.effective` / `cpuset.cpus`) and cgroup v1 (`cpu.cfs_quota_us`
    / `cpu.cfs_period_us`, `cpuset.effective_cpus` / `cpuset.cpus`) and applies
    the tightest finite ceiling strictly below host parallelism.
  - Supports both full nested v1 hierarchies (`<mount>/<cgroup>` and ancestors)
    and Docker/Runpod bind-mounted v1 layouts where `/proc/self/cgroup` holds
    the host path (`/docker/<id>`) while the container's own cgroup is mounted
    directly at `/sys/fs/cgroup/cpu` (or `/sys/fs/cgroup/cpu,cpuacct`).
  - Rejects `.` / `..` cgroup path components before reading any controller
    mount.
  - Operator-supplied `--threads`, `--threads-batch`, or `--threads-http` flags
    in `extra_args` remain preserved without duplication; unconstrained
    bare-metal and unlimited (`-1` / `max`) containers keep default behavior
    unchanged.
- **Verification scope.** Verified by hosted CI (`Web checks`, `CPU checks`),
  unit and integration tests in `keystone-adapters` (`host_cpu` 10/10,
  `llamacpp_args` 19/19), `cargo fmt --check`, and `cargo clippy --all-targets
  -- -D warnings`.

## Engines

- **`llama.cpp` thread pools are now cgroup v1 and v2 CPU-quota aware.**
  Containerized GPU deployments on both cgroup v1/hybrid hosts (such as Runpod
  Community) and pure cgroup v2 hosts automatically bound `--threads`,
  `--threads-batch`, and `--threads-http` to the container's effective CPU quota
  when not explicitly overridden.
