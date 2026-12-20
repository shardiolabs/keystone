# Shardio Keystone 0.5.1

Shardio Keystone 0.5.1 is a patch release on the `0.5` line fixing NVIDIA device
inventory scoping for SGLang deployments inside single-GPU or subset containers
on multi-GPU hosts.

## Remarks for people upgrading to 0.5.1

- **Store schema and wire formats unchanged from `0.5.0`.** No store migrations
  were added (`git diff v0.5.0..HEAD -- crates/keystone-store/src/schema.rs
  crates/keystone-store/src/migrations.rs` is empty); `0.5.0` and `0.5.1` open
  each other's state directories cleanly.
- **Bare-metal inventory unchanged.** On hosts where every card in
  `/proc/driver/nvidia/gpus` has a matching `/dev/nvidia<minor>` character
  device, `device_inventory_digest` and `physical_gpu_uuid` match `0.5.0`.
  In containers allocated a subset of a host's GPUs, the inventory now covers
  only the cards exposed in `/dev`.
- **Verification scope.** Verified by hosted CPU checks, web checks, runtime
  Python unit tests, `keystone-cli` `device_inventory` integration tests,
  `keystone-agent` unit tests, and reproducible dual-architecture release
  packaging. CPU and unit tests are not native GPU qualification; live
  verification requires starting an SGLang deployment inside a subset-GPU
  container on a multi-GPU host. Report any regressions on GitHub Issues.

## Fixes

- **SGLang launches in single-GPU or subset containers on multi-GPU hosts.** The NVIDIA device inventory collector now scopes `/proc/driver/nvidia/gpus` to the `/dev/nvidia<minor>` character devices mapped into the container, so `gpuN` physical UUIDs corroborate against `nvidia-smi` and SGLang passes the native placement gate instead of failing with `placement_observation_failed`.
