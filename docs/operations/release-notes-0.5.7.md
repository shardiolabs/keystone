# Shardio Keystone 0.5.7

Shardio Keystone 0.5.7 is a patch release on the `0.5` line that accounts for
host-RAM-staged per-layer n-gram (PLE) embedding tables (`ple_embedding.ngram_embedding.shard_<n>.*`)
on discrete GPUs so models such as Qwen4-35B-A3B size accurately across both
GPU VRAM and discrete `system` host RAM (PR #523).

## Remarks for people upgrading to 0.5.7

- **Store schema unchanged from `0.5.0` through `0.5.6`.**
  No store migrations were added (`git diff v0.5.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty); `0.5.0` through `0.5.7` open each other's state directories cleanly.
- **Additive wire capability `host_staged_tables` (field `23` on `SingleLaunchPlan`).**
  - Older hosts that do not advertise `host_staged_tables` keep legacy full-VRAM
    resolution with zero wire or digest changes; controllers refuse host-staged
    PLE launches to older hosts via capability preflight rather than silently
    diverging.
  - `DiskTables.host_staged` is persisted explicitly in resolved deployment
    snapshots (omitted when `false`, preserving existing disk-table snapshots
    and fingerprints).
- **Discrete GPU host-staged PLE accounting (vLLM & SGLang).**
  - On discrete GPUs with a distinct `system` host RAM domain, Keystone deducts
    measured `CheckpointTables.bytes` from GPU VRAM and charges them to `system`
    RAM beside the engine's 4 GiB host overhead.
  - vLLM stages PLE tables in host RAM unless `--engram-config` overrides
    `cpu_offload: false`, `disk_offload: true`, a nonzero `peer_group_size`, or
    is unparseable (fail-closed). SGLang stages PLE tables in pinned host RAM
    when `--ple-offload-embedding`, a non-`file` `--ple-offload-backend`, or
    `--engram-config {"placement":"cpu"}` is active without
    `--no-ple-offload-embedding`.
  - Default residency (`host_backed` → `deep` → `restart_only`), explicit `deep`
    park validation, and multi-host TP/PP group-member byte conservation all
    account for host-staged table charges.
  - Unified-memory hosts (e.g., GB10) remain unchanged: full weights + PLE stay
    charged to the single unified pool.
- **Verification scope.** Verified by hosted CI (`Web checks`, `CPU checks`),
  `keystone-config` (`disk_tables`), `keystone-protocol` (`execution`,
  `version_skew`), `keystone-controller` (`version_skew`), `cargo fmt --check`,
  and `cargo clippy --workspace --all-targets --locked -- -D warnings`.

## Engines

- **vLLM & SGLang discrete-GPU PLE models (e.g., Qwen4-35B-A3B NVFP4/FP8 on
  32/48/80 GiB cards) now size GPU VRAM against resident weights and charge
  host-staged PLE tables to the discrete `system` host RAM domain.**
