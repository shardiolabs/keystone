# Shardio Keystone 0.5.3

Shardio Keystone 0.5.3 is a patch release on the `0.5` line that pins explicit
CUDA devices on GPU-offloaded `llama.cpp` launches so a CUDA initialization
failure fails closed instead of silently falling back to CPU (ADR 0029
Amendment A3, PR #496).

## Remarks for people upgrading to 0.5.3

- **Store schema and wire formats unchanged from `0.5.0`, `0.5.1`, and `0.5.2`.**
  No store migrations were added (`git diff v0.5.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty); `0.5.0` through `0.5.3` open each other's state directories cleanly.
- **Behavior change for built-in `llamacpp` launches.**
  - GPU-offloaded launches (`n_gpu_layers` set to `all` or a positive integer)
    now render `--device CUDA0` (or `CUDA0,CUDA1,…` across multi-GPU splits) so
    a wedged NVIDIA driver or `/dev/nvidia-uvm` I/O error fails launch
    immediately instead of silently loading onto CPU.
  - Explicit CPU-only launches (`n_gpu_layers: 0`) now render `--device none`.
  - Built-in `llamacpp` GPU offload is CUDA-only; non-CUDA GPU backends
    (Vulkan, Metal, ROCm) must use a custom engine profile.
- **Diagnostics and remote cleanup.**
  - Added closed diagnostic `cuda_init_failed`, matching both
    `ggml_cuda_init: failed to initialize CUDA` and `invalid device: CUDA` ahead
    of rejected-argument classification and preserving it across remote agent
    re-summarization.
  - Defense-in-depth readiness check refuses any GPU-offloaded launch whose
    bounded engine log records a CUDA init failure and stops any still-live
    recorded processes with gone evidence before reporting `cuda_init_failed`.
- **Verification scope.** Verified by hosted CI (`Web checks`, `CPU checks`),
  targeted unit and integration tests across `keystone-domain`,
  `keystone-config`, `keystone-adapters`, and `keystone-agent`, plus
  `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.

## Engines

- **`llama.cpp` GPU launches now fail closed on CUDA failure.** Keystone renders
  explicit `--device CUDA0..CUDA{N-1}` for GPU launches and `--device none` for
  `n_gpu_layers: 0`, surfacing `cuda_init_failed` instead of silently serving on
  CPU.
