# ADR 0061 — Magnitude (`magnitude-engine`) as a first-class native engine

**Status:** Accepted (owner decisions 2026-12-30; recorded in §15). No runtime code is
implemented yet.
**Amends:** `SPEC.md` §1 (R01, supported engines), §9.4 (later backends),
and §20 (new conformance row `T83`); [ADR 0017](0017-version-skew-and-capability-gating.md)
(negotiated `magnitude_engine_v1` capability); [ADR 0018](0018-engine-registration.md) §1
(bare-binary installation with a sibling `runtime/` NVRTC directory);
[ADR 0019](0019-discrete-gpu-and-network-endpoint.md) §2 (lowering the auto-derived
discrete GPU `free_reserve` floor from `max(1 GiB, 8%)` to `max(384 MiB, 5%)`); and
[ADR 0049](0049-kernel-build-phase.md) §1 (in-process NVRTC kernel-cache observation and
build-slot serialization).
**Related:** [ADR 0008](0008-engine-installations-and-runtime-types.md),
[ADR 0011](0011-the-state-machine-owns-recovery.md),
[ADR 0012](0012-deep-park-default-on.md),
[ADR 0014](0014-deployment-engine-configuration.md),
[ADR 0019](0019-discrete-gpu-and-network-endpoint.md),
[ADR 0023](0023-tensorfold-engine.md),
[ADR 0024](0024-parser-defaults-by-model-family.md),
[ADR 0028](0028-multi-node-engine-groups.md),
[ADR 0029](0029-llamacpp-engine.md),
[ADR 0031](0031-custom-engines.md),
[ADR 0032](0032-cancelled-request-settlement.md),
[ADR 0033](0033-lmcache.md),
[ADR 0039](0039-tensorfold-1.md),
[ADR 0042](0042-drafter-catalog.md),
[ADR 0044](0044-engine-installation.md),
[ADR 0045](0045-bundles-and-registries.md),
[ADR 0051](0051-engine-isolation.md),
[ADR 0059](0059-shardiokv.md), and
[ADR 0060](0060-decoupled-cache-components.md).

## Context

Magnitude (`magnitudedev/magnitude`, Apache-2.0) is a native Rust inference engine built
over its own CUDA, Metal, Vulkan and CPU kernel compiler and runtime (`seismic`), rather
than a fork of llama.cpp. It serves GGUF checkpoints — including its own **Elastic
Quants (`EQ1`–`EQ4`)** — with continuous batching, `affine-k8v4` compressed KV cache,
native speculative decoding (`mtp`, `dflash`, `dspark`, `dflash2`, `lilicorr`), and
native `cache_salt` prefix-cache partitioning.

On consumer discrete GPUs (8–16 GiB) and unified-memory hosts, existing GGUF recipes
often have to choose between CPU/RAM partial offload on llama.cpp (low single-stream
throughput and no multi-user batching) or aggressive legacy `IQ2`/`IQ3` quantizations.
Elastic Quants target that exact gap (for example, 30B-class models in `6.52 GiB` `EQ2`,
`9.73 GiB` `EQ3`, and `12.99 GiB` `EQ4`, and 35B-A3B models in `6.43`–`18.44 GiB`
`EQ1`–`EQ4` with `DFlash2` drafters).

A custom engine ([ADR 0031](0031-custom-engines.md)) could launch Magnitude for one-off
experiments, but cannot enforce the guarantees Keystone owns for production engines:

1. **Runtime NVRTC fingerprinting and path closure:** Magnitude loads `libnvrtc.so.<major>`
   and `libnvrtc-builtins.so.<major>.<minor>` dynamically from `<prefix>/runtime/` unless
   overridden by `SEISMIC_NVRTC_DIRECTORY`. Keystone must fingerprint both the binary and
   `runtime/libnvrtc*.so*` and refuse `SEISMIC_NVRTC_DIRECTORY` in the closed environment.
2. **Telemetry and disk-write closure:** `magnitude-engine` opens an OTLP-HTTP exporter on
   startup (`--telemetry`, defaulting to `http://127.0.0.1:27686/v1/traces`) and accepts
   `--tuning-trace <FILE>`. A first-class adapter reserves both flags and disables
   outbound export.
3. **Native `cache_salt` and zero-retention enforcement:** Magnitude's `magnitude-serving`
   layer enforces `cache_salt` partitioning directly (matching vLLM and SGLang). A custom
   engine cannot participate in Keystone's closed engine-honoured `cache_salt` path
   without extra probing and cannot enforce `retention: zero` flag closure.
4. **Device pinning, memory bounds, and persistent kernel caches:** Keystone needs owned
   flag rendering for `--device`, `--weight-cap`/`--device-room`, `--cache-dir`,
   `--no-projector`, and `--draft` (integrated with ADR 0042), plus startup awareness for
   first-run in-process NVRTC autotuning.

### Source audit and pre-ADR hardware exploration

The design below is grounded in two distinct evidence sources (neither constitutes
Keystone qualification):

1. **Upstream source audit** at `magnitudedev/magnitude` commit
   `1691bf504ded3b44e77471c876579bf64304a24b` (`@magnitudedev/cli@0.3.60`, 2026-12-30):
   - `inference/engine/cli/src/main.rs` (`magnitude-engine`, single-model server) and
     `inference/engine/cli/Cargo.toml`.
   - `inference/engine/src/options.rs`, `inference/engine/src/telemetry.rs`.
   - `inference/engine/serving/src/lib.rs` and `chat.rs` (shared between
     `magnitude-engine` and `magnitude-inference`).
   - `inference/engine/executor/src/platform/selection.rs` and
     `inference/seismic/backends/cuda/src/nvrtc.rs`.

   Key source observations:
   - `magnitude-engine` loads one explicit GGUF model (multi-shard via repeated `--model`),
     optional `--projector` (or `--no-projector`, otherwise auto-discovers), and optional
     `--draft`.
   - Before binding its HTTP listener (`axum::serve`), it runs `Prepare` in a self-exec'd
     worker subprocess (`current_exe() --worker`) when the kernel cache (`--cache-dir`)
     lacks tuning records for the current GPU, then loads the model in-process.
   - Routes exposed: `GET /health` (`model`, `context_tokens`, `vocabulary`, `drafting`,
     `ready: true`, or 503 on error), `GET /v1/models`, `GET /v1/memory`
     (`engine.observe()`), `POST /v1/count`, and `magnitude_serving::router`
     (`/v1/chat/completions`, `/v1/responses`, `/anthropic/v1/messages`,
     `/anthropic/v1/messages/count_tokens`, `/api/v1/chat/templates/apply`,
     `/api/v1/models/{model_id}/properties`).
   - No `--version` flag is implemented in `magnitude-engine` today (`parse()` rejects
     unknown flags); no `/metrics` or in-flight request counter route exists; `axum::serve`
     has no graceful `SIGTERM` drain handler.
   - `magnitude-serving` implements OpenAI Chat Completions with `reasoning_effort`,
     `enable_thinking`, `thinking_budget_tokens`, `tools`, strict `response_format`
     (`json_schema`), `stream_options.include_usage`, `usage.prompt_tokens_details.cached_tokens`,
     `timings`, and `cache_salt` (non-empty string up to 1,024 Unicode scalar values).
   - `nvrtc.rs` loads `libnvrtc.so.12` and `libnvrtc-builtins.so.12.9` from
     `<prefix>/runtime/` beside `<prefix>/bin/<exe>` unless `SEISMIC_NVRTC_DIRECTORY`
     is set.
   - `telemetry.rs` installs an OTLP-HTTP `SimpleSpanProcessor` targeting `--telemetry`
     (default `http://127.0.0.1:27686/v1/traces`); if exporter construction fails, it
     installs a no-op `SdkTracerProvider`.

2. **Pre-ADR live GPU exploration** of the shared `magnitude-serving` / `magnitude-executor`
   runtime via the published `magnitude-inference` `0.1.0+src.8aa3c12e` binary on a local
   discrete RTX 4090 Laptop (16 GiB, 576 GB/s) capped via `vram.maxBytes` to simulate an
   8 GiB discrete envelope, running `Muse-Glimmer-1.5-30B-EQ2.gguf` (`6.52 GiB`, 32K
   context):
   - **Serving contract:** passed reasoning (`high`, `low`, `none` with zero reasoning
     tokens), function `tool_calls`, strict `json_schema`, `28k` needle retrieval, and
     prefix caching (`3,650/3,660` cached tokens, `2.62 s → 0.22 s` TTFT) with `0/3,660`
     cross-tenant reuse across distinct `cache_salt` values.
   - **Throughput & batching:** `36.5–37.7 tok/s` single-stream decode flat from `0.5k` to
     `28k` prompt tokens (`1,055–1,409 tok/s` prefill); continuous batching scaled from
     `35.1 tok/s` (C1) to `65.2` (C2), `121.2` (C4), and `211.4 agg tok/s` (C8, `32.0`
     tok/s per-stream median).
   - **Memory envelope:** `7,390 MiB` (`7.22 GiB`) idle and `7,712 MiB` (`7.53 GiB`) peak
     across `28k` + C8 all-GPU. A `7.50 GiB` cap loaded cleanly; a `7.00 GiB` cap was
     rejected by Magnitude's planner by `92.5 MB` (32K) / `28.8 MB` (16K).
   - **Startup & telemetry:** `99.36 s` cold first-run (including in-process NVRTC kernel
     autotuning written to `--cache-root/kernels`); `22.46–24.58 s` warm restart with
     populated kernel cache; `GET /metrics` returned HTTP 404.

   These measurements validate the underlying Magnitude executor and serving stack on one
   local GPU; they are **not** Keystone qualification of `magnitude-engine` (§13).

## Decision

### 1. Scope: `magnitude-engine`, single model, `restart_only`

`magnitude` joins `vllm`, `sglang`, `tensorfold`, `llamacpp`, and `custom` in every
closed engine set.

Keystone runs the standalone **`magnitude-engine`** binary (`inference/engine/cli`), one
process per deployment instance serving one GGUF checkpoint. Its residency is
`restart_only`: `deep` and `host_backed` fail resolution with `capability_missing`.
Single-GPU per instance in v1; multi-rank groups ([ADR 0028](0028-multi-node-engine-groups.md))
are out of scope.

Mixed-version server/host placement gates on a new negotiated capability
**`magnitude_engine_v1`** ([ADR 0017](0017-version-skew-and-capability-gating.md)): a
host without `magnitude_engine_v1` is refused before any effect with
`host_capability_missing:magnitude_engine_v1`.

*Alternatives:* driving `magnitude-inference` (the multi-model daemon shipped in the
`@magnitudedev/cli` archive). Rejected for the same reason llama.cpp router mode was
rejected in [ADR 0029 §7](0029-llamacpp-engine.md): `magnitude-inference` is a second
lifecycle controller with its own model discovery, idle-unload timer, instance API, and
process-group supervision, violating `SPEC.md` §1.2 ("one lifecycle owner").

### 2. Registration, installation layout, version identity, and fingerprinting

A Magnitude installation is a bare-binary prefix (not a Python environment) with the
layout expected by `seismic/backends/cuda/src/nvrtc.rs`:

```text
<prefix>/
  bin/magnitude-engine
  runtime/
    libnvrtc.so.12
    libnvrtc-builtins.so.12.9
```

- **Detect:** finds an executable regular file named `magnitude-engine` in `PATH`,
  `/opt/*/bin`, `/usr/local/bin`, `~/magnitude*/bin`, and `--path` with
  [ADR 0018](0018-engine-registration.md) §1 bounds; follows no symlink out of the root
  and executes nothing.
- **Add:** accepts the binary, its `bin/` directory, or `<prefix>` (resolved lexically,
  matching ADR 0029 §2's install-prefix rule). On CUDA hosts, `add` verifies that
  `<prefix>/runtime/` exists as a regular directory inside the prefix and contains a
  matched `libnvrtc.so.<major>` and `libnvrtc-builtins.so.<major>.<minor>` pair; missing
  NVRTC libraries fail `add` with `engine_unsupported` rather than failing opaque NVRTC
  loads at launch time.
- **Version check and `build_fingerprint`:**
  - Upstream `magnitude-engine` at `1691bf50` has no `--version` flag yet (§12). Until
    upstream ships `--version`, Keystone's packaged `magnitude-engine` build carries a
    minimal patch adding `--version` (printing `magnitude-engine <version>+<short-sha>`
    and exiting 0). `add` runs the bounded version check (60 s, 4 KiB, cleared
    environment, own process group); if an unpatched binary rejects `--version`, `add`
    records the version from an accompanying ADR 0044 `install_receipt` (if present) or
    `unversioned` and marks the profile `custom` ([ADR 0017](0017-version-skew-and-capability-gating.md)).
  - `build_fingerprint` is `<version>+<short-sha>` when reported, or `unversioned+<digest-prefix>`
    otherwise.
- **Installation digest (ADR 0008):** canonical manifest over `<prefix>/bin/magnitude-engine`
  and every `lib*.so*` regular file in `<prefix>/bin/` and `<prefix>/runtime/` (never
  following symlinks out of `<prefix>`). Tampering with or upgrading `libnvrtc.so.*` or
  `libnvrtc-builtins.so.*` triggers normal installation drift detection.
- **Deep park:** `security.deep_park: disabled`; `--deep-park enabled` is refused
  `capability_missing`.
- **Three ways (ADR 0018 A1):** `local_engine.magnitude`, `--magnitude-bin`, and
  `KEYSTONE_MAGNITUDE_BIN` (no legacy environment alias is added for engines introduced
  after ADR 0054). Default `engine add` profile name is `magnitude`.
- **Declarative install (`ADR 0044`):** `engine.yaml` supports artifact-archive installs
  unpacking `bin/magnitude-engine` and `runtime/libnvrtc*.so*` with pinned SHA-256
  digests, as well as pinned-commit Cargo source builds (`cargo build --release -p
  magnitude-engine-cli`) paired with pinned NVRTC runtime artifacts.

### 3. Listener, telemetry closure, and `--worker` supervision

- **Listener:** `magnitude-engine` binds `--host 127.0.0.1 --port <leased_port>` with no
  engine API key (matching ADR 0029 §4 and TensorFold). Keystone owns ingress
  authentication and CORS; the loopback port is never exposed directly.
- **Telemetry closure:** `magnitude-engine` calls `Telemetry::open(&options.telemetry_endpoint)`
  unconditionally, defaulting to `http://127.0.0.1:27686/v1/traces`. Keystone reserves
  `--telemetry` and renders `--telemetry ""` (which causes `SpanExporter::builder()` to
  return `Err` and install a no-op `SdkTracerProvider`, emitting zero network traffic),
  switching to `--no-telemetry` once upstream adds it (§12).
- **Self-exec `--worker` subprocess:** During startup `Prepare`, `magnitude-engine`
  executes `std::env::current_exe() --worker` as a child inside its process group.
  Keystone's launcher (`keystone-launchers`) keeps the whole owned process group under
  one PGID and cgroup so `SIGTERM`/reaping/gone-proof covers both the main server and any
  active `--worker` process.

### 4. Context, KV codec, device selection, memory bounds, and kernel cache rendered by Keystone

- **Context (`context_length` required):** rendered as `--context-tokens <context_length>`.
  Refused at resolution if `context_length` exceeds the GGUF header's training context.
- **Served model name:** always rendered as `--served-model <served_name>`.
- **Checkpoints, projectors, and drafts:**
  - `--model <path>` (repeated in shard order for split GGUFs, or single file / first
    shard per `PackageOptions`), resolved from `engine_config.magnitude.gguf_file` or the
    sole non-`mmproj` `.gguf` candidate in the checkpoint directory (same rule as
    ADR 0029 §9).
  - Projector: if `engine_config.magnitude.mmproj_file` is declared, render
    `--projector <path>`; otherwise **always render `--no-projector`** so Magnitude's
    `ProjectorSelection::Discover` cannot silently pull an undeclared projector file from
    a shared checkpoint directory and change memory consumption or capabilities.
  - Draft model: when `model.draft` (ADR 0042) or `engine_config.magnitude.draft_file` is
    configured, render `--draft <path>` (within approved paths / materialized draft source;
    its size counts toward total checkpoint weights).
- **Device selection:** Keystone pins `CUDA_VISIBLE_DEVICES` to the leased GPU(s) and
  renders `--device cuda` (or an explicit `cuda:<uuid>` selector when verified against
  host topology) so `DeviceRequest::Automatic` cannot silently fall back to Vulkan or CPU.
- **KV codec:** optional `engine_config.magnitude.kv_codec` (`dense` | `affine-k8v4`),
  rendered as `--kv-codec <value>` when set.
- **Memory bounds (`--weight-cap` / `--device-room`):**
  - Optional `engine_config.magnitude.weight_cap_bytes` renders `--weight-cap <bytes>`;
    optional `engine_config.magnitude.device_room_bytes` renders `--device-room <bytes>`.
    Setting both is refused at validation (matching `bound()` in `main.rs`).
  - On discrete GPUs, explicit `weight_cap_bytes` allows bounded hybrid GPU+host-RAM
    placement (keeping >90% of weights resident on GPU while staying strictly inside a
    tight `managed_limit`, such as `6.996 GiB` on an 8 GiB card).
- **Persistent kernel cache (`--cache-dir`):** Keystone always provisions and renders
  `--cache-dir <state_dir>/engines/magnitude/<build_fingerprint>/kernels` (mode `0700`,
  owner-only, never shared across different engine fingerprints). Persisting this cache
  turns first-run ~99 s NVRTC autotuning into ~22–25 s warm starts on subsequent launches.
- **Common fields refused:** `dtype`, `quantization`, `cuda_graphs`, `trust_remote_code`,
  and `language_model_only` have no `magnitude-engine` flags and are refused on a
  `magnitude` profile (matching ADR 0029 §5).

### 5. Reserved, sensitive, and ordinary options & closed environment

`magnitude-engine` parses exact `--name value` pairs (no short flags except `-h`, no
`--name=value`). Short options and `--name=value` are refused in `extra_args` and
host-fixed arguments (ADR 0014 §6).

| Class | Flags | Notes |
|---|---|---|
| **Reserved, rendered by Keystone** | `--model`, `--projector`, `--no-projector`, `--draft`, `--host`, `--port`, `--served-model`, `--context-tokens`, `--kv-codec`, `--weight-cap`, `--device-room`, `--device`, `--cache-dir`, `--telemetry` | Always owned by Keystone; refused in `extra_args` and host-fixed args. |
| **Reserved, never rendered** | `--worker`, `--help`, `-h`, `--version`, `--tuning-trace` | `--worker` is the internal re-exec entrypoint; `--tuning-trace` writes arbitrary host paths (also refused under `retention: zero`). |
| **Sensitive (approved paths)** | `--numerical-profile` | Reads a host JSON file; must sit inside `security.approved_paths` (or relative to checkpoint in portable bundles) and is refused if outside. |
| **Ordinary** | `--method`, `--mtp-proposals`, `--draft-budget`, `--lookahead`, `--output-capacity`, `--prefill-tokens`, `--tuning-budget`, `--fresh-tuning` | Operator-owned tuning. Under ADR 0042 `speculation: off`, Keystone renders `--method plain` and refuses conflicting `--method` / `--mtp-proposals` / `--draft-budget` / `--draft`. |

**Closed environment (`SPEC.md` §13.3):**

The launch environment is closed. `HOME` and `XDG_CONFIG_HOME` / `XDG_CACHE_HOME` point
at empty Keystone-owned directories (`<state_dir>/engines/magnitude/{home,config,cache}`,
mode `0700`), `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` are set, and
`CUDA_VISIBLE_DEVICES` is pinned by Keystone. The following variables are **refused** in
profile/deployment environments even when `approved_env` contains a wildcard:

- **`SEISMIC_NVRTC_DIRECTORY`** — overrides `<prefix>/runtime/` and would allow loading
  an unmeasured `libnvrtc.so.*` outside the fingerprinted installation.
- **`LD_*`, `PATH`, `CUDA_VISIBLE_DEVICES`, `CUDA_HOME`, `HOME`, `XDG_*`, `HF_TOKEN`,
  `HF_HUB_OFFLINE`, `TRANSFORMERS_OFFLINE`** — shared Keystone ownership.
- **`OTEL_*`** — prevents re-enabling OTLP telemetry export through OpenTelemetry SDK
  environment variables.
- **`SEISMIC_*`, `MAGNITUDE_*`** — reserved until individually audited (no hidden device,
  memory, or cache override may slip past Keystone's admission contract).
- **`RUST_LOG`** — controlled by Keystone's logging policy (defaults to `info`; debug/trace
  levels that could log request content are refused under `retention: zero`).

### 6. Sizing, GGUF header checks, and the 8 GiB discrete envelope

Keystone reuses its GGUF header reader (ADR 0029 §9) to verify:
1. Selected GGUF file(s), optional projector, and optional draft exist and parse as valid
   GGUF headers (without loading tensor data).
2. Declared `context_length` does not exceed the GGUF's training context limit.
3. Checkpoint weight bytes (sum of rendered shards + projector + draft) fit within the
   declared budget (accounting for `resources.gpu` + `resources.ram` when `weight_cap_bytes`
   is set).

Because Elastic Quants (`EQ1`–`EQ4`), `affine-k8v4` KV, CUDA graph pools, and NVRTC
qualification buffers do not follow llama.cpp's static dense KV formula, **v1 requires
explicit `resources`** (short form `gpu` / `ram` or phased budgets, following TensorFold
ADR 0023 / ADR 0039). Measured startup peaks (ADR 0014 A2) refine steady-state memory
accounting on qualified hardware.

**8 GiB discrete-card envelope and ADR 0019 §2 amendment:** Previously,
`device_limits()` in `crates/keystone-cli/src/standalone_config.rs` (ADR 0019 §2) set
every auto-derived discrete GPU reserve to `free_reserve = max(1 GiB, 8% of total)`. On
an 8 GiB (`8,188 MiB`) card, the `1 GiB` floor took `12.5%` of VRAM, capping
`managed_limit` at `6.996 GiB` — `~0.53 GiB` below all-GPU `Muse-Glimmer-1.5-30B-EQ2`
(`7.22 GiB` idle / `7.53 GiB` peak). Because live NVML availability checks
(`bytes + free_reserve <= observed_available`, ADR 0019 §3) already account for memory
held by a desktop compositor or other GPU processes, this ADR amends ADR 0019 §2 to
lower the auto-derived discrete GPU reserve to:

```text
free_reserve = max(384 MiB, 5% of total)
managed_limit = total - free_reserve
```

On an 8 GiB (`8,188 MiB`) card this yields `free_reserve = 409 MiB` and
`managed_limit = 7,779 MiB` (`7.60 GiB`), allowing all-GPU `EQ2` (`7.53 GiB` peak) to
admit cleanly on headless or light-desktop 8 GiB cards while keeping live NVML
availability as the hard safety gate. Operators may continue to set `free_reserve`
explicitly per GPU domain in `host.yaml` (higher for display-heavy workstations or lower
down to `0` where appropriate; validated against `managed_limit + free_reserve <= total`),
and `--weight-cap` remains available for models or workstations that need bounded hybrid
GPU+RAM placement. Existing persisted host policies are unchanged until updated or
regenerated. 12 GiB (`11.39 GiB` limit) and 16 GiB (`15.19 GiB` limit) cards run
`EQ2`/`EQ3`/`EQ4` (plus DFlash2) entirely on GPU with comfortable headroom.

### 7. First-run NVRTC kernel tuning and ADR 0049 interaction

On a cold `--cache-dir`, `magnitude-engine` spawns `--worker`, compiles CUDA kernels via
in-process `libnvrtc.so.12`, and autotunes MMA tile configs before opening its HTTP
listener (`~99 s` measured on an RTX 4090 Laptop for `EQ2`; `~22–25 s` warm once cached).

- **Build-slot serialization ([ADR 0049 §5](0049-kernel-build-phase.md)):** Every
  `magnitude` Start/Wake acquires the physical build-pool slot before arm, serializing
  potential cold NVRTC autotune runs against concurrent builds and engine installs.
- **Kernel-build phase observation (ADR 0049 §1):** Because NVRTC runs in-process inside
  `magnitude-engine --worker` (no external `nvcc`/`ptxas` executable in `/proc`), v1
  combines two mechanisms:
  1. **Version-audited cache writer:** Keystone's `kernel_builds` observer recognizes the
     owned `magnitude-engine --worker` process writing new files beneath the launch's
     private `--cache-dir`, entering `building_kernels` and advancing progress when new
     tuning/kernel artifacts finalize (with `expected_outputs: null`, honest unknown
     denominator per ADR 0049 §2).
  2. **Non-build timeout floor:** Undeclared `timeouts.initialize` carries a floor of at
     least `300 s` (or `tuning_budget + 180 s` when `--tuning-budget` is explicit) so a
     cold single-model autotune does not trip a short default timeout even if NVRTC is
     mid-compilation between cache writes.
- **Peak contamination (ADR 0014 A12 / ADR 0049 §5):** Samples taken during
  `building_kernels` (including Magnitude's ~358 MiB temporary qualification buffer) are
  excluded from reusable steady-state Ready peaks while still held inside the startup
  admission envelope.

### 8. Readiness, memory observation, drain, shutdown, and cancellation

- **Readiness:**
  1. `GET /health` returns HTTP 200 with JSON `ready == true`, `model == served_name`, and
     `context_tokens` matching the rendered `--context-tokens` (capped at the GGUF's
     training context); any mismatch fails readiness with `effective_args_mismatch`
     (`SPEC.md` §8.2).
  2. `GET /v1/models` lists `served_name`.
  3. Bounded chat completion probe returns HTTP 200 with non-empty `content` or
     `reasoning_content`.
- **Memory observation:** The adapter may read `GET /v1/memory` (`engine.observe()`) for
  diagnostic reporting alongside authoritative NVML/cgroup measurements, never replacing
  host-level physical memory readings for admission.
- **Drain and idle signal:** Upstream `magnitude-engine` exposes no `/metrics` or
  in-flight request gauge today. Until upstream adds one (§12), Keystone uses the
  bounded no-idle-signal drain and cancelled-request settlement rules
  ([ADR 0031 §6](0031-custom-engines.md), [ADR 0032](0032-cancelled-request-settlement.md)):
  close router admission, wait for Keystone's tracked active requests on the loopback
  proxy to finish (up to the drain deadline), then signal.
- **Shutdown:** Send `SIGTERM` to the owned process group (covering both main and any
  `--worker` child), wait up to the grace bound for verified exit, escalate to `SIGKILL`
  if needed, and release ownership only after gone-proof. `keystone park deployment` is
  refused (`capability_missing`, `restart_only`).

### 9. Requests, native `cache_salt`, `retention: zero`, and metrics

- **Forwarding scope:** v1 forwards OpenAI Chat Completions (`/v1/chat/completions`) with
  `model` rewritten to `served_name`. `/v1/responses`, `/anthropic/v1/messages`, and
  `/api/v1/*` remain unexposed behind Keystone's router boundary.
- **Native `cache_salt`:** `EngineKind::Magnitude` is added to `engine_honours_cache_salt()`
  in `crates/keystone-adapters/src/forward.rs`. Keystone applies
  `effective_cache_salt(deployment_id, revision, caller_salt)` ([ADR 0033 §5](0033-lmcache.md))
  and enforces `require_cache_salt` ([ADR 0059 A3](0059-shardiokv.md) /
  [ADR 0060](0060-decoupled-cache-components.md)) directly, giving multi-tenant ZDR
  prefix-cache isolation without external proxies.
- **`retention: zero`:** `--tuning-trace` is unconditionally refused (already reserved),
  debug/trace `RUST_LOG` levels are refused, and `--cache-dir` stores only compiled GPU
  kernel binaries and tile-tuning metadata (no prompt or completion content, matching
  FlashInfer/Triton kernel caches).
- **Per-request metrics (`SPEC.md` §17):** Extract `usage.prompt_tokens_details.cached_tokens`,
  `usage.prompt_tokens`, `usage.completion_tokens`, and (when present in the response)
  `timings.prompt_ms` and `timings.predicted_per_second`. Queue and KV-usage gauges remain
  absent until upstream exposes `/metrics`.

### 10. Tool calls, reasoning, and speculation

- **Tool calls and reasoning (ADR 0024):** `magnitude-engine` parses tool calls and
  reasoning blocks internally from its GGUF family registry and supports OpenAI
  `reasoning_effort` (`none`/`low`/`medium`/`high`), `enable_thinking`, and
  `thinking_budget_tokens`. `engine_config.magnitude` therefore has no `tool_call_parser`
  or `reasoning_parser` fields (matching llama.cpp and TensorFold).
- **Speculation (ADR 0042):** Draft checkpoints resolve through `model.draft` (or
  `engine_config.magnitude.draft_file`) and render `--draft <path>`. Explicit
  `speculation: off` renders `--method plain` and refuses `--draft` and conflicting
  speculative arguments.

### 11. Engine isolation (ADR 0051) and Bundles (ADR 0045 / ADR 0060)

- **Landlock `engine_isolation: files` (ADR 0051):** Grant read-only + execute on
  `<prefix>/bin/magnitude-engine`, read-only on `<prefix>/runtime/` and the materialized
  checkpoint/projector/draft directories, and read-write on the deployment's
  `<state_dir>/engines/magnitude/<build_fingerprint>/kernels` cache directory and
  Keystone-owned empty temp/home dirs. Deny all other host paths.
- **Portable bundles (`bundle.yaml` v1/v2):** `engine.kind: magnitude` deployments using
  `gguf_file`, `mmproj_file`, and `model.draft` are fully portable. Host-absolute
  `--numerical-profile` paths outside the checkpoint are refused in portable bundles.
- **External KV cache (`cache:`, ADR 0060):** Not supported for `magnitude` in v1 (refused
  at validation); Magnitude manages its own in-process prefix cache with native
  `cache_salt`.

### 12. Upstream asks (non-blocking for v1)

Track four small upstream improvements in `magnitudedev/magnitude`:

1. Add `--version` to `magnitude-engine` (`magnitude-engine <semver>+<short-sha>`).
2. Add `--no-telemetry` so `Telemetry::open` is skipped cleanly instead of relying on
   empty-endpoint fallback.
3. Add graceful `SIGTERM` drain and an in-flight request count on `/health` or `/metrics`
   so Keystone can replace the no-idle-signal drain fallback with live engine gauges.
4. Publish prebuilt `magnitude-engine` binaries alongside `magnitude-inference` in
   upstream GitHub Releases (Linux x86_64 and aarch64).

### 13. Qualification matrix (`T83`, live rows `MG1`–`MG10`)

**CPU, SQLite, and Fake-engine tests are not qualification.** No `magnitude` build enters
the verified set until live hardware rows pass on both a discrete CUDA host (8–16 GiB
class) and a unified-memory host:

| Row | Live check |
|---|---|
| `MG1` | `keystone engine add` on `<prefix>/bin/magnitude-engine` + `runtime/libnvrtc*`; fingerprint covers binary and NVRTC libraries; tampered `runtime/libnvrtc.so.12` refuses launch (`installation_drift`). |
| `MG2` | Cold first-start NVRTC autotune enters `building_kernels`, writes only inside Keystone's `--cache-dir`, and reaches Ready; second start reuses cache and reaches Ready in warm time. |
| `MG3` | Serving contract on an Elastic Quant GGUF: `reasoning_effort` (`high`/`low`/`none`), `tool_calls`, strict `json_schema`, and long-context needle retrieval. |
| `MG4` | Multi-tenant `cache_salt` isolation: same-salt warm prefix hit (`cached_tokens > 0`, lower TTFT) and distinct-salt cold miss (`cached_tokens == 0`), plus `require_cache_salt` enforcement. |
| `MG5` | Continuous batching under concurrent streams (C4–C8) stays within declared `resources` and completes cleanly. |
| `MG6` | Discrete 8 GiB fit: all-GPU `EQ2` runs cleanly within the lowered `max(384 MiB, 5%)` `managed_limit` (`7.60 GiB`) with live NVML availability checks intact, and `--weight-cap` hybrid placement stays within tighter GPU budgets and declared `resources.ram`. |
| `MG7` | Native speculative decoding (`--draft` + `--method dflash2`) and `speculation: off` (`--method plain`). |
| `MG8` | Drain and `SIGTERM` shutdown terminate main + any `--worker` child cleanly with verified gone-proof and zero leaked GPU memory. |
| `MG9` | `engine_isolation: files` (Landlock) launch succeeds with read-only prefix/checkpoint and writable `--cache-dir`, blocking writes outside cache. |
| `MG10` | `retention: zero` launch refuses `--tuning-trace` and debug logs, enforces `cache_salt`, and leaves zero prompt/response data on disk. |

### 14. Phased implementation plan (after owner acceptance)

- **Slice 1 (domain & policy):** Add `EngineKind::Magnitude`, `EngineConfig::magnitude`,
  `magnitude_engine_v1` capability, option classification tables, closed-env blocklist,
  GGUF header/context validation, `retention: zero` checks, and unit tests.
- **Slice 2 (registration & install):** Bare-binary + `runtime/libnvrtc*` detect/add,
  combined binary+runtime fingerprinting, `--version` probe with receipt fallback, and
  ADR 0044 `engine.yaml` install support.
- **Slice 3 (adapter & runtime):** `crates/keystone-adapters/src/magnitude/` (command
  rendering, `--cache-dir`, `--telemetry ""`, `--no-projector`, `/health` + `/v1/models`
  + `/v1/memory` readiness, native `cache_salt` wiring, ADR 0049 build-slot & cache-writer
  observation, ADR 0051 Landlock rules, and Fake-engine integration tests).
- **Slice 4 (live qualification & docs):** Build/package `magnitude-engine` with pinned
  NVRTC runtime, run `MG1`–`MG10` on discrete and unified hosts, update operator guides
  and bundle recipes.

### 15. Owner decisions (2026-12-30)

1. **Binary target:** Accepted — adopt `magnitude-engine` (single-model CLI) rather than
   wrapping the `magnitude-inference` daemon (§1).
2. **Version probe before upstream `--version`:** Accepted — carry a small build patch
   adding `--version` in packaged `magnitude-engine` binaries, with `install_receipt` /
   `unversioned` fallback for unpatched binaries (§2).
3. **Distribution:** Accepted — distribute prebuilt `magnitude-engine` + pinned
   `libnvrtc.so.12` release archives for `keystone engine install` (§2).
4. **Sizing policy in v1:** Accepted — require explicit `resources` (matching TensorFold)
   rather than static GGUF KV derivation for Elastic Quants (§6).
5. **8 GiB discrete card strategy:** Accepted — lower the auto-derived discrete GPU
   reserve floor in ADR 0019 §2 from `max(1 GiB, 8%)` to `max(384 MiB, 5%)` (`7.60 GiB`
   `managed_limit` on 8 GiB cards), keeping live NVML availability checks, explicit
   per-GPU `free_reserve` overrides, and `--weight-cap` hybrid placement available (§6).
