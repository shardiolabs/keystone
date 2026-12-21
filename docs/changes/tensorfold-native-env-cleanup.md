# Status: Native TensorFold 1.3.7-era environment closure and ADR 0039 A4 alignment — 2026-12-21 (branch `fix/tensorfold-native-env-cleanup`)

Follow-up to
[ADR 0039 Amendment A4](../design/adr/0039-tensorfold-1.md#amendment-a4-2026-12-21-native-147-compatibility-audit-not-certification)
closing the remaining 1.3.7-era release-scoped environment escapes (plus
1.4.7's `TF_STAGE_LAYOUT`) verified against all six upstream
[TensorFold v1.4.7](https://github.com/ashhart/TensorFold/tree/v1.4.7)
(`beb7f1f4e40e79d7f48c9b83ca36cf10a0d9a082`) environment inventory files:

- Added 47 entries to `REFUSED_ENV` in
  `crates/keystone-config/src/tensorfold_native.rs` (87 to 134 entries total,
  never carried and refused even under wildcard `--approve-env`):
  - Automatic chat-turn learning widening (`learns`): `TF_SLIDE_AUTO_ALL`
    (`TF_SLIDE_AUTO` stays approvable because it defaults on under `--slide`
    and `0`/`false` is the only off-switch for chat-turn learning).
  - External device, thermal, peer-link, Hugging Face credential, and
    dynamic-linker loaders: `TF_DRM_CARD`, `TF_HEAT_ROOT`, `GLM_EP`,
    `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `HF_TOKEN_PATH`,
    `DYLD_LIBRARY_PATH`, `DYLD_FALLBACK_LIBRARY_PATH`.
  - Pipeline-stage peer ring (`TF_STAGE_*`): `TF_STAGE_LAYOUT` (`1.4.7`),
    `TF_STAGE_PEERS`, `TF_STAGE_RANK`, `TF_STAGE_SECRET_FILE`,
    `TF_STAGE_TIMEOUT_S`, `TF_STAGE_WORLD`.
  - Remaining 32 release-scoped `TF_TP_*` peer-fabric variables (`TF_TP_DEVICE`
    through `TF_TP_WORLD`).
- Updated [ADR 0039 Amendment A4](../design/adr/0039-tensorfold-1.md#amendment-a4-2026-12-21-native-147-compatibility-audit-not-certification)
  and [Engine flags](../guide/engine-flags.md#tensorfold-native-100-and-115) to
  name all six upstream `1.4.7` environment inventory files (294 brand-new plus
  5 promoted release-scoped names, 299 total), document that `NCCL_GRAPH_FILE`
  and `NCCL_DEBUG_FILE` are already blocked globally by `NCCL_` in
  `engine_env::OWNED_PREFIXES`, note that `GLM_TP`/`GLM_EP_SPLIT`/`GLM_EP_DELAY_US`/`GLM_EP_TRACE`
  are inert without `GLM_EP`, and account for every remaining tagged variable.
- Added a duplicate-free invariant test (`refused_env_table_has_no_duplicates`)
  in `crates/keystone-config/src/tensorfold_native.rs` and extended
  `release_137_environment_escapes_are_refused_even_when_approved` in
  `crates/keystone-config/tests/tensorfold_native.rs` (confirming the new
  refusals fail closed while `HF_HOME`, `HF_HUB_CACHE`, and `TF_SLIDE_AUTO`
  stay approvable; `refused_native_environment_names` covers all 134 entries in
  `REFUSED_ENV`).

Before this change, those 47 release-scoped names passed `REFUSED_ENV` checks
under wildcard approvals (for example `TF_*`, `GLM_*`, `HF_*`, `HUGGING_*`,
`DYLD_*`). After this change, every newly listed name is refused at
configuration resolution and stripped at launch. Verification: targeted
`keystone-config` and `keystone-adapters` TensorFold suites, `scripts/ci-local.sh`
(all 9 fast CI steps), and `scripts/ci-local.sh --deep` (`core`: 2,521 passed /
0 failed, `workspace`: 3,117 passed / 0 failed / 5 ignored on the prior commit
plus full re-run of `scripts/ci-local.sh` and affected suites on the updated
HEAD — exact counts recorded in the PR body).

CPU and Fake-engine tests are not qualification. Live TF1–TF14 qualification on
compiled `1.4.7` release archives remains required before `1.4.7` joins the
certified set.

# Release note: Engines

- **Closed remaining native TensorFold peer, learning, credential, and loader
  environment escapes.** Keystone's native TensorFold closed environment now
  also refuses `TF_SLIDE_AUTO_ALL`, `TF_DRM_CARD`, `TF_HEAT_ROOT`, `GLM_EP`,
  `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `HF_TOKEN_PATH`, `DYLD_LIBRARY_PATH`,
  `DYLD_FALLBACK_LIBRARY_PATH`, the `TF_STAGE_*` pipeline-ring family, and the
  remaining `TF_TP_*` peer-fabric variables even under wildcard approvals.
