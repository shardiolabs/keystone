# Status: ADR 0060 Slice 3b: Bundle `schema_version: 2`, cache-bound v2 confirmation digests, `bundle pack --cache-spec`, and `keystone cache install --bundle` — 2026-12-29 (branch `feat/adr-0060-slice3b-bundle-v2-cache`)

Implemented Slice 3b of [ADR 0060](../design/adr/0060-decoupled-cache-components.md)
(three-part Model + Engine + Cache bundle composition, extending
[ADR 0045](../design/adr/0045-bundles-and-registries.md)):

- **Bundle `schema_version: 2` & backward-compatible `BundleLock` (`crates/keystone-config/src/bundle.rs`):**
  - Added optional top-level `cache: { spec: cache.yaml }` (`BundleCacheRef`)
    requiring `schema_version: 2` (refused under `schema_version: 1`) and
    verified embedded `cache.yaml` validation (`LockedCacheSpec` on
    `BundleLock` with `#[serde(default, skip_serializing_if = "Option::is_none")]`
    so retained `schema_version: 1` locks round-trip identically).
  - Added domain-separated confirmation digests:
    `bundle_cache_install_confirmation_digest` (`keystone-bundle-cache-install-v1`),
    `bundle_plan_digest_v2` (`keystone-bundle-plan-v2`), and
    `bundle_deploy_confirmation_digest_v2` (`keystone-bundle-deploy-v2`),
    binding `(cache_profile, cache_revision, cache_build_fingerprint, no_cache)`
    so swapping or upgrading a host cache invalidates stale confirmations.
  - Added `CacheBinding` (`Unchanged`, `Bind`, `Disable`),
    `deployment_requests_cache`, and `bind_deployment_for_deploy_with_cache`
    (refusing attempts to bind a registered cache profile onto legacy
    `shardiokv:` deployments).
- **Management cache-inputs & cache-aware plan/deploy (`crates/keystone-management/src/bundles.rs`):**
  - Added `GET /management/v1/bundles/{id}/cache-inputs` reading only the
    verified immutable snapshot and returning SHA-256-checked `cache.yaml`
    bytes, `spec_digest`, source provenance, and unsigned artifact-only
    disclosure.
  - Extended `HostContext` (standalone and server) to validate and parse
    published `cache_profiles`, match bundle cache specs strictly by
    `install_receipt.spec_digest` + `state == measured`, fail closed on
    `drifted`/`unmeasured` profiles, engine mismatches, or legacy `shardiokv:`
    binding conflicts, support mutually exclusive `cache` / `no_cache`
    overrides in `POST /plan` and `POST /deploy`, evaluate fit with the bound
    cache RAM charge, emit `cache_match` and `cache_install_handoff` in plans,
    and enforce v2 confirmation digests.
- **CLI, authoring & Web UI (`crates/keystone-agent/src/bundles.rs`, `crates/keystone-cli/src/{grammar,cache,bundles,bundle_setup,output}.rs`, `web/src/{lib/bundles.ts,lib/vocabulary.ts,routes/bundles/BundleDetail.svelte}`):**
  - Added `keystone cache install --bundle BUNDLE_ID [--name NAME] [--confirm DIGEST]`
    for standalone roles (refusing server-only and host-only targets so installs
    never land on the wrong machine; remote server-dispatched `--host` install
    is deferred to Phase 2 in ADR 0060 §4, with remote hosts running
    `keystone cache install <cache.yaml>` locally from `cache-inputs`),
    sanitizing default names via `default_profile_name`, checking
    `refuse_existing_cache` during preview, verifying `cache-inputs` SHA-256 +
    `spec_digest`, and confirming against `keystone-bundle-cache-install-v1`.
  - Added `--cache NAME | --no-cache` to `keystone bundle plan` and
    `keystone bundle deploy`, updated `bundle setup` and `BundleDetail.svelte`
    to report cache readiness/status accurately, and added `--cache-spec PATH`
    to `keystone bundle pack` (staging both `content.json` and re-rendered
    `bundle.yaml` before committing `content.json` then `bundle.yaml` via
    `openat`/`renameat`, ignoring leftover `.bundle.yaml.tmp.*` files, and
    verifying parity under `--check`). Note: upgrading `bundle.yaml` from v1 to
    v2 re-renders the manifest without comments.
  - Hardened `parse_cache_spec` with the 256 KiB manifest byte cap and
    `build_bounded_value(..., 64)` nesting bound.
- **Verification:** added config, CLI, pack, and management API tests covering
  Bundle v2 validation, bounded `cache.yaml` nesting, v1 lock compatibility,
  `cache-inputs`, receipt-matched vs missing vs drifted vs legacy `shardiokv:`
  vs `--no-cache` plans, confirmed v2 cached deploy, cache fingerprint
  staleness (`confirmation_stale`), `bundle pack --cache-spec` (including
  symlinked `content.json` rollback safety and `.bundle.yaml.tmp.*` cleanup),
  and `--bundle` standalone role safety + default profile naming; verified with
  `./scripts/assemble-changes.sh 0.8.0 --dry-run`, `./scripts/check-name.sh`,
  and `./scripts/ci-local.sh --deep`. **CPU and Fake-engine tests are not live
  GPU qualification.**

# Release note: Memory

- **Three-part Bundle v2 with decoupled caches (ADR 0060):** Added Bundle `schema_version: 2` optional top-level `cache: { spec: cache.yaml }`, `keystone bundle pack --cache-spec`, `keystone cache install --bundle`, `bundle plan/deploy --cache NAME | --no-cache`, receipt-matched cache planning with cache-aware fit checks, and `keystone-bundle-plan-v2` / `keystone-bundle-deploy-v2` / `keystone-bundle-cache-install-v1` confirmation digests while preserving full `schema_version: 1` lock compatibility. Live GPU qualification is still pending.
