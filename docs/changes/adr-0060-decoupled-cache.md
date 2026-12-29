# Status: Accept ADR 0060 (decoupled cache components, generic `cache:` block, Bundle v2) and ADR 0059 A3 (bounded-TTL memory-only ZDR) — 2026-12-29 (branch `docs/adr-0060-decoupled-cache-and-zdr`)

Records the accepted architecture decisions from the 2026-12-29 design review:

- [ADR 0060](../design/adr/0060-decoupled-cache-components.md): First-class,
  artifact-only measured Cache component (`cache.yaml`, `caches.yaml`,
  `keystone cache install|add|list|show|remove`), generic `cache:` deployment
  policy block (preserving byte-identical `0.7.0` `EffectiveDeployment.shardiokv`
  snapshots), sealed entrypoint `sys.path.append` connector injection (replacing
  `PYTHONPATH`), Bundle `schema_version: 2` top-level `cache:`, slab-aware RAM
  admission, and `cache_profile_v1` capability gating.
- [ADR 0059 Amendment A3](../design/adr/0059-shardiokv.md#amendment-a3--bounded-ttl-memory-only-zdr-retention-zero-shardiokv-v080-2026-12-29):
  Bounded-TTL, RAM-only, account-salted external KV caching under
  `retention: zero` (`vllm` + `api: chat` only, companion `shardiokv v0.8.0`
  `--retention memory-only`, `400 cache_salt_required`, `shardiokv_zero_v1`,
  Option B bounded-TTL survival across park and purge on stop).
- **Verification:** `./scripts/check-name.sh`,
  `./scripts/assemble-changes.sh 0.8.0 --dry-run`, and `git diff --check`.
  Documentation-only design record; **CPU and Fake-engine tests are not
  qualification.** Live GPU qualification is defined in ADR 0060 and ADR 0059
  A3 and will run against the upcoming implementation PRs.

# Release note: none
