# ADR 0045 — Model bundles and local or Git directory-tree registries

**Status:** Accepted (owner decisions 2026-11-30).
**Amends:** SPEC §§4.2, 14, 15.1–15.3, 17 and §20 (T80–T82); satisfies the ADR 0044 §3 confirmation gate for bundle-sourced engine installation.
**Related:** ADR 0008 (measured engine identity and receipt provenance), ADR 0018 (separate registration and retirement), ADR 0031 (custom whole-command gate), ADR 0040 (shared management boundary and fit verdicts), ADR 0042 (drafter evidence catalog), ADR 0044 (user-local engine installation), ADR 0046 (cached redacted status snapshot). Binding design: [Engine installation and model bundles](../../specs/2026-11-30-engine-install-and-bundles.md) §§B–H.

## Context

An owner should be able to discover a model recipe, inspect every requirement, licence and evidence limitation, install its engine if needed, register and approve that installation, and create an ordinary managed deployment without copying commands from a README. Bundles must remain inert data, never script runners disguised as deployments. Existing deployments and manual `engine add` remain usable without any registry or bundle.

The owner settled four product boundaries:
1. Installation defaults to ADR 0044 standard mode, with optional strict mode.
2. Install, register-and-approve, and deploy are three separately confirmed steps; recipe scripts never run at discovery, fetch, import or install.
3. A registry is an explicitly owner-added local directory tree or Git repository of bundles; all registries are unsigned and displayed as such, with no generated index or hosted discovery service.
4. ADR 0046 (`GET /management/v1/desktop/status` and `keystone desktop status|watch`) already fulfills the redacted, cached status-snapshot contract for desktop consumers; ADR 0045 reuses it rather than adding a parallel snapshot endpoint.

## Decision

### 1. Bundle contract (`bundle.yaml`, `content.json`, `bundle.lock.json`)

A distributable bundle is a directory containing `bundle.yaml` (`schema_version: 1`, `kind: bundle`) and `content.json`, beside the recipe's declarative files. It is distinct from ADR 0008's internal frozen launch recipe.

- `bundle.yaml` is a closed, bounded document (at most 256 KiB, duplicate keys and unknown fields refused, unsafe YAML tags and unbounded aliases refused):
  - `id`: bounded publisher/slug identifier (`publisher/name` or slug). `publisher` is a display/search claim, never proof of ownership.
  - `description`, `license: {bundle, model, notices}` (notices are payload paths; licence text never grants access to gated weights), optional `source: {repository}` (attribution only; never triggers a fetch or local read), `content_manifest: content.json`.
  - Optional top-level `engine: {spec}` referencing a payload `engine.yaml` (ADR 0044).
  - `variants`: non-empty list with unique IDs, explicit hardware constraints (`os`, `arch`, optional `gpu_count`, `memory_kind`, `min_memory_gib`, `accelerator`), optional per-variant `engine: {spec}` override, and `management`:
    - `managed`: requires an effective engine spec and a relative `deployment` path to an ordinary deployment YAML (at most 1 MiB, portable: no absolute local paths or embedded credentials).
    - `outside_keystone`: forbids `deployment`, requires a non-empty `reason` and a relative `readme` path. Outside variants remain discoverable and inspectable but are refused by `bundle deploy` (`bundle_outside_keystone`).
  - `approvals_requested: {options, paths, env, remote_code}`: inert explanation only. Verification derives actual sensitive requirements from each managed variant's deployment and exposes any mismatch between declared requests and derived requirements.
  - Optional `evidence: {catalog, measurements}`: reuses ADR 0042 (`drafters.yaml`, validated by `keystone_config::drafters::parse`) rather than defining a parallel measurement schema. Referenced measurement IDs must exist; target/drafter pins and launch settings are checked against the variant, native-only (`measured_only`) entries are labeled as such, and evidence never grants approvals, raises resource limits or supplies trusted admission data. A content hash authenticates the recorded claim's bytes, not whether the experiment ran or quality approval.
- `content.json` is a strictly sorted list of `{path, bytes, sha256}` covering every payload file (engine specs, optional strict locks, patches, deployments, evidence, notices, docs) and excluding `bundle.yaml` and `content.json`. Payload bounds: at most 1024 files, 16 MiB total, traversal depth 8. Unlisted files cannot become inputs to install or deploy.
- `bundle.lock.json` is generated at import time and stored immutably with the retained snapshot. It records `unsigned: true`, `publisher_claim`, `manifest_sha256`, `content_manifest_sha256`, domain-separated `bundle_digest` (`sha256:` over `keystone-bundle-v1`, manifest, content manifest and sorted payload hashes), verified engine spec/lock digests, normalized model/drafter pins, derived approvals and mismatches, evidence validation summary, and provenance:
  - Git provenance: `{kind: "git", repository, commit, path, content_digest}` (full 40-hex commit lives in the lock envelope, never self-referentially inside the Git tree).
  - Local provenance: `{kind: "local", content_digest, attribution_repository, observed_git_head, observed_git_dirty}`. Observed HEAD and dirty state are informational only and never supply an immutable identity.

### 2. Local and Git directory-tree registries

A registry is an owner-added local directory or Git repository discovered by `bundle.yaml` marker files without running repository code.

- Discovery bounds: traversal depth 8, at most 1024 bundle directories, payload bounds from §1, no descent into `.git`, no symlinks, no hardlinks on payload files (`st_nlink > 1`), no devices/FIFOs/sockets, no duplicate normalized or ASCII-case-colliding names. Exceeded limits fail explicitly rather than presenting a partial registry as complete. When an owner explicitly scopes `registry add` or `bundle add` to a validated relative subdirectory (`--path <SUBDIR>`), symlink, gitlink, and traversal-depth checks apply to that requested subtree (and combined bundle paths still remain within depth 8), ignoring unrelated directories elsewhere in the repository.
- Duplicate bundle IDs within one registry are an error naming both paths. Registries are namespaced by their owner-selected name. Cross-registry ID collisions are displayed with registry and source provenance, never merged or resolved by last-writer-wins.
- Adding a Git registry resolves its requested ref (or advertised default `HEAD`) once to a full immutable 40-hex commit and pins it. Discovery and import from `NAME/ID` read only that pinned commit without refreshing it. `registry refresh NAME` explicitly resolves a new commit, moves the pin, and reports old/new commits and added/removed/changed bundles.
- Adding or refreshing a local registry records bundle content digests from the bounded scan plus informational Git HEAD/dirty state if the root is a Git work tree. Local import always rereads and snapshots the bundle rather than trusting an earlier listing digest.
- Refresh never mutates already imported bundle snapshots, locks, installed engines or accepted deployments. Removing a registry removes its discovery registration only. The last verified discovery snapshot is retained for offline browsing with age and staleness labels. All registries are unsigned and shown as such; there is no privileged default registry or trusted-local bypass.

### 3. Safe data-only import and immutable snapshots

- `bundle add` accepts a configured registry selector `NAME/ID`, a Git URL (`https://` or explicit `ssh://`, with optional `--ref`/`--path`), or an explicitly named local directory (`./...`, `../...`, `/...`). Ambiguous selectors are refused.
- Git transport accepts HTTPS and explicit SSH only; `file:`, `ext:`, remote helpers, embedded credentials and option-like URLs are refused. Git runs with isolated configuration (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, hooks/fsmonitor/filters/LFS/submodules disabled, `fsckObjects=true`), requires Git 2.37+ for `http.curloptResolve` IP pinning on HTTPS, denies loopback/link-local/private-network targets by default unless explicitly allowlisted, fetches into a bare temporary directory and reads objects directly via `git ls-tree` / `git cat-file` with no working-tree checkout. Symlinks (`120000`) and gitlinks (`160000`) in Git trees are refused.
- Local sources are read under the invoking user's permissions via descriptor-relative no-follow traversal (`openat` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`) beneath the explicitly selected root. The CLI reads local directories as the invoking user and stages verified bytes to management; management never opens arbitrary client-supplied paths on behalf of remote or browser callers and always constructs `local` provenance server-side for staged uploads. Client-local registry roots live in client-owned private state (`local-registries.json`, mode `0600`) rather than trusting server-supplied path strings. Never accept a local source root nominated by a bundle or remote registry.
- Import copies verified bytes into an owner-protected (`0700`/`0600`) immutable content snapshot directory keyed by `bundle_digest` under the role's state directory (keeping per-import provenance in SQLite rather than a shared content file), hashes the copied bytes directly, and rejects any manifest mismatch or concurrent source change. Importing an already-imported bundle ID is refused (`bundle_already_imported`) unless `--replace` (`replace: true`) is explicitly passed; re-importing edited local files with `--replace` produces a new snapshot and new `bundle_digest` without mutating any prior snapshot, and old confirmations fail `confirmation_stale`.

### 4. Read-only planning and three separate confirmations (ADR 0044 §3 gate)

`bundle plan BUNDLE_ID --host HOST [--variant VARIANT] [--engine NAME]` reads only the retained immutable snapshot (reverifying its files and `bundle_digest` on disk) and never rereads a mutable local directory or re-resolves Git.

- **Engine matching:** Existing registered profiles satisfy a variant's engine requirement only when a profile carries an ADR 0044 `install_receipt` whose `spec_digest` matches the variant's `engine.yaml` spec digest and its measured identity holds (`state == "measured"` with a recorded digest, never `unmeasured` or `drifted`). An explicitly supplied `--engine NAME` without a matching receipt is shown as a manual binding with `provenance: "unknown"` and its measured fingerprint. Keystone never matches solely by profile name or version string.
- **Fit verdict:** Reuses ADR 0040 §9 (`fits`, `needs_room`, `does_not_fit`, `unknown`) with explicit `estimated`/`measured` provenance and reason. A missing engine or `outside_keystone` variant yields `unknown`. Hardware match is eligibility to check, not qualification; variants are never silently substituted.
- **Three separate confirmations (never combined):**
  1. **Install (`engine install --bundle BUNDLE_ID --host HOST [--variant VARIANT] --confirm DIGEST`):** Handled by server-enforced `POST /management/v1/bundles/{id}/install/preview` and `POST /management/v1/bundles/{id}/install` routes that read verified `engine.yaml`, patches and optional strict lock only from the retained snapshot. Satisfies ADR 0044 §3's gate server-side: preview persists a bundle-bound confirmation digest (`keystone-bundle-install-v1`) covering bundle digest, source provenance, variant, host, engine and host plan digest; preview and confirmation state in plain words that standard mode runs the bundle's build code as the host user with access to that user's files and Keystone's own credentials, identify the bundle's source and unsigned trust status, and require typed confirmation binding more than the engine's name (`<engine>:<bundle_id>`, enforced server-side with `confirmation_phrase_mismatch` and `confirmation_stale`).
  2. **Register and approve (`engine add PATH --name NAME`):** Separate post-build registration with measured fingerprint and individual `--approve-option`, `--approve-path`, `--approve-env` and `--allow-remote-code` consent.
  3. **Deploy (`bundle deploy BUNDLE_ID --variant VARIANT --host HOST --engine NAME --confirm DIGEST [--activate [--wait]]`):** Refuses `outside_keystone` (`bundle_outside_keystone`), reverifies the retained snapshot on disk, verifies a domain-separated deploy confirmation digest (`keystone-bundle-deploy-v1`) binding bundle digest, variant, host, engine, profile revision, measured profile fingerprint, deployment digest, policy revision, `activate` mode and licence acknowledgements (returning `confirmation_stale` on any change), and submits an ordinary managed deployment through the shared `ConfigurationSource` path. Only `--activate [--wait]` starts it.
- `bundle remove ID` removes only imported bundle metadata and unreferenced snapshot files; it never deletes deployments, engines or model weights.

### 5. Shared management API and CLI

Management routes under `/management/v1/registries` and `/management/v1/bundles` serve both standalone and server roles under the existing authenticated admin/browser session boundary (and remain default-denied to desktop grants under ADR 0046). CLI commands (`registry add [--ref] [--path]|refresh|list|remove`, `bundle list|show|add|plan|deploy|remove|pack [--check]|setup`, and `engine install --bundle ...`) call the same management API (except `bundle pack`, which is a pure local data-only authoring tool) with text by default and JSON on request (ADR 0021). `bundle setup` is an interactive terminal wrapper that orchestrates the existing routes while preserving all three separate confirmations.

## Delivery and evidence

Acceptance rows **T80–T82** in `docs/SPEC.md` §20 cover:
- **T80 (Bundle schema, lock, evidence and safe import):** Closed v1 parsing, bounds, hostile trees/paths/URLs/symlinks/hardlinks/special files/case collisions, concurrent-change rejection, immutable snapshots, Git single-ref resolution with no checkout/hooks/filters/LFS/submodules, ADR 0042 evidence validation and approval-mismatch exposure, and `outside_keystone` deploy refusal.
- **T81 (Local and Git registries):** Bounded marker discovery, duplicate-ID refusal naming both paths, cross-registry collision provenance, Git commit pin and explicit refresh diff without mutating imported snapshots/deployments, local digests plus informational HEAD/dirty, retained offline snapshot staleness, unsigned status, and metadata-only removal.
- **T82 (Plan, three separate confirmations and ADR 0044 §3 gate):** Snapshot-only planning, receipt-based vs manual-unknown engine matching, fit verdicts, ADR 0044 §3 standard-mode source/unsigned/credential-access disclosure and multi-part typed consent (`<engine>:<bundle_id>`), stale confirmation refusal after snapshot or policy change, ordinary managed deployment creation without implicit activation, and desktop-grant default-deny.

**CPU, SQLite and Fake-engine tests are not qualification.** Real local/Git recipe imports, real engine builds and real model activations remain live checks.
