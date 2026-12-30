// ADR 0045: typed management API client for owner-added registries,
// immutable bundle snapshots, read-only plans, and three separately
// confirmed actions (install, register-and-approve via Engines, deploy).
import { request } from './api';
import { BUNDLES, REGISTRIES } from './endpoints';

export interface DiscoveredVariantSummary {
  id: string;
  management: 'managed' | 'outside_keystone' | string;
  os: string;
  arch: string;
  reason?: string | null;
}

export interface DiscoveredBundleSummary {
  id: string;
  path: string;
  publisher_claim: string;
  description: string;
  bundle_digest: string;
  manifest_sha256: string;
  unsigned: boolean;
  has_managed_variant: boolean;
  has_outside_variant: boolean;
  variants: DiscoveredVariantSummary[];
  license_bundle: string;
  license_model: string;
}

export interface RegistryView {
  name: string;
  kind: 'git' | 'local';
  source: string;
  path?: string | null;
  unsigned: boolean;
  requested_ref: string | null;
  pinned_commit: string | null;
  observed_head: string | null;
  observed_dirty: boolean | null;
  bundle_count: number;
  refreshed_at_ms: number;
  created_at_ms: number;
  age_ms: number;
  stale: boolean;
  bundles: DiscoveredBundleSummary[];
}

export interface RegistryRefreshDiff {
  old_commit: string | null;
  new_commit: string | null;
  added: string[];
  changed: string[];
  removed: string[];
}

export interface BundleProvenance {
  kind: 'git' | 'local';
  repository?: string;
  commit?: string;
  path?: string;
  content_digest?: string;
  attribution_repository?: string | null;
  observed_git_head?: string | null;
  observed_git_dirty?: boolean | null;
}

export interface ImportedBundleVariant {
  id: string;
  management: 'managed' | 'outside_keystone' | string;
  reason?: string | null;
  readme?: string | null;
}

export interface ImportedBundleSummary {
  id: string;
  registry_name: string | null;
  source_kind: string;
  bundle_digest: string;
  manifest_sha256: string;
  unsigned: boolean;
  publisher_claim: string | null;
  description: string | null;
  source: BundleProvenance | null;
  variants: ImportedBundleVariant[] | null;
  imported_at_ms: number;
}

export interface DiscoveredBundleEntry {
  selector: string;
  registry: string;
  registry_kind: 'git' | 'local';
  registry_source: string;
  pinned_commit: string | null;
  observed_head: string | null;
  age_ms: number;
  stale: boolean;
  id: string;
  path: string;
  publisher_claim: string;
  description: string;
  bundle_digest: string;
  unsigned: boolean;
  has_managed_variant: boolean;
  has_outside_variant: boolean;
  variants: DiscoveredVariantSummary[];
  license_bundle: string;
  license_model: string;
}

export interface BundleCollisionSource {
  registry: string;
  source: string;
  bundle_digest: string;
  pinned_commit: string | null;
}

export interface BundleCollision {
  id: string;
  sources: BundleCollisionSource[];
}

export interface BundleListResponse {
  imported: ImportedBundleSummary[];
  discovered: DiscoveredBundleEntry[];
  collisions: BundleCollision[];
}

export interface BundleShowDiscoveredResponse {
  imported: false;
  unsigned: boolean;
  registry: string;
  registry_kind: 'git' | 'local';
  registry_source: string;
  pinned_commit: string | null;
  observed_head: string | null;
  age_ms: number;
  stale: boolean;
  bundle: DiscoveredBundleSummary;
}

export interface BundleShowImportedResponse {
  imported: true;
  unsigned: boolean;
  bundle: {
    id: string;
    registry_name: string | null;
    bundle_digest: string;
    imported_at_ms: number;
    manifest: {
      id: string;
      publisher: string;
      description: string;
      license: { bundle: string; model: string; notices: string[] };
      variants: ImportedBundleVariant[];
    };
    lock: {
      bundle_digest: string;
      unsigned: boolean;
      source: BundleProvenance;
      evidence?: VerifiedEvidenceSummary | null;
    };
  };
}

export type BundleShowResponse = BundleShowDiscoveredResponse | BundleShowImportedResponse;

export interface ApprovalSet {
  options: string[];
  paths: string[];
  env: string[];
  remote_code: boolean;
}

export interface ApprovalMismatches {
  undeclared_options: string[];
  undeclared_paths: string[];
  undeclared_env: string[];
  undeclared_remote_code: boolean;
}

export interface VerifiedMeasurementRef {
  id: string;
  engine: string;
  engine_build: string;
  method: string;
  availability: string;
  native_only: boolean;
  target_hf: string;
  drafter_hf?: string | null;
  baseline?: string | null;
  device: string;
  context: string;
  concurrency: number;
  workload: string;
  uncertainty: string;
  quality: string;
  source: string;
  decode_tps?: number | null;
  aggregate_tps?: number | null;
  ttft_s?: number | null;
  peak_memory_gib?: number | null;
  variant_mismatches: string[];
}

export interface VerifiedEvidenceSummary {
  catalog_path: string;
  catalog_sha256: string;
  measurements: VerifiedMeasurementRef[];
  disclaimer: string;
}

export interface BundlePlanView {
  plan_digest: string;
  deploy_digest: string | null;
  bundle_id: string;
  bundle_digest: string;
  publisher_claim: string;
  unsigned: boolean;
  source: BundleProvenance;
  host: string;
  policy_revision: string;
  variant: {
    id: string;
    management: 'managed' | 'outside_keystone' | string;
    hardware: {
      os: string;
      arch: string;
      gpu_count?: number | null;
      memory_kind?: string | null;
      min_memory_gib?: number | null;
      accelerator?: string | null;
    };
    hardware_note: string;
    outside_reason?: string | null;
    readme?: string | null;
    normalized_model_source?: string | null;
    normalized_draft_source?: string | null;
  };
  engine_match: {
    status: 'receipt_matched' | 'manual_binding' | 'missing' | 'not_applicable' | string;
    provenance: string;
    profile?: string;
    engine?: string;
    operation_id?: string | null;
    spec_digest?: string;
    required_engine?: string;
    required_spec_digest?: string;
    requested_profile?: string;
    fingerprint?: { state?: string; digest?: string; version?: string } | null;
    warning?: string;
    note?: string;
  };
  cache_match?: {
    status:
      | 'receipt_matched'
      | 'manual_binding'
      | 'missing'
      | 'disabled'
      | 'drifted'
      | 'unmeasured'
      | 'incompatible_engine'
      | 'incompatible_deployment'
      | 'not_applicable'
      | string;
    provenance: string;
    profile?: string | null;
    kind?: string | null;
    version?: string | null;
    state?: string | null;
    bound?: boolean | null;
    warning?: string | null;
    note?: string | null;
  } | null;
  cache_install_handoff?: {
    kind: string;
    version: string;
    spec_path: string;
    spec_digest: string;
    unsigned: boolean;
    source_summary: string;
    disclosure: string;
    command: string;
  } | null;
  install_handoff: {
    engine: string;
    mode: string;
    spec_path: string;
    spec_digest: string;
    unsigned: boolean;
    source_summary: string;
    disclosure: string;
    confirm_phrase: string;
    command: string;
  } | null;
  approvals: {
    requested: ApprovalSet;
    derived: ApprovalSet;
    declaration_mismatches: ApprovalMismatches;
    missing_on_selected_profile: ApprovalSet;
    note: string;
  };
  license: {
    bundle: string;
    model: string;
    notices: string[];
    note: string;
  };
  evidence: VerifiedEvidenceSummary | null;
  fit: {
    verdict: 'fits' | 'needs_room' | 'does_not_fit' | 'unknown' | string;
    estimated?: boolean;
    reason?: string | null;
    limit?: string | null;
  };
  next_steps: {
    deployable: boolean;
    separate_confirmations_required?: boolean;
    outside_reason?: string | null;
    readme?: string | null;
    steps: { step: string; command: string }[];
  };
}

export interface HostInstallDownload {
  origin: string;
  identity: string;
  bytes: number | null;
  expected_sha256: string | null;
  hash_status: string;
  destination: string;
}

export interface HostInstallInvocation {
  argv: string[];
  cwd: string;
  env: Record<string, string>;
}

export interface HostInstallPatch {
  path: string;
  sha256: string;
  strip: number;
  targets: string[];
}

export interface HostInstallLimits {
  memory: number;
  swap: number;
  cpus: number;
  timeout: number;
  disk: number;
  processes: number;
}

export interface HostInstallPlan {
  schema_version?: number;
  spec_digest?: string;
  operation?: string | null;
  operation_id?: string | null;
  host_id?: string | null;
  lock_digest?: string | null;
  mode?: string;
  destination?: string;
  downloads?: HostInstallDownload[];
  invocations?: HostInstallInvocation[];
  patches?: HostInstallPatch[];
  limits?: HostInstallLimits;
  memory_enforcement?: string;
  network_during_build?: boolean;
  dependency_resolution?: string;
  warnings?: string[];
  digest?: string;
}

export interface BundleInstallPreviewResponse {
  digest: string;
  host_digest: string;
  bundle_id: string;
  bundle_digest: string;
  variant: string;
  host: string;
  engine: string;
  spec_path: string;
  unsigned: boolean;
  publisher_claim: string;
  source: BundleProvenance;
  source_summary: string;
  disclosure: string;
  confirm_phrase: string;
  plan: HostInstallPlan;
}

export interface BundleInstallStartResponse {
  operation_id?: string;
  state?: string;
  engine?: string;
  bundle_id: string;
  bundle_digest: string;
  unsigned: boolean;
  source_summary: string;
  disclosure: string;
}

export interface InstallOperationStatus {
  operation_id?: string;
  state?: string;
  error?: string | null;
  command?: {
    phase?: string;
    program?: string;
    exit_code?: number | null;
    signal?: number | null;
  } | null;
  limits?: Record<string, unknown> | null;
  registration_available?: boolean;
  registration_command?: string;
  registration_instructions?: string;
  registration_unavailable_reason?: string;
}

export interface BundleDeployResponse {
  bundle_id: string;
  bundle_digest: string;
  variant: string;
  host: string;
  engine: string;
  deployment_id: string;
  revision: number;
  activated: boolean;
  activation?: {
    accepted?: boolean;
    operation_id?: string;
    deadline_ms?: number;
    joined?: boolean;
  } | null;
}

export async function listRegistries(): Promise<RegistryView[]> {
  const res = await request<{ registries: RegistryView[] }>(REGISTRIES.list);
  return res.registries;
}

export async function addGitRegistry(input: {
  name: string;
  source: string;
  ref?: string;
  path?: string;
}): Promise<RegistryView> {
  const body: Record<string, unknown> = {
    name: input.name,
    kind: 'git',
    source: input.source,
    ref: input.ref && input.ref.trim() !== '' ? input.ref.trim() : null,
  };
  // Omit `path` when unset (or `.`) so older management servers that deny unknown fields stay compatible.
  const trimmedPath = input.path?.trim() ?? '';
  if (trimmedPath !== '' && trimmedPath !== '.') {
    body.path = trimmedPath;
  }
  const res = await request<{ registry: RegistryView }>(REGISTRIES.add, {
    method: 'POST',
    body,
  });
  return res.registry;
}

export async function refreshGitRegistry(
  name: string,
): Promise<{ registry: RegistryView; diff: RegistryRefreshDiff }> {
  return request<{ registry: RegistryView; diff: RegistryRefreshDiff }>(REGISTRIES.refresh(name), {
    method: 'POST',
    body: {},
  });
}

export async function removeRegistry(name: string): Promise<{ removed: string; note: string }> {
  return request<{ removed: string; note: string }>(REGISTRIES.remove(name), {
    method: 'DELETE',
  });
}

export async function listBundles(registry?: string): Promise<BundleListResponse> {
  return request<BundleListResponse>(BUNDLES.list(registry));
}

export async function showBundle(id: string, registry?: string): Promise<BundleShowResponse> {
  return request<BundleShowResponse>(BUNDLES.show(id, registry));
}

export async function importGitBundle(input: {
  url: string;
  ref?: string;
  path?: string;
  replace: boolean;
}): Promise<{ bundle: { id: string; bundle_digest: string } }> {
  return request(BUNDLES.import, {
    method: 'POST',
    body: {
      git: {
        url: input.url.trim(),
        ref: input.ref && input.ref.trim() !== '' ? input.ref.trim() : null,
        path: input.path && input.path.trim() !== '' ? input.path.trim() : null,
      },
      replace: input.replace,
    },
  });
}

export async function importRegistryBundle(input: {
  registry: string;
  bundle_id: string;
  replace: boolean;
}): Promise<{ bundle: { id: string; bundle_digest: string } }> {
  return request(BUNDLES.import, {
    method: 'POST',
    body: {
      registry: {
        name: input.registry,
        bundle_id: input.bundle_id,
      },
      replace: input.replace,
    },
  });
}

export async function removeBundle(id: string): Promise<{ removed: string; note: string }> {
  return request<{ removed: string; note: string }>(BUNDLES.remove(id), {
    method: 'DELETE',
  });
}

export async function planBundle(
  id: string,
  input: {
    host: string;
    variant?: string;
    engine?: string;
    deployment_name?: string;
    activate: boolean;
  },
): Promise<BundlePlanView> {
  const res = await request<{ plan: BundlePlanView }>(BUNDLES.plan(id), {
    method: 'POST',
    body: {
      host: input.host,
      variant: input.variant && input.variant.trim() !== '' ? input.variant.trim() : null,
      engine: input.engine && input.engine.trim() !== '' ? input.engine.trim() : null,
      deployment_name:
        input.deployment_name && input.deployment_name.trim() !== ''
          ? input.deployment_name.trim()
          : null,
      activate: input.activate,
    },
  });
  return res.plan;
}

export async function previewBundleInstall(
  id: string,
  input: { host: string; variant?: string },
): Promise<BundleInstallPreviewResponse> {
  return request<BundleInstallPreviewResponse>(BUNDLES.installPreview(id), {
    method: 'POST',
    body: {
      host: input.host,
      variant: input.variant && input.variant.trim() !== '' ? input.variant.trim() : null,
    },
  });
}

export async function startBundleInstall(
  id: string,
  input: { host: string; variant?: string; digest: string; confirm_phrase: string },
): Promise<BundleInstallStartResponse> {
  return request<BundleInstallStartResponse>(BUNDLES.installStart(id), {
    method: 'POST',
    body: {
      host: input.host,
      variant: input.variant && input.variant.trim() !== '' ? input.variant.trim() : null,
      digest: input.digest,
      confirm_phrase: input.confirm_phrase,
    },
  });
}

export async function deployBundle(
  id: string,
  input: {
    variant: string;
    host: string;
    engine: string;
    confirm: string;
    deployment_name?: string;
    activate: boolean;
    idempotency_key?: string;
  },
): Promise<BundleDeployResponse> {
  return request<BundleDeployResponse>(BUNDLES.deploy(id), {
    method: 'POST',
    body: {
      variant: input.variant,
      host: input.host,
      engine: input.engine,
      confirm: input.confirm,
      deployment_name:
        input.deployment_name && input.deployment_name.trim() !== ''
          ? input.deployment_name.trim()
          : null,
      activate: input.activate,
      idempotency_key: input.idempotency_key ?? null,
    },
  });
}

export async function readInstallOperation(
  operationId: string,
  host: string,
): Promise<InstallOperationStatus> {
  return request<InstallOperationStatus>(BUNDLES.operation(operationId, host));
}

export async function cancelInstallOperation(
  operationId: string,
  host: string,
): Promise<InstallOperationStatus> {
  // engine_install.rs `inspect` requires an empty body on /operations/{id}/cancel.
  return request<InstallOperationStatus>(BUNDLES.operationCancel(operationId, host), {
    method: 'POST',
  });
}

export function formatProvenance(source: BundleProvenance | null | undefined): string {
  if (!source) return 'unknown source';
  if (source.kind === 'git') {
    const commit = source.commit ? source.commit.slice(0, 12) : 'unpinned';
    const subpath = source.path && source.path !== '.' ? ` (${source.path})` : '';
    return `git ${source.repository ?? 'unknown'} @ ${commit}${subpath}`;
  }
  const digest = source.content_digest ?? 'local snapshot';
  const head = source.observed_git_head
    ? ` — observed HEAD ${source.observed_git_head.slice(0, 12)}${source.observed_git_dirty ? ' (dirty)' : ''} (informational)`
    : '';
  return `local directory (${digest})${head}`;
}

export function formatAge(ageMs: number): string {
  if (ageMs < 60_000) return 'just now';
  const mins = Math.floor(ageMs / 60_000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}
