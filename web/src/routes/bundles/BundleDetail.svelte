<script lang="ts">
  import { onDestroy } from 'svelte';
  import ConfirmDialog from '../../components/ConfirmDialog.svelte';
  import Refusal from '../../components/Refusal.svelte';
  import { ApiError } from '../../lib/api';
  import {
    cancelInstallOperation,
    deployBundle,
    formatProvenance,
    planBundle,
    previewBundleInstall,
    readInstallOperation,
    startBundleInstall,
    type BundleDeployResponse,
    type BundleInstallPreviewResponse,
    type BundleInstallStartResponse,
    type BundlePlanView,
    type HostInstallLimits,
    type ImportedBundleSummary,
    type InstallOperationStatus,
  } from '../../lib/bundles';
  import { newIdempotencyKey } from '../../lib/idempotency';
  import { lostResponse } from '../../lib/operate';
  import type { EngineRow, HostRow } from '../../lib/reads';
  import { href, link } from '../../lib/router';

  // Real active states from crates/keystone-agent/src/engine_install/mod.rs (`State`).
  const ACTIVE_INSTALL_STATES = new Set(['planned', 'downloading', 'building']);
  const MAX_CONSECUTIVE_POLL_ERRORS = 3;

  let {
    bundle,
    hosts,
    engines,
    onclose,
  }: {
    bundle: ImportedBundleSummary;
    hosts: HostRow[];
    engines: EngineRow[];
    onclose: () => void;
  } = $props();

  let selectedHost = $state('');
  let selectedVariant = $state('');
  let selectedEngine = $state('');
  let deploymentName = $state('');
  let activateAfterDeploy = $state(false);

  let busy = $state(false);
  let error = $state<ApiError | null>(null);
  let plan = $state<BundlePlanView | null>(null);
  let plannedKey = $state<string | null>(null);
  let plannedName = $state<string | undefined>(undefined);
  let plannedActivate = $state(false);
  let planStale = $state(false);
  let deployIdempotencyKey = $state<string | null>(null);

  // Step 1: separate bundle engine install preview + typed confirmation modal.
  let installPreview = $state<BundleInstallPreviewResponse | null>(null);
  let installStarted = $state<BundleInstallStartResponse | null>(null);
  let installHost = $state<string | null>(null);
  let installOp = $state<InstallOperationStatus | null>(null);
  let installPollError = $state<string | null>(null);
  let installPollTimer: ReturnType<typeof setInterval> | null = null;
  let pollGeneration = 0;
  let requestGeneration = 0;
  let destroyed = false;

  // Step 3: separate deploy confirmation modal.
  let deployDialogOpen = $state(false);
  let deployResult = $state<BundleDeployResponse | null>(null);

  function stopInstallPoll(): void {
    pollGeneration += 1;
    if (installPollTimer !== null) {
      clearInterval(installPollTimer);
      installPollTimer = null;
    }
  }

  onDestroy(() => {
    destroyed = true;
    requestGeneration += 1;
    stopInstallPoll();
  });

  // Initialize variant when mounted or if parent swaps bundle prop without {#key}.
  let lastBundleId = $state<string | null>(null);
  $effect(() => {
    if (bundle.id !== lastBundleId) {
      lastBundleId = bundle.id;
      requestGeneration += 1;
      stopInstallPoll();
      busy = false;
      selectedVariant = bundle.variants?.[0]?.id ?? '';
      selectedEngine = '';
      deploymentName = '';
      activateAfterDeploy = false;
      plan = null;
      plannedKey = null;
      plannedName = undefined;
      plannedActivate = false;
      planStale = false;
      deployIdempotencyKey = null;
      installPreview = null;
      installStarted = null;
      installHost = null;
      installOp = null;
      installPollError = null;
      deployDialogOpen = false;
      deployResult = null;
      error = null;
    }
  });

  $effect(() => {
    if (!selectedHost && hosts.length > 0) {
      selectedHost = hosts[0].host_id;
    }
  });

  // Clear previous deploy completion banner if host or variant changes.
  let lastDeployContext = $state<string | null>(null);
  $effect(() => {
    const ctx = `${selectedHost}|${selectedVariant}`;
    if (lastDeployContext !== null && lastDeployContext !== ctx) {
      deployResult = null;
    }
    lastDeployContext = ctx;
  });

  const effectiveHost = $derived(selectedHost || 'standalone');
  const currentInputKey = $derived(
    JSON.stringify({
      bundle: bundle.id,
      digest: bundle.bundle_digest,
      host: effectiveHost,
      variant: selectedVariant,
      engine: selectedEngine.trim(),
      name: deploymentName.trim(),
      activate: activateAfterDeploy,
    }),
  );
  const planDirty = $derived(plan !== null && (planStale || plannedKey !== currentInputKey));

  const hostProfiles = $derived(
    selectedHost
      ? engines.filter((e) => e.host_id === selectedHost && !e.retiring)
      : engines.filter((e) => !e.retiring),
  );

  const deployEngineName = $derived.by(() => {
    if (!plan) return '';
    if (plan.engine_match.profile) return plan.engine_match.profile;
    return selectedEngine.trim();
  });

  const canDeploy = $derived(
    plan !== null &&
      !planDirty &&
      plan.variant.management === 'managed' &&
      plan.deploy_digest !== null &&
      deployEngineName.length > 0,
  );

  const installIsActive = $derived.by(() => {
    if (!installStarted?.operation_id) return false;
    const state = installOp?.state ?? installStarted.state ?? 'planned';
    return ACTIVE_INSTALL_STATES.has(state);
  });

  async function runAction(fn: (reqGen: number) => Promise<void>): Promise<void> {
    if (busy || destroyed) return;
    const reqGen = ++requestGeneration;
    busy = true;
    error = null;
    try {
      await fn(reqGen);
    } catch (e) {
      if (destroyed || reqGen !== requestGeneration) return;
      error = e instanceof ApiError ? e : lostResponse();
    } finally {
      if (!destroyed && reqGen === requestGeneration) {
        busy = false;
      }
    }
  }

  function refreshPlan(): Promise<void> {
    const bundleId = bundle.id;
    const host = effectiveHost;
    const variant = selectedVariant || undefined;
    const engine = selectedEngine.trim() || undefined;
    const reqName = deploymentName.trim() || undefined;
    const reqActivate = activateAfterDeploy;
    const key = currentInputKey;
    return runAction(async (reqGen) => {
      installPreview = null;
      deployDialogOpen = false;
      const result = await planBundle(bundleId, {
        host,
        variant,
        engine,
        deployment_name: reqName,
        activate: reqActivate,
      });
      if (destroyed || reqGen !== requestGeneration) return;
      plan = result;
      plannedKey = key;
      plannedName = reqName;
      plannedActivate = reqActivate;
      planStale = false;
      deployIdempotencyKey = newIdempotencyKey();
    });
  }

  function openInstallPreview(): Promise<void> {
    const bundleId = bundle.id;
    const host = effectiveHost;
    const variant = plan?.variant.id ?? (selectedVariant || undefined);
    return runAction(async (reqGen) => {
      const preview = await previewBundleInstall(bundleId, { host, variant });
      if (destroyed || reqGen !== requestGeneration) return;
      installPreview = preview;
    });
  }

  function startInstallPolling(opId: string, opHost: string): void {
    stopInstallPoll();
    if (destroyed) return;
    const gen = pollGeneration;
    let consecutiveErrors = 0;

    const pollOnce = async () => {
      if (destroyed || gen !== pollGeneration) return;
      try {
        const status = await readInstallOperation(opId, opHost);
        if (destroyed || gen !== pollGeneration) return;
        consecutiveErrors = 0;
        installPollError = null;
        installOp = status;
        if (status.state && !ACTIVE_INSTALL_STATES.has(status.state)) {
          stopInstallPoll();
        }
      } catch (e) {
        if (destroyed || gen !== pollGeneration) return;
        consecutiveErrors += 1;
        const fatalStatus =
          e instanceof ApiError && [400, 401, 403, 404, 410].includes(e.status);
        if (fatalStatus || consecutiveErrors >= MAX_CONSECUTIVE_POLL_ERRORS) {
          installPollError =
            e instanceof ApiError && e.message
              ? `Stopped polling installation status: ${e.message}`
              : 'Stopped polling installation status after repeated read errors.';
          stopInstallPoll();
        }
      }
    };

    void pollOnce().then(() => {
      if (destroyed || gen !== pollGeneration) return;
      if (!installOp?.state || ACTIVE_INSTALL_STATES.has(installOp.state)) {
        installPollTimer = setInterval(() => {
          void pollOnce();
        }, 3000);
      }
    });
  }

  function confirmInstall(): void {
    const preview = installPreview;
    if (!preview) return;
    const bundleId = bundle.id;
    const previewOpId = preview.plan.operation_id ?? preview.plan.operation ?? null;
    installPreview = null;
    void runAction(async (reqGen) => {
      try {
        const started = await startBundleInstall(bundleId, {
          host: preview.host,
          variant: preview.variant,
          digest: preview.digest,
          confirm_phrase: preview.confirm_phrase,
        });
        if (destroyed || reqGen !== requestGeneration) return;
        stopInstallPoll();
        installStarted = started;
        installHost = preview.host;
        installOp = null;
        installPollError = null;
        const opId = started.operation_id ?? previewOpId;
        if (opId) {
          installStarted = { ...started, operation_id: opId };
          startInstallPolling(opId, preview.host);
        }
      } catch (e) {
        if (destroyed || reqGen !== requestGeneration) return;
        if (e instanceof ApiError) {
          throw e;
        }
        // Lost response on start: NEVER claim a retry is safe because the server
        // deletes the bundle preview after start; instead poll the preview's bound
        // operation_id so status reconciles it (or shows never_started/cancelled).
        if (previewOpId) {
          stopInstallPoll();
          installStarted = {
            operation_id: previewOpId,
            state: 'planned',
            engine: preview.engine,
            bundle_id: preview.bundle_id,
            bundle_digest: preview.bundle_digest,
            unsigned: preview.unsigned,
            source_summary: preview.source_summary,
            disclosure: preview.disclosure,
          };
          installHost = preview.host;
          installOp = null;
          installPollError =
            'Connection lost while starting the installation. Checking the bound operation status on the host — do not preview a second install until this operation settles.';
          startInstallPolling(previewOpId, preview.host);
          return;
        }
        throw new ApiError({
          status: 0,
          code: 'outcome_unknown',
          message:
            'Connection lost while starting the engine installation. Check existing installations on the host before starting another preview.',
          retryable: false,
          operationId: null,
          details: {},
          envelope: 'none',
        });
      }
    });
  }

  function resumeInstallPolling(): void {
    const opId = installStarted?.operation_id;
    const opHost = installHost;
    if (!opId || !opHost) return;
    installPollError = null;
    startInstallPolling(opId, opHost);
  }

  function cancelInstall(): void {
    const opId = installStarted?.operation_id;
    const opHost = installHost;
    if (!opId || !opHost) return;
    void runAction(async (reqGen) => {
      stopInstallPoll();
      try {
        const res = await cancelInstallOperation(opId, opHost);
        if (destroyed || reqGen !== requestGeneration) return;
        installOp = res;
        installPollError = null;
        if (res.state && ACTIVE_INSTALL_STATES.has(res.state)) {
          startInstallPolling(opId, opHost);
        }
      } catch (e) {
        if (!destroyed && reqGen === requestGeneration) {
          startInstallPolling(opId, opHost);
        }
        throw e;
      }
    });
  }

  function confirmDeploy(): void {
    if (!plan || !plan.deploy_digest || !deployEngineName || planDirty) return;
    const bundleId = bundle.id;
    const currentPlan = plan;
    const engine = deployEngineName;
    const confirm = currentPlan.deploy_digest;
    if (!confirm) return;
    const idemKey = deployIdempotencyKey ?? newIdempotencyKey();
    deployIdempotencyKey = idemKey;
    const reqName = plannedName;
    const reqActivate = plannedActivate;
    deployDialogOpen = false;
    void runAction(async (reqGen) => {
      try {
        const created = await deployBundle(bundleId, {
          variant: currentPlan.variant.id,
          host: currentPlan.host,
          engine,
          confirm,
          deployment_name: reqName,
          activate: reqActivate,
          idempotency_key: idemKey,
        });
        if (destroyed || reqGen !== requestGeneration) return;
        deployResult = created;
        deployIdempotencyKey = newIdempotencyKey();
      } catch (e) {
        if (!destroyed && reqGen === requestGeneration && e instanceof ApiError) {
          if (e.code === 'confirmation_stale') {
            planStale = true;
            deployIdempotencyKey = null;
          } else if (e.code === 'activation_refused' && typeof e.body === 'object' && e.body !== null) {
            const body = e.body as Record<string, unknown>;
            if (typeof body.deployment_id === 'string' && typeof body.revision === 'number') {
              deployResult = {
                bundle_id: bundleId,
                bundle_digest: currentPlan.bundle_digest,
                variant: currentPlan.variant.id,
                host: currentPlan.host,
                engine,
                deployment_id: body.deployment_id,
                revision: body.revision,
                activated: false,
                activation: null,
              };
              deployIdempotencyKey = newIdempotencyKey();
            }
          }
        }
        throw e;
      }
    });
  }

  function formatBytes(bytes: number | null | undefined): string {
    if (bytes == null) return 'unknown';
    const gib = 1024 * 1024 * 1024;
    const mib = 1024 * 1024;
    if (bytes >= gib) return `${(bytes / gib).toFixed(2)} GiB`;
    if (bytes >= mib) return `${(bytes / mib).toFixed(1)} MiB`;
    return `${bytes} B`;
  }

  function formatLimits(limits: HostInstallLimits | undefined): string {
    if (!limits) return 'not reported';
    return `memory ${formatBytes(limits.memory)}, swap ${formatBytes(limits.swap)}, cpus ${limits.cpus}, timeout ${limits.timeout}s, disk ${formatBytes(limits.disk)}, processes ${limits.processes}`;
  }

  function hasAnyApprovals(set: { options: string[]; paths: string[]; env: string[]; remote_code: boolean }): boolean {
    return set.options.length > 0 || set.paths.length > 0 || set.env.length > 0 || set.remote_code;
  }

  function hasDeclarationMismatches(m: {
    undeclared_options: string[];
    undeclared_paths: string[];
    undeclared_env: string[];
    undeclared_remote_code: boolean;
  }): boolean {
    return (
      m.undeclared_options.length > 0 ||
      m.undeclared_paths.length > 0 ||
      m.undeclared_env.length > 0 ||
      m.undeclared_remote_code
    );
  }
</script>

<article class="detail" aria-label={`Bundle plan for ${bundle.id}`}>
  <header class="detail-head">
    <div>
      <h2>{bundle.id}</h2>
      <p class="badges">
        <span class="badge warn">unsigned</span>
        <span class="badge">{bundle.source_kind}</span>
        {#if bundle.registry_name}
          <span class="badge">registry: {bundle.registry_name}</span>
        {/if}
      </p>
    </div>
    <button type="button" onclick={onclose}>Close</button>
  </header>

  <dl class="meta">
    <div>
      <dt>Snapshot digest</dt>
      <dd><code>{bundle.bundle_digest}</code></dd>
    </div>
    <div>
      <dt>Source provenance</dt>
      <dd>{formatProvenance(bundle.source)}</dd>
    </div>
    {#if bundle.publisher_claim}
      <div>
        <dt>Publisher claim (unverified)</dt>
        <dd>{bundle.publisher_claim}</dd>
      </div>
    {/if}
    {#if bundle.description}
      <div>
        <dt>Description</dt>
        <dd>{bundle.description}</dd>
      </div>
    {/if}
  </dl>

  <form
    class="plan-form"
    onsubmit={(e) => {
      e.preventDefault();
      void refreshPlan();
    }}
  >
    <h3>Read-only plan (retained snapshot)</h3>
    <div class="grid">
      <label>
        Target host
        {#if hosts.length > 0}
          <select bind:value={selectedHost}>
            {#each hosts as h (h.host_id)}
              <option value={h.host_id}>{h.name || h.host_id}{h.online ? '' : ' (offline)'}</option>
            {/each}
          </select>
        {:else}
          <input bind:value={selectedHost} placeholder="standalone" />
        {/if}
      </label>

      <label>
        Variant
        {#if bundle.variants && bundle.variants.length > 0}
          <select bind:value={selectedVariant}>
            {#each bundle.variants as v (v.id)}
              <option value={v.id}>{v.id} ({v.management})</option>
            {/each}
          </select>
        {:else}
          <input bind:value={selectedVariant} placeholder="default variant" />
        {/if}
      </label>

      <label>
        Engine profile (optional manual binding)
        <input
          bind:value={selectedEngine}
          list="bundle-host-profiles"
          placeholder="auto-match by receipt only"
          autocomplete="off"
        />
        <datalist id="bundle-host-profiles">
          {#each hostProfiles as p (`${p.host_id}/${p.profile}`)}
            <option value={p.profile}>{p.profile} ({p.engine})</option>
          {/each}
        </datalist>
      </label>

      <label>
        Deployment name override (optional)
        <input bind:value={deploymentName} placeholder="from bundle deployment.yaml" autocomplete="off" />
      </label>
    </div>

    <label class="checkbox">
      <input type="checkbox" bind:checked={activateAfterDeploy} />
      <span>Activate deployment immediately after Step 3 deploy (otherwise created stopped)</span>
    </label>

    <div class="actions">
      <button type="submit" class="primary" disabled={busy}>
        {plan ? 'Refresh plan' : 'Plan bundle'}
      </button>
    </div>
  </form>

  {#if error}
    <Refusal {error} />
  {/if}

  {#if plan}
    {#if planStale}
      <aside class="notice warn" role="status">
        Plan confirmation is stale. Refresh the plan to inspect the updated snapshot or host policy before confirming deployment again.
      </aside>
    {:else if planDirty}
      <aside class="notice warn" role="status">
        Plan inputs changed. Refresh the plan before confirming deployment so the confirmation digest matches your selection.
      </aside>
    {/if}

    <section class="plan-section">
      <h3>Variant and hardware</h3>
      <dl class="meta">
        <div>
          <dt>Variant</dt>
          <dd><code>{plan.variant.id}</code> — <strong>{plan.variant.management}</strong></dd>
        </div>
        <div>
          <dt>Hardware</dt>
          <dd>
            {plan.variant.hardware.os}/{plan.variant.hardware.arch}
            {#if plan.variant.hardware.gpu_count != null}, {plan.variant.hardware.gpu_count} GPU{/if}
            {#if plan.variant.hardware.memory_kind}, {plan.variant.hardware.memory_kind} memory{/if}
            {#if plan.variant.hardware.min_memory_gib != null}, min {plan.variant.hardware.min_memory_gib} GiB{/if}
            {#if plan.variant.hardware.accelerator}, {plan.variant.hardware.accelerator}{/if}
          </dd>
        </div>
        <div>
          <dt>Hardware note</dt>
          <dd class="muted">{plan.variant.hardware_note}</dd>
        </div>
        <div>
          <dt>Plan digest</dt>
          <dd><code>{plan.plan_digest}</code></dd>
        </div>
      </dl>

      {#if plan.variant.management === 'outside_keystone'}
        <aside class="notice warn" role="status">
          <strong>Outside Keystone — cannot be deployed through Keystone.</strong>
          {#if plan.variant.outside_reason}
            <p>{plan.variant.outside_reason}</p>
          {/if}
          {#if plan.variant.readme}
            <p>Documentation path in bundle snapshot: <code>{plan.variant.readme}</code></p>
          {/if}
        </aside>
      {/if}
    </section>

    <section class="plan-section">
      <h3>Engine match and fit</h3>
      <dl class="meta">
        <div>
          <dt>Engine match</dt>
          <dd>
            <strong>{plan.engine_match.status}</strong> (provenance: <code>{plan.engine_match.provenance}</code>)
            {#if plan.engine_match.profile} — profile <code>{plan.engine_match.profile}</code>{/if}
            {#if plan.engine_match.fingerprint?.state}
              — fingerprint {plan.engine_match.fingerprint.state}
            {/if}
          </dd>
        </div>
        {#if plan.engine_match.warning}
          <div>
            <dt>Warning</dt>
            <dd class="warn-text">{plan.engine_match.warning}</dd>
          </div>
        {/if}
        {#if plan.engine_match.note}
          <div>
            <dt>Note</dt>
            <dd class="muted">{plan.engine_match.note}</dd>
          </div>
        {/if}
        <div>
          <dt>Fit verdict</dt>
          <dd>
            <strong>{plan.fit.verdict}</strong>
            ({plan.fit.estimated ? 'estimated' : 'not measured'})
            {#if plan.fit.reason} — {plan.fit.reason}{/if}
          </dd>
        </div>
      </dl>
    </section>

    <section class="plan-section">
      <h3>Approvals and licence</h3>
      <p class="muted">{plan.approvals.note}</p>
      <dl class="meta">
        <div>
          <dt>Derived sensitive requirements</dt>
          <dd>
            {#if hasAnyApprovals(plan.approvals.derived)}
              options: {plan.approvals.derived.options.join(', ') || 'none'};
              paths: {plan.approvals.derived.paths.join(', ') || 'none'};
              env: {plan.approvals.derived.env.join(', ') || 'none'};
              remote code: {plan.approvals.derived.remote_code ? 'yes' : 'no'}
            {:else}
              none
            {/if}
          </dd>
        </div>
        {#if hasDeclarationMismatches(plan.approvals.declaration_mismatches)}
          <div>
            <dt>Undeclared in bundle metadata</dt>
            <dd class="warn-text">
              options: {plan.approvals.declaration_mismatches.undeclared_options.join(', ') || 'none'};
              paths: {plan.approvals.declaration_mismatches.undeclared_paths.join(', ') || 'none'};
              env: {plan.approvals.declaration_mismatches.undeclared_env.join(', ') || 'none'};
              remote code: {plan.approvals.declaration_mismatches.undeclared_remote_code ? 'yes' : 'no'}
            </dd>
          </div>
        {/if}
        <div>
          <dt>Missing on selected profile</dt>
          <dd>
            {#if hasAnyApprovals(plan.approvals.missing_on_selected_profile)}
              options: {plan.approvals.missing_on_selected_profile.options.join(', ') || 'none'};
              paths: {plan.approvals.missing_on_selected_profile.paths.join(', ') || 'none'};
              env: {plan.approvals.missing_on_selected_profile.env.join(', ') || 'none'};
              remote code: {plan.approvals.missing_on_selected_profile.remote_code ? 'yes' : 'no'}
            {:else}
              none
            {/if}
          </dd>
        </div>
        <div>
          <dt>Licence</dt>
          <dd>
            Bundle: {plan.license.bundle}; Model: {plan.license.model}
            {#if plan.license.notices.length > 0}
              (notices: {plan.license.notices.join(', ')})
            {/if}
          </dd>
        </div>
        <div>
          <dt>Licence note</dt>
          <dd class="muted">{plan.license.note}</dd>
        </div>
      </dl>
    </section>

    {#if plan.evidence}
      <section class="plan-section">
        <h3>Recorded evidence (informational only)</h3>
        <p class="muted">{plan.evidence.disclaimer}</p>
        <p class="muted">Catalog: <code>{plan.evidence.catalog_path}</code> (<code>{plan.evidence.catalog_sha256.slice(0, 16)}</code>)</p>
        <ul class="evidence-list">
          {#each plan.evidence.measurements as m (m.id)}
            <li>
              <strong>{m.id}</strong> — {m.engine} ({m.engine_build}), method: {m.method}, availability: {m.availability}
              {#if m.native_only}<span class="badge warn">native-only</span>{/if}
              <div class="muted">
                Device: {m.device}; context: {m.context}; quality: {m.quality}; source: {m.source}
                {#if m.decode_tps != null}; decode: {m.decode_tps} tok/s{/if}
                {#if m.peak_memory_gib != null}; peak memory: {m.peak_memory_gib} GiB{/if}
              </div>
              {#if m.variant_mismatches.length > 0}
                <div class="warn-text">Variant mismatches: {m.variant_mismatches.join('; ')}</div>
              {/if}
            </li>
          {/each}
        </ul>
      </section>
    {/if}

    <section class="steps" aria-label="Three separate confirmed steps">
      <h3>Three separate steps (never combined)</h3>

      <div class="step-card">
        <h4>Step 1 — Install engine</h4>
        {#if plan.variant.management === 'outside_keystone' || !plan.install_handoff}
          <p class="muted">Engine installation through Keystone is unavailable for this variant.</p>
        {:else}
          <p>{plan.install_handoff.disclosure}</p>
          <p class="muted">
            Spec: <code>{plan.install_handoff.spec_path}</code> (declared spec mode: {plan.install_handoff.mode})
          </p>
          <button type="button" disabled={busy || planDirty || installIsActive} onclick={openInstallPreview}>
            Preview engine install
          </button>
        {/if}

        {#if installStarted}
          <aside class="notice" role="status">
            <strong>Engine install started</strong>
            {#if installStarted.operation_id}
              <p>
                Operation: <code>{installStarted.operation_id}</code> on <code>{installHost ?? effectiveHost}</code>
                — state: <strong>{installOp?.state ?? installStarted.state ?? 'planned'}</strong>
              </p>
            {/if}
            {#if installPollError}
              <p class="warn-text">{installPollError}</p>
            {/if}
            {#if installOp?.error}
              <p class="warn-text">Error: <code>{installOp.error}</code></p>
            {/if}
            {#if installOp?.registration_available && installOp?.registration_command}
              <p>Installation finished. Register separately on the installation host (Step 2):</p>
              <code class="cmd">{installOp.registration_command}</code>
              {#if installOp.registration_instructions}
                <p class="muted">{installOp.registration_instructions}</p>
              {/if}
            {:else if installOp?.registration_unavailable_reason}
              <p class="muted">Registration handoff unavailable: <code>{installOp.registration_unavailable_reason}</code></p>
            {/if}
            <div class="inline-actions">
              {#if installPollError && installStarted.operation_id && installHost}
                <button type="button" disabled={busy} onclick={resumeInstallPolling}>
                  Check status again
                </button>
              {/if}
              {#if installIsActive}
                <button type="button" disabled={busy} onclick={cancelInstall}>Cancel install</button>
              {/if}
            </div>
          </aside>
        {/if}
      </div>

      <div class="step-card">
        <h4>Step 2 — Register and approve engine</h4>
        <p>
          Installing an engine never registers it or approves its options, paths, environment variables, or remote code.
          Register and approve the installed binary separately on the Engines page or with the CLI:
        </p>
        {#if plan.next_steps.steps.find((s) => s.step === 'register_and_approve')}
          <code class="cmd">{plan.next_steps.steps.find((s) => s.step === 'register_and_approve')?.command}</code>
        {/if}
        <p><a href={href('/engines')} use:link>Open Engines page to register and approve</a></p>
      </div>

      <div class="step-card">
        <h4>Step 3 — Deploy model</h4>
        {#if plan.variant.management === 'outside_keystone'}
          <p class="muted">Outside-Keystone variants cannot be deployed through Keystone.</p>
        {:else if !plan.deploy_digest}
          {#if plan.cache_match && ['missing', 'drifted', 'unmeasured', 'incompatible_engine', 'incompatible_deployment'].includes(plan.cache_match.status)}
            <p class="muted">
              Cache requirement not satisfied ({plan.cache_match.status}): {plan.cache_match.warning ?? plan.cache_match.note ?? 'Install and register the bundle cache spec, or deploy via CLI with --cache or --no-cache.'}
            </p>
            {#if plan.cache_install_handoff?.command}
              <code class="cmd">{plan.cache_install_handoff.command}</code>
            {/if}
          {:else}
            <p class="muted">
              No registered engine profile is selected for this host yet. Complete Steps 1 and 2, or select an existing profile above and refresh the plan.
            </p>
          {/if}
        {:else}
          <p>
            Creates an ordinary managed deployment on <code>{plan.host}</code> using engine profile <code>{deployEngineName}</code>.
            {activateAfterDeploy ? 'Will request activation after creation.' : 'Created stopped (not activated).'}
          </p>
          <p class="muted">Deploy confirmation digest: <code>{plan.deploy_digest}</code></p>
          <button
            type="button"
            class="primary"
            disabled={busy || !canDeploy}
            onclick={() => (deployDialogOpen = true)}
          >
            Review &amp; confirm deploy
          </button>
        {/if}

        {#if deployResult}
          <aside class="notice" role="status">
            <strong>Deployment created: <code>{deployResult.deployment_id}</code></strong>
            <p>
              Revision {deployResult.revision} on <code>{deployResult.host}</code> using <code>{deployResult.engine}</code>.
              {deployResult.activated ? 'Activation requested.' : 'Deployment is stopped.'}
            </p>
            <p><a href={href('/models')} use:link>Open Models page</a></p>
          </aside>
        {/if}
      </div>
    </section>
  {/if}

  <!-- Step 1 confirmation modal: server-enforced ADR 0044 §3 disclosure + full host plan + typed <engine>:<bundle_id> -->
  <ConfirmDialog
    open={installPreview !== null}
    title={`Confirm engine install for ${installPreview?.bundle_id ?? bundle.id}`}
    confirmLabel="Start engine install"
    typed={installPreview?.confirm_phrase}
    onconfirm={confirmInstall}
    oncancel={() => (installPreview = null)}
  >
    {#if installPreview}
      <p><strong>{installPreview.disclosure}</strong></p>
      <dl class="meta compact">
        <div>
          <dt>Source</dt>
          <dd>{installPreview.source_summary} (unsigned)</dd>
        </div>
        <div>
          <dt>Host / Variant / Engine</dt>
          <dd><code>{installPreview.host}</code> / <code>{installPreview.variant}</code> / <code>{installPreview.engine}</code></dd>
        </div>
        <div>
          <dt>Host plan mode &amp; destination</dt>
          <dd>
            <strong>{installPreview.plan.mode ?? 'unknown'}</strong>
            {#if installPreview.plan.destination} — <code>{installPreview.plan.destination}</code>{/if}
            {#if installPreview.plan.operation_id ?? installPreview.plan.operation}
              (operation <code>{installPreview.plan.operation_id ?? installPreview.plan.operation}</code>)
            {/if}
          </dd>
        </div>
        <div>
          <dt>Build network &amp; resolution</dt>
          <dd>
            network during build: {installPreview.plan.network_during_build === undefined ? 'unknown' : installPreview.plan.network_during_build ? 'enabled' : 'disabled'};
            dependency resolution: {installPreview.plan.dependency_resolution ?? 'unknown'};
            memory enforcement: {installPreview.plan.memory_enforcement ?? 'unknown'}
          </dd>
        </div>
        <div>
          <dt>Build limits</dt>
          <dd>{formatLimits(installPreview.plan.limits)}</dd>
        </div>
        <div>
          <dt>Confirmation digest (bundle / host)</dt>
          <dd><code>{installPreview.digest}</code> / <code>{installPreview.host_digest}</code></dd>
        </div>
      </dl>

      {#if installPreview.plan.downloads && installPreview.plan.downloads.length > 0}
        <div class="plan-sublist">
          <strong>Planned downloads ({installPreview.plan.downloads.length})</strong>
          <ul>
            {#each installPreview.plan.downloads as dl, idx (`${idx}-${dl.origin}-${dl.identity}`)}
              <li>
                <code>{dl.identity}</code> from <code>{dl.origin}</code> ({formatBytes(dl.bytes)}, hash: {dl.hash_status}{#if dl.expected_sha256}, sha256: <code>{dl.expected_sha256}</code>{/if}) → <code>{dl.destination}</code>
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if installPreview.plan.patches && installPreview.plan.patches.length > 0}
        <div class="plan-sublist">
          <strong>Planned patches ({installPreview.plan.patches.length})</strong>
          <ul>
            {#each installPreview.plan.patches as patch, idx (`${idx}-${patch.path}`)}
              <li>
                <code>{patch.path}</code> (sha256: <code>{patch.sha256}</code>, strip {patch.strip}, targets: {patch.targets.join(', ') || 'none'})
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if installPreview.plan.invocations && installPreview.plan.invocations.length > 0}
        <div class="plan-sublist">
          <strong>Planned invocations ({installPreview.plan.invocations.length})</strong>
          <ul>
            {#each installPreview.plan.invocations as inv, idx (`${idx}-${inv.cwd}`)}
              <li>
                <code>{inv.argv.join(' ')}</code> (cwd: <code>{inv.cwd}</code>{#if Object.keys(inv.env).length > 0}, env: <code>{Object.entries(inv.env).map(([k, v]) => `${k}=${v}`).join(' ')}</code>{/if})
              </li>
            {/each}
          </ul>
        </div>
      {/if}

      {#if installPreview.plan.warnings && installPreview.plan.warnings.length > 0}
        <div class="warn-text plan-sublist">
          <strong>Host install warnings:</strong>
          <ul>
            {#each installPreview.plan.warnings as warning, idx (`${idx}-${warning}`)}
              <li>{warning}</li>
            {/each}
          </ul>
        </div>
      {/if}

      <p class="muted">
        This confirms only Step 1 (installation). Registration, approvals, and deployment remain separate confirmations.
      </p>
    {/if}
  </ConfirmDialog>

  <!-- Step 3 confirmation modal: separate deploy confirmation bound to plan.deploy_digest -->
  <ConfirmDialog
    open={deployDialogOpen}
    title={`Confirm deployment for ${plan?.bundle_id ?? bundle.id}`}
    confirmLabel={plannedActivate ? 'Deploy and activate' : 'Deploy stopped'}
    onconfirm={confirmDeploy}
    oncancel={() => (deployDialogOpen = false)}
  >
    {#if plan}
      <dl class="meta compact">
        <div>
          <dt>Bundle / Digest</dt>
          <dd><code>{plan.bundle_id}</code> (<code>{plan.bundle_digest.slice(0, 23)}…</code>, unsigned)</dd>
        </div>
        <div>
          <dt>Host / Variant / Engine</dt>
          <dd><code>{plan.host}</code> / <code>{plan.variant.id}</code> / <code>{deployEngineName}</code> ({plan.engine_match.provenance})</dd>
        </div>
        <div>
          <dt>Activation</dt>
          <dd>{plannedActivate ? 'Start immediately after creation' : 'Create stopped'}</dd>
        </div>
        <div>
          <dt>Licence</dt>
          <dd>Bundle: {plan.license.bundle}; Model: {plan.license.model}</dd>
        </div>
        <div>
          <dt>Deploy digest</dt>
          <dd><code>{plan.deploy_digest}</code></dd>
        </div>
      </dl>
      {#if plan.engine_match.warning}
        <p class="warn-text">{plan.engine_match.warning}</p>
      {/if}
    {/if}
  </ConfirmDialog>
</article>

<style>
  .detail {
    margin-top: 2rem;
    padding: 1.25rem;
    border: 1px solid var(--keystone-rule);
    border-radius: 8px;
    background: var(--keystone-surface);
  }
  .detail-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 1rem;
  }
  .detail-head h2 { margin: 0; }
  .badges { display: flex; flex-wrap: wrap; gap: 0.4rem; margin: 0.4rem 0 0; }
  .badge {
    display: inline-block;
    padding: 0.15rem 0.5rem;
    border-radius: 999px;
    font-size: 0.75rem;
    border: 1px solid var(--keystone-rule);
  }
  .badge.warn { border-color: var(--keystone-warn, #b45309); }
  .meta {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr));
    gap: 0.75rem 1.25rem;
    margin: 1rem 0;
  }
  .meta.compact { grid-template-columns: 1fr; }
  dt { font-size: 0.75rem; color: var(--keystone-muted); }
  dd { margin: 0.15rem 0 0; overflow-wrap: anywhere; }
  .plan-form { margin-top: 1rem; padding-top: 1rem; border-top: 1px solid var(--keystone-rule); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr)); gap: 0.75rem; }
  label { display: flex; flex-direction: column; gap: 0.25rem; font-size: 0.875rem; }
  label.checkbox { flex-direction: row; align-items: center; gap: 0.5rem; margin-top: 0.75rem; }
  input, select {
    font: inherit;
    color: var(--keystone-text);
    background: var(--keystone-bg);
    border: 1px solid var(--keystone-rule);
    border-radius: 6px;
    padding: 0.45rem 0.65rem;
  }
  .actions { margin-top: 0.75rem; }
  .inline-actions { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.5rem; }
  .plan-section { margin-top: 1.25rem; padding-top: 1rem; border-top: 1px solid var(--keystone-rule); }
  .plan-sublist { margin-top: 0.75rem; font-size: 0.875rem; overflow-wrap: anywhere; }
  .plan-sublist ul { margin: 0.35rem 0 0; padding-left: 1.2rem; }
  .notice {
    margin-top: 0.75rem;
    padding: 0.85rem 1rem;
    border-left: 3px solid var(--keystone-accent);
    background: var(--keystone-bg);
  }
  .notice.warn { border-left-color: var(--keystone-warn, #b45309); }
  .warn-text { color: var(--keystone-warn, #b45309); }
  .muted { color: var(--keystone-muted); }
  .evidence-list { list-style: none; padding: 0; margin: 0.5rem 0 0; display: flex; flex-direction: column; gap: 0.6rem; }
  .steps {
    margin-top: 1.5rem;
    padding-top: 1rem;
    border-top: 1px solid var(--keystone-rule);
    display: flex;
    flex-direction: column;
    gap: 1rem;
  }
  .step-card {
    padding: 1rem;
    border: 1px solid var(--keystone-rule);
    border-radius: 6px;
    background: var(--keystone-bg);
  }
  .step-card h4 { margin: 0 0 0.5rem; }
  .cmd { display: block; padding: 0.5rem; margin: 0.5rem 0; overflow-wrap: anywhere; background: var(--keystone-surface); border-radius: 4px; }
</style>
