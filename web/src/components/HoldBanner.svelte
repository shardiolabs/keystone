<script lang="ts">
  import { onMount } from 'svelte';
  import { ApiError, request } from '../lib/api';
  import { HOLD } from '../lib/endpoints';

  interface WaitingEffect {
    kind: string;
    deployment_id?: string;
    deployment_name?: string;
    operation_id?: string;
    intended_action: string;
    reason: string;
    registration_match?: string;
    confirmation_required?: boolean;
  }

  interface SurvivingWork {
    kind: string;
    deployment_id?: string;
    deployment_name?: string;
    state: string;
    registration_match?: string;
  }

  interface HostHoldView {
    host_id: string;
    host_name: string;
    connected: boolean;
    state: 'held' | 'unheld' | 'hold_unsupported' | 'offline';
    pending_resume_request_id?: string;
  }

  interface HoldSnapshot {
    role: string;
    boot_id: string;
    held: boolean;
    hold_revision: number;
    snapshot_fingerprint: string;
    waiting_effects: WaitingEffect[];
    surviving_work: SurvivingWork[];
    hosts?: HostHoldView[];
    warnings?: string[];
  }

  interface ResumeReceipt {
    role: string;
    already_resumed: boolean;
    all_hosts_acknowledged: boolean;
    hosts?: Array<{
      host_id: string;
      host_name: string;
      outcome: string;
      detail?: string;
    }>;
  }

  let snapshot = $state<HoldSnapshot | null>(null);
  let busy = $state(false);
  let notice = $state<string | null>(null);
  let errorText = $state<string | null>(null);
  let supported = $state(true);

  const visible = $derived.by(() => {
    if (!snapshot) return false;
    if (snapshot.held) return true;
    return (snapshot.hosts ?? []).some((h) => h.state === 'held');
  });

  async function refresh() {
    if (!supported) return;
    try {
      snapshot = await request<HoldSnapshot>(HOLD.status, { method: 'GET' });
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        supported = false;
      }
    }
  }

  async function resumeAll() {
    if (busy) return;
    busy = true;
    errorText = null;
    notice = null;
    try {
      const receipt = await request<ResumeReceipt>(HOLD.resume, {
        method: 'POST',
        body: {},
      });
      if (receipt.all_hosts_acknowledged) {
        notice = 'Resumed all waiting work. Normal admission and readiness checks still apply.';
      } else {
        notice = 'Resumed controller; one or more hosts are still pending acknowledgement.';
      }
      await refresh();
    } catch (err) {
      if (err instanceof ApiError) {
        errorText = err.message || `Resume refused (${err.code ?? err.status}).`;
      } else {
        errorText = 'Resume request failed.';
      }
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    void refresh();
    const timer = window.setInterval(() => {
      if (visible) {
        void refresh();
      }
    }, 5000);
    return () => window.clearInterval(timer);
  });
</script>

{#if visible && snapshot}
  <section class="hold-banner" aria-label="Held startup state">
    <div class="hold-head">
      <div>
        <strong>Startup held ({snapshot.role})</strong>
        <p class="hold-sub">
          No new engine, source or installation work runs and inference is refused until you resume.
          <code class="fp">{snapshot.snapshot_fingerprint}</code>
        </p>
      </div>
      <button type="button" class="resume-btn" disabled={busy} onclick={resumeAll}>
        {busy ? 'Resuming…' : 'Resume'}
      </button>
    </div>

    {#if snapshot.waiting_effects.length > 0}
      <ul class="hold-list">
        {#each snapshot.waiting_effects as item, i (i)}
          <li>
            {item.deployment_name ?? item.deployment_id ?? item.operation_id ?? item.kind}:
            {item.intended_action} waiting ({item.reason})
            {#if item.registration_match}
              — registration {item.registration_match}
            {/if}
            {#if item.confirmation_required}
              — normal installation confirmation still required
            {/if}
          </li>
        {/each}
      </ul>
    {/if}

    {#if snapshot.surviving_work.length > 0}
      <p class="hold-meta">
        {snapshot.surviving_work.length} surviving item(s) remain charged; no new requests are admitted while held.
      </p>
    {/if}

    {#if (snapshot.hosts ?? []).length > 0}
      <ul class="hold-list">
        {#each snapshot.hosts ?? [] as host (host.host_id)}
          <li>
            {host.host_name}: {host.state} ({host.connected ? 'connected' : 'offline'})
            {#if host.pending_resume_request_id}
              — pending resume
            {/if}
          </li>
        {/each}
      </ul>
    {/if}

    {#if (snapshot.warnings ?? []).length > 0}
      <ul class="hold-warnings">
        {#each snapshot.warnings ?? [] as warning, i (i)}
          <li>{warning}</li>
        {/each}
      </ul>
    {/if}

    {#if errorText}
      <p class="hold-error" role="alert">{errorText}</p>
    {/if}
  </section>
{:else if notice}
  <div class="hold-notice" role="status">{notice}</div>
{/if}

<style>
  .hold-banner {
    margin-bottom: 1.25rem;
    padding: 1rem 1.25rem;
    border: 1px solid var(--keystone-rule);
    border-left: 4px solid var(--keystone-accent-text);
    border-radius: 0.5rem;
    background: var(--keystone-surface, transparent);
  }
  .hold-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 1rem;
    flex-wrap: wrap;
  }
  .hold-sub {
    margin: 0.25rem 0 0;
    color: var(--keystone-muted);
    font-size: 0.875rem;
  }
  .fp {
    font-size: 0.75rem;
    margin-left: 0.375rem;
  }
  .resume-btn {
    padding: 0.5rem 1rem;
    border-radius: 0.375rem;
    border: 1px solid var(--keystone-accent-text);
    background: var(--keystone-accent-text);
    color: var(--keystone-bg);
    font-weight: 600;
    cursor: pointer;
  }
  .resume-btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
  .hold-list,
  .hold-warnings {
    margin: 0.625rem 0 0;
    padding-left: 1.25rem;
    font-size: 0.875rem;
  }
  .hold-meta {
    margin: 0.5rem 0 0;
    font-size: 0.875rem;
    color: var(--keystone-muted);
  }
  .hold-error {
    margin: 0.5rem 0 0;
    font-size: 0.875rem;
    color: var(--keystone-danger, #b42318);
  }
  .hold-notice {
    margin-bottom: 1rem;
    padding: 0.75rem 1rem;
    border: 1px solid var(--keystone-rule);
    border-radius: 0.5rem;
    font-size: 0.875rem;
  }
</style>
