<script lang="ts">
  import { snapshot } from '../../lib/state';
  import type { DeploymentSnapshot } from '../../lib/types';
  import Chat from './Chat.svelte';
  import Decision from './Decision.svelte';
  import Embeddings from './Embeddings.svelte';
  import Extraction from './Extraction.svelte';
  import Video from './Video.svelte';
  import './playground.css';

  // SPEC R29–R32 (ADR 0040 §12): the selected deployment determines the API.
  const deployments = $derived(
    [...($snapshot?.deployments ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
  );

  interface ModelGroup {
    label: string;
    items: DeploymentSnapshot[];
  }

  function groupFor(deployment: DeploymentSnapshot): string {
    switch (deployment.api) {
      case 'videos':
        return 'Create';
      case 'decisions':
      case 'embeddings':
      case 'extractions':
        return 'Analyze';
      default:
        return 'Chat';
    }
  }

  const groups = $derived.by<ModelGroup[]>(() => {
    const order = ['Chat', 'Create', 'Analyze'];
    const buckets: Record<string, DeploymentSnapshot[]> = {};
    for (const deployment of deployments) {
      const key = groupFor(deployment);
      buckets[key] = [...(buckets[key] ?? []), deployment];
    }
    return order
      .map((label) => ({ label, items: buckets[label] ?? [] }))
      .filter((group) => group.items.length > 0);
  });

  let chosen = $state<string | null>(null);
  const selected = $derived(deployments.find((d) => d.id === chosen) ?? deployments[0] ?? null);
</script>

{#snippet heading()}
  <h1>Playground</h1>
  {#if selected}
    <label class="playground-model">
      <span class="visually-hidden">Model</span>
      <select value={selected.id} onchange={(event) => (chosen = event.currentTarget.value)}>
        {#if groups.length > 1}
          {#each groups as group (group.label)}
            <optgroup label={group.label}>
              {#each group.items as deployment (deployment.id)}
                <option value={deployment.id}>{deployment.name}{deployment.api ? ` (${deployment.api})` : ''}</option>
              {/each}
            </optgroup>
          {/each}
        {:else}
          {#each deployments as deployment (deployment.id)}
            <option value={deployment.id}>{deployment.name}{deployment.api ? ` (${deployment.api})` : ''}</option>
          {/each}
        {/if}
      </select>
    </label>
  {/if}
{/snippet}

<section class="playground" aria-label="Playground">
  {#if $snapshot === null || selected === null}
    <header class="playground-header">{@render heading()}</header>
    <div class="playground-empty">
      <p class="muted">{$snapshot === null ? 'Reading models…' : 'There are no models to try yet.'}</p>
    </div>
  {:else}
    {#key selected.id}
      {#if selected.api === 'decisions'}
        <Decision deployment={selected} {heading} />
      {:else if selected.api === 'embeddings'}
        <Embeddings deployment={selected} {heading} />
      {:else if selected.api === 'extractions'}
        <Extraction deployment={selected} {heading} />
      {:else if selected.api === 'videos'}
        <Video deployment={selected} {heading} />
      {:else if selected.api === undefined}
        <Chat deployment={selected} {heading} />
      {:else}
        <header class="playground-header">{@render heading()}</header>
        <div class="playground-empty">
          <p class="muted">This model uses an API ({selected.api}) that this Playground build does not support yet.</p>
        </div>
      {/if}
    {/key}
  {/if}
</section>
