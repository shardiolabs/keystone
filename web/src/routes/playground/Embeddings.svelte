<script lang="ts">
  import { onDestroy, type Snippet } from 'svelte';
  import Refusal from '../../components/Refusal.svelte';
  import { ApiError } from '../../lib/api';
  import { cosineSimilarity, embed, playgroundError, type EmbeddingResult } from '../../lib/playground';
  import { snapshot } from '../../lib/state';
  import type { DeploymentSnapshot } from '../../lib/types';
  import { stateWord } from '../../lib/vocabulary';
  import StartModel from './StartModel.svelte';
  import { followContent } from './interactions';

  let { deployment, heading }: { deployment: DeploymentSnapshot; heading: Snippet } = $props();

  const live = $derived($snapshot?.deployments.find((d) => d.id === deployment.id) ?? deployment);

  let inputs = $state<string[]>(['', '']);
  let outstanding = $state(false);
  let result = $state<EmbeddingResult | null>(null);
  let submittedInputs = $state<string[]>([]);
  let error = $state<ApiError | null>(null);
  let offerStart = $state(false);

  const controller = new AbortController();
  onDestroy(() => controller.abort());

  const stopped = $derived(offerStart || stateWord(live.observed_state, live.suspended) === 'stopped');

  function addInput(): void {
    inputs = [...inputs, ''];
  }

  function removeInput(index: number): void {
    if (inputs.length <= 1) {
      return;
    }
    inputs = inputs.filter((_, i) => i !== index);
  }

  function previewVector(values: number[]): string {
    const head = values.slice(0, 6).map((v) => v.toFixed(4)).join(', ');
    return values.length > 6 ? `[${head}, …]` : `[${head}]`;
  }

  async function run(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (outstanding) {
      return;
    }
    const clean = inputs.map((item) => item.trim()).filter((item) => item.length > 0);
    if (clean.length === 0) {
      return;
    }
    outstanding = true;
    error = null;
    offerStart = false;
    result = null;
    submittedInputs = clean;
    try {
      result = await embed(deployment.name, clean, controller.signal);
    } catch (caught) {
      if (controller.signal.aborted) {
        return;
      }
      error = playgroundError(caught);
      offerStart = error.code === 'deployment_stopped';
    } finally {
      outstanding = false;
    }
  }
</script>

<header class="playground-header">{@render heading()}</header>
<div class="playground-scroll" use:followContent={result}>
  {#if stopped}
    <StartModel deployment={live} onstarted={() => (offerStart = false)} />
  {/if}

  <form class="video-fields" onsubmit={run}>
    <p class="muted">Enter one or more texts to generate embeddings and compare cosine similarity. Keystone stores no inputs or vectors.</p>

    {#each inputs.map((_, idx) => idx) as idx (idx)}
      <div class="embed-input-row">
        <label for={`embed-input-${idx}`}>
          Input {idx + 1}
          <textarea
            id={`embed-input-${idx}`}
            rows="2"
            bind:value={inputs[idx]}
            placeholder="Text to embed"
            disabled={outstanding}
          ></textarea>
        </label>
        {#if inputs.length > 1}
          <button type="button" onclick={() => removeInput(idx)} disabled={outstanding}>Remove</button>
        {/if}
      </div>
    {/each}

    <div class="video-actions">
      <button type="button" onclick={addInput} disabled={outstanding || inputs.length >= 16}>Add input</button>
      <button type="submit" class="primary" disabled={outstanding}>
        {outstanding ? 'Embedding…' : 'Embed'}
      </button>
    </div>
  </form>

  {#if error}
    <Refusal {error} />
  {/if}

  <div class="video-results" aria-live="polite">
    {#if result}
      <div class="video-status">
        <p>
          <strong>{result.vectors.length} vector{result.vectors.length === 1 ? '' : 's'}</strong>
          · {result.dimensions} dimensions
          {#if result.prompt_tokens !== null}
            · {result.prompt_tokens} tokens
          {/if}
          · {(result.total_ms / 1000).toFixed(2)} s
        </p>

        <ul class="embed-list">
          {#each result.vectors as vec (vec.index)}
            <li>
              <p><strong>#{vec.index + 1}</strong> {submittedInputs[vec.index] ?? ''}</p>
              <code>{previewVector(vec.embedding)}</code>
            </li>
          {/each}
        </ul>

        {#if result.vectors.length >= 2}
          <p><strong>Cosine similarity</strong></p>
          <table>
            <thead>
              <tr>
                <th></th>
                {#each result.vectors as col (col.index)}
                  <th scope="col">#{col.index + 1}</th>
                {/each}
              </tr>
            </thead>
            <tbody>
              {#each result.vectors as row (row.index)}
                <tr>
                  <th scope="row">#{row.index + 1}</th>
                  {#each result.vectors as col (col.index)}
                    {@const sim = cosineSimilarity(row.embedding, col.embedding)}
                    <td>{sim === null ? '—' : sim.toFixed(4)}</td>
                  {/each}
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    {/if}
  </div>
</div>
