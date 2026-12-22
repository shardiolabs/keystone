<script lang="ts">
  import { onDestroy, type Snippet } from 'svelte';
  import Refusal from '../../components/Refusal.svelte';
  import { ApiError } from '../../lib/api';
  import { extract, playgroundError, type ExtractionFieldSpec, type ExtractionResult } from '../../lib/playground';
  import { snapshot } from '../../lib/state';
  import type { DeploymentSnapshot, ExtractionFieldType, ExtractionInputKind } from '../../lib/types';
  import { stateWord } from '../../lib/vocabulary';
  import StartModel from './StartModel.svelte';
  import { followContent } from './interactions';
  import AttachmentBar from './shared/AttachmentBar.svelte';

  const DEFAULT_FIELD_TYPES: ExtractionFieldType[] = [
    'text',
    'number',
    'date',
    'time',
    'datetime',
    'duration',
    'list',
    'estimate',
    'forecast',
  ];

  let { deployment, heading }: { deployment: DeploymentSnapshot; heading: Snippet } = $props();

  const live = $derived($snapshot?.deployments.find((d) => d.id === deployment.id) ?? deployment);
  const inputs = $derived<ExtractionInputKind[]>(
    live.extraction_inputs && live.extraction_inputs.length > 0 ? live.extraction_inputs : ['text', 'image', 'pdf'],
  );
  const fieldTypes = $derived<ExtractionFieldType[]>(
    live.extraction_field_types && live.extraction_field_types.length > 0
      ? live.extraction_field_types
      : DEFAULT_FIELD_TYPES,
  );
  const acceptsText = $derived(inputs.includes('text'));
  const acceptsImage = $derived(inputs.includes('image'));
  const acceptsPdf = $derived(inputs.includes('pdf'));

  let stateText = $state('');
  let imageFiles = $state<File[]>([]);
  let pdfFiles = $state<File[]>([]);
  let fields = $state<ExtractionFieldSpec[]>([
    { name: 'summary', type: 'text', instructions: '' },
  ]);
  let outstanding = $state(false);
  let result = $state<ExtractionResult | null>(null);
  let error = $state<ApiError | null>(null);
  let offerStart = $state(false);

  const controller = new AbortController();
  onDestroy(() => controller.abort());

  const stopped = $derived(offerStart || stateWord(live.observed_state, live.suspended) === 'stopped');

  function addField(): void {
    fields = [...fields, { name: '', type: fieldTypes[0] ?? 'text', instructions: '' }];
  }

  function removeField(index: number): void {
    if (fields.length <= 1) {
      return;
    }
    fields = fields.filter((_, i) => i !== index);
  }

  function formatAnswer(value: Record<string, unknown>): string {
    const val = value.value ?? value.guess;
    if (val === null || val === undefined) {
      return 'null';
    }
    if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      return String(val);
    }
    return JSON.stringify(val);
  }

  async function run(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (outstanding) {
      return;
    }
    const validFields = fields.filter((f) => f.name.trim().length > 0);
    if (validFields.length === 0) {
      return;
    }
    outstanding = true;
    error = null;
    offerStart = false;
    result = null;
    try {
      result = await extract(
        {
          model: deployment.name,
          state: acceptsText && pdfFiles.length === 0 ? stateText : undefined,
          fields: validFields,
          images: acceptsImage && pdfFiles.length === 0 ? imageFiles : undefined,
          pdf: acceptsPdf ? (pdfFiles[0] ?? null) : null,
        },
        controller.signal,
      );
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
    <p class="muted">
      Accepts: {inputs.join(', ')}. Define one or more fields to extract structured values. Keystone stores no inputs or answers.
    </p>

    {#if acceptsText && pdfFiles.length === 0}
      <label for="extraction-state">
        Source text
        <textarea
          id="extraction-state"
          rows="4"
          bind:value={stateText}
          placeholder="Paste text to extract from"
          disabled={outstanding}
        ></textarea>
      </label>
    {/if}

    {#if acceptsImage && pdfFiles.length === 0}
      <AttachmentBar
        label="Source images (up to 4)"
        accept="image/*"
        kind="image"
        files={imageFiles}
        multiple={true}
        maxFiles={4}
        disabled={outstanding}
        onchange={(next) => (imageFiles = next)}
      />
    {/if}

    {#if acceptsPdf && imageFiles.length === 0}
      <AttachmentBar
        label="Source PDF (1 document)"
        accept="application/pdf"
        kind="pdf"
        files={pdfFiles}
        disabled={outstanding}
        onchange={(next) => (pdfFiles = next)}
      />
    {/if}

    <div class="extraction-fields">
      <p><strong>Fields</strong></p>
      {#each fields as field, idx (idx)}
        <div class="video-row">
          <label>
            Name
            <input type="text" bind:value={field.name} placeholder="e.g. invoice_total" disabled={outstanding} />
          </label>
          <label>
            Type
            <select bind:value={field.type} disabled={outstanding}>
              {#each fieldTypes as ft (ft)}
                <option value={ft}>{ft}</option>
              {/each}
            </select>
          </label>
          <label>
            Instructions (optional)
            <input type="text" bind:value={field.instructions} placeholder="Optional guidance" disabled={outstanding} />
          </label>
          {#if fields.length > 1}
            <button type="button" onclick={() => removeField(idx)} disabled={outstanding}>Remove</button>
          {/if}
        </div>
      {/each}
    </div>

    <div class="video-actions">
      <button type="button" onclick={addField} disabled={outstanding}>Add field</button>
      <button type="submit" class="primary" disabled={outstanding}>
        {outstanding ? 'Extracting…' : 'Extract'}
      </button>
    </div>
  </form>

  {#if error}
    <Refusal {error} />
  {/if}

  <div class="video-results" aria-live="polite">
    {#if result}
      <div class="video-status">
        <table>
          <thead>
            <tr>
              <th scope="col">Field</th>
              <th scope="col">Type</th>
              <th scope="col">Value</th>
            </tr>
          </thead>
          <tbody>
            {#each Object.entries(result.answers) as [name, answer] (name)}
              <tr>
                <th scope="row">{name}</th>
                <td>{typeof answer.type === 'string' ? answer.type : ''}</td>
                <td><strong>{formatAnswer(answer)}</strong></td>
              </tr>
            {/each}
          </tbody>
        </table>
        <p class="muted">Extracted in {(result.total_ms / 1000).toFixed(2)} s</p>
      </div>
    {/if}
  </div>
</div>
