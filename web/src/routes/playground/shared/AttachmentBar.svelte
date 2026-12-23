<script lang="ts">
  export type AttachmentKind = 'image' | 'audio' | 'video' | 'pdf';

  let {
    label,
    accept,
    kind,
    files = [],
    required = false,
    multiple = false,
    maxFiles = 1,
    disabled = false,
    onchange,
  }: {
    label: string;
    accept: string;
    kind: AttachmentKind;
    files: File[];
    required?: boolean;
    multiple?: boolean;
    maxFiles?: number;
    disabled?: boolean;
    onchange: (files: File[]) => void;
  } = $props();

  let dragging = $state(false);
  let inputEl: HTMLInputElement | undefined = $state();
  let previews = $state<{ file: File; url: string | null }[]>([]);

  function revokePreviews(list: { url: string | null }[]): void {
    for (const item of list) {
      if (item.url !== null) {
        URL.revokeObjectURL(item.url);
      }
    }
  }

  $effect(() => {
    const next = files.map((file) => ({
      file,
      url: kind === 'pdf' ? null : URL.createObjectURL(file),
    }));
    previews = next;
    return () => revokePreviews(next);
  });

  function formatSize(bytes: number): string {
    if (bytes >= 1024 * 1024) {
      return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
    }
    if (bytes >= 1024) {
      return `${Math.round(bytes / 1024)} KiB`;
    }
    return `${bytes} B`;
  }

  function applyFiles(incoming: FileList | File[] | null): void {
    if (!incoming || disabled) {
      return;
    }
    const list = Array.from(incoming);
    if (list.length === 0) {
      return;
    }
    if (multiple && maxFiles > 1) {
      onchange([...files, ...list].slice(0, maxFiles));
    } else {
      onchange([list[0]]);
    }
  }

  function onInputChange(event: Event): void {
    const el = event.currentTarget as HTMLInputElement;
    applyFiles(el.files);
  }

  function onDrop(event: DragEvent): void {
    event.preventDefault();
    dragging = false;
    applyFiles(event.dataTransfer?.files ?? null);
  }

  function removeAt(index: number): void {
    const next = files.filter((_, i) => i !== index);
    if (next.length === 0 && inputEl) {
      inputEl.value = '';
    }
    onchange(next);
  }
</script>

<div
  class="attachment-box"
  class:dragging
  role="region"
  aria-label={label}
  ondragover={(event) => {
    if (!disabled) {
      event.preventDefault();
      dragging = true;
    }
  }}
  ondragleave={() => (dragging = false)}
  ondrop={onDrop}
>
  <div class="attachment-head">
    <span>
      {label}
      {#if required}
        <span class="badge-required">Required</span>
      {/if}
    </span>
    {#if multiple && maxFiles > 1}
      <span class="muted">{files.length}/{maxFiles}</span>
    {/if}
  </div>

  <input
    bind:this={inputEl}
    type="file"
    {accept}
    {multiple}
    {disabled}
    aria-label={label}
    onchange={onInputChange}
  />

  {#if previews.length > 0}
    <ul class="attachment-previews">
      {#each previews as item, idx (`${item.file.name}-${item.file.size}-${idx}`)}
        <li class="attachment-item">
          {#if kind === 'image' && item.url}
            <img class="attachment-thumb" src={item.url} alt={item.file.name} />
          {:else if kind === 'audio' && item.url}
            <audio class="attachment-audio" controls src={item.url}></audio>
          {:else if kind === 'video' && item.url}
            <video class="attachment-thumb" controls muted playsinline src={item.url}></video>
          {/if}
          <div class="attachment-meta">
            <span>{item.file.name}</span>
            <span class="muted">{formatSize(item.file.size)}</span>
          </div>
          <button type="button" class="attachment-remove" onclick={() => removeAt(idx)} {disabled}>
            Remove
          </button>
        </li>
      {/each}
    </ul>
  {/if}
</div>
