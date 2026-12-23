<script lang="ts">
  import { onDestroy } from 'svelte';
  import { copyText } from '../../../lib/clipboard';

  let { lang, code }: { lang: string; code: string } = $props();
  let codeEl: HTMLElement | undefined = $state();
  let label = $state<'Copy' | 'Copied' | 'Selected'>('Copy');
  let resetTimer: ReturnType<typeof setTimeout> | undefined;

  onDestroy(() => clearTimeout(resetTimer));

  async function copy(): Promise<void> {
    if (!codeEl) return;
    const outcome = await copyText(code, codeEl);
    label = outcome === 'copied' ? 'Copied' : 'Selected';
    clearTimeout(resetTimer);
    resetTimer = setTimeout(() => { label = 'Copy'; }, 2000);
  }
</script>

<div class="md-code-block">
  <div class="md-code-head">
    <span class="md-code-lang">{lang || 'code'}</span>
    <button type="button" class="md-code-copy" onclick={copy}>{label}</button>
  </div>
  <pre><code bind:this={codeEl}>{code}</code></pre>
</div>
