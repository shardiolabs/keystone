<script lang="ts">
  import type { MdInline } from '../../../lib/markdown';
  import Self from './MarkdownInlines.svelte';

  let { nodes }: { nodes: MdInline[] } = $props();
</script>

{#each nodes as node, index (index)}
  {#if node.type === 'text'}
    {node.value}
  {:else if node.type === 'code'}
    <code>{node.value}</code>
  {:else if node.type === 'strong'}
    <strong><Self nodes={node.children} /></strong>
  {:else if node.type === 'em'}
    <em><Self nodes={node.children} /></em>
  {:else if node.type === 'del'}
    <del><Self nodes={node.children} /></del>
  {:else if node.type === 'link'}
    <a href={node.href} target="_blank" rel="noopener noreferrer"><Self nodes={node.children} /></a>
  {/if}
{/each}
