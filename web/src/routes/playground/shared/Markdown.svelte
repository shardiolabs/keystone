<script lang="ts">
  import { parseMarkdown, type MdBlock } from '../../../lib/markdown';
  import MarkdownCodeBlock from './MarkdownCodeBlock.svelte';
  import MarkdownInlines from './MarkdownInlines.svelte';
  import Self from './Markdown.svelte';

  let { text = '', blocks }: { text?: string; blocks?: MdBlock[] } = $props();
  const parsed = $derived(blocks ?? parseMarkdown(text));
</script>

{#each parsed as block, index (index)}
  {#if block.type === 'paragraph'}
    <p><MarkdownInlines nodes={block.inlines} /></p>
  {:else if block.type === 'heading'}
    {#if block.level === 1}
      <h1><MarkdownInlines nodes={block.inlines} /></h1>
    {:else if block.level === 2}
      <h2><MarkdownInlines nodes={block.inlines} /></h2>
    {:else if block.level === 3}
      <h3><MarkdownInlines nodes={block.inlines} /></h3>
    {:else if block.level === 4}
      <h4><MarkdownInlines nodes={block.inlines} /></h4>
    {:else if block.level === 5}
      <h5><MarkdownInlines nodes={block.inlines} /></h5>
    {:else}
      <h6><MarkdownInlines nodes={block.inlines} /></h6>
    {/if}
  {:else if block.type === 'code'}
    <MarkdownCodeBlock lang={block.lang} code={block.code} />
  {:else if block.type === 'blockquote'}
    <blockquote><Self blocks={block.blocks} /></blockquote>
  {:else if block.type === 'list'}
    {#if block.ordered}
      <ol start={block.start !== 1 ? block.start : undefined}>
        {#each block.items as item, itemIndex (itemIndex)}
          <li><Self blocks={item.blocks} /></li>
        {/each}
      </ol>
    {:else}
      <ul>
        {#each block.items as item, itemIndex (itemIndex)}
          <li><Self blocks={item.blocks} /></li>
        {/each}
      </ul>
    {/if}
  {:else if block.type === 'table'}
    <div class="md-table-wrap">
      <table>
        <thead>
          <tr>
            {#each block.headers as header, colIndex (colIndex)}
              <th style:text-align={block.alignments[colIndex] ?? undefined}><MarkdownInlines nodes={header} /></th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each block.rows as row, rowIndex (rowIndex)}
            <tr>
              {#each row as cell, colIndex (colIndex)}
                <td style:text-align={block.alignments[colIndex] ?? undefined}><MarkdownInlines nodes={cell} /></td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else if block.type === 'hr'}
    <hr />
  {/if}
{/each}
