<script lang="ts">
  import { onDestroy, type Snippet } from 'svelte';
  import ConfirmDialog from '../../components/ConfirmDialog.svelte';
  import Refusal from '../../components/Refusal.svelte';
  import { ApiError } from '../../lib/api';
  import { deleteConversation, loadConversation, saveConversation, type ChatMessage } from '../../lib/history';
  import { playgroundError, streamChat } from '../../lib/playground';
  import { snapshot } from '../../lib/state';
  import type { DeploymentSnapshot } from '../../lib/types';
  import { stateWord } from '../../lib/vocabulary';
  import { autoGrow, followContent, submitOnEnter } from './interactions';
  import Markdown from './shared/Markdown.svelte';
  import StartModel from './StartModel.svelte';

  // SPEC R29, R30, R32 (ADR 0040 §12): browser-local chat with thinking and Markdown.
  let { deployment, heading }: { deployment: DeploymentSnapshot; heading: Snippet } = $props();
  const live = $derived($snapshot?.deployments.find((d) => d.id === deployment.id) ?? deployment);
  // svelte-ignore state_referenced_locally
  let messages = $state<ChatMessage[]>(loadConversation(deployment.id));
  let draft = $state('');
  let outstanding = $state(false);
  let streaming = $state<string | null>(null);
  let streamingReasoning = $state('');
  let thinkingOpen = $state(true);
  let thinkingToggled = $state(false);
  let wakeAtSend = $state(false);
  let error = $state<ApiError | null>(null);
  let unsaved = $state(false);
  let offerStart = $state(false);
  let confirming = $state(false);
  let elapsed = $state(0);
  let sentAt = 0;
  let timer: ReturnType<typeof setInterval> | undefined;
  let destroyed = false;
  let stoppedByUser = false;
  let activeTurn: AbortController | null = null;
  onDestroy(() => {
    destroyed = true;
    activeTurn?.abort();
    clearInterval(timer);
  });

  const modelState = $derived(stateWord(live.observed_state, live.suspended));
  const waking = $derived((wakeAtSend && modelState !== 'ready') || modelState === 'starting');
  const stopped = $derived(offerStart || modelState === 'stopped');

  function keep(next: ChatMessage[]): void {
    messages = next;
    unsaved = !saveConversation(deployment.id, next);
  }

  function stopStreaming(): void {
    if (!outstanding || !activeTurn) return;
    stoppedByUser = true;
    activeTurn.abort();
  }

  function toggleStreamingThinking(event: MouseEvent): void {
    event.preventDefault();
    thinkingToggled = true;
    thinkingOpen = !thinkingOpen;
  }

  async function sendMessage(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const content = draft.trim();
    if (content.length === 0 || outstanding) return;
    draft = '';
    error = null;
    offerStart = false;
    stoppedByUser = false;
    const asked = [...messages, { role: 'user' as const, content }];
    keep(asked);
    outstanding = true;
    streaming = '';
    streamingReasoning = '';
    thinkingOpen = true;
    thinkingToggled = false;
    wakeAtSend = live.observed_state === 'parked';
    sentAt = Date.now();
    elapsed = 0;
    const turnController = new AbortController();
    activeTurn = turnController;
    timer = setInterval(() => { elapsed = Math.floor((Date.now() - sentAt) / 1000); }, 1000);
    try {
      const result = await streamChat(deployment.name, asked, {
        signal: turnController.signal,
        onReasoning: (text) => { streamingReasoning += text; },
        onContent: (text) => {
          streaming = (streaming ?? '') + text;
          if (!thinkingToggled && streaming.trim().length > 0) {
            thinkingOpen = false;
          }
        },
      });
      const answer: ChatMessage = { role: 'assistant', content: result.content };
      if (result.reasoning) answer.reasoning = result.reasoning;
      if (result.timings) answer.timings = result.timings;
      keep([...asked, answer]);
    } catch (caught) {
      if (destroyed || stoppedByUser || turnController.signal.aborted) return;
      error = playgroundError(caught);
      offerStart = error.code === 'deployment_stopped';
    } finally {
      clearInterval(timer);
      if (activeTurn === turnController) {
        activeTurn = null;
      }
      outstanding = false;
      streaming = null;
      streamingReasoning = '';
      wakeAtSend = false;
      stoppedByUser = false;
    }
  }

  function clear(): void {
    deleteConversation(deployment.id);
    messages = [];
    unsaved = false;
    confirming = false;
  }

  function seconds(ms: number): string {
    return `${(ms / 1000).toFixed(2)} s`;
  }
</script>

<header class="playground-header">
  {@render heading()}
  <button class="conversation-delete" type="button" disabled={outstanding || messages.length === 0} onclick={() => (confirming = true)}>Delete conversation</button>
</header>
<div class="playground-scroll" use:followContent={[messages, streaming, streamingReasoning, error]}>
  {#if messages.length === 0 && streaming === null}
    <div class="playground-empty">
      <h2>Try a conversation</h2>
      <p class="muted">Conversations are kept only in this browser. Keystone stores no prompts or answers.</p>
    </div>
  {/if}
  {#if stopped}
    <StartModel deployment={live} onstarted={() => (offerStart = false)} />
  {/if}
  <ol class="messages" aria-live="polite">
    {#each messages as message, index (index)}
      <li class={message.role}>
        <span class="visually-hidden">{message.role === 'user' ? 'You' : deployment.name}: </span>
        {#if message.role === 'user'}
          <p class="content">{message.content}</p>
        {:else}
          {#if message.reasoning}
            <details class="thinking">
              <summary>Thinking</summary>
              <div class="thinking-body markdown">
                <Markdown text={message.reasoning} />
              </div>
            </details>
          {/if}
          {#if message.content.trim().length > 0 || !message.reasoning}
            <div class="content markdown">
              <Markdown text={message.content.trim()} />
            </div>
          {/if}
        {/if}
        {#if message.timings}
          <p class="timings muted">
            First token {seconds(message.timings.ttft_ms)}{#if message.timings.tokens_per_second !== null}
              · {message.timings.tokens_per_second.toFixed(1)} tokens/s{/if}
          </p>
        {/if}
      </li>
    {/each}
    {#if streaming !== null}
      <li class="assistant">
        {#if streaming.trim().length === 0 && streamingReasoning.trim().length === 0}
          <p class="pending muted" role="status">{waking ? `Waking ${deployment.name}` : 'Waiting for the answer'} · {live.observed_state} · {elapsed} s</p>
        {:else}
          {#if streamingReasoning.trim().length > 0}
            <details class="thinking" open={thinkingOpen}>
              <summary onclick={toggleStreamingThinking}>{streaming.trim().length === 0 ? `Thinking… · ${elapsed} s` : 'Thinking'}</summary>
              <div class="thinking-body markdown">
                <Markdown text={streamingReasoning.trim()} />
              </div>
            </details>
          {/if}
          {#if streaming.trim().length > 0}
            <div class="content markdown">
              <Markdown text={streaming.trim()} />
            </div>
          {/if}
        {/if}
      </li>
    {/if}
  </ol>
  {#if error}<Refusal {error} />{/if}
  {#if unsaved}
    <p class="muted" role="status">This browser’s storage is full, so this conversation is not being saved.</p>
  {/if}
</div>
<form class="playground-composer" onsubmit={sendMessage}>
  <label class="visually-hidden" for="playground-message">Message</label>
  <textarea id="playground-message" bind:value={draft} use:autoGrow={draft} onkeydown={submitOnEnter} rows="1" placeholder="Send a message"></textarea>
  {#if outstanding}
    <button type="button" onclick={stopStreaming}>Stop</button>
  {/if}
  <button type="submit" class="primary" disabled={outstanding}>Send</button>
</form>
<ConfirmDialog open={confirming} title="Delete conversation?" confirmLabel="Delete" onconfirm={clear} oncancel={() => (confirming = false)}>
  <p>This removes this model’s conversation from this browser. It cannot be undone.</p>
</ConfirmDialog>
