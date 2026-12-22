// ADR 0040 §12 (plan U17, SPEC R29–R32, AE7, AE8): the playground, driven
// through the mounted App against the router's chat and refusal shapes.
import { flushSync } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadConversation, saveConversation, type ChatMessage } from '../src/lib/history';
import { streamChat } from '../src/lib/playground';
import { navigate } from '../src/lib/router';
import { button, deployment, DEPLOYMENT_ID, open, role, setUp, snapshotWith, tearDown, tick } from './fixtures';
import { json, StreamMock } from './helpers';

const CHAT = '/management/v1/playground/chat/completions';
const KEY = `keystone.playground.${DEPLOYMENT_ID}`;

beforeEach(() => {
  setUp();
  window.localStorage.clear();
  window.sessionStorage.clear();
});
afterEach(tearDown);

function chunk(content: string): string {
  return `data: ${JSON.stringify({ choices: [{ delta: { content }, finish_reason: null, index: 0 }], object: 'chat.completion.chunk' })}\n\n`;
}

// A role whose playground chat answers with a stream the test writes into.
function chatRole(observed: 'ready' | 'parked' = 'ready') {
  const answers: StreamMock[] = [];
  const server = role({
    snapshots: [snapshotWith([deployment({ observed_state: observed })])],
    route: (call) => {
      if (call.url === CHAT) {
        const stream = new StreamMock(call.signal);
        answers.push(stream);
        return stream.response;
      }
      return undefined;
    },
  });
  return { ...server, answers };
}

async function say(text: string): Promise<void> {
  const box = document.querySelector<HTMLTextAreaElement>('#playground-message')!;
  box.value = text;
  box.dispatchEvent(new Event('input'));
  flushSync();
  button('Send').click();
  await tick();
}

function messages(): string[] {
  return Array.from(document.querySelectorAll('.messages .content')).map((p) => p.textContent ?? '');
}

describe('playground chat', () => {
  // SPEC R30, AE7
  it('records time to first token as the delay to the first content chunk', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    expect(JSON.parse(server.calls.find((c) => c.url === CHAT)!.body!)).toEqual({
      model: 'chat',
      messages: [{ role: 'user', content: 'Hello' }],
      stream: true,
      stream_options: { include_usage: true },
    });

    await tick(300);
    // The role chunk carries no content and does not count.
    server.answers[0].raw(chunk(''));
    await tick(400);
    server.answers[0].raw(chunk('Hi'));
    await tick(1000);
    server.answers[0].raw(chunk(' there'));
    server.answers[0].raw('data: {"choices":[],"usage":{"completion_tokens":21}}\n\n');
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    expect(messages()).toEqual(['Hello', 'Hi there']);
    expect(document.querySelector('.timings')?.textContent).toContain('First token 0.70 s');
    expect(document.querySelector('.timings')?.textContent).toContain('20.0 tokens/s');
  });

  // SPEC R30, AE7: a reasoning model streams its reasoning before its answer,
  // and the engine's token count includes it. Timing from the first answer
  // chunk divided every token by the answer's time alone (found live: 600
  // tokens/s shown for a Qwen3 stream decoding at 63).
  it('times tokens/s and first token from the first reasoning token', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    const reasoning = (text: string) => `data: ${JSON.stringify({ choices: [{ delta: { reasoning_content: text }, index: 0 }] })}\n\n`;

    await tick(300);
    server.answers[0].raw(reasoning('Let me think'));
    await tick(900);
    server.answers[0].raw(reasoning(' about it.'));
    await tick(100);
    server.answers[0].raw(chunk('Hi'));
    server.answers[0].raw(chunk(' there'));
    server.answers[0].raw('data: {"choices":[],"usage":{"completion_tokens":21}}\n\n');
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    // Reasoning is timed and shown in its own collapsible panel, separate from the answer.
    expect(messages()).toEqual(['Hello', 'Hi there']);
    expect(document.querySelector('.thinking-body')?.textContent).toContain('Let me think about it.');
    expect(document.querySelector('.timings')?.textContent).toContain('First token 0.30 s');
    expect(document.querySelector('.timings')?.textContent).toContain('20.0 tokens/s');
  });

  it('streams thinking live, collapses when the answer arrives, persists it, and omits it from follow-up turns', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Explain 2+2');
    const reasoning = (text: string) => `data: ${JSON.stringify({ choices: [{ delta: { reasoning_content: text }, index: 0 }] })}\n\n`;

    server.answers[0].raw(reasoning('Adding two and two.'));
    await tick();
    const liveDetails = document.querySelector<HTMLDetailsElement>('.messages details.thinking');
    expect(liveDetails?.open).toBe(true);
    expect(liveDetails?.querySelector('summary')?.textContent).toContain('Thinking…');
    expect(liveDetails?.querySelector('.thinking-body')?.textContent).toContain('Adding two and two.');

    server.answers[0].raw(chunk('The answer is **4**.'));
    await tick();
    expect(document.querySelector<HTMLDetailsElement>('.messages details.thinking')?.open).toBe(false);
    expect(document.querySelector('.messages .content strong')?.textContent).toBe('4');

    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    expect(loadConversation(DEPLOYMENT_ID)[1]).toMatchObject({
      role: 'assistant',
      content: 'The answer is **4**.',
      reasoning: 'Adding two and two.',
    });

    // Follow-up turn must not send prior reasoning back to the model.
    await say('Thanks');
    const followUp = server.calls.filter((c) => c.url === CHAT)[1];
    expect(JSON.parse(followUp.body!).messages).toEqual([
      { role: 'user', content: 'Explain 2+2' },
      { role: 'assistant', content: 'The answer is **4**.' },
      { role: 'user', content: 'Thanks' },
    ]);
  });

  it('separates inline <think>...</think> blocks across chunk boundaries', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw(chunk('<thi'));
    server.answers[0].raw(chunk('nk>Checking *steps*</thi'));
    server.answers[0].raw(chunk('nk>\n\nFinal **answer**'));
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    expect(document.querySelector('.thinking-body em')?.textContent).toBe('steps');
    expect(document.querySelector('.messages .content strong')?.textContent).toBe('answer');
    expect(messages()).toEqual(['Hello', 'Final answer']);
  });

  it('renders Markdown formatting in assistant replies safely without allowing dangerous links or raw HTML', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Show markdown');
    const md = [
      '## Summary',
      '',
      'Use `keystone` with **bold**, *italic*, [docs](https://example.com/docs), and [bad](javascript:alert(1)).',
      '',
      '- one',
      '- two',
      '',
      '```bash',
      'echo "ok"',
      '```',
      '',
      '| Key | Value |',
      '| --- | --- |',
      '| mode | ready |',
    ].join('\n');
    server.answers[0].raw(chunk(md));
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    const answer = document.querySelector('.messages > li.assistant .content')!;
    expect(answer.querySelector('h2')?.textContent).toBe('Summary');
    expect(answer.querySelector('strong')?.textContent).toBe('bold');
    expect(answer.querySelector('em')?.textContent).toBe('italic');
    expect(answer.querySelector('pre code')?.textContent).toBe('echo "ok"');
    expect(answer.querySelectorAll('ul > li')).toHaveLength(2);
    expect(answer.querySelector('table td')?.textContent).toBe('mode');
    const links = Array.from(answer.querySelectorAll('a'));
    expect(links).toHaveLength(1);
    expect(links[0].getAttribute('href')).toBe('https://example.com/docs');
    expect(links[0].getAttribute('rel')).toBe('noopener noreferrer');
    expect(answer.textContent).toContain('[bad](javascript:alert(1))');
  });

  it('cancels an active stream cleanly when Stop is clicked', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Long answer');
    server.answers[0].raw(chunk('Halfway'));
    await tick();

    button('Stop').click();
    await tick();

    expect(button('Send').disabled).toBe(false);
    expect(document.querySelector('[role="alert"]')).toBeNull();
    expect(loadConversation(DEPLOYMENT_ID)).toEqual([{ role: 'user', content: 'Long answer' }]);
  });

  // SPEC R32, AE8
  it('reloads a saved conversation identically', async () => {
    const conversation: ChatMessage[] = [
      { role: 'user', content: 'Hello' },
      { role: 'assistant', content: 'Hi\nthere', timings: { ttft_ms: 700, tokens_per_second: 2 } },
    ];
    expect(saveConversation(DEPLOYMENT_ID, conversation)).toBe(true);
    expect(loadConversation(DEPLOYMENT_ID)).toEqual(conversation);

    chatRole();
    await open('/playground');
    expect(messages()).toEqual(['Hello', 'Hi\nthere']);
  });

  it('keeps a streamed exchange across a reload', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw(chunk('Hi'));
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();
    tearDown();
    setUp();

    chatRole();
    await open('/playground');
    expect(messages()).toEqual(['Hello', 'Hi']);
  });

  // SPEC R32
  it('deletes a conversation from localStorage', async () => {
    saveConversation(DEPLOYMENT_ID, [{ role: 'user', content: 'Hello' }]);
    chatRole();
    await open('/playground');
    expect(window.localStorage.getItem(KEY)).not.toBeNull();

    button('Delete conversation').click();
    await tick();
    expect(window.localStorage.getItem(KEY)).not.toBeNull();
    expect(document.querySelector('dialog[open]')?.textContent).toContain('Delete conversation?');
    button('Cancel').click();
    await tick();
    expect(messages()).toEqual(['Hello']);
    button('Delete conversation').click();
    await tick();
    button('Delete', document.querySelector('dialog[open]')!).click();
    await tick();
    expect(window.localStorage.getItem(KEY)).toBeNull();
    expect(messages()).toEqual([]);
  });

  it('says so when localStorage is full and still chats without saving', async () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('full', 'QuotaExceededError');
    });
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw(chunk('Hi'));
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    expect(document.body.textContent).toContain('storage is full, so this conversation is not being saved');
    expect(messages()).toEqual(['Hello', 'Hi']);
    expect(window.localStorage.getItem(KEY)).toBeNull();
  });

  // ADR 0040 §12 (plan KTD18): model output is text, never HTML.
  it('renders model output containing HTML as literal text', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    const html = '<img src="x" onerror="alert(1)"><b>bold</b>';
    server.answers[0].raw(chunk(html));
    await tick();
    expect(document.querySelector('.messages img, .messages b')).toBeNull();
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    expect(document.querySelector('.messages img, .messages b')).toBeNull();
    expect(messages()).toContain(html);
  });

  // SPEC R29
  it('shows Start after a deployment_stopped refusal', async () => {
    const server = role({
      snapshots: [snapshotWith([deployment()])],
      route: (call) =>
        call.url === CHAT
          ? json({ code: 'deployment_stopped', message: 'model chat is stopped', retryable: false }, 409)
          : undefined,
    });
    await open('/playground');
    expect(document.body.textContent).not.toContain('is stopped. Start it');
    await say('Hello');

    expect(document.body.textContent).toContain('The model is stopped.');
    button('Start').click();
    await tick();
    const start = server.posts().find((c) => c.url === `/management/v1/deployments/${DEPLOYMENT_ID}/actions`);
    expect(JSON.parse(start!.body!)).toMatchObject({ action: 'start', expected_revision: 3 });
  });

  // SPEC R29, AE7: show the snapshot state and elapsed waiting time.
  it('shows the waking model and elapsed seconds, with Send disabled until the end', async () => {
    const server = chatRole('parked');
    await open('/playground');
    await say('Hello');

    await tick(12000);
    expect(document.querySelector('.pending')?.textContent).toContain('Waking chat · parked · 12 s');
    expect(button('Send').disabled).toBe(true);

    server.answers[0].raw(chunk('Hi'));
    await tick();
    expect(document.querySelector('.pending')).toBeNull();
    expect(button('Send').disabled).toBe(true);

    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();
    expect(button('Send').disabled).toBe(false);
  });

  // SPEC R30, R32, AE7–AE8: EOF cannot turn a partial answer into saved history.
  it.each(['', 'A partial answer'])('rejects EOF without DONE after %j', async (partial) => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    if (partial) {
      server.answers[0].raw(chunk(partial));
      await tick();
      expect(messages()).toContain(partial);
    }
    server.answers[0].end();
    await tick();

    expect(document.querySelector('[role="alert"]')?.textContent).toContain('before it was complete');
    expect(messages()).toEqual(['Hello']);
    expect(loadConversation(DEPLOYMENT_ID)).toEqual([{ role: 'user', content: 'Hello' }]);
    expect(button('Send').disabled).toBe(false);
  });

  // SPEC R30, AE7: token throughput requires reported tokens, not chunk counts.
  it('omits tokens/s when the engine does not report usage', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw(chunk('Several tokens'));
    await tick(500);
    server.answers[0].raw(chunk(' in each chunk'));
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    expect(document.querySelector('.timings')?.textContent).toContain('First token');
    expect(document.querySelector('.timings')?.textContent).not.toContain('tokens/s');
    expect(loadConversation(DEPLOYMENT_ID)[1].timings?.tokens_per_second).toBeNull();
  });

  // SPEC R30, AE7: short streams cannot provide a meaningful decode rate.
  it.each([[15, 200], [21, 200], [15, 1000]])('omits tokens/s for %i tokens over %i ms', async (tokens, duration) => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw(chunk('Short'));
    await tick(duration);
    server.answers[0].raw(chunk(' answer'));
    server.answers[0].raw(`data: {"choices":[],"usage":{"completion_tokens":${tokens}}}\n\n`);
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();
    expect(document.querySelector('.timings')?.textContent).toContain('First token');
    expect(document.querySelector('.timings')?.textContent).not.toContain('tokens/s');
  });

  // SPEC R30, R32: ignore outer whitespace from empty thinking blocks only.
  it('trims assistant whitespace while streaming and saving, preserving internal whitespace', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw(chunk('\n\n'));
    server.answers[0].raw(chunk('Hi\n\n  there  \n'));
    await tick();
    const paragraphs = Array.from(document.querySelectorAll('.messages > li.assistant .content p')).map(
      (p) => p.textContent ?? '',
    );
    expect(paragraphs).toEqual(['Hi', '  there']);
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();
    expect(loadConversation(DEPLOYMENT_ID)[1].content).toBe('Hi\n\n  there');
  });

  // SPEC R30, R35–R36: scroll only messages; the composer stays outside.
  it('keeps the composer outside the scrolling message list and delete in the header', async () => {
    chatRole();
    await open('/playground');
    const scroll = document.querySelector('.playground-scroll')!;
    const composer = document.querySelector('.playground-composer')!;
    expect(scroll.querySelector('.messages')).not.toBeNull();
    expect(scroll.contains(composer)).toBe(false);
    expect(composer.querySelector('textarea')?.rows).toBe(1);
    expect(document.querySelector('.playground-header')?.contains(button('Delete conversation'))).toBe(true);
  });

  // SPEC R30, R35–R36: do not pull the reader away from older messages.
  it('follows new content until the reader scrolls up, and resumes at the bottom', async () => {
    const server = chatRole();
    await open('/playground');
    const scroll = document.querySelector<HTMLElement>('.playground-scroll')!;
    let height = 1000;
    Object.defineProperties(scroll, {
      scrollHeight: { get: () => height },
      clientHeight: { value: 300 },
    });
    await say('Hello');
    expect(scroll.scrollTop).toBe(1000);
    scroll.scrollTop = 100;
    scroll.dispatchEvent(new Event('scroll'));
    height = 1200;
    server.answers[0].raw(chunk('First part'));
    await tick();
    expect(scroll.scrollTop).toBe(100);
    scroll.scrollTop = 900;
    scroll.dispatchEvent(new Event('scroll'));
    height = 1400;
    server.answers[0].raw(chunk(' and more'));
    await tick();
    expect(scroll.scrollTop).toBe(1400);
  });

  // SPEC R30, R35–R36: touch keyboards need Enter for multiline prompts.
  it.each([false, true])('handles Enter with coarse pointer %s', async (coarse) => {
    const matchMedia = vi.fn((query: string) => ({ matches: query === '(pointer: coarse)' && coarse }));
    vi.stubGlobal('matchMedia', matchMedia);
    try {
      const server = chatRole();
      await open('/playground');
      const box = document.querySelector<HTMLTextAreaElement>('#playground-message')!;
      box.value = 'Hello';
      box.dispatchEvent(new Event('input'));
      flushSync();
      const shift = new KeyboardEvent('keydown', { key: 'Enter', shiftKey: true, bubbles: true, cancelable: true });
      box.dispatchEvent(shift);
      expect(shift.defaultPrevented).toBe(false);
      const enter = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
      box.dispatchEvent(enter);
      await tick();
      expect(enter.defaultPrevented).toBe(!coarse);
      expect(server.answers).toHaveLength(coarse ? 0 : 1);
      if (coarse) {
        button('Send').click();
        await tick();
        expect(server.answers).toHaveLength(1);
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });

  // SPEC R30, R35–R36: Cmd+Enter (Ctrl+Enter off a Mac) sends from any device,
  // a touch device with a hardware keyboard included.
  it.each(['metaKey', 'ctrlKey'] as const)('sends on %s+Enter even with a coarse pointer', async (modifier) => {
    vi.stubGlobal('matchMedia', vi.fn((query: string) => ({ matches: query === '(pointer: coarse)' })));
    try {
      const server = chatRole();
      await open('/playground');
      const box = document.querySelector<HTMLTextAreaElement>('#playground-message')!;
      box.value = 'Hello';
      box.dispatchEvent(new Event('input'));
      flushSync();
      const send = new KeyboardEvent('keydown', { key: 'Enter', [modifier]: true, bubbles: true, cancelable: true });
      box.dispatchEvent(send);
      await tick();
      expect(send.defaultPrevented).toBe(true);
      expect(server.answers).toHaveLength(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  // SPEC R15, R29–R30: in-band router refusals retain their own envelope.
  it('preserves the code, message, and retryability of an in-band refusal', async () => {
    const server = chatRole();
    const result = streamChat('chat', [], { onContent: () => {} });
    const refused = expect(result).rejects.toMatchObject({
      code: 'deployment_stopped',
      message: 'model chat is stopped',
      retryable: true,
      envelope: 'router',
    });
    await tick();
    server.answers[0].raw('data: {"code":"deployment_stopped","message":"model chat is stopped","retryable":true}\n\n');
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await refused;
  });

  it('reads an SSE deadline error as an inference refusal, not a management change', async () => {
    const server = chatRole();
    const result = streamChat('chat', [], { onContent: () => {} });
    const refused = expect(result).rejects.toMatchObject({
      code: 'deadline_exceeded',
      retryable: false,
      envelope: 'router',
    });
    await tick();
    server.answers[0].raw('data: {"error":{"code":"deadline_exceeded","message":"completion unverified","retryable":false}}\n\n');
    server.answers[0].end();
    await refused;
  });

  it('shows inference deadline guidance for an SSE error without saving an answer', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw('data: {"error":{"code":"deadline_exceeded","message":"completion unverified","retryable":false}}\n\n');
    server.answers[0].end();
    await tick();
    expect(document.body.textContent).toContain('may still be working');
    expect(document.body.textContent).not.toContain('The change may already have happened');
    expect(loadConversation(DEPLOYMENT_ID)).toEqual([{ role: 'user', content: 'Hello' }]);
    expect(messages()).toEqual(['Hello']);
  });

  // SPEC R15, R29, R32: a refused stream is not a completed assistant message.
  it('shows an in-band refusal without saving its partial answer', async () => {
    const server = chatRole();
    await open('/playground');
    await say('Hello');
    server.answers[0].raw(chunk('Partial'));
    server.answers[0].raw('data: {"code":"deployment_stopped","message":"model chat is stopped","retryable":false}\n\n');
    server.answers[0].raw('data: [DONE]\n\n');
    server.answers[0].end();
    await tick();

    expect(document.body.textContent).toContain('The model is stopped.');
    expect(button('Start')).toBeDefined();
    expect(loadConversation(DEPLOYMENT_ID)).toEqual([{ role: 'user', content: 'Hello' }]);
    expect(messages()).toEqual(['Hello']);
  });

  // SPEC R15, R30: a failed response body is rendered, not rethrown by the UI.
  it('handles a transport failure while reading the chat stream', async () => {
    role({
      snapshots: [snapshotWith([deployment()])],
      route: (call) => call.url === CHAT
        ? new Response(new ReadableStream({ start(controller) { controller.error(new TypeError('connection lost')); } }))
        : undefined,
    });
    await open('/playground');
    await say('Hello');
    expect(document.querySelector('[role="alert"]')?.textContent).toContain('connection to the model was interrupted');
    expect(button('Send').disabled).toBe(false);
    expect(loadConversation(DEPLOYMENT_ID)).toEqual([{ role: 'user', content: 'Hello' }]);
  });
});

describe('playground transport lifecycle', () => {
  // SPEC R15, R30–R31: fetch failures reach the refusal UI in both modes.
  it.each(['chat', 'decisions'] as const)('handles a %s request transport failure', async (api) => {
    const endpoint = api === 'chat' ? CHAT : '/management/v1/playground/systemone';
    role({
      snapshots: [snapshotWith([deployment(api === 'decisions' ? { api } : {})])],
      route: (call) => call.url === endpoint ? Promise.reject(new TypeError('fetch failed')) : undefined,
    });
    await open('/playground');
    if (api === 'chat') {
      await say('Hello');
    } else {
      button('Ask').click();
      await tick();
    }

    expect(document.querySelector('[role="alert"]')?.textContent).toContain('connection to the model was interrupted');
    expect(button(api === 'chat' ? 'Send' : 'Ask').disabled).toBe(false);
  });

  // SPEC R31: changing pages destroys Decision and cancels its pending request.
  it('aborts an outstanding decision request when leaving the playground', async () => {
    const endpoint = '/management/v1/playground/systemone';
    const server = role({
      snapshots: [snapshotWith([deployment({ api: 'decisions' })])],
      route: (call) => call.url === endpoint ? new StreamMock(call.signal).response : undefined,
    });
    await open('/playground');
    button('Ask').click();
    await tick();
    const request = server.calls.find((call) => call.url === endpoint)!;
    expect(request.signal?.aborted).toBe(false);

    navigate('/models');
    await tick();
    expect(request.signal?.aborted).toBe(true);
    expect(document.querySelector('[role="alert"]')).toBeNull();
  });
});

describe('playground video', () => {
  const VIDEOS = '/management/v1/playground/videos';

  it('submits a video job, polls to completion, renders playback, and deletes the artifact', async () => {
    const createObjectURL = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:video-test-1');
    const revokeObjectURL = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
    let polls = 0;
    const server = role({
      snapshots: [
        snapshotWith([
          deployment({
            name: 'avatar-mini',
            api: 'videos',
            video_inputs: ['text', 'image', 'audio'],
          }),
        ]),
      ],
      route: (call) => {
        if (call.url === VIDEOS && call.method === 'POST') {
          return json(
            {
              id: 'vid_01TEST',
              model: 'avatar-mini',
              status: 'queued',
              progress: 0,
              created_at: 1793150000,
            },
            202,
          );
        }
        if (call.url === `${VIDEOS}/vid_01TEST` && call.method === 'GET') {
          polls += 1;
          if (polls === 1) {
            return json({
              id: 'vid_01TEST',
              model: 'avatar-mini',
              status: 'in_progress',
              progress: 50,
              created_at: 1793150000,
            });
          }
          return json({
            id: 'vid_01TEST',
            model: 'avatar-mini',
            status: 'completed',
            progress: 100,
            created_at: 1793150000,
            completed_at: 1793150005,
          });
        }
        if (call.url === `${VIDEOS}/vid_01TEST/content` && call.method === 'GET') {
          return new Response(new Uint8Array([0, 0, 0, 24, 102, 116, 121, 112]), {
            status: 200,
            headers: { 'content-type': 'video/mp4' },
          });
        }
        if (call.url === `${VIDEOS}/vid_01TEST` && call.method === 'DELETE') {
          return json({ id: 'vid_01TEST', deleted: true });
        }
        return undefined;
      },
    });

    await open('/playground');
    expect(document.body.textContent).toContain('Accepts: text, image, audio');
    expect(document.querySelector('input[type="file"][accept="image/*"]')).not.toBeNull();
    expect(document.querySelector('input[type="file"][accept="audio/*"]')).not.toBeNull();
    expect(document.querySelector('input[type="file"][accept="video/*"]')).toBeNull();

    const promptBox = document.querySelector<HTMLTextAreaElement>('#video-prompt')!;
    promptBox.value = 'A presenter greeting the camera';
    promptBox.dispatchEvent(new Event('input'));
    flushSync();

    button('Generate').click();
    await tick();
    const createCall = server.calls.find((c) => c.url === VIDEOS && c.method === 'POST')!;
    expect(JSON.parse(createCall.body!)).toEqual({
      model: 'avatar-mini',
      prompt: 'A presenter greeting the camera',
    });
    expect(document.body.textContent).toContain('Queued');

    await tick(2000);
    expect(document.body.textContent).toContain('Generating');
    expect(document.body.textContent).toContain('50%');

    await tick(2000);
    expect(document.body.textContent).toContain('Completed');
    const player = document.querySelector<HTMLVideoElement>('video.video-player');
    expect(player?.getAttribute('src')).toBe('blob:video-test-1');
    expect(createObjectURL).toHaveBeenCalledTimes(1);

    button('Delete video').click();
    await tick();
    expect(server.calls.some((c) => c.url === `${VIDEOS}/vid_01TEST` && c.method === 'DELETE')).toBe(true);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:video-test-1');
    expect(document.querySelector('video.video-player')).toBeNull();

    createObjectURL.mockRestore();
    revokeObjectURL.mockRestore();
  });

  it('sends multipart FormData when image or audio inputs are attached', async () => {
    const server = role({
      snapshots: [
        snapshotWith([
          deployment({
            name: 'avatar-mini',
            api: 'videos',
            video_inputs: ['text', 'image', 'audio'],
          }),
        ]),
      ],
      route: (call) => {
        if (call.url === VIDEOS && call.method === 'POST') {
          return json(
            {
              id: 'vid_02MEDIA',
              model: 'avatar-mini',
              status: 'queued',
              progress: 0,
              created_at: 1793150000,
            },
            202,
          );
        }
        if (call.url === `${VIDEOS}/vid_02MEDIA` && call.method === 'DELETE') {
          return json({ id: 'vid_02MEDIA', status: 'cancelled' });
        }
        return undefined;
      },
    });

    await open('/playground');
    const imageInput = document.querySelector<HTMLInputElement>('input[type="file"][accept="image/*"]')!;
    const imageFile = new File(['fake-png'], 'portrait.png', { type: 'image/png' });
    Object.defineProperty(imageInput, 'files', { value: [imageFile], configurable: true });
    imageInput.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();

    button('Generate').click();
    await tick();

    const createCall = server.calls.find((c) => c.url === VIDEOS && c.method === 'POST')!;
    expect(createCall.formData).toBeInstanceOf(FormData);
    expect(createCall.headers.get('content-type')).toBeNull();
    expect(createCall.formData?.get('model')).toBe('avatar-mini');
    expect((createCall.formData?.get('image') as File | null)?.name).toBe('portrait.png');

    button('Cancel').click();
    await tick();
    expect(document.body.textContent).toContain('Cancelled');
  });

  it('offers Start after a deployment_stopped video refusal', async () => {
    role({
      snapshots: [
        snapshotWith([
          deployment({
            name: 'avatar-mini',
            api: 'videos',
            video_inputs: ['text'],
          }),
        ]),
      ],
      route: (call) =>
        call.url === VIDEOS
          ? json({ code: 'deployment_stopped', message: 'model avatar-mini is stopped', retryable: false }, 409)
          : undefined,
    });

    await open('/playground');
    button('Generate').click();
    await tick();
    expect(document.body.textContent).toContain('The model is stopped.');
    expect(button('Start')).toBeDefined();
  });

  it('parses numeric duration, enforces required inputs, tracks cancelling, and retries transient poll errors', async () => {
    let pollStep = 0;
    const server = role({
      snapshots: [
        snapshotWith([
          deployment({
            name: 'avatar-mini',
            api: 'videos',
            video_inputs: ['text', 'image', 'audio'],
            video_required_inputs: ['image', 'audio'],
          }),
        ]),
      ],
      route: (call) => {
        if (call.url === VIDEOS && call.method === 'POST') {
          return json(
            {
              id: 'vid_03RETRY',
              model: 'avatar-mini',
              status: 'in_progress',
              progress: null,
              created_at: 1793150000,
            },
            202,
          );
        }
        if (call.url === `${VIDEOS}/vid_03RETRY` && call.method === 'GET') {
          pollStep += 1;
          if (pollStep === 1) {
            return Promise.reject(new TypeError('temporary drop'));
          }
          if (pollStep === 2) {
            return json({
              id: 'vid_03RETRY',
              model: 'avatar-mini',
              status: 'in_progress',
              progress: 40,
              created_at: 1793150000,
            });
          }
          return json({
            id: 'vid_03RETRY',
            model: 'avatar-mini',
            status: 'cancelled',
            progress: 40,
            created_at: 1793150000,
          });
        }
        if (call.url === `${VIDEOS}/vid_03RETRY` && call.method === 'DELETE') {
          return json({ id: 'vid_03RETRY', status: 'cancelling' });
        }
        return undefined;
      },
    });

    await open('/playground');
    // Required inputs block submit before hitting server.
    button('Generate').click();
    await tick();
    expect(document.body.textContent).toContain('requires image and audio');
    expect(server.calls.some((c) => c.url === VIDEOS)).toBe(false);

    // Attach required image + audio and enter a numeric duration.
    const imageInput = document.querySelector<HTMLInputElement>('input[type="file"][accept="image/*"]')!;
    const audioInput = document.querySelector<HTMLInputElement>('input[type="file"][accept="audio/*"]')!;
    const durInput = document.querySelector<HTMLInputElement>('input[type="number"]')!;
    Object.defineProperty(imageInput, 'files', {
      value: [new File(['png'], 'face.png', { type: 'image/png' })],
      configurable: true,
    });
    imageInput.dispatchEvent(new Event('change', { bubbles: true }));
    Object.defineProperty(audioInput, 'files', {
      value: [new File(['wav'], 'voice.wav', { type: 'audio/wav' })],
      configurable: true,
    });
    audioInput.dispatchEvent(new Event('change', { bubbles: true }));
    durInput.value = '4';
    durInput.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();

    button('Generate').click();
    await tick();
    const createCall = server.calls.find((c) => c.url === VIDEOS && c.method === 'POST')!;
    expect(createCall.formData?.get('seconds')).toBe('4');

    // First poll fails transiently; retries with backoff and recovers.
    await tick(2000);
    expect(document.body.textContent).toContain('retry 1/4');
    await tick(2000);
    expect(document.body.textContent).toContain('40%');

    // Cancel returns `cancelling`, keeps polling until `cancelled`.
    button('Cancel').click();
    await tick();
    expect(document.body.textContent).toContain('Cancelling');
    await tick(2000);
    expect(document.body.textContent).toContain('Cancelled');
  });

  it('maps video failure codes to safe public messages, shows single recent job on reload, and ignores stale loads', async () => {
    const createObj = vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:fresh');
    const revokeObj = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
    try {
      window.sessionStorage.setItem(
        'keystone.playground.videoJobs.v1.01VID2',
        JSON.stringify([
          {
            id: 'vid_done_1',
            model: 'vidu-avatar',
            status: 'completed',
            progress: 100,
            created_at: 1_700_000_000,
          },
          {
            id: 'vid_fail_1',
            model: 'vidu-avatar',
            status: 'failed',
            progress: 10,
            created_at: 1_699_999_900,
            error: { code: 'lease_refused', message: 'could not open request lease: secret' },
          },
        ]),
      );

      const pendingContent: { resolve: ((res: Response) => void) | null } = { resolve: null };
      role({
        snapshots: [
          snapshotWith([
            deployment({
              id: '01VID2',
              name: 'vidu-avatar',
              api: 'videos',
              video_inputs: ['text', 'image', 'audio'],
            }),
          ]),
        ],
        route: (call) => {
          if (call.url === `${VIDEOS}/vid_done_1/content`) {
            return new Promise<Response>((resolve) => {
              pendingContent.resolve = resolve;
            });
          }
          return undefined;
        },
      });

      await open('/playground');
      expect(document.querySelector('.recent-jobs')).not.toBeNull();

      // Switch to the failed job while vid_done_1's content download is still in flight.
      const openButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('.recent-jobs button')).filter(
        (b) => b.textContent?.trim() === 'Open',
      );
      openButtons[1].click();
      await tick();

      // Now let the superseded content response resolve: it must NOT attach a video player to vid_fail_1.
      pendingContent.resolve?.(
        new Response(new Uint8Array([0, 1, 2]), { status: 200, headers: { 'Content-Type': 'video/mp4' } }),
      );
      await tick();
      expect(document.querySelector('video')).toBeNull();
      expect(document.body.textContent).not.toContain('lease');
      expect(document.body.textContent).toContain('busy and could not accept the request right now');
    } finally {
      createObj.mockRestore();
      revokeObj.mockRestore();
    }
  });

  it('stops microphone tracks if getUserMedia resolves after leaving the playground', async () => {
    const stopTrack = vi.fn();
    const pendingMic: { resolve: ((stream: MediaStream) => void) | null } = { resolve: null };
    const getUserMedia = vi.fn(
      () =>
        new Promise<MediaStream>((resolve) => {
          pendingMic.resolve = resolve;
        }),
    );
    const origSecure = Object.getOwnPropertyDescriptor(window, 'isSecureContext');
    const origMediaDevices = Object.getOwnPropertyDescriptor(navigator, 'mediaDevices');
    const origRecorder = globalThis.MediaRecorder;
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });
    Object.defineProperty(navigator, 'mediaDevices', { value: { getUserMedia }, configurable: true });
    (globalThis as unknown as { MediaRecorder: unknown }).MediaRecorder = {
      isTypeSupported: () => false,
    };
    try {
      role({
        snapshots: [
          snapshotWith([
            deployment({
              id: '01MIC',
              name: 'vidu-avatar',
              api: 'videos',
              video_inputs: ['text', 'audio'],
            }),
          ]),
        ],
      });
      await open('/playground');
      button('Record from microphone').click();
      flushSync();
      // Repeated click while permission is pending does not invoke getUserMedia twice.
      expect(getUserMedia).toHaveBeenCalledTimes(1);

      // Navigate away before getUserMedia resolves.
      navigate('/');
      await tick();
      pendingMic.resolve?.({ getTracks: () => [{ stop: stopTrack }] } as unknown as MediaStream);
      await tick();
      expect(stopTrack).toHaveBeenCalledTimes(1);
    } finally {
      if (origSecure) Object.defineProperty(window, 'isSecureContext', origSecure);
      if (origMediaDevices) Object.defineProperty(navigator, 'mediaDevices', origMediaDevices);
      else delete (navigator as unknown as { mediaDevices?: unknown }).mediaDevices;
      (globalThis as unknown as { MediaRecorder: unknown }).MediaRecorder = origRecorder;
    }
  });
});

describe('playground embeddings and extractions', () => {
  it('supports list, estimate, and forecast extraction fields and initializes from advertised capabilities', async () => {
    const server = role({
      snapshots: [
        snapshotWith([
          deployment({
            id: '01EXT2',
            name: 'clairic-extract',
            api: 'extractions',
            extraction_inputs: ['text'],
            extraction_field_types: ['list', 'estimate', 'forecast'],
          }),
        ]),
      ],
      route: (call) => {
        if (call.url === '/management/v1/playground/systemone' && call.method === 'POST') {
          return json({
            answers: {
              items_found: { type: 'list', value: ['a', 'b'] },
              cost_est: { type: 'estimate', guess: 42 },
              ship_date: { type: 'forecast', guess: '2026-06-01' },
            },
          });
        }
        return undefined;
      },
    });

    await open('/playground');
    // First field initializes to the first advertised type (`list`) and exposes Item type.
    const firstSelect = document.querySelector<HTMLSelectElement>('.extraction-fields select')!;
    expect(firstSelect.value).toBe('list');
    const nameInputs = () => Array.from(document.querySelectorAll<HTMLInputElement>('.extraction-fields input[placeholder="e.g. invoice_total"]'));
    nameInputs()[0].value = 'items_found';
    nameInputs()[0].dispatchEvent(new Event('input'));

    button('Add field').click();
    button('Add field').click();
    flushSync();

    const rows = Array.from(document.querySelectorAll('.extraction-fields .video-row'));
    const typeSelect = (row: Element) => row.querySelectorAll<HTMLSelectElement>('select')[0];
    nameInputs()[1].value = 'cost_est';
    nameInputs()[1].dispatchEvent(new Event('input'));
    typeSelect(rows[1]).value = 'estimate';
    typeSelect(rows[1]).dispatchEvent(new Event('change', { bubbles: true }));

    nameInputs()[2].value = 'ship_date';
    nameInputs()[2].dispatchEvent(new Event('input', { bubbles: true }));
    typeSelect(rows[2]).value = 'forecast';
    typeSelect(rows[2]).dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();

    const state = document.querySelector<HTMLTextAreaElement>('#extraction-state')!;
    state.value = 'Estimate cost and ship date.';
    state.dispatchEvent(new Event('input'));
    flushSync();

    button('Extract').click();
    await tick();

    const req = server.calls.find((c) => c.url === '/management/v1/playground/systemone')!;
    expect(JSON.parse(req.body!).fields).toEqual({
      items_found: { type: 'list', items: 'text' },
      cost_est: { type: 'estimate', min: 0, max: 100 },
      ship_date: { type: 'forecast', min: 0, max: 100 },
    });
  });

  it('routes embeddings deployments to the Embeddings workspace and computes cosine similarity', async () => {
    const server = role({
      snapshots: [
        snapshotWith([
          deployment({ id: '01EMBED', name: 'bge-m3', api: 'embeddings' }),
        ]),
      ],
      route: (call) => {
        if (call.url === '/management/v1/playground/embeddings' && call.method === 'POST') {
          return json({
            object: 'list',
            model: 'bge-m3',
            data: [
              { object: 'embedding', index: 0, embedding: [1, 0] },
              { object: 'embedding', index: 1, embedding: [0, 1] },
            ],
            usage: { prompt_tokens: 6, total_tokens: 6 },
          });
        }
        return undefined;
      },
    });

    await open('/playground');
    const first = document.querySelector<HTMLTextAreaElement>('#embed-input-0')!;
    const second = document.querySelector<HTMLTextAreaElement>('#embed-input-1')!;
    first.value = 'alpha';
    first.dispatchEvent(new Event('input'));
    second.value = 'beta';
    second.dispatchEvent(new Event('input'));
    flushSync();

    button('Embed').click();
    await tick();
    const req = server.calls.find((c) => c.url === '/management/v1/playground/embeddings')!;
    expect(JSON.parse(req.body!)).toEqual({ model: 'bge-m3', input: ['alpha', 'beta'] });
    expect(document.body.textContent).toContain('2 vectors');
    expect(document.body.textContent).toContain('2 dimensions');
    expect(document.body.textContent).toContain('Cosine similarity');
    expect(document.body.textContent).toContain('0.0000');
  });

  it('routes extraction deployments to the Extraction workspace and displays structured fields', async () => {
    const server = role({
      snapshots: [
        snapshotWith([
          deployment({
            id: '01EXTRACT',
            name: 'clairic-extract',
            api: 'extractions',
            extraction_inputs: ['text', 'image', 'pdf'],
            extraction_field_types: ['text', 'number'],
          }),
        ]),
      ],
      route: (call) => {
        if (call.url === '/management/v1/playground/systemone' && call.method === 'POST') {
          return json({
            answers: {
              summary: { type: 'text', value: 'Invoice paid' },
            },
          });
        }
        return undefined;
      },
    });

    await open('/playground');
    const state = document.querySelector<HTMLTextAreaElement>('#extraction-state')!;
    state.value = 'Invoice #42 was paid in full.';
    state.dispatchEvent(new Event('input'));
    flushSync();

    button('Extract').click();
    await tick();
    const req = server.calls.find((c) => c.url === '/management/v1/playground/systemone')!;
    expect(JSON.parse(req.body!)).toMatchObject({
      model: 'clairic-extract',
      state: 'Invoice #42 was paid in full.',
      fields: { summary: { type: 'text' } },
    });
    expect(document.body.textContent).toContain('Invoice paid');
  });

  it('groups models by task when multiple API categories are deployed', async () => {
    role({
      snapshots: [
        snapshotWith([
          deployment({ id: '01CHAT', name: 'qwen-chat' }),
          deployment({ id: '01VID', name: 'vidu-avatar', api: 'videos', video_inputs: ['text', 'image', 'audio'] }),
          deployment({ id: '01EMB', name: 'bge-m3', api: 'embeddings' }),
        ]),
      ],
    });

    await open('/playground');
    const labels = Array.from(document.querySelectorAll('optgroup')).map((g) => g.label);
    expect(labels).toEqual(['Chat', 'Create', 'Analyze']);
  });
});
