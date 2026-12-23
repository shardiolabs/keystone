import { createParser } from 'eventsource-parser';
import { ApiError, parseError, request, send, sendForm } from './api';
import { PLAYGROUND } from './endpoints';
import type { ChatMessage, Timings } from './history';

// ADR 0040 §12: the playground sends the router's own bodies through the
// management forward and reads its answers: OpenAI chat chunks for a chat
// model (docs/guide/requests.md "Streaming"), and the System One answer for
// a decision model (ADR 0030 §2).

export interface StreamHandlers {
  // Each piece of answer content as it arrives.
  onContent(text: string): void;
  // Each piece of thinking/reasoning content as it arrives.
  onReasoning?(text: string): void;
  signal?: AbortSignal;
}

export interface ChatResult {
  content: string;
  reasoning?: string;
  timings: Timings | null;
}

const THINK_OPEN = '<think>';
const THINK_CLOSE = '</think>';

function trailingPrefixLength(text: string, marker: string): number {
  const max = Math.min(text.length, marker.length - 1);
  for (let len = max; len > 0; len -= 1) {
    if (text.endsWith(marker.slice(0, len))) {
      return len;
    }
  }
  return 0;
}

// Separates a leading `<think>...</think>` block when an engine streams raw
// thinking tags in `delta.content` instead of `delta.reasoning_content`.
function createThinkSplitter(emitContent: (text: string) => void, emitReasoning: (text: string) => void) {
  let mode: 'start' | 'in_think' | 'passthrough' = 'start';
  let buffer = '';

  function pushInThink(chunk: string): void {
    buffer += chunk;
    const closeIdx = buffer.indexOf(THINK_CLOSE);
    if (closeIdx !== -1) {
      const thought = buffer.slice(0, closeIdx);
      const rest = buffer.slice(closeIdx + THINK_CLOSE.length);
      buffer = '';
      mode = 'passthrough';
      if (thought.length > 0) {
        emitReasoning(thought);
      }
      if (rest.length > 0) {
        emitContent(rest);
      }
      return;
    }
    const hold = trailingPrefixLength(buffer, THINK_CLOSE);
    const safe = buffer.length - hold;
    if (safe > 0) {
      emitReasoning(buffer.slice(0, safe));
      buffer = buffer.slice(safe);
    }
  }

  return {
    disable(): void {
      if (mode === 'start') {
        mode = 'passthrough';
        if (buffer.length > 0) {
          const pending = buffer;
          buffer = '';
          emitContent(pending);
        }
      }
    },
    push(chunk: string): void {
      if (chunk.length === 0) {
        return;
      }
      if (mode === 'passthrough') {
        emitContent(chunk);
        return;
      }
      if (mode === 'in_think') {
        pushInThink(chunk);
        return;
      }
      buffer += chunk;
      const trimmed = buffer.trimStart();
      if (trimmed.length === 0) {
        return;
      }
      if (trimmed.startsWith(THINK_OPEN)) {
        const after = trimmed.slice(THINK_OPEN.length);
        buffer = '';
        mode = 'in_think';
        if (after.length > 0) {
          pushInThink(after);
        }
        return;
      }
      if (THINK_OPEN.startsWith(trimmed)) {
        return;
      }
      const pending = buffer;
      buffer = '';
      mode = 'passthrough';
      emitContent(pending);
    },
    flush(): void {
      if (buffer.length === 0) {
        return;
      }
      const pending = buffer;
      buffer = '';
      if (mode === 'in_think') {
        emitReasoning(pending);
      } else {
        emitContent(pending);
      }
    },
  };
}

// A reasoning model (Qwen3 thinking, for one) streams its reasoning before its
// answer in `reasoning_content` (vLLM, SGLang) or `reasoning`. The engine's
// `completion_tokens` counts both, so both are generated tokens for timing.
interface ChunkChoice {
  delta?: { content?: string | null; reasoning_content?: string | null; reasoning?: string | null };
}

interface Chunk {
  choices?: ChunkChoice[];
  usage?: { completion_tokens?: number } | null;
}

function lostAnswer(): ApiError {
  return new ApiError({
    status: 0,
    code: null,
    message: 'The answer stopped before it was complete.',
    retryable: true,
    operationId: null,
    details: {},
    envelope: 'none',
  });
}

// SPEC R15, R30–R31: transport failures belong in the playground's refusal UI.
export function playgroundError(caught: unknown): ApiError {
  return caught instanceof ApiError
    ? caught
    : new ApiError({
        status: 0,
        code: null,
        message: 'The connection to the model was interrupted. Please try again.',
        retryable: true,
        operationId: null,
        details: {},
        envelope: 'none',
      });
}

async function refusal(response: Response): Promise<ApiError> {
  let body: unknown = undefined;
  try {
    body = JSON.parse(await response.text());
  } catch {
    body = undefined;
  }
  return parseError(response.status, body);
}

// SPEC R30: time to first token is measured here, from send to the first
// chunk carrying content, so it includes any wake or start the request
// caused (AE7).
export async function streamChat(model: string, messages: ChatMessage[], handlers: StreamHandlers): Promise<ChatResult> {
  const sentAt = performance.now();
  const response = await send(PLAYGROUND.chat, {
    method: 'POST',
    body: {
      model,
      messages: messages.map(({ role, content }) => ({ role, content })),
      stream: true,
      stream_options: { include_usage: true },
    },
    headers: { Accept: 'text/event-stream' },
    signal: handlers.signal,
  });
  if (!response.ok) {
    throw await refusal(response);
  }
  if (response.body === null) {
    throw lostAnswer();
  }

  let content = '';
  let reasoning = '';
  let firstAt: number | null = null;
  let lastAt: number | null = null;
  let reportedTokens: number | null = null;
  let done = false;
  let failure: ApiError | null = null;

  const emitContent = (text: string): void => {
    content += text;
    handlers.onContent(text);
  };
  const emitReasoning = (text: string): void => {
    reasoning += text;
    handlers.onReasoning?.(text);
  };
  const splitter = createThinkSplitter(emitContent, emitReasoning);

  const parser = createParser({
    onEvent: (event) => {
      if (done || failure !== null) {
        return;
      }
      if (event.data === '[DONE]') {
        done = true;
        return;
      }
      let chunk: Chunk & { code?: unknown; error?: unknown };
      try {
        chunk = JSON.parse(event.data) as Chunk;
      } catch {
        return;
      }
      // A refusal after the stream began arrives as an error envelope.
      if (typeof chunk.code === 'string' || (typeof chunk.error === 'object' && chunk.error !== null)) {
        failure = parseError(response.status, chunk.error ?? chunk);
        return;
      }
      if (typeof chunk.usage?.completion_tokens === 'number') {
        reportedTokens = chunk.usage.completion_tokens;
      }
      const choices = chunk.choices ?? [];
      const text = choices.map((choice) => choice.delta?.content ?? '').join('');
      const reasoningText = choices
        .map((choice) => choice.delta?.reasoning_content ?? choice.delta?.reasoning ?? '')
        .join('');
      if (text.length === 0 && reasoningText.length === 0) {
        return;
      }
      // SPEC R30: time to first token and the decode rate both start at the
      // first generated token, reasoning included, so the rate divides the
      // engine's token count by the time that produced all of them.
      const now = performance.now();
      firstAt ??= now;
      lastAt = now;
      if (reasoningText.length > 0) {
        splitter.disable();
        emitReasoning(reasoningText);
      }
      if (text.length > 0) {
        splitter.push(text);
      }
    },
  });

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  for (;;) {
    const { value, done: ended } = await reader.read();
    if (ended) {
      break;
    }
    parser.feed(decoder.decode(value, { stream: true }));
  }
  if (failure !== null) {
    throw failure;
  }
  // SPEC R30, R32: EOF is not completion; never save a truncated answer.
  if (!done) {
    throw lostAnswer();
  }
  splitter.flush();
  const trimmedReasoning = reasoning.trim();
  const result: ChatResult = {
    content: content.trim(),
    timings: timings(sentAt, firstAt, lastAt, reportedTokens),
  };
  if (trimmedReasoning.length > 0) {
    result.reasoning = trimmedReasoning;
  }
  return result;
}

function timings(sentAt: number, firstAt: number | null, lastAt: number | null, tokens: number | null): Timings | null {
  if (firstAt === null || lastAt === null) {
    return null;
  }
  const generating = (lastAt - firstAt) / 1000;
  return {
    ttft_ms: firstAt - sentAt,
    // SPEC R30: SSE chunks are not tokens. Short samples amplify transport
    // batching and tokens with no visible delta (e.g. an empty think block),
    // so show a rate only with >=16 reported tokens over >=0.5 s of decode.
    tokens_per_second: tokens !== null && generating >= 0.5 && tokens >= 16 ? (tokens - 1) / generating : null,
  };
}

// docs/guide/requests.md "Decision models": one question of each type.
export type QuestionType = 'noul' | 'choice' | 'score';

export interface DecisionQuestion {
  type: QuestionType;
  instructions: string;
  // `choice`: option names; `score`: levels from low to high.
  options: string[];
}

export interface DecisionAnswer {
  type: string;
  // The pick: an option for `choice`, the expected level for `score`, the
  // probability of yes for `noul`.
  value: string;
  probabilities: { label: string; probability: number }[];
}

export interface DecisionResult {
  answers: Record<string, DecisionAnswer>;
  total_ms: number;
}

function questionBody(question: DecisionQuestion): Record<string, unknown> {
  const body: Record<string, unknown> = { type: question.type, instructions: question.instructions };
  if (question.type === 'choice') {
    body.criteria = Object.fromEntries(question.options.map((option) => [option, null]));
  } else if (question.type === 'score') {
    body.criteria = question.options;
  }
  return body;
}

// The engine's answer to one question (docs/guide/requests.md): the pick is
// under the key named by its type.
interface RawAnswer {
  type?: string;
  noul?: number;
  probabilities?: Record<string, number>;
  legend?: Record<string, string>;
  [pick: string]: unknown;
}

function answerOf(answer: RawAnswer): DecisionAnswer {
  const type = typeof answer.type === 'string' ? answer.type : 'unknown';
  const legend = answer.legend ?? {};
  const probabilities = Object.entries(answer.probabilities ?? {})
    .filter((entry): entry is [string, number] => typeof entry[1] === 'number')
    .map(([label, probability]) => ({ label: legend[label] ?? label, probability }));
  if (type === 'noul' && typeof answer.noul === 'number') {
    return {
      type,
      value: answer.noul >= 0.5 ? 'yes' : 'no',
      probabilities: [
        { label: 'yes', probability: answer.noul },
        { label: 'no', probability: 1 - answer.noul },
      ],
    };
  }
  const pick = answer[type];
  return { type, value: pick === undefined ? '' : String(pick), probabilities };
}

// SPEC R31: a typed question to `/v1/systemone`; the answer is never
// streamed.
export async function decide(model: string, state: string, question: DecisionQuestion, signal?: AbortSignal): Promise<DecisionResult> {
  const sentAt = performance.now();
  const answer = await request<{ answers?: Record<string, RawAnswer> }>(PLAYGROUND.decisions, {
    method: 'POST',
    body: { model, state, questions: { question: questionBody(question) } },
    signal,
  });
  const answers = Object.fromEntries(Object.entries(answer?.answers ?? {}).map(([id, raw]) => [id, answerOf(raw)]));
  return { answers, total_ms: performance.now() - sentAt };
}

export type VideoJobStatus = 'queued' | 'in_progress' | 'cancelling' | 'completed' | 'failed' | 'cancelled' | 'expired';

export interface VideoJobError {
  code?: string;
  message?: string;
}

export interface VideoJob {
  id: string;
  model: string;
  status: VideoJobStatus;
  progress: number | null;
  created_at: number;
  completed_at?: number | null;
  expires_at?: number | null;
  seconds?: number | null;
  size?: string | null;
  error?: VideoJobError | null;
}

export interface VideoSubmitInput {
  model: string;
  prompt?: string;
  seconds?: number;
  size?: string;
  image?: File | null;
  audio?: File | null;
  video?: File | null;
}

export interface VideoContent {
  blob: Blob;
  contentType: string;
}

export function isVideoTerminal(status: VideoJobStatus): boolean {
  return status === 'completed' || status === 'failed' || status === 'cancelled' || status === 'expired';
}

export async function submitVideo(input: VideoSubmitInput, signal?: AbortSignal): Promise<VideoJob> {
  const prompt = input.prompt?.trim();
  const size = input.size?.trim();
  const hasMedia = input.image != null || input.audio != null || input.video != null;
  if (hasMedia) {
    const form = new FormData();
    form.append('model', input.model);
    if (prompt) {
      form.append('prompt', prompt);
    }
    if (input.seconds !== undefined && Number.isFinite(input.seconds) && input.seconds > 0) {
      form.append('seconds', String(input.seconds));
    }
    if (size) {
      form.append('size', size);
    }
    if (input.image) {
      form.append('image', input.image, input.image.name);
    }
    if (input.audio) {
      form.append('audio', input.audio, input.audio.name);
    }
    if (input.video) {
      form.append('video', input.video, input.video.name);
    }
    const response = await sendForm(PLAYGROUND.videos, form, { signal });
    if (!response.ok) {
      throw await refusal(response);
    }
    return (await response.json()) as VideoJob;
  }

  const body: Record<string, unknown> = { model: input.model };
  if (prompt) {
    body.prompt = prompt;
  }
  if (input.seconds !== undefined && Number.isFinite(input.seconds) && input.seconds > 0) {
    body.seconds = input.seconds;
  }
  if (size) {
    body.size = size;
  }
  return request<VideoJob>(PLAYGROUND.videos, { method: 'POST', body, signal });
}

export async function pollVideo(id: string, signal?: AbortSignal): Promise<VideoJob> {
  return request<VideoJob>(PLAYGROUND.video(id), { method: 'GET', signal });
}

export async function deleteVideo(id: string, signal?: AbortSignal): Promise<{ id: string; deleted?: boolean; status?: VideoJobStatus }> {
  return request<{ id: string; deleted?: boolean; status?: VideoJobStatus }>(PLAYGROUND.video(id), {
    method: 'DELETE',
    signal,
  });
}

export async function fetchVideoBlob(id: string, signal?: AbortSignal): Promise<VideoContent> {
  const response = await send(PLAYGROUND.videoContent(id), {
    method: 'GET',
    headers: { Accept: 'video/mp4, application/octet-stream' },
    signal,
  });
  if (!response.ok) {
    throw await refusal(response);
  }
  return {
    blob: await response.blob(),
    contentType: response.headers.get('content-type') ?? 'video/mp4',
  };
}

export interface EmbeddingVector {
  index: number;
  embedding: number[];
}

export interface EmbeddingResult {
  vectors: EmbeddingVector[];
  dimensions: number;
  prompt_tokens: number | null;
  total_ms: number;
}

export function cosineSimilarity(a: number[], b: number[]): number | null {
  if (a.length === 0 || a.length !== b.length) {
    return null;
  }
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i += 1) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom > 0 ? dot / denom : null;
}

// Embeddings responses stream incrementally; reject incomplete JSON even on HTTP 200.
export async function embed(model: string, input: string[], signal?: AbortSignal): Promise<EmbeddingResult> {
  const sentAt = performance.now();
  const response = await send(PLAYGROUND.embeddings, {
    method: 'POST',
    body: { model, input },
    signal,
  });
  const raw = await response.text();
  let parsed: unknown = undefined;
  if (raw.length > 0) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      if (response.ok) {
        throw lostAnswer();
      }
      parsed = undefined;
    }
  }
  if (!response.ok) {
    throw parseError(response.status, parsed);
  }
  const doc = parsed as { data?: unknown; usage?: { prompt_tokens?: number } } | undefined;
  if (!doc || !Array.isArray(doc.data) || doc.data.length !== input.length) {
    throw lostAnswer();
  }
  const vectors: EmbeddingVector[] = [];
  for (const item of doc.data) {
    const row = item as { index?: unknown; embedding?: unknown };
    if (
      typeof row?.index !== 'number' ||
      !Array.isArray(row.embedding) ||
      row.embedding.length === 0 ||
      !row.embedding.every((v) => typeof v === 'number' && Number.isFinite(v))
    ) {
      throw lostAnswer();
    }
    vectors.push({ index: row.index, embedding: row.embedding as number[] });
  }
  vectors.sort((a, b) => a.index - b.index);
  return {
    vectors,
    dimensions: vectors[0]?.embedding.length ?? 0,
    prompt_tokens: typeof doc.usage?.prompt_tokens === 'number' ? doc.usage.prompt_tokens : null,
    total_ms: performance.now() - sentAt,
  };
}

export interface ExtractionFieldSpec {
  name: string;
  type: string;
  instructions?: string;
  items?: 'text' | 'number' | 'date';
  min?: string | number;
  max?: string | number;
}

export interface ExtractionInput {
  model: string;
  state?: string;
  fields: ExtractionFieldSpec[];
  images?: File[];
  pdf?: File | null;
}

export interface ExtractionResult {
  answers: Record<string, Record<string, unknown>>;
  state_text?: string;
  total_ms: number;
}

function parseRangeBound(raw: string | number | undefined): string | number | undefined {
  if (typeof raw === 'number') {
    return Number.isFinite(raw) ? raw : undefined;
  }
  const trimmed = raw?.trim() ?? '';
  if (trimmed.length === 0) {
    return undefined;
  }
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
    const parsed = Number(trimmed);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }
  return trimmed;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

async function fileToBase64(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  return bytesToBase64(new Uint8Array(buffer));
}

export async function extract(input: ExtractionInput, signal?: AbortSignal): Promise<ExtractionResult> {
  const sentAt = performance.now();
  const fields: Record<string, Record<string, unknown>> = {};
  for (const field of input.fields) {
    const key = field.name.trim();
    if (!key) {
      continue;
    }
    const spec: Record<string, unknown> = { type: field.type };
    if (field.instructions?.trim()) {
      spec.instructions = field.instructions.trim();
    }
    if (field.type === 'list') {
      spec.items = field.items ?? 'text';
    } else if (field.type === 'estimate' || field.type === 'forecast') {
      const min = parseRangeBound(field.min);
      const max = parseRangeBound(field.max);
      if (min !== undefined) {
        spec.min = min;
      }
      if (max !== undefined) {
        spec.max = max;
      }
    }
    fields[key] = spec;
  }

  const body: Record<string, unknown> = {
    model: input.model,
    fields,
  };
  if (input.pdf) {
    const name = input.pdf.name.trim() || 'document.pdf';
    body.assets = {
      [name]: {
        type: 'document',
        format: 'pdf',
        data_base64: await fileToBase64(input.pdf),
      },
    };
    body.state = name;
  } else {
    const text = input.state?.trim() ?? '';
    if (text.length > 0) {
      body.state = text;
    }
    if (input.images && input.images.length > 0) {
      const encoded: string[] = [];
      for (const file of input.images.slice(0, 4)) {
        const mime = file.type || 'image/png';
        encoded.push(`data:${mime};base64,${await fileToBase64(file)}`);
      }
      body.images = encoded;
    }
  }

  const answer = await request<{
    answers?: Record<string, Record<string, unknown>>;
    state_text?: string;
  }>(PLAYGROUND.decisions, {
    method: 'POST',
    body,
    signal,
  });
  return {
    answers: answer?.answers ?? {},
    state_text: typeof answer?.state_text === 'string' ? answer.state_text : undefined,
    total_ms: performance.now() - sentAt,
  };
}
