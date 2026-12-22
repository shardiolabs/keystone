<script lang="ts">
  import { onDestroy } from 'svelte';

  let {
    disabled = false,
    onrecorded,
  }: {
    disabled?: boolean;
    onrecorded: (file: File) => void;
  } = $props();

  const canRecord = $derived(
    typeof window !== 'undefined' &&
      window.isSecureContext &&
      typeof navigator !== 'undefined' &&
      Boolean(navigator.mediaDevices?.getUserMedia) &&
      typeof MediaRecorder !== 'undefined',
  );

  let recording = $state(false);
  let seconds = $state(0);
  let recordError = $state<string | null>(null);

  let recorder: MediaRecorder | null = null;
  let stream: MediaStream | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;
  let chunks: Blob[] = [];

  function release(): void {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    if (stream !== null) {
      for (const track of stream.getTracks()) {
        track.stop();
      }
      stream = null;
    }
    recorder = null;
    recording = false;
  }

  onDestroy(() => {
    if (recorder && recorder.state !== 'inactive') {
      try {
        recorder.stop();
      } catch {
        // Ignore teardown stop errors.
      }
    }
    release();
  });

  async function startRecording(): Promise<void> {
    if (!canRecord || disabled || recording) {
      return;
    }
    recordError = null;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const mimeType = MediaRecorder.isTypeSupported('audio/webm;codecs=opus')
        ? 'audio/webm;codecs=opus'
        : MediaRecorder.isTypeSupported('audio/ogg;codecs=opus')
          ? 'audio/ogg;codecs=opus'
          : '';
      recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
      chunks = [];
      recorder.ondataavailable = (event) => {
        if (event.data.size > 0) {
          chunks.push(event.data);
        }
      };
      recorder.onstop = () => {
        const type = recorder?.mimeType || 'audio/webm';
        const ext = type.includes('ogg') ? 'ogg' : 'webm';
        const blob = new Blob(chunks, { type });
        release();
        if (blob.size > 0) {
          onrecorded(new File([blob], `recording-${Date.now()}.${ext}`, { type }));
        }
      };
      recorder.start();
      recording = true;
      seconds = 0;
      timer = setInterval(() => {
        seconds += 1;
      }, 1000);
    } catch {
      release();
      recordError = 'Microphone permission was refused or no microphone is available. Upload an audio file instead.';
    }
  }

  function stopRecording(): void {
    if (recorder && recorder.state !== 'inactive') {
      recorder.stop();
    } else {
      release();
    }
  }
</script>

<div class="recorder-row">
  {#if canRecord}
    {#if recording}
      <button type="button" onclick={stopRecording}>Stop recording ({seconds} s)</button>
    {:else}
      <button type="button" onclick={startRecording} {disabled}>Record from microphone</button>
    {/if}
  {:else}
    <span class="muted">Microphone recording requires HTTPS or localhost; upload an audio file above instead.</span>
  {/if}
  {#if recordError}
    <p class="muted" role="alert">{recordError}</p>
  {/if}
</div>
