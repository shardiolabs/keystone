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

  let acquiring = $state(false);
  let recording = $state(false);
  let seconds = $state(0);
  let recordError = $state<string | null>(null);

  let destroyed = false;
  let recorder: MediaRecorder | null = null;
  let stream: MediaStream | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;
  let chunks: Blob[] = [];

  function stopTracks(target: MediaStream | null): void {
    if (target !== null) {
      for (const track of target.getTracks()) {
        track.stop();
      }
    }
  }

  function release(): void {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    stopTracks(stream);
    stream = null;
    recorder = null;
    recording = false;
    acquiring = false;
  }

  onDestroy(() => {
    destroyed = true;
    if (recorder) {
      recorder.onstop = null;
      recorder.ondataavailable = null;
      if (recorder.state !== 'inactive') {
        try {
          recorder.stop();
        } catch {
          // Ignore teardown stop errors.
        }
      }
    }
    release();
  });

  async function startRecording(): Promise<void> {
    if (!canRecord || disabled || recording || acquiring || destroyed) {
      return;
    }
    recordError = null;
    acquiring = true;
    let acquired: MediaStream | null = null;
    try {
      acquired = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (destroyed) {
        stopTracks(acquired);
        return;
      }
      stream = acquired;
      acquiring = false;
      const mimeType = MediaRecorder.isTypeSupported('audio/webm;codecs=opus')
        ? 'audio/webm;codecs=opus'
        : MediaRecorder.isTypeSupported('audio/ogg;codecs=opus')
          ? 'audio/ogg;codecs=opus'
          : '';
      const activeRecorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
      recorder = activeRecorder;
      chunks = [];
      activeRecorder.ondataavailable = (event) => {
        if (!destroyed && event.data.size > 0) {
          chunks.push(event.data);
        }
      };
      activeRecorder.onstop = () => {
        const type = activeRecorder.mimeType || 'audio/webm';
        const ext = type.includes('ogg') ? 'ogg' : 'webm';
        const blob = new Blob(chunks, { type });
        release();
        if (!destroyed && blob.size > 0) {
          onrecorded(new File([blob], `recording-${Date.now()}.${ext}`, { type }));
        }
      };
      activeRecorder.start();
      recording = true;
      seconds = 0;
      timer = setInterval(() => {
        seconds += 1;
      }, 1000);
    } catch {
      stopTracks(acquired);
      release();
      if (!destroyed) {
        recordError = 'Microphone permission was refused or no microphone is available. Upload an audio file instead.';
      }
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
      <button type="button" onclick={startRecording} disabled={disabled || acquiring}>
        {acquiring ? 'Requesting microphone…' : 'Record from microphone'}
      </button>
    {/if}
  {:else}
    <span class="muted">Microphone recording requires HTTPS or localhost; upload an audio file above instead.</span>
  {/if}
  {#if recordError}
    <p class="muted" role="alert">{recordError}</p>
  {/if}
</div>
