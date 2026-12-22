<script lang="ts">
  import { onDestroy, type Snippet } from 'svelte';
  import Refusal from '../../components/Refusal.svelte';
  import { ApiError } from '../../lib/api';
  import {
    deleteVideo,
    fetchVideoBlob,
    isVideoTerminal,
    playgroundError,
    pollVideo,
    submitVideo,
    type VideoJob,
    type VideoJobStatus,
  } from '../../lib/playground';
  import { snapshot } from '../../lib/state';
  import type { DeploymentSnapshot, VideoInputKind } from '../../lib/types';
  import { stateWord } from '../../lib/vocabulary';
  import StartModel from './StartModel.svelte';
  import { autoGrow, followContent, submitOnEnter } from './interactions';

  const POLL_MS = 2000;

  const STATUS_LABELS: Record<VideoJobStatus, string> = {
    queued: 'Queued',
    in_progress: 'Generating',
    completed: 'Completed',
    failed: 'Failed',
    cancelled: 'Cancelled',
    expired: 'Expired',
  };

  let { deployment, heading }: { deployment: DeploymentSnapshot; heading: Snippet } = $props();

  const live = $derived($snapshot?.deployments.find((d) => d.id === deployment.id) ?? deployment);
  const inputs = $derived<VideoInputKind[]>(
    live.video_inputs && live.video_inputs.length > 0 ? live.video_inputs : ['text'],
  );
  const acceptsText = $derived(inputs.includes('text'));
  const acceptsImage = $derived(inputs.includes('image'));
  const acceptsAudio = $derived(inputs.includes('audio'));
  const acceptsVideo = $derived(inputs.includes('video'));

  let prompt = $state('');
  let seconds = $state('');
  let size = $state('');
  let imageFile = $state<File | null>(null);
  let audioFile = $state<File | null>(null);
  let videoFile = $state<File | null>(null);

  let submitting = $state(false);
  let busyAction = $state(false);
  let job = $state<VideoJob | null>(null);
  let videoUrl = $state<string | null>(null);
  let error = $state<ApiError | null>(null);
  let offerStart = $state(false);
  let elapsedSeconds = $state(0);

  const controller = new AbortController();
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let elapsedTimer: ReturnType<typeof setInterval> | null = null;
  let startedAt = 0;

  function clearTimers(): void {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (elapsedTimer !== null) {
      clearInterval(elapsedTimer);
      elapsedTimer = null;
    }
  }

  function revokeVideoUrl(): void {
    if (videoUrl !== null) {
      URL.revokeObjectURL(videoUrl);
      videoUrl = null;
    }
  }

  onDestroy(() => {
    controller.abort();
    clearTimers();
    revokeVideoUrl();
  });

  const stopped = $derived(offerStart || stateWord(live.observed_state, live.suspended) === 'stopped');
  const active = $derived(submitting || (job !== null && !isVideoTerminal(job.status)));

  function pickFile(event: Event): File | null {
    const input = event.currentTarget as HTMLInputElement;
    return input.files && input.files.length > 0 ? input.files[0] : null;
  }

  function startElapsed(): void {
    startedAt = performance.now();
    elapsedSeconds = 0;
    if (elapsedTimer !== null) {
      clearInterval(elapsedTimer);
    }
    elapsedTimer = setInterval(() => {
      elapsedSeconds = Math.max(0, Math.floor((performance.now() - startedAt) / 1000));
    }, 1000);
  }

  function schedulePoll(id: string): void {
    pollTimer = setTimeout(() => {
      void refreshJob(id);
    }, POLL_MS);
  }

  async function loadCompletedVideo(id: string): Promise<void> {
    try {
      const content = await fetchVideoBlob(id, controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      revokeVideoUrl();
      videoUrl = URL.createObjectURL(content.blob);
    } catch (caught) {
      if (controller.signal.aborted) {
        return;
      }
      error = playgroundError(caught);
    }
  }

  async function refreshJob(id: string): Promise<void> {
    if (controller.signal.aborted) {
      return;
    }
    try {
      const latest = await pollVideo(id, controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      job = latest;
      if (!isVideoTerminal(latest.status)) {
        schedulePoll(id);
        return;
      }
      clearTimers();
      if (latest.status === 'completed') {
        await loadCompletedVideo(id);
      }
    } catch (caught) {
      if (controller.signal.aborted) {
        return;
      }
      clearTimers();
      error = playgroundError(caught);
    }
  }

  async function generate(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (active) {
      return;
    }
    submitting = true;
    error = null;
    offerStart = false;
    clearTimers();
    revokeVideoUrl();
    job = null;
    startElapsed();
    try {
      const parsedSeconds = seconds.trim() === '' ? undefined : Number(seconds);
      const created = await submitVideo(
        {
          model: deployment.name,
          prompt: acceptsText ? prompt : undefined,
          seconds: parsedSeconds,
          size,
          image: acceptsImage ? imageFile : null,
          audio: acceptsAudio ? audioFile : null,
          video: acceptsVideo ? videoFile : null,
        },
        controller.signal,
      );
      if (controller.signal.aborted) {
        return;
      }
      job = created;
      if (isVideoTerminal(created.status)) {
        clearTimers();
        if (created.status === 'completed') {
          await loadCompletedVideo(created.id);
        }
      } else {
        schedulePoll(created.id);
      }
    } catch (caught) {
      clearTimers();
      if (controller.signal.aborted) {
        return;
      }
      error = playgroundError(caught);
      offerStart = error.code === 'deployment_stopped';
    } finally {
      submitting = false;
    }
  }

  async function cancelOrDelete(): Promise<void> {
    if (job === null || busyAction) {
      return;
    }
    const targetId = job.id;
    const wasActive = !isVideoTerminal(job.status);
    busyAction = true;
    error = null;
    try {
      await deleteVideo(targetId, controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      clearTimers();
      revokeVideoUrl();
      if (wasActive) {
        job = { ...job, status: 'cancelled' };
      } else {
        job = null;
      }
    } catch (caught) {
      if (controller.signal.aborted) {
        return;
      }
      error = playgroundError(caught);
    } finally {
      busyAction = false;
    }
  }
</script>

<header class="playground-header">{@render heading()}</header>
<div class="playground-scroll" use:followContent={job?.status ?? videoUrl}>
  {#if stopped}
    <StartModel deployment={live} onstarted={() => (offerStart = false)} />
  {/if}

  <form id="video-request" class="video-fields" onsubmit={generate}>
    <p class="muted">
      Accepts: {inputs.join(', ')}. Generated videos stay in temporary server storage until they expire or you delete them.
    </p>

    <div class="video-row">
      <label>
        Duration (seconds, optional)
        <input type="number" min="1" step="1" bind:value={seconds} placeholder="Model default" disabled={active} />
      </label>
      <label>
        Size (optional)
        <input type="text" bind:value={size} placeholder="e.g. 720x1280" disabled={active} />
      </label>
    </div>

    {#if acceptsImage}
      <label>
        Reference image
        <input type="file" accept="image/*" disabled={active} onchange={(event) => (imageFile = pickFile(event))} />
      </label>
    {/if}

    {#if acceptsAudio}
      <label>
        Audio track
        <input type="file" accept="audio/*" disabled={active} onchange={(event) => (audioFile = pickFile(event))} />
      </label>
    {/if}

    {#if acceptsVideo}
      <label>
        Reference video
        <input type="file" accept="video/*" disabled={active} onchange={(event) => (videoFile = pickFile(event))} />
      </label>
    {/if}
  </form>

  {#if error}
    <Refusal {error} />
  {/if}

  <div class="video-results" aria-live="polite">
    {#if submitting && job === null}
      <div class="video-status">
        <p class="pending">Submitting video request to {deployment.name} · {stateWord(live.observed_state, live.suspended)} · {elapsedSeconds} s</p>
      </div>
    {/if}

    {#if job}
      <div class="video-status">
        <p>
          <strong>{STATUS_LABELS[job.status]}</strong>
          {#if !isVideoTerminal(job.status)}
            · {Math.round(job.progress)}% · {elapsedSeconds} s
          {:else if job.status === 'completed'}
            · {elapsedSeconds} s
          {/if}
        </p>

        {#if job.status === 'failed' && job.error?.message}
          <p class="muted">{job.error.message}</p>
        {/if}

        {#if videoUrl}
          <!-- svelte-ignore a11y_media_has_caption -->
          <video class="video-player" controls playsinline src={videoUrl}></video>
        {/if}

        <div class="video-actions">
          {#if !isVideoTerminal(job.status)}
            <button type="button" onclick={cancelOrDelete} disabled={busyAction}>
              {busyAction ? 'Cancelling…' : 'Cancel'}
            </button>
          {:else if job.status === 'completed'}
            {#if videoUrl}
              <a class="button" href={videoUrl} download={`${deployment.name}-${job.id}.mp4`}>Download MP4</a>
            {/if}
            <button type="button" onclick={cancelOrDelete} disabled={busyAction}>
              {busyAction ? 'Deleting…' : 'Delete video'}
            </button>
          {/if}
        </div>
      </div>
    {/if}
  </div>
</div>

<div class="playground-composer decision-composer">
  {#if acceptsText}
    <label class="visually-hidden" for="video-prompt">Prompt</label>
    <textarea
      id="video-prompt"
      form="video-request"
      bind:value={prompt}
      use:autoGrow={prompt}
      onkeydown={submitOnEnter}
      rows="1"
      placeholder="Describe the video to generate"
      disabled={active}
    ></textarea>
  {/if}
  <button form="video-request" type="submit" class="primary" disabled={active}>
    {active ? 'Generating…' : 'Generate'}
  </button>
</div>
