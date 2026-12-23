<script lang="ts">
  import { onDestroy, onMount, type Snippet } from 'svelte';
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
    type VideoJobError,
    type VideoJobStatus,
  } from '../../lib/playground';
  import { snapshot } from '../../lib/state';
  import type { DeploymentSnapshot, VideoInputKind } from '../../lib/types';
  import { describeRefusal, stateWord } from '../../lib/vocabulary';
  import StartModel from './StartModel.svelte';
  import { autoGrow, followContent, submitOnEnter } from './interactions';
  import AttachmentBar from './shared/AttachmentBar.svelte';
  import AudioRecorder from './shared/AudioRecorder.svelte';
  import { loadVideoJobs, removeVideoJob, saveVideoJobs, upsertVideoJob } from './shared/videoJobs';

  const BASE_POLL_MS = 2000;
  const MAX_POLL_RETRIES = 4;

  const STATUS_LABELS: Record<VideoJobStatus, string> = {
    queued: 'Queued',
    in_progress: 'Generating',
    cancelling: 'Cancelling',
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
  const requiredInputs = $derived<VideoInputKind[]>(live.video_required_inputs ?? []);
  const acceptsText = $derived(inputs.includes('text'));
  const acceptsImage = $derived(inputs.includes('image'));
  const acceptsAudio = $derived(inputs.includes('audio'));
  const acceptsVideo = $derived(inputs.includes('video'));

  let prompt = $state('');
  let seconds = $state<string | number | null>('');
  let size = $state('');
  let imageFiles = $state<File[]>([]);
  let audioFiles = $state<File[]>([]);
  let videoFiles = $state<File[]>([]);

  let submitting = $state(false);
  let busyAction = $state(false);
  let recentJobs = $state<VideoJob[]>([]);
  let job = $state<VideoJob | null>(null);
  let videoUrl = $state<string | null>(null);
  let error = $state<ApiError | null>(null);
  let validationNote = $state<string | null>(null);
  let pollWarning = $state<string | null>(null);
  let offerStart = $state(false);
  let elapsedSeconds = $state(0);

  const VIDEO_ERROR_MESSAGES: Record<string, string> = {
    activation_failed: 'The video model could not be started.',
    lease_refused: 'The video model is busy and could not accept the request right now.',
    capacity_blocked: 'The video model is busy and could not accept the request right now.',
    engine_unavailable: 'The video model is not reachable right now.',
    video_job_timeout: 'Video generation exceeded the job timeout.',
    controller_restarted: 'Video generation was interrupted by a restart.',
    artifact_too_large: 'The generated video exceeded the configured server size limit.',
    engine_error: 'The video model failed to generate this video.',
    internal: 'Keystone hit an internal error while processing this video job.',
  };

  function videoFailureText(err?: VideoJobError | null): string {
    const code = err?.code?.trim();
    if (code) {
      if (Object.hasOwn(VIDEO_ERROR_MESSAGES, code)) {
        return VIDEO_ERROR_MESSAGES[code];
      }
      const mapped = describeRefusal({ code, message: '', envelope: 'router' });
      if (mapped.reason) {
        return mapped.reason;
      }
    }
    return 'Video generation failed.';
  }

  let destroyed = false;
  let viewController = new AbortController();
  let activeViewToken = 0;
  let activePollSeq = 0;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let elapsedTimer: ReturnType<typeof setInterval> | null = null;
  let startedAt = 0;
  let pollFailures = 0;

  function beginView(): { token: number; signal: AbortSignal } {
    activeViewToken += 1;
    clearTimers();
    viewController.abort();
    viewController = new AbortController();
    return { token: activeViewToken, signal: viewController.signal };
  }

  function isCurrentView(token: number, id: string, signal: AbortSignal): boolean {
    return !destroyed && !signal.aborted && token === activeViewToken && (job === null || job.id === id);
  }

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

  function recordJob(next: VideoJob): void {
    job = next;
    recentJobs = upsertVideoJob(recentJobs, next);
    saveVideoJobs(deployment.id, recentJobs);
  }

  function dropJob(id: string): void {
    recentJobs = removeVideoJob(recentJobs, id);
    saveVideoJobs(deployment.id, recentJobs);
    if (job?.id === id) {
      job = null;
    }
  }

  onMount(() => {
    recentJobs = loadVideoJobs(deployment.id);
    const activeSaved = recentJobs.find((item) => !isVideoTerminal(item.status));
    if (activeSaved) {
      void openRecent(activeSaved);
    } else if (recentJobs.length > 0 && recentJobs[0].status === 'completed') {
      void openRecent(recentJobs[0]);
    }
  });

  onDestroy(() => {
    destroyed = true;
    viewController.abort();
    clearTimers();
    revokeVideoUrl();
  });

  const stopped = $derived(offerStart || stateWord(live.observed_state, live.suspended) === 'stopped');
  const active = $derived(submitting || (job !== null && !isVideoTerminal(job.status)));

  const missingRequired = $derived.by(() => {
    const missing: VideoInputKind[] = [];
    for (const req of requiredInputs) {
      if (req === 'text' && prompt.trim().length === 0) {
        missing.push('text');
      } else if (req === 'image' && imageFiles.length === 0) {
        missing.push('image');
      } else if (req === 'audio' && audioFiles.length === 0) {
        missing.push('audio');
      } else if (req === 'video' && videoFiles.length === 0) {
        missing.push('video');
      }
    }
    return missing;
  });

  function startElapsed(createdAtMs?: number): void {
    startedAt = createdAtMs ? performance.now() - Math.max(0, Date.now() - createdAtMs) : performance.now();
    elapsedSeconds = Math.max(0, Math.floor((performance.now() - startedAt) / 1000));
    if (elapsedTimer !== null) {
      clearInterval(elapsedTimer);
    }
    elapsedTimer = setInterval(() => {
      elapsedSeconds = Math.max(0, Math.floor((performance.now() - startedAt) / 1000));
    }, 1000);
  }

  function schedulePoll(id: string, token: number, signal: AbortSignal, delayMs = BASE_POLL_MS): void {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
    }
    pollTimer = setTimeout(() => {
      void refreshJob(id, token, signal);
    }, delayMs);
  }

  async function loadCompletedVideo(id: string, token: number, signal: AbortSignal): Promise<void> {
    try {
      const content = await fetchVideoBlob(id, signal);
      if (!isCurrentView(token, id, signal)) {
        return;
      }
      revokeVideoUrl();
      videoUrl = URL.createObjectURL(content.blob);
    } catch (caught) {
      if (!isCurrentView(token, id, signal)) {
        return;
      }
      error = playgroundError(caught);
    }
  }

  async function refreshJob(id: string, token = activeViewToken, signal = viewController.signal): Promise<void> {
    if (!isCurrentView(token, id, signal)) {
      return;
    }
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    activePollSeq += 1;
    const pollSeq = activePollSeq;
    try {
      const latest = await pollVideo(id, signal);
      if (!isCurrentView(token, id, signal) || pollSeq !== activePollSeq) {
        return;
      }
      pollFailures = 0;
      pollWarning = null;
      recordJob(latest);
      if (!isVideoTerminal(latest.status)) {
        schedulePoll(id, token, signal);
        return;
      }
      clearTimers();
      if (latest.status === 'completed') {
        await loadCompletedVideo(id, token, signal);
      }
    } catch (caught) {
      if (!isCurrentView(token, id, signal) || pollSeq !== activePollSeq) {
        return;
      }
      const err = playgroundError(caught);
      if (err.code === 'video_not_found' || err.code === 'video_expired') {
        clearTimers();
        dropJob(id);
        error = err;
        return;
      }
      pollFailures += 1;
      if (pollFailures <= MAX_POLL_RETRIES) {
        const backoff = Math.min(15000, BASE_POLL_MS * 2 ** (pollFailures - 1));
        pollWarning = `Connection interrupted while checking status (retry ${pollFailures}/${MAX_POLL_RETRIES})…`;
        schedulePoll(id, token, signal, backoff);
      } else {
        clearTimers();
        pollWarning = 'Automatic status checks paused after repeated errors. The job may still be running.';
        error = err;
      }
    }
  }

  function parseSeconds(): number | undefined {
    const raw = String(seconds ?? '').trim();
    if (raw === '') {
      return undefined;
    }
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
  }

  async function generate(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (active) {
      return;
    }
    if (missingRequired.length > 0) {
      validationNote = `This model requires ${missingRequired.join(' and ')} input before generating.`;
      return;
    }
    validationNote = null;
    submitting = true;
    error = null;
    pollWarning = null;
    pollFailures = 0;
    offerStart = false;
    const { token, signal } = beginView();
    revokeVideoUrl();
    job = null;
    startElapsed();
    try {
      const created = await submitVideo(
        {
          model: deployment.name,
          prompt: acceptsText ? prompt : undefined,
          seconds: parseSeconds(),
          size,
          image: acceptsImage ? (imageFiles[0] ?? null) : null,
          audio: acceptsAudio ? (audioFiles[0] ?? null) : null,
          video: acceptsVideo ? (videoFiles[0] ?? null) : null,
        },
        signal,
      );
      if (destroyed || signal.aborted || token !== activeViewToken) {
        return;
      }
      recordJob(created);
      if (isVideoTerminal(created.status)) {
        clearTimers();
        if (created.status === 'completed') {
          await loadCompletedVideo(created.id, token, signal);
        }
      } else {
        schedulePoll(created.id, token, signal);
      }
    } catch (caught) {
      if (destroyed || signal.aborted || token !== activeViewToken) {
        return;
      }
      clearTimers();
      error = playgroundError(caught);
      offerStart = error.code === 'deployment_stopped';
    } finally {
      if (token === activeViewToken) {
        submitting = false;
      }
    }
  }

  async function cancelOrDelete(target?: VideoJob): Promise<void> {
    const chosen = target ?? job;
    if (chosen === null || busyAction) {
      return;
    }
    const targetId = chosen.id;
    const wasActive = !isVideoTerminal(chosen.status);
    busyAction = true;
    error = null;
    const actionController = new AbortController();
    try {
      const reply = await deleteVideo(targetId, actionController.signal);
      if (destroyed) {
        return;
      }
      if (wasActive && reply.status === 'cancelling') {
        const updated: VideoJob = { ...chosen, status: 'cancelling' };
        if (job?.id === targetId) {
          const { token, signal } = beginView();
          recordJob(updated);
          schedulePoll(targetId, token, signal);
        } else {
          recentJobs = upsertVideoJob(recentJobs, updated);
          saveVideoJobs(deployment.id, recentJobs);
        }
      } else if (wasActive) {
        if (job?.id === targetId) {
          beginView();
          revokeVideoUrl();
          recordJob({ ...chosen, status: reply.status ?? 'cancelled' });
        } else {
          recentJobs = upsertVideoJob(recentJobs, { ...chosen, status: reply.status ?? 'cancelled' });
          saveVideoJobs(deployment.id, recentJobs);
        }
      } else {
        if (job?.id === targetId) {
          beginView();
          revokeVideoUrl();
        }
        dropJob(targetId);
      }
    } catch (caught) {
      if (destroyed) {
        return;
      }
      error = playgroundError(caught);
    } finally {
      busyAction = false;
    }
  }

  async function openRecent(item: VideoJob): Promise<void> {
    error = null;
    pollWarning = null;
    pollFailures = 0;
    const { token, signal } = beginView();
    revokeVideoUrl();
    job = item;
    if (!isVideoTerminal(item.status)) {
      startElapsed(item.created_at > 0 ? item.created_at * 1000 : undefined);
      await refreshJob(item.id, token, signal);
    } else if (item.status === 'completed') {
      await loadCompletedVideo(item.id, token, signal);
    }
  }

  function formatExpiry(unixSeconds?: number | null): string | null {
    if (!unixSeconds || !Number.isFinite(unixSeconds)) {
      return null;
    }
    const mins = Math.max(0, Math.round((unixSeconds * 1000 - Date.now()) / 60000));
    return mins > 0 ? `expires in ~${mins} min` : 'expiring soon';
  }
</script>

<header class="playground-header">{@render heading()}</header>
<div class="playground-scroll" use:followContent={job?.status ?? videoUrl}>
  {#if stopped}
    <StartModel deployment={live} onstarted={() => (offerStart = false)} />
  {/if}

  <form id="video-request" class="video-fields" onsubmit={generate}>
    <p class="muted">
      Accepts: {inputs.join(', ')}{#if requiredInputs.length > 0} (required: {requiredInputs.join(', ')}){/if}.
      Generated videos stay in temporary server storage until they expire or you delete them.
    </p>

    {#if acceptsText}
      <label for="video-prompt">
        <span>
          Prompt
          {#if requiredInputs.includes('text')}
            <span class="badge-required">Required</span>
          {/if}
        </span>
        <textarea
          id="video-prompt"
          bind:value={prompt}
          use:autoGrow={prompt}
          onkeydown={submitOnEnter}
          rows="3"
          placeholder="Describe the video to generate"
          disabled={active}
        ></textarea>
      </label>
    {/if}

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
      <AttachmentBar
        label="Reference image"
        accept="image/*"
        kind="image"
        files={imageFiles}
        required={requiredInputs.includes('image')}
        disabled={active}
        onchange={(next) => {
          imageFiles = next;
          validationNote = null;
        }}
      />
    {/if}

    {#if acceptsAudio}
      <AttachmentBar
        label="Audio track"
        accept="audio/*"
        kind="audio"
        files={audioFiles}
        required={requiredInputs.includes('audio')}
        disabled={active}
        onchange={(next) => {
          audioFiles = next;
          validationNote = null;
        }}
      />
      <AudioRecorder
        disabled={active}
        onrecorded={(file) => {
          audioFiles = [file];
          validationNote = null;
        }}
      />
    {/if}

    {#if acceptsVideo}
      <AttachmentBar
        label="Reference video"
        accept="video/*"
        kind="video"
        files={videoFiles}
        required={requiredInputs.includes('video')}
        disabled={active}
        onchange={(next) => {
          videoFiles = next;
          validationNote = null;
        }}
      />
    {/if}

    {#if validationNote}
      <p class="muted" role="alert">{validationNote}</p>
    {/if}

    <div class="video-actions">
      <button type="submit" class="primary" disabled={active}>
        {active ? 'Generating…' : 'Generate'}
      </button>
    </div>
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
            {#if typeof job.progress === 'number'}
              · {Math.round(job.progress)}%
            {/if}
            · {elapsedSeconds} s
          {:else if job.status === 'completed'}
            · {elapsedSeconds} s
            {#if formatExpiry(job.expires_at)}
              · {formatExpiry(job.expires_at)}
            {/if}
          {/if}
        </p>

        {#if pollWarning}
          <p class="muted">{pollWarning}</p>
        {/if}

        {#if job.status === 'failed'}
          <p class="muted">{videoFailureText(job.error)}</p>
        {/if}

        {#if videoUrl}
          <!-- svelte-ignore a11y_media_has_caption -->
          <video class="video-player" controls playsinline src={videoUrl}></video>
        {/if}

        <div class="video-actions">
          {#if !isVideoTerminal(job.status)}
            <button type="button" onclick={() => void refreshJob(job!.id)} disabled={busyAction}>
              Refresh status
            </button>
            <button type="button" onclick={() => void cancelOrDelete()} disabled={busyAction || job.status === 'cancelling'}>
              {busyAction || job.status === 'cancelling' ? 'Cancelling…' : 'Cancel'}
            </button>
          {:else if job.status === 'completed'}
            {#if videoUrl}
              <a class="button" href={videoUrl} download={`${deployment.name}-${job.id}.mp4`}>Download MP4</a>
            {/if}
            <button type="button" onclick={() => void cancelOrDelete()} disabled={busyAction}>
              {busyAction ? 'Deleting…' : 'Delete video'}
            </button>
          {/if}
        </div>
      </div>
    {/if}

    {#if recentJobs.length > 0 && (job === null || recentJobs.length > 1)}
      <details class="recent-jobs">
        <summary>Recent videos in this session ({recentJobs.length})</summary>
        <ul>
          {#each recentJobs as item (item.id)}
            <li>
              <span><strong>{STATUS_LABELS[item.status]}</strong> · {item.id}</span>
              <span class="video-actions">
                <button type="button" onclick={() => void openRecent(item)}>Open</button>
                <button type="button" onclick={() => void cancelOrDelete(item)} disabled={busyAction}>
                  {isVideoTerminal(item.status) ? 'Delete' : 'Cancel'}
                </button>
              </span>
            </li>
          {/each}
        </ul>
      </details>
    {/if}
  </div>
</div>
