import type { VideoJob } from '../../../lib/playground';

// Session-scoped store of recent video job metadata (IDs, status, timestamps).
// Media bytes never enter sessionStorage; active jobs resume polling after
// model switches or reloads without ever resubmitting a request.
const STORAGE_PREFIX = 'keystone.playground.videoJobs.v1.';
const MAX_JOBS = 12;

export function loadVideoJobs(deploymentId: string): VideoJob[] {
  try {
    const raw = window.sessionStorage.getItem(`${STORAGE_PREFIX}${deploymentId}`);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (item): item is VideoJob =>
        typeof item === 'object' &&
        item !== null &&
        typeof item.id === 'string' &&
        typeof item.status === 'string',
    );
  } catch {
    return [];
  }
}

export function saveVideoJobs(deploymentId: string, jobs: VideoJob[]): void {
  try {
    const trimmed = jobs.slice(0, MAX_JOBS);
    if (trimmed.length === 0) {
      window.sessionStorage.removeItem(`${STORAGE_PREFIX}${deploymentId}`);
    } else {
      window.sessionStorage.setItem(`${STORAGE_PREFIX}${deploymentId}`, JSON.stringify(trimmed));
    }
  } catch {
    // sessionStorage unavailable or full; operate in memory only.
  }
}

export function upsertVideoJob(jobs: VideoJob[], next: VideoJob): VideoJob[] {
  const filtered = jobs.filter((item) => item.id !== next.id);
  return [next, ...filtered].slice(0, MAX_JOBS);
}

export function removeVideoJob(jobs: VideoJob[], id: string): VideoJob[] {
  return jobs.filter((item) => item.id !== id);
}
