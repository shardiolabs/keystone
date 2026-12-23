// The management routes the playground and settings screens call, in one
// place so they can follow the server.

// ADR 0040 §6: browser sessions.
export const SESSIONS = {
  list: '/management/v1/ui/sessions',
  revoke: (id: string) => `/management/v1/ui/sessions/${encodeURIComponent(id)}/revoke`,
  revokeAll: '/management/v1/ui/sessions/revoke-all',
  signOut: '/management/v1/ui/sign-out',
} as const;

// ADR 0040 §12: the playground forwards into the role's router, with the
// router's bodies and answers.
export const PLAYGROUND = {
  chat: '/management/v1/playground/chat/completions',
  decisions: '/management/v1/playground/systemone',
  embeddings: '/management/v1/playground/embeddings',
  videos: '/management/v1/playground/videos',
  video: (id: string) => `/management/v1/playground/videos/${encodeURIComponent(id)}`,
  videoContent: (id: string) => `/management/v1/playground/videos/${encodeURIComponent(id)}/content`,
} as const;

// ADR 0040 §13: files the build writes beside the bundle.
export const BUILD_ASSETS = {
  commit: '/ui/BUILD_COMMIT',
  licenses: '/ui/licenses.txt',
} as const;

// ADR 0047: held starts and explicit Resume.
export const HOLD = {
  status: '/management/v1/hold',
  resume: '/management/v1/resume',
} as const;

// ADR 0045: owner-added registries and distributable model bundles.
export const REGISTRIES = {
  list: '/management/v1/registries',
  add: '/management/v1/registries',
  refresh: (name: string) => `/management/v1/registries/${encodeURIComponent(name)}/refresh`,
  remove: (name: string) => `/management/v1/registries/${encodeURIComponent(name)}`,
} as const;

export const BUNDLES = {
  list: (registry?: string) =>
    registry ? `/management/v1/bundles?registry=${encodeURIComponent(registry)}` : '/management/v1/bundles',
  import: '/management/v1/bundles',
  show: (id: string, registry?: string) =>
    registry
      ? `/management/v1/bundles/${encodeURIComponent(id)}?registry=${encodeURIComponent(registry)}`
      : `/management/v1/bundles/${encodeURIComponent(id)}`,
  remove: (id: string) => `/management/v1/bundles/${encodeURIComponent(id)}`,
  plan: (id: string) => `/management/v1/bundles/${encodeURIComponent(id)}/plan`,
  installPreview: (id: string) => `/management/v1/bundles/${encodeURIComponent(id)}/install/preview`,
  installStart: (id: string) => `/management/v1/bundles/${encodeURIComponent(id)}/install`,
  deploy: (id: string) => `/management/v1/bundles/${encodeURIComponent(id)}/deploy`,
  operation: (id: string, host: string) =>
    `/management/v1/operations/${encodeURIComponent(id)}?host=${encodeURIComponent(host)}`,
  operationCancel: (id: string, host: string) =>
    `/management/v1/operations/${encodeURIComponent(id)}/cancel?host=${encodeURIComponent(host)}`,
} as const;
