// T80, T81, T82 / ADR 0045 (S7): shared Web UI for registries & bundles.
// Verifies unsigned & provenance display, cross-registry collision preservation,
// inert rendering of hostile markup/images (no auto-fetch, no HTML injection),
// outside_keystone deploy/install refusal, evidence limitations, and three
// strictly separate confirmation flows (install, register-and-approve, deploy).
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { button, dialog, open, role, setUp, snapshotWith, tearDown, tick } from './fixtures';
import { json, managementError } from './helpers';

const DIGEST_A = 'sha256:' + 'a'.repeat(64);
const DIGEST_B = 'sha256:' + 'b'.repeat(64);
const INSTALL_DIGEST = 'sha256:' + 'c'.repeat(64);
const DEPLOY_DIGEST = 'sha256:' + 'd'.repeat(64);

function sampleRegistries() {
  return [
    {
      name: 'official-git',
      kind: 'git',
      source: 'https://example.org/bundles.git',
      unsigned: true,
      requested_ref: 'main',
      pinned_commit: '1cfa9a7208912126459214e8b04321603b3df60c',
      observed_head: null,
      observed_dirty: null,
      bundle_count: 1,
      refreshed_at_ms: Date.now() - 120_000,
      created_at_ms: Date.now() - 120_000,
      age_ms: 120_000,
      stale: false,
      bundles: [],
    },
    {
      name: 'local-dev',
      kind: 'local',
      source: '/home/owner/my-bundles',
      unsigned: true,
      requested_ref: null,
      pinned_commit: null,
      observed_head: '9999999999999999999999999999999999999999',
      observed_dirty: true,
      bundle_count: 1,
      refreshed_at_ms: Date.now() - 90_000_000,
      created_at_ms: Date.now() - 90_000_000,
      age_ms: 90_000_000,
      stale: true,
      bundles: [],
    },
  ];
}

function sampleHost() {
  return {
    host_id: 'lab',
    name: 'lab',
    online: true,
    revoked: false,
    eligible: true,
    session: null,
    binary_version: null,
    compatibility: 'supported',
    compatibility_reason: null,
  };
}

function sampleEngine() {
  return {
    host_id: 'lab',
    host: 'lab',
    online: true,
    profile: 'vllm-035',
    engine: 'vllm',
    version: '0.35.0',
    custom: false,
    retiring: false,
    deployments: [],
  };
}

function samplePlan(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    plan_digest: 'sha256:' + '1'.repeat(64),
    deploy_digest: DEPLOY_DIGEST,
    bundle_id: 'example/small',
    bundle_digest: DIGEST_A,
    publisher_claim: 'example',
    unsigned: true,
    source: {
      kind: 'git',
      repository: 'https://example.org/bundles.git',
      commit: '1cfa9a7208912126459214e8b04321603b3df60c',
      path: 'small',
      content_digest: DIGEST_A,
    },
    host: 'lab',
    policy_revision: 'rev-1',
    variant: {
      id: 'x86-discrete',
      management: 'managed',
      hardware: {
        os: 'linux',
        arch: 'x86_64',
        gpu_count: 1,
        memory_kind: 'discrete',
        min_memory_gib: 24,
        accelerator: 'nvidia',
      },
      hardware_note: 'Hardware match is eligibility to check, not qualification.',
      outside_reason: null,
      readme: null,
    },
    engine_match: {
      status: 'manual_binding',
      provenance: 'unknown',
      profile: 'vllm-035',
      engine: 'vllm',
      warning: 'Selected profile has no matching bundle install receipt; provenance is unknown.',
    },
    install_handoff: {
      engine: 'vllm',
      mode: 'standard',
      spec_path: 'engine.yaml',
      spec_digest: '2'.repeat(64),
      unsigned: true,
      source_summary: 'git https://example.org/bundles.git@1cfa9a720891',
      disclosure:
        'Standard mode runs build code from bundle example/small as the host user with access to that user\'s files and Keystone\'s own credentials. Source: git https://example.org/bundles.git@1cfa9a720891. Trust status: unsigned.',
      confirm_phrase: 'vllm:example/small',
      command: 'keystone engine install --bundle example/small --variant x86-discrete --host lab',
    },
    approvals: {
      requested: { options: ['--max-num-seqs'], paths: [], env: [], remote_code: false },
      derived: { options: ['--max-num-seqs'], paths: [], env: ['VLLM_LOGGING_LEVEL'], remote_code: false },
      declaration_mismatches: {
        undeclared_options: [],
        undeclared_paths: [],
        undeclared_env: ['VLLM_LOGGING_LEVEL'],
        undeclared_remote_code: false,
      },
      missing_on_selected_profile: {
        options: [],
        paths: [],
        env: ['VLLM_LOGGING_LEVEL'],
        remote_code: false,
      },
      note: 'Bundle approval requests are informational only; registration and host policy remain authoritative.',
    },
    license: {
      bundle: 'Apache-2.0',
      model: 'Apache-2.0',
      notices: ['LICENSE'],
      note: 'A licence declaration does not grant access to gated weights.',
    },
    evidence: {
      catalog_path: 'evidence/drafters.yaml',
      catalog_sha256: '3'.repeat(64),
      disclaimer:
        'A content hash authenticates the recorded claim\'s bytes, not whether the experiment ran or quality approval.',
      measurements: [
        {
          id: 'm1',
          engine: 'vllm',
          engine_build: '0.35.0',
          method: 'none',
          availability: 'measured_only',
          native_only: true,
          target_hf: 'example/small',
          device: 'RTX 4090',
          context: '4096',
          concurrency: 1,
          workload: 'chat',
          uncertainty: '±2%',
          quality: 'unknown',
          source: 'lab',
          decode_tps: 88.5,
          peak_memory_gib: 14.2,
          variant_mismatches: ['launch_settings.dtype differs'],
        },
      ],
    },
    fit: {
      verdict: 'fits',
      estimated: true,
      reason: null,
    },
    next_steps: {
      deployable: true,
      separate_confirmations_required: true,
      steps: [
        { step: 'install', command: 'keystone engine install --bundle example/small --variant x86-discrete --host lab' },
        { step: 'register_and_approve', command: 'keystone engine add <INSTALLED_PATH> --name <NAME>' },
        { step: 'deploy', command: `keystone bundle deploy example/small --variant x86-discrete --host lab --engine vllm-035 --confirm ${DEPLOY_DIGEST}` },
      ],
    },
    ...overrides,
  };
}

beforeEach(setUp);
afterEach(tearDown);

describe('bundles and registries screen (ADR 0045 S7)', () => {
  it('renders unsigned provenance, collisions, and hostile text strictly as inert text without remote fetches', async () => {
    const hostileDesc =
      '<script>window.__xss=1</script><img src="https://evil.example/pixel.png">![track](https://evil.example/md.png)';
    const api = role({
      snapshots: [snapshotWith([])],
      route(call) {
        if (call.url === '/management/v1/hosts') return json({ hosts: [sampleHost()] });
        if (call.url === '/management/v1/engines') return json({ engines: [sampleEngine()] });
        if (call.url === '/management/v1/registries') return json({ registries: sampleRegistries() });
        if (call.url === '/management/v1/bundles') {
          return json({
            imported: [],
            discovered: [
              {
                selector: 'official-git/example/small',
                registry: 'official-git',
                registry_kind: 'git',
                registry_source: 'https://example.org/bundles.git',
                pinned_commit: '1cfa9a7208912126459214e8b04321603b3df60c',
                observed_head: null,
                age_ms: 120_000,
                stale: false,
                id: 'example/small',
                path: 'small',
                publisher_claim: '<b>evil-pub</b>',
                description: hostileDesc,
                bundle_digest: DIGEST_A,
                unsigned: true,
                has_managed_variant: true,
                has_outside_variant: false,
                variants: [{ id: 'x86-discrete', management: 'managed', os: 'linux', arch: 'x86_64' }],
                license_bundle: 'Apache-2.0',
                license_model: 'Apache-2.0',
              },
              {
                selector: 'local-dev/example/small',
                registry: 'local-dev',
                registry_kind: 'local',
                registry_source: '/home/owner/my-bundles',
                pinned_commit: null,
                observed_head: '9999999999999999999999999999999999999999',
                age_ms: 90_000_000,
                stale: true,
                id: 'example/small',
                path: 'small',
                publisher_claim: 'local-pub',
                description: 'Local variant',
                bundle_digest: DIGEST_B,
                unsigned: true,
                has_managed_variant: false,
                has_outside_variant: true,
                variants: [
                  {
                    id: 'native-only',
                    management: 'outside_keystone',
                    os: 'linux',
                    arch: 'aarch64',
                    reason: 'Requires manual native script',
                  },
                ],
                license_bundle: 'MIT',
                license_model: 'MIT',
              },
            ],
            collisions: [
              {
                id: 'example/small',
                sources: [
                  { registry: 'official-git', source: 'https://example.org/bundles.git', bundle_digest: DIGEST_A, pinned_commit: '1cfa9a72' },
                  { registry: 'local-dev', source: '/home/owner/my-bundles', bundle_digest: DIGEST_B, pinned_commit: null },
                ],
              },
            ],
          });
        }
      },
    });

    await open('/bundles');

    // Unsigned status, collision notice, stale local listing & CLI guidance shown.
    expect(document.body.textContent).toContain('unsigned');
    expect(document.body.textContent).toContain('Cross-registry bundle ID collisions (never merged)');
    expect(document.body.textContent).toContain('official-git');
    expect(document.body.textContent).toContain('local-dev');
    expect(document.body.textContent).toContain('keystone registry refresh local-dev');
    expect(document.body.textContent).toContain('keystone bundle add local-dev/example/small');

    // Hostile HTML/markdown is inert text: zero injected <script> or remote <img> elements,
    // and zero requests to evil.example!
    expect(document.body.textContent).toContain('<script>window.__xss=1</script>');
    expect(document.querySelectorAll('main script')).toHaveLength(0);
    expect(document.querySelectorAll('main img[src*="evil.example"]')).toHaveLength(0);
    expect(api.calls.some((c) => c.url.includes('evil.example'))).toBe(false);
  });

  it('enforces three separate confirmation flows: install (typed phrase), register handoff, and deploy (plan digest)', async () => {
    let deployAttempt = 0;
    const api = role({
      snapshots: [snapshotWith([])],
      route(call) {
        if (call.url === '/management/v1/hosts') return json({ hosts: [sampleHost()] });
        if (call.url === '/management/v1/engines') return json({ engines: [sampleEngine()] });
        if (call.url === '/management/v1/registries') return json({ registries: sampleRegistries() });
        if (call.url === '/management/v1/bundles' && call.method === 'GET') {
          return json({
            imported: [
              {
                id: 'example/small',
                registry_name: 'official-git',
                source_kind: 'git',
                bundle_digest: DIGEST_A,
                manifest_sha256: 'e'.repeat(64),
                unsigned: true,
                publisher_claim: 'example',
                description: 'Compact bundle',
                source: {
                  kind: 'git',
                  repository: 'https://example.org/bundles.git',
                  commit: '1cfa9a7208912126459214e8b04321603b3df60c',
                  path: 'small',
                  content_digest: DIGEST_A,
                },
                variants: [
                  { id: 'x86-discrete', management: 'managed' },
                  { id: 'native-only', management: 'outside_keystone', reason: 'Manual launch only' },
                ],
                imported_at_ms: Date.now() - 10_000,
              },
            ],
            discovered: [],
            collisions: [],
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/plan' && call.method === 'POST') {
          const body = JSON.parse(call.body!);
          if (body.variant === 'native-only') {
            return json({
              plan: samplePlan({
                deploy_digest: null,
                variant: {
                  id: 'native-only',
                  management: 'outside_keystone',
                  hardware: { os: 'linux', arch: 'aarch64', gpu_count: 1, memory_kind: 'unified' },
                  hardware_note: 'Hardware match is eligibility to check, not qualification.',
                  outside_reason: 'Requires native launch outside Keystone.',
                  readme: 'docs/native.md',
                },
                install_handoff: null,
                fit: { verdict: 'unknown', estimated: false, reason: 'outside_keystone' },
                next_steps: { deployable: false, steps: [] },
              }),
            });
          }
          return json({ plan: samplePlan() });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/install/preview' && call.method === 'POST') {
          return json({
            digest: INSTALL_DIGEST,
            host_digest: 'sha256:' + 'f'.repeat(64),
            bundle_id: 'example/small',
            bundle_digest: DIGEST_A,
            variant: 'x86-discrete',
            host: 'lab',
            engine: 'vllm',
            spec_path: 'engine.yaml',
            unsigned: true,
            publisher_claim: 'example',
            source: { kind: 'git', repository: 'https://example.org/bundles.git', commit: '1cfa9a72' },
            source_summary: 'git https://example.org/bundles.git@1cfa9a72',
            disclosure:
              'Standard mode runs build code from bundle example/small as the host user with access to that user\'s files and Keystone\'s own credentials. Source: git https://example.org/bundles.git@1cfa9a72. Trust status: unsigned.',
            confirm_phrase: 'vllm:example/small',
            plan: {
              engine: 'vllm',
              mode: 'standard',
              warnings: ['cgroup memory ceiling unavailable; running with bounded parallelism only'],
            },
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/install' && call.method === 'POST') {
          return json({
            operation_id: 'op-install-1',
            state: 'running',
            engine: 'vllm',
            bundle_id: 'example/small',
            bundle_digest: DIGEST_A,
            unsigned: true,
            source_summary: 'git https://example.org/bundles.git@1cfa9a72',
            disclosure: 'Standard mode disclosure',
          });
        }
        if (call.url === '/management/v1/operations/op-install-1?host=lab' && call.method === 'GET') {
          return json({
            operation_id: 'op-install-1',
            state: 'installed',
            registration_available: true,
            registration_command: "keystone engine add '/home/owner/.local/share/keystone/engine-installs/op-install-1/venv' --name engine-op-install-1",
            registration_instructions: 'Run on the installation host as the installation user.',
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/deploy' && call.method === 'POST') {
          deployAttempt += 1;
          if (deployAttempt === 1) {
            return managementError(409, 'confirmation_stale');
          }
          return json(
            {
              bundle_id: 'example/small',
              bundle_digest: DIGEST_A,
              variant: 'x86-discrete',
              host: 'lab',
              engine: 'vllm-035',
              deployment_id: 'dep-bundle-1',
              revision: 1,
              activated: false,
            },
            201,
          );
        }
      },
    });

    await open('/bundles');

    // Open read-only plan for imported bundle.
    button('Plan & act').click();
    await tick();
    button('Plan bundle').click();
    await tick();

    // Evidence limitations, native-only label, approval mismatches, and licence note rendered.
    expect(document.body.textContent).toContain('Hardware match is eligibility to check, not qualification.');
    expect(document.body.textContent).toContain('native-only');
    expect(document.body.textContent).toContain('launch_settings.dtype differs');
    expect(document.body.textContent).toContain('VLLM_LOGGING_LEVEL');
    expect(document.body.textContent).toContain('A licence declaration does not grant access to gated weights.');
    expect(document.body.textContent).toContain('Open Engines page to register and approve');

    // Step 1: Preview engine install -> typed confirmation requires FULL <engine>:<bundle_id>.
    button('Preview engine install').click();
    await tick();
    const installDlg = dialog();
    expect(installDlg.textContent).toContain('host user');
    expect(installDlg.textContent).toContain('credentials');
    expect(installDlg.textContent).toContain('unsigned');
    expect(installDlg.textContent).toContain('vllm:example/small');
    expect(installDlg.textContent).toContain('bounded parallelism only');

    const startBtn = button('Start engine install', installDlg);
    const phraseInput = installDlg.querySelector<HTMLInputElement>('input')!;
    expect(startBtn.disabled).toBe(true);

    // Engine name alone is insufficient.
    phraseInput.value = 'vllm';
    phraseInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(startBtn.disabled).toBe(true);

    // Full multi-part phrase enables Step 1 ONLY (never calls register or deploy).
    phraseInput.value = 'vllm:example/small';
    phraseInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    expect(startBtn.disabled).toBe(false);
    startBtn.click();
    await tick();

    const installPost = api.posts().find((p) => p.url === '/management/v1/bundles/example%2Fsmall/install');
    expect(installPost).toBeDefined();
    expect(JSON.parse(installPost!.body!)).toEqual({
      host: 'lab',
      variant: 'x86-discrete',
      digest: INSTALL_DIGEST,
      confirm_phrase: 'vllm:example/small',
    });
    expect(api.posts().some((p) => p.url.endsWith('/deploy'))).toBe(false);
    expect(api.posts().some((p) => p.url.includes('/engines'))).toBe(false);
    expect(document.body.textContent).toContain('op-install-1');
    expect(document.body.textContent).toContain('installed');
    expect(document.body.textContent).toContain('keystone engine add');

    // Step 3: Separate Deploy confirmation dialog bound to plan.deploy_digest.
    button('Review & confirm deploy').click();
    await tick();
    const deployDlg = dialog();
    expect(deployDlg.textContent).toContain(DEPLOY_DIGEST);
    expect(deployDlg.textContent).toContain('vllm-035');
    button('Deploy stopped', deployDlg).click();
    await tick();

    // First attempt returns 409 confirmation_stale; UI surfaces refusal cleanly.
    expect(document.body.textContent).toContain('server says confirmation_stale');

    // Refresh plan and re-confirm deploy -> succeeds cleanly.
    button('Refresh plan').click();
    await tick();
    button('Review & confirm deploy').click();
    await tick();
    button('Deploy stopped', dialog()).click();
    await tick();

    expect(document.body.textContent).toContain('dep-bundle-1');
    expect(document.body.textContent).toContain('Deployment is stopped.');

    // Switching to outside_keystone variant disables deploy & install and explains reason.
    const variantSelect = document.querySelector<HTMLSelectElement>('article.detail select:nth-of-type(1)')
      ? document.querySelectorAll<HTMLSelectElement>('article.detail select')[1]
      : null;
    expect(variantSelect).not.toBeNull();
    variantSelect!.value = 'native-only';
    variantSelect!.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    button('Refresh plan').click();
    await tick();

    expect(document.body.textContent).toContain('Outside Keystone — cannot be deployed through Keystone.');
    expect(document.body.textContent).toContain('docs/native.md');
    expect(document.querySelectorAll('button')).not.toBeNull();
    expect(
      Array.from(document.querySelectorAll('button')).some((b) => b.textContent?.includes('Review & confirm deploy')),
    ).toBe(false);
  });

  it('supports Git registry refresh diff and confirmed registry removal without mutating snapshots', async () => {
    let regs = sampleRegistries();
    const api = role({
      snapshots: [snapshotWith([])],
      route(call) {
        if (call.url === '/management/v1/hosts') return json({ hosts: [sampleHost()] });
        if (call.url === '/management/v1/engines') return json({ engines: [sampleEngine()] });
        if (call.url === '/management/v1/registries' && call.method === 'GET') return json({ registries: regs });
        if (call.url === '/management/v1/bundles' && call.method === 'GET') {
          return json({ imported: [], discovered: [], collisions: [] });
        }
        if (call.url === '/management/v1/registries/official-git/refresh' && call.method === 'POST') {
          return json({
            registry: regs[0],
            diff: {
              old_commit: '1cfa9a7208912126459214e8b04321603b3df60c',
              new_commit: '2222222222222222222222222222222222222222',
              added: ['example/new'],
              changed: ['example/small'],
              removed: [],
            },
          });
        }
        if (call.url === '/management/v1/registries/official-git' && call.method === 'DELETE') {
          regs = regs.filter((r) => r.name !== 'official-git');
          return json({
            removed: 'official-git',
            note: 'Removed discovery registration only; imported bundles, engines, and deployments remain intact.',
          });
        }
      },
    });

    await open('/bundles');

    button('Refresh pin').click();
    await tick();
    expect(document.body.textContent).toContain('example/new');
    expect(document.body.textContent).toContain('Imported bundle snapshots, installed engines, and deployments were not modified.');

    document.querySelector<HTMLButtonElement>('[aria-label="Remove registry official-git"]')!.click();
    await tick();
    expect(dialog().textContent).toContain('Remove registry official-git?');
    button('Remove registry', dialog()).click();
    await tick();
    expect(api.calls.some((c) => c.method === 'DELETE' && c.url === '/management/v1/registries/official-git')).toBe(true);
    expect(document.body.textContent).toContain('Removed discovery registration only');
  });

  it('sends an empty POST body when cancelling an active bundle engine installation', async () => {
    const api = role({
      snapshots: [snapshotWith([])],
      route(call) {
        if (call.url === '/management/v1/hosts') return json({ hosts: [sampleHost()] });
        if (call.url === '/management/v1/engines') return json({ engines: [sampleEngine()] });
        if (call.url === '/management/v1/registries') return json({ registries: sampleRegistries() });
        if (call.url === '/management/v1/bundles' && call.method === 'GET') {
          return json({
            imported: [
              {
                id: 'example/small',
                registry_name: 'official-git',
                source_kind: 'git',
                bundle_digest: DIGEST_A,
                manifest_sha256: 'e'.repeat(64),
                unsigned: true,
                publisher_claim: 'example',
                description: 'Compact bundle',
                source: { kind: 'git', repository: 'https://example.org/bundles.git', commit: '1cfa9a72' },
                variants: [{ id: 'x86-discrete', management: 'managed' }],
                imported_at_ms: Date.now() - 10_000,
              },
            ],
            discovered: [],
            collisions: [],
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/plan') return json({ plan: samplePlan() });
        if (call.url === '/management/v1/bundles/example%2Fsmall/install/preview') {
          return json({
            digest: INSTALL_DIGEST,
            host_digest: 'sha256:' + 'f'.repeat(64),
            bundle_id: 'example/small',
            bundle_digest: DIGEST_A,
            variant: 'x86-discrete',
            host: 'lab',
            engine: 'vllm',
            spec_path: 'engine.yaml',
            unsigned: true,
            publisher_claim: 'example',
            source: { kind: 'git', repository: 'https://example.org/bundles.git', commit: '1cfa9a72' },
            source_summary: 'git https://example.org/bundles.git@1cfa9a72',
            disclosure: 'Standard mode disclosure (unsigned, host user credentials).',
            confirm_phrase: 'vllm:example/small',
            plan: { engine: 'vllm', mode: 'standard' },
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/install') {
          return json({
            operation_id: 'op-cancel-1',
            state: 'running',
            engine: 'vllm',
            bundle_id: 'example/small',
            bundle_digest: DIGEST_A,
            unsigned: true,
            source_summary: 'git https://example.org/bundles.git@1cfa9a72',
            disclosure: 'Standard mode disclosure',
          });
        }
        if (call.url === '/management/v1/operations/op-cancel-1?host=lab' && call.method === 'GET') {
          return json({ operation_id: 'op-cancel-1', state: 'running' });
        }
        if (call.url === '/management/v1/operations/op-cancel-1/cancel?host=lab' && call.method === 'POST') {
          return json({ operation_id: 'op-cancel-1', state: 'cancelled' });
        }
      },
    });

    await open('/bundles');
    button('Plan & act').click();
    await tick();
    button('Plan bundle').click();
    await tick();
    button('Preview engine install').click();
    await tick();
    const dlg = dialog();
    const input = dlg.querySelector<HTMLInputElement>('input')!;
    input.value = 'vllm:example/small';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    button('Start engine install', dlg).click();
    await tick();

    button('Cancel install').click();
    await tick();
    const cancelCall = api.calls.find(
      (c) => c.method === 'POST' && c.url === '/management/v1/operations/op-cancel-1/cancel?host=lab',
    );
    expect(cancelCall).toBeDefined();
    expect(cancelCall!.body).toBeNull();
    expect(document.body.textContent).toContain('cancelled');
  });
});
