// T80, T81, T82 / ADR 0045 (S7): shared Web UI for registries & bundles.
// Verifies unsigned & provenance display, cross-registry collision preservation,
// inert rendering of hostile markup/images across both list and detail views,
// full ADR 0044 §3 InstallPlan fields in Step 1 confirmation, real `planned`
// install state polling & empty-body cancel, unmount/switch cleanup, explicit
// replacement confirmation, idempotent deploy retry, confirmation_stale
// invalidation, dirty-input gating, and outside_keystone refusal.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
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

function sampleHostInstallPlan(extraWarnings: string[] = []) {
  return {
    schema_version: 1,
    spec_digest: '2'.repeat(64),
    operation_id: '01JTEST0000000000000000001',
    mode: 'standard',
    destination: '/home/owner/.local/share/keystone/engine-installs/01JTEST',
    downloads: [
      {
        origin: 'https://pypi.org/simple',
        identity: 'vllm==0.35.0',
        bytes: 524_288_000,
        expected_sha256: 'e'.repeat(64),
        hash_status: 'pinned',
        destination: 'wheels/vllm.whl',
      },
    ],
    patches: [
      {
        path: 'patches/fix.patch',
        sha256: 'f'.repeat(64),
        strip: 1,
        targets: ['vllm/worker.py'],
      },
    ],
    invocations: [
      {
        argv: ['/usr/bin/python3', '-m', 'pip', 'install', 'vllm==0.35.0'],
        cwd: '/home/owner/.local/share/keystone/engine-installs/01JTEST',
        env: { PIP_DISABLE_PIP_VERSION_CHECK: '1' },
      },
    ],
    limits: {
      memory: 8 * 1024 * 1024 * 1024,
      swap: 0,
      cpus: 2,
      timeout: 1800,
      disk: 16 * 1024 * 1024 * 1024,
      processes: 256,
    },
    memory_enforcement: 'cgroup_v2',
    network_during_build: true,
    dependency_resolution: 'standard_index',
    warnings: ['cgroup memory ceiling unavailable; running with bounded parallelism only', ...extraWarnings],
    digest: 'sha256:' + 'f'.repeat(64),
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
        "Standard mode runs build code from bundle example/small as the host user with access to that user's files and Keystone's own credentials. Source: git https://example.org/bundles.git@1cfa9a720891. Trust status: unsigned.",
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
        "A content hash authenticates the recorded claim's bytes, not whether the experiment ran or quality approval.",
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
  it('renders unsigned provenance, collisions, and hostile text strictly as inert text across list and detail views', async () => {
    const hostile =
      '<script>window.__xss=1</script><img src="https://evil.example/pixel.png">![track](https://evil.example/md.png)';
    const api = role({
      snapshots: [snapshotWith([])],
      route(call) {
        if (call.url === '/management/v1/hosts') return json({ hosts: [sampleHost()] });
        if (call.url === '/management/v1/engines') return json({ engines: [sampleEngine()] });
        if (call.url === '/management/v1/registries') return json({ registries: sampleRegistries() });
        if (call.url === '/management/v1/bundles') {
          return json({
            imported: [
              {
                id: 'example/small',
                registry_name: 'official-git',
                source_kind: 'git',
                bundle_digest: DIGEST_A,
                manifest_sha256: 'e'.repeat(64),
                unsigned: true,
                publisher_claim: `pub-${hostile}`,
                description: `desc-${hostile}`,
                source: { kind: 'git', repository: 'https://example.org/bundles.git', commit: '1cfa9a72' },
                variants: [{ id: 'x86-discrete', management: 'managed' }],
                imported_at_ms: Date.now() - 10_000,
              },
            ],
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
                description: hostile,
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
        if (call.url === '/management/v1/bundles/example%2Fsmall/plan') {
          return json({
            plan: samplePlan({
              publisher_claim: `plan-pub-${hostile}`,
              evidence: {
                catalog_path: 'evidence/drafters.yaml',
                catalog_sha256: '3'.repeat(64),
                disclaimer: `disclaimer-${hostile}`,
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
                    variant_mismatches: [`mismatch-${hostile}`],
                  },
                ],
              },
            }),
          });
        }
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
            disclosure: `disclosure-${hostile}`,
            confirm_phrase: 'vllm:example/small',
            plan: sampleHostInstallPlan([`warn-${hostile}`]),
          });
        }
      },
    });

    await open('/bundles');

    // Unsigned status, collision notice, stale local listing & CLI guidance shown.
    expect(document.body.textContent).toContain('unsigned');
    expect(document.body.textContent).toContain('Cross-registry bundle ID collisions (never merged)');
    expect(document.body.textContent).toContain('keystone registry refresh local-dev');
    expect(document.body.textContent).toContain('keystone bundle add local-dev/example/small');

    // Also route hostile text through BundleDetail plan & install preview modal.
    button('Plan & act').click();
    await tick();
    button('Plan bundle').click();
    await tick();
    button('Preview engine install').click();
    await tick();

    // Hostile HTML/markdown is strictly inert text across both list and detail:
    // zero injected <script> or remote <img> elements and zero requests to evil.example!
    expect((window as unknown as { __xss?: unknown }).__xss).toBeUndefined();
    expect(document.body.textContent).toContain('disclaimer-<script>window.__xss=1</script>');
    expect(dialog().textContent).toContain('warn-<script>window.__xss=1</script>');
    expect(document.querySelectorAll('main script, dialog script')).toHaveLength(0);
    expect(document.querySelectorAll('main img[src*="evil.example"], dialog img[src*="evil.example"]')).toHaveLength(0);
    expect(api.calls.some((c) => c.url.includes('evil.example'))).toBe(false);
  });

  it('enforces three separate confirmation flows, full InstallPlan preview, planned->installed polling, dirty-input gating, and stale/idempotent deploy', async () => {
    vi.useFakeTimers();
    let pollCount = 0;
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
              "Standard mode runs build code from bundle example/small as the host user with access to that user's files and Keystone's own credentials. Source: git https://example.org/bundles.git@1cfa9a72. Trust status: unsigned.",
            confirm_phrase: 'vllm:example/small',
            plan: sampleHostInstallPlan(),
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/install' && call.method === 'POST') {
          return json({
            operation_id: 'op-install-1',
            state: 'planned',
            engine: 'vllm',
            bundle_id: 'example/small',
            bundle_digest: DIGEST_A,
            unsigned: true,
            source_summary: 'git https://example.org/bundles.git@1cfa9a72',
            disclosure: 'Standard mode disclosure',
          });
        }
        if (call.url === '/management/v1/operations/op-install-1?host=lab' && call.method === 'GET') {
          pollCount += 1;
          if (pollCount === 1) {
            // Real initial persisted state is `planned`: polling must continue and Cancel must appear!
            return json({ operation_id: 'op-install-1', state: 'planned' });
          }
          if (pollCount === 2) {
            return json({ operation_id: 'op-install-1', state: 'downloading' });
          }
          return json({
            operation_id: 'op-install-1',
            state: 'installed',
            registration_available: true,
            registration_command:
              "keystone engine add '/home/owner/.local/share/keystone/engine-installs/op-install-1/venv' --name engine-op-install-1",
            registration_instructions: 'Run on the installation host as the installation user.',
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/deploy' && call.method === 'POST') {
          deployAttempt += 1;
          if (deployAttempt === 1) {
            // Lost network response: retry must reuse the EXACT same idempotency_key!
            return Promise.reject(new TypeError('Failed to fetch'));
          }
          if (deployAttempt === 2) {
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

    // Step 1: Preview engine install -> full ADR 0044 §3 InstallPlan fields + typed <engine>:<bundle_id>.
    button('Preview engine install').click();
    await tick();
    const installDlg = dialog();
    expect(installDlg.textContent).toContain('host user');
    expect(installDlg.textContent).toContain('credentials');
    expect(installDlg.textContent).toContain('unsigned');
    expect(installDlg.textContent).toContain('vllm:example/small');
    expect(installDlg.textContent).toContain('01JTEST0000000000000000001');
    expect(installDlg.textContent).toContain('/home/owner/.local/share/keystone/engine-installs/01JTEST');
    expect(installDlg.textContent).toContain('vllm==0.35.0');
    expect(installDlg.textContent).toContain('e'.repeat(64));
    expect(installDlg.textContent).toContain('https://pypi.org/simple');
    expect(installDlg.textContent).toContain('patches/fix.patch');
    expect(installDlg.textContent).toContain('f'.repeat(64));
    expect(installDlg.textContent).toContain('/usr/bin/python3 -m pip install vllm==0.35.0');
    expect(installDlg.textContent).toContain('PIP_DISABLE_PIP_VERSION_CHECK=1');
    expect(installDlg.textContent).toContain('cgroup_v2');
    expect(installDlg.textContent).toContain('standard_index');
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

    // First poll saw `planned` -> stays active and shows Cancel install!
    expect(document.body.textContent).toContain('planned');
    expect(button('Cancel install').disabled).toBe(false);

    // Advance timer: downloading -> installed with registration handoff!
    await vi.advanceTimersByTimeAsync(3000);
    await tick();
    expect(document.body.textContent).toContain('downloading');
    await vi.advanceTimersByTimeAsync(3000);
    await tick();
    expect(document.body.textContent).toContain('installed');
    expect(document.body.textContent).toContain('keystone engine add');

    // Mutating a plan input after planning disables BOTH Preview engine install & Review & confirm deploy!
    const activateCheckbox = document.querySelector<HTMLInputElement>('article.detail input[type="checkbox"]')!;
    activateCheckbox.checked = true;
    activateCheckbox.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    expect(button('Preview engine install').disabled).toBe(true);
    expect(button('Review & confirm deploy').disabled).toBe(true);

    // Restore checkbox and re-plan cleanly.
    activateCheckbox.checked = false;
    activateCheckbox.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    expect(button('Review & confirm deploy').disabled).toBe(false);

    // Step 3: Deploy attempt 1 fails with lost response; attempt 2 reuses SAME idempotency_key and gets 409 confirmation_stale.
    button('Review & confirm deploy').click();
    await tick();
    button('Deploy stopped', dialog()).click();
    await tick();

    button('Review & confirm deploy').click();
    await tick();
    button('Deploy stopped', dialog()).click();
    await tick();

    const deployPosts = api.posts().filter((p) => p.url === '/management/v1/bundles/example%2Fsmall/deploy');
    expect(deployPosts).toHaveLength(2);
    const key1 = JSON.parse(deployPosts[0].body!).idempotency_key;
    const key2 = JSON.parse(deployPosts[1].body!).idempotency_key;
    expect(typeof key1).toBe('string');
    expect(key1.length).toBeGreaterThan(10);
    expect(key2).toBe(key1);

    // 409 confirmation_stale disables Review & confirm deploy until Refresh plan is run!
    expect(document.body.textContent).toContain('Plan confirmation is stale');
    expect(button('Review & confirm deploy').disabled).toBe(true);

    // Refresh plan -> new idempotency key -> confirm deploy succeeds cleanly!
    button('Refresh plan').click();
    await tick();
    expect(button('Review & confirm deploy').disabled).toBe(false);
    button('Review & confirm deploy').click();
    await tick();
    button('Deploy stopped', dialog()).click();
    await tick();

    const deployPostsAfter = api.posts().filter((p) => p.url === '/management/v1/bundles/example%2Fsmall/deploy');
    expect(deployPostsAfter).toHaveLength(3);
    expect(JSON.parse(deployPostsAfter[2].body!).idempotency_key).not.toBe(key1);
    expect(document.body.textContent).toContain('dep-bundle-1');
    expect(document.body.textContent).toContain('Deployment is stopped.');

    // Switching to outside_keystone variant hides BOTH install & deploy buttons while preserving install job notice
    // and clearing the previous deployResult!
    const variantSelect = document.querySelectorAll<HTMLSelectElement>('article.detail select')[1];
    variantSelect.value = 'native-only';
    variantSelect.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();
    expect(document.body.textContent).not.toContain('dep-bundle-1');
    button('Refresh plan').click();
    await tick();

    expect(document.body.textContent).toContain('Outside Keystone — cannot be deployed through Keystone.');
    expect(document.body.textContent).toContain('docs/native.md');
    expect(document.body.textContent).toContain('op-install-1');
    const allBtnTexts = Array.from(document.querySelectorAll('button'), (b) => b.textContent?.trim() ?? '');
    expect(allBtnTexts).not.toContain('Preview engine install');
    expect(allBtnTexts).not.toContain('Review & confirm deploy');
  });

  it('requires explicit confirmation to replace an already-imported bundle and keeps direct-Git replace isolated', async () => {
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
                description: 'Already imported',
                source: { kind: 'git', repository: 'https://example.org/bundles.git', commit: '1cfa9a72' },
                variants: [{ id: 'x86-discrete', management: 'managed' }],
                imported_at_ms: Date.now() - 10_000,
              },
            ],
            discovered: [
              {
                selector: 'official-git/example/small',
                registry: 'official-git',
                registry_kind: 'git',
                registry_source: 'https://example.org/bundles.git',
                pinned_commit: '1cfa9a72',
                observed_head: null,
                age_ms: 120_000,
                stale: false,
                id: 'example/small',
                path: 'small',
                publisher_claim: 'example',
                description: 'Updated version',
                bundle_digest: DIGEST_B,
                unsigned: true,
                has_managed_variant: true,
                has_outside_variant: false,
                variants: [{ id: 'x86-discrete', management: 'managed', os: 'linux', arch: 'x86_64' }],
                license_bundle: 'Apache-2.0',
                license_model: 'Apache-2.0',
              },
              {
                selector: 'official-git/example/fresh',
                registry: 'official-git',
                registry_kind: 'git',
                registry_source: 'https://example.org/bundles.git',
                pinned_commit: '1cfa9a72',
                observed_head: null,
                age_ms: 120_000,
                stale: false,
                id: 'example/fresh',
                path: 'fresh',
                publisher_claim: 'example',
                description: 'Brand new',
                bundle_digest: DIGEST_B,
                unsigned: true,
                has_managed_variant: true,
                has_outside_variant: false,
                variants: [{ id: 'x86-discrete', management: 'managed', os: 'linux', arch: 'x86_64' }],
                license_bundle: 'Apache-2.0',
                license_model: 'Apache-2.0',
              },
            ],
            collisions: [],
          });
        }
        if (call.url === '/management/v1/bundles' && call.method === 'POST') {
          const body = JSON.parse(call.body!);
          return json(
            { bundle: { id: body.registry?.bundle_id ?? 'example/direct', bundle_digest: DIGEST_B } },
            201,
          );
        }
      },
    });

    await open('/bundles');

    // Even if user checks "Replace existing snapshot for this direct Git import",
    // clicking Import on a discovered bundle MUST send replace: false!
    const gitReplaceBox = document.querySelector<HTMLInputElement>('section.block input[type="checkbox"]')!;
    gitReplaceBox.checked = true;
    gitReplaceBox.dispatchEvent(new Event('change', { bubbles: true }));
    await tick();

    button('Import').click();
    await tick();
    const firstImport = api.posts().find((p) => p.url === '/management/v1/bundles');
    expect(JSON.parse(firstImport!.body!)).toEqual({
      registry: { name: 'official-git', bundle_id: 'example/fresh' },
      replace: false,
    });

    // Already-imported bundle offers "Replace snapshot…" which requires explicit confirmation!
    button('Replace snapshot…').click();
    await tick();
    const replaceDlg = dialog();
    expect(replaceDlg.textContent).toContain('Replace imported snapshot for example/small?');
    expect(replaceDlg.textContent).toContain(DIGEST_A);
    expect(replaceDlg.textContent).toContain(DIGEST_B);
    button('Replace snapshot', replaceDlg).click();
    await tick();

    const bundlePosts = api.posts().filter((p) => p.url === '/management/v1/bundles');
    expect(bundlePosts).toHaveLength(2);
    expect(JSON.parse(bundlePosts[1].body!)).toEqual({
      registry: { name: 'official-git', bundle_id: 'example/small' },
      replace: true,
    });
  });

  it('sends an empty POST body on cancel, stops polling on close/unmount, and supports standalone empty-host fallback', async () => {
    vi.useFakeTimers();
    let opPollCalls = 0;
    const api = role({
      snapshots: [snapshotWith([])],
      route(call) {
        // Standalone fallback: empty hosts list, engines still populate datalist!
        if (call.url === '/management/v1/hosts') return json({ hosts: [] });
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
        if (call.url === '/management/v1/bundles/example%2Fsmall/plan') {
          return json({ plan: samplePlan({ host: 'standalone' }) });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/install/preview') {
          return json({
            digest: INSTALL_DIGEST,
            host_digest: 'sha256:' + 'f'.repeat(64),
            bundle_id: 'example/small',
            bundle_digest: DIGEST_A,
            variant: 'x86-discrete',
            host: 'standalone',
            engine: 'vllm',
            spec_path: 'engine.yaml',
            unsigned: true,
            publisher_claim: 'example',
            source: { kind: 'git', repository: 'https://example.org/bundles.git', commit: '1cfa9a72' },
            source_summary: 'git https://example.org/bundles.git@1cfa9a72',
            disclosure: 'Standard mode disclosure (unsigned, host user credentials).',
            confirm_phrase: 'vllm:example/small',
            plan: sampleHostInstallPlan(),
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/install') {
          return json({
            operation_id: 'op-cancel-1',
            state: 'planned',
            engine: 'vllm',
            bundle_id: 'example/small',
            bundle_digest: DIGEST_A,
            unsigned: true,
            source_summary: 'git https://example.org/bundles.git@1cfa9a72',
            disclosure: 'Standard mode disclosure',
          });
        }
        if (call.url === '/management/v1/operations/op-cancel-1?host=standalone' && call.method === 'GET') {
          opPollCalls += 1;
          return json({ operation_id: 'op-cancel-1', state: 'planned' });
        }
        if (call.url === '/management/v1/operations/op-cancel-1/cancel?host=standalone' && call.method === 'POST') {
          return json({ operation_id: 'op-cancel-1', state: 'cancelled' });
        }
      },
    });

    await open('/bundles');
    button('Plan & act').click();
    await tick();

    // Standalone empty-host fallback still exposes non-retiring engine profile options.
    const datalistOptions = Array.from(document.querySelectorAll('#bundle-host-profiles option'), (o) =>
      o.getAttribute('value'),
    );
    expect(datalistOptions).toContain('vllm-035');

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

    // Cancel sends an empty POST body.
    button('Cancel install').click();
    await tick();
    const cancelCall = api.calls.find(
      (c) => c.method === 'POST' && c.url === '/management/v1/operations/op-cancel-1/cancel?host=standalone',
    );
    expect(cancelCall).toBeDefined();
    expect(cancelCall!.body).toBeNull();
    expect(document.body.textContent).toContain('cancelled');

    // Start another install and close detail while polling is active: no further polls may fire!
    button('Preview engine install').click();
    await tick();
    const dlg2 = dialog();
    const input2 = dlg2.querySelector<HTMLInputElement>('input')!;
    input2.value = 'vllm:example/small';
    input2.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    button('Start engine install', dlg2).click();
    await tick();
    const callsBeforeClose = opPollCalls;

    button('Close').click();
    await tick();
    await vi.advanceTimersByTimeAsync(12_000);
    await tick();
    expect(opPollCalls).toBe(callsBeforeClose);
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
    expect(document.body.textContent).toContain(
      'Imported bundle snapshots, installed engines, and deployments were not modified.',
    );

    document.querySelector<HTMLButtonElement>('[aria-label="Remove registry official-git"]')!.click();
    await tick();
    expect(dialog().textContent).toContain('Remove registry official-git?');
    button('Remove registry', dialog()).click();
    await tick();
    expect(api.calls.some((c) => c.method === 'DELETE' && c.url === '/management/v1/registries/official-git')).toBe(
      true,
    );
    expect(document.body.textContent).toContain('Removed discovery registration only');
  });

  it('recovers lost install-start response via preview operation_id, resumes polling after transient errors, and surfaces stopped deployment on activation_refused', async () => {
    vi.useFakeTimers();
    let pollAttempts = 0;
    let cancelAttempts = 0;
    role({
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
            plan: sampleHostInstallPlan(),
          });
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/install') {
          // Lost network response: UI must attach preview.plan.operation_id and NEVER claim "retry never repeats it".
          return Promise.reject(new TypeError('Failed to fetch'));
        }
        if (call.url === '/management/v1/operations/01JTEST0000000000000000001?host=lab' && call.method === 'GET') {
          pollAttempts += 1;
          if (pollAttempts <= 3) {
            return Promise.reject(new TypeError('temporary disconnect'));
          }
          if (pollAttempts === 4) {
            return json({ operation_id: '01JTEST0000000000000000001', state: 'building' });
          }
          return json({
            operation_id: '01JTEST0000000000000000001',
            state: 'installed',
            registration_available: true,
            registration_command: "keystone engine add '/tmp/venv' --name engine-1",
          });
        }
        if (
          call.url === '/management/v1/operations/01JTEST0000000000000000001/cancel?host=lab' &&
          call.method === 'POST'
        ) {
          cancelAttempts += 1;
          return managementError(503, 'agent_unreachable', true);
        }
        if (call.url === '/management/v1/bundles/example%2Fsmall/deploy' && call.method === 'POST') {
          return json(
            {
              api_version: '1',
              deployment_id: 'dep-stopped-409',
              revision: 1,
              activated: false,
              error: {
                code: 'activation_refused',
                message: 'Deployment was created stopped, but activation was refused',
                retryable: false,
              },
            },
            409,
          );
        }
      },
    });

    await open('/bundles');
    button('Plan & act').click();
    await tick();
    button('Plan bundle').click();
    await tick();

    // Start install -> network drops during POST.
    button('Preview engine install').click();
    await tick();
    const dlg = dialog();
    const phraseInput = dlg.querySelector<HTMLInputElement>('input')!;
    phraseInput.value = 'vllm:example/small';
    phraseInput.dispatchEvent(new Event('input', { bubbles: true }));
    await tick();
    button('Start engine install', dlg).click();
    await tick();

    expect(document.body.textContent).not.toContain('a retry never repeats it');
    expect(document.body.textContent).toContain('01JTEST0000000000000000001');
    expect(button('Preview engine install').disabled).toBe(true);

    // 3 consecutive poll failures stop polling and expose "Check status again".
    await vi.advanceTimersByTimeAsync(6000);
    await tick();
    expect(document.body.textContent).toContain('Stopped polling installation status');
    expect(button('Check status again').disabled).toBe(false);

    // Clicking "Check status again" resumes polling (`building`)!
    button('Check status again').click();
    await tick();
    expect(document.body.textContent).toContain('building');

    // A failed cancel resumes polling, which then finishes at `installed`!
    button('Cancel install').click();
    await tick();
    expect(cancelAttempts).toBe(1);
    await vi.advanceTimersByTimeAsync(3000);
    await tick();
    expect(document.body.textContent).toContain('installed');
    expect(document.body.textContent).toContain("keystone engine add '/tmp/venv' --name engine-1");

    // 409 activation_refused surfaces both the refusal AND the created stopped deployment_id!
    button('Review & confirm deploy').click();
    await tick();
    button('Deploy stopped', dialog()).click();
    await tick();
    expect(document.body.textContent).toContain('dep-stopped-409');
    expect(document.body.textContent).toContain('Deployment is stopped.');
  });

  it('omits path when empty and sends + renders subdirectory path when set on Add Git registry', async () => {
    const sentBodies: Record<string, unknown>[] = [];
    const currentRegs: Record<string, unknown>[] = [];

    role({
      snapshots: [snapshotWith([])],
      route(call) {
        if (call.url === '/management/v1/hosts') return json({ hosts: [sampleHost()] });
        if (call.url === '/management/v1/engines') return json({ engines: [sampleEngine()] });
        if (call.url === '/management/v1/registries' && call.method === 'GET') {
          return json({ registries: currentRegs });
        }
        if (call.url === '/management/v1/registries' && call.method === 'POST') {
          const body = JSON.parse(String(call.body ?? '{}')) as Record<string, unknown>;
          sentBodies.push(body);
          const created: Record<string, unknown> = {
            name: String(body.name),
            kind: 'git',
            source: String(body.source),
            ...(body.path ? { path: String(body.path) } : {}),
            unsigned: true,
            requested_ref: (body.ref as string | null) ?? null,
            pinned_commit: '1cfa9a7208912126459214e8b04321603b3df60c',
            observed_head: null,
            observed_dirty: null,
            bundle_count: 1,
            refreshed_at_ms: Date.now(),
            created_at_ms: Date.now(),
            age_ms: 0,
            stale: false,
            bundles: [],
          };
          currentRegs.push(created);
          return json({ registry: created });
        }
        if (call.url.startsWith('/management/v1/bundles')) {
          return json({ imported: [], discovered: [], collisions: [] });
        }
      },
    });

    await open('/bundles');
    await tick();

    const inputs = Array.from(document.querySelectorAll<HTMLInputElement>('form.inline-form input'));
    // First 4 inputs are Name, Git URL, Ref, Subdirectory.
    const setVal = (el: HTMLInputElement, val: string) => {
      el.value = val;
      el.dispatchEvent(new Event('input', { bubbles: true }));
    };

    // 1. Add without subdirectory -> `path` key must be omitted from JSON body.
    setVal(inputs[0], 'root-reg');
    setVal(inputs[1], 'https://example.org/root.git');
    await tick();
    button('Add Git registry').click();
    await tick();
    expect(sentBodies.length).toBe(1);
    expect('path' in sentBodies[0]).toBe(false);

    // 2. Add with subdirectory `.` -> normalized to omitted `path`.
    setVal(inputs[0], 'dot-reg');
    setVal(inputs[1], 'https://example.org/dot.git');
    setVal(inputs[3], '.');
    await tick();
    button('Add Git registry').click();
    await tick();
    expect(sentBodies.length).toBe(2);
    expect('path' in sentBodies[1]).toBe(false);

    // 3. Add with subdirectory -> `path` key is sent and displayed in the list.
    setVal(inputs[0], 'scoped-reg');
    setVal(inputs[1], 'https://example.org/recipes.git');
    setVal(inputs[3], 'llamacpp');
    await tick();
    button('Add Git registry').click();
    await tick();
    expect(sentBodies.length).toBe(3);
    expect(sentBodies[2].path).toBe('llamacpp');
    expect(document.body.textContent).toContain('(path llamacpp)');
  });
});
