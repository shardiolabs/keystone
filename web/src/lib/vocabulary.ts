import type { ObservedState } from './types';

// ADR 0040 (plan KTD15): the UI's wording is a code-keyed table here, so the
// server's messages (which the CLI prints) stay as they are. Words follow the
// user guide (docs/guide/how-it-works.md): ready, parked, stopped. Internal
// terms (leases, epochs, reservations, fencing) never appear (SPEC R15).

export type StateWord = 'ready' | 'parked' | 'stopped' | 'starting' | 'failed' | 'parking' | 'stopping' | 'checking';

export const STATE_WORDS: Record<ObservedState, StateWord> = {
  ready: 'ready',
  parked: 'parked',
  stopped: 'stopped',
  failed: 'failed',
  starting: 'starting',
  waking: 'starting',
  queued: 'starting',
  parking: 'parking',
  stopping: 'stopping',
  uncertain: 'checking',
  reconciling: 'checking',
};

// A suspended deployment reads as stopped (plan KTD9, KTD15). A state this
// build does not know reads as "checking" rather than a raw code.
export function stateWord(state: ObservedState, suspended = false): StateWord {
  if (suspended) {
    return 'stopped';
  }
  return STATE_WORDS[state] ?? 'checking';
}

export interface Refusal {
  // What went wrong, in the owner's words.
  reason: string;
  // What the owner can do about it.
  action: string;
}

// Every code the management envelope carries today
// (crates/keystone-management/src: lib.rs `error`, configuration.rs
// `ConfigurationFailure::response`, events.rs `Failure`, engine_log.rs,
// drain.rs, enrollment.rs, metrics.rs, hosts.rs), plus `origin_refused`
// from ADR 0040's request checks (plan KTD5).
export const MANAGEMENT_REFUSALS: Record<string, Refusal> = {
  inference_key_last: { reason: 'This is the last active key.', action: 'Create a replacement before revoking it.' },
  inference_key_limit: { reason: 'All 16 key slots are in use.', action: 'Revoke an unused key, then create another.' },
  inference_key_name_in_use: { reason: 'An active key already has this name.', action: 'Choose a different name.' },
  inference_key_name_invalid: { reason: 'The name does not meet the key naming rules.', action: 'Use the format shown under Key name.' },
  inference_key_not_found: { reason: 'This key is no longer active.', action: 'Refresh the list before choosing a key.' },
  deployment_already_running: {
    reason: 'The targeted instances are recorded as running.',
    action: 'No start is needed; inspect status, or stop before starting again.',
  },
  failed_deployment_name_held: {
    reason: 'An earlier failed deployment still owns this name.',
    action: 'Retry its start, replace its configuration at the current revision, or delete it with --stop before reusing the name.',
  },
  'lmcache_unavailable:sleep_clears_cache': {
    reason: 'This engine cannot be verified to preserve LMCache when it parks.',
    action: 'Use an engine installation that preserves LMCache through sleep, or set lmcache to auto or off.',
  },
  admin_required: {
    reason: 'This action needs access from the Keystone box.',
    action: 'Run the administrative command on the box.',
  },
  desktop_scope_refused: {
    reason: 'This desktop authorization does not allow that action.',
    action: 'Ask the role owner for the required desktop scope, or open the full UI.',
  },
  desktop_grant_limit: {
    reason: 'Keystone already has as many desktop authorizations as it allows.',
    action: 'Revoke a desktop authorization you no longer use, then try again.',
  },
  desktop_grant_name_taken: {
    reason: 'A desktop permission with this name already exists.',
    action: 'Choose another name, or revoke the existing permission before creating it again.',
  },
  desktop_action_limit: {
    reason: 'Too many actions from this desktop permission this week.',
    action: 'Wait for the desktop action limit to reset, or open the full UI.',
  },
  desktop_storage_unsafe: {
    reason: 'The desktop credential cannot be stored or read safely here.',
    action: 'Choose a private directory and file owned by the desktop user.',
  },
  sign_in_link_refused: {
    reason: 'This sign-in link cannot be used.',
    action: 'Run `keystone open ui` on the box to create a new link.',
  },
  capability_missing: {
    reason: 'This host does not support the requested action.',
    action: 'Update Keystone on the host and reconnect it.',
  },
  toolchain_missing: {
    reason: 'The host is missing tools needed to install this engine.',
    action: 'Install the engine’s required tools on the host, then detect it again.',
  },
  unauthenticated: {
    reason: 'This browser is not signed in.',
    action: 'Run `keystone open ui` on the box and open the link it prints.',
  },
  origin_refused: {
    reason: 'The request did not come from this Keystone page.',
    action: 'Reload the page from the address Keystone is served on and try again.',
  },
  invalid_request: {
    reason: 'Keystone did not accept the request.',
    action: 'Reload the page and try again. If it keeps happening, the UI and the server may be different versions.',
  },
  unsupported_media_type: {
    reason: 'Keystone did not accept the request format.',
    action: 'Reload the page and try again.',
  },
  identity_conflict: {
    reason: 'The host’s identity does not match what Keystone has on record.',
    action: 'Check which machine you are joining, then create a new invitation for it.',
  },
  host_not_revoked: {
    reason: 'This host is not revoked, so there is nothing to recover.',
    action: 'No action is needed.',
  },
  queue_full: {
    reason: 'Keystone is busy with other requests.',
    action: 'Wait a moment and try again.',
  },
  not_found: {
    reason: 'That item no longer exists.',
    action: 'Go back to the list; it may have been deleted.',
  },
  method_not_allowed: {
    reason: 'Keystone does not offer that action here.',
    action: 'Reload the page; the UI and the server may be different versions.',
  },
  internal: {
    reason: 'Keystone hit an internal error.',
    action: 'Try again. If it keeps happening, check the role’s log on the box.',
  },
  invalid_cursor: {
    reason: 'The live updates could not resume from where they left off.',
    action: 'The page reloads the current state by itself.',
  },
  cursor_expired: {
    reason: 'The live updates were away too long to catch up.',
    action: 'The page reloads the current state by itself.',
  },
  invalid_config: {
    reason: 'The model’s configuration is not valid.',
    action: 'Fix the field named in the details and try again.',
  },
  body_too_large: {
    reason: 'The request is too large.',
    action: 'Shorten the configuration and try again.',
  },
  deadline_exceeded: {
    reason: 'Keystone did not answer in time.',
    action: 'The change may already have happened. Check the current state on the host before trying again.',
  },
  unsupported_capability: {
    reason: 'This Keystone role or host cannot do that.',
    action: 'Upgrade the host or the role, then try again.',
  },
  revision_conflict: {
    reason: 'The model changed since this page loaded.',
    action: 'Review the current version and try again.',
  },
  idempotency_conflict: {
    reason: 'A different request was already sent with this request’s identity.',
    action: 'Start the action again from its button.',
  },
  route_conflict: {
    reason: 'Another model already uses that name.',
    action: 'Pick a different name.',
  },
  runtime_retained: {
    reason: 'The model’s engine is still being cleaned up.',
    action: 'Wait until the model shows stopped, then try again.',
  },
  delete_requires_cleanup: {
    reason: 'The model is still running or still being stopped.',
    action: 'Stop the model, or use Stop and delete, and wait until it shows stopped.',
  },
  reconciliation_required: {
    reason: 'Keystone is still checking what is running.',
    action: 'Wait a moment and try again.',
  },
  checkpoint_digest_pending: {
    reason: 'Keystone is still checking the model’s files.',
    action: 'Wait a moment and try again.',
  },
  checkpoint_mismatch: {
    reason: 'The model’s files do not match the ones recorded for it.',
    action: 'Check the model files on the host, or deploy a new version of the model.',
  },
  // weight_bytes is the weights this instance is sized with, not the source total.
  checkpoint_unusable: {
    reason: 'The model’s memory needs, measured from its files, do not fit this configuration.',
    action: 'Open the details for file-selection guidance, or change the memory limits or placement and save again.',
  },
  // T14 T44 / ADR 0029 §9: placement cannot bypass whole-model GPU sizing.
  llamacpp_split_memory_unsupported: {
    reason: 'This llama.cpp placement needs an explicit budget that meets built-in whole-model sizing.',
    action: 'Declare or raise the GPU memory budget so it holds the whole model, or use a custom engine with measured GPU and RAM resources for a real split on a discrete card.',
  },
  // SPEC §8.2 / ADR 0014 A25: a fixed share keeps its admitted denominator.
  fixed_share_memory_total_changed: {
    reason: 'The host’s memory capacity changed since this model was deployed.',
    action: 'Deploy the model again so its memory share uses the current capacity.',
  },
  model_source_pending: {
    reason: 'The model is still downloading on its host.',
    action: 'Wait for the download to finish, then try again.',
  },
  model_source_failed: {
    reason: 'The model’s download failed on its host.',
    action: 'Fix the model source or the host’s download settings, then save the model again.',
  },
  host_policy_denied: {
    reason: 'The host’s settings do not allow this.',
    action: 'Change the host’s settings on the box, or choose another host.',
  },
  capacity_blocked: {
    reason: 'There is not enough free memory, GPU or port room on the host.',
    action: 'Park or stop another model, or use Make room and start.',
  },
  host_ineligible: {
    reason: 'No allowed host can run this model right now.',
    action: 'Check the hosts’ health on the Hosts page, or allow another host.',
  },
  profile_not_published: {
    reason: 'No allowed host has the engine this model needs.',
    action: 'Add that engine on a host from the Engines page, then save the model again.',
  },
  startup_requires_empty_host: {
    reason: 'The model’s first start needs the whole host, because its memory use is not measured yet.',
    action: 'Use Make room and start to switch the other models out.',
  },
  switch_failed: {
    reason: 'Making room did not finish, so nothing was started.',
    action: 'Try again; models that were not switched out keep serving.',
  },
  still_stopping: {
    reason: 'A stop is still finishing, and new starts wait for it.',
    action: 'Wait until the stop finishes, then start again.',
  },
  // ADR 0047: held starts and explicit Resume.
  startup_held: {
    reason: 'Keystone was started held (`--hold`) and is waiting for explicit Resume.',
    action: 'Inspect waiting work and surviving processes, then run `keystone resume` or click Resume in the web UI.',
  },
  resume_snapshot_changed: {
    reason: 'The held-start snapshot changed before Resume could be applied, so nothing was released.',
    action: 'Refresh status to review the current waiting work, then run Resume again.',
  },
  audit_failed: {
    reason: 'Keystone could not record the Resume audit event, so the role remains held.',
    action: 'Check the role’s state storage and logs, then try Resume again.',
  },
  'host_capability_missing:held_start_v1': {
    reason: 'A connected host does not support held starts (`held_start_v1`).',
    action: 'Upgrade that host before using exact-snapshot distributed Resume, or resume without `--snapshot`.',
  },
  lifecycle_conflict: {
    reason: 'The model’s current state does not allow that action.',
    action: 'Wait for the model to settle, then try again.',
  },
  host_not_found: {
    reason: 'That host is not known to Keystone.',
    action: 'Go back to the Hosts page; it may have been removed.',
  },
  // ADR 0040 (review blocker 2): Edit's `GET …/deployments/{id}/source` for a
  // deployment with no accepted document.
  deployment_not_found: {
    reason: 'That model is no longer deployed.',
    action: 'Go back to Models and refresh the list; it may have been deleted.',
  },
  forbidden: {
    reason: 'This engine log was written in debug mode and is never sent off the host.',
    action: 'Read it on the host itself.',
  },
  observation_stale: {
    reason: 'Keystone does not have a current view of this host.',
    action: 'Check that the host is connected and wait for its details to refresh before starting another change.',
  },
  snapshot_unavailable: {
    reason: 'Keystone could not read its current state.',
    action: 'Wait a moment and try again.',
  },
  // ADR 0040 §§10, 11: host administration.
  shutting_down: {
    reason: 'Keystone is shutting down.',
    action: 'Wait for Keystone to restart and check the current state before trying again.',
  },
  profile_in_use: {
    reason: 'A model still uses this engine profile.',
    action: 'Move or remove the models using this profile before removing it.',
  },
  profile_exists: {
    reason: 'An engine profile already uses that name.',
    action: 'Choose another name, or review the existing profile before changing it.',
  },
  profile_not_found: {
    reason: 'That engine profile no longer exists.',
    action: 'Refresh the engines list and choose an existing profile.',
  },
  publish_rejected: {
    reason: 'The running Keystone role did not accept the engine profile.',
    action: 'Check the host’s engines and configuration before making another change.',
  },
  confirmation_required: {
    reason: 'This engine change needs your approval.',
    action: 'Request a preview, review the command and its effects, then confirm it.',
  },
  custom_manifest_invalid: {
    reason: 'The custom engine manifest is not valid.',
    action: 'Correct the manifest using the details, then request a new preview.',
  },
  engine_unsupported: {
    reason: 'This engine installation does not support the requested setup.',
    action: 'Choose a supported engine installation or change the requested settings.',
  },
  'engine_unavailable_in_release:tensorrt_llm': {
    reason: 'Keystone removed TensorRT-LLM in 0.3.0.',
    action: 'Choose a supported profile for the deployment. To remove the old profile, use the command in Details or edit the host document if it was declared there.',
  },
  host_admin_busy: {
    reason: 'The host is busy with other configuration changes.',
    action: 'Wait for those changes to finish, refresh the host’s details, then try again.',
  },
  reply_too_large: {
    reason: 'The host’s answer was too large to send.',
    action: 'Check the host’s configuration and engines directly before repeating a change.',
  },
  'host_capability_missing:host_admin': {
    reason: 'This host runs an older Keystone that cannot be managed from here.',
    action: 'Update Keystone on the host and restart it, then try again.',
  },
  host_upgrade_required: {
    reason: 'This host runs a Keystone too old to talk to this server.',
    action: 'Update Keystone on the host and restart it, then try again.',
  },
  outcome_unknown: {
    reason: 'The host did not return a confirmed answer, so the change may or may not have happened.',
    action: 'Check the host’s current configuration and engines before trying again.',
  },
  confirmation_stale: {
    reason: 'The host’s details changed after you reviewed the change.',
    action: 'Request a new preview, review it, and confirm again.',
  },
  // ADR 0045: model bundle and registry refusals.
  activation_refused: {
    reason: 'The deployment was created stopped, but starting it was refused.',
    action: 'Inspect the deployment status and host capacity, then start it separately.',
  },
  bundle_already_imported: {
    reason: 'A bundle with this ID is already imported.',
    action: 'Inspect the imported bundle, or re-import explicitly with replace enabled.',
  },
  confirmation_phrase_mismatch: {
    reason: 'The typed confirmation phrase did not match the required bundle and engine identity.',
    action: 'Review the installation disclosure and enter the exact confirmation phrase shown in the preview.',
  },
  bundle_no_engine_spec: {
    reason: 'This bundle variant does not include a declarative engine specification.',
    action: 'Choose a managed variant that declares an engine specification, or register an engine manually.',
  },
  bundle_no_cache_spec: {
    reason: 'This bundle does not declare a top-level cache specification.',
    action: 'Use a bundle with a cache specification, pass an explicit registered cache profile, or deploy with caching disabled.',
  },
  invalid_bundle_cache_spec: {
    reason: 'The bundle cache specification failed validation.',
    action: 'Check the cache specification syntax, pinned SHA-256 digests, and platform fields, then repack the bundle.',
  },
  bundle_not_found: {
    reason: 'No matching bundle was found.',
    action: 'Check the bundle ID and registry name, or import the bundle before planning or deploying it.',
  },
  bundle_outside_keystone: {
    reason: 'This variant is marked outside Keystone and cannot be deployed through Keystone.',
    action: 'Read the bundle documentation for manual instructions, or choose a managed variant.',
  },
  bundle_payload_too_large: {
    reason: 'The bundle payload exceeds the maximum size allowed.',
    action: 'Remove large or weight files from the bundle payload and keep only declarative recipes, patches, and documentation.',
  },
  bundle_payload_too_many_files: {
    reason: 'The bundle exceeds the maximum number of payload files allowed.',
    action: 'Reduce the bundle payload to within the allowed file count and try again.',
  },
  bundle_snapshot_corrupt: {
    reason: 'The retained bundle snapshot failed its integrity check.',
    action: 'Remove and re-import the bundle to build a fresh verified snapshot.',
  },
  git_timeout: {
    reason: 'Reading the Git repository took longer than allowed.',
    action: 'Check network reachability and repository size, then try again.',
  },
  git_unavailable: {
    reason: 'Git is not available on this machine to read the repository.',
    action: 'Install Git 2.37 or newer on the host, then try again.',
  },
  invalid_bundle_deployment: {
    reason: 'The bundle’s deployment file is not a valid portable Keystone deployment.',
    action: 'Review the deployment YAML in the bundle and correct the field named in the details.',
  },
  local_source_staging_required: {
    reason: 'Local directories must be read under the invoking user’s permissions and staged by the CLI.',
    action: 'Run the command from the Keystone CLI on the machine holding that directory.',
  },
  registry_duplicate_bundle_id: {
    reason: 'Two bundles in the same registry share the same bundle ID.',
    action: 'Give each bundle in the registry a unique ID before adding or refreshing it.',
  },
  registry_exists: {
    reason: 'A registry with this name is already configured.',
    action: 'Choose another name, or remove the existing registry first.',
  },
  registry_unpinned: {
    reason: 'This Git registry does not have a pinned commit.',
    action: 'Refresh the registry to pin an explicit commit before importing from it.',
  },
  variant_not_found: {
    reason: 'The bundle does not define a variant with that ID.',
    action: 'Inspect the bundle to see its available variant IDs, then try again.',
  },
  variant_required: {
    reason: 'This bundle defines more than one variant.',
    action: 'Specify which variant you want explicitly; Keystone never substitutes another variant.',
  },
  // ADR 0044: engine installation refusals.
  'host_capability_missing:engine_install_v1': {
    reason: 'This host cannot prepare engines through Keystone.',
    action: 'Upgrade Keystone on the host and restart it before requesting a new preview.',
  },
  'server_capability_missing:engine_install_v1': {
    reason: 'This server cannot prepare engines through Keystone.',
    action: 'Upgrade the management role and restart it before requesting a new preview.',
  },
  invalid_engine_install: {
    reason: 'The engine installation input or its prerequisites are not valid.',
    action: 'Correct the field or prerequisite named in the details, then request a new preview.',
  },
  operation_conflict: {
    reason: 'This operation ID already belongs to a different installation request.',
    action: 'Inspect the existing operation; request a new preview only for a separate installation.',
  },
  operation_not_found: {
    reason: 'The host has no installation operation with that ID.',
    action: 'Check the selected host and the operation ID returned by the preview.',
  },
  install_root_unavailable: {
    reason: 'The role cannot use its selected home-directory installation location.',
    action: 'Provide a protected writable directory under the same user’s home; do not use sudo.',
  },
  python_unavailable: {
    reason: 'The exact Python interpreter declared by the installation is unavailable.',
    action: 'Supply the declared interpreter outside Keystone, then request a new preview.',
  },
  input_staging_full: {
    reason: 'The host has reached its temporary installation input limit.',
    action: 'Inspect existing operations and allow unused inputs to expire before uploading again.',
  },
  input_staging_busy: {
    reason: 'Another request is changing the host’s temporary installation inputs.',
    action: 'Wait for that request to finish, then inspect the operation before trying again.',
  },
  result_limit: {
    reason: 'The installation result is too large to transfer.',
    action: 'Inspect the operation and its completion record on the host.',
  },
  result_digest_mismatch: {
    reason: 'The transferred installation result failed its integrity check.',
    action: 'Read the same operation again; do not start another build.',
  },
  invalid_result_offset: {
    reason: 'The requested result chunk is outside the retained result.',
    action: 'Read the same operation again from the beginning.',
  },
  invalid_list_limit: {
    reason: 'The requested installation list size is outside the allowed range.',
    action: 'Use the default list size or the range named in the details.',
  },
  upload_digest_mismatch: {
    reason: 'The uploaded installation input failed its integrity check.',
    action: 'Check the local file and upload it again before requesting a new preview.',
  },
  upload_offset_mismatch: {
    reason: 'The uploaded chunk does not match the retained input.',
    action: 'Upload the unchanged file from the beginning, then request a new preview.',
  },
  input_limit: {
    reason: 'The installation input exceeds the allowed size or file count.',
    action: 'Reduce the input to the bounds named in the details.',
  },
  invalid_operation_id: {
    reason: 'The installation operation ID is not valid.',
    action: 'Use the exact operation ID returned by the preview.',
  },
  installation_failed: {
    reason: 'The engine installation failed on its host.',
    action: 'Inspect the private completion record on that host, fix the cause and review a new preview before starting another installation.',
  },
  git_version_unsupported: {
    reason: 'The host’s Git cannot safely fetch the installation source.',
    action: 'Provide trusted Git 2.37 or newer outside Keystone, then request a new installation preview. Check the found version in the operation details.',
  },
  // T57–T58 / SPEC §15.3 / ADR 0044: job status exposes worker refusal codes.
  strict_sandbox_unavailable: {
    reason: 'Strict installation prerequisites or verified locked inputs are unavailable.',
    action: 'Provide the required confinement, delegated controls and complete verified lock before reviewing a new preview; strict mode never downgrades automatically.',
  },
  cgroup_kill_unavailable: {
    reason: 'Strict installation prerequisites or verified locked inputs are unavailable.',
    action: 'Provide the required confinement, delegated controls and complete verified lock before reviewing a new preview; strict mode never downgrades automatically.',
  },
  strict_lock_missing: {
    reason: 'Strict installation prerequisites or verified locked inputs are unavailable.',
    action: 'Provide the required confinement, delegated controls and complete verified lock before reviewing a new preview; strict mode never downgrades automatically.',
  },
  locked_archive_missing: {
    reason: 'Strict installation prerequisites or verified locked inputs are unavailable.',
    action: 'Provide the required confinement, delegated controls and complete verified lock before reviewing a new preview; strict mode never downgrades automatically.',
  },
  locked_interpreter_missing: {
    reason: 'Strict installation prerequisites or verified locked inputs are unavailable.',
    action: 'Provide the required confinement, delegated controls and complete verified lock before reviewing a new preview; strict mode never downgrades automatically.',
  },
  locked_tool_not_executable: {
    reason: 'Strict installation prerequisites or verified locked inputs are unavailable.',
    action: 'Provide the required confinement, delegated controls and complete verified lock before reviewing a new preview; strict mode never downgrades automatically.',
  },
  unsafe_locked_path: {
    reason: 'Strict installation prerequisites or verified locked inputs are unavailable.',
    action: 'Provide the required confinement, delegated controls and complete verified lock before reviewing a new preview; strict mode never downgrades automatically.',
  },
  patch_inspection_limit: {
    reason: 'Patch inspection exceeds its bounded read budget.',
    action: 'Use a patch and target within the 8 MiB per-patch and 64 MiB per-job inspection budgets, then review a new preview.',
  },
  cancelled: {
    reason: 'The installation stopped at cancellation or an execution limit.',
    action: 'Inspect the same operation and private host diagnostics before deciding whether to review a new preview with suitable limits.',
  },
  timeout: {
    reason: 'The installation stopped at cancellation or an execution limit.',
    action: 'Inspect the same operation and private host diagnostics before deciding whether to review a new preview with suitable limits.',
  },
  oom: {
    reason: 'The installation stopped at cancellation or an execution limit.',
    action: 'Inspect the same operation and private host diagnostics before deciding whether to review a new preview with suitable limits.',
  },
  disk_limit: {
    reason: 'The installation stopped at cancellation or an execution limit.',
    action: 'Inspect the same operation and private host diagnostics before deciding whether to review a new preview with suitable limits.',
  },
  receipt_limit: {
    reason: 'The installation stopped at cancellation or an execution limit.',
    action: 'Inspect the same operation and private host diagnostics before deciding whether to review a new preview with suitable limits.',
  },
  insufficient_disk_headroom: {
    reason: 'The host cannot establish sufficient installation capacity.',
    action: 'Check available memory, disk space and host observations; Keystone does not evict models for installation.',
  },
  insufficient_memory_headroom: {
    reason: 'The host cannot establish sufficient installation capacity.',
    action: 'Check available memory, disk space and host observations; Keystone does not evict models for installation.',
  },
  memory_headroom_unknown: {
    reason: 'The host cannot establish sufficient installation capacity.',
    action: 'Check available memory, disk space and host observations; Keystone does not evict models for installation.',
  },
  disk_accounting_unknown: {
    reason: 'The host cannot establish sufficient installation capacity.',
    action: 'Check available memory, disk space and host observations; Keystone does not evict models for installation.',
  },
  process_identity_unavailable: {
    reason: 'Keystone cannot prove process ownership or safe cleanup.',
    action: 'Inspect the same operation on its host; do not delete its files or assume its capacity has been released.',
  },
  process_ownership_unknown: {
    reason: 'Keystone cannot prove process ownership or safe cleanup.',
    action: 'Inspect the same operation on its host; do not delete its files or assume its capacity has been released.',
  },
  cgroup_ownership_unknown: {
    reason: 'Keystone cannot prove process ownership or safe cleanup.',
    action: 'Inspect the same operation on its host; do not delete its files or assume its capacity has been released.',
  },
  uninstall_inventory_limit: {
    reason: 'The installation inventory exceeded a safety limit. The details give the measured value and the limit.',
    action: 'Correct the reported limit, then preview and confirm the remaining files in the same installation.',
  },
  uninstall_interrupted: {
    reason: 'Removal stopped before the host verified that the installation directory was gone.',
    action: 'Correct the reported cause, preview the same installation again and confirm the new digest to remove what remains.',
  },
  uninstall_mount_boundary: {
    reason: 'A different filesystem is mounted inside the installation.',
    action: 'Unmount that filesystem, then preview and confirm the same installation again.',
  },
  uninstall_root_changed: {
    reason: 'The directory at the installation path is not the one whose removal began.',
    action: 'Restore the original directory at its recorded path before requesting a new removal preview.',
  },
  uninstall_preflight_failed: {
    reason: 'Keystone cannot prove process ownership or safe cleanup.',
    action: 'Inspect the same operation on its host; do not delete its files or assume its capacity has been released.',
  },
  install_root_busy: {
    reason: 'Another operation holds the installation lock.',
    action: 'Inspect the active operation and wait for it to finish before trying again.',
  },
  operation_busy: {
    reason: 'Another operation holds the installation lock.',
    action: 'Inspect the active operation and wait for it to finish before trying again.',
  },
  interpreter_measurement_timeout: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  interpreter_unavailable: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  interpreter_version_mismatch: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  invalid_python_version: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  missing_prerequisite: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  prerequisite_version_mismatch: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  cuda_toolkit_prerequisite_mismatch: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  invalid_tool: {
    reason: 'An exact interpreter or host tool prerequisite could not be verified.',
    action: 'Check the private host diagnostics and provide the declared prerequisite outside Keystone before reviewing a new preview.',
  },
  download_client_failed: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  download_dns_failed: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  download_failed: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  download_origin_refused: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  download_redirect_refused: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  invalid_mirror_origin: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  invalid_remote_origin: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  remote_origin_unresolved: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  offline_artifact_unavailable: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  offline_copy_failed: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  offline_source_unavailable: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  unsafe_download_destination: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  unsafe_or_oversized_mirror_input: {
    reason: 'A declared input could not be fetched safely.',
    action: 'Inspect the private host diagnostics and declared origin or local input; correct the cause before reviewing a new preview.',
  },
  archive_checksum_mismatch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  archive_compression_ratio: {
    reason: 'A compressed archive expanded past the allowed decompression ratio.',
    action: 'Check the declared archive against the private host diagnostics and review a new preview after replacing it.',
  },
  archive_depth_limit: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  archive_entry_limit: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  artifact_size_mismatch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  artifact_wheel_identity_mismatch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  binary_patch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  duplicate_archive_path: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  invalid_patch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  patch_context_mismatch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  source_path_encoding: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  source_symlink_cycle: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  source_symlink_escape: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  source_tree_hash_mismatch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  corrupt_compressed_archive: {
    reason: 'A compressed archive failed integrity checks during decompression.',
    action: 'Verify the archive source and checksum, then review a new preview before trying again.',
  },
  truncated_archive: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  unsafe_archive: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  unsupported_archive_compression: {
    reason: 'An archive uses a compression format Keystone does not unpack.',
    action: 'Supply an uncompressed POSIX tar archive or a gzip-compressed .tar.gz archive, then review a new preview.',
  },
  unverified_patch: {
    reason: 'An input failed content, identity, path or inspection checks.',
    action: 'Check the declared source, archive or patch against the private host diagnostics; do not bypass the check, and review a new preview after correcting it.',
  },
  declared_build_package_missing: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  declared_build_package_version_mismatch: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  distribution_metadata_missing: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  duplicate_installed_distribution: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  empty_output_manifest: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  installed_engine_missing: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  installed_version_mismatch: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  invalid_installer_report: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  invalid_installer_report_name: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  unexpected_built_wheel: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  command_failed: {
    reason: 'The build or final installed-output inspection failed.',
    action: 'Inspect the private host diagnostics and package metadata; correct the build inputs before reviewing a new preview.',
  },
  blocking_worker_failed: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  empty_argv: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  installation_incomplete: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  invalid_complete_receipt: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  invalid_job_record: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  invalid_receipt_ownership: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  plan_path_outside_receipt: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  stored_plan_mismatch: {
    reason: 'The installation record or worker could not be used safely.',
    action: 'Inspect the same operation and private host diagnostics; do not reconstruct completion evidence or replay the operation.',
  },
  completion_record_unavailable: {
    reason: 'The installation has no valid completion evidence for registration.',
    action: 'Inspect the same operation on its host. Do not recreate its records; if evidence is unavailable, review a separate installation preview.',
  },
  registration_verification_timeout: {
    reason: 'Registration verification exceeded the total add deadline.',
    action: 'Inspect the host’s engines list before trying registration again; do not rebuild the installation merely because verification timed out.',
  },
  registration_verification_cancelled: {
    reason: 'Registration verification was cancelled.',
    action: 'Inspect the host’s engines list before deciding whether to run the separate registration command again.',
  },
  installation_busy: {
    reason: 'The host is initializing a model, changing another installation or recovering an earlier operation.',
    action: 'Check the current operation and wait for it to finish before trying again.',
  },
  installation_in_use: {
    reason: 'The installation is still used by a registered engine, a running process or a parked model.',
    action: 'Stop the deployments that use it and remove its engine registration, then uninstall it again.',
  },
  usage_unavailable: {
    reason: 'Keystone could not confirm whether the installation is still in use, so it was not removed.',
    action: 'Check that the host is connected, then try again.',
  },
  invalid_install_receipt: {
    reason: 'The managed installation’s retained evidence does not match its output or role records.',
    action: 'Use the installation host and the role’s configuration and state directory. Do not repair or recreate receipt records; if evidence is lost, review a separate installation preview.',
  },
  engine_install_accounting: {
    reason: 'Keystone could not record the installation because the host’s answer was incomplete or disagrees with its records.',
    action: 'Check the installation’s status before trying again.',
  },
  agent_unreachable: {
    reason: 'Keystone could not reach the role on the host, so the outcome is unknown.',
    action: 'Check the host’s engines list before trying again.',
  },
  kernel_build_stalled: {
    reason: 'The model’s kernel build stopped making observable progress.',
    action: 'Check the host’s compiler log, cache permissions and available memory, then start the model again after it shows stopped.',
  },
  kernel_build_timeout: {
    reason: 'The model’s kernel build reached its maximum allowed build time.',
    action: 'Check the host’s compiler log and available memory, or raise timeouts.kernel_build within the host limit, then start the model again after it shows stopped.',
  },
  kernel_build_pool_busy: {
    reason: 'Another kernel build or engine installation is currently using this host’s build slot.',
    action: 'Wait for the active build or installation on this host to finish, then try again.',
  },
  'host_capability_missing:kernel_build_phase_v1': {
    reason: 'This host runs an older Keystone that does not support separate kernel-build timing.',
    action: 'Update Keystone on the host and reconnect it, or remove timeouts.kernel_build settings from this deployment.',
  },
  video_not_found: {
    reason: 'That video job was not found.',
    action: 'Check the job ID or start a new video request.',
  },
  // ADR 0051: required, opt-in engine filesystem isolation refusals.
  engine_isolation_value_invalid: {
    reason: 'The isolation value is not supported.',
    action: 'Choose `off` or `files`.',
  },
  'host_capability_missing:engine_isolation_v1': {
    reason: 'This host cannot enforce the isolation launch contract.',
    action: 'Upgrade the host before placing this deployment there.',
  },
  engine_isolation_landlock_unavailable: {
    reason: 'Landlock is missing, disabled or blocked by host policy. The engine was not started.',
    action: 'Ask the administrator to enable Landlock, or set engine_isolation to off.',
  },
  engine_isolation_landlock_abi_too_old: {
    reason: 'The host kernel’s Landlock ABI lacks required truncation protection; files needs ABI 3. The engine was not started.',
    action: 'Use a supporting kernel (Linux 6.2+), or set engine_isolation to off.',
  },
  engine_isolation_no_new_privs_unavailable: {
    reason: 'No-new-privileges could not be set for this launch. The engine was not started.',
    action: 'Correct the host launcher policy and try again.',
  },
  engine_isolation_policy_invalid: {
    reason: 'A path, descriptor or policy fingerprint is undeclared, unsafe or changed. The engine was not started.',
    action: 'Re-resolve the approved path manifest and try again.',
  },
  engine_isolation_gpu_unavailable: {
    reason: 'The selected GPU devices or matching driver files are not available under this isolation policy. The engine was not started.',
    action: 'Correct the selected GPU manifest; do not expose all devices.',
  },
  engine_isolation_source_incomplete: {
    reason: 'The local model source lacks a required artifact. The engine was not started.',
    action: 'Materialize the complete pinned source first.',
  },
  engine_isolation_ipc_unsupported: {
    reason: 'Unrelated host paths or shared-memory locations cannot be excluded for this recipe. The engine was not started.',
    action: 'Use a recipe with a qualified private path, or set engine_isolation to off.',
  },
  engine_isolation_sidecar_unsupported: {
    reason: 'A helper or retained server cannot go through the isolation shim. The engine was not started.',
    action: 'Disable that feature or set engine_isolation to off.',
  },
  engine_isolation_setup_failed: {
    reason: 'Confinement setup or its receipt failed before exec. The engine was not started.',
    action: 'Correct the named setup step and try again; no unconfined retry is made.',
  },
};

// Every code the router envelope carries today
// (crates/keystone-router/src/chat.rs `err` and lib.rs `err_json`).
export const ROUTER_REFUSALS: Record<string, Refusal> = {
  'engine_unavailable_in_release:tensorrt_llm': MANAGEMENT_REFUSALS['engine_unavailable_in_release:tensorrt_llm'],
  startup_held: MANAGEMENT_REFUSALS.startup_held,
  model_building_kernels: {
    reason: 'The model is building kernels and is not serving yet.',
    action: 'Wait for the build to finish and send the request again; check status for progress.',
  },
  deadline_exceeded: {
    reason: 'The request passed its deadline before the answer finished.',
    action: 'The engine may still be working; check the model’s status before deciding whether to send another request.',
  },
  unauthorized: {
    reason: 'The request was not signed in.',
    action: 'Sign in again with `keystone open ui` on the box.',
  },
  request_too_large: {
    reason: 'The request body is too large.',
    action: 'Reduce it below the limit in the details and send it again.',
  },
  invalid_request: {
    reason: 'The model did not accept the request.',
    action: 'Check the message and its settings, then send it again.',
  },
  internal: {
    reason: 'Keystone hit an internal error.',
    action: 'Try again. If it keeps happening, check the role’s log on the box.',
  },
  unknown_model: {
    reason: 'No model with that name exists.',
    action: 'Pick a model from the list.',
  },
  queue_full: {
    reason: 'The model is busy with other requests.',
    action: 'Wait a moment and send it again.',
  },
  unsupported_parameter: {
    reason: 'The model’s engine does not support one of the request’s settings.',
    action: 'Remove that setting and send it again.',
  },
  cache_salt_unsupported: {
    reason: 'The model’s engine cannot keep this request’s cache separate.',
    action: 'Send it without the cache setting.',
  },
  cache_salt_required: {
    reason: 'This zero-retention model requires a per-request cache salt.',
    action: 'Include a non-empty cache_salt with the request and try again.',
  },
  api_mismatch: {
    reason: 'This model answers a different kind of request.',
    action: 'Choose a model that supports this kind of request.',
  },
  unsupported: {
    reason: 'The model’s engine cannot answer this kind of request.',
    action: 'Choose another model.',
  },
  insufficient_resources: {
    reason: 'There is not enough room on the host to start the model.',
    action: 'Park or stop another model, then send it again.',
  },
  conflict: {
    reason: 'The model is changing state.',
    action: 'Wait for it to settle, then send it again.',
  },
  deployment_stopped: {
    reason: 'The model is stopped.',
    action: 'Start the model, then send it again.',
  },
  deployment_inactive: {
    reason: 'The model only starts when you start it.',
    action: 'Start the model, then send it again.',
  },
  activation_uncertain: {
    reason: 'The model may still be starting.',
    action: 'Wait a moment and send it again.',
  },
  activation_failed: {
    reason: 'The model failed to start.',
    action: 'Open the model’s page to see why.',
  },
  unavailable: {
    reason: 'The model is not serving right now.',
    action: 'Wait a moment and send it again.',
  },
  shutting_down: {
    reason: 'The model’s engine is shutting down.',
    action: 'Wait a moment and send it again.',
  },
  engine_rejected: {
    reason: 'The model’s engine rejected the request.',
    action: 'Check the details, adjust the message or its settings, and send it again.',
  },
  engine_error: {
    reason: 'The model’s engine answered with an error.',
    action: 'Open the model’s page and check its engine log.',
  },
  input_unsupported: {
    reason: 'This model does not accept one of the inputs you attached.',
    action: 'Remove the unsupported input and send the request again.',
  },
  video_not_found: {
    reason: 'That video job was not found.',
    action: 'Start a new video request.',
  },
  video_not_ready: {
    reason: 'The video is not ready to play yet.',
    action: 'Wait for generation to finish, then try again.',
  },
  video_expired: {
    reason: 'That video expired or was deleted.',
    action: 'Generate a new video.',
  },
  video_storage_full: {
    reason: 'The server’s temporary video storage is full.',
    action: 'Delete an older video or wait for it to expire, then try again.',
  },
  video_callback_disabled: {
    reason: 'Completion callbacks are turned off on this server.',
    action: 'Send the request without a callback URL, or enable callbacks in the server configuration.',
  },
  video_callback_disallowed: {
    reason: 'That callback URL is not allowed by the server’s callback settings.',
    action: 'Use an allowed HTTPS callback host, or send the request without a callback URL.',
  },
};

export interface RefusalText {
  reason: string;
  action: string | null;
  // The server's own message, shown under "Details".
  details: string;
}

// The server's message is the fallback for a code this table does not know.
export function describeRefusal(error: { code: string | null; message: string; envelope: 'management' | 'router' | 'none' }): RefusalText {
  const table = error.envelope === 'router' ? ROUTER_REFUSALS : MANAGEMENT_REFUSALS;
  const known = error.code !== null && Object.hasOwn(table, error.code) ? table[error.code] : undefined;
  if (known) {
    return { reason: known.reason, action: known.action, details: error.message };
  }
  return { reason: error.message || 'Keystone refused the request.', action: null, details: error.message };
}

// ADR 0040 §9: why a fit check could not decide, in guide wording.
export const UNKNOWN_FIT_REASONS: Record<string, string> = {
  host_offline: 'The host is not connected, so Keystone cannot tell whether the model fits.',
  no_observations: 'The host has not reported its memory yet, so Keystone cannot tell whether the model fits.',
  weights_unknown: 'The model’s size is not known until it is measured on the host, so Keystone cannot tell whether it fits.',
  llamacpp_launch_weights_unknown: 'The GGUF files llama.cpp will load have not been measured yet, so Keystone cannot tell whether the model fits.',
};
