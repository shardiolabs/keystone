<script lang="ts">
  import { onMount } from 'svelte';
  import ConfirmDialog from '../../components/ConfirmDialog.svelte';
  import Refusal from '../../components/Refusal.svelte';
  import { ApiError } from '../../lib/api';
  import {
    addGitRegistry,
    formatAge,
    formatProvenance,
    importGitBundle,
    importRegistryBundle,
    listBundles,
    listRegistries,
    refreshGitRegistry,
    removeBundle,
    removeRegistry,
    showBundle,
    type BundleListResponse,
    type BundleShowResponse,
    type DiscoveredBundleEntry,
    type ImportedBundleSummary,
    type RegistryRefreshDiff,
    type RegistryView,
  } from '../../lib/bundles';
  import { lostResponse } from '../../lib/operate';
  import { readEngines, readHosts, type EngineRow, type HostRow } from '../../lib/reads';
  import BundleDetail from './BundleDetail.svelte';

  let registries = $state<RegistryView[]>([]);
  let bundles = $state<BundleListResponse>({ imported: [], discovered: [], collisions: [] });
  let hosts = $state<HostRow[]>([]);
  let engines = $state<EngineRow[]>([]);
  let loaded = $state(false);
  let busy = $state(false);
  let error = $state<ApiError | null>(null);

  // Registry filter + forms
  let registryFilter = $state('');
  let newRegName = $state('');
  let newRegUrl = $state('');
  let newRegRef = $state('');
  let newRegPath = $state('');

  let gitUrl = $state('');
  let gitRef = $state('');
  let gitPath = $state('');
  // Scoped ONLY to the direct Git URL import form; never governs discovered list clicks.
  let replaceGitImport = $state(false);

  // Feedback notices & inspection / selection state
  let refreshNotice = $state<{ name: string; diff: RegistryRefreshDiff } | null>(null);
  let statusMessage = $state<string | null>(null);
  let inspected = $state<BundleShowResponse | null>(null);
  let activeBundle = $state<ImportedBundleSummary | null>(null);

  // Separate confirmation dialogs for removing a registry, removing a bundle,
  // or explicitly replacing an already-imported bundle from a Git registry.
  let registryToRemove = $state<RegistryView | null>(null);
  let bundleToRemove = $state<ImportedBundleSummary | null>(null);
  let entryToReplace = $state<DiscoveredBundleEntry | null>(null);

  const importedById = $derived(new Map(bundles.imported.map((b) => [b.id, b])));

  async function act(run: () => Promise<void>): Promise<void> {
    if (busy) return;
    busy = true;
    error = null;
    try {
      await run();
    } catch (e) {
      error = e instanceof ApiError ? e : lostResponse();
    } finally {
      busy = false;
    }
  }

  function loadAll(): Promise<void> {
    return act(async () => {
      const [regList, bundleList, hostList, engineList] = await Promise.all([
        listRegistries(),
        listBundles(registryFilter || undefined),
        readHosts().catch(() => [] as HostRow[]),
        readEngines().catch(() => [] as EngineRow[]),
      ]);
      registries = regList;
      bundles = bundleList;
      hosts = hostList;
      engines = engineList;
      if (activeBundle) {
        const refreshed = bundleList.imported.find((b) => b.id === activeBundle?.id);
        if (refreshed) {
          activeBundle = refreshed;
        } else if (!registryFilter) {
          activeBundle = null;
        }
      }
      loaded = true;
    });
  }

  onMount(() => {
    void loadAll();
  });

  function onAddRegistry(): Promise<void> {
    return act(async () => {
      await addGitRegistry({
        name: newRegName.trim(),
        source: newRegUrl.trim(),
        ref: newRegRef.trim() || undefined,
        path: newRegPath.trim() || undefined,
      });
      newRegName = '';
      newRegUrl = '';
      newRegRef = '';
      newRegPath = '';
      statusMessage = 'Git registry added (unsigned) and pinned to its resolved commit.';
      const [regList, bundleList] = await Promise.all([
        listRegistries(),
        listBundles(registryFilter || undefined),
      ]);
      registries = regList;
      bundles = bundleList;
    });
  }

  function onRefreshRegistry(reg: RegistryView): Promise<void> {
    return act(async () => {
      const res = await refreshGitRegistry(reg.name);
      refreshNotice = { name: reg.name, diff: res.diff };
      const [regList, bundleList] = await Promise.all([
        listRegistries(),
        listBundles(registryFilter || undefined),
      ]);
      registries = regList;
      bundles = bundleList;
    });
  }

  function confirmRemoveRegistry(): void {
    const reg = registryToRemove;
    registryToRemove = null;
    if (!reg) return;
    void act(async () => {
      const res = await removeRegistry(reg.name);
      statusMessage = res.note;
      if (registryFilter === reg.name) registryFilter = '';
      const [regList, bundleList] = await Promise.all([
        listRegistries(),
        listBundles(registryFilter || undefined),
      ]);
      registries = regList;
      bundles = bundleList;
    });
  }

  function onImportGit(): Promise<void> {
    return act(async () => {
      const res = await importGitBundle({
        url: gitUrl.trim(),
        ref: gitRef.trim() || undefined,
        path: gitPath.trim() || undefined,
        replace: replaceGitImport,
      });
      gitUrl = '';
      gitRef = '';
      gitPath = '';
      replaceGitImport = false;
      statusMessage = `Imported ${res.bundle.id} into an immutable snapshot (${res.bundle.bundle_digest}).`;
      bundles = await listBundles(registryFilter || undefined);
      activeBundle = bundles.imported.find((b) => b.id === res.bundle.id) ?? activeBundle;
    });
  }

  function onInspectDiscovered(entry: DiscoveredBundleEntry): Promise<void> {
    return act(async () => {
      inspected = await showBundle(entry.id, entry.registry);
    });
  }

  function onImportFromRegistry(entry: DiscoveredBundleEntry, replace = false): Promise<void> {
    return act(async () => {
      const res = await importRegistryBundle({
        registry: entry.registry,
        bundle_id: entry.id,
        replace,
      });
      statusMessage = `Imported ${res.bundle.id} from ${entry.registry} (${res.bundle.bundle_digest}).`;
      bundles = await listBundles(registryFilter || undefined);
      activeBundle = bundles.imported.find((b) => b.id === res.bundle.id) ?? activeBundle;
    });
  }

  function confirmReplaceFromRegistry(): void {
    const entry = entryToReplace;
    entryToReplace = null;
    if (!entry) return;
    void onImportFromRegistry(entry, true);
  }

  function confirmRemoveBundle(): void {
    const target = bundleToRemove;
    bundleToRemove = null;
    if (!target) return;
    void act(async () => {
      const res = await removeBundle(target.id);
      statusMessage = res.note;
      if (activeBundle?.id === target.id) activeBundle = null;
      bundles = await listBundles(registryFilter || undefined);
    });
  }

  function onFilterChange(): void {
    void act(async () => {
      bundles = await listBundles(registryFilter || undefined);
    });
  }

  function managementLabel(entry: DiscoveredBundleEntry): string {
    if (entry.has_managed_variant && entry.has_outside_variant) return 'managed + outside';
    if (entry.has_managed_variant) return 'managed';
    if (entry.has_outside_variant) return 'outside_keystone';
    return 'unknown';
  }
</script>

<section class="page">
  <header class="page-head">
    <div>
      <h1>Bundles &amp; registries</h1>
      <p class="muted">
        Discover unsigned model recipes from registries you add, import immutable snapshots, and confirm installation,
        registration, and deployment as three separate steps.
      </p>
    </div>
    <button type="button" disabled={busy} onclick={loadAll}>Refresh</button>
  </header>

  {#if error}
    <Refusal {error} />
  {/if}

  {#if statusMessage}
    <aside class="notice" role="status">{statusMessage}</aside>
  {/if}

  {#if refreshNotice}
    <aside class="notice" role="status">
      <strong>Refreshed registry {refreshNotice.name} (unsigned)</strong>
      <p>
        {#if refreshNotice.diff.old_commit || refreshNotice.diff.new_commit}
          Commit: <code>{refreshNotice.diff.old_commit?.slice(0, 12) ?? '-'}</code> →
          <code>{refreshNotice.diff.new_commit?.slice(0, 12) ?? '-'}</code>.
        {/if}
        Added: {refreshNotice.diff.added.join(', ') || 'none'};
        Changed: {refreshNotice.diff.changed.join(', ') || 'none'};
        Removed: {refreshNotice.diff.removed.join(', ') || 'none'}.
      </p>
      <p class="muted">Imported bundle snapshots, installed engines, and deployments were not modified.</p>
    </aside>
  {/if}

  {#if loaded}
    <section class="block">
      <h2>Registries</h2>
      <p class="muted">
        Every registry is explicitly added by you and is <strong>unsigned</strong>. Local directory registries are scanned
        under your local user with <code>keystone registry add &lt;DIR&gt; --name &lt;NAME&gt;</code>.
      </p>

      <form
        class="inline-form"
        onsubmit={(e) => {
          e.preventDefault();
          if (newRegName.trim() && newRegUrl.trim()) void onAddRegistry();
        }}
      >
        <label>
          Name
          <input bind:value={newRegName} placeholder="e.g. recipes" autocomplete="off" />
        </label>
        <label>
          Git URL (https:// or ssh://)
          <input bind:value={newRegUrl} placeholder="https://example.org/bundles.git" autocomplete="off" />
        </label>
        <label>
          Ref (optional)
          <input bind:value={newRegRef} placeholder="main" autocomplete="off" />
        </label>
        <label>
          Subdirectory (optional)
          <input bind:value={newRegPath} placeholder="e.g. llamacpp" autocomplete="off" />
        </label>
        <button
          type="submit"
          class="primary"
          disabled={busy || !newRegName.trim() || !newRegUrl.trim()}
        >
          Add Git registry
        </button>
      </form>

      {#if registries.length === 0}
        <p class="muted">No registries configured yet.</p>
      {:else}
        <ul class="rows">
          {#each registries as reg (reg.name)}
            <li>
              <div class="row-main">
                <strong>{reg.name}</strong>
                <span class="badge">{reg.kind}</span>
                <span class="badge warn">unsigned</span>
                {#if reg.stale}<span class="badge warn">stale</span>{/if}
                <div class="muted">
                  Source: <code>{reg.source}</code>{#if reg.path} (path <code>{reg.path}</code>){/if} — {reg.bundle_count} bundles — refreshed {formatAge(reg.age_ms)}
                  {#if reg.pinned_commit}
                    — pinned <code>{reg.pinned_commit.slice(0, 12)}</code>
                  {:else if reg.observed_head}
                    — observed HEAD <code>{reg.observed_head.slice(0, 12)}</code>{reg.observed_dirty ? ' (dirty)' : ''} (informational)
                  {/if}
                </div>
              </div>
              <div class="row-actions">
                {#if reg.kind === 'git'}
                  <button type="button" disabled={busy} onclick={() => onRefreshRegistry(reg)}>
                    Refresh pin
                  </button>
                {:else}
                  <small class="muted">CLI: <code>keystone registry refresh {reg.name}</code></small>
                {/if}
                <button
                  type="button"
                  disabled={busy}
                  aria-label={`Remove registry ${reg.name}`}
                  onclick={() => (registryToRemove = reg)}
                >
                  Remove
                </button>
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    </section>

    <section class="block">
      <h2>Import bundle from Git</h2>
      <form
        class="inline-form"
        onsubmit={(e) => {
          e.preventDefault();
          if (gitUrl.trim()) void onImportGit();
        }}
      >
        <label>
          Git URL
          <input bind:value={gitUrl} placeholder="https://example.org/model-bundle.git" autocomplete="off" />
        </label>
        <label>
          Ref (optional)
          <input bind:value={gitRef} placeholder="main" autocomplete="off" />
        </label>
        <label>
          Subdirectory (optional)
          <input bind:value={gitPath} placeholder="bundles/small" autocomplete="off" />
        </label>
        <label class="checkbox">
          <input type="checkbox" bind:checked={replaceGitImport} />
          <span>Replace existing snapshot for this direct Git import</span>
        </label>
        <button type="submit" class="primary" disabled={busy || !gitUrl.trim()}>
          Import snapshot
        </button>
      </form>
    </section>

    {#if bundles.collisions.length > 0}
      <aside class="notice warn" role="status">
        <strong>Cross-registry bundle ID collisions (never merged)</strong>
        <ul>
          {#each bundles.collisions as col (col.id)}
            <li>
              <code>{col.id}</code>:
              {#each col.sources as src, idx (`${src.registry}-${idx}`)}
                {#if idx > 0}, {/if}
                <strong>{src.registry}</strong> (<code>{src.bundle_digest.slice(0, 19)}</code>)
              {/each}
            </li>
          {/each}
        </ul>
      </aside>
    {/if}

    <section class="block">
      <div class="section-bar">
        <h2>Imported snapshots</h2>
        <label class="filter">
          Filter by registry
          <select bind:value={registryFilter} onchange={onFilterChange}>
            <option value="">All registries</option>
            {#each registries as reg (reg.name)}
              <option value={reg.name}>{reg.name}</option>
            {/each}
          </select>
        </label>
      </div>

      {#if bundles.imported.length === 0}
        <p class="muted">No bundles imported yet.</p>
      {:else}
        <ul class="rows">
          {#each bundles.imported as item (item.id)}
            <li>
              <div class="row-main">
                <strong>{item.id}</strong>
                <span class="badge warn">unsigned</span>
                <span class="badge">{item.source_kind}</span>
                {#if item.registry_name}<span class="badge">{item.registry_name}</span>{/if}
                {#if item.description}<div>{item.description}</div>{/if}
                <div class="muted">
                  Digest: <code>{item.bundle_digest}</code> — {formatProvenance(item.source)}
                </div>
              </div>
              <div class="row-actions">
                <button type="button" class="primary" disabled={busy} onclick={() => (activeBundle = item)}>
                  Plan &amp; act
                </button>
                <button
                  type="button"
                  disabled={busy}
                  aria-label={`Remove bundle ${item.id}`}
                  onclick={() => (bundleToRemove = item)}
                >
                  Remove
                </button>
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    </section>

    <section class="block">
      <h2>Discovered in registries</h2>
      {#if bundles.discovered.length === 0}
        <p class="muted">No discovered registry bundles.</p>
      {:else}
        <ul class="rows">
          {#each bundles.discovered as entry (entry.selector)}
            <li>
              <div class="row-main">
                <strong>{entry.selector}</strong>
                <span class="badge warn">unsigned</span>
                <span class="badge">{managementLabel(entry)}</span>
                {#if entry.stale}<span class="badge warn">stale listing</span>{/if}
                <div>{entry.description}</div>
                <div class="muted">
                  Publisher claim (unverified): {entry.publisher_claim} — Licence: {entry.license_bundle} / {entry.license_model}
                  — Digest: <code>{entry.bundle_digest.slice(0, 19)}…</code>
                </div>
              </div>
              <div class="row-actions">
                <button type="button" disabled={busy} onclick={() => onInspectDiscovered(entry)}>
                  Inspect
                </button>
                {#if entry.registry_kind === 'git'}
                  {#if importedById.has(entry.id)}
                    <button type="button" disabled={busy} onclick={() => (entryToReplace = entry)}>
                      Replace snapshot…
                    </button>
                  {:else}
                    <button type="button" class="primary" disabled={busy} onclick={() => onImportFromRegistry(entry, false)}>
                      Import
                    </button>
                  {/if}
                {:else}
                  <small class="muted">CLI: <code>keystone bundle add {entry.selector}</code></small>
                {/if}
              </div>
            </li>
          {/each}
        </ul>
      {/if}

      {#if inspected && !inspected.imported}
        <aside class="notice" aria-label="Inspected registry bundle">
          <div class="section-bar">
            <strong>{inspected.registry}/{inspected.bundle.id} (unsigned, not imported)</strong>
            <button type="button" onclick={() => (inspected = null)}>Close</button>
          </div>
          <p>{inspected.bundle.description}</p>
          <p class="muted">
            Publisher claim (unverified): {inspected.bundle.publisher_claim};
            Source: <code>{inspected.registry_source}</code>;
            Digest: <code>{inspected.bundle.bundle_digest}</code>
          </p>
          <ul>
            {#each inspected.bundle.variants as v (v.id)}
              <li>
                <code>{v.id}</code> — <strong>{v.management}</strong> ({v.os}/{v.arch})
                {#if v.reason} — {v.reason}{/if}
              </li>
            {/each}
          </ul>
        </aside>
      {/if}
    </section>

    {#if activeBundle}
      {#key activeBundle.id}
        <BundleDetail bundle={activeBundle} {hosts} {engines} onclose={() => (activeBundle = null)} />
      {/key}
    {/if}
  {:else if !error}
    <p class="muted">Reading registries and bundles…</p>
  {/if}

  <ConfirmDialog
    open={entryToReplace !== null}
    title={`Replace imported snapshot for ${entryToReplace?.id ?? ''}?`}
    confirmLabel="Replace snapshot"
    onconfirm={confirmReplaceFromRegistry}
    oncancel={() => (entryToReplace = null)}
  >
    {#if entryToReplace}
      {@const existing = importedById.get(entryToReplace.id)}
      <p>
        Imports <code>{entryToReplace.selector}</code> (<code>{entryToReplace.bundle_digest}</code>) to replace the currently imported snapshot
        {#if existing}
          from <strong>{existing.registry_name ?? existing.source_kind}</strong> (<code>{existing.bundle_digest}</code>)
        {/if}.
      </p>
      {#if existing && existing.bundle_digest === entryToReplace.bundle_digest}
        <p class="muted">Content digests are identical; replacing updates only the recorded source provenance.</p>
      {/if}
      <p class="muted">Existing deployments and installed engines are not modified; old plan confirmation digests become stale.</p>
    {/if}
  </ConfirmDialog>

  <ConfirmDialog
    open={registryToRemove !== null}
    title={`Remove registry ${registryToRemove?.name ?? ''}?`}
    confirmLabel="Remove registry"
    onconfirm={confirmRemoveRegistry}
    oncancel={() => (registryToRemove = null)}
  >
    <p>
      Removes only this discovery registration. Already imported bundle snapshots, installed engines, and deployments are kept.
    </p>
  </ConfirmDialog>

  <ConfirmDialog
    open={bundleToRemove !== null}
    title={`Remove imported bundle ${bundleToRemove?.id ?? ''}?`}
    confirmLabel="Remove bundle"
    onconfirm={confirmRemoveBundle}
    oncancel={() => (bundleToRemove = null)}
  >
    <p>
      Removes only the imported bundle metadata and its unreferenced snapshot. Existing deployments, installed engines, and model weights are not removed.
    </p>
  </ConfirmDialog>
</section>

<style>
  .page { max-width: 66rem; }
  .page-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; }
  .page-head h1 { margin: 0; }
  .block { margin-top: 2rem; }
  .section-bar { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
  .inline-form { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 0.75rem; margin: 0.75rem 0 1rem; }
  label { display: flex; flex-direction: column; gap: 0.25rem; font-size: 0.875rem; }
  label.filter { flex-direction: row; align-items: center; gap: 0.5rem; }
  label.checkbox { flex-direction: row; align-items: center; gap: 0.45rem; }
  input, select {
    font: inherit;
    color: var(--keystone-text);
    background: var(--keystone-bg);
    border: 1px solid var(--keystone-rule);
    border-radius: 6px;
    padding: 0.45rem 0.65rem;
  }
  .rows { list-style: none; padding: 0; margin: 0; }
  .rows li {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 1rem;
    padding: 0.85rem 0;
    border-top: 1px solid var(--keystone-rule);
  }
  .row-main { min-width: 0; overflow-wrap: anywhere; display: flex; flex-direction: column; gap: 0.25rem; }
  .row-actions { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; flex-shrink: 0; }
  .badge {
    display: inline-block;
    width: fit-content;
    padding: 0.1rem 0.45rem;
    border-radius: 999px;
    font-size: 0.75rem;
    border: 1px solid var(--keystone-rule);
    margin-right: 0.25rem;
  }
  .badge.warn { border-color: var(--keystone-warn, #b45309); }
  .notice {
    margin-top: 1rem;
    padding: 0.9rem 1rem;
    border-left: 3px solid var(--keystone-accent);
    background: var(--keystone-surface);
  }
  .notice.warn { border-left-color: var(--keystone-warn, #b45309); }
  .muted { color: var(--keystone-muted); }
</style>
