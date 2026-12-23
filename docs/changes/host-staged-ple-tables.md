# Host-staged PLE table accounting on discrete GPUs

## Summary

Checkpoints with per-layer n-gram embedding tables
(`*.ple_embedding.ngram_embedding.shard_<n>.{weight,scales,biases}`, e.g.
Qwen4-35B-A3B at 19.07 GiB) can stage those tables in host RAM instead of GPU
VRAM on discrete GPUs:

- **vLLM** stages `qwen4_exp` PLE tables in host RAM by default
  (`host_staged_embedding`), unless `--engram-config` overrides it
  (`cpu_offload: false`, `disk_offload: true`, nonzero `peer_group_size`, or
  an unparseable value — fail-closed).
- **SGLang** stages PLE tables in pinned host RAM when `--ple-offload-embedding`
  or a non-`file` `--ple-offload-backend` (such as `pinned`) is set without
  `--no-ple-offload-embedding`, or when `--engram-config` sets
  `"placement": "cpu"`.

## Behaviour

- On **discrete GPUs** with a distinct `system` host RAM domain, Keystone
  deducts the host-staged table share from GPU VRAM (`DiskTables { cache_bytes: 0, host_staged: true }`)
  and adds the host's table share to `system` RAM (`steady`, `with_copy`, and
  `Deep` `parked`, while `RestartOnly` parked stays `0`). Group members charge
  only their rank share; local multi-GPU TP charges the table once per host.
- On **unified memory** (e.g. GB10), host RAM and GPU share one pool, so full
  weights + PLE stay charged to the unified pool unchanged.
- `default_residency_with_host_tables` accounts for `host_tables` when choosing
  between `host_backed`, `deep`, and `restart_only`, and explicit `deep`
  residency verifies that the distinct `system` domain has parked room for
  `4 GiB + host_tables`.
- Added the `host_staged_tables` protocol capability and `SingleLaunchPlan.host_staged_tables`
  marker (field 23) so older agents refuse host-staged plans cleanly before
  dispatch and older servers continue to re-resolve with legacy full-VRAM sizing.
