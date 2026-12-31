# Status: ADR 0061 accepted — Magnitude (`magnitude-engine`) as a first-class native engine — 2026-12-30 (branch `docs/adr-0061-magnitude-engine`)

Accepted [ADR 0061](../design/adr/0061-magnitude-engine.md) (owner decisions
2026-12-30) to add Magnitude (`magnitude-engine`, Apache-2.0) as a first-class
`restart_only` native engine in Keystone, targeting Elastic Quants (`EQ1`–`EQ4`),
continuous batching, native speculative decoding (`dflash2`/`dspark`/`mtp`), and native
`cache_salt` prefix-cache partitioning. Also amends [ADR 0019](../design/adr/0019-discrete-gpu-and-network-endpoint.md)
§2 to lower the auto-derived discrete GPU `free_reserve` floor from `max(1 GiB, 8%)` to
`max(384 MiB, 5%)` so 8 GiB discrete cards expose `~7.60 GiB` `managed_limit` while live
NVML availability continues to guard workstation headroom. Based on an upstream source
audit of `magnitudedev/magnitude` commit `1691bf504ded3b44e77471c876579bf64304a24b` and a
local discrete-GPU exploration of the shared `magnitude-serving` / `magnitude-executor`
runtime (`0.1.0+src.8aa3c12e`). No runtime code changed in this pull request; Slices
1–4 and live qualification rows `MG1`–`MG10` remain owed. Pre-ADR exploration and
documentation checks are not qualification.

# Release note: none
