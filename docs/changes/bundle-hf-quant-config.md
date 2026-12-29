# Status: Accept `hf_quant_config.json` in portable bundle deployments — 2026-12-28 (branch `fix/bundle-hf-quant-config-false-positive`)

Fixed a false-positive credential rejection in portable bundle deployment
validation (`check_no_embedded_credentials` in
`crates/keystone-config/src/bundle.rs`, [ADR 0045](../design/adr/0045-bundles-and-registries.md)):

- Replaced the naive `s.starts_with("hf_") && s.len() >= 20` check with a
  boundary-aware `contains_hf_token` scanner that rejects Hugging Face access
  tokens (`hf_` followed by at least 17 ASCII alphanumeric characters) and
  Hugging Face OAuth tokens (`hf_oauth_` followed by non-whitespace token text)
  whether standalone, whitespace/punctuation-wrapped, or embedded inside
  flags/URLs/headers, while allowing ModelOpt/NVFP4 checkpoint filenames such
  as `hf_quant_config.json` and nested paths containing it.
- Added unit tests (`credential_screen_tests`) covering standalone and nested
  `hf_quant_config.json` through `inspect_portable_deployment`, the 16/17
  character boundary, trailing newline/space/comma, leading space, embedded
  CLI/URL/header tokens, `hf_oauth_` tokens, and literal credential keys
  (failing before for `hf_quant_config.json`, passing after).
- Verified with `scripts/assemble-changes.sh 0.7.0 --dry-run` and
  `scripts/ci-local.sh --deep`. **CPU and Fake-engine tests are not
  qualification.** No native engine launch behavior changed.

# Release note: Fixes

- **Portable bundle validation accepts `hf_quant_config.json`.** ModelOpt and
  NVFP4 portable bundle deployments listing `hf_quant_config.json` are no
  longer refused as embedded Hugging Face tokens, while `hf_` and `hf_oauth_`
  access tokens remain rejected.
