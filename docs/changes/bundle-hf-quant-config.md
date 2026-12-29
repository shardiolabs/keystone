# Status:

- Fixed false-positive Hugging Face token rejection in portable bundle deployment validation (`check_no_embedded_credentials`) so ModelOpt/NVFP4 file lists naming `hf_quant_config.json` are accepted while real `hf_<alphanumeric>` tokens remain refused.

# Release note:

### Fixed

- Portable bundle validation no longer misidentifies `hf_quant_config.json` in `model.source.files` as an embedded Hugging Face access token.
