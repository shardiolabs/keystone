//! ADR 0061: Magnitude's standalone `magnitude-engine` binary, as a first-class
//! native engine.
//!
//! Registration constants shared by `engine add`, the roles' own installations,
//! and the listings: the executable name, the sibling `runtime/` NVRTC directory,
//! the version line `--version` writes (with `install_receipt` / `unversioned`
//! fallback), the build fingerprint, the option tables of ADR 0061 §5 (audited
//! against `magnitudedev/magnitude` commit `1691bf504ded3b44e77471c876579bf64304a24b`,
//! `inference/engine/cli/src/main.rs`), KV codecs, speculative decoding methods,
//! and the refused environment names of the closed launch environment.
use crate::engine_policy::Sensitivity;

/// ADR 0061 §1, §14: runtime execution (`crates/keystone-adapters/src/magnitude/`
/// and host agent launch wiring) lands in Slice 3. While `false`, agents do not
/// advertise `magnitude_engine_v1` in `Connect.capabilities`, while command
/// gating and `is_gate_refusal` already recognise the capability.
pub const RUNTIME_EXECUTION_IMPLEMENTED: bool = false;

/// ADR 0061 §1 / ADR 0017: negotiated capability required on hosts placing a
/// `magnitude` deployment.
pub const HOST_CAPABILITY: &str = "magnitude_engine_v1";

/// ADR 0061 §1 / ADR 0017: closed placement refusal when a target host does
/// not advertise `magnitude_engine_v1`.
pub const HOST_CAPABILITY_MISSING: &str = "host_capability_missing:magnitude_engine_v1";

/// ADR 0061 §2: the executable `engine detect` and `engine add` look for.
pub const EXECUTABLE: &str = "magnitude-engine";

/// ADR 0061 §2: the directory beside `bin/` that holds `libnvrtc.so.<major>`
/// and `libnvrtc-builtins.so.<major>.<minor>` (`seismic/backends/cuda/src/nvrtc.rs`).
pub const RUNTIME_DIR: &str = "runtime";

/// ADR 0061 §7: undeclared `timeouts.initialize` floor so cold first-run
/// in-process NVRTC kernel autotuning (~99 s observed) does not trip a short
/// default timeout.
pub const DEFAULT_INITIALIZE_FLOOR_SECONDS: u64 = 300;

/// ADR 0061 §4: valid `engine_config.magnitude.kv_codec` values
/// (`--kv-codec dense|affine-k8v4`).
pub const KV_CODECS: &[&str] = &["dense", "affine-k8v4"];

/// ADR 0061 §5: valid `--method` values (`inference/engine/cli/src/main.rs`).
pub const METHODS: &[&str] = &[
    "auto", "plain", "mtp", "dflash", "dspark", "dflash2", "lilicorr",
];

const MAX_VERSION_LEN: usize = 128;
const MAX_COMMIT_LEN: usize = 64;

/// ADR 0061 §2: what a packaged `magnitude-engine --version` reports:
/// `magnitude-engine <version>+<commit>` (or `magnitude-engine <version>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagnitudeBuild {
    pub version: String,
    pub commit: String,
}

fn version_token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_VERSION_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn commit_token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_COMMIT_LEN
        && text.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl MagnitudeBuild {
    /// Parse `magnitude-engine <version>[+<commit>]` from stdout or stderr.
    pub fn parse_version_output(text: &str) -> Option<Self> {
        text.lines()
            .map(str::trim)
            .find_map(|line| line.strip_prefix("magnitude-engine "))
            .and_then(|rest| Self::from_fingerprint(rest.trim()))
    }

    /// ADR 0061 §2: the profile's `build_fingerprint`, `<v>+<h>` when a commit
    /// is present, otherwise `<v>`.
    pub fn fingerprint(&self) -> String {
        if self.commit.is_empty() {
            self.version.clone()
        } else {
            format!("{}+{}", self.version, self.commit)
        }
    }

    /// Parse a stored `build_fingerprint` (`<v>+<h>` or `<v>`).
    pub fn from_fingerprint(fingerprint: &str) -> Option<Self> {
        let (version, commit) = fingerprint.split_once('+').unwrap_or((fingerprint, ""));
        (version_token(version) && (commit.is_empty() || commit_token(commit))).then(|| Self {
            version: version.to_owned(),
            commit: commit.to_owned(),
        })
    }

    /// The release string for version listings (`self.version`).
    pub fn release(&self) -> &str {
        &self.version
    }
}

/// ADR 0061 §5: options Keystone renders on every launch (`--projector` /
/// `--no-projector`, `--draft`, `--kv-codec`, `--weight-cap` / `--device-room`
/// when configured). Each row is one option of `magnitude-engine`.
pub const RESERVED_RENDERED: &[&[&str]] = &[
    &["--model"],
    &["--projector", "--no-projector"],
    &["--draft"],
    &["--host"],
    &["--port"],
    &["--served-model"],
    &["--context-tokens"],
    &["--kv-codec"],
    &["--weight-cap"],
    &["--device-room"],
    &["--device"],
    &["--cache-dir"],
    &["--telemetry"],
];

/// ADR 0061 §5: options Keystone owns and never renders.
///
/// `--worker` is the internal self-re-exec worker entrypoint; `--tuning-trace`
/// writes arbitrary host paths (also refused under `retention: zero`);
/// `--help` and `--version` exit without serving.
pub const RESERVED_NEVER_RENDERED: &[&[&str]] = &[
    &["--worker"],
    &["--help"],
    &["--version"],
    &["--tuning-trace"],
];

/// ADR 0061 §5: reserved options that map to a typed Keystone deployment field,
/// so the refusal names the field the user should set instead.
pub const TYPED_FIELDS: &[(&str, &str)] = &[
    ("--model", "model"),
    ("--projector", "engine_config.magnitude.mmproj_file"),
    ("--no-projector", "engine_config.magnitude.mmproj_file"),
    ("--draft", "model.draft"),
    ("--context-tokens", "engine_config.context_length"),
    ("--kv-codec", "engine_config.magnitude.kv_codec"),
    ("--weight-cap", "engine_config.magnitude.weight_cap_bytes"),
    ("--device-room", "engine_config.magnitude.device_room_bytes"),
];

/// ADR 0061 §5: sensitive options requiring named host approval.
pub const SENSITIVE: &[(&[&str], Sensitivity)] = &[(
    &["--numerical-profile"],
    Sensitivity::Path {
        checkpoint_exempt: true,
    },
)];

/// ADR 0061 §5: ordinary options whose names end in a shape suffix but carry
/// no host-path or code-loading risk.
pub const ORDINARY_SHAPED: &[&str] = &[];

/// ADR 0061 §5: whether `name` (exact, `_` folded to `-`) is reserved.
pub fn is_reserved(name: &str) -> bool {
    RESERVED_RENDERED
        .iter()
        .chain(RESERVED_NEVER_RENDERED)
        .any(|row| row.contains(&name))
}

/// The typed deployment field a reserved option maps to, if any.
pub fn typed_field(name: &str) -> Option<&'static str> {
    TYPED_FIELDS
        .iter()
        .find_map(|(option, field)| (*option == name).then_some(*field))
}

/// Whether `name` is sensitive, returning its spellings and sensitivity kind.
pub fn sensitive(name: &str) -> Option<(&'static [&'static str], Sensitivity)> {
    SENSITIVE
        .iter()
        .find_map(|(row, kind)| row.contains(&name).then_some((*row, *kind)))
}

/// Canonical duplicate-detection key for a `magnitude-engine` option: options
/// in the same row (e.g. `--projector` and `--no-projector`) collapse to one
/// canonical key.
pub fn option_key(name: &str) -> String {
    for row in RESERVED_RENDERED
        .iter()
        .chain(RESERVED_NEVER_RENDERED)
        .copied()
        .chain(SENSITIVE.iter().map(|(row, _)| *row))
    {
        if row.contains(&name) {
            return row[0].to_owned();
        }
    }
    name.to_owned()
}

/// Whether `kv_codec` is one of `magnitude-engine`'s supported KV codecs.
pub fn valid_kv_codec(value: &str) -> bool {
    KV_CODECS.contains(&value)
}

/// ADR 0061 §5: environment variable prefixes refused in `magnitude` profiles
/// and deployments, even when `approved_env` lists a wildcard.
pub const REFUSED_ENV_PREFIXES: &[&str] = &[
    "SEISMIC_",
    "MAGNITUDE_",
    "OTEL_",
    "XDG_",
    "LD_",
    "KEYSTONE_",
    "CAPYCTL_",
];

/// ADR 0061 §5: exact environment variable names refused in `magnitude`
/// profiles and deployments, even when `approved_env` lists a wildcard.
pub const REFUSED_ENV_NAMES: &[&str] = &[
    // Explicitly named alongside `SEISMIC_` prefix for clarity and auditability.
    "SEISMIC_NVRTC_DIRECTORY",
    "PATH",
    "HOME",
    "CUDA_VISIBLE_DEVICES",
    "CUDA_HOME",
    "HF_TOKEN",
    "HF_HUB_OFFLINE",
    "TRANSFORMERS_OFFLINE",
];

/// Whether `name` is refused in a `magnitude` profile or deployment `env`.
pub fn refused_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    REFUSED_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        || REFUSED_ENV_NAMES.contains(&upper.as_str())
}

/// The first refused name in a `magnitude` profile's or deployment's `env`,
/// returned as the closed reason `engine_env_reserved:<name>`.
pub fn refused_env<'a>(names: impl IntoIterator<Item = &'a String>) -> Option<String> {
    names
        .into_iter()
        .find(|name| refused_env_name(name))
        .map(|name| format!("engine_env_reserved:{name}"))
}

/// ADR 0061 §5, §9: under `retention: zero`, `RUST_LOG` must not enable debug
/// or trace logging that could emit prompt or completion content.
pub fn rust_log_refused_for_zero_retention(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .any(|part| {
            let level = part.rsplit('=').next().unwrap_or(part).trim();
            matches!(level, "debug" | "trace")
        })
}

/// ADR 0061 §4: validate a relative `.gguf` file path inside the checkpoint or
/// draft directory, reusing llama.cpp's lexical confinement rules.
pub fn checkpoint_file(value: &str) -> Result<std::path::PathBuf, String> {
    crate::llamacpp::checkpoint_file(value)
}
