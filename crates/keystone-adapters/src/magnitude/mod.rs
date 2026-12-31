//! Magnitude adapter module (ADR 0061). Engine-specific endpoints and launch
//! parameters for `magnitude-engine` live here and only here (SPEC §9): the
//! command and closed-environment rendering, the shared launch builder, the
//! bounded reads of `/health`, `/v1/models`, and `/v1/memory`, and the
//! restart-only adapter with ADR 0049 NVRTC build-phase observation.
pub mod adapter;
pub mod args;
mod frozen;
pub mod http;
mod initialize;

pub use adapter::MagnitudeAdapter;
pub use args::{
    engine_environment, recheck_rendered, render_command, MagnitudeArgsError, PlanInputMagnitude,
    ENGINE_ENV_ALLOWLIST,
};
pub use frozen::{plan_from_effective, MagnitudeDirs, MagnitudePlanError};
pub use http::{Health, MemorySnapshot, READ_TIMEOUT as HEALTH_READ_TIMEOUT};
pub use initialize::EFFECTIVE_ARGS_MISMATCH;
