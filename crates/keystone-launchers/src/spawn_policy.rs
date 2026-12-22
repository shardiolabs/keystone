//! ADR 0033 §10 / ADR 0051 §2: what a launch's processes start with besides
//! their rendered command, decided per launch by its builder (never by the
//! host's process-wide settings alone).

use std::sync::Arc;

use crate::isolation::IsolationLaunchSpec;

/// How every process of one launch is started.
#[derive(Debug, Clone, Default)]
pub struct SpawnPolicy {
    /// ADR 0033 §10: start with `RLIMIT_CORE` 0 (soft and hard), so a crash
    /// writes no core dump of request data.
    pub no_core_dumps: bool,
    /// ADR 0033 §10: keep the launch's output in its log writer's memory
    /// (`engine_logs: memory`) whatever the host's `engine_logs` says.
    pub memory_logs: bool,
    /// ADR 0051 §§2–3: when `Some`, every process of this launch runs through
    /// the single-threaded Landlock isolation shim with this sealed policy
    /// (never falling back to an unconfined start).
    pub isolation: Option<Arc<IsolationLaunchSpec>>,
}
