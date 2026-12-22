//! Standalone single-threaded isolation shim binary (ADR 0051 §2).
//! Production `bin/keystone` also intercepts `__isolation-shim` directly on
//! line 1 of `main()` before any threads or Tokio runtime exist.

fn main() -> ! {
    keystone_launchers::isolation_shim::main_from_env_args()
}
