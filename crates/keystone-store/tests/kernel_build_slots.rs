//! ADR 0049 §§5, 6, 8: SQLite physical build-pool slot serialization, atomic
//! multi-host group acquisition, engine-installation mutual exclusion,
//! engine-family gating, and durable build-phase checkpoint recovery.
//!
//! Tagged: T55, T14, T16, T18.
//! CPU and SQLite tests only; not live qualification.

use keystone_config::engine_policy::Engine;
use keystone_config::tensorfold_native::TensorfoldLine;
use keystone_domain::kernel_build::{KernelBuildCheckpoint, KernelBuildPolicy, StartupPhase};
use keystone_store::{
    kernel_build::{
        engine_requires_build_slot, engine_supports_build_phase, pool_key_for_domains,
        BuildSlotError, BuildSlotOwnerKind, BuildSlotRequest,
    },
    Store,
};
use std::collections::BTreeMap;

fn slot_req(
    host: &str,
    pool: &str,
    kind: BuildSlotOwnerKind,
    op: &str,
    dep: Option<&str>,
    instance: Option<u32>,
    now: i64,
) -> BuildSlotRequest {
    BuildSlotRequest {
        host_id: host.into(),
        pool_key: pool.into(),
        owner_kind: kind,
        operation_id: op.into(),
        deployment_id: dep.map(str::to_owned),
        instance_index: instance,
        acquired_at_ms: now,
    }
}

// T55: vLLM, SGLang, Python TensorFold and custom engines acquire build slots;
// llama.cpp and native TensorFold do not. Only vLLM, SGLang and Python
// TensorFold receive automatic Python-JIT build-phase allowance.
#[test]
fn engine_family_slot_and_phase_matrix_matches_adr_0049() {
    assert!(engine_requires_build_slot(
        Engine::Vllm,
        TensorfoldLine::Python
    ));
    assert!(engine_requires_build_slot(
        Engine::Sglang,
        TensorfoldLine::Python
    ));
    assert!(engine_requires_build_slot(
        Engine::Tensorfold,
        TensorfoldLine::Python
    ));
    assert!(engine_requires_build_slot(
        Engine::Custom,
        TensorfoldLine::Python
    ));
    assert!(!engine_requires_build_slot(
        Engine::Llamacpp,
        TensorfoldLine::Python
    ));
    assert!(!engine_requires_build_slot(
        Engine::Tensorfold,
        TensorfoldLine::Native
    ));

    assert!(engine_supports_build_phase(
        Engine::Vllm,
        TensorfoldLine::Python
    ));
    assert!(engine_supports_build_phase(
        Engine::Sglang,
        TensorfoldLine::Python
    ));
    assert!(engine_supports_build_phase(
        Engine::Tensorfold,
        TensorfoldLine::Python
    ));
    assert!(!engine_supports_build_phase(
        Engine::Custom,
        TensorfoldLine::Python
    ));
    assert!(!engine_supports_build_phase(
        Engine::Llamacpp,
        TensorfoldLine::Python
    ));
    assert!(!engine_supports_build_phase(
        Engine::Tensorfold,
        TensorfoldLine::Native
    ));
}

// T55, T14, T16: two starts on the same physical pool serialize; different
// hosts proceed concurrently; engine installs and starts share the same lock.
#[test]
fn build_slot_serializes_same_pool_starts_and_installs_but_not_other_hosts() {
    let store = Store::open_in_memory().unwrap();
    let req_a = slot_req(
        "host-a",
        "unified",
        BuildSlotOwnerKind::Start,
        "op-1",
        Some("dep-1"),
        Some(0),
        1_000,
    );
    let leases = store
        .acquire_build_slots(std::slice::from_ref(&req_a))
        .unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].operation_id, "op-1");

    // Re-acquiring for the same operation is idempotent.
    let again = store.acquire_build_slots(&[req_a]).unwrap();
    assert_eq!(again[0].lease_id, leases[0].lease_id);

    // Another start on the same pool is refused `Busy`.
    let req_b = slot_req(
        "host-a",
        "unified",
        BuildSlotOwnerKind::Start,
        "op-2",
        Some("dep-2"),
        Some(0),
        2_000,
    );
    let err = store
        .acquire_build_slots(std::slice::from_ref(&req_b))
        .unwrap_err();
    assert!(matches!(
        err,
        BuildSlotError::Busy {
            ref host_id,
            ref pool_key,
            ref holder_operation_id,
            holder_kind: BuildSlotOwnerKind::Start,
            ..
        } if host_id == "host-a" && pool_key == "unified" && holder_operation_id == "op-1"
    ));

    // An engine installation on the same host pool is also serialized.
    let install = slot_req(
        "host-a",
        "unified",
        BuildSlotOwnerKind::EngineInstall,
        "install-1",
        None,
        None,
        2_500,
    );
    assert!(matches!(
        store.acquire_build_slots(std::slice::from_ref(&install)),
        Err(BuildSlotError::Busy { .. })
    ));

    // A start on a different host's physical pool proceeds concurrently.
    let other_host = slot_req(
        "host-b",
        "unified",
        BuildSlotOwnerKind::Start,
        "op-other",
        Some("dep-other"),
        Some(0),
        2_600,
    );
    assert!(store.acquire_build_slots(&[other_host]).is_ok());

    // After op-1 releases, op-2 acquires the slot.
    assert_eq!(store.release_build_slots_for_operation("op-1").unwrap(), 1);
    assert!(store.acquire_build_slots(&[req_b]).is_ok());
}

// T55, T18: multi-host group acquisition is atomic in sorted pool order; if
// host-b is busy, host-a's slot is NOT acquired or leaked.
#[test]
fn group_build_slot_acquisition_is_all_or_nothing() {
    let store = Store::open_in_memory().unwrap();
    store
        .acquire_build_slots(&[slot_req(
            "host-b",
            "system:ram",
            BuildSlotOwnerKind::EngineInstall,
            "install-b",
            None,
            None,
            1_000,
        )])
        .unwrap();

    let group_reqs = vec![
        slot_req(
            "host-a",
            "system:ram",
            BuildSlotOwnerKind::Start,
            "group-op-1",
            Some("dep-group"),
            Some(0),
            2_000,
        ),
        slot_req(
            "host-b",
            "system:ram",
            BuildSlotOwnerKind::Start,
            "group-op-1",
            Some("dep-group"),
            Some(0),
            2_000,
        ),
    ];
    assert!(matches!(
        store.acquire_build_slots(&group_reqs),
        Err(BuildSlotError::Busy { ref host_id, .. }) if host_id == "host-b"
    ));

    // host-a must still be completely free (atomic rollback).
    let active = store.active_build_slots().unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].host_id, "host-b");

    // Once host-b's install finishes, both slots acquire atomically.
    store
        .release_build_slots_for_operation("install-b")
        .unwrap();
    let acquired = store.acquire_build_slots(&group_reqs).unwrap();
    assert_eq!(acquired.len(), 2);

    // Releasing by instance frees every member pool slot.
    assert_eq!(
        store
            .release_build_slots_for_instance("dep-group", 0)
            .unwrap(),
        2
    );
    assert!(store.active_build_slots().unwrap().is_empty());
}

// T55: discrete multi-GPU hosts share one host-RAM compiler pool key (never
// keyed by GPU product or card name).
#[test]
fn discrete_cards_on_one_host_map_to_one_shared_host_pool_key() {
    use keystone_config::effective::{DomainMemory, DomainPolicy};
    let mut domains = BTreeMap::new();
    domains.insert(
        "gpu0".into(),
        DomainPolicy {
            memory: DomainMemory::Device,
            managed_limit: 24 << 30,
            free_reserve: 0,
            host_kv_limit: None,
            parked_limit: None,
            device: None,
        },
    );
    domains.insert(
        "gpu1".into(),
        DomainPolicy {
            memory: DomainMemory::Device,
            managed_limit: 24 << 30,
            free_reserve: 0,
            host_kv_limit: None,
            parked_limit: None,
            device: None,
        },
    );
    domains.insert(
        "system".into(),
        DomainPolicy {
            memory: DomainMemory::Distinct,
            managed_limit: 64 << 30,
            free_reserve: 0,
            host_kv_limit: None,
            parked_limit: None,
            device: None,
        },
    );
    assert_eq!(pool_key_for_domains("rig-1", &domains), "system:system");
}

// T55: durable build checkpoints round-trip and clear cleanly.
#[test]
fn kernel_build_checkpoints_round_trip_and_clear() {
    let store = Store::open_in_memory().unwrap();
    let ckpt = KernelBuildCheckpoint {
        operation_id: "op-ckpt-1".into(),
        deployment_id: "dep-1".into(),
        instance_index: 0,
        member_name: String::new(),
        binding_id: "bind-3".into(),
        pool_lease_id: "bl-1".into(),
        policy: KernelBuildPolicy {
            non_build_budget_ms: 600_000,
            no_progress_limit_ms: 600_000,
            build_safety_bound_ms: 28_800_000,
            pool_lease_id: "bl-1".into(),
            group_local_rank_share: 1,
            unresident_pool_committed_bytes: 0,
            explicit_settings: false,
        },
        boot_id: "boot-abc".into(),
        boottime_ms: 500_000,
        build_elapsed_ms: 120_000,
        non_build_elapsed_ms: 15_000,
        last_progress_boottime_ms: 490_000,
        last_phase: StartupPhase::BuildingKernels,
        terminal_cause: None,
        updated_at_ms: 1_700_000_000_000,
    };
    store.upsert_kernel_build_checkpoint(&ckpt).unwrap();
    let loaded = store
        .kernel_build_checkpoint("op-ckpt-1", 0, "")
        .unwrap()
        .expect("checkpoint stored");
    assert_eq!(loaded, ckpt);
    assert_eq!(
        store.clear_kernel_build_checkpoints("op-ckpt-1").unwrap(),
        1
    );
    assert!(store
        .kernel_build_checkpoint("op-ckpt-1", 0, "")
        .unwrap()
        .is_none());
}
