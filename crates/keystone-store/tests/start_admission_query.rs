//! ADR 0048: read-only start-admission query parity and zero-effect tests.
//!
//! CPU and SQLite tests only; not live qualification.

use std::collections::{BTreeMap, BTreeSet};

use keystone_domain::{
    completion::{
        CompletionEvidence, EffectObservation, Milestone, OwnedLaunchReceipt, ProcessIdentity,
    },
    resources::{MemoryLimit, MemoryObservation},
};
use keystone_scheduler::residency::AdmissionContext;
use keystone_store::{
    dispatch::CoordinatorSession,
    lifecycle::{DeploymentFence, LifecycleError},
    ordinary_lifecycle::{
        admission_query::{AdmissionQueryInput, AdmissionVerdict, CachedHostObservation},
        placement::StartScope,
        switching::StartSwitchPlan,
    },
    Store,
};
use rusqlite::Connection;
use serde_json::{json, Value};

const GOLDEN: &str = include_str!("../../keystone-config/tests/fixtures/f2-deployment.json");
const VLLM_GOLDEN: &str =
    include_str!("../../keystone-config/tests/fixtures/effective-vllm-golden.json");

struct TestDb {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    store: Store,
    session: CoordinatorSession,
}

impl TestDb {
    fn open() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("srv.sqlite3");
        let store = Store::open(&path).unwrap();
        let session = store.begin_coordinator_session().unwrap();
        Self {
            _dir: dir,
            path,
            store,
            session,
        }
    }

    fn conn(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }

    fn limits(&self, host: &str) -> Vec<MemoryLimit> {
        let policy = self.store.resource_policy(host).unwrap().unwrap();
        policy
            .controls
            .domains
            .iter()
            .map(|(domain, d)| MemoryLimit {
                domain: domain.clone(),
                managed_bytes: d.managed_limit,
                free_reserve_bytes: d.free_reserve,
                reserve_absorbs_unmanaged: d.memory
                    == keystone_config::effective::DomainMemory::Device,
                host_kv_bytes: d.host_kv_limit,
                parked_bytes: d.parked_limit,
            })
            .collect()
    }

    fn bring_ready(
        &self,
        fence: &DeploymentFence,
        host: &str,
        observations: &[MemoryObservation],
        now: i64,
        base_pid: u32,
    ) {
        let accepted = self
            .store
            .accept_start(&self.session, fence, now, now + 100_000)
            .unwrap();
        let policy = self.store.resource_policy(host).unwrap().unwrap();
        let limits = self.limits(host);
        self.store
            .arm_step(
                &self.session,
                &accepted.step_id,
                AdmissionContext::new(
                    observations,
                    &limits,
                    now,
                    policy.controls.observation_ttl_ms,
                    policy.controls.max_parked as usize,
                ),
            )
            .unwrap();
        let execution = self
            .store
            .initialize_execution(&self.session, &accepted.step_id)
            .unwrap();
        let ids = vec![
            ProcessIdentity {
                role: "api".into(),
                pid: base_pid,
                boot_id: "boot-1".into(),
                start_ticks: 1,
            },
            ProcessIdentity {
                role: "worker-0".into(),
                pid: base_pid + 1,
                boot_id: "boot-1".into(),
                start_ticks: 1,
            },
        ];
        self.store
            .record_owned_launch(
                &self.session,
                &accepted.step_id,
                &OwnedLaunchReceipt {
                    binding_id: execution.binding_id.clone(),
                    incarnation: execution.incarnation.clone(),
                    identities: ids.clone(),
                    observed_at_ms: now,
                    receipt: "fake ready".into(),
                },
                now,
            )
            .unwrap();
        self.store
            .complete_step(
                &self.session,
                &accepted.step_id,
                &CompletionEvidence {
                    token: execution.token,
                    identities: ids,
                    observed_at_ms: now,
                    control_receipt: Some("fake ready".into()),
                    milestones: vec![
                        Milestone::AllocationsRestored,
                        Milestone::WeightsUsable,
                        Milestone::CacheValid,
                        Milestone::ModelUsable,
                    ],
                },
                now,
                policy.controls.observation_ttl_ms,
            )
            .unwrap();
    }
}

fn fixture() -> (TestDb, Value, Value) {
    let f: Value = serde_json::from_str(GOLDEN).unwrap();
    (TestDb::open(), f["deployment"].clone(), f["host"].clone())
}

fn obs(domain: &str, cap: i64, avail: i64, at_ms: i64) -> MemoryObservation {
    MemoryObservation {
        domain: domain.into(),
        capacity_bytes: cap,
        available_bytes: avail,
        sampled_at_ms: at_ms,
        outside_processes: None,
    }
}

fn input_with(host: &str, samples: Vec<MemoryObservation>, now_ms: i64) -> AdmissionQueryInput {
    let mut observations = BTreeMap::new();
    if !samples.is_empty() {
        observations.insert(
            host.to_owned(),
            CachedHostObservation {
                samples,
                residents: Vec::new(),
            },
        );
    }
    AdmissionQueryInput {
        now_ms,
        eligible_hosts: None,
        ineligible_hosts: BTreeMap::new(),
        observations,
        protected: BTreeSet::new(),
        activity: BTreeMap::new(),
        role_held: false,
        held_hosts: BTreeSet::new(),
    }
}

fn create_dep(
    db: &TestDb,
    key: &str,
    mut config: Value,
    name: &str,
    route: &str,
    host: &Value,
    now_ms: i64,
) -> keystone_store::managed_configuration::ManagedConfigurationReceipt {
    config["name"] = json!(name);
    config["routes"] = json!([route]);
    db.store
        .create_stopped_managed_configuration(
            &db.session,
            "owner",
            key,
            &json!({"config": config}).to_string(),
            host,
            now_ms,
        )
        .unwrap()
}

/// Snapshot of durable counters that a read-only admission query MUST NOT touch.
fn durable_fingerprint(store: &Store) -> Value {
    let snap = store.snapshot().unwrap();
    json!({
        "cursor": snap.cursor.to_string(),
        "ledger_epoch": snap.ledger_epoch,
        "session_epoch": snap.session_epoch,
        "operations": snap.operations.len(),
        "runs": snap.runs.len(),
        "steps": snap.steps.len(),
        "claims": snap.claims.len(),
        "bindings": snap.bindings.len(),
        "reservations": snap.reservations.len(),
        "grants": snap.grants.len(),
        "deployments": snap.deployments.iter().map(|d| json!({
            "id": d.id,
            "revision": d.revision,
            "generation": d.generation,
            "desired": d.desired_state,
            "observed": d.observed_state,
            "dispatch": d.dispatch_enabled,
            "admission": d.admission_enabled,
        })).collect::<Vec<_>>(),
    })
}

// T14 T16 T30: fits on clean host with fresh observation, zero durable effects,
// and exact parity with real Start acceptance.
#[test]
fn fits_on_clean_host_has_zero_effects_and_matches_real_start() {
    let (db, config, host) = fixture();
    let effective = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = effective.host.name.clone();
    let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &effective.host,
            std::slice::from_ref(&sample),
            1_000,
        )
        .unwrap();
    let rec = create_dep(&db, "k1", config, "alpha", "/alpha", &host, 1_000);

    let before = durable_fingerprint(&db.store);
    let report = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with(&host_name, vec![sample], 1_500),
        )
        .unwrap();
    let after = durable_fingerprint(&db.store);

    assert_eq!(before, after);
    assert_eq!(report.verdict, AdmissionVerdict::Fits);
    assert_eq!(report.admitted_now, Some(true));
    assert_eq!(report.reason, None);
    assert_eq!(report.instances.len(), 1);
    assert_eq!(
        report.instances[0].selected_host.as_deref(),
        Some(host_name.as_str())
    );
    assert!(report.instances[0].candidates[0].ledger_fits);
    assert_eq!(report.instances[0].candidates[0].physical_fits, Some(true));

    // Startup estimate exposed in both status snapshot and admission query.
    let snap = db.store.snapshot().unwrap();
    let dep = snap
        .deployments
        .iter()
        .find(|d| d.id == rec.deployment_id)
        .unwrap();
    let status_est = dep.startup.as_ref().unwrap().estimate.as_ref().unwrap();
    assert_eq!(
        status_est,
        &report.instances[0].candidates[0].startup.estimate
    );

    // Real Start agrees and succeeds.
    let started = db.store.accept_scoped_start_command(
        &db.session,
        "owner",
        &rec.deployment_id,
        StartScope::All,
        rec.revision,
        "start-k1",
        1_500,
        101_500,
        None,
    );
    assert!(started.is_ok(), "real Start should admit: {started:?}");
}

// T14 T16 T30: stale or missing physical observations yield `unknown`
// (`admission_evidence_missing` / `admission_evidence_stale`), never a guessed `fits`.
#[test]
fn missing_and_stale_observations_return_unknown_with_named_missing_fields() {
    let (db, config, host) = fixture();
    let effective = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = effective.host.name.clone();
    let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &effective.host,
            std::slice::from_ref(&sample),
            1_000,
        )
        .unwrap();
    let rec = create_dep(&db, "k1", config, "alpha", "/alpha", &host, 1_000);

    let missing = db
        .store
        .deployment_admission(&rec.deployment_id, &input_with(&host_name, vec![], 1_500))
        .unwrap();
    assert_eq!(missing.verdict, AdmissionVerdict::Unknown);
    assert_eq!(missing.admitted_now, None);
    assert_eq!(
        missing.reason.as_deref(),
        Some("admission_evidence_missing")
    );
    assert!(missing.missing_fields.iter().any(|f| f.contains("unified")));

    let stale = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with(&host_name, vec![sample], 101_000),
        )
        .unwrap();
    assert_eq!(stale.verdict, AdmissionVerdict::Unknown);
    assert_eq!(stale.admitted_now, None);
    assert_eq!(stale.reason.as_deref(), Some("admission_evidence_stale"));
}

// T14 T16 T30: solo-first-start (`startup_requires_empty_host`) keeps oversized
// raw estimate visible while selected reservation is the managed limit, lists
// every blocking owner, plans `stop` (not park) for releasable victims, and
// matches real Start + `plan_start_switch`!
#[test]
fn solo_first_start_matches_real_start_and_eviction_planner_and_keeps_raw_estimate() {
    let vllm: Value = serde_json::from_str(VLLM_GOLDEN).unwrap();
    let host = vllm["input"]["host"].clone();
    let mut big = vllm["input"]["deployment"].clone();
    big.as_object_mut().unwrap().remove("resources");
    big["engine_config"]["memory"] = json!({"request": "24GiB", "kv_cache": "4GiB"});
    let mut small = vllm["input"]["deployment"].clone();
    for phase in ["cold", "ready", "parking", "wake"] {
        small["resources"][phase]["allocations"][0]["bytes"] = json!("8GiB");
    }
    small["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");

    let db = TestDb::open();
    let resolved_small = keystone_config::effective::resolve_effective(&small, &host).unwrap();
    let host_name = resolved_small.host.name.clone();
    let sample = obs("unified", 128 << 30, 100 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &resolved_small.host,
            std::slice::from_ref(&sample),
            1_000,
        )
        .unwrap();

    let rec_small = create_dep(&db, "k-small", small, "small-chat", "/small", &host, 1_000);
    let rec_big = create_dep(&db, "k-big", big, "big-chat", "/big", &host, 1_000);
    // Record weights_bytes = 35 GiB for big-chat so raw loading peak exceeds managed limit.
    db.store
        .record_checkpoint_digest(
            &db.session,
            &rec_big.deployment_id,
            1,
            &host_name,
            "sha256:0000000000000000000000000000000000000000000000000000000000000001",
            35_i64 << 30,
            1_000,
        )
        .unwrap();

    db.bring_ready(
        &DeploymentFence {
            deployment_id: rec_small.deployment_id.clone(),
            revision: rec_small.revision,
            generation: rec_small.generation,
        },
        &host_name,
        std::slice::from_ref(&sample),
        1_000,
        4000,
    );

    let before = durable_fingerprint(&db.store);
    let query = db
        .store
        .deployment_admission(
            &rec_big.deployment_id,
            &input_with(&host_name, vec![sample.clone()], 1_500),
        )
        .unwrap();
    assert_eq!(before, durable_fingerprint(&db.store));

    assert_eq!(query.verdict, AdmissionVerdict::NeedsRoom);
    assert_eq!(query.admitted_now, Some(false));
    assert_eq!(query.reason.as_deref(), Some("startup_requires_empty_host"));
    let cand = &query.instances[0].candidates[0];
    assert!(cand.requires_empty_host);
    assert!(cand.startup.whole_host_substituted);
    assert!(cand.blocking_owners.contains(&"small-chat".to_owned()));
    let dom = &cand.domains[0];
    let raw_est = dom.estimated_startup_bytes.expect("raw estimate present");
    assert!(
        raw_est > dom.managed_limit_bytes,
        "raw estimate {raw_est} must exceed managed limit {}",
        dom.managed_limit_bytes
    );
    assert_eq!(dom.selected_startup_bytes, dom.managed_limit_bytes);
    assert!(query.with_eviction.plan_available);
    assert_eq!(query.with_eviction.admitted_now, None);
    assert_eq!(query.with_eviction.victims.len(), 1);
    assert_eq!(query.with_eviction.victims[0].deployment_name, "small-chat");
    assert_eq!(query.with_eviction.victims[0].action, "stop");

    // Parity with real Start and real `plan_start_switch`:
    let real_start = db.store.accept_scoped_start_command(
        &db.session,
        "owner",
        &rec_big.deployment_id,
        StartScope::All,
        rec_big.revision,
        "start-big-1",
        1_500,
        101_500,
        None,
    );
    assert!(
        matches!(real_start, Err(LifecycleError::StartupRequiresEmptyHost)),
        "expected StartupRequiresEmptyHost, got {real_start:?}"
    );
    let real_evict = db
        .store
        .plan_start_switch(
            &db.session,
            &rec_big.deployment_id,
            None,
            &BTreeSet::new(),
            &|_, _| None,
            &BTreeMap::new(),
        )
        .unwrap();
    match real_evict {
        StartSwitchPlan::Steps(steps) => {
            assert_eq!(steps.len(), 1);
            assert_eq!(steps[0].victims.len(), 1);
            assert_eq!(steps[0].victims[0].deployment_id, rec_small.deployment_id);
            assert!(
                !steps[0].victims[0].parks,
                "solo first start must stop victim"
            );
        }
        other => panic!("expected evict step, got {other:?}"),
    }

    // Protected victim (nonreleasable) -> both query and real planner refuse eviction.
    let mut protected_input = input_with(&host_name, vec![sample], 1_500);
    protected_input
        .protected
        .insert(rec_small.deployment_id.clone());
    let blocked = db
        .store
        .deployment_admission(&rec_big.deployment_id, &protected_input)
        .unwrap();
    assert_eq!(blocked.verdict, AdmissionVerdict::DoesNotFit);
    assert!(!blocked.with_eviction.plan_available);
    assert_eq!(
        blocked.instances[0].candidates[0]
            .resident_owners
            .iter()
            .find(|o| o.deployment_id.as_deref() == Some(rec_small.deployment_id.as_str()))
            .and_then(|o| o.nonreleasable_reason),
        Some("protected_group")
    );
    let real_blocked = db
        .store
        .plan_start_switch(
            &db.session,
            &rec_big.deployment_id,
            None,
            &protected_input.protected,
            &|_, _| None,
            &BTreeMap::new(),
        )
        .unwrap();
    assert!(matches!(real_blocked, StartSwitchPlan::Impossible { .. }));
}

// T08 T24: existing lifecycle refusals (`deployment_already_running`, suspended)
// are preserved honestly instead of claiming `fits` just because memory fits.
#[test]
fn lifecycle_refusals_already_running_and_suspended_are_not_labeled_fits() {
    let (db, config, host) = fixture();
    let effective = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = effective.host.name.clone();
    let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &effective.host,
            std::slice::from_ref(&sample),
            1_000,
        )
        .unwrap();
    let rec = create_dep(&db, "k1", config, "running", "/run", &host, 1_000);
    db.bring_ready(
        &DeploymentFence {
            deployment_id: rec.deployment_id.clone(),
            revision: rec.revision,
            generation: rec.generation,
        },
        &host_name,
        std::slice::from_ref(&sample),
        1_000,
        5000,
    );

    let report = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with(&host_name, vec![sample.clone()], 1_500),
        )
        .unwrap();
    assert_eq!(report.verdict, AdmissionVerdict::DoesNotFit);
    assert_eq!(report.admitted_now, Some(false));
    assert_eq!(report.reason.as_deref(), Some("deployment_already_running"));
    assert!(matches!(
        db.store.accept_scoped_start_command(
            &db.session,
            "owner",
            &rec.deployment_id,
            StartScope::All,
            rec.revision,
            "start-running",
            1_500,
            101_500,
            None
        ),
        Err(LifecycleError::AlreadyRunning)
    ));

    db.conn()
        .execute(
            "UPDATE deployments SET suspended=1 WHERE id=?1",
            [&rec.deployment_id],
        )
        .unwrap();
    let susp = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with(&host_name, vec![sample], 1_500),
        )
        .unwrap();
    assert_eq!(susp.verdict, AdmissionVerdict::DoesNotFit);
    assert_eq!(susp.reason.as_deref(), Some("lifecycle_conflict"));
}

// T14 T16 T30: independent-not-joint all-deployments evaluation AND
// simultaneous-start snapshot invalidation.
#[test]
fn all_deployments_is_independent_and_concurrent_start_invalidates_prior_yes() {
    let (db, mut config, host) = fixture();
    // Fixture host has managed_limit 32 GiB, free_reserve 16 GiB:
    // 20 GiB fits alone on 64 GiB (60 avail -> 40 left >= 16), while 20 + 20 = 40 > 32 GiB.
    for phase in ["cold", "ready", "parking", "wake"] {
        config["resources"][phase]["allocations"][0]["bytes"] = json!("20GiB");
    }
    config["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
    let effective = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = effective.host.name.clone();
    let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &effective.host,
            std::slice::from_ref(&sample),
            1_000,
        )
        .unwrap();

    let a = create_dep(&db, "k-a", config.clone(), "alpha", "/a", &host, 1_000);
    let b = create_dep(&db, "k-b", config, "beta", "/b", &host, 1_000);

    let all = db
        .store
        .all_deployments_admission(&input_with(&host_name, vec![sample.clone()], 1_500))
        .unwrap();
    assert!(all.independent_only);
    assert_eq!(all.deployments.len(), 2);
    assert!(
        all.deployments
            .iter()
            .all(|d| d.verdict == AdmissionVerdict::Fits),
        "{all:?}"
    );
    assert_eq!(
        all.deployments[0].snapshot_id,
        all.deployments[1].snapshot_id
    );
    assert!(all.deployments[0].deployment_id < all.deployments[1].deployment_id);

    // Concurrent Start of `a` fills the host -> next query for `b` sees new
    // snapshot and refuses `insufficient_capacity`.
    let started_a = db
        .store
        .accept_start(
            &db.session,
            &DeploymentFence {
                deployment_id: a.deployment_id.clone(),
                revision: a.revision,
                generation: a.generation,
            },
            1_500,
            101_500,
        )
        .unwrap();
    assert!(!started_a.operation_id.is_empty());

    let after_b = db
        .store
        .deployment_admission(
            &b.deployment_id,
            &input_with(&host_name, vec![sample], 1_600),
        )
        .unwrap();
    assert_ne!(after_b.snapshot_id, all.snapshot_id);
    assert_ne!(after_b.verdict, AdmissionVerdict::Fits);
    assert_eq!(after_b.reason.as_deref(), Some("insufficient_capacity"));
}

// T14 T16: host ineligibility produces `host_ineligible` with diagnostic reason.
#[test]
fn ineligible_host_reports_host_ineligible() {
    let (db, config, host) = fixture();
    let effective = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = effective.host.name.clone();
    let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &effective.host,
            std::slice::from_ref(&sample),
            1_000,
        )
        .unwrap();
    let rec = create_dep(&db, "k1", config, "alpha", "/a", &host, 1_000);

    let mut inp = input_with(&host_name, vec![sample], 1_500);
    inp.eligible_hosts = Some(BTreeSet::new());
    inp.ineligible_hosts
        .insert(host_name.clone(), "host is draining".into());
    let report = db
        .store
        .deployment_admission(&rec.deployment_id, &inp)
        .unwrap();
    assert_eq!(report.verdict, AdmissionVerdict::DoesNotFit);
    assert_eq!(report.reason.as_deref(), Some("host_ineligible"));
    assert_eq!(
        report.instances[0].candidates[0]
            .ineligible_reason
            .as_deref(),
        Some("host is draining")
    );
}

// T14 T16 T30: discrete GPU exposes separate device & system domains in both
// `startup.estimate` and candidate domains, and missing GPU sample yields
// `device_unobserved` (`unknown`).
#[test]
fn discrete_gpu_reports_separate_domains_and_device_unobserved() {
    let db = TestDb::open();
    let host = json!({
        "schema_version": 1,
        "kind": "host",
        "name": "dgx-box",
        "hardware_fingerprint": "hw-dg",
        "environment_fingerprint": "env-dg",
        "model_store": {"path": "/srv/models"},
        "resource_policy": {
            "domains": {
                "gpu0": {"managed_limit": "20GiB", "free_reserve": "2GiB", "memory": "device", "device": "gpu0"},
                "system": {"managed_limit": "48GiB", "free_reserve": "8GiB", "host_kv_limit": "8GiB", "parked_limit": "16GiB", "memory": "distinct"}
            },
            "devices": {"gpu0": {"domain": "gpu0", "sharing": "shared"}},
            "max_parked": 8,
            "observation_ttl": "5s",
            "device_sharing": "shared",
            "endpoint_port_range": {"start": 8100, "end": 8199},
            "planner_max_states": 4096,
            "queue": {"max_pending_per_deployment": 16, "max_pending_total": 64, "max_buffered_bytes_total": "64MiB", "request_deadline": "600s", "admission_window": "2s"}
        },
        "runtime_profiles": {
            "local": {
                "engine": "vllm",
                "revision": 7,
                "executable": "/bin/true",
                "build_fingerprint": "vllm-build-1",
                "args": ["--max-model-len", "4096"],
                "env": {"RUST_LOG": "info"},
                "security": {"deep_park": "enabled", "credential_ref": "secret://engine-key"},
                "log_policy": {"max_file_bytes": "16MiB", "retained_files": 3}
            }
        }
    });
    let dep = json!({
        "schema_version": 1,
        "kind": "deployment",
        "name": "dg-chat",
        "model": {"path": "/srv/models/dg", "content_fingerprint": "sha256:model", "revision": "r1"},
        "routes": ["/dg"],
        "runtime_profile": "local",
        "runtime_profile_revision": 7,
        "recipe": "standard",
        "residency": "deep",
        "recovery": "reconcile",
        "devices": [{"id": "gpu0", "sharing": "shared"}],
        "resources": {
            "cold": {"allocations": [{"domain": "gpu0", "bytes": "12GiB", "host_kv_bytes": "0B"}, {"domain": "system", "bytes": "8GiB", "host_kv_bytes": "1GiB"}], "devices": [{"id": "gpu0", "sharing": "shared"}]},
            "ready": {"allocations": [{"domain": "gpu0", "bytes": "10GiB", "host_kv_bytes": "0B"}, {"domain": "system", "bytes": "4GiB", "host_kv_bytes": "1GiB"}], "devices": [{"id": "gpu0", "sharing": "shared"}]},
            "parking": {"allocations": [{"domain": "gpu0", "bytes": "10GiB", "host_kv_bytes": "0B"}, {"domain": "system", "bytes": "4GiB", "host_kv_bytes": "1GiB"}], "devices": [{"id": "gpu0", "sharing": "shared"}]},
            "parked": {"allocations": [{"domain": "gpu0", "bytes": "1GiB", "host_kv_bytes": "0B"}, {"domain": "system", "bytes": "2GiB", "host_kv_bytes": "0B"}], "devices": []},
            "wake": {"allocations": [{"domain": "gpu0", "bytes": "12GiB", "host_kv_bytes": "0B"}, {"domain": "system", "bytes": "6GiB", "host_kv_bytes": "1GiB"}], "devices": [{"id": "gpu0", "sharing": "shared"}]}
        },
        "request_deadline": "300s",
        "engine_config": {"memory": {"kv_cache": "4GiB"}}
    });
    let effective = keystone_config::effective::resolve_effective(&dep, &host).unwrap();
    let gpu_obs = obs("gpu0", 24 << 30, 22 << 30, 1_000);
    let sys_obs = obs("system", 64 << 30, 56 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &effective.host,
            &[gpu_obs.clone(), sys_obs.clone()],
            1_000,
        )
        .unwrap();
    let rec = create_dep(&db, "k-dg", dep, "dg-chat", "/dg", &host, 1_000);

    // Only system observed -> device domain unobserved -> `device_unobserved` (`unknown`).
    let unobs = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with("dgx-box", vec![sys_obs.clone()], 1_500),
        )
        .unwrap();
    assert_eq!(unobs.verdict, AdmissionVerdict::Unknown);
    assert_eq!(unobs.reason.as_deref(), Some("device_unobserved"));
    assert!(unobs.missing_fields.iter().any(|f| f.contains("gpu0")));

    // Both domains freshly observed -> `fits`, and both device and system domains are reported separately.
    let fits = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with("dgx-box", vec![gpu_obs, sys_obs], 1_500),
        )
        .unwrap();
    assert_eq!(fits.verdict, AdmissionVerdict::Fits);
    let cand = &fits.instances[0].candidates[0];
    assert_eq!(cand.startup.estimate.domains.len(), 2);
    assert_eq!(cand.domains.len(), 2);
    assert!(cand.domains.iter().any(|d| d.domain == "gpu0"));
    assert!(cand.domains.iter().any(|d| d.domain == "system"));
}

// T14 T16 T30: parked candidate wake replaces its own parked reservation
// (never double-counted), and a cold start reclaims another parked owner (SPEC §6.5 W5).
#[test]
fn parked_wake_replaces_own_charge_and_cold_start_reclaims_parked_owner() {
    use keystone_store::ordinary_lifecycle::park::{ResidencyArm, ResidencyKind, WakeScope};

    let (db, mut config, host) = fixture();
    // Each needs 24 GiB cold/wake, 2 GiB parked on a 32 GiB managed host.
    for phase in ["cold", "ready", "parking", "wake"] {
        config["resources"][phase]["allocations"][0]["bytes"] = json!("24GiB");
    }
    config["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
    let effective = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = effective.host.name.clone();
    let sample = obs("unified", 64 << 30, 56 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &effective.host,
            std::slice::from_ref(&sample),
            1_000,
        )
        .unwrap();

    let a = create_dep(&db, "k-a", config.clone(), "alpha", "/a", &host, 1_000);
    let b = create_dep(&db, "k-b", config, "beta", "/b", &host, 1_000);

    // Bring A Ready, then Park A via real Store transitions.
    db.bring_ready(
        &DeploymentFence {
            deployment_id: a.deployment_id.clone(),
            revision: a.revision,
            generation: a.generation,
        },
        &host_name,
        std::slice::from_ref(&sample),
        1_000,
        6000,
    );
    let park = db
        .store
        .accept_park_command(
            &db.session,
            "owner",
            &a.deployment_id,
            a.revision,
            "park-a",
            1_100,
            101_100,
        )
        .unwrap();
    let policy = db.store.resource_policy(&host_name).unwrap().unwrap();
    let limits = db.limits(&host_name);
    let park_obs = obs("unified", 64 << 30, 56 << 30, 1_100);
    let arm = db
        .store
        .arm_residency(
            &db.session,
            &park.step_id,
            AdmissionContext::new(
                std::slice::from_ref(&park_obs),
                &limits,
                1_100,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    let ResidencyArm::New(ctx) = arm else {
        panic!("expected New arm, got {arm:?}");
    };
    let ids = vec![
        ProcessIdentity {
            role: "api".into(),
            pid: 6000,
            boot_id: "boot-1".into(),
            start_ticks: 1,
        },
        ProcessIdentity {
            role: "worker-0".into(),
            pid: 6001,
            boot_id: "boot-1".into(),
            start_ticks: 1,
        },
    ];
    let step_id = ctx.token.step_id.clone();
    db.store
        .complete_residency(
            &db.session,
            &step_id,
            &EffectObservation {
                token: ctx.token,
                binding_id: ctx.binding_id,
                incarnation: ctx.incarnation,
                identities: ids,
                observed_at_ms: 1_200,
                receipt: "parked".into(),
                facts: ResidencyKind::Park.facts().to_vec(),
                kernel_builds: Vec::new(),
                extraction_probe: None,
                cache_salt_supported: false,
            },
            1_200,
        )
        .unwrap();

    // 1. Check admission of parked A -> wake transition, replaces its own 2 GiB parked charge!
    let wake_obs = obs("unified", 64 << 30, 56 << 30, 1_500);
    let wake_q = db
        .store
        .deployment_admission(
            &a.deployment_id,
            &input_with(&host_name, vec![wake_obs.clone()], 1_600),
        )
        .unwrap();
    assert_eq!(wake_q.intended_transition, "wake");
    assert_eq!(wake_q.verdict, AdmissionVerdict::Fits);
    let dom = &wake_q.instances[0].candidates[0].domains[0];
    assert_eq!(dom.candidate_replaced_parked_bytes, 2_i64 << 30);
    assert_eq!(dom.already_held_bytes, 0);

    // 2. Check admission of B (31 GiB cold) while A holds 2 GiB parked on 32 GiB limit:
    //    2 + 31 = 33 > 32, so B must reclaim parked A (SPEC §6.5 W5) -> `reclaims_parked: true`, `fits`!
    let mut big_b = serde_json::from_str::<Value>(GOLDEN).unwrap()["deployment"].clone();
    for phase in ["cold", "ready", "parking", "wake"] {
        big_b["resources"][phase]["allocations"][0]["bytes"] = json!("31GiB");
    }
    big_b["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
    let c = create_dep(&db, "k-c", big_b, "gamma", "/c", &host, 1_500);
    let _ = b;
    let reclaim_q = db
        .store
        .deployment_admission(
            &c.deployment_id,
            &input_with(&host_name, vec![wake_obs], 1_600),
        )
        .unwrap();
    assert_eq!(reclaim_q.verdict, AdmissionVerdict::Fits, "{reclaim_q:?}");
    assert!(reclaim_q.instances[0].reclaims_parked);

    // Real wake of A still works via WakeScope::All (proving zero side effects from query).
    let woken = db
        .store
        .accept_restore_command(
            &db.session,
            "owner",
            &a.deployment_id,
            WakeScope::All,
            a.revision,
            "wake-a",
            1_600,
            101_600,
        )
        .unwrap();
    assert!(woken.is_some());
}

// T14 T16 T30: multi-instance (`instances: 2`) accounting and multi-host
// `no_host_fits` (mixed `host_ineligible` + `insufficient_capacity`) match real Start.
#[test]
fn multi_instance_and_multi_host_no_host_fits_match_real_start() {
    use keystone_config::effective::{compose_current_resource_controls, normalize_host_policy};
    use keystone_config::remote_resources::scope_host_document;
    use keystone_store::managed_configuration::HostTarget;

    // Part A: multi-instance (instances: 2) on one 32 GiB host.
    // Two 14 GiB instances fit (28 <= 32); two 20 GiB instances overflow on instance 1 (40 > 32).
    {
        let (db, mut cfg_fit, host) = fixture();
        cfg_fit["instances"] = json!(2);
        for phase in ["cold", "ready", "parking", "wake"] {
            cfg_fit["resources"][phase]["allocations"][0]["bytes"] = json!("14GiB");
        }
        cfg_fit["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
        let eff = keystone_config::effective::resolve_effective(&cfg_fit, &host).unwrap();
        let host_name = eff.host.name.clone();
        let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
        db.store
            .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
            .unwrap();
        let rec_fit = create_dep(
            &db, "k-mi-fit", cfg_fit, "two-fit", "/two-fit", &host, 1_000,
        );
        let q_fit = db
            .store
            .deployment_admission(
                &rec_fit.deployment_id,
                &input_with(&host_name, vec![sample.clone()], 1_500),
            )
            .unwrap();
        assert_eq!(q_fit.verdict, AdmissionVerdict::Fits, "{q_fit:?}");
        assert_eq!(q_fit.instances.len(), 2);
        assert!(q_fit
            .instances
            .iter()
            .all(|i| i.verdict == AdmissionVerdict::Fits));

        let mut cfg_over = serde_json::from_str::<Value>(GOLDEN).unwrap()["deployment"].clone();
        cfg_over["instances"] = json!(2);
        for phase in ["cold", "ready", "parking", "wake"] {
            cfg_over["resources"][phase]["allocations"][0]["bytes"] = json!("20GiB");
        }
        cfg_over["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
        let rec_over = create_dep(
            &db,
            "k-mi-over",
            cfg_over,
            "two-over",
            "/two-over",
            &host,
            1_000,
        );
        let q_over = db
            .store
            .deployment_admission(
                &rec_over.deployment_id,
                &input_with(&host_name, vec![sample], 1_500),
            )
            .unwrap();
        // Real `accept_scoped_start_command(StartScope::All)` starts instance 0
        // and leaves instance 1 stopped (partial start succeeds); the query
        // mirrors that exact aggregate outcome while reporting instance 1's
        // `insufficient_capacity` and `same_deployment` hypothetical charge.
        assert_eq!(q_over.verdict, AdmissionVerdict::Fits, "{q_over:?}");
        assert_eq!(q_over.instances[0].verdict, AdmissionVerdict::Fits);
        assert_eq!(q_over.instances[1].verdict, AdmissionVerdict::DoesNotFit);
        assert_eq!(
            q_over.instances[1].reason.as_deref(),
            Some("insufficient_capacity")
        );
        assert_eq!(
            q_over.instances[1].candidates[0]
                .resident_owners
                .iter()
                .find(|o| o.owner_id == rec_over.deployment_id)
                .and_then(|o| o.nonreleasable_reason),
            Some("same_deployment")
        );
        let real = db.store.accept_scoped_start_command(
            &db.session,
            "owner",
            &rec_over.deployment_id,
            StartScope::All,
            rec_over.revision,
            "start-two-over",
            1_500,
            101_500,
            None,
        );
        assert!(
            real.is_ok(),
            "partial start should succeed for instance 0 (matching query Fits), got {real:?}"
        );
    }

    // Part B: two-host `no_host_fits` (host-a ineligible, host-b insufficient_capacity).
    {
        let (db, mut config, mut host) = fixture();
        host["resource_policy"]["domains"]["unified"]["managed_limit"] = json!("16GiB");
        for phase in ["cold", "ready", "parking", "wake"] {
            config["resources"][phase]["allocations"][0]["bytes"] = json!("20GiB");
        }
        config["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
        config.as_object_mut().unwrap().remove("host");
        config["devices"] = json!([{ "sharing": "shared" }]);
        for phase in ["cold", "ready", "parking", "wake"] {
            config["resources"][phase]["devices"] = json!([{ "sharing": "shared" }]);
        }
        config["placement"] = json!({"hosts": ["spark-a", "spark-b"]});
        let policy = normalize_host_policy(&host).unwrap();
        let mut targets = Vec::new();
        for (id, name) in [("host-a", "spark-a"), ("host-b", "spark-b")] {
            db.conn()
                .execute(
                    "INSERT INTO enrolled_hosts(host_id,host_name,key_digest,revoked) VALUES(?1,?2,'key',0)",
                    rusqlite::params![id, name],
                )
                .unwrap();
            db.store
                .import_remote_resource_policy(
                    &db.session,
                    id,
                    &policy,
                    &[obs("unified", 64 << 30, 60 << 30, 1_000)],
                    1_000,
                )
                .unwrap();
            let trusted = scope_host_document(id, &host).unwrap();
            let stored = db.store.resource_policy(id).unwrap().unwrap();
            targets.push(HostTarget {
                host_id: id.into(),
                host_name: name.into(),
                trusted_host: compose_current_resource_controls(
                    &trusted,
                    &stored.context,
                    &stored.controls,
                )
                .unwrap(),
                scoped: true,
                observations: Vec::new(),
            });
        }
        let rec = db
            .store
            .create_managed_configuration_on_hosts(
                &db.session,
                "owner",
                "k-2h",
                &json!({"config": config}).to_string(),
                &targets,
                &[],
                1_000,
            )
            .unwrap();
        let mut eligible = BTreeSet::new();
        eligible.insert("host-b".to_owned());
        let mut observations = BTreeMap::new();
        observations.insert(
            "host-b".to_owned(),
            CachedHostObservation {
                samples: vec![obs("host-b::unified", 64 << 30, 60 << 30, 1_000)],
                residents: Vec::new(),
            },
        );
        let mut ineligible_hosts = BTreeMap::new();
        ineligible_hosts.insert("host-a".to_owned(), "host is offline".into());
        let inp = AdmissionQueryInput {
            now_ms: 1_500,
            eligible_hosts: Some(eligible.clone()),
            ineligible_hosts,
            observations,
            protected: BTreeSet::new(),
            activity: BTreeMap::new(),
            role_held: false,
            held_hosts: BTreeSet::new(),
        };
        let q = db
            .store
            .deployment_admission(&rec.deployment_id, &inp)
            .unwrap();
        assert_eq!(q.verdict, AdmissionVerdict::DoesNotFit, "{q:?}");
        assert_eq!(q.reason.as_deref(), Some("no_host_fits"));
        let cands = &q.instances[0].candidates;
        assert_eq!(cands.len(), 2);
        let cand_a = cands.iter().find(|c| c.host_id == "host-a").unwrap();
        let cand_b = cands.iter().find(|c| c.host_id == "host-b").unwrap();
        assert_eq!(cand_a.reason.as_deref(), Some("host_ineligible"));
        assert_eq!(cand_a.ineligible_reason.as_deref(), Some("host is offline"));
        assert_eq!(cand_b.reason.as_deref(), Some("insufficient_capacity"));

        let real = db.store.accept_scoped_start_command(
            &db.session,
            "owner",
            &rec.deployment_id,
            StartScope::All,
            rec.revision,
            "start-2h",
            1_500,
            101_500,
            Some(&eligible),
        );
        assert!(
            matches!(
                real,
                Err(LifecycleError::CapacityBeyondLimit(_))
                    | Err(LifecycleError::CapacityBlocked(_))
                    | Err(LifecycleError::PlacementRefused(_))
            ),
            "expected refusal on 2-host no_host_fits, got {real:?}"
        );
    }
}

// T14 T16 T30: measured startup peak sets `selected_provenance: measured` and
// uses the measured bytes for admission while keeping the raw `startup.estimate`
// formula unchanged.
#[test]
fn measured_startup_peak_sets_measured_provenance_while_keeping_raw_estimate() {
    use keystone_config::effective::StartupProvenance;

    let vllm: Value = serde_json::from_str(VLLM_GOLDEN).unwrap();
    let host = vllm["input"]["host"].clone();
    let mut dep = vllm["input"]["deployment"].clone();
    dep.as_object_mut().unwrap().remove("resources");
    dep["engine_config"]["memory"] = json!({"request": "10GiB", "kv_cache": "2GiB"});

    let db = TestDb::open();
    let eff = keystone_config::effective::resolve_effective(&dep, &host).unwrap();
    let host_name = eff.host.name.clone();
    let sample = obs("unified", 128 << 30, 100 << 30, 1_000);
    db.store
        .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
        .unwrap();
    let rec = create_dep(&db, "k-meas", dep, "measured-model", "/meas", &host, 1_000);
    db.store
        .record_checkpoint_digest(
            &db.session,
            &rec.deployment_id,
            1,
            &host_name,
            "sha256:0000000000000000000000000000000000000000000000000000000000000002",
            8_i64 << 30,
            1_000,
        )
        .unwrap();

    // Start, record a measured peak of 15 GiB, then stop and release cleanly.
    let accepted = db
        .store
        .accept_start(
            &db.session,
            &DeploymentFence {
                deployment_id: rec.deployment_id.clone(),
                revision: rec.revision,
                generation: rec.generation,
            },
            1_000,
            101_000,
        )
        .unwrap();
    let policy = db.store.resource_policy(&host_name).unwrap().unwrap();
    let limits = db.limits(&host_name);
    db.store
        .arm_step(
            &db.session,
            &accepted.step_id,
            AdmissionContext::new(
                std::slice::from_ref(&sample),
                &limits,
                1_000,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    let exec = db
        .store
        .initialize_execution(&db.session, &accepted.step_id)
        .unwrap();
    let ids = vec![
        ProcessIdentity {
            role: "api".into(),
            pid: 7100,
            boot_id: "boot-1".into(),
            start_ticks: 1,
        },
        ProcessIdentity {
            role: "worker-0".into(),
            pid: 7101,
            boot_id: "boot-1".into(),
            start_ticks: 1,
        },
    ];
    db.store
        .record_owned_launch(
            &db.session,
            &accepted.step_id,
            &OwnedLaunchReceipt {
                binding_id: exec.binding_id.clone(),
                incarnation: exec.incarnation.clone(),
                identities: ids.clone(),
                observed_at_ms: 1_050,
                receipt: "ready".into(),
            },
            1_050,
        )
        .unwrap();
    db.store
        .complete_step(
            &db.session,
            &accepted.step_id,
            &CompletionEvidence {
                token: exec.token,
                identities: ids,
                observed_at_ms: 1_100,
                control_receipt: Some("ready".into()),
                milestones: vec![
                    Milestone::AllocationsRestored,
                    Milestone::WeightsUsable,
                    Milestone::CacheValid,
                    Milestone::ModelUsable,
                ],
            },
            1_100,
            policy.controls.observation_ttl_ms,
        )
        .unwrap();
    let mut peaks = BTreeMap::new();
    peaks.insert("unified".to_owned(), 15_i64 << 30);
    assert!(db
        .store
        .record_startup_peak(&db.session, &accepted.step_id, &peaks, 1_150)
        .unwrap());

    // Cleanly stop so the deployment is stopped again and eligible for a cold start.
    db.conn()
        .execute_batch(
            "UPDATE runtime_bindings SET state='released';
             DELETE FROM resource_owners;
             UPDATE deployment_instances SET desired_state='stopped', observed_state='stopped', dispatch_enabled=0, admission_enabled=0;",
        )
        .unwrap();

    let q = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with(
                &host_name,
                vec![obs("unified", 128 << 30, 100 << 30, 1_500)],
                1_600,
            ),
        )
        .unwrap();
    assert_eq!(q.verdict, AdmissionVerdict::Fits, "{q:?}");
    let cand = &q.instances[0].candidates[0];
    assert_eq!(
        cand.startup.selected_provenance,
        StartupProvenance::Measured
    );
    assert!(!cand.startup.whole_host_substituted);
    assert!(cand.startup.selected_startup_bytes >= (15_i64 << 30));
    assert!(cand
        .startup
        .measurement
        .matched_domains
        .contains(&"unified".to_owned()));
    // Raw estimate remains distinct from the measured startup reservation.
    let raw_est = cand.domains[0]
        .estimated_startup_bytes
        .expect("raw formula estimate preserved");
    assert_ne!(raw_est, cand.startup.selected_startup_bytes);
}

// T14 T16 T30: nonreleasable owners (`warm_residency`, `explicit_activation`,
// `uncertain_state`, `engine_install_job`) are classified accurately and refuse eviction.
#[test]
fn nonreleasable_owners_warm_explicit_uncertain_and_engine_install_refuse_eviction() {
    // 1. Warm residency & explicit activation victims.
    for (lifecycle_patch, expected_reason) in [
        (json!({"warm": true}), "warm_residency"),
        (json!({"activation": "explicit"}), "explicit_activation"),
    ] {
        let (db, mut victim_cfg, host) = fixture();
        for phase in ["cold", "ready", "parking", "wake"] {
            victim_cfg["resources"][phase]["allocations"][0]["bytes"] = json!("20GiB");
        }
        victim_cfg["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
        victim_cfg["lifecycle"] = lifecycle_patch;
        let mut target_cfg = serde_json::from_str::<Value>(GOLDEN).unwrap()["deployment"].clone();
        for phase in ["cold", "ready", "parking", "wake"] {
            target_cfg["resources"][phase]["allocations"][0]["bytes"] = json!("20GiB");
        }
        target_cfg["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");

        let eff = keystone_config::effective::resolve_effective(&victim_cfg, &host).unwrap();
        let host_name = eff.host.name.clone();
        let sample = obs("unified", 64 << 30, 56 << 30, 1_000);
        db.store
            .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
            .unwrap();
        let v = create_dep(&db, "k-v", victim_cfg, "victim", "/v", &host, 1_000);
        let t = create_dep(&db, "k-t", target_cfg, "target", "/t", &host, 1_000);
        db.bring_ready(
            &DeploymentFence {
                deployment_id: v.deployment_id.clone(),
                revision: v.revision,
                generation: v.generation,
            },
            &host_name,
            std::slice::from_ref(&sample),
            1_000,
            8000,
        );

        let q = db
            .store
            .deployment_admission(
                &t.deployment_id,
                &input_with(&host_name, vec![sample], 1_500),
            )
            .unwrap();
        assert_eq!(q.verdict, AdmissionVerdict::DoesNotFit, "{q:?}");
        assert!(!q.with_eviction.plan_available);
        let row = q.instances[0].candidates[0]
            .resident_owners
            .iter()
            .find(|o| o.deployment_id.as_deref() == Some(v.deployment_id.as_str()))
            .expect("victim listed in resident_owners");
        assert!(!row.releasable);
        assert_eq!(row.nonreleasable_reason, Some(expected_reason));
    }

    // 2. Uncertain run & engine-install reservation (`install_operation_id`).
    {
        let (db, mut cfg, host) = fixture();
        for phase in ["cold", "ready", "parking", "wake"] {
            cfg["resources"][phase]["allocations"][0]["bytes"] = json!("20GiB");
        }
        cfg["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
        let eff = keystone_config::effective::resolve_effective(&cfg, &host).unwrap();
        let host_name = eff.host.name.clone();
        let sample = obs("unified", 64 << 30, 56 << 30, 1_000);
        db.store
            .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
            .unwrap();
        let v = create_dep(
            &db,
            "k-u",
            cfg.clone(),
            "uncertain-victim",
            "/u",
            &host,
            1_000,
        );
        let t = create_dep(&db, "k-t2", cfg, "target2", "/t2", &host, 1_000);
        db.bring_ready(
            &DeploymentFence {
                deployment_id: v.deployment_id.clone(),
                revision: v.revision,
                generation: v.generation,
            },
            &host_name,
            std::slice::from_ref(&sample),
            1_000,
            8200,
        );
        // Mark victim's run uncertain -> must classify as `uncertain_state`.
        db.conn()
            .execute(
                "UPDATE lifecycle_runs SET state='uncertain' WHERE deployment_id=?1",
                [&v.deployment_id],
            )
            .unwrap();
        let q = db
            .store
            .deployment_admission(
                &t.deployment_id,
                &input_with(&host_name, vec![sample.clone()], 1_500),
            )
            .unwrap();
        assert_eq!(q.verdict, AdmissionVerdict::DoesNotFit);
        assert!(!q.with_eviction.plan_available);
        let row = q.instances[0].candidates[0]
            .resident_owners
            .iter()
            .find(|o| o.deployment_id.as_deref() == Some(v.deployment_id.as_str()))
            .unwrap();
        assert_eq!(row.nonreleasable_reason, Some("uncertain_state"));

        // Replace victim owner with an engine-install reservation -> `engine_install_job`.
        let op_id = "01JINSTALL0000000000000001";
        let owner_id = format!("engine-install:{host_name}:{op_id}");
        let fp: String = db
            .conn()
            .query_row(
                "SELECT footprint_json FROM resource_owners WHERE deployment_id=?1",
                [&v.deployment_id],
                |r| r.get(0),
            )
            .unwrap();
        db.conn()
            .execute(
                "DELETE FROM resource_owners WHERE deployment_id=?1",
                [&v.deployment_id],
            )
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO engine_install_charges(host_id,operation_id,memory,disk,verified_end,retained_disk)
                 VALUES (?1,?2,?3,1048576,0,0)",
                rusqlite::params![&host_name, op_id, 20_i64 << 30],
            )
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO resource_owners(owner_id,footprint_json,install_host_id,install_operation_id)
                 VALUES (?1,?2,?3,?4)",
                rusqlite::params![&owner_id, &fp, &host_name, op_id],
            )
            .unwrap();
        let q_inst = db
            .store
            .deployment_admission(
                &t.deployment_id,
                &input_with(&host_name, vec![sample], 1_500),
            )
            .unwrap();
        assert_eq!(q_inst.verdict, AdmissionVerdict::DoesNotFit);
        assert!(!q_inst.with_eviction.plan_available);
        let inst_row = q_inst.instances[0].candidates[0]
            .resident_owners
            .iter()
            .find(|o| o.owner_id == owner_id)
            .expect("engine-install owner listed");
        assert_eq!(inst_row.kind, "engine_install");
        assert!(!inst_row.releasable);
        assert_eq!(inst_row.nonreleasable_reason, Some("engine_install_job"));
    }
}

// T14 T16: gated host (`lmcache_unavailable:host_off`) refuses direct admission
// and eviction projection with the exact gate code.
#[test]
fn gated_host_refuses_direct_admission_and_eviction_projection() {
    let (db, mut dep, mut host) = fixture();
    host["runtime_profiles"]["local"]["build_fingerprint"] = json!("0.32.0");
    host["runtime_profiles"]["local"]["lmcache"] =
        json!({"version": "0.5.6", "digest": format!("sha256:{}", "0".repeat(64))});
    host["resource_policy"]["domains"]["unified"]["host_kv_limit"] = json!("8GiB");
    dep["residency"] = json!("restart_only");
    dep["lmcache"] = json!("required");
    let eff = keystone_config::effective::resolve_effective(&dep, &host).unwrap();
    let host_name = eff.host.name.clone();
    let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
    db.store
        .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
        .unwrap();
    let rec = create_dep(&db, "k-gate", dep, "lmcache-dep", "/lmc", &host, 1_000);
    // Record standalone host setting `lmcache: off` so the host carries
    // placement gate `lmcache_unavailable:host_off`.
    db.conn()
        .execute(
            "INSERT OR REPLACE INTO embedded_host_settings(host_id,lmcache,retention,recorded_at_ms)
             VALUES(?1,'off','standard',1000)",
            rusqlite::params![&host_name],
        )
        .unwrap();

    let q = db
        .store
        .deployment_admission(
            &rec.deployment_id,
            &input_with(&host_name, vec![sample], 1_500),
        )
        .unwrap();
    assert_eq!(q.verdict, AdmissionVerdict::DoesNotFit, "{q:?}");
    assert_eq!(q.reason.as_deref(), Some("lmcache_unavailable:host_off"));
    assert!(!q.with_eviction.plan_available);
    assert_eq!(
        q.instances[0].candidates[0].reason.as_deref(),
        Some("lmcache_unavailable:host_off")
    );
    let real = db.store.accept_scoped_start_command(
        &db.session,
        "owner",
        &rec.deployment_id,
        StartScope::All,
        rec.revision,
        "start-gate",
        1_500,
        101_500,
        None,
    );
    assert!(
        matches!(real, Err(LifecycleError::PlacementRefused(ref msg)) if msg.contains("lmcache_unavailable:host_off")),
        "expected lmcache_unavailable:host_off from real Start, got {real:?}"
    );
}

// T10 T14 T16: Start precondition parity for `stopping_owned`, running deployment
// with pending checkpoint digest, and uncertain `initialize` join.
#[test]
fn start_precondition_parity_stopping_owned_running_with_pending_digest_and_uncertain_init_join() {
    let (db, config, host) = fixture();
    let eff = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = eff.host.name.clone();
    let sample = obs("unified", 64 << 30, 60 << 30, 1_000);
    db.store
        .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
        .unwrap();

    // 1. Already-running deployment with a pending checkpoint digest reports
    //    `deployment_already_running` (NOT `checkpoint_digest_pending`), matching Start.
    let running = create_dep(
        &db,
        "k-run-dig",
        config.clone(),
        "run-dig",
        "/rd",
        &host,
        1_000,
    );
    db.bring_ready(
        &DeploymentFence {
            deployment_id: running.deployment_id.clone(),
            revision: running.revision,
            generation: running.generation,
        },
        &host_name,
        std::slice::from_ref(&sample),
        1_000,
        9000,
    );
    db.conn()
        .execute(
            "INSERT OR REPLACE INTO checkpoint_digests(deployment_id,revision,host_id,state,provisional,updated_at_ms)
             VALUES (?1,?2,?3,'pending',1,1000)",
            rusqlite::params![&running.deployment_id, running.revision, &host_name],
        )
        .unwrap();
    let q_run = db
        .store
        .deployment_admission(
            &running.deployment_id,
            &input_with(&host_name, vec![sample.clone()], 1_500),
        )
        .unwrap();
    assert_eq!(q_run.verdict, AdmissionVerdict::DoesNotFit);
    assert_eq!(q_run.reason.as_deref(), Some("deployment_already_running"));
    assert!(matches!(
        db.store.accept_scoped_start_command(
            &db.session,
            "owner",
            &running.deployment_id,
            StartScope::All,
            running.revision,
            "start-run-dig",
            1_500,
            101_500,
            None,
        ),
        Err(LifecycleError::AlreadyRunning)
    ));

    // 2. `stopping_owned` (unreleased binding with recorded identities + desired='stopped'
    //    + admin_stopped=1) reports `runtime_retained`, matching `accept_scoped_start_command`.
    db.conn()
        .execute(
            "UPDATE deployments SET admin_stopped=1 WHERE id=?1",
            [&running.deployment_id],
        )
        .unwrap();
    db.conn()
        .execute(
            "UPDATE deployment_instances SET desired_state='stopped', dispatch_enabled=0, admission_enabled=0
              WHERE deployment_id=?1",
            [&running.deployment_id],
        )
        .unwrap();
    let q_stop = db
        .store
        .deployment_admission(
            &running.deployment_id,
            &input_with(&host_name, vec![sample.clone()], 1_500),
        )
        .unwrap();
    assert_eq!(q_stop.verdict, AdmissionVerdict::DoesNotFit);
    assert_eq!(q_stop.reason.as_deref(), Some("runtime_retained"));
    assert!(matches!(
        db.store.accept_scoped_start_command(
            &db.session,
            "owner",
            &running.deployment_id,
            StartScope::All,
            running.revision,
            "start-stopping-owned",
            1_500,
            101_500,
            None,
        ),
        Err(LifecycleError::RuntimeRetained)
    ));

    // 3. Uncertain `initialize` run on the same runtime revision joins (`fits` / `join_initialize`),
    //    matching `placement::prepare`.
    let joining = create_dep(&db, "k-join", config, "join-uncertain", "/ju", &host, 1_000);
    let started = db
        .store
        .accept_scoped_start_command(
            &db.session,
            "owner",
            &joining.deployment_id,
            StartScope::All,
            joining.revision,
            "start-join-initial",
            1_000,
            101_000,
            None,
        )
        .unwrap();
    let policy = db.store.resource_policy(&host_name).unwrap().unwrap();
    let limits = db.limits(&host_name);
    db.store
        .arm_step(
            &db.session,
            started.step_id(),
            AdmissionContext::new(
                std::slice::from_ref(&sample),
                &limits,
                1_050,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    assert!(db
        .store
        .mark_initialize_uncertain(&db.session, started.step_id(), 1_100)
        .unwrap());
    let q_join = db
        .store
        .deployment_admission(
            &joining.deployment_id,
            &input_with(&host_name, vec![sample], 1_500),
        )
        .unwrap();
    assert_eq!(q_join.verdict, AdmissionVerdict::Fits, "{q_join:?}");
    assert_eq!(q_join.instances[0].intended_transition, "join_initialize");
    let real_join = db.store.accept_scoped_start_command(
        &db.session,
        "owner",
        &joining.deployment_id,
        StartScope::All,
        joining.revision,
        "start-join-uncertain",
        1_500,
        101_500,
        None,
    );
    assert!(
        real_join.is_ok(),
        "real Start joins uncertain init: {real_join:?}"
    );
    assert!(real_join.unwrap().joined());
}

// T14 T16 T30: beside a loaded live resident with realistic `available_bytes`,
// missing paired resident samples return `unknown` (`admission_evidence_missing`,
// `observations.<domain>.residents`) instead of a false definite refusal, while
// paired resident samples admit with exact parity to `arm_step`.
#[test]
fn live_resident_requires_paired_residents_before_physical_refusal_and_admits_when_paired() {
    use keystone_domain::resources::ProcessResident;

    let (db, mut res_cfg, mut host) = fixture();
    host["resource_policy"]["domains"]["unified"]["managed_limit"] = json!("110GiB");
    host["resource_policy"]["domains"]["unified"]["free_reserve"] = json!("8GiB");
    for phase in ["cold", "ready", "parking", "wake"] {
        res_cfg["resources"][phase]["allocations"][0]["bytes"] = json!("60GiB");
    }
    res_cfg["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");

    let mut cand_cfg = res_cfg.clone();
    for phase in ["cold", "ready", "parking", "wake"] {
        cand_cfg["resources"][phase]["allocations"][0]["bytes"] = json!("40GiB");
    }

    let eff = keystone_config::effective::resolve_effective(&res_cfg, &host).unwrap();
    let host_name = eff.host.name.clone();
    let initial_obs = obs("unified", 128 << 30, 120 << 30, 1_000);
    db.store
        .import_resource_policy(
            &db.session,
            &eff.host,
            std::slice::from_ref(&initial_obs),
            1_000,
        )
        .unwrap();

    let resident = create_dep(&db, "k-res", res_cfg, "resident-60g", "/res", &host, 1_000);
    let candidate = create_dep(
        &db,
        "k-cand",
        cand_cfg,
        "candidate-40g",
        "/cand",
        &host,
        1_000,
    );

    // Bring resident Ready (worker PID 9501 on boot-1, start_ticks 1).
    db.bring_ready(
        &DeploymentFence {
            deployment_id: resident.deployment_id.clone(),
            revision: resident.revision,
            generation: resident.generation,
        },
        &host_name,
        std::slice::from_ref(&initial_obs),
        1_000,
        9500,
    );

    // Realistic post-load observation: 128 GiB total, ~68 GiB available because
    // the 60 GiB resident is already allocated in RAM.
    let loaded_obs = obs("unified", 128 << 30, 68 << 30, 1_400);

    // 1. Without paired `ProcessResident` samples (`residents: []`), the query
    //    MUST NOT emit a false definite refusal (`insufficient_memory` / `does_not_fit`);
    //    it reports `unknown` with `observations.unified.residents`.
    let unpaired = db
        .store
        .deployment_admission(
            &candidate.deployment_id,
            &input_with(&host_name, vec![loaded_obs.clone()], 1_500),
        )
        .unwrap();
    assert_eq!(unpaired.verdict, AdmissionVerdict::Unknown, "{unpaired:?}");
    assert_eq!(unpaired.admitted_now, None);
    assert_eq!(
        unpaired.reason.as_deref(),
        Some("admission_evidence_missing")
    );
    assert!(
        unpaired
            .missing_fields
            .iter()
            .any(|f| f == "observations.unified.residents"),
        "expected observations.unified.residents in {:?}",
        unpaired.missing_fields
    );
    assert_eq!(
        unpaired.instances[0].candidates[0].domains[0].physical_fits,
        None
    );

    // 2. With paired `ProcessResident` samples for the resident's recorded PIDs,
    //    the query credits the 60 GiB resident floor and reports `fits`!
    let paired_residents = vec![
        ProcessResident {
            pid: 9500,
            boot_id: "boot-1".into(),
            start_ticks: 1,
            bytes: 1_i64 << 30,
            device_bytes: 0,
            host_bytes: 1_i64 << 30,
            per_device: Vec::new(),
        },
        ProcessResident {
            pid: 9501,
            boot_id: "boot-1".into(),
            start_ticks: 1,
            bytes: 59_i64 << 30,
            device_bytes: 59_i64 << 30,
            host_bytes: 0,
            per_device: Vec::new(),
        },
    ];
    let mut paired_obs_map = BTreeMap::new();
    paired_obs_map.insert(
        host_name.clone(),
        CachedHostObservation {
            samples: vec![loaded_obs.clone()],
            residents: paired_residents.clone(),
        },
    );
    let paired_input = AdmissionQueryInput {
        now_ms: 1_500,
        eligible_hosts: None,
        ineligible_hosts: BTreeMap::new(),
        observations: paired_obs_map,
        protected: BTreeSet::new(),
        activity: BTreeMap::new(),
        role_held: false,
        held_hosts: BTreeSet::new(),
    };
    let paired = db
        .store
        .deployment_admission(&candidate.deployment_id, &paired_input)
        .unwrap();
    assert_eq!(paired.verdict, AdmissionVerdict::Fits, "{paired:?}");
    assert_eq!(paired.admitted_now, Some(true));
    assert_eq!(
        paired.instances[0].candidates[0].domains[0].physical_fits,
        Some(true)
    );

    // 3. Conservative `Fits` even without `residents` when free memory is large
    //    enough without crediting floors (116 - 40 - 60 = 16 >= 8 GiB reserve).
    let roomy_obs = obs("unified", 128 << 30, 116 << 30, 1_400);
    let conservative = db
        .store
        .deployment_admission(
            &candidate.deployment_id,
            &input_with(&host_name, vec![roomy_obs], 1_500),
        )
        .unwrap();
    assert_eq!(
        conservative.verdict,
        AdmissionVerdict::Fits,
        "{conservative:?}"
    );

    // 4. Real `accept_scoped_start_command` + `arm_step_with_residents` agrees and admits!
    let started = db
        .store
        .accept_scoped_start_command(
            &db.session,
            "owner",
            &candidate.deployment_id,
            StartScope::All,
            candidate.revision,
            "start-cand-40g",
            1_500,
            101_500,
            None,
        )
        .unwrap();
    let policy = db.store.resource_policy(&host_name).unwrap().unwrap();
    let limits = db.limits(&host_name);
    let (_, armed_ctx) = db
        .store
        .arm_initialize_with_residents(
            &db.session,
            started.step_id(),
            AdmissionContext::new(
                std::slice::from_ref(&loaded_obs),
                &limits,
                1_500,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
            &paired_residents,
        )
        .unwrap();
    assert!(
        armed_ctx.is_some(),
        "arm_initialize_with_residents must admit beside paired 60 GiB resident"
    );
}

// T14 T16: full host + evictable resident + pending remote model source must NOT
// advertise `needs_room` / `plan_available: true`, matching real `start --evict`'s
// `check_start_materialization` preflight (`ModelSourcePending`).
#[test]
fn pending_model_source_on_full_host_makes_eviction_unavailable_matching_start_evict() {
    let (db, mut cfg, host) = fixture();
    for phase in ["cold", "ready", "parking", "wake"] {
        cfg["resources"][phase]["allocations"][0]["bytes"] = json!("20GiB");
    }
    cfg["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
    let eff = keystone_config::effective::resolve_effective(&cfg, &host).unwrap();
    let host_name = eff.host.name.clone();
    let sample = obs("unified", 64 << 30, 56 << 30, 1_000);
    db.store
        .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
        .unwrap();

    let resident = create_dep(&db, "k-res-ms", cfg.clone(), "res-ms", "/rms", &host, 1_000);
    let pending = create_dep(&db, "k-pend-ms", cfg, "pend-ms", "/pms", &host, 1_000);
    db.bring_ready(
        &DeploymentFence {
            deployment_id: resident.deployment_id.clone(),
            revision: resident.revision,
            generation: resident.generation,
        },
        &host_name,
        std::slice::from_ref(&sample),
        1_000,
        9600,
    );

    // Record a pending remote model source for `pending`.
    db.conn()
        .execute(
            "INSERT INTO model_sources(deployment_id,revision,host_id,source_key,state,bytes_done,bytes_total,reason,terminal,updated_at_ms)
             VALUES(?1,?2,?3,'sources/weights','pending',0,1000,NULL,0,1000)",
            rusqlite::params![&pending.deployment_id, pending.revision, &host_name],
        )
        .unwrap();

    // Real `start --evict` preflight refuses with `ModelSourcePending` before evicting.
    assert!(matches!(
        db.store
            .check_start_materialization(&pending.deployment_id, pending.revision),
        Err(LifecycleError::ModelSourcePending)
    ));

    // Read-only query preserves ordinary Start's `insufficient_capacity`, never
    // reports `needs_room`, and marks both candidate and deployment eviction
    // projections unavailable with `model_source_pending`.
    let q = db
        .store
        .deployment_admission(
            &pending.deployment_id,
            &input_with(&host_name, vec![sample], 1_500),
        )
        .unwrap();
    assert_eq!(q.verdict, AdmissionVerdict::DoesNotFit, "{q:?}");
    assert_eq!(q.reason.as_deref(), Some("insufficient_capacity"));
    assert!(!q.with_eviction.plan_available);
    assert_eq!(
        q.with_eviction.reason.as_deref(),
        Some("model_source_pending")
    );
    assert!(!q.instances[0].candidates[0].with_eviction.plan_available);
    assert_eq!(
        q.instances[0].candidates[0].with_eviction.reason.as_deref(),
        Some("model_source_pending")
    );
}

// T55 (ADR 0049 §5, B1): a blocked `restart_only` wake whose
// `reserve_increase_in_transaction` fails MUST NOT leak a `kernel_build_slots`
// row while staying `planned`.
#[test]
fn blocked_restart_only_wake_never_leaks_build_slot() {
    use keystone_store::ordinary_lifecycle::park::{ResidencyArm, WakeScope};

    let (db, mut config, mut host) = fixture();
    host["runtime_profiles"]["local"]["build_fingerprint"] = json!("0.32.0");
    host["runtime_profiles"]["local"]["lmcache"] =
        json!({"version": "0.5.6", "digest": format!("sha256:{}", "0".repeat(64))});
    host["resource_policy"]["domains"]["unified"]["host_kv_limit"] = json!("8GiB");
    host["resource_policy"]["domains"]["unified"]["parked_limit"] = json!("32GiB");
    config["residency"] = json!("restart_only");
    config["lmcache"] = json!("required");
    let eff = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = eff.host.name.clone();
    let sample = obs("unified", 64 << 30, 56 << 30, 1_000);
    db.store
        .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
        .unwrap();
    let dep = create_dep(&db, "k-ro-b1", config, "alpha-ro", "/a", &host, 1_000);
    let policy = db.store.resource_policy(&host_name).unwrap().unwrap();
    let limits = db.limits(&host_name);
    let lmcache_id = ProcessIdentity {
        role: "lmcache".into(),
        pid: 7102,
        boot_id: "boot-1".into(),
        start_ticks: 1,
    };
    let start_ids = vec![
        ProcessIdentity {
            role: "api".into(),
            pid: 7100,
            boot_id: "boot-1".into(),
            start_ticks: 1,
        },
        ProcessIdentity {
            role: "worker-0".into(),
            pid: 7101,
            boot_id: "boot-1".into(),
            start_ticks: 1,
        },
        lmcache_id.clone(),
    ];
    let accepted = db
        .store
        .accept_start(
            &db.session,
            &DeploymentFence {
                deployment_id: dep.deployment_id.clone(),
                revision: dep.revision,
                generation: dep.generation,
            },
            1_000,
            101_000,
        )
        .unwrap();
    db.store
        .arm_step(
            &db.session,
            &accepted.step_id,
            AdmissionContext::new(
                std::slice::from_ref(&sample),
                &limits,
                1_000,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    let execution = db
        .store
        .initialize_execution(&db.session, &accepted.step_id)
        .unwrap();
    db.store
        .record_owned_launch(
            &db.session,
            &accepted.step_id,
            &OwnedLaunchReceipt {
                binding_id: execution.binding_id.clone(),
                incarnation: execution.incarnation.clone(),
                identities: start_ids.clone(),
                observed_at_ms: 1_000,
                receipt: "fake ready".into(),
            },
            1_000,
        )
        .unwrap();
    db.store
        .complete_step(
            &db.session,
            &accepted.step_id,
            &CompletionEvidence {
                token: execution.token,
                identities: start_ids,
                observed_at_ms: 1_000,
                control_receipt: Some("fake ready".into()),
                milestones: vec![
                    Milestone::AllocationsRestored,
                    Milestone::WeightsUsable,
                    Milestone::CacheValid,
                    Milestone::ModelUsable,
                ],
            },
            1_000,
            policy.controls.observation_ttl_ms,
        )
        .unwrap();
    // Mark the launch's LMCache server active so the restart_only deployment
    // can park by stopping its engine and wake by respawning it.
    db.conn()
        .execute(
            "UPDATE launch_lmcache SET state='on', restart_park=1, reported_at_ms=1000",
            [],
        )
        .unwrap();

    // Park the restart_only+LMCache instance so we can issue a Restore (wake).
    let park = db
        .store
        .accept_park_command(
            &db.session,
            "owner",
            &dep.deployment_id,
            dep.revision,
            "park-ro-b1",
            1_100,
            101_100,
        )
        .unwrap();
    let park_obs = obs("unified", 64 << 30, 56 << 30, 1_100);
    let park_arm = db
        .store
        .arm_residency(
            &db.session,
            &park.step_id,
            AdmissionContext::new(
                std::slice::from_ref(&park_obs),
                &limits,
                1_100,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    let ResidencyArm::New(ctx) = park_arm else {
        panic!("expected New park arm, got {park_arm:?}");
    };
    let park_step_id = ctx.token.step_id.clone();
    db.store
        .complete_residency(
            &db.session,
            &park_step_id,
            &EffectObservation {
                token: ctx.token,
                binding_id: ctx.binding_id,
                incarnation: ctx.incarnation,
                identities: vec![lmcache_id],
                observed_at_ms: 1_200,
                receipt: "stopped for restart_only park".into(),
                facts: vec![Milestone::MemoryReleased],
                kernel_builds: Vec::new(),
                extraction_probe: None,
                cache_salt_supported: false,
            },
            1_200,
        )
        .unwrap();
    assert!(db.store.active_build_slots().unwrap().is_empty());

    // Queue a wake and arm it with an observation whose free memory is too low
    // (or stale), causing `arm_residency` to return `ResidencyArm::Blocked`.
    let wake = db
        .store
        .accept_restore_command(
            &db.session,
            "owner",
            &dep.deployment_id,
            WakeScope::All,
            dep.revision,
            "wake-ro-b1",
            1_300,
            101_300,
        )
        .unwrap()
        .expect("wake accepted");
    let stale_obs = obs("unified", 64 << 30, 56 << 30, 1); // stale at now = 100_000
    let arm = db
        .store
        .arm_residency(
            &db.session,
            &wake.step_id,
            AdmissionContext::new(
                std::slice::from_ref(&stale_obs),
                &limits,
                100_000,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    assert!(
        matches!(arm, ResidencyArm::Blocked(_)),
        "expected Blocked wake arm, got {arm:?}"
    );
    assert!(
        db.store.active_build_slots().unwrap().is_empty(),
        "blocked restart_only wake must NEVER leak a kernel_build_slots row"
    );
}

// T55 (ADR 0049 §5, B2): when the host's build-pool slot is already held,
// `reclaim_for_start` refuses with `kernel_build_pool_busy` BEFORE scheduling
// any stop on parked victims.
#[test]
fn start_blocked_by_build_slot_does_not_reclaim_parked_victims() {
    use keystone_store::{
        kernel_build::{BuildSlotOwnerKind, BuildSlotRequest},
        ordinary_lifecycle::park::{ResidencyArm, ResidencyKind},
    };

    let (db, mut config, host) = fixture();
    // Each needs 31 GiB cold/wake, 2 GiB parked on a 32 GiB managed host, so
    // B (31 GiB cold) cannot fit beside parked A (2 GiB) without reclaiming A.
    for phase in ["cold", "ready", "parking", "wake"] {
        config["resources"][phase]["allocations"][0]["bytes"] = json!("31GiB");
    }
    config["resources"]["parked"]["allocations"][0]["bytes"] = json!("2GiB");
    let eff = keystone_config::effective::resolve_effective(&config, &host).unwrap();
    let host_name = eff.host.name.clone();
    let sample = obs("unified", 64 << 30, 56 << 30, 1_000);
    db.store
        .import_resource_policy(&db.session, &eff.host, std::slice::from_ref(&sample), 1_000)
        .unwrap();

    let a = create_dep(
        &db,
        "k-b2-a",
        config.clone(),
        "alpha-b2",
        "/a",
        &host,
        1_000,
    );
    let b = create_dep(&db, "k-b2-b", config, "beta-b2", "/b", &host, 1_000);
    db.bring_ready(
        &DeploymentFence {
            deployment_id: a.deployment_id.clone(),
            revision: a.revision,
            generation: a.generation,
        },
        &host_name,
        std::slice::from_ref(&sample),
        1_000,
        7200,
    );
    let policy = db.store.resource_policy(&host_name).unwrap().unwrap();
    let limits = db.limits(&host_name);

    // Park A (20 GiB parked); B needs 36 GiB startup_peak so on a 48 GiB limit
    // B would normally reclaim A.
    let park = db
        .store
        .accept_park_command(
            &db.session,
            "owner",
            &a.deployment_id,
            a.revision,
            "park-b2-a",
            1_100,
            101_100,
        )
        .unwrap();
    let park_obs = obs("unified", 64 << 30, 56 << 30, 1_100);
    let park_arm = db
        .store
        .arm_residency(
            &db.session,
            &park.step_id,
            AdmissionContext::new(
                std::slice::from_ref(&park_obs),
                &limits,
                1_100,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    let ResidencyArm::New(ctx) = park_arm else {
        panic!("expected New park arm, got {park_arm:?}");
    };
    let park_step_id = ctx.token.step_id.clone();
    db.store
        .complete_residency(
            &db.session,
            &park_step_id,
            &EffectObservation {
                token: ctx.token,
                binding_id: ctx.binding_id,
                incarnation: ctx.incarnation,
                identities: vec![
                    ProcessIdentity {
                        role: "api".into(),
                        pid: 7200,
                        boot_id: "boot-1".into(),
                        start_ticks: 1,
                    },
                    ProcessIdentity {
                        role: "worker-0".into(),
                        pid: 7201,
                        boot_id: "boot-1".into(),
                        start_ticks: 1,
                    },
                ],
                observed_at_ms: 1_200,
                receipt: "parked".into(),
                facts: ResidencyKind::Park.facts().to_vec(),
                kernel_builds: Vec::new(),
                extraction_probe: None,
                cache_salt_supported: false,
            },
            1_200,
        )
        .unwrap();

    // Another engine install holds the host's compiler build slot.
    db.store
        .acquire_build_slots(&[BuildSlotRequest {
            host_id: host_name.clone(),
            pool_key: "unified".into(),
            owner_kind: BuildSlotOwnerKind::EngineInstall,
            operation_id: "install-holder".into(),
            deployment_id: None,
            instance_index: None,
            acquired_at_ms: 1_250,
        }])
        .unwrap();

    // Queue B and run `reclaim_for_start`: it must defer on the busy build slot
    // WITHOUT scheduling any stop on parked victim A.
    let start_b = db
        .store
        .accept_start(
            &db.session,
            &DeploymentFence {
                deployment_id: b.deployment_id.clone(),
                revision: b.revision,
                generation: b.generation,
            },
            1_300,
            101_300,
        )
        .unwrap();
    let b_obs = obs("unified", 64 << 30, 36 << 30, 1_300);
    let reason = db
        .store
        .reclaim_for_start(
            &db.session,
            &start_b.step_id,
            AdmissionContext::new(
                std::slice::from_ref(&b_obs),
                &limits,
                1_300,
                policy.controls.observation_ttl_ms,
                policy.controls.max_parked as usize,
            ),
        )
        .unwrap();
    assert!(
        reason
            .as_deref()
            .is_some_and(|r| r.starts_with("kernel_build_pool_busy:")),
        "expected kernel_build_pool_busy deferral, got {reason:?}"
    );
    // Confirm A was NOT queued for a stop and remains Parked.
    let snap = db.store.snapshot().unwrap();
    let dep_a = snap
        .deployments
        .iter()
        .find(|d| d.id == a.deployment_id)
        .unwrap();
    assert_eq!(dep_a.instances[0].observed_state, "parked");
    assert!(
        !snap.operations.iter().any(|op| op.deployment_id.as_deref()
            == Some(a.deployment_id.as_str())
            && op.action == "stop"),
        "parked victim A must NOT be stopped while B's build slot is busy"
    );
}
