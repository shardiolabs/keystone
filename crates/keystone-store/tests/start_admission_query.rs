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
