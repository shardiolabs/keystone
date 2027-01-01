//! Deployment acceptance and per-deployment operation records.

use rusqlite::{params, OptionalExtension};

use keystone_domain::{DeploymentId, LifecycleState, OperationId};

use crate::StoreError;

/// SPEC §10, ADR 0014 §2 (#240): the declared router bound, projected from
/// the pinned revision without re-resolving engine settings or reading a host.
/// The field already exists in older snapshots; absence keeps the role's default.
pub(crate) fn request_limit(
    conn: &rusqlite::Connection,
    deployment: &str,
) -> rusqlite::Result<Option<usize>> {
    let declared: Option<Option<u32>> = conn
        .prepare_cached(
            "SELECT CASE WHEN json_valid(e.effective_json) THEN json_extract(e.effective_json,'$.engine_config.common.max_concurrent_requests') END
             FROM deployments d LEFT JOIN effective_revisions e
               ON e.deployment_id=d.id AND e.revision=d.revision WHERE d.id=?1",
        )?
        .query_row([deployment], |row| row.get(0))
        .optional()?;
    Ok(declared.flatten().map(|count| count as usize))
}

/// A request to accept (admit) a new deployment into the store.
pub struct AcceptDeployment {
    pub id: DeploymentId,
    pub name: String,
    pub kind: String,
    pub route_model_id: Option<String>,
    pub desired_state: LifecycleState,
    pub schema_version: i64,
    pub idempotency_key: String,
    pub initial_operation_id: OperationId,
}

/// The outcome of a successful `accept_deployment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub deployment_id: DeploymentId,
    pub operation_id: OperationId,
}

/// A stored deployment as read back from the store.
/// SPEC §8.2: a deployment's current effective configuration (raw, unredacted).
#[derive(Debug, Clone)]
pub struct EffectiveConfiguration {
    pub deployment_id: String,
    pub revision: i64,
    pub effective: serde_json::Value,
    /// ADR 0013 §3: each allowed host's resolution of this revision.
    pub hosts: Vec<HostEffectiveConfiguration>,
}

/// One allowed host's resolution of a revision.
#[derive(Debug, Clone)]
pub struct HostEffectiveConfiguration {
    pub host_id: String,
    /// `resolved` or `refused`.
    pub outcome: String,
    pub effective: Option<serde_json::Value>,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub route_model_id: Option<String>,
    pub desired_state: LifecycleState,
    pub observed_state: LifecycleState,
    pub schema_version: i64,
    pub current_generation: i64,
}

/// One public route `/v1/models` lists, with the API its deployment answers
/// (ADR 0030 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRoute {
    pub id: String,
    pub api: keystone_config::effective::DeploymentApi,
    /// ADR 0041 §6: declared types from the current frozen custom manifest.
    pub field_types: Vec<keystone_config::extractions::FieldType>,
    pub inputs: Vec<keystone_config::extractions::InputKind>,
    /// ADR 0053 §3: declared video input kinds from the frozen custom manifest.
    pub video_inputs: Vec<keystone_config::videos::VideoInputKind>,
    /// ADR 0062 §5: declared multimodal contract for `api: chat` deployments,
    /// projected directly from the current revision's `effective_json`.
    pub chat_multimodal: Option<keystone_domain::launch::MultimodalSettings>,
}

/// ADR 0030 §1: the frozen revision's `api` (`e` is its `effective_revisions`
/// row), absent while `chat`. Evaluated lazily, so an undecodable document
/// reads as absent rather than failing the query.
const API_COLUMN: &str = "CASE WHEN json_valid(e.effective_json) THEN \
     CASE WHEN json_type(e.effective_json,'$.api')='text' \
     THEN json_extract(e.effective_json,'$.api') END END";

/// The API an [`API_COLUMN`] value names. A value no revision can carry is
/// corruption, never read as either API.
fn api_column(
    value: Option<String>,
) -> Result<keystone_config::effective::DeploymentApi, StoreError> {
    use keystone_config::effective::DeploymentApi;
    match value.as_deref() {
        None | Some("chat") => Ok(DeploymentApi::Chat),
        Some("decisions") => Ok(DeploymentApi::Decisions),
        // ADR 0036 §1.
        Some("embeddings") => Ok(DeploymentApi::Embeddings),
        // ADR 0041 §1: the frozen revision selects the extraction contract.
        Some("extractions") => Ok(DeploymentApi::Extractions),
        // ADR 0053 §1: the frozen revision selects the asynchronous video contract.
        Some("videos") => Ok(DeploymentApi::Videos),
        Some(_) => Err(invalid_column("api")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationRow {
    pub generation: i64,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationRow {
    pub owner_id: String,
    pub domain_id: Option<String>,
    pub bytes: i64,
    pub phase: String,
    pub exclusive_devices: Vec<String>,
}

/// Request to record a new control-plane operation on a deployment.
pub struct NewOperation {
    pub id: OperationId,
    pub deployment_id: String,
    pub kind: String,
    pub idempotency_key: Option<String>,
}

/// State of a control-plane operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpState {
    Pending,
    Running,
    Succeeded,
    Failed,
}

impl OpState {
    pub fn as_str(self) -> &'static str {
        match self {
            OpState::Pending => "pending",
            OpState::Running => "running",
            OpState::Succeeded => "succeeded",
            OpState::Failed => "failed",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<OpState, StoreError> {
        match s {
            "pending" => Ok(OpState::Pending),
            "running" => Ok(OpState::Running),
            "succeeded" => Ok(OpState::Succeeded),
            "failed" => Ok(OpState::Failed),
            _ => Err(invalid_column("state")),
        }
    }
}

/// A stored operation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRow {
    pub id: String,
    pub deployment_id: String,
    pub kind: String,
    pub state: OpState,
    pub error_code: Option<String>,
    pub accepted_at: String,
    pub updated_at: String,
}

fn invalid_column(name: &str) -> StoreError {
    StoreError::Sql(rusqlite::Error::InvalidColumnType(
        0,
        name.to_string(),
        rusqlite::types::Type::Text,
    ))
}

/// Raw deployment row: id, name, kind, route_model_id, desired_state,
/// observed_state, schema_version.
type RawDeploymentRow = (
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    i64,
    i64,
);

/// Raw operation row: id, deployment_id, kind, state, error_code,
/// accepted_at, updated_at.
type RawOperationRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
);

fn parse_deployment_id(s: &str) -> Result<DeploymentId, StoreError> {
    ulid::Ulid::from_string(s)
        .map(DeploymentId)
        .map_err(|_| invalid_column("id"))
}

fn lifecycle_to_str(state: LifecycleState) -> &'static str {
    match state {
        LifecycleState::Stopped => "stopped",
        LifecycleState::Starting => "starting",
        LifecycleState::Ready => "ready",
        LifecycleState::Draining => "draining",
        LifecycleState::Parking => "parking",
        LifecycleState::Parked => "parked",
        LifecycleState::Waking => "waking",
        LifecycleState::Stopping => "stopping",
        LifecycleState::Reconciling => "reconciling",
        LifecycleState::Failed => "failed",
    }
}

fn lifecycle_from_str(s: &str) -> Result<LifecycleState, StoreError> {
    match s {
        "stopped" => Ok(LifecycleState::Stopped),
        "starting" => Ok(LifecycleState::Starting),
        "ready" => Ok(LifecycleState::Ready),
        "draining" => Ok(LifecycleState::Draining),
        "parking" => Ok(LifecycleState::Parking),
        "parked" => Ok(LifecycleState::Parked),
        "waking" => Ok(LifecycleState::Waking),
        "stopping" => Ok(LifecycleState::Stopping),
        "reconciling" => Ok(LifecycleState::Reconciling),
        "failed" => Ok(LifecycleState::Failed),
        _ => Err(invalid_column("desired_state")),
    }
}

fn is_unique_violation(err: &StoreError) -> bool {
    matches!(
        err,
        StoreError::Sql(rusqlite::Error::SqliteFailure(e, _))
            if e.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
    )
}

/// Acceptance, reads, and operation recording (T08/T09 flow).
impl crate::Store {
    /// One transaction: insert the deployment and its initial operation.
    /// A retry carrying the same `idempotency_key` with the same content
    /// resolves to the existing deployment; with different content it is
    /// an `IdempotencyConflict`, never a silent reuse.
    pub fn accept_deployment(&self, req: AcceptDeployment) -> Result<Accepted, StoreError> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match self.insert_acceptance(&req) {
            Ok(accepted) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(accepted)
            }
            Err(ref e) if is_unique_violation(e) => {
                self.conn.execute_batch("ROLLBACK")?;
                self.resolve_idempotent(&req)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    fn insert_acceptance(&self, req: &AcceptDeployment) -> Result<Accepted, StoreError> {
        self.conn.execute(
            "INSERT INTO deployments
                (id, name, kind, route_model_id, desired_state,
                 admission_enabled, suspended, current_generation, schema_version)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, 1, ?6)",
            params![
                req.id.to_string(),
                req.name,
                req.kind,
                req.route_model_id,
                lifecycle_to_str(req.desired_state),
                req.schema_version,
            ],
        )?;
        self.conn.execute(
            "INSERT INTO operations
                (id, deployment_id, kind, state, error_code, idempotency_key)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![
                req.initial_operation_id.0,
                req.id.to_string(),
                "deploy",
                OpState::Pending.as_str(),
                req.idempotency_key,
            ],
        )?;
        Ok(Accepted {
            deployment_id: req.id,
            operation_id: req.initial_operation_id.clone(),
        })
    }

    /// Same key + same content => idempotent success with the existing
    /// deployment; same key + different content => conflict.
    fn resolve_idempotent(&self, req: &AcceptDeployment) -> Result<Accepted, StoreError> {
        let existing: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT deployment_id, id FROM operations WHERE idempotency_key = ?1",
                [&req.idempotency_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((deployment_id, operation_id)) = existing else {
            // The constraint that fired was not the idempotency key
            // (e.g. the name is already taken by another deployment).
            return Err(StoreError::Conflict);
        };
        let row = self
            .get_deployment(&deployment_id)?
            .ok_or(StoreError::Conflict)?;
        let route_matches = row.route_model_id == req.route_model_id;
        if row.name == req.name && row.kind == req.kind && route_matches {
            Ok(Accepted {
                deployment_id: parse_deployment_id(&deployment_id)?,
                operation_id: OperationId(operation_id),
            })
        } else {
            Err(StoreError::IdempotencyConflict)
        }
    }

    /// The deployment's current effective revision.
    ///
    /// Commands fence on this, and it is not the same as `schema_version`: a caller
    /// that confuses them gets a revision conflict rather than an obvious error.
    pub fn current_revision(&self, id: &str) -> Result<Option<i64>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT revision FROM deployments WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn get_deployment(&self, id: &str) -> Result<Option<DeploymentRow>, StoreError> {
        let raw: Option<RawDeploymentRow> = self
            .conn
            .query_row(
                "SELECT id, name, kind, route_model_id, desired_state, observed_state,
                        schema_version, current_generation
                 FROM deployments WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()?;
        raw.map(
            |(
                id,
                name,
                kind,
                route_model_id,
                desired_state,
                observed_state,
                schema_version,
                current_generation,
            )| {
                Ok(DeploymentRow {
                    id,
                    name,
                    kind,
                    route_model_id,
                    desired_state: lifecycle_from_str(&desired_state)?,
                    observed_state: lifecycle_from_str(&observed_state)?,
                    schema_version,
                    current_generation,
                })
            },
        )
        .transpose()
    }

    /// Record the observed half of the lifecycle state (controller-owned).
    pub fn set_observed_state(&self, id: &str, state: LifecycleState) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "UPDATE deployments
             SET observed_state = ?2,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ?1",
            params![id, lifecycle_to_str(state)],
        )?;
        if updated == 0 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    /// Whether the coordinator currently permits dispatch to this deployment's
    /// engine. SPEC §13.2: a remote engine whose readiness is being re-proven
    /// keeps its observed state but must not receive work. Absent reads false.
    pub fn dispatch_enabled(&self, id: &str) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT dispatch_enabled=1 FROM deployments WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    /// Close or open one deployment's own admission.
    ///
    /// ADR 0011 decision 4: a failed deployment stops itself. The coordinator's
    /// process-wide `accepting` flag is for shutdown; one deployment's bad
    /// configuration or failed step must not touch it.
    pub fn set_admission_enabled(&self, id: &str, enabled: bool) -> Result<(), StoreError> {
        // One savepoint: the instances and the deployment row change together or
        // not at all, whether or not the caller already holds a transaction.
        self.conn.execute_batch("SAVEPOINT set_admission_enabled")?;
        let result = (|| {
            // ADR 0013 §6: the deployment's admission switch covers every instance.
            self.conn.execute(
                "UPDATE deployment_instances SET admission_enabled=?2 WHERE deployment_id=?1",
                params![id, enabled as i64],
            )?;
            let updated = self.conn.execute(
                "UPDATE deployments
                 SET admission_enabled = ?2,
                     updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE id = ?1",
                params![id, enabled as i64],
            )?;
            if updated == 0 {
                return Err(StoreError::Conflict);
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.conn.execute_batch("RELEASE set_admission_enabled")?;
                Ok(())
            }
            Err(error) => {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO set_admission_enabled; RELEASE set_admission_enabled",
                );
                Err(error)
            }
        }
    }

    /// Append a journal entry (no inference bodies, ever — evidence only).
    pub fn record_journal(
        &self,
        host_id: Option<&str>,
        operation_id: Option<&str>,
        state: Option<&str>,
        evidence: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO journal_entries (id, host_id, operation_id, state, evidence)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                ulid::Ulid::new().to_string(),
                host_id,
                operation_id,
                state,
                evidence,
            ],
        )?;
        Ok(())
    }

    /// Whether the lifecycle run behind an operation is retained as uncertain.
    ///
    /// An uncertain run is not terminal: the operation stays running, its arm is
    /// kept, and the coordinator resolves it only against a gone-proof. It is still
    /// a durable, observable condition, and a caller waiting on the operation must
    /// be told it at once rather than after its own wait runs out (SPEC §13.2).
    pub fn operation_is_uncertain(&self, operation_id: &str) -> Result<bool, StoreError> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM lifecycle_runs WHERE operation_id=?1 AND state='uncertain')",
                [operation_id],
                |row| row.get(0),
            )
            .map_err(StoreError::from)
    }

    /// All journal evidence recorded for an operation, in insertion order.
    pub fn journal_evidence(&self, operation_id: &str) -> Result<Vec<String>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT evidence FROM journal_entries WHERE operation_id = ?1 ORDER BY rowid",
        )?;
        let rows = stmt.query_map([operation_id], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// The most recent operation recorded for a deployment.
    pub fn latest_operation(
        &self,
        deployment_id: &str,
    ) -> Result<Option<OperationRow>, StoreError> {
        let raw: Option<RawOperationRow> = self
            .conn
            .query_row(
                "SELECT id, deployment_id, kind, state, error_code, accepted_at, updated_at
                 FROM operations WHERE deployment_id = ?1
                 ORDER BY accepted_at DESC, rowid DESC LIMIT 1",
                [deployment_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()?;
        raw.map(
            |(id, deployment_id, kind, state, error_code, accepted_at, updated_at)| {
                Ok(OperationRow {
                    id,
                    deployment_id,
                    kind,
                    state: OpState::parse(&state)?,
                    error_code,
                    accepted_at,
                    updated_at,
                })
            },
        )
        .transpose()
    }

    /// Fetch one operation record by id.
    pub fn get_operation(&self, id: &str) -> Result<Option<OperationRow>, StoreError> {
        let raw: Option<RawOperationRow> = self
            .conn
            .query_row(
                "SELECT id, deployment_id, kind, state, error_code, accepted_at, updated_at
                 FROM operations WHERE id = ?1 AND deployment_id IS NOT NULL",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()?;
        raw.map(
            |(id, deployment_id, kind, state, error_code, accepted_at, updated_at)| {
                Ok(OperationRow {
                    id,
                    deployment_id,
                    kind,
                    state: OpState::parse(&state)?,
                    error_code,
                    accepted_at,
                    updated_at,
                })
            },
        )
        .transpose()
    }

    pub fn record_operation(&self, op: NewOperation) -> Result<OperationRow, StoreError> {
        self.conn.execute(
            "INSERT INTO operations (id, deployment_id, kind, state, error_code, idempotency_key)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![
                op.id.0,
                op.deployment_id,
                op.kind,
                OpState::Pending.as_str(),
                op.idempotency_key,
            ],
        )?;
        self.latest_operation(&op.deployment_id)?
            .filter(|row| row.id == op.id.0)
            .ok_or(StoreError::Conflict)
    }

    pub fn update_operation_state(
        &self,
        id: &str,
        state: OpState,
        error_code: Option<&str>,
    ) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "UPDATE operations
             SET state = ?2, error_code = ?3,
                 updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ?1",
            params![id, state.as_str(), error_code],
        )?;
        if updated == 0 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    pub fn deployment_count(&self) -> Result<i64, StoreError> {
        self.conn
            .query_row("SELECT COUNT(*) FROM deployments", [], |row| row.get(0))
            .map_err(StoreError::from)
    }

    /// The routes a deployment's effective revision serves, in the order the frozen
    /// configuration records them.
    ///
    /// SPEC §3: the first of them is the name the engine was launched to answer to,
    /// so anything addressing that engine must use it rather than the public alias a
    /// client asked for. The two are the same for a single-route deployment and
    /// differ as soon as one carries aliases, which is exactly when guessing would
    /// send an engine a model name it does not serve.
    ///
    /// Read by decoding the frozen revision's `routes` array, which is the same
    /// JSON the launch plan renders `--served-model-name` from, so the router and
    /// the engine cannot disagree about the name. `deployment_routes` cannot answer
    /// this: its rows carry no ordinal, so the only order a query can impose on
    /// them is route text, which is the configured order only by accident. Only the
    /// `routes` field is decoded; nothing here re-resolves the model against the
    /// host's store, which is work a request path should not do.
    ///
    /// A deployment created before managed configuration has no frozen revision and
    /// keeps its single route in the column on its own row, so both forms are read.
    /// An unknown deployment yields an empty list.
    /// Read the frozen [`keystone_config::effective::EffectiveDeployment`] for
    /// a specific `(deployment_id, revision)` (read-only).
    pub fn effective_deployment(
        &self,
        deployment_id: &str,
        revision: i64,
    ) -> Result<Option<keystone_config::effective::EffectiveDeployment>, StoreError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT effective_json FROM effective_revisions WHERE deployment_id=?1 AND revision=?2",
                params![deployment_id, revision],
                |row| row.get(0),
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        keystone_config::effective::decode_effective_snapshot(&raw)
            .map(Some)
            .map_err(|e| {
                StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("deployment {deployment_id} rev {revision} undecodable: {e}"),
                ))
            })
    }

    /// SPEC §8.2 (`inspect deployment --effective-config`): the current
    /// revision's effective configuration, found by id or name, with each
    /// allowed host's resolution of it (ADR 0013 §3). Raw stored values: the
    /// management boundary redacts before anything leaves the service.
    pub fn effective_configuration(
        &self,
        deployment: &str,
    ) -> Result<Option<EffectiveConfiguration>, StoreError> {
        let undecodable = |id: &str, e: serde_json::Error| {
            StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("deployment {id} has an undecodable frozen revision: {e}"),
            ))
        };
        let row: Option<(String, i64, String)> = self
            .conn
            .query_row(
                "SELECT d.id, d.revision, e.effective_json FROM deployments d \
                 JOIN effective_revisions e \
                   ON e.deployment_id=d.id AND e.revision=d.revision \
                 WHERE d.id=?1 OR d.name=?1 ORDER BY d.id=?1 DESC LIMIT 1",
                params![deployment],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((deployment_id, revision, effective_json)) = row else {
            return Ok(None);
        };
        let effective =
            serde_json::from_str(&effective_json).map_err(|e| undecodable(&deployment_id, e))?;
        let mut hosts = Vec::new();
        let mut statement = self.conn.prepare(
            "SELECT host_id, outcome, effective_json, diagnostic FROM host_effective_revisions \
             WHERE deployment_id=?1 AND revision=?2 ORDER BY host_id",
        )?;
        let rows = statement.query_map(params![deployment_id, revision], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (host_id, outcome, json, diagnostic) = row?;
            let effective = json
                .map(|json| serde_json::from_str(&json))
                .transpose()
                .map_err(|e| undecodable(&deployment_id, e))?;
            hosts.push(HostEffectiveConfiguration {
                host_id,
                outcome,
                effective,
                diagnostic,
            });
        }
        Ok(Some(EffectiveConfiguration {
            deployment_id,
            revision,
            effective,
            hosts,
        }))
    }

    pub fn effective_routes(&self, deployment_id: &str) -> Result<Vec<String>, StoreError> {
        let frozen: Option<String> = self
            .conn
            .prepare_cached(
                "SELECT e.effective_json FROM deployments d \
                 JOIN effective_revisions e \
                   ON e.deployment_id=d.id AND e.revision=d.revision \
                 WHERE d.id=?1",
            )?
            .query_row(params![deployment_id], |row| row.get(0))
            .optional()?;
        if let Some(effective_json) = frozen {
            let effective: serde_json::Value =
                serde_json::from_str(&effective_json).map_err(|e| {
                    StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "deployment {deployment_id} has an undecodable frozen revision: {e}"
                        ),
                    ))
                })?;
            let routes = effective
                .get("routes")
                .and_then(serde_json::Value::as_array)
                .map(|routes| {
                    routes
                        .iter()
                        .map(|route| route.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or_else(|| {
                    StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "deployment {deployment_id} froze a revision without a routes list"
                        ),
                    ))
                })?
                .ok_or_else(|| {
                    StoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("deployment {deployment_id} froze a route that is not a string"),
                    ))
                })?;
            return Ok(routes);
        }
        let legacy: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT route_model_id FROM deployments WHERE id=?1",
                params![deployment_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(legacy.flatten().into_iter().collect())
    }

    /// SPEC §10 (`cache_salt`): the engine family (`vllm`, `sglang`,
    /// `tensorfold`) that `revision` of `deployment_id` froze in its effective
    /// profile, so the router can tell whether a launch of that revision
    /// honours a request's prefix-cache partition. `None` when the revision has
    /// no frozen effective configuration (a deployment created before managed
    /// configuration) or names no engine; callers treat that as unknown.
    pub fn revision_engine(
        &self,
        deployment_id: &str,
        revision: i64,
    ) -> Result<Option<String>, StoreError> {
        let engine: Option<Option<String>> = self
            .conn
            .prepare_cached(
                "SELECT CASE WHEN json_valid(effective_json) \
                   AND json_type(effective_json,'$.profile.engine')='text' \
                   THEN json_extract(effective_json,'$.profile.engine') END \
                 FROM effective_revisions WHERE deployment_id=?1 AND revision=?2",
            )?
            .query_row(params![deployment_id, revision], |row| row.get(0))
            .optional()?;
        Ok(engine.flatten())
    }

    /// ADR 0057: whether the frozen revision enabled engine-level priority scheduling.
    pub fn revision_priority_scheduling(
        &self,
        deployment_id: &str,
        revision: i64,
    ) -> Result<bool, StoreError> {
        let enabled: Option<i64> = self
            .conn
            .prepare_cached(
                "SELECT CASE WHEN json_valid(effective_json) \
                   AND json_extract(effective_json,'$.engine_config.priority_scheduling') = 1 \
                   THEN 1 ELSE 0 END \
                 FROM effective_revisions WHERE deployment_id=?1 AND revision=?2",
            )?
            .query_row(params![deployment_id, revision], |row| row.get(0))
            .optional()?;
        Ok(enabled == Some(1))
    }

    /// ADR 0059 A3: whether the exact frozen revision bound to `binding_id`
    /// (resolved for that binding's placed host and device, matching
    /// `ordinary_lifecycle::frozen_on_device`) combines `retention: zero`
    /// (deployment, host, or `memory_only_zdr`) with an external KV cache
    /// (`cache` or `shardiokv`), requiring a non-empty per-request `cache_salt`
    /// at the router.
    ///
    /// Fails closed with `StoreError::Conflict` if a managed binding's frozen
    /// snapshot is missing or corrupt rather than silently returning `false`.
    pub fn binding_require_cache_salt(&self, binding_id: &str) -> Result<bool, StoreError> {
        struct BindingMeta {
            deployment_id: String,
            is_managed: bool,
            revision: i64,
            host_id: Option<String>,
            device: Option<String>,
        }
        let meta = self
            .conn
            .prepare_cached(
                "SELECT b.deployment_id, \
                        (EXISTS(SELECT 1 FROM operations o \
                                WHERE o.deployment_id = d.id \
                                  AND o.kind = 'managed_configuration_create' \
                                  AND o.state = 'succeeded') \
                         OR EXISTS(SELECT 1 FROM effective_revisions er \
                                   WHERE er.deployment_id = d.id)), \
                        b.revision, \
                        i.host_id, \
                        COALESCE(i.device_set, i.device) \
                 FROM runtime_bindings b \
                 JOIN deployments d ON d.id = b.deployment_id \
                 LEFT JOIN deployment_instances i \
                   ON i.deployment_id = b.deployment_id \
                  AND i.instance_index = b.instance_index \
                 WHERE b.id = ?1",
            )?
            .query_row([binding_id], |row| {
                Ok(BindingMeta {
                    deployment_id: row.get(0)?,
                    is_managed: row.get(1)?,
                    revision: row.get(2)?,
                    host_id: row.get(3)?,
                    device: row.get(4)?,
                })
            })
            .optional()?;
        let Some(meta) = meta else {
            return Err(StoreError::Conflict);
        };
        let effective_json = match self.frozen_effective_json_for_binding(
            &meta.deployment_id,
            meta.revision,
            meta.host_id.as_deref(),
            meta.device.as_deref(),
        )? {
            Some(json) => json,
            None if meta.is_managed => return Err(StoreError::Conflict),
            None => return Ok(false),
        };
        effective_json_requires_cache_salt(&effective_json)
    }

    /// ADR 0059 A3: true when the deployment's current revision exists and
    /// EVERY resolved frozen snapshot across all candidate hosts/devices
    /// requires a per-request `cache_salt`. Used by the router to refuse
    /// unsalted requests with HTTP `400 cache_salt_required` before activating
    /// a cold or parked deployment.
    pub fn deployment_always_requires_cache_salt(
        &self,
        deployment_id: &str,
    ) -> Result<bool, StoreError> {
        let current_rev: Option<i64> = self
            .conn
            .prepare_cached("SELECT revision FROM deployments WHERE id = ?1")?
            .query_row([deployment_id], |row| row.get(0))
            .optional()?
            .flatten();
        let Some(revision) = current_rev else {
            return Ok(false);
        };
        let mut snapshots = Vec::new();
        if let Some(canonical) = self
            .conn
            .prepare_cached(
                "SELECT effective_json FROM effective_revisions \
                 WHERE deployment_id = ?1 AND revision = ?2",
            )?
            .query_row(params![deployment_id, revision], |row| {
                row.get::<_, String>(0)
            })
            .optional()?
        {
            snapshots.push(canonical);
        }
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT effective_json FROM host_effective_revisions \
                 WHERE deployment_id = ?1 AND revision = ?2 AND outcome = 'resolved'",
            )?;
            let rows = stmt.query_map(params![deployment_id, revision], |row| {
                row.get::<_, String>(0)
            })?;
            for row in rows {
                snapshots.push(row?);
            }
        }
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT effective_json FROM host_device_effective_revisions \
                 WHERE deployment_id = ?1 AND revision = ?2",
            )?;
            let rows = stmt.query_map(params![deployment_id, revision], |row| {
                row.get::<_, String>(0)
            })?;
            for row in rows {
                snapshots.push(row?);
            }
        }
        if snapshots.is_empty() {
            return Ok(false);
        }
        for raw in snapshots {
            if !effective_json_requires_cache_salt(&raw)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// ADR 0062 §5: normalized `engine_config.common.multimodal` declared by
    /// the deployment's current revision when serving `api: chat`, or `None`
    /// when omitted or for non-chat APIs.
    pub fn deployment_multimodal(
        &self,
        deployment_id: &str,
    ) -> Result<Option<keystone_domain::launch::MultimodalSettings>, StoreError> {
        let row: Option<String> = self
            .conn
            .prepare_cached(
                "SELECT e.effective_json FROM deployments d \
                 JOIN effective_revisions e \
                   ON e.deployment_id = d.id AND e.revision = d.revision \
                 WHERE d.id = ?1",
            )?
            .query_row([deployment_id], |row| row.get(0))
            .optional()?;
        match row {
            Some(raw) => effective_json_multimodal(&raw),
            None => Ok(None),
        }
    }

    /// ADR 0062 §5: normalized `engine_config.common.multimodal` frozen on the
    /// exact revision bound by `binding_id` (matching `binding_require_cache_salt`).
    /// Fails closed on missing/corrupt snapshots for managed bindings.
    pub fn binding_multimodal(
        &self,
        binding_id: &str,
    ) -> Result<Option<keystone_domain::launch::MultimodalSettings>, StoreError> {
        struct BindingMeta {
            deployment_id: String,
            is_managed: bool,
            revision: i64,
            host_id: Option<String>,
            device: Option<String>,
        }
        let meta = self
            .conn
            .prepare_cached(
                "SELECT b.deployment_id, \
                        (EXISTS(SELECT 1 FROM operations o \
                                WHERE o.deployment_id = d.id \
                                  AND o.kind = 'managed_configuration_create' \
                                  AND o.state = 'succeeded') \
                         OR EXISTS(SELECT 1 FROM effective_revisions er \
                                   WHERE er.deployment_id = d.id)), \
                        b.revision, \
                        i.host_id, \
                        COALESCE(i.device_set, i.device) \
                 FROM runtime_bindings b \
                 JOIN deployments d ON d.id = b.deployment_id \
                 LEFT JOIN deployment_instances i \
                   ON i.deployment_id = b.deployment_id \
                  AND i.instance_index = b.instance_index \
                 WHERE b.id = ?1",
            )?
            .query_row([binding_id], |row| {
                Ok(BindingMeta {
                    deployment_id: row.get(0)?,
                    is_managed: row.get(1)?,
                    revision: row.get(2)?,
                    host_id: row.get(3)?,
                    device: row.get(4)?,
                })
            })
            .optional()?;
        let Some(meta) = meta else {
            return Err(StoreError::Conflict);
        };
        let effective_json = match self.frozen_effective_json_for_binding(
            &meta.deployment_id,
            meta.revision,
            meta.host_id.as_deref(),
            meta.device.as_deref(),
        )? {
            Some(json) => json,
            None if meta.is_managed => return Err(StoreError::Conflict),
            None => return Ok(None),
        };
        effective_json_multimodal(&effective_json)
    }

    /// ADR 0062 §6: true when `binding_id`'s frozen snapshot OR its placed
    /// host's current live policy (`approved_host_publications` /
    /// `embedded_host_settings`) requires `retention: zero`. Fails closed with
    /// `StoreError::Conflict` on missing or corrupt policy for managed bindings.
    pub fn binding_is_zero_retention(&self, binding_id: &str) -> Result<bool, StoreError> {
        struct BindingMeta {
            deployment_id: String,
            is_managed: bool,
            revision: i64,
            host_id: Option<String>,
            device: Option<String>,
        }
        let meta = self
            .conn
            .prepare_cached(
                "SELECT b.deployment_id, \
                        (EXISTS(SELECT 1 FROM operations o \
                                WHERE o.deployment_id = d.id \
                                  AND o.kind = 'managed_configuration_create' \
                                  AND o.state = 'succeeded') \
                         OR EXISTS(SELECT 1 FROM effective_revisions er \
                                   WHERE er.deployment_id = d.id)), \
                        b.revision, \
                        i.host_id, \
                        COALESCE(i.device_set, i.device) \
                 FROM runtime_bindings b \
                 JOIN deployments d ON d.id = b.deployment_id \
                 LEFT JOIN deployment_instances i \
                   ON i.deployment_id = b.deployment_id \
                  AND i.instance_index = b.instance_index \
                 WHERE b.id = ?1",
            )?
            .query_row([binding_id], |row| {
                Ok(BindingMeta {
                    deployment_id: row.get(0)?,
                    is_managed: row.get(1)?,
                    revision: row.get(2)?,
                    host_id: row.get(3)?,
                    device: row.get(4)?,
                })
            })
            .optional()?;
        let Some(meta) = meta else {
            return Err(StoreError::Conflict);
        };
        let effective_json = match self.frozen_effective_json_for_binding(
            &meta.deployment_id,
            meta.revision,
            meta.host_id.as_deref(),
            meta.device.as_deref(),
        )? {
            Some(json) => json,
            None if meta.is_managed => return Err(StoreError::Conflict),
            None => return Ok(false),
        };
        let (snapshot_zero, snapshot_has_policy_fallback) =
            effective_json_is_zero_retention(&effective_json)?;
        if snapshot_zero {
            return Ok(true);
        }
        let host_id = meta.host_id.or_else(|| {
            serde_json::from_str::<serde_json::Value>(&effective_json)
                .ok()
                .and_then(|v| {
                    v.get("host")
                        .and_then(|h| h.get("name"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
        });
        if let Some(host_id) = host_id {
            match host_live_zero_retention(&self.conn, &host_id)? {
                Some(true) => return Ok(true),
                Some(false) => return Ok(false),
                None if snapshot_has_policy_fallback => return Ok(false),
                None => return Err(StoreError::Conflict),
            }
        }
        if snapshot_has_policy_fallback {
            Ok(false)
        } else {
            Err(StoreError::Conflict)
        }
    }

    /// ADR 0062 §6: true when the deployment's current revision, ANY resolved
    /// candidate host/device snapshot, OR ANY candidate host's current live
    /// policy (`approved_host_publications` / `embedded_host_settings`, matching
    /// `placement.rs::host_lmcache_settings`) carries `retention: zero`. Fails
    /// closed on missing/corrupt policy.
    pub fn deployment_any_zero_retention(&self, deployment_id: &str) -> Result<bool, StoreError> {
        let row: Option<(Option<i64>, bool)> = self
            .conn
            .prepare_cached(
                "SELECT d.revision, \
                        (EXISTS(SELECT 1 FROM operations o \
                                WHERE o.deployment_id = d.id \
                                  AND o.kind = 'managed_configuration_create' \
                                  AND o.state = 'succeeded') \
                         OR EXISTS(SELECT 1 FROM effective_revisions er \
                                   WHERE er.deployment_id = d.id)) \
                 FROM deployments d WHERE d.id = ?1",
            )?
            .query_row([deployment_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        let Some((current_rev, is_managed)) = row else {
            return Ok(false);
        };
        let Some(revision) = current_rev else {
            return if is_managed {
                Err(StoreError::Conflict)
            } else {
                Ok(false)
            };
        };
        let mut snapshots = Vec::<(Option<String>, String)>::new();
        let mut candidate_hosts = std::collections::BTreeSet::<String>::new();
        if let Some(canonical) = self
            .conn
            .prepare_cached(
                "SELECT effective_json FROM effective_revisions \
                 WHERE deployment_id = ?1 AND revision = ?2",
            )?
            .query_row(params![deployment_id, revision], |row| {
                row.get::<_, String>(0)
            })
            .optional()?
        {
            let host_name = serde_json::from_str::<serde_json::Value>(&canonical)
                .map_err(|_| StoreError::Conflict)?
                .get("host")
                .and_then(|h| h.get("name"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            if let Some(ref name) = host_name {
                candidate_hosts.insert(name.clone());
            }
            snapshots.push((host_name, canonical));
        }
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT h.host_id, h.effective_json FROM host_effective_revisions h \
                 LEFT JOIN enrolled_hosts eh ON eh.host_id = h.host_id \
                 WHERE h.deployment_id = ?1 AND h.revision = ?2 AND h.outcome = 'resolved' \
                   AND (eh.revoked IS NULL OR eh.revoked = 0)",
            )?;
            let rows = stmt.query_map(params![deployment_id, revision], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (host_id, raw) = row?;
                candidate_hosts.insert(host_id.clone());
                snapshots.push((Some(host_id), raw));
            }
        }
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT h.host_id, h.effective_json FROM host_device_effective_revisions h \
                 LEFT JOIN enrolled_hosts eh ON eh.host_id = h.host_id \
                 WHERE h.deployment_id = ?1 AND h.revision = ?2 \
                   AND (eh.revoked IS NULL OR eh.revoked = 0)",
            )?;
            let rows = stmt.query_map(params![deployment_id, revision], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (host_id, raw) = row?;
                candidate_hosts.insert(host_id.clone());
                snapshots.push((Some(host_id), raw));
            }
        }
        {
            let mut stmt = self.conn.prepare_cached(
                "SELECT DISTINCT di.host_id FROM deployment_instances di \
                 LEFT JOIN enrolled_hosts eh ON eh.host_id = di.host_id \
                 WHERE di.deployment_id = ?1 AND di.host_id IS NOT NULL \
                   AND (eh.revoked IS NULL OR eh.revoked = 0)",
            )?;
            let rows = stmt.query_map([deployment_id], |row| row.get::<_, String>(0))?;
            for row in rows {
                candidate_hosts.insert(row?);
            }
        }
        if snapshots.is_empty() && is_managed {
            return Err(StoreError::Conflict);
        }
        let mut host_snapshot_has_retention = std::collections::BTreeMap::<String, bool>::new();
        let mut all_snapshots_have_retention = !snapshots.is_empty();
        for (host_id, raw) in snapshots {
            let (is_zero, has_retention) = effective_json_is_zero_retention(&raw)?;
            if is_zero {
                return Ok(true);
            }
            if !has_retention {
                all_snapshots_have_retention = false;
            }
            if let Some(host_id) = host_id {
                let entry = host_snapshot_has_retention.entry(host_id).or_insert(true);
                *entry &= has_retention;
            }
        }
        for host_id in &candidate_hosts {
            match host_live_zero_retention(&self.conn, host_id)? {
                Some(true) => return Ok(true),
                Some(false) => {}
                None => {
                    if host_snapshot_has_retention.get(host_id) != Some(&true) {
                        return Err(StoreError::Conflict);
                    }
                }
            }
        }
        // If no host name was recorded anywhere yet, check standalone embedded
        // host settings so a standalone zero-retention host still fails closed.
        if candidate_hosts.is_empty() {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT retention FROM embedded_host_settings")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut saw_embedded = false;
            for row in rows {
                saw_embedded = true;
                let retention_str = row?;
                let retention: keystone_config::lmcache::Retention =
                    serde_json::from_value(serde_json::Value::String(retention_str))
                        .map_err(|_| StoreError::Conflict)?;
                if retention == keystone_config::lmcache::Retention::Zero {
                    return Ok(true);
                }
            }
            if is_managed && !saw_embedded && !all_snapshots_have_retention {
                return Err(StoreError::Conflict);
            }
        }
        Ok(false)
    }

    fn frozen_effective_json_for_binding(
        &self,
        deployment_id: &str,
        revision: i64,
        host: Option<&str>,
        device: Option<&str>,
    ) -> Result<Option<String>, StoreError> {
        if let (Some(host), Some(device)) = (host, device) {
            if let Some(raw) = self
                .conn
                .prepare_cached(
                    "SELECT effective_json FROM host_device_effective_revisions \
                     WHERE deployment_id = ?1 AND revision = ?2 AND host_id = ?3 AND device = ?4",
                )?
                .query_row(params![deployment_id, revision, host, device], |row| {
                    row.get::<_, String>(0)
                })
                .optional()?
            {
                return Ok(Some(raw));
            }
        }
        let canonical: Option<(String, Option<String>)> = self
            .conn
            .prepare_cached(
                "SELECT effective_json, \
                   CASE WHEN json_valid(effective_json) \
                        THEN json_extract(effective_json,'$.host.name') END \
                 FROM effective_revisions WHERE deployment_id = ?1 AND revision = ?2",
            )?
            .query_row(params![deployment_id, revision], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let Some((canonical_json, canonical_host)) = canonical else {
            return Ok(None);
        };
        match host {
            Some(host) if canonical_host.as_deref() != Some(host) => self
                .conn
                .prepare_cached(
                    "SELECT effective_json FROM host_effective_revisions \
                     WHERE deployment_id = ?1 AND revision = ?2 AND host_id = ?3 AND outcome = 'resolved'",
                )?
                .query_row(params![deployment_id, revision, host], |row| {
                    row.get::<_, String>(0)
                })
                .optional()?
                .ok_or(StoreError::Conflict)
                .map(Some),
            _ => Ok(Some(canonical_json)),
        }
    }

    /// All enabled routes for `/v1/models` (F1 design §5), each with the API
    /// its deployment's current revision serves (ADR 0030 §5): enabled routes
    /// are listed without waking anything.
    pub fn list_enabled_routes(&self) -> Result<Vec<PublicRoute>, StoreError> {
        let sql = format!(
            // A managed configuration records its routes in `deployment_routes`
            // and clears the column, so both have to be read. The gate is the
            // same for either: admission open and the deployment not suspended.
            "SELECT r.route, {API_COLUMN}, CASE WHEN json_valid(e.effective_json) \
             THEN json_extract(e.effective_json,'$.profile.custom.manifest.field_types') END, \
             CASE WHEN json_valid(e.effective_json) THEN \
             json_extract(e.effective_json,'$.profile.custom.manifest.inputs') END, \
             CASE WHEN json_valid(e.effective_json) THEN \
             json_extract(e.effective_json,'$.engine_config.common.multimodal') END FROM (\
               SELECT route_model_id AS route, id AS deployment_id FROM deployments \
                 WHERE route_model_id IS NOT NULL \
               UNION \
               SELECT route, deployment_id FROM deployment_routes\
             ) r JOIN deployments d ON d.id = r.deployment_id \
             LEFT JOIN effective_revisions e ON e.deployment_id = d.id AND e.revision = d.revision \
             WHERE d.admission_enabled = 1 AND d.suspended = 0 \
             ORDER BY r.route"
        );
        let rows = self
            .conn
            .prepare(&sql)?
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(id, api, types, inputs, multimodal)| {
                let api = api_column(api)?;
                Ok(PublicRoute {
                    id,
                    api,
                    field_types: types
                        .map(|json| {
                            serde_json::from_str(&json).map_err(|_| invalid_column("field_types"))
                        })
                        .transpose()?
                        .unwrap_or_default(),
                    inputs: if api == keystone_config::effective::DeploymentApi::Extractions {
                        inputs
                            .as_deref()
                            .map(|json| {
                                serde_json::from_str(json).map_err(|_| invalid_column("inputs"))
                            })
                            .transpose()?
                            .unwrap_or_else(|| {
                                keystone_config::extractions::InputKind::ALL.to_vec()
                            })
                    } else {
                        Vec::new()
                    },
                    video_inputs: if api == keystone_config::effective::DeploymentApi::Videos {
                        inputs
                            .as_deref()
                            .map(|json| {
                                serde_json::from_str(json).map_err(|_| invalid_column("inputs"))
                            })
                            .transpose()?
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    },
                    chat_multimodal: if api == keystone_config::effective::DeploymentApi::Chat {
                        multimodal
                            .as_deref()
                            .map(|json| {
                                serde_json::from_str(json)
                                    .map_err(|_| invalid_column("chat_multimodal"))
                            })
                            .transpose()?
                    } else {
                        None
                    },
                })
            })
            .collect()
    }

    /// ADR 0030 §2: the API `deployment_id`'s current revision serves, which
    /// decides the inference endpoint that answers for it. `chat` for a
    /// deployment without a frozen effective configuration (created before
    /// managed configuration); `None` when no such deployment exists.
    pub fn deployment_api(
        &self,
        deployment_id: &str,
    ) -> Result<Option<keystone_config::effective::DeploymentApi>, StoreError> {
        static SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
            format!(
                "SELECT {API_COLUMN} FROM deployments d \
                 LEFT JOIN effective_revisions e \
                   ON e.deployment_id = d.id AND e.revision = d.revision \
                 WHERE d.id = ?1"
            )
        });
        let api: Option<Option<String>> = self
            .conn
            .prepare_cached(&SQL)?
            .query_row([deployment_id], |row| row.get(0))
            .optional()?;
        api.map(api_column).transpose()
    }

    /// SPEC §10 (#240): this deployment's declared in-flight bound, or
    /// `None` when undeclared. Host-fixed engine arguments and sampled running
    /// limits are not deployment admission policy (ADR 0014 §§1–2).
    pub fn deployment_request_limit(&self, deployment: &str) -> Result<Option<usize>, StoreError> {
        Ok(request_limit(&self.conn, deployment)?)
    }

    /// ADR 0058 §1: this deployment's frozen conversation recall config and
    /// revision, or `None` when recall is off or absent.
    pub fn deployment_recall(
        &self,
        deployment: &str,
    ) -> Result<Option<(i64, keystone_config::recall::EffectiveRecall)>, StoreError> {
        let row: Option<(i64, bool, Option<String>)> = self
            .conn
            .query_row(
                "SELECT d.revision, e.effective_json IS NULL OR json_valid(e.effective_json), \
                 CASE WHEN json_valid(e.effective_json) THEN \
                 json_extract(e.effective_json,'$.recall') END \
                 FROM deployments d LEFT JOIN effective_revisions e \
                 ON e.deployment_id=d.id AND e.revision=d.revision WHERE d.id=?1",
                [deployment],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match row {
            Some((_, false, _)) => Err(invalid_column("recall")),
            Some((rev, true, Some(json))) => {
                let cfg: keystone_config::recall::EffectiveRecall =
                    serde_json::from_str(&json).map_err(|_| invalid_column("recall"))?;
                Ok((!cfg.mode.is_off()).then_some((rev, cfg)))
            }
            _ => Ok(None),
        }
    }

    #[doc(hidden)]
    pub fn record_effective_json_for_test(
        &self,
        deployment_id: &str,
        revision: i64,
        effective_json: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO effective_revisions(deployment_id,revision,effective_json,fingerprint) \
             VALUES(?1, ?2, ?3, 'fp-test')",
            rusqlite::params![deployment_id, revision, effective_json],
        )?;
        Ok(())
    }

    /// ADR 0041 §3: contracts use the frozen manifest even when admission is closed.
    pub fn deployment_field_types(
        &self,
        deployment: &str,
    ) -> Result<Vec<keystone_config::extractions::FieldType>, StoreError> {
        let row: Option<(bool, Option<String>)> = self
            .conn
            .query_row(
                "SELECT e.effective_json IS NULL OR json_valid(e.effective_json), \
             CASE WHEN json_valid(e.effective_json) THEN \
             json_extract(e.effective_json,'$.profile.custom.manifest.field_types') END \
             FROM deployments d LEFT JOIN effective_revisions e \
             ON e.deployment_id=d.id AND e.revision=d.revision WHERE d.id=?1",
                [deployment],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((false, _)) => Err(invalid_column("field_types")),
            Some((true, Some(json))) => {
                serde_json::from_str(&json).map_err(|_| invalid_column("field_types"))
            }
            _ => Ok(Vec::new()),
        }
    }

    /// T50: input contracts come from the frozen revision, not live configuration.
    pub fn deployment_inputs(
        &self,
        deployment: &str,
    ) -> Result<Vec<keystone_config::extractions::InputKind>, StoreError> {
        let row: Option<(bool, Option<String>)> = self
            .conn
            .query_row(
                "SELECT e.effective_json IS NULL OR json_valid(e.effective_json), \
             CASE WHEN json_valid(e.effective_json) THEN \
             json_extract(e.effective_json,'$.profile.custom.manifest.inputs') END \
             FROM deployments d LEFT JOIN effective_revisions e \
             ON e.deployment_id=d.id AND e.revision=d.revision WHERE d.id=?1",
                [deployment],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((false, _)) => Err(invalid_column("inputs")),
            Some((true, Some(json))) => {
                serde_json::from_str(&json).map_err(|_| invalid_column("inputs"))
            }
            Some((true, None))
                if self.deployment_api(deployment)?
                    == Some(keystone_config::effective::DeploymentApi::Extractions) =>
            {
                Ok(keystone_config::extractions::InputKind::ALL.to_vec())
            }
            _ => Ok(Vec::new()),
        }
    }

    /// ADR 0053 §2–§3: video input kinds declared by the current frozen custom manifest.
    pub fn deployment_video_inputs(
        &self,
        deployment: &str,
    ) -> Result<Vec<keystone_config::videos::VideoInputKind>, StoreError> {
        let row: Option<(bool, Option<String>)> = self
            .conn
            .query_row(
                "SELECT e.effective_json IS NULL OR json_valid(e.effective_json), \
             CASE WHEN json_valid(e.effective_json) THEN \
             json_extract(e.effective_json,'$.profile.custom.manifest.inputs') END \
             FROM deployments d LEFT JOIN effective_revisions e \
             ON e.deployment_id=d.id AND e.revision=d.revision WHERE d.id=?1",
                [deployment],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((false, _)) => Err(invalid_column("inputs")),
            Some((true, Some(json))) => {
                serde_json::from_str(&json).map_err(|_| invalid_column("inputs"))
            }
            _ => Ok(Vec::new()),
        }
    }

    /// ADR 0053 §2–§3: video input kinds marked mandatory by the current frozen
    /// custom manifest (`required_inputs`), empty when omitted.
    pub fn deployment_video_required_inputs(
        &self,
        deployment: &str,
    ) -> Result<Vec<keystone_config::videos::VideoInputKind>, StoreError> {
        let row: Option<(bool, Option<String>)> = self
            .conn
            .query_row(
                "SELECT e.effective_json IS NULL OR json_valid(e.effective_json), \
             CASE WHEN json_valid(e.effective_json) THEN \
             json_extract(e.effective_json,'$.profile.custom.manifest.required_inputs') END \
             FROM deployments d LEFT JOIN effective_revisions e \
             ON e.deployment_id=d.id AND e.revision=d.revision WHERE d.id=?1",
                [deployment],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((false, _)) => Err(invalid_column("required_inputs")),
            Some((true, Some(json))) => {
                serde_json::from_str(&json).map_err(|_| invalid_column("required_inputs"))
            }
            _ => Ok(Vec::new()),
        }
    }

    /// ADR 0053 §2: effective `max_concurrent_jobs` declared by the frozen custom
    /// manifest, defaulting to 1.
    pub fn deployment_max_concurrent_jobs(&self, deployment: &str) -> Result<u32, StoreError> {
        let row: Option<(bool, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT e.effective_json IS NULL OR json_valid(e.effective_json), \
             CASE WHEN json_valid(e.effective_json) THEN \
             json_extract(e.effective_json,'$.profile.custom.manifest.max_concurrent_jobs') END \
             FROM deployments d LEFT JOIN effective_revisions e \
             ON e.deployment_id=d.id AND e.revision=d.revision WHERE d.id=?1",
                [deployment],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            Some((false, _)) => Err(invalid_column("max_concurrent_jobs")),
            Some((true, Some(limit))) => {
                u32::try_from(limit).map_err(|_| invalid_column("max_concurrent_jobs"))
            }
            _ => Ok(keystone_config::videos::DEFAULT_MAX_CONCURRENT_JOBS),
        }
    }

    /// Alias resolution: route_model_id → the deployment serving it (no
    /// model-name guessing — SPEC §10).
    pub fn find_deployment_by_route(
        &self,
        route: &str,
    ) -> Result<Option<DeploymentRow>, StoreError> {
        let raw: Option<RawDeploymentRow> = self
            .conn
            .prepare_cached(
                // Either route form resolves to the same deployment. Managed
                // creation refuses a route already claimed elsewhere, so a route
                // cannot name two deployments across the two tables.
                "SELECT d.id, d.name, d.kind, d.route_model_id, d.desired_state, d.observed_state,
                        d.schema_version, d.current_generation
                 FROM deployments d
                 WHERE d.route_model_id = ?1
                    OR EXISTS(SELECT 1 FROM deployment_routes
                              WHERE route = ?1 AND deployment_id = d.id)
                 ORDER BY d.updated_at DESC LIMIT 1",
            )?
            .query_row([route], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            })
            .optional()?;
        raw.map(
            |(
                id,
                name,
                kind,
                route_model_id,
                desired_state,
                observed_state,
                schema_version,
                current_generation,
            )| {
                Ok(DeploymentRow {
                    id,
                    name,
                    kind,
                    route_model_id,
                    desired_state: lifecycle_from_str(&desired_state)?,
                    observed_state: lifecycle_from_str(&observed_state)?,
                    schema_version,
                    current_generation,
                })
            },
        )
        .transpose()
    }

    /// Monotonic generation bump: increments and records history (F1 G3).
    /// Generations are never reset — a fresh controller continues from the
    /// persisted value.
    pub fn bump_generation(&self, deployment_id: &str) -> Result<i64, StoreError> {
        let conn = &self.conn;
        conn.execute(
            "UPDATE deployments SET current_generation = current_generation + 1,
                updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?1",
            [deployment_id],
        )
        .map_err(StoreError::from)?;
        let gen: i64 = conn
            .query_row(
                "SELECT current_generation FROM deployments WHERE id = ?1",
                [deployment_id],
                |row| row.get(0),
            )
            .map_err(StoreError::from)?;
        // ADR 0013 §5: the F1 bump fences the deployment's first instance, the
        // one a single-instance deployment runs.
        conn.execute(
            "UPDATE deployment_instances SET generation=?2 WHERE deployment_id=?1 AND instance_index=0",
            params![deployment_id, gen],
        )
        .map_err(StoreError::from)?;
        conn.execute(
            "INSERT INTO generation_history(deployment_id, generation) VALUES (?1, ?2)",
            params![deployment_id, gen],
        )
        .map_err(StoreError::from)?;
        Ok(gen)
    }

    /// Generation history for a deployment (asc order).
    pub fn generation_history(
        &self,
        deployment_id: &str,
    ) -> Result<Vec<GenerationRow>, StoreError> {
        let conn = &self.conn;
        let mut stmt = conn.prepare(
            "SELECT generation, started_at, ended_at, outcome FROM generation_history
             WHERE deployment_id = ?1 ORDER BY generation ASC",
        )?;
        let rows = stmt
            .query_map([deployment_id], |row| {
                Ok(GenerationRow {
                    generation: row.get(0)?,
                    started_at: row.get(1)?,
                    ended_at: row.get(2)?,
                    outcome: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Whether an operator has stopped this deployment (T10, SPEC §6.3).
    ///
    /// Read only where automatic activation is decided. It is deliberately not the
    /// `suspended` flag: that one means "eligible to proceed" everywhere in the
    /// ordinary lifecycle, and setting it on a stop breaks the completion, replay
    /// and expiry of the stop itself.
    pub fn is_admin_stopped(&self, id: &str) -> Result<bool, StoreError> {
        self.conn
            .query_row(
                "SELECT admin_stopped FROM deployments WHERE id = ?1",
                [id],
                |row| row.get::<_, i64>(0),
            )
            .map(|value| value != 0)
            .map_err(StoreError::from)
    }

    /// Clear or set the operator's stop intent outside an acceptance.
    ///
    /// An explicit Start uses this: SPEC §6.3 says a start enables the deployment,
    /// so it must lift a previous administrative stop rather than be refused by it.
    pub fn set_admin_stopped(&self, id: &str, stopped: bool) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "UPDATE deployments SET admin_stopped = ?2 WHERE id = ?1",
            params![id, stopped as i64],
        )?;
        if updated == 0 {
            return Err(invalid_column("deployments"));
        }
        Ok(())
    }

    /// The F1 suspension flag. Nothing in production writes it; the ordinary
    /// lifecycle reads it as an eligibility gate.
    pub fn set_suspended(&self, id: &str, suspended: bool) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "UPDATE deployments SET suspended = ?2 WHERE id = ?1",
            params![id, suspended as i64],
        )?;
        if updated == 0 {
            return Err(invalid_column("deployments"));
        }
        Ok(())
    }

    pub fn is_suspended(&self, id: &str) -> Result<bool, StoreError> {
        let v: i64 = self
            .conn
            .query_row(
                "SELECT suspended FROM deployments WHERE id = ?1",
                [id],
                |row| row.get(0),
            )
            .map_err(StoreError::from)?;
        Ok(v != 0)
    }

    /// Operations of one kind for a deployment (asc order) — used by the
    /// switching engine and tests (T15: exactly one wake).
    pub fn operations_of_kind(
        &self,
        deployment_id: &str,
        kind: &str,
    ) -> Result<Vec<OperationRow>, StoreError> {
        let conn = &self.conn;
        let mut stmt = conn.prepare(
            "SELECT id, deployment_id, kind, state, error_code, accepted_at, updated_at
             FROM operations WHERE deployment_id = ?1 AND kind = ?2 ORDER BY accepted_at ASC",
        )?;
        let rows = stmt
            .query_map(params![deployment_id, kind], |row| {
                Ok(OperationRow {
                    id: row.get(0)?,
                    deployment_id: row.get(1)?,
                    kind: row.get(2)?,
                    state: OpState::parse(&row.get::<_, String>(3)?).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
                    error_code: row.get(4)?,
                    accepted_at: row.get(5)?,
                    updated_at: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Journal evidence entries for a deployment (bounded, evidence only).
    pub fn journal_evidence_of(&self, deployment_id: &str) -> Result<Vec<String>, StoreError> {
        let conn = &self.conn;
        let mut stmt = conn.prepare(
            "SELECT j.evidence FROM journal_entries j
             JOIN operations o ON j.operation_id = o.id
             WHERE o.deployment_id = ?1 ORDER BY j.id ASC",
        )?;
        let rows = stmt
            .query_map([deployment_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Deployments currently READY, excluding the named one — the pool
    /// holders the switching engine must drain (F1 design §5).
    pub fn ready_deployments_excluding(&self, exclude: &str) -> Result<Vec<String>, StoreError> {
        let conn = &self.conn;
        let mut stmt =
            conn.prepare("SELECT id FROM deployments WHERE observed_state = 'ready' AND id != ?1")?;
        let rows = stmt
            .query_map([exclude], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Whether a supervisor integration guarantees restart behavior for a
    /// deployment (SPEC §5.2: attached without one marks guarantees
    /// unavailable). F1: only managed deployments carry the guarantee.
    pub fn has_supervisor_guarantee(&self, id: &str) -> Result<bool, StoreError> {
        let kind: String = self
            .conn
            .query_row("SELECT kind FROM deployments WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .map_err(StoreError::from)?;
        Ok(kind != "attached")
    }

    /// ADR 0011 decision 4, ADR 0013 §6: close one instance's own admission.
    /// An instance that gave up is a per-instance failure; its siblings keep
    /// being admitted. `generation` names the instance incarnation that failed
    /// (ADR 0013 §5: deployment and generation identify one incarnation).
    ///
    /// T18: when that incarnation is no longer current (a stop or a later
    /// activation fenced it) the report is stale and nothing closes. There is
    /// deliberately no deployment-wide fallback: one instance's failure must
    /// never close its siblings. Prefer [`Self::close_instance_admission_at`],
    /// which also names the instance.
    pub fn close_instance_admission(
        &self,
        deployment_id: &str,
        generation: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE deployment_instances SET admission_enabled=0 WHERE deployment_id=?1 AND generation=?2",
            params![deployment_id, generation],
        )?;
        Ok(())
    }

    /// ADR 0011 decision 4, ADR 0013 §6: close exactly instance
    /// `instance_index` of the deployment, fenced by the generation its plan
    /// carried. Returns whether the instance was closed; `false` means the
    /// incarnation is stale (T18) and nothing changed. Siblings and the
    /// deployment-level switch are never touched.
    pub fn close_instance_admission_at(
        &self,
        deployment_id: &str,
        instance_index: i64,
        generation: i64,
    ) -> Result<bool, StoreError> {
        let updated = self.conn.execute(
            "UPDATE deployment_instances SET admission_enabled=0
             WHERE deployment_id=?1 AND instance_index=?2 AND generation=?3",
            params![deployment_id, instance_index, generation],
        )?;
        Ok(updated == 1)
    }

    /// Stale-generation check (T18): observed must be >= current. ADR 0013 §5:
    /// a generation that is some instance's current one is current.
    pub fn check_generation(&self, deployment_id: &str, observed: i64) -> Result<i64, StoreError> {
        let instance: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM deployment_instances WHERE deployment_id=?1 AND generation=?2)",
            params![deployment_id, observed],
            |row| row.get(0),
        )?;
        if instance {
            return Ok(observed);
        }
        let current: i64 = self
            .conn
            .query_row(
                "SELECT current_generation FROM deployments WHERE id = ?1",
                [deployment_id],
                |row| row.get(0),
            )
            .map_err(StoreError::from)?;
        if observed >= current {
            Ok(current)
        } else {
            Err(StoreError::StaleGeneration)
        }
    }

    /// Persist the initial reservation intent at acceptance: an owner
    /// account (deployment allocation) plus its physical reservation.
    pub fn insert_reservation(&self, row: &ReservationRow) -> Result<(), StoreError> {
        let conn = &self.conn;
        conn.execute(
            "INSERT OR IGNORE INTO owners(id, kind, deployment_id) VALUES (?1, 'deployment_allocation', ?2)",
            params![row.owner_id, row.owner_id],
        )
        .map_err(StoreError::from)?;
        conn.execute(
            "INSERT INTO reservations(owner_id, domain_id, bytes, phase, exclusive_devices)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                row.owner_id,
                row.domain_id,
                row.bytes,
                row.phase,
                serde_json::to_string(&row.exclusive_devices).map_err(|e| StoreError::Sql(
                    rusqlite::Error::ToSqlConversionFailure(Box::new(e))
                ))?
            ],
        )
        .map_err(StoreError::from)?;
        Ok(())
    }

    pub fn reservations_for_owner(
        &self,
        owner_id: &str,
    ) -> Result<Vec<ReservationRow>, StoreError> {
        let conn = &self.conn;
        let mut stmt = conn.prepare(
            "SELECT owner_id, domain_id, bytes, phase, exclusive_devices
             FROM reservations WHERE owner_id = ?1 ORDER BY rowid ASC",
        )?;
        let rows = stmt
            .query_map([owner_id], |row| {
                let devices: String = row.get(4)?;
                Ok(ReservationRow {
                    owner_id: row.get(0)?,
                    domain_id: row.get(1)?,
                    bytes: row.get(2)?,
                    phase: row.get(3)?,
                    exclusive_devices: serde_json::from_str(&devices).unwrap_or_default(),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

/// Parse a frozen `EffectiveDeployment` JSON snapshot and decide whether it
/// requires mandatory per-request `cache_salt` at the router (ADR 0059 A3).
/// Fails closed with `StoreError::Conflict` on invalid JSON.
fn effective_json_requires_cache_salt(raw: &str) -> Result<bool, StoreError> {
    let doc: serde_json::Value = serde_json::from_str(raw).map_err(|_| StoreError::Conflict)?;
    let Some(obj) = doc.as_object() else {
        return Err(StoreError::Conflict);
    };
    let has_cache = obj.get("cache").is_some_and(serde_json::Value::is_object)
        || obj
            .get("shardiokv")
            .is_some_and(serde_json::Value::is_object);
    if !has_cache {
        return Ok(false);
    }
    let retention_zero = obj.get("retention").and_then(serde_json::Value::as_str) == Some("zero")
        || obj
            .get("host")
            .and_then(|h| h.get("retention"))
            .and_then(serde_json::Value::as_str)
            == Some("zero")
        || obj
            .get("cache")
            .and_then(|c| c.get("memory_only_zdr"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
    Ok(retention_zero)
}

/// Parse a frozen `EffectiveDeployment` JSON snapshot and return its declared
/// `engine_config.common.multimodal` policy when `api` is `chat` (or omitted).
/// Fails closed with `StoreError::Conflict` on corrupt JSON or invalid policy.
fn effective_json_multimodal(
    raw: &str,
) -> Result<Option<keystone_domain::launch::MultimodalSettings>, StoreError> {
    let doc: serde_json::Value = serde_json::from_str(raw).map_err(|_| StoreError::Conflict)?;
    let Some(obj) = doc.as_object() else {
        return Err(StoreError::Conflict);
    };
    if let Some(api) = obj.get("api").and_then(serde_json::Value::as_str) {
        if api != "chat" {
            return Ok(None);
        }
    }
    let Some(mm) = obj
        .get("engine_config")
        .and_then(|ec| ec.get("common"))
        .and_then(|c| c.get("multimodal"))
    else {
        return Ok(None);
    };
    if mm.is_null() {
        return Ok(None);
    }
    serde_json::from_value(mm.clone())
        .map(Some)
        .map_err(|_| StoreError::Conflict)
}

fn parse_strict_retention(
    value: Option<&serde_json::Value>,
) -> Result<Option<keystone_config::lmcache::Retention>, StoreError> {
    match value {
        None => Ok(None),
        // Explicit `null` is rejected by the authoritative host config parser
        // (`remote_roles.rs`); never treat explicit `null` as `Standard`.
        Some(v) => serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|_| StoreError::Conflict),
    }
}

/// ADR 0062 §6 / ADR 0033 §§9–10: read a host's current live retention policy
/// from the same authority placement uses (`approved_host_publications`, then
/// `embedded_host_settings`). Fails closed with `StoreError::Conflict` if
/// stored policy JSON/enum is corrupt or an active enrolled remote host lacks
/// an approved publication.
fn host_live_zero_retention(
    conn: &rusqlite::Connection,
    host_id: &str,
) -> Result<Option<bool>, StoreError> {
    let published: Option<String> = conn
        .prepare_cached("SELECT config_json FROM approved_host_publications WHERE host_id = ?1")?
        .query_row([host_id], |row| row.get(0))
        .optional()?;
    if let Some(document) = published {
        let doc: serde_json::Value =
            serde_json::from_str(&document).map_err(|_| StoreError::Conflict)?;
        let obj = doc.as_object().ok_or(StoreError::Conflict)?;
        let retention = parse_strict_retention(obj.get("retention"))?
            .unwrap_or(keystone_config::lmcache::Retention::Standard);
        return Ok(Some(retention == keystone_config::lmcache::Retention::Zero));
    }
    let embedded: Option<String> = conn
        .prepare_cached("SELECT retention FROM embedded_host_settings WHERE host_id = ?1")?
        .query_row([host_id], |row| row.get(0))
        .optional()?;
    if let Some(retention_str) = embedded {
        let retention: keystone_config::lmcache::Retention =
            serde_json::from_value(serde_json::Value::String(retention_str))
                .map_err(|_| StoreError::Conflict)?;
        return Ok(Some(retention == keystone_config::lmcache::Retention::Zero));
    }
    // An active enrolled remote host without an approved publication has no
    // established live retention policy: fail closed.
    let enrolled: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM enrolled_hosts WHERE host_id = ?1 AND revoked = 0)",
        )?
        .query_row([host_id], |row| row.get(0))?;
    if enrolled {
        return Err(StoreError::Conflict);
    }
    Ok(None)
}

/// Parse a frozen `EffectiveDeployment` JSON snapshot and return
/// `(is_zero_retention, has_valid_policy_fallback)` (ADR 0062 §6). Strictly
/// validates `retention`, `host.retention`, and `cache.memory_only_zdr`,
/// failing closed with `StoreError::Conflict` on invalid JSON, explicit `null`,
/// or corrupt values. Note that `EffectiveDeployment` omits `"retention"` when
/// `Retention::Standard` (`skip_serializing_if = is_standard`), so a valid
/// `host` object omitting `"retention"` is a valid `Standard` fallback.
fn effective_json_is_zero_retention(raw: &str) -> Result<(bool, bool), StoreError> {
    let doc: serde_json::Value = serde_json::from_str(raw).map_err(|_| StoreError::Conflict)?;
    let Some(obj) = doc.as_object() else {
        return Err(StoreError::Conflict);
    };
    let dep_ret = parse_strict_retention(obj.get("retention"))?;
    let mut has_host_object = false;
    let host_ret = match obj.get("host") {
        None => None,
        Some(host) => {
            let host_obj = host.as_object().ok_or(StoreError::Conflict)?;
            has_host_object = true;
            parse_strict_retention(host_obj.get("retention"))?
        }
    };
    let zdr_cache = match obj.get("cache") {
        None | Some(serde_json::Value::Null) => false,
        Some(cache) => {
            let cache_obj = cache.as_object().ok_or(StoreError::Conflict)?;
            match cache_obj.get("memory_only_zdr") {
                None | Some(serde_json::Value::Null) => false,
                Some(v) => v.as_bool().ok_or(StoreError::Conflict)?,
            }
        }
    };
    let is_zero = dep_ret == Some(keystone_config::lmcache::Retention::Zero)
        || host_ret == Some(keystone_config::lmcache::Retention::Zero)
        || zdr_cache;
    let has_valid_fallback = dep_ret.is_some() || has_host_object;
    Ok((is_zero, has_valid_fallback))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AcceptDeployment, Store};

    fn req(name: &str, key: &str) -> AcceptDeployment {
        AcceptDeployment {
            id: DeploymentId::new(),
            name: name.to_string(),
            kind: "model".to_string(),
            route_model_id: None,
            desired_state: LifecycleState::Stopped,
            schema_version: 1,
            idempotency_key: key.to_string(),
            initial_operation_id: OperationId(format!("op-{}", ulid::Ulid::new())),
        }
    }

    /// A managed deployment's routes live in `deployment_routes`; the column on
    /// the deployment row is the legacy single-route form and managed creation
    /// deliberately clears it. A router that reads only the column serves nothing
    /// a managed configuration created, which is every deployment the CLI makes.
    #[test]
    fn a_managed_route_is_servable() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("managed", "managed")).unwrap();
        let id = accepted.deployment_id.to_string();
        store
            .conn
            .execute(
                "UPDATE deployments SET admission_enabled=1,observed_state='ready' WHERE id=?1",
                [&id],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO deployment_routes(route,deployment_id) VALUES('managed-route',?1)",
                [&id],
            )
            .unwrap();

        assert_eq!(
            store.list_enabled_routes().unwrap(),
            vec![PublicRoute {
                id: "managed-route".to_string(),
                api: keystone_config::effective::DeploymentApi::Chat,
                field_types: Vec::new(),
                inputs: Vec::new(),
                video_inputs: Vec::new(),
                chat_multimodal: None,
            }],
            "a managed route is listed"
        );
        let found = store
            .find_deployment_by_route("managed-route")
            .unwrap()
            .expect("a managed route resolves to its deployment");
        assert_eq!(found.id, id);
    }

    /// Suspension and closed admission still hide a managed route, exactly as they
    /// hide a legacy one. The route's storage changed; the gate did not.
    #[test]
    fn a_suspended_managed_route_is_not_listed() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("managed", "managed")).unwrap();
        let id = accepted.deployment_id.to_string();
        store
            .conn
            .execute(
                "INSERT INTO deployment_routes(route,deployment_id) VALUES('managed-route',?1)",
                [&id],
            )
            .unwrap();
        for sql in [
            "UPDATE deployments SET admission_enabled=1,suspended=1 WHERE id=?1",
            "UPDATE deployments SET admission_enabled=0,suspended=0 WHERE id=?1",
        ] {
            store.conn.execute(sql, [&id]).unwrap();
            assert!(
                store.list_enabled_routes().unwrap().is_empty(),
                "a closed or suspended deployment offers no route"
            );
        }
    }

    // T43 (ADR 0030 §§2, 5): a route carries the API of its deployment's
    // current revision, so the router can tell which endpoint answers it
    // without waking anything; a revision change moves it.
    #[test]
    fn a_route_names_the_api_of_the_current_revision() {
        use keystone_config::effective::DeploymentApi;
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("managed", "managed")).unwrap();
        let id = accepted.deployment_id.to_string();
        store
            .conn
            .execute_batch(&format!(
                "UPDATE deployments SET admission_enabled=1 WHERE id='{id}';
                 INSERT INTO deployment_routes(route,deployment_id) VALUES('r',  '{id}');
                 INSERT INTO effective_revisions VALUES('{id}',1,'{{\"api\":\"decisions\"}}','f1'),
                                                       ('{id}',2,'{{\"name\":\"chat\"}}','f2'),
                                                       ('{id}',3,'not json','f3'),
                                                       ('{id}',4,'{{\"api\":\"embeddings\"}}','f4'),
                                                       ('{id}',5,'{{\"api\":\"bogus\"}}','f5'),
                                                       ('{id}',6,'{{\"api\":\"extractions\",\"profile\":{{\"custom\":{{\"manifest\":{{\"field_types\":[\"text\",\"number\"]}}}}}}}}','f6');"
            ))
            .unwrap();
        let api = |store: &Store| {
            let listed = store.list_enabled_routes().unwrap();
            assert_eq!(listed.len(), 1);
            let api = store.deployment_api(&id).unwrap().unwrap();
            assert_eq!(listed[0].api, api, "listing and lookup agree");
            api
        };
        assert_eq!(api(&store), DeploymentApi::Decisions);
        // T47 (ADR 0036 §1): an embeddings revision reads as embeddings.
        for (revision, expected) in [
            (2, DeploymentApi::Chat),
            (3, DeploymentApi::Chat),
            (4, DeploymentApi::Embeddings),
            // T50 (ADR 0041 §§1, 6): route lookup retains extraction identity.
            (6, DeploymentApi::Extractions),
        ] {
            store
                .conn
                .execute(
                    "UPDATE deployments SET revision=?1 WHERE id=?2",
                    params![revision, id],
                )
                .unwrap();
            assert_eq!(api(&store), expected, "revision {revision}");
        }
        // T50 / ADR 0041 §§3, 6: contracts and discovery use frozen types;
        // closing admission removes discovery, not the declared contract.
        let types = vec![
            keystone_config::extractions::FieldType::Text,
            keystone_config::extractions::FieldType::Number,
        ];
        assert_eq!(store.list_enabled_routes().unwrap()[0].field_types, types);
        assert_eq!(store.deployment_field_types(&id).unwrap(), types);
        store
            .conn
            .execute(
                "UPDATE deployments SET admission_enabled=0 WHERE id=?1",
                [&id],
            )
            .unwrap();
        assert!(store.list_enabled_routes().unwrap().is_empty());
        assert_eq!(store.deployment_field_types(&id).unwrap(), types);
        // A value no revision can carry is corruption, never chat.
        store
            .conn
            .execute("UPDATE deployments SET revision=5 WHERE id=?1", params![id])
            .unwrap();
        assert!(store.deployment_api(&id).is_err());
        assert_eq!(store.deployment_api("absent").unwrap(), None);
    }

    // T50: discovery and validation read input declarations from frozen revisions.
    #[test]
    fn frozen_inputs_default_and_explicit_survive_closed_admission() {
        use keystone_config::extractions::InputKind;
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("managed", "managed")).unwrap();
        let id = accepted.deployment_id.to_string();
        store
            .conn
            .execute(
                "INSERT INTO deployment_routes(route,deployment_id) VALUES('extractor',?1)",
                [&id],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO effective_revisions VALUES(?1,1,?2,'f1')",
                params![id, r#"{"api":"extractions"}"#],
            )
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE deployments SET admission_enabled=1 WHERE id=?1",
                [&id],
            )
            .unwrap();
        assert_eq!(store.deployment_inputs(&id).unwrap(), InputKind::ALL);
        assert_eq!(
            store.list_enabled_routes().unwrap()[0].inputs,
            InputKind::ALL
        );
        store
            .conn
            .execute(
                "INSERT INTO effective_revisions VALUES(?1,2,?2,'f2')",
                params![
                    id,
                    r#"{"api":"extractions","profile":{"custom":{"manifest":{"inputs":["text"]}}}}"#
                ],
            )
            .unwrap();
        store
            .conn
            .execute("UPDATE deployments SET revision=2 WHERE id=?1", [&id])
            .unwrap();
        assert_eq!(store.deployment_inputs(&id).unwrap(), vec![InputKind::Text]);
        assert_eq!(
            store.list_enabled_routes().unwrap()[0].inputs,
            vec![InputKind::Text]
        );
        store
            .conn
            .execute(
                "UPDATE deployments SET admission_enabled=0 WHERE id=?1",
                [&id],
            )
            .unwrap();
        assert_eq!(store.deployment_inputs(&id).unwrap(), vec![InputKind::Text]);
        assert!(store.list_enabled_routes().unwrap().is_empty());
        store.conn.execute(
            "UPDATE effective_revisions SET effective_json='not json' WHERE deployment_id=?1 AND revision=2",
            [&id],
        ).unwrap();
        assert!(store.deployment_inputs(&id).is_err());
    }

    // T50 / ADR 0041 §3: corrupt frozen JSON cannot become an empty declaration.
    #[test]
    fn deployment_field_types_refuses_malformed_frozen_json() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("managed", "managed")).unwrap();
        let id = accepted.deployment_id.to_string();
        store
            .conn
            .execute(
                "INSERT INTO effective_revisions \
                 (deployment_id,revision,effective_json,fingerprint) \
                 VALUES(?1,1,'not json','fp')",
                [&id],
            )
            .unwrap();

        assert!(matches!(
            store.deployment_field_types(&id),
            Err(StoreError::Sql(rusqlite::Error::InvalidColumnType(
                0,
                name,
                rusqlite::types::Type::Text
            ))) if name == "field_types"
        ));
    }

    /// SPEC §3: the engine is launched to answer to the frozen revision's first
    /// route, so the name the router addresses it by has to come from that same
    /// list in that same order. `deployment_routes` carries no ordinal, so a query
    /// over it can only order by route text; here that would name "alpha" and every
    /// request would reach an engine serving "zeta".
    // T19
    #[test]
    fn the_served_name_is_the_frozen_revisions_first_route_not_the_alphabetical_one() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("ordered", "ordered")).unwrap();
        let id = accepted.deployment_id.to_string();
        store
            .conn
            .execute(
                "INSERT INTO effective_revisions(deployment_id,revision,effective_json,fingerprint) \
                 VALUES(?1,1,?2,'fp')",
                params![&id, r#"{"routes":["zeta","alpha"]}"#],
            )
            .unwrap();
        for route in ["alpha", "zeta"] {
            store
                .conn
                .execute(
                    "INSERT INTO deployment_routes(route,deployment_id) VALUES(?1,?2)",
                    params![route, &id],
                )
                .unwrap();
        }

        assert_eq!(
            store.effective_routes(&id).unwrap(),
            vec!["zeta".to_string(), "alpha".to_string()],
            "the frozen revision's order is preserved"
        );
    }

    /// A deployment that predates managed configuration has no frozen revision and
    /// keeps its one route in the column, which is still the answer.
    // T19
    #[test]
    fn a_legacy_deployment_without_a_frozen_revision_still_reports_its_route() {
        let store = Store::open_in_memory().unwrap();
        let mut request = req("legacy", "legacy");
        request.route_model_id = Some("legacy-route".to_string());
        let accepted = store.accept_deployment(request).unwrap();
        assert_eq!(
            store
                .effective_routes(&accepted.deployment_id.to_string())
                .unwrap(),
            vec!["legacy-route".to_string()]
        );
        assert!(store.effective_routes("missing").unwrap().is_empty());
    }

    /// SPEC §10 (`cache_salt`): the engine family is read from the named
    /// revision's frozen profile; a revision without one, a non-text engine or
    /// an unknown deployment is unknown.
    #[test]
    fn a_revisions_engine_family_is_read_from_its_frozen_profile() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("salted", "salted")).unwrap();
        let id = accepted.deployment_id.to_string();
        for (revision, effective) in [
            (1, r#"{"profile":{"engine":"tensorfold"}}"#),
            (2, r#"{"profile":{"engine":"sglang"}}"#),
            (3, r#"{"profile":{"engine":7}}"#),
        ] {
            store
                .conn
                .execute(
                    "INSERT INTO effective_revisions(deployment_id,revision,effective_json,fingerprint) \
                     VALUES(?1,?2,?3,'fp')",
                    params![&id, revision, effective],
                )
                .unwrap();
        }
        assert_eq!(
            store.revision_engine(&id, 1).unwrap().as_deref(),
            Some("tensorfold")
        );
        assert_eq!(
            store.revision_engine(&id, 2).unwrap().as_deref(),
            Some("sglang")
        );
        assert_eq!(store.revision_engine(&id, 3).unwrap(), None);
        assert_eq!(store.revision_engine(&id, 4).unwrap(), None);
        assert_eq!(store.revision_engine("missing", 1).unwrap(), None);
    }

    #[test]
    fn op_state_round_trips() {
        for state in [
            OpState::Pending,
            OpState::Running,
            OpState::Succeeded,
            OpState::Failed,
        ] {
            assert_eq!(OpState::parse(state.as_str()).unwrap(), state);
        }
        assert!(OpState::parse("bogus").is_err());
    }

    #[test]
    fn lifecycle_strings_round_trip() {
        for state in LifecycleState::ALL {
            assert_eq!(
                lifecycle_from_str(lifecycle_to_str(*state)).unwrap(),
                *state
            );
        }
    }

    #[test]
    fn unknown_operation_update_is_conflict() {
        let s = Store::open_in_memory().unwrap();
        assert!(matches!(
            s.update_operation_state("missing", OpState::Running, None),
            Err(StoreError::Conflict)
        ));
    }

    #[test]
    fn record_operation_appends_and_orders() {
        let s = Store::open_in_memory().unwrap();
        let accepted = s.accept_deployment(req("d1", "k1")).unwrap();
        let dep = accepted.deployment_id.to_string();
        let op = s
            .record_operation(NewOperation {
                id: OperationId("op-2".into()),
                deployment_id: dep.clone(),
                kind: "start".into(),
                idempotency_key: None,
            })
            .unwrap();
        assert_eq!(op.state, OpState::Pending);
        let latest = s.latest_operation(&dep).unwrap().unwrap();
        assert_eq!(latest.id, "op-2");
        s.update_operation_state("op-2", OpState::Failed, Some("boom"))
            .unwrap();
        let latest = s.latest_operation(&dep).unwrap().unwrap();
        assert_eq!(latest.state, OpState::Failed);
        assert_eq!(latest.error_code.as_deref(), Some("boom"));
    }

    #[test]
    fn fresh_deployments_observe_stopped_and_observed_state_round_trips() {
        let s = Store::open_in_memory().unwrap();
        let accepted = s.accept_deployment(req("d1", "k1")).unwrap();
        let dep = accepted.deployment_id.to_string();
        assert_eq!(
            s.get_deployment(&dep).unwrap().unwrap().observed_state,
            LifecycleState::Stopped
        );
        s.set_observed_state(&dep, LifecycleState::Ready).unwrap();
        assert_eq!(
            s.get_deployment(&dep).unwrap().unwrap().observed_state,
            LifecycleState::Ready
        );
        assert!(matches!(
            s.set_observed_state("missing", LifecycleState::Ready),
            Err(StoreError::Conflict)
        ));
    }

    #[test]
    fn journal_entries_record_evidence() {
        let s = Store::open_in_memory().unwrap();
        s.record_journal(Some("local"), Some("op-1"), Some("ready"), "{}")
            .unwrap();
        let (op, evidence): (Option<String>, String) = s
            .conn
            .query_row(
                "SELECT operation_id, evidence FROM journal_entries",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(op.as_deref(), Some("op-1"));
        assert_eq!(evidence, "{}");
    }

    /// A two-instance managed deployment: instance 0 at generation 4 and
    /// instance 1 at generation 5, both admitted.
    fn two_admitted_instances(s: &Store) {
        s.conn
            .execute_batch(
                r#"INSERT INTO deployments(id,name,kind,desired_state,observed_state,admission_enabled,dispatch_enabled,suspended,current_generation,schema_version,revision) VALUES('d','d','model','ready','ready',1,1,0,5,1,1);
                INSERT INTO effective_revisions VALUES('d',1,'{}','f');
                INSERT INTO deployment_revision_instances(deployment_id,revision,instances,placement_json) VALUES('d',1,2,'{"hosts":null,"selector":{},"strategy":"spread","max_per_host":null}');
                INSERT INTO deployment_instances(deployment_id,instance_index) VALUES('d',1);
                UPDATE deployment_instances SET revision=1,generation=4,desired_state='ready',observed_state='ready',admission_enabled=1,dispatch_enabled=1 WHERE deployment_id='d' AND instance_index=0;
                UPDATE deployment_instances SET revision=1,generation=5,desired_state='ready',observed_state='ready',admission_enabled=1,dispatch_enabled=1 WHERE deployment_id='d' AND instance_index=1;"#,
            )
            .unwrap();
    }

    fn instance_admission(s: &Store) -> Vec<(i64, i64)> {
        let mut stmt = s
            .conn
            .prepare("SELECT instance_index,admission_enabled FROM deployment_instances WHERE deployment_id='d' ORDER BY instance_index")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    /// ADR 0011 decision 4, ADR 0013 §6: one instance that gave up closes only
    /// its own admission; its sibling and the deployment keep being admitted.
    // T16 T29
    #[test]
    fn one_instance_failure_closes_only_that_instance() {
        let s = Store::open_in_memory().unwrap();
        two_admitted_instances(&s);
        assert!(s.close_instance_admission_at("d", 1, 5).unwrap());
        assert_eq!(instance_admission(&s), vec![(0, 1), (1, 0)]);
        let deployment: i64 = s
            .conn
            .query_row(
                "SELECT admission_enabled FROM deployments WHERE id='d'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            deployment, 1,
            "the deployment keeps admitting through instance 0"
        );
    }

    /// T18: a failure reported for an incarnation a later activation or a stop
    /// already replaced is stale. It closes nothing, and never falls back to
    /// closing every instance of the deployment.
    // T16 T18
    #[test]
    fn a_stale_instance_failure_closes_nothing() {
        let s = Store::open_in_memory().unwrap();
        two_admitted_instances(&s);
        // Generation 4 is instance 0's, not instance 1's.
        assert!(!s.close_instance_admission_at("d", 1, 4).unwrap());
        assert!(!s.close_instance_admission_at("d", 1, 3).unwrap());
        assert_eq!(instance_admission(&s), vec![(0, 1), (1, 1)]);
        // The generation-only form has no deployment-wide fallback either.
        s.close_instance_admission("d", 3).unwrap();
        assert_eq!(instance_admission(&s), vec![(0, 1), (1, 1)]);
        s.close_instance_admission("d", 5).unwrap();
        assert_eq!(instance_admission(&s), vec![(0, 1), (1, 0)]);
    }

    /// The deployment-level switch writes the instances and the deployment row
    /// together or not at all.
    // T16
    #[test]
    fn deployment_admission_switch_is_atomic() {
        let s = Store::open_in_memory().unwrap();
        two_admitted_instances(&s);
        s.conn
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_deployment_write BEFORE UPDATE OF updated_at ON deployments
                 BEGIN SELECT RAISE(ABORT,'refused'); END;",
            )
            .unwrap();
        assert!(s.set_admission_enabled("d", false).is_err());
        assert_eq!(instance_admission(&s), vec![(0, 1), (1, 1)]);
        s.conn
            .execute_batch("DROP TRIGGER refuse_deployment_write")
            .unwrap();
        s.set_admission_enabled("d", false).unwrap();
        assert_eq!(instance_admission(&s), vec![(0, 0), (1, 0)]);
    }

    /// ADR 0057 (M-10): `revision_priority_scheduling` reads only the queried
    /// frozen revision's `$.engine_config.priority_scheduling` boolean.
    #[test]
    fn revision_priority_scheduling_reads_frozen_revision_setting() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("prio", "prio")).unwrap();
        let id = accepted.deployment_id.to_string();
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO effective_revisions VALUES \
                    ('{id}', 1, '{{\"engine_config\":{{\"engine\":\"sglang\"}}}}', 'f1'), \
                    ('{id}', 2, '{{\"engine_config\":{{\"engine\":\"sglang\",\"priority_scheduling\":false}}}}', 'f2'), \
                    ('{id}', 3, '{{\"engine_config\":{{\"engine\":\"sglang\",\"priority_scheduling\":true}}}}', 'f3'), \
                    ('{id}', 4, 'not json', 'f4');"
            ))
            .unwrap();
        assert!(!store.revision_priority_scheduling(&id, 1).unwrap());
        assert!(!store.revision_priority_scheduling(&id, 2).unwrap());
        assert!(store.revision_priority_scheduling(&id, 3).unwrap());
        assert!(!store.revision_priority_scheduling(&id, 4).unwrap());
        assert!(!store.revision_priority_scheduling(&id, 99).unwrap());
    }

    /// ADR 0059 A3: `binding_require_cache_salt` resolves the binding's placed
    /// host/device snapshot (not just canonical `effective_revisions`), fails
    /// closed on missing or corrupt rows, and `deployment_always_requires_cache_salt`
    /// returns true only when every candidate host requires `cache_salt`.
    #[test]
    fn binding_require_cache_salt_resolves_per_host_and_fails_closed() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store
            .accept_deployment(req("zdr-salt-ab", "zdr-salt-ab"))
            .unwrap();
        let id = accepted.deployment_id.to_string();

        // Case 1: Host A (canonical) is standard, Host B is retention: zero.
        // Keep realistic `kind = 'model'` (as `accept_managed_configuration` writes).
        let std_a = r#"{"host":{"name":"host-a"},"cache":{"kind":"shardiokv"}}"#;
        let zdr_b = r#"{"host":{"name":"host-b","retention":"zero"},"cache":{"kind":"shardiokv","memory_only_zdr":true}}"#;
        let std_tp = r#"{"host":{"name":"host-b"},"cache":{"kind":"shardiokv"}}"#;
        store
            .conn
            .execute_batch(&format!(
                "UPDATE deployments SET kind = 'model', revision = 1 WHERE id = '{id}'; \
                 INSERT INTO effective_revisions VALUES ('{id}', 1, '{std_a}', 'fp-a'); \
                 INSERT INTO host_effective_revisions(deployment_id,revision,host_id,outcome,effective_json,fingerprint) \
                   VALUES ('{id}', 1, 'host-b', 'resolved', '{zdr_b}', 'fp-b'); \
                 INSERT INTO host_device_effective_revisions(deployment_id,revision,host_id,device,effective_json,fingerprint,source_json) \
                   VALUES ('{id}', 1, 'host-b', 'gpu0,gpu1', '{std_tp}', 'fp-tp', '{{}}'); \
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id,device,device_set) VALUES \
                   ('{id}', 0, 'host-a', NULL, NULL), \
                   ('{id}', 1, 'host-b', NULL, NULL), \
                   ('{id}', 4, 'host-b', 'gpu0', 'gpu0,gpu1'); \
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index) VALUES \
                   ('bind-a', '{id}', 1, 'inc-a', 'managed', '{{}}', '[]', 'live', 0), \
                   ('bind-b', '{id}', 1, 'inc-b', 'managed', '{{}}', '[]', 'live', 1), \
                   ('bind-tp', '{id}', 1, 'inc-tp', 'managed', '{{}}', '[]', 'live', 4);"
            ))
            .unwrap();
        assert!(!store.binding_require_cache_salt("bind-a").unwrap());
        assert!(store.binding_require_cache_salt("bind-b").unwrap());
        // Multi-GPU TP placement resolves via COALESCE(device_set, device), overriding host-b's host-level row.
        assert!(!store.binding_require_cache_salt("bind-tp").unwrap());
        // Mixed-retention deployment does NOT always require cache_salt before placement.
        assert!(!store.deployment_always_requires_cache_salt(&id).unwrap());

        // Case 2: Reversed order — Host B (canonical) is retention: zero, Host A is standard.
        let accepted2 = store
            .accept_deployment(req("zdr-salt-ba", "zdr-salt-ba"))
            .unwrap();
        let id2 = accepted2.deployment_id.to_string();
        store
            .conn
            .execute_batch(&format!(
                "UPDATE deployments SET kind = 'model', revision = 1 WHERE id = '{id2}'; \
                 INSERT INTO effective_revisions VALUES ('{id2}', 1, '{zdr_b}', 'fp-b'); \
                 INSERT INTO host_effective_revisions(deployment_id,revision,host_id,outcome,effective_json,fingerprint) \
                   VALUES ('{id2}', 1, 'host-a', 'resolved', '{std_a}', 'fp-a'); \
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id) VALUES \
                   ('{id2}', 0, 'host-a'), ('{id2}', 1, 'host-b'); \
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index) VALUES \
                   ('bind-2a', '{id2}', 1, 'inc-2a', 'managed', '{{}}', '[]', 'live', 0), \
                   ('bind-2b', '{id2}', 1, 'inc-2b', 'managed', '{{}}', '[]', 'live', 1);"
            ))
            .unwrap();
        assert!(!store.binding_require_cache_salt("bind-2a").unwrap());
        assert!(store.binding_require_cache_salt("bind-2b").unwrap());
        assert!(!store.deployment_always_requires_cache_salt(&id2).unwrap());

        // Case 3: All candidate hosts require cache_salt -> deployment_always_requires_cache_salt is true.
        let accepted3 = store
            .accept_deployment(req("zdr-salt-all", "zdr-salt-all"))
            .unwrap();
        let id3 = accepted3.deployment_id.to_string();
        let zdr_a = r#"{"retention":"zero","host":{"name":"host-a"},"cache":{"kind":"shardiokv","memory_only_zdr":true}}"#;
        store
            .conn
            .execute_batch(&format!(
                "UPDATE deployments SET kind = 'model', revision = 1 WHERE id = '{id3}'; \
                 INSERT INTO effective_revisions VALUES ('{id3}', 1, '{zdr_a}', 'fp-a'); \
                 INSERT INTO host_effective_revisions(deployment_id,revision,host_id,outcome,effective_json,fingerprint) \
                   VALUES ('{id3}', 1, 'host-b', 'resolved', '{zdr_b}', 'fp-b');"
            ))
            .unwrap();
        assert!(store.deployment_always_requires_cache_salt(&id3).unwrap());

        // Case 4: Missing binding, missing managed snapshot (on real kind='model'),
        // or corrupt JSON fails closed with Conflict; an unmanaged deployment
        // (`revision IS NULL`) returns Ok(false).
        assert!(matches!(
            store.binding_require_cache_salt("missing-binding"),
            Err(StoreError::Conflict)
        ));
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO effective_revisions VALUES ('{id}', 9, 'not-json', 'fp-bad'); \
                 INSERT INTO deployment_instances(deployment_id,instance_index,host_id) VALUES \
                   ('{id}', 2, 'host-a'), ('{id}', 3, 'host-a'); \
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index) \
                   VALUES ('bind-bad', '{id}', 9, 'inc-bad', 'managed', '{{}}', '[]', 'live', 2), \
                          ('bind-missing-rev', '{id}', 99, 'inc-miss', 'managed', '{{}}', '[]', 'live', 3);"
            ))
            .unwrap();
        assert!(matches!(
            store.binding_require_cache_salt("bind-bad"),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            store.binding_require_cache_salt("bind-missing-rev"),
            Err(StoreError::Conflict)
        ));
        // Managed deployment (`kind = 'model'` + succeeded `managed_configuration_create`)
        // with zero `effective_revisions` rows still fails closed with Conflict.
        let managed_lost = store
            .accept_deployment(req("managed-lost-snapshot", "managed-lost-snapshot"))
            .unwrap();
        let mlid = managed_lost.deployment_id.to_string();
        store
            .conn
            .execute_batch(&format!(
                "UPDATE deployments SET kind = 'model' WHERE id = '{mlid}'; \
                 INSERT INTO operations(id,deployment_id,kind,state) \
                   VALUES ('op-mc-1', '{mlid}', 'managed_configuration_create', 'succeeded'); \
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index) \
                   VALUES ('bind-managed-lost', '{mlid}', 1, 'inc-ml', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();
        assert!(matches!(
            store.binding_require_cache_salt("bind-managed-lost"),
            Err(StoreError::Conflict)
        ));

        // Unmanaged deployment (no `managed_configuration_create` op and no
        // `effective_revisions`) returns Ok(false).
        let unmanaged = store
            .accept_deployment(req("unmanaged-no-rev", "unmanaged-no-rev"))
            .unwrap();
        let uid = unmanaged.deployment_id.to_string();
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index) \
                   VALUES ('bind-unmanaged', '{uid}', 1, 'inc-u', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();
        assert!(!store.binding_require_cache_salt("bind-unmanaged").unwrap());
    }

    /// ADR 0062 §§5–6: `list_enabled_routes`, `deployment_multimodal`,
    /// `binding_multimodal`, and `deployment_any_zero_retention` (covering
    /// host-only and mixed-host zero-retention placements).
    #[test]
    fn multimodal_route_binding_and_mixed_zero_retention_projections() {
        let store = Store::open_in_memory().unwrap();
        let accepted = store.accept_deployment(req("mm-chat", "mm-chat")).unwrap();
        let id = accepted.deployment_id.to_string();

        // Production `EffectiveDeployment` omits `"retention"` when `Standard`
        // (`skip_serializing_if = is_standard`); exercise that exact shape!
        let rev1_on = r#"{"api":"chat","host":{"name":"host-a"},"engine_config":{"common":{"multimodal":{"images":{"enabled":true,"max_per_prompt":4}}}}}"#;
        let rev1_host_b_zdr = r#"{"api":"chat","host":{"name":"host-b","retention":"zero"},"engine_config":{"common":{"multimodal":{"images":{"enabled":true,"max_per_prompt":4}}}}}"#;
        let rev2_off = r#"{"api":"chat","host":{"name":"host-a"},"engine_config":{"common":{"multimodal":{"images":{"enabled":false}}}}}"#;

        store
            .conn
            .execute_batch(&format!(
                "UPDATE deployments SET kind = 'model', admission_enabled = 1, revision = 1 WHERE id = '{id}'; \
                 INSERT INTO deployment_routes(route,deployment_id) VALUES ('mm-route', '{id}'); \
                 INSERT INTO effective_revisions VALUES ('{id}', 1, '{rev1_on}', 'fp1'), ('{id}', 2, '{rev2_off}', 'fp2'); \
                 INSERT INTO host_effective_revisions(deployment_id,revision,host_id,outcome,effective_json,fingerprint) \
                   VALUES ('{id}', 1, 'host-b', 'resolved', '{rev1_host_b_zdr}', 'fp1-b'); \
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id) VALUES ('{id}', 0, 'host-a'), ('{id}', 1, 'host-a'); \
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index) \
                   VALUES ('bind-r1', '{id}', 1, 'inc-1', 'managed', '{{}}', '[]', 'live', 0), \
                          ('bind-r2', '{id}', 2, 'inc-2', 'managed', '{{}}', '[]', 'live', 1);"
            ))
            .unwrap();

        // Revision 1: enabled with max_per_prompt=4, and mixed-host retention: zero fails closed!
        let routes = store.list_enabled_routes().unwrap();
        assert_eq!(routes.len(), 1);
        let mm = routes[0].chat_multimodal.as_ref().unwrap();
        assert!(mm.images.enabled);
        assert_eq!(mm.images.max_per_prompt, Some(4));
        assert_eq!(store.deployment_multimodal(&id).unwrap(), Some(mm.clone()));
        assert!(
            store.deployment_any_zero_retention(&id).unwrap(),
            "mixed-host placement with one retention: zero host must fail closed"
        );

        // Revision 2: images disabled, no zero-retention host (production snapshot omits retention).
        store
            .conn
            .execute("UPDATE deployments SET revision = 2 WHERE id = ?1", [&id])
            .unwrap();
        let mm2 = store.deployment_multimodal(&id).unwrap().unwrap();
        assert!(!mm2.images.enabled);
        assert!(!store.deployment_any_zero_retention(&id).unwrap());

        // Per-binding lookup remains fenced to each binding's frozen revision!
        assert!(
            store
                .binding_multimodal("bind-r1")
                .unwrap()
                .unwrap()
                .images
                .enabled
        );
        assert!(
            !store
                .binding_multimodal("bind-r2")
                .unwrap()
                .unwrap()
                .images
                .enabled
        );
        assert!(!store.binding_is_zero_retention("bind-r2").unwrap());

        // Active enrolled remote host WITHOUT an approved publication fails closed
        // instead of silently defaulting to standard.
        store
            .conn
            .execute_batch(
                "INSERT INTO enrolled_hosts(host_id,host_name,key_digest) VALUES ('host-a','host-a','k-a');",
            )
            .unwrap();
        assert!(matches!(
            store.deployment_any_zero_retention(&id),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            store.binding_is_zero_retention("bind-r2"),
            Err(StoreError::Conflict)
        ));

        // Live approved publication establishing standard retention (omitting `"retention"`
        // just like real host publications) returns Ok(false), even alongside a revoked
        // host with a lingering `deployment_instances` row!
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO approved_host_publications(host_id,config_json,boot_id,fingerprint,received_at_ms) \
                   VALUES ('host-a', '{{\"lmcache\":\"off\"}}', 'boot-1', 'fp-std', 1); \
                 INSERT INTO enrolled_hosts(host_id,host_name,key_digest,revoked) \
                   VALUES ('host-revoked','host-revoked','k-rev',1); \
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id) \
                   VALUES ('{id}', 2, 'host-revoked');"
            ))
            .unwrap();
        assert!(!store.deployment_any_zero_retention(&id).unwrap());
        assert!(!store.binding_is_zero_retention("bind-r2").unwrap());

        // Corrupt retention value (string OR explicit `null`) in
        // `approved_host_publications` fails closed instead of defaulting to
        // `Retention::Standard`.
        for bad_pub in ["{\"retention\":\"corrupt\"}", "{\"retention\":null}"] {
            store
                .conn
                .execute(
                    "INSERT OR REPLACE INTO approved_host_publications(host_id,config_json,boot_id,fingerprint,received_at_ms) \
                     VALUES ('host-a', ?1, 'boot-1', 'fp-bad', 1)",
                    [bad_pub],
                )
                .unwrap();
            assert!(
                matches!(
                    store.deployment_any_zero_retention(&id),
                    Err(StoreError::Conflict)
                ),
                "expected Conflict for publication {bad_pub}"
            );
            assert!(
                matches!(
                    store.binding_is_zero_retention("bind-r2"),
                    Err(StoreError::Conflict)
                ),
                "expected Conflict for publication {bad_pub}"
            );
        }

        // Live host policy flip (`approved_host_publications`) switches `host-a`
        // to `retention: zero` AFTER revision resolution: both
        // `deployment_any_zero_retention` and `binding_is_zero_retention` must
        // immediately observe the live zero-retention policy!
        store
            .conn
            .execute_batch(
                "UPDATE approved_host_publications SET config_json = '{\"retention\":\"zero\"}' WHERE host_id = 'host-a';",
            )
            .unwrap();
        assert!(
            store.deployment_any_zero_retention(&id).unwrap(),
            "live approved_host_publications retention: zero must fail closed immediately"
        );
        assert!(
            store.binding_is_zero_retention("bind-r2").unwrap(),
            "binding_is_zero_retention must observe live host policy"
        );

        // Snapshot missing `host` object with no live policy fails closed.
        let bare = store.accept_deployment(req("mm-bare", "mm-bare")).unwrap();
        let bare_id = bare.deployment_id.to_string();
        let bare_snap = r#"{"api":"chat"}"#;
        store
            .conn
            .execute_batch(&format!(
                "UPDATE deployments SET kind = 'model', revision = 1 WHERE id = '{bare_id}'; \
                 INSERT INTO effective_revisions VALUES ('{bare_id}', 1, '{bare_snap}', 'fp-b'); \
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index) \
                   VALUES ('bind-bare', '{bare_id}', 1, 'inc-b', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();
        assert!(matches!(
            store.deployment_any_zero_retention(&bare_id),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            store.binding_is_zero_retention("bind-bare"),
            Err(StoreError::Conflict)
        ));

        // Standalone snapshot omitting `"retention"` + live `embedded_host_settings`
        // (`standard` -> Ok(false), then `zero` -> Ok(true)).
        let standalone_snap = r#"{"api":"chat","host":{"name":"standalone-x"}}"#;
        store
            .conn
            .execute(
                "UPDATE effective_revisions SET effective_json = ?1 WHERE deployment_id = ?2",
                params![standalone_snap, &bare_id],
            )
            .unwrap();
        store
            .conn
            .execute_batch(
                "INSERT INTO embedded_host_settings(host_id,lmcache,retention,recorded_at_ms) \
                 VALUES ('standalone-x', 'off', 'standard', 1);",
            )
            .unwrap();
        assert!(!store.deployment_any_zero_retention(&bare_id).unwrap());
        assert!(!store.binding_is_zero_retention("bind-bare").unwrap());
        store
            .conn
            .execute_batch(
                "UPDATE embedded_host_settings SET retention = 'zero' WHERE host_id = 'standalone-x';",
            )
            .unwrap();
        assert!(store.deployment_any_zero_retention(&bare_id).unwrap());
        assert!(store.binding_is_zero_retention("bind-bare").unwrap());

        // Corrupt `host.retention` (invalid string OR explicit `null`) inside
        // a frozen snapshot fails closed with Conflict.
        store
            .conn
            .execute_batch("DELETE FROM embedded_host_settings WHERE host_id = 'standalone-x';")
            .unwrap();
        for bad_snap in [
            r#"{"api":"chat","host":{"name":"standalone-x","retention":"corrupt"}}"#,
            r#"{"api":"chat","host":{"name":"standalone-x","retention":null}}"#,
        ] {
            store
                .conn
                .execute(
                    "UPDATE effective_revisions SET effective_json = ?1 WHERE deployment_id = ?2",
                    params![bad_snap, &bare_id],
                )
                .unwrap();
            assert!(
                matches!(
                    store.deployment_any_zero_retention(&bare_id),
                    Err(StoreError::Conflict)
                ),
                "expected Conflict for snapshot {bad_snap}"
            );
            assert!(
                matches!(
                    store.binding_is_zero_retention("bind-bare"),
                    Err(StoreError::Conflict)
                ),
                "expected Conflict for snapshot {bad_snap}"
            );
        }
    }
}
