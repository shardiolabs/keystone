//! ADR 0047: read-only hold inventory of waiting effects and surviving work.
//!
//! Opens one SQLite `Deferred` read transaction and collects every waiting
//! lifecycle run, pending LMCache relaunch marker, pending remote model source,
//! and surviving runtime/install charge with its `registration_match`
//! (`match | missing | mismatch`), never leaking secret-bearing argv or
//! environment variables.

use std::collections::BTreeMap;

use keystone_domain::hold::{
    RegistrationMatch, SurvivingWorkView, WaitingEffectView, STARTUP_HELD_CODE,
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

fn registration_match_for(
    tx: &Transaction<'_>,
    deployment_id: &str,
    revision: i64,
    host_id: Option<&str>,
    registered_profiles: &BTreeMap<String, String>,
) -> rusqlite::Result<(Option<String>, Option<RegistrationMatch>)> {
    let profile_row: Option<(Option<String>, Option<String>, Option<String>)> = match host_id {
        Some(host) => tx
            .query_row(
                "SELECT COALESCE(json_extract(h.source_json,'$.runtime_profile'),
                                 (SELECT json_extract(s.config_json,'$.runtime_profile')
                                    FROM managed_configuration_sources s
                                   WHERE s.deployment_id=h.deployment_id AND s.revision=h.revision)),
                        json_extract(h.effective_json,'$.profile.executable'),
                        json_extract(h.effective_json,'$.profile.build_fingerprint')
                   FROM host_effective_revisions h
                  WHERE h.deployment_id=?1 AND h.revision=?2 AND h.host_id=?3",
                params![deployment_id, revision, host],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?,
        None => None,
    };
    let (profile_name, executable, build_fp) = match profile_row {
        Some(row) => row,
        None => tx
            .query_row(
                "SELECT (SELECT json_extract(s.config_json,'$.runtime_profile')
                           FROM managed_configuration_sources s
                          WHERE s.deployment_id=e.deployment_id AND s.revision=e.revision),
                        json_extract(e.effective_json,'$.profile.executable'),
                        json_extract(e.effective_json,'$.profile.build_fingerprint')
                   FROM effective_revisions e
                  WHERE e.deployment_id=?1 AND e.revision=?2",
                params![deployment_id, revision],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .unwrap_or((None, None, None)),
    };
    let frozen_id = match (executable.as_deref(), build_fp.as_deref()) {
        (Some(exe), Some(fp)) if !fp.is_empty() => Some(format!("{exe} ({fp})")),
        (Some(exe), _) => Some(exe.to_owned()),
        (None, Some(fp)) if !fp.is_empty() => Some(fp.to_owned()),
        _ => None,
    };
    let reg_match = if registered_profiles.is_empty() {
        profile_name.as_deref().map(|_| RegistrationMatch::Missing)
    } else {
        profile_name.as_deref().map(|name| {
            let key = match host_id {
                Some(host) => format!("{host}:{name}"),
                None => name.to_owned(),
            };
            let current = registered_profiles
                .get(&key)
                .or_else(|| registered_profiles.get(name));
            match (current, executable.as_deref(), build_fp.as_deref()) {
                (None, _, _) => RegistrationMatch::Missing,
                (Some(cur), Some(exe), Some(fp))
                    if cur == &format!("{exe}|{fp}") || cur == exe || cur == fp =>
                {
                    RegistrationMatch::Match
                }
                (Some(cur), Some(exe), None) if cur == exe => RegistrationMatch::Match,
                (Some(cur), None, Some(fp)) if cur == fp => RegistrationMatch::Match,
                _ => RegistrationMatch::Mismatch,
            }
        })
    };
    Ok((frozen_id, reg_match))
}

impl crate::Store {
    /// Collect all waiting effects and surviving work in one read-only
    /// SQLite `Deferred` transaction (ADR 0047 §§3–6).
    ///
    /// `registered_profiles` maps either `"<host_id>:<profile_name>"` or
    /// `"<profile_name>"` to `"<executable>|<build_fingerprint>"` (or
    /// `<executable>` / `<build_fingerprint>`) from the current registrations,
    /// used strictly to compute `registration_match: match | missing | mismatch`
    /// without ever replacing retained frozen profiles.
    pub fn hold_inventory(
        &self,
        registered_profiles: &BTreeMap<String, String>,
    ) -> Result<(Vec<WaitingEffectView>, Vec<SurvivingWorkView>), rusqlite::Error> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        let mut waiting = Vec::new();
        let mut surviving = Vec::new();

        // 1. Waiting lifecycle runs (initialize / restore / park queued or waiting).
        {
            let mut stmt = tx.prepare(
                "SELECT r.operation_id, r.deployment_id, d.name, r.revision, r.instance_index,
                        o.kind, r.state, r.deadline_ms, i.host_id,
                        (SELECT s.binding_id FROM lifecycle_steps s WHERE s.operation_id=r.operation_id ORDER BY s.ordinal LIMIT 1)
                   FROM lifecycle_runs r
                   JOIN operations o ON o.id=r.operation_id
                   JOIN deployments d ON d.id=r.deployment_id
                   LEFT JOIN deployment_instances i
                     ON i.deployment_id=r.deployment_id AND i.instance_index=r.instance_index
                  WHERE r.state IN ('queued','running','uncertain')
                    AND o.kind IN ('initialize','restore')
                  ORDER BY r.deployment_id, r.instance_index, r.rowid",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, u32>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            })?;
            for row in rows {
                let (op_id, dep_id, dep_name, rev, inst, kind, _state, deadline, host_id, binding) =
                    row?;
                let (frozen_execution_id, registration_match) = registration_match_for(
                    &tx,
                    &dep_id,
                    rev,
                    host_id.as_deref(),
                    registered_profiles,
                )?;
                waiting.push(WaitingEffectView {
                    kind: if kind == "restore" {
                        "deployment_restore".into()
                    } else {
                        "deployment_start".into()
                    },
                    deployment_id: Some(dep_id),
                    deployment_name: Some(dep_name),
                    revision: Some(rev),
                    instance_index: Some(inst),
                    binding_id: binding,
                    operation_id: Some(op_id),
                    host_id,
                    intended_action: kind,
                    reason: STARTUP_HELD_CODE.into(),
                    deadline_ms: deadline,
                    frozen_execution_id,
                    registration_match,
                    confirmation_required: false,
                });
            }
        }

        // 2. Waiting LMCache relaunch markers (ADR 0047 §4: relaunch waits while held).
        {
            let mut stmt = tx.prepare(
                "SELECT l.deployment_id, d.name, d.revision, l.instance_index, i.host_id
                   FROM lmcache_relaunches l
                   JOIN deployments d ON d.id=l.deployment_id
                   LEFT JOIN deployment_instances i
                     ON i.deployment_id=l.deployment_id AND i.instance_index=l.instance_index
                  ORDER BY l.deployment_id, l.instance_index",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?;
            for row in rows {
                let (dep_id, dep_name, rev, inst, host_id) = row?;
                let (frozen_execution_id, registration_match) = registration_match_for(
                    &tx,
                    &dep_id,
                    rev,
                    host_id.as_deref(),
                    registered_profiles,
                )?;
                waiting.push(WaitingEffectView {
                    kind: "lmcache_relaunch".into(),
                    deployment_id: Some(dep_id),
                    deployment_name: Some(dep_name),
                    revision: Some(rev),
                    instance_index: Some(inst),
                    binding_id: None,
                    operation_id: None,
                    host_id,
                    intended_action: "relaunch".into(),
                    reason: STARTUP_HELD_CODE.into(),
                    deadline_ms: None,
                    frozen_execution_id,
                    registration_match,
                    confirmation_required: false,
                });
            }
        }

        // 3. Pending remote model sources waiting for materialization.
        {
            let mut stmt = tx.prepare(
                "SELECT m.deployment_id, d.name, m.revision, m.host_id, m.source_key
                   FROM model_sources m
                   JOIN deployments d ON d.id=m.deployment_id
                  WHERE m.state IN ('pending','downloading') AND d.kind!='deleted'
                  ORDER BY m.deployment_id, m.revision, m.host_id, m.source_key",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (dep_id, dep_name, rev, host_id, source_key) = row?;
                waiting.push(WaitingEffectView {
                    kind: "model_source".into(),
                    deployment_id: Some(dep_id),
                    deployment_name: Some(dep_name),
                    revision: Some(rev),
                    instance_index: None,
                    binding_id: None,
                    operation_id: None,
                    host_id: Some(host_id),
                    intended_action: format!("materialize:{source_key}"),
                    reason: STARTUP_HELD_CODE.into(),
                    deadline_ms: None,
                    frozen_execution_id: None,
                    registration_match: None,
                    confirmation_required: false,
                });
            }
        }

        // 4. Surviving engines (unreleased runtime bindings with recorded processes).
        {
            let mut stmt = tx.prepare(
                "SELECT b.id, b.deployment_id, d.name, b.revision, b.instance_index,
                        b.state, i.observed_state, i.host_id
                   FROM runtime_bindings b
                   JOIN deployments d ON d.id=b.deployment_id
                   LEFT JOIN deployment_instances i
                     ON i.deployment_id=b.deployment_id AND i.instance_index=b.instance_index
                  WHERE b.state!='released' AND b.identities_json!='[]'
                  ORDER BY b.deployment_id, b.instance_index, b.id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, u32>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })?;
            for row in rows {
                let (binding_id, dep_id, dep_name, rev, inst, b_state, obs_state, host_id) = row?;
                let (_, registration_match) = registration_match_for(
                    &tx,
                    &dep_id,
                    rev,
                    host_id.as_deref(),
                    registered_profiles,
                )?;
                let state = obs_state.unwrap_or(b_state);
                surviving.push(SurvivingWorkView {
                    kind: "engine".into(),
                    deployment_id: Some(dep_id),
                    deployment_name: Some(dep_name),
                    revision: Some(rev),
                    instance_index: Some(inst),
                    binding_id: Some(binding_id),
                    operation_id: None,
                    host_id,
                    state,
                    registration_match,
                });
            }
        }

        // 5. Surviving engine installation charges whose end is not yet verified.
        {
            let mut stmt = tx.prepare(
                "SELECT host_id, operation_id
                   FROM engine_install_charges
                  WHERE verified_end=0
                  ORDER BY host_id, operation_id",
            )?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (host_id, op_id) = row?;
                surviving.push(SurvivingWorkView {
                    kind: "engine_install".into(),
                    deployment_id: None,
                    deployment_name: None,
                    revision: None,
                    instance_index: None,
                    binding_id: None,
                    operation_id: Some(op_id),
                    host_id: Some(host_id),
                    state: "installing".into(),
                    registration_match: None,
                });
            }
        }

        waiting.sort();
        surviving.sort();
        Ok((waiting, surviving))
    }
}
