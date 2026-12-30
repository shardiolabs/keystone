//! ADR 0018 §4: removing a published runtime profile from a host, in two
//! phases, so no placement slips in between the check and the removal. The
//! retirement row is written in the transaction that names the instances
//! still using the profile; placement excludes (host, profile) from then on
//! (`profile_placeable`). Nothing here stops, releases or settles anything:
//! stops go through the ordinary path, and a retirement is confirmed only on
//! their evidence (spec design rule 4).
use crate::host_drain::DrainCandidate;
use crate::{Store, StoreError};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

/// One instance of the profile holding a runtime on the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetirementCandidate {
    pub deployment_id: String,
    pub name: String,
    pub revision: i64,
    pub instance: u32,
}

impl RetirementCandidate {
    /// The ordinary stop this instance needs (the drain path's shape).
    pub fn drain(&self) -> DrainCandidate {
        DrainCandidate {
            deployment_id: self.deployment_id.clone(),
            revision: self.revision,
            instance: self.instance,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetirementStart {
    /// Nothing uses the profile on the host: confirmed.
    Clear,
    /// Refused without drain; the retirement was cancelled in the same
    /// transaction, so placements on the profile resume.
    InUse(Vec<RetirementCandidate>),
    /// Drain requested: these need stopping; the retirement stands.
    Draining(Vec<RetirementCandidate>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetirementProgress {
    /// Stops still unsettled, or runtimes still held: keep waiting.
    Waiting(Vec<String>),
    /// Every stop succeeded and nothing holds a runtime: confirmed.
    Settled,
    /// A stop ended without success; the retirement ended unconfirmed.
    Holding(Vec<String>),
    /// The deadline passed first; the retirement ended unconfirmed.
    Expired(Vec<String>),
    /// No retirement under this key (cancelled, expired or replaced).
    Gone,
}

/// The most instances one retirement names; more is refused, never half done.
const MAX_CANDIDATES: usize = 4096;

/// The profile name revision `revision` of deployment `deployment` (SQL
/// expressions) was resolved with on `host` (`?1`).
fn profile_of(deployment: &str, revision: &str) -> String {
    format!(
        "COALESCE(
    (SELECT json_extract(h.source_json,'$.runtime_profile') FROM host_effective_revisions h
      WHERE h.deployment_id={deployment} AND h.revision={revision} AND h.host_id=?1 AND h.source_json IS NOT NULL),
    (SELECT json_extract(s.config_json,'$.runtime_profile') FROM managed_configuration_sources s
      WHERE s.deployment_id={deployment} AND s.revision={revision}))"
    )
}

/// ADR 0028 §5, §11: a group's binding names only its head's ingress, so a
/// group also uses the profile on every host where one of its members is not
/// yet settled on that host's own evidence (an uncertain member included).
fn candidates(
    conn: &Connection,
    host: &str,
    profile: &str,
) -> Result<Vec<RetirementCandidate>, StoreError> {
    let sql = format!(
        "SELECT DISTINCT d.id, d.name, b.revision, b.instance_index FROM runtime_bindings b
           JOIN deployments d ON d.id=b.deployment_id
          WHERE b.state!='released' AND d.kind='model'
            AND (EXISTS(SELECT 1 FROM deployment_instances i WHERE i.deployment_id=b.deployment_id
                          AND i.instance_index=b.instance_index AND i.host_id=?1)
                 OR EXISTS(SELECT 1 FROM remote_binding_ingress r WHERE r.binding_id=b.id AND r.host_id=?1))
            AND {}=?2
         UNION
         SELECT d.id, d.name, COALESCE(i.revision,d.revision), m.instance_index FROM group_members m
           JOIN deployments d ON d.id=m.deployment_id
           JOIN deployment_instances i ON i.deployment_id=m.deployment_id AND i.instance_index=m.instance_index
          WHERE m.host_id=?1 AND m.state!='settled' AND d.kind='model'
            AND {}=?2
          ORDER BY 1, 4 LIMIT ?3",
        profile_of("b.deployment_id", "b.revision"),
        profile_of("m.deployment_id", "COALESCE(i.revision,d.revision)"),
    );
    let found = conn
        .prepare(&sql)?
        .query_map(params![host, profile, (MAX_CANDIDATES + 1) as i64], |r| {
            Ok(RetirementCandidate {
                deployment_id: r.get(0)?,
                name: r.get(1)?,
                revision: r.get(2)?,
                instance: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if found.len() > MAX_CANDIDATES {
        return Err(StoreError::Conflict);
    }
    Ok(found)
}

/// ADR 0018 §4: whether a new instance of `profile` may be placed on `host`.
/// Not while a retirement of it stands, nor when the host's approved
/// publication exists and no longer carries the profile. Standalone's
/// embedded host has no approved publication; its embedded publication
/// (review decision I3) plays that part. A host with neither is judged by
/// retirements alone.
pub(crate) fn profile_placeable(
    tx: &Transaction<'_>,
    host: &str,
    profile: &str,
) -> Result<bool, rusqlite::Error> {
    let retiring: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM profile_retirements WHERE host_id=?1 AND profile=?2)",
        params![host, profile],
        |r| r.get(0),
    )?;
    if retiring {
        return Ok(false);
    }
    let published: Option<String> = tx
        .query_row(
            "SELECT config_json FROM approved_host_publications WHERE host_id=?1",
            [host],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(json) = published {
        return Ok(serde_json::from_str::<serde_json::Value>(&json)
            .ok()
            .is_some_and(|doc| doc["runtime_profiles"].get(profile).is_some()));
    }
    let embedded: Option<String> = tx
        .query_row(
            "SELECT profiles_json FROM embedded_host_publications WHERE host_id=?1",
            [host],
            |r| r.get(0),
        )
        .optional()?;
    Ok(embedded.is_none_or(|json| {
        serde_json::from_str::<Vec<String>>(&json)
            .ok()
            .is_some_and(|listed| listed.iter().any(|p| p == profile))
    }))
}

/// The cache profile name revision `revision` of deployment `deployment` (SQL
/// expressions) was resolved with on `host` (`?1`) and `instance` (matching
/// `frozen_on_device`: per-device snapshot, per-host snapshot, canonical
/// snapshot, then raw source ONLY when no effective snapshot exists AND
/// `$.cache.mode = 'on'`).
///
/// Using `CASE WHEN EXISTS(...)` ensures an effective snapshot whose `$.cache`
/// is `NULL` (e.g., `cache: { mode: off, profile: skv-080 }` or omitted `mode`)
/// is authoritative and never falls through to the raw source.
fn cache_profile_of(deployment: &str, revision: &str, instance: &str) -> String {
    format!(
        "CASE
    WHEN EXISTS(
      SELECT 1 FROM host_device_effective_revisions hd
      JOIN deployment_instances di
        ON di.deployment_id={deployment} AND di.instance_index={instance}
      WHERE hd.deployment_id={deployment} AND hd.revision={revision}
        AND hd.host_id=?1
        AND hd.device=COALESCE(di.device_set, di.device)
    ) THEN (
      SELECT json_extract(hd.effective_json,'$.cache.profile.name')
      FROM host_device_effective_revisions hd
      JOIN deployment_instances di
        ON di.deployment_id={deployment} AND di.instance_index={instance}
      WHERE hd.deployment_id={deployment} AND hd.revision={revision}
        AND hd.host_id=?1
        AND hd.device=COALESCE(di.device_set, di.device)
    )
    WHEN EXISTS(
      SELECT 1 FROM host_effective_revisions h
      WHERE h.deployment_id={deployment} AND h.revision={revision}
        AND h.host_id=?1 AND h.effective_json IS NOT NULL
    ) THEN (
      SELECT json_extract(h.effective_json,'$.cache.profile.name')
      FROM host_effective_revisions h
      WHERE h.deployment_id={deployment} AND h.revision={revision}
        AND h.host_id=?1 AND h.effective_json IS NOT NULL
    )
    WHEN EXISTS(
      SELECT 1 FROM effective_revisions e
      WHERE e.deployment_id={deployment} AND e.revision={revision}
    ) THEN (
      SELECT json_extract(e.effective_json,'$.cache.profile.name')
      FROM effective_revisions e
      WHERE e.deployment_id={deployment} AND e.revision={revision}
    )
    ELSE COALESCE(
      (SELECT json_extract(h.source_json,'$.cache.profile') FROM host_effective_revisions h
        WHERE h.deployment_id={deployment} AND h.revision={revision} AND h.host_id=?1
          AND h.source_json IS NOT NULL AND json_extract(h.source_json,'$.cache.mode')='on'),
      (SELECT json_extract(s.config_json,'$.cache.profile') FROM managed_configuration_sources s
        WHERE s.deployment_id={deployment} AND s.revision={revision}
          AND json_extract(s.config_json,'$.cache.mode')='on'))
    END"
    )
}

/// ADR 0060 §1: active instances and unsettled group members on `host` whose
/// revision uses cache profile `profile`.
fn cache_candidates(
    conn: &Connection,
    host: &str,
    profile: &str,
) -> Result<Vec<RetirementCandidate>, StoreError> {
    let sql = format!(
        "SELECT DISTINCT d.id, d.name, b.revision, b.instance_index FROM runtime_bindings b
           JOIN deployments d ON d.id=b.deployment_id
          WHERE b.state!='released' AND d.kind='model'
            AND (EXISTS(SELECT 1 FROM deployment_instances i WHERE i.deployment_id=b.deployment_id
                          AND i.instance_index=b.instance_index AND i.host_id=?1)
                 OR EXISTS(SELECT 1 FROM remote_binding_ingress r WHERE r.binding_id=b.id AND r.host_id=?1))
            AND {}=?2
         UNION
         SELECT d.id, d.name, COALESCE(i.revision,d.revision), m.instance_index FROM group_members m
           JOIN deployments d ON d.id=m.deployment_id
           JOIN deployment_instances i ON i.deployment_id=m.deployment_id AND i.instance_index=m.instance_index
          WHERE m.host_id=?1 AND m.state!='settled' AND d.kind='model'
            AND {}=?2
          ORDER BY 1, 4 LIMIT ?3",
        cache_profile_of("b.deployment_id", "b.revision", "b.instance_index"),
        cache_profile_of("m.deployment_id", "COALESCE(i.revision,d.revision)", "m.instance_index"),
    );
    let found = conn
        .prepare(&sql)?
        .query_map(params![host, profile, (MAX_CANDIDATES + 1) as i64], |r| {
            Ok(RetirementCandidate {
                deployment_id: r.get(0)?,
                name: r.get(1)?,
                revision: r.get(2)?,
                instance: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if found.len() > MAX_CANDIDATES {
        return Err(StoreError::Conflict);
    }
    Ok(found)
}

/// ADR 0060 §1: whether a new instance using cache profile `profile` may be
/// placed on `host`. Excluded while a cache retirement stands, or when the
/// host's approved/embedded publication exists and no longer lists `profile`.
pub(crate) fn cache_profile_placeable(
    tx: &Transaction<'_>,
    host: &str,
    profile: &str,
) -> Result<bool, rusqlite::Error> {
    let retiring: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2)",
        params![host, profile],
        |r| r.get(0),
    )?;
    if retiring {
        return Ok(false);
    }
    let published: Option<String> = tx
        .query_row(
            "SELECT config_json FROM approved_host_publications WHERE host_id=?1",
            [host],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(json) = published {
        return Ok(serde_json::from_str::<serde_json::Value>(&json)
            .ok()
            .is_some_and(|doc| doc["cache_profiles"].get(profile).is_some()));
    }
    let embedded: Option<String> = tx
        .query_row(
            "SELECT profiles_json FROM embedded_host_cache_publications WHERE host_id=?1",
            [host],
            |r| r.get(0),
        )
        .optional()?;
    Ok(embedded.is_none_or(|json| {
        serde_json::from_str::<Vec<String>>(&json)
            .ok()
            .is_some_and(|listed| listed.iter().any(|p| p == profile))
    }))
}

fn valid(host: &str, profile: &str, key: &str) -> bool {
    !host.is_empty()
        && host.len() <= 128
        && !profile.is_empty()
        && profile.len() <= 64
        && !key.is_empty()
        && key.len() <= 128
}

impl Store {
    /// ADR 0018 §4, phase one: write the retirement and name the instances
    /// that use the profile on the host, in one transaction. See
    /// [`Store::begin_profile_retirement_keyed`]; this drops the key.
    pub fn begin_profile_retirement(
        &self,
        host: &str,
        profile: &str,
        key: &str,
        now_ms: i64,
        deadline_ms: i64,
        drain: bool,
    ) -> Result<RetirementStart, StoreError> {
        self.begin_profile_retirement_keyed(host, profile, key, now_ms, deadline_ms, drain)
            .map(|(_, start)| start)
    }

    /// ADR 0018 §4, phase one, returning the key the retirement stands under.
    /// review decision I1: a retirement keeps the key it was first written
    /// under until it is cleared, so a retried request (under any key, from a
    /// CLI that lost its answer, a host that reconnected, or a server that
    /// restarted) resumes it rather than conflicting. A standing retirement
    /// that still has instances to stop is resumed as a draining one: it is
    /// never cancelled by a retry that did not ask to drain. Its recorded
    /// time and deadline never change, so its stops replay the same receipts.
    pub fn begin_profile_retirement_keyed(
        &self,
        host: &str,
        profile: &str,
        key: &str,
        now_ms: i64,
        deadline_ms: i64,
        drain: bool,
    ) -> Result<(String, RetirementStart), StoreError> {
        if !valid(host, profile, key) || now_ms < 0 || deadline_ms < now_ms {
            return Err(StoreError::Conflict);
        }
        let tx = self.conn.unchecked_transaction()?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT retire_key, state FROM profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let named = candidates(&tx, host, profile)?;
        let (key, standing) = match existing {
            // Confirmed, yet something holds a runtime again (placement has
            // excluded the profile since confirmation, so only a binding the
            // confirmation could not see): the old confirmation proves
            // nothing now. Start over under the new key, with fresh stops.
            Some((_, state)) if state == "confirmed" && !named.is_empty() => {
                tx.execute(
                    "DELETE FROM profile_retirements WHERE host_id=?1 AND profile=?2",
                    params![host, profile],
                )?;
                (key.to_owned(), false)
            }
            Some((standing, _)) => (standing, true),
            None => (key.to_owned(), false),
        };
        if !standing {
            tx.execute(
                "INSERT INTO profile_retirements(host_id,profile,retire_key,state,recorded_at_ms,deadline_ms)
                 VALUES(?1,?2,?3,'retiring',?4,?5)",
                params![host, profile, key, now_ms, deadline_ms],
            )?;
        }
        let start = if named.is_empty() {
            tx.execute(
                "UPDATE profile_retirements SET state='confirmed' WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementStart::Clear
        } else if drain || standing {
            RetirementStart::Draining(named)
        } else {
            tx.execute(
                "DELETE FROM profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementStart::InUse(named)
        };
        tx.commit()?;
        Ok((key, start))
    }

    /// ADR 0018 §4, §5 (review decisions I2, I3): record the profiles
    /// standalone's embedded host publishes, the same rules as a server's
    /// publications. At `startup` the list is taken as it is (a server takes a
    /// host's startup publication the same way). Live, a profile the previous
    /// list carried leaves it only with a confirmed retirement; otherwise the
    /// whole update is refused and the previous list stays. Either way the
    /// confirmed retirement of every profile the new list does not carry is
    /// cleared, so the name can be registered again.
    pub fn publish_embedded_profiles(
        &self,
        host: &str,
        profiles: &[String],
        now_ms: i64,
        startup: bool,
    ) -> Result<(), crate::host_publication::RepublishRefusal> {
        use crate::host_publication::RepublishRefusal;
        if host.is_empty() || host.len() > 128 || now_ms < 0 {
            return Err(RepublishRefusal::Invalid);
        }
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        if !startup {
            let previous: Option<String> = tx
                .query_row(
                    "SELECT profiles_json FROM embedded_host_publications WHERE host_id=?1",
                    [host],
                    |r| r.get(0),
                )
                .optional()?;
            let previous: Vec<String> = match previous {
                Some(json) => serde_json::from_str(&json).map_err(|_| RepublishRefusal::Store)?,
                None => Vec::new(),
            };
            for dropped in previous.iter().filter(|p| !profiles.contains(p)) {
                let confirmed: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM profile_retirements WHERE host_id=?1 AND profile=?2 AND state='confirmed')",
                    params![host, dropped],
                    |r| r.get(0),
                )?;
                if !confirmed {
                    return Err(RepublishRefusal::NotRetired(dropped.clone()));
                }
            }
        }
        let listed = serde_json::to_string(profiles).map_err(|_| RepublishRefusal::Invalid)?;
        tx.execute(
            "INSERT INTO embedded_host_publications(host_id,profiles_json,recorded_at_ms) VALUES(?1,?2,?3)
             ON CONFLICT(host_id) DO UPDATE SET profiles_json=excluded.profiles_json,recorded_at_ms=excluded.recorded_at_ms",
            params![host, listed, now_ms],
        )?;
        let document = serde_json::json!({
            "runtime_profiles": profiles
                .iter()
                .map(|p| (p.clone(), serde_json::Value::Bool(true)))
                .collect::<serde_json::Map<_, _>>()
        });
        crate::host_publication::clear_unlisted_confirmed_runtime(&tx, host, &document)?;
        tx.commit()?;
        Ok(())
    }

    /// ADR 0060 §1: record the cache profiles standalone's embedded host
    /// publishes, mirroring `publish_embedded_profiles`.
    pub fn publish_embedded_cache_profiles(
        &self,
        host: &str,
        profiles: &[String],
        now_ms: i64,
        startup: bool,
    ) -> Result<(), crate::host_publication::RepublishRefusal> {
        use crate::host_publication::RepublishRefusal;
        if host.is_empty() || host.len() > 128 || now_ms < 0 {
            return Err(RepublishRefusal::Invalid);
        }
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        if !startup {
            let previous: Option<String> = tx
                .query_row(
                    "SELECT profiles_json FROM embedded_host_cache_publications WHERE host_id=?1",
                    [host],
                    |r| r.get(0),
                )
                .optional()?;
            let previous: Vec<String> = match previous {
                Some(json) => serde_json::from_str(&json).map_err(|_| RepublishRefusal::Store)?,
                None => Vec::new(),
            };
            for dropped in previous.iter().filter(|p| !profiles.contains(p)) {
                let confirmed: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2 AND state='confirmed')",
                    params![host, dropped],
                    |r| r.get(0),
                )?;
                if !confirmed {
                    return Err(RepublishRefusal::NotRetired(format!("cache:{dropped}")));
                }
            }
        }
        let listed = serde_json::to_string(profiles).map_err(|_| RepublishRefusal::Invalid)?;
        tx.execute(
            "INSERT INTO embedded_host_cache_publications(host_id,profiles_json,recorded_at_ms) VALUES(?1,?2,?3)
             ON CONFLICT(host_id) DO UPDATE SET profiles_json=excluded.profiles_json,recorded_at_ms=excluded.recorded_at_ms",
            params![host, listed, now_ms],
        )?;
        let document = serde_json::json!({
            "cache_profiles": profiles
                .iter()
                .map(|p| (p.clone(), serde_json::Value::Bool(true)))
                .collect::<serde_json::Map<_, _>>()
        });
        crate::host_publication::clear_unlisted_confirmed_cache(&tx, host, &document)?;
        tx.commit()?;
        Ok(())
    }

    /// ADR 0018 §4 & ADR 0060 §1: atomically record both runtime profiles and
    /// cache profiles published by standalone's embedded host in ONE SQLite
    /// transaction, so an unretired cache drop never commits runtime profile
    /// changes (or clears runtime retirements) while leaving the in-memory host
    /// unchanged.
    pub fn publish_embedded_all_profiles(
        &self,
        host: &str,
        profiles: &[String],
        cache_profiles: &[String],
        now_ms: i64,
        startup: bool,
    ) -> Result<(), crate::host_publication::RepublishRefusal> {
        use crate::host_publication::RepublishRefusal;
        if host.is_empty() || host.len() > 128 || now_ms < 0 {
            return Err(RepublishRefusal::Invalid);
        }
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        if !startup {
            let prev_runtime: Option<String> = tx
                .query_row(
                    "SELECT profiles_json FROM embedded_host_publications WHERE host_id=?1",
                    [host],
                    |r| r.get(0),
                )
                .optional()?;
            let prev_runtime: Vec<String> = match prev_runtime {
                Some(json) => serde_json::from_str(&json).map_err(|_| RepublishRefusal::Store)?,
                None => Vec::new(),
            };
            for dropped in prev_runtime.iter().filter(|p| !profiles.contains(p)) {
                let confirmed: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM profile_retirements WHERE host_id=?1 AND profile=?2 AND state='confirmed')",
                    params![host, dropped],
                    |r| r.get(0),
                )?;
                if !confirmed {
                    return Err(RepublishRefusal::NotRetired(dropped.clone()));
                }
            }
            let prev_cache: Option<String> = tx
                .query_row(
                    "SELECT profiles_json FROM embedded_host_cache_publications WHERE host_id=?1",
                    [host],
                    |r| r.get(0),
                )
                .optional()?;
            let prev_cache: Vec<String> = match prev_cache {
                Some(json) => serde_json::from_str(&json).map_err(|_| RepublishRefusal::Store)?,
                None => Vec::new(),
            };
            for dropped in prev_cache.iter().filter(|p| !cache_profiles.contains(p)) {
                let confirmed: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2 AND state='confirmed')",
                    params![host, dropped],
                    |r| r.get(0),
                )?;
                if !confirmed {
                    return Err(RepublishRefusal::NotRetired(format!("cache:{dropped}")));
                }
            }
        }
        let runtime_listed =
            serde_json::to_string(profiles).map_err(|_| RepublishRefusal::Invalid)?;
        let cache_listed =
            serde_json::to_string(cache_profiles).map_err(|_| RepublishRefusal::Invalid)?;
        tx.execute(
            "INSERT INTO embedded_host_publications(host_id,profiles_json,recorded_at_ms) VALUES(?1,?2,?3)
             ON CONFLICT(host_id) DO UPDATE SET profiles_json=excluded.profiles_json,recorded_at_ms=excluded.recorded_at_ms",
            params![host, runtime_listed, now_ms],
        )?;
        tx.execute(
            "INSERT INTO embedded_host_cache_publications(host_id,profiles_json,recorded_at_ms) VALUES(?1,?2,?3)
             ON CONFLICT(host_id) DO UPDATE SET profiles_json=excluded.profiles_json,recorded_at_ms=excluded.recorded_at_ms",
            params![host, cache_listed, now_ms],
        )?;
        let document = serde_json::json!({
            "runtime_profiles": profiles
                .iter()
                .map(|p| (p.clone(), serde_json::Value::Bool(true)))
                .collect::<serde_json::Map<_, _>>(),
            "cache_profiles": cache_profiles
                .iter()
                .map(|p| (p.clone(), serde_json::Value::Bool(true)))
                .collect::<serde_json::Map<_, _>>()
        });
        crate::host_publication::clear_unlisted_confirmed(&tx, host, &document)?;
        tx.commit()?;
        Ok(())
    }

    /// The cache profiles the embedded host published last, if it ever did.
    pub fn embedded_cache_profiles(&self, host: &str) -> Result<Option<Vec<String>>, StoreError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT profiles_json FROM embedded_host_cache_publications WHERE host_id=?1",
                [host],
                |r| r.get(0),
            )
            .optional()?;
        json.map(|json| serde_json::from_str(&json).map_err(|_| StoreError::Conflict))
            .transpose()
    }

    /// The profiles the embedded host published last, if it ever did.
    pub fn embedded_profiles(&self, host: &str) -> Result<Option<Vec<String>>, StoreError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT profiles_json FROM embedded_host_publications WHERE host_id=?1",
                [host],
                |r| r.get(0),
            )
            .optional()?;
        json.map(|json| serde_json::from_str(&json).map_err(|_| StoreError::Conflict))
            .transpose()
    }

    /// The instances of `profile` holding a runtime on `host` now.
    pub fn profile_candidates(
        &self,
        host: &str,
        profile: &str,
    ) -> Result<Vec<RetirementCandidate>, StoreError> {
        candidates(&self.conn, host, profile)
    }

    /// Record the ordinary stops a drained retirement issued.
    pub fn record_profile_retirement_stops(
        &self,
        host: &str,
        profile: &str,
        key: &str,
        operations: &[String],
    ) -> Result<(), StoreError> {
        if operations.is_empty() || !valid(host, profile, key) {
            return Err(StoreError::Conflict);
        }
        let tx = self.conn.unchecked_transaction()?;
        let ours: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3)",
            params![host, profile, key],
            |r| r.get(0),
        )?;
        if !ours {
            return Err(StoreError::Conflict);
        }
        for operation in operations {
            tx.execute(
                "INSERT OR IGNORE INTO profile_retirement_stops(host_id,profile,operation_id) VALUES(?1,?2,?3)",
                params![host, profile, operation],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// ADR 0018 §4: confirmed only when every recorded stop succeeded and a
    /// fresh enumeration finds nothing; a stop that ended otherwise, or the
    /// deadline, ends the retirement unconfirmed. Never confirms on a guess.
    pub fn profile_retirement_progress(
        &self,
        host: &str,
        profile: &str,
        key: &str,
        now_ms: i64,
    ) -> Result<RetirementProgress, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, deadline_ms FROM profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3",
                params![host, profile, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((state, deadline)) = row else {
            return Ok(RetirementProgress::Gone);
        };
        if state == "confirmed" {
            return Ok(RetirementProgress::Settled);
        }
        let named: Vec<String> = candidates(&tx, host, profile)?
            .into_iter()
            .map(|c| c.name)
            .collect();
        let unsuccessful: i64 = tx.query_row(
            "SELECT COUNT(*) FROM profile_retirement_stops s JOIN operations o ON o.id=s.operation_id
              WHERE s.host_id=?1 AND s.profile=?2 AND o.state IN ('failed','cancelled')",
            params![host, profile],
            |r| r.get(0),
        )?;
        let open: i64 = tx.query_row(
            "SELECT COUNT(*) FROM profile_retirement_stops s JOIN operations o ON o.id=s.operation_id
              WHERE s.host_id=?1 AND s.profile=?2 AND o.state NOT IN ('succeeded','failed','cancelled')",
            params![host, profile],
            |r| r.get(0),
        )?;
        let progress = if unsuccessful > 0 {
            tx.execute(
                "DELETE FROM profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementProgress::Holding(named)
        } else if open == 0 && named.is_empty() {
            tx.execute(
                "UPDATE profile_retirements SET state='confirmed' WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementProgress::Settled
        } else if now_ms >= deadline {
            tx.execute(
                "DELETE FROM profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementProgress::Expired(named)
        } else {
            RetirementProgress::Waiting(named)
        };
        tx.commit()?;
        Ok(progress)
    }

    /// Cancel a retirement (placements on the profile resume). Idempotent.
    pub fn cancel_profile_retirement(
        &self,
        host: &str,
        profile: &str,
        key: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3",
            params![host, profile, key],
        )?;
        Ok(())
    }

    /// The standing retirement of (host, profile): key, state, deadline.
    pub fn profile_retirement(
        &self,
        host: &str,
        profile: &str,
    ) -> Result<Option<(String, String, i64)>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT retire_key, state, deadline_ms FROM profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    /// When the retirement under `key` was first written, and its deadline.
    /// Both are fixed for its life, so a retried retirement derives the same
    /// stop requests from them.
    pub fn profile_retirement_span(
        &self,
        host: &str,
        profile: &str,
        key: &str,
    ) -> Result<Option<(i64, i64)>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT recorded_at_ms, deadline_ms FROM profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3",
                params![host, profile, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// ADR 0018 §4 (owner decision 2026-09-25): a retirement abandoned past its
    /// deadline (a server that stopped mid-removal) ends unconfirmed, so it
    /// cannot hold a profile out of placement for ever. Returns what ended.
    /// Only a retirement still `retiring` is abandoned: a confirmed one stays
    /// (keeping the profile out of placement) until the host's re-publication
    /// drops the profile, which clears it (`republish_host_configuration`).
    pub fn expire_profile_retirements(
        &self,
        now_ms: i64,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let mut ended: Vec<(String, String)> = tx
            .prepare("SELECT host_id, profile FROM profile_retirements WHERE state='retiring' AND deadline_ms<=?1")?
            .query_map([now_ms], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        tx.execute(
            "DELETE FROM profile_retirements WHERE state='retiring' AND deadline_ms<=?1",
            [now_ms],
        )?;
        let cache_ended: Vec<(String, String)> = tx
            .prepare("SELECT host_id, profile FROM cache_profile_retirements WHERE state='retiring' AND deadline_ms<=?1")?
            .query_map([now_ms], |r| Ok((r.get(0)?, format!("cache:{}", r.get::<_, String>(1)?))))?
            .collect::<Result<_, _>>()?;
        tx.execute(
            "DELETE FROM cache_profile_retirements WHERE state='retiring' AND deadline_ms<=?1",
            [now_ms],
        )?;
        ended.extend(cache_ended);
        tx.commit()?;
        Ok(ended)
    }

    /// ADR 0060 §1: phase one of removing a published cache profile from `host`.
    pub fn begin_cache_profile_retirement_keyed(
        &self,
        host: &str,
        profile: &str,
        key: &str,
        now_ms: i64,
        deadline_ms: i64,
        drain: bool,
    ) -> Result<(String, RetirementStart), StoreError> {
        if !valid(host, profile, key) || now_ms < 0 || deadline_ms < now_ms {
            return Err(StoreError::Conflict);
        }
        let tx = self.conn.unchecked_transaction()?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT retire_key, state FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let named = cache_candidates(&tx, host, profile)?;
        let (key, standing) = match existing {
            Some((_, state)) if state == "confirmed" && !named.is_empty() => {
                tx.execute(
                    "DELETE FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2",
                    params![host, profile],
                )?;
                (key.to_owned(), false)
            }
            Some((standing, _)) => (standing, true),
            None => (key.to_owned(), false),
        };
        if !standing {
            tx.execute(
                "INSERT INTO cache_profile_retirements(host_id,profile,retire_key,state,recorded_at_ms,deadline_ms)
                 VALUES(?1,?2,?3,'retiring',?4,?5)",
                params![host, profile, key, now_ms, deadline_ms],
            )?;
        }
        let start = if named.is_empty() {
            tx.execute(
                "UPDATE cache_profile_retirements SET state='confirmed' WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementStart::Clear
        } else if drain || standing {
            RetirementStart::Draining(named)
        } else {
            tx.execute(
                "DELETE FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementStart::InUse(named)
        };
        tx.commit()?;
        Ok((key, start))
    }

    /// Active instances on `host` currently using cache profile `profile`.
    pub fn cache_profile_candidates(
        &self,
        host: &str,
        profile: &str,
    ) -> Result<Vec<RetirementCandidate>, StoreError> {
        cache_candidates(&self.conn, host, profile)
    }

    /// Record the ordinary stops a drained cache retirement issued.
    pub fn record_cache_profile_retirement_stops(
        &self,
        host: &str,
        profile: &str,
        key: &str,
        operations: &[String],
    ) -> Result<(), StoreError> {
        if operations.is_empty() || !valid(host, profile, key) {
            return Err(StoreError::Conflict);
        }
        let tx = self.conn.unchecked_transaction()?;
        let ours: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3)",
            params![host, profile, key],
            |r| r.get(0),
        )?;
        if !ours {
            return Err(StoreError::Conflict);
        }
        for operation in operations {
            tx.execute(
                "INSERT OR IGNORE INTO cache_profile_retirement_stops(host_id,profile,operation_id) VALUES(?1,?2,?3)",
                params![host, profile, operation],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Progress of a draining cache profile retirement on `host`.
    pub fn cache_profile_retirement_progress(
        &self,
        host: &str,
        profile: &str,
        key: &str,
        now_ms: i64,
    ) -> Result<RetirementProgress, StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, deadline_ms FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3",
                params![host, profile, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((state, deadline)) = row else {
            return Ok(RetirementProgress::Gone);
        };
        if state == "confirmed" {
            return Ok(RetirementProgress::Settled);
        }
        let named: Vec<String> = cache_candidates(&tx, host, profile)?
            .into_iter()
            .map(|c| c.name)
            .collect();
        let unsuccessful: i64 = tx.query_row(
            "SELECT COUNT(*) FROM cache_profile_retirement_stops s JOIN operations o ON o.id=s.operation_id
              WHERE s.host_id=?1 AND s.profile=?2 AND o.state IN ('failed','cancelled')",
            params![host, profile],
            |r| r.get(0),
        )?;
        let open: i64 = tx.query_row(
            "SELECT COUNT(*) FROM cache_profile_retirement_stops s JOIN operations o ON o.id=s.operation_id
              WHERE s.host_id=?1 AND s.profile=?2 AND o.state NOT IN ('succeeded','failed','cancelled')",
            params![host, profile],
            |r| r.get(0),
        )?;
        let progress = if unsuccessful > 0 {
            tx.execute(
                "DELETE FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementProgress::Holding(named)
        } else if open == 0 && named.is_empty() {
            tx.execute(
                "UPDATE cache_profile_retirements SET state='confirmed' WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementProgress::Settled
        } else if now_ms >= deadline {
            tx.execute(
                "DELETE FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2",
                params![host, profile],
            )?;
            RetirementProgress::Expired(named)
        } else {
            RetirementProgress::Waiting(named)
        };
        tx.commit()?;
        Ok(progress)
    }

    /// Cancel a cache profile retirement. Idempotent.
    pub fn cancel_cache_profile_retirement(
        &self,
        host: &str,
        profile: &str,
        key: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3",
            params![host, profile, key],
        )?;
        Ok(())
    }

    /// When a cache profile retirement under `key` was written, and its deadline.
    pub fn cache_profile_retirement_span(
        &self,
        host: &str,
        profile: &str,
        key: &str,
    ) -> Result<Option<(i64, i64)>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT recorded_at_ms, deadline_ms FROM cache_profile_retirements WHERE host_id=?1 AND profile=?2 AND retire_key=?3",
                params![host, profile, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }
}

#[cfg(test)]
mod cache_retirement_tests {
    use super::*;
    use crate::deployments::AcceptDeployment;
    use keystone_domain::LifecycleState;

    #[test]
    fn cache_profile_retirement_lifecycle_gates_placement_and_drains_cleanly() {
        let store = Store::open_in_memory().unwrap();
        let dep = store
            .accept_deployment(AcceptDeployment {
                id: keystone_domain::DeploymentId(ulid::Ulid::new()),
                name: "chat-skv".into(),
                kind: "model".into(),
                route_model_id: Some("chat-skv".into()),
                desired_state: LifecycleState::Ready,
                schema_version: 1,
                idempotency_key: "chat-skv-1".into(),
                initial_operation_id: keystone_domain::OperationId(ulid::Ulid::new().to_string()),
            })
            .unwrap();
        let dep_id = dep.deployment_id.to_string();
        let eff = r#"{"cache":{"kind":"shardiokv","profile":{"name":"skv-080"}}}"#;
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO effective_revisions VALUES ('{dep_id}', 1, '{eff}', 'fp-1');
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id)
                   VALUES ('{dep_id}', 0, 'host-a');
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index)
                   VALUES ('bind-1', '{dep_id}', 1, 'inc-1', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();

        // Embedded cache publication records skv-080 at startup.
        store
            .publish_embedded_cache_profiles("host-a", &["skv-080".into()], 100, true)
            .unwrap();
        assert_eq!(
            store.embedded_cache_profiles("host-a").unwrap(),
            Some(vec!["skv-080".to_owned()])
        );

        // Dropping without retirement is refused live.
        assert_eq!(
            store.publish_embedded_cache_profiles("host-a", &[], 200, false),
            Err(crate::host_publication::RepublishRefusal::NotRetired(
                "cache:skv-080".into()
            ))
        );

        // Without --drain, active instance causes InUse and cancels retirement.
        let (_, start) = store
            .begin_cache_profile_retirement_keyed("host-a", "skv-080", "k1", 300, 1300, false)
            .unwrap();
        assert!(matches!(start, RetirementStart::InUse(ref c) if c.len() == 1));
        {
            let tx = store.conn.unchecked_transaction().unwrap();
            assert!(cache_profile_placeable(&tx, "host-a", "skv-080").unwrap());
        }

        // With --drain, retirement stands and immediately excludes new placements.
        let (key, start) = store
            .begin_cache_profile_retirement_keyed("host-a", "skv-080", "k2", 400, 1400, true)
            .unwrap();
        assert_eq!(key, "k2");
        assert!(matches!(start, RetirementStart::Draining(ref c) if c.len() == 1));
        {
            let tx = store.conn.unchecked_transaction().unwrap();
            assert!(!cache_profile_placeable(&tx, "host-a", "skv-080").unwrap());
        }

        // Record a stop operation; progress stays Waiting until stop succeeds and binding releases.
        store
            .conn
            .execute(
                "INSERT INTO operations(id,deployment_id,kind,state) VALUES ('op-stop-1', ?1, 'stop', 'running')",
                [&dep_id],
            )
            .unwrap();
        store
            .record_cache_profile_retirement_stops("host-a", "skv-080", "k2", &["op-stop-1".into()])
            .unwrap();
        assert!(matches!(
            store
                .cache_profile_retirement_progress("host-a", "skv-080", "k2", 500)
                .unwrap(),
            RetirementProgress::Waiting(_)
        ));

        // Finish stop and release binding -> Settled (confirmed).
        store
            .conn
            .execute_batch(
                "UPDATE operations SET state='succeeded' WHERE id='op-stop-1';
                 UPDATE runtime_bindings SET state='released' WHERE id='bind-1';",
            )
            .unwrap();
        assert_eq!(
            store
                .cache_profile_retirement_progress("host-a", "skv-080", "k2", 600)
                .unwrap(),
            RetirementProgress::Settled
        );

        // Unrelated runtime embedded publish must NOT clear confirmed cache retirement.
        store
            .publish_embedded_profiles("host-a", &[], 650, false)
            .unwrap();
        // Now dropping skv-080 from embedded cache publication succeeds and clears the retirement.
        store
            .publish_embedded_cache_profiles("host-a", &[], 700, false)
            .unwrap();
        assert_eq!(
            store.embedded_cache_profiles("host-a").unwrap(),
            Some(vec![])
        );
        let remaining: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM cache_profile_retirements", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn expire_profile_retirements_expires_abandoned_cache_retirements() {
        let store = Store::open_in_memory().unwrap();
        let dep = store
            .accept_deployment(AcceptDeployment {
                id: keystone_domain::DeploymentId(ulid::Ulid::new()),
                name: "chat-skv-exp".into(),
                kind: "model".into(),
                route_model_id: Some("chat-skv-exp".into()),
                desired_state: LifecycleState::Ready,
                schema_version: 1,
                idempotency_key: "chat-skv-exp-1".into(),
                initial_operation_id: keystone_domain::OperationId(ulid::Ulid::new().to_string()),
            })
            .unwrap();
        let dep_id = dep.deployment_id.to_string();
        let eff = r#"{"cache":{"kind":"shardiokv","profile":{"name":"skv-exp"}}}"#;
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO effective_revisions VALUES ('{dep_id}', 1, '{eff}', 'fp-1');
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id)
                   VALUES ('{dep_id}', 0, 'host-a');
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index)
                   VALUES ('bind-e', '{dep_id}', 1, 'inc-e', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();
        store
            .begin_cache_profile_retirement_keyed("host-a", "skv-exp", "k1", 100, 500, true)
            .unwrap();
        let ended = store.expire_profile_retirements(600).unwrap();
        assert_eq!(ended, vec![("host-a".into(), "cache:skv-exp".into())]);
    }

    #[test]
    fn cache_candidates_ignore_mode_off_and_resolve_device_set_snapshots() {
        let store = Store::open_in_memory().unwrap();
        // 1. Deployment with `cache: { mode: off, profile: skv-080 }` and an effective
        //    snapshot where `$.cache` is absent must NOT be treated as a user of `skv-080`.
        let dep_off = store
            .accept_deployment(AcceptDeployment {
                id: keystone_domain::DeploymentId(ulid::Ulid::new()),
                name: "chat-off".into(),
                kind: "model".into(),
                route_model_id: Some("chat-off".into()),
                desired_state: LifecycleState::Ready,
                schema_version: 1,
                idempotency_key: "chat-off-1".into(),
                initial_operation_id: keystone_domain::OperationId(ulid::Ulid::new().to_string()),
            })
            .unwrap();
        let off_id = dep_off.deployment_id.to_string();
        let raw_off = r#"{"cache":{"mode":"off","profile":"skv-080"}}"#;
        let raw_omitted = r#"{"cache":{"profile":"skv-080"}}"#;
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO effective_revisions VALUES ('{off_id}', 1, '{{}}', 'fp-off');
                 INSERT INTO managed_configuration_sources(deployment_id,revision,config_json)
                   VALUES ('{off_id}', 1, '{raw_off}');
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id)
                   VALUES ('{off_id}', 0, 'host-a');
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index)
                   VALUES ('bind-off', '{off_id}', 1, 'inc-off', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();
        assert!(store
            .cache_profile_candidates("host-a", "skv-080")
            .unwrap()
            .is_empty());

        // 2. Omitted mode (defaults to `off`) is also ignored even when source names `profile`.
        let dep_omitted = store
            .accept_deployment(AcceptDeployment {
                id: keystone_domain::DeploymentId(ulid::Ulid::new()),
                name: "chat-omitted".into(),
                kind: "model".into(),
                route_model_id: Some("chat-omitted".into()),
                desired_state: LifecycleState::Ready,
                schema_version: 1,
                idempotency_key: "chat-omitted-1".into(),
                initial_operation_id: keystone_domain::OperationId(ulid::Ulid::new().to_string()),
            })
            .unwrap();
        let omit_id = dep_omitted.deployment_id.to_string();
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO effective_revisions VALUES ('{omit_id}', 1, '{{}}', 'fp-om');
                 INSERT INTO managed_configuration_sources(deployment_id,revision,config_json)
                   VALUES ('{omit_id}', 1, '{raw_omitted}');
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id)
                   VALUES ('{omit_id}', 0, 'host-a');
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index)
                   VALUES ('bind-om', '{omit_id}', 1, 'inc-om', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();
        assert!(store
            .cache_profile_candidates("host-a", "skv-080")
            .unwrap()
            .is_empty());

        // 3. Per-device (`device_set`) snapshot overrides host-level snapshot.
        let dep_tp = store
            .accept_deployment(AcceptDeployment {
                id: keystone_domain::DeploymentId(ulid::Ulid::new()),
                name: "chat-tp".into(),
                kind: "model".into(),
                route_model_id: Some("chat-tp".into()),
                desired_state: LifecycleState::Ready,
                schema_version: 1,
                idempotency_key: "chat-tp-1".into(),
                initial_operation_id: keystone_domain::OperationId(ulid::Ulid::new().to_string()),
            })
            .unwrap();
        let tp_id = dep_tp.deployment_id.to_string();
        let host_eff = r#"{"cache":{"kind":"shardiokv","profile":{"name":"skv-other"}}}"#;
        let dev_eff = r#"{"cache":{"kind":"shardiokv","profile":{"name":"skv-080"}}}"#;
        store
            .conn
            .execute_batch(&format!(
                "INSERT INTO effective_revisions VALUES ('{tp_id}', 1, '{host_eff}', 'fp-h');
                 INSERT INTO host_effective_revisions(deployment_id,revision,host_id,outcome,effective_json,fingerprint)
                   VALUES ('{tp_id}', 1, 'host-a', 'resolved', '{host_eff}', 'fp-h');
                 INSERT INTO host_device_effective_revisions(deployment_id,revision,host_id,device,effective_json,fingerprint,source_json)
                   VALUES ('{tp_id}', 1, 'host-a', 'gpu0,gpu1', '{dev_eff}', 'fp-d', '{{}}');
                 INSERT OR REPLACE INTO deployment_instances(deployment_id,instance_index,host_id,device,device_set)
                   VALUES ('{tp_id}', 0, 'host-a', 'gpu0', 'gpu0,gpu1');
                 INSERT INTO runtime_bindings(id,deployment_id,revision,incarnation,ownership,binding_json,identities_json,state,instance_index)
                   VALUES ('bind-tp', '{tp_id}', 1, 'inc-tp', 'managed', '{{}}', '[]', 'live', 0);"
            ))
            .unwrap();
        let found = store.cache_profile_candidates("host-a", "skv-080").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "chat-tp");
        assert!(store
            .cache_profile_candidates("host-a", "skv-other")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn publish_embedded_all_profiles_is_atomic_when_cache_drop_is_unretired() {
        let store = Store::open_in_memory().unwrap();
        store
            .publish_embedded_all_profiles(
                "local",
                &["vllm".into()],
                &["skv-080".into()],
                100,
                true,
            )
            .unwrap();
        // Retire runtime `vllm` (confirmed), but do NOT retire cache `skv-080`.
        store
            .begin_profile_retirement_keyed("local", "vllm", "k-rt", 150, 500, false)
            .unwrap();
        let err = store
            .publish_embedded_all_profiles("local", &[], &[], 200, false)
            .unwrap_err();
        assert_eq!(
            err,
            crate::host_publication::RepublishRefusal::NotRetired("cache:skv-080".into())
        );
        // Because the transaction rolled back, `vllm` and its confirmed retirement stay intact.
        assert_eq!(
            store.embedded_profiles("local").unwrap(),
            Some(vec!["vllm".to_owned()])
        );
        assert!(store.profile_retirement("local", "vllm").unwrap().is_some());
    }
}
