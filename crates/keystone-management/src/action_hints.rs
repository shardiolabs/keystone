//! ADR 0040 §8: the snapshot's supported-action hints carry, for each refusal
//! the state alone decides, the code the action's handler answers it with.
use keystone_store::snapshot::{
    ActionRefusal, DeploymentSnapshot, HintedAction, RevisionParks, Snapshot,
};

fn restart_only_can_park(deployment: &DeploymentSnapshot) -> bool {
    deployment
        .instances
        .iter()
        .filter(|instance| instance.lifecycle == "active")
        .any(|instance| {
            instance.group.is_some()
                || instance
                    .lmcache
                    .as_ref()
                    .is_some_and(|lmcache| lmcache.state == "on" && lmcache.held_kv_bytes.is_some())
        })
}

/// Fill in every hint's `reason` from its typed refusal, and mark `park`
/// unavailable with `unsupported_capability` when the revision cannot park
/// (matching `ordinary_lifecycle::park` and `desktop.rs`).
pub(crate) fn map_reasons(snapshot: &mut Snapshot) {
    for deployment in &mut snapshot.deployments {
        let park_policy = deployment.revision_parks;
        let restart_only_parks =
            park_policy == Some(RevisionParks::RestartOnly) && restart_only_can_park(deployment);
        if let Some(park) = deployment
            .actions
            .iter_mut()
            .find(|hint| hint.action == HintedAction::Park)
        {
            match park_policy {
                Some(RevisionParks::Never) => {
                    park.refusal = Some(ActionRefusal::UnsupportedCapability);
                }
                Some(RevisionParks::RestartOnly)
                    if !restart_only_parks && park.refusal.is_none() =>
                {
                    park.refusal = Some(ActionRefusal::UnsupportedCapability);
                }
                _ => {}
            }
        }
        let instances = deployment.instances.iter_mut();
        deployment
            .actions
            .iter_mut()
            .chain(instances.flat_map(|instance| instance.actions.iter_mut()))
            .for_each(|hint| hint.reason = hint.refusal.map(|r| code(hint.action, r)));
    }
}

/// The handlers' mapping of the same store refusals: `actions::command_failure`
/// (`Conflict` to `LifecycleConflict`, `RuntimeRetained` to `RuntimeRetained`,
/// `Stale` to `ReconciliationRequired`), except that a delete answers
/// `RuntimeRetained` as `DeleteRequiresCleanup`; each code as
/// `ConfigurationFailure::response` writes it.
pub(crate) fn code(action: HintedAction, refusal: ActionRefusal) -> &'static str {
    match (action, refusal) {
        (HintedAction::Delete, ActionRefusal::RuntimeRetained) => "delete_requires_cleanup",
        (_, ActionRefusal::AlreadyRunning) => "deployment_already_running",
        (_, ActionRefusal::RuntimeRetained) => "runtime_retained",
        (_, ActionRefusal::Conflict) => "lifecycle_conflict",
        (_, ActionRefusal::Stale) => "reconciliation_required",
        (_, ActionRefusal::UnsupportedCapability) => "unsupported_capability",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_store::snapshot::deployment_actions;

    #[test]
    fn non_parking_revisions_hint_park_as_unsupported_capability() {
        let f = keystone_testkit::fixture::fixture();
        keystone_testkit::fixture::managed_edit(&f, "local-model", |deployment, _| {
            deployment["residency"] = serde_json::json!("restart_only");
        });
        let mut snapshot = f.store.snapshot().unwrap();
        snapshot.deployments[0].observed_state = "ready".into();
        snapshot.deployments[0].instances[0].observed_state = "ready".into();
        snapshot.deployments[0].actions = deployment_actions(&snapshot.deployments[0]);
        assert_eq!(
            snapshot.deployments[0].revision_parks,
            Some(RevisionParks::RestartOnly)
        );

        map_reasons(&mut snapshot);
        let park = snapshot.deployments[0]
            .actions
            .iter()
            .find(|h| h.action == HintedAction::Park)
            .unwrap();
        assert_eq!(park.refusal, Some(ActionRefusal::UnsupportedCapability));
        assert_eq!(park.reason, Some("unsupported_capability"));

        let stop = snapshot.deployments[0]
            .actions
            .iter()
            .find(|h| h.action == HintedAction::Stop)
            .unwrap();
        assert_eq!(stop.refusal, None);
        assert_eq!(stop.reason, None);
    }
}
