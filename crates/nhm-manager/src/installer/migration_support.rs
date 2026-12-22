use super::{InstallReport, InstallRequest, MigrationRegistration};
use crate::results::{ComponentStatus, ResultAccumulator};
use std::collections::BTreeMap;

pub(super) fn rollback_migration(
    settings: &mut BTreeMap<String, MigrationRegistration>,
    mut error: String,
) -> String {
    for (client, prepared) in settings.iter_mut() {
        if let Err(rollback) = prepared.rollback() {
            error.push_str(&format!(
                "; {client} rollback requires manual recovery: {rollback}"
            ));
        }
    }
    error
}

pub(super) fn migration_failure(
    req: &InstallRequest,
    mut acc: ResultAccumulator,
    _messages: Vec<String>,
    error: String,
    status: ComponentStatus,
    reason: &str,
) -> InstallReport {
    acc.set("registry", status, reason, &error);
    let prior_successes: Vec<_> = acc
        .entries()
        .iter()
        .filter(|component| component.status == ComponentStatus::Ok)
        .map(|component| component.component.clone())
        .collect();
    for client in prior_successes {
        if crate::capability::client_ids().contains(&client.as_str()) {
            acc.set(
                &client,
                ComponentStatus::Skipped,
                reason,
                "Migration did not commit",
            );
        }
    }
    InstallReport {
        overall: acc.write_to_path(req.result_path.as_deref()),
        record: None,
        acc,
        messages: Vec::new(),
        error: Some(error),
    }
}
