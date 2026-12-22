use super::ClientRepairBinding;
use crate::capability::{ClientEventPlan, resolve_event_plan, resolve_logical_event};
use std::collections::BTreeMap;

pub(super) fn canonicalize_events(events: &[String]) -> Result<Vec<String>, String> {
    let mut canonical = Vec::new();
    for event in events {
        let canon = resolve_logical_event(event)
            .ok_or_else(|| format!("Unsupported logical event '{event}'."))?;
        if !canonical.iter().any(|name| name == canon) {
            canonical.push(canon.to_owned());
        }
    }
    Ok(canonical)
}

pub(super) fn resolve_client_plans(
    shared_events: &[String],
    client_ids: &[String],
    bindings: Option<&BTreeMap<&str, ClientRepairBinding<'_>>>,
) -> Result<Vec<ClientEventPlan>, String> {
    let Some(bindings) = bindings else {
        return resolve_event_plan(shared_events, client_ids).map(|p| p.per_client);
    };
    let mut plans = Vec::with_capacity(client_ids.len());
    for id in client_ids {
        let binding = bindings
            .get(id.as_str())
            .ok_or_else(|| format!("No saved event and timeout binding for '{id}'."))?;
        let events = canonicalize_events(binding.events)?;
        let plan = resolve_event_plan(&events, std::slice::from_ref(id))?;
        plans.extend(plan.per_client);
    }
    Ok(plans)
}
