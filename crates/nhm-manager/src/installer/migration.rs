//! Versioned event-binding migration checks for retired shipped default event sets.

use crate::catalog::{EventMigrationRule, INSTALLED_EVENT_MIGRATIONS, find_catalog_entry};
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct EventMigrationMatch {
    pub rule: &'static EventMigrationRule,
    pub target_events: Vec<String>,
}

/// Checks if `recorded_events` matches a retired shipped default for `hook_name`
/// (case-insensitive, order-insensitive exact set equality). Custom user sets return `None`.
pub fn find_retired_default_migration(
    hook_name: &str,
    recorded_events: &[String],
) -> Option<EventMigrationMatch> {
    let rec_set: BTreeSet<String> = recorded_events
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if rec_set.is_empty() {
        return None;
    }

    let entry = find_catalog_entry(hook_name)?;
    let target_events: Vec<String> = entry
        .recommended_events
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    for rule in INSTALLED_EVENT_MIGRATIONS {
        if !rule.hook.eq_ignore_ascii_case(entry.internal_name) {
            continue;
        }
        let from_set: BTreeSet<String> = rule.from.iter().map(|s| s.to_ascii_lowercase()).collect();
        if from_set == rec_set {
            return Some(EventMigrationMatch {
                rule,
                target_events,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_retired_default_and_leaves_custom_bindings_alone() {
        let m = find_retired_default_migration(
            "Speckit-Check",
            &["UserPromptSubmit".to_owned(), "sessionstart".to_owned()],
        );
        assert!(m.is_some());
        if let Some(found) = m {
            assert_eq!(found.rule.version, 11);
            assert!(found.target_events.contains(&"Stop".to_owned()));
        }

        let custom = find_retired_default_migration("Speckit-Check", &["SessionStart".to_owned()]);
        assert!(custom.is_none());
    }
}
