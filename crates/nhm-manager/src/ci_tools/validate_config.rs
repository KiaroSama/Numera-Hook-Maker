//! Structural validator for `sync-hooks.json` (`Validate-Config` / `Test-SyncConfigStructure`).

use crate::path_canonical::read_utf8_strict;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

const MAX_SYNC_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConfigValidation {
    pub ok: bool,
    pub reason: String,
}

impl SyncConfigValidation {
    fn ok() -> Self {
        Self {
            ok: true,
            reason: String::new(),
        }
    }

    fn fail(reason: impl Into<String>) -> Self {
        Self {
            ok: false,
            reason: reason.into(),
        }
    }
}

/// Validates parsed `sync-hooks.json` configuration structure without mutating files.
pub fn validate_sync_config_value(config: &Value) -> SyncConfigValidation {
    let Some(obj) = config.as_object() else {
        return SyncConfigValidation::fail("the config must contain a profiles array");
    };
    let Some(profiles_val) = obj.get("profiles") else {
        return SyncConfigValidation::fail("the config must contain a profiles array");
    };
    let Some(profiles) = profiles_val.as_array() else {
        if profiles_val.is_null() {
            return SyncConfigValidation::fail("the config must contain a profiles array");
        }
        return SyncConfigValidation::fail("the config profiles property must be an array");
    };

    let mut profile_ids = HashSet::new();
    for profile in profiles {
        let profile_id = profile
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if profile_id.is_empty() {
            return SyncConfigValidation::fail("every profile requires a non-empty id");
        }
        if !profile_ids.insert(profile_id.to_lowercase()) {
            return SyncConfigValidation::fail(format!("duplicate profile id: {profile_id}"));
        }

        let profile_name = profile
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if profile_name.is_empty() {
            return SyncConfigValidation::fail(format!(
                "profile '{profile_id}' requires a non-empty name"
            ));
        }

        let Some(routes_val) = profile.get("routes") else {
            return SyncConfigValidation::fail(format!(
                "profile '{profile_id}' requires a routes array"
            ));
        };
        if routes_val.is_null() {
            return SyncConfigValidation::fail(format!(
                "profile '{profile_id}' has a null routes value; a routes array is required"
            ));
        }
        let Some(routes) = routes_val.as_array() else {
            return SyncConfigValidation::fail(format!(
                "profile '{profile_id}' has a routes value that is not an array"
            ));
        };

        let mut route_ids = HashSet::new();
        for route in routes {
            let route_id = route
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if route_id.is_empty() {
                return SyncConfigValidation::fail(format!(
                    "every route in profile '{profile_id}' requires a non-empty id"
                ));
            }
            if !route_ids.insert(route_id.to_owned()) {
                return SyncConfigValidation::fail(format!(
                    "duplicate route id '{route_id}' in profile '{profile_id}'"
                ));
            }

            for side in ["source", "destination"] {
                let Some(endpoint) = route.get(side).and_then(Value::as_object) else {
                    return SyncConfigValidation::fail(format!(
                        "route '{route_id}' in profile '{profile_id}' requires {side}.root"
                    ));
                };
                let root = endpoint
                    .get("root")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if root.is_empty() {
                    return SyncConfigValidation::fail(format!(
                        "route '{route_id}' in profile '{profile_id}' requires {side}.root"
                    ));
                }
                let ep_name = endpoint
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                if ep_name.is_empty() {
                    return SyncConfigValidation::fail(format!(
                        "route '{route_id}' in profile '{profile_id}' requires {side}.name"
                    ));
                }
            }
        }
    }

    SyncConfigValidation::ok()
}

/// Validates a `sync-hooks.json` file on disk (`Validate-Config`).
pub fn validate_sync_config_file(path: &Path) -> Result<String, String> {
    read_validated_config(path).map(|_| "Configuration is valid.".to_owned())
}

pub(crate) fn read_validated_config(path: &Path) -> Result<Value, String> {
    let raw = read_utf8_strict(path, MAX_SYNC_CONFIG_BYTES)
        .map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("Invalid JSON in '{}': {e}", path.display()))?;
    let res = validate_sync_config_value(&parsed);
    if res.ok {
        Ok(parsed)
    } else {
        let mut chars = res.reason.chars();
        let formatted = match chars.next() {
            Some(first) => format!("{}{}.", first.to_uppercase(), chars.as_str()),
            None => "Invalid configuration.".to_owned(),
        };
        Err(formatted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_empty_routes_array_and_rejects_missing_routes() {
        let valid = json!({
            "profiles": [
                { "id": "p1", "name": "Empty profile", "routes": [] }
            ]
        });
        assert!(validate_sync_config_value(&valid).ok);

        let missing = json!({
            "profiles": [
                { "id": "p1", "name": "No routes" }
            ]
        });
        let r = validate_sync_config_value(&missing);
        assert!(!r.ok);
        assert!(r.reason.contains("requires a routes array"));
    }

    #[test]
    fn rejects_non_array_routes_and_missing_endpoint_fields() {
        let str_routes = json!({
            "profiles": [
                { "id": "p1", "name": "Bad", "routes": "not-an-array" }
            ]
        });
        assert!(!validate_sync_config_value(&str_routes).ok);

        let missing_dest_name = json!({
            "profiles": [
                {
                    "id": "p1",
                    "name": "Group",
                    "routes": [
                        {
                            "id": "r1",
                            "source": { "root": "C:/src", "name": "Src" },
                            "destination": { "root": "C:/dst" }
                        }
                    ]
                }
            ]
        });
        let r = validate_sync_config_value(&missing_dest_name);
        assert!(!r.ok);
        assert!(r.reason.contains("destination.name"));
    }
}
