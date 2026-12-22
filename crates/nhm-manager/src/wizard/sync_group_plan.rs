//! Build a reviewed sync-group union without touching registrations or projects.

use crate::path_canonical::canonical_path_key;
use nhm_core::hash::short_hash;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(super) struct GroupPlan {
    pub id: String,
    pub config: Value,
    pub roots: Vec<String>,
    pub expanded: Vec<String>,
    pub absorbed: Vec<String>,
}

fn route_pair(route: &Value) -> Option<(String, String)> {
    let source = canonical_path_key(route["source"]["root"].as_str()?);
    let destination = canonical_path_key(route["destination"]["root"].as_str()?);
    (!source.is_empty() && !destination.is_empty() && source != destination)
        .then_some((source, destination))
}

fn members(profile: &Value) -> BTreeMap<String, String> {
    profile["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|route| {
            ["source", "destination"].into_iter().filter_map(|side| {
                let path = route[side]["root"].as_str()?;
                let key = canonical_path_key(path);
                (!key.is_empty()).then(|| (key, path.to_owned()))
            })
        })
        .collect()
}

pub(super) fn plan_group(
    original: &Value,
    entered: &[String],
    name: &str,
    allow_expand: bool,
) -> Result<GroupPlan, String> {
    if !original.is_object() {
        return Err("Sync config must be a JSON object.".into());
    }
    let empty = Vec::new();
    let profiles = match original.get("profiles") {
        None => &empty,
        Some(p) => p.as_array().ok_or("Sync profiles must be an array.")?,
    };
    let mut ids = BTreeSet::new();
    let mut candidates = Vec::new();
    for p in profiles {
        let id = p["id"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("A sync profile has no ID.")?;
        if !ids.insert(id) {
            return Err(format!("Duplicate sync profile ID: {id}"));
        }
        // Never absorb a disabled profile by turning it into an enabled one.
        if p["enabled"].as_bool() != Some(false) {
            candidates.push((id, p, members(p)));
        }
    }

    let initial: BTreeMap<_, _> = entered
        .iter()
        .map(|p| (canonical_path_key(p), p.clone()))
        .collect();
    let mut union = initial.clone();
    if union.len() < 2 {
        return Err("Select at least two distinct projects.".into());
    }
    let mut absorbed = BTreeSet::new();
    loop {
        let count = absorbed.len();
        for (id, _, group) in &candidates {
            if absorbed.contains(id)
                || !group.keys().any(|k| union.contains_key(k))
                || (!allow_expand && !group.keys().all(|k| initial.contains_key(k)))
            {
                continue;
            }
            absorbed.insert(*id);
            for (key, path) in group {
                union.entry(key.clone()).or_insert_with(|| path.clone());
            }
        }
        if absorbed.len() == count {
            break;
        }
    }
    if union.len() > 64 {
        return Err("Sync group exceeds the 64-member safety limit.".into());
    }

    let mut overlaps: Vec<_> = candidates
        .iter()
        .filter(|(id, _, _)| absorbed.contains(id))
        .collect();
    overlaps.sort_by(|(ai, _, a), (bi, _, b)| b.len().cmp(&a.len()).then_with(|| ai.cmp(bi)));
    let id = overlaps
        .first()
        .map(|(id, _, _)| (*id).to_owned())
        .unwrap_or_else(|| {
            format!(
                "sync-group-{}",
                short_hash(&union.keys().cloned().collect::<Vec<_>>().join("|"))
            )
        });
    if ids.contains(id.as_str()) && !absorbed.contains(id.as_str()) {
        return Err(format!(
            "Sync profile identity already exists outside the confirmed merge: {id}"
        ));
    }

    let mut routes = BTreeMap::new();
    for (_, profile, _) in &overlaps {
        for route in profile["routes"].as_array().into_iter().flatten() {
            if let Some(pair) = route_pair(route) {
                let current = routes.entry(pair).or_insert_with(|| route.clone());
                if route["enabled"].as_bool() == Some(false) {
                    current["enabled"] = Value::Bool(false);
                }
            }
        }
    }
    let mut result = Vec::new();
    let mut route_ids: BTreeSet<_> = routes
        .values()
        .filter_map(|r| r["id"].as_str().map(str::to_owned))
        .collect();
    for (source_key, source) in &union {
        for (destination_key, destination) in &union {
            if source_key == destination_key {
                continue;
            }
            if let Some(route) = routes.remove(&(source_key.clone(), destination_key.clone())) {
                result.push(route);
                continue;
            }
            let endpoint = |p: &str| json!({"root": p, "name": Path::new(p).file_name().and_then(|n| n.to_str()).unwrap_or(p), "directory": ".ai"});
            let hash = short_hash(&format!("{source_key}|{destination_key}"));
            let mut route_id = format!("route-{hash}");
            let mut suffix = 2;
            while !route_ids.insert(route_id.clone()) {
                route_id = format!("route-{hash}-{suffix}");
                suffix += 1;
            }
            result.push(json!({"id":route_id,"enabled":true,"source":endpoint(source),"destination":endpoint(destination)}));
        }
    }
    let mut profile = overlaps
        .first()
        .map(|(_, p, _)| (*p).clone())
        .unwrap_or_else(|| json!({"id":id,"enabled":true}));
    profile["name"] = json!(name);
    profile["routes"] = json!(result);
    let owned = overlaps
        .iter()
        .all(|(_, p, _)| super::create_hook::wizard_owned(p));
    if let Some(fields) = profile.as_object_mut() {
        fields.remove("numeraWizardFingerprint");
    }
    if owned {
        profile["numeraWizardFingerprint"] =
            json!(super::create_hook::wizard_fingerprint(&profile));
    }

    let mut config = original.clone();
    if config.get("version").is_none() {
        config["version"] = json!(2);
    }
    let mut retained: Vec<_> = profiles
        .iter()
        .filter(|p| !p["id"].as_str().is_some_and(|id| absorbed.contains(id)))
        .cloned()
        .collect();
    retained.push(profile);
    config["profiles"] = json!(retained);
    Ok(GroupPlan {
        id,
        config,
        roots: union.values().cloned().collect(),
        expanded: union
            .iter()
            .filter(|(k, _)| !initial.contains_key(*k))
            .map(|(_, p)| p.clone())
            .collect(),
        absorbed: absorbed.into_iter().map(str::to_owned).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decline_expansion_keeps_other_groups_untouched() {
        let config = json!({"profiles":[{"id":"ab","routes":[{"id":"ab-route","enabled":false,"source":{"root":"a"},"destination":{"root":"b"}}]},
            {"id":"bc","routes":[{"id":"bc-route","source":{"root":"b"},"destination":{"root":"c"}}]}]});
        let roots = ["a".to_owned(), "d".to_owned()];
        let full = plan_group(&config, &roots, "test", true).unwrap();
        assert_eq!(full.id, "ab");
        assert_eq!(full.expanded.len(), 2);
        assert_eq!(full.absorbed.len(), 2);
        assert_eq!(
            full.config["profiles"][0]["routes"]
                .as_array()
                .unwrap()
                .len(),
            12
        );
        let declined = plan_group(&config, &roots, "test", false).unwrap();
        assert!(declined.expanded.is_empty());
        assert!(declined.absorbed.is_empty());
        assert_eq!(declined.config["profiles"][0], config["profiles"][0]);
        assert_eq!(declined.config["profiles"][1], config["profiles"][1]);
        assert_eq!(
            declined.config["profiles"][2]["routes"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}
