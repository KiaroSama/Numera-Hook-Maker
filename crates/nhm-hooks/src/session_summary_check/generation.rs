//! Generation state store mutations and Stop observer (`hooks/Session-Summary-Check/_generation.ps1`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

use nhm_core::clock::{Duration, Utc};
use nhm_core::json_io::acquire_file_lock;
use nhm_protocol::evidence::test_additional_summary_label;
use nhm_protocol::receipts::{
    GATE_RECEIPT_WAIT_MS, get_required_stop_gates, get_stop_receipt_digest, get_stop_receipt_scope,
    wait_stop_gate_receipts,
};
use nhm_protocol::stop_ledger_closing::get_closing_assistant_text;
use regex::Regex;
use serde_json::{Value, json};
use uuid::Uuid;

use super::generation_schema::{
    DocState, GENERATION_MAX_ENTRIES, GENERATION_MAX_TOMBSTONES, GenerationIdentity,
    MAX_GENERATION_BYTES, PublicationOutcome, get_generation_document_state,
    get_generation_identity, get_generation_readiness, is_live_state, is_terminal_state,
    new_generation_document, str_field,
};
pub use super::generation_schema::{
    GenerationReadiness, GenerationScope, get_generation_path, get_generation_scope,
    test_generation_key_shape, test_generation_timestamp,
};

const LOCK_TIMEOUT_MS: u64 = 2_000;

static PROCESS_START_UTC: LazyLock<Utc> = LazyLock::new(Utc::now);
static RE_BIDI: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"[\u{200e}\u{200f}\u{202a}-\u{202e}\u{2066}-\u{2069}\u{feff}]").ok()
});
static RE_QUOTE_OR_INDENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:[ \t]*>| {4}|\t)").ok());
static RE_FENCE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^ {0,3}(`{3,}|~{3,})(.*)$").ok());
static RE_PLACEHOLDER_BODY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:<[^>]*>|TBD|TODO|\.\.\.)$").ok());

const PERSIAN_DONE: &str = r"چی\s+شد|انجام[\s\x{200c}-]*شده?";
const PERSIAN_REMAINING: &str = r"چی\s+موند|باقی[\s\x{200c}-]*مانده";
const RUSSIAN_DONE: &str = "Выполнено";
const RUSSIAN_REMAINING: &str = "Осталось";
const STATUS_BODY: &str = r"[ \t]*(?::|[-\x{2013}\x{2014}])[ \t]*(?P<body>.+)\*\*[ \t]*$";

static RE_DONE_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^\*\*(?:(?P<english>DONE)|(?P<persian>{PERSIAN_DONE})|(?P<russian>{RUSSIAN_DONE})){STATUS_BODY}"
    )).ok()
});
static RE_REMAINING_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^\*\*(?:(?P<english>REMAINING)|(?P<persian>{PERSIAN_REMAINING})|(?P<russian>{RUSSIAN_REMAINING})){STATUS_BODY}"
    )).ok()
});
static SUMMARY_LABELS: LazyLock<String> = LazyLock::new(|| {
    format!("DONE|REMAINING|{PERSIAN_DONE}|{PERSIAN_REMAINING}|{RUSSIAN_DONE}|{RUSSIAN_REMAINING}")
});
static RE_INLINE_SUMMARY_JOIN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)[|/;]\s*(?:\*{{1,2}}|_{{1,2}})?(?:{})(?:\*{{1,2}}|_{{1,2}})?(?:[ \t]*(?::|[-\x{{2013}}\x{{2014}}])|\s+\S)",
        *SUMMARY_LABELS
    )).ok()
});
static RE_HTML_CONTAINER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)<(/?)(?:pre|code|blockquote|table|div|details|section|aside)(?:[ \t][^>]*)?>")
        .ok()
});

fn invoke_generation_update<F, R>(hook_input: &Value, mutate: F) -> Result<(String, R), String>
where
    F: FnOnce(&mut Value, &GenerationIdentity) -> Result<R, &'static str>,
{
    let Some(identity) = get_generation_identity(hook_input) else {
        return Err("identity-unavailable".to_owned());
    };
    let scope = &identity.scope;
    let Some(parent) = scope.path.parent() else {
        return Err("persistence-failed".to_owned());
    };
    if fs::create_dir_all(parent).is_err() {
        return Err("persistence-failed".to_owned());
    }
    let _lock = match acquire_file_lock(&scope.path, LOCK_TIMEOUT_MS) {
        Ok(guard) => guard,
        Err(msg) if msg.starts_with("timed out") => return Err("busy".to_owned()),
        Err(_) => return Err("persistence-failed".to_owned()),
    };

    let mut doc = match get_generation_document_state(&scope.path) {
        DocState::Absent => new_generation_document(scope),
        DocState::Valid(v) => v,
        DocState::Unsupported => return Err("document-unsupported".to_owned()),
        DocState::Corrupt => return Err("document-corrupt".to_owned()),
    };

    if str_field(&doc, "sessionId") != scope.session || str_field(&doc, "client") != scope.client {
        return Err("scope-mismatch".to_owned());
    }
    let Some(current) = get_generation_identity(hook_input) else {
        return Err("identity-changed".to_owned());
    };
    if current.task_id != identity.task_id || current.actor != identity.actor {
        return Err("identity-changed".to_owned());
    }

    let before = serde_json::to_string(&doc).map_err(|_| "persistence-failed".to_owned())?;
    let res = mutate(&mut doc, &identity).map_err(|code| code.to_owned())?;
    let after = serde_json::to_string(&doc).map_err(|_| "persistence-failed".to_owned())?;
    if before == after {
        return Ok(("ok".to_owned(), res));
    }

    let pretty = serde_json::to_string_pretty(&doc).map_err(|_| "persistence-failed".to_owned())?;
    let mut temp_os = scope.path.as_os_str().to_os_string();
    temp_os.push(format!(".{}.tmp", Uuid::new_v4().simple()));
    let temp_path = PathBuf::from(temp_os);
    if fs::write(&temp_path, pretty.as_bytes()).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err("persistence-failed".to_owned());
    }
    if !matches!(
        get_generation_document_state(&temp_path),
        DocState::Valid(_)
    ) {
        let _ = fs::remove_file(&temp_path);
        return Err("mutation-invalid-or-capacity".to_owned());
    }
    if fs::rename(&temp_path, &scope.path).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err("persistence-failed".to_owned());
    }
    Ok(("ok".to_owned(), res))
}

fn find_generation_entry_idx(doc: &Value, task_id: &str, actor: &str) -> Option<usize> {
    doc.get("generations")?
        .as_array()?
        .iter()
        .position(|e| str_field(e, "taskId") == task_id && str_field(e, "actor") == actor)
}

/// Port of `Test-GenerationRetired`.
pub fn test_generation_retired(doc: &Value, task_id: &str, actor: &str) -> bool {
    doc.get("tombstones")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|s| str_field(s, "taskId") == task_id && str_field(s, "actor") == actor)
        })
}

fn remove_terminal_generations(doc: &mut Value) -> usize {
    let mut kept = Vec::new();
    let mut stones = doc
        .get("tombstones")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut collected = 0usize;

    let gens = doc
        .get("generations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for entry in gens {
        let is_finalized = str_field(&entry, "state") == "finalized";
        let pub_ready = entry
            .get("publication")
            .and_then(|p| p.get("ready"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_negative = entry
            .get("verdicts")
            .and_then(Value::as_array)
            .is_some_and(|vs| {
                vs.iter().any(|v| {
                    !v.get("affirmative")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                })
            });
        if is_finalized && pub_ready && !has_negative && stones.len() < GENERATION_MAX_TOMBSTONES {
            stones.push(json!({
                "taskId": str_field(&entry, "taskId"),
                "actor": str_field(&entry, "actor"),
                "endedAt": entry.get("endedAt").cloned().unwrap_or(Value::Null)
            }));
            collected += 1;
        } else {
            kept.push(entry);
        }
    }
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("generations".to_owned(), Value::Array(kept));
        obj.insert("tombstones".to_owned(), Value::Array(stones));
    }
    collected
}

fn ensure_generation_entry(
    doc: &mut Value,
    identity: &GenerationIdentity,
    evidence: &str,
) -> Result<usize, &'static str> {
    if test_generation_retired(doc, &identity.task_id, &identity.actor) {
        return Err("retired");
    }
    if let Some(idx) = find_generation_entry_idx(doc, &identity.task_id, &identity.actor) {
        return Ok(idx);
    }
    let count = doc
        .get("generations")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if count >= GENERATION_MAX_ENTRIES {
        let _ = remove_terminal_generations(doc);
        let after = doc
            .get("generations")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if after >= GENERATION_MAX_ENTRIES {
            return Err("capacity");
        }
    }
    let entry = json!({
        "taskId": identity.task_id,
        "actor": identity.actor,
        "state": "working",
        "evidence": evidence,
        "verdicts": [],
        "publication": null,
        "endedAt": null
    });
    let Some(arr) = doc.get_mut("generations").and_then(Value::as_array_mut) else {
        return Err("persistence-failed");
    };
    arr.push(entry);
    Ok(arr.len() - 1)
}

/// Port of `Get-GenerationRecord`.
pub fn get_generation_record(hook_input: &Value) -> Option<Value> {
    let identity = get_generation_identity(hook_input)?;
    let DocState::Valid(doc) = get_generation_document_state(&identity.scope.path) else {
        return None;
    };
    if str_field(&doc, "sessionId") != identity.scope.session
        || str_field(&doc, "client") != identity.scope.client
    {
        return None;
    }
    let idx = find_generation_entry_idx(&doc, &identity.task_id, &identity.actor)?;
    doc.get("generations")?.as_array()?.get(idx).cloned()
}

/// Port of `Publish-GenerationSummary`.
pub fn publish_generation_summary(
    hook_input: &Value,
    ready: bool,
    missing: &[String],
) -> PublicationOutcome {
    let missing_owned = missing.to_vec();
    let res = invoke_generation_update(hook_input, |doc, identity| {
        let idx = ensure_generation_entry(doc, identity, "")?;
        let now = Utc::now().utc_nanos();
        let Some(entry) = doc
            .get_mut("generations")
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.get_mut(idx))
        else {
            return Err("persistence-failed");
        };

        if entry.get("publication").is_some_and(|p| !p.is_null()) {
            let current = get_generation_readiness(Some(entry), &missing_owned, "");
            let pub_ready = entry
                .get("publication")
                .and_then(|p| p.get("ready"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let live = is_live_state(&str_field(entry, "state"));
            if !pub_ready && live && ready && current.ready {
                let first_fail = entry
                    .get("publication")
                    .map(|p| str_field(p, "failure"))
                    .unwrap_or_default();
                if let Some(pobj) = entry.get_mut("publication").and_then(Value::as_object_mut) {
                    pobj.insert("firstFailure".to_owned(), Value::String(first_fail));
                    pobj.insert("verifiedAt".to_owned(), Value::String(now.clone()));
                    pobj.insert("ready".to_owned(), Value::Bool(true));
                    pobj.insert("failure".to_owned(), Value::String(String::new()));
                }
                if let Some(eobj) = entry.as_object_mut() {
                    eobj.insert("state".to_owned(), Value::String("finalized".to_owned()));
                    eobj.insert("endedAt".to_owned(), Value::String(now));
                }
                return Ok(PublicationOutcome {
                    published: false,
                    already_published: true,
                    failure: String::new(),
                    revalidated: true,
                });
            }
            return Ok(PublicationOutcome {
                published: false,
                already_published: true,
                failure: String::new(),
                revalidated: false,
            });
        }

        if is_terminal_state(&str_field(entry, "state")) {
            return Err("terminal");
        }
        let check = get_generation_readiness(Some(entry), &missing_owned, "");
        let confirmed_ready = ready && check.ready;
        let mut named = check.missing;
        if !missing_owned.is_empty() {
            named.retain(|item| item != "validation-not-recorded");
        }
        if !ready && named.is_empty() {
            named.push("readiness-unverified".to_owned());
        }
        let failure_text = if named.is_empty() {
            "unknown-verdict".to_owned()
        } else {
            named.join(", ")
        };
        let pub_obj = json!({
            "at": now,
            "ready": confirmed_ready,
            "failure": if confirmed_ready { "" } else { &failure_text },
            "reported": false
        });
        if let Some(eobj) = entry.as_object_mut() {
            eobj.insert("publication".to_owned(), pub_obj);
            if confirmed_ready {
                eobj.insert("state".to_owned(), Value::String("finalized".to_owned()));
                eobj.insert("endedAt".to_owned(), Value::String(now));
            }
        }
        Ok(PublicationOutcome {
            published: true,
            already_published: false,
            failure: if confirmed_ready {
                String::new()
            } else {
                failure_text
            },
            revalidated: false,
        })
    });

    match res {
        Ok((_, out)) => out,
        Err(reason) => PublicationOutcome {
            published: false,
            already_published: false,
            failure: reason,
            revalidated: false,
        },
    }
}

/// Port of `Read-GenerationFailureOnce`.
pub fn read_generation_failure_once(hook_input: &Value) -> String {
    let res = invoke_generation_update(hook_input, |doc, identity| {
        let mut pending = String::new();
        if let Some(gens) = doc.get_mut("generations").and_then(Value::as_array_mut) {
            for entry in gens {
                if str_field(entry, "actor") != identity.actor {
                    continue;
                }
                let Some(pobj) = entry.get_mut("publication").and_then(Value::as_object_mut) else {
                    continue;
                };
                if pobj.get("ready").and_then(Value::as_bool).unwrap_or(false)
                    || pobj
                        .get("reported")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                {
                    continue;
                }
                pending = pobj
                    .get("failure")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                pobj.insert("reported".to_owned(), Value::Bool(true));
                break;
            }
        }
        Ok(pending)
    });
    res.map(|(_, s)| s).unwrap_or_default()
}

/// Port of `Test-GenerationSummaryText`.
pub fn test_generation_summary_text(text: &str) -> bool {
    if text.trim().is_empty() || text.len() > 1_048_576 {
        return false;
    }
    let mut done_language = None;
    let mut complete = false;
    let mut blank_before = true;
    let mut needs_blank_after = false;
    let mut fence_char: Option<char> = None;
    let mut fence_len = 0usize;
    let mut html_depth = 0usize;
    let mut html_comment = false;

    for raw in text.lines() {
        let cleaned = match RE_BIDI.as_ref() {
            Some(re) => re.replace_all(raw, ""),
            None => std::borrow::Cow::Borrowed(raw),
        };
        let line = cleaned.as_ref();
        if fence_char.is_none() && (html_comment || line.contains("<!--")) {
            let mut rest = line;
            loop {
                if html_comment {
                    let Some((_, tail)) = rest.split_once("-->") else {
                        break;
                    };
                    html_comment = false;
                    rest = tail;
                } else {
                    let Some((_, tail)) = rest.split_once("<!--") else {
                        break;
                    };
                    html_comment = true;
                    rest = tail;
                }
            }
            done_language = None;
            blank_before = false;
            continue;
        }
        if line.trim().is_empty() {
            blank_before = true;
            needs_blank_after = false;
            continue;
        }
        if needs_blank_after {
            return false;
        }
        let separated = std::mem::replace(&mut blank_before, false);
        if RE_QUOTE_OR_INDENT
            .as_ref()
            .is_some_and(|re| re.is_match(line))
        {
            done_language = None;
            continue;
        }
        if html_depth == 0
            && let Some(re) = RE_FENCE.as_ref()
            && let Some(caps) = re.captures(line)
        {
            let marker = caps.get(1).map_or("", |m| m.as_str());
            let rest = caps.get(2).map_or("", |m| m.as_str());
            let first = marker.chars().next();
            if fence_char.is_none() {
                fence_char = first;
                fence_len = marker.len();
            } else if first == fence_char && marker.len() >= fence_len && rest.trim().is_empty() {
                fence_char = None;
                fence_len = 0;
            }
            done_language = None;
            continue;
        }
        if fence_char.is_some() {
            continue;
        }
        if (html_depth > 0 || line.trim_start().starts_with('<'))
            && let Some(re) = RE_HTML_CONTAINER.as_ref()
        {
            let mut hidden = html_depth > 0;
            for caps in re.captures_iter(line) {
                hidden = true;
                if caps.get(1).is_some_and(|m| m.as_str() == "/") {
                    html_depth = html_depth.saturating_sub(1);
                } else {
                    html_depth += 1;
                }
            }
            if hidden {
                done_language = None;
                continue;
            }
        }

        let (done, caps) =
            if let Some(caps) = RE_DONE_LINE.as_ref().and_then(|re| re.captures(line)) {
                (true, caps)
            } else if let Some(caps) = RE_REMAINING_LINE.as_ref().and_then(|re| re.captures(line)) {
                (false, caps)
            } else {
                done_language = None;
                continue;
            };

        let language = ["english", "persian", "russian"]
            .into_iter()
            .find(|name| caps.name(name).is_some());
        let body = caps.name("body").map_or("", |m| m.as_str());
        if !separated
            || complete
            || body
                .trim_matches(['*', '_', '-', '#', ' ', '\t'])
                .is_empty()
            || body.ends_with(char::is_whitespace)
            || body.contains("**")
            || RE_PLACEHOLDER_BODY
                .as_ref()
                .is_some_and(|re| re.is_match(body.trim()))
            || test_additional_summary_label(body, &SUMMARY_LABELS)
            || RE_INLINE_SUMMARY_JOIN
                .as_ref()
                .is_some_and(|re| re.is_match(body))
        {
            return false;
        }
        if done {
            if done_language.is_some() {
                return false;
            }
            done_language = language;
        } else {
            if done_language.is_none() || done_language != language {
                return false;
            }
            complete = true;
            needs_blank_after = true;
        }
    }
    complete
}

/// Port of `Observe-GenerationSummary`.
pub fn observe_generation_summary(hook_input: &Value, since_override: Option<Utc>) {
    let closing = get_closing_assistant_text(hook_input, MAX_GENERATION_BYTES as i64);
    if !closing.known || !test_generation_summary_text(&closing.text) {
        return;
    }
    let required = get_required_stop_gates(hook_input);
    if !required.known {
        let _ = publish_generation_summary(
            hook_input,
            false,
            &["gate-registration-unknown".to_owned()],
        );
        return;
    }
    let since = since_override.unwrap_or_else(|| *PROCESS_START_UTC - Duration::from_secs(3));
    let verdicts: BTreeMap<String, String> = if required.gates.is_empty() {
        BTreeMap::new()
    } else {
        wait_stop_gate_receipts(
            hook_input,
            &required.gates,
            since,
            GATE_RECEIPT_WAIT_MS,
            &required.fingerprint,
        )
    };
    let current_reg = get_required_stop_gates(hook_input);
    if !current_reg.known || current_reg.fingerprint != required.fingerprint {
        let _ = publish_generation_summary(
            hook_input,
            false,
            &["gate-registration-changed".to_owned()],
        );
        return;
    }
    let Some(scope) = get_stop_receipt_scope(Some(hook_input)) else {
        let _ =
            publish_generation_summary(hook_input, false, &["receipt-identity-unknown".to_owned()]);
        return;
    };
    let since_iso = since.utc_nanos();
    let evidence = format!(
        "receipts:{}",
        get_stop_receipt_digest(&format!(
            "{}|{}|{since_iso}",
            scope.id, required.fingerprint
        ))
    );
    let (ok, ready, missing) =
        set_generation_receipt_snapshot(hook_input, &required.gates, &verdicts, &evidence);
    if !ok {
        return;
    }
    let _ = publish_generation_summary(hook_input, ready, &missing);
}

fn set_generation_receipt_snapshot(
    hook_input: &Value,
    gates: &[String],
    verdicts: &BTreeMap<String, String>,
    evidence: &str,
) -> (bool, bool, Vec<String>) {
    let gates_owned = gates.to_vec();
    let verdicts_owned = verdicts.clone();
    let ev_owned = evidence.to_owned();
    let res = invoke_generation_update(hook_input, |doc, identity| {
        let idx = ensure_generation_entry(doc, identity, &ev_owned)?;
        let Some(entry) = doc
            .get_mut("generations")
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.get_mut(idx))
        else {
            return Err("persistence-failed");
        };
        if is_terminal_state(&str_field(entry, "state")) {
            return Err("terminal");
        }
        let mut rows: Vec<Value> = entry
            .get("verdicts")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|v| !gates_owned.iter().any(|g| g == &str_field(v, "gate")))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut missing = Vec::new();
        let now = Utc::now().utc_nanos();
        for gate in &gates_owned {
            let verdict = verdicts_owned.get(gate).map(String::as_str).unwrap_or("");
            let passed = verdict == "pass";
            rows.push(json!({ "gate": gate, "affirmative": passed, "at": now }));
            if !passed {
                missing.push(format!("{gate}:{verdict}"));
            }
        }
        let is_ready = missing.is_empty();
        if let Some(eobj) = entry.as_object_mut() {
            eobj.insert("verdicts".to_owned(), Value::Array(rows));
            eobj.insert("evidence".to_owned(), Value::String(ev_owned));
            eobj.insert(
                "state".to_owned(),
                Value::String(if is_ready { "ready" } else { "validating" }.to_owned()),
            );
        }
        Ok((is_ready, missing))
    });
    match res {
        Ok((_, (ready, missing))) => (true, ready, missing),
        Err(reason) => (false, false, vec![reason]),
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/summary_generation.rs"]
mod summary_generation_coverage;
