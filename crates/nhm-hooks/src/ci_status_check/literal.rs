use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use super::api::is_pos_int;

static RE_SCALAR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_./@ ()$=-][A-Za-z0-9_./@ ()$=:+-]*$").ok());
static RE_STEP_COND: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:always\(\) && )?runner\.os (==|!=) '(Windows|Linux|macOS)'$").ok()
});
static RE_ACTION_USES: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[a-f0-9]{40}$").ok());
static RE_STEP_HEADER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^      - ([A-Za-z][A-Za-z0-9_-]*):(?: +(.*))?$").ok());
static RE_SCRIPT_INDENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^          (.*)$").ok());
static RE_INPUT_INDENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^            [^\x00-\x1f]+$").ok());
static RE_MATRIX_OS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\[([A-Za-z0-9_.-]+(?:, *[A-Za-z0-9_.-]+)*)\]$").ok());
static RE_WIN_LABEL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^windows-(latest|[0-9]+)$").ok());
static RE_LINUX_LABEL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^ubuntu-(latest|[0-9]+\.[0-9]+)$").ok());
static RE_MAC_LABEL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^macos-(latest|[0-9]+)$").ok());

#[derive(Clone)]
struct LiteralField {
    value: String,
    body: Vec<String>,
}

#[derive(Clone)]
struct LiteralStep {
    name: String,
    required: bool,
    uses: String,
}

fn read_scalar(v: &str) -> Result<String, ()> {
    if v.len() > 1024 || !RE_SCALAR.as_ref().is_some_and(|re| re.is_match(v)) {
        return Err(());
    }
    Ok(v.to_owned())
}

fn parse_fields(lines: &[String], indent: usize) -> Result<Vec<(String, LiteralField)>, ()> {
    let has_content = lines
        .iter()
        .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    if !has_content {
        return Ok(Vec::new());
    }
    let pat = format!(r"^ {{{indent}}}([A-Za-z][A-Za-z0-9_-]*):(?: +(.*))?$");
    let re = Regex::new(&pat).map_err(|_| ())?;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        let caps = re.captures(line).ok_or(())?;
        let key = caps[1].to_owned();
        let value = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_owned();
        if !seen.insert(key.clone()) {
            return Err(());
        }
        let mut body = Vec::new();
        while i + 1 < lines.len() {
            let next = &lines[i + 1];
            let next_indent = next.len() - next.trim_start_matches(' ').len();
            if !next.trim().is_empty() && next_indent <= indent {
                break;
            }
            i += 1;
            body.push(next.clone());
        }
        out.push((key, LiteralField { value, body }));
        i += 1;
    }
    Ok(out)
}

fn find_field<'a>(fields: &'a [(String, LiteralField)], name: &str) -> Option<&'a LiteralField> {
    fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn check_keys(fields: &[(String, LiteralField)], allowed: &[&str]) -> Result<(), ()> {
    if fields.iter().any(|(k, _)| !allowed.contains(&k.as_str())) {
        Err(())
    } else {
        Ok(())
    }
}

fn check_string_map(field: &LiteralField, indent: usize, permissions: bool) -> Result<(), ()> {
    if !field.value.is_empty() {
        return Err(());
    }
    let map = parse_fields(&field.body, indent)?;
    if map.is_empty() {
        return Err(());
    }
    for (_, item) in &map {
        if !item.body.is_empty() {
            return Err(());
        }
        if permissions {
            if !matches!(item.value.as_str(), "read" | "write" | "none") {
                return Err(());
            }
        } else {
            read_scalar(&item.value)?;
        }
    }
    Ok(())
}

fn eval_step_condition(cond: &str, os: &str) -> Result<bool, ()> {
    if cond.is_empty() {
        return Ok(true);
    }
    let caps = RE_STEP_COND
        .as_ref()
        .and_then(|re| re.captures(cond))
        .ok_or(())?;
    let eq = os.eq_ignore_ascii_case(&caps[2]);
    Ok(if &caps[1] == "==" { eq } else { !eq })
}

fn parse_steps(lines: &[String], os: &str) -> Result<Vec<LiteralStep>, ()> {
    let mut steps = Vec::new();
    let mut names = HashSet::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = &lines[i];
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            i += 1;
            continue;
        }
        if !RE_STEP_HEADER.as_ref().is_some_and(|re| re.is_match(line)) {
            return Err(());
        }
        let mut block = vec![format!("        {}", line.get(8..).unwrap_or(""))];
        while i + 1 < lines.len() && !lines[i + 1].starts_with("      - ") {
            i += 1;
            block.push(lines[i].clone());
        }
        let fields = parse_fields(&block, 8)?;
        check_keys(
            &fields,
            &[
                "name",
                "run",
                "uses",
                "if",
                "with",
                "shell",
                "timeout-minutes",
                "env",
                "working-directory",
                "id",
            ],
        )?;
        if find_field(&fields, "run").is_some() == find_field(&fields, "uses").is_some() {
            return Err(());
        }
        for key in [
            "name",
            "if",
            "shell",
            "timeout-minutes",
            "working-directory",
            "id",
        ] {
            if let Some(f) = find_field(&fields, key)
                && !f.body.is_empty()
            {
                return Err(());
            }
        }
        let (uses, default_name) = if let Some(u) = find_field(&fields, "uses") {
            if !u.body.is_empty()
                || !RE_ACTION_USES
                    .as_ref()
                    .is_some_and(|re| re.is_match(&u.value))
            {
                return Err(());
            }
            (u.value.clone(), format!("Run {}", u.value))
        } else if let Some(r) = find_field(&fields, "run") {
            let script = if matches!(r.value.as_str(), "|" | "|-" | ">" | ">-") {
                if r.body.is_empty() {
                    return Err(());
                }
                let mut parts = Vec::new();
                for bl in &r.body {
                    if bl.trim().is_empty() {
                        parts.push(String::new());
                    } else {
                        let caps = RE_SCRIPT_INDENT
                            .as_ref()
                            .and_then(|re| re.captures(bl))
                            .ok_or(())?;
                        parts.push(caps[1].to_owned());
                    }
                }
                if r.value.starts_with('>') && find_field(&fields, "name").is_none() {
                    return Err(());
                }
                parts.join("\n")
            } else {
                if !r.body.is_empty() {
                    return Err(());
                }
                read_scalar(&r.value)?
            };
            if script.contains("${{")
                || script
                    .chars()
                    .any(|c| matches!(c as u32, 0..=8 | 11 | 12 | 14..=31))
            {
                return Err(());
            }
            let first = script
                .trim_start_matches([' ', '\t', '\r', '\n'])
                .lines()
                .next()
                .unwrap_or("")
                .trim_end_matches('\r');
            if first.is_empty() || first.len() > 512 {
                return Err(());
            }
            (String::new(), format!("Run {first}"))
        } else {
            return Err(());
        };
        let name = match find_field(&fields, "name") {
            Some(n) => read_scalar(&n.value)?,
            None => default_name,
        };
        if matches!(name.as_str(), "Set up job" | "Complete job")
            || name.starts_with("Post ")
            || name.starts_with("Pre ")
            || !names.insert(name.clone())
        {
            return Err(());
        }
        for key in ["shell", "working-directory", "id"] {
            if let Some(f) = find_field(&fields, key) {
                read_scalar(&f.value)?;
            }
        }
        if let Some(tm) = find_field(&fields, "timeout-minutes")
            && !is_pos_int(&tm.value)
        {
            return Err(());
        }
        if let Some(env_f) = find_field(&fields, "env") {
            check_string_map(env_f, 10, false)?;
        }
        if let Some(with_f) = find_field(&fields, "with") {
            if uses.is_empty() || !with_f.value.is_empty() {
                return Err(());
            }
            for (_, inp) in parse_fields(&with_f.body, 10)? {
                if matches!(inp.value.as_str(), "|" | "|-") {
                    for bl in &inp.body {
                        if !bl.trim().is_empty()
                            && !RE_INPUT_INDENT.as_ref().is_some_and(|re| re.is_match(bl))
                        {
                            return Err(());
                        }
                        if bl.contains("${{") {
                            return Err(());
                        }
                    }
                } else if !inp.body.is_empty() || inp.value.is_empty() {
                    return Err(());
                }
                let lit = inp.value.replace("${{ matrix.os }}", os);
                if lit.contains("${{")
                    || lit.starts_with(['&', '*', '!', '{', '['])
                    || lit.chars().any(|c| c == '{' || c == '}' || (c as u32) < 32)
                {
                    return Err(());
                }
            }
        }
        let cond = find_field(&fields, "if")
            .map(|f| f.value.as_str())
            .unwrap_or("");
        let required = eval_step_condition(cond, os)?;
        steps.push(LiteralStep {
            name,
            required,
            uses,
        });
        if steps.len() > 100 {
            return Err(());
        }
        i += 1;
    }
    if steps.is_empty() {
        return Err(());
    }
    Ok(steps)
}

pub fn get_ci_literal_workflow(text: &str, path: &str, branch: &str) -> Option<Value> {
    if text.len() > 262_144 || text.contains('\t') {
        return None;
    }
    let lines: Vec<String> = text
        .lines()
        .map(|l| l.trim_end_matches('\r').to_owned())
        .collect();
    let top = parse_fields(&lines, 0).ok()?;
    check_keys(
        &top,
        &["name", "on", "permissions", "concurrency", "env", "jobs"],
    )
    .ok()?;
    let trigger = find_field(&top, "on")?;
    let jobs_f = find_field(&top, "jobs")?;
    let is_scan = matches!(
        path,
        ".github/workflows/gitleaks.yml" | ".github/workflows/gitleaks.yaml"
    );
    let event = if trigger.value == "[workflow_dispatch]" && trigger.body.is_empty() {
        "workflow_dispatch"
    } else if is_scan && trigger.value == "[push]" && trigger.body.is_empty() {
        "push"
    } else if trigger.value.is_empty() {
        let events = parse_fields(&trigger.body, 2).ok()?;
        if events.len() != 1 {
            return None;
        }
        let (name, field) = &events[0];
        if !field.value.is_empty() || !field.body.is_empty() {
            return None;
        }
        match name.as_str() {
            "workflow_dispatch" => "workflow_dispatch",
            "push" if is_scan => "push",
            _ => return None,
        }
    } else {
        return None;
    };
    if let Some(name_f) = find_field(&top, "name") {
        if !name_f.body.is_empty() {
            return None;
        }
        read_scalar(&name_f.value).ok()?;
    }
    if let Some(perm_f) = find_field(&top, "permissions") {
        check_string_map(perm_f, 2, true).ok()?;
    }
    if let Some(env_f) = find_field(&top, "env") {
        check_string_map(env_f, 2, false).ok()?;
    }
    if let Some(conc_f) = find_field(&top, "concurrency") {
        if !conc_f.value.is_empty() {
            return None;
        }
        let conc = parse_fields(&conc_f.body, 2).ok()?;
        check_keys(&conc, &["group", "cancel-in-progress"]).ok()?;
        if conc.iter().any(|(_, f)| !f.body.is_empty()) {
            return None;
        }
        if let Some(cip) = find_field(&conc, "cancel-in-progress")
            && !matches!(cip.value.as_str(), "true" | "false")
        {
            return None;
        }
        if let Some(grp) = find_field(&conc, "group") {
            read_scalar(&grp.value.replace("${{ github.ref }}", "ref")).ok()?;
        }
    }
    if !jobs_f.value.is_empty() {
        return None;
    }
    let defs = parse_fields(&jobs_f.body, 2).ok()?;
    if defs.is_empty() || defs.len() > 100 {
        return None;
    }
    let mut jobs_out = Vec::new();
    let mut unique_labels = HashSet::new();
    for (id, def) in &defs {
        if !def.value.is_empty() {
            return None;
        }
        let job = parse_fields(&def.body, 4).ok()?;
        check_keys(
            &job,
            &[
                "name",
                "runs-on",
                "strategy",
                "steps",
                "timeout-minutes",
                "env",
                "permissions",
            ],
        )
        .ok()?;
        let runs_on = find_field(&job, "runs-on")?;
        let steps_f = find_field(&job, "steps")?;
        for k in ["name", "runs-on", "timeout-minutes"] {
            if find_field(&job, k).is_some_and(|f| !f.body.is_empty()) {
                return None;
            }
        }
        if !steps_f.value.is_empty() {
            return None;
        }
        if let Some(env_f) = find_field(&job, "env") {
            check_string_map(env_f, 6, false).ok()?;
        }
        if let Some(perm_f) = find_field(&job, "permissions") {
            check_string_map(perm_f, 6, true).ok()?;
        }
        if let Some(tm) = find_field(&job, "timeout-minutes")
            && !is_pos_int(&tm.value)
        {
            return None;
        }
        let mut labels = vec![runs_on.value.clone()];
        if let Some(strat_f) = find_field(&job, "strategy") {
            if !strat_f.value.is_empty() {
                return None;
            }
            let strat = parse_fields(&strat_f.body, 6).ok()?;
            check_keys(&strat, &["fail-fast", "matrix"]).ok()?;
            let mat_f = find_field(&strat, "matrix")?;
            if !mat_f.value.is_empty() {
                return None;
            }
            if let Some(ff) = find_field(&strat, "fail-fast")
                && (!ff.body.is_empty() || !matches!(ff.value.as_str(), "true" | "false"))
            {
                return None;
            }
            let mat = parse_fields(&mat_f.body, 8).ok()?;
            let os_f = find_field(&mat, "os")?;
            if mat.len() != 1 || !os_f.body.is_empty() || runs_on.value != "${{ matrix.os }}" {
                return None;
            }
            let caps = RE_MATRIX_OS
                .as_ref()
                .and_then(|re| re.captures(&os_f.value))?;
            labels = caps[1].split(',').map(|s| s.trim().to_owned()).collect();
            let uniq: HashSet<&str> = labels.iter().map(String::as_str).collect();
            if labels.len() > 16 || uniq.len() != labels.len() {
                return None;
            }
        }
        for label in labels {
            let os = if RE_WIN_LABEL.as_ref().is_some_and(|re| re.is_match(&label)) {
                "Windows"
            } else if RE_LINUX_LABEL
                .as_ref()
                .is_some_and(|re| re.is_match(&label))
            {
                "Linux"
            } else if RE_MAC_LABEL.as_ref().is_some_and(|re| re.is_match(&label)) {
                "macOS"
            } else {
                return None;
            };
            let steps = parse_steps(&steps_f.body, os).ok()?;
            if !steps
                .iter()
                .any(|step| step.required && step.uses.is_empty())
            {
                return None;
            }
            let name = match find_field(&job, "name") {
                Some(nf) => read_scalar(&nf.value.replace("${{ matrix.os }}", &label)).ok()?,
                None => id.clone(),
            };
            if !unique_labels.insert(label.clone()) {
                return None;
            }
            let main_steps: Vec<Value> = steps
                .iter()
                .map(|s| json!({ "Name": s.name, "Required": s.required, "Uses": s.uses }))
                .collect();
            let req_steps: Vec<Value> = steps
                .iter()
                .filter(|s| s.required)
                .map(|s| Value::String(s.name.clone()))
                .collect();
            jobs_out.push(json!({
                "Name": name,
                "Labels": [label],
                "MainSteps": main_steps,
                "Steps": req_steps,
            }));
            if jobs_out.len() > 100 {
                return None;
            }
        }
    }
    Some(json!({
        "Path": path,
        "Id": "",
        "Event": event,
        "Branch": branch,
        "Jobs": jobs_out,
    }))
}

#[cfg(test)]
mod fleet_regressions {
    use super::*;
    #[test]
    fn regression_ci165_empty_workload() {
        let skipped = "name: CI\non: [workflow_dispatch]\njobs:\n  test:\n    name: Test\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Windows\n        if: runner.os == 'Windows'\n        run: echo ok\n";
        assert!(get_ci_literal_workflow(skipped, ".github/workflows/ci.yml", "main").is_none());
        let applicable = skipped.replace("'Windows'", "'Linux'");
        assert!(get_ci_literal_workflow(&applicable, ".github/workflows/ci.yml", "main").is_some());
    }
}
