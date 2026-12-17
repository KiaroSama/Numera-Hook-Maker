//! Ad-hoc blind-wait detection (`_commandanalysis.ps1`).
//!
//! Narrow top-level token inspection for `Start-Sleep`, `sleep`, Windows `timeout /t`,
//! unbounded always-true poll loops, and Python `time.sleep(N)`.

use std::sync::LazyLock;

use nhm_core::tokens::{program_name, split_command_segments};
use regex::Regex;

use super::command_analysis::{PYTHON_PROGRAMS, dotnet_to_lower_invariant};

pub(crate) const BLIND_WAIT_SAFE_SLEEP: &str = "Bounded poll:\n\n  $deadline = [DateTime]::UtcNow.AddSeconds(<budget>)\n  while ([DateTime]::UtcNow -lt $deadline) { if (<ready>) { break }; Start-Sleep -Milliseconds 200 }\n\n200ms backoff OK; blind seconds NOT.";

static RE_LITERAL_SECONDS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^([0-9]+(?:\.[0-9]+)?)([smhd]?)$").ok());
static RE_FOR_INFINITE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^for\(?;;\)?$").ok());
static RE_WORD_START_SLEEP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\bstart-sleep\b").ok());
static RE_WORD_SLEEP: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)\bsleep\b").ok());
static RE_PYTHON_TIME_SLEEP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)time\.sleep\(\s*([0-9]+(?:\.[0-9]+)?)\s*\)").ok());

/// Finding returned when an ad-hoc blind sleep or unbounded poll loop is detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindWaitFinding {
    pub reason: String,
    pub safe_pattern: String,
}

/// Parses a single literal duration token (`30`, `5m`, `2h`) into whole seconds, or `-1`.
pub fn convert_to_literal_seconds(value: &str, unit_seconds: f64) -> i64 {
    let trimmed = value.trim();
    let Some(re) = RE_LITERAL_SECONDS.as_ref() else {
        return -1;
    };
    let Some(caps) = re.captures(trimmed) else {
        return -1;
    };
    let Ok(num) = caps[1].parse::<f64>() else {
        return -1;
    };
    let unit = caps
        .get(2)
        .map(|m| m.as_str().to_ascii_lowercase())
        .unwrap_or_default();
    let mult = match unit.as_str() {
        "s" => 1.0,
        "m" => 60.0,
        "h" => 3600.0,
        "d" => 86400.0,
        _ => unit_seconds,
    };
    let total = (num * mult).floor();
    if !total.is_finite() || total < 0.0 || total > i64::MAX as f64 {
        return -1;
    }
    total as i64
}

/// Detects direct ad-hoc blind waits (`Start-Sleep`, `sleep`, `timeout /t`, infinite poll loops, python `time.sleep`).
pub fn get_blind_wait_finding(
    tokens: &[String],
    max_blind_sleep_seconds: i64,
) -> Option<BlindWaitFinding> {
    if max_blind_sleep_seconds <= 0 {
        return None;
    }
    for (i, token) in tokens.iter().enumerate() {
        let prog = program_name(token);
        if prog == "start-sleep" {
            let mut secs = -1i64;
            for j in (i + 1)..tokens.len() {
                let flag = dotnet_to_lower_invariant(&tokens[j]);
                if (flag == "-seconds" || flag == "-s") && j + 1 < tokens.len() {
                    secs = convert_to_literal_seconds(&tokens[j + 1], 1.0);
                    break;
                }
                if (flag == "-milliseconds" || flag == "-ms") && j + 1 < tokens.len() {
                    let ms = convert_to_literal_seconds(&tokens[j + 1], 1.0);
                    if ms >= 0 {
                        secs = ms / 1000;
                    }
                    break;
                }
                if tokens[j].as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    secs = convert_to_literal_seconds(&tokens[j], 1.0);
                    break;
                }
                if !tokens[j].starts_with('-') {
                    break;
                }
            }
            if secs >= max_blind_sleep_seconds {
                return Some(BlindWaitFinding {
                    reason: format!("blind wait: Start-Sleep {secs}s >={max_blind_sleep_seconds}s"),
                    safe_pattern: BLIND_WAIT_SAFE_SLEEP.to_owned(),
                });
            }
        } else if prog == "sleep" && i + 1 < tokens.len() {
            let secs = convert_to_literal_seconds(&tokens[i + 1], 1.0);
            if secs >= max_blind_sleep_seconds {
                return Some(BlindWaitFinding {
                    reason: format!("blind wait: sleep {secs}s >={max_blind_sleep_seconds}s"),
                    safe_pattern: BLIND_WAIT_SAFE_SLEEP.to_owned(),
                });
            }
        } else if prog == "timeout" {
            for j in (i + 1)..tokens.len() {
                if dotnet_to_lower_invariant(&tokens[j]) == "/t" && j + 1 < tokens.len() {
                    let secs = convert_to_literal_seconds(&tokens[j + 1], 1.0);
                    if secs >= max_blind_sleep_seconds {
                        return Some(BlindWaitFinding {
                            reason: format!(
                                "blind delay: timeout /t {secs} >={max_blind_sleep_seconds}s"
                            ),
                            safe_pattern: BLIND_WAIT_SAFE_SLEEP.to_owned(),
                        });
                    }
                    break;
                }
            }
        }
    }

    let lower_all = dotnet_to_lower_invariant(&tokens.join(" "));
    let mut has_infinite = false;
    for i in 0..tokens.len() {
        let tok = dotnet_to_lower_invariant(&tokens[i]);
        if tok == "while" && i + 1 < tokens.len() {
            let cond: String = dotnet_to_lower_invariant(&tokens[i + 1])
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '(' && *c != ')')
                .collect();
            if matches!(cond.as_str(), "$true" | "true" | "1") {
                has_infinite = true;
            }
        }
        let compact: String = tok.chars().filter(|c| !c.is_whitespace()).collect();
        if RE_FOR_INFINITE
            .as_ref()
            .is_some_and(|re| re.is_match(&compact))
        {
            has_infinite = true;
        }
    }
    if has_infinite {
        let has_sleep = RE_WORD_START_SLEEP
            .as_ref()
            .is_some_and(|re| re.is_match(&lower_all))
            || RE_WORD_SLEEP
                .as_ref()
                .is_some_and(|re| re.is_match(&lower_all));
        let bound_signals = [
            "addseconds",
            "addminutes",
            "addhours",
            "deadline",
            "stopwatch",
            "datetime",
            "-timeoutsec",
            "--timeout",
            "maxattempts",
            "attempts",
            "elapsed",
            "totalseconds",
            "break",
            "return",
            "exit",
        ];
        if has_sleep && !bound_signals.iter().any(|b| lower_all.contains(b)) {
            return Some(BlindWaitFinding {
                reason: "blind wait: unbounded sleep/poll loop".to_owned(),
                safe_pattern: BLIND_WAIT_SAFE_SLEEP.to_owned(),
            });
        }
    }

    for seg in split_command_segments(tokens) {
        if seg.len() < 2 || !PYTHON_PROGRAMS.contains(&program_name(&seg[0]).as_str()) {
            continue;
        }
        for arg in &seg[1..] {
            if let Some(re) = RE_PYTHON_TIME_SLEEP.as_ref() {
                for caps in re.captures_iter(arg) {
                    if let Ok(val) = caps[1].parse::<f64>()
                        && val.is_finite()
                    {
                        let secs = val.floor() as i64;
                        if secs >= max_blind_sleep_seconds {
                            return Some(BlindWaitFinding {
                                reason: format!(
                                    "blind wait: python time.sleep({secs}) >={max_blind_sleep_seconds}s"
                                ),
                                safe_pattern: BLIND_WAIT_SAFE_SLEEP.to_owned(),
                            });
                        }
                    }
                }
            }
        }
    }

    None
}
