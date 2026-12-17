use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

static RANGE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(\d+)\s*-\s*(\d+)$").ok());

/// Parsed interactive multi-select menu choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuSelection {
    All(Vec<usize>),
    Selected(Vec<usize>),
    Cancel,
}

impl MenuSelection {
    /// Returns the selected 1-based indices (empty when cancelled).
    pub fn indices(&self) -> &[usize] {
        match self {
            Self::All(items) | Self::Selected(items) => items,
            Self::Cancel => &[],
        }
    }

    /// Returns `true` when the user entered `0` to cancel.
    pub fn is_cancel(&self) -> bool {
        matches!(self, Self::Cancel)
    }
}

/// Parses menu input (`""`, `"All"`, `"0"`, comma lists `2,4`, inclusive ranges `3-6`, mixed `1,3-5`) into `1..=max_index`.
pub fn parse_menu_selection(raw: &str, max_index: usize) -> Result<MenuSelection, String> {
    let trimmed = raw.trim();
    if trimmed == "0" {
        return Ok(MenuSelection::Cancel);
    }

    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
        if max_index == 0 {
            return Err("No items available to select.".to_string());
        }
        return Ok(MenuSelection::All((1..=max_index).collect()));
    }

    let mut indices = Vec::new();
    let mut seen = HashSet::new();

    for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(single) = token.parse::<isize>() {
            if single < 1 || (single as usize) > max_index {
                return Err(format!(
                    "Number out of range: {single} (enter 1 to {max_index})."
                ));
            }
            let idx = single as usize;
            if seen.insert(idx) {
                indices.push(idx);
            }
            continue;
        }

        let Some(range_re) = RANGE_RE.as_ref() else {
            return Err("Menu range parser failed to initialize.".to_string());
        };
        let Some(caps) = range_re.captures(token) else {
            return Err(format!(
                "Not a number or range: \"{token}\" (use e.g. 1, 1,2 or 1,2,3-6)."
            ));
        };

        let Ok(first) = caps[1].parse::<usize>() else {
            return Err(format!("Not a valid range: \"{token}\"."));
        };
        let Ok(last) = caps[2].parse::<usize>() else {
            return Err(format!("Not a valid range: \"{token}\"."));
        };

        if first > last {
            return Err(format!(
                "Reversed range: \"{token}\" - ranges must ascend, e.g. {last}-{first}."
            ));
        }
        if first < 1 || last > max_index {
            return Err(format!(
                "Range out of bounds: \"{token}\" (enter 1 to {max_index})."
            ));
        }

        for idx in first..=last {
            if seen.insert(idx) {
                indices.push(idx);
            }
        }
    }

    if indices.is_empty() {
        return Err(format!(
            "Enter a number, list or range between 1 and {max_index}."
        ));
    }

    Ok(MenuSelection::Selected(indices))
}
