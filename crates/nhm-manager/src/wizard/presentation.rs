//! Terminal presentation, truecolor/256-color ANSI palette, and EOF-safe interactive prompts.

use crate::catalog::{HookCatalogEntry, HookTimingWhen};
use crossterm::style::{Color, Stylize};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

const TITLE_BAR: Color = Color::Rgb {
    r: 255,
    g: 50,
    b: 115,
};
const TITLE: Color = Color::Rgb {
    r: 255,
    g: 50,
    b: 115,
};
const RED: Color = Color::Red;
const GREEN: Color = Color::Green;
const WHITE: Color = Color::White;
const GRAY: Color = Color::AnsiValue(252);
const LIGHT_BLUE: Color = Color::AnsiValue(117);
const HINT_YELLOW: Color = Color::AnsiValue(221);
const NOTE_YELLOW: Color = Color::AnsiValue(227);
const BACK_PROMPT: Color = Color::AnsiValue(166);
const EXIT_PROMPT: Color = Color::AnsiValue(32);
const MINT: Color = Color::AnsiValue(121);
const AMBER: Color = Color::AnsiValue(214);
const AQUA: Color = Color::AnsiValue(159);
const ORCHID: Color = Color::AnsiValue(171);
const TEAL: Color = Color::AnsiValue(37);
const SEP_GRAY: Color = Color::AnsiValue(248);

/// Phase header hues matching the legacy wizard palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseColor {
    Input,
    Summary,
    Confirm,
    Process,
    Done,
}

impl PhaseColor {
    /// Returns the 24-bit RGB color associated with this wizard phase.
    pub const fn color(self) -> Color {
        match self {
            Self::Input => Color::Rgb {
                r: 68,
                g: 221,
                b: 255,
            },
            Self::Summary => Color::Rgb {
                r: 170,
                g: 255,
                b: 82,
            },
            Self::Confirm => Color::Rgb {
                r: 255,
                g: 155,
                b: 60,
            },
            Self::Process => Color::Rgb {
                r: 80,
                g: 255,
                b: 205,
            },
            Self::Done => Color::Rgb {
                r: 145,
                g: 255,
                b: 95,
            },
        }
    }
}

/// Tag hues matching the legacy five-hue action/timing palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagHue {
    Mint,
    Amber,
    Aqua,
    Orchid,
    Teal,
}

impl TagHue {
    const fn color(self) -> Color {
        match self {
            Self::Mint => MINT,
            Self::Amber => AMBER,
            Self::Aqua => AQUA,
            Self::Orchid => ORCHID,
            Self::Teal => TEAL,
        }
    }
}

static QUESTION_NUMBER: AtomicUsize = AtomicUsize::new(0);

/// Returns clamped terminal width (`[20, 120]`, defaulting to `80`).
pub fn term_width() -> usize {
    crossterm::terminal::size()
        .ok()
        .map(|(w, _)| w as usize)
        .filter(|&w| w >= 20)
        .map(|w| w.min(120))
        .unwrap_or(80)
}

/// Enables console VT processing on stdout when connected to a Windows console.
pub fn enable_virtual_terminal() {
    let _ = crossterm::execute!(io::stdout(), crossterm::style::Print(""));
}

/// Resets the sequential question prompt counter at the top of the main menu loop.
pub fn reset_question_number() {
    QUESTION_NUMBER.store(0, Ordering::Relaxed);
}

/// Formats the centered startup banner and log-path note as lines.
pub fn format_banner_lines(log_path: Option<&Path>, width: usize) -> Vec<String> {
    let title = "Numera Hook Maker";
    let pad = width.saturating_sub(title.len()) / 2;
    let bar = "=".repeat(width);
    let note = match log_path {
        Some(p) => format!("Logging to: {}", p.display()),
        None => "Logging to: (logging is disabled)".to_owned(),
    };
    vec![
        format!("{}{}", " ".repeat(pad), title.with(TITLE).bold()),
        format!("{}", bar.with(TITLE_BAR)),
        format!("{}", note.with(NOTE_YELLOW)),
    ]
}

/// Prints the centered startup banner, full-width bar, and log location note.
pub fn show_banner(log_path: Option<&Path>) {
    enable_virtual_terminal();
    for line in format_banner_lines(log_path, term_width()) {
        println!("{line}");
    }
}

/// Prints a centered bold phase header and full-width rule in the phase color.
pub fn write_phase_header(title: &str, phase: PhaseColor, ch: char) {
    let width = term_width();
    let pad = width.saturating_sub(title.len()) / 2;
    let color = phase.color();
    let rule = ch.to_string().repeat(width);
    println!();
    println!("{}{}", " ".repeat(pad), title.with(color).bold());
    println!("{}", rule.with(color).bold());
}

/// Prints a bold sky-blue menu section title.
pub fn write_menu_title(title: &str) {
    println!("{}", title.with(LIGHT_BLUE).bold());
}

/// Prints a standard numbered menu option (`  N. Label (suffix)`).
pub fn write_menu_line(index: usize, label: &str, suffix: &str) {
    let num = format!("{index}.");
    if suffix.trim().is_empty() {
        println!("  {} {}", num.with(LIGHT_BLUE), label.bold());
    } else {
        println!(
            "  {} {} {}",
            num.with(LIGHT_BLUE),
            label.bold(),
            suffix.with(GRAY)
        );
    }
}

/// Formats one pipe-separated hook or action menu row with explicit hues.
pub fn format_tagged_menu_line(
    index: usize,
    label: &str,
    tag: &str,
    hue: TagHue,
    desc: &str,
    extra: &str,
) -> String {
    let sep = format!("{}", " | ".with(SEP_GRAY));
    let mut parts = vec![format!("{}", label.bold())];
    if !tag.trim().is_empty() {
        parts.push(format!("{}", tag.with(hue.color())));
    }
    if !desc.trim().is_empty() {
        parts.push(format!("{}", desc.with(HINT_YELLOW)));
    }
    if !extra.trim().is_empty() {
        parts.push(format!("{}", extra.with(GRAY)));
    }
    let num = format!("{index}.");
    format!("  {} {}", num.with(LIGHT_BLUE), parts.join(&sep))
}

/// Prints one pipe-separated tagged menu row (`[all]`, `[pre-task]`, `[manage]`, etc.).
pub fn write_tagged_menu_line(
    index: usize,
    label: &str,
    tag: &str,
    hue: TagHue,
    desc: &str,
    extra: &str,
) {
    println!(
        "{}",
        format_tagged_menu_line(index, label, tag, hue, desc, extra)
    );
}

/// Prints one built-in hook menu row colored by its execution phase tag.
pub fn write_hook_menu_line(index: usize, entry: &HookCatalogEntry, extra: &str) {
    let hue = match entry.when {
        HookTimingWhen::Pre => TagHue::Mint,
        HookTimingWhen::Post => TagHue::Amber,
        HookTimingWhen::Both => TagHue::Aqua,
    };
    write_tagged_menu_line(
        index,
        entry.label,
        entry.when.tag(),
        hue,
        entry.description,
        extra,
    );
}

/// Prints a gray-labeled summary field with white value.
pub fn write_field(label: &str, value: &str) {
    println!("  {} {}", format!("{label}:").with(GRAY), value.with(WHITE));
}

/// Prints a warm yellow advisory note line.
pub fn write_note_line(msg: &str) {
    println!("{}", msg.with(NOTE_YELLOW));
}

/// Prints a bright green confirmation line.
pub fn write_ok_line(msg: &str) {
    println!("{}", msg.with(GREEN));
}

/// Prints a bright red error line.
pub fn write_error_line(msg: &str) {
    println!("{}", msg.with(RED));
}

/// Formats a numbered question prompt (`\nN. Title (hint) [default] {back=0, quit=exit}: `).
pub fn format_question_prompt(
    title: &str,
    details: Option<&str>,
    default_val: Option<&str>,
    quit_only: bool,
) -> String {
    let n = QUESTION_NUMBER.fetch_add(1, Ordering::Relaxed) + 1;
    let mut out = format!("\n{}", format!("{n}. {title}").bold());
    if let Some(d) = details
        && !d.trim().is_empty()
    {
        out.push_str(&format!(" ({})", d.with(HINT_YELLOW)));
    }
    if let Some(def) = default_val
        && !def.trim().is_empty()
    {
        out.push_str(&format!(" {}", format!("[{def}]").with(GREEN)));
    }
    let suffix = if quit_only {
        format!(
            "{}{}{}",
            "{".with(WHITE),
            "quit=exit".with(EXIT_PROMPT),
            "}".with(WHITE)
        )
    } else {
        format!(
            "{}{}{}{}{}",
            "{".with(WHITE),
            "back=0".with(BACK_PROMPT),
            ", ".with(WHITE),
            "quit=exit".with(EXIT_PROMPT),
            "}".with(WHITE)
        )
    };
    out.push(' ');
    out.push_str(&suffix);
    out.push_str(": ");
    out
}

/// Reads one trimmed line from stdin, treating EOF or `"exit"` as `Err("WIZ:EXIT")`.
pub fn read_answer<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
) -> Result<String, &'static str> {
    write!(writer, "{prompt}").map_err(|_| "WIZ:IO")?;
    writer.flush().map_err(|_| "WIZ:IO")?;
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => Err("WIZ:EXIT"),
        Ok(_) => {
            let trimmed = line.trim().to_owned();
            if trimmed.eq_ignore_ascii_case("exit") {
                Err("WIZ:EXIT")
            } else {
                Ok(trimmed)
            }
        }
        Err(_) => Err("WIZ:IO"),
    }
}

/// Reads a yes/no confirmation answer with legacy numbered prompt styling.
pub fn read_yes_no<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
    default_yes: bool,
) -> Result<bool, &'static str> {
    read_yes_no_back(reader, writer, prompt, default_yes).map(|answer| answer.unwrap_or(false))
}

pub(super) fn read_yes_no_back<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
    default_yes: bool,
) -> Result<Option<bool>, &'static str> {
    let def = if default_yes { "Y" } else { "N" };
    loop {
        let full = format_question_prompt(prompt, Some("y/n"), Some(def), false);
        let raw = read_answer(reader, writer, &full)?;
        if raw.is_empty() {
            return Ok(Some(default_yes));
        }
        match raw.to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(Some(true)),
            "n" | "no" => return Ok(Some(false)),
            "0" => return Ok(None),
            _ => write_error_line("Enter y, n, or 0."),
        }
    }
}

/// Pauses on interactive TTY consoles only; redirected stdin returns immediately.
pub fn pause_if_interactive() {
    if !io::stdin().is_terminal() {
        return;
    }
    println!();
    print!("Press Enter to continue...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn banner_and_tags_use_exact_legacy_ansi_palette() {
        let lines = format_banner_lines(Some(Path::new("/tmp/audit.log")), 80);
        assert!(lines[0].contains("Numera Hook Maker"));
        assert!(lines[0].contains("38;2;255;50;115"));
        assert!(lines[1].contains("38;2;255;50;115"));
        assert!(lines[2].contains("38;5;227"));
        assert!(lines[2].contains("Logging to:"));

        let pre = format_tagged_menu_line(3, "HookA", "[pre-task]", TagHue::Mint, "desc", "");
        let post = format_tagged_menu_line(4, "HookB", "[post-task]", TagHue::Amber, "desc", "");
        let both = format_tagged_menu_line(5, "HookC", "[pre+post-task]", TagHue::Aqua, "d", "");
        let all = format_tagged_menu_line(1, "All", "[all]", TagHue::Orchid, "desc", "");
        let mgmt = format_tagged_menu_line(34, "Update", "[manage]", TagHue::Teal, "desc", "");

        assert!(pre.contains("38;5;121") && pre.contains("38;5;248"));
        assert!(post.contains("38;5;214") && post.contains("38;5;221"));
        assert!(both.contains("38;5;159"));
        assert!(all.contains("38;5;171"));
        assert!(mgmt.contains("38;5;37"));
    }

    #[test]
    fn read_answer_treats_exit_case_insensitively_as_wizard_exit() {
        let mut r = Cursor::new(b"ExIt\n".to_vec());
        let mut w = Vec::new();
        let prompt = format_question_prompt("Select an option", None, Some("1"), true);
        assert!(prompt.contains("quit=exit"));
        assert!(!prompt.contains("back=0"));
        assert_eq!(read_answer(&mut r, &mut w, &prompt), Err("WIZ:EXIT"));
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/presentation.rs"]
mod coverage_prompt_tests;
