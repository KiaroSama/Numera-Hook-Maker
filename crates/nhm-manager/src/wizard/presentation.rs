//! Terminal presentation, crossterm styling, and EOF-safe interactive prompts.

use crossterm::style::{Color, Stylize};
use std::io::{self, BufRead, IsTerminal, Write};

pub fn term_width() -> usize {
    crossterm::terminal::size()
        .map(|(w, _)| (w as usize).clamp(40, 120))
        .unwrap_or(80)
}

pub fn show_banner() {
    let rule = "=".repeat(term_width().min(72));
    println!();
    println!("{}", rule.clone().with(Color::DarkCyan));
    println!(
        "  {}  {}",
        "Numera Hook Maker".with(Color::Cyan).bold(),
        format!("v{}", env!("CARGO_PKG_VERSION")).with(Color::DarkGrey)
    );
    println!("{}", rule.with(Color::DarkCyan));
}

pub fn write_phase_header(title: &str, ch: char) {
    let width = term_width().min(72);
    let pad = width.saturating_sub(title.len() + 5).max(4);
    println!();
    println!(
        "{} {} {}",
        ch.to_string().repeat(3).with(Color::DarkCyan),
        title.with(Color::White).bold(),
        ch.to_string().repeat(pad).with(Color::DarkCyan)
    );
}

pub fn write_menu_title(title: &str) {
    println!();
    println!("  {}", title.with(Color::Yellow).bold());
}

pub fn write_menu_line(index: usize, label: &str, detail: &str) {
    let num = format!("{index}.");
    if detail.trim().is_empty() {
        println!("    {} {}", num.with(Color::Cyan), label);
    } else {
        println!(
            "    {} {} {}",
            num.with(Color::Cyan),
            label,
            detail.with(Color::DarkGrey)
        );
    }
}

pub fn write_field(label: &str, value: &str) {
    println!("    {}: {}", label.with(Color::DarkGrey), value);
}

pub fn write_note_line(msg: &str) {
    println!("  {}", msg.with(Color::DarkGrey));
}

pub fn write_ok_line(msg: &str) {
    println!("  {}", msg.with(Color::Green));
}

pub fn write_error_line(msg: &str) {
    println!("  {}", msg.with(Color::Red));
}

/// Reads one trimmed line from stdin, handling EOF cleanly via `Err("WIZ:EXIT")`.
pub fn read_answer<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
) -> Result<String, &'static str> {
    let _ = write!(writer, "\n  {} ", prompt.with(Color::Cyan));
    let _ = writer.flush();
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => Err("WIZ:EXIT"),
        Ok(_) => Ok(line.trim().to_owned()),
        Err(_) => Err("WIZ:EXIT"),
    }
}

pub fn read_yes_no<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
    default_yes: bool,
) -> Result<bool, &'static str> {
    let suffix = if default_yes { "[Y/n]" } else { "[y/N]" };
    let full = format!("{prompt} {suffix} (0=back)");
    loop {
        let raw = read_answer(reader, writer, &full)?;
        if raw.is_empty() {
            return Ok(default_yes);
        }
        match raw.to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "n" | "no" | "0" => return Ok(false),
            _ => write_error_line("Enter y or n (or 0 to cancel)."),
        }
    }
}

/// Pauses on interactive TTY consoles only; redirected stdin returns immediately.
pub fn pause_if_interactive() {
    if !io::stdin().is_terminal() {
        return;
    }
    println!();
    print!("  Press Enter to continue...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}
