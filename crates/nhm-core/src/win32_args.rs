/// Encodes an argument slice into a Win32 command line compatible with `CommandLineToArgvW`.
pub fn encode_win32_args(argument_list: &[String]) -> String {
    let mut out = String::new();
    for argument in argument_list {
        if !out.is_empty() {
            out.push(' ');
        }
        // Empty arguments must still be quoted or they disappear from the command line.
        if !argument.is_empty()
            && !argument.contains(' ')
            && !argument.contains('\t')
            && !argument.contains('"')
        {
            out.push_str(argument);
            continue;
        }

        out.push('"');
        let mut pending_slashes: usize = 0;
        for ch in argument.chars() {
            if ch == '\\' {
                pending_slashes += 1;
                continue;
            }
            if ch == '"' {
                for _ in 0..(pending_slashes * 2 + 1) {
                    out.push('\\');
                }
                pending_slashes = 0;
            } else if pending_slashes > 0 {
                for _ in 0..pending_slashes {
                    out.push('\\');
                }
                pending_slashes = 0;
            }
            out.push(ch);
        }
        // Trailing backslashes meet the closing quote and therefore double.
        for _ in 0..(pending_slashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

/// Port of `ConvertTo-Win32ArgumentString` (`hooks/_processlib.ps1:44`).
pub fn convert_to_win32_argument_string(
    argument_list: Vec<String>,
) -> Result<serde_json::Value, String> {
    Ok(serde_json::Value::String(encode_win32_args(&argument_list)))
}
