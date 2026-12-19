use super::*;
use serde_json::json;

#[test]
fn parses_full_server_and_env_sections_with_comments_and_quotes() {
    let toml = r#"
# leading comment
[mcp_servers.other]
command = "ignored-bin"

[mcp_servers.codebase-memory-mcp] # trailing comment
command = "C:\\tools\\cbm.exe" # inline comment
args = [
  "--mode", # inline array comment
  'hash#kept',
  "serve",
]
enabled = true # active
extra = 123

[mcp_servers.codebase-memory-mcp.env]
CBM_CACHE_DIR = 'D:\cache'
"TMP" = "C:\\tmp\\cbm"
UNALLOWED = "skip-me"
"#;

    let parsed = convert_from_cbm_toml_server(toml.to_owned()).expect("valid CBM TOML");
    assert_eq!(
        parsed,
        json!({
            "command": r"C:\tools\cbm.exe",
            "args": ["--mode", "hash#kept", "serve"],
            "env": {
                "CBM_CACHE_DIR": r"D:\cache",
                "TMP": r"C:\tmp\cbm",
            },
            "enabled": true,
        })
    );
}

#[test]
fn parses_quoted_headers_inline_env_empty_args_and_crlf() {
    let toml = "[mcp_servers.\"codebase-memory-mcp\"]\r\n\
command = 'codebase-memory-mcp'\r\n\
args = []\r\n\
env = { CBM_RUNTIME_DIR = 'rt', \"TEMP\" = \"t\", IGNORED = 'x' } # comment\r\n\
enabled = false\r\n";

    let parsed = convert_from_cbm_toml_server(toml.to_owned()).expect("valid quoted header TOML");
    assert_eq!(
        parsed,
        json!({
            "command": "codebase-memory-mcp",
            "args": [],
            "env": {
                "CBM_RUNTIME_DIR": "rt",
                "TEMP": "t",
            },
            "enabled": false,
        })
    );

    let single_quoted = "[mcp_servers.'codebase-memory-mcp']\nenv = {}\n";
    let empty_env = convert_from_cbm_toml_server(single_quoted.to_owned()).expect("empty env");
    assert_eq!(
        empty_env,
        json!({
            "command": "",
            "args": [],
            "env": {},
        })
    );
}

#[test]
fn returns_null_when_cbm_section_is_absent_and_leaves_other_sections_ignored() {
    let toml = "top = 1\n[mcp_servers.something_else]\ncommand = \"other\"\n";
    let parsed = convert_from_cbm_toml_server(toml.to_owned()).expect("absent section ok");
    assert_eq!(parsed, Value::Null);
}

#[test]
fn rejects_malformed_toml_constructs_with_clear_errors() {
    let cases = [
        (
            "[mcp_servers.codebase-memory-mcp]\nnot-an-assignment\n",
            "Malformed CMM TOML assignment.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\ncommand = \"a\"\ncommand = \"b\"\n",
            "Duplicate CMM TOML key.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\ncommand = bare\n",
            "Unsupported CMM TOML string.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\ncommand = \"bad\\q\"\n",
            "Unsupported CMM TOML string.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nenv = \"not-inline-table\"\n",
            "Unsupported CMM inline environment.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nenv = { CBM_CACHE_DIR = 123 }\n",
            "Malformed CMM inline environment.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nenv = { CBM_CACHE_DIR = 'a', CBM_CACHE_DIR = 'b' }\n",
            "Duplicate CMM environment key.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nenv = { CBM_CACHE_DIR = 'a', }\n",
            "Trailing CMM environment comma.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nargs = \"not-an-array\"\n",
            "CMM args must be a string array.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nargs = [\n\"one\",\n",
            "Unclosed CMM argument array.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nargs = [\"one\" \"two\"]\n",
            "Malformed CMM argument array.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nargs = [123]\n",
            "Malformed CMM argument array.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nargs = [,]\n",
            "Malformed CMM argument array.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp]\nenabled = maybe\n",
            "CMM enabled must be true or false.",
        ),
        (
            "[mcp_servers.codebase-memory-mcp.env]\nCBM_CACHE_DIR = 'a'\nCBM_CACHE_DIR = 'b'\n",
            "Duplicate CMM TOML key.",
        ),
    ];

    for (input, expected) in cases {
        let err = match convert_from_cbm_toml_server(input.to_owned()) {
            Ok(val) => panic!("expected error for:\n{input}\ngot: {val}"),
            Err(e) => e,
        };
        assert_eq!(err, expected, "input:\n{input}");
    }
}

#[test]
fn string_and_comment_helpers_preserve_literals_and_strip_comments() {
    assert_eq!(
        read_cbm_toml_string("'a#b' # comment").expect("single"),
        "a#b"
    );
    assert_eq!(
        read_cbm_toml_string(r#""line\nend" # trailing"#).expect("double"),
        "line\nend"
    );
    assert!(read_cbm_toml_string("123").is_err());

    assert_eq!(
        strip_toml_comments_preserving_strings(r#"["a#b", 'c#d'] # strip me"#),
        r#"["a#b", 'c#d'] "#
    );
}
