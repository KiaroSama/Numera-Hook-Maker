//! Installer recognition, target selection, and policy warnings (`hooks/Install-Location-Check/_installfamilies.ps1`).

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use nhm_core::paths::is_path_inside;
use regex::{Regex, RegexBuilder};

const INSTALL_LOCATION_VARIABLES: &[&str] = &[
    "UV_TOOL_DIR",
    "UV_TOOL_BIN_DIR",
    "UV_PYTHON_INSTALL_DIR",
    "UV_PYTHON_BIN_DIR",
    "XDG_BIN_HOME",
    "XDG_DATA_HOME",
    "HF_HOME",
    "HF_HUB_CACHE",
    "OLLAMA_MODELS",
    "PYTHONUSERBASE",
    "PIP_TARGET",
    "PIP_PREFIX",
    "npm_config_prefix",
    "NPM_CONFIG_PREFIX",
    "PNPM_HOME",
    "PIPX_HOME",
    "CARGO_HOME",
    "GOBIN",
    "GOPATH",
    "SCOOP",
    "SCOOP_GLOBAL",
];

static RE_CUDA_INSTALLER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(r"^cuda_(\d+\.\d+)[0-9.]*_(?:[0-9.]+_)?windows[a-z0-9_]*\.exe$")
        .case_insensitive(true)
        .build()
        .ok()
});
static RE_PYTHON_INSTALLER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(r"^python-(\d+)\.(\d+)[0-9a-z.]*(-amd64|-arm64)?\.exe$")
        .case_insensitive(true)
        .build()
        .ok()
});

#[derive(Debug, Clone)]
pub struct InstallQuery {
    pub kind: String,
    pub program: String,
    pub arguments: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct InstallFinding {
    pub family: String,
    pub package: String,
    pub target: Option<String>,
    pub query: Option<InstallQuery>,
    pub extra_targets: Vec<String>,
    pub advice: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PolicyWarning {
    pub key: String,
    pub message: String,
}

pub(super) fn new_finding(
    family: &str,
    package: &str,
    target: Option<String>,
    query: Option<InstallQuery>,
    extra_targets: Vec<String>,
    advice: Option<String>,
) -> InstallFinding {
    InstallFinding {
        family: family.to_owned(),
        package: package.to_owned(),
        target,
        query,
        extra_targets,
        advice,
    }
}

pub(super) fn get_install_env_path(
    names: &[&str],
    fallback: Option<&str>,
    stale_env: &mut Vec<String>,
) -> Option<String> {
    for &name in names {
        if let Ok(val) = std::env::var(name)
            && !val.trim().is_empty()
        {
            let first = val.split(';').next().unwrap_or("").trim().to_owned();
            return Some(first);
        }
        let _ = (INSTALL_LOCATION_VARIABLES, &stale_env);
    }
    fallback.map(str::to_owned)
}

pub fn get_install_home(stale_env: &mut Vec<String>) -> String {
    get_install_env_path(
        &["USERPROFILE", "HOME"],
        Some(r"C:\Users\Default"),
        stale_env,
    )
    .unwrap_or_else(|| r"C:\Users\Default".to_owned())
}

pub fn get_uv_bin_directory(
    override_var: &str,
    user_home: &str,
    stale_env: &mut Vec<String>,
) -> String {
    if let Some(bin) = get_install_env_path(&[override_var, "XDG_BIN_HOME"], None, stale_env) {
        return bin;
    }
    if let Some(data) = get_install_env_path(&["XDG_DATA_HOME"], None, stale_env) {
        let trimmed = data.trim_end_matches(['\\', '/']);
        if let Some(parent) = Path::new(trimmed).parent() {
            return parent.join("bin").to_string_lossy().into_owned();
        }
        return "bin".to_owned();
    }
    Path::new(user_home)
        .join(r".local\bin")
        .to_string_lossy()
        .into_owned()
}

pub fn get_install_option_value<'a>(tokens: &'a [String], names: &[&str]) -> Option<&'a str> {
    for (idx, token) in tokens.iter().enumerate() {
        for &name in names {
            if token.eq_ignore_ascii_case(name) && idx + 1 < tokens.len() {
                return Some(tokens[idx + 1].as_str());
            }
            if token.len() > name.len() + 1
                && token.as_bytes().get(name.len()) == Some(&b'=')
                && token[..name.len()].eq_ignore_ascii_case(name)
            {
                return Some(&token[name.len() + 1..]);
            }
        }
    }
    None
}

pub fn test_install_flag(tokens: &[String], names: &[&str]) -> bool {
    tokens
        .iter()
        .any(|t| names.iter().any(|n| t.eq_ignore_ascii_case(n)))
}

pub fn get_install_positionals(tokens: &[String], value_options: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok.starts_with('-') {
            if !tok.contains('=') && value_options.iter().any(|o| o.eq_ignore_ascii_case(tok)) {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        out.push(tok.clone());
        idx += 1;
    }
    out
}

pub fn get_installer_property_path(tokens: &[String]) -> Option<String> {
    let joined = format!(" {}", tokens.join(" "));
    for pat in [
        r#"(?i)\s(?:INSTALLDIR|TARGETDIR|INSTALLLOCATION|APPDIR)=(?:"([^"]+)"|(\S+))"#,
        r#"(?i)\s/DIR=(?:"([^"]+)"|(\S+))"#,
    ] {
        if let Ok(re) = Regex::new(pat)
            && let Some(caps) = re.captures(&joined)
        {
            return caps
                .get(1)
                .or_else(|| caps.get(2))
                .map(|m| m.as_str().to_owned());
        }
    }
    if let Ok(nsis_re) = Regex::new(r"(?i)\s/D=(.+)$")
        && let Some(caps) = nsis_re.captures(&joined)
    {
        return Some(caps[1].trim().to_owned());
    }
    None
}

pub fn get_cim_command_line(tokens: &[String]) -> Option<String> {
    let key_re = Regex::new(r"(?i)^(@\{)?CommandLine$").ok()?;
    let eq_re = Regex::new(r"(?i)^(@\{)?CommandLine=$").ok()?;
    for (idx, tok) in tokens.iter().enumerate() {
        if key_re.is_match(tok) && idx + 2 < tokens.len() && tokens[idx + 1] == "=" {
            return Some(tokens[idx + 2].clone());
        }
        if eq_re.is_match(tok) && idx + 1 < tokens.len() {
            return Some(tokens[idx + 1].clone());
        }
    }
    let joined = format!(" {}", tokens.join(" "));
    let fallback = Regex::new(r#"(?i)CommandLine\s*=\s*(?:'([^']*)'|"([^"]*)")"#).ok()?;
    let caps = fallback.captures(&joined)?;
    caps.get(1)
        .or_else(|| caps.get(2))
        .map(|m| m.as_str().to_owned())
}

pub(super) fn test_installer_file_name(name: &str) -> bool {
    let norm = name.replace('/', "\\");
    let leaf = norm
        .rsplit('\\')
        .next()
        .unwrap_or(&norm)
        .to_ascii_lowercase();
    if leaf.ends_with(".msi") {
        return true;
    }
    if !leaf.ends_with(".exe") || leaf.contains("uninst") {
        return false;
    }
    if RE_CUDA_INSTALLER
        .as_ref()
        .is_some_and(|r| r.is_match(&leaf))
        || RE_PYTHON_INSTALLER
            .as_ref()
            .is_some_and(|r| r.is_match(&leaf))
    {
        return true;
    }
    leaf.contains("setup") || leaf.contains("install")
}

pub(super) fn get_installer_findings(
    file: &str,
    arguments: &[String],
    stale_env: &mut Vec<String>,
) -> Vec<InstallFinding> {
    let norm = file.replace('/', "\\");
    let leaf = norm.rsplit('\\').next().unwrap_or(&norm);
    let program_files =
        get_install_env_path(&["ProgramFiles"], Some(r"C:\Program Files"), stale_env)
            .unwrap_or_else(|| r"C:\Program Files".to_owned());
    let mut target = get_installer_property_path(arguments);
    let mut advice = None;

    if let Some(caps) = RE_CUDA_INSTALLER.as_ref().and_then(|r| r.captures(leaf)) {
        target = Some(format!(
            r"{}\NVIDIA GPU Computing Toolkit\CUDA\v{}",
            program_files.trim_end_matches('\\'),
            &caps[1]
        ));
        if test_install_flag(arguments, &["-s", "/s"]) {
            advice = Some(
                "CUDA -s forces system drive. Use explorer.exe \"<installer>\" -> Custom; untick Driver/NVIDIA App. cu128->12.x; cu130/cu132->13.x. global-environment-rules.md Install Locations.".to_owned(),
            );
        }
    } else if target.is_none()
        && let Some(caps) = RE_PYTHON_INSTALLER.as_ref().and_then(|r| r.captures(leaf))
    {
        let xy = format!("{}{}", &caps[1], &caps[2]);
        let joined = format!(" {}", arguments.join(" "));
        let all_users = Regex::new(r"(?i)\sInstallAllUsers=1(\s|$)")
            .ok()
            .is_some_and(|r| r.is_match(&joined));
        if all_users {
            target = Some(format!(
                r"{}\Python{xy}",
                program_files.trim_end_matches('\\')
            ));
        } else {
            let suffix = match caps.get(3).map(|m| m.as_str()) {
                Some(s) if s.eq_ignore_ascii_case("-arm64") => "-arm64",
                Some(_) => "",
                None => "-32",
            };
            let home = get_install_home(stale_env);
            let local_app = get_install_env_path(
                &["LOCALAPPDATA"],
                Some(&format!(r"{home}\AppData\Local")),
                stale_env,
            )
            .unwrap_or_else(|| format!(r"{home}\AppData\Local"));
            target = Some(format!(
                r"{}\Programs\Python\Python{xy}{suffix}",
                local_app.trim_end_matches('\\')
            ));
        }
    }
    if target.is_none() {
        target = Some(program_files);
    }
    vec![new_finding(
        "installer",
        leaf,
        target,
        None,
        Vec::new(),
        advice,
    )]
}

pub(super) fn get_pip_findings(
    rest: &[String],
    interpreter: &str,
    interpreter_args: &[String],
    project_root: &str,
    venv_activated: bool,
    stale_env: &mut Vec<String>,
) -> Vec<InstallFinding> {
    if venv_activated {
        return Vec::new();
    }
    let value_opts = [
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--prefix",
        "--root",
        "--upgrade-strategy",
        "--python-version",
        "--platform",
        "--implementation",
        "--abi",
        "--src",
        "--cache-dir",
        "--log",
        "--proxy",
        "--retries",
        "--timeout",
        "--exists-action",
        "--trusted-host",
        "--cert",
        "--client-cert",
        "--config-settings",
        "-C",
        "--progress-bar",
        "--report",
    ];
    let mut packages = get_install_positionals(rest, &value_opts);
    for opt in ["-r", "--requirement", "-e", "--editable"] {
        if let Some(val) = get_install_option_value(rest, &[opt]) {
            packages.push(val.to_owned());
        }
    }
    if packages.is_empty() {
        return Vec::new();
    }

    let mut explicit = get_install_option_value(rest, &["-t", "--target", "--prefix", "--root"])
        .map(str::to_owned);
    if explicit.is_none() {
        explicit = get_install_env_path(&["PIP_TARGET", "PIP_PREFIX"], None, stale_env);
    }
    let mut query = None;
    if explicit.is_none() {
        if interpreter.contains(['\\', '/']) {
            let candidate = if Path::new(interpreter).is_absolute() {
                PathBuf::from(interpreter)
            } else {
                Path::new(project_root).join(interpreter)
            };
            let cand_str = candidate.to_string_lossy();
            if is_path_inside(&cand_str, project_root) {
                return Vec::new();
            }
            let exe_dir = candidate.parent().unwrap_or_else(|| Path::new(""));
            let target = if exe_dir
                .file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Scripts"))
            {
                exe_dir.parent().unwrap_or(exe_dir)
            } else {
                exe_dir
            }
            .to_string_lossy()
            .into_owned();
            let final_target = if test_install_flag(rest, &["--user"]) {
                let appdata =
                    get_install_env_path(&["APPDATA"], Some(""), stale_env).unwrap_or_default();
                get_install_env_path(
                    &["PYTHONUSERBASE"],
                    Some(&format!(r"{appdata}\Python")),
                    stale_env,
                )
            } else {
                Some(target)
            };
            return packages
                .into_iter()
                .map(|p| new_finding("pip", &p, final_target.clone(), None, Vec::new(), None))
                .collect();
        }
        if let Ok(venv) = std::env::var("VIRTUAL_ENV")
            && !venv.trim().is_empty()
            && is_path_inside(&venv, project_root)
        {
            return Vec::new();
        }
        let kind = if test_install_flag(rest, &["--user"]) {
            let _ = get_install_env_path(&["PYTHONUSERBASE"], None, stale_env);
            "python-user"
        } else {
            "python-prefix"
        };
        query = Some(InstallQuery {
            kind: kind.to_owned(),
            program: interpreter.to_owned(),
            arguments: interpreter_args.to_vec(),
        });
    }

    packages
        .into_iter()
        .map(|p| new_finding("pip", &p, explicit.clone(), query.clone(), Vec::new(), None))
        .collect()
}
