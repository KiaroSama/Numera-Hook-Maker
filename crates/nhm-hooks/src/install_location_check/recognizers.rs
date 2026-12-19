//! Per-tool installer command recognizers (`Get-InstallFindings`).

use std::path::{Path, PathBuf};

use nhm_core::tokens::{program_name, tokenize_command};
use regex::Regex;

use super::families::{
    InstallFinding, InstallQuery, get_cim_command_line, get_install_env_path, get_install_home,
    get_install_option_value, get_install_positionals, get_installer_findings, get_pip_findings,
    get_uv_bin_directory, new_finding, test_install_flag, test_installer_file_name,
};

/// Recognizes install commands in a single command segment (`Get-InstallFindings`).
pub fn get_install_findings(
    tokens_in: &[String],
    all_tokens: &[String],
    project_root: &str,
    stale_env: &mut Vec<String>,
) -> Vec<InstallFinding> {
    if tokens_in.is_empty() {
        return Vec::new();
    }
    let mut tokens = tokens_in;
    let mut program = program_name(&tokens[0]);
    if program == "sudo" || program == "call" {
        if tokens.len() <= 1 {
            return Vec::new();
        }
        tokens = &tokens[1..];
        program = program_name(&tokens[0]);
    }
    let args1 = &tokens[1..];
    let sub = args1
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let rest = if args1.len() > 1 { &args1[1..] } else { &[] };
    let home1 = get_install_home(stale_env);
    let venv_re = Regex::new(r"(?i)[\\/]activate(\.ps1|\.bat)?$").ok();
    let venv_activated = venv_re
        .as_ref()
        .is_some_and(|re| all_tokens.iter().any(|t| re.is_match(t)));

    if program == "winget" && matches!(sub.as_str(), "install" | "add" | "upgrade") {
        if test_install_flag(rest, &["--all", "-r", "--recurse"]) {
            return Vec::new();
        }
        let val_opts = [
            "-q",
            "--query",
            "-m",
            "--manifest",
            "--id",
            "--name",
            "--moniker",
            "-v",
            "--version",
            "-s",
            "--source",
            "--scope",
            "-a",
            "--architecture",
            "--installer-type",
            "--locale",
            "-o",
            "--log",
            "--custom",
            "--override",
            "-l",
            "--location",
            "--header",
            "--authentication-mode",
            "--authentication-account",
            "-r",
            "--rename",
            "--dependency-source",
            "--proxy",
        ];
        let packages = match get_install_option_value(
            rest,
            &[
                "--id",
                "-q",
                "--query",
                "--name",
                "--moniker",
                "-m",
                "--manifest",
            ],
        ) {
            Some(n) => vec![n.to_owned()],
            None => get_install_positionals(rest, &val_opts),
        };
        let target = get_install_option_value(rest, &["-l", "--location"])
            .map(str::to_owned)
            .or_else(|| {
                let scope = get_install_option_value(rest, &["--scope"]).unwrap_or("");
                if scope.eq_ignore_ascii_case("user") {
                    let local = get_install_env_path(
                        &["LOCALAPPDATA"],
                        Some(&format!(r"{home1}\AppData\Local")),
                        stale_env,
                    )?;
                    Some(format!(r"{}\Programs", local.trim_end_matches('\\')))
                } else {
                    get_install_env_path(&["ProgramFiles"], Some(r"C:\Program Files"), stale_env)
                }
            });
        return packages
            .into_iter()
            .map(|p| new_finding("winget", &p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if (program == "choco" && sub == "install") || program == "cinst" {
        let choco_args = if program == "cinst" { args1 } else { rest };
        let val_opts = [
            "-s",
            "--source",
            "--version",
            "--params",
            "--package-parameters",
            "--ia",
            "--install-arguments",
            "--dir",
            "--directory",
            "--installdir",
            "--installationdirectory",
            "--install-directory",
            "--cache-location",
            "--timeout",
            "-u",
            "--user",
            "-p",
            "--password",
        ];
        let target = get_install_option_value(
            choco_args,
            &[
                "--install-directory",
                "--installdir",
                "--installationdirectory",
                "--dir",
                "--directory",
            ],
        )
        .map(str::to_owned)
        .or_else(|| {
            let pdata = get_install_env_path(&["ProgramData"], Some(r"C:\ProgramData"), stale_env)?;
            get_install_env_path(
                &["ChocolateyInstall"],
                Some(&format!(r"{}\chocolatey", pdata.trim_end_matches('\\'))),
                stale_env,
            )
        });
        return get_install_positionals(choco_args, &val_opts)
            .into_iter()
            .map(|p| new_finding("choco", &p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if program == "scoop" && sub == "install" {
        let target = if test_install_flag(rest, &["-g", "--global"]) {
            let pdata = get_install_env_path(&["ProgramData"], Some(r"C:\ProgramData"), stale_env)
                .unwrap_or_else(|| r"C:\ProgramData".to_owned());
            get_install_env_path(
                &["SCOOP_GLOBAL"],
                Some(&format!(r"{}\scoop", pdata.trim_end_matches('\\'))),
                stale_env,
            )
        } else {
            get_install_env_path(&["SCOOP"], Some(&format!(r"{home1}\scoop")), stale_env)
        };
        return get_install_positionals(rest, &["-a", "--arch"])
            .into_iter()
            .map(|p| new_finding("scoop", &p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if Regex::new(r"^pip[0-9.]*$")
        .ok()
        .is_some_and(|r| r.is_match(&program))
        && sub == "install"
    {
        return get_pip_findings(rest, "python", &[], project_root, venv_activated, stale_env);
    }

    if Regex::new(r"^(python[0-9.]*|py)$")
        .ok()
        .is_some_and(|r| r.is_match(&program))
    {
        if let Some(m_idx) = args1.iter().position(|a| a == "-m")
            && m_idx + 2 < args1.len()
            && args1[m_idx + 1] == "pip"
            && args1[m_idx + 2].eq_ignore_ascii_case("install")
        {
            return get_pip_findings(
                &args1[m_idx + 3..],
                &tokens[0],
                &args1[..m_idx],
                project_root,
                venv_activated,
                stale_env,
            );
        }
        return Vec::new();
    }

    if program == "npm"
        && matches!(sub.as_str(), "install" | "i" | "add" | "in")
        && test_install_flag(rest, &["-g", "--global", "--location=global"])
    {
        let prefix =
            get_install_env_path(&["npm_config_prefix", "NPM_CONFIG_PREFIX"], None, stale_env);
        let query = if prefix.is_none() {
            Some(InstallQuery {
                kind: "npm-prefix".to_owned(),
                program: "npm".to_owned(),
                arguments: Vec::new(),
            })
        } else {
            None
        };
        return get_install_positionals(rest, &["--prefix", "--registry", "--tag"])
            .into_iter()
            .map(|p| new_finding("npm", &p, prefix.clone(), query.clone(), Vec::new(), None))
            .collect();
    }

    if program == "pnpm"
        && matches!(sub.as_str(), "add" | "install" | "i")
        && test_install_flag(rest, &["-g", "--global"])
    {
        let local = get_install_env_path(
            &["LOCALAPPDATA"],
            Some(&format!(r"{home1}\AppData\Local")),
            stale_env,
        )
        .unwrap_or_else(|| format!(r"{home1}\AppData\Local"));
        let target = get_install_env_path(
            &["PNPM_HOME"],
            Some(&format!(r"{}\pnpm", local.trim_end_matches('\\'))),
            stale_env,
        );
        return get_install_positionals(rest, &[])
            .into_iter()
            .map(|p| new_finding("pnpm", &p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if program == "yarn"
        && sub == "global"
        && rest.first().is_some_and(|r| r.eq_ignore_ascii_case("add"))
    {
        let local = get_install_env_path(
            &["LOCALAPPDATA"],
            Some(&format!(r"{home1}\AppData\Local")),
            stale_env,
        )
        .unwrap_or_else(|| format!(r"{home1}\AppData\Local"));
        let target = Some(format!(r"{}\Yarn", local.trim_end_matches('\\')));
        return get_install_positionals(&rest[1..], &[])
            .into_iter()
            .map(|p| new_finding("yarn", &p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if program == "pipx" && sub == "install" {
        let target =
            get_install_env_path(&["PIPX_HOME"], Some(&format!(r"{home1}\pipx")), stale_env);
        return get_install_positionals(
            rest,
            &[
                "--python",
                "--pip-args",
                "--suffix",
                "--index-url",
                "--spec",
            ],
        )
        .into_iter()
        .map(|p| new_finding("pipx", &p, target.clone(), None, Vec::new(), None))
        .collect();
    }

    if program == "uv"
        && sub == "tool"
        && rest
            .first()
            .is_some_and(|r| r.eq_ignore_ascii_case("install"))
    {
        let appdata = get_install_env_path(
            &["APPDATA"],
            Some(&format!(r"{home1}\AppData\Roaming")),
            stale_env,
        )
        .unwrap_or_else(|| format!(r"{home1}\AppData\Roaming"));
        let target = get_install_env_path(
            &["UV_TOOL_DIR"],
            Some(&format!(
                r"{}\uv\data\tools",
                appdata.trim_end_matches('\\')
            )),
            stale_env,
        );
        let bin = get_uv_bin_directory("UV_TOOL_BIN_DIR", &home1, stale_env);
        return get_install_positionals(
            &rest[1..],
            &[
                "--python",
                "-p",
                "--with",
                "--from",
                "--index-url",
                "--extra-index-url",
            ],
        )
        .into_iter()
        .map(|p| new_finding("uv", &p, target.clone(), None, vec![bin.clone()], None))
        .collect();
    }

    if program == "uv"
        && sub == "python"
        && rest
            .first()
            .is_some_and(|r| r.eq_ignore_ascii_case("install"))
    {
        let uv_rest = &rest[1..];
        let mut target =
            get_install_option_value(uv_rest, &["--install-dir", "-i"]).map(str::to_owned);
        if target.is_none() {
            let appdata = get_install_env_path(
                &["APPDATA"],
                Some(&format!(r"{home1}\AppData\Roaming")),
                stale_env,
            )
            .unwrap_or_else(|| format!(r"{home1}\AppData\Roaming"));
            target = get_install_env_path(
                &["UV_PYTHON_INSTALL_DIR"],
                Some(&format!(
                    r"{}\uv\data\python",
                    appdata.trim_end_matches('\\')
                )),
                stale_env,
            );
        }
        let mut versions = get_install_positionals(
            uv_rest,
            &["--install-dir", "-i", "--mirror", "--pypy-mirror"],
        );
        if versions.is_empty() {
            versions.push("python".to_owned());
        }
        let bin = get_uv_bin_directory("UV_PYTHON_BIN_DIR", &home1, stale_env);
        return versions
            .into_iter()
            .map(|v| {
                let pkg = if v == "python" {
                    v
                } else {
                    format!("python {v}")
                };
                new_finding("uv", &pkg, target.clone(), None, vec![bin.clone()], None)
            })
            .collect();
    }

    if program == "cargo" && sub == "install" {
        let target = get_install_option_value(rest, &["--root"])
            .map(str::to_owned)
            .or_else(|| {
                get_install_env_path(
                    &["CARGO_HOME"],
                    Some(&format!(r"{home1}\.cargo")),
                    stale_env,
                )
            });
        let val_opts = [
            "--root",
            "--version",
            "--git",
            "--branch",
            "--tag",
            "--rev",
            "--path",
            "--features",
            "-F",
            "--target",
            "--profile",
            "-j",
            "--jobs",
            "--registry",
            "--index",
        ];
        return get_install_positionals(rest, &val_opts)
            .into_iter()
            .map(|p| new_finding("cargo", &p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if program == "go" && sub == "install" {
        let gobin = get_install_env_path(&["GOBIN"], None, stale_env).or_else(|| {
            let gopath =
                get_install_env_path(&["GOPATH"], Some(&format!(r"{home1}\go")), stale_env)?;
            Some(
                Path::new(&gopath)
                    .join("bin")
                    .to_string_lossy()
                    .into_owned(),
            )
        });
        return get_install_positionals(rest, &[])
            .into_iter()
            .map(|p| new_finding("go", &p, gobin.clone(), None, Vec::new(), None))
            .collect();
    }

    if program == "dotnet"
        && sub == "tool"
        && rest
            .first()
            .is_some_and(|r| r.eq_ignore_ascii_case("install"))
    {
        let tool_rest = &rest[1..];
        let mut target = get_install_option_value(tool_rest, &["--tool-path"]).map(str::to_owned);
        if target.is_none() {
            if !test_install_flag(tool_rest, &["-g", "--global"]) {
                return Vec::new();
            }
            target = Some(format!(r"{home1}\.dotnet\tools"));
        }
        let val_opts = [
            "--tool-path",
            "--version",
            "--add-source",
            "--configfile",
            "--framework",
            "-a",
            "--arch",
            "-v",
            "--verbosity",
        ];
        return get_install_positionals(tool_rest, &val_opts)
            .into_iter()
            .map(|p| new_finding("dotnet", &p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if matches!(
        program.as_str(),
        "install-module" | "install-psresource" | "install-package"
    ) {
        let val_opts = [
            "-Scope",
            "-RequiredVersion",
            "-MinimumVersion",
            "-MaximumVersion",
            "-Version",
            "-Repository",
            "-Source",
            "-ProviderName",
        ];
        let name = get_install_option_value(args1, &["-Name"])
            .map(str::to_owned)
            .or_else(|| get_install_positionals(args1, &val_opts).into_iter().next())
            .unwrap_or_default();
        if name.trim().is_empty() {
            return Vec::new();
        }
        let scope = get_install_option_value(args1, &["-Scope"]).unwrap_or("");
        let target = if scope.eq_ignore_ascii_case("AllUsers") {
            let pf = get_install_env_path(&["ProgramFiles"], Some(r"C:\Program Files"), stale_env)
                .unwrap_or_else(|| r"C:\Program Files".to_owned());
            Some(format!(r"{}\PowerShell\Modules", pf.trim_end_matches('\\')))
        } else {
            let docs =
                dirs::document_dir().unwrap_or_else(|| PathBuf::from(&home1).join("Documents"));
            Some(
                docs.join(r"PowerShell\Modules")
                    .to_string_lossy()
                    .into_owned(),
            )
        };
        return name
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| new_finding("PowerShell", p, target.clone(), None, Vec::new(), None))
            .collect();
    }

    if program == "msiexec" {
        let Some(pkg) = get_install_option_value(args1, &["/i", "/package", "-i", "/I"]) else {
            return Vec::new();
        };
        return get_installer_findings(pkg, args1, stale_env);
    }

    if matches!(program.as_str(), "start-process" | "start" | "saps") {
        let val_opts = [
            "-ArgumentList",
            "-Args",
            "-WorkingDirectory",
            "-Verb",
            "-WindowStyle",
        ];
        let file = get_install_option_value(args1, &["-FilePath"])
            .map(str::to_owned)
            .or_else(|| get_install_positionals(args1, &val_opts).into_iter().next())
            .unwrap_or_default();
        if file.trim().is_empty() || !test_installer_file_name(&file) {
            return Vec::new();
        }
        let raw_args = get_install_option_value(args1, &["-ArgumentList", "-Args"]).unwrap_or("");
        let inst_args: Vec<String> = raw_args
            .split([' ', ','])
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        return get_installer_findings(&file, &inst_args, stale_env);
    }

    if program == "explorer" {
        let Some(file) = args1.iter().find(|a| !a.starts_with('/')) else {
            return Vec::new();
        };
        if !test_installer_file_name(file) {
            return Vec::new();
        }
        return get_installer_findings(file, &[], stale_env);
    }

    if program == "invoke-cimmethod" {
        let Some(cmd_line) = get_cim_command_line(args1) else {
            return Vec::new();
        };
        if cmd_line.trim().is_empty() {
            return Vec::new();
        }
        let inner = tokenize_command(&cmd_line);
        return get_install_findings(&inner, all_tokens, project_root, stale_env);
    }

    if test_installer_file_name(&tokens[0]) {
        return get_installer_findings(&tokens[0], args1, stale_env);
    }

    if (program == "hf" || program == "huggingface-cli") && sub == "download" {
        if get_install_option_value(rest, &["--local-dir"]).is_some() {
            return Vec::new();
        }
        let target = get_install_option_value(rest, &["--cache-dir"])
            .map(str::to_owned)
            .or_else(|| get_install_env_path(&["HF_HUB_CACHE"], None, stale_env))
            .or_else(|| {
                let hf_home = get_install_env_path(
                    &["HF_HOME"],
                    Some(&format!(r"{home1}\.cache\huggingface")),
                    stale_env,
                )?;
                Some(format!(r"{}\hub", hf_home.trim_end_matches('\\')))
            });
        let val_opts = [
            "--cache-dir",
            "--revision",
            "--repo-type",
            "--include",
            "--exclude",
            "--token",
            "--max-workers",
        ];
        let Some(repo) = get_install_positionals(rest, &val_opts).into_iter().next() else {
            return Vec::new();
        };
        return vec![new_finding(
            "huggingface",
            &repo,
            target,
            None,
            Vec::new(),
            None,
        )];
    }

    if program == "ollama" && sub == "pull" && !rest.is_empty() {
        let target = get_install_env_path(
            &["OLLAMA_MODELS"],
            Some(&format!(r"{home1}\.ollama\models")),
            stale_env,
        );
        return vec![new_finding(
            "ollama",
            &rest[0],
            target,
            None,
            Vec::new(),
            None,
        )];
    }

    Vec::new()
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/install_recognition.rs"]
mod coverage_recognizers;
