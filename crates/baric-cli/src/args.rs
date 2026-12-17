use baric_core::{FeatureFlagSet, FlagManifestV1, FlagSource, parse_tz_offset_mins};
use baric_probe::detect_local_utc_offset_mins;
use std::fs;
use std::path::PathBuf;

pub fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Returns `true` when `BARIC_OFFLINE` enforces the unified mandatory offline constraint (`ADR-0004 §2.3`).
pub fn env_offline_forced() -> bool {
    matches!(
        std::env::var("BARIC_OFFLINE")
            .ok()
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

pub fn parse_billing_cycle(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "quarterly" => Ok("quarterly".to_string()),
        "semi_annual" | "semi-annual" | "semiannual" => Ok("semi_annual".to_string()),
        "annual" | "yearly" => Ok("annual".to_string()),
        "monthly" => Err(
            "monthly --billing-cycle is unsupported; Baric supports strictly non-monthly cycles: quarterly|semi_annual|annual"
                .to_string(),
        ),
        other => Err(format!(
            "unsupported --billing-cycle '{other}' (expected: quarterly|semi_annual|annual)"
        )),
    }
}

/// Resolves timezone offset minutes (`[-840, 840]`) across `baric analyze` and `baric publish` (`H07`).
/// Precedence: explicit `--tz-offset` / `--local-tz` CLI flags > `BARIC_TZ_OFFSET` env > `0` (`UTC+00:00`).
pub fn resolve_cli_tz_offset_mins(
    cli_tz_offset: Option<&str>,
    use_local_tz: bool,
    env_tz_offset: Option<&str>,
    now_ts: u64,
) -> Result<i32, String> {
    if cli_tz_offset.is_some() && use_local_tz {
        return Err("cannot combine --tz-offset with --local-tz".to_string());
    }
    if let Some(raw_tz) = cli_tz_offset {
        parse_tz_offset_mins(raw_tz)
    } else if use_local_tz {
        Ok(detect_local_utc_offset_mins(now_ts))
    } else if let Some(env_tz) = env_tz_offset {
        parse_tz_offset_mins(env_tz)
    } else {
        Ok(0)
    }
}

/// Pure, zero-I/O pre-check returning `true` when argv requests CLI help before any `--` separator (`F18`, `H08`).
/// Ensures `baric --help` / `baric <cmd> -h` never touches disk or fails on corrupt `flags.json` / `BARIC_FF`.
pub fn argv_requests_help(raw_args: &[String]) -> bool {
    let mut i = 0usize;
    let mut first_positional: Option<&str> = None;
    while i < raw_args.len() {
        let tok = raw_args[i].as_str();
        if tok == "--" {
            break;
        }
        if tok == "--help" || tok == "-h" {
            return true;
        }
        if tok == "--ff" || tok == "--ff-file" {
            i += 2;
            continue;
        }
        if tok.starts_with("--ff=") || tok.starts_with("--ff-file=") {
            i += 1;
            continue;
        }
        if first_positional.is_none() {
            first_positional = Some(tok);
            if tok == "help" {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub fn default_user_flags_manifest_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("baric").join("flags.json"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            PathBuf::from(home)
                .join(".config")
                .join("baric")
                .join("flags.json"),
        );
    }
    None
}

fn is_ff_init_invocation(remaining: &[String]) -> bool {
    matches!(remaining.first().map(String::as_str), Some("ff" | "flags"))
        && matches!(
            remaining.get(1).map(String::as_str),
            Some("init" | "init-manifest")
        )
}

/// Strips global `--offline`, `--ff <expr>`, `--ff=<expr>`, `--ff-file <path>`, and `--ff-file=<path>` before `--`
/// and resolves the 4-layer `FeatureFlagSet` + unified offline constraint (`--offline` || `BARIC_OFFLINE=1`).
pub fn extract_and_resolve_feature_flags(
    raw_args: Vec<String>,
) -> Result<(Vec<String>, FeatureFlagSet, Option<PathBuf>, bool), String> {
    let mut remaining = Vec::with_capacity(raw_args.len());
    let mut cli_exprs: Vec<String> = Vec::new();
    let mut explicit_ff_file: Option<PathBuf> = None;
    let mut cli_offline = false;

    let mut i = 0usize;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--" => {
                remaining.extend_from_slice(&raw_args[i..]);
                break;
            }
            "--offline" => {
                cli_offline = true;
            }
            "--ff" => {
                i += 1;
                let expr = raw_args.get(i).cloned().ok_or(
                    "missing feature-flag expression after --ff (e.g. --ff +net.youtube_innertube)",
                )?;
                cli_exprs.push(expr);
            }
            "--ff-file" => {
                i += 1;
                let p = raw_args.get(i).ok_or("missing file path after --ff-file")?;
                if p.trim().is_empty() {
                    return Err("missing file path after --ff-file".to_string());
                }
                explicit_ff_file = Some(PathBuf::from(p));
            }
            other if other.starts_with("--ff=") => {
                cli_exprs.push(other.trim_start_matches("--ff=").to_string());
            }
            other if other.starts_with("--ff-file=") => {
                let p = other.trim_start_matches("--ff-file=");
                if p.trim().is_empty() {
                    return Err("missing file path after --ff-file=".to_string());
                }
                explicit_ff_file = Some(PathBuf::from(p));
            }
            _ => remaining.push(raw_args[i].clone()),
        }
        i += 1;
    }

    let mut ff = FeatureFlagSet::defaults();
    let skip_default_manifest = is_ff_init_invocation(&remaining);
    let loaded_manifest_path = if let Some(path) = explicit_ff_file {
        let txt = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read --ff-file {:?}: {e}", path))?;
        let manifest: FlagManifestV1 = serde_json::from_str(&txt)
            .map_err(|e| format!("invalid baric.flags.v1 JSON in {:?}: {e}", path))?;
        ff.apply_manifest(&manifest)?;
        Some(path)
    } else if !skip_default_manifest
        && let Some(default_path) = default_user_flags_manifest_path()
        && default_path.is_file()
    {
        let txt = fs::read_to_string(&default_path)
            .map_err(|e| format!("failed to read {:?}: {e}", default_path))?;
        let manifest: FlagManifestV1 = serde_json::from_str(&txt)
            .map_err(|e| format!("invalid baric.flags.v1 JSON in {:?}: {e}", default_path))?;
        ff.apply_manifest(&manifest)?;
        Some(default_path)
    } else {
        None
    };

    if !skip_default_manifest
        && let Ok(env_expr) = std::env::var("BARIC_FF")
        && !env_expr.trim().is_empty()
    {
        ff.apply_expr(&env_expr, FlagSource::Env)?;
    }

    for expr in &cli_exprs {
        ff.apply_expr(expr, FlagSource::Cli)?;
    }

    Ok((
        remaining,
        ff,
        loaded_manifest_path,
        cli_offline || env_offline_forced(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_detector_respects_double_dash_and_skips_ff_values() {
        let v = |xs: &[&str]| -> Vec<String> { xs.iter().map(|s| s.to_string()).collect() };
        assert!(argv_requests_help(&v(&["--help"])));
        assert!(argv_requests_help(&v(&["help"])));
        assert!(argv_requests_help(&v(&["sweep", "-h"])));
        assert!(argv_requests_help(&v(&[
            "--ff-file=/missing.json",
            "--help"
        ])));
        assert!(!argv_requests_help(&v(&["check", "--", "--help"])));
    }

    #[test]
    fn tz_resolution_enforces_cli_over_env_and_rejects_conflicting_cli_flags() {
        assert!(resolve_cli_tz_offset_mins(Some("+08:00"), true, None, 1_765_000_000).is_err());
        assert_eq!(
            resolve_cli_tz_offset_mins(Some("+08:00"), false, Some("-05:00"), 1_765_000_000)
                .unwrap(),
            480
        );
        // `--local-tz` on CLI overrides `BARIC_TZ_OFFSET` in env without erroring
        assert!(resolve_cli_tz_offset_mins(None, true, Some("+08:00"), 1_765_000_000).is_ok());
        assert_eq!(
            resolve_cli_tz_offset_mins(None, false, Some("-05:00"), 1_765_000_000).unwrap(),
            -300
        );
        assert_eq!(
            resolve_cli_tz_offset_mins(None, false, None, 1_765_000_000).unwrap(),
            0
        );
    }
}
