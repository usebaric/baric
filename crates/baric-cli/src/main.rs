mod args;
mod mcp_stdio;
mod share;
mod skill_cmd;

use args::{
    argv_requests_help, env_non_empty, extract_and_resolve_feature_flags, parse_billing_cycle,
    resolve_cli_tz_offset_mins,
};
use baric_core::{
    BaricBundleV1, EvidenceReport, FeatureFlagId, FeatureFlagSet, FitStatus, FlagManifestV1,
    JournalFramePayloadV1, SelfHostedCatalog, WorkloadArchetype, YabsCompatSummaryV1,
    evaluate_app_fit, evaluate_combo_stack_with_concurrency, evaluate_full_catalog,
    sanitize_raw_yabs_json_for_transport, translate_yabs_value,
};
use baric_probe::{
    BenchBudgetConfig, CloudPublishRequest, CloudYabsCompatPublishRequest, DEFAULT_BARIC_CLOUD_URL,
    NetPostureConfig, OtlpExportConfig, StagedJournalStore, SysRoot, collect_live_telemetry,
    collect_net_posture, collect_passive_evidence, export_evidence_otlp, ingest_cloud_bundle,
    normalize_cloud_base_url, publish_cloud_share, publish_yabs_compat_share,
    render_systemd_user_units_with_opts, render_user_crontab_line_with_opts,
    resolve_baric_cloud_token_header, resolve_state_dir, run_full_sweep,
    sanitize_cloud_publish_request, sanitize_yabs_compat_publish_request,
    send_liveness_heartbeat_with_auth, url_matches_cloud_origin, validate_safe_token,
};
use share::{
    ShareFormat, redact_public_text, render_bundle, render_cloud_share_receipt, render_net_posture,
    render_report,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default)]
struct PublishMetaFlags {
    publish: bool,
    provider_slug: Option<String>,
    region_code: Option<String>,
    billing_cycle: Option<String>,
    annual_cost_cents: Option<u64>,
}

fn derive_cloud_telemetry_targets(
    cloud_url: Option<&str>,
    otlp_ep: &mut Option<String>,
    hb_url: Option<&mut Option<String>>,
    node_id: &str,
) {
    let Some(raw_cloud) = cloud_url else {
        return;
    };
    let base = normalize_cloud_base_url(raw_cloud);
    if otlp_ep.is_none() {
        *otlp_ep = Some(format!("{base}/v1/otlp"));
    }
    if let Some(hb_slot) = hb_url
        && hb_slot.is_none()
        && validate_safe_token("node_id", node_id).is_ok()
    {
        *hb_slot = Some(format!("{base}/v1/nodes/{node_id}/heartbeat"));
    }
}

fn print_usage() {
    eprintln!(
        "Baric v{ver} — Unprivileged Linux VPS/VDS/Bare-Metal Pressure Diagnostics & Self-Hosted Planner

USAGE:
  baric check    [--node-id ID] [--window-ms MS] [--record-session ID] [--state-dir DIR]
                 [--cloud-url URL] [--otlp-endpoint URL] [--heartbeat-url URL] [--json]
  baric sweep    [--node-id ID] [--dry-run] [--fast] [--offline] [--force] [--work-dir DIR] [--out FILE]
                 [--record-session ID] [--state-dir DIR]
                 [--share terminal|markdown|nodeseek|let|json]
                 [--cloud-url URL] [--otlp-endpoint URL] [--heartbeat-url URL]
                 [--publish] [--provider SLUG] [--region CODE]
                 [--billing-cycle quarterly|semi_annual|annual] [--annual-cost-cents CENTS]
  baric watch    [--session ID] [--node-id ID] [--samples N] [--interval-secs S] [--window-ms MS]
                 [--with-sweep] [--fast] [--offline] [--state-dir DIR]
                 [--cloud-url URL] [--otlp-endpoint URL] [--heartbeat-url URL] [--quiet] [--json]
  baric net      [--node-id ID] [--reddit] [--gemini] [--ai] [--http3] [--youtube] [--cn-routes] [--all]
                 [--qualify-download-url URL --automation-rights POLICY [--streams K] [--max-bytes B]
                  [--call-cap N] [--probe-slots N] [--expected-bytes B] [--expected-total-bytes B]
                  [--expected-sha256 HEX] [--range START-END] [--out FILE]]
                 [--ipv4-only | --ipv6-only] [--timeout-ms MS] [--record-session ID] [--state-dir DIR]
                  (note: --qualify-download-url floors effective per-socket timeout at >=1000ms with a 3x phase wall deadline)
                 [--ff +net.youtube_innertube,...] [--share terminal|markdown|nodeseek|let|json] [--json]
  baric analyze  [--session ID] [--list] [--state-dir DIR] [--out FILE]
                 [--tz-offset +HH:MM|-HH:MM|UTC | --local-tz]
                 [--cloud-url URL] [--otlp-endpoint URL]
                 [--publish] [--provider SLUG] [--region CODE]
                 [--billing-cycle quarterly|semi_annual|annual] [--annual-cost-cents CENTS]
                 [--share terminal|markdown|nodeseek|let|json] [--json]
  baric publish  [--session ID | --evidence FILE | --sweep [--fast] [--force] [--work-dir DIR] | --remote-node ID]
                 [--tz-offset +HH:MM|-HH:MM|UTC | --local-tz]
                 [--with-yabs FILE | --from-yabs FILE] [--node-id ID] [--provider SLUG] [--region CODE]
                 [--billing-cycle quarterly|semi_annual|annual] [--annual-cost-cents CENTS]
                 [--cloud-url URL] [--state-dir DIR] [--json]
  baric schedule [--mode systemd-user|cron] [--session ID] [--node-id ID] [--interval-mins M]
                 [--with-sweep] [--binary PATH] [--install-user-systemd]
  baric purge    [--state-dir DIR] [--json]
  baric replay   (--evidence FILE | --from-yabs FILE) [--with-yabs FILE] [--bundle] [--share terminal|markdown|nodeseek|let|json]
                 [--cloud-url URL] [--otlp-endpoint URL] [--publish] [--provider SLUG] [--region CODE]
                 [--billing-cycle quarterly|semi_annual|annual] [--annual-cost-cents CENTS]
  baric catalog  [--archetype ARCH] [--profiles-dir DIR] [--json]
  baric fit      [--app SLUG | --stack s1,s2,... | --all]
                 [--evidence FILE | --from-yabs FILE | --sweep [--fast|--standard] [--force] [--work-dir DIR]]
                 [--node-id ID] [--with-yabs FILE] [--profiles-dir DIR] [--share terminal|json] [--json]
  baric mcp      [--state-dir DIR] [--profiles-dir DIR]   (read-only local stdio MCP 2026-07-28 server)
  baric skill    [print | install [--target agents|claude|codex] [--dir DIR]] [--json]
  baric ff       [list | check <FLAG> | init [--out FILE]] [--json]
  baric version  [--json]

ENVIRONMENT VARIABLES:
  BARIC_OFFLINE               Set to 1/true to enforce mandatory zero-outbound offline mode across all commands
  BARIC_CLOUD_URL             Endpoint config for --sync-cloud / --publish (config only; never triggers implicit export)
  BARIC_CLOUD_TOKEN           Bearer token config for authenticated --sync-cloud / --export-otlp
  OTEL_EXPORTER_OTLP_ENDPOINT Endpoint config for --export-otlp (config only; never triggers implicit export)
  OTEL_EXPORTER_OTLP_HEADERS  Comma-separated k=v headers (including Authorization=...) for OTLP export

GLOBAL FEATURE FLAGS (available on every subcommand):
  --ff <[+|-]flag,...>   Runtime feature flag overrides (also reads BARIC_FF & $XDG_CONFIG_HOME/baric/flags.json)
  --ff-file <FILE>       Explicit baric.flags.v1 JSON manifest file (overrides / remote kill-switches)",
        ver = env!("CARGO_PKG_VERSION")
    );
}

pub(crate) fn load_catalog(profiles_dir: Option<&PathBuf>) -> Result<SelfHostedCatalog, String> {
    match profiles_dir {
        Some(dir) => {
            let arch = fs::read_to_string(dir.join("archetypes.toml"))
                .map_err(|e| format!("failed to read archetypes.toml in {dir:?}: {e}"))?;
            let cat = fs::read_to_string(dir.join("catalog.toml"))
                .map_err(|e| format!("failed to read catalog.toml in {dir:?}: {e}"))?;
            SelfHostedCatalog::from_toml_strs(&arch, &cat)
        }
        None => SelfHostedCatalog::embedded(),
    }
}

fn maybe_push_telemetry(
    report: &EvidenceReport,
    cloud_url: Option<&str>,
    otlp_endpoint: Option<&str>,
    heartbeat_url: Option<&str>,
    ff: &FeatureFlagSet,
) -> Result<(), String> {
    if let Some(ep) = otlp_endpoint {
        if !ff.is_enabled(FeatureFlagId::TelemetryOtlpExport) {
            eprintln!(
                "[ff] telemetry.otlp_export disabled via {}; skipping OTLP export to {}",
                ff.source_of(FeatureFlagId::TelemetryOtlpExport).label(),
                ep
            );
        } else {
            let cfg = OtlpExportConfig::from_env_with_cloud_origin(ep, cloud_url);
            let receipt = export_evidence_otlp(report, &cfg)?;
            eprintln!(
                "[otlp] exported metrics (HTTP {}, rejected={}) & logs (HTTP {}, rejected={}) -> {}",
                receipt.metrics.status_code,
                receipt.metrics.rejected_items,
                receipt.logs.status_code,
                receipt.logs.rejected_items,
                ep
            );
        }
    }
    if let Some(hb) = heartbeat_url {
        let hb_auth = if url_matches_cloud_origin(hb, cloud_url) {
            resolve_baric_cloud_token_header()
        } else {
            None
        };
        let status = send_liveness_heartbeat_with_auth(hb, hb_auth.as_deref(), 3000)?;
        eprintln!("[heartbeat] ping HTTP {status} -> {hb}");
    }
    Ok(())
}

fn publish_inline_to_stderr(
    cloud_url_opt: Option<&str>,
    meta: &PublishMetaFlags,
    node_id: &str,
    bundle: Option<BaricBundleV1>,
    report: Option<EvidenceReport>,
) -> Result<(), String> {
    if !meta.publish {
        return Ok(());
    }
    let target_cloud = cloud_url_opt.unwrap_or(DEFAULT_BARIC_CLOUD_URL);
    let req = CloudPublishRequest {
        node_id: None,
        provider_slug: meta.provider_slug.clone(),
        region_code: meta.region_code.clone(),
        billing_cycle: meta.billing_cycle.clone(),
        annual_cost_cents: meta.annual_cost_cents,
        bundle,
        report,
    };
    let receipt = publish_cloud_share(target_cloud, &req, 10_000)?;
    eprint!(
        "\n{}",
        render_cloud_share_receipt(&receipt, target_cloud, node_id)
    );
    Ok(())
}

fn record_report_to_session(
    store: &StagedJournalStore,
    session_id: &str,
    report: &EvidenceReport,
) -> Result<(), String> {
    let root = SysRoot::live();
    let (fp, _) = store.save_fingerprint(
        &root,
        &report.node_id,
        report.generated_at_unix,
        &report.inventory,
    )?;
    store.ensure_session_inventory(session_id, &fp, report.generated_at_unix)?;
    let payload = match &report.benchmarks {
        Some(b) => JournalFramePayloadV1::BenchmarkSweep {
            telemetry: report.telemetry.clone(),
            benchmarks: b.clone(),
        },
        None => JournalFramePayloadV1::PressureSample(report.telemetry.clone()),
    };
    store.append_frame(
        session_id,
        &report.node_id,
        fp.boot_id,
        report.generated_at_unix,
        payload,
    )?;
    Ok(())
}

pub(crate) fn parse_evidence_file(
    path: &Path,
) -> Result<(Option<BaricBundleV1>, Option<EvidenceReport>, String), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read {:?}: {e}", path))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in {:?}: {e}", path))?;
    let schema = val
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    match schema {
        "baric.bundle.v1" => {
            let mut bundle: BaricBundleV1 = serde_json::from_value(val)
                .map_err(|e| format!("invalid baric.bundle.v1 JSON in {:?}: {e}", path))?;
            bundle
                .prepare_for_replay()
                .map_err(|e| format!("invalid baric.bundle.v1 evidence in {:?}: {e}", path))?;
            let nid = bundle.node_id.clone();
            Ok((Some(bundle), None, nid))
        }
        "report.v1" => {
            let mut rep: EvidenceReport = serde_json::from_value(val)
                .map_err(|e| format!("invalid report.v1 JSON in {:?}: {e}", path))?;
            rep.prepare_for_replay()
                .map_err(|e| format!("invalid report.v1 evidence in {:?}: {e}", path))?;
            rep.recompute_findings();
            let nid = rep.node_id.clone();
            Ok((None, Some(rep), nid))
        }
        other => Err(format!(
            "unsupported evidence schema_version '{other}' in {:?} (expected 'report.v1' or 'baric.bundle.v1')",
            path
        )),
    }
}

fn load_and_translate_yabs_file(
    path: &Path,
    node_id_override: Option<&str>,
) -> Result<(EvidenceReport, YabsCompatSummaryV1, serde_json::Value), String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read YABS JSON {:?}: {e}", path))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in YABS file {:?}: {e}", path))?;
    let (report, summary) = translate_yabs_value(&val, node_id_override, now_unix_secs())
        .map_err(|e| format!("invalid YABS payload in {:?}: {e}", path))?;
    let scrubbed_wire_val = sanitize_raw_yabs_json_for_transport(&val)?;
    Ok((report, summary, scrubbed_wire_val))
}

fn run() -> Result<(), String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if argv_requests_help(&raw_args) {
        print_usage();
        return Ok(());
    }
    let (args, ff, ff_manifest_path, offline_forced) = extract_and_resolve_feature_flags(raw_args)?;
    let cmd = args.first().map(String::as_str).unwrap_or("check");

    match cmd {
        "version" | "--version" | "-V" => {
            let as_json = args.iter().skip(1).any(|a| a == "--json");
            let ver = env!("CARGO_PKG_VERSION");
            let target = option_env!("BARIC_BUILD_TARGET").unwrap_or(std::env::consts::ARCH);
            let profile = option_env!("BARIC_BUILD_PROFILE").unwrap_or("unknown");
            let git_sha = option_env!("BARIC_GIT_SHA").unwrap_or("release");
            if as_json {
                let meta = serde_json::json!({
                    "name": "baric",
                    "semver": ver,
                    "git_sha": git_sha,
                    "target": target,
                    "profile": profile,
                    "wire_schemas": [
                        "report.v1",
                        "baric.fingerprint.v1",
                        "baric.journal.v1",
                        "baric.bundle.v1",
                        "baric.net_posture.v1",
                        "baric.flags.v1",
                        "baric.yabs_compat.v1"
                    ],
                    "enabled_feature_flags": ff.enabled_keys(),
                    "feature_flag_overrides": ff.non_default_deltas(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&meta).unwrap_or_default()
                );
            } else {
                println!(
                    "baric {ver} ({target}, commit={git_sha}, schemas=report.v1,baric.bundle.v1,baric.flags.v1)"
                );
            }
            Ok(())
        }
        "ff" | "flags" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            match sub {
                "list" | "--json" => {
                    let as_json = sub == "--json" || args.iter().skip(1).any(|a| a == "--json");
                    let evaluated = ff.evaluate_all();
                    if as_json {
                        let out = serde_json::json!({
                            "schema_version": FlagManifestV1::SCHEMA_VERSION,
                            "manifest_file": ff_manifest_path,
                            "flags": evaluated,
                        });
                        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                    } else {
                        println!(
                            "Baric Feature Flag Registry ({} flags, manifest={})",
                            evaluated.len(),
                            ff_manifest_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "none".to_string())
                        );
                        for f in evaluated {
                            let state_str = if f.enabled { "ON " } else { "OFF" };
                            println!(
                                "  [{state_str}] {:<28} stage={:<17} source={:<12} — {}",
                                f.key,
                                f.stage.as_str(),
                                f.source.label(),
                                f.description
                            );
                            if let Some(note) = f.note {
                                println!("        note: {note}");
                            }
                        }
                    }
                    Ok(())
                }
                "check" => {
                    let key = args
                        .get(2)
                        .ok_or("usage: baric ff check <flag_key> [--json]")?;
                    let as_json = args.iter().skip(3).any(|a| a == "--json");
                    let id = FeatureFlagId::parse(key)
                        .ok_or_else(|| format!("unknown feature flag '{key}'"))?;
                    let entry = ff
                        .evaluate_all()
                        .into_iter()
                        .find(|e| e.key == id.key())
                        .ok_or("flag evaluation missing")?;
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&entry).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "{}={} (stage={}, source={})",
                            entry.key,
                            if entry.enabled { "on" } else { "off" },
                            entry.stage.as_str(),
                            entry.source.label()
                        );
                    }
                    Ok(())
                }
                "init" | "init-manifest" => {
                    let mut out_path: Option<PathBuf> = None;
                    let mut i = 2usize;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--out" => {
                                i += 1;
                                out_path = Some(PathBuf::from(
                                    args.get(i).ok_or("missing --out file path")?,
                                ));
                            }
                            other => {
                                return Err(format!("unknown flag for `baric ff init`: '{other}'"));
                            }
                        }
                        i += 1;
                    }
                    let tpl = FlagManifestV1::default_template(now_unix_secs());
                    let rendered = serde_json::to_string_pretty(&tpl)
                        .map_err(|e| format!("failed to serialize baric.flags.v1: {e}"))?;
                    if let Some(p) = out_path {
                        if let Some(parent) = p.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            fs::create_dir_all(parent)
                                .map_err(|e| format!("failed to create {parent:?}: {e}"))?;
                        }
                        let mut f = OpenOptions::new()
                            .create(true)
                            .truncate(true)
                            .write(true)
                            .mode(0o600)
                            .open(&p)
                            .map_err(|e| format!("failed to open {p:?}: {e}"))?;
                        f.write_all(rendered.as_bytes())
                            .map_err(|e| format!("failed to write {p:?}: {e}"))?;
                        f.write_all(b"\n").ok();
                        let msg = format!("Wrote baric.flags.v1 manifest -> {:?}\n", p);
                        print!("{}", redact_public_text(&msg));
                    } else {
                        println!("{rendered}");
                    }
                    Ok(())
                }
                other => Err(format!(
                    "unknown `baric ff` action '{other}' (expected: list | check <FLAG> | init [--out FILE])"
                )),
            }
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        "mcp" => mcp_stdio::run_mcp_stdio_command(&args),
        "skill" => skill_cmd::run_skill_command(&args),
        "catalog" => {
            let mut arch_filter: Option<WorkloadArchetype> = None;
            let mut profiles_dir: Option<PathBuf> = None;
            let mut as_json = false;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--archetype" => {
                        i += 1;
                        let raw = args.get(i).ok_or("missing --archetype value")?;
                        arch_filter = Some(
                            WorkloadArchetype::parse(raw)
                                .ok_or_else(|| format!("unknown archetype '{raw}'"))?,
                        );
                    }
                    "--profiles-dir" => {
                        i += 1;
                        profiles_dir = Some(PathBuf::from(
                            args.get(i).ok_or("missing --profiles-dir path")?,
                        ));
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for catalog: '{other}'")),
                }
                i += 1;
            }

            let catalog = load_catalog(profiles_dir.as_ref())?;
            let apps: Vec<_> = catalog
                .apps
                .iter()
                .filter(|a| arch_filter.map(|f| a.archetype == f).unwrap_or(true))
                .collect();

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&apps).unwrap_or_default()
                );
            } else {
                println!(
                    "Baric awesome-selfhosted Workload Catalog ({} apps across {} archetypes)",
                    apps.len(),
                    catalog.archetypes.len()
                );
                for a in apps {
                    println!(
                        "  {:<28} [{:<28}] idle={:>4}MiB burst={:>4}MiB rec={:>4}MiB ({}C / {}G)",
                        a.slug,
                        a.archetype.as_str(),
                        a.idle_ram_mib,
                        a.burst_ram_mib,
                        a.recommended_ram_mib,
                        a.min_vcpus,
                        a.min_disk_gib
                    );
                }
            }
            Ok(())
        }
        "fit" => {
            let mut single_app: Option<String> = None;
            let mut stack_raw: Option<String> = None;
            let mut show_all = false;
            let mut evidence_path: Option<PathBuf> = None;
            let mut from_yabs_path: Option<PathBuf> = None;
            let mut with_yabs_path: Option<PathBuf> = None;
            let mut profiles_dir: Option<PathBuf> = None;
            let mut work_dir_opt: Option<PathBuf> = None;
            let mut node_id_opt: Option<String> = None;
            let mut run_sweep = false;
            let mut use_standard_sweep = false;
            let mut force = false;
            let mut as_json = false;
            let mut concurrency_k: Option<usize> = None;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--app" => {
                        i += 1;
                        single_app = Some(args.get(i).cloned().ok_or("missing --app slug")?);
                    }
                    "--stack" => {
                        i += 1;
                        stack_raw = Some(args.get(i).cloned().ok_or("missing --stack slugs")?);
                    }
                    "--all" => show_all = true,
                    "--sweep" => run_sweep = true,
                    "--fast" => use_standard_sweep = false,
                    "--standard" => use_standard_sweep = true,
                    "--force" => force = true,
                    "--node-id" => {
                        i += 1;
                        node_id_opt = Some(args.get(i).cloned().ok_or("missing --node-id value")?);
                    }
                    "--work-dir" => {
                        i += 1;
                        work_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --work-dir directory path")?,
                        ));
                    }
                    "--evidence" => {
                        i += 1;
                        evidence_path = Some(PathBuf::from(
                            args.get(i).ok_or("missing --evidence file path")?,
                        ));
                    }
                    "--from-yabs" => {
                        i += 1;
                        from_yabs_path = Some(PathBuf::from(
                            args.get(i).ok_or("missing --from-yabs file path")?,
                        ));
                    }
                    "--with-yabs" => {
                        i += 1;
                        with_yabs_path = Some(PathBuf::from(
                            args.get(i).ok_or("missing --with-yabs file path")?,
                        ));
                    }
                    "--profiles-dir" => {
                        i += 1;
                        profiles_dir = Some(PathBuf::from(
                            args.get(i).ok_or("missing --profiles-dir path")?,
                        ));
                    }
                    "--share" => {
                        i += 1;
                        let raw_fmt = args.get(i).ok_or("missing --share format")?;
                        match ShareFormat::parse(raw_fmt)? {
                            ShareFormat::Terminal => as_json = false,
                            ShareFormat::Json => as_json = true,
                            _ => {
                                return Err(format!(
                                    "unsupported --share format '{raw_fmt}' for `baric fit` (expected: terminal|json)"
                                ));
                            }
                        }
                    }
                    "--concurrency-k" => {
                        i += 1;
                        let k: usize = args
                            .get(i)
                            .ok_or("missing --concurrency-k integer")?
                            .parse()
                            .map_err(|_| "invalid --concurrency-k integer")?;
                        if !(1..=16).contains(&k) {
                            return Err("--concurrency-k must be between 1 and 16".to_string());
                        }
                        concurrency_k = Some(k);
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for fit: '{other}'")),
                }
                i += 1;
            }

            let fit_target_count = usize::from(show_all)
                + usize::from(single_app.is_some())
                + usize::from(stack_raw.is_some());
            if fit_target_count > 1 {
                return Err(
                    "pass at most one target selector (--app, --stack, or --all) to `baric fit`"
                        .to_string(),
                );
            }
            if from_yabs_path.is_some() && (evidence_path.is_some() || run_sweep) {
                return Err(
                    "cannot combine --from-yabs with --evidence or --sweep in `baric fit` (use --with-yabs to attach YABS metrics to a Baric report)"
                        .to_string(),
                );
            }
            let catalog = load_catalog(profiles_dir.as_ref())?;
            let mut report: EvidenceReport = if let Some(ypath) = from_yabs_path {
                let (rep, _, _) = load_and_translate_yabs_file(&ypath, None)?;
                rep
            } else if let Some(path) = evidence_path {
                let (bundle_opt, rep_opt, _) = parse_evidence_file(&path)?;
                match (bundle_opt, rep_opt) {
                    (Some(b), _) => b.project_to_report_v1()?,
                    (None, Some(r)) => r,
                    (None, None) => unreachable!(),
                }
            } else if run_sweep {
                let mut cfg = if use_standard_sweep {
                    BenchBudgetConfig::standard()
                } else {
                    BenchBudgetConfig::fast()
                };
                if let Some(wd) = work_dir_opt {
                    cfg.work_dir = wd;
                }
                cfg.offline = true;
                cfg.force_when_busy = force;
                cfg.apply_feature_flags(&ff);
                let nid = node_id_opt.as_deref().unwrap_or("local-fit-sweep");
                run_full_sweep(nid, &cfg)
            } else if let Some(ypath) = with_yabs_path.take() {
                let (rep, _, _) = load_and_translate_yabs_file(&ypath, node_id_opt.as_deref())?;
                rep
            } else {
                let nid = node_id_opt.as_deref().unwrap_or("local-fit-check");
                collect_passive_evidence(nid, 80)
            };
            if let Some(ypath) = with_yabs_path {
                let (_, summary, _) = load_and_translate_yabs_file(&ypath, None)?;
                report.attach_yabs_compat(summary);
            }

            if let Some(stack_csv) = stack_raw {
                let slugs: Vec<&str> = stack_csv
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .collect();
                let stack_rep = evaluate_combo_stack_with_concurrency(
                    &report,
                    &slugs,
                    &catalog,
                    concurrency_k,
                )?;
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&stack_rep).unwrap_or_default()
                    );
                } else {
                    let mut out = String::new();
                    out.push_str(&format!(
                        "Combo Stack Verdict: [{}] on {} MiB RAM ({} MiB Swap)\n",
                        stack_rep.overall_status.as_badge(),
                        stack_rep.host_ram_mib,
                        stack_rep.host_swap_mib
                    ));
                    out.push_str(&format!(
                        "  Steady Idle (incl. {} MiB OS/Docker): {} MiB | Concurrent Burst Peak: {} MiB | Min Disk: {} GiB | Transactional DBs: {}\n",
                        stack_rep.os_and_docker_overhead_mib,
                        stack_rep.cumulative_idle_ram_mib,
                        stack_rep.estimated_peak_ram_mib,
                        stack_rep.total_min_disk_gib,
                        stack_rep.transactional_db_apps
                    ));
                    for w in &stack_rep.stack_warnings {
                        out.push_str(&format!("  ! Warning: {w}\n"));
                    }
                    for v in &stack_rep.app_verdicts {
                        out.push_str(&format!(
                            "  - {:<26} [{:<12}] {}\n",
                            v.slug,
                            v.status.as_badge(),
                            v.reasons.join("; ")
                        ));
                    }
                    print!("{}", redact_public_text(&out));
                }
                return Ok(());
            }

            if let Some(slug) = single_app {
                let app = catalog
                    .find_app(&slug)
                    .ok_or_else(|| format!("unknown catalog app slug '{slug}'"))?;
                let verdict =
                    evaluate_app_fit(&report, app, catalog.archetypes.get(&app.archetype));
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&verdict).unwrap_or_default()
                    );
                } else {
                    let mut out = format!(
                        "{} (`{}`) -> [{}]\n",
                        verdict.display_name,
                        verdict.slug,
                        verdict.status.as_badge()
                    );
                    for r in &verdict.reasons {
                        out.push_str(&format!("  Reason : {r}\n"));
                    }
                    for t in &verdict.tuning_advice {
                        out.push_str(&format!("  Tip    : {t}\n"));
                    }
                    print!("{}", redact_public_text(&out));
                }
                return Ok(());
            }

            let verdicts = evaluate_full_catalog(&report, &catalog);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&verdicts).unwrap_or_default()
                );
            } else {
                let ready = verdicts
                    .iter()
                    .filter(|v| v.status == FitStatus::Ready)
                    .count();
                let cond = verdicts
                    .iter()
                    .filter(|v| v.status == FitStatus::Conditional)
                    .count();
                let bot = verdicts
                    .iter()
                    .filter(|v| v.status == FitStatus::Bottlenecked)
                    .count();
                let inc = verdicts
                    .iter()
                    .filter(|v| v.status == FitStatus::Incompatible)
                    .count();
                let mut out = format!(
                    "Self-Hosted Fit Summary ({} apps): {} READY · {} CONDITIONAL · {} BOTTLENECKED · {} INCOMPATIBLE\n",
                    verdicts.len(),
                    ready,
                    cond,
                    bot,
                    inc
                );
                for v in &verdicts {
                    if show_all
                        || v.status == FitStatus::Ready
                        || v.status == FitStatus::Conditional
                    {
                        out.push_str(&format!(
                            "  [{:<12}] {:<28} — {}\n",
                            v.status.as_badge(),
                            v.slug,
                            v.reasons.first().map(String::as_str).unwrap_or("")
                        ));
                    }
                }
                print!("{}", redact_public_text(&out));
            }
            Ok(())
        }
        "check" | "snapshot" | "now" => {
            let mut node_id = "local-node".to_string();
            let mut window_ms = 120u64;
            let mut share = ShareFormat::Terminal;
            let mut record_session: Option<String> = None;
            let mut state_dir_opt: Option<PathBuf> = None;
            let mut cloud_url: Option<String> = None;
            let mut otlp_ep: Option<String> = None;
            let mut hb_url: Option<String> = None;
            let mut sync_cloud = false;
            let mut export_otlp = false;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--node-id" => {
                        i += 1;
                        node_id = args.get(i).cloned().ok_or("missing --node-id value")?;
                    }
                    "--window-ms" => {
                        i += 1;
                        window_ms = args
                            .get(i)
                            .ok_or("missing --window-ms value")?
                            .parse()
                            .map_err(|_| "invalid --window-ms integer")?;
                    }
                    "--record-session" => {
                        i += 1;
                        record_session = Some(
                            args.get(i)
                                .cloned()
                                .ok_or("missing --record-session value")?,
                        );
                    }
                    "--state-dir" => {
                        i += 1;
                        state_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --state-dir path")?,
                        ));
                    }
                    "--json" => share = ShareFormat::Json,
                    "--share" => {
                        i += 1;
                        share = ShareFormat::parse(args.get(i).ok_or("missing --share format")?)?;
                    }
                    "--sync-cloud" | "--cloud-sync" => sync_cloud = true,
                    "--export-otlp" => export_otlp = true,
                    "--cloud-url" => {
                        i += 1;
                        cloud_url = Some(args.get(i).cloned().ok_or("missing --cloud-url URL")?);
                    }
                    "--otlp-endpoint" => {
                        i += 1;
                        otlp_ep = Some(args.get(i).cloned().ok_or("missing --otlp-endpoint URL")?);
                    }
                    "--heartbeat-url" => {
                        i += 1;
                        hb_url = Some(args.get(i).cloned().ok_or("missing --heartbeat-url URL")?);
                    }
                    other => return Err(format!("unknown flag for check: '{other}'")),
                }
                i += 1;
            }

            let net_requested = sync_cloud
                || export_otlp
                || cloud_url.is_some()
                || otlp_ep.is_some()
                || hb_url.is_some();
            if offline_forced && net_requested {
                return Err(
                    "[offline-veto] cannot combine --offline / BARIC_OFFLINE=1 with outbound Cloud sync or OTLP export flags"
                        .to_string(),
                );
            }
            if sync_cloud && cloud_url.is_none() {
                cloud_url = Some(
                    env_non_empty("BARIC_CLOUD_URL")
                        .unwrap_or_else(|| DEFAULT_BARIC_CLOUD_URL.to_string()),
                );
            }
            if export_otlp && otlp_ep.is_none() {
                otlp_ep = env_non_empty("OTEL_EXPORTER_OTLP_ENDPOINT");
                if otlp_ep.is_none() && cloud_url.is_none() {
                    return Err(
                        "--export-otlp requires --otlp-endpoint <URL> or OTEL_EXPORTER_OTLP_ENDPOINT"
                            .to_string(),
                    );
                }
            }
            let auth_origin = cloud_url
                .clone()
                .or_else(|| env_non_empty("BARIC_CLOUD_URL"));
            derive_cloud_telemetry_targets(
                cloud_url.as_deref(),
                &mut otlp_ep,
                Some(&mut hb_url),
                &node_id,
            );

            let report = collect_passive_evidence(&node_id, window_ms);
            if let Some(sess) = &record_session {
                let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
                record_report_to_session(&store, sess, &report)?;
            }
            maybe_push_telemetry(
                &report,
                auth_origin.as_deref(),
                otlp_ep.as_deref(),
                hb_url.as_deref(),
                &ff,
            )?;
            print!("{}", render_report(&report, share));
            Ok(())
        }
        "sweep" | "bench" => {
            let mut node_id = "local-node".to_string();
            let mut dry_run = false;
            let mut fast = false;
            let mut with_net_path = false;
            let mut force = false;
            let mut work_dir_opt: Option<PathBuf> = None;
            let mut out_file: Option<PathBuf> = None;
            let mut record_session: Option<String> = None;
            let mut state_dir_opt: Option<PathBuf> = None;
            let mut share = ShareFormat::Terminal;
            let mut cloud_url: Option<String> = None;
            let mut otlp_ep: Option<String> = None;
            let mut hb_url: Option<String> = None;
            let mut sync_cloud = false;
            let mut export_otlp = false;
            let mut pub_meta = PublishMetaFlags::default();

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--node-id" => {
                        i += 1;
                        node_id = args.get(i).cloned().ok_or("missing --node-id value")?;
                    }
                    "--dry-run" | "--preview-upload" => dry_run = true,
                    "--fast" => fast = true,
                    "--with-net-path" | "--online" => with_net_path = true,
                    "--force" => force = true,
                    "--json" => share = ShareFormat::Json,
                    "--share" => {
                        i += 1;
                        share = ShareFormat::parse(args.get(i).ok_or("missing --share format")?)?;
                    }
                    "--work-dir" => {
                        i += 1;
                        work_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --work-dir directory path")?,
                        ));
                    }
                    "--out" => {
                        i += 1;
                        out_file =
                            Some(PathBuf::from(args.get(i).ok_or("missing --out file path")?));
                    }
                    "--record-session" => {
                        i += 1;
                        record_session = Some(
                            args.get(i)
                                .cloned()
                                .ok_or("missing --record-session value")?,
                        );
                    }
                    "--state-dir" => {
                        i += 1;
                        state_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --state-dir path")?,
                        ));
                    }
                    "--sync-cloud" | "--cloud-sync" => sync_cloud = true,
                    "--export-otlp" => export_otlp = true,
                    "--cloud-url" => {
                        i += 1;
                        cloud_url = Some(args.get(i).cloned().ok_or("missing --cloud-url URL")?);
                    }
                    "--otlp-endpoint" => {
                        i += 1;
                        otlp_ep = Some(args.get(i).cloned().ok_or("missing --otlp-endpoint URL")?);
                    }
                    "--heartbeat-url" => {
                        i += 1;
                        hb_url = Some(args.get(i).cloned().ok_or("missing --heartbeat-url URL")?);
                    }
                    "--publish" => pub_meta.publish = true,
                    "--provider" => {
                        i += 1;
                        pub_meta.provider_slug =
                            Some(args.get(i).cloned().ok_or("missing --provider slug")?);
                    }
                    "--region" => {
                        i += 1;
                        pub_meta.region_code =
                            Some(args.get(i).cloned().ok_or("missing --region code")?);
                    }
                    "--billing-cycle" => {
                        i += 1;
                        pub_meta.billing_cycle = Some(parse_billing_cycle(
                            args.get(i).ok_or("missing --billing-cycle value")?,
                        )?);
                    }
                    "--annual-cost-cents" => {
                        i += 1;
                        pub_meta.annual_cost_cents = Some(
                            args.get(i)
                                .ok_or("missing --annual-cost-cents integer")?
                                .parse()
                                .map_err(|_| "invalid --annual-cost-cents integer")?,
                        );
                    }
                    other => return Err(format!("unknown flag for sweep: '{other}'")),
                }
                i += 1;
            }

            let explicit_net_target = with_net_path
                || sync_cloud
                || export_otlp
                || pub_meta.publish
                || cloud_url.is_some()
                || otlp_ep.is_some()
                || hb_url.is_some();
            if offline_forced && explicit_net_target {
                return Err(
                    if pub_meta.publish { "[offline-veto] cannot combine --offline with --publish (offline mode guarantees 0 outbound network bytes)" } else { "[offline-veto] cannot combine --offline / BARIC_OFFLINE=1 with explicit outbound network flags" }
                        .to_string(),
                );
            }

            let share_target_cloud = if pub_meta.publish {
                Some(
                    cloud_url
                        .clone()
                        .or_else(|| env_non_empty("BARIC_CLOUD_URL"))
                        .unwrap_or_else(|| DEFAULT_BARIC_CLOUD_URL.to_string()),
                )
            } else {
                None
            };

            let sync_cloud_url = if sync_cloud {
                Some(
                    cloud_url
                        .clone()
                        .or_else(|| env_non_empty("BARIC_CLOUD_URL"))
                        .unwrap_or_else(|| DEFAULT_BARIC_CLOUD_URL.to_string()),
                )
            } else if !pub_meta.publish {
                cloud_url.clone()
            } else {
                None
            };

            if export_otlp && otlp_ep.is_none() {
                otlp_ep = env_non_empty("OTEL_EXPORTER_OTLP_ENDPOINT");
                if otlp_ep.is_none() && sync_cloud_url.is_none() {
                    return Err(
                        "--export-otlp requires --otlp-endpoint <URL> or OTEL_EXPORTER_OTLP_ENDPOINT"
                            .to_string(),
                    );
                }
            }

            let auth_origin = sync_cloud_url
                .clone()
                .or_else(|| cloud_url.clone())
                .or_else(|| env_non_empty("BARIC_CLOUD_URL"));
            derive_cloud_telemetry_targets(
                sync_cloud_url.as_deref(),
                &mut otlp_ep,
                Some(&mut hb_url),
                &node_id,
            );

            let mut cfg = if fast {
                BenchBudgetConfig::fast()
            } else {
                BenchBudgetConfig::standard()
            };
            if let Some(wd) = work_dir_opt {
                cfg.work_dir = wd;
            }
            cfg.offline = offline_forced || !with_net_path;
            cfg.force_when_busy = force;
            cfg.apply_feature_flags(&ff);

            if dry_run {
                let mut planned_primitives = Vec::new();
                if cfg.enable_wdl_compute {
                    planned_primitives.push(
                        "wdl_compute (Datacenter Tax: memcpy + keyed_hash + lz_compress + ChaCha20)"
                            .to_string(),
                    );
                }
                let mut tx_parts = vec!["4K fdatasync", "QD1 4K read"];
                if cfg.enable_storage_interference {
                    tx_parts.push("Read-under-Write");
                }
                if cfg.enable_storage_qos {
                    tx_parts.push("QD16 QoS IOPS/Seq1M");
                }
                planned_primitives.push(format!("tx_storage (Track D: {})", tx_parts.join(" + ")));
                if cfg.enable_vfs_meta {
                    planned_primitives.push(
                        "vfs_meta (Track B: VFS small-file metadata storm — 0-byte openat/fstatat/getdents64/rename/unlink + unlinked 4K I/O)"
                            .to_string(),
                    );
                }
                if cfg.enable_bundler_burst {
                    planned_primitives.push(
                        "bundler_burst (Track B: multi-core TypeScript/JSX AST transform + futex synchronization barrier)"
                            .to_string(),
                    );
                }
                if cfg.enable_edge_tls_static {
                    planned_primitives.push(
                        "edge_tls_static (Track C: X25519/P-256 ECDHE + AES-128-GCM/ChaCha20-Poly1305 + AF_UNIX sendfile + AF_UNIX SOCK_DGRAM 1200B IPC burst)"
                            .to_string(),
                    );
                }
                planned_primitives
                    .push("sustained_burst (disk & CPU burst-to-sustained retention)".to_string());
                planned_primitives
                    .push("sched_jitter (1T vs MT 1ms timer wakeup jitter)".to_string());
                planned_primitives.push(
                    "media_capability (DRI HW device check + synthetic AAC/video proxy model)"
                        .to_string(),
                );
                if !cfg.offline {
                    planned_primitives
                        .push("net_path_quality (DNS + bounded TCP handshake RTT)".to_string());
                }
                let mut active_planes: Vec<&str> = Vec::new();
                let mut planned_endpoints: Vec<serde_json::Value> = Vec::new();
                let mut max_outbound_net_bytes: u64 = 0;

                if !cfg.offline {
                    active_planes.push("active_net_probe");
                    max_outbound_net_bytes += 4096;
                    planned_endpoints.push(serde_json::json!({
                        "plane": "active_net_probe",
                        "protocol": "DNS+TCP",
                        "target": "configured_net_path_anchors",
                        "max_bytes": 4096,
                    }));
                }
                if let Some(ref ep) = otlp_ep {
                    active_planes.push("otlp_telemetry_export");
                    let clean_ep = ep.trim_end_matches('/');
                    max_outbound_net_bytes += 65_536;
                    planned_endpoints.push(serde_json::json!({
                        "plane": "otlp_telemetry_export",
                        "method": "POST",
                        "urls": [format!("{clean_ep}/v1/metrics"), format!("{clean_ep}/v1/logs")],
                        "max_bytes": 65_536,
                    }));
                }
                if let Some(ref hb) = hb_url {
                    if !active_planes.contains(&"private_cloud_sync") {
                        active_planes.push("private_cloud_sync");
                    }
                    max_outbound_net_bytes += 4096;
                    planned_endpoints.push(serde_json::json!({
                        "plane": "private_cloud_sync",
                        "method": "GET",
                        "url": hb,
                        "max_bytes": 4096,
                    }));
                }
                if let Some(ref sh_base) = share_target_cloud {
                    active_planes.push("public_redacted_share");
                    let clean_sh = normalize_cloud_base_url(sh_base);
                    max_outbound_net_bytes += 262_144;
                    planned_endpoints.push(serde_json::json!({
                        "plane": "public_redacted_share",
                        "method": "POST",
                        "url": format!("{clean_sh}/v1/share/bundles"),
                        "client_side_redaction_schema": baric_core::PUBLIC_SHARE_ALLOWLIST_VERSION,
                        "max_bytes": 262_144,
                    }));
                }

                let preview = serde_json::json!({
                    "dry_run": true,
                    "edition": baric_core::BARICBENCH_EDITION_26,
                    "reference_anchor": baric_core::BARICBENCH_REFERENCE_INDEX,
                    "mode": if fast { "fast" } else { "standard" },
                    "offline": max_outbound_net_bytes == 0,
                    "active_network_planes": active_planes,
                    "planned_endpoints": planned_endpoints,
                    "work_dir": cfg.work_dir,
                    "max_planned_temp_disk_mib": cfg.max_planned_disk_bytes() as f64 / (1024.0 * 1024.0),
                    "max_outbound_net_bytes": max_outbound_net_bytes,
                    "inbound_ports_opened": 0,
                    "idle_circuit_breaker": {
                        "enabled": !cfg.force_when_busy,
                        "max_cpu_psi_pct": cfg.max_safe_cpu_psi_pct,
                        "max_io_psi_pct": cfg.max_safe_io_psi_pct,
                        "max_steal_pct": cfg.max_safe_steal_pct,
                    },
                    "primitives": planned_primitives,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&preview).unwrap_or_default()
                );
                return Ok(());
            }

            let report = run_full_sweep(&node_id, &cfg);
            if let Some(reason) = report
                .benchmarks
                .as_ref()
                .and_then(|s| s.receipt.circuit_breaker_tripped.as_deref())
            {
                eprintln!(
                    "[idle-guard] Active micro-benchmarks skipped ({reason}); re-run with `--force` to override on active hosts."
                );
            }
            if let Some(sess) = &record_session {
                let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
                record_report_to_session(&store, sess, &report)?;
            }
            if let Some(path) = out_file {
                let serialized = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("failed to serialize evidence JSON: {e}"))?;
                fs::write(&path, serialized)
                    .map_err(|e| format!("failed to write {:?}: {e}", path))?;
            }
            maybe_push_telemetry(
                &report,
                auth_origin.as_deref(),
                otlp_ep.as_deref(),
                hb_url.as_deref(),
                &ff,
            )?;
            print!("{}", render_report(&report, share));
            let rep_node_id = report.node_id.clone();
            publish_inline_to_stderr(
                share_target_cloud.as_deref(),
                &pub_meta,
                &rep_node_id,
                None,
                Some(report),
            )?;
            Ok(())
        }
        "watch" => {
            let mut session_id = "default".to_string();
            let mut node_id = "local-node".to_string();
            let mut samples = 1usize;
            let mut interval_secs = 60u64;
            let mut window_ms = 200u64;
            let mut with_sweep = false;
            let mut fast = false;
            let mut with_net_path = false;
            let mut quiet = false;
            let mut as_json = false;
            let mut state_dir_opt: Option<PathBuf> = None;
            let mut cloud_url: Option<String> = None;
            let mut otlp_ep: Option<String> = None;
            let mut hb_url: Option<String> = None;
            let mut sync_cloud = false;
            let mut export_otlp = false;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--session" => {
                        i += 1;
                        session_id = args.get(i).cloned().ok_or("missing --session value")?;
                    }
                    "--node-id" => {
                        i += 1;
                        node_id = args.get(i).cloned().ok_or("missing --node-id value")?;
                    }
                    "--samples" => {
                        i += 1;
                        samples = args
                            .get(i)
                            .ok_or("missing --samples integer")?
                            .parse::<usize>()
                            .map_err(|_| "invalid --samples integer")?
                            .max(1);
                    }
                    "--interval-secs" => {
                        i += 1;
                        interval_secs = args
                            .get(i)
                            .ok_or("missing --interval-secs integer")?
                            .parse::<u64>()
                            .map_err(|_| "invalid --interval-secs integer")?;
                    }
                    "--window-ms" => {
                        i += 1;
                        window_ms = args
                            .get(i)
                            .ok_or("missing --window-ms integer")?
                            .parse::<u64>()
                            .map_err(|_| "invalid --window-ms integer")?;
                    }
                    "--with-sweep" => with_sweep = true,
                    "--fast" => fast = true,
                    "--with-net-path" | "--online" => with_net_path = true,
                    "--quiet" => quiet = true,
                    "--json" => as_json = true,
                    "--state-dir" => {
                        i += 1;
                        state_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --state-dir path")?,
                        ));
                    }
                    "--sync-cloud" | "--cloud-sync" => sync_cloud = true,
                    "--export-otlp" => export_otlp = true,
                    "--cloud-url" => {
                        i += 1;
                        cloud_url = Some(args.get(i).cloned().ok_or("missing --cloud-url URL")?);
                    }
                    "--otlp-endpoint" => {
                        i += 1;
                        otlp_ep = Some(args.get(i).cloned().ok_or("missing --otlp-endpoint URL")?);
                    }
                    "--heartbeat-url" => {
                        i += 1;
                        hb_url = Some(args.get(i).cloned().ok_or("missing --heartbeat-url URL")?);
                    }
                    other => return Err(format!("unknown flag for watch: '{other}'")),
                }
                i += 1;
            }

            let explicit_net_target = with_net_path
                || sync_cloud
                || export_otlp
                || cloud_url.is_some()
                || otlp_ep.is_some()
                || hb_url.is_some();
            if offline_forced && explicit_net_target {
                return Err(
                    "[offline-veto] cannot combine --offline / BARIC_OFFLINE=1 with --with-net-path, --sync-cloud, --export-otlp, --cloud-url, --otlp-endpoint, or --heartbeat-url"
                        .to_string(),
                );
            }
            if sync_cloud && cloud_url.is_none() {
                cloud_url = Some(
                    env_non_empty("BARIC_CLOUD_URL")
                        .unwrap_or_else(|| DEFAULT_BARIC_CLOUD_URL.to_string()),
                );
            }
            if export_otlp && otlp_ep.is_none() {
                otlp_ep = env_non_empty("OTEL_EXPORTER_OTLP_ENDPOINT");
                if otlp_ep.is_none() && cloud_url.is_none() {
                    return Err(
                        "--export-otlp requires --otlp-endpoint <URL> or OTEL_EXPORTER_OTLP_ENDPOINT"
                            .to_string(),
                    );
                }
            }
            let offline = offline_forced || !with_net_path;
            derive_cloud_telemetry_targets(
                cloud_url.as_deref(),
                &mut otlp_ep,
                Some(&mut hb_url),
                &node_id,
            );

            let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
            let root = SysRoot::live();
            let now = now_unix_secs();
            let (fp, _) = store.load_or_refresh_fingerprint(&root, &node_id, now)?;
            store.ensure_session_inventory(&session_id, &fp, now)?;

            for step in 0..samples {
                let ts = now_unix_secs();
                let frame = if with_sweep {
                    let mut cfg = if fast {
                        BenchBudgetConfig::fast()
                    } else {
                        BenchBudgetConfig::standard()
                    };
                    cfg.offline = offline;
                    cfg.apply_feature_flags(&ff);
                    let rep = run_full_sweep(&node_id, &cfg);
                    let payload = match rep.benchmarks.clone() {
                        Some(b) => JournalFramePayloadV1::BenchmarkSweep {
                            telemetry: rep.telemetry.clone(),
                            benchmarks: b,
                        },
                        None => JournalFramePayloadV1::PressureSample(rep.telemetry.clone()),
                    };
                    let appended = store.append_frame(
                        &session_id,
                        &node_id,
                        fp.boot_id.clone(),
                        ts,
                        payload,
                    )?;
                    if let Err(e) = maybe_push_telemetry(
                        &rep,
                        cloud_url.as_deref(),
                        otlp_ep.as_deref(),
                        hb_url.as_deref(),
                        &ff,
                    ) {
                        eprintln!(
                            "[otlp] warning: transient export failure (local sample preserved): {e}"
                        );
                    }
                    appended
                } else {
                    let tel = collect_live_telemetry(window_ms);
                    let appended = store.append_frame(
                        &session_id,
                        &node_id,
                        fp.boot_id.clone(),
                        ts,
                        JournalFramePayloadV1::PressureSample(tel.clone()),
                    )?;
                    if otlp_ep.is_some() || hb_url.is_some() {
                        let rep =
                            EvidenceReport::new(&node_id, ts, fp.inventory.clone(), tel, None);
                        if let Err(e) = maybe_push_telemetry(
                            &rep,
                            cloud_url.as_deref(),
                            otlp_ep.as_deref(),
                            hb_url.as_deref(),
                            &ff,
                        ) {
                            eprintln!(
                                "[otlp] warning: transient export failure (local sample preserved): {e}"
                            );
                        }
                    }
                    appended
                };

                if as_json {
                    println!("{}", serde_json::to_string(&frame).unwrap_or_default());
                } else if !quiet {
                    let line = format!(
                        "[watch] session='{}' seq={} ({}/{}) recorded -> {:?}\n",
                        session_id,
                        frame.seq,
                        step + 1,
                        samples,
                        store.session_path(&session_id)?
                    );
                    print!("{}", redact_public_text(&line));
                }

                if step + 1 < samples && interval_secs > 0 {
                    thread::sleep(Duration::from_secs(interval_secs));
                }
            }
            Ok(())
        }
        "net" => {
            let mut node_id = "local-node".to_string();
            let mut dry_run = false;
            let mut explicit_any = false;
            let mut probe_reddit = false;
            let mut probe_gemini = false;
            let mut probe_ai = false;
            let mut probe_http3 = false;
            let mut probe_youtube = false;
            let mut probe_cn = false;
            let mut explicit_cn_flag = false;
            let mut ipv4_only = false;
            let mut ipv6_only = false;
            let mut timeout_ms = 2_500u64;
            let mut qualify_download_url: Option<String> = None;
            let mut quality_streams = 2usize;
            let mut quality_max_bytes = 4 * 1024 * 1024_u64;
            let mut quality_call_cap: Option<u64> = None;
            let mut quality_probe_slots = 0usize;
            let mut quality_automation_rights =
                baric_core::net_measure::target::AutomationRights::Unknown;
            let mut quality_expected_bytes: Option<u64> = None;
            let mut quality_expected_total_bytes: Option<u64> = None;
            let mut quality_expected_sha256: Option<String> = None;
            let mut quality_range: Option<(u64, u64)> = None;
            let mut out_file: Option<PathBuf> = None;
            let mut record_session: Option<String> = None;
            let mut state_dir_opt: Option<PathBuf> = None;
            let mut share = ShareFormat::Terminal;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--node-id" => {
                        i += 1;
                        node_id = args.get(i).cloned().ok_or("missing --node-id value")?;
                    }
                    "--reddit" => {
                        explicit_any = true;
                        probe_reddit = true;
                    }
                    "--gemini" => {
                        explicit_any = true;
                        probe_gemini = true;
                    }
                    "--ai" | "--ai-apis" => {
                        explicit_any = true;
                        probe_ai = true;
                        probe_gemini = true;
                    }
                    "--http3" | "--quic" => {
                        explicit_any = true;
                        probe_http3 = true;
                    }
                    "--youtube" => {
                        explicit_any = true;
                        probe_youtube = true;
                    }
                    "--cn-routes" => {
                        explicit_any = true;
                        probe_cn = true;
                        explicit_cn_flag = true;
                    }
                    "--all" => {
                        explicit_any = true;
                        probe_reddit = true;
                        probe_gemini = true;
                        probe_ai = true;
                        probe_http3 = true;
                        probe_youtube = true;
                        probe_cn = true;
                    }
                    "--ipv4-only" => ipv4_only = true,
                    "--ipv6-only" => ipv6_only = true,
                    "--timeout-ms" => {
                        i += 1;
                        timeout_ms = args
                            .get(i)
                            .ok_or("missing --timeout-ms value")?
                            .parse()
                            .map_err(|_| "invalid --timeout-ms integer")?;
                    }
                    "--record-session" => {
                        i += 1;
                        record_session = Some(
                            args.get(i)
                                .cloned()
                                .ok_or("missing --record-session value")?,
                        );
                    }
                    "--state-dir" => {
                        i += 1;
                        state_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --state-dir path")?,
                        ));
                    }
                    "--json" => share = ShareFormat::Json,
                    "--dry-run" => dry_run = true,
                    "--qualify-download-url" => {
                        i += 1;
                        qualify_download_url = Some(
                            args.get(i)
                                .cloned()
                                .ok_or("missing --qualify-download-url URL")?,
                        );
                    }
                    "--streams" => {
                        i += 1;
                        quality_streams = args
                            .get(i)
                            .ok_or("missing --streams value")?
                            .parse()
                            .map_err(|_| "invalid --streams integer")?;
                    }
                    "--max-bytes" => {
                        i += 1;
                        quality_max_bytes = args
                            .get(i)
                            .ok_or("missing --max-bytes value")?
                            .parse()
                            .map_err(|_| "invalid --max-bytes integer")?;
                    }
                    "--call-cap" => {
                        i += 1;
                        quality_call_cap = Some(
                            args.get(i)
                                .ok_or("missing --call-cap value")?
                                .parse()
                                .map_err(|_| "invalid --call-cap integer")?,
                        );
                    }
                    "--probe-slots" => {
                        i += 1;
                        quality_probe_slots = args
                            .get(i)
                            .ok_or("missing --probe-slots value")?
                            .parse()
                            .map_err(|_| "invalid --probe-slots integer")?;
                    }
                    "--automation-rights" => {
                        i += 1;
                        let tok = args.get(i).ok_or("missing --automation-rights value")?;
                        quality_automation_rights =
                            baric_core::net_measure::target::AutomationRights::from_policy_token(
                                tok,
                            );
                    }
                    "--expected-bytes" => {
                        i += 1;
                        quality_expected_bytes = Some(
                            args.get(i)
                                .ok_or("missing --expected-bytes value")?
                                .parse()
                                .map_err(|_| "invalid --expected-bytes integer")?,
                        );
                    }
                    "--expected-total-bytes" => {
                        i += 1;
                        quality_expected_total_bytes = Some(
                            args.get(i)
                                .ok_or("missing --expected-total-bytes value")?
                                .parse()
                                .map_err(|_| "invalid --expected-total-bytes integer")?,
                        );
                    }
                    "--expected-sha256" => {
                        i += 1;
                        quality_expected_sha256 = Some(
                            args.get(i)
                                .cloned()
                                .ok_or("missing --expected-sha256 hex digest")?,
                        );
                    }
                    "--range" => {
                        i += 1;
                        let raw_r = args.get(i).ok_or("missing --range START-END")?;
                        let (s, e) = raw_r
                            .split_once('-')
                            .ok_or("invalid --range format (expected START-END)")?;
                        let start: u64 =
                            s.trim().parse().map_err(|_| "invalid --range start byte")?;
                        let end: u64 = e.trim().parse().map_err(|_| "invalid --range end byte")?;
                        if end < start {
                            return Err("--range end byte must be >= start byte".to_string());
                        }
                        quality_range = Some((start, end));
                    }
                    "--out" => {
                        i += 1;
                        out_file =
                            Some(PathBuf::from(args.get(i).ok_or("missing --out file path")?));
                    }
                    "--share" => {
                        i += 1;
                        share = ShareFormat::parse(args.get(i).ok_or("missing --share format")?)?;
                    }
                    other => return Err(format!("unknown flag for net: '{other}'")),
                }
                i += 1;
            }

            if offline_forced && !dry_run {
                return Err(
                    "[offline-veto] `baric net` performs active network probing and is blocked by --offline / BARIC_OFFLINE=1"
                        .to_string(),
                );
            }
            if dry_run {
                let preview = serde_json::json!({
                    "dry_run": true,
                    "active_network_planes": ["active_net_probe"],
                    "qualify_download_url": qualify_download_url,
                    "max_outbound_net_bytes": if qualify_download_url.is_some() { quality_max_bytes } else { 32_768 },
                    "ipv4_enabled": !ipv6_only,
                    "ipv6_enabled": !ipv4_only,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&preview).unwrap_or_default()
                );
                return Ok(());
            }
            if ipv4_only && ipv6_only {
                return Err("cannot pass both --ipv4-only and --ipv6-only".to_string());
            }
            if explicit_cn_flag && ipv6_only {
                return Err(
                    "cannot combine --cn-routes with --ipv6-only (CN return-route tracing probes IPv4 IP_RECVERR anchors; omit --ipv6-only or use --all --ipv6-only to record family_excluded cleanly)"
                        .to_string(),
                );
            }

            if let Some(dl_url) = &qualify_download_url {
                let fam = if ipv6_only {
                    baric_core::IpFamily::Ipv6
                } else {
                    baric_core::IpFamily::Ipv4
                };
                let mut dl_cfg = baric_probe::net_quality::LiveDownloadMeasurementConfig::new(
                    dl_url.clone(),
                    fam,
                    quality_streams,
                    quality_max_bytes,
                    timeout_ms.max(1_000),
                )
                .with_user_opt_in(true)
                .with_automation_rights(quality_automation_rights)
                .with_expected_bytes(quality_expected_bytes)
                .with_expected_total_object_bytes(quality_expected_total_bytes)
                .with_expected_sha256(quality_expected_sha256)
                .with_requested_range(quality_range)
                .with_probe_slots(quality_probe_slots);
                if let Some(cc) = quality_call_cap {
                    dl_cfg = dl_cfg.with_call_cap(cc);
                }
                let wan_rep = baric_probe::net_quality::measure_http_download_with_config(&dl_cfg)?;
                let sanitized_receipt = wan_rep.to_run_receipt().redacted_for_persistence();
                let mut ev = collect_passive_evidence(&node_id, 20);
                ev.attach_net_quality_evaluation(wan_rep.window_summary.clone());
                ev.attach_net_quality_receipt(sanitized_receipt.clone());
                ev.validate_invariants()?;
                ev.recompute_findings();

                if let Some(out_path) = &out_file {
                    let json_bytes = serde_json::to_string_pretty(&ev)
                        .map_err(|e| format!("failed to serialize report.v1 JSON: {e}"))?;
                    fs::write(out_path, json_bytes)
                        .map_err(|e| format!("failed to write {:?}: {e}", out_path))?;
                }
                if let Some(sess) = &record_session {
                    let store =
                        StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
                    record_report_to_session(&store, sess, &ev)?;
                    let root = SysRoot::live();
                    let (fp, _) =
                        store.load_or_refresh_fingerprint(&root, &node_id, ev.generated_at_unix)?;
                    store.append_frame(
                        sess,
                        &node_id,
                        fp.boot_id,
                        ev.generated_at_unix,
                        JournalFramePayloadV1::NetQualityRun {
                            evaluation: wan_rep.window_summary,
                            receipt: Box::new(sanitized_receipt),
                        },
                    )?;
                }
                print!("{}", render_report(&ev, share));
                return Ok(());
            }

            let mut cfg = NetPostureConfig::default();
            let youtube_wanted = if explicit_any {
                cfg.probe_reddit = probe_reddit;
                cfg.probe_gemini = probe_gemini;
                cfg.probe_ai_apis = probe_ai;
                cfg.probe_http3 = probe_http3;
                cfg.probe_youtube = probe_youtube;
                cfg.probe_cn_routes = probe_cn;
                probe_youtube
            } else {
                ff.is_enabled(FeatureFlagId::NetYoutubeInnertube)
            };
            cfg.apply_feature_flags(&ff, youtube_wanted);
            cfg.probe_ipv4 = !ipv6_only;
            cfg.probe_ipv6 = !ipv4_only;
            cfg.http_timeout_ms = timeout_ms;

            let net_rep = collect_net_posture(&node_id, &cfg);
            if let Some(sess) = &record_session {
                let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
                let root = SysRoot::live();
                let (fp, _) =
                    store.load_or_refresh_fingerprint(&root, &node_id, net_rep.captured_at_unix)?;
                store.ensure_session_inventory(sess, &fp, net_rep.captured_at_unix)?;
                store.append_frame(
                    sess,
                    &node_id,
                    fp.boot_id,
                    net_rep.captured_at_unix,
                    JournalFramePayloadV1::NetPosture(net_rep.clone()),
                )?;
            }

            print!("{}", render_net_posture(&net_rep, share));
            Ok(())
        }
        "analyze" => {
            let mut session_id = "default".to_string();
            let mut list_only = false;
            let mut state_dir_opt: Option<PathBuf> = None;
            let mut out_file: Option<PathBuf> = None;
            let env_tz_offset = env_non_empty("BARIC_TZ_OFFSET");
            let mut cli_tz_offset: Option<String> = None;
            let mut use_local_tz = false;
            let mut cloud_url: Option<String> = None;
            let mut otlp_ep: Option<String> = None;
            let mut sync_cloud = false;
            let mut export_otlp = false;
            let mut share = ShareFormat::Terminal;
            let mut pub_meta = PublishMetaFlags::default();

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--session" => {
                        i += 1;
                        session_id = args.get(i).cloned().ok_or("missing --session value")?;
                    }
                    "--list" => list_only = true,
                    "--state-dir" => {
                        i += 1;
                        state_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --state-dir path")?,
                        ));
                    }
                    "--out" => {
                        i += 1;
                        out_file =
                            Some(PathBuf::from(args.get(i).ok_or("missing --out file path")?));
                    }
                    "--tz-offset" => {
                        i += 1;
                        cli_tz_offset =
                            Some(args.get(i).cloned().ok_or("missing --tz-offset value")?);
                    }
                    "--local-tz" => use_local_tz = true,
                    "--sync-cloud" | "--cloud-sync" => sync_cloud = true,
                    "--export-otlp" => export_otlp = true,
                    "--cloud-url" => {
                        i += 1;
                        cloud_url = Some(args.get(i).cloned().ok_or("missing --cloud-url URL")?);
                    }
                    "--otlp-endpoint" => {
                        i += 1;
                        otlp_ep = Some(args.get(i).cloned().ok_or("missing --otlp-endpoint URL")?);
                    }
                    "--publish" => pub_meta.publish = true,
                    "--provider" => {
                        i += 1;
                        pub_meta.provider_slug =
                            Some(args.get(i).cloned().ok_or("missing --provider slug")?);
                    }
                    "--region" => {
                        i += 1;
                        pub_meta.region_code =
                            Some(args.get(i).cloned().ok_or("missing --region code")?);
                    }
                    "--billing-cycle" => {
                        i += 1;
                        pub_meta.billing_cycle = Some(parse_billing_cycle(
                            args.get(i).ok_or("missing --billing-cycle value")?,
                        )?);
                    }
                    "--annual-cost-cents" => {
                        i += 1;
                        pub_meta.annual_cost_cents = Some(
                            args.get(i)
                                .ok_or("missing --annual-cost-cents integer")?
                                .parse()
                                .map_err(|_| "invalid --annual-cost-cents integer")?,
                        );
                    }
                    "--json" => share = ShareFormat::Json,
                    "--share" => {
                        i += 1;
                        share = ShareFormat::parse(args.get(i).ok_or("missing --share format")?)?;
                    }
                    other => return Err(format!("unknown flag for analyze: '{other}'")),
                }
                i += 1;
            }

            let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
            if list_only {
                let sessions = store.list_sessions()?;
                if share == ShareFormat::Json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&sessions).unwrap_or_default()
                    );
                } else {
                    let msg = format!(
                        "Staged sessions in {:?} ({}): {}\n",
                        store.state_dir(),
                        sessions.len(),
                        if sessions.is_empty() {
                            "none".to_string()
                        } else {
                            sessions.join(", ")
                        }
                    );
                    print!("{}", redact_public_text(&msg));
                }
                return Ok(());
            }

            let now_ts = now_unix_secs();
            let tz_offset_mins = resolve_cli_tz_offset_mins(
                cli_tz_offset.as_deref(),
                use_local_tz,
                env_tz_offset.as_deref(),
                now_ts,
            )?;
            let bundle =
                store.synthesize_session_bundle_with_tz(&session_id, now_ts, tz_offset_mins)?;
            if let Some(path) = out_file {
                let encoded = serde_json::to_string_pretty(&bundle)
                    .map_err(|e| format!("failed to serialize BaricBundleV1: {e}"))?;
                fs::write(&path, encoded)
                    .map_err(|e| format!("failed to write {:?}: {e}", path))?;
            }
            let net_requested = sync_cloud
                || export_otlp
                || pub_meta.publish
                || cloud_url.is_some()
                || otlp_ep.is_some();
            if offline_forced && net_requested {
                return Err(
                    "[offline-veto] cannot combine --offline / BARIC_OFFLINE=1 with --sync-cloud, --export-otlp, --publish, --cloud-url, or --otlp-endpoint"
                        .to_string(),
                );
            }
            let sync_cloud_target = if sync_cloud {
                Some(
                    cloud_url
                        .clone()
                        .or_else(|| env_non_empty("BARIC_CLOUD_URL"))
                        .unwrap_or_else(|| DEFAULT_BARIC_CLOUD_URL.to_string()),
                )
            } else if !pub_meta.publish {
                cloud_url.clone()
            } else {
                None
            };
            if export_otlp && otlp_ep.is_none() {
                otlp_ep = env_non_empty("OTEL_EXPORTER_OTLP_ENDPOINT");
                if otlp_ep.is_none() {
                    return Err(
                        "--export-otlp requires --otlp-endpoint <URL> or OTEL_EXPORTER_OTLP_ENDPOINT"
                            .to_string(),
                    );
                }
            }
            let share_cloud_target = if pub_meta.publish {
                Some(
                    cloud_url
                        .clone()
                        .or_else(|| env_non_empty("BARIC_CLOUD_URL"))
                        .unwrap_or_else(|| DEFAULT_BARIC_CLOUD_URL.to_string()),
                )
            } else {
                None
            };
            let auth_origin = sync_cloud_target
                .clone()
                .or_else(|| env_non_empty("BARIC_CLOUD_URL"));

            if let Some(raw_cloud) = sync_cloud_target.as_deref() {
                if ff.is_enabled(FeatureFlagId::TelemetryOtlpExport) {
                    let base = normalize_cloud_base_url(raw_cloud);
                    let ing = ingest_cloud_bundle(&base, &bundle, 8_000)?;
                    eprintln!(
                        "[cloud] archived bundle {} (HTTP {}, grade={}, deduplicated={}) -> {base}/v1/ingest/bundle",
                        ing.bundle_digest_fnv64, ing.status_code, ing.grade, ing.deduplicated
                    );
                } else {
                    eprintln!(
                        "[ff] telemetry.otlp_export disabled via {}; skipping bundle upload to {}",
                        ff.source_of(FeatureFlagId::TelemetryOtlpExport).label(),
                        raw_cloud
                    );
                }
            }
            maybe_push_telemetry(
                &bundle.latest_report,
                auth_origin.as_deref(),
                otlp_ep.as_deref(),
                None,
                &ff,
            )?;
            print!("{}", render_bundle(&bundle, share));
            let bundle_node_id = bundle.node_id.clone();
            publish_inline_to_stderr(
                share_cloud_target.as_deref(),
                &pub_meta,
                &bundle_node_id,
                Some(bundle),
                None,
            )?;
            Ok(())
        }
        "publish" | "share" => {
            let mut session_opt: Option<String> = None;
            let mut evidence_opt: Option<PathBuf> = None;
            let mut remote_node_opt: Option<String> = None;
            let mut with_yabs_opt: Option<PathBuf> = None;
            let mut from_yabs_opt: Option<PathBuf> = None;
            let mut explicit_node_id = false;
            let mut do_sweep = false;
            let mut fast = false;
            let mut force = false;
            let mut work_dir_opt: Option<PathBuf> = None;
            let mut node_id = "local-node".to_string();
            let mut state_dir_opt: Option<PathBuf> = None;
            let env_tz_offset = env_non_empty("BARIC_TZ_OFFSET");
            let mut cli_tz_offset: Option<String> = None;
            let mut use_local_tz = false;
            let mut cloud_url = env_non_empty("BARIC_CLOUD_URL");
            let mut as_json = false;
            let mut dry_run = false;
            let mut pub_meta = PublishMetaFlags {
                publish: true,
                ..Default::default()
            };

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--session" => {
                        i += 1;
                        session_opt = Some(args.get(i).cloned().ok_or("missing --session ID")?);
                    }
                    "--evidence" => {
                        i += 1;
                        evidence_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --evidence file path")?,
                        ));
                    }
                    "--with-yabs" => {
                        i += 1;
                        with_yabs_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --with-yabs JSON file path")?,
                        ));
                    }
                    "--from-yabs" => {
                        i += 1;
                        from_yabs_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --from-yabs JSON file path")?,
                        ));
                    }
                    "--remote-node" => {
                        i += 1;
                        remote_node_opt =
                            Some(args.get(i).cloned().ok_or("missing --remote-node ID")?);
                    }
                    "--sweep" => do_sweep = true,
                    "--fast" => fast = true,
                    "--force" => force = true,
                    "--work-dir" => {
                        i += 1;
                        work_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --work-dir directory path")?,
                        ));
                    }
                    "--node-id" => {
                        i += 1;
                        node_id = args.get(i).cloned().ok_or("missing --node-id value")?;
                        explicit_node_id = true;
                    }
                    "--provider" => {
                        i += 1;
                        pub_meta.provider_slug =
                            Some(args.get(i).cloned().ok_or("missing --provider slug")?);
                    }
                    "--region" => {
                        i += 1;
                        pub_meta.region_code =
                            Some(args.get(i).cloned().ok_or("missing --region code")?);
                    }
                    "--billing-cycle" => {
                        i += 1;
                        pub_meta.billing_cycle = Some(parse_billing_cycle(
                            args.get(i).ok_or("missing --billing-cycle value")?,
                        )?);
                    }
                    "--annual-cost-cents" => {
                        i += 1;
                        pub_meta.annual_cost_cents = Some(
                            args.get(i)
                                .ok_or("missing --annual-cost-cents integer")?
                                .parse()
                                .map_err(|_| "invalid --annual-cost-cents integer")?,
                        );
                    }
                    "--cloud-url" => {
                        i += 1;
                        cloud_url = Some(args.get(i).cloned().ok_or("missing --cloud-url URL")?);
                    }
                    "--state-dir" => {
                        i += 1;
                        state_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --state-dir path")?,
                        ));
                    }
                    "--tz-offset" => {
                        i += 1;
                        cli_tz_offset =
                            Some(args.get(i).cloned().ok_or("missing --tz-offset value")?);
                    }
                    "--local-tz" => use_local_tz = true,
                    "--dry-run" | "--preview-upload" => dry_run = true,
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for publish: '{other}'")),
                }
                i += 1;
            }

            if offline_forced && !dry_run {
                return Err(
                    "[offline-veto] cannot combine --offline / BARIC_OFFLINE=1 with `baric publish` (use `--dry-run` / `--preview-upload` for local offline payload inspection)"
                        .to_string(),
                );
            }
            if with_yabs_opt.is_some() && from_yabs_opt.is_some() {
                return Err("pass either --with-yabs or --from-yabs, not both".to_string());
            }
            let source_count = usize::from(session_opt.is_some())
                + usize::from(evidence_opt.is_some())
                + usize::from(do_sweep)
                + usize::from(remote_node_opt.is_some())
                + usize::from(from_yabs_opt.is_some());
            if source_count > 1 {
                return Err(
                    "pass at most one primary source (--session, --evidence, --sweep, --from-yabs, or --remote-node) to `baric publish`"
                        .to_string(),
                );
            }
            if with_yabs_opt.is_some() && remote_node_opt.is_some() {
                return Err("cannot combine --with-yabs with --remote-node".to_string());
            }

            let now_ts = now_unix_secs();
            let tz_offset_mins = resolve_cli_tz_offset_mins(
                cli_tz_offset.as_deref(),
                use_local_tz,
                env_tz_offset.as_deref(),
                now_ts,
            )?;
            let target_cloud = cloud_url.as_deref().unwrap_or(DEFAULT_BARIC_CLOUD_URL);

            // YABS Compatibility Bridge (`POST /v1/compat/yabs`)
            if let Some(yabs_path) = from_yabs_opt.or(with_yabs_opt) {
                let node_override = if explicit_node_id {
                    Some(node_id.as_str())
                } else {
                    None
                };
                let (yabs_rep, yabs_summary, scrubbed_yabs_val) =
                    load_and_translate_yabs_file(&yabs_path, node_override)?;

                let (bundle_opt, report_opt, label_node_id) = if let Some(ev_path) = evidence_opt {
                    let (mut b_opt, mut r_opt, ev_nid) = parse_evidence_file(&ev_path)?;
                    if let Some(ref mut b) = b_opt {
                        b.attach_yabs_compat(yabs_summary.clone())?;
                    }
                    if let Some(ref mut r) = r_opt {
                        r.attach_yabs_compat(yabs_summary);
                    }
                    (b_opt, r_opt, ev_nid)
                } else if do_sweep {
                    let mut cfg = if fast {
                        BenchBudgetConfig::fast()
                    } else {
                        BenchBudgetConfig::standard()
                    };
                    if let Some(wd) = work_dir_opt {
                        cfg.work_dir = wd;
                    }
                    cfg.force_when_busy = force;
                    cfg.apply_feature_flags(&ff);
                    let mut report = run_full_sweep(&node_id, &cfg);
                    if let Some(reason) = report
                        .benchmarks
                        .as_ref()
                        .and_then(|s| s.receipt.circuit_breaker_tripped.as_deref())
                    {
                        eprintln!(
                            "[idle-guard] Active micro-benchmarks skipped ({reason}); re-run with `--force` to override on active hosts."
                        );
                    }
                    report.attach_yabs_compat(yabs_summary);
                    let nid = report.node_id.clone();
                    (None, Some(report), nid)
                } else if let Some(sess) = session_opt {
                    let store =
                        StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
                    let mut bundle =
                        store.synthesize_session_bundle_with_tz(&sess, now_ts, tz_offset_mins)?;
                    bundle.attach_yabs_compat(yabs_summary)?;
                    let nid = bundle.node_id.clone();
                    (Some(bundle), None, nid)
                } else {
                    let nid = yabs_rep.node_id.clone();
                    (None, None, nid)
                };

                let yreq = CloudYabsCompatPublishRequest {
                    node_id: Some(label_node_id.clone()),
                    provider_slug: pub_meta.provider_slug,
                    region_code: pub_meta.region_code,
                    billing_cycle: pub_meta.billing_cycle,
                    annual_cost_cents: pub_meta.annual_cost_cents,
                    yabs: scrubbed_yabs_val,
                    bundle: bundle_opt,
                    report: report_opt,
                };
                if dry_run {
                    let sanitized = sanitize_yabs_compat_publish_request(&yreq)?;
                    let wire_str = serde_json::to_string(&sanitized)
                        .map_err(|e| format!("failed to serialize preview payload: {e}"))?;
                    let base = normalize_cloud_base_url(target_cloud);
                    let preview = serde_json::json!({
                        "dry_run": true,
                        "allowlist_schema": baric_core::PUBLIC_SHARE_ALLOWLIST_VERSION,
                        "active_network_planes": ["public_redacted_share"],
                        "method": "POST",
                        "target_url": format!("{base}/v1/compat/yabs"),
                        "wire_payload_bytes": wire_str.len(),
                        "payload_digest_fnv64": baric_core::fnv1a64_hex(wire_str.as_bytes()),
                        "upload_payload_preview": sanitized,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&preview).unwrap_or_default()
                    );
                    return Ok(());
                }
                let receipt = publish_yabs_compat_share(target_cloud, &yreq, 10_000)?;
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&receipt).unwrap_or_default()
                    );
                } else {
                    print!(
                        "{}",
                        render_cloud_share_receipt(&receipt, target_cloud, &label_node_id)
                    );
                }
                return Ok(());
            }

            let (req, label_node_id) = if let Some(remote_id) = remote_node_opt {
                (
                    CloudPublishRequest {
                        node_id: Some(remote_id.clone()),
                        provider_slug: pub_meta.provider_slug,
                        region_code: pub_meta.region_code,
                        billing_cycle: pub_meta.billing_cycle,
                        annual_cost_cents: pub_meta.annual_cost_cents,
                        bundle: None,
                        report: None,
                    },
                    remote_id,
                )
            } else if let Some(ev_path) = evidence_opt {
                let (bundle_opt, rep_opt, ev_node_id) = parse_evidence_file(&ev_path)?;
                (
                    CloudPublishRequest {
                        node_id: None,
                        provider_slug: pub_meta.provider_slug,
                        region_code: pub_meta.region_code,
                        billing_cycle: pub_meta.billing_cycle,
                        annual_cost_cents: pub_meta.annual_cost_cents,
                        bundle: bundle_opt,
                        report: rep_opt,
                    },
                    ev_node_id,
                )
            } else if do_sweep {
                let mut cfg = if fast {
                    BenchBudgetConfig::fast()
                } else {
                    BenchBudgetConfig::standard()
                };
                if let Some(wd) = work_dir_opt {
                    cfg.work_dir = wd;
                }
                cfg.force_when_busy = force;
                cfg.apply_feature_flags(&ff);
                let report = run_full_sweep(&node_id, &cfg);
                if let Some(reason) = report
                    .benchmarks
                    .as_ref()
                    .and_then(|s| s.receipt.circuit_breaker_tripped.as_deref())
                {
                    eprintln!(
                        "[idle-guard] Active micro-benchmarks skipped ({reason}); re-run with `--force` to override on active hosts."
                    );
                }
                let nid = report.node_id.clone();
                (
                    CloudPublishRequest {
                        node_id: None,
                        provider_slug: pub_meta.provider_slug,
                        region_code: pub_meta.region_code,
                        billing_cycle: pub_meta.billing_cycle,
                        annual_cost_cents: pub_meta.annual_cost_cents,
                        bundle: None,
                        report: Some(report),
                    },
                    nid,
                )
            } else if let Some(sess) = session_opt {
                let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
                let bundle =
                    store.synthesize_session_bundle_with_tz(&sess, now_ts, tz_offset_mins)?;
                let nid = bundle.node_id.clone();
                (
                    CloudPublishRequest {
                        node_id: None,
                        provider_slug: pub_meta.provider_slug,
                        region_code: pub_meta.region_code,
                        billing_cycle: pub_meta.billing_cycle,
                        annual_cost_cents: pub_meta.annual_cost_cents,
                        bundle: Some(bundle),
                        report: None,
                    },
                    nid,
                )
            } else {
                let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
                let sessions = store.list_sessions().unwrap_or_default();
                if sessions.iter().any(|s| s == "default") {
                    let bundle = store.synthesize_session_bundle_with_tz(
                        "default",
                        now_ts,
                        tz_offset_mins,
                    )?;
                    let nid = bundle.node_id.clone();
                    (
                        CloudPublishRequest {
                            node_id: None,
                            provider_slug: pub_meta.provider_slug,
                            region_code: pub_meta.region_code,
                            billing_cycle: pub_meta.billing_cycle,
                            annual_cost_cents: pub_meta.annual_cost_cents,
                            bundle: Some(bundle),
                            report: None,
                        },
                        nid,
                    )
                } else {
                    eprintln!(
                        "[publish] No staged watch session specified; publishing passive host snapshot (pass `--sweep` for active benchmarks or `--session <ID>`)."
                    );
                    let rep = collect_passive_evidence(&node_id, 120);
                    let nid = rep.node_id.clone();
                    (
                        CloudPublishRequest {
                            node_id: None,
                            provider_slug: pub_meta.provider_slug,
                            region_code: pub_meta.region_code,
                            billing_cycle: pub_meta.billing_cycle,
                            annual_cost_cents: pub_meta.annual_cost_cents,
                            bundle: None,
                            report: Some(rep),
                        },
                        nid,
                    )
                }
            };

            if dry_run {
                let sanitized = sanitize_cloud_publish_request(&req)?;
                let wire_str = serde_json::to_string(&sanitized)
                    .map_err(|e| format!("failed to serialize preview payload: {e}"))?;
                let base = normalize_cloud_base_url(target_cloud);
                let preview = serde_json::json!({
                    "dry_run": true,
                    "allowlist_schema": baric_core::PUBLIC_SHARE_ALLOWLIST_VERSION,
                    "active_network_planes": ["public_redacted_share"],
                    "method": "POST",
                    "target_url": format!("{base}/v1/share/bundles"),
                    "wire_payload_bytes": wire_str.len(),
                    "payload_digest_fnv64": baric_core::fnv1a64_hex(wire_str.as_bytes()),
                    "upload_payload_preview": sanitized,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&preview).unwrap_or_default()
                );
                return Ok(());
            }
            let receipt = publish_cloud_share(target_cloud, &req, 10_000)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&receipt).unwrap_or_default()
                );
            } else {
                print!(
                    "{}",
                    render_cloud_share_receipt(&receipt, target_cloud, &label_node_id)
                );
            }
            Ok(())
        }
        "schedule" => {
            let mut mode = "systemd-user".to_string();
            let mut session_id = "watch24h".to_string();
            let mut node_id = "local-node".to_string();
            let mut interval_mins = 15u32;
            let mut with_sweep = false;
            let mut binary_override: Option<PathBuf> = None;
            let mut install_user_systemd = false;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--mode" => {
                        i += 1;
                        mode = args.get(i).cloned().ok_or("missing --mode value")?;
                    }
                    "--session" => {
                        i += 1;
                        session_id = args.get(i).cloned().ok_or("missing --session value")?;
                    }
                    "--node-id" => {
                        i += 1;
                        node_id = args.get(i).cloned().ok_or("missing --node-id value")?;
                    }
                    "--interval-mins" => {
                        i += 1;
                        interval_mins = args
                            .get(i)
                            .ok_or("missing --interval-mins integer")?
                            .parse()
                            .map_err(|_| "invalid --interval-mins integer")?;
                    }
                    "--with-sweep" => with_sweep = true,
                    "--binary" => {
                        i += 1;
                        binary_override =
                            Some(PathBuf::from(args.get(i).ok_or("missing --binary path")?));
                    }
                    "--install-user-systemd" => install_user_systemd = true,
                    other => return Err(format!("unknown flag for schedule: '{other}'")),
                }
                i += 1;
            }

            let bin_path = match binary_override {
                Some(p) => p,
                None => std::env::current_exe()
                    .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/baric")),
            };

            match mode.as_str() {
                "systemd-user" | "systemd" => {
                    let clean_sess = validate_safe_token("session_id", &session_id)?;
                    let (svc, tmr) = render_systemd_user_units_with_opts(
                        &bin_path,
                        &clean_sess,
                        &node_id,
                        interval_mins,
                        with_sweep,
                    )?;
                    if install_user_systemd {
                        let base_cfg = std::env::var("XDG_CONFIG_HOME")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from)
                            .or_else(|| {
                                std::env::var("HOME")
                                    .ok()
                                    .filter(|s| !s.trim().is_empty())
                                    .map(|h| PathBuf::from(h).join(".config"))
                            })
                            .ok_or(
                                "cannot resolve user systemd directory without XDG_CONFIG_HOME or HOME",
                            )?;
                        let unit_dir = base_cfg.join("systemd").join("user");
                        fs::create_dir_all(&unit_dir)
                            .map_err(|e| format!("failed to create {unit_dir:?}: {e}"))?;
                        let svc_path = unit_dir.join(format!("baric-watch-{clean_sess}.service"));
                        let tmr_path = unit_dir.join(format!("baric-watch-{clean_sess}.timer"));
                        for (p, body) in [(&svc_path, &svc), (&tmr_path, &tmr)] {
                            let mut f = OpenOptions::new()
                                .create(true)
                                .truncate(true)
                                .write(true)
                                .mode(0o600)
                                .open(p)
                                .map_err(|e| format!("failed to write {p:?}: {e}"))?;
                            f.write_all(body.as_bytes())
                                .map_err(|e| format!("failed to write {p:?}: {e}"))?;
                        }
                        println!(
                            "# Installed user-space units (0 /etc changes):\n#   {}\n#   {}\n# Activate with:\nsystemctl --user daemon-reload && systemctl --user enable --now baric-watch-{clean_sess}.timer",
                            svc_path.display(),
                            tmr_path.display()
                        );
                    } else {
                        println!(
                            "# ~/.config/systemd/user/baric-watch-{clean_sess}.service\n{svc}\n# ~/.config/systemd/user/baric-watch-{clean_sess}.timer\n{tmr}"
                        );
                    }
                }
                "cron" | "crontab" => {
                    let line = render_user_crontab_line_with_opts(
                        Path::new(&bin_path),
                        &session_id,
                        &node_id,
                        interval_mins,
                        with_sweep,
                    )?;
                    println!("{line}");
                }
                other => {
                    return Err(format!(
                        "unsupported --mode '{other}' (expected: systemd-user|cron)"
                    ));
                }
            }
            Ok(())
        }
        "purge" => {
            let mut state_dir_opt: Option<PathBuf> = None;
            let mut as_json = false;

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--state-dir" => {
                        i += 1;
                        state_dir_opt = Some(PathBuf::from(
                            args.get(i).ok_or("missing --state-dir path")?,
                        ));
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for purge: '{other}'")),
                }
                i += 1;
            }

            let store = StagedJournalStore::new(resolve_state_dir(state_dir_opt.as_deref()));
            let reclaimed = store.purge()?;
            if as_json {
                let res = serde_json::json!({
                    "purged": true,
                    "state_dir": store.state_dir(),
                    "reclaimed_bytes": reclaimed,
                });
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else {
                let msg = format!(
                    "Purged Baric user state directory {:?} ({reclaimed} B reclaimed)\n",
                    store.state_dir()
                );
                print!("{}", redact_public_text(&msg));
            }
            Ok(())
        }
        "replay" => {
            let mut evidence_path: Option<PathBuf> = None;
            let mut from_yabs_path: Option<PathBuf> = None;
            let mut with_yabs_path: Option<PathBuf> = None;
            let mut preserve_bundle_json = false;
            let mut share = ShareFormat::Terminal;
            let mut cloud_url: Option<String> = None;
            let mut otlp_ep: Option<String> = None;
            let mut export_otlp = false;
            let mut pub_meta = PublishMetaFlags::default();

            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--evidence" => {
                        i += 1;
                        evidence_path = Some(PathBuf::from(
                            args.get(i).ok_or("missing --evidence file path")?,
                        ));
                    }
                    "--from-yabs" => {
                        i += 1;
                        from_yabs_path = Some(PathBuf::from(
                            args.get(i).ok_or("missing --from-yabs file path")?,
                        ));
                    }
                    "--with-yabs" => {
                        i += 1;
                        with_yabs_path = Some(PathBuf::from(
                            args.get(i).ok_or("missing --with-yabs file path")?,
                        ));
                    }
                    "--bundle" => preserve_bundle_json = true,
                    "--export-otlp" => export_otlp = true,
                    "--json" => share = ShareFormat::Json,
                    "--share" => {
                        i += 1;
                        share = ShareFormat::parse(args.get(i).ok_or("missing --share format")?)?;
                    }
                    "--cloud-url" => {
                        i += 1;
                        cloud_url = Some(args.get(i).cloned().ok_or("missing --cloud-url URL")?);
                    }
                    "--otlp-endpoint" => {
                        i += 1;
                        otlp_ep = Some(args.get(i).cloned().ok_or("missing --otlp-endpoint URL")?);
                    }
                    "--publish" => pub_meta.publish = true,
                    "--provider" => {
                        i += 1;
                        pub_meta.provider_slug =
                            Some(args.get(i).cloned().ok_or("missing --provider slug")?);
                    }
                    "--region" => {
                        i += 1;
                        pub_meta.region_code =
                            Some(args.get(i).cloned().ok_or("missing --region code")?);
                    }
                    "--billing-cycle" => {
                        i += 1;
                        pub_meta.billing_cycle = Some(parse_billing_cycle(
                            args.get(i).ok_or("missing --billing-cycle value")?,
                        )?);
                    }
                    "--annual-cost-cents" => {
                        i += 1;
                        pub_meta.annual_cost_cents = Some(
                            args.get(i)
                                .ok_or("missing --annual-cost-cents integer")?
                                .parse()
                                .map_err(|_| "invalid --annual-cost-cents integer")?,
                        );
                    }
                    other => return Err(format!("unknown flag for replay: '{other}'")),
                }
                i += 1;
            }

            if evidence_path.is_some() && from_yabs_path.is_some() {
                return Err(
                    "pass either --evidence or --from-yabs to `baric replay`, not both".to_string(),
                );
            }
            if from_yabs_path.is_some() && with_yabs_path.is_some() {
                return Err(
                    "pass either --from-yabs or --with-yabs to `baric replay`, not both"
                        .to_string(),
                );
            }
            let mut yabs_wire_for_publish: Option<(serde_json::Value, bool)> = None;
            let mut loaded_bundle: Option<BaricBundleV1> = None;
            let mut report: EvidenceReport = if let Some(ypath) = from_yabs_path {
                let (rep, _, scrubbed_val) = load_and_translate_yabs_file(&ypath, None)?;
                yabs_wire_for_publish = Some((scrubbed_val, false));
                rep
            } else {
                let path = evidence_path.ok_or(
                    "baric replay requires --evidence <report.v1.json|bundle.v1.json> or --from-yabs <yabs.json>",
                )?;
                let (bundle_opt, rep_opt, _) = parse_evidence_file(&path)?;
                match (bundle_opt, rep_opt) {
                    (Some(b), _) => {
                        let projected = b.project_to_report_v1()?;
                        loaded_bundle = Some(b);
                        projected
                    }
                    (None, Some(rep)) => rep,
                    (None, None) => unreachable!(),
                }
            };
            if preserve_bundle_json && loaded_bundle.is_none() {
                return Err(
                    "--bundle requires a `baric.bundle.v1` input file in `baric replay --evidence`"
                        .to_string(),
                );
            }
            if let Some(ypath) = with_yabs_path {
                let (_, summary, scrubbed_val) = load_and_translate_yabs_file(&ypath, None)?;
                if let Some(ref mut b) = loaded_bundle {
                    b.attach_yabs_compat(summary)?;
                    report = b.project_to_report_v1()?;
                } else {
                    report.attach_yabs_compat(summary);
                }
                yabs_wire_for_publish = Some((scrubbed_val, true));
            }

            let replay_net_requested =
                export_otlp || otlp_ep.is_some() || pub_meta.publish || cloud_url.is_some();
            if offline_forced && replay_net_requested {
                return Err(
                    "[offline-veto] cannot combine --offline / BARIC_OFFLINE=1 with --publish, --export-otlp, --cloud-url, or --otlp-endpoint on `baric replay`"
                        .to_string(),
                );
            }
            if export_otlp && otlp_ep.is_none() {
                otlp_ep = env_non_empty("OTEL_EXPORTER_OTLP_ENDPOINT");
                if otlp_ep.is_none() {
                    return Err(
                        "--export-otlp requires --otlp-endpoint <URL> or OTEL_EXPORTER_OTLP_ENDPOINT"
                            .to_string(),
                    );
                }
            }
            let replay_share_cloud = if pub_meta.publish {
                Some(
                    cloud_url
                        .clone()
                        .or_else(|| env_non_empty("BARIC_CLOUD_URL"))
                        .unwrap_or_else(|| DEFAULT_BARIC_CLOUD_URL.to_string()),
                )
            } else {
                None
            };
            let replay_auth_origin = cloud_url
                .clone()
                .or_else(|| env_non_empty("BARIC_CLOUD_URL"));
            if otlp_ep.is_some()
                && yabs_wire_for_publish
                    .as_ref()
                    .is_none_or(|(_, has_baric_ev)| *has_baric_ev)
            {
                maybe_push_telemetry(
                    &report,
                    replay_auth_origin.as_deref(),
                    otlp_ep.as_deref(),
                    None,
                    &ff,
                )?;
            }

            if let Some(ref b) = loaded_bundle {
                if share == ShareFormat::Json {
                    if preserve_bundle_json {
                        print!("{}", render_bundle(b, ShareFormat::Json));
                    } else {
                        print!("{}", render_report(&report, ShareFormat::Json));
                    }
                } else {
                    print!("{}", render_bundle(b, share));
                }
            } else {
                print!("{}", render_report(&report, share));
            }

            let rep_node_id = report.node_id.clone();
            if pub_meta.publish
                && let Some((scrubbed_yabs, include_baric_report)) = yabs_wire_for_publish
            {
                let target_cloud = replay_share_cloud
                    .as_deref()
                    .unwrap_or(DEFAULT_BARIC_CLOUD_URL);
                let yreq = CloudYabsCompatPublishRequest {
                    node_id: Some(rep_node_id.clone()),
                    provider_slug: pub_meta.provider_slug.clone(),
                    region_code: pub_meta.region_code.clone(),
                    billing_cycle: pub_meta.billing_cycle.clone(),
                    annual_cost_cents: pub_meta.annual_cost_cents,
                    yabs: scrubbed_yabs,
                    bundle: loaded_bundle,
                    report: if include_baric_report {
                        Some(report)
                    } else {
                        None
                    },
                };
                let receipt = publish_yabs_compat_share(target_cloud, &yreq, 10_000)?;
                eprint!(
                    "\n{}",
                    render_cloud_share_receipt(&receipt, target_cloud, &rep_node_id)
                );
            } else if let Some(b) = loaded_bundle {
                publish_inline_to_stderr(
                    replay_share_cloud.as_deref(),
                    &pub_meta,
                    &rep_node_id,
                    Some(b),
                    None,
                )?;
            } else {
                publish_inline_to_stderr(
                    replay_share_cloud.as_deref(),
                    &pub_meta,
                    &rep_node_id,
                    None,
                    Some(report),
                )?;
            }
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}' (run `baric --help`)")),
    }
}

fn main() {
    if let Err(err) = run() {
        let code = if err.starts_with("[offline-veto]") {
            2
        } else {
            1
        };
        eprintln!("error: {err}");
        std::process::exit(code);
    }
}
