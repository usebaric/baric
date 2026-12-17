use crate::args::{env_non_empty, resolve_cli_tz_offset_mins};
use crate::{load_catalog, now_unix_secs, parse_evidence_file};
use baric_core::{
    EvidenceReport, WorkloadArchetype, evaluate_app_fit, evaluate_combo_stack,
    evaluate_full_catalog,
};
use baric_probe::{StagedJournalStore, collect_passive_evidence, resolve_state_dir};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

pub const LOCAL_MCP_PROTOCOL_VERSION: &str = "2026-07-28";

fn local_tools_manifest() -> Value {
    json!([
        {
            "name": "baric_check_host",
            "description": "Collect a zero-write, unprivileged read-only Linux server pressure and sandbox capability snapshot (report.v1 JSON: PSI, cgroup v2 vs %st, Landlock/userns/ptmx/pids.max, inotify, UDP rmem_max, and deterministic ATTR-* root-cause findings).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": {
                        "type": "string",
                        "description": "Optional logical node label (default: 'local-node')."
                    },
                    "window_ms": {
                        "type": "integer",
                        "minimum": 10,
                        "maximum": 2000,
                        "description": "Two-sample monotonic telemetry delta window in milliseconds (default: 100)."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "baric_evaluate_fit",
            "description": "Evaluate Can-It-Run suitability for a single awesome-selfhosted application, a multi-app Combo Stack, or all 46 apps against live effective cgroup RAM/vCPU/disk or a saved report.v1 / baric.bundle.v1 evidence file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app": {
                        "type": "string",
                        "description": "Single catalog app slug (e.g. 'vaultwarden', 'immich-full-ml', 'coding-agent-devbox')."
                    },
                    "stack": {
                        "type": "string",
                        "description": "Comma-separated multi-app Combo Stack slugs (e.g. 'caddy,vaultwarden,postgresql')."
                    },
                    "evidence_path": {
                        "type": "string",
                        "description": "Optional path to an existing report.v1 or baric.bundle.v1 JSON file (collects passive live snapshot when omitted)."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "baric_analyze_session",
            "description": "Synthesize a staged local watch journal session into a canonical baric.bundle.v1 (including neutral Deployment Quality Assessment across 20:00-23:30 prime-time windows).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "description": "Staged journal session ID (default: 'default')."
                    },
                    "state_dir": {
                        "type": "string",
                        "description": "Optional staged journal directory override."
                    },
                    "tz_offset": {
                        "type": "string",
                        "description": "Optional UTC offset for 20:00-23:30 prime-time classification (e.g. '+08:00', '-05:00', 'UTC')."
                    },
                    "local_tz": {
                        "type": "boolean",
                        "description": "Use host local timezone offset via localtime_r when true."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "baric_list_catalog",
            "description": "List curated awesome-selfhosted application profiles and RAM/vCPU/disk requirements across Baric's 10 workload archetypes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "archetype": {
                        "type": "string",
                        "description": "Optional workload archetype filter (e.g. 'coding_agent_sandbox', 'database_cache_search', 'lightweight_edge_proxy')."
                    }
                },
                "additionalProperties": false
            }
        }
    ])
}

fn tool_ok_value(payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    })
}

fn tool_err(msg: impl Into<String>) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": msg.into()
            }
        ],
        "isError": true
    })
}

fn opt_str_arg<'a>(args_obj: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let t = s.trim();
            Ok((!t.is_empty()).then_some(t))
        }
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn execute_local_tool_call(
    tool_name: &str,
    args_obj: &Value,
    state_dir_opt: Option<&Path>,
    profiles_dir_opt: Option<&PathBuf>,
) -> Value {
    if !args_obj.is_null() && !args_obj.is_object() {
        return tool_err("tools/call 'arguments' must be a JSON object");
    }
    match tool_name {
        "baric_check_host" => {
            let node_id = match opt_str_arg(args_obj, "node_id") {
                Ok(v) => v.unwrap_or("local-node"),
                Err(e) => return tool_err(e),
            };
            let window_ms = match args_obj.get("window_ms") {
                None | Some(Value::Null) => 100,
                Some(v) => match v.as_u64() {
                    Some(ms) => ms.clamp(10, 2_000),
                    None => return tool_err("argument 'window_ms' must be a positive integer"),
                },
            };
            let report = collect_passive_evidence(node_id, window_ms);
            tool_ok_value(&serde_json::to_value(&report).unwrap_or(Value::Null))
        }
        "baric_evaluate_fit" => {
            let single_app = match opt_str_arg(args_obj, "app") {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let stack_csv = match opt_str_arg(args_obj, "stack") {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let ev_path_opt = match opt_str_arg(args_obj, "evidence_path") {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            if single_app.is_some() && stack_csv.is_some() {
                return tool_err("pass either 'app' or 'stack' to baric_evaluate_fit, not both");
            }
            let catalog = match load_catalog(profiles_dir_opt) {
                Ok(c) => c,
                Err(e) => return tool_err(e),
            };
            let report: EvidenceReport = if let Some(ev_raw) = ev_path_opt {
                match parse_evidence_file(Path::new(ev_raw)) {
                    Ok((Some(b), _, _)) => match b.project_to_report_v1() {
                        Ok(r) => r,
                        Err(e) => return tool_err(e),
                    },
                    Ok((None, Some(r), _)) => r,
                    Ok((None, None, _)) => return tool_err("empty evidence payload"),
                    Err(e) => return tool_err(e),
                }
            } else {
                collect_passive_evidence("mcp-fit-check", 60)
            };

            if let Some(csv) = stack_csv {
                let slugs: Vec<&str> = csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                match evaluate_combo_stack(&report, &slugs, &catalog) {
                    Ok(rep) => tool_ok_value(&serde_json::to_value(&rep).unwrap_or(Value::Null)),
                    Err(e) => tool_err(e),
                }
            } else if let Some(slug) = single_app {
                let Some(app) = catalog.find_app(slug) else {
                    return tool_err(format!("unknown catalog app slug '{slug}'"));
                };
                let verdict =
                    evaluate_app_fit(&report, app, catalog.archetypes.get(&app.archetype));
                tool_ok_value(&serde_json::to_value(&verdict).unwrap_or(Value::Null))
            } else {
                let verdicts = evaluate_full_catalog(&report, &catalog);
                tool_ok_value(&serde_json::to_value(&verdicts).unwrap_or(Value::Null))
            }
        }
        "baric_analyze_session" => {
            let session_id = match opt_str_arg(args_obj, "session_id") {
                Ok(v) => v.unwrap_or("default"),
                Err(e) => return tool_err(e),
            };
            let cli_tz = match opt_str_arg(args_obj, "tz_offset") {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let local_tz = match args_obj.get("local_tz") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return tool_err("argument 'local_tz' must be a boolean"),
            };
            let now_ts = now_unix_secs();
            let env_tz = env_non_empty("BARIC_TZ_OFFSET");
            let tz_mins =
                match resolve_cli_tz_offset_mins(cli_tz, local_tz, env_tz.as_deref(), now_ts) {
                    Ok(m) => m,
                    Err(e) => return tool_err(e),
                };
            let call_state_dir = match opt_str_arg(args_obj, "state_dir") {
                Ok(v) => v.map(PathBuf::from),
                Err(e) => return tool_err(e),
            };
            let store = StagedJournalStore::new(resolve_state_dir(
                call_state_dir.as_deref().or(state_dir_opt),
            ));
            match store.synthesize_session_bundle_with_tz(session_id, now_ts, tz_mins) {
                Ok(bundle) => tool_ok_value(&serde_json::to_value(&bundle).unwrap_or(Value::Null)),
                Err(e) => tool_err(e),
            }
        }
        "baric_list_catalog" => {
            let raw_arch = match opt_str_arg(args_obj, "archetype") {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let arch_filter = match raw_arch {
                Some(raw) => match WorkloadArchetype::parse(raw) {
                    Some(a) => Some(a),
                    None => return tool_err(format!("unknown workload archetype '{raw}'")),
                },
                None => None,
            };
            let catalog = match load_catalog(profiles_dir_opt) {
                Ok(c) => c,
                Err(e) => return tool_err(e),
            };
            let apps: Vec<_> = catalog
                .apps
                .iter()
                .filter(|a| arch_filter.map(|f| a.archetype == f).unwrap_or(true))
                .collect();
            tool_ok_value(&serde_json::to_value(&apps).unwrap_or(Value::Null))
        }
        other => tool_err(format!("unknown Baric local MCP tool '{other}'")),
    }
}

/// Runs a zero-shell, read-only local `stdio` MCP (`2026-07-28`) JSON-RPC 2.0 server (`H10`).
pub fn run_mcp_stdio_command(args: &[String]) -> Result<(), String> {
    let mut state_dir_opt: Option<PathBuf> = None;
    let mut profiles_dir_opt: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                i += 1;
                state_dir_opt = Some(PathBuf::from(
                    args.get(i).ok_or("missing --state-dir path")?,
                ));
            }
            "--profiles-dir" => {
                i += 1;
                profiles_dir_opt = Some(PathBuf::from(
                    args.get(i).ok_or("missing --profiles-dir path")?,
                ));
            }
            other => return Err(format!("unknown flag for `baric mcp`: '{other}'")),
        }
        i += 1;
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("failed reading MCP stdin: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {e}")
                    }
                });
                writeln!(stdout, "{err_resp}")
                    .and_then(|_| stdout.flush())
                    .map_err(|ioe| format!("failed writing MCP stdout: {ioe}"))?;
                continue;
            }
        };

        let Some(obj) = parsed.as_object() else {
            let invalid_req = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: expected JSON-RPC 2.0 object"
                }
            });
            writeln!(stdout, "{invalid_req}")
                .and_then(|_| stdout.flush())
                .map_err(|ioe| format!("failed writing MCP stdout: {ioe}"))?;
            continue;
        };

        // JSON-RPC 2.0 notifications omit `"id"` and MUST NOT receive a response frame over stdio.
        let Some(req_id) = obj.get("id").cloned() else {
            continue;
        };

        let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": LOCAL_MCP_PROTOCOL_VERSION,
                    "serverInfo": {
                        "name": "baric-local-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": local_tools_manifest()
                }
            }),
            "tools/call" => {
                let params = parsed.get("params").unwrap_or(&Value::Null);
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    let bad = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": "missing string 'params.name' in tools/call"
                        }
                    });
                    writeln!(stdout, "{bad}")
                        .and_then(|_| stdout.flush())
                        .map_err(|ioe| format!("failed writing MCP stdout: {ioe}"))?;
                    continue;
                };
                let args_val = params.get("arguments").unwrap_or(&Value::Null);
                let result = execute_local_tool_call(
                    tool_name,
                    args_val,
                    state_dir_opt.as_deref(),
                    profiles_dir_opt.as_ref(),
                );
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result
                })
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: '{other}'")
                }
            }),
        };

        writeln!(stdout, "{response}")
            .and_then(|_| stdout.flush())
            .map_err(|ioe| format!("failed writing MCP stdout: {ioe}"))?;
    }

    Ok(())
}
