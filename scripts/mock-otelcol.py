#!/usr/bin/env python3
"""
Mock OpenTelemetry Collector (`otelcol` OTLP/HTTP JSON receiver) for Baric E2E testing.

Implements:
  - POST /v1/metrics  -> validates ExportMetricsServiceRequest & OTel Protobuf-JSON rules
  - POST /v1/logs     -> validates ExportLogsServiceRequest & structured finding attributes
  - GET  /heartbeat   -> records external dead-man's-switch liveness pings
  - GET  /healthz     -> readiness probe
  - GET  /_inspect    -> returns aggregated telemetry stats & schema validation errors
  - POST /_shutdown   -> clean server shutdown for automated test suites
"""

import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class CollectorState:
    def __init__(self, expect_auth: str | None, simulate_partial_reject: int) -> None:
        self.lock = threading.Lock()
        self.expect_auth = expect_auth
        self.simulate_partial_reject = simulate_partial_reject
        self.metrics_requests = 0
        self.logs_requests = 0
        self.heartbeats = 0
        self.metric_names: list[str] = []
        self.total_datapoints = 0
        self.total_log_records = 0
        self.rule_ids: list[str] = []
        self.resource_attrs: dict[str, Any] = {}
        self.validation_errors: list[str] = []


def extract_any_value(val_obj: dict[str, Any], errors: list[str], ctx: str) -> Any:
    if not isinstance(val_obj, dict):
        errors.append(f"{ctx}: value must be an object")
        return None
    if "stringValue" in val_obj:
        if not isinstance(val_obj["stringValue"], str):
            errors.append(f"{ctx}: stringValue must be str")
        return val_obj["stringValue"]
    if "intValue" in val_obj:
        # OTLP Protobuf-JSON mandates decimal string encoding for int64
        iv = val_obj["intValue"]
        if not isinstance(iv, str) or not iv.lstrip("-").isdigit():
            errors.append(f"{ctx}: intValue must be decimal string in OTLP JSON, got {iv!r}")
            return iv
        return int(iv)
    if "doubleValue" in val_obj:
        return val_obj["doubleValue"]
    if "boolValue" in val_obj:
        if not isinstance(val_obj["boolValue"], bool):
            errors.append(f"{ctx}: boolValue must be bool")
        return val_obj["boolValue"]
    errors.append(f"{ctx}: unsupported AnyValue keys {list(val_obj.keys())}")
    return None


def validate_attributes(attrs: Any, errors: list[str], ctx: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(attrs, list):
        errors.append(f"{ctx}: attributes must be a list")
        return out
    for idx, item in enumerate(attrs):
        if not isinstance(item, dict) or "key" not in item or "value" not in item:
            errors.append(f"{ctx}[{idx}]: invalid KeyValue entry")
            continue
        out[item["key"]] = extract_any_value(item["value"], errors, f"{ctx}[{item['key']}]")
    return out


def validate_metrics_payload(payload: dict[str, Any], state: CollectorState) -> list[str]:
    errors: list[str] = []
    rm_list = payload.get("resourceMetrics")
    if not isinstance(rm_list, list) or not rm_list:
        return ["missing non-empty resourceMetrics array"]

    for rm_idx, rm in enumerate(rm_list):
        res = rm.get("resource", {})
        res_attrs = validate_attributes(res.get("attributes", []), errors, f"rm[{rm_idx}].resource")
        if res_attrs.get("service.name") != "baric":
            errors.append(f"expected service.name='baric', got {res_attrs.get('service.name')!r}")
        if "host.id" not in res_attrs or "host.type" not in res_attrs:
            errors.append("missing required OTel host.id or host.type resource attribute")

        with state.lock:
            state.resource_attrs.update(res_attrs)

        sm_list = rm.get("scopeMetrics", [])
        if not isinstance(sm_list, list) or not sm_list:
            errors.append(f"rm[{rm_idx}]: missing scopeMetrics")
            continue

        for sm in sm_list:
            for m in sm.get("metrics", []):
                m_name = m.get("name")
                if not isinstance(m_name, str) or not m_name:
                    errors.append("metric missing name")
                    continue
                container = m.get("gauge") or m.get("sum")
                if not isinstance(container, dict):
                    errors.append(f"metric {m_name}: expected gauge or sum object")
                    continue
                dps = container.get("dataPoints", [])
                if not isinstance(dps, list) or not dps:
                    errors.append(f"metric {m_name}: empty dataPoints")
                    continue
                for dp_idx, dp in enumerate(dps):
                    ts = dp.get("timeUnixNano")
                    if not isinstance(ts, str) or not ts.isdigit():
                        errors.append(f"metric {m_name} dp[{dp_idx}]: timeUnixNano must be uint64 string")
                    if "asInt" in dp:
                        if not isinstance(dp["asInt"], str) or not dp["asInt"].lstrip("-").isdigit():
                            errors.append(f"metric {m_name} dp[{dp_idx}]: asInt must be int64 string")
                    elif "asDouble" in dp:
                        if not isinstance(dp["asDouble"], (int, float)):
                            errors.append(f"metric {m_name} dp[{dp_idx}]: asDouble must be number")
                    else:
                        errors.append(f"metric {m_name} dp[{dp_idx}]: missing asInt/asDouble")
                    validate_attributes(dp.get("attributes", []), errors, f"{m_name}.dp[{dp_idx}]")

                with state.lock:
                    if m_name not in state.metric_names:
                        state.metric_names.append(m_name)
                    state.total_datapoints += len(dps)

    return errors


def validate_logs_payload(payload: dict[str, Any], state: CollectorState) -> list[str]:
    errors: list[str] = []
    rl_list = payload.get("resourceLogs")
    if not isinstance(rl_list, list) or not rl_list:
        return ["missing non-empty resourceLogs array"]

    for rl_idx, rl in enumerate(rl_list):
        res_attrs = validate_attributes(
            rl.get("resource", {}).get("attributes", []), errors, f"rl[{rl_idx}].resource"
        )
        if res_attrs.get("service.name") != "baric":
            errors.append("logs resource missing service.name='baric'")

        for sl in rl.get("scopeLogs", []):
            for rec_idx, rec in enumerate(sl.get("logRecords", [])):
                ts = rec.get("timeUnixNano")
                if not isinstance(ts, str) or not ts.isdigit():
                    errors.append(f"logRecord[{rec_idx}]: timeUnixNano must be uint64 string")
                attrs = validate_attributes(rec.get("attributes", []), errors, f"logRecord[{rec_idx}]")
                with state.lock:
                    state.total_log_records += 1
                    rule_id = attrs.get("baric.rule_id")
                    if isinstance(rule_id, str) and rule_id not in state.rule_ids:
                        state.rule_ids.append(rule_id)

    return errors


def make_handler(state: CollectorState):
    class OtlpHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep stdout/stderr quiet unless an error occurs
            return

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if state.expect_auth is None:
                return True
            got = self.headers.get("Authorization")
            if got != state.expect_auth:
                self._send_json(401, {"error": "unauthorized", "got": got})
                return False
            return True

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True, "collector": "mock-otelcol"})
                return
            if self.path.startswith("/heartbeat"):
                with state.lock:
                    state.heartbeats += 1
                self._send_json(200, {"ok": True, "heartbeats": state.heartbeats})
                return
            if self.path == "/_inspect":
                with state.lock:
                    snap = {
                        "metrics_requests": state.metrics_requests,
                        "logs_requests": state.logs_requests,
                        "heartbeats": state.heartbeats,
                        "metric_names": list(state.metric_names),
                        "total_datapoints": state.total_datapoints,
                        "total_log_records": state.total_log_records,
                        "rule_ids": list(state.rule_ids),
                        "resource_attrs": dict(state.resource_attrs),
                        "validation_errors": list(state.validation_errors),
                    }
                self._send_json(200, snap)
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path == "/_shutdown":
                self._send_json(200, {"shutting_down": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return

            if not self._check_auth():
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                with state.lock:
                    state.validation_errors.append(f"invalid JSON: {exc}")
                self._send_json(400, {"error": f"invalid JSON: {exc}"})
                return

            if self.path == "/v1/metrics":
                errs = validate_metrics_payload(payload, state)
                with state.lock:
                    state.metrics_requests += 1
                    state.validation_errors.extend(errs)
                if errs:
                    self._send_json(400, {"error": "otlp_metrics_schema_violation", "details": errs})
                    return
                if state.simulate_partial_reject > 0:
                    self._send_json(
                        200,
                        {
                            "partialSuccess": {
                                "rejectedDataPoints": str(state.simulate_partial_reject),
                                "errorMessage": "simulated collector rate cap",
                            }
                        },
                    )
                else:
                    self._send_json(200, {"partialSuccess": {}})
                return

            if self.path == "/v1/logs":
                errs = validate_logs_payload(payload, state)
                with state.lock:
                    state.logs_requests += 1
                    state.validation_errors.extend(errs)
                if errs:
                    self._send_json(400, {"error": "otlp_logs_schema_violation", "details": errs})
                    return
                self._send_json(200, {"partialSuccess": {}})
                return

            self._send_json(404, {"error": "unknown_otlp_route"})

    return OtlpHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Mock OpenTelemetry OTLP/HTTP Collector")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4318)
    parser.add_argument("--port-file", default=None)
    parser.add_argument("--expect-auth", default=None)
    parser.add_argument("--simulate-partial-reject", type=int, default=0)
    args = parser.parse_args()

    state = CollectorState(args.expect_auth, args.simulate_partial_reject)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    actual_port = server.server_address[1]

    if args.port_file:
        with open(args.port_file, "w", encoding="utf-8") as pf:
            pf.write(str(actual_port))

    print(f"[mock-otelcol] listening on http://{args.host}:{actual_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
