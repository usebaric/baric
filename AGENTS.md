# AGENTS.md — Baric Open-Source Workspace (`github.com/usebaric/baric`)

Guidelines for AI coding agents and contributors working on the open-source Baric Rust workspace.

## Workspace Architecture

- `crates/baric-core`: Zero-IO canonical data contracts (`report.v1`, `baric.fingerprint.v1`, `baric.journal.v1`, `baric.bundle.v1`, `baric.net_posture.v1`, `baric.flags.v1`), `TriState<T>` evidence model, 8-way `VirtKind`, 15 deterministic `ATTR-*` attribution rules, protocol-exact endpoint classifiers, OTLP/HTTP payload builders, and 46-app `awesome-selfhosted` compatibility evaluator.
- `crates/baric-probe`: Unprivileged Linux telemetry (`/proc/pressure/*`, cgroup v2 `cpu.max` / `memory.events.local`, `/proc/stat` steal, `fuse.lxcfs`, `virtio_balloon`, bare-metal thermal/frequency, 200ms hang-proof `statvfs` mount guard), Tier-1 bounded micro-benchmarks (`wdl_compute`, `tx_storage` Read-under-Write interference, `sustained_burst`, `sched_jitter`, `media_capability`, `net_path`) with `PSI <= 2%` idle circuit breaker & `nice 19`, user-space `8 MiB` ring-compacted `StagedJournalStore`, and unprivileged `IP_RECVERR` return-route probes.
- `crates/baric-cli`: Single static `musl` binary (`baric`) exposing `check`, `sweep`, `watch`, `analyze`, `net`, `schedule`, `purge`, `replay`, `catalog`, `fit`, `mcp`, `skill`, `ff`, and `version` (with `--ff` feature-flag overrides, zero-shell read-only local `stdio` MCP, and unified `redact_public_text` PII/IP output scrubbing).
- `profiles/`: Versioned TOML workload archetypes (`archetypes.toml`) and 46 curated self-hosted app profiles (`catalog.toml`).
- `skills/baric-diagnostics/`: Agent diagnostic skill (`SKILL.md`) guiding local/SSH coding agents to invoke `baric <cmd> --json` directly (no resident local `stdio` daemon required).

## Engineering Invariants

1. **Zero-Shell / Unprivileged Only**: Never add remote command execution, reverse shells, `sudo`/root escalation, `/etc` writes, or inbound listening sockets.
2. **Zero-IO Core (`baric-core`)**: `crates/baric-core` must remain 100% free of `std::fs`, `std::net`, `std::process`, and `libc::` calls (enforced in CI).
3. **Honest Telemetry (`TriState<T>`)**: Distinguish `Observed(val)`, `Unknown { reason }`, and `Unsupported { platform }` across `KVM`, `VMware`, `Xen`, `Hyper-V`, `LXC`, `OpenVZ`, `VDS`, and `DedicatedBareMetal`. Never substitute synthetic `0.0` for masked or missing kernel counters.
4. **Bounded Disk & CPU Safety**: Active micro-benchmarks must honor strict wall-clock deadlines, open unnamed `O_TMPFILE` / immediately-unlinked files before writing 1 byte for `SIGINT` safety, and emit an accurate `ResourceBudgetReceipt`.
5. **Reproducible Privacy-Safe Builds**: Preserve `--remap-path-prefix` in `.cargo/config.toml` and `strip = "symbols"` in release profile so compiled binaries never leak build-host user paths.

## Verification Commands

```bash
cargo clippy --workspace --all-targets -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace
```
