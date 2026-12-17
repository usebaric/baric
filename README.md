# Baric (`baric`)

Unprivileged **Linux** compute capability & pressure diagnostics across VPS, VDS, bare metal, containers, and cloud sandboxes — measuring what workloads can actually use, what limits they encounter, and how conditions change over time, bounded strictly by evidence observable at the execution boundary (zero-write Tier-0 posture, bounded unlinked temp-I/O Tier-1 sweeps, longitudinal evening-peak tracking, OpenTelemetry `OTLP/HTTP` export, and 46-app `awesome-selfhosted` workload fit planning).

> **Supported Environments**: Linux (`x86_64` static `musl` binary; `aarch64` source-ready; Kernel `>= 5.4` full telemetry, `3.2 – 4.19` baseline fallback; Cloud Sandboxes supported with honest masked-signal reporting; macOS, Windows/WSL2 & iOS not supported). See **[`docs/supported-environments.md`](docs/supported-environments.md)** for the full OS, kernel, virtualization, container, and sandbox matrix.

## Install (Zero Root / Zero `sudo`)

Installs the SHA-256 verified static `musl` Linux binary directly into `~/.local/bin/baric`:

```bash
curl -fsSL https://baric.app/sh | sh
```

Or download release tarballs and `SHA256SUMS` directly from [`github.com/usebaric/baric/releases`](https://github.com/usebaric/baric/releases).

## Why Baric

- **Honest Tri-State Kernel Semantics (`Observed | Unknown | Unsupported`)**: Never fakes `0.0%` when `LXC`/`OpenVZ` masks `/proc/pressure/*`, `fuse.lxcfs` overlays `/proc/*`, or hypervisors omit `virtio_balloon`.
- **Container Quota vs. Hypervisor Contention (`8-Way VirtKind` Matrix)**: Separates local Docker/systemd `cgroup v2` throttling (`cpu.max`, `nr_throttled`, isolated `memory.events.local`) from shared hypervisor vCPU `steal` (`%st`) and dedicated bare-metal thermal/clock downscaling across `KVM`, `VMware`, `Xen`, `Hyper-V`, `LXC`, `OpenVZ`, `VDS`, and `DedicatedBareMetal`.
- **Three-Tier Operational Doctrine**:
  - **Tier 0 (`baric check`)**: `< 200ms`, `0 B` disk/network read-only kernel & mount hazard posture (`ATTR-STORAGE-NETFS-DB-HAZARD` hang-proof `NFS`/`FUSE` guard).
  - **Tier 1 (`baric sweep`)**: `PSI <= 2%` idle circuit breaker + `nice 19` deadline-bounded micro-probes — Meta `WDLBench`-inspired **`wdl_compute`** (`memcpy`, keyed hash, LZ log compression, RFC 8439 `ChaCha20`), `resctl-bench`-style **`tx_storage` Read-under-Write interference** (`4K fdatasync` + `O_DIRECT` QD1 read amplification), `sustained_burst`, `sched_jitter`, `media_capability` (`R_OK|W_OK` `/dev/dri` & `/dev/nvidia0`), and `< 4 KiB` `net_path` — backed by an auditable `ResourceBudgetReceipt`.
  - **Tier 2 (`baric watch`, `baric analyze`, `baric net`, `baric schedule`, `baric purge`)**: User-space `8 MiB` ring-compacted longitudinal journal (`0` `/etc` writes), evening-peak degradation attribution (`ATTR-WATCH-EVENING-DEGRADATION`), protocol-exact dual-stack (`IPv4`/`IPv6`) endpoint probes (`reddit_anon`, `gemini_api`, opt-in `youtube_innertube` via `--ff +net.youtube_innertube`), and zero-root `IP_RECVERR` China 3-carrier return-route backbone classification (`CN2_GIA`, `CUII_9929`, `CMIN2`, `163`, `4837`, `CMI`).
- **46-App `awesome-selfhosted` Catalog (`10 Archetypes`)**: Evaluates single workloads and multi-container **Combo Stacks** (`baric.stack_fit_model.v1`) against effective cgroup RAM/vCPU limits and measured `fdatasync` tail latency.
- **Default Zero-Network Local Execution & Client-Side Public Redaction**: `check`, `sweep`, `schedule`, and `mcp` emit `0 B` outbound by default (`--offline` / `BARIC_OFFLINE=1` fail-closed veto); `baric publish` scrubs hostnames, `boot_id`, custom mount/cgroup paths, and IP literals on the client before upload (`--dry-run` / `--preview-upload`).

## CLI Quick Reference

```bash
# 1. Tier-0 zero-write passive kernel & mount posture (~120ms)
baric check

# 2. Preview or execute Tier-1 bounded sweep + emit redacted forum report (terminal|markdown|nodeseek|let|json)
baric sweep --dry-run
baric sweep --out report.v1.json --share nodeseek

# 3. Tier-2 dual-stack endpoint & return-route diagnostics (with optional volatile YouTube feature flag)
baric ff list
baric net
baric net --ff +net.youtube_innertube

# 4. Longitudinal user-space watch, bundle synthesis & hardened systemd --user / cron schedule generation
baric watch --interval-secs 60 --samples 30
baric analyze --out bundle.v1.json
baric schedule --mode systemd-user --interval-mins 15

# 5. Browse the 46-app awesome-selfhosted catalog & evaluate a multi-app Combo Stack
baric catalog
baric fit --stack caddy,vaultwarden,immich-lite-external-ml,freshrss

# 6. Pre-flight upload preview & one-step redacted Share Wall publishing (`baric.app/r/<id>`)
baric publish --dry-run --session default
baric sweep --fast --publish --provider hetzner --region nrt --billing-cycle annual --annual-cost-cents 1900
baric publish --session default --provider netcup --region nue

# 7. Explicit Fleet Cloud / OTLP export (`--sync-cloud` / `--export-otlp` / `--otlp-endpoint`) & state cleanup
BARIC_CLOUD_URL=https://api.usebaric.com BARIC_CLOUD_TOKEN=<token> baric analyze --session default --sync-cloud --publish
baric replay --evidence report.v1.json --otlp-endpoint http://127.0.0.1:4318
baric purge
```

## Local OpenTelemetry (`otelcol`) Verification

```bash
python3 scripts/mock-otelcol.py --port 4318 &
baric sweep --fast --otlp-endpoint http://127.0.0.1:4318
curl -s http://127.0.0.1:4318/_inspect | python3 -m json.tool
```

## AI Coding Agent Skill

Copy or symlink [`skills/baric-diagnostics`](skills/baric-diagnostics/SKILL.md) into `~/.agents/skills/baric-diagnostics` or `~/.claude/skills/baric-diagnostics` so local/SSH coding agents can triage build, container, and database stalls via `baric check --json` and `baric sweep --fast --share json`.

## License

Dual-licensed under **MIT OR Apache-2.0**.
