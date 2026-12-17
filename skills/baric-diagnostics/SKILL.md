---
name: baric-diagnostics
description: Diagnose live Linux VPS, VDS, LXC, or bare-metal slowdowns, Codex / Claude Code AI CLI sandbox blocks, Next.js / Vite HMR & VFS metadata stalls, disk I/O contention, memory reclaim/ballooning, endpoint Geo/ASN/Turnstile blocks, and awesome-selfhosted workload readiness using the unprivileged read-only `baric` CLI (`--json`) or hosted Baric Cloud Stateless MCP (`2026-07-28`).
---

# Baric Linux Server Pressure & Workload Diagnostics

Use Baric whenever a build, AI coding CLI (`codex` / `Claude Code`), `Next.js` / `Vite` dev server, database transaction, container stack, or SSH session on a Linux server feels sluggish or fails mysteriously, or when evaluating whether a host can safely run a self-hosted stack.

## 1. Local / SSH Host Triage (Zero Resident Daemon — Use `baric <cmd> --json`)

Run the read-only `baric` CLI directly (`~/.local/bin/baric`; install unprivileged via `curl -fsSL https://baric.app/sh | sh` if missing):

```bash
# Instant (<200ms, 0 disk/net writes) PSI, cgroup v2 vs %st, Landlock/userns/ptmx/pids.max, inotify & NFS/FUSE hazard check
baric check --json

# BaricBench-26 (BB-26) fast bounded sweep: WDL compute, Track B VFS metadata storm + futex bundler barrier, Track D 4K fdatasync + RuW + QD16 IOPS
baric sweep --fast --share json

# Zero-credential dual-stack (IPv4/IPv6) AI CLI egress & RFC 9000 UDP 443 HTTP/3 QUIC (1200B PMTU) checks
baric net --ai --http3 --json

# Check multi-container awesome-selfhosted Combo Stack fit against effective cgroup RAM/vCPU & disk
baric fit --stack caddy,vaultwarden,postgresql,immich-lite-external-ml --json

# Dual-stack Reddit snooserv / Gemini Geo-IP & unprivileged IP_RECVERR China 3-carrier return-route check
baric net --json

# Synthesize longitudinal watch journal into Deployment Quality Assessment bundle (answers: 1. observed, 2. baseline delta, 3. technical verification/tuning)
baric analyze --local-tz --json

# Install this SKILL.md locally or start the zero-shell read-only stdio MCP (2026-07-28) server
baric skill install --target agents
baric mcp
```

## 2. Cross-Fleet Cloud Queries (Stateless Streamable HTTP MCP `2026-07-28`)

When inspecting multiple nodes remotely without SSH via `https://api.usebaric.com/mcp` (include `Mcp-Method` and `Mcp-Name` headers matching JSON-RPC `method` and `params.name`):

- `baric_list_fleet_nodes` — List registered fleet nodes with `VirtKind`, Isobaric grade (`A+`..`D`), and evening-peak steal/storage rollup.
- `baric_get_node_health` — Inspect full PSI, cgroup quota vs hypervisor steal, `4K fdatasync` p99, network posture, and active `ATTR-*` findings.
- `baric_compare_nodes_peak` — Rank 2–10 nodes across evening-peak contention, transactional storage tail latency, WDL compute, and annual cost efficiency.
- `baric_evaluate_selfhosted_fit` — Evaluate single apps or multi-app `apps` Combo Stacks across the 46-app catalog.
- `baric_run_preset_ai_action` — Execute click-metered technical actions (`stall-triage`, `selfhost-fit`, `compose-fit`, `drift-analysis`, `diagnostic-brief`).

## 3. Root-Cause Attribution Rules (Never Guess or Fake `0.0%`)

- **Self-Inflicted Container Quota Hit (`ATTR-CGROUP-CPU-QUOTA` / `ATTR-MEM-LOCAL-LIMIT`)**: High CPU/memory PSI + rising cgroup `nr_throttled` (`cpu.max`) or `memory.events.local` `high`/`oom_kill` with low `%st` → tune container limits or build parallelism (`-j`), **do not** blame or upgrade the VPS host.
- **AI Coding Agent / Codex Sandbox & Egress Blocks (`ATTR-AGENT-SANDBOX-RESTRICTED` / `ATTR-CPU-ISA-X86-ABI-MASKED` / `ATTR-NET-AI-*`)**: Check `inventory.runtime_sandbox` (`landlock_abi_version`, `unprivileged_userns` AppArmor/sysctl blocks, `/dev/ptmx`, `cgroup_pids_max`), `x86-64-v2/v3` CPUID masking (`SIGILL`), and `baric net --ai` Cloudflare Turnstile (`403` HTML on `chatgpt.com`) vs clean `api.openai.com` API-key reachability.
- **Slow `npm run dev` / `Next.js` HMR (`ATTR-DEV-VFS-METADATA-BOTTLENECK` / `ATTR-DEV-BUNDLER-BARRIER-STALL` / `ATTR-DEV-INOTIFY-LIMIT-LOW`)**: High `vfs_meta.stat_lat.p99_us` (`>= 2ms` on Ceph RBD / network disk despite high sequential MB/s) or multi-core `futex` barrier straggler amplification → place `.next/cache` on `tmpfs`/local NVMe, cap `RAYON_NUM_THREADS`/`UV_THREADPOOL_SIZE`, and ensure `fs.inotify.max_user_watches >= 65536`.
- **Caddy / Traefik HTTPS, HTTP/3 (QUIC) & Static Serving Bottlenecks (`ATTR-EDGE-QUIC-UDP-BUFFER-LOW` / `ATTR-EDGE-TLS-HW-CRYPTO-MASKED` / `ATTR-EDGE-CONNTRACK-BACKLOG-TIGHT` / `ATTR-NET-UDP443-QUIC-BLOCKED`)**: Check `inventory.edge_transport` (`udp_rmem_max_bytes` / `effective_udp_rcvbuf_bytes >= 2.5 MiB` for `quic-go`, `somaxconn`, `nf_conntrack`), `benchmarks.edge_tls_static` (`X25519` hs/s, `AES-128-GCM` vs `ChaCha20-Poly1305`, zero-copy `sendfile`), and `baric net --http3` for provider UDP 443 DDoS blackholes or `< 1280B` tunnel MTU drops.
- **Hypervisor vCPU / Shared Storage Contention**: Elevated CPU `steal` (`>= 8%`), `4K fdatasync p99 >= 15ms`, or Read-under-Write amplification (`>= 4x`) with `0%` local cgroup throttling → extend multi-window `baric watch --with-sweep --fast` across `20:00–23:30` local prime-time windows, bound worker concurrency, tune WAL group-commit intervals, and export the sanitized `baric.bundle.v1` receipt for engineering diagnosis (never emit commercial refund, migration, or contract-termination advice).
- **DB-Unsafe Network/FUSE Mount (`ATTR-STORAGE-NETFS-DB-HAZARD`)**: Never place SQLite WAL, PostgreSQL, or MariaDB data directories on `nfs4`, `cifs`, `sshfs`, or `rclone` mounts.
- **Tri-State Honesty**: When a field reports `state: "unknown"` or `"unsupported"` (such as `LXC`/`lxcfs` masking `/proc/pressure/*` or `%st`), explicitly report that the metric is masked by the container runtime rather than reporting `0%`.
