# Changelog

All notable changes to **Baric** (`usebaric/baric`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

> **Versioning Policy (Binary SemVer vs. Wire Schema Versions)**:
> - **Binary / Crate SemVer (`0.1.0`+)**: Governs CLI flags, exit codes, and Rust library APIs (`0.x.y` increments `MINOR` for breaking CLI/API changes and `PATCH` for backwards-compatible fixes/additions; `1.0.0+` follows strict `MAJOR.MINOR.PATCH`).
> - **Wire Contract Schemas (`report.v1`, `baric.fingerprint.v1`, `baric.journal.v1`, `baric.bundle.v1`, `baric.net_posture.v1`)**: Governed independently of binary patch releases; additive fields use `#[serde(default)]` so `0.1.x` probes remain wire-compatible with newer Cloud Workers and `baric replay`.

## [0.2.2] - 2026-12-17

### Changed
- **Shortlinks, Licensing & CLI/README Ergonomics**:
  - Updated canonical shortlink references to `/b/<id>` (aligning fallback OTLP/CLI URLs with `baric.app/b/<id>`).
  - Aligned `README.md` license notice to **Apache-2.0** only (matching `Cargo.toml` and `LICENSE`).
  - Simplified `README.md` and `baric net` top-level help by foregrounding `baric net` / `--ai` / `--http3` / `--cn-routes` and updating the `## Agent Skill` section to show `baric skill install` and `npx skills add usebaric/baric`.

## [0.2.1] - 2026-12-17

### Changed
- **Public Open-Source Distribution & Clean-Room Hygiene (`usebaric/baric`)**:
  - Updated workspace repository metadata to `https://github.com/usebaric/baric` and hardened standalone `OSS CI` / `OSS Release` workflows with `--locked` builds, verified `VENDOR-PIN` / `offline_conformance.json` checksum verification, `actions/setup-zig` SHA-256 verification, and public GitHub SLSA Build Provenance attestation.
  - Updated vendored `baric-net-measure` to `v0.1.0-alpha.8` (`adapter_parity.rs` clean public surface) and neutralized internal fixture/test labels (`lab-4c8g-agent-devbox.json`, `lab-canary-otlp`).

## [0.2.0] - 2026-12-16

### Security & Trust Boundary (`P0` Safe Onboarding, OTLP Plane Isolation & Share Redaction)
- **Strict Plane B (`--export-otlp`) vs. Plane C (`BARIC_CLOUD_URL`) Isolation**:
  - `baric replay --export-otlp` and `check` / `sweep` / `watch` / `analyze` no longer fall back to `BARIC_CLOUD_URL/v1/otlp` when `OTEL_EXPORTER_OTLP_ENDPOINT` is unset; missing collector configuration now fails explicitly with zero network sockets opened.
- **Public Share Free-Text Allowlist & Redaction (`baric.public_share.v1`)**:
  - Replaces raw `benchmarks.primitive_errors` and `ATTR-BENCH-PRIMITIVE-FAILED` free-text details with stable primitive reason codes on public share projection while keeping local evidence reports and offline `baric replay --evidence` verification intact.
  - Scrubs sensitive key/value markers (such as hardware serial tokens) and URL query parameter secrets across public share projections and YABS compatibility fields before serialization.

### Changed
- **Safe Local-First Onboarding Baseline**:
  - Aligns default post-install smoke checks to local zero-upload execution (`baric check`) and valid CLI quick-start examples (`baric check --json`, `baric watch --samples 1 --session day0`) while retaining explicit `--publish` opt-in.
- **v0.2.0 North Star & Multi-Substrate Baseline**:
  - Aligns monorepo and OSS workspace manifests to `0.2.0` alongside updated substrate portability documentation (`docs/supported-environments.md`).

## [0.1.6] - 2026-12-16

### Security & Trust Boundary (`P0` OSS Trust Boundary Remediation)
- **Four Explicit Network Authorization Planes & Zero Implicit Environment Export**:
  - Separates outbound traffic into four explicit opt-in planes: **Plane A** (Active Network Probe: `baric net`, `--with-net`, `--qualify-download-url`), **Plane B** (OTLP Export: `--export-otlp` / `--otlp-endpoint`), **Plane C** (Fleet Telemetry Sync: `--sync-cloud` / `--cloud-url` / `--heartbeat-url`), and **Plane D** (Public Redacted Share: `baric publish` / `--publish`).
  - Environment variables (`BARIC_CLOUD_URL`, `OTEL_EXPORTER_OTLP_ENDPOINT`) now configure endpoint URLs **only** and never trigger implicit outbound network requests without explicit CLI authorization flags.
- **Default Zero-Network Local Execution & Unified `--offline` / `BARIC_OFFLINE=1` Fail-Closed Veto**:
  - `baric sweep`, `baric schedule`, and `baric mcp` default to `0` outbound network bytes; `baric schedule` emits `--offline` by default unless explicit export flags are passed.
  - Enforces `--offline` and `BARIC_OFFLINE=1` (`exit 2` fail-closed before socket creation) uniformly across every subcommand, top-level alias (`baric --fast`, `baric --json`, `baric --dry-run`), `schedule`, and `baric mcp`.
- **Client-Side `baric.public_share.v1` Allowlist Scrubbing & Pre-Flight Upload Preview**:
  - Scrubs `node_id`/FQDNs, kernel `boot_id` UUIDs, non-system mount paths (preserving DB-backing mount classification across `/var/lib/...`, `/data/...`, and `/mnt/...`), device-mapper/LUKS volume names, container `cgroup_path` and `primary_disk.device` (across both top-level `telemetry` and nested `benchmarks.telemetry_during_sweep`), and IPv4/IPv6 literals (including `cn_return_routes[*].hops[*].hop_ip` and dual-stack probe error strings) **on the client before TLS serialization**.
  - Adds `baric publish --dry-run` / `--preview-upload` (printing the exact redacted wire JSON payload with zero sockets opened) and discloses exact active planes, target URLs, and upper-bound outbound byte budgets in `baric sweep --dry-run`.

### Fixed & Hardened (`baric-core`, `baric-probe`, `baric-cli`)
- **Raw Integer Precision, Directional Deficit Display & Unified `baric.stack_fit_model.v1` (`Q1`–`Q4`)**:
  - Preserves raw `u64` integer bytes and microseconds across storage, workload gates, and threshold comparisons, rounding strictly at human presentation boundaries with explicit directional deficit annotations (`9.99 GiB (5.12 MiB below 10 GiB)`) to eliminate boundary contradictions (`9.995 GiB < 10 GiB`).
  - Unifies single-app and multi-app Combo Stack readiness under versioned **`baric.stack_fit_model.v1`** (distinguishing concurrent resident peak RAM vs. cold-pageable swap headroom, `>= 2` concurrent database Read-under-Write contention budgets, and canonical slug aliases such as `postgres` -> `postgresql`).
  - Isolates evening-peak (`12:00–16:59 UTC` / local `20:00–23:30`) statistical windows so daytime-only sessions never populate prime-time fields (`Q2`), degrades missing benchmark/ISA evidence strictly to four-state `conditional` (`Q3`), and isolates `net_posture` provenance across host reboots (`Q4`).

## [0.1.5] - 2026-12-16

### Changed (`baric-core`, `baric-probe`, `baric-cli`)
- **Neutral Multi-Window Deployment Quality Assessment (`baric.deployment_quality.v1`)**:
  - Replaces commercial transaction disposition verdicts and support-ticket generators with neutral operational postures (`baseline_consistent`, `prime_time_contention_observed`, `persistent_degradation_or_hazard`, `insufficient_coverage`), neutral attribution rules (`ATTR-DQA-PRIME-TIME-CONTENTION`, `ATTR-DQA-PERSISTENT-DEGRADATION`), and a structured 3-question `DeploymentDiagnosticSummaryV1` (`what_was_observed`, `baseline_and_reference_changes`, `technical_next_steps`).
  - Retains full backward deserialization compatibility for historical `v0.1.3`/`v0.1.4` `baric.bundle.v1` evidence archives, normalizing empirical prime-time telemetry into `deployment_quality` without regenerating commercial disposition outputs.

### Fixed & Hardened (`T01`–`T10` Independent Technical Acceptance)
- **Evidence Verification Parity, `payload_identity` Binding & Canonical Bundle Digests (`T01`, `T02`, `T04`, `T07`)**:
  - Enforces 1-to-1 `payload_identity` slice representation (`byte_range` vs `full_object`), inclusive bounds, total object bytes, and expected SHA-256 digest bindings across `NetQualityRunReceiptV1` and `EvidenceReport::prepare_for_replay()`, while preserving `ProofRejected` forensic receipts.
  - Unifies Read-under-Write (`RuW`) eligibility under `TxStorageBench::has_verified_ruw_overlap()` (`>= 4` eligible overlapping 4K QD1 reads, `>= 1` completed sync write, `0` failed syncs, `synced_bytes_in_window > 0`, empty `exclusion_reasons`, and consistent sample/latency/ratio math) across `BaricBench-26 (BB-26)` Track D, `ATTR-STORAGE-WRITE-INTERFERENCE`, and OTLP metrics, while preserving legacy `ruw_audit`-less arithmetic under `track_d_score_meta.historical_unverified_index` (`comparable = false`).
  - Preserves original input digests in `BaricBundleV1.source_bundle_digest_fnv64` and recomputes canonical trailing `bundle_digest_fnv64` whenever `baric replay --bundle` mutates nested verification metadata.
- **Effective Cgroup Resource Ceilings, Ring Compaction Continuity & Session Isolation (`T03`, `T05`, `T06`, `T08`)**:
  - Resolves tightest measurable leaf/ancestor/`cpuset.cpus.effective` CPU & memory ceilings, sets effective usable swap to `0 MiB` when container RAM is cgroup-capped below host RAM, and degrades workload fit to `conditional` when `ancestor_hierarchy_complete == false`.
  - Detects internal sequence gaps (such as `[1, 4, 5, 6]` after pinned `InventorySnapshot` ring compaction) in `journal_compacted`, accounts dropped sequence frames in `steal_coverage.missing_samples`, and withholds continuity-dependent `ATTR-WATCH-EVENING-DEGRADATION`.
  - Exposes active-boot `WatchWindowSummary` metrics (`active_boot_*`) distinctly from multi-boot whole-session rollups, and consults cached `host-fingerprint.v1.json` strictly when an in-session `InventorySnapshot` frame is absent.
- **Architecture & Historical Endpoint Label Fidelity**:
  - Parses RISC-V `/proc/cpuinfo` `isa:` `_zkne` + `_zknd` / `_zkn` / `_zvkned` extensions in `CpuInventory::hw_aes_support()`, renders historical body-less Gemini `HTTP 403 / region_supported` archives as `AUTH_GATE_HISTORICAL_UNVERIFIED`, and documents `--qualify-download-url` effective socket/phase timeout floors in `baric net --help`.

## [0.1.4] - 2026-12-15

### Fixed & Hardened (`baric-core`, `baric-probe`, `baric-cli`)
- **Cross-Architecture `SysRoot` Isolation & Hardware AES Attribution (`H01`)**:
  - Adds `CpuIsaFlags::cpu_features_captured` (`#[serde(default)]`, wire-compatible across Cloud ingestion and Status Wall projections) so `hw_aes_support()` distinguishes missing hardware AES on ARM64 (`aarch64`) and RISC-V (`riscv64`) fixtures without polluting `x86_abi_flags_captured`.
  - Restricts `x86_abi_flags_captured` strictly to x86 `"flags"` lines in `/proc/cpuinfo` and infers `detected_arch` from `SysRoot` (`/proc/sys/kernel/arch` or `/proc/cpuinfo` ISA signatures) before falling back to host `std::env::consts::ARCH`.
- **Linux Device-Mapper, Partition, Escaped Mount & Primary Disk Fidelity (`H02`, `H03`, `H04`)**:
  - Resolves `/dev/mapper/<lv>` (`read_link` + `/sys/block/dm-*/dm/name`), exact `/sys/block/<dev>` entries, `<digit>p<digits>` partitions (`nvme0n1p2`, `md0p1`), and numbered whole-device families (`nvme*`, `mmcblk*`, `dm-N`, `mdN`, `rbdN`, `nbdN`, `zdN`, `loopN`, `zramN`) without stripping disk-identifying digits when `/sys/block` is masked.
  - Reverses Linux `/proc/mounts` `mangle_path` octal escapes (`\040`, `\011`, `\012`, `\134`) before `statvfs` and database network-filesystem attribution, and filters snap SquashFS (`/snap/*`, `/var/snap/*`) and container overlay submounts (`/var/lib/docker/{overlay2,containers}/*`, `/var/lib/containers/storage/overlay*`, `/var/lib/kubelet/pods/*`) while preserving `/var/lib/docker`.
  - Preserves `TriState::Unknown` for `MemAvailable` on kernels omitting `MemAvailable` (never conflating raw `MemFree`), and prioritizes `/` root mount's backing block device in `collect_primary_disk_counters`.
- **Concurrent Fingerprint/Journal Atomic Persistence (`H05`)**:
  - Uses unique `(pid, monotonic_seq)` temp filenames in `write_atomic_private` with error cleanup, serializes `save_fingerprint` and `load_or_refresh_fingerprint` under `.fingerprint.lock`, and sweeps `.fingerprint.lock` and stale `.tmp-*` files in `StagedJournalStore::purge()`.
- **Bundle YABS Overlay Fidelity, Unified Timezone Precedence & CLI Bootstrap Resilience (`H06`, `H07`, `H08`, `H09`)**:
  - Introduces `BaricBundleV1::attach_yabs_compat` and `recompute_digest` across `publish` and `replay --with-yabs` so attaching YABS compatibility data preserves `latest_net_posture` and longitudinal `ATTR-WATCH-*` / `ATTR-REFUND-AUDIT-*` findings while recomputing `bundle_digest_fnv64`.
  - Unifies `--tz-offset`, `--local-tz`, and `BARIC_TZ_OFFSET` (`CLI > Env > UTC`) across `baric analyze` and `baric publish`; short-circuits `--help`/`-h` zero-I/O before loading `flags.json`/`BARIC_FF`; supports `--ff-file=<PATH>` and `--` separators; and bypasses corrupt default `flags.json`/`BARIC_FF` during `baric ff init` recovery.
  - Discloses ancestor `effective_ancestor_cpu_quota_cores` when leaf `cpu.max` is `"max"`, evaluates `ATTR-MEM-NO-SWAP-GUARD` against `resolved_effective_memory_max_bytes()` on cgroup-capped containers, adds `--node-id`, `--work-dir`, `--fast`/`--standard`, and `--share terminal|json` to `baric fit`, and renders `(cgroup cap: ...)` annotations on human share cards.
- **Modular `baric-cli`, Local Zero-Shell `stdio` MCP (`2026-07-28`) & `SKILL.md` Installer (`H10`)**:
  - Decomposes `baric-cli` into `args`, `mcp_stdio`, `skill_cmd`, `share`, and `main`; ships `baric mcp` (`stdio` JSON-RPC 2.0 MCP `2026-07-28` exposing read-only zero-shell `baric_check_host`, `baric_evaluate_fit`, `baric_analyze_session`, and `baric_list_catalog`) and `baric skill [print | install --target agents|claude|codex --dir DIR]`.

## [0.1.3] - 2026-12-15

### Fixed & Hardened (`baric-core`, `baric-probe`, `baric-cli`, `baric-net-measure v0.1.0-alpha.7`)
- **Lossless Bundle Replay, Sweep Provenance & Fail-Closed `BB-26` Verification (`F01`, `F02`, `F04`, `F05`)**:
  - Preserves `watch_summary`, `net_posture`, `section_provenance`, and `projection_origin` across `baric replay` (`--bundle` lossless `baric.bundle.v1` JSON, `--json` projected `EvidenceReport`, and human cards) with idempotent `Finding::dedup_key()` deduplication.
  - Separates current point-in-time `ATTR-IO-PRESSURE-FULL` (`PSI io.full >= 10%`) from `ATTR-STORAGE-FSYNC-TAIL` evaluated strictly against `BenchmarkSuiteResult.telemetry_during_sweep`.
  - Suppresses `track_d_storage_index` (`None` + `TrackScoreMetadataV1`) whenever `!d_tx_ready || !d_ruw_ready || !d_qos_ready` (preventing partial-coverage score inflation under `PageCacheFallback` or missing `qos_ceiling`), and recomputes `BB-26` fail-closed inside `EvidenceReport::prepare_for_replay()`.
- **Longitudinal Watch Integrity & 48-Hour Refund-Window Evening Audit (F03 milestone)**:
  - Adds `RefundWindowAuditV1` (`baric.refund_audit.v1`) comparing Day-0 initial sweep + off-peak baseline against consecutive prime-time windows (`20:00–23:30` local node/user timezone via `baric analyze --tz-offset/--local-tz/--print-ticket/--ticket-out/--ticket-lang` & `baric schedule --with-sweep`) -> `KEEP | REQUEST_MIGRATION | REFUND_NOW` + PII-redacted bilingual (`EN` + `ZH`) support ticket packet.
  - Rejects mixed-`node_id` journals fail-closed, isolates longitudinal contention to active `boot_id`, requires `>= 3600s` disjoint-bucket coverage for `ATTR-WATCH-EVENING-DEGRADATION` (downgrading short bursts to `ATTR-WATCH-TRANSIENT-SPIKE`), and keeps baseline-less, clock-regressed, or undersampled (`< 2` samples / `< 900s`) evening audit windows `provisional = true`.
- **Physical `RuW` Overlap Handshake, Strict Telemetry/Cgroup Verification & Cooperative Deadlines (`F06`, `F07`, `F16`, `F17`)**:
  - Introduces `RuwOverlapAuditV1` and a `ready`/`go` two-way writer handshake with reader-progress backpressure in `tx_storage`, sampling bounded 4K QD1 reads until `>= 1` concurrent `fdatasync` completes on disk and gating `d_ruw_ready`, `ATTR-STORAGE-WRITE-INTERFERENCE`, and OTLP `read_interference_ratio` on verified overlap.
  - Enforces strict `/proc/stat`, PSI `avg10`, `cpu.stat`, and `Idle Guard` verification without coercing unreadable counters to `0.0`; walks ancestor `cgroup v2` hierarchies (`cpu.max`, `memory.max`, `cpuset.cpus.effective`) and computes `memory_oom_kill_window_delta`; uses exact order-statistic `p99_order_rank`; labels virtualized guest `rotational=0` queues accurately as `non-rotational queue`; and records `SweepExecutionStateV1` (`Completed` vs `TimedOut`).
- **Sans-I/O Service/Range Rigor, Zero-IPv4 `--ipv6-only` & CLI/Cloud Contract Hardening (`F08`–`F15`, `F18`)**:
  - Vendors `baric-net-measure v0.1.0-alpha.7`: enforces complete root JSON error schemas on LLM API auth prechecks (`AUTH_GATE_REACHED`), removes Reddit `PrefixOnly` promotion, classifies empty YouTube `403 {}` as `HTTP_REFUSAL_UNATTRIBUTED`, binds QUIC `pmtu_1200_verified` strictly to `pmtu_1200_df_verified == Observed(true)`, sanitizes `PayloadSliceIdentity` URLs/credentials on wire and persistence, supports Kuhn bipartite wildcard `Content-Range` matching, and separates `configured_expected_total_bytes` from requested slice `target_exact_bytes` on Range receipts.
  - Fails closed pre-dispatch on `baric net --cn-routes --ipv6-only` (`0` IPv4 socket/DNS operations), unifies 4-pillar `Can-It-Run (5s)` readiness via `evaluate_four_pillar_readiness`, separates `hdr` vs `body` network probe latency, handles `--help`/`-h` pre-probe across all subcommands, aligns `--dry-run` and active temp-write copy, and returns structured `HTTP 400` (`BaricContractValidationError`) on unpaired or malformed `net_quality_receipts` in Cloud Worker endpoints.

## [0.1.2] - 2026-12-15

### Fixed & Hardened
- **Warm-Up vs. Measured Telemetry Isolation (`baric-probe::net_quality`)**: Strictly separates discovery and warm-up HTTP responses from measured-window receipts so unrequested warm-up `HTTP 206` (`Content-Range`), `Server-Timing`, PoP headers, or socket metadata never pollute valid measured `HTTP 200` full-object reports across `baric replay` or Cloud ingestion, and fails closed if concurrent measured streams return conflicting `Content-Range` headers.
- **Strict 1-to-1 `receipt_id` Bijection & Unified `analyze` / `replay` / Cloud Grading (`baric-core`, `baric-cli`, `@baric/contracts`)**:
  - Adds `receipt_id` (`#[serde(default)]`) to `NetQualityEvaluationSummary` and `NetQualityRunReceiptV1` and enforces a strict non-reusable 1-to-1 bijection between evaluations and receipts (preventing summary-only historical records in mixed sessions from borrowing newer same-label receipts, while rejecting reused, dangling, or orphan receipts).
  - Evaluates `prepare_for_replay()` inside `synthesize_bundle_from_frames` so `baric analyze`, `baric replay`, and Cloud Worker endpoints grade `reverified` vs. `historical_unreverified` identically.
- **Legacy Range Receipt Completeness (`baric-core`, `baric-cli`, `@baric/contracts`)**: Requires `response_content_range` evidence on `Verified*` Range evaluations (`requested_range_inclusive` present) to earn `reverified` (`VERIFIED_WINDOW_GOODPUT`); downgrades older Range records missing `response_content_range` to `HISTORICAL_UNREVERIFIED_RECORD` (`historical_unreverified`) and rejects forged `replay_posture="reverified"` claims.
- **Single-Source Full-Stack Proof Cross-Check & Clean-Archive `--locked` Gate (`baric-net-measure v0.1.0-alpha.6`)**:
  - Vendors `baric-net-measure v0.1.0-alpha.6`, enforces `Cargo.lock` parity in `scripts/semver.py check`, and runs `--locked` formatting, Clippy, tests, and static `musl` builds inside a clean unpacked `git archive`.
  - Cross-checks the single `baric analyze --publish` `bundle_digest_fnv64` across CLI stdout, `/v1/ingest/bundle` receipt, D1 `/v1/nodes/:id/health`, and Share Wall `/v1/share/:id`, while recording actual observed local D1 migrations, OTLP HTTP export counts, and `FleetStateDO` live ring telemetry in `release_verification_proof.json` (with `SHA256SUMS` integrity checksums over release assets; SLSA build-provenance attestation remains gated to public repositories).

## [0.1.1] - 2026-12-15

### Fixed & Hardened
- **Vendored `baric-net-measure v0.1.0-alpha.5` (`9e26735159a28e915a3ca6df918a22b78d1897f7`)**: Enforces RFC 9110 `Content-Range` total-length invariants (`complete_length > end`, rejecting contradictory headers like `bytes 0-1023/512` even when slice SHA-256 matches), separates load-eligible latency publication claims (`evaluate_loaded_latency_series`) from unfiltered descriptive concurrent-phase probe quantiles, enforces `UploadReceipt` cross-window nonce uniqueness and workload/connection-reuse comparability, and validates full-prefix RFC 8259 JSON tokens on `youtube.player.v1` and Reddit root `"kind"` + `"data"` schemas.
- **Misuse-Resistant Live WAN Download Collector (`baric-probe::net_quality`)**: Separates user intent (`user_opt_in`) from target operator `AutomationRights` (failing closed before first packet), accounts discovery/probes/warm-up/measured calls in `BudgetLedger` with slice-by-slice in-flight byte caps, rejects unrequested `HTTP 206` responses on full-object downloads, requires independent SHA-256 digests (`--expected-sha256` + `--expected-bytes`) for `VERIFIED_WINDOW_GOODPUT`, records payload progress strictly post-TTFB, isolates discovery-only PoP headers, and captures socket `peer_addr()`, negotiated HTTP version, and `TCP_INFO`.
- **Session Receipt Persistence, Replay Arithmetic Verification & Cloud `workerd` Parity (`baric-core`, `baric-cli`, `@baric/contracts`)**:
  - Persists sanitized `NetQualityRunReceiptV1` records (scrubbing raw peer IPs, `userinfo@`, and URL query tokens) alongside evaluations in staged session journals (`JournalFramePayloadV1::NetQualityRun`) across `baric analyze` for both succeeded and failed (`ProofRejected`) runs.
  - Validates field association (`direction` <-> `method_id` <-> `proof_grade`), positive `elapsed_ms`, rate arithmetic (`(credited_bytes * 8) / (elapsed_ms * 1000)`), and backing receipt consistency across `baric replay` and Cloud Worker ingestion (`HTTP 400` on tampered cards), while displaying receipt-less historical reports as `HISTORICAL_UNREVERIFIED_RECORD`.
  - Preserves pre-`0.1.1` `NetTargetProbe` DNS reachability without false `DNS_UNRESOLVED` downgrades, splits bare YouTube `HTTP 429` into `RATE_LIMITED_429`, and publishes `VENDOR-PIN.json`, `offline_conformance.json`, `release_verification_proof.json`, and `SHA256SUMS` alongside the static `x86_64-unknown-linux-musl` CLI archive.

## [0.1.0]

### Feature Flag Architecture & Volatile Endpoint Probes
- **System-wide + CLI Feature Flag standard (`baric.flags.v1`)**: 4-layer deterministic flag registry (`Default < Manifest < KillSwitch < Env:BARIC_FF < CLI:--ff`), `baric ff` (`list | check | init`) subcommand, and remote `/v1/flags` contract.
- **YouTube `innertube/v1/player` dual-stack probe (`net.youtube_innertube`)**: Zero-stream-download `<16 KiB` `POST` probe distinguishing `PLAYABILITY_OK`, Google ESF `BOT_WALL_LOGIN_REQUIRED` (`"Sign in to confirm you're not a bot"`), PO-token/client gates, and upstream schema drift, gated behind `volatile_upstream` flag `net.youtube_innertube`.
 - 2026-12-12

### Added
- **Tier-0 Passive Linux Posture (`baric check`)**: 8-way virtualization & bare-metal detection (`KVM`, `VMware`, `Xen`, `Hyper-V`, `LXC`+`lxcfs`, `OpenVZ`, `VDS`, `DedicatedBareMetal`), strict `TriState<T>` two-sample `PSI`, `cgroup v2` window throttling & `memory.events.local`, `virtio_balloon`, CPU ISA flags, hang-proof `NFS`/`FUSE` DB-hazard mount guard, and `R_OK|W_OK` verified GPU passthrough.
- **Tier-1 Active Micro-Benchmark Suite (`baric sweep`)**: `PSI <= 2%` idle circuit breaker, `nice 19` deadline-bounded workers, `O_TMPFILE`/immediate-unlink `SIGINT` safety, auto-selection of persistent block mounts over `overlay (fsync=volatile)`, `wdl_compute` ("Datacenter Tax": `memcpy`, 64-bit keyed hash, LZ dictionary compress, `ChaCha20`), `tx_storage` (`4K fdatasync` + `O_DIRECT` 4K QD1 read + synchronized Read-under-Write interference), `sustained_burst`, `sched_jitter`, `media_capability`, `< 4 KiB` `net_path`, and `ResourceBudgetReceipt`.
- **Tier-2 Staged Ring Journal, Dual-Protocol Synthesis & Scheduling (`baric watch`, `baric analyze`, `baric schedule`, `baric purge`)**: User-space `boot_id`-validated `host-fingerprint.v1.json`, `flock`-locked `8 MiB` ring-compacted `sessions/<id>.ndjson` with partial-tail recovery, `baric.bundle.v1` evening-peak vs baseline synthesis (`fnv1a64` digest), and hardened `systemd --user` / user `cron` schedule generators (`0` `/etc` writes).
- **Protocol-Exact Modular Network & Endpoint Diagnostics (`baric net`)**: Family-pinned (`IPv4`/`IPv6`) `reddit_anon` (`snooserv` 403 vs `t5` JSON), zero-API-key `gemini_api` Geo-IP & billing-tier detection, and unprivileged Linux `IP_RECVERR` China three-carrier return-route backbone classification (`CN2 GIA/GT`, `163`, `CTGNet`, `9929`, `4837`, `CMIN2`, `CMI`).
- **46-App `awesome-selfhosted` Workload Catalog (`baric catalog`, `baric fit`)**: 10 canonical `WorkloadArchetype` rule packs and cgroup-bounded multi-app Combo Stack planner calibrated against 6 golden VPS/LXC/VDS/Bare-Metal fixtures.
- **OpenTelemetry `OTLP/HTTP` Export & Unified Public Redaction**: Protobuf-JSON `v1/metrics` & `v1/logs` exporter verified against `mock-otelcol.py`, plus `redact_public_text` output sink across `terminal`, `markdown`, `nodeseek`, and `let` share cards.
