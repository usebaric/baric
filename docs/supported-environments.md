# Supported Environments

Baric runs on **Linux** compute environments — physical servers, VPS/VDS virtual machines, containers, and Linux-based cloud sandboxes — using an unprivileged single static `musl` binary with zero `root` or `sudo` requirements.

## 1. OS & CPU Architecture Portability Boundary

| OS / Target | Architecture | Target Triple / Runtime | Status | Scope & Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** | `x86_64` (`amd64`) | `x86_64-unknown-linux-musl` | **Supported (Primary)** | Official single-file static release binary (`0` dynamic `libc` dependencies; full Tier-0/1/2 diagnostics). |
| **Linux** | `aarch64` (`arm64`) | `aarch64-unknown-linux-musl` | **Source-ready (Next Expansion)** | Builds cleanly from source (`cargo zigbuild --release --target aarch64-unknown-linux-musl`, Kernel `4.1+`); shares full Linux kernel/storage semantics across ARM64 servers. |
| **Linux Cloud Sandboxes** | `x86_64` (`amd64`) | Static `musl` inside Firecracker / gVisor / containers | **Supported (Bounded)** | Runs unprivileged inside Linux microVMs and sandboxes; masked kernel interfaces (`PSI`, `O_DIRECT`, `Landlock`, `IP_RECVERR`) report honest `unsupported` / `unknown` states rather than fabricated zeros. |
| **macOS (Darwin)** | `arm64` / `x86_64` | — | **Not supported** | Excluded from full Linux diagnostics (no `/proc/pressure/*`, `cgroup v2`, `%st`, or Linux `O_DIRECT` + `fdatasync` semantics; Darwin `APFS` / `F_FULLFSYNC` is not comparable to Linux Track D storage durability). Any future compute-only experiment would use a separate compute-profile method ID and never mix onto Linux storage scales. |
| **Windows / WSL2** | `x86_64` / `arm64` | — | **Not supported** | Excluded: Windows host power management, Hyper-V scheduling, and `9P` / `VHDX` virtual filesystem layers distort storage tail latency and kernel contention signals. |
| **iOS / iPadOS** | `arm64` | — | **Not supported** | Excluded: no honest unprivileged CLI execution path; browser-hosted tests measure browser sandboxes rather than device hardware. |

## 2. Linux Kernel Tiers

| Tier | Kernel Version | Capability Level | Runtime Behavior |
| :--- | :--- | :--- | :--- |
| **Full** | **`>= 5.4`** (`>= 4.20` with `cgroup v2`) | Full telemetry + full BB-26 benchmarks | PSI (`/proc/pressure/*`), `cgroup v2` unified hierarchy, `%st`, `O_TMPFILE`, `O_DIRECT`, `fdatasync`, and `TCP_INFO` all active. |
| **Baseline** | **`3.2 – 4.19`** (`4.1 – 4.19` on `aarch64`) | Partial telemetry + full BB-26 benchmarks | Binary runs cleanly; BB-26 benchmarks execute normally; missing kernel interfaces report `unsupported` / `unknown` (never `0.0%`), Idle Guard falls back to `%st`, and affected workload gates degrade to `conditional`. |
| **Unsupported** | **`< 3.2`** (`< 4.1` on `aarch64`) | Will not run | Below Rust/musl Linux syscall ABI baseline. |

### Kernel Primitive Matrix

| Kernel Interface | Minimum Kernel | Used By | Behavior When Absent / Masked |
| :--- | :--- | :--- | :--- |
| `/proc/stat`, `/proc/cpuinfo`, `/proc/mounts`, `/proc/diskstats` | `3.2+` | `check`, `sweep`, `watch` | Core baseline; `%st` CPU steal captured when exposed by hypervisor. |
| `O_DIRECT` + `fdatasync` | `3.2+` | `sweep` (`tx_storage`, `RuW`) | Falls back to `PageCacheFallback` with explicit reason if filesystem rejects `O_DIRECT`. |
| `IP_RECVERR` unprivileged UDP/ICMP | `3.2+` | `net --cn-routes` | Reports `unsupported` / `unknown` per hop if blocked by container network namespace. |
| `O_TMPFILE` | `3.11+` | `sweep` temp I/O | Falls back to `create_new` + immediate `unlink` before write (`0` leaked files on `SIGKILL`). |
| `/proc/meminfo` `MemAvailable` | `3.14+` | `check`, `fit` | Reports `unknown` (never substitutes `MemFree`); memory readiness degrades to `conditional`. |
| `getrandom()` syscall | `3.17+` | `sweep`, `net`, TLS | Falls back to `/dev/urandom`. |
| `cgroup v2` unified hierarchy (`/sys/fs/cgroup/cgroup.controllers`) | `4.5+` | `check`, `fit`, `watch` | Classifies host as `v1_legacy` or `hybrid`; ancestor quota checks degrade to `conditional` when incomplete. |
| PSI (`/proc/pressure/{cpu,memory,io}`) | `4.20+` (`CONFIG_PSI=y`) | `check`, `sweep` Idle Guard, `watch` | Reports `unsupported`; `sweep` Idle Guard checks `%st` and logs `idle_guard_unverified_signals`. |

## 3. Distribution Compatibility

The static `musl` binary is independent of the host's installed `glibc` or `musl` version. Compatibility depends solely on the running Linux kernel:

| Distribution | Full Tier | Baseline Tier | Unsupported |
| :--- | :--- | :--- | :--- |
| **Ubuntu** | `20.04 LTS` and newer | `12.04 LTS – 18.04 LTS` | `< 12.04` |
| **Debian** | `11 (Bullseye)` and newer | `7 (Wheezy) – 10 (Buster)` | `< 7` |
| **RHEL / Rocky / Alma / CentOS** | `8.x` (PSI backported), `9.x` and newer | `CentOS / RHEL 7` (`3.10`) | `CentOS / RHEL 6` (`2.6.32`) |
| **Alpine Linux** | `3.10+` on host kernel `>= 4.20` | `3.0+` on host kernel `3.2 – 4.19` | Host kernel `< 3.2` |
| **Fedora / Arch / NixOS / openSUSE** | Current releases (`Kernel >= 5.4`) | Historical releases (`Kernel 3.2 – 4.19`) | Kernel `< 3.2` |

## 4. Virtualization, Container & Sandbox Substrates

| Environment (`VirtKind` / Sandbox) | Detection & Execution | Environment-Specific Behavior |
| :--- | :--- | :--- |
| **KVM / VDS / VMware / Xen / Hyper-V** | Full | Full guest kernel `/proc`, PSI (if guest kernel `>= 4.20`), `%st` steal, block `O_DIRECT` + `fdatasync`, and `virtio_balloon` (when present). |
| **Dedicated Bare Metal** | Full | Full hardware telemetry, CPU frequency scaling/thermal counters, NVMe/SATA block I/O, and `/dev/dri` / `/dev/nvidia0` device checks. |
| **Docker / Podman / Kubernetes** | Full (shares host kernel) | Walks leaf + ancestor `cgroup v2` `cpu.max`, `memory.max`, and `cpuset.cpus.effective`; forces effective swap to `0 MiB` when container RAM is cgroup-capped; skips volatile `overlay` rootfs in favor of persistent block volume mounts for `tx_storage` when available. |
| **LXC (`+ fuse.lxcfs`)** | Supported | Detects `lxcfs` `/proc` remounts; masked `/proc/pressure/*` or incomplete ancestor cgroup paths report `unsupported` / `conditional`. |
| **OpenVZ** | Baseline | Shared host kernel often masks PSI, `O_DIRECT`, or `IP_RECVERR`; unavailable signals degrade cleanly to `unsupported` / `PageCacheFallback`. |
| **Linux Cloud Sandboxes (Firecracker / gVisor / PaaS)** | Supported (Bounded) | Measures usable compute, jitter, and effective limits at the sandbox boundary; masked sysfs, synthetic filesystems (`9p` / `virtiofs` / `overlay`), or disabled `O_DIRECT` / `Landlock` report explicit `unsupported` / `PageCacheFallback` evidence rather than synthetic passing grades. |

## 5. Runtime Privileges & Filesystem Requirements

- **Privileges**: Unprivileged user only (`0` `root`, `0` `sudo`, `0` `CAP_NET_RAW`, `0` `/etc` writes).
- **Disk (`baric sweep`)**: Writable directory on a local persistent block filesystem (`ext4`, `xfs`, `btrfs`, `zfs`) for accurate `4K fdatasync` and `O_DIRECT` measurement; `tmpfs`, `overlay`, `NFS`, and `FUSE` mounts are detected and flagged automatically.
- **State (`baric watch` / `baric analyze`)**: Up to `8 MiB` writable user-space directory (`~/.local/state/baric` or `--state-dir`).
- **Network**: `0 B` outbound by default across `check`, `sweep`, `schedule`, and `mcp`; outbound sockets open only when `baric net`, `--with-net`, `--export-otlp`, `--sync-cloud`, or `baric publish` / `--publish` is explicitly invoked.
