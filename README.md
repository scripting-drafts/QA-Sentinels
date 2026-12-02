# QA Sentinels

**Security Focused Evidence Collecting Probes**

**Local monitoring and evidence system**

QA Sentinels periodically samples the system, examines journal and crash records, and organizes findings into reports and verifiable evidence bundles. When an incident warrants closer inspection, it can queue a separate, more privileged tracing run. It also helps correlate repeated failures and prepare vendor bug-report drafts; it does not submit tickets automatically.

Faultlab integration is optional: when `/etc/faultlab/config` or `QA_FAULT_CORE_CPUS` is present, QA Sentinels follows the configured fault core and can ingest an external crash feed with its component label; otherwise fault-core checks are disabled and normal monitoring continues.

## How it works

| Component | Purpose | Runs when |
| --- | --- | --- |
| **Layer 1: routine monitoring** | Capture CPU, memory, kernel, process and log evidence; detect possible incidents | Every minute via user cron, or manually |
| **Boot analysis** | Classify prior boots as `CLEAN`, `UNCLEAN`, or `UNKNOWN`; flag unexplained stops | During analysis/monitoring |
| **Correlation and ticket preparation** | Connect recurring signatures to preceding events and separate promising vendor reports from standby drafts | On demand or through the configured workflow |
| **Layer 2: deep tracing** | Collect additional `ftrace`, `perf`, and optional eBPF diagnostics for selected findings | When a deep-trace request is queued or manually invoked |

The core implementation uses a **C sampler**, **Python 3 standard library**, **SQLite WAL**, and **cron/systemd**. Captured data is stored later on /journal, /triage and /tickets.

## Requirements

- A **Linux** host with Python 3, a C compiler, `make`, and access to relevant kernel and system-journal interfaces.
- `git` to clone the repository and `cron` for the default periodic schedule.
- Optional: `systemd`, `perf`, `ftrace` and eBPF build dependencies for deeper diagnostics.
- Sufficient local disk space for samples, journal records, reports, and traces.

Some information may be unavailable without journal permissions or elevated capabilities. Use `preflight` to see what the current host supports.

## Install on Linux

| Method | System | Notes |
| --- | --- | --- |
| Launchpad PPA | Ubuntu 22.04, 24.04, 26.04; 26.10 untested preview | signed package, automatic updates |
| Local `.deb` | Ubuntu/Debian | offline or pinned version |
| Source installer | any Linux | layer 2, root helpers and development |

### Ubuntu series (PPA)

Ubuntu 26.10 (stonking) packages are published as an untested preview and are
not part of the default release set. Use 22.04, 24.04, or 26.04 for tested
deployments. `add-apt-repository` selects your release codename; do not add
`devel` manually.

The `qa-sentinels` package installs the CLI and a read-only seed tree. On
first use, `/usr/bin/qa` creates `~/QA-Sentinels` unless a checkout already
exists. It does not overwrite an existing checkout.

```bash
sudo add-apt-repository ppa:toomanypatterns/qa-sentinels
sudo apt update
sudo apt install qa-sentinels
qa status
```

On Linux, QA Sentinels is standalone and does not require the GUI. Windows and
macOS have no standalone Sentinels package or supported CLI; there it ships only
as the engine inside QA Set. The optional `qa-dashboard` Linux package is an
Electron front end and Recommends `qa-sentinels`; it is published from
`ppa:toomanypatterns/qa-dashboard` and installed separately with:

```bash
sudo add-apt-repository ppa:toomanypatterns/qa-dashboard
sudo apt update
sudo apt install qa-dashboard
```

The package does not enable scheduling automatically. Use
`qa install-cron` or let the QA Dashboard manage its fallback cycle. The
source installer below remains the supported path for layer 2, root helpers
and development.

### Local .deb

Build the package from a checkout and install it with `apt` so dependencies are
resolved:

```bash
dpkg-buildpackage -b -us -uc
sudo apt install ./qa-sentinels_*.deb
```

### Other Linux distributions (source)

Use the interactive installer in [Quick start: Layer 1](#quick-start-layer-1).
It needs Python 3, a C compiler, `make` and `git`; the PPA is not involved.

## Quick start: Layer 1

The supported entry point is the single interactive installer. It asks which layers to add and can install either one or both:

```bash
./install.sh              # interactive: layer 1 and/or layer 2
./install.sh --dry-run    # show the plan and commands without changing anything
./install.sh --check      # report schedulers and leftover files, change nothing
```

Reinstalling layer 1 with cron now disables a leftover `qa-sentinel.timer`; `--check` exits non-zero while leftovers remain.

To remove installed hooks and compiled binaries while keeping collected history (`var/`, `journal/`, `evidence/`, `tickets/`, `triage/`), run `./uninstall.sh`; add `--purge-data` for a clean slate first.

Layer 1 is optional and covers the routine monitor; layer 2 adds deep tracing. The explicit commands below remain useful for manual or partial installs.

Run these commands **from the directory containing the cloned repository**:

```bash
git clone https://github.com/scripting-drafts/QA-Sentinels.git QA-Sentinels
cd QA-Sentinels

# Compile the local sampler into bin/qa_sample.
make -C src install

# Initialize storage and perform the first routine pass.
./bin/qa init
./bin/qa preflight
./bin/qa cycle

# Inspect the result.
./bin/qa status
./bin/qa findings
./bin/qa boots

# Optional: schedule the routine cycle every minute.
./bin/qa install-cron
```

`cycle` performs one routine pass, running every due layer-1 duty: daily report, notification drain, correlation refresh and crosscheck. The schedule invokes only `cycle`; `tick` and `layer1` remain aliases (`phase1` is legacy). The data and reports remain on the local machine. The CLI name (`qa`), environment variable and systemd unit prefixes remain `qa-sentinels`/`qa` for compatibility.

> **Single installer:** `./install.sh` is interactive and adds either layer: layer 1 (sampler, first cycle, scheduling) and/or layer 2 (deep trace + eBPF). Preview with `./install.sh --dry-run`; unattended installs use `./install.sh --layer1 --layer2 --yes`. Use `--no-layer1` for layer 2 only, and `--systemd` to schedule with a system timer instead of cron.

### Check monitoring activity

```bash
./bin/qa status                 # Overall status
./bin/qa platform --collect     # Host platform and read-only snapshot
./bin/qa network show          # Latest network/connectivity snapshot
./bin/qa logs --lines 50       # Recent sentinel activity
./bin/qa logs --follow         # Follow new log entries
./bin/qa preflight             # Check prerequisites and access
```

Network coverage and privacy details are in [`docs/NETWORK.md`](docs/NETWORK.md).

The complete finding-rule register is in [`docs/RULES.md`](docs/RULES.md).

`var/cron.log` is appended by both the cron entry and `qa-sentinel.service`. It rotates by copytruncate at `QA_LOG_MAX_MB` (default 20 MiB) and keeps `QA_LOG_KEEP` numbered files (default 10), so `qa logs --follow` survives rotation. Force a rotation with `./bin/qa logs --rotate`.

Notifications are queued per staged ticket in `raise/` and per ready correlation. Clicking a pop-up opens that ticket's `ticket.md` (or the correlation report), even when the cycle ran without a display. Draft ticket generation stays silent. Delivery retries with backoff, failed rows stay queued, and `qa notify --drain` exits non-zero while any delivery fails; `qa status` reports whether the desktop channel is reachable.

To remove the user cron entries installed by this project:

```bash
./bin/qa install-cron --remove
```

### Legal register

```bash
./bin/qa legal            # license, components, checks, reviews, documents
./bin/qa legal --json     # machine-readable register
./bin/qa legal --check    # exit non-zero on missing artifacts or version drift
```

The register is a local inventory and attestation aid, not legal advice. See
[`docs/LEGAL.md`](docs/LEGAL.md) and [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

## Investigate a crash or unexpected shutdown

1. **Review boot history.** `./bin/qa boots --limit 20` classifies recorded boots. An unclean or silent stop is a lead to investigate, not a definitive root-cause diagnosis.
2. **Review findings.** `./bin/qa findings` lists detected events; `./bin/qa triage --kind lowlevel` shows the kernel/hardware/service queue and `--kind boots` shows unclean boots. `./bin/qa triage` remains the fault-core queue.
3. **Correlate prior events.** `./bin/qa correlate --days 30` looks for component signatures preceding unexpected stops, including recurrence across boots.
4. **Follow a signature.** `./bin/qa trace '<message-or-fingerprint>'` brings together related information from different layers.
5. **Create and validate evidence.** `./bin/qa evidence --reason "unexpected shutdown" --hours 24` produces an evidence bundle. Use `./bin/qa verify PATH_TO_BUNDLE` to check a bundle's manifest and hashes.
6. **Review potential vendor reports.** `./bin/qa tickets --days 7` generates drafts. `./bin/qa raise --days 30` places viable drafts in `tickets/raise/`, crashes explained by a held, outdated package in `tickets/rejected/`, and other drafts in `tickets/standby/` for later examination.

The system can mark a silent stop as critical and score recurring signatures. **A score or draft does not establish causality**; review the logs, evidence, and proposed explanation before sending a report.

## Layer 2: optional deep tracing

Layer 2 is deliberately separate from the ordinary monitor. It can use privileged kernel tracing interfaces and is intended for incidents that need more detail than the one-minute collection provides.

```bash
# Check whether the layer-2 path unit is installed.
./bin/qa deploy-layer2 --check

# Install/verify automated handling of queued deep-trace requests.
./bin/qa deploy-layer2

# Inspect pending requests and previous runs.
./bin/qa deep --list

# Example: queue a 30-second run for a recorded finding.
./bin/qa deep --finding 1 --duration 30 --enqueue
```

Replace `1` with an actual finding ID. A configured systemd path unit watches `triage/faultcore/deep-requests/` and processes queued requests. The default configuration can automatically queue layer-2 work for critical findings (`QA_DEEP_AUTO=1`); execution still depends on a working layer-2 deployment.

For manual tracing, inspect permissions and the impact first:

```bash
./bin/qa deep --dry-run --duration 30
./bin/qa deep --case 1 --duration 30 --perf-record
```

Kernel tracing may require elevated privileges or specific Linux capabilities. Do not indiscriminately run the entire monitoring application as root. See [root/README.md](root/README.md) for the supported systemd setup, optional read-only root evidence collector, and capability details.

### Optional eBPF counters

The separate eBPF tracer counts scheduler switches, wakeups, and page faults per CPU and process command name:

```bash
./root/ebpf/bootstrap-ebpf.sh
./root/ebpf/build.sh
```

The eBPF build requires kernel BTF and appropriate tools and libraries. When unavailable, layer 2 can still gather supported `ftrace`/`perf` evidence and records the eBPF limitation. Rebuild the tracer after a kernel upgrade. Details: [root/ebpf/README.md](root/ebpf/README.md).

## License

The MIT License (MIT). Copyright (c) 2026 Gerard Sala. See [`LICENSE`](LICENSE)
and [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
