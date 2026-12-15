# ChronoShield V4.0

### AI-Assisted Temporal Security Firewall for QNX 8.0

**The right command at the wrong time is still a threat.**

ChronoShield is an offline security research prototype for robotic control systems running on QNX Neutrino RTOS 8.0. It combines deterministic temporal security, local machine learning, actuator safety enforcement, authenticated heartbeats and tamper-evident forensic logging.

- **Hackathon:** QNX Global Hackathon 2026
- **Category:** Robotics & Medical
- **Release:** V4.0 — Phase 2B
- **Verified platform:** QNX Neutrino 8.0, x86_64, VirtualBox
- **License:** MIT

## The Problem

Traditional authentication verifies who sent a command and whether its contents were modified. However, an authentic command can still be unsafe when it arrives too late, is replayed, violates command ordering or follows abnormal timing patterns.

ChronoShield treats time as an additional security input.

## Verified Results

The following results were obtained from the Phase 2B scripted native QNX demonstration using a simulated actuator.

| Metric | Result |
|---|---:|
| Host regression checks | 474/474 passed |
| Attack rejection | 799/810 (98.64%) |
| Legitimate command acceptance | 3145/3169 (99.24%) |
| Legitimate false rejection rate | 0.76% |
| Drip attack rejection | 415/424 (97.88%) |
| Verified forensic records | 1,831 |
| Logged rejections | 824 |
| Counterfactual replays | 824 |
| Simulated hazardous outcomes | 301 |
| Watchdog trips in recorded demo | 1 |
| Tamper detection | Record 33 |

These results describe the tested workload, not universal security guarantees.

## System Architecture

```mermaid
flowchart TD
    A[Controller / Traffic Simulator] -->|QNX MsgSend| B[Temporal Security Gateway]
    B --> C[Deterministic Policy]
    B --> D[Local ML and Cadence Analysis]
    B -->|Authenticated Command| E[Simulated Actuator]
    B -->|Authenticated Heartbeat| F[Watchdog Thread]
    F -->|Safe-State Latch| E
    B -->|Shared Memory Ring| G[TimeWitness]
    E -->|Shared Memory Ring| G
    G --> H[HMAC-Chained Forensic Log]
    H --> I[Integrity Verification]
    I --> J[Interactive Dashboard]
    H --> K[Counterfactual Replay]
```

## Core Features

### 1. Deterministic Temporal Security

- HMAC-SHA256 command authentication.
- In-memory replay and sequence protection.
- Command freshness and deadline validation.
- Rate and velocity limits.
- Unsafe command-order rejection.

### 2. Offline Behavioural Intelligence

ChronoShield includes a locally trained one-class Mahalanobis model using eight timing and motion features.

The model is compiled into the native C application and requires no cloud service or external AI API. It can add security rejections but cannot override deterministic policy rejections.

A separate deterministic cadence check complements the model.

### 3. Authenticated Heartbeat and Watchdog

The gateway sends authenticated heartbeat messages to a high-priority watchdog thread inside the actuator process.

The watchdog monitors heartbeat freshness and liveness. Loss of valid heartbeats can trigger the simulated actuator's safe-state latch.

The actuator implements soft position limits, braking, command timeout and tool-motion interlocks.

### 4. TimeWitness

TimeWitness provides:

- HMAC-chained forensic records.
- Shared-memory event collection.
- Independently retained final-anchor verification.
- Modified-record detection.
- Counterfactual simulation of rejected commands.
- Separate handling of unknown actuator execution outcomes.

The recorded demonstration verified 1,831 forensic records and detected a modified log at record 33.

### 5. Interactive Security Dashboard

The dashboard displays verified recorded QNX telemetry, including:

- Robotic actuator replay.
- Position and velocity snapshots.
- Rejection reason analysis.
- Watchdog and safe-state events.
- Original and tampered log verification.
- Counterfactual hazard summaries.

The dashboard is a recorded-telemetry viewer, not a live physical robot controller.

## AI Contribution and Ablation

Earlier native QNX ablation experiments isolated the deterministic temporal policy, cadence check and machine-learning model.

| Configuration | Attack rejection | Legitimate acceptance |
|---|---:|---:|
| Temporal rules only | 47.41% | 100.00% |
| Temporal + cadence | 98.64% | 99.24% |
| Temporal + ML | 47.41% | 99.78% |
| Combined | 98.64% | 99.34% |

In this earlier experiment, the cadence check accounted for the additional drip attack blocking. The ML-only configuration did not independently improve attack rejection on that workload.

These historical ablation results are distinct from the final Phase 2B demonstration.

## QNX-Specific Technologies

| Technology | Application |
|---|---|
| Native MsgSend / MsgReceive / MsgReply | Command and heartbeat IPC |
| Named channels | Service discovery |
| Timer pulses | Periodic gateway and actuator processing |
| Bounded IPC timeouts | Peer communication timeouts |
| SCHED_FIFO | Priority-based execution |
| Priority-inheritance mutex | Shared actuator state |
| ClockCycles and CLOCK_MONOTONIC | Clock consistency monitoring |
| POSIX shared memory | Forensic event transport |
| C11 atomics | Single-producer/single-consumer event rings |

Configured priorities are watchdog 80, actuator 70, gateway 60, command source 30 and TimeWitness 20.

## Performance

An earlier V3.5 native QNX policy microbenchmark processed 75,066 commands.

| Configuration | Average | P99 |
|---|---:|---:|
| Classic authentication and replay | 1.589 us | 2.758 us |
| Temporal rules | 1.624 us | 2.678 us |
| Temporal + behavioural layer | 2.942 us | 4.682 us |

The behavioural configuration added approximately 1.318 microseconds of average policy-processing latency compared with temporal rules.

These are historical policy microbenchmark results, not end-to-end IPC measurements or hard real-time guarantees for the final release.

## Build and Run

### Host Requirements

- Linux or Windows with WSL.
- GCC or Clang.
- GNU Make.
- Python 3 for the dashboard.
- NumPy for optional model retraining.

From the repository root:

```sh
make test
make demo
make eval
make bench
```

Optional development commands:

```sh
make retrain
make qnx-syntax
```

The QNX syntax check uses stub headers and does not replace native QNX compilation.

### Native QNX Build

Requirements:

- QNX SDP 8.0.
- QNX Neutrino 8.0 target.
- QNX qcc compiler.

Linux development host:

```sh
source ~/qnx800/qnxsdp-env.sh
cd qnx
make TARGET=x86_64
```

Windows Command Prompt:

```bat
call "%USERPROFILE%\qnx800\qnxsdp-env.bat"
cd qnx
make TARGET=x86_64
```

Copy the generated binaries and demo script to the QNX target. Make the files executable and run the scripted demonstration in demo-key mode.

```sh
chmod +x actuator cmd_source gateway timewitness tw_verify tw_replay run_demo.sh
./run_demo.sh
```

Native execution has been demonstrated on QNX 8.0 x86_64 in VirtualBox. Other target architectures have not been validated for this release.

## Dashboard Quick Start

From the repository root on Linux or WSL:

```sh
make build/tw_verify
export CS_EXPECTED_ANCHOR="$(cat evidence/phase2b_anchor.txt)"
python3 dashboard/server.py
```

Open:

http://localhost:8080

The recorded dashboard requires the Phase 2B original log, tampered log and expected anchor in the evidence directory.

## Security Key Management

Demo mode uses publicly known demonstration keys.

Private mode supports role-specific key files through:

- CS_CMD_KEYFILE
- CS_ACT_KEYFILE
- CS_LOG_KEYFILE
- CS_HB_KEYFILE

Set CS_KEY_MODE to private when using provisioned keys. Each key file contains 64 hexadecimal characters with an optional newline.

| Process | Required key roles |
|---|---|
| Command source | CMD |
| Gateway | CMD, ACT, HB |
| Actuator | ACT, HB |
| TimeWitness and forensic tools | LOG |

Role-specific loading reduces unnecessary key exposure. Operating-system identity isolation and secure key provisioning remain deployment responsibilities.

Never commit private keys to the repository.

## Reproducibility and Evidence

Selected evidence files:

- `evidence/phase2b_native_report.txt`
- `evidence/phase2b_anchor.txt`
- `evidence/phase2b_cs_tw.log`
- `evidence/phase2b_tampered.log`
- `evidence/phase2b_private_verification.txt`
- `evidence/v35_qnx_benchmark.txt`
- `evidence/ablation_A_temporal.txt`
- `evidence/ablation_B_cadence.txt`
- `evidence/ablation_C_ml.txt`
- `evidence/ablation_D_combined.txt`

Historical evaluation files document earlier development versions and should not be interpreted as final-release measurements.

## Repository Layout

```text
core/       Portable security and simulation engine
qnx/        Native QNX services and demo scripts
host/       Host simulation and evaluation
ml/         Model training and parameters
dashboard/  Recorded telemetry dashboard
tools/      Forensic verification and replay
tests/      Regression tests
scripts/    Development utilities
docs/       Architecture and technical documentation
evidence/   Recorded test evidence
```

## Known Limitations

ChronoShield is a hackathon research prototype.

- The actuator is simulated. No physical robot or medical device has been validated.
- Replay sequence state is currently held in memory. Persistent replay protection across process restarts remains unfinished.
- The watchdog runs inside the actuator process and cannot independently survive a complete actuator-process failure.
- Virtual-machine timing measurements do not establish hard real-time guarantees.
- Private-key loading does not establish OS-level process isolation.
- Unexpected watchdog trips were observed during private-mode startup; their cause remains unconfirmed.
- Public demo keys do not provide production-grade authenticity.
- HMAC chains require a trusted external anchor to detect valid-tail truncation.
- Forensic events can be dropped under resource pressure.
- Behavioural detection depends on the evaluated workload and is not guaranteed to detect all timing anomalies.
- Counterfactual hazards are simulated outcomes, not observed physical accidents.

ChronoShield is not safety-certified and is not intended for direct deployment in safety-critical medical or industrial systems.

## License

MIT — see LICENSE.

**ChronoShield — The right command at the wrong time is still a threat.**
## Demo Video

[![ChronoShield V4.0 Demo](https://img.youtube.com/vi/H9syjCSSxgQ/0.jpg)](https://youtu.be/H9syjCSSxgQ)

[Watch the full demonstration on YouTube](https://youtu.be/H9syjCSSxgQ)
