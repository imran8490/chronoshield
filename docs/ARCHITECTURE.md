# ChronoShield V4.0 — System Architecture

**Release:** Phase 2B  
**Target:** QNX Neutrino RTOS 8.0  
**Verified architecture:** x86_64, VirtualBox

## 1. System Overview

ChronoShield combines native QNX message passing, deterministic temporal security, offline behavioural analysis, simulated actuator protection and forensic verification.

```mermaid
flowchart TD
    A[Command Source] -->|Native IPC| B[Security Gateway]
    B --> C[Temporal Policy]
    C --> D[Cadence and ML Analysis]
    D -->|Authenticated Command| E[Simulated Actuator]
    E -->|Acknowledgement| B
    B -->|Authenticated Heartbeat| F[Watchdog Thread]
    F -->|Safe-State Latch| E
    B -->|Shared Memory| G[TimeWitness]
    E -->|Shared Memory| G
    G --> H[HMAC-Chained Log]
    H --> I[Integrity Verifier]
    H --> J[Counterfactual Replay]
    I --> K[Recorded Telemetry Dashboard]
```

## 2. QNX Process Architecture

| Process or thread | Configured priority | Responsibility |
|---|---:|---|
| Actuator watchdog | 80 | Heartbeat validation and safe-state activation |
| Actuator command thread | 70 | Command verification and simulated actuator control |
| Gateway | 60 | Temporal policy, behavioural analysis and command forwarding |
| Command source | 30 | Legitimate and adversarial traffic generation |
| TimeWitness | 20 | Forensic event collection and counterfactual analysis |

The watchdog is independent of the gateway process but runs inside the actuator process.

## 3. Command Processing Pipeline

1. Receive a command through native QNX IPC.
2. Validate message format and HMAC authentication.
3. Check replay state and sequence ordering.
4. Validate clock skew, freshness and deadlines.
5. Enforce rate, cadence, range and command-order constraints.
6. Evaluate behavioural anomaly features.
7. Re-sign accepted commands using the actuator key.
8. Forward commands through bounded IPC.
9. Validate the actuator acknowledgement.
10. Record selected security events and actuator state snapshots.

The actuator independently verifies forwarded commands and applies its own safety constraints.

Unknown execution outcomes are distinguished from confirmed actuator rejections. A missing acknowledgement does not prove that execution never occurred.

## 4. Temporal Security Engine

The deterministic policy evaluates:

- Message authentication.
- Replay protection.
- Sequence gaps.
- Command freshness.
- Sender deadlines.
- Clock consistency.
- Rate and cadence constraints.
- Command ordering.
- Velocity and range constraints.

Replay tracking is currently maintained in memory. Persistent replay protection across process restarts remains unfinished.

## 5. Behavioural Intelligence

ChronoShield includes an offline one-class Mahalanobis model implemented in native C.

The model evaluates eight timing and motion features using parameters derived from legitimate synthetic traffic.

The behavioural layer includes:

- Sliding-window feature extraction.
- Commissioning baseline.
- Anomaly scoring.
- Behavioural flags.
- Model-based rejection.
- Separate deterministic cadence enforcement.

Machine learning cannot override deterministic policy rejections.

Historical ablation testing demonstrated that cadence enforcement accounted for the additional drip attack blocking in the evaluated workload.

The ML-only configuration did not independently improve attack rejection in that experiment.

## 6. Authenticated Heartbeat

The gateway sends authenticated heartbeat messages approximately every 10 ms using native QNX message passing.

The heartbeat message contains:

| Field | Size |
|---|---:|
| Protocol domain | 8 bytes |
| Timestamp | 8 bytes |
| HMAC-SHA256 | 32 bytes |
| Total | 48 bytes |

The watchdog validates authentication, message domain, timestamp freshness and increasing timestamps.

A configured heartbeat silence threshold of 100 ms triggers watchdog protection.

Recovery requires consecutive valid heartbeats before the actuator can be re-enabled.

These configured intervals are not guaranteed physical response times.

## 7. Actuator Safety Layer

The simulated actuator implements:

- Independent command authentication.
- Gateway sequence validation.
- Position and velocity constraints.
- Command timeout.
- Tool-motion interlocks.
- Braking and safe-state latch.

The watchdog can activate the simulated safe state when valid gateway heartbeats are lost.

Physical actuator safety has not been validated.

## 8. Cryptographic Key Architecture

| Key role | Purpose | Required by |
|---|---|---|
| CMD | Controller command authentication | Command source, gateway |
| ACT | Forwarded command authentication | Gateway, actuator |
| HB | Heartbeat authentication | Gateway, actuator |
| LOG | Forensic record authentication | TimeWitness, forensic tools |

Private mode supports role-specific key loading.

Demo mode uses publicly known demonstration keys.

Operating-system-level process isolation, secure key provisioning and key rotation remain deployment responsibilities.

## 9. TimeWitness Forensic Architecture

TimeWitness collects selected security events through shared-memory event rings.

Each forensic record contains:

| Field | Size |
|---|---:|
| Record index | 8 bytes |
| Event payload | 80 bytes |
| Chain MAC | 32 bytes |
| Total | 120 bytes |

The chain MAC is computed using HMAC-SHA256 over the previous MAC, record index and event payload.

The forensic architecture supports:

- Record modification detection.
- Chain integrity verification.
- External anchor verification.
- Counterfactual replay.
- Unknown execution outcome classification.
- Forensic write-failure detection.

A trusted external anchor is required to detect valid-tail truncation.

Complete event capture and durable storage are not guaranteed.

## 10. Dashboard Architecture

The Python dashboard loads recorded QNX forensic evidence.

Processing flow:

1. Create a log snapshot.
2. Verify the snapshot against the expected anchor.
3. Decode verified records.
4. Generate telemetry and security summaries.
5. Display actuator snapshots and counterfactual outcomes.

Invalid forensic evidence is not treated as verified telemetry.

The dashboard runs locally and does not control a physical actuator.

## 11. Native QNX Technologies

| QNX facility | Application |
|---|---|
| Named channels | Process communication |
| MsgSend / MsgReceive / MsgReply | Native command and heartbeat IPC |
| Timer pulses | Periodic processing |
| timer_timeout | Bounded IPC operations |
| SCHED_FIFO | Configured thread priorities |
| Priority-inheritance mutexes | Shared actuator state |
| ClockCycles | Clock consistency monitoring |
| CLOCK_MONOTONIC | Timestamp and freshness checks |
| POSIX shared memory | Forensic event transport |
| C11 atomics | SPSC event rings |

## 12. Source Layout

| Source | Responsibility |
|---|---|
| core/cs_policy.c | Temporal security policy |
| core/cs_features.c | Behavioural feature extraction |
| core/cs_model.c | Local anomaly model |
| core/cs_heartbeat.h | Authenticated heartbeat protocol |
| core/cs_clockguard.c | Clock consistency checks |
| core/cs_keys.c | Role-specific key management |
| core/cs_actuator.c | Simulated actuator safety |
| core/cs_evt.c | Forensic records and event rings |
| qnx/gateway.c | Native security gateway |
| qnx/actuator.c | Native actuator and watchdog |
| qnx/timewitness.c | Forensic event collection |
| tools/tw_verify.c | Forensic verification |
| tools/tw_replay.c | Counterfactual replay |
| dashboard/server.py | Local telemetry server |
| dashboard/index.html | Interactive dashboard |

## 13. Architectural Limitations

ChronoShield is a research prototype verified on QNX 8.0 in VirtualBox.

It does not establish hard real-time guarantees, physical-device safety, persistent replay protection, independent hardware watchdog operation or OS-enforced key isolation.

See THREAT_MODEL.md and EVALUATION.md for security limitations and measured results.