# ChronoShield V4.0 — Hackathon Submission

## Project Title

ChronoShield — AI-Assisted Temporal Security Firewall for QNX 8.0

## Tagline

The right command at the wrong time is still a threat.

## Category

Robotics & Medical

## Inspiration

Traditional security systems verify whether a command is authentic, but an authentic command can still become dangerous when executed at the wrong time.

ChronoShield was created to address this overlooked dimension of robotic security: temporal integrity.

## What It Does

ChronoShield combines deterministic temporal security, offline machine learning, authenticated heartbeat monitoring, actuator safety enforcement and tamper-evident forensic logging.

It detects replayed, stale, forged, improperly sequenced and abnormally paced commands before forwarding them to a simulated robotic actuator.

A high-priority watchdog inside the actuator process monitors authenticated gateway heartbeats and triggers a safe-state latch when valid heartbeats are lost.

TimeWitness provides HMAC-chained forensic records and counterfactual replay to demonstrate the potential consequences of rejected commands.

An interactive dashboard visualizes verified QNX telemetry, security decisions, watchdog events and simulated hazards.

## How We Built It

ChronoShield is implemented primarily in C and runs offline without external AI APIs.

The project uses native QNX technologies:

- MsgSend, MsgReceive and MsgReply
- Named IPC channels
- SCHED_FIFO scheduling
- Priority-inheritance mutexes
- Timer pulses and bounded IPC timeouts
- ClockCycles and monotonic clock monitoring
- POSIX shared memory and atomic event rings

The behavioural layer combines an offline one-class Mahalanobis model with a separate deterministic cadence check.

## Verified Results

Native QNX Neutrino 8.0 testing on an x86_64 VirtualBox target demonstrated:

- 474/474 host regression checks passed.
- 98.64% attack rejection (799/810).
- 99.24% legitimate command acceptance (3145/3169).
- 0.76% legitimate false rejection rate.
- 97.88% drip attack rejection.
- 1,831 verified forensic records.
- 824 counterfactual replays.
- 301 simulated hazardous outcomes identified.
- Watchdog safe-state activation during the gateway termination demonstration.
- Tampered forensic log rejected at record 33.

An earlier native QNX policy microbenchmark measured a P99 processing latency of 4.682 microseconds for the combined behavioural configuration.

## Challenges We Faced

- Maintaining security without unnecessarily rejecting legitimate commands.
- Separating deterministic cadence detection from machine-learning contributions.
- Authenticating watchdog heartbeats.
- Handling uncertain actuator execution outcomes.
- Detecting forensic log modification and anchored tail truncation.
- Introducing role-specific cryptographic key loading.

## Accomplishments

ChronoShield was successfully compiled using QNX SDP 8.0 and executed on QNX Neutrino 8.0.

The project demonstrates native IPC, temporal command validation, authenticated watchdog monitoring, forensic verification and interactive recorded telemetry in an integrated prototype.

## What We Learned

Timing is an important security property alongside authentication and message integrity.

Our ablation experiments showed that deterministic cadence detection accounted for the additional drip attack rejection in the tested workload. The ML-only configuration did not independently improve attack rejection in that experiment.

This distinction is documented to avoid overstating the contribution of machine learning.

## What's Next

- Persistent replay protection across process restarts.
- Operating-system-level key and process isolation.
- Improved behavioural model validation.
- Physical robotic hardware testing.
- Independent hardware watchdog integration.
- Further real-time performance and safety validation.

## Limitations

ChronoShield is a research prototype using a simulated actuator. It is not safety-certified.

Native QNX execution was verified in VirtualBox, but hard real-time guarantees and physical-device safety have not been established.

The current release uses in-memory replay state. Demo keys are public, and private-mode key loading does not establish OS-level isolation.

Historical benchmark results are not end-to-end latency guarantees for the final release.

## Built With

C, Python, QNX Neutrino RTOS 8.0, QNX SDP 8.0, native QNX IPC, HMAC-SHA256, machine learning, HTML, CSS and JavaScript.

## License

MIT

## Submission Checklist

- [x] Native QNX compilation
- [x] Native QNX execution
- [x] Host regression testing
- [x] Forensic integrity verification
- [x] Tamper detection
- [x] Interactive dashboard
- [ ] Final repository security review
- [ ] Public GitHub repository
- [ ] Final demonstration video
- [ ] Hackathon submission