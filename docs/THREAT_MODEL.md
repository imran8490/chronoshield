# ChronoShield V4.0 — Threat Model

**Release:** Phase 2B  
**Platform:** QNX Neutrino RTOS 8.0, x86_64  
**Status:** Research prototype, native QNX execution verified.

## 1. Protected Assets

ChronoShield is designed to protect:

- Temporal integrity of robotic control commands.
- Command authenticity and ordering.
- Simulated actuator safety state.
- Gateway heartbeat integrity.
- Forensic records and security decision history.

The current implementation uses a simulated single-axis actuator, not a physical robot or medical device.

## 2. Attacker Model

The assumed attacker may:

- Inject or modify command messages.
- Replay previously authenticated commands.
- Delay or reorder commands.
- Generate abnormal command traffic.
- Attempt to interrupt gateway operation.
- Modify recorded forensic evidence.

Cryptographic protection assumes the attacker does not possess the relevant private keys.

Public demonstration keys are intentionally known and do not provide this security boundary.

## 3. Security Controls

| Threat | Defence |
|---|---|
| Forged commands | HMAC-SHA256 authentication |
| Modified commands | Message integrity verification |
| Replay attacks | In-memory sequence tracking |
| Stale commands | Freshness validation |
| Missed deadlines | Sender deadline enforcement |
| Invalid command ordering | Deterministic state machine |
| Excessive command cadence | Rate and cadence enforcement |
| Behavioural anomalies | Offline one-class Mahalanobis model |
| Clock inconsistency | Monotonic clock and ClockCycles monitoring |
| Gateway failure | Authenticated heartbeat watchdog |
| Forged heartbeat | HMAC authentication |
| Replayed heartbeat | Increasing timestamp validation |
| Stale heartbeat | Timestamp freshness validation |
| Unsafe actuator movement | Simulated actuator safety constraints |
| Modified forensic records | HMAC-chained log verification |
| Log tail truncation | Independently retained anchor verification |
| Unnecessary key exposure | Role-specific key loading |

## 4. Verified Security Evidence

The Phase 2B native QNX demonstration produced the following results:

| Metric | Observed result |
|---|---:|
| Host regression checks | 474/474 passed |
| Attack rejection | 799/810 (98.64%) |
| Legitimate acceptance | 3145/3169 (99.24%) |
| Legitimate false rejection rate | 0.76% |
| Drip attack rejection | 415/424 (97.88%) |
| Forensic records verified | 1,831 |
| Counterfactual replays | 824 |
| Simulated hazardous outcomes | 301 |
| Watchdog activation | Observed |
| Modified log detection | Record 33 |

These measurements apply to the evaluated scripted workload and are not universal security guarantees.

## 5. Machine Learning Security Boundary

The behavioural model supplements deterministic security controls.

It cannot override deterministic policy rejections.

Safe-direction commands are protected from model-based rejection.

Earlier native QNX ablation experiments showed that the deterministic cadence check accounted for the additional drip attack rejection in the tested workload.

The ML-only configuration did not independently improve attack rejection in that experiment.

Behavioural anomalies are not necessarily malicious, and malicious commands may resemble legitimate traffic.

## 6. Heartbeat and Watchdog Security

The gateway sends authenticated heartbeat messages using native QNX message passing.

The actuator watchdog validates:

- Message authentication.
- Heartbeat domain.
- Timestamp freshness.
- Increasing heartbeat timestamps.

The watchdog monitors heartbeat silence against a configured 100 ms timeout.

Loss of valid heartbeats can activate the simulated actuator's safe-state latch.

The watchdog operates as a high-priority thread inside the actuator process. It is independent of the gateway process but not independent of the actuator process.

Unexpected watchdog trips were observed during private-mode startup testing. Their cause remains unconfirmed.

## 7. Cryptographic Key Management

Private mode supports separate key roles:

- CMD: controller command authentication.
- ACT: gateway-to-actuator authentication.
- HB: heartbeat authentication.
- LOG: forensic log authentication.

Processes load only the key roles required for their operation.

This does not establish operating-system-level key isolation.

Secure provisioning, restrictive permissions, separate process identities and key rotation remain deployment responsibilities.

## 8. Forensic Integrity

TimeWitness uses HMAC-chained records to detect modifications and structural inconsistencies.

A trusted external anchor is required to detect valid-tail truncation.

The dashboard verifies a log snapshot before decoding its recorded events.

Unknown actuator execution outcomes are distinguished from confirmed rejections and excluded from counterfactual rejection analysis.

Forensic write-failure handling has been tested using fault injection. Durable storage guarantees and complete safety interlocking with logging failures have not been established.

Counterfactual replay represents simulated alternative outcomes, not actual physical accidents.

## 9. Known Limitations

### CS-03 — Restart Replay Protection

**Status: Open**

Replay sequence state is maintained in memory.

A gateway restart resets its replay history. Previously authenticated commands that remain within the applicable freshness window may therefore become eligible for replay.

Persistent replay protection has not been completed in the Phase 2B release.

### Normally Timed Harmful Commands

Valid commands with harmful intent may satisfy gateway timing and authentication rules.

The simulated actuator guard provides an additional protection layer but does not establish comprehensive physical safety.

### Behavioural Detection

Legitimate and malicious timing patterns can overlap.

Detection accuracy depends on the workload, model calibration and deployment conditions.

Commissioning must occur in a trusted environment to reduce baseline-poisoning risks.

### Watchdog Independence

A failure of the complete actuator process can also disable its watchdog thread.

An independent hardware watchdog is recommended for future physical deployments.

### Process and IPC Isolation

Role-specific key loading does not prevent a sufficiently privileged process from accessing other processes' key files.

QNX service-name protection, process identities and ability restrictions require deployment-level configuration.

### Actuator Execution Uncertainty

A missing acknowledgement does not prove that a command was never executed.

Unknown outcomes are reported separately,