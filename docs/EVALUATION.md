\# ChronoShield V4.0 — Evaluation Report



\*\*Release:\*\* Phase 2B  

\*\*Platform:\*\* QNX Neutrino RTOS 8.0  

\*\*Architecture:\*\* x86\_64  

\*\*Environment:\*\* VirtualBox  

\*\*Actuator:\*\* Simulated single-axis robotic actuator



\## 1. Regression Testing



| Metric | Result |

|---|---:|

| Total checks | 474 |

| Passed | 474 |

| Failed | 0 |



The regression suite covers cryptography, wire formats, temporal policy, behavioural model hooks, clock monitoring, authenticated heartbeats, actuator guards, watchdog operation, forensic integrity and counterfactual replay.



Reproduce using:



```sh

make test

```



\## 2. Native QNX Evaluation



| Metric | Result |

|---|---:|

| Evaluated legitimate commands | 3,169 |

| Accepted legitimate commands | 3,145 |

| Rejected legitimate commands | 24 |

| Legitimate acceptance | 99.24% |

| Legitimate false rejection rate | 0.76% |

| Evaluated attack commands | 810 |

| Rejected attack commands | 799 |

| Attack rejection rate | 98.64% |

| Attack commands not rejected | 11 |



These figures describe the evaluated command responses from the scripted demonstration, not all possible attack scenarios.



\## 3. Attack-Specific Results



| Attack family | Rejected | Rejection rate |

|---|---:|---:|

| Replay | 20/20 | 100.00% |

| Stale commands | 264/266 | 99.25% |

| Forged commands | 100/100 | 100.00% |

| Drip attacks | 415/424 | 97.88% |

| Total | 799/810 | 98.64% |



Source: `evidence/phase2b\_native\_report.txt`



\## 4. Behavioural Layer Ablation



Earlier native QNX V3.5 experiments independently evaluated the deterministic cadence check and machine-learning model.



| Configuration | Attacks rejected | Legitimate acceptance |

|---|---:|---:|

| Temporal rules only | 384/810 (47.41%) | 100.00% |

| Temporal + cadence | 799/810 (98.64%) | 99.24% |

| Temporal + ML | 384/810 (47.41%) | 99.78% |

| Combined | 799/810 (98.64%) | 99.34% |



\### Interpretation



The deterministic cadence check accounted for the additional attack rejection observed in this workload.



The ML-only configuration did not independently increase attack rejection.



Machine learning remains an experimental supplementary security layer. Its effectiveness requires further evaluation.



These are historical ablation measurements, not final Phase 2B measurements.



\## 5. Native QNX Performance



Historical V3.5 policy microbenchmark:



\- Platform: QNX Neutrino 8.0 x86\_64.

\- Commands evaluated: 75,066.



| Configuration | Mean latency | P99 latency |

|---|---:|---:|

| Classic authentication and replay | 1.589 us | 2.758 us |

| Temporal policy | 1.624 us | 2.678 us |

| Temporal + behavioural layer | 2.942 us | 4.682 us |



Additional average processing latency: 1.318 microseconds.



These measurements cover policy processing rather than complete end-to-end IPC. They do not establish hard real-time guarantees or final-release worst-case execution time.



Source: `evidence/v35\_qnx\_benchmark.txt`



\## 6. Watchdog Evaluation



The scripted native QNX demonstration deliberately terminates the gateway process.



Observed results:



\- Watchdog activation.

\- Simulated actuator safe-state latch.

\- Final simulated velocity of zero.



The watchdog is a separate high-priority thread inside the actuator process.



Physical braking performance and independent hardware watchdog operation have not been evaluated.



\## 7. TimeWitness Evaluation



| Verification | Result |

|---|---|

| Original forensic log | PASS |

| Verified records | 1,831 |

| Expected anchor | MATCH |

| Modified forensic log | REJECTED |

| First invalid record | 33 |

| Tampered verification exit code | 1 |

| Counterfactual replays | 824 |

| Simulated hazardous outcomes | 301 |



The 301 hazardous outcomes are counterfactual simulation results, not actual physical incidents.



\### Reproduce



From the repository root:



```sh

make build/tw\_verify



./build/tw\_verify evidence/phase2b\_cs\_tw.log --anchor "$(cat evidence/phase2b\_anchor.txt)"



./build/tw\_verify evidence/phase2b\_tampered.log --anchor "$(cat evidence/phase2b\_anchor.txt)"

```



The original log must pass verification. The tampered log must fail.



Both demonstration logs use public demo keys.



\## 8. Security Hardening Evidence



| Security control | Status |

|---|---|

| Authenticated heartbeat | Tested |

| Heartbeat replay rejection | Tested |

| Heartbeat freshness validation | Tested |

| Role-specific key loading | Tested |

| Private-mode log verification | Tested |

| Anchored tail-truncation detection | Tested |

| Forensic write-failure handling | Fault-injection tested |

| Unknown actuator outcome handling | Partially validated |

| Persistent restart replay protection | Open |

| OS-enforced key isolation | Not implemented |



\## 9. Evaluation Limitations



\- The actuator and traffic workloads are simulated.

\- Native QNX execution was performed in VirtualBox.

\- The evaluated workload does not represent all possible attacks.

\- The behavioural model has not been validated on physical robotic traffic.

\- The current release does not provide persistent replay protection across gateway restarts.

\- Private-mode startup exhibited unexpected watchdog trips whose cause remains unconfirmed.

\- Public demonstration keys are not suitable for production.

\- Forensic durability and complete event capture are not guaranteed.

\- The project is not safety-certified.



\## 10. Evidence Files



\- `evidence/phase2b\_native\_report.txt`

\- `evidence/phase2b\_cs\_tw.log`

\- `evidence/phase2b\_tampered.log`

\- `evidence/phase2b\_anchor.txt`

\- `evidence/phase2b\_private\_verification.txt`

\- `evidence/v35\_qnx\_benchmark.txt`

\- `evidence/ablation\_A\_temporal.txt`

\- `evidence/ablation\_B\_cadence.txt`

\- `evidence/ablation\_C\_ml.txt`

\- `evidence/ablation\_D\_combined.txt`



Earlier host simulation results are preserved in `docs/EVALUATION-HISTORICAL.md`. They describe an earlier development version and must not be interpreted as measurements of the final Phase 2B release.



\## Conclusion



ChronoShield demonstrates an integrated temporal security architecture running natively on QNX 8.0.



The evaluated prototype combines deterministic command validation, behavioural analysis, authenticated watchdog monitoring and verifiable forensic records while maintaining 99.24% legitimate command acceptance in the recorded native workload.

