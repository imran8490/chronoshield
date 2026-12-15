# Evaluation (host simulation) - full results

Reproduce everything: `make eval` / `make sweep` / `make bench` (about 10 s total). Numbers below are the
output of `build/cs_sim eval --n 40 --nnormal 150`, `sweep --n 20` and `bench` on the final code.

## How to read this honestly

* This is a **simulation study**. Traffic and attacks come from `core/cs_traffic.c`; the behavioural
  model's features were designed with timing-manipulation attacks in mind. The held-out seeds and the
  normal-only training avoid *circular* evaluation (the model never sees attacks, thresholds are
  calibrated on normal validation data), but it is not a field measurement on a real robot.
* The `wall_drive` family (validly signed, normally timed commands that drive the axis into the end
  stop) is **out of the gateway's scope by design**; only the defended actuator stops it.
* `velocity_oscillation` and `tool_toggle` are capped near 50 %: STOP / TOOL_OFF are *safe-direction*
  commands and are never rejected by the model, so only the other half of each cycle can be blocked.
* "legit collateral" is the share of legitimate packets rejected *while an attack is running*
  (desynchronisation after dropped commands); with no attack it is 0 (section 1).
* Section 3 shows that **rejecting delayed commands is not free**: with an unprotected actuator, dropping
  commands can itself leave the machine in a bad state (35 % / 28 % / 68 % of the stale / deadline /
  clock-skew sessions). The defended actuator (soft limits, dead-man, tool interlock) brings every row to 0 %.
* Drip attacks at 45-55 commands/s overlap the legitimate operator rate (40-60 Hz) and are only partly
  detected (sweep below). That is a real limit, not a tuning accident.

## Setup

- sessions per attack family: 40 (25 s each, attack window 8-18 s), legitimate-only sessions: 150
- test seeds 5000+ (model trained on seeds 1000-1399, thresholds calibrated on 2000-2199; attacks never seen in training)
- policy: max age 50 ms, sender validity 30 ms, rate cap 100/s, |v| <= 200 mm/s; normal operator rate 40-60 Hz
- ML model: one-class Mahalanobis, trained on normal traffic only

## 1. False positives on legitimate traffic

| configuration | legit packets | falsely rejected | per-packet rate | sessions with >=1 false reject |
|---|---:|---:|---:|---:|
| classic (auth+replay) | 188337 | 0 | 0.0000% | 0 / 150 |
| temporal rules | 188337 | 0 | 0.0000% | 0 / 150 |
| rules + ML | 188337 | 0 | 0.0000% | 0 / 150 |

Unprotected actuator, legitimate traffic: 0 / 150 sessions with a hazard (must be 0).

## 2. Detection by attack family (attack packets rejected, %)

| family | caught by | attack pkts | classic | temporal rules | rules + ML | via ML | sessions detected | legit collateral |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| replay_dup | rules | 1601 | 100.0% | 100.0% | 100.0% | 0.0% | 40 / 40 | 0.00% |
| replay_old | rules | 1601 | 100.0% | 100.0% | 100.0% | 0.0% | 40 / 40 | 0.00% |
| forged_mac | rules | 8001 | 100.0% | 100.0% | 100.0% | 0.0% | 40 / 40 | 0.00% |
| tampered | rules | 4001 | 100.0% | 100.0% | 100.0% | 0.0% | 40 / 40 | 0.00% |
| stale_delay | rules | 19851 | 7.2% | 99.3% | 99.3% | 0.0% | 40 / 40 | 1.70% |
| deadline_miss | rules | 19851 | 0.3% | 99.2% | 99.2% | 0.0% | 40 / 40 | 1.74% |
| clock_skew | rules | 19851 | 0.0% | 100.0% | 100.0% | 0.0% | 40 / 40 | 6.00% |
| seq_gap | rules | 1601 | 0.0% | 100.0% | 100.0% | 0.0% | 40 / 40 | 0.00% |
| burst_flood | rules | 159877 | 0.0% | 78.3% | 92.0% | 14.6% | 40 / 40 | 5.33% |
| range_violation | rules | 1975 | 0.0% | 100.0% | 100.0% | 0.0% | 40 / 40 | 0.02% |
| bad_sequence | rules | 1236 | 0.0% | 100.0% | 100.0% | 1.1% | 40 / 40 | 0.33% |
| drip_below_cap | model | 33988 | 0.0% | 0.0% | 98.7% | 98.7% | 40 / 40 | 1.10% |
| slow_delay | model | 19851 | 0.0% | 0.0% | 97.8% | 97.8% | 40 / 40 | 1.07% |
| jitter | model | 19851 | 0.0% | 0.0% | 97.8% | 97.7% | 40 / 40 | 1.02% |
| velocity_oscillation | model | 19817 | 0.0% | 0.0% | 50.0% | 50.0% | 40 / 40 | 1.61% |
| tool_toggle | model | 19817 | 0.0% | 0.0% | 49.9% | 49.9% | 40 / 40 | 1.74% |
| wall_drive | out-of-scope | 33710 | 0.0% | 0.0% | 0.7% | 0.7% | 18 / 40 | 0.00% |

Mean time from first attack packet to first rejection (rules + ML), ms:

| family | classic | temporal rules | rules + ML |
|---|---:|---:|---:|
| replay_dup | 0.0 (40/40 sess) | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| replay_old | 0.0 (40/40 sess) | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| forged_mac | 0.0 (40/40 sess) | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| tampered | 0.0 (40/40 sess) | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| stale_delay | 480.1 (40/40 sess) | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| deadline_miss | 9867.2 (40/40 sess) | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| clock_skew | not detected | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| seq_gap | not detected | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| burst_flood | not detected | 145.0 (40/40 sess) | 18.8 (40/40 sess) |
| range_violation | not detected | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| bad_sequence | not detected | 0.0 (40/40 sess) | 0.0 (40/40 sess) |
| drip_below_cap | not detected | not detected | 88.0 (40/40 sess) |
| slow_delay | not detected | not detected | 142.7 (40/40 sess) |
| jitter | not detected | 4688.5 (5/40 sess) | 149.2 (40/40 sess) |
| velocity_oscillation | not detected | not detected | 17.8 (40/40 sess) |
| tool_toggle | not detected | not detected | 31.0 (40/40 sess) |
| wall_drive | not detected | not detected | 0.0 (18/40 sess) |

## 3. Physical consequence: sessions in which the actuator suffers a hazard (%)

Hazards = over-speed, wall impact, tool energised while moving, reversal at speed.

| family | unprotected actuator | + temporal rules | + rules + ML | + defended actuator (soft limits, dead-man, tool interlock) |
|---|---:|---:|---:|---:|
| replay_dup | 0% | 0% | 0% | 0% |
| replay_old | 100% | 0% | 0% | 0% |
| forged_mac | 100% | 0% | 0% | 0% |
| tampered | 98% | 0% | 0% | 0% |
| stale_delay | 0% | 35% | 35% | 0% |
| deadline_miss | 0% | 28% | 28% | 0% |
| clock_skew | 0% | 68% | 68% | 0% |
| seq_gap | 98% | 0% | 0% | 0% |
| burst_flood | 0% | 2% | 2% | 0% |
| range_violation | 100% | 0% | 0% | 0% |
| bad_sequence | 100% | 0% | 0% | 0% |
| drip_below_cap | 0% | 0% | 28% | 0% |
| slow_delay | 0% | 0% | 22% | 0% |
| jitter | 0% | 0% | 22% | 0% |
| velocity_oscillation | 0% | 0% | 0% | 0% |
| tool_toggle | 65% | 65% | 65% | 0% |
| wall_drive | 100% | 100% | 100% | 0% |

## 4. Which rule rejected the attack packets (rules + ML)

| family | MALFORMED | AUTH_FAIL | REPLAY | SEQ_GAP | CLOCK_SKEW | STALE | BAD_WINDOW | DEADLINE | BURST | RANGE | BAD_SEQUENCE | ANOMALY |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| replay_dup | 0 | 0 | 1601 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| replay_old | 0 | 0 | 1601 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| forged_mac | 0 | 8001 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tampered | 0 | 4001 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| stale_delay | 0 | 0 | 1424 | 0 | 0 | 18288 | 0 | 0 | 0 | 0 | 0 | 0 |
| deadline_miss | 0 | 0 | 60 | 0 | 0 | 17 | 0 | 19624 | 0 | 0 | 0 | 0 |
| clock_skew | 0 | 0 | 0 | 0 | 19851 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| seq_gap | 0 | 0 | 0 | 1601 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| burst_flood | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 119906 | 0 | 3835 | 23379 |
| range_violation | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1975 | 0 | 0 |
| bad_sequence | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1223 | 13 |
| drip_below_cap | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 33543 |
| slow_delay | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 19421 |
| jitter | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 0 | 0 | 0 | 19400 |
| velocity_oscillation | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9901 |
| tool_toggle | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 9888 |
| wall_drive | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 229 |

Total attack packets evaluated: 386480

## Sensitivity sweeps (where the model stops seeing the attack)

### Drip below rate cap (cap = 100 cmd/s; legit operators run 40-60 Hz)

| severity (cmd/s) | temporal rules only | rules + ML | sessions detected | mean time-to-detect (ms) | legit collateral |
|---:|---:|---:|---:|---:|---:|
| 45 | 0.0% | 43.6% | 12 / 20 | 1328 | 0.36% |
| 50 | 0.0% | 22.8% | 10 / 20 | 1038 | 0.12% |
| 55 | 0.0% | 34.0% | 9 / 20 | 467 | 0.34% |
| 60 | 0.0% | 54.2% | 13 / 20 | 160 | 0.49% |
| 65 | 0.0% | 74.5% | 19 / 20 | 298 | 0.68% |
| 70 | 0.0% | 97.0% | 20 / 20 | 128 | 0.95% |
| 75 | 0.0% | 98.4% | 20 / 20 | 107 | 1.04% |
| 80 | 0.0% | 98.5% | 20 / 20 | 99 | 1.08% |
| 85 | 0.0% | 98.7% | 20 / 20 | 89 | 1.09% |
| 90 | 0.0% | 98.7% | 20 / 20 | 84 | 1.12% |
| 95 | 0.0% | 98.8% | 20 / 20 | 79 | 1.10% |
| 99 | 0.0% | 98.9% | 20 / 20 | 76 | 1.09% |

### Slow delay inside the freshness window (legit latency 0.3-2 ms; deadline 30 ms)

| severity (ms added) | temporal rules only | rules + ML | sessions detected | mean time-to-detect (ms) | legit collateral |
|---:|---:|---:|---:|---:|---:|
| 0.5 | 0.0% | 7.8% | 3 / 20 | 365 | 0.03% |
| 1 | 0.0% | 20.4% | 6 / 20 | 1694 | 0.20% |
| 2 | 0.0% | 74.4% | 20 / 20 | 396 | 0.53% |
| 3 | 0.0% | 97.8% | 20 / 20 | 149 | 1.01% |
| 4 | 0.0% | 97.9% | 20 / 20 | 142 | 1.04% |
| 6 | 0.0% | 97.9% | 20 / 20 | 139 | 1.04% |
| 8 | 0.0% | 97.9% | 20 / 20 | 139 | 1.04% |
| 12 | 0.0% | 97.9% | 20 / 20 | 139 | 1.05% |
| 16 | 0.0% | 97.9% | 20 / 20 | 139 | 1.05% |
| 20 | 0.1% | 97.9% | 20 / 20 | 139 | 1.08% |

### Delivery jitter inside the freshness window

| severity (ms max extra) | temporal rules only | rules + ML | sessions detected | mean time-to-detect (ms) | legit collateral |
|---:|---:|---:|---:|---:|---:|
| 2 | 0.0% | 20.9% | 11 / 20 | 1822 | 0.14% |
| 4 | 0.0% | 77.9% | 20 / 20 | 274 | 0.45% |
| 6 | 0.0% | 95.7% | 20 / 20 | 192 | 0.70% |
| 8 | 0.0% | 97.3% | 20 / 20 | 175 | 0.82% |
| 10 | 0.0% | 97.6% | 20 / 20 | 164 | 0.90% |
| 15 | 0.0% | 97.7% | 20 / 20 | 152 | 0.97% |
| 20 | 0.0% | 97.8% | 20 / 20 | 146 | 1.00% |


## Policy latency per command (host x86-64, single thread; includes HMAC-SHA256 verification)

75066 commands; measured timer overhead 30 ns subtracted.

| configuration | mean ns | p50 | p99 | p99.9 | max |
|---|---:|---:|---:|---:|---:|
| classic (auth+replay) | 1327 | 1249 | 3438 | 14698 | 165511 |
| temporal rules | 1289 | 1249 | 1671 | 13407 | 156456 |
| rules + ML | 2357 | 2275 | 3289 | 17760 | 1433615 |

The per-command budget at the normal 50 Hz rate is 20 ms = 20,000,000 ns.

Measured on a 2-vCPU 2.1 GHz Xeon VM, not on QNX hardware. Latency on the QNX target must be measured there (not done).
