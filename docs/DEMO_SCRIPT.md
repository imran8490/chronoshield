# 3-minute demo video script (QNX 8.0, screen recording of QEMU)

Record the QNX terminal (split into panes or run `run_demo.sh`). Keep it under 3:00. Show the QNX version first (`uname -a`).

| time | on screen | say |
|---|---|---|
| 0:00-0:15 | `uname -a` showing QNX 8.0, then `ls` of the binaries | "ChronoShield is a temporal security firewall for QNX robots and medical devices: it treats time as a security input." |
| 0:15-0:35 | `./run_demo.sh` start: timewitness, actuator, gateway banners | "Four QNX processes talk over named channels and pulses; the watchdog runs at priority 80." |
| 0:35-0:55 | stage 1 `cmd_source normal`: all accepted | "Legitimate controller: everything accepted, zero false rejections." |
| 0:55-1:25 | stages 2-4: replay, stale, forged | "A classic authenticated channel passes replayed and late packets. ChronoShield rejects them by reason: REPLAY, STALE, AUTH." |
| 1:25-1:50 | stage 5: drip | "This attack obeys every rule. Only the local behavioural model sees it - trained on normal traffic only." |
| 1:50-2:15 | stage 6: `kill -9` gateway, actuator prints SAFE STATE | "Now I kill the security service. The independent watchdog notices in 100 ms and drives the robot to a safe state." |
| 2:15-2:45 | stages 7-9: `tw_verify` OK, tamper → FAIL, `tw_replay` counterfactual | "Every decision is in a hash-chained black box. Flip one byte: detected. And for each rejection we replay what would have happened: this one would have hit the wall at 146 mm/s." |
| 2:45-3:00 | README results table | "Honest results, limits, and full reproduction steps are in the repo. MIT licensed." |

Tip: if the live QNX run shows different numbers from `docs/DEMO_OUTPUT.txt`, say so - the host numbers are a simulation.
