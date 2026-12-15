import struct
import json
import math
import sys
from pathlib import Path

RECORD_SIZE = 120

EVENTS = {
    1: "START",
    2: "DECISION",
    3: "SAFE_ENTER",
    4: "SAFE_EXIT",
    5: "WATCHDOG_TRIP",
    6: "CLOCK_FAULT",
    7: "ACTUATOR_REJECT",
    8: "LOG_GAP",
    9: "COUNTERFACTUAL",
    10: "GUARD_CLAMP"
}

REASONS = [
    "OK", "FLAGGED", "LATE_SAFE",
    "MALFORMED", "AUTH", "REPLAY",
    "SEQ_GAP", "CLOCK_SKEW", "STALE",
    "BAD_WINDOW", "DEADLINE", "BURST",
    "RANGE", "BAD_SEQUENCE", "ANOMALY",
    "TIME_FAULT", "ACT_LATE", "ACT_AUTH",
    "SAFE_LATCHED", "WD_TRIP",
    "ACT_UNCONFIRMED"
]

def decode(path):
    data = Path(path).read_bytes()

    if len(data) % RECORD_SIZE:
        raise ValueError("Partial binary record")

    events = []

    for offset in range(0, len(data), RECORD_SIZE):
        record = data[offset:offset + RECORD_SIZE]
        index = struct.unpack_from("<Q", record, 0)[0]

        if index != offset // RECORD_SIZE:
            raise ValueError("Invalid record index")

        e = record[8:88]
        src, typ, verdict, reason = e[:4]
        score = struct.unpack_from("<f", e, 48)[0]

        events.append({
            "index": index,
            "source": src,
            "type": EVENTS.get(typ, "UNKNOWN"),
            "verdict": verdict,
            "reason": REASONS[reason]
                if reason < len(REASONS) else "UNKNOWN",
            "sequence": struct.unpack_from("<I", e, 4)[0],
            "time_ns": struct.unpack_from("<Q", e, 8)[0],
            "age_ms": struct.unpack_from("<q", e, 32)[0] / 1e6,
            "command": e[40],
            "top_feature": e[41],
            "enabled": bool(e[42] & 1),
            "tool_on": bool(e[42] & 2),
            "safe": bool(e[42] & 4),
            "parameter": struct.unpack_from("<i", e, 44)[0],
            "score": score if math.isfinite(score) else None,
            "position_mm": struct.unpack_from("<i", e, 52)[0] / 1000,
            "velocity_mm_s": struct.unpack_from("<i", e, 56)[0] / 1000,
            "x0": struct.unpack_from("<i", e, 60)[0],
            "x1": struct.unpack_from("<i", e, 64)[0],
            "x2": struct.unpack_from("<i", e, 68)[0],
            "x3": struct.unpack_from("<i", e, 72)[0],
            "dropped": struct.unpack_from("<I", e, 76)[0]
        })

    return events

if __name__ == "__main__":
    events = decode(sys.argv[1])
    print("Decoded records:", len(events))
    print(json.dumps(events[:3], indent=2))
