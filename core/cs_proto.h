/* ChronoShield - command wire format, reason codes (portable C99). */
#ifndef CS_PROTO_H
#define CS_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define CS_MAGIC     0x31485343u      /* "CSH1" read little-endian */
#define CS_VERSION   1
#define CS_BODY_LEN  32
#define CS_MAC_LEN   32
#define CS_WIRE_LEN  (CS_BODY_LEN + CS_MAC_LEN)
#define CS_KEY_LEN   32

typedef enum {
    CS_CMD_ENABLE  = 1,   /* arm drive, zero motion state (also the re-arm command) */
    CS_CMD_SET_VEL = 2,   /* param = velocity setpoint, mm/s (signed) */
    CS_CMD_STOP    = 3,   /* velocity setpoint := 0 */
    CS_CMD_TOOL_ON = 4,   /* energise tool (only while stationary) */
    CS_CMD_TOOL_OFF = 5,
    CS_CMD_DISABLE = 6,
    CS_CMD__COUNT  = 7
} cs_cmd_id_t;

typedef enum { CS_V_ACCEPT = 0, CS_V_REJECT = 1 } cs_verdict_t;

typedef enum {
    CS_R_OK = 0,
    CS_R_FLAGGED,       /* accepted, but anomaly score above flag threshold   */
    CS_R_LATE_SAFE,     /* accepted late: safe-direction command (STOP etc.)  */
    CS_R_MALFORMED,
    CS_R_AUTH,          /* HMAC mismatch                                       */
    CS_R_REPLAY,        /* sequence number already consumed / out of order     */
    CS_R_SEQ_GAP,       /* implausible sequence jump                           */
    CS_R_CLOCK_SKEW,    /* timestamp in the future beyond tolerance            */
    CS_R_STALE,         /* too old                                             */
    CS_R_BAD_WINDOW,    /* deadline <= timestamp or validity too long          */
    CS_R_DEADLINE,      /* deadline already passed on arrival                  */
    CS_R_BURST,         /* rate cap exceeded                                   */
    CS_R_RANGE,         /* parameter outside safety envelope                   */
    CS_R_SEQUENCE,      /* unsafe command order                                */
    CS_R_ANOMALY,       /* behavioural model: score above reject threshold     */
    CS_R_TIME_FAULT,    /* gateway clock guard tripped (fail-safe)             */
    CS_R_ACT_LATE,      /* actuator: deadline missed at execution time         */
    CS_R_ACT_AUTH,      /* actuator: bad gateway MAC / not from gateway        */
    CS_R_SAFE_LATCHED,  /* actuator latched in safe state                      */
    CS_R_WD_TRIP,       /* watchdog tripped                                    */
    CS_R_ACT_UNCONFIRMED, /* no valid actuator acknowledgement; outcome unknown */
    CS_R__COUNT
} cs_reason_t;

typedef struct {
    uint8_t  cmd;
    uint32_t seq;
    int32_t  param;
    uint64_t ts_ns;        /* sender monotonic send time           */
    uint64_t deadline_ns;  /* do not execute after this instant    */
} cs_cmd_t;

const char *cs_reason_str(cs_reason_t r);
const char *cs_cmd_str(int cmd);
/* STOP / TOOL_OFF / DISABLE move the system toward safety: a late one is still useful. */
int cs_cmd_is_safe_direction(int cmd);

/* Little-endian helpers */
void     cs_put_u32(uint8_t *p, uint32_t v);
void     cs_put_u64(uint8_t *p, uint64_t v);
uint32_t cs_get_u32(const uint8_t *p);
uint64_t cs_get_u64(const uint8_t *p);

/* Serialise + sign (HMAC-SHA256 over the 32-byte body). */
void        cs_wire_encode(const cs_cmd_t *c, const uint8_t key[CS_KEY_LEN],
                           uint8_t out[CS_WIRE_LEN]);
/* Structural validation only (length, magic, version, cmd id, flags). */
cs_reason_t cs_wire_parse(const uint8_t *in, size_t len, cs_cmd_t *out);
/* 1 if the MAC verifies under key (constant time). */
int         cs_wire_mac_ok(const uint8_t in[CS_WIRE_LEN], const uint8_t key[CS_KEY_LEN]);

/* Reply from gateway to a command source (8 bytes). */
typedef struct {
    uint8_t verdict;   /* cs_verdict_t */
    uint8_t reason;    /* cs_reason_t  */
    uint8_t top_feat;  /* 0xFF = none  */
    uint8_t pad;
    float   score;
} cs_reply_t;

#endif
