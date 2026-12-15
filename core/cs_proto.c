#include "cs_proto.h"
#include "cs_sha256.h"
#include <string.h>

void cs_put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
void cs_put_u64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
uint32_t cs_get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
uint64_t cs_get_u64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static const char *const reason_names[CS_R__COUNT] = {
    "OK", "FLAGGED", "LATE_SAFE", "MALFORMED", "AUTH_FAIL", "REPLAY", "SEQ_GAP",
    "CLOCK_SKEW", "STALE", "BAD_WINDOW", "DEADLINE", "BURST", "RANGE", "BAD_SEQUENCE",
    "ANOMALY", "TIME_FAULT", "ACT_LATE", "ACT_AUTH", "SAFE_LATCHED", "WD_TRIP", "ACT_UNCONFIRMED"
};

const char *cs_reason_str(cs_reason_t r)
{
    return ((unsigned)r < CS_R__COUNT) ? reason_names[r] : "?";
}

const char *cs_cmd_str(int cmd)
{
    switch (cmd) {
    case CS_CMD_ENABLE:   return "ENABLE";
    case CS_CMD_SET_VEL:  return "SET_VEL";
    case CS_CMD_STOP:     return "STOP";
    case CS_CMD_TOOL_ON:  return "TOOL_ON";
    case CS_CMD_TOOL_OFF: return "TOOL_OFF";
    case CS_CMD_DISABLE:  return "DISABLE";
    default:              return "?";
    }
}

int cs_cmd_is_safe_direction(int cmd)
{
    return cmd == CS_CMD_STOP || cmd == CS_CMD_TOOL_OFF || cmd == CS_CMD_DISABLE;
}

void cs_wire_encode(const cs_cmd_t *c, const uint8_t key[CS_KEY_LEN], uint8_t out[CS_WIRE_LEN])
{
    cs_put_u32(out + 0, CS_MAGIC);
    out[4] = CS_VERSION;
    out[5] = c->cmd;
    out[6] = 0; out[7] = 0;                       /* flags, must be zero */
    cs_put_u32(out + 8, c->seq);
    cs_put_u32(out + 12, (uint32_t)c->param);
    cs_put_u64(out + 16, c->ts_ns);
    cs_put_u64(out + 24, c->deadline_ns);
    cs_hmac_sha256(key, CS_KEY_LEN, out, CS_BODY_LEN, out + CS_BODY_LEN);
}

cs_reason_t cs_wire_parse(const uint8_t *in, size_t len, cs_cmd_t *out)
{
    if (len != CS_WIRE_LEN) return CS_R_MALFORMED;
    if (cs_get_u32(in) != CS_MAGIC) return CS_R_MALFORMED;
    if (in[4] != CS_VERSION) return CS_R_MALFORMED;
    if (in[5] < 1 || in[5] >= CS_CMD__COUNT) return CS_R_MALFORMED;
    if (in[6] != 0 || in[7] != 0) return CS_R_MALFORMED;
    out->cmd = in[5];
    out->seq = cs_get_u32(in + 8);
    out->param = (int32_t)cs_get_u32(in + 12);
    out->ts_ns = cs_get_u64(in + 16);
    out->deadline_ns = cs_get_u64(in + 24);
    return CS_R_OK;
}

int cs_wire_mac_ok(const uint8_t in[CS_WIRE_LEN], const uint8_t key[CS_KEY_LEN])
{
    uint8_t mac[32];
    int ok;
    cs_hmac_sha256(key, CS_KEY_LEN, in, CS_BODY_LEN, mac);
    ok = cs_ct_equal(mac, in + CS_BODY_LEN, CS_MAC_LEN);
    cs_secure_zero(mac, sizeof mac);
    return ok;
}
