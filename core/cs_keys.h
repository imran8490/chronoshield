/* ChronoShield - key material handling (portable C99).
 *
 * Three independent 256-bit keys:
 *   cmd : controller  -> gateway   (HMAC over every command)
 *   act : gateway     -> actuator  (the actuator never trusts the controller key or the network)
 *   log : TimeWitness hash-chain key
 * A key file holds three lines of 64 hex characters (cmd, act, log).
 *
 * DEMO KEYS ARE PUBLIC.  They exist so the demo runs out of the box; any real
 * deployment must provision its own keys (see docs/THREAT_MODEL.md).            */
#ifndef CS_KEYS_H
#define CS_KEYS_H

#include <stdint.h>

typedef struct {
    uint8_t cmd[32];
    uint8_t act[32];
    uint8_t log[32];
    int     is_demo;
} cs_keys_t;

void cs_keys_demo(cs_keys_t *k);
/* 0 on success; negative on error (file missing / malformed). */
int  cs_keys_load(const char *path, cs_keys_t *k);
/* Load from $CS_KEYFILE if set, else fall back to the public demo keys.  Returns 1 if demo keys. */
int  cs_keys_from_env(cs_keys_t *k);

/* Role-scoped loader: only requested files are opened. */
#define CS_KEY_CMD 1u
#define CS_KEY_ACT 2u
#define CS_KEY_LOG 4u
int cs_key_read(const char *path, uint8_t out[32]);
int cs_keys_role(cs_keys_t *k, unsigned mask);
#endif
