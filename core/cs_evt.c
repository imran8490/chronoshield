#include "cs_evt.h"
#include "cs_sha256.h"
#include <string.h>

void cs_evt_pack(const cs_evt_t *e, uint8_t o[CS_EVT_LEN])
{
    uint32_t sc;
    memset(o, 0, CS_EVT_LEN);
    o[0] = e->src; o[1] = e->type; o[2] = e->verdict; o[3] = e->reason;
    cs_put_u32(o + 4, e->seq);
    cs_put_u64(o + 8, e->t_ns);
    cs_put_u64(o + 16, e->ts_ns);
    cs_put_u64(o + 24, e->deadline_ns);
    cs_put_u64(o + 32, (uint64_t)e->age_ns);
    o[40] = e->cmd; o[41] = e->top_feat; o[42] = e->sflags; o[43] = 0;
    cs_put_u32(o + 44, (uint32_t)e->param);
    memcpy(&sc, &e->score, 4);
    cs_put_u32(o + 48, sc);
    cs_put_u32(o + 52, (uint32_t)e->pos_um);
    cs_put_u32(o + 56, (uint32_t)e->vel_um_s);
    cs_put_u32(o + 60, (uint32_t)e->x0);
    cs_put_u32(o + 64, (uint32_t)e->x1);
    cs_put_u32(o + 68, (uint32_t)e->x2);
    cs_put_u32(o + 72, (uint32_t)e->x3);
    cs_put_u32(o + 76, e->dropped);
}

void cs_evt_unpack(const uint8_t i[CS_EVT_LEN], cs_evt_t *e)
{
    uint32_t sc;
    memset(e, 0, sizeof *e);
    e->src = i[0]; e->type = i[1]; e->verdict = i[2]; e->reason = i[3];
    e->seq = cs_get_u32(i + 4);
    e->t_ns = cs_get_u64(i + 8);
    e->ts_ns = cs_get_u64(i + 16);
    e->deadline_ns = cs_get_u64(i + 24);
    e->age_ns = (int64_t)cs_get_u64(i + 32);
    e->cmd = i[40]; e->top_feat = i[41]; e->sflags = i[42];
    e->param = (int32_t)cs_get_u32(i + 44);
    sc = cs_get_u32(i + 48);
    memcpy(&e->score, &sc, 4);
    e->pos_um = (int32_t)cs_get_u32(i + 52);
    e->vel_um_s = (int32_t)cs_get_u32(i + 56);
    e->x0 = (int32_t)cs_get_u32(i + 60);
    e->x1 = (int32_t)cs_get_u32(i + 64);
    e->x2 = (int32_t)cs_get_u32(i + 68);
    e->x3 = (int32_t)cs_get_u32(i + 72);
    e->dropped = cs_get_u32(i + 76);
}

/* ---- ring --------------------------------------------------------------- */

size_t cs_ring_bytes(uint32_t cap)
{
    return sizeof(cs_ring_t) + (size_t)cap * CS_EVT_LEN;
}

void cs_ring_init(cs_ring_t *r, uint32_t cap)
{
    memset(r, 0, cs_ring_bytes(cap));
    r->cap = cap;
    r->rec = CS_EVT_LEN;
    atomic_store(&r->head, 0);
    atomic_store(&r->tail, 0);
    atomic_store(&r->dropped, 0);
    r->magic = CS_RING_MAGIC;
}

int cs_ring_valid(const cs_ring_t *r)
{
    return r->magic == CS_RING_MAGIC && r->rec == CS_EVT_LEN && r->cap && (r->cap & (r->cap - 1)) == 0;
}

int cs_ring_push(cs_ring_t *r, const uint8_t rec[CS_EVT_LEN])
{
    uint32_t h = atomic_load_explicit(&r->head, memory_order_relaxed);
    uint32_t t = atomic_load_explicit(&r->tail, memory_order_acquire);
    if (h - t >= r->cap) {
        atomic_fetch_add_explicit(&r->dropped, 1, memory_order_relaxed);
        return -1;
    }
    memcpy(r->data + (size_t)(h & (r->cap - 1)) * CS_EVT_LEN, rec, CS_EVT_LEN);
    atomic_store_explicit(&r->head, h + 1, memory_order_release);
    return 0;
}

int cs_ring_pop(cs_ring_t *r, uint8_t rec[CS_EVT_LEN])
{
    uint32_t t = atomic_load_explicit(&r->tail, memory_order_relaxed);
    uint32_t h = atomic_load_explicit(&r->head, memory_order_acquire);
    if (t == h) return 0;
    memcpy(rec, r->data + (size_t)(t & (r->cap - 1)) * CS_EVT_LEN, CS_EVT_LEN);
    atomic_store_explicit(&r->tail, t + 1, memory_order_release);
    return 1;
}

uint32_t cs_ring_take_dropped(cs_ring_t *r)
{
    return atomic_exchange_explicit(&r->dropped, 0, memory_order_relaxed);
}

/* ---- hash chain --------------------------------------------------------- */

static void chain_mac(const uint8_t key[32], const uint8_t prev[32], uint64_t idx,
                      const uint8_t evt[CS_EVT_LEN], uint8_t out[32])
{
    cs_hmac_t h;
    uint8_t ib[8];
    cs_put_u64(ib, idx);
    cs_hmac_init(&h, key, 32);
    cs_hmac_update(&h, prev, 32);
    cs_hmac_update(&h, ib, 8);
    cs_hmac_update(&h, evt, CS_EVT_LEN);
    cs_hmac_final(&h, out);
}

static void genesis(const uint8_t key[32], uint8_t out[32])
{
    static const char tag[] = "CHRONOSHIELD-TIMEWITNESS-GENESIS-1";
    cs_hmac_sha256(key, 32, tag, sizeof tag - 1, out);
}

void cs_tw_init(cs_tw_t *w, const uint8_t key[32])
{
    memcpy(w->key, key, 32);
    genesis(key, w->prev);
    w->idx = 0;
}

void cs_tw_seal(cs_tw_t *w, const uint8_t evt[CS_EVT_LEN], uint8_t out[CS_TWREC_LEN])
{
    uint8_t mac[32];
    chain_mac(w->key, w->prev, w->idx, evt, mac);
    cs_put_u64(out, w->idx);
    memcpy(out + 8, evt, CS_EVT_LEN);
    memcpy(out + 8 + CS_EVT_LEN, mac, 32);
    memcpy(w->prev, mac, 32);
    w->idx++;
}

int cs_tw_verify(const uint8_t key[32], const uint8_t *buf, size_t len, cs_tw_verify_t *res)
{
    uint8_t prev[32], mac[32];
    size_t n = len / CS_TWREC_LEN, i;
    memset(res, 0, sizeof *res);
    res->ok = 1;
    genesis(key, prev);
    for (i = 0; i < n; i++) {
        const uint8_t *r = buf + i * CS_TWREC_LEN;
        uint64_t idx = cs_get_u64(r);
        if (idx != i) {
            res->ok = 0; res->bad_index = i;
            res->why = "record index out of sequence (record deleted, inserted or reordered)";
            return 0;
        }
        chain_mac(key, prev, idx, r + 8, mac);
        if (!cs_ct_equal(mac, r + 8 + CS_EVT_LEN, 32)) {
            res->ok = 0; res->bad_index = i;
            res->why = "chain MAC mismatch (record modified or wrong key)";
            return 0;
        }
        memcpy(prev, mac, 32);
        res->records++;
    }
    memcpy(res->head, prev, 32);
    if (len % CS_TWREC_LEN) {
        res->ok = 0; res->bad_index = n;
        res->why = "trailing partial record (log truncated mid-record)";
        return 0;
    }
    return 1;
}
