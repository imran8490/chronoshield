#include "cs_qnx.h"

int main(void)
{
    uint8_t key[32], hb[CS_HB_LEN];
    int coid, rc, err, pass;
    uint64_t now;

    cs_hb_key(key, 1);

    coid = name_open(CS_NAME_WATCHDOG, 0);
    if (coid == -1) {
        perror("watchdog connection");
        return 2;
    }

    now = cs_now_ns();

    /* Valid HMAC, but timestamp is 20 ms old. */
    cs_hb_encode(hb, now - 20000000ull, key);

    cs_bound_next_call(
        _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
        5000000L
    );

    errno = 0;
    rc = MsgSend(coid, hb, sizeof hb, NULL, 0);
    err = errno;

    pass = (rc == -1 && err == EACCES);

    printf("Stale heartbeat age: 20 ms\n");
    printf("Allowed clock tolerance: 5 ms\n");
    printf("Stale heartbeat rejection: %s\n",
           pass ? "PASS" : "FAIL");
    printf("Return=%d errno=%d\n", rc, err);

    name_close(coid);
    cs_secure_zero(key, sizeof key);

    return pass ? 0 : 1;
}