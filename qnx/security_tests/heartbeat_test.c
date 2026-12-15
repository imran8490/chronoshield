#include "cs_qnx.h"

int main(void)
{
    uint8_t key[32], hb[CS_HB_LEN];
    uint64_t start, end;
    int coid, rc;

    cs_hb_key(key, 1);

    coid = name_open(CS_NAME_WATCHDOG, 0);
    if (coid == -1) {
        perror("watchdog connection");
        return 2;
    }

    cs_hb_encode(hb, cs_now_ns(), key);

    start = cs_now_ns();

    cs_bound_next_call(
        _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
        5000000L
    );

    rc = MsgSend(coid, hb, sizeof hb, NULL, 0);
    end = cs_now_ns();

    printf("Valid heartbeat: %s\n",
           rc == EOK ? "PASS" : "FAIL");

    printf("IPC round-trip: %.3f us\n",
           (double)(end - start) / 1000.0);

    name_close(coid);
    cs_secure_zero(key, sizeof key);

    return rc == EOK ? 0 : 1;
}