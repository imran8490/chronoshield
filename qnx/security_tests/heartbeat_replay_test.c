#include "cs_qnx.h"

int main(void)
{
    uint8_t key[32], hb[CS_HB_LEN];
    int coid, first, second, err;
    uint64_t start, elapsed;

    cs_hb_key(key, 1);

    coid = name_open(CS_NAME_WATCHDOG, 0);
    if (coid == -1) {
        perror("watchdog connection");
        return 2;
    }

    start = cs_now_ns();
    cs_hb_encode(hb, start, key);

    cs_bound_next_call(
        _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
        5000000L
    );

    first = MsgSend(coid, hb, sizeof hb, NULL, 0);

    cs_bound_next_call(
        _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
        5000000L
    );

    second = MsgSend(coid, hb, sizeof hb, NULL, 0);
    err = errno;
    elapsed = cs_now_ns() - start;

    int passed = first == EOK &&
                 second == -1 &&
                 err == EACCES &&
                 elapsed <= 5000000ull;

    printf("Original heartbeat: %s\n",
           first == EOK ? "PASS" : "FAIL");

    printf("Replay rejection: %s\n",
           passed ? "PASS" : "FAIL");

    printf("Elapsed: %.3f us\n",
           (double)elapsed / 1000.0);

    name_close(coid);
    cs_secure_zero(key, sizeof key);

    return passed ? 0 : 1;
}