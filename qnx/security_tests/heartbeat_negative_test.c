#include "cs_qnx.h"

int main(void)
{
    uint8_t key[32], hb[CS_HB_LEN];
    int coid, rc, err;

    cs_hb_key(key, 1);

    coid = name_open(CS_NAME_WATCHDOG, 0);
    if (coid == -1) {
        perror("watchdog connection");
        return 2;
    }

    cs_hb_encode(hb, cs_now_ns(), key);

    /* Test-only: corrupt the authentication tag. */
    hb[CS_HB_LEN - 1] ^= 1;

    cs_bound_next_call(
        _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
        5000000L
    );

    rc = MsgSend(coid, hb, sizeof hb, NULL, 0);
    err = errno;

    int passed = (rc == -1 && err == EACCES);

    printf("Invalid HMAC rejection: %s\n",
           passed ? "PASS" : "FAIL");

    printf("Return=%d errno=%d\n", rc, err);

    name_close(coid);
    cs_secure_zero(key, sizeof key);

    return passed ? 0 : 1;
}