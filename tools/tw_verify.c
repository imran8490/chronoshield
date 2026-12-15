/* tw_verify - verify a TimeWitness log (hash chain) on the host or on the QNX target.
 *
 *   tw_verify <log> [--keys keyfile] [--anchor <64 hex>]
 *
 * Exit 0 = chain intact (and head matches --anchor if given), 1 = tampering / truncation
 * detected, 2 = usage / I/O error.  A deletion or modification anywhere breaks every later
 * MAC; removing records from the END is only detectable against an anchor recorded elsewhere
 * (TimeWitness prints the head anchor periodically on its console / slog2).                 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cs_evt.h"
#include "cs_keys.h"
#include "cs_sha256.h"

int main(int argc, char **argv)
{
    cs_keys_t keys;
    const char *path = NULL, *keyfile = NULL, *anchor = NULL;
    FILE *f;
    long len;
    uint8_t *buf;
    cs_tw_verify_t v;
    char hex[65];
    int i;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--keys") && i + 1 < argc) keyfile = argv[++i];
        else if (!strcmp(argv[i], "--anchor") && i + 1 < argc) anchor = argv[++i];
        else if (!path) path = argv[i];
        else { fprintf(stderr, "usage: tw_verify <log> [--keys keyfile] [--anchor hex]\n"); return 2; }
    }
    if (!path) { fprintf(stderr, "usage: tw_verify <log> [--keys keyfile] [--anchor hex]\n"); return 2; }

    if (keyfile) {
        if (cs_key_read(keyfile, keys.log)) { fprintf(stderr, "cannot read keys from %s\n", keyfile); return 2; }
    } else if (cs_keys_role(&keys, CS_KEY_LOG)) {
        fprintf(stderr, "note: using the PUBLIC demo log key\n");
    }

    f = fopen(path, "rb");
    if (!f) { perror(path); return 2; }
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (uint8_t *)malloc((size_t)len + 1);
    if (!buf || fread(buf, 1, (size_t)len, f) != (size_t)len) { fprintf(stderr, "read error\n"); return 2; }
    fclose(f);

    if (cs_tw_verify(keys.log, buf, (size_t)len, &v)) {
        cs_hex_encode(v.head, 32, hex);
        printf("OK: %llu records, chain intact. head anchor = %s\n", (unsigned long long)v.records, hex);
        if (anchor && strcmp(anchor, hex) != 0) {
            printf("FAIL: head does not match the expected anchor - the log tail was truncated or replaced\n");
            return 1;
        }
        return 0;
    }
    printf("FAIL at record %llu: %s\n", (unsigned long long)v.bad_index, v.why);
    printf("      %llu records before the first bad one verified.\n", (unsigned long long)v.records);
    return 1;
}
