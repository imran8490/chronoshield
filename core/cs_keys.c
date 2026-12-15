#include "cs_keys.h"
#include "cs_sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void cs_keys_demo(cs_keys_t *k)
{
    /* derived from fixed labels so the three demo keys differ; public on purpose */
    static const char *lab[3] = { "chronoshield-demo-cmd-key", "chronoshield-demo-act-key", "chronoshield-demo-log-key" };
    cs_sha256(lab[0], strlen(lab[0]), k->cmd);
    cs_sha256(lab[1], strlen(lab[1]), k->act);
    cs_sha256(lab[2], strlen(lab[2]), k->log);
    k->is_demo = 1;
}

int cs_keys_load(const char *path, cs_keys_t *k)
{
    FILE *f = fopen(path, "r");
    char line[256];
    uint8_t *dst[3];
    int i;
    if (!f) return -1;
    dst[0] = k->cmd; dst[1] = k->act; dst[2] = k->log;
    for (i = 0; i < 3; i++) {
        size_t n;
        if (!fgets(line, sizeof line, f)) { fclose(f); return -2; }
        n = strcspn(line, "\r\n");
        if (n != 64 || cs_hex_decode(line, dst[i], 32)) { fclose(f); return -3; }
    }
    fclose(f);
    cs_secure_zero(line, sizeof line);
    k->is_demo = 0;
    return 0;
}

int cs_keys_from_env(cs_keys_t *k)
{
    const char *p = getenv("CS_KEYFILE");
    if (p && cs_keys_load(p, k) == 0) return 0;
    if (p) fprintf(stderr, "chronoshield: cannot read key file %s - REFUSING to fall back to demo keys\n", p), exit(2);
    cs_keys_demo(k);
    return 1;
}

/* Strict single-key file, optional LF or CRLF. Never retain partial secrets. */
int cs_key_read(const char *path, uint8_t out[32])
{
    char buf[68] = {0};
    size_t n;
    int ok = 0;
    FILE *f;
    cs_secure_zero(out, 32);
    f = fopen(path, "rb");
    if (!f) return -1;
    n = fread(buf, 1, sizeof buf, f);
    if (!ferror(f) && feof(f)) {
        if (n && buf[n-1]=='\n') { n--; if (n && buf[n-1]=='\r') n--; }
        if (n == 64 && cs_hex_decode(buf,out,32)==0) ok=1;
    }
    fclose(f);
    cs_secure_zero(buf,sizeof buf);
    if (!ok) cs_secure_zero(out,32);
    return ok ? 0 : -1;
}

int cs_keys_role(cs_keys_t *k, unsigned mask)
{
    const char *names[] = {"CS_CMD_KEYFILE", "CS_ACT_KEYFILE", "CS_LOG_KEYFILE"};
    const char *labels[] = {"chronoshield-demo-cmd-key", "chronoshield-demo-act-key", "chronoshield-demo-log-key"};
    uint8_t *dst[] = {k->cmd,k->act,k->log};
    const char *mode = getenv("CS_KEY_MODE");
    int demo = !mode || !strcmp(mode,"demo");
    unsigned i;
    memset(k,0,sizeof *k);
    if (getenv("CS_KEYFILE") || (mode && strcmp(mode,"demo") && strcmp(mode,"private")) || !mask || (mask & ~7u)) goto fail;
    /* No silent demo fallback when private configuration is present. */
    if (demo && (getenv("CS_HB_KEYFILE") || getenv("CS_HB_KEY"))) goto fail;
    for (i=0;i<3;i++) {
        const char *path=getenv(names[i]);
        if (demo && path) goto fail;
        if (!(mask & (1u<<i))) continue;
        if (demo) cs_sha256(labels[i],strlen(labels[i]),dst[i]);
        else if (!path || cs_key_read(path,dst[i])) goto fail;
    }
    k->is_demo=demo;
    return demo;
fail:
    cs_secure_zero(k,sizeof *k);
    fprintf(stderr,"chronoshield: invalid role key configuration; refusing startup\n");
    exit(2);
}
