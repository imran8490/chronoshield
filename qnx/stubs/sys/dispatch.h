/* syntax-check stub, see sys/neutrino.h */
#ifndef CS_STUB_DISPATCH_H
#define CS_STUB_DISPATCH_H
typedef struct { int chid; } name_attach_t;
name_attach_t *name_attach(void *dpp, const char *path, unsigned flags);
int name_detach(name_attach_t *attach, unsigned flags);
int name_open(const char *name, int flags);
int name_close(int coid);
#endif
