/* syntax-check stub, see sys/neutrino.h */
#ifndef CS_STUB_SYSPAGE_H
#define CS_STUB_SYSPAGE_H
#include <stdint.h>
struct stub_qtime { uint64_t cycles_per_sec; };
extern struct stub_qtime *stub_qtime_ptr;
#define SYSPAGE_ENTRY(x) stub_##x##_ptr
#endif
