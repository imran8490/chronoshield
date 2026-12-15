/* ChronoShield - QNX Neutrino 8.0 platform layer shared by the four processes.
 *
 * QNX-native facilities used (see README "QNX evidence"):
 *   name_attach()/name_open()      named channels            (gateway, actuator, watchdog)
 *   MsgSend()/MsgReceive()/MsgReply() synchronous message passing with priority inheritance
 *   MsgSendPulse() + timer_create(SIGEV_PULSE)   heartbeat and periodic ticks as pulses
 *   timer_timeout(_NTO_TIMEOUT_*)  bounded blocking: a hung peer can never stall the gateway
 *   SCHED_FIFO priorities          watchdog > actuator > gateway > source > witness
 *   shm_open()+mmap() + C11 atomics   wait-free event ring to TimeWitness
 *   ClockCycles() + SYSPAGE_ENTRY(qtime)   second, independent time source for the clock guard */
#ifndef CS_QNX_H
#define CS_QNX_H

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <sys/neutrino.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/syspage.h>

#include "cs_evt.h"
#include "cs_proto.h"
#include "cs_heartbeat.h"
#include "cs_keys.h"

/* Separate heartbeat secret; public fallback only in demo mode. */
static inline void cs_hb_key(uint8_t key[32], int demo) {
    const char *path = getenv("CS_HB_KEYFILE");
    if (getenv("CS_HB_KEY")) { fprintf(stderr,"legacy CS_HB_KEY unsupported\n"); exit(2); }
    if (!demo && path && !cs_key_read(path,key)) return;
    if (path || !demo) { fprintf(stderr,"invalid or missing heartbeat key file\n"); exit(2); }
    cs_sha256("chronoshield-demo-heartbeat",26,key);
}

#define CS_NAME_GATEWAY   "cs_gateway"
#define CS_NAME_ACTUATOR  "cs_actuator"
#define CS_NAME_WATCHDOG  "cs_watchdog"
#define CS_SHM_RING_GW    "/cs_ring_gw"
#define CS_SHM_RING_ACT   "/cs_ring_act"
#define CS_RING_CAP       1024u

#define CS_PULSE_TICK     (_PULSE_CODE_MINAVAIL + 1)
#define CS_PULSE_HB       (_PULSE_CODE_MINAVAIL + 2)

/* SCHED_FIFO priorities: the safety net outranks everything it supervises */
#define CS_PRIO_WATCHDOG  80
#define CS_PRIO_ACTUATOR  70
#define CS_PRIO_GATEWAY   60
#define CS_PRIO_SOURCE    30
#define CS_PRIO_WITNESS   20

/* Receive buffer big enough for a pulse and for one command */
typedef union {
    uint8_t         wire[CS_WIRE_LEN];
    uint32_t        type;
    struct _pulse   pulse;
} cs_rxbuf_t;

static inline uint64_t cs_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Second time source: the free-running hardware cycle counter. */
static inline uint64_t cs_cycles_ns(void)
{
    static uint64_t cps;
    uint64_t c = ClockCycles(), sec, rem;
    if (!cps) cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    sec = c / cps;
    rem = c % cps;
    return sec * 1000000000ull + rem * 1000000000ull / cps;
}

static inline void cs_set_prio(int prio, const char *who)
{
    struct sched_param sp;
    int r;
    memset(&sp, 0, sizeof sp);
    sp.sched_priority = prio;
    r = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (r != 0)
        fprintf(stderr, "%s: cannot set SCHED_FIFO priority %d (error %d) - continuing at default priority\n",
                who, prio, r);
}

/* Priority-inheriting mutex: a low-priority holder is boosted, so the watchdog cannot be blocked behind it. */
static inline void cs_mutex_init_pi(pthread_mutex_t *m)
{
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(m, &a);
    pthread_mutexattr_destroy(&a);
}

/* ---- shared-memory event rings (TimeWitness creates, producers open) ---- */
static inline cs_ring_t *cs_shm_ring_create(const char *name, uint32_t cap)
{
    size_t bytes = cs_ring_bytes(cap);
    int fd;
    void *p;
    shm_unlink(name);
    fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NULL;
    if (ftruncate(fd, (off_t)bytes) != 0) { close(fd); return NULL; }
    p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return NULL;
    cs_ring_init((cs_ring_t *)p, cap);
    return (cs_ring_t *)p;
}

static inline cs_ring_t *cs_shm_ring_open(const char *name)
{
    struct stat st;
    int fd = shm_open(name, O_RDWR, 0600);
    void *p;
    if (fd < 0) return NULL;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(cs_ring_t)) { close(fd); return NULL; }
    p = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return NULL;
    if (!cs_ring_valid((cs_ring_t *)p)) { munmap(p, (size_t)st.st_size); return NULL; }
    return (cs_ring_t *)p;
}

/* Non-blocking event emit.  Never stalls a real-time thread: a full ring drops and counts. */
static inline void cs_emit(cs_ring_t *r, const cs_evt_t *e)
{
    uint8_t b[CS_EVT_LEN];
    if (!r) return;
    cs_evt_pack(e, b);
    (void)cs_ring_push(r, b);
}

/* Periodic pulse to our own channel: timer_create(SIGEV_PULSE) + timer_settime. */
static inline int cs_start_tick(int chid, int prio, int code, long period_ns)
{
    struct sigevent ev;
    timer_t tid;
    struct itimerspec its;
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid < 0) return -1;
    SIGEV_PULSE_INIT(&ev, coid, prio, code, 0);
    if (timer_create(CLOCK_MONOTONIC, &ev, &tid) != 0) return -1;
    its.it_value.tv_sec = 0;
    its.it_value.tv_nsec = period_ns;
    its.it_interval.tv_sec = 0;
    its.it_interval.tv_nsec = period_ns;
    return timer_settime(tid, 0, &its, NULL);
}

/* Bound the next blocking kernel call: MsgSend (send+reply) or MsgReceive. */
static inline void cs_bound_next_call(unsigned flags, long ns)
{
    struct sigevent ev;
    struct timespec to;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_UNBLOCK;
    to.tv_sec = ns / 1000000000L;
    to.tv_nsec = ns % 1000000000L;
    timer_timeout(CLOCK_MONOTONIC, (int)flags, &ev, &to, NULL);
}

#endif
