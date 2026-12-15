/* SYNTAX-CHECK STUB - NOT QNX.  Declares just the QNX Neutrino calls ChronoShield uses so that
 * `make qnx-syntax` can type-check the qnx sources on a Linux host.  It proves the sources are well-formed
 * C against these prototypes; it does NOT prove they behave correctly on QNX.  Real builds use the
 * QNX SDP headers (qcc), never this directory.  Prototypes follow the QNX 8.0 library reference. */
#ifndef CS_STUB_NEUTRINO_H
#define CS_STUB_NEUTRINO_H
#include <stdint.h>
#include <signal.h>
#include <time.h>
#include <sys/types.h>

typedef int rcvid_t;
struct _pulse { uint16_t type, subtype; int8_t code; uint8_t zero[3]; union sigval value; int32_t scoid; };
struct _msg_info { int32_t nd, srcnd, pid, tid, chid, scoid, coid, priority, flags, msglen, srcmsglen, dstmsglen; int16_t dstmsglen_pad; };
#define _PULSE_CODE_MINAVAIL      0
#define _PULSE_CODE_DISCONNECT  (-1)
#define _IO_MAX 0x1ff
#define _NTO_SIDE_CHANNEL 0x40000000
#define _NTO_TIMEOUT_SEND   (1u << 3)
#define _NTO_TIMEOUT_REPLY  (1u << 4)
#define _NTO_TIMEOUT_RECEIVE (1u << 2)
#define EOK 0
#ifndef SIGEV_UNBLOCK
#define SIGEV_UNBLOCK 9
#endif
#define SIGEV_PULSE_INIT(ev, coid, prio, code, val) ((void)(ev), (void)(coid), (void)(prio), (void)(code), (void)(val))

int      ConnectAttach(uint32_t nd, pid_t pid, int chid, unsigned index, int flags);
int      ConnectDetach(int coid);
rcvid_t  MsgReceive(int chid, void *msg, int bytes, struct _msg_info *info);
int      MsgSend(int coid, const void *smsg, int sbytes, void *rmsg, int rbytes);
int      MsgReply(rcvid_t rcvid, int status, const void *msg, int size);
int      MsgError(rcvid_t rcvid, int err);
int      MsgSendPulse(int coid, int priority, int code, int value);
uint64_t ClockCycles(void);
int      timer_timeout(clockid_t id, unsigned flags, const struct sigevent *notify, const struct timespec *ntime, struct timespec *otime);
#endif
