# ChronoShield - QNX Neutrino 8.0 build (QNX Software Development Platform 8.0 environment required:
# `source ~/qnx800/qnxsdp-env.sh` first).  Variants (note: NO space after -V):
#   make TARGET=x86_64      -> qcc -Vgcc_nto86_64      (QEMU x86_64 image)   [default]
#   make TARGET=aarch64le   -> qcc -Vgcc_ntoaarch64le   (Raspberry Pi 5 / QEMU aarch64)
TARGET ?= x86_64
QCC    := qcc -Vgcc_nto$(TARGET)
ifeq ($(TARGET),aarch64le)
QCC    := qcc -Vgcc_ntoaarch64le
endif
CORE   := ../core
CFLAGS := -std=gnu11 -O2 -Wall -Wextra -I$(CORE) -I.
OUT    := bin-$(TARGET)

CORESRC := $(CORE)/cs_sha256.c $(CORE)/cs_proto.c $(CORE)/cs_policy.c $(CORE)/cs_features.c \
           $(CORE)/cs_model.c $(CORE)/cs_clockguard.c $(CORE)/cs_actuator.c $(CORE)/cs_counterfactual.c \
           $(CORE)/cs_evt.c $(CORE)/cs_traffic.c $(CORE)/cs_keys.c

all: $(OUT)/gateway $(OUT)/actuator $(OUT)/timewitness $(OUT)/cmd_source $(OUT)/tw_verify $(OUT)/tw_replay

$(OUT):
	mkdir -p $(OUT)

$(OUT)/gateway: gateway.c cs_qnx.h $(CORESRC) | $(OUT)
	$(QCC) $(CFLAGS) gateway.c $(CORESRC) -lm -o $@
$(OUT)/actuator: actuator.c cs_qnx.h $(CORESRC) | $(OUT)
	$(QCC) $(CFLAGS) actuator.c $(CORESRC) -lm -o $@
$(OUT)/timewitness: timewitness.c cs_qnx.h $(CORESRC) | $(OUT)
	$(QCC) $(CFLAGS) timewitness.c $(CORESRC) -lm -o $@
$(OUT)/cmd_source: cmd_source.c cs_qnx.h $(CORESRC) | $(OUT)
	$(QCC) $(CFLAGS) cmd_source.c $(CORESRC) -lm -o $@
$(OUT)/tw_verify: ../tools/tw_verify.c $(CORESRC) | $(OUT)
	$(QCC) $(CFLAGS) ../tools/tw_verify.c $(CORESRC) -lm -o $@
$(OUT)/tw_replay: ../tools/tw_replay.c $(CORESRC) | $(OUT)
	$(QCC) $(CFLAGS) ../tools/tw_replay.c $(CORESRC) -lm -o $@

clean:
	rm -rf bin-x86_64 bin-aarch64le
.PHONY: all clean
