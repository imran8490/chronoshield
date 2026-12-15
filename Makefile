# ChronoShield - top-level Makefile (host: Linux/macOS with gcc or clang; QNX targets: see qnx/Makefile)
CC      ?= gcc
CFLAGS  ?= -std=gnu11 -O2 -Wall -Wextra -Icore
LDLIBS  := -lm
CORE    := $(wildcard core/*.c)
B       := build

all: $(B)/test_core $(B)/cs_sim $(B)/cs_demo $(B)/tw_verify $(B)/tw_replay

$(B):
	mkdir -p $(B)
$(B)/test_core: tests/test_core.c $(CORE) | $(B)
	$(CC) $(CFLAGS) -pthread $^ $(LDLIBS) -o $@
$(B)/cs_sim: host/cs_sim.c $(CORE) | $(B)
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@
$(B)/cs_demo: host/cs_demo.c $(CORE) | $(B)
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@
$(B)/tw_verify: tools/tw_verify.c $(CORE) | $(B)
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@
$(B)/tw_replay: tools/tw_replay.c $(CORE) | $(B)
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

test: $(B)/test_core
	$(B)/test_core
demo: $(B)/cs_demo $(B)/tw_verify
	$(B)/cs_demo --model ml/model.txt --log $(B)/demo_tw.log
eval: $(B)/cs_sim
	$(B)/cs_sim eval --model ml/model.txt
sweep: $(B)/cs_sim
	$(B)/cs_sim sweep --model ml/model.txt
bench: $(B)/cs_sim
	$(B)/cs_sim bench
retrain:
	sh scripts/retrain.sh
# Type-check the QNX sources on a non-QNX host against stub headers (sanity only - NOT a QNX build)
qnx-syntax:
	@for f in gateway actuator timewitness cmd_source; do \
	  $(CC) -std=gnu11 -fsyntax-only -Wall -Wextra -Iqnx/stubs -Iqnx -Icore qnx/$$f.c || exit 1; done; \
	echo "qnx sources: syntax OK against stub headers (build with 'make -C qnx' inside the QNX SDP environment)"
clean:
	rm -rf $(B)
.PHONY: all test demo eval sweep bench retrain qnx-syntax clean

$(B)/test_continuous: tests/test_continuous.c $(CORE) | $(B)
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@
continuous: $(B)/test_continuous
	$(B)/test_continuous
.PHONY: continuous
