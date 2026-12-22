# if you want to change/override some variables, do so in a file called
# config.mak, which is gets included automatically if it exists.

prefix = /usr/local
bindir = $(prefix)/bin

PROG = microsocks
SRCS =  sockssrv.c server.c udp.c sblist.c sblist_delete.c
OBJS = $(SRCS:.c=.o)

LIBS = -lpthread
ZIG ?= zig
# Apply the no-FPU target to the linked musl code too, not just our C sources.
ARM_CPU ?= generic+v7a+soft_float-neon-vfp2-vfp3-vfp4-fp_armv8-fpregs

CFLAGS += -Wall -std=c99

INSTALL = ./install.sh

-include config.mak

all: $(PROG)

install: $(PROG)
	$(INSTALL) -D -m 755 $(PROG) $(DESTDIR)$(bindir)/$(PROG)

clean:
	rm -f $(PROG)
	rm -f $(OBJS)

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(INC) $(PIC) -c -o $@ $<

$(PROG): $(OBJS)
	$(CC) $(LDFLAGS) $(OBJS) $(LIBS) -o $@

sockssrv.o udp.o: udp.h server.h

test: $(PROG)
	python3 tests/test_socks.py ./$(PROG)

test-backpressure:
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Dsendmmsg=microsocks_test_sendmmsg $(SRCS) tests/udp_send_fault.c $(LDFLAGS) $(LIBS) -o build/microsocks-udp-fault
	python3 tests/test_socks.py ./build/microsocks-udp-fault SocksTests.test_batched_large_and_small_responses SocksTests.test_ipv4_and_binary_payloads SocksTests.test_multiple_destinations

arm:
	mkdir -p build
	$(ZIG) cc $(CPPFLAGS) -target arm-linux-musleabi -mcpu=$(ARM_CPU) -Os -static -pthread -Wall -Wno-unknown-pragmas -std=c99 $(SRCS) -o build/microsocks-armv7-musleabi

# static-pie: load address randomization also works for the static binary.
aarch64:
	mkdir -p build
	$(ZIG) cc $(CPPFLAGS) -target aarch64-linux-musl -O2 -static -pie -fPIE -fstack-protector-strong -Wl,-z,relro,-z,now -s -pthread -Wall -Wno-unknown-pragmas -std=c99 $(SRCS) -o build/microsocks-aarch64-musl

arm-probe:
	mkdir -p build
	$(ZIG) cc -target arm-linux-musleabi -mcpu=$(ARM_CPU) -Os -static -Wall -std=c99 tests/udp_probe.c -o build/udp_probe-armv7

.PHONY: all clean install test test-backpressure arm aarch64 arm-probe
