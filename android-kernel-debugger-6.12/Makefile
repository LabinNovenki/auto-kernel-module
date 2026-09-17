# SPDX-License-Identifier: GPL-2.0

obj-m := akdbg.o
akdbg-y := src/main.o src/ioctl.o src/process.o src/inject.o src/breakpoint.o src/watch.o src/events.o src/symbols.o src/snapshot.o

ccflags-y += -I$(src)/include -Wall -mgeneral-regs-only

# Usage:
#   make KDIR=/path/to/android/kernel/out ARCH=arm64 CROSS_COMPILE=aarch64-linux-android- modules
KDIR ?= ../kernel-headers

.PHONY: all modules clean
all: modules
modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
