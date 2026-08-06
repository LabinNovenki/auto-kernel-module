# SPDX-License-Identifier: GPL-2.0
#
# 内核模块 Makefile
#
# 此文件会被 build.sh 通过 make M=<输出目录> src=<源码目录> 方式调用。
# 编译产物存放在输出目录，不污染源码目录。
#

# ============================================================
# 模块名称
# ============================================================
MODULE_NAME := wlan10

# ============================================================
# 源码目录 (支持分离输出)
# ============================================================
src ?= $(obj)

# ============================================================
# 编译选项
# ============================================================
ccflags-y += -fsanitize-blacklist=$(src)/cfi_blacklist.txt
ccflags-y += -Wno-unused-variable -Wno-error=unused-function
ccflags-y += -D__ANDROID_COMMON_KERNEL__

# ============================================================
# 模块对象列表
# ============================================================
$(MODULE_NAME)-objs := \
	src/kr_init.o \
	src/phy_mem.o \
	src/kprobe_hook.o \
	src/log_filter.o \
	src/syscall_hooks.o \
	src/ku_control.o \
	src/kr_utils.o \
	src/analysis_proc.o \
	src/analysis_kernel.o \
	src/pch.o \
	src/DriverMain.o

obj-m := $(MODULE_NAME).o
