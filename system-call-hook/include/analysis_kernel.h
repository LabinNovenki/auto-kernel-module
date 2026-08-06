#ifndef ANALYSIS_KERNEL_H
#define ANALYSIS_KERNEL_H

#include <linux/types.h>

/*
 * ============================================================
 *  analysis_kernel — 内核运行时分析模块
 * ============================================================
 *
 *  功能:
 *    1. dump 当前运行时内核代码段映像到文件
 *       - 通过 kallsyms 查询 _stext/_etext 获取代码段范围
 *       - 保存到 /data/local/tmp/kernel_code/kernel_code.dump.<timestamp>
 *       - 模块加载时自动保存一份 kernel_code.dump.init
 *
 *    2. (实验性) dump 整个内核映像并修复
 *       - 包括 .text + .rodata + .data 等段
 *       - 难度较大, 仅实现代码框架, 不在初始化时调用
 */

#define KERNEL_DUMP_DIR   "/data/local/tmp/kernel_code"

/* 内核代码段最大限制 (128 MB, 安全阈值) */
#define KERNEL_CODE_MAX_SIZE (128UL * 1024 * 1024)

/* 内核完整映像最大限制 (512 MB) */
#define KERNEL_IMAGE_MAX_SIZE (512UL * 1024 * 1024)

/* ============================================================
 *  核心 API
 * ============================================================ */

/*
 * dump 内核代码段 (.text) 到文件
 *
 * @suffix: 文件名后缀, 如 "init" -> kernel_code.dump.init
 *          如果为 NULL, 使用当前时间戳
 *
 * 范围: _stext ~ _etext
 *
 * 输出: /data/local/tmp/kernel_code/kernel_code.dump.<suffix>
 */
void analysis_dump_kernel_code(const char *suffix);

/*
 * dump 内核代码段 (异步版本, 在 workqueue 中执行)
 */
void analysis_dump_kernel_code_async(const char *suffix);

/*
 * (实验性) dump 整个内核映像并尝试修复
 *
 * 范围: _stext ~ _end (或通过其他符号推算)
 * 包含: .text, .rodata, .init, .data, .bss 等
 *
 * 注意: 此函数实现代码框架, 但因难度大不在模块初始化时调用
 *
 * @suffix: 文件名后缀
 */
void analysis_dump_kernel_full(const char *suffix);

/* ============================================================
 *  模块生命周期
 * ============================================================ */

/*
 * 初始化: 创建 dump 目录, 自动 dump 一份 kernel_code.dump.init
 */
void analysis_kernel_init(void);

void analysis_kernel_exit(void);

#endif /* ANALYSIS_KERNEL_H */
