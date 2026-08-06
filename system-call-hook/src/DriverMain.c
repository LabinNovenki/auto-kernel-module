#include "../include/pch.h"
#include "../include/status.h"
#include "../include/kr_init.h"
#include "../include/ku_control.h"
#include "../include/analysis_proc.h"
#include "../include/analysis_kernel.h"

//初始化函数
static NTSTATUS __init DriverEntry(void)
{
    LOGN("DriverEntry\n");

	// 初始化符号
	if (!initialize_syms())
	{
		return STATUS_NOT_SUPPORT;
	}

	/*
	 * 内核分析模块必须在 kprobe hook 安装之前初始化!
	 *
	 * kprobe 注册时会将目标函数入口的指令替换为 BRK 断点指令,
	 * 如果在 kprobe 安装之后才 dump 内核代码段 (_stext~_etext),
	 * dump 出来的数据会包含大量 BRK 指令而非原始机器码,
	 * 导致 IDA 分析结果不正确。
	 *
	 * 顺序: initialize_syms → analysis_kernel_init (dump) → kprobe hooks
	 */
	analysis_kernel_init();

	/* 初始化进程分析模块 */
	analysis_proc_init();

	initialize_control();

    return STATUS_SUCCESS;
}

//清理函数
static void __exit DriverUnload(void)
{
	/*
	 * 退出顺序与初始化相反:
	 *   1. uninitialize_control — 卸载所有 kprobe hook
	 *   2. analysis_proc_exit — flush 进程分析 pending work
	 *   3. analysis_kernel_exit — flush 内核分析 pending work
	 *
	 * 必须先卸载 kprobe, 因为 hook handler 中可能会触发 analysis 操作
	 */
	uninitialize_control();

	analysis_proc_exit();
	analysis_kernel_exit();

	LOGN("DriverUnload\n");
}

//模块的注册
module_init(DriverEntry);
module_exit(DriverUnload);

//模块许可声明(必须)
MODULE_LICENSE("GPL");

//声明模块的作者(可选)
MODULE_AUTHOR("Linux");

//声明模块的描述(可选)
MODULE_DESCRIPTION("Linux default module");
