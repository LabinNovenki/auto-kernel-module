/*
 * analysis_kernel.c — 内核运行时分析模块
 *
 * 功能:
 *   1. dump 内核代码段映像 (_stext ~ _etext) 到文件
 *   2. 模块加载时自动保存 kernel_code.dump.init
 *   3. (实验性) dump 整个内核映像并修复
 *
 * 内核代码段在 ARM64 上是线性映射的, 可以通过
 * kallsyms 查询 _stext/_etext 获取代码段的虚拟地址范围,
 * 然后直接 memcpy 到缓冲区。
 */

#include "../include/pch.h"
#include "../include/analysis_kernel.h"
#include "../include/kr_init.h"
#include "../include/phy_mem.h"

#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/workqueue.h>
#include <linux/timekeeping.h>
#include <linux/namei.h>
#include <linux/elf.h>

/* ============================================================
 *  内部: 符号地址缓存
 *
 *  通过 kallsyms 查找的内核符号地址, 在 init 时获取
 * ============================================================ */

static unsigned long sym_stext;    /* _stext */
static unsigned long sym_etext;    /* _etext */
static unsigned long sym_sdata;    /* _sdata (可选) */
static unsigned long sym_end;      /* _end (可选) */

/* ============================================================
 *  内部: 文件 I/O 辅助 (同 analysis_proc, 但独立实现避免耦合)
 * ============================================================ */

static int __kwrite_file(const char *filepath, const void *data,
			 size_t len)
{
	struct file *fp;
	loff_t pos = 0;
	ssize_t written;

	if (!g_km_init_sym_ext.filp_open || !g_km_init_sym_ext.kernel_write) {
		LOGE("[analysis_kernel] filp_open/kernel_write not available\n");
		return -ENOSYS;
	}

	fp = g_km_init_sym_ext.filp_open(filepath,
					  O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(fp)) {
		LOGE("[analysis_kernel] cannot open %s (err=%ld)\n",
		     filepath, PTR_ERR(fp));
		return PTR_ERR(fp);
	}

	written = g_km_init_sym_ext.kernel_write(fp, data, len, &pos);
	filp_close(fp, NULL);

	if (written < 0) {
		LOGE("[analysis_kernel] write failed for %s (err=%zd)\n",
		     filepath, written);
		return (int)written;
	}

	LOGN("[analysis_kernel] wrote %zd/%zu bytes -> %s\n",
	     written, len, filepath);
	return 0;
}

/* 尝试创建目录 (通过 do_mkdirat 内核内部函数) */
static void __ensure_dir(const char *path)
{
	struct file *fp;

	if (!g_km_init_sym_ext.filp_open)
		return;

	fp = g_km_init_sym_ext.filp_open(path, O_DIRECTORY, 0);
	if (!IS_ERR(fp)) {
		filp_close(fp, NULL);
		return;
	}

	/* 使用 do_mkdirat 逐级创建 */
	if (g_km_init_sym_ext.do_mkdirat &&
	    g_km_init_sym_ext.getname_kernel) {
		char tmp[256];
		char *p;
		struct filename *fname;

		if (strlen(path) >= sizeof(tmp))
			return;
		strncpy(tmp, path, sizeof(tmp) - 1);
		tmp[sizeof(tmp) - 1] = '\0';

		for (p = tmp + 1; *p; p++) {
			if (*p == '/') {
				*p = '\0';
				fname = g_km_init_sym_ext.getname_kernel(tmp);
				if (!IS_ERR(fname))
					g_km_init_sym_ext.do_mkdirat(
						AT_FDCWD, fname, 0755);
				*p = '/';
			}
		}
		fname = g_km_init_sym_ext.getname_kernel(tmp);
		if (!IS_ERR(fname))
			g_km_init_sym_ext.do_mkdirat(AT_FDCWD, fname, 0755);

		LOGN("[analysis_kernel] created directory %s\n", path);
		return;
	}

	LOGN("[analysis_kernel] directory %s may need creation: "
	     "adb shell mkdir -p %s\n", path, path);
}

/* ============================================================
 *  核心实现: dump 内核代码段
 * ============================================================ */

/*
 * 同步版本: dump _stext ~ _etext 到文件
 * 注意: 必须在可睡眠上下文 (workqueue/init) 中调用
 */
static void __dump_kernel_code(const char *suffix)
{
	char filepath[128];
	size_t code_size;
	void *buf;
	unsigned long kaddr;
	size_t copied;

	if (!sym_stext || !sym_etext || sym_etext <= sym_stext) {
		LOGE("[analysis_kernel] invalid _stext=%lx _etext=%lx\n",
		     sym_stext, sym_etext);
		return;
	}

	code_size = sym_etext - sym_stext;
	if (code_size > KERNEL_CODE_MAX_SIZE) {
		LOGW("[analysis_kernel] code segment too large: %zu bytes "
		     "(limit %lu), truncating\n", code_size, KERNEL_CODE_MAX_SIZE);
		code_size = KERNEL_CODE_MAX_SIZE;
	}

	LOGN("[analysis_kernel] dumping kernel .text: 0x%lx - 0x%lx "
	     "(%zu bytes)\n", sym_stext, sym_etext, code_size);

	/* 确保输出目录存在 */
	__ensure_dir(KERNEL_DUMP_DIR);

	/* 构造文件名 */
	if (suffix) {
		snprintf(filepath, sizeof(filepath),
			 KERNEL_DUMP_DIR "/kernel_code.dump.%s", suffix);
	} else {
		struct timespec64 ts;
		struct tm tm;

		ktime_get_real_ts64(&ts);
		time64_to_tm(ts.tv_sec, 0, &tm);

		snprintf(filepath, sizeof(filepath),
			 KERNEL_DUMP_DIR "/kernel_code.dump."
			 "%04ld%02d%02d_%02d%02d%02d",
			 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
			 tm.tm_hour, tm.tm_min, tm.tm_sec);
	}

	/* 分配缓冲区并拷贝内核代码段 */
	buf = vmalloc(code_size);
	if (!buf) {
		LOGE("[analysis_kernel] vmalloc(%zu) failed\n", code_size);
		return;
	}

	/*
	 * 直接从内核虚拟地址拷贝 — 内核代码段在 ARM64 上
	 * 是线性映射的, 可直接读取。
	 *
	 * 注意: 这里用 probe_kernel_read (或 copy_from_kernel_nofault)
	 * 来避免因某些页面不可读导致的 oops。
	 * 但在大多数情况下 _stext~_etext 是可直接读取的。
	 */
	kaddr = sym_stext;
	copied = 0;

	while (copied < code_size) {
		size_t chunk = PAGE_SIZE;
		long ret;

		if (chunk > code_size - copied)
			chunk = code_size - copied;

		/*
		 * copy_from_kernel_nofault 是 5.x+ 内核的安全拷贝函数
		 * 如果该函数不可用, 回退到直接 memcpy
		 */
		ret = copy_from_kernel_nofault((char *)buf + copied,
					       (void *)kaddr, chunk);
		if (ret) {
			/* 页面不可读, 填 0 */
			memset((char *)buf + copied, 0, chunk);
			LOGD("[analysis_kernel] page at 0x%lx not readable, "
			     "zero-filled\n", kaddr);
		}

		kaddr  += chunk;
		copied += chunk;
	}

	/* 写文件 */
	__kwrite_file(filepath, buf, code_size);

	/* 同时保存一份元信息文件 */
	{
		char meta_path[128];
		char meta_buf[512];
		int meta_len;

		snprintf(meta_path, sizeof(meta_path), "%s.meta", filepath);
		meta_len = snprintf(meta_buf, sizeof(meta_buf),
			"kernel_code dump metadata\n"
			"========================\n"
			"_stext:       0x%lx\n"
			"_etext:       0x%lx\n"
			"code_size:    %zu (0x%zx)\n"
			"kimage_voffset: 0x%llx\n"
			"PAGE_OFFSET:  0x%lx\n"
			"KIMAGE_VADDR: 0x%lx\n",
			sym_stext, sym_etext,
			code_size, code_size,
			(unsigned long long)kimage_voffset,
			PAGE_OFFSET,
			(unsigned long)KIMAGE_VADDR);

		if (sym_sdata)
			meta_len += snprintf(meta_buf + meta_len,
					     sizeof(meta_buf) - meta_len,
					     "_sdata:       0x%lx\n", sym_sdata);
		if (sym_end)
			meta_len += snprintf(meta_buf + meta_len,
					     sizeof(meta_buf) - meta_len,
					     "_end:         0x%lx\n", sym_end);

		__kwrite_file(meta_path, meta_buf, meta_len);
	}

	vfree(buf);
	LOGN("[analysis_kernel] kernel code dump complete: %s\n", filepath);
}

/* ============================================================
 *  异步版本 (workqueue)
 * ============================================================ */

struct kernel_dump_work {
	struct work_struct work;
	char suffix[32];
	bool has_suffix;
};

static void kernel_dump_work_fn(struct work_struct *w)
{
	struct kernel_dump_work *dw =
		container_of(w, struct kernel_dump_work, work);

	__dump_kernel_code(dw->has_suffix ? dw->suffix : NULL);
	kfree(dw);
}

void analysis_dump_kernel_code(const char *suffix)
{
	__dump_kernel_code(suffix);
}

void analysis_dump_kernel_code_async(const char *suffix)
{
	struct kernel_dump_work *dw;

	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw)
		return;

	if (suffix) {
		strlcpy(dw->suffix, suffix, sizeof(dw->suffix));
		dw->has_suffix = true;
	} else {
		dw->has_suffix = false;
	}

	INIT_WORK(&dw->work, kernel_dump_work_fn);
	schedule_work(&dw->work);
}

/* ============================================================
 *  (实验性) dump 整个内核映像
 *
 *  包括 .text + .rodata + .data + .bss 等
 *  范围: _stext ~ _end
 *
 *  注意: 此功能难度较大, 因为:
 *    1. 内核 .data/.bss 在运行时被修改, dump 的是运行时状态
 *    2. 要修复成可用的 ELF 需要重建完整的 section headers
 *    3. 某些区域可能使用 huge page, 需要特殊处理
 *
 *  当前实现: 仅做 raw dump, 不做 ELF 修复
 * ============================================================ */

void analysis_dump_kernel_full(const char *suffix)
{
	char filepath[128];
	char meta_path[128];
	size_t total_size;
	void *buf;
	unsigned long kaddr;
	size_t copied;
	char meta_buf[1024];
	int meta_len;

	if (!sym_stext || !sym_end || sym_end <= sym_stext) {
		LOGW("[analysis_kernel] _stext=%lx _end=%lx, "
		     "cannot do full dump\n", sym_stext, sym_end);
		return;
	}

	total_size = sym_end - sym_stext;
	if (total_size > KERNEL_IMAGE_MAX_SIZE) {
		LOGW("[analysis_kernel] kernel image too large: %zu bytes "
		     "(limit %lu), truncating\n", total_size, KERNEL_IMAGE_MAX_SIZE);
		total_size = KERNEL_IMAGE_MAX_SIZE;
	}

	LOGN("[analysis_kernel] [EXPERIMENTAL] dumping full kernel: "
	     "0x%lx - 0x%lx (%zu bytes)\n",
	     sym_stext, sym_end, total_size);

	__ensure_dir(KERNEL_DUMP_DIR);

	if (suffix)
		snprintf(filepath, sizeof(filepath),
			 KERNEL_DUMP_DIR "/kernel_full.dump.%s", suffix);
	else
		snprintf(filepath, sizeof(filepath),
			 KERNEL_DUMP_DIR "/kernel_full.dump");

	buf = vmalloc(total_size);
	if (!buf) {
		LOGE("[analysis_kernel] vmalloc(%zu) failed for full dump\n",
		     total_size);
		return;
	}

	kaddr = sym_stext;
	copied = 0;
	while (copied < total_size) {
		size_t chunk = PAGE_SIZE;
		long ret;

		if (chunk > total_size - copied)
			chunk = total_size - copied;

		ret = copy_from_kernel_nofault((char *)buf + copied,
					       (void *)kaddr, chunk);
		if (ret)
			memset((char *)buf + copied, 0, chunk);

		kaddr  += chunk;
		copied += chunk;
	}

	__kwrite_file(filepath, buf, total_size);

	/* 元信息 */
	snprintf(meta_path, sizeof(meta_path), "%s.meta", filepath);
	meta_len = snprintf(meta_buf, sizeof(meta_buf),
		"kernel full dump metadata\n"
		"=========================\n"
		"_stext:         0x%lx\n"
		"_etext:         0x%lx\n"
		"_sdata:         0x%lx\n"
		"_end:           0x%lx\n"
		"total_size:     %zu (0x%zx)\n"
		"kimage_voffset: 0x%llx\n"
		"PAGE_OFFSET:    0x%lx\n"
		"KIMAGE_VADDR:   0x%lx\n"
		"\nNOTE: This is a raw runtime dump.\n"
		".data/.bss reflect runtime state, not original image.\n"
		"ELF header repair NOT applied.\n",
		sym_stext, sym_etext,
		sym_sdata, sym_end,
		total_size, total_size,
		(unsigned long long)kimage_voffset,
		PAGE_OFFSET,
		(unsigned long)KIMAGE_VADDR);

	__kwrite_file(meta_path, meta_buf, meta_len);
	vfree(buf);

	LOGN("[analysis_kernel] full kernel dump complete: %s\n", filepath);
}

/* ============================================================
 *  模块生命周期
 * ============================================================ */

void analysis_kernel_init(void)
{
	LOGN("[analysis_kernel] initializing...\n");

	/*
	 * 获取内核符号地址
	 *
	 * _stext / _etext / _sdata / _end 是链接器边界符号, 不是函数,
	 * kprobe 无法挂在上面 (会返回 -EINVAL)。
	 * 改用 kr_init 中已获取的 kallsyms_lookup_name 来查找。
	 */
	if (!g_kallsyms_lookup_name) {
		LOGE("[analysis_kernel] kallsyms_lookup_name not available, "
		     "cannot resolve kernel symbols\n");
		return;
	}

	sym_stext = (unsigned long)g_kallsyms_lookup_name("_stext");
	sym_etext = (unsigned long)g_kallsyms_lookup_name("_etext");
	sym_sdata = (unsigned long)g_kallsyms_lookup_name("_sdata");
	sym_end   = (unsigned long)g_kallsyms_lookup_name("_end");

	LOGN("[analysis_kernel] symbols: _stext=0x%lx _etext=0x%lx "
	     "_sdata=0x%lx _end=0x%lx\n",
	     sym_stext, sym_etext, sym_sdata, sym_end);

	if (sym_stext && sym_etext) {
		LOGN("[analysis_kernel] kernel .text size: %zu bytes\n",
		     (size_t)(sym_etext - sym_stext));

		/* 模块加载时自动 dump 一份 init 版本 */
		analysis_dump_kernel_code("init");
	} else {
		LOGW("[analysis_kernel] cannot determine kernel .text range, "
		     "dump disabled\n");
	}
}

void analysis_kernel_exit(void)
{
	flush_scheduled_work();
	LOGN("[analysis_kernel] exit\n");
}
