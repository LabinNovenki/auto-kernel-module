/*
 * analysis_proc.c — 进程运行时分析模块
 *
 * 用于 dump 目标进程的 maps / SO 库内存映像到本地文件。
 * 所有文件 I/O 通过 workqueue 异步完成，kprobe handler 中仅做数据捕获。
 *
 * 参考: ~/dumper 项目中 ELF64/fix.cpp 的 section header 重建逻辑
 *       (用户态 C++ 模板实现 → 内核态 C 纯 ELF64 实现)
 */

#include "../include/pch.h"
#include "../include/analysis_proc.h"
#include "../include/kr_init.h"
#include "../include/phy_mem.h"

#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/timekeeping.h>
#include <linux/delay.h>
#include <linux/stat.h>
#include <linux/elf.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/cred.h>
#include <linux/capability.h>

/*
 * 内核 elf.h 可能缺少部分 ELF 常量 (用户态 elf.h 定义较全)。
 * 这里补充 analysis_proc ELF 修复逻辑所需的常量。
 */
#ifndef DT_INIT_ARRAY
#define DT_INIT_ARRAY   25
#endif
#ifndef DT_FINI_ARRAY
#define DT_FINI_ARRAY   26
#endif
#ifndef DT_INIT_ARRAYSZ
#define DT_INIT_ARRAYSZ 27
#endif
#ifndef DT_FINI_ARRAYSZ
#define DT_FINI_ARRAYSZ 28
#endif
#ifndef SHT_INIT_ARRAY
#define SHT_INIT_ARRAY  14
#endif
#ifndef SHT_FINI_ARRAY
#define SHT_FINI_ARRAY  15
#endif

/* ============================================================
 *  内部: 文件系统辅助
 * ============================================================ */

/*
 * 通过 do_mkdirat 创建单级目录 (内核内部函数, 通过 kallsyms 获取)
 * 返回 0 成功, 负值失败 (目录已存在返回 -EEXIST 也视为成功)
 */
static int __mkdir_one(const char *path, umode_t mode)
{
	struct filename *fname;
	long ret;

	if (!g_km_init_sym_ext.do_mkdirat ||
	    !g_km_init_sym_ext.getname_kernel) {
		return -ENOSYS;
	}

	fname = g_km_init_sym_ext.getname_kernel(path);
	if (IS_ERR(fname))
		return PTR_ERR(fname);

	ret = g_km_init_sym_ext.do_mkdirat(AT_FDCWD, fname, mode);
	/* putname 由 do_mkdirat 内部调用, 不需要手动 put */

	if (ret == -EEXIST)
		ret = 0;
	return (int)ret;
}

/*
 * 同步递归创建目录 (仅在 workqueue 上下文中调用, 可睡眠)
 *
 * 优先使用 do_mkdirat (通过 kallsyms 获取), 这是内核内部函数,
 * 不受 GKI EXPORT_SYMBOL 限制。
 * 若 do_mkdirat 不可用, 则回退为仅检查 + 日志提示。
 */
static int __mkdir_p(const char *path)
{
	struct file *fp;

	if (!g_km_init_sym_ext.filp_open) {
		LOGE("[analysis] filp_open not available\n");
		return -ENOSYS;
	}

	/* 快速检查: 目录已存在则直接返回 */
	fp = g_km_init_sym_ext.filp_open(path, O_DIRECTORY, 0);
	if (!IS_ERR(fp)) {
		filp_close(fp, NULL);
		return 0;
	}

	/* 尝试通过 do_mkdirat 逐级创建 */
	if (g_km_init_sym_ext.do_mkdirat &&
	    g_km_init_sym_ext.getname_kernel) {
		char tmp[256];
		char *p;
		int ret;

		if (strlen(path) >= sizeof(tmp)) {
			LOGE("[analysis] path too long: %s\n", path);
			return -ENAMETOOLONG;
		}
		strncpy(tmp, path, sizeof(tmp) - 1);
		tmp[sizeof(tmp) - 1] = '\0';

		/* 逐级创建: /data -> /data/local -> /data/local/tmp -> ... */
		for (p = tmp + 1; *p; p++) {
			if (*p == '/') {
				*p = '\0';
				__mkdir_one(tmp, 0755);
				*p = '/';
			}
		}
		ret = __mkdir_one(tmp, 0755);
		if (ret == 0) {
			LOGN("[analysis] created directory %s\n", path);
			return 0;
		}
		LOGW("[analysis] do_mkdirat failed for %s (ret=%d)\n",
		     path, ret);
		return ret;
	}

	/* 回退: 无法自动创建, 提示用户 */
	LOGW("[analysis] directory %s does not exist. "
	     "Please create it via: adb shell mkdir -p %s\n", path, path);
	return -ENOENT;
}

/*
 * 同步写文件 (仅在 workqueue 上下文中调用)
 */
static int __write_file(const char *filepath, const void *data,
			size_t len, bool append)
{
	struct file *fp;
	loff_t pos = 0;
	ssize_t written;
	int flags = O_WRONLY | O_CREAT;

	if (!g_km_init_sym_ext.filp_open || !g_km_init_sym_ext.kernel_write) {
		LOGE("[analysis] filp_open/kernel_write not available\n");
		return -ENOSYS;
	}

	flags |= append ? O_APPEND : O_TRUNC;
	fp = g_km_init_sym_ext.filp_open(filepath, flags, 0644);
	if (IS_ERR(fp)) {
		LOGE("[analysis] failed to open %s (err=%ld)\n",
		     filepath, PTR_ERR(fp));
		return PTR_ERR(fp);
	}

	written = g_km_init_sym_ext.kernel_write(fp, data, len, &pos);
	filp_close(fp, NULL);

	if (written < 0) {
		LOGE("[analysis] write failed for %s (err=%zd)\n",
		     filepath, written);
		return (int)written;
	}

	LOGN("[analysis] wrote %zd/%zu bytes -> %s\n",
	     written, len, filepath);
	return 0;
}

/*
 * 同步读文件到 vmalloc 缓冲区 (workqueue 上下文)
 * 返回: 缓冲区指针 (需 vfree), *out_len 填实际读取大小
 *       失败返回 NULL
 */
static void *__read_file(const char *filepath, size_t max_size,
			 size_t *out_len)
{
	struct file *fp;
	void *buf;
	loff_t pos = 0;
	size_t total = 0;
	ssize_t nread;

	if (!g_km_init_sym_ext.filp_open || !g_km_init_sym_ext.kernel_read) {
		LOGE("[analysis] filp_open/kernel_read not available\n");
		return NULL;
	}

	fp = g_km_init_sym_ext.filp_open(filepath, O_RDONLY, 0);
	if (IS_ERR(fp)) {
		LOGE("[analysis] cannot open %s (err=%ld)\n",
		     filepath, PTR_ERR(fp));
		return NULL;
	}

	buf = vmalloc(max_size + 1);
	if (!buf) {
		filp_close(fp, NULL);
		return NULL;
	}

	/*
	 * /proc 下的文件是 seq_file, i_size 为 0, 且单次 read 可能只返回
	 * 部分数据。必须循环读取直到返回 0 (EOF) 或出错。
	 */
	while (total < max_size) {
		nread = g_km_init_sym_ext.kernel_read(
				fp, (char *)buf + total,
				max_size - total, &pos);
		if (nread < 0) {
			LOGE("[analysis] kernel_read %s failed at offset %zu "
			     "(err=%zd)\n", filepath, total, nread);
			filp_close(fp, NULL);
			vfree(buf);
			return NULL;
		}
		if (nread == 0)
			break;  /* EOF */
		total += (size_t)nread;
	}
	filp_close(fp, NULL);

	if (total == 0) {
		LOGW("[analysis] read 0 bytes from %s (file empty or "
		     "process exited?)\n", filepath);
		vfree(buf);
		return NULL;
	}

	((char *)buf)[total] = '\0';
	if (out_len)
		*out_len = total;
	return buf;
}

/* ============================================================
 *  内部: 进程内存读取
 * ============================================================ */

/*
 * 通过内核页表遍历读取指定进程的虚拟内存
 * 支持跨页读取, 逐页复制
 *
 * @pid:    目标进程 PID
 * @vaddr:  起始虚拟地址
 * @buf:    输出缓冲区 (内核空间)
 * @size:   读取大小
 *
 * 返回: 成功读取的字节数
 */
static size_t __read_proc_mem(pid_t pid, unsigned long vaddr,
			      void *buf, size_t size)
{
	struct task_struct *task;
	struct mm_struct *mm;
	struct pid *pid_struct;
	size_t total_read = 0;
	unsigned char *dst = (unsigned char *)buf;

	pid_struct = find_get_pid(pid);
	if (!pid_struct)
		return 0;

	task = get_pid_task(pid_struct, PIDTYPE_PID);
	put_pid(pid_struct);
	if (!task)
		return 0;

	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm)
		return 0;

	while (total_read < size) {
		unsigned long page_off = vaddr & (PAGE_SIZE - 1);
		size_t chunk = PAGE_SIZE - page_off;
		pgd_t *pgd;
		p4d_t *p4d;
		pud_t *pud;
		pmd_t *pmd;
		pte_t *pte;
		unsigned long kva;

		if (chunk > size - total_read)
			chunk = size - total_read;

		/* 页表遍历 */
		pgd = pgd_offset(mm, vaddr);
		if (pgd_none(*pgd) || pgd_bad(*pgd))
			goto zero_fill;

		p4d = p4d_offset(pgd, vaddr);
		if (p4d_none(*p4d) || p4d_bad(*p4d))
			goto zero_fill;

		pud = pud_offset(p4d, vaddr);
		if (pud_none(*pud) || pud_bad(*pud))
			goto zero_fill;

		pmd = pmd_offset(pud, vaddr);
		if (pmd_none(*pmd) || pmd_bad(*pmd))
			goto zero_fill;

		/* 处理 huge page */
		if (pmd_present(*pmd) && pmd_sect(*pmd)) {
			unsigned long pfn = pmd_pfn(*pmd) +
				((vaddr & (PMD_SIZE - 1)) >> PAGE_SHIFT);
			unsigned long phys = (pfn << PAGE_SHIFT) | page_off;
			kva = (unsigned long)phys_to_virt(phys);
			memcpy(dst, (void *)kva, chunk);
			goto next;
		}

		pte = pte_offset_map(pmd, vaddr);
		if (!pte)
			goto zero_fill;

		if (pte_present(*pte)) {
			unsigned long pfn = pte_pfn(*pte);
			unsigned long phys = (pfn << PAGE_SHIFT) | page_off;
			kva = (unsigned long)phys_to_virt(phys);
			pte_unmap(pte);
			memcpy(dst, (void *)kva, chunk);
			goto next;
		}

		pte_unmap(pte);

zero_fill:
		/* 页面不存在, 填 0 */
		memset(dst, 0, chunk);

next:
		dst        += chunk;
		vaddr      += chunk;
		total_read += chunk;
	}

	mmput(mm);
	return total_read;
}

/* ============================================================
 *  内部: maps 解析辅助
 * ============================================================ */

/*
 * 从 maps 文本中找到指定 SO 的所有 VMA 并计算起始/结束地址
 *
 * @maps_buf:  maps 文件内容
 * @so_name:   要查找的 SO 名称 (子串匹配)
 * @out_start: 输出 SO 的起始地址 (第一个匹配 VMA 的 start)
 * @out_end:   输出 SO 的结束地址 (最后一个匹配 VMA 的 end)
 *
 * 返回: 找到的 VMA 数量, 0 表示未找到
 */
static int __find_so_range(const char *maps_buf, const char *so_name,
			   unsigned long *out_start, unsigned long *out_end)
{
	const char *line = maps_buf;
	const char *next;
	int count = 0;
	unsigned long first_start = 0, last_end = 0;

	while (line && *line) {
		next = strchr(line, '\n');

		if (strstr(line, so_name)) {
			unsigned long start, end;
			/* 解析: "start-end perms offset dev inode pathname" */
			if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
				if (count == 0)
					first_start = start;
				last_end = end;
				count++;
			}
		}

		line = next ? next + 1 : NULL;
	}

	if (count > 0) {
		*out_start = first_start;
		*out_end   = last_end;
	}
	return count;
}

/* ============================================================
 *  内部: ELF64 section header 修复 (简化版)
 *
 *  参考 ~/dumper/jni/ELF64/fix.cpp 中的 _regen_section_header
 *  简化为内核版本: 只处理 ELF64, 不使用模板
 * ============================================================ */

/* Section header 索引 (与 fix.h 一致) */
#define SH_NONE       0
#define SH_DYNSYM     1
#define SH_DYNSTR     2
#define SH_HASH       3
#define SH_RELDYN     4
#define SH_RELPLT     5
#define SH_PLT        6
#define SH_TEXT       7
#define SH_ARMEXIDX   8
#define SH_FINIARRAY  9
#define SH_INITARRAY 10
#define SH_DYNAMIC   11
#define SH_GOT       12
#define SH_DATA      13
#define SH_BSS       14
#define SH_STRTAB    15
#define SH_COUNT     16

static const char shstrtab_str[] =
	"..dynsym..dynstr..hash..rel.dyn..rel.plt..plt..text"
	"..ARM.exidx..fini_array..init_array..dynamic..got..data"
	"..bss..shstrtab..rela.dyn..rela.plt";

static const char shstrtab_content[] =
	"\0.dynsym\0.dynstr\0.hash\0.rel.dyn\0.rel.plt\0.plt\0.text\0"
	".ARM.exidx\0.fini_array\0.init_array\0.dynamic\0.got\0.data\0"
	".bss\0.shstrtab\0.rela.dyn\0.rela.plt\0";

static uint32_t __get_shstrtab_off(const char *name)
{
	const char *p = strstr(shstrtab_str, name);
	if (!p)
		return 0;
	return (uint32_t)(p - shstrtab_str);
}

static uint64_t __paddup(uint64_t input, uint64_t align)
{
	uint64_t pad = ~(align - 1);
	return input % align ? (input + align) & pad : input;
}

/*
 * 对 dump 出的 ELF64 buffer 做 section header 重建
 *
 * @buffer:   dump 出的内存 (可修改)
 * @buf_len:  buffer 大小
 * @ptrbase:  SO 在进程中的加载基址
 *
 * 返回: 修复后的完整数据 (需 vfree), *out_len 为新大小
 *       失败返回 NULL
 */
static void *__fix_elf64(void *buffer, size_t buf_len,
			 uint64_t ptrbase, size_t *out_len)
{
	Elf64_Ehdr *ehdr = (Elf64_Ehdr *)buffer;
	Elf64_Phdr *phdr;
	Elf64_Shdr g_shdr[SH_COUNT];
	Elf64_Dyn *dyn;
	int ph_num, i, n;
	uint64_t bias = 0;
	uint64_t max_load = 0;
	int dyn_size = 0;
	uint64_t dyn_off = 0;
	uint64_t global_offset_table = 0;
	int n_dynsyms = 0;
	size_t shstrtab_sz;
	void *out;
	size_t out_size;
	Elf64_Phdr last_load;

	/* 验证 ELF magic */
	if (buf_len < sizeof(Elf64_Ehdr))
		return NULL;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0)
		return NULL;
	if (ehdr->e_ident[EI_CLASS] != ELFCLASS64)
		return NULL;

	memset(&last_load, 0, sizeof(last_load));
	memset(g_shdr, 0, sizeof(g_shdr));

	phdr = (Elf64_Phdr *)((char *)buffer + ehdr->e_phoff);
	ph_num = ehdr->e_phnum;

	if (ehdr->e_phoff + ph_num * sizeof(Elf64_Phdr) > buf_len)
		return NULL;

	/* 找到 bias (第一个 PT_LOAD 的 p_vaddr) */
	for (i = 0; i < ph_num; i++) {
		if (phdr[i].p_type == PT_LOAD) {
			bias = phdr[i].p_vaddr;
			break;
		}
	}

	/* 计算最大加载范围 */
	for (i = 0; i < ph_num; i++) {
		if (phdr[i].p_type == PT_LOAD) {
			max_load = phdr[i].p_vaddr + phdr[i].p_memsz - bias;
		}
	}

	/* 修正 program header 并解析 dynamic 段 */
	{
		int load_idx = 0;
		for (i = 0; i < ph_num; i++) {
			phdr[i].p_vaddr -= bias;
			phdr[i].p_paddr = phdr[i].p_vaddr;
			phdr[i].p_offset = phdr[i].p_vaddr;
			phdr[i].p_filesz = phdr[i].p_memsz;

			if (phdr[i].p_type == PT_LOAD) {
				load_idx++;
				if (phdr[i].p_vaddr > 0 && load_idx == 2)
					last_load = phdr[i];
			} else if (phdr[i].p_type == PT_DYNAMIC) {
				g_shdr[SH_DYNAMIC].sh_name = __get_shstrtab_off(".dynamic");
				g_shdr[SH_DYNAMIC].sh_type = SHT_DYNAMIC;
				g_shdr[SH_DYNAMIC].sh_flags = SHF_WRITE | SHF_ALLOC;
				g_shdr[SH_DYNAMIC].sh_addr = phdr[i].p_vaddr;
				g_shdr[SH_DYNAMIC].sh_offset = phdr[i].p_vaddr;
				g_shdr[SH_DYNAMIC].sh_size = phdr[i].p_memsz;
				g_shdr[SH_DYNAMIC].sh_link = SH_DYNSTR;
				g_shdr[SH_DYNAMIC].sh_addralign = 8;
				g_shdr[SH_DYNAMIC].sh_entsize = 16;

				dyn_size = phdr[i].p_memsz;
				dyn_off = phdr[i].p_vaddr;
			}
		}
	}

	/* 解析 dynamic 表, 恢复各 section 信息 */
	if (dyn_off + dyn_size > buf_len || dyn_size == 0)
		goto skip_fix;

	dyn = (Elf64_Dyn *)((char *)buffer + dyn_off);
	n = dyn_size / sizeof(Elf64_Dyn);

	for (i = 0; i < n; i++) {
		int tag = dyn[i].d_tag;
		switch (tag) {
		case DT_SYMTAB:
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_DYNSYM].sh_name = __get_shstrtab_off(".dynsym");
			g_shdr[SH_DYNSYM].sh_type = SHT_DYNSYM;
			g_shdr[SH_DYNSYM].sh_flags = SHF_ALLOC;
			g_shdr[SH_DYNSYM].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_DYNSYM].sh_offset = dyn[i].d_un.d_ptr;
			g_shdr[SH_DYNSYM].sh_link = SH_DYNSTR;
			g_shdr[SH_DYNSYM].sh_info = 1;
			g_shdr[SH_DYNSYM].sh_addralign = 8;
			break;

		case DT_SYMENT:
			g_shdr[SH_DYNSYM].sh_entsize = dyn[i].d_un.d_ptr;
			break;

		case DT_STRTAB:
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_DYNSTR].sh_name = __get_shstrtab_off(".dynstr");
			g_shdr[SH_DYNSTR].sh_type = SHT_STRTAB;
			g_shdr[SH_DYNSTR].sh_flags = SHF_ALLOC;
			g_shdr[SH_DYNSTR].sh_offset = dyn[i].d_un.d_ptr;
			g_shdr[SH_DYNSTR].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_DYNSTR].sh_addralign = 1;
			break;

		case DT_STRSZ:
			g_shdr[SH_DYNSTR].sh_size = dyn[i].d_un.d_val;
			break;

		case DT_HASH: {
			int nbucket = 0, nchain = 0;
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_HASH].sh_name = __get_shstrtab_off(".hash");
			g_shdr[SH_HASH].sh_type = SHT_HASH;
			g_shdr[SH_HASH].sh_flags = SHF_ALLOC;
			g_shdr[SH_HASH].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_HASH].sh_offset = dyn[i].d_un.d_ptr;

			if (g_shdr[SH_HASH].sh_offset + 8 <= buf_len) {
				memcpy(&nbucket, (char *)buffer + g_shdr[SH_HASH].sh_offset, 4);
				memcpy(&nchain, (char *)buffer + g_shdr[SH_HASH].sh_offset + 4, 4);
				g_shdr[SH_HASH].sh_size = (nbucket + nchain + 2) * sizeof(int);
			}
			g_shdr[SH_HASH].sh_link = SH_DYNSYM;
			g_shdr[SH_HASH].sh_addralign = 8;
			g_shdr[SH_HASH].sh_entsize = 4;
			n_dynsyms = nchain;
			break;
		}

		case DT_RELA: {
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_RELDYN].sh_name = __get_shstrtab_off(".rela.dyn");
			g_shdr[SH_RELDYN].sh_type = SHT_RELA;
			g_shdr[SH_RELDYN].sh_flags = SHF_ALLOC;
			g_shdr[SH_RELDYN].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_RELDYN].sh_offset = dyn[i].d_un.d_ptr;
			g_shdr[SH_RELDYN].sh_link = SH_DYNSYM;
			g_shdr[SH_RELDYN].sh_addralign = 8;
			break;
		}

		case DT_REL: {
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_RELDYN].sh_name = __get_shstrtab_off(".rel.dyn");
			g_shdr[SH_RELDYN].sh_type = SHT_REL;
			g_shdr[SH_RELDYN].sh_flags = SHF_ALLOC;
			g_shdr[SH_RELDYN].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_RELDYN].sh_offset = dyn[i].d_un.d_ptr;
			g_shdr[SH_RELDYN].sh_link = SH_DYNSYM;
			g_shdr[SH_RELDYN].sh_addralign = 8;
			break;
		}

		case DT_RELASZ:
		case DT_RELSZ:
			g_shdr[SH_RELDYN].sh_size = dyn[i].d_un.d_val;
			break;

		case DT_RELAENT:
		case DT_RELENT:
			g_shdr[SH_RELPLT].sh_entsize = dyn[i].d_un.d_val;
			g_shdr[SH_RELDYN].sh_entsize = dyn[i].d_un.d_val;
			break;

		case DT_JMPREL:
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_RELPLT].sh_name = __get_shstrtab_off(".rela.plt");
			g_shdr[SH_RELPLT].sh_type = SHT_RELA;
			g_shdr[SH_RELPLT].sh_flags = SHF_ALLOC;
			g_shdr[SH_RELPLT].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_RELPLT].sh_offset = dyn[i].d_un.d_ptr;
			g_shdr[SH_RELPLT].sh_link = SH_DYNSYM;
			g_shdr[SH_RELPLT].sh_info = SH_PLT;
			g_shdr[SH_RELPLT].sh_addralign = 8;
			break;

		case DT_PLTRELSZ:
			g_shdr[SH_RELPLT].sh_size = dyn[i].d_un.d_val;
			break;

		case DT_FINI_ARRAY:
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_FINIARRAY].sh_name = __get_shstrtab_off(".fini_array");
			g_shdr[SH_FINIARRAY].sh_type = SHT_FINI_ARRAY;
			g_shdr[SH_FINIARRAY].sh_flags = SHF_WRITE | SHF_ALLOC;
			g_shdr[SH_FINIARRAY].sh_offset = dyn[i].d_un.d_ptr;
			g_shdr[SH_FINIARRAY].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_FINIARRAY].sh_addralign = 8;
			break;

		case DT_FINI_ARRAYSZ:
			g_shdr[SH_FINIARRAY].sh_size = dyn[i].d_un.d_val;
			break;

		case DT_INIT_ARRAY:
			dyn[i].d_un.d_ptr -= bias;
			g_shdr[SH_INITARRAY].sh_name = __get_shstrtab_off(".init_array");
			g_shdr[SH_INITARRAY].sh_type = SHT_INIT_ARRAY;
			g_shdr[SH_INITARRAY].sh_flags = SHF_WRITE | SHF_ALLOC;
			g_shdr[SH_INITARRAY].sh_offset = dyn[i].d_un.d_ptr;
			g_shdr[SH_INITARRAY].sh_addr = dyn[i].d_un.d_ptr;
			g_shdr[SH_INITARRAY].sh_addralign = 8;
			break;

		case DT_INIT_ARRAYSZ:
			g_shdr[SH_INITARRAY].sh_size = dyn[i].d_un.d_val;
			break;

		case DT_PLTGOT:
			dyn[i].d_un.d_ptr -= bias;
			global_offset_table = dyn[i].d_un.d_ptr;
			g_shdr[SH_GOT].sh_name = __get_shstrtab_off(".got");
			g_shdr[SH_GOT].sh_type = SHT_PROGBITS;
			g_shdr[SH_GOT].sh_flags = SHF_WRITE | SHF_ALLOC;
			g_shdr[SH_GOT].sh_addr = g_shdr[SH_DYNAMIC].sh_addr +
						  g_shdr[SH_DYNAMIC].sh_size;
			g_shdr[SH_GOT].sh_offset = g_shdr[SH_GOT].sh_addr;
			g_shdr[SH_GOT].sh_addralign = 8;
			break;

		default:
			break;
		}
	}

	/* 计算 dynsym 大小 */
	if (n_dynsyms > 0 && g_shdr[SH_DYNSYM].sh_entsize > 0)
		g_shdr[SH_DYNSYM].sh_size = n_dynsyms * g_shdr[SH_DYNSYM].sh_entsize;

	/* 修正 .got 和 .data */
	if (global_offset_table) {
		uint64_t relplt_count = 0;
		uint64_t got_end;

		if (g_shdr[SH_RELPLT].sh_entsize > 0)
			relplt_count = g_shdr[SH_RELPLT].sh_size / g_shdr[SH_RELPLT].sh_entsize;

		got_end = global_offset_table + 8 * (relplt_count + 3);
		{
			uint64_t got_end_try = got_end & ~0x0FFFUL;
			if (global_offset_table < got_end_try)
				got_end = got_end_try;
		}

		g_shdr[SH_DATA].sh_name = __get_shstrtab_off(".data");
		g_shdr[SH_DATA].sh_type = SHT_PROGBITS;
		g_shdr[SH_DATA].sh_flags = SHF_WRITE | SHF_ALLOC;
		g_shdr[SH_DATA].sh_addr = __paddup(got_end, 0x1000);
		g_shdr[SH_DATA].sh_offset = g_shdr[SH_DATA].sh_addr;
		if (last_load.p_vaddr + last_load.p_memsz > g_shdr[SH_DATA].sh_addr)
			g_shdr[SH_DATA].sh_size = last_load.p_vaddr + last_load.p_memsz -
						   g_shdr[SH_DATA].sh_addr;

		if (got_end > g_shdr[SH_GOT].sh_addr)
			g_shdr[SH_GOT].sh_size = got_end - g_shdr[SH_GOT].sh_addr;
	}

	/* .plt */
	if (g_shdr[SH_RELPLT].sh_addr > 0) {
		uint64_t relplt_count = 0;
		uint64_t plt_addr;

		if (g_shdr[SH_RELPLT].sh_entsize > 0)
			relplt_count = g_shdr[SH_RELPLT].sh_size / g_shdr[SH_RELPLT].sh_entsize;

		g_shdr[SH_PLT].sh_name = __get_shstrtab_off(".plt");
		g_shdr[SH_PLT].sh_type = SHT_PROGBITS;
		g_shdr[SH_PLT].sh_flags = SHF_ALLOC | SHF_EXECINSTR;
		plt_addr = g_shdr[SH_RELPLT].sh_addr + g_shdr[SH_RELPLT].sh_size;
		g_shdr[SH_PLT].sh_addr = __paddup(plt_addr, 16);
		g_shdr[SH_PLT].sh_offset = g_shdr[SH_PLT].sh_addr;
		g_shdr[SH_PLT].sh_size = __paddup(20 + 16 * relplt_count, 16);
		g_shdr[SH_PLT].sh_addralign = 16;
	}

	/* .shstrtab */
	g_shdr[SH_STRTAB].sh_name = __get_shstrtab_off(".shstrtab");
	g_shdr[SH_STRTAB].sh_type = SHT_STRTAB;
	g_shdr[SH_STRTAB].sh_flags = SHT_NULL;
	g_shdr[SH_STRTAB].sh_size = (uint32_t)strlen(shstrtab_str) + 1;
	g_shdr[SH_STRTAB].sh_addralign = 1;

	/* 修正 dynsym 的 bias */
	if (n_dynsyms > 0 && g_shdr[SH_DYNSYM].sh_addr > 0 &&
	    g_shdr[SH_DYNSYM].sh_addr + g_shdr[SH_DYNSYM].sh_size <= buf_len) {
		Elf64_Sym *sym = (Elf64_Sym *)((char *)buffer + g_shdr[SH_DYNSYM].sh_addr);
		for (i = 0; i < n_dynsyms; i++) {
			if (sym[i].st_value > 0)
				sym[i].st_value -= bias;
		}
	}

	/* 修正 rela.dyn 的 bias */
	if (g_shdr[SH_RELDYN].sh_addr > 0 && g_shdr[SH_RELDYN].sh_entsize > 0 &&
	    g_shdr[SH_RELDYN].sh_addr + g_shdr[SH_RELDYN].sh_size <= buf_len) {
		Elf64_Rela *rel = (Elf64_Rela *)((char *)buffer + g_shdr[SH_RELDYN].sh_addr);
		int count = g_shdr[SH_RELDYN].sh_size / g_shdr[SH_RELDYN].sh_entsize;
		for (i = 0; i < count; i++) {
			if (rel[i].r_offset > 0)
				rel[i].r_offset -= bias;
		}
	}

	/* 修正 rela.plt 的 bias */
	if (g_shdr[SH_RELPLT].sh_addr > 0 && g_shdr[SH_RELPLT].sh_entsize > 0 &&
	    g_shdr[SH_RELPLT].sh_addr + g_shdr[SH_RELPLT].sh_size <= buf_len) {
		Elf64_Rela *rel = (Elf64_Rela *)((char *)buffer + g_shdr[SH_RELPLT].sh_addr);
		int count = g_shdr[SH_RELPLT].sh_size / g_shdr[SH_RELPLT].sh_entsize;
		for (i = 0; i < count; i++) {
			if (rel[i].r_offset > 0)
				rel[i].r_offset -= bias;
		}
	}

skip_fix:
	/* 修正 ELF header */
	shstrtab_sz = strlen(shstrtab_str) + 1;
	ehdr->e_entry = ptrbase;
	ehdr->e_shnum = SH_COUNT;
	ehdr->e_shstrndx = SH_COUNT - 1;
	ehdr->e_shentsize = sizeof(Elf64_Shdr);
	ehdr->e_shoff = buf_len + shstrtab_sz;

	g_shdr[SH_STRTAB].sh_offset = buf_len;

	/* 拼接输出: ELF header (修正) + 原始数据 + shstrtab + section headers */
	out_size = buf_len + shstrtab_sz + sizeof(g_shdr);
	out = vmalloc(out_size);
	if (!out)
		return NULL;

	memcpy(out, buffer, buf_len);
	memcpy((char *)out + buf_len, shstrtab_content, shstrtab_sz);
	memcpy((char *)out + buf_len + shstrtab_sz, g_shdr, sizeof(g_shdr));

	*out_len = out_size;
	return out;
}

/* ============================================================
 *  Workqueue 异步任务
 * ============================================================ */

/* --- maps dump work --- */
struct maps_dump_work {
	struct work_struct work;
	pid_t pid;
};

static void maps_dump_work_fn(struct work_struct *w)
{
	struct maps_dump_work *dw = container_of(w, struct maps_dump_work, work);
	char maps_path[64];
	char out_dir[64];
	char out_path[128];
	void *buf;
	size_t len;

	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", dw->pid);
	snprintf(out_dir, sizeof(out_dir), ANALYSIS_DUMP_BASE "/%d", dw->pid);
	snprintf(out_path, sizeof(out_path), "%s/maps.txt", out_dir);

	/* 确保输出目录存在 */
	__mkdir_p(out_dir);

	/* 读取 maps */
	buf = __read_file(maps_path, ANALYSIS_MAPS_MAX, &len);
	if (!buf) {
		LOGE("[analysis] failed to read %s\n", maps_path);
		goto out;
	}

	/* 写到输出 */
	__write_file(out_path, buf, len, false);
	vfree(buf);

out:
	kfree(dw);
}

/* --- SO dump work --- */
struct so_dump_work {
	struct work_struct work;
	pid_t pid;
	char so_name[ANALYSIS_SO_NAME_LEN];
};

static void so_dump_work_fn(struct work_struct *w)
{
	struct so_dump_work *dw = container_of(w, struct so_dump_work, work);
	char maps_path[64];
	char out_dir[64];
	char raw_path[256];
	char fixed_path[256];
	void *maps_buf = NULL;
	void *so_buf = NULL;
	void *fixed_buf = NULL;
	size_t maps_len, so_size, read_size, fixed_len;
	unsigned long so_start = 0, so_end = 0;
	int vma_count;

	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", dw->pid);
	snprintf(out_dir, sizeof(out_dir), ANALYSIS_DUMP_BASE "/%d", dw->pid);

	__mkdir_p(out_dir);

	/* 1. 读取 maps */
	maps_buf = __read_file(maps_path, ANALYSIS_MAPS_MAX, &maps_len);
	if (!maps_buf) {
		LOGE("[analysis] failed to read maps for pid=%d\n", dw->pid);
		goto out;
	}

	/* 2. 找到 SO 的地址范围 */
	vma_count = __find_so_range(maps_buf, dw->so_name, &so_start, &so_end);
	if (vma_count == 0) {
		LOGW("[analysis] SO '%s' not found in pid=%d maps\n",
		     dw->so_name, dw->pid);
		goto out;
	}

	so_size = so_end - so_start;
	LOGN("[analysis] found %s in pid=%d: 0x%lx-0x%lx (%zu bytes, %d VMAs)\n",
	     dw->so_name, dw->pid, so_start, so_end, so_size, vma_count);

	if (so_size > ANALYSIS_SO_MAX_SIZE) {
		LOGE("[analysis] SO too large (%zu > %lu), skipping\n",
		     so_size, ANALYSIS_SO_MAX_SIZE);
		goto out;
	}

	/* 3. dump SO 内存 */
	so_buf = vmalloc(so_size);
	if (!so_buf) {
		LOGE("[analysis] vmalloc(%zu) failed\n", so_size);
		goto out;
	}

	read_size = __read_proc_mem(dw->pid, so_start, so_buf, so_size);
	LOGN("[analysis] read %zu/%zu bytes from process memory\n",
	     read_size, so_size);

	/* 4. 保存原始 dump */
	snprintf(raw_path, sizeof(raw_path), "%s/%s.dump", out_dir, dw->so_name);
	__write_file(raw_path, so_buf, so_size, false);

	/* 5. 同时保存 maps 到该目录 */
	{
		char maps_out[128];
		snprintf(maps_out, sizeof(maps_out), "%s/maps.txt", out_dir);
		__write_file(maps_out, maps_buf, maps_len, false);
	}

	/* 6. ELF 修复 */
	fixed_buf = __fix_elf64(so_buf, so_size, so_start, &fixed_len);
	if (fixed_buf) {
		snprintf(fixed_path, sizeof(fixed_path),
			 "%s/%s.fixed", out_dir, dw->so_name);
		__write_file(fixed_path, fixed_buf, fixed_len, false);
		LOGN("[analysis] ELF fixed: %zu bytes -> %s\n",
		     fixed_len, fixed_path);
		vfree(fixed_buf);
	} else {
		LOGW("[analysis] ELF fix failed for %s (not a valid ELF64?)\n",
		     dw->so_name);
	}

out:
	if (so_buf)
		vfree(so_buf);
	if (maps_buf)
		vfree(maps_buf);
	kfree(dw);
}

/* --- 一站式 dump work --- */
struct proc_dump_work {
	struct work_struct work;
	pid_t pid;
	char so_name[ANALYSIS_SO_NAME_LEN];
};

static void proc_dump_work_fn(struct work_struct *w)
{
	struct proc_dump_work *dw = container_of(w, struct proc_dump_work, work);
	char maps_path[64];
	char out_dir[64];
	char maps_out[128];
	char raw_path[256];
	char fixed_path[256];
	void *maps_buf = NULL;
	void *so_buf = NULL;
	void *fixed_buf = NULL;
	size_t maps_len, so_size, read_size, fixed_len;
	unsigned long so_start = 0, so_end = 0;
	int vma_count;
	int retry;

	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", dw->pid);
	snprintf(out_dir, sizeof(out_dir), ANALYSIS_DUMP_BASE "/%d", dw->pid);
	snprintf(maps_out, sizeof(maps_out), "%s/maps.txt", out_dir);

	LOGN("[analysis] === dump started for pid=%d so=%s ===\n",
	     dw->pid, dw->so_name);

	__mkdir_p(out_dir);

	/*
	 * 1. dump maps
	 *
	 * 此 work 由 clone pre handler 触发 (通过 schedule_work 异步调度)。
	 * 可能存在时间差:
	 *   - 进程刚 clone, /proc/<pid> 尚未完全就绪
	 *   - 或者短命进程已经退出
	 * 这里做重试: 最多 3 次, 每次间隔 50ms
	 */
	for (retry = 0; retry < 3; retry++) {
		maps_buf = __read_file(maps_path, ANALYSIS_MAPS_MAX, &maps_len);
		if (maps_buf)
			break;
		if (retry < 2) {
			LOGW("[analysis] read maps retry %d/3 for pid=%d "
			     "(waiting 50ms)\n", retry + 1, dw->pid);
			msleep(50);
		}
	}
	if (!maps_buf) {
		LOGE("[analysis] failed to read maps for pid=%d after "
		     "retries (process exited?)\n", dw->pid);
		goto out;
	}
	__write_file(maps_out, maps_buf, maps_len, false);

	/* 2. 查找并 dump SO */
	if (dw->so_name[0] == '\0')
		goto out;

	vma_count = __find_so_range(maps_buf, dw->so_name, &so_start, &so_end);
	if (vma_count == 0) {
		LOGW("[analysis] SO '%s' not found in pid=%d maps\n",
		     dw->so_name, dw->pid);
		goto out;
	}

	so_size = so_end - so_start;
	LOGN("[analysis] found %s: 0x%lx-0x%lx (%zu bytes, %d VMAs)\n",
	     dw->so_name, so_start, so_end, so_size, vma_count);

	if (so_size > ANALYSIS_SO_MAX_SIZE) {
		LOGE("[analysis] SO too large, skipping\n");
		goto out;
	}

	so_buf = vmalloc(so_size);
	if (!so_buf)
		goto out;

	read_size = __read_proc_mem(dw->pid, so_start, so_buf, so_size);
	LOGN("[analysis] read %zu/%zu bytes\n", read_size, so_size);

	snprintf(raw_path, sizeof(raw_path), "%s/%s.dump", out_dir, dw->so_name);
	__write_file(raw_path, so_buf, so_size, false);

	/* ELF 修复 */
	fixed_buf = __fix_elf64(so_buf, so_size, so_start, &fixed_len);
	if (fixed_buf) {
		snprintf(fixed_path, sizeof(fixed_path),
			 "%s/%s.fixed", out_dir, dw->so_name);
		__write_file(fixed_path, fixed_buf, fixed_len, false);
		vfree(fixed_buf);
	}

out:
	if (so_buf)
		vfree(so_buf);
	if (maps_buf)
		vfree(maps_buf);
	kfree(dw);
}

/* ============================================================
 *  公开 API 实现
 * ============================================================ */

int analysis_mkdir(pid_t pid)
{
	char path[64];
	snprintf(path, sizeof(path), ANALYSIS_DUMP_BASE "/%d", pid);
	return __mkdir_p(path);
}

void analysis_dump_maps_async(pid_t pid)
{
	struct maps_dump_work *dw;

	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw)
		return;

	dw->pid = pid;
	INIT_WORK(&dw->work, maps_dump_work_fn);
	schedule_work(&dw->work);
}

void analysis_dump_so_async(pid_t pid, const char *so_name)
{
	struct so_dump_work *dw;

	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw)
		return;

	dw->pid = pid;
	strlcpy(dw->so_name, so_name, ANALYSIS_SO_NAME_LEN);
	INIT_WORK(&dw->work, so_dump_work_fn);
	schedule_work(&dw->work);
}

void analysis_dump_proc_async(pid_t pid, const char *so_name)
{
	struct proc_dump_work *dw;

	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw)
		return;

	dw->pid = pid;
	if (so_name)
		strlcpy(dw->so_name, so_name, ANALYSIS_SO_NAME_LEN);
	else
		dw->so_name[0] = '\0';
	INIT_WORK(&dw->work, proc_dump_work_fn);
	schedule_work(&dw->work);
}

/* ============================================================
 *  条件触发: openat hook 中调用
 * ============================================================ */

/*
 * openat 条件匹配:
 *   comm 包含 "libx.so" 即触发
 *   dump libandroid_runtime.so + libandroid_runtime_lazy.so + maps + status
 *   只 dump 一次
 */

/* 配置 */
#define OPENAT_TRIGGER_COMM_SUBSTR "libx.so"

static const char *openat_trigger_so_list[] = {
	"libandroid_runtime.so",
	"libandroid_runtime_lazy.so",
};
#define OPENAT_TRIGGER_SO_COUNT \
	(sizeof(openat_trigger_so_list) / sizeof(openat_trigger_so_list[0]))

/* 只 dump 一次的标志 */
static bool openat_trigger_done = false;

/* --- 多 SO dump + status 的 workqueue 任务 --- */
struct multi_so_dump_work {
	struct work_struct work;
	pid_t pid;
};

static void multi_so_dump_work_fn(struct work_struct *w)
{
	struct multi_so_dump_work *dw =
		container_of(w, struct multi_so_dump_work, work);
	char maps_path[64];
	char status_path[64];
	char out_dir[64];
	char out_path[256];
	void *maps_buf = NULL;
	void *status_buf = NULL;
	size_t maps_len, status_len;
	int retry, i;

	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", dw->pid);
	snprintf(status_path, sizeof(status_path), "/proc/%d/status", dw->pid);
	snprintf(out_dir, sizeof(out_dir), ANALYSIS_DUMP_BASE "/%d", dw->pid);

	LOGN("[analysis] === multi-SO dump started for pid=%d ===\n", dw->pid);

	__mkdir_p(out_dir);

	/* 1. dump maps (带重试) */
	for (retry = 0; retry < 3; retry++) {
		maps_buf = __read_file(maps_path, ANALYSIS_MAPS_MAX, &maps_len);
		if (maps_buf)
			break;
		if (retry < 2) {
			LOGW("[analysis] read maps retry %d/3 for pid=%d "
			     "(waiting 50ms)\n", retry + 1, dw->pid);
			msleep(50);
		}
	}
	if (!maps_buf) {
		LOGE("[analysis] failed to read maps for pid=%d after "
		     "retries (process exited?)\n", dw->pid);
		goto out;
	}
	snprintf(out_path, sizeof(out_path), "%s/maps.txt", out_dir);
	__write_file(out_path, maps_buf, maps_len, false);

	/* 2. dump /proc/<pid>/status */
	status_buf = __read_file(status_path, ANALYSIS_MAPS_MAX, &status_len);
	if (status_buf) {
		snprintf(out_path, sizeof(out_path), "%s/status.txt", out_dir);
		__write_file(out_path, status_buf, status_len, false);
		LOGN("[analysis] dumped status (%zu bytes) for pid=%d\n",
		     status_len, dw->pid);
		vfree(status_buf);
	} else {
		LOGW("[analysis] failed to read status for pid=%d\n", dw->pid);
	}

	/* 3. 逐个 dump SO */
	for (i = 0; i < (int)OPENAT_TRIGGER_SO_COUNT; i++) {
		const char *so_name = openat_trigger_so_list[i];
		unsigned long so_start = 0, so_end = 0;
		int vma_count;
		void *so_buf = NULL;
		void *fixed_buf = NULL;
		size_t so_size, read_size, fixed_len;

		vma_count = __find_so_range(maps_buf, so_name,
					    &so_start, &so_end);
		if (vma_count == 0) {
			LOGW("[analysis] SO '%s' not found in pid=%d maps\n",
			     so_name, dw->pid);
			continue;
		}

		so_size = so_end - so_start;
		LOGN("[analysis] found %s: 0x%lx-0x%lx (%zu bytes, %d VMAs)\n",
		     so_name, so_start, so_end, so_size, vma_count);

		if (so_size > ANALYSIS_SO_MAX_SIZE) {
			LOGE("[analysis] SO '%s' too large (%zu), skipping\n",
			     so_name, so_size);
			continue;
		}

		so_buf = vmalloc(so_size);
		if (!so_buf)
			continue;

		read_size = __read_proc_mem(dw->pid, so_start, so_buf, so_size);
		LOGN("[analysis] read %zu/%zu bytes for %s\n",
		     read_size, so_size, so_name);

		snprintf(out_path, sizeof(out_path),
			 "%s/%s.dump", out_dir, so_name);
		__write_file(out_path, so_buf, so_size, false);

		/* ELF 修复 */
		fixed_buf = __fix_elf64(so_buf, so_size, so_start, &fixed_len);
		if (fixed_buf) {
			snprintf(out_path, sizeof(out_path),
				 "%s/%s.fixed", out_dir, so_name);
			__write_file(out_path, fixed_buf, fixed_len, false);
			LOGN("[analysis] ELF fixed %s: %zu bytes\n",
			     so_name, fixed_len);
			vfree(fixed_buf);
		}

		vfree(so_buf);
	}

	LOGN("[analysis] === multi-SO dump completed for pid=%d ===\n",
	     dw->pid);

out:
	if (maps_buf)
		vfree(maps_buf);
	kfree(dw);
}

bool analysis_check_openat_trigger(pid_t pid, uid_t uid, const char *comm)
{
	struct multi_so_dump_work *dw;

	/* 已经 dump 过了, 不再触发 */
	if (openat_trigger_done)
		return false;

	/* comm 子串匹配 */
	if (!comm || !strstr(comm, OPENAT_TRIGGER_COMM_SUBSTR))
		return false;

	LOGW("[analysis] openat trigger matched! pid=%d uid=%u comm=%s "
	     "-> dumping %d SOs + status (one-shot)\n",
	     pid, uid, comm, (int)OPENAT_TRIGGER_SO_COUNT);

	openat_trigger_done = true;

	/* 异步 dump */
	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw)
		return false;

	dw->pid = pid;
	INIT_WORK(&dw->work, multi_so_dump_work_fn);
	schedule_work(&dw->work);

	return true;
}

/* ============================================================
 *  条件触发: faccessat hook 中调用
 * ============================================================ */

/*
 * faccessat 条件匹配:
 *   comm 包含 "cn.nubia" 且 path 包含 "su" 时触发
 *   dump libandroid_runtime.so + maps + status
 *   只 dump 一次
 */

#define FACCESSAT_TRIGGER_COMM_SUBSTR "cn.nubia"
#define FACCESSAT_TRIGGER_PATH_SUBSTR "su"
#define FACCESSAT_TRIGGER_SO_NAME     "libandroid_runtime.so"

static bool faccessat_trigger_done = false;

bool analysis_check_faccessat_trigger(pid_t pid, uid_t uid,
				      const char *comm, const char *path)
{
	/* 已经 dump 过了, 不再触发 */
	if (faccessat_trigger_done)
		return false;

	/* comm 子串匹配 */
	if (!comm || !strstr(comm, FACCESSAT_TRIGGER_COMM_SUBSTR))
		return false;

	/* path 子串匹配 */
	if (!path || !strstr(path, FACCESSAT_TRIGGER_PATH_SUBSTR))
		return false;

	LOGW("[analysis] faccessat trigger matched! pid=%d uid=%u comm=%s "
	     "path=%s -> dumping %s + maps + status (one-shot)\n",
	     pid, uid, comm, path, FACCESSAT_TRIGGER_SO_NAME);

	faccessat_trigger_done = true;

	/* 复用已有的单 SO dump 接口 */
	analysis_dump_proc_async(pid, FACCESSAT_TRIGGER_SO_NAME);

	return true;
}

/* ============================================================
 *  条件触发: execve hook 中调用
 * ============================================================ */

/*
 * execve 条件匹配:
 *   filename 包含 "libx.so" 即触发
 *   dump libandroid_runtime.so + libandroid_runtime_lazy.so + maps + status
 *   只 dump 一次
 */

#define EXECVE_TRIGGER_PATH_SUBSTR "libx.so"

static bool execve_trigger_done = false;

bool analysis_check_execve_trigger(pid_t pid, uid_t uid,
				   const char *comm, const char *filename)
{
	struct multi_so_dump_work *dw;

	/* 已经 dump 过了, 不再触发 */
	if (execve_trigger_done)
		return false;

	/* filename 子串匹配 */
	if (!filename || !strstr(filename, EXECVE_TRIGGER_PATH_SUBSTR))
		return false;

	LOGW("[analysis] execve trigger matched! pid=%d uid=%u comm=%s "
	     "filename=%s -> dumping %d SOs + status (one-shot)\n",
	     pid, uid, comm ? comm : "<?>", filename,
	     (int)OPENAT_TRIGGER_SO_COUNT);

	execve_trigger_done = true;

	/* 复用 multi_so_dump_work_fn 异步 dump */
	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw)
		return false;

	dw->pid = pid;
	INIT_WORK(&dw->work, multi_so_dump_work_fn);
	schedule_work(&dw->work);

	return true;
}

/* ============================================================
 *  条件触发: init_module hook 中调用
 * ============================================================ */

/*
 * init_module 条件匹配:
 *   comm 包含 "libx.so" 即触发
 *   直接在内核日志中打印当前进程及其父进程的 capability 信息,
 *   重点关注 CAP_SYS_MODULE (16) — 加载内核模块的权限
 */

#define INIT_MODULE_TRIGGER_COMM_SUBSTR "libx.so"

/* 打印单个进程的 caps 信息到内核日志 */
static void __dump_task_caps(const char *label, struct task_struct *task)
{
	const struct cred *cred;
	kernel_cap_t eff, perm, inh, bset, amb;

	if (!task)
		return;

	cred = __task_cred(task);
	if (!cred) {
		LOGE("[analysis] %s: cred is NULL!\n", label);
		return;
	}

	eff  = cred->cap_effective;
	perm = cred->cap_permitted;
	inh  = cred->cap_inheritable;
	bset = cred->cap_bset;
	amb  = cred->cap_ambient;

	LOGW("[analysis] --- %s pid=%d comm=%s ---\n",
	     label, task->pid, task->comm);
	LOGW("[analysis]   uid=%u euid=%u suid=%u fsuid=%u\n",
	     __kuid_val(cred->uid), __kuid_val(cred->euid),
	     __kuid_val(cred->suid), __kuid_val(cred->fsuid));
	LOGW("[analysis]   gid=%u egid=%u sgid=%u fsgid=%u\n",
	     __kgid_val(cred->gid), __kgid_val(cred->egid),
	     __kgid_val(cred->sgid), __kgid_val(cred->fsgid));
	LOGW("[analysis]   securebits=0x%x\n", cred->securebits);
	LOGW("[analysis]   cap_effective:   %08x %08x\n",
	     eff.cap[1], eff.cap[0]);
	LOGW("[analysis]   cap_permitted:   %08x %08x\n",
	     perm.cap[1], perm.cap[0]);
	LOGW("[analysis]   cap_inheritable: %08x %08x\n",
	     inh.cap[1], inh.cap[0]);
	LOGW("[analysis]   cap_bset:        %08x %08x\n",
	     bset.cap[1], bset.cap[0]);
	LOGW("[analysis]   cap_ambient:     %08x %08x\n",
	     amb.cap[1], amb.cap[0]);
	LOGW("[analysis]   CAP_SYS_MODULE(16) eff=%s perm=%s bset=%s\n",
	     cap_raised(eff, CAP_SYS_MODULE) ? "YES" : "NO",
	     cap_raised(perm, CAP_SYS_MODULE) ? "YES" : "NO",
	     cap_raised(bset, CAP_SYS_MODULE) ? "YES" : "NO");
}

bool analysis_check_init_module_trigger(pid_t pid, uid_t uid,
					const char *comm)
{
	struct task_struct *parent;

	/* comm 子串匹配 */
	if (!comm || !strstr(comm, INIT_MODULE_TRIGGER_COMM_SUBSTR))
		return false;

	LOGW("[analysis] === init_module caps trigger: "
	     "pid=%d uid=%u comm=%s ===\n", pid, uid, comm);

	/*
	 * 整个读取过程在 rcu_read_lock 保护下完成:
	 *   - __task_cred() 要求 rcu_read_lock 或 task_lock
	 *   - real_parent 访问也需要 rcu 保护
	 */
	rcu_read_lock();

	/* 1. 当前进程 (libx.so) */
	__dump_task_caps("CURRENT", current);

	/* 2. 父进程 */
	parent = rcu_dereference(current->real_parent);
	if (parent)
		__dump_task_caps("PARENT", parent);
	else
		LOGW("[analysis] parent is NULL\n");

	rcu_read_unlock();

	LOGW("[analysis] === end caps for pid=%d ===\n", pid);

	return true;
}

/* ============================================================
 *  模块生命周期
 * ============================================================ */

void analysis_proc_init(void)
{
	LOGN("[analysis_proc] initialized\n");
	/* 基础目录由各 dump 函数按需创建 */
}

void analysis_proc_exit(void)
{
	/*
	 * workqueue 使用的是系统默认的 system_wq,
	 * 这里 flush 确保所有 pending work 完成
	 */
	flush_scheduled_work();
	LOGN("[analysis_proc] exit, all pending dumps flushed\n");
}
