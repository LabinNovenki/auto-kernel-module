#include "../include/pch.h"
#include "../include/kr_utils.h"

// 符号扩展函数，将value的bits位符号扩展到32位
static __u32 sign_extend(__u32 value, __u32 bits) {
    int32_t mask = 1 << (bits - 1);
    return (value ^ mask) - mask;
}

// 判断是否为B指令并返回跳转目标地址
__u64 getJumpTarget(__u32 ins, __u64 pc) {

    int32_t imm26;
    int32_t offset;

    // B指令的opcode为0b000101，位于[31:26]
    if (((ins >> 26) & 0x3F) != 0x5) {
        // 不是B指令，返回0
        return 0;
    }

    // 提取imm26
    imm26 = ins & 0x03FFFFFF;
    // 符号扩展到32位
    offset = sign_extend(imm26, 26);
    // 左移2位
    offset <<= 2;
    // 计算目标地址
    return (pc + offset);
}

inline void log_bytes(__u64 addr, size_t size) {
    // 确保缓冲区足够大以容纳所有字节的十六进制表示
    char buffer[MAX_LOG_SIZE];
    size_t offset = 0;
    size_t i;

	// 十六进制字符映射
	const char hex_chars[] = "0123456789abcdef";
	unsigned char byte;

	if (size > MAX_LOG_SIZE)
	{
		LOGW("log_bytes: size too large.\n");
		return;
	}

    // 遍历每个字节并将其格式化为十六进制字符串
    for (i = 0; i < size; i++) {
        if (offset >= MAX_LOG_SIZE - 3) {  // 每个字节需要2个字符+1个空格
            LOGW("log_bytes: buffer overflow, cannot log all bytes\n");
            break;
        }
        byte = *((unsigned char *)(addr + i));
        buffer[offset++] = hex_chars[(byte >> 4) & 0xF];  // 高四位
        buffer[offset++] = hex_chars[byte & 0xF];         // 低四位
        buffer[offset++] = ' ';                           // 空格分隔
    }

    // 确保字符串以空字符结尾
    if (offset > 0) {
        buffer[offset - 1] = '\0';  // 去掉最后一个空格并添加字符串结束符
    } else {
        buffer[offset] = '\0';      // 如果没有字节，直接结束字符串
    }

    // 打印格式化的字符串
    LOGD("Memory content at 0x%llx: %s\n", addr, buffer);

	return;
}
