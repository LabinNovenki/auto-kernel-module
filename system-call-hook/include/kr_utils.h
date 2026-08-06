# ifndef __KU_UTILS_H__
# define __KU_UTILS_H__

#define MAX_LOG_SIZE 0x200

__u64 getJumpTarget(__u32 ins, __u64 pc);
inline void log_bytes(__u64 addr, size_t size);

# endif
