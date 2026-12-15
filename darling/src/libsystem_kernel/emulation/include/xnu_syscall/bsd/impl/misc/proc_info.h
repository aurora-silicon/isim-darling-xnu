#ifndef LINUX_PROC_INFO_H
#define LINUX_PROC_INFO_H

#include <stdint.h>
#include <stddef.h>

long sys_proc_info(uint32_t callnum, int32_t pid, uint32_t flavor,
		uint64_t arg, void* buffer, int32_t bufsize);
long sys_proc_info_extended_id(uint32_t callnum, int32_t pid, uint32_t flavor,
		uint32_t flags, uint64_t ext_id, uint64_t arg, void* buffer, int32_t bufsize);

// x86Sim: dserver_rpc_get_executable_path, but the calling process's own path is asked for once per process
// (it only changes on exec, which loads a new image; a forked child has another pid and asks again)
int darling_executable_path(int32_t pid, char* path, size_t size, uint64_t* full_length);

#endif // LINUX_PROC_INFO_H
