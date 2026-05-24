#pragma once

#define SRW_DEVICE_NAME    L"\\Device\\SimpleRW"
#define SRW_SYMLINK_NAME   L"\\DosDevices\\SimpleRW"
#define SRW_USERMODE_PATH  "\\\\.\\SimpleRW"

#define IOCTL_SRW_DISPATCH \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

enum srw_call_t : unsigned int {
    srw_ping,
    srw_get_pid_by_name,
    srw_read_memory,
    srw_write_memory,
    srw_get_module_base,
    srw_pattern_scan,
};

#pragma pack(push, 1)
struct srw_get_pid_t {
    char     name[260];
    unsigned long long pid;
};

struct srw_rw_t {
    unsigned long long pid;
    void*              address;
    void*              buffer;
    unsigned long long size;
};

struct srw_module_t {
    unsigned long long pid;
    wchar_t            name[260];
    unsigned long long base;
    unsigned long long size;
};

struct srw_pattern_t {
    unsigned long long pid;
    unsigned long long base;
    unsigned long long size;
    unsigned char      pattern[256];
    char               mask[257];     // null-terminated, length defines pattern_len
    unsigned long long match;         // output: first match VA, or 0
};

struct srw_command_t {
    srw_call_t         call;
    bool               status;
    void*              sub;
};
#pragma pack(pop)
