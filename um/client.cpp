#include <Windows.h>
#include <cstdio>
#include <cstring>
#include <cwchar>

#include "../shared.hpp"

namespace srw {

    static HANDLE g_drv = INVALID_HANDLE_VALUE;

    bool open() {
        g_drv = CreateFileA(SRW_USERMODE_PATH,
                            GENERIC_READ | GENERIC_WRITE,
                            0, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
        return g_drv != INVALID_HANDLE_VALUE;
    }

    void close() {
        if (g_drv != INVALID_HANDLE_VALUE) {
            CloseHandle(g_drv);
            g_drv = INVALID_HANDLE_VALUE;
        }
    }

    static bool send(srw_command_t* cmd) {
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(g_drv, IOCTL_SRW_DISPATCH,
                                  cmd, sizeof(*cmd),
                                  cmd, sizeof(*cmd),
                                  &ret, nullptr);
        return ok && cmd->status;
    }

    bool ping() {
        srw_command_t cmd{};
        cmd.call = srw_ping;
        return send(&cmd);
    }

    bool get_pid(const char* name, unsigned long long* out_pid) {
        srw_get_pid_t sub{};
        strncpy_s(sub.name, name, _TRUNCATE);

        srw_command_t cmd{};
        cmd.call = srw_get_pid_by_name;
        cmd.sub  = &sub;

        if (!send(&cmd)) return false;
        *out_pid = sub.pid;
        return true;
    }

    bool read(unsigned long long pid, void* address, void* buffer, size_t size) {
        srw_rw_t sub{ pid, address, buffer, size };
        srw_command_t cmd{};
        cmd.call = srw_read_memory;
        cmd.sub  = &sub;
        return send(&cmd);
    }

    bool write(unsigned long long pid, void* address, void* buffer, size_t size) {
        srw_rw_t sub{ pid, address, buffer, size };
        srw_command_t cmd{};
        cmd.call = srw_write_memory;
        cmd.sub  = &sub;
        return send(&cmd);
    }

    bool get_module_base(unsigned long long pid, const wchar_t* name,
                         unsigned long long* out_base,
                         unsigned long long* out_size = nullptr) {
        srw_module_t sub{};
        sub.pid = pid;
        wcsncpy_s(sub.name, _countof(sub.name), name, _TRUNCATE);

        srw_command_t cmd{};
        cmd.call = srw_get_module_base;
        cmd.sub  = &sub;

        if (!send(&cmd)) return false;
        if (out_base) *out_base = sub.base;
        if (out_size) *out_size = sub.size;
        return true;
    }

    // Parse "48 89 5C 24 ? 48 8B" into bytes + mask.
    // Tokens: 2-hex-digit byte, or "?" / "??" for wildcard.
    static bool parse_pattern(const char* sig, unsigned char* out_bytes,
                              char* out_mask, size_t cap, size_t* out_len) {
        size_t n = 0;
        const char* p = sig;
        while (*p && n < cap) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;

            if (*p == '?') {
                out_bytes[n] = 0;
                out_mask[n]  = '?';
                p++;
                if (*p == '?') p++;
            } else {
                auto hex = [](char c) -> int {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                    return -1;
                };
                int hi = hex(p[0]);
                int lo = hex(p[1]);
                if (hi < 0 || lo < 0) return false;
                out_bytes[n] = (unsigned char)((hi << 4) | lo);
                out_mask[n]  = 'x';
                p += 2;
            }
            n++;
        }
        out_mask[n] = '\0';
        *out_len = n;
        return n > 0;
    }

    unsigned long long find_pattern(unsigned long long pid,
                                    unsigned long long base,
                                    unsigned long long size,
                                    const char* sig)
    {
        srw_pattern_t sub{};
        sub.pid  = pid;
        sub.base = base;
        sub.size = size;

        size_t plen = 0;
        if (!parse_pattern(sig, sub.pattern, sub.mask,
                           sizeof(sub.pattern), &plen))
            return 0;

        srw_command_t cmd{};
        cmd.call = srw_pattern_scan;
        cmd.sub  = &sub;
        if (!send(&cmd)) return 0;
        return sub.match;
    }

    // ----- session attach / module cache (Process-Dumper-style) -----
    struct attached_t {
        unsigned long long pid;
        struct mod {
            wchar_t            name[64];
            unsigned long long base;
            unsigned long long size;
        } modules[8];
        int n;
    };
    static attached_t g_attached = {};

    bool attach(const char* process_name,
                const wchar_t** module_list = nullptr, int module_count = 0) {
        g_attached = {};
        if (!get_pid(process_name, &g_attached.pid)) return false;

        for (int i = 0; i < module_count && i < 8; i++) {
            unsigned long long b = 0, s = 0;
            if (get_module_base(g_attached.pid, module_list[i], &b, &s)) {
                wcsncpy_s(g_attached.modules[g_attached.n].name,
                          _countof(g_attached.modules[g_attached.n].name),
                          module_list[i], _TRUNCATE);
                g_attached.modules[g_attached.n].base = b;
                g_attached.modules[g_attached.n].size = s;
                g_attached.n++;
            }
        }
        return true;
    }

    unsigned long long pid()  { return g_attached.pid; }

    unsigned long long module_base(const wchar_t* name) {
        for (int i = 0; i < g_attached.n; i++)
            if (_wcsicmp(g_attached.modules[i].name, name) == 0)
                return g_attached.modules[i].base;
        return 0;
    }

    unsigned long long module_size(const wchar_t* name) {
        for (int i = 0; i < g_attached.n; i++)
            if (_wcsicmp(g_attached.modules[i].name, name) == 0)
                return g_attached.modules[i].size;
        return 0;
    }

    // Convenience: scan in cached module by name.
    unsigned long long find_pattern(const wchar_t* module_name, const char* sig) {
        unsigned long long b = module_base(module_name);
        unsigned long long s = module_size(module_name);
        if (!b || !s) return 0;
        return find_pattern(g_attached.pid, b, s, sig);
    }

    template <typename T>
    T read_t(unsigned long long pid, void* address) {
        T v{};
        read(pid, address, &v, sizeof(T));
        return v;
    }

    template <typename T>
    bool write_t(unsigned long long pid, void* address, T value) {
        return write(pid, address, &value, sizeof(T));
    }
}

// --- self-test: target this very process to confirm R/W round-trips ---
static int self_test(unsigned long long my_pid) {
    printf("\n[ self-test on own process %llu ]\n", my_pid);

    // 1) READ test: read first 16 bytes of our own image base via the driver,
    //    compare against direct memory access.
    HMODULE me = GetModuleHandleA(nullptr);
    unsigned char direct[16] = {};
    unsigned char via_drv[16] = {};
    memcpy(direct, me, sizeof(direct));

    if (!srw::read(my_pid, me, via_drv, sizeof(via_drv))) {
        printf("[-] Read failed\n");
        return 1;
    }
    bool read_ok = memcmp(direct, via_drv, sizeof(direct)) == 0;
    printf("[%c] Read 16B @ %p (MZ header):", read_ok ? '+' : '-', me);
    for (auto b : via_drv) printf(" %02X", b);
    printf("  %s\n", read_ok ? "match" : "MISMATCH");

    // 2) WRITE test: flip bytes in a stack buffer, read back and verify.
    volatile unsigned long long marker = 0xCAFEBABEDEADBEEFull;
    unsigned long long new_value       = 0x1122334455667788ull;

    if (!srw::write(my_pid, (void*)&marker, &new_value, sizeof(new_value))) {
        printf("[-] Write failed\n");
        return 1;
    }
    bool write_ok = (marker == new_value);
    printf("[%c] Write 8B @ stack: %016llX -> %016llX %s\n",
           write_ok ? '+' : '-',
           0xCAFEBABEDEADBEEFull,
           (unsigned long long)marker,
           write_ok ? "" : "MISMATCH");

    // 3) Module base lookup: find ntdll.dll in our own process and verify
    //    against GetModuleHandleW.
    unsigned long long mod_base = 0, mod_size = 0;
    HMODULE expected = GetModuleHandleW(L"ntdll.dll");
    bool mod_ok = srw::get_module_base(my_pid, L"ntdll.dll", &mod_base, &mod_size)
               && (HMODULE)mod_base == expected;
    printf("[%c] Module ntdll.dll  base=%016llX size=%llX  (expect %p) %s\n",
           mod_ok ? '+' : '-', mod_base, mod_size, expected,
           mod_ok ? "" : "MISMATCH");

    // 4) Pattern scan: embed a unique 8-byte needle and scan for it.
    //    Force-touch the needle bytes first so its .data page is paged in
    //    (CR3+physical translation fails on not-present pages).
    static volatile unsigned char needle[] = {
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE
    };
    volatile unsigned char ensure = 0;
    for (size_t i = 0; i < sizeof(needle); i++) ensure ^= needle[i];

    unsigned long long match = srw::find_pattern(
        my_pid, (unsigned long long)me, 0x100000,   // scan first 1 MB of image
        "DE AD BE EF CA FE BA BE");
    bool pat_ok = (match == (unsigned long long)needle);
    printf("[%c] Pattern scan in own image: match=%016llX  needle@=%p %s\n",
           pat_ok ? '+' : '-', match, needle,
           pat_ok ? "" : (match ? "DIFFERENT ADDR" : "NOT FOUND"));

    // 5) Cross-page test: alloc 8KB on heap, read it as one chunk that crosses
    //    page boundary, verify bytes match.
    SIZE_T big = 0x2000;
    auto* src = (unsigned char*)VirtualAlloc(nullptr, big, MEM_COMMIT, PAGE_READWRITE);
    auto* dst = (unsigned char*)VirtualAlloc(nullptr, big, MEM_COMMIT, PAGE_READWRITE);
    bool xpage_ok = false;
    if (src && dst) {
        for (SIZE_T i = 0; i < big; i++) src[i] = (unsigned char)(i ^ 0xA5);
        xpage_ok = srw::read(my_pid, src, dst, big) && memcmp(src, dst, big) == 0;
        printf("[%c] Read 8KB across page boundary  %s\n",
               xpage_ok ? '+' : '-', xpage_ok ? "" : "MISMATCH");
        VirtualFree(src, 0, MEM_RELEASE);
        VirtualFree(dst, 0, MEM_RELEASE);
    }

    return (read_ok && write_ok && mod_ok && pat_ok && xpage_ok) ? 0 : 1;
}

int main(int argc, char** argv) {
    if (!srw::open()) {
        printf("[-] Open driver failed (%lu)  -- map driver first (kdmapper, etc.)\n",
               GetLastError());
        return 1;
    }
    printf("[+] Driver opened\n");

    if (!srw::ping()) {
        printf("[-] Ping failed\n");
        srw::close();
        return 1;
    }
    printf("[+] Ping OK\n");

    if (argc < 2) {
        int rc = self_test(GetCurrentProcessId());
        srw::close();
        return rc;
    }

    const char* target = argv[1];
    unsigned long long pid = 0;
    if (!srw::get_pid(target, &pid)) {
        printf("[-] Process not found: %s\n", target);
        srw::close();
        return 1;
    }
    printf("[+] %s  PID = %llu\n", target, pid);

    if (argc >= 3) {
        void* addr = (void*)strtoull(argv[2], nullptr, 16);
        unsigned char buf[16] = {};
        if (srw::read(pid, addr, buf, sizeof(buf))) {
            printf("[+] Read 16B @ %p:", addr);
            for (auto b : buf) printf(" %02X", b);
            printf("\n");
        } else {
            printf("[-] Read failed @ %p\n", addr);
        }
    }

    srw::close();
    return 0;
}
