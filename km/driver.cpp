#include <ntddk.h>

#include "../shared.hpp"

extern "C" {
    NTKERNELAPI NTSTATUS PsLookupProcessByProcessId(
        HANDLE ProcessId, PEPROCESS* Process);

    NTKERNELAPI PVOID PsGetProcessPeb(PEPROCESS Process);

    NTSTATUS ZwQuerySystemInformation(
        ULONG SystemInformationClass, PVOID SystemInformation,
        ULONG SystemInformationLength, PULONG ReturnLength);
}

typedef struct _SYSTEM_PROCESS_INFORMATION {
    ULONG          NextEntryOffset;
    ULONG          NumberOfThreads;
    LARGE_INTEGER  Reserved[3];
    LARGE_INTEGER  CreateTime;
    LARGE_INTEGER  UserTime;
    LARGE_INTEGER  KernelTime;
    UNICODE_STRING ImageName;
    KPRIORITY      BasePriority;
    HANDLE         UniqueProcessId;
} SYSTEM_PROCESS_INFORMATION, *PSYSTEM_PROCESS_INFORMATION;

#define POOL_TAG   'wRrS'
#define DTB_OFFSET 0x28        // EPROCESS::DirectoryTableBase, Win10/11 x64
#define MAX_RW_SIZE 0x1000000  // 16 MB cap

constexpr ULONG64 PHYS_MASK   = 0x000FFFFFFFFFF000ull;   // PA bits 12..51
constexpr ULONG64 LP_2M_MASK  = 0x000FFFFFFFE00000ull;
constexpr ULONG64 LP_1G_MASK  = 0x000FFFFFC0000000ull;

static PDEVICE_OBJECT g_device  = nullptr;
static UNICODE_STRING g_symlink = {};

// ---------- helpers ----------

static void unicode_to_ansi(const UNICODE_STRING* u, char* out, ULONG cap) {
    ULONG n = u->Length / sizeof(WCHAR);
    if (n >= cap) n = cap - 1;
    for (ULONG i = 0; i < n; i++)
        out[i] = (char)u->Buffer[i];
    out[n] = '\0';
}

static NTSTATUS find_pid_by_name(const char* target, ULONG64* out_pid) {
    ULONG sz = 0;
    ZwQuerySystemInformation(5, nullptr, 0, &sz);
    if (!sz) return STATUS_UNSUCCESSFUL;
    sz += 0x4000;

    PVOID buf = ExAllocatePoolWithTag(NonPagedPool, sz, POOL_TAG);
    if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

    NTSTATUS s = ZwQuerySystemInformation(5, buf, sz, nullptr);
    if (!NT_SUCCESS(s)) {
        ExFreePoolWithTag(buf, POOL_TAG);
        return s;
    }

    auto entry = (PSYSTEM_PROCESS_INFORMATION)buf;
    NTSTATUS result = STATUS_NOT_FOUND;
    while (true) {
        if (entry->ImageName.Buffer && entry->ImageName.Length) {
            char name[260] = {};
            unicode_to_ansi(&entry->ImageName, name, sizeof(name));
            if (_stricmp(name, target) == 0) {
                *out_pid = (ULONG64)entry->UniqueProcessId;
                result = STATUS_SUCCESS;
                break;
            }
        }
        if (!entry->NextEntryOffset) break;
        entry = (PSYSTEM_PROCESS_INFORMATION)((UCHAR*)entry + entry->NextEntryOffset);
    }

    ExFreePoolWithTag(buf, POOL_TAG);
    return result;
}

static ULONG64 get_dtb(HANDLE pid) {
    PEPROCESS proc = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(pid, &proc)) || !proc)
        return 0;

    ULONG64 dtb = *(ULONG64*)((UCHAR*)proc + DTB_OFFSET);
    ObDereferenceObject(proc);
    return dtb & ~0xFull;
}

// ---------- physical memory primitives ----------

static NTSTATUS read_phys(ULONG64 pa, PVOID dst, SIZE_T sz) {
    if (!pa) return STATUS_INVALID_PARAMETER;
    MM_COPY_ADDRESS src = {};
    src.PhysicalAddress.QuadPart = (LONGLONG)pa;
    SIZE_T copied = 0;
    NTSTATUS s = MmCopyMemory(dst, src, sz, MM_COPY_MEMORY_PHYSICAL, &copied);
    if (NT_SUCCESS(s) && copied != sz) return STATUS_PARTIAL_COPY;
    return s;
}

static NTSTATUS write_phys(ULONG64 pa, const void* src, SIZE_T sz) {
    if (!pa) return STATUS_INVALID_PARAMETER;
    PHYSICAL_ADDRESS p = {};
    p.QuadPart = (LONGLONG)pa;

    PVOID mapped = MmMapIoSpaceEx(p, sz, PAGE_READWRITE);
    if (!mapped) return STATUS_INSUFFICIENT_RESOURCES;

    NTSTATUS s = STATUS_SUCCESS;
    __try {
        RtlCopyMemory(mapped, src, sz);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        s = STATUS_ACCESS_VIOLATION;
    }
    MmUnmapIoSpace(mapped, sz);
    return s;
}

// ---------- VA -> PA via 4-level walk (handles 1GB / 2MB / 4KB) ----------

static ULONG64 translate_va(ULONG64 cr3, ULONG64 va) {
    cr3 &= ~0xFull;

    ULONG64 pml4_i = (va >> 39) & 0x1FF;
    ULONG64 pdpt_i = (va >> 30) & 0x1FF;
    ULONG64 pd_i   = (va >> 21) & 0x1FF;
    ULONG64 pt_i   = (va >> 12) & 0x1FF;

    ULONG64 pml4e = 0;
    if (!NT_SUCCESS(read_phys(cr3 + pml4_i * 8, &pml4e, 8)) || !(pml4e & 1))
        return 0;

    ULONG64 pdpte = 0;
    if (!NT_SUCCESS(read_phys((pml4e & PHYS_MASK) + pdpt_i * 8, &pdpte, 8)) || !(pdpte & 1))
        return 0;
    if (pdpte & 0x80)                                    // 1 GB page
        return (pdpte & LP_1G_MASK) + (va & 0x3FFFFFFFull);

    ULONG64 pde = 0;
    if (!NT_SUCCESS(read_phys((pdpte & PHYS_MASK) + pd_i * 8, &pde, 8)) || !(pde & 1))
        return 0;
    if (pde & 0x80)                                      // 2 MB page
        return (pde & LP_2M_MASK) + (va & 0x1FFFFFull);

    ULONG64 pte = 0;
    if (!NT_SUCCESS(read_phys((pde & PHYS_MASK) + pt_i * 8, &pte, 8)) || !(pte & 1))
        return 0;

    return (pte & PHYS_MASK) + (va & 0xFFFull);
}

// ---------- cross-page R/W loop (fixes External's truncation bug) ----------

static NTSTATUS rw_process(ULONG64 cr3, ULONG64 va, PVOID buffer, SIZE_T size, bool is_write) {
    if (!cr3 || !va || !buffer || !size || size > MAX_RW_SIZE)
        return STATUS_INVALID_PARAMETER;

    UCHAR* p = (UCHAR*)buffer;
    while (size > 0) {
        ULONG64 pa = translate_va(cr3, va);
        if (!pa) return STATUS_INVALID_ADDRESS;

        SIZE_T page_left = PAGE_SIZE - (pa & 0xFFF);
        SIZE_T chunk     = (size < page_left) ? size : page_left;

        NTSTATUS s = is_write ? write_phys(pa, p, chunk)
                              : read_phys(pa, p, chunk);
        if (!NT_SUCCESS(s)) return s;

        size -= chunk;
        va   += chunk;
        p    += chunk;
    }
    return STATUS_SUCCESS;
}

// ---------- module enumeration via PEB.Ldr walk (target VA -> CR3 -> PA) ----------
//
// PEB layout (x64):           PEB_LDR_DATA layout:        LDR_DATA_TABLE_ENTRY:
//   +0x18  Ldr (PPEB_LDR)       +0x10 InLoadOrderHead       +0x00  InLoadOrderLinks (Flink/Blink)
//                                                           +0x30  DllBase
//                                                           +0x40  SizeOfImage
//                                                           +0x58  BaseDllName (UNICODE_STRING)
//                                                                    Length      USHORT  +0x00
//                                                                    Buffer      PWCH    +0x08

template <typename T>
static bool read_va(ULONG64 cr3, ULONG64 va, T* out) {
    return va && NT_SUCCESS(rw_process(cr3, va, out, sizeof(T), false));
}

static int wstr_icmp(const WCHAR* a, const WCHAR* b) {
    while (*a && *b) {
        WCHAR ca = (*a >= L'A' && *a <= L'Z') ? (*a + 32) : *a;
        WCHAR cb = (*b >= L'A' && *b <= L'Z') ? (*b + 32) : *b;
        if (ca != cb) return (int)ca - (int)cb;
        a++; b++;
    }
    return (int)*a - (int)*b;
}

static NTSTATUS find_module(HANDLE pid, const WCHAR* target,
                            ULONG64* out_base, ULONG64* out_size) {
    PEPROCESS proc = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(pid, &proc)) || !proc)
        return STATUS_NOT_FOUND;

    PVOID  peb_va = PsGetProcessPeb(proc);
    ULONG64 cr3   = *(ULONG64*)((UCHAR*)proc + DTB_OFFSET) & ~0xFull;
    ObDereferenceObject(proc);

    if (!peb_va || !cr3) return STATUS_UNSUCCESSFUL;

    ULONG64 ldr = 0;
    if (!read_va(cr3, (ULONG64)peb_va + 0x18, &ldr) || !ldr)
        return STATUS_NOT_FOUND;

    ULONG64 head = ldr + 0x10;
    ULONG64 cur  = 0;
    if (!read_va(cr3, head, &cur) || !cur)
        return STATUS_NOT_FOUND;

    for (int i = 0; i < 1024 && cur && cur != head; i++) {
        ULONG64 base = 0;
        ULONG   size = 0;
        USHORT  nlen = 0;
        ULONG64 nbuf = 0;

        read_va(cr3, cur + 0x30,        &base);
        read_va(cr3, cur + 0x40,        &size);
        read_va(cr3, cur + 0x58,        &nlen);
        read_va(cr3, cur + 0x58 + 0x08, &nbuf);

        if (base && nbuf && nlen && nlen < 520) {
            WCHAR name[260] = {};
            ULONG to_read = nlen;
            if (to_read > sizeof(name) - sizeof(WCHAR))
                to_read = sizeof(name) - sizeof(WCHAR);

            if (NT_SUCCESS(rw_process(cr3, nbuf, name, to_read, false))) {
                if (wstr_icmp(name, target) == 0) {
                    *out_base = base;
                    *out_size = size;
                    return STATUS_SUCCESS;
                }
            }
        }

        ULONG64 next = 0;
        if (!read_va(cr3, cur, &next)) break;
        cur = next;
    }

    return STATUS_NOT_FOUND;
}

// Tolerant read: zero-fill unmapped pages instead of failing the whole range.
// Used by pattern scan since image VA range commonly has gaps / paged-out pages.
static void read_tolerant(ULONG64 cr3, ULONG64 va, PVOID buffer, SIZE_T size) {
    UCHAR* p = (UCHAR*)buffer;
    while (size > 0) {
        ULONG64 pa = translate_va(cr3, va);
        SIZE_T page_remaining = PAGE_SIZE - (va & 0xFFF);
        SIZE_T chunk = (size < page_remaining) ? size : page_remaining;

        if (pa && NT_SUCCESS(read_phys(pa, p, chunk))) {
            // ok
        } else {
            RtlZeroMemory(p, chunk);
        }

        size -= chunk;
        va   += chunk;
        p    += chunk;
    }
}

// ---------- pattern scan (chunked read via CR3, scan in kernel buffer) ----------

static NTSTATUS pattern_scan(HANDLE pid, ULONG64 base, ULONG64 size,
                             const UCHAR* pat, const char* mask, ULONG plen,
                             ULONG64* out_match)
{
    *out_match = 0;
    if (!base || !size || !plen || plen > 256 || size < plen)
        return STATUS_INVALID_PARAMETER;

    PEPROCESS proc = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(pid, &proc)) || !proc)
        return STATUS_NOT_FOUND;
    ULONG64 cr3 = *(ULONG64*)((UCHAR*)proc + DTB_OFFSET) & ~0xFull;
    ObDereferenceObject(proc);
    if (!cr3) return STATUS_UNSUCCESSFUL;

    const ULONG CHUNK = 0x10000;        // 64 KB window
    UCHAR* buf = (UCHAR*)ExAllocatePoolWithTag(NonPagedPool, CHUNK, POOL_TAG);
    if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

    ULONG64 off = 0;
    while (off < size) {
        ULONG to_read = CHUNK;
        if ((ULONG64)to_read > size - off) to_read = (ULONG)(size - off);
        if (to_read < plen) break;

        // tolerant read: bad pages become 0x00, scan continues
        read_tolerant(cr3, base + off, buf, to_read);

        for (ULONG i = 0; i + plen <= to_read; i++) {
            bool ok = true;
            for (ULONG j = 0; j < plen; j++) {
                if (mask[j] != '?' && buf[i + j] != pat[j]) { ok = false; break; }
            }
            if (ok) {
                *out_match = base + off + i;
                ExFreePoolWithTag(buf, POOL_TAG);
                return STATUS_SUCCESS;
            }
        }

        // overlap so a pattern crossing chunk boundary still matches
        off += to_read - (plen - 1);
    }

    ExFreePoolWithTag(buf, POOL_TAG);
    return STATUS_NOT_FOUND;
}

// ---------- IOCTL command dispatch ----------

static NTSTATUS handle_command(srw_command_t* cmd) {
    cmd->status = false;

    switch (cmd->call) {
    case srw_ping: {
        cmd->status = true;
        return STATUS_SUCCESS;
    }

    case srw_get_pid_by_name: {
        if (!cmd->sub) return STATUS_INVALID_PARAMETER;

        srw_get_pid_t local{};
        __try {
            ProbeForWrite(cmd->sub, sizeof(local), __alignof(srw_get_pid_t));
            RtlCopyMemory(&local, cmd->sub, sizeof(local));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        local.name[sizeof(local.name) - 1] = '\0';
        ULONG64 pid = 0;
        NTSTATUS s = find_pid_by_name(local.name, &pid);
        if (!NT_SUCCESS(s)) return s;

        local.pid = pid;
        __try {
            RtlCopyMemory(cmd->sub, &local, sizeof(local));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        cmd->status = true;
        return STATUS_SUCCESS;
    }

    case srw_pattern_scan: {
        if (!cmd->sub) return STATUS_INVALID_PARAMETER;

        srw_pattern_t local{};
        __try {
            ProbeForWrite(cmd->sub, sizeof(local), __alignof(srw_pattern_t));
            RtlCopyMemory(&local, cmd->sub, sizeof(local));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        // mask must be null-terminated within bounds
        local.mask[sizeof(local.mask) - 1] = '\0';
        ULONG plen = 0;
        while (plen < sizeof(local.pattern) && local.mask[plen]) plen++;
        if (!plen) return STATUS_INVALID_PARAMETER;

        ULONG64 match = 0;
        NTSTATUS s;
        __try {
            s = pattern_scan((HANDLE)local.pid, local.base, local.size,
                             local.pattern, local.mask, plen, &match);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (!NT_SUCCESS(s)) return s;

        local.match = match;
        __try {
            RtlCopyMemory(cmd->sub, &local, sizeof(local));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        cmd->status = true;
        return STATUS_SUCCESS;
    }

    case srw_get_module_base: {
        if (!cmd->sub) return STATUS_INVALID_PARAMETER;

        srw_module_t local{};
        __try {
            ProbeForWrite(cmd->sub, sizeof(local), __alignof(srw_module_t));
            RtlCopyMemory(&local, cmd->sub, sizeof(local));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        local.name[(sizeof(local.name) / sizeof(WCHAR)) - 1] = L'\0';

        ULONG64 base = 0, size = 0;
        NTSTATUS s;
        __try {
            s = find_module((HANDLE)local.pid, local.name, &base, &size);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (!NT_SUCCESS(s)) return s;

        local.base = base;
        local.size = size;
        __try {
            RtlCopyMemory(cmd->sub, &local, sizeof(local));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        cmd->status = true;
        return STATUS_SUCCESS;
    }

    case srw_read_memory:
    case srw_write_memory: {
        if (!cmd->sub) return STATUS_INVALID_PARAMETER;

        srw_rw_t rw{};
        __try {
            ProbeForRead(cmd->sub, sizeof(rw), __alignof(srw_rw_t));
            RtlCopyMemory(&rw, cmd->sub, sizeof(rw));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        if (!rw.buffer || !rw.address || !rw.size || rw.size > MAX_RW_SIZE)
            return STATUS_INVALID_PARAMETER;

        // probe caller's buffer: write-direction for read, read-direction for write
        __try {
            if (cmd->call == srw_read_memory)
                ProbeForWrite(rw.buffer, (SIZE_T)rw.size, 1);
            else
                ProbeForRead (rw.buffer, (SIZE_T)rw.size, 1);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }

        ULONG64 cr3 = get_dtb((HANDLE)rw.pid);
        if (!cr3) return STATUS_NOT_FOUND;

        NTSTATUS s;
        __try {
            s = rw_process(cr3, (ULONG64)rw.address, rw.buffer, (SIZE_T)rw.size,
                           cmd->call == srw_write_memory);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return STATUS_ACCESS_VIOLATION;
        }
        if (!NT_SUCCESS(s)) return s;

        cmd->status = true;
        return STATUS_SUCCESS;
    }

    default:
        return STATUS_INVALID_PARAMETER;
    }
}

// ---------- IRP plumbing ----------

static NTSTATUS dispatch_ioctl(PDEVICE_OBJECT, PIRP irp) {
    auto stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS s = STATUS_INVALID_DEVICE_REQUEST;
    ULONG written = 0;

    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_SRW_DISPATCH &&
        stack->Parameters.DeviceIoControl.InputBufferLength  >= sizeof(srw_command_t) &&
        stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(srw_command_t))
    {
        auto cmd = (srw_command_t*)irp->AssociatedIrp.SystemBuffer;
        handle_command(cmd);
        written = sizeof(srw_command_t);
        s = STATUS_SUCCESS;
    }

    irp->IoStatus.Status      = s;
    irp->IoStatus.Information = written;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return s;
}

static NTSTATUS dispatch_create_close(PDEVICE_OBJECT, PIRP irp) {
    irp->IoStatus.Status      = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static void driver_unload(PDRIVER_OBJECT drv) {
    UNREFERENCED_PARAMETER(drv);
    IoDeleteSymbolicLink(&g_symlink);
    if (g_device) IoDeleteDevice(g_device);
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING) {
    UNICODE_STRING dev_name;
    RtlInitUnicodeString(&dev_name,  SRW_DEVICE_NAME);
    RtlInitUnicodeString(&g_symlink, SRW_SYMLINK_NAME);

    NTSTATUS s = IoCreateDevice(drv, 0, &dev_name,
        FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &g_device);
    if (!NT_SUCCESS(s)) return s;

    s = IoCreateSymbolicLink(&g_symlink, &dev_name);
    if (!NT_SUCCESS(s)) {
        IoDeleteDevice(g_device);
        return s;
    }

    drv->MajorFunction[IRP_MJ_CREATE]         = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_CLOSE]          = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch_ioctl;
    drv->DriverUnload                         = driver_unload;

    g_device->Flags |=  DO_BUFFERED_IO;
    g_device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
