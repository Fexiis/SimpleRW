# SimpleRW

A minimal Windows kernel-mode driver providing cross-process memory read/write primitives via IOCTL interface.

## Overview

SimpleRW exposes privileged memory operations to user-mode through a buffered IOCTL dispatch model. The kernel driver translates virtual addresses to physical using a manual CR3-based 4-level page table walk (PML4 → PDPT → PD → PT), supporting 4KB, 2MB, and 1GB page sizes.

## Features

| Feature | Description |
|---|---|
| **Memory R/W** | Read/write arbitrary process memory via physical address translation |
| **PID Lookup** | Resolve process name → PID using `ZwQuerySystemInformation` |
| **Module Discovery** | Walk PEB `InMemoryOrderModuleList` to find loaded DLL base + size |
| **Pattern Scan** | Signature scanning with wildcard mask across target process memory |
| **Fault-Tolerant Read** | `read_tolerant()` zero-fills unmapped/paged-out regions instead of failing |

## Architecture

```
┌──────────────────┐         IOCTL          ┌──────────────────┐
│   um/client.cpp  │  ───────────────────>  │  km/driver.cpp   │
│   (user-mode)    │  IOCTL_SRW_DISPATCH    │  (kernel-mode)   │
│                  │  <───────────────────  │                  │
│  • attach(proc)  │     srw_command_t      │  • translate_va  │
│  • read / write  │                        │  • MmCopyMemory  │
│  • find_pattern  │                        │  • MmMapIoSpace   │
│  • self_test()   │                        │  • PEB walk       │
└──────────────────┘                        └──────────────────┘
```

## Project Structure

```
SimpleRW/
├── km/
│   ├── driver.cpp          # Kernel driver — IOCTL handler, VA translation, R/W
│   └── driver.vcxproj      # VS project (WDK /kernel build)
├── um/
│   ├── client.cpp          # User-mode client with self-test suite
│   └── client.vcxproj      # VS project
├── shared.hpp              # IOCTL codes, command structs, shared between km/um
└── SimpleRW.sln            # Visual Studio solution
```

## IOCTL Commands

All commands are dispatched through a single IOCTL code (`0x222004`) with a `srw_command_t` envelope:

| Command | Description | Data Struct |
|---|---|---|
| `srw_ping` | Connectivity check | — |
| `srw_get_pid_by_name` | Process name → PID | `srw_get_pid_t` |
| `srw_read_memory` | Read process memory | `srw_rw_t` |
| `srw_write_memory` | Write process memory | `srw_rw_t` |
| `srw_get_module_base` | Module base + size via PEB | `srw_module_t` |
| `srw_pattern_scan` | Signature scan with mask | `srw_pattern_t` |

## Address Translation

The driver performs manual page table walking using the target process's CR3 (Directory Table Base):

```
CR3 → PML4E → PDPTE → PDE → PTE → Physical Address
                 │         │
                 │         └── 2MB large page (if PS bit set)
                 └──────────── 1GB huge page (if PS bit set)
```

Physical memory access uses `MmCopyMemory` for reads and `MmMapIoSpaceEx` for writes.

## Self-Test Suite

The user-mode client includes a built-in validation suite (`self_test()`) that verifies:

1. MZ header read from own process image
2. Stack memory write + readback
3. `ntdll.dll` module base resolution
4. Embedded pattern scan match
5. Cross-page boundary read correctness

Run without arguments to execute all tests.

## Build

**Requirements:** Visual Studio 2019/2022 + Windows Driver Kit (WDK)

1. Open `SimpleRW.sln`
2. Build `km/driver` in **Release | x64** (produces `driver.sys`)
3. Build `um/client` in **Release | x64** (produces `client.exe`)

## Usage

```
# Run self-tests
client.exe

# Resolve PID
client.exe notepad.exe

# Read 16 bytes from target process
client.exe notepad.exe 0x7FF6A0001000
```

## Disclaimer

This project is developed strictly for **security research and educational purposes**. It is designed to run in isolated virtual machine environments for studying Windows kernel internals, memory management, and driver development. The author does not condone misuse.

## License

Personal project — no license specified.
