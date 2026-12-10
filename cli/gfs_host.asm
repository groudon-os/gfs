// user/gfs/cli/gfs_host.asm — Standalone Linux x86_64 Host CLI Executable (`build/gfs-tool`)
// Wraps user/gfs/core/{format,crypto,tree,allocator,volume}.asm directly with zero duplicated filesystem logic!
// Build: .kyogre-pinned/kyogre build --target sysv_x64 -I . -o build/gfs-tool user/gfs/cli/gfs_host.asm

org 0x400000

import "std/abi/elf64.asm" as elf
import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/core/format.asm" as format
import "user/gfs/core/tree.asm" as tree
import "user/gfs/core/allocator.asm" as allocator
import "user/gfs/core/volume.asm" as volume
import "user/gfs/cli/host_io.asm" as io
import "user/gfs/cli/cli_core.asm" as cli

ehdr:
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=mem_end - text_end)

_start:
    // Linux x86_64 initial stack: [rsp] = argc, [rsp+8] = argv[0]
    mov rdi, qword [rsp]
    lea rsi, [rsp + 8]
    and rsp, -16
    call cli.run_cli
    mov rdi, rax
    call io.exit_process

// ============================================================================
// Emitted Freestanding GFS v1 Core & CLI Code / Read-Only Data
// ============================================================================

emit blake3.text
emit aead.text
emit lz4.text
emit mem.text
emit crypto.text
emit storage_io.text
emit format.text
emit tree.text
emit allocator.text
emit volume.text
emit io.text
emit cli.text

align 8
emit cli.rodata

align 4096
text_end:

// ============================================================================
// Minimal RW Segment (heap allocations use mmap/munmap on demand)
// ============================================================================

mem_end = text_end + 4096
