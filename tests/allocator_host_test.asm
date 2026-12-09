// user/gfs/tests/allocator_host_test.asm — Native Linux x86_64 Host Test for GFS v1 Allocator
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o build/gfs_allocator_host_test.o user/gfs/tests/allocator_host_test.asm
//        ld -o build/gfs_allocator_host_test build/gfs_allocator_host_test.o
// Run:   ./build/gfs_allocator_host_test

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/core/format.asm" as format
import "user/gfs/core/tree.asm" as tree
import "user/gfs/core/allocator.asm" as allocator

bits 64
export _start

// ============================================================================
// Constants & In-Memory Device State Layout
// ============================================================================

DISK_BLOCK_BYTES      = 4096
DISK_TOTAL_BLOCKS     = 16384               // 64 MiB anonymous mmap
DISK_TOTAL_BYTES      = DISK_TOTAL_BLOCKS * DISK_BLOCK_BYTES
PAGE_BYTES_16K        = 16384
PAGE_BLOCKS_16K       = 4
RESERVED_PREFIX_16K   = 4
INIT_FREE_START_16K   = 12                  // R (4) + FreeByAddress root (4) + FreeBySize root (4)
INIT_FREE_COUNT_16K   = 16371               // (16384 - 1) - 12

ALLOC_COUNT_S1        = 500
ALLOC_COUNT_4K        = 300

SYS_WRITE             = 1
SYS_MMAP              = 9
SYS_MUNMAP            = 11
SYS_EXIT              = 60

PROT_READ_WRITE       = 3
MAP_PRIVATE_ANON      = 0x22

struct RamDiskState, layout=c
    base_ptr:         u64 // +0x00 pointer to backing byte buffer
    total_blocks:     u64 // +0x08 total blocks in backing buffer
    block_bytes:      u64 // +0x10 block size in bytes
    live_alloc_count: u64 // +0x18 active mmap allocations (must be 0 on destroy)
    live_alloc_bytes: u64 // +0x20 active mmap bytes (must be 0 on destroy)
    discard_calls:    u64 // +0x28 total discard_blocks calls observed
    discard_blocks:   u64 // +0x30 total blocks passed to discard_blocks
    write_calls:      u64 // +0x38 total write_blocks calls observed
end

struct ExtentSlot, layout=c
    block_address: u64
    block_count:   u64
end

region rodata, alloc, align=8
    msg_s1: byte "[GFS ALLOCATOR TEST] 1/6 PASS: 500 varying-size allocs (1..64), odd/even free, multi-page 4K+16K trees & single coalesced extent\n"
    MSG_S1_LEN = 129
    msg_s2: byte "[GFS ALLOCATOR TEST] 2/6 PASS: Invariant P1 generation-gated non-reuse (held at G/G+1, reclaimed & coalesced at G+2)\n"
    MSG_S2_LEN = 117
    msg_s3: byte "[GFS ALLOCATOR TEST] 3/6 PASS: Live-view pinning (refcounted + overlapping sub-range protection, force_all respected, unpin reclaims)\n"
    MSG_S3_LEN = 134
    msg_s4: byte "[GFS ALLOCATOR TEST] 4/6 PASS: Reflink x Snapshot soundness (Finding B2: S1 delete decrements 2->1, V/B delete frees at G+2)\n"
    MSG_S4_LEN = 125
    msg_s5: byte "[GFS ALLOCATOR TEST] 5/6 PASS: Middle-snapshot deadlist retention (gen 5 & 10 preserved, gen 15 + dup slice retired) & tree hooks\n"
    MSG_S5_LEN = 130
    msg_s6: byte "[GFS ALLOCATOR TEST] 6/6 PASS: best-fit selection, load_allocator round-trip, tamper/dirty rejection & verified zero memory leaks\n"
    MSG_S6_LEN = 130
    msg_all: byte "[GFS ALLOCATOR HOST TEST] ALL 6 SUITES PASSED\n"
    MSG_ALL_LEN = 46
    msg_fail: byte "[GFS ALLOCATOR HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 40
end

region bss, alloc, write, nobits, align=16
    disk_state:       reserve u8[RamDiskState.SIZE]
    backend:          reserve u8[storage_io.StorageBackend.SIZE]
    alloc_state:      reserve u8[allocator.AllocatorState.SIZE]
    loaded_state:     reserve u8[allocator.AllocatorState.SIZE]
    hooks_buf:        reserve u8[storage_io.BlockAllocationHooks.SIZE]
    tree_ctx:         reserve u8[tree.TreeContext.SIZE]
    deadlist_root:    reserve u8[format.BlockPointer.SIZE]
    user_tree_root:   reserve u8[format.BlockPointer.SIZE]
    superblock_buf:   reserve u8[format.Superblock.SIZE]
    sref_record:      reserve u8[format.SharedReferenceRecord.SIZE]
    key_buf:          reserve u8[format.TreeKey.SIZE]
    extents_table:    reserve u8[ALLOC_COUNT_S1 * ExtentSlot.SIZE]
    out_addr_slot:    reserve u8[8]
    out_extents_slot: reserve u8[8]
    out_free_slot:    reserve u8[8]
    out_pages_slot:   reserve u8[8]
    out_records_slot: reserve u8[8]
    out_bytes_slot:   reserve u8[8]
    val_u64_slot:     reserve u8[8]
    fail_buf:         reserve u8[8]
end

region text, alloc, exec, align=16

    // ========================================================================
    // Diagnostic Helpers
    // ========================================================================

    write_stdout:
        mov rdx, rsi
        mov rsi, rdi
        mov edi, 1
        mov eax, SYS_WRITE
        syscall
        ret

    fail_step:
        lea rsi, [rip + fail_buf]
        mov word [rsi], di
        mov byte [rsi + 2], 10
        mov eax, SYS_WRITE
        mov edi, 2
        lea rsi, [rip + msg_fail]
        mov edx, MSG_FAIL_LEN
        syscall
        mov eax, SYS_WRITE
        mov edi, 2
        lea rsi, [rip + fail_buf]
        mov edx, 3
        syscall
        mov eax, SYS_EXIT
        mov edi, 1
        syscall

    // ========================================================================
    // StorageBackend Callbacks (Zero-Libc Linux x86_64)
    // ========================================================================

    ram_read_blocks:
        push rbx
        mov r8, [rdi + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .rb_err
        cmp rax, r8
        ja .rb_err
        mov r9, [rdi + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        add r10, [rdi + RamDiskState.base_ptr]
        mov r11, rdx
        imul r11, r9
        mov rdi, rcx
        mov rsi, r10
        mov rdx, r11
        call crypto.copy_bytes
        xor eax, eax
        pop rbx
        ret
    .rb_err:
        mov eax, format.STATUS_IO_ERROR
        pop rbx
        ret

    ram_write_blocks:
        push rbx
        mov r9, [rdi + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .wb_err
        cmp rax, r9
        ja .wb_err
        add qword [rdi + RamDiskState.write_calls], 1
        mov r9, [rdi + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        add r10, [rdi + RamDiskState.base_ptr]
        mov r11, rdx
        imul r11, r9
        mov rdi, r10
        mov rsi, rcx
        mov rdx, r11
        call crypto.copy_bytes
        xor eax, eax
        pop rbx
        ret
    .wb_err:
        mov eax, format.STATUS_IO_ERROR
        pop rbx
        ret

    ram_flush_media:
        xor eax, eax
        ret

    ram_discard_blocks:
        add qword [rdi + RamDiskState.discard_calls], 1
        add [rdi + RamDiskState.discard_blocks], rdx
        xor eax, eax
        ret

    host_allocate_memory:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rsi
        test r12, r12
        jz .ha_zero
        mov rax, r12
        add rax, 4095
        and rax, -4096
        mov rsi, rax
        xor edi, edi
        mov edx, PROT_READ_WRITE
        mov r10d, MAP_PRIVATE_ANON
        mov r8, -1
        xor r9d, r9d
        mov eax, SYS_MMAP
        syscall
        cmp rax, -4095
        jae .ha_zero
        add qword [rbx + RamDiskState.live_alloc_count], 1
        add qword [rbx + RamDiskState.live_alloc_bytes], r12
        pop r12
        pop rbx
        ret
    .ha_zero:
        xor eax, eax
        pop r12
        pop rbx
        ret

    host_free_memory:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rdx
        test rsi, rsi
        jz .hf_done
        sub qword [rbx + RamDiskState.live_alloc_count], 1
        sub qword [rbx + RamDiskState.live_alloc_bytes], r12
        mov rdi, rsi
        mov rax, r12
        add rax, 4095
        and rax, -4096
        mov rsi, rax
        mov eax, SYS_MUNMAP
        syscall
    .hf_done:
        pop r12
        pop rbx
        ret

    host_now_nanoseconds:
        mov rax, 1735689600000000000
        ret

    init_backend:
        lea rdi, [rip + backend]
        lea rsi, [rip + disk_state]
        mov [rdi + storage_io.StorageBackend.context], rsi
        lea rax, [rip + ram_read_blocks]
        mov [rdi + storage_io.StorageBackend.read_blocks_fn], rax
        lea rax, [rip + ram_write_blocks]
        mov [rdi + storage_io.StorageBackend.write_blocks_fn], rax
        lea rax, [rip + ram_flush_media]
        mov [rdi + storage_io.StorageBackend.flush_media_fn], rax
        lea rax, [rip + ram_discard_blocks]
        mov [rdi + storage_io.StorageBackend.discard_blocks_fn], rax
        lea rax, [rip + host_allocate_memory]
        mov [rdi + storage_io.StorageBackend.allocate_memory_fn], rax
        lea rax, [rip + host_free_memory]
        mov [rdi + storage_io.StorageBackend.free_memory_fn], rax
        lea rax, [rip + host_now_nanoseconds]
        mov [rdi + storage_io.StorageBackend.now_nanoseconds_fn], rax
        ret

    // assert_zero_heap_leaks(edi = fail_code)
    assert_zero_heap_leaks:
        lea rcx, [rip + disk_state]
        cmp qword [rcx + RamDiskState.live_alloc_count], 0
        jne .zhl_fail
        cmp qword [rcx + RamDiskState.live_alloc_bytes], 0
        jne .zhl_fail
        ret
    .zhl_fail:
        jmp fail_step

    // ========================================================================
    // Entry Point: Run All 6 Allocator Verification Suites
    // ========================================================================

    _start:
        // Map 64 MiB in-memory block device (16,384 x 4096 B)
        xor edi, edi
        mov rsi, DISK_TOTAL_BYTES
        mov edx, PROT_READ_WRITE
        mov r10d, MAP_PRIVATE_ANON
        mov r8, -1
        xor r9d, r9d
        mov eax, SYS_MMAP
        syscall
        cmp rax, -4095
        jb .disk_ok
        mov edi, 0x3030                     // "00"
        jmp fail_step
    .disk_ok:
        lea rbx, [rip + disk_state]
        mov [rbx + RamDiskState.base_ptr], rax
        mov qword [rbx + RamDiskState.total_blocks], DISK_TOTAL_BLOCKS
        mov qword [rbx + RamDiskState.block_bytes], DISK_BLOCK_BYTES
        mov qword [rbx + RamDiskState.live_alloc_count], 0
        mov qword [rbx + RamDiskState.live_alloc_bytes], 0
        mov qword [rbx + RamDiskState.discard_calls], 0
        mov qword [rbx + RamDiskState.discard_blocks], 0
        mov qword [rbx + RamDiskState.write_calls], 0
        call init_backend

        // ====================================================================
        // SUITE 1: 16,384-block volume, 500 varying-size extents (1..64),
        //          free odd -> audit, free even -> drain -> single coalesced extent
        //          + 4 KiB metadata page multi-page tree test
        // ====================================================================
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + backend]
        mov rdx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        mov r8d, PAGE_BYTES_16K
        mov r9d, 1
        call allocator.init_allocator
        cmp eax, format.STATUS_OK
        je .s1_init_ok
        mov edi, 0x3131                     // "11"
        jmp fail_step
    .s1_init_ok:
        // Verify initial single free extent [12 .. 16383) (16,371 blocks)
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s1_fail_init_audit
        cmp qword [rip + out_extents_slot], 1
        jne .s1_fail_init_audit
        cmp qword [rip + out_free_slot], INIT_FREE_COUNT_16K
        jne .s1_fail_init_audit

        // Allocate 500 varying-size extents (1..64 blocks: ((i * 17) & 63) + 1)
        xor r12d, r12d                      // i = 0..499
        xor r13d, r13d                      // total allocated blocks
        xor r14d, r14d                      // odd allocated blocks sum
        lea r15, [rip + extents_table]
    .s1_alloc_loop:
        cmp r12, ALLOC_COUNT_S1
        jae .s1_alloc_done
        mov rax, r12
        imul rax, 17
        and rax, 63
        add rax, 1                          // size in 1..64
        mov rbx, rax                        // rbx = block_count

        lea rdi, [rip + alloc_state]
        mov rsi, rbx
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        je .s1_alloc_ok
        mov edi, 0x3231                     // "12"
        jmp fail_step
    .s1_alloc_ok:
        mov rcx, [rip + out_addr_slot]
        // Bounds check: addr >= 12 and addr + count <= 16383
        cmp rcx, INIT_FREE_START_16K
        jb .s1_fail_bounds
        mov rax, rcx
        add rax, rbx
        cmp rax, DISK_TOTAL_BLOCKS - 1
        ja .s1_fail_bounds

        // Record in extents_table[i]
        mov rdx, r12
        shl rdx, 4
        mov [r15 + rdx + ExtentSlot.block_address], rcx
        mov [r15 + rdx + ExtentSlot.block_count], rbx
        add r13, rbx
        test r12, 1
        jz .s1_not_odd
        add r14, rbx
    .s1_not_odd:
        add r12, 1
        jmp .s1_alloc_loop
    .s1_fail_bounds:
        mov edi, 0x3331                     // "13"
        jmp fail_step
    .s1_fail_init_audit:
        mov edi, 0x3431                     // "14"
        jmp fail_step

    .s1_alloc_done:
        // Verify free_blocks decreased by exact sum of all 500 allocations
        mov rax, INIT_FREE_COUNT_16K
        sub rax, r13
        lea rdi, [rip + alloc_state]
        cmp [rdi + allocator.AllocatorState.free_blocks], rax
        je .s1_free_odd
        mov edi, 0x3531                     // "15"
        jmp fail_step

    .s1_free_odd:
        // Free every odd extent (i = 1, 3, ..., 499)
        mov r12d, 1
    .s1_odd_loop:
        cmp r12, ALLOC_COUNT_S1
        jae .s1_odd_drain
        mov rdx, r12
        shl rdx, 4
        lea rdi, [rip + alloc_state]
        mov rsi, [r15 + rdx + ExtentSlot.block_address]
        mov rdx, [r15 + rdx + ExtentSlot.block_count]
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        je .s1_odd_next
        mov edi, 0x3631                     // "16"
        jmp fail_step
    .s1_odd_next:
        add r12, 2
        jmp .s1_odd_loop

    .s1_odd_drain:
        lea rbx, [rip + disk_state]
        mov qword [rbx + RamDiskState.discard_blocks], 0
        lea rdi, [rip + alloc_state]
        mov esi, 1                          // force_all = true
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s1_fail_odd_drain
        // Verify discard_blocks saw exact odd-extent block total!
        cmp [rbx + RamDiskState.discard_blocks], r14
        jne .s1_fail_odd_drain

        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s1_fail_odd_drain

        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s1_fail_odd_drain
        // 250 odd holes (with #499 merged into tail) + [8..12) from reclaimed page-0 slot = 251 extents!
        cmp qword [rip + out_extents_slot], 251
        jne .s1_fail_odd_drain

        // Free every even extent (i = 0, 2, ..., 498)
        xor r12d, r12d
    .s1_even_loop:
        cmp r12, ALLOC_COUNT_S1
        jae .s1_even_drain
        mov rdx, r12
        shl rdx, 4
        lea rdi, [rip + alloc_state]
        mov rsi, [r15 + rdx + ExtentSlot.block_address]
        mov rdx, [r15 + rdx + ExtentSlot.block_count]
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        je .s1_even_next
        mov edi, 0x3731                     // "17"
        jmp fail_step
    .s1_even_next:
        add r12, 2
        jmp .s1_even_loop

    .s1_fail_odd_drain:
        mov edi, 0x3831                     // "18"
        jmp fail_step

    .s1_even_drain:
        lea rdi, [rip + alloc_state]
        mov esi, 1                          // force_all = true
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s1_fail_final

        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s1_fail_final

        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s1_fail_final
        // MUST coalesce into EXACTLY 1 single free extent [12 .. 16383) (16,371 blocks)!
        cmp qword [rip + out_extents_slot], 1
        jne .s1_fail_final
        cmp qword [rip + out_free_slot], INIT_FREE_COUNT_16K
        jne .s1_fail_final
        lea rdi, [rip + alloc_state]
        mov rax, [rdi + allocator.AllocatorState.free_extents]
        cmp qword [rax + allocator.FreeExtent.block_address], INIT_FREE_START_16K
        jne .s1_fail_final
        cmp qword [rax + allocator.FreeExtent.block_count], INIT_FREE_COUNT_16K
        jne .s1_fail_final
        cmp qword [rdi + allocator.AllocatorState.pending_free_count], 0
        jne .s1_fail_final

        lea rdi, [rip + alloc_state]
        call allocator.destroy_allocator
        mov edi, 0x4c31                     // "1L"
        call assert_zero_heap_leaks

        // Suite 1b: 4 KiB metadata pages with 300 odd/even allocations -> forces height-1 multi-page
        // FreeByAddressTree (150 > 84) AND FreeBySizeTree (150 > 100), then collapses back to 1 extent!
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + backend]
        mov rdx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        mov r8d, DISK_BLOCK_BYTES           // 4096 B metadata pages -> blocks_per_page = 1, R = 4
        mov r9d, 1
        call allocator.init_allocator
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k

        xor r12d, r12d
        lea r15, [rip + extents_table]
    .s1_4k_alloc:
        cmp r12, ALLOC_COUNT_4K
        jae .s1_4k_odd
        mov rax, r12
        imul rax, 13
        and rax, 31
        add rax, 1
        mov rbx, rax
        lea rdi, [rip + alloc_state]
        mov rsi, rbx
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        mov rdx, r12
        shl rdx, 4
        mov rcx, [rip + out_addr_slot]
        mov [r15 + rdx + ExtentSlot.block_address], rcx
        mov [r15 + rdx + ExtentSlot.block_count], rbx
        add r12, 1
        jmp .s1_4k_alloc

    .s1_4k_odd:
        mov r12d, 1
    .s1_4k_odd_loop:
        cmp r12, ALLOC_COUNT_4K
        jae .s1_4k_odd_flush
        mov rdx, r12
        shl rdx, 4
        lea rdi, [rip + alloc_state]
        mov rsi, [r15 + rdx + ExtentSlot.block_address]
        mov rdx, [r15 + rdx + ExtentSlot.block_count]
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        add r12, 2
        jmp .s1_4k_odd_loop

    .s1_4k_odd_flush:
        lea rdi, [rip + alloc_state]
        mov esi, 1
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        cmp qword [rip + out_extents_slot], 151
        jne .s1_fail_4k
        // Confirm multi-page trees actually reached level 1!
        lea rdi, [rip + alloc_state]
        mov rax, [rdi + allocator.AllocatorState.free_by_address_root + format.BlockPointer.block_address]
        shl rax, 12
        lea rbx, [rip + disk_state]
        add rax, [rbx + RamDiskState.base_ptr]
        cmp byte [rax + format.TreePageHeader.level], 1
        jne .s1_fail_4k

        // Free even extents and collapse back to 1 extent [6 .. 16383) (16,377 blocks)
        xor r12d, r12d
    .s1_4k_even_loop:
        cmp r12, ALLOC_COUNT_4K
        jae .s1_4k_even_flush
        mov rdx, r12
        shl rdx, 4
        lea rdi, [rip + alloc_state]
        mov rsi, [r15 + rdx + ExtentSlot.block_address]
        mov rdx, [r15 + rdx + ExtentSlot.block_count]
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        add r12, 2
        jmp .s1_4k_even_loop

    .s1_4k_even_flush:
        lea rdi, [rip + alloc_state]
        mov esi, 1
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s1_fail_4k
        cmp qword [rip + out_extents_slot], 1
        jne .s1_fail_4k
        cmp qword [rip + out_free_slot], 16377
        jne .s1_fail_4k

        lea rdi, [rip + alloc_state]
        call allocator.destroy_allocator
        mov edi, 0x4d31                     // "1M"
        call assert_zero_heap_leaks

        lea rdi, [rip + msg_s1]
        mov esi, MSG_S1_LEN
        call write_stdout
        jmp .suite2

    .s1_fail_final:
        mov edi, 0x3931                     // "19"
        jmp fail_step
    .s1_fail_4k:
        mov edi, 0x4131                     // "1A"
        jmp fail_step

        // ====================================================================
        // SUITE 2: Generation-Gated Non-Reuse (Invariant P1)
        // ====================================================================
    .suite2:
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + backend]
        mov rdx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        mov r8d, PAGE_BYTES_16K
        mov r9d, 5                          // start at gen 5
        call allocator.init_allocator
        cmp eax, format.STATUS_OK
        jne .s2_fail

        // Allocate E (16 blocks) at gen 5
        lea rdi, [rip + alloc_state]
        mov esi, 16
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s2_fail
        mov r12, [rip + out_addr_slot]      // r12 = E
        lea rdi, [rip + alloc_state]
        mov r13, [rdi + allocator.AllocatorState.free_blocks]

        // Free E at gen 5
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 16
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        jne .s2_fail

        // Drain at gen 5 (force_all = false) -> MUST NOT release E!
        lea rdi, [rip + alloc_state]
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s2_fail
        lea rdi, [rip + alloc_state]
        cmp [rdi + allocator.AllocatorState.free_blocks], r13
        jne .s2_fail
        cmp qword [rdi + allocator.AllocatorState.pending_free_count], 1
        jne .s2_fail

        // Advance to gen 6 -> drain (force_all = false) -> STILL MUST NOT release E!
        mov qword [rdi + allocator.AllocatorState.current_generation], 6
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s2_fail
        lea rdi, [rip + alloc_state]
        cmp [rdi + allocator.AllocatorState.free_blocks], r13
        jne .s2_fail
        cmp qword [rdi + allocator.AllocatorState.pending_free_count], 1
        jne .s2_fail

        // Advance to gen 7 (5 + 2) -> drain -> E MUST reclaim and coalesce cleanly!
        mov qword [rdi + allocator.AllocatorState.current_generation], 7
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s2_fail
        lea rdi, [rip + alloc_state]
        mov rax, r13
        add rax, 16
        cmp [rdi + allocator.AllocatorState.free_blocks], rax
        jne .s2_fail
        cmp qword [rdi + allocator.AllocatorState.pending_free_count], 0
        jne .s2_fail

        // Finalize checkpoint at gen 7 (retires gen-5 free trees to gen 7) & audit
        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s2_fail
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s2_fail

        lea rdi, [rip + alloc_state]
        call allocator.destroy_allocator
        mov edi, 0x4c32                     // "2L"
        call assert_zero_heap_leaks

        lea rdi, [rip + msg_s2]
        mov esi, MSG_S2_LEN
        call write_stdout
        jmp .suite3

    .s2_fail:
        mov edi, 0x3132                     // "21"
        jmp fail_step

        // ====================================================================
        // SUITE 3: Live-View Pinning (pin_extent / unpin_extent)
        // ====================================================================
    .suite3:
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + backend]
        mov rdx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        mov r8d, PAGE_BYTES_16K
        mov r9d, 8
        call allocator.init_allocator
        cmp eax, format.STATUS_OK
        jne .s3_fail

        // Allocate E (32 blocks) at gen 8
        lea rdi, [rip + alloc_state]
        mov esi, 32
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail
        mov r12, [rip + out_addr_slot]
        lea rdi, [rip + alloc_state]
        mov r13, [rdi + allocator.AllocatorState.free_blocks]

        // Pin E twice + pin overlapping sub-range [E+4 .. E+8)
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 32
        call allocator.pin_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 32
        call allocator.pin_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        add rsi, 4
        mov edx, 4
        call allocator.pin_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail

        // Free E at gen 8, advance to gen 10 (8 + 2)
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 32
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        mov qword [rdi + allocator.AllocatorState.current_generation], 10

        // Drain (both force_all=false and force_all=true) -> MUST stay pinned!
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        cmp [rdi + allocator.AllocatorState.free_blocks], r13
        jne .s3_fail
        mov esi, 1
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        cmp [rdi + allocator.AllocatorState.free_blocks], r13
        jne .s3_fail

        // Unpin E once (refcount 2 -> 1) -> STILL pinned!
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 32
        call allocator.unpin_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        cmp [rdi + allocator.AllocatorState.free_blocks], r13
        jne .s3_fail

        // Unpin E second time (refcount 1 -> 0) -> STILL protected by overlapping sub-range [E+4..E+8)!
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 32
        call allocator.unpin_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail
        // Extra unpin of E must return STATUS_NOT_FOUND
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 32
        call allocator.unpin_extent
        cmp eax, format.STATUS_NOT_FOUND
        jne .s3_fail

        lea rdi, [rip + alloc_state]
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        cmp [rdi + allocator.AllocatorState.free_blocks], r13
        jne .s3_fail

        // Unpin overlapping sub-range [E+4..E+8) -> NOW E MUST reclaim!
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        add rsi, 4
        mov edx, 4
        call allocator.unpin_extent
        cmp eax, format.STATUS_OK
        jne .s3_fail

        lea rdi, [rip + alloc_state]
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s3_fail
        lea rdi, [rip + alloc_state]
        mov rax, r13
        add rax, 32
        cmp [rdi + allocator.AllocatorState.free_blocks], rax
        jne .s3_fail
        cmp qword [rdi + allocator.AllocatorState.pending_free_count], 0
        jne .s3_fail

        lea rdi, [rip + alloc_state]
        call allocator.destroy_allocator
        mov edi, 0x4c33                     // "3L"
        call assert_zero_heap_leaks

        lea rdi, [rip + msg_s3]
        mov esi, MSG_S3_LEN
        call write_stdout
        jmp .suite4

    .s3_fail:
        mov edi, 0x3133                     // "31"
        jmp fail_step

        // ====================================================================
        // SUITE 4: Reflink x Snapshot Soundness Torture (Reviewer Finding B2!)
        // ====================================================================
    .suite4:
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + backend]
        mov rdx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        mov r8d, PAGE_BYTES_16K
        mov r9d, 10                         // Gen 10
        call allocator.init_allocator
        cmp eax, format.STATUS_OK
        jne .s4_fail

        lea rdi, [rip + deadlist_root]
        mov esi, format.BlockPointer.SIZE
        call crypto.zero_bytes

        // Gen 10: allocate E (24 blocks, uncloned -> SharedReferenceTree stays empty!)
        lea rdi, [rip + alloc_state]
        mov esi, 24
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s4_fail
        mov r12, [rip + out_addr_slot]      // r12 = E
        lea rdi, [rip + alloc_state]
        cmp qword [rdi + allocator.AllocatorState.shared_reference_root + format.BlockPointer.block_address], 0
        jne .s4_fail

        // Gen 11: Snapshot S1 taken (previous_snapshot_generation = 11)
        // Gen 12: Delete V/A -> birth(10) <= 11 -> record in V.deadlist!
        mov qword [rdi + allocator.AllocatorState.current_generation], 12
        lea rsi, [rip + deadlist_root]
        mov edx, 1                          // subvolume_id = 1
        mov ecx, 10                         // birth_generation = 10
        mov r8, r12                         // block_address = E
        mov r9d, 24                         // block_count = 24
        call allocator.record_deadlist_extent
        cmp eax, format.STATUS_OK
        jne .s4_fail

        // Gen 13: Clone S1/A -> V/B -> increment_shared_reference(E, 24, initial=2)
        lea rdi, [rip + alloc_state]
        mov qword [rdi + allocator.AllocatorState.current_generation], 13
        mov rsi, r12
        mov edx, 24
        mov ecx, 2
        call allocator.increment_shared_reference
        cmp eax, format.STATUS_OK
        jne .s4_fail

        // Verify SharedReferenceTree[E].reference_count == 2
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        lea rdx, [rip + sref_record]
        call allocator.lookup_shared_reference
        cmp eax, format.STATUS_OK
        jne .s4_fail
        lea rbx, [rip + sref_record]
        cmp qword [rbx + format.SharedReferenceRecord.reference_count], 2
        jne .s4_fail
        cmp qword [rbx + format.SharedReferenceRecord.block_count], 24
        jne .s4_fail

        // Gen 14: Delete S1 -> reclaim_snapshot_deadlist(V.deadlist, subvol=1, prev=0)
        // CRITICAL: E MUST NOT BE FREED! SharedReferenceTree[E].reference_count MUST become 1!
        lea rdi, [rip + alloc_state]
        mov qword [rdi + allocator.AllocatorState.current_generation], 14
        lea rsi, [rip + deadlist_root]
        mov edx, 1
        xor ecx, ecx                        // previous_snapshot_generation = 0
        call allocator.reclaim_snapshot_deadlist
        cmp eax, format.STATUS_OK
        jne .s4_fail

        // Deadlist is now empty
        cmp qword [rip + deadlist_root + format.BlockPointer.block_address], 0
        jne .s4_fail
        // SharedReferenceTree[E].reference_count MUST be 1!
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        lea rdx, [rip + sref_record]
        call allocator.lookup_shared_reference
        cmp eax, format.STATUS_OK
        jne .s4_fail
        lea rbx, [rip + sref_record]
        cmp qword [rbx + format.SharedReferenceRecord.reference_count], 1
        jne .s4_fail
        // Verify E is NOT in PendingFreeList!
        lea rdi, [rip + alloc_state]
        mov rcx, [rdi + allocator.AllocatorState.pending_free_count]
        mov rdx, [rdi + allocator.AllocatorState.pending_frees]
        xor r8d, r8d
    .s4_check_not_pending:
        cmp r8, rcx
        jae .s4_gen15
        mov rax, r8
        imul rax, allocator.PendingFreeExtent.SIZE
        cmp [rdx + rax + allocator.PendingFreeExtent.block_address], r12
        je .s4_fail_uaf
        add r8, 1
        jmp .s4_check_not_pending

    .s4_gen15:
        // Gen 15: Delete clone V/B -> retire_physical_extent(E, 24)
        // MUST remove SharedReferenceTree[E] and queue E into PendingFreeList at gen 15!
        lea rdi, [rip + alloc_state]
        mov qword [rdi + allocator.AllocatorState.current_generation], 15
        mov rsi, r12
        mov edx, 24
        call allocator.retire_physical_extent
        cmp eax, format.STATUS_OK
        jne .s4_fail

        // SharedReferenceTree[E] MUST be gone (and tree collapsed to 0!)
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        lea rdx, [rip + sref_record]
        call allocator.lookup_shared_reference
        cmp eax, format.STATUS_NOT_FOUND
        jne .s4_fail
        lea rdi, [rip + alloc_state]
        cmp qword [rdi + allocator.AllocatorState.shared_reference_root + format.BlockPointer.block_address], 0
        jne .s4_fail

        // Verify E IS in PendingFreeList at gen 15, held at gen 16, reclaimed at gen 17!
        mov qword [rdi + allocator.AllocatorState.current_generation], 16
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s4_fail
        // Search PendingFreeList for E -> MUST still be present at gen 16!
        lea rdi, [rip + alloc_state]
        mov rcx, [rdi + allocator.AllocatorState.pending_free_count]
        mov rdx, [rdi + allocator.AllocatorState.pending_frees]
        xor r8d, r8d
        xor r9d, r9d                        // found flag
    .s4_find_gen16:
        cmp r8, rcx
        jae .s4_check_gen16_done
        mov rax, r8
        imul rax, allocator.PendingFreeExtent.SIZE
        cmp [rdx + rax + allocator.PendingFreeExtent.block_address], r12
        jne .s4_fg16_next
        mov r9d, 1
    .s4_fg16_next:
        add r8, 1
        jmp .s4_find_gen16
    .s4_check_gen16_done:
        cmp r9d, 1
        jne .s4_fail

        // Advance to gen 17 (15 + 2) -> drain -> E MUST be reclaimed!
        lea rdi, [rip + alloc_state]
        mov r13, [rdi + allocator.AllocatorState.free_blocks]
        mov qword [rdi + allocator.AllocatorState.current_generation], 17
        xor esi, esi
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s4_fail
        lea rdi, [rip + alloc_state]
        cmp qword [rdi + allocator.AllocatorState.pending_free_count], 0
        jne .s4_fail
        // free_blocks grew by at least 24 (E + retired metadata pages of deadlist/sharedref)
        mov rax, r13
        add rax, 24
        cmp [rdi + allocator.AllocatorState.free_blocks], rax
        jb .s4_fail

        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s4_fail
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s4_fail

        lea rdi, [rip + alloc_state]
        call allocator.destroy_allocator
        mov edi, 0x4c34                     // "4L"
        call assert_zero_heap_leaks

        lea rdi, [rip + msg_s4]
        mov esi, MSG_S4_LEN
        call write_stdout
        jmp .suite5

    .s4_fail_uaf:
        mov edi, 0x5534                     // "4U" USE-AFTER-FREE!
        jmp fail_step
    .s4_fail:
        mov edi, 0x3134                     // "41"
        jmp fail_step

        // ====================================================================
        // SUITE 5: Middle-Snapshot Retention + Duplicate-Birth Collision + Hooks
        // ====================================================================
    .suite5:
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + backend]
        mov rdx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        mov r8d, PAGE_BYTES_16K
        mov r9d, 20
        call allocator.init_allocator
        cmp eax, format.STATUS_OK
        jne .s5_fail

        lea rdi, [rip + deadlist_root]
        mov esi, format.BlockPointer.SIZE
        call crypto.zero_bytes

        // Allocate E5 (8 blocks), E10 (12 blocks), E15 (16 blocks)
        lea rdi, [rip + alloc_state]
        mov esi, 8
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s5_fail
        mov r12, [rip + out_addr_slot]      // r12 = E5

        lea rdi, [rip + alloc_state]
        mov esi, 12
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s5_fail
        mov r13, [rip + out_addr_slot]      // r13 = E10

        lea rdi, [rip + alloc_state]
        mov esi, 16
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s5_fail
        mov r14, [rip + out_addr_slot]      // r14 = E15

        // Give E15 reference_count = 2 so two same-birth deadlist slices retire cleanly 2->1->0
        lea rdi, [rip + alloc_state]
        mov rsi, r14
        mov edx, 16
        mov ecx, 2
        call allocator.increment_shared_reference
        cmp eax, format.STATUS_OK
        jne .s5_fail

        // Record deadlist entries at birth 5, 10, 15, and duplicate-slice 15 (collision_sequence = 1)
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + deadlist_root]
        mov edx, 2                          // subvol = 2
        mov ecx, 5
        mov r8, r12
        mov r9d, 8
        call allocator.record_deadlist_extent
        cmp eax, format.STATUS_OK
        jne .s5_fail

        lea rdi, [rip + alloc_state]
        lea rsi, [rip + deadlist_root]
        mov edx, 2
        mov ecx, 10
        mov r8, r13
        mov r9d, 12
        call allocator.record_deadlist_extent
        cmp eax, format.STATUS_OK
        jne .s5_fail

        lea rdi, [rip + alloc_state]
        lea rsi, [rip + deadlist_root]
        mov edx, 2
        mov ecx, 15
        mov r8, r14
        mov r9d, 16
        call allocator.record_deadlist_extent
        cmp eax, format.STATUS_OK
        jne .s5_fail

        lea rdi, [rip + alloc_state]
        lea rsi, [rip + deadlist_root]
        mov edx, 2
        mov ecx, 15
        mov r8, r14
        mov r9d, 16
        call allocator.record_deadlist_extent
        cmp eax, format.STATUS_OK
        jne .s5_fail

        // Delete middle snapshot (previous_snapshot_generation = 10)
        // MUST reclaim ONLY birth > 10 (both E15 entries), preserving gen 5 and gen 10!
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + deadlist_root]
        mov edx, 2
        mov ecx, 10
        call allocator.reclaim_snapshot_deadlist
        cmp eax, format.STATUS_OK
        jne .s5_fail

        // E15 must have been fully retired (SharedReferenceTree[E15] gone!)
        lea rdi, [rip + alloc_state]
        mov rsi, r14
        lea rdx, [rip + sref_record]
        call allocator.lookup_shared_reference
        cmp eax, format.STATUS_NOT_FOUND
        jne .s5_fail

        // Verify deadlist_root still has EXACTLY 2 records (birth=5 and birth=10)!
        lea rdi, [rip + tree_ctx]
        lea rax, [rip + backend]
        mov [rdi + tree.TreeContext.backend], rax
        mov qword [rdi + tree.TreeContext.allocator], 0
        mov rax, format.TREE_ID_DEADLIST_BASE
        add rax, 2
        mov [rdi + tree.TreeContext.tree_identifier], rax
        mov qword [rdi + tree.TreeContext.generation], 20
        mov dword [rdi + tree.TreeContext.block_bytes], DISK_BLOCK_BYTES
        mov dword [rdi + tree.TreeContext.metadata_page_bytes], PAGE_BYTES_16K
        mov dword [rdi + tree.TreeContext.blocks_per_page], PAGE_BLOCKS_16K
        mov dword [rdi + tree.TreeContext.reserved], 0

        lea rsi, [rip + deadlist_root]
        lea rdx, [rip + out_pages_slot]
        lea rcx, [rip + out_records_slot]
        call tree.verify_tree
        cmp eax, format.STATUS_OK
        jne .s5_fail
        cmp qword [rip + out_records_slot], 2
        jne .s5_fail

        // Exact lookup of birth=5 (E5) -> MUST exist with count=8
        lea rdi, [rip + key_buf]
        mov qword [rdi + format.TreeKey.primary_key], 5
        mov [rdi + format.TreeKey.secondary_key], r12
        mov dword [rdi + format.TreeKey.collision_sequence], 0
        mov byte [rdi + format.TreeKey.record_kind], format.RECORD_DEADLIST
        mov byte [rdi + format.TreeKey.flags], 0
        mov word [rdi + format.TreeKey.reserved], 0
        lea rdi, [rip + tree_ctx]
        lea rsi, [rip + deadlist_root]
        lea rdx, [rip + key_buf]
        lea rcx, [rip + val_u64_slot]
        mov r8d, 8
        lea r9, [rip + out_bytes_slot]
        call tree.find_exact
        cmp eax, format.STATUS_OK
        jne .s5_fail
        cmp qword [rip + val_u64_slot], 8
        jne .s5_fail

        // Exact lookup of birth=10 (E10) -> MUST exist with count=12
        lea rdi, [rip + key_buf]
        mov qword [rdi + format.TreeKey.primary_key], 10
        mov [rdi + format.TreeKey.secondary_key], r13
        lea rdi, [rip + tree_ctx]
        lea rsi, [rip + deadlist_root]
        lea rdx, [rip + key_buf]
        lea rcx, [rip + val_u64_slot]
        mov r8d, 8
        lea r9, [rip + out_bytes_slot]
        call tree.find_exact
        cmp eax, format.STATUS_OK
        jne .s5_fail
        cmp qword [rip + val_u64_slot], 12
        jne .s5_fail

        // Delete remaining snapshot (prev=0) -> E5 & E10 retire, deadlist collapses to 0!
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + deadlist_root]
        mov edx, 2
        xor ecx, ecx
        call allocator.reclaim_snapshot_deadlist
        cmp eax, format.STATUS_OK
        jne .s5_fail
        cmp qword [rip + deadlist_root + format.BlockPointer.block_address], 0
        jne .s5_fail

        // Test get_allocation_hooks directly with tree.put_record / tree.delete_record on ObjectTree!
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + hooks_buf]
        call allocator.get_allocation_hooks

        lea rdi, [rip + user_tree_root]
        mov esi, format.BlockPointer.SIZE
        call crypto.zero_bytes

        lea rdi, [rip + tree_ctx]
        lea rax, [rip + backend]
        mov [rdi + tree.TreeContext.backend], rax
        lea rax, [rip + hooks_buf]
        mov [rdi + tree.TreeContext.allocator], rax
        mov qword [rdi + tree.TreeContext.tree_identifier], 1
        mov qword [rdi + tree.TreeContext.generation], 20
        mov dword [rdi + tree.TreeContext.block_bytes], DISK_BLOCK_BYTES
        mov dword [rdi + tree.TreeContext.metadata_page_bytes], PAGE_BYTES_16K
        mov dword [rdi + tree.TreeContext.blocks_per_page], PAGE_BLOCKS_16K
        mov dword [rdi + tree.TreeContext.reserved], 0

        xor r12d, r12d
    .s5_put_loop:
        cmp r12, 100
        jae .s5_del_loop_start
        lea rdi, [rip + key_buf]
        mov [rdi + format.TreeKey.primary_key], r12
        mov qword [rdi + format.TreeKey.secondary_key], 0
        mov dword [rdi + format.TreeKey.collision_sequence], 0
        mov byte [rdi + format.TreeKey.record_kind], format.RECORD_OBJECT
        mov byte [rdi + format.TreeKey.flags], 0
        mov word [rdi + format.TreeKey.reserved], 0
        mov [rip + val_u64_slot], r12
        lea rdi, [rip + tree_ctx]
        lea rsi, [rip + user_tree_root]
        lea rdx, [rip + key_buf]
        lea rcx, [rip + val_u64_slot]
        mov r8d, 8
        call tree.put_record
        cmp eax, format.STATUS_OK
        jne .s5_fail
        add r12, 1
        jmp .s5_put_loop

    .s5_del_loop_start:
        xor r12d, r12d
    .s5_del_loop:
        cmp r12, 100
        jae .s5_hooks_done
        lea rdi, [rip + key_buf]
        mov [rdi + format.TreeKey.primary_key], r12
        lea rdi, [rip + tree_ctx]
        lea rsi, [rip + user_tree_root]
        lea rdx, [rip + key_buf]
        call tree.delete_record
        cmp eax, format.STATUS_OK
        jne .s5_fail
        add r12, 1
        jmp .s5_del_loop

    .s5_hooks_done:
        cmp qword [rip + user_tree_root + format.BlockPointer.block_address], 0
        jne .s5_fail
        lea rdi, [rip + alloc_state]
        mov esi, 1
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s5_fail
        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s5_fail
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s5_fail
        // Every single block allocated by deadlist + sharedref + 100 ObjectTree mutations MUST coalesce back to 1 extent!
        cmp qword [rip + out_extents_slot], 1
        jne .s5_fail
        cmp qword [rip + out_free_slot], INIT_FREE_COUNT_16K
        jne .s5_fail

        lea rdi, [rip + alloc_state]
        call allocator.destroy_allocator
        mov edi, 0x4c35                     // "5L"
        call assert_zero_heap_leaks

        lea rdi, [rip + msg_s5]
        mov esi, MSG_S5_LEN
        call write_stdout
        jmp .suite6

    .s5_fail:
        mov edi, 0x3135                     // "51"
        jmp fail_step

        // ====================================================================
        // SUITE 6: load_allocator Round-Trip, Dirty/Tamper Rejection & Zero Leaks
        // ====================================================================
    .suite6:
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + backend]
        mov rdx, DISK_TOTAL_BLOCKS
        mov ecx, DISK_BLOCK_BYTES
        mov r8d, PAGE_BYTES_16K
        mov r9d, 30
        call allocator.init_allocator
        cmp eax, format.STATUS_OK
        jne .s6_fail

        // Best-fit + lowest-address tie-break check:
        // Create holes of sizes 30 (at A), 15 (at C), 15 (at E) separated by pinned/allocated guards B, D, F.
        // Allocating 12 blocks MUST pick C (best-fit 15, lowest address tie-break!), leaving [C+12..C+15).
        lea rdi, [rip + alloc_state]
        mov esi, 30
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        mov r12, [rip + out_addr_slot]      // r12 = A (30)

        lea rdi, [rip + alloc_state]
        mov esi, 4
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent      // guard B
        cmp eax, format.STATUS_OK
        jne .s6_fail

        lea rdi, [rip + alloc_state]
        mov esi, 15
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        mov r13, [rip + out_addr_slot]      // r13 = C (15)

        lea rdi, [rip + alloc_state]
        mov esi, 4
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent      // guard D
        cmp eax, format.STATUS_OK
        jne .s6_fail

        lea rdi, [rip + alloc_state]
        mov esi, 15
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        mov r15, [rip + out_addr_slot]      // r15 = E (15)

        lea rdi, [rip + alloc_state]
        mov esi, 4
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent      // guard F
        cmp eax, format.STATUS_OK
        jne .s6_fail

        // Free A(30), C(15), E(15) and drain
        lea rdi, [rip + alloc_state]
        mov rsi, r12
        mov edx, 30
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        lea rdi, [rip + alloc_state]
        mov rsi, r13
        mov edx, 15
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        lea rdi, [rip + alloc_state]
        mov rsi, r15
        mov edx, 15
        call allocator.defer_free_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        lea rdi, [rip + alloc_state]
        mov esi, 1
        call allocator.drain_reclaimable_frees
        cmp eax, format.STATUS_OK
        jne .s6_fail

        // Dirty state -> audit_free_trees MUST reject with STATUS_CONFLICT!
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_CONFLICT
        jne .s6_fail

        // Request 12 blocks -> MUST select C (size 15, lowest address of the two 15-block holes)!
        lea rdi, [rip + alloc_state]
        mov esi, 12
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        cmp [rip + out_addr_slot], r13
        jne .s6_fail

        // Request 15 blocks -> MUST select E (exact-fit 15, not A of size 30)!
        lea rdi, [rip + alloc_state]
        mov esi, 15
        lea rdx, [rip + out_addr_slot]
        call allocator.allocate_extent
        cmp eax, format.STATUS_OK
        jne .s6_fail
        cmp [rip + out_addr_slot], r15
        jne .s6_fail

        // Checkpoint with 3 free extents on disk: A(30), C+12(3), tail (plus [8..12) after page-0 carve -> 4 extents)
        lea rdi, [rip + alloc_state]
        call allocator.finalize_checkpoint
        cmp eax, format.STATUS_OK
        jne .s6_fail

        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s6_fail
        mov r15, [rip + out_extents_slot]   // save exact expected extent count for loaded_state check

        // Build canonical Superblock pointing to committed allocator roots
        lea rdi, [rip + superblock_buf]
        mov esi, format.Superblock.SIZE
        call crypto.zero_bytes
        lea rdi, [rip + superblock_buf]
        call format.write_superblock_magic
        lea rbx, [rip + superblock_buf]
        lea r14, [rip + alloc_state]
        mov dword [rbx + format.Superblock.format_version], format.FORMAT_VERSION_1
        mov qword [rbx + format.Superblock.generation], 30
        mov qword [rbx + format.Superblock.slot_block_address], 2
        mov dword [rbx + format.Superblock.block_bytes], DISK_BLOCK_BYTES
        mov dword [rbx + format.Superblock.metadata_page_bytes], PAGE_BYTES_16K
        mov qword [rbx + format.Superblock.total_blocks], DISK_TOTAL_BLOCKS
        mov rax, [r14 + allocator.AllocatorState.free_blocks]
        mov [rbx + format.Superblock.free_blocks], rax
        mov qword [rbx + format.Superblock.backup_block_address], DISK_TOTAL_BLOCKS - 1

        lea rdi, [rbx + format.Superblock.free_by_address_tree]
        lea rsi, [r14 + allocator.AllocatorState.free_by_address_root]
        mov edx, format.BlockPointer.SIZE
        call crypto.copy_bytes
        lea rdi, [rbx + format.Superblock.free_by_size_tree]
        lea rsi, [r14 + allocator.AllocatorState.free_by_size_root]
        mov edx, format.BlockPointer.SIZE
        call crypto.copy_bytes
        lea rdi, [rbx + format.Superblock.shared_reference_tree]
        lea rsi, [r14 + allocator.AllocatorState.shared_reference_root]
        mov edx, format.BlockPointer.SIZE
        call crypto.copy_bytes

        // Mount into a brand-new AllocatorState via load_allocator
        lea rdi, [rip + loaded_state]
        lea rsi, [rip + backend]
        lea rdx, [rip + superblock_buf]
        call allocator.load_allocator
        cmp eax, format.STATUS_OK
        jne .s6_fail

        lea rdi, [rip + loaded_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_OK
        jne .s6_fail
        cmp [rip + out_extents_slot], r15
        jne .s6_fail
        mov rax, [r14 + allocator.AllocatorState.free_blocks]
        cmp [rip + out_free_slot], rax
        jne .s6_fail

        // Tamper test 1: corrupt superblock.free_blocks -> load_allocator MUST fail STATUS_CORRUPT with 0 leaks!
        lea rdi, [rip + loaded_state]
        call allocator.destroy_allocator
        lea rbx, [rip + superblock_buf]
        add qword [rbx + format.Superblock.free_blocks], 1
        lea rdi, [rip + loaded_state]
        lea rsi, [rip + backend]
        lea rdx, [rip + superblock_buf]
        call allocator.load_allocator
        cmp eax, format.STATUS_CORRUPT
        jne .s6_fail

        // Tamper test 2: flip 1 bit in FreeByAddressTree root page -> audit_free_trees MUST return STATUS_CORRUPT!
        mov rax, [r14 + allocator.AllocatorState.free_by_address_root + format.BlockPointer.block_address]
        shl rax, 12
        lea rbx, [rip + disk_state]
        add rax, [rbx + RamDiskState.base_ptr]
        xor byte [rax + 100], 0x80
        lea rdi, [rip + alloc_state]
        lea rsi, [rip + out_extents_slot]
        lea rdx, [rip + out_free_slot]
        call allocator.audit_free_trees
        cmp eax, format.STATUS_CORRUPT
        jne .s6_fail

        lea rdi, [rip + alloc_state]
        call allocator.destroy_allocator
        mov edi, 0x4c36                     // "6L"
        call assert_zero_heap_leaks

        lea rdi, [rip + msg_s6]
        mov esi, MSG_S6_LEN
        call write_stdout
        lea rdi, [rip + msg_all]
        mov esi, MSG_ALL_LEN
        call write_stdout

        mov eax, SYS_EXIT
        xor edi, edi
        syscall

    .s6_fail:
        mov edi, 0x3136                     // "61"
        jmp fail_step

emit blake3.text
emit aead.text
emit lz4.text
emit mem.text
emit crypto.text
emit storage_io.text
emit format.text
emit tree.text
emit allocator.text
end
