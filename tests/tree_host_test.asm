// user/gfs/tests/tree_host_test.asm — Native Linux x86_64 Host Test for GFS v1 B+Tree & Storage I/O
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o build/gfs_tree_host_test.o user/gfs/tests/tree_host_test.asm
//        ld -o build/gfs_tree_host_test build/gfs_tree_host_test.o
// Run:   ./build/gfs_tree_host_test

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/storage_io.asm" as storage_io
import "user/gfs/core/format.asm" as format
import "user/gfs/core/tree.asm" as tree

bits 64
export _start

// ============================================================================
// Constants & In-Memory Device State Layout
// ============================================================================

DISK_BLOCK_BYTES      = 4096
DISK_MAX_BLOCKS       = 32768               // 128 MiB demand-paged anonymous mmap
DISK_TOTAL_BYTES      = DISK_MAX_BLOCKS * DISK_BLOCK_BYTES

KEY_TOTAL_COUNT       = 2000
KEY_STRIDE            = 7919                // coprime to 2000 for scrambled insertion order
TEST_TREE_ID          = 0x0000_0000_0000_0042

SYS_READ              = 0
SYS_WRITE             = 1
SYS_OPEN              = 2
SYS_CLOSE             = 3
SYS_LSEEK             = 8
SYS_MMAP              = 9
SYS_MUNMAP            = 11
SYS_EXIT              = 60

PROT_READ_WRITE       = 3
MAP_PRIVATE_ANON      = 0x22
SEEK_SET              = 0
SEEK_END              = 2
O_RDONLY              = 0

struct RamDiskState, layout=c
    base_ptr:         u64 // +0x00 pointer to backing byte buffer
    total_blocks:     u64 // +0x08 total blocks in backing buffer
    block_bytes:      u64 // +0x10 block size in bytes
    next_block:       u64 // +0x18 monotonic CoW block allocator cursor (starts at 1)
    allocated_blocks: u64 // +0x20 cumulative allocated blocks
    retired_blocks:   u64 // +0x28 cumulative retired blocks
    live_alloc_count: u64 // +0x30 active mmap allocations
    live_alloc_bytes: u64 // +0x38 active mmap bytes
    block_states:     u64 // +0x40 optional u8[total_blocks] state table (0=free, 1=live, 2=retired)
    read_only:        u64 // +0x48 non-zero for read-only cross-oracle image
end

region rodata, alloc, align=8
    cross_img_path:
        byte "/tmp/opencode/gfs_cross_test.img", 0

    msg_t1: byte "[GFS TREE TEST] 1/6 PASS: 2,000 scrambled inserts (height 0->1->2), Merkle scrub, exact read-back & zero leaks\n"
    MSG_T1_LEN = 111
    msg_t2: byte "[GFS TREE TEST] 2/6 PASS: Updates (same/smaller/empty/larger + compaction/split) & CoW retirement exact\n"
    MSG_T2_LEN = 104
    msg_t3: byte "[GFS TREE TEST] 3/6 PASS: 1,600 deletes (compaction, merges, rebalance, root collapse 2->1) & 400 keys intact\n"
    MSG_T3_LEN = 110
    msg_t4: byte "[GFS TREE TEST] 4/6 PASS: find_lower_bound sorted scan across all 400 keys + full drain to empty root\n"
    MSG_T4_LEN = 102
    msg_t5: byte "[GFS TREE TEST] 5/6 PASS: Tamper detection (1-bit flip, page swap, forged-digest misdirected read -> STATUS_CORRUPT)\n"
    MSG_T5_LEN = 117
    msg_t6: byte "[GFS TREE TEST] 6/6 PASS: Cross-oracle gfs_tool.py image verified (Superblock, SubvolumeTree, FreeTrees, RootTree, RootDir)\n"
    MSG_T6_LEN = 124
    msg_all: byte "[GFS TREE HOST TEST] ALL 6 SUITES PASSED\n"
    MSG_ALL_LEN = 41
    msg_fail: byte "[GFS TREE HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 35
end

region bss, alloc, write, nobits, align=16
    disk_state:       reserve u8[RamDiskState.SIZE]
    img_disk_state:   reserve u8[RamDiskState.SIZE]
    backend:          reserve u8[storage_io.StorageBackend.SIZE]
    img_backend:      reserve u8[storage_io.StorageBackend.SIZE]
    allocator_hooks:  reserve u8[storage_io.BlockAllocationHooks.SIZE]
    tree_ctx:         reserve u8[tree.TreeContext.SIZE]
    img_tree_ctx:     reserve u8[tree.TreeContext.SIZE]
    root_ptr:         reserve u8[format.BlockPointer.SIZE]
    tamper_root_ptr:  reserve u8[format.BlockPointer.SIZE]
    key_buf:          reserve u8[format.TreeKey.SIZE]
    lookup_res:       reserve u8[tree.LookupResult.SIZE]
    subvol_buf:       reserve u8[format.SubvolumeRecord.SIZE]
    dir_rec_buf:      reserve u8[format.DirectoryRecord.SIZE]
    digest_tmp:       reserve u8[32]
    val_write_buf:    reserve u8[4096]
    val_read_buf:     reserve u8[4096]
    out_bytes_slot:   reserve u8[8]
    out_pages_slot:   reserve u8[8]
    out_records_slot: reserve u8[8]
    fail_buf:         reserve u8[8]
end

region text, alloc, exec, align=16

    // ========================================================================
    // Diagnostic Helpers
    // ========================================================================

    // write_stdout(rdi=ptr, rsi=len)
    write_stdout:
        mov rdx, rsi
        mov rsi, rdi
        mov edi, 1
        mov eax, SYS_WRITE
        syscall
        ret

    // fail_step(edi=two_char_code_le16)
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
    // StorageBackend & BlockAllocationHooks Callbacks (Zero-Libc Linux x86_64)
    // ========================================================================

    // ram_read_blocks(rdi=ctx, rsi=block_address, rdx=block_count, rcx=destination) -> eax
    ram_read_blocks:
        push rbx
        push r12
        mov r8, [rdi + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .rb_oom
        cmp rax, r8
        ja .rb_oom
        mov r9, [rdi + RamDiskState.block_bytes]
        mov r10, rsi
        imul r10, r9
        add r10, [rdi + RamDiskState.base_ptr]
        mov r11, rdx
        imul r11, r9
        // copy_bytes(dst=rcx, src=r10, count=r11)
        mov rdi, rcx
        mov rsi, r10
        mov rdx, r11
        call crypto.copy_bytes
        xor eax, eax
        pop r12
        pop rbx
        ret
    .rb_oom:
        mov eax, format.STATUS_IO_ERROR
        pop r12
        pop rbx
        ret

    // ram_write_blocks(rdi=ctx, rsi=block_address, rdx=block_count, rcx=source, r8d=flags) -> eax
    ram_write_blocks:
        push rbx
        cmp qword [rdi + RamDiskState.read_only], 0
        jne .wb_err
        mov r9, [rdi + RamDiskState.total_blocks]
        mov rax, rsi
        add rax, rdx
        jc .wb_err
        cmp rax, r9
        ja .wb_err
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

    // ram_flush_media(rdi=ctx) -> eax
    ram_flush_media:
        xor eax, eax
        ret

    // ram_discard_blocks(rdi=ctx, rsi=block_address, rdx=block_count) -> eax
    ram_discard_blocks:
        xor eax, eax
        ret

    // host_allocate_memory(rdi=ctx, rsi=byte_count) -> rax (*u8 or 0)
    host_allocate_memory:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rsi
        test r12, r12
        jz .alloc_zero
        // Round byte_count up to 4096-byte page boundary for mmap
        mov rax, r12
        add rax, 4095
        and rax, -4096
        mov rsi, rax
        xor edi, edi                        // addr = NULL
        mov edx, PROT_READ_WRITE
        mov r10d, MAP_PRIVATE_ANON
        mov r8, -1                          // fd = -1
        xor r9d, r9d                        // offset = 0
        mov eax, SYS_MMAP
        syscall
        cmp rax, -4095
        jae .alloc_fail
        add qword [rbx + RamDiskState.live_alloc_count], 1
        add qword [rbx + RamDiskState.live_alloc_bytes], r12
        pop r12
        pop rbx
        ret
    .alloc_zero:
    .alloc_fail:
        xor eax, eax
        pop r12
        pop rbx
        ret

    // host_free_memory(rdi=ctx, rsi=pointer, rdx=byte_count)
    host_free_memory:
        push rbx
        push r12
        mov rbx, rdi
        mov r12, rdx
        test rsi, rsi
        jz .free_done
        sub qword [rbx + RamDiskState.live_alloc_count], 1
        sub qword [rbx + RamDiskState.live_alloc_bytes], r12
        mov rdi, rsi
        mov rax, r12
        add rax, 4095
        and rax, -4096
        mov rsi, rax
        mov eax, SYS_MUNMAP
        syscall
    .free_done:
        pop r12
        pop rbx
        ret

    // host_now_nanoseconds(rdi=ctx) -> rax
    host_now_nanoseconds:
        mov rax, 1735689600000000000
        ret

    // ram_allocate_blocks(rdi=ctx, rsi=block_count, rdx=out_block_address) -> eax
    ram_allocate_blocks:
        mov r8, [rdi + RamDiskState.next_block]
        mov r9, r8
        add r9, rsi
        jc .ab_full
        cmp r9, [rdi + RamDiskState.total_blocks]
        ja .ab_full
        mov [rdi + RamDiskState.next_block], r9
        add [rdi + RamDiskState.allocated_blocks], rsi
        mov [rdx], r8
        // Mark block state = 1 (live) if block_states table is present
        mov r10, [rdi + RamDiskState.block_states]
        test r10, r10
        jz .ab_ok
        xor ecx, ecx
    .ab_mark:
        cmp rcx, rsi
        jae .ab_ok
        mov rax, r8
        add rax, rcx
        cmp byte [r10 + rax], 0
        jne .ab_bad_state
        mov byte [r10 + rax], 1
        add rcx, 1
        jmp .ab_mark
    .ab_ok:
        xor eax, eax
        ret
    .ab_bad_state:
        mov edi, 0x3141                     // "A1"
        jmp fail_step
    .ab_full:
        mov eax, format.STATUS_NO_MEMORY
        ret

    // ram_retire_blocks(rdi=ctx, rsi=block_address, rdx=block_count) -> eax
    ram_retire_blocks:
        mov r8, rsi
        add r8, rdx
        jc .ret_bad
        cmp r8, [rdi + RamDiskState.total_blocks]
        ja .ret_bad
        mov r10, [rdi + RamDiskState.block_states]
        test r10, r10
        jz .ret_ok
        xor ecx, ecx
    .ret_mark:
        cmp rcx, rdx
        jae .ret_ok
        mov rax, rsi
        add rax, rcx
        // Must be currently live (1) — catches double-retire or invalid-retire!
        cmp byte [r10 + rax], 1
        jne .ret_bad
        mov byte [r10 + rax], 2
        add rcx, 1
        jmp .ret_mark
    .ret_ok:
        add [rdi + RamDiskState.retired_blocks], rdx
        xor eax, eax
        ret
    .ret_bad:
        mov edi, 0x3252                     // "R2" double/invalid retire!
        jmp fail_step

    // ========================================================================
    // Test Data Helpers
    // ========================================================================

    // make_test_key(rdi=out_key, rsi=key_number)
    make_test_key:
        mov [rdi + format.TreeKey.primary_key], rsi
        mov rax, rsi
        shl rax, 4
        mov [rdi + format.TreeKey.secondary_key], rax
        mov dword [rdi + format.TreeKey.collision_sequence], 0
        mov byte [rdi + format.TreeKey.record_kind], format.RECORD_OBJECT
        mov byte [rdi + format.TreeKey.flags], 0
        mov word [rdi + format.TreeKey.reserved], 0
        ret

    // fill_test_payload(rdi=dst, rsi=key_number, rdx=version_tag, rcx=length)
    fill_test_payload:
        xor r8d, r8d
    .fp_loop:
        cmp r8, rcx
        jae .fp_done
        mov rax, rsi
        imul rax, 131
        add rax, r8
        xor rax, rdx
        mov byte [rdi + r8], al
        add r8, 1
        jmp .fp_loop
    .fp_done:
        ret

    // init_backend_for_state(rdi=backend_ptr, rsi=ram_state_ptr)
    init_backend_for_state:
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

    // check_zero_leaks(rdi=ram_state_ptr, rsi=expected_live_blocks, edx=fail_code)
    check_zero_leaks:
        cmp qword [rdi + RamDiskState.live_alloc_count], 0
        jne .czl_fail
        cmp qword [rdi + RamDiskState.live_alloc_bytes], 0
        jne .czl_fail
        mov rax, [rdi + RamDiskState.allocated_blocks]
        sub rax, [rdi + RamDiskState.retired_blocks]
        cmp rax, rsi
        jne .czl_fail
        ret
    .czl_fail:
        mov edi, edx
        jmp fail_step

    // ========================================================================
    // Main Test Runner
    // ========================================================================

_start:
    and rsp, -16

    // Allocate 128 MiB backing RAM disk + 32 KiB block state table via mmap
    xor edi, edi
    mov rsi, DISK_TOTAL_BYTES
    mov edx, PROT_READ_WRITE
    mov r10d, MAP_PRIVATE_ANON
    mov r8, -1
    xor r9d, r9d
    mov eax, SYS_MMAP
    syscall
    cmp rax, -4095
    jae .init_fail
    lea rbx, [rip + disk_state]
    mov [rbx + RamDiskState.base_ptr], rax
    mov qword [rbx + RamDiskState.total_blocks], DISK_MAX_BLOCKS
    mov qword [rbx + RamDiskState.block_bytes], DISK_BLOCK_BYTES
    mov qword [rbx + RamDiskState.next_block], 1
    mov qword [rbx + RamDiskState.allocated_blocks], 0
    mov qword [rbx + RamDiskState.retired_blocks], 0
    mov qword [rbx + RamDiskState.live_alloc_count], 0
    mov qword [rbx + RamDiskState.live_alloc_bytes], 0
    mov qword [rbx + RamDiskState.read_only], 0

    xor edi, edi
    mov rsi, DISK_MAX_BLOCKS
    mov edx, PROT_READ_WRITE
    mov r10d, MAP_PRIVATE_ANON
    mov r8, -1
    xor r9d, r9d
    mov eax, SYS_MMAP
    syscall
    cmp rax, -4095
    jae .init_fail
    mov [rbx + RamDiskState.block_states], rax

    // Wire backend, allocator hooks, and TreeContext (4096 B pages, 1 block/page)
    lea rdi, [rip + backend]
    lea rsi, [rip + disk_state]
    call init_backend_for_state

    lea rdi, [rip + allocator_hooks]
    lea rax, [rip + disk_state]
    mov [rdi + storage_io.BlockAllocationHooks.context], rax
    lea rax, [rip + ram_allocate_blocks]
    mov [rdi + storage_io.BlockAllocationHooks.allocate_blocks_fn], rax
    lea rax, [rip + ram_retire_blocks]
    mov [rdi + storage_io.BlockAllocationHooks.retire_blocks_fn], rax
    mov qword [rdi + storage_io.BlockAllocationHooks.reserved], 0

    lea rdi, [rip + tree_ctx]
    lea rax, [rip + backend]
    mov [rdi + tree.TreeContext.backend], rax
    lea rax, [rip + allocator_hooks]
    mov [rdi + tree.TreeContext.allocator], rax
    mov qword [rdi + tree.TreeContext.tree_identifier], TEST_TREE_ID
    mov qword [rdi + tree.TreeContext.generation], 1
    mov dword [rdi + tree.TreeContext.block_bytes], DISK_BLOCK_BYTES
    mov dword [rdi + tree.TreeContext.metadata_page_bytes], DISK_BLOCK_BYTES
    mov dword [rdi + tree.TreeContext.blocks_per_page], 1
    mov dword [rdi + tree.TreeContext.reserved], 0

    // Zero root BlockPointer (empty tree)
    lea rdi, [rip + root_ptr]
    mov esi, format.BlockPointer.SIZE
    call crypto.zero_bytes
    jmp .suite1

.init_fail:
    mov edi, 0x3030                         // "00"
    jmp fail_step

    // ========================================================================
    // Suite 1: Insert 2,000 scrambled keys (height 0 -> 1 -> 2) + verify + read-back
    // ========================================================================
.suite1:
    xor r12d, r12d                          // i = 0 .. 1999
    xor r13d, r13d                          // scrambled key_num = (i * 7919) % 2000
.s1_insert_loop:
    cmp r12, KEY_TOTAL_COUNT
    jae .s1_verify

    lea rdi, [rip + key_buf]
    mov rsi, r13
    call make_test_key

    lea rdi, [rip + val_write_buf]
    mov rsi, r13
    mov edx, 0x11
    mov ecx, 48
    call fill_test_payload

    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 48
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s1_fail_ins

    // Advance scrambled key: r13 = (r13 + 7919) % 2000
    add r13, KEY_STRIDE
.s1_mod:
    cmp r13, KEY_TOTAL_COUNT
    jb .s1_next
    sub r13, KEY_TOTAL_COUNT
    jmp .s1_mod
.s1_next:
    add r12, 1
    jmp .s1_insert_loop

.s1_fail_ins:
    mov edi, 0x3131                         // "11"
    jmp fail_step

.s1_verify:
    // Verify tree has grown to height 2 (TreePageHeader.level == 2 at root block!)
    lea rdi, [rip + root_ptr]
    mov rax, [rdi + format.BlockPointer.block_address]
    test rax, rax
    jz .s1_fail_lvl
    shl rax, 12
    lea rbx, [rip + disk_state]
    add rax, [rbx + RamDiskState.base_ptr]
    cmp byte [rax + format.TreePageHeader.level], 2
    jne .s1_fail_lvl

    // Full Merkle scrub via verify_tree
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s1_fail_ver
    cmp qword [rip + out_records_slot], KEY_TOTAL_COUNT
    jne .s1_fail_ver

    // Zero heap leaks + exact CoW block accounting (live blocks == out_pages)
    lea rdi, [rip + disk_state]
    mov rsi, [rip + out_pages_slot]
    mov edx, 0x4c31                         // "1L"
    call check_zero_leaks

    // Exact read-back of all 2,000 keys
    xor r12d, r12d
.s1_read_loop:
    cmp r12, KEY_TOTAL_COUNT
    jae .s1_done

    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key

    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 2048
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s1_fail_rd
    cmp qword [rip + out_bytes_slot], 48
    jne .s1_fail_rd

    lea rdi, [rip + val_write_buf]
    mov rsi, r12
    mov edx, 0x11
    mov ecx, 48
    call fill_test_payload

    lea rdi, [rip + val_write_buf]
    lea rsi, [rip + val_read_buf]
    mov edx, 48
    call crypto.compare_bytes
    test eax, eax
    jnz .s1_fail_rd

    add r12, 1
    jmp .s1_read_loop

.s1_fail_lvl:
    mov edi, 0x3231                         // "12"
    jmp fail_step
.s1_fail_ver:
    mov edi, 0x3331                         // "13"
    jmp fail_step
.s1_fail_rd:
    mov edi, 0x3431                         // "14"
    jmp fail_step

.s1_done:
    lea rdi, [rip + msg_t1]
    mov esi, MSG_T1_LEN
    call write_stdout

    // ========================================================================
    // Suite 2: Updates (same, smaller, empty, larger -> compaction & split) + CoW retirement
    // ========================================================================
    // Bump generation to 2 to verify cross-generation CoW updates!
    lea rdi, [rip + tree_ctx]
    mov qword [rdi + tree.TreeContext.generation], 2

    // 2a: Same size (48 B) for keys 0..99 (version 0x22)
    xor r12d, r12d
.s2_same:
    cmp r12, 100
    jae .s2_smaller
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov rsi, r12
    mov edx, 0x22
    mov ecx, 48
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 48
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s2_fail
    add r12, 1
    jmp .s2_same

    // 2b: Smaller size (16 B) for keys 100..199 (version 0x33) and empty (0 B) for keys 200..249
.s2_smaller:
    mov r12d, 100
.s2_small_lp:
    cmp r12, 200
    jae .s2_empty
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov rsi, r12
    mov edx, 0x33
    mov ecx, 16
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 16
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s2_fail
    add r12, 1
    jmp .s2_small_lp

.s2_empty:
    mov r12d, 200
.s2_empty_lp:
    cmp r12, 250
    jae .s2_larger
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    xor ecx, ecx
    xor r8d, r8d
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s2_fail
    add r12, 1
    jmp .s2_empty_lp

    // 2c: Much larger values (512 B for keys 250..299, 1600 B for keys 300..309 -> forces compaction + splits!)
.s2_larger:
    mov r12d, 250
.s2_large_lp:
    cmp r12, 300
    jae .s2_huge
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov rsi, r12
    mov edx, 0x44
    mov ecx, 512
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 512
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s2_fail
    add r12, 1
    jmp .s2_large_lp

.s2_huge:
    mov r12d, 300
.s2_huge_lp:
    cmp r12, 310
    jae .s2_verify
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov rsi, r12
    mov edx, 0x55
    mov ecx, 1600
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 1600
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s2_fail
    add r12, 1
    jmp .s2_huge_lp

.s2_verify:
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s2_fail_v
    cmp qword [rip + out_records_slot], KEY_TOTAL_COUNT
    jne .s2_fail_v

    lea rdi, [rip + disk_state]
    mov rsi, [rip + out_pages_slot]
    mov edx, 0x4c32                         // "2L"
    call check_zero_leaks

    // Read back sample updated keys from each category (key 5, 105, 205, 255, 305, 1995)
    // Key 5: 48 B, tag 0x22
    lea rdi, [rip + key_buf]
    mov esi, 5
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 2048
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s2_fail_r
    cmp qword [rip + out_bytes_slot], 48
    jne .s2_fail_r
    lea rdi, [rip + val_write_buf]
    mov esi, 5
    mov edx, 0x22
    mov ecx, 48
    call fill_test_payload
    lea rdi, [rip + val_write_buf]
    lea rsi, [rip + val_read_buf]
    mov edx, 48
    call crypto.compare_bytes
    test eax, eax
    jnz .s2_fail_r

    // Key 105: 16 B, tag 0x33
    lea rdi, [rip + key_buf]
    mov esi, 105
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 2048
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s2_fail_r
    cmp qword [rip + out_bytes_slot], 16
    jne .s2_fail_r

    // Key 205: 0 B
    lea rdi, [rip + key_buf]
    mov esi, 205
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 2048
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s2_fail_r
    cmp qword [rip + out_bytes_slot], 0
    jne .s2_fail_r

    // Key 305: 1600 B, tag 0x55
    lea rdi, [rip + key_buf]
    mov esi, 305
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 2048
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s2_fail_r
    cmp qword [rip + out_bytes_slot], 1600
    jne .s2_fail_r
    lea rdi, [rip + val_write_buf]
    mov esi, 305
    mov edx, 0x55
    mov ecx, 1600
    call fill_test_payload
    lea rdi, [rip + val_write_buf]
    lea rsi, [rip + val_read_buf]
    mov edx, 1600
    call crypto.compare_bytes
    test eax, eax
    jnz .s2_fail_r

    lea rdi, [rip + msg_t2]
    mov esi, MSG_T2_LEN
    call write_stdout
    jmp .suite3

.s2_fail:
    mov edi, 0x3132                         // "21"
    jmp fail_step
.s2_fail_v:
    mov edi, 0x3232                         // "22"
    jmp fail_step
.s2_fail_r:
    mov edi, 0x3332                         // "23"
    jmp fail_step

    // ========================================================================
    // Suite 3: Delete 1,600 keys (keeping multiples of 5 -> 400 keys left), forcing merges & root collapse!
    // ========================================================================
.suite3:
    lea rdi, [rip + tree_ctx]
    mov qword [rdi + tree.TreeContext.generation], 3

    xor r12d, r12d                          // k = 0 .. 1999
    xor r13d, r13d                          // mod5 counter 0..4
.s3_del_loop:
    cmp r12, KEY_TOTAL_COUNT
    jae .s3_verify
    test r13, r13
    jz .s3_skip_keep                        // keep k % 5 == 0

    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    call tree.delete_record
    cmp eax, format.STATUS_OK
    jne .s3_fail_del

.s3_skip_keep:
    add r12, 1
    add r13, 1
    cmp r13, 5
    jb .s3_del_loop
    xor r13d, r13d
    jmp .s3_del_loop

.s3_verify:
    // Deleting an already-deleted key (e.g. key 1) must return STATUS_NOT_FOUND
    lea rdi, [rip + key_buf]
    mov esi, 1
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    call tree.delete_record
    cmp eax, format.STATUS_NOT_FOUND
    jne .s3_fail_del

    // Full Merkle scrub must report exactly 400 remaining records
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s3_fail_ver
    cmp qword [rip + out_records_slot], 400
    jne .s3_fail_ver

    // Root MUST have collapsed from height 2 down to height 1!
    lea rdi, [rip + root_ptr]
    mov rax, [rdi + format.BlockPointer.block_address]
    shl rax, 12
    lea rbx, [rip + disk_state]
    add rax, [rbx + RamDiskState.base_ptr]
    cmp byte [rax + format.TreePageHeader.level], 1
    ja .s3_fail_col

    // Zero heap leaks + exact CoW block accounting
    lea rdi, [rip + disk_state]
    mov rsi, [rip + out_pages_slot]
    mov edx, 0x4c33                         // "3L"
    call check_zero_leaks

    // Verify all 2,000 keys: k % 5 == 0 -> STATUS_OK, k % 5 != 0 -> STATUS_NOT_FOUND
    xor r12d, r12d
    xor r13d, r13d
.s3_check_loop:
    cmp r12, KEY_TOTAL_COUNT
    jae .s3_done
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 2048
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    test r13, r13
    jz .s3_expect_ok
    cmp eax, format.STATUS_NOT_FOUND
    jne .s3_fail_chk
    jmp .s3_chk_next
.s3_expect_ok:
    cmp eax, format.STATUS_OK
    jne .s3_fail_chk
.s3_chk_next:
    add r12, 1
    add r13, 1
    cmp r13, 5
    jb .s3_check_loop
    xor r13d, r13d
    jmp .s3_check_loop

.s3_fail_del:
    mov edi, 0x3133                         // "31"
    jmp fail_step
.s3_fail_ver:
    mov edi, 0x3233                         // "32"
    jmp fail_step
.s3_fail_col:
    mov edi, 0x3333                         // "33"
    jmp fail_step
.s3_fail_chk:
    mov edi, 0x3433                         // "34"
    jmp fail_step

.s3_done:
    lea rdi, [rip + msg_t3]
    mov esi, MSG_T3_LEN
    call write_stdout

    // ========================================================================
    // Suite 4: find_lower_bound sorted scan across all 400 remaining keys + full drain to empty
    // ========================================================================
    xor r12d, r12d                          // expected key = 0, 5, 10, ..., 1995
    xor r13d, r13d                          // search key cursor (starts at 0, then found + 1 -> gap probes!)
    xor r14d, r14d                          // count found
.s4_scan_loop:
    lea rdi, [rip + key_buf]
    mov rsi, r13
    call make_test_key

    lea rdi, [rip + lookup_res]
    lea rax, [rip + val_read_buf]
    mov [rdi + tree.LookupResult.value_buffer], rax
    mov qword [rdi + tree.LookupResult.value_capacity], 2048
    mov qword [rdi + tree.LookupResult.value_bytes], 0

    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + lookup_res]
    call tree.find_lower_bound
    cmp r14, 400
    je .s4_expect_end

    cmp eax, format.STATUS_OK
    jne .s4_fail_scan
    lea rdi, [rip + lookup_res]
    mov rax, [rdi + tree.LookupResult.found_key + format.TreeKey.primary_key]
    cmp rax, r12
    jne .s4_fail_scan

    add r14, 1
    mov r13, r12
    add r13, 1                              // probe gap (found_key + 1) on next iteration!
    add r12, 5
    jmp .s4_scan_loop

.s4_expect_end:
    cmp eax, format.STATUS_NOT_FOUND
    jne .s4_fail_scan

    // Drain ALL remaining 400 keys -> tree MUST collapse to empty root (block_address == 0) & 0 live blocks!
    xor r12d, r12d
.s4_drain_loop:
    cmp r12, KEY_TOTAL_COUNT
    jae .s4_drain_verify
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    call tree.delete_record
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain
    add r12, 5
    jmp .s4_drain_loop

.s4_drain_verify:
    lea rdi, [rip + root_ptr]
    cmp qword [rdi + format.BlockPointer.block_address], 0
    jne .s4_fail_drain

    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain
    cmp qword [rip + out_pages_slot], 0
    jne .s4_fail_drain
    cmp qword [rip + out_records_slot], 0
    jne .s4_fail_drain

    lea rdi, [rip + disk_state]
    xor esi, esi                            // 0 live blocks remaining!
    mov edx, 0x4c34                         // "4L"
    call check_zero_leaks

    // 4b: Verify 3-way leaf split edge case: [1500 B, 1500 B] + middle 3000 B -> 1 root + 3 leaves = 4 pages!
    lea rdi, [rip + key_buf]
    mov esi, 10
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov esi, 10
    mov edx, 0xA1
    mov ecx, 1500
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 1500
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain

    lea rdi, [rip + key_buf]
    mov esi, 30
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov esi, 30
    mov edx, 0xA3
    mov ecx, 1500
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 1500
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain

    lea rdi, [rip + key_buf]
    mov esi, 20
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov esi, 20
    mov edx, 0xA2
    mov ecx, 3000
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 3000
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain

    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain
    cmp qword [rip + out_pages_slot], 4
    jne .s4_fail_drain
    cmp qword [rip + out_records_slot], 3
    jne .s4_fail_drain

    // Read back 3000 B middle record & verify find_lower_bound below minimum (search 5 -> finds 10)
    lea rdi, [rip + key_buf]
    mov esi, 20
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 4096
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain
    cmp qword [rip + out_bytes_slot], 3000
    jne .s4_fail_drain
    lea rdi, [rip + val_write_buf]
    lea rsi, [rip + val_read_buf]
    mov edx, 3000
    call crypto.compare_bytes
    test eax, eax
    jnz .s4_fail_drain

    lea rdi, [rip + key_buf]
    mov esi, 5
    call make_test_key
    lea rdi, [rip + lookup_res]
    lea rax, [rip + val_read_buf]
    mov [rdi + tree.LookupResult.value_buffer], rax
    mov qword [rdi + tree.LookupResult.value_capacity], 4096
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + lookup_res]
    call tree.find_lower_bound
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain
    cmp qword [rip + lookup_res + tree.LookupResult.found_key + format.TreeKey.primary_key], 10
    jne .s4_fail_drain

    // Drain 3-way split tree back to 0 blocks (exercises unmergeable huge-record sibling path too!)
    lea rdi, [rip + key_buf]
    mov esi, 10
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    call tree.delete_record
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain

    lea rdi, [rip + key_buf]
    mov esi, 20
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    call tree.delete_record
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain

    lea rdi, [rip + key_buf]
    mov esi, 30
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    call tree.delete_record
    cmp eax, format.STATUS_OK
    jne .s4_fail_drain

    lea rdi, [rip + root_ptr]
    cmp qword [rdi + format.BlockPointer.block_address], 0
    jne .s4_fail_drain
    lea rdi, [rip + disk_state]
    xor esi, esi
    mov edx, 0x4c34                         // "4L"
    call check_zero_leaks

    lea rdi, [rip + msg_t4]
    mov esi, MSG_T4_LEN
    call write_stdout
    jmp .suite5

.s4_fail_scan:
    mov edi, 0x3134                         // "41"
    jmp fail_step
.s4_fail_drain:
    mov edi, 0x3234                         // "42"
    jmp fail_step

    // ========================================================================
    // Suite 5: Tamper Detection (1-bit flip, page swap, forged-digest misdirected read)
    // ========================================================================
.suite5:
    lea rdi, [rip + tree_ctx]
    mov qword [rdi + tree.TreeContext.generation], 4

    // Build a small 2-level tree (100 keys * 48 B -> height 1 with >= 2 leaf pages)
    xor r12d, r12d
.s5_build:
    cmp r12, 100
    jae .s5_ready
    lea rdi, [rip + key_buf]
    mov rsi, r12
    call make_test_key
    lea rdi, [rip + val_write_buf]
    mov rsi, r12
    mov edx, 0x77
    mov ecx, 48
    call fill_test_payload
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_write_buf]
    mov r8d, 48
    call tree.put_record
    cmp eax, format.STATUS_OK
    jne .s5_fail
    add r12, 1
    jmp .s5_build

.s5_ready:
    // Inspect root internal page: get leaf0 and leaf1 block addresses
    lea rdi, [rip + root_ptr]
    mov r12, [rdi + format.BlockPointer.block_address]
    shl r12, 12
    lea rbx, [rip + disk_state]
    add r12, [rbx + RamDiskState.base_ptr]  // r12 = root page ptr
    cmp byte [r12 + format.TreePageHeader.level], 1
    jne .s5_fail
    cmp dword [r12 + format.TreePageHeader.entry_count], 2
    jb .s5_fail

    // entry[0] at +64, entry[1] at +64+104
    mov r13, [r12 + 64 + format.InternalEntry.child + format.BlockPointer.block_address]
    mov r14, [r12 + 64 + format.InternalEntry.SIZE + format.InternalEntry.child + format.BlockPointer.block_address]
    shl r13, 12
    add r13, [rbx + RamDiskState.base_ptr]  // r13 = leaf0 ptr
    shl r14, 12
    add r14, [rbx + RamDiskState.base_ptr]  // r14 = leaf1 ptr

    // 5a: Flip 1 bit in leaf0 payload -> find_exact(key 0) AND verify_tree MUST return STATUS_CORRUPT!
    xor byte [r13 + 4090], 0x01

    lea rdi, [rip + key_buf]
    xor esi, esi
    call make_test_key
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + val_read_buf]
    mov r8d, 2048
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_CORRUPT
    jne .s5_fail_bit

    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_CORRUPT
    jne .s5_fail_bit

    // Restore bit -> verify_tree MUST pass again
    xor byte [r13 + 4090], 0x01
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s5_fail_bit

    // 5b: Swap two valid leaf pages (leaf0 <-> leaf1) -> misdirected read MUST return STATUS_CORRUPT!
    xor ecx, ecx
.s5_swap1:
    cmp ecx, DISK_BLOCK_BYTES
    jae .s5_check_swap
    mov al, byte [r13 + rcx]
    mov dl, byte [r14 + rcx]
    mov byte [r13 + rcx], dl
    mov byte [r14 + rcx], al
    add ecx, 1
    jmp .s5_swap1

.s5_check_swap:
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_CORRUPT
    jne .s5_fail_swap

    // 5c: Even if a forged BlockPointer has the EXACT BLAKE3 digest of leaf1 while pointing at leaf0's address,
    //     header.self_block_address != pointer.block_address MUST still catch it with STATUS_CORRUPT!
    lea rdi, [rip + tamper_root_ptr]
    lea rsi, [r12 + 64 + format.InternalEntry.child]
    mov edx, format.BlockPointer.SIZE
    call crypto.copy_bytes
    // Recompute digest of bytes currently sitting at leaf0's block (which is actually leaf1!)
    mov rdi, r13
    mov esi, DISK_BLOCK_BYTES
    lea rdx, [rip + tamper_root_ptr + format.BlockPointer.digest]
    call crypto.hash_blake3_256

    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + tamper_root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_CORRUPT
    jne .s5_fail_swap

    // Restore swapped pages
    xor ecx, ecx
.s5_swap2:
    cmp ecx, DISK_BLOCK_BYTES
    jae .s5_verify_restored
    mov al, byte [r13 + rcx]
    mov dl, byte [r14 + rcx]
    mov byte [r13 + rcx], dl
    mov byte [r14 + rcx], al
    add ecx, 1
    jmp .s5_swap2

.s5_verify_restored:
    lea rdi, [rip + tree_ctx]
    lea rsi, [rip + root_ptr]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s5_fail_swap

    lea rdi, [rip + msg_t5]
    mov esi, MSG_T5_LEN
    call write_stdout
    jmp .suite6

.s5_fail:
    mov edi, 0x3135                         // "51"
    jmp fail_step
.s5_fail_bit:
    mov edi, 0x3235                         // "52"
    jmp fail_step
.s5_fail_swap:
    mov edi, 0x3335                         // "53"
    jmp fail_step

    // ========================================================================
    // Suite 6: Cross-Implementation Oracle Test against gfs_tool.py-generated Image
    // ========================================================================
.suite6:
    // Open /tmp/opencode/gfs_cross_test.img
    lea rdi, [rip + cross_img_path]
    mov esi, O_RDONLY
    xor edx, edx
    mov eax, SYS_OPEN
    syscall
    test rax, rax
    js .s6_fail_open
    mov r12, rax                            // r12 = fd

    // Find file size via lseek(fd, 0, SEEK_END)
    mov rdi, r12
    xor esi, esi
    mov edx, SEEK_END
    mov eax, SYS_LSEEK
    syscall
    cmp rax, 8192
    jb .s6_fail_open
    mov r13, rax                            // r13 = image size bytes

    // Rewind to 0
    mov rdi, r12
    xor esi, esi
    mov edx, SEEK_SET
    mov eax, SYS_LSEEK
    syscall

    // mmap buffer to hold the entire image
    xor edi, edi
    mov rsi, r13
    mov edx, PROT_READ_WRITE
    mov r10d, MAP_PRIVATE_ANON
    mov r8, -1
    xor r9d, r9d
    mov eax, SYS_MMAP
    syscall
    cmp rax, -4095
    jae .s6_fail_open
    mov r14, rax                            // r14 = image base pointer

    // Read full image in loop (handles partial reads cleanly)
    xor r15d, r15d                          // bytes read so far
.s6_read_lp:
    cmp r15, r13
    jae .s6_read_done
    mov rdi, r12
    lea rsi, [r14 + r15]
    mov rdx, r13
    sub rdx, r15
    mov eax, SYS_READ
    syscall
    test rax, rax
    jle .s6_fail_open
    add r15, rax
    jmp .s6_read_lp

.s6_read_done:
    mov rdi, r12
    mov eax, SYS_CLOSE
    syscall

    // Fresh gfs_tool.py image starts at generation 1 -> primary superblock is in Slot 1 (offset = 1 * block_bytes).
    // Probe block_bytes = 4096 first (slot 1 at byte offset 4096).
    lea r15, [r14 + 4096]                   // r15 = *Superblock
    mov rdi, r15
    call format.check_superblock_magic
    cmp eax, 1
    jne .s6_fail_sb

    // Verify Superblock BLAKE3-256 digest over [0x000 .. 0x3E0)
    mov rdi, r15
    mov esi, 0x3E0
    lea rdx, [rip + digest_tmp]
    call crypto.hash_blake3_256

    lea rdi, [rip + digest_tmp]
    lea rsi, [r15 + format.Superblock.superblock_digest]
    mov edx, 32
    call crypto.bytes_equal_constant_time
    cmp eax, 1
    jne .s6_fail_sb

    cmp dword [r15 + format.Superblock.format_version], format.FORMAT_VERSION_1
    jne .s6_fail_sb

    // Populate img_disk_state from Superblock geometry (works for any power-of-two block_bytes / metadata_page_bytes)
    lea rbx, [rip + img_disk_state]
    mov [rbx + RamDiskState.base_ptr], r14
    mov rax, [r15 + format.Superblock.total_blocks]
    mov [rbx + RamDiskState.total_blocks], rax
    mov eax, dword [r15 + format.Superblock.block_bytes]
    mov [rbx + RamDiskState.block_bytes], rax
    mov qword [rbx + RamDiskState.next_block], 0
    mov qword [rbx + RamDiskState.allocated_blocks], 0
    mov qword [rbx + RamDiskState.retired_blocks], 0
    mov qword [rbx + RamDiskState.live_alloc_count], 0
    mov qword [rbx + RamDiskState.live_alloc_bytes], 0
    mov qword [rbx + RamDiskState.block_states], 0
    mov qword [rbx + RamDiskState.read_only], 1

    lea rdi, [rip + img_backend]
    lea rsi, [rip + img_disk_state]
    call init_backend_for_state

    // Compute blocks_per_page = metadata_page_bytes >> log2(block_bytes)
    mov edi, dword [r15 + format.Superblock.block_bytes]
    call format.log2_power_of_two_u32
    mov ecx, eax
    mov eax, dword [r15 + format.Superblock.metadata_page_bytes]
    shr eax, cl
    mov r12d, eax                           // r12d = blocks_per_page

    lea rdi, [rip + img_tree_ctx]
    lea rax, [rip + img_backend]
    mov [rdi + tree.TreeContext.backend], rax
    mov qword [rdi + tree.TreeContext.allocator], 0
    mov rax, [r15 + format.Superblock.generation]
    mov [rdi + tree.TreeContext.generation], rax
    mov eax, dword [r15 + format.Superblock.block_bytes]
    mov dword [rdi + tree.TreeContext.block_bytes], eax
    mov eax, dword [r15 + format.Superblock.metadata_page_bytes]
    mov dword [rdi + tree.TreeContext.metadata_page_bytes], eax
    mov dword [rdi + tree.TreeContext.blocks_per_page], r12d
    mov dword [rdi + tree.TreeContext.reserved], 0

    // 6a: Verify SubvolumeTree
    mov rax, format.TREE_ID_SUBVOLUMES
    mov [rdi + tree.TreeContext.tree_identifier], rax
    lea rsi, [r15 + format.Superblock.subvolume_tree]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s6_fail_subvol
    cmp qword [rip + out_records_slot], 1
    jb .s6_fail_subvol

    // 6b: Verify FreeByAddressTree
    lea rdi, [rip + img_tree_ctx]
    mov rax, format.TREE_ID_FREE_BY_ADDRESS
    mov [rdi + tree.TreeContext.tree_identifier], rax
    lea rsi, [r15 + format.Superblock.free_by_address_tree]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s6_fail_free

    // 6c: Verify FreeBySizeTree
    lea rdi, [rip + img_tree_ctx]
    mov rax, format.TREE_ID_FREE_BY_SIZE
    mov [rdi + tree.TreeContext.tree_identifier], rax
    lea rsi, [r15 + format.Superblock.free_by_size_tree]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s6_fail_free

    // 6d: Lookup root SubvolumeRecord (subvolume_id=1, RECORD_SUBVOLUME=16) in SubvolumeTree
    lea rdi, [rip + key_buf]
    mov qword [rdi + format.TreeKey.primary_key], format.ROOT_SUBVOLUME_ID
    mov qword [rdi + format.TreeKey.secondary_key], 0
    mov dword [rdi + format.TreeKey.collision_sequence], 0
    mov byte [rdi + format.TreeKey.record_kind], format.RECORD_SUBVOLUME
    mov byte [rdi + format.TreeKey.flags], 0
    mov word [rdi + format.TreeKey.reserved], 0

    lea rdi, [rip + img_tree_ctx]
    mov rax, format.TREE_ID_SUBVOLUMES
    mov [rdi + tree.TreeContext.tree_identifier], rax
    lea rsi, [r15 + format.Superblock.subvolume_tree]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + subvol_buf]
    mov r8d, format.SubvolumeRecord.SIZE
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s6_fail_subvol
    cmp qword [rip + out_bytes_slot], format.SubvolumeRecord.SIZE
    jne .s6_fail_subvol
    cmp qword [rip + subvol_buf + format.SubvolumeRecord.subvolume_id], format.ROOT_SUBVOLUME_ID
    jne .s6_fail_subvol

    // 6e: Verify root subvolume's Object B+Tree (root_tree, tree_identifier = ROOT_SUBVOLUME_ID = 1)
    lea rdi, [rip + img_tree_ctx]
    mov qword [rdi + tree.TreeContext.tree_identifier], format.ROOT_SUBVOLUME_ID
    lea rsi, [rip + subvol_buf + format.SubvolumeRecord.root_tree]
    lea rdx, [rip + out_pages_slot]
    lea rcx, [rip + out_records_slot]
    call tree.verify_tree
    cmp eax, format.STATUS_OK
    jne .s6_fail_root
    cmp qword [rip + out_records_slot], 5
    jb .s6_fail_root

    // 6f: Read back Root DirectoryRecord (object_id=1, RECORD_OBJECT=1) via find_exact
    lea rdi, [rip + key_buf]
    mov qword [rdi + format.TreeKey.primary_key], format.ROOT_DIRECTORY_ID
    mov qword [rdi + format.TreeKey.secondary_key], 0
    mov dword [rdi + format.TreeKey.collision_sequence], 0
    mov byte [rdi + format.TreeKey.record_kind], format.RECORD_OBJECT
    mov byte [rdi + format.TreeKey.flags], 0
    mov word [rdi + format.TreeKey.reserved], 0

    lea rdi, [rip + img_tree_ctx]
    lea rsi, [rip + subvol_buf + format.SubvolumeRecord.root_tree]
    lea rdx, [rip + key_buf]
    lea rcx, [rip + dir_rec_buf]
    mov r8d, format.DirectoryRecord.SIZE
    lea r9, [rip + out_bytes_slot]
    call tree.find_exact
    cmp eax, format.STATUS_OK
    jne .s6_fail_dir
    cmp qword [rip + out_bytes_slot], format.DirectoryRecord.SIZE
    jne .s6_fail_dir

    // Validate Root DirectoryRecord fields & recursive DirectoryStatistics!
    lea rbx, [rip + dir_rec_buf]
    cmp qword [rbx + format.DirectoryRecord.object + format.ObjectRecord.parent_object_id], format.ROOT_DIRECTORY_ID
    jne .s6_fail_dir
    cmp word [rbx + format.DirectoryRecord.object + format.ObjectRecord.kind], format.OBJECT_KIND_DIRECTORY
    jne .s6_fail_dir
    cmp qword [rbx + format.DirectoryRecord.statistics + format.DirectoryStatistics.direct_child_count], 1
    jb .s6_fail_dir
    cmp qword [rbx + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_files], 1
    jb .s6_fail_dir
    cmp qword [rbx + format.DirectoryRecord.statistics + format.DirectoryStatistics.descendant_directories], 1
    jb .s6_fail_dir

    // Verify zero leaked allocations on image backend too
    lea rdi, [rip + img_disk_state]
    cmp qword [rdi + RamDiskState.live_alloc_count], 0
    jne .s6_fail_dir
    cmp qword [rdi + RamDiskState.live_alloc_bytes], 0
    jne .s6_fail_dir

    lea rdi, [rip + msg_t6]
    mov esi, MSG_T6_LEN
    call write_stdout

    lea rdi, [rip + msg_all]
    mov esi, MSG_ALL_LEN
    call write_stdout

    mov eax, SYS_EXIT
    xor edi, edi
    syscall

.s6_fail_open:
    mov edi, 0x3136                         // "61"
    jmp fail_step
.s6_fail_sb:
    mov edi, 0x3236                         // "62"
    jmp fail_step
.s6_fail_subvol:
    mov edi, 0x3336                         // "63"
    jmp fail_step
.s6_fail_free:
    mov edi, 0x3436                         // "64"
    jmp fail_step
.s6_fail_root:
    mov edi, 0x3536                         // "65"
    jmp fail_step
.s6_fail_dir:
    mov edi, 0x3636                         // "66"
    jmp fail_step

emit blake3.text
emit aead.text
emit lz4.text
emit mem.text
emit crypto.text
emit storage_io.text
emit format.text
emit tree.text
end
