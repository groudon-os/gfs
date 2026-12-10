// user/gfs/core/storage_io.asm — GFS v1 Dual-Arch Indirect Storage & Allocator Dispatch
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, pure integer (`--no-simd`), 0 bytes emitted on import.
// Directly callable from Hydro via `import "user/gfs/core/storage_io.asm" as storage_io`.
// Plain English inside and out. Zero C-isms. Zero arbitrary limits.
// Regions: text

if_arch x86
    bits 64
end

// ============================================================================
// Constants & Frozen Struct Layouts
// ============================================================================

STATUS_OK                 = 0
STATUS_INVALID            = -1
STATUS_UNSUPPORTED        = -11

TIMESTAMP_UNKNOWN         = -9223372036854775808

WRITE_FLAG_NONE           = 0
WRITE_FLAG_FORCE_MEDIA    = 1

// StorageBackend (64 bytes, naturally aligned):
//   Provides block I/O, media flush, discard, dynamic heap allocation, and clock hooks.
struct StorageBackend, layout=c
    context:            u64 // +0x00 opaque backend state pointer passed as arg0 to every hook
    read_blocks_fn:     u64 // +0x08 fn(context, block_address, block_count, destination) -> i32
    write_blocks_fn:    u64 // +0x10 fn(context, block_address, block_count, source, flags) -> i32
    flush_media_fn:     u64 // +0x18 fn(context) -> i32
    discard_blocks_fn:  u64 // +0x20 fn(context, block_address, block_count) -> i32
    allocate_memory_fn: u64 // +0x28 fn(context, byte_count) -> *u8
    free_memory_fn:     u64 // +0x30 fn(context, pointer, byte_count)
    now_nanoseconds_fn: u64 // +0x38 fn(context) -> i64
end
assert StorageBackend.SIZE == 64
assert StorageBackend.context == 0x00
assert StorageBackend.read_blocks_fn == 0x08
assert StorageBackend.write_blocks_fn == 0x10
assert StorageBackend.flush_media_fn == 0x18
assert StorageBackend.discard_blocks_fn == 0x20
assert StorageBackend.allocate_memory_fn == 0x28
assert StorageBackend.free_memory_fn == 0x30
assert StorageBackend.now_nanoseconds_fn == 0x38

// BlockAllocationHooks (32 bytes, naturally aligned):
//   Provides Copy-on-Write block allocation and retirement for B+Tree pages and data extents.
struct BlockAllocationHooks, layout=c
    context:            u64 // +0x00 opaque allocator state pointer passed as arg0 to every hook
    allocate_blocks_fn: u64 // +0x08 fn(context, block_count, out_block_address: *u64) -> i32
    retire_blocks_fn:   u64 // +0x10 fn(context, block_address, block_count) -> i32
    reserved:           u64 // +0x18 reserved zero
end
assert BlockAllocationHooks.SIZE == 32
assert BlockAllocationHooks.context == 0x00
assert BlockAllocationHooks.allocate_blocks_fn == 0x08
assert BlockAllocationHooks.retire_blocks_fn == 0x10
assert BlockAllocationHooks.reserved == 0x18

// ============================================================================
// Machine-Checked Contracts & Hydro Signatures
// ============================================================================

// Callback contracts for indirect StorageBackend / BlockAllocationHooks dispatch.
contract cb_storage_1
    callback
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract cb_storage_2
    callback
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract cb_storage_3
    callback
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract cb_storage_3_void
    callback
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract cb_storage_4
    callback
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract cb_storage_5
    callback
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function read_blocks(backend: *const StorageBackend, block_address: u64, block_count: u64, destination: *u8): i32
contract read_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function write_blocks(backend: *const StorageBackend, block_address: u64, block_count: u64, source: *const u8, flags: u32): i32
contract write_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function flush_media(backend: *const StorageBackend): i32
contract flush_media
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function discard_blocks(backend: *const StorageBackend, block_address: u64, block_count: u64): i32
contract discard_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function allocate_memory(backend: *const StorageBackend, byte_count: u64): *u8
contract allocate_memory
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function free_memory(backend: *const StorageBackend, pointer: *u8, byte_count: u64)
contract free_memory
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function now_nanoseconds(backend: *const StorageBackend): i64
contract now_nanoseconds
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function allocate_extent_blocks(allocator: *const BlockAllocationHooks, block_count: u64, out_block_address: *u64): i32
contract allocate_extent_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// hydro: function retire_extent_blocks(allocator: *const BlockAllocationHooks, block_address: u64, block_count: u64): i32
contract retire_extent_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 272
    stack_net 0
end

// ============================================================================
// Implementation (region text, 0 bytes emitted on import)
// ============================================================================

region text, align=16

    // read_blocks(backend, block_address, block_count, destination) -> i32
    align 4
    read_blocks:
        do
            let backend @ abi.arg0, fn_ptr @ abi.t0, result @ abi.ret0
            if backend == 0 then
                result = STATUS_INVALID
                ret
            end
            fn_ptr = mem64[backend + StorageBackend.read_blocks_fn]
            if fn_ptr == 0 then
                result = STATUS_UNSUPPORTED
                ret
            end
            backend = mem64[backend + StorageBackend.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_4
            end
            ret
        end

    // write_blocks(backend, block_address, block_count, source, flags) -> i32
    align 4
    write_blocks:
        do
            let backend @ abi.arg0, fn_ptr @ abi.t0, result @ abi.ret0
            if backend == 0 then
                result = STATUS_INVALID
                ret
            end
            fn_ptr = mem64[backend + StorageBackend.write_blocks_fn]
            if fn_ptr == 0 then
                result = STATUS_UNSUPPORTED
                ret
            end
            backend = mem64[backend + StorageBackend.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_5
            end
            ret
        end

    // flush_media(backend) -> i32
    align 4
    flush_media:
        do
            let backend @ abi.arg0, fn_ptr @ abi.t0, result @ abi.ret0
            if backend == 0 then
                result = STATUS_INVALID
                ret
            end
            fn_ptr = mem64[backend + StorageBackend.flush_media_fn]
            if fn_ptr == 0 then
                result = STATUS_UNSUPPORTED
                ret
            end
            backend = mem64[backend + StorageBackend.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_1
            end
            ret
        end

    // discard_blocks(backend, block_address, block_count) -> i32
    align 4
    discard_blocks:
        do
            let backend @ abi.arg0, fn_ptr @ abi.t0, result @ abi.ret0
            if backend == 0 then
                result = STATUS_INVALID
                ret
            end
            fn_ptr = mem64[backend + StorageBackend.discard_blocks_fn]
            if fn_ptr == 0 then
                result = STATUS_UNSUPPORTED
                ret
            end
            backend = mem64[backend + StorageBackend.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_3
            end
            ret
        end

    // allocate_memory(backend, byte_count) -> *u8
    align 4
    allocate_memory:
        do
            let backend @ abi.arg0, byte_count @ abi.arg1, fn_ptr @ abi.t0, result @ abi.ret0
            if backend == 0 then
                result = 0
                ret
            end
            if byte_count == 0 then
                result = 0
                ret
            end
            fn_ptr = mem64[backend + StorageBackend.allocate_memory_fn]
            if fn_ptr == 0 then
                result = 0
                ret
            end
            backend = mem64[backend + StorageBackend.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_2
            end
            ret
        end

    // free_memory(backend, pointer, byte_count)
    align 4
    free_memory:
        do
            let backend @ abi.arg0, pointer @ abi.arg1, fn_ptr @ abi.t0
            if backend == 0 then
                ret
            end
            if pointer == 0 then
                ret
            end
            fn_ptr = mem64[backend + StorageBackend.free_memory_fn]
            if fn_ptr == 0 then
                ret
            end
            backend = mem64[backend + StorageBackend.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_3_void
            end
            ret
        end

    // now_nanoseconds(backend) -> i64
    align 4
    now_nanoseconds:
        do
            let backend @ abi.arg0, fn_ptr @ abi.t0, result @ abi.ret0
            if backend == 0 then
                movi @result, TIMESTAMP_UNKNOWN
                ret
            end
            fn_ptr = mem64[backend + StorageBackend.now_nanoseconds_fn]
            if fn_ptr == 0 then
                movi @result, TIMESTAMP_UNKNOWN
                ret
            end
            backend = mem64[backend + StorageBackend.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_1
            end
            ret
        end

    // allocate_extent_blocks(allocator, block_count, out_block_address) -> i32
    align 4
    allocate_extent_blocks:
        do
            let allocator @ abi.arg0, block_count @ abi.arg1, out_address @ abi.arg2
            let fn_ptr @ abi.t0, result @ abi.ret0
            if allocator == 0 then
                result = STATUS_INVALID
                ret
            end
            if block_count == 0 then
                result = STATUS_INVALID
                ret
            end
            if out_address == 0 then
                result = STATUS_INVALID
                ret
            end
            fn_ptr = mem64[allocator + BlockAllocationHooks.allocate_blocks_fn]
            if fn_ptr == 0 then
                result = STATUS_UNSUPPORTED
                ret
            end
            allocator = mem64[allocator + BlockAllocationHooks.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_3
            end
            ret
        end

    // retire_extent_blocks(allocator, block_address, block_count) -> i32
    align 4
    retire_extent_blocks:
        do
            let allocator @ abi.arg0, block_count @ abi.arg2
            let fn_ptr @ abi.t0, result @ abi.ret0
            if allocator == 0 then
                result = STATUS_INVALID
                ret
            end
            if block_count == 0 then
                result = STATUS_OK
                ret
            end
            fn_ptr = mem64[allocator + BlockAllocationHooks.retire_blocks_fn]
            if fn_ptr == 0 then
                result = STATUS_UNSUPPORTED
                ret
            end
            allocator = mem64[allocator + BlockAllocationHooks.context]
            frame save abi.lr, align 16
                invoke_ind @fn_ptr // advise:contract cb_storage_3
            end
            ret
        end

end
