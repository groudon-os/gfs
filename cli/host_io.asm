// user/gfs/cli/host_io.asm — Dual-Arch Zero-Libc Linux Syscall & File-Backed StorageBackend Adapter
// 0 bytes emitted on import, 100% PIC, pure integer (--no-simd), contract-proven on sysv_x64 & aapcs64.
// Directly callable from Hydro via `import "user/gfs/cli/host_io.asm" as io`.

import "std/abi/linux.asm" as sys
import "user/gfs/core/storage_io.asm" as storage_io

if_arch x86
    bits 64
end

// ---- Constants ----
CLOCK_REALTIME         = 0
AT_FDCWD               = sys.AT_FDCWD
DT_UNKNOWN             = sys.DT_UNKNOWN
DT_DIR                 = sys.DT_DIR
DT_REG                 = sys.DT_REG
DT_LNK                 = sys.DT_LNK
ERR_ENOTDIR            = -sys.ENOTDIR
ERR_ELOOP              = -sys.ELOOP

GFS_STATUS_OK            = 0
GFS_STATUS_INVALID       = -1
GFS_STATUS_ACCESS_DENIED = -3
GFS_STATUS_IO_ERROR      = -13

// HostFileDiskState (48 bytes, layout=c):
//   Backing context for file-backed StorageBackend used by gfs-tool.
struct HostFileDiskState, layout=c
    fd:               i64 // +0x00 open Linux file descriptor
    total_blocks:     u64 // +0x08 volume size in blocks
    block_bytes:      u64 // +0x10 logical block size in bytes (4096+)
    read_only:        u64 // +0x18 non-zero if mounted read-only (blocks writes & fsync)
    live_alloc_count: u64 // +0x20 active mmap allocations (leak telemetry)
    live_alloc_bytes: u64 // +0x28 active mmap bytes (leak telemetry)
end
assert HostFileDiskState.SIZE == 48
assert HostFileDiskState.fd == 0x00
assert HostFileDiskState.total_blocks == 0x08
assert HostFileDiskState.block_bytes == 0x10
assert HostFileDiskState.read_only == 0x18
assert HostFileDiskState.live_alloc_count == 0x20
assert HostFileDiskState.live_alloc_bytes == 0x28

// ============================================================================
// Machine-Checked Contracts & Hydro Signatures
// ============================================================================

// hydro: function write_fd(fd: u64, ptr: *const u8, len: u64): i64
contract write_fd
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function read_fd(fd: i64, dst: *u8, len: u64): i64
contract read_fd
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function alloc_anon(byte_count: u64): *u8
contract alloc_anon
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function free_anon(ptr: *u8, byte_count: u64)
contract free_anon
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function open_image_create(path: *const u8, total_bytes: u64): i64
contract open_image_create
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function open_image_readonly(path: *const u8, out_size_bytes: *u64): i64
contract open_image_readonly
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function open_file_ro(dirfd: i64, path: *const u8, nofollow: u64, out_size_bytes: *u64): i64
contract open_file_ro
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function open_file_rw(path: *const u8): i64
contract open_file_rw
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function pread_exact(fd: i64, offset: u64, dst: *u8, len: u64): i64
contract pread_exact
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function pwrite_exact(fd: i64, offset: u64, src: *const u8, len: u64): i64
contract pwrite_exact
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function open_dir_at(dirfd: i64, path: *const u8, nofollow: u64): i64
contract open_dir_at
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function getdents64(dirfd: i64, buf: *u8, cap: u64): i64
contract getdents64
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function close_fd(fd: i64)
contract close_fd
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function mkdir_one(path: *const u8): i64
contract mkdir_one
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function unlink_path(path: *const u8): i64
contract unlink_path
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function get_random_bytes(dst: *u8, len: u64): i64
contract get_random_bytes
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function clock_realtime_ns(): i64
contract clock_realtime_ns
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function bind_file_backend(state: *HostFileDiskState, out_backend: *storage_io.StorageBackend)
contract bind_file_backend
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.t0, flags
    stack_max 0
    stack_net 0
end

contract file_read_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract file_write_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract file_flush_media
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

contract file_discard_blocks
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.ret0, flags
    stack_max 0
    stack_net 0
end

contract file_alloc_mem
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract file_free_mem
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract file_now_ns
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

contract exit_process
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 0
    noreturn
end

// ============================================================================
// Implementation (region text, 0 bytes emitted on import)
// ============================================================================

region text, align=16

    align 4
    write_fd:
        do
            let fd @ abi.s0, cur @ abi.s1, rem @ abi.s2, tot @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                cur := a1
                rem := a2
                tot := a2
                while rem ~= 0 do
                    a0 := fd
                    a1 := cur
                    a2 := rem
                    sys_trap sys.SYS_WRITE
                    if r0 >s 0 then
                        cur += r0
                        rem -= r0
                    elseif r0 == 0 then
                        r0 = -sys.EIO
                        goto .done
                    else
                        t0 = -sys.EINTR
                        if r0 ~= t0 then
                            goto .done
                        end
                    end
                end
                r0 := tot
            .done:
            end
            ret
        end

    // read_fd(fd, dst, len) -> bytes read (>=0, 0 on EOF) or -1 on error
    align 4
    read_fd:
        do
            let fd @ abi.s0, dst @ abi.s1, cap @ abi.s2, total @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                dst := a1
                cap := a2
                total = 0
                while total <u cap do
                    a0 := fd
                    a1 := dst
                    a1 += total
                    a2 := cap
                    a2 -= total
                    sys_trap sys.SYS_READ
                    if r0 >s 0 then
                        total += r0
                    elseif r0 == 0 then
                        goto .ok
                    else
                        t0 = -sys.EINTR
                        if r0 ~= t0 then
                            r0 = -1
                            goto .done
                        end
                    end
                end
            .ok:
                r0 := total
            .done:
            end
            ret
        end

    // alloc_anon(byte_count) -> *u8 or 0
    align 4
    alloc_anon:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            if a0 == 0 then
                r0 = 0
                ret
            end
            a1 := a0
            a0 = 0
            a2 = sys.PROT_READ | sys.PROT_WRITE
            a4 = -1
            a5 = 0
            if_arch x86
                mov r10d, sys.MAP_PRIVATE | sys.MAP_ANONYMOUS
            elseif_arch aarch64
                movi @a3, sys.MAP_PRIVATE | sys.MAP_ANONYMOUS
            end
            sys_trap sys.SYS_MMAP
            movi @t0, -4095
            if r0 >=u t0 then
                r0 = 0
            end
            ret
        end

    // free_anon(ptr, byte_count)
    align 4
    free_anon:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1
            if a0 == 0 then
                ret
            end
            if a1 == 0 then
                ret
            end
            sys_trap sys.SYS_MUNMAP
            ret
        end

    // open_image_create(path, total_bytes) -> fd >= 0 or -1
    // Opens with O_NONBLOCK and verifies S_IFREG before truncating/sizing (never hangs on FIFOs).
    align 4
    open_image_create:
        do
            let fd @ abi.s0, tot @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.s0, abi.s1, locals(st: u8[sys.LinuxStat.SIZE]), align 16
                tot := a1
                a1 := a0
                a0 = sys.AT_FDCWD
                movi @a2, sys.O_RDWR | sys.O_CREAT | sys.O_NONBLOCK
                a3 = 0x1A4 // 0644
                if_arch x86
                    mov r10, @a3
                elseif_arch aarch64
                end
                sys_trap sys.SYS_OPENAT
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                fd := r0

                // Verify regular file before truncating (rejects FIFOs, char/block devs, etc.)
                a0 := fd
                addr_stack @a1, frame.st
                sys_trap sys.SYS_FSTAT
                if r0 <s 0 then
                    goto .close_err
                end
                addr_stack @t0, frame.st
                t1:32 = mem32[t0 + sys.LinuxStat.st_mode]
                movi @a0, sys.S_IFMT
                t1 &= a0
                movi @a0, sys.S_IFREG
                if t1 ~= a0 then
                    goto .close_err
                end

                // Truncate to 0 first so any preexisting bytes are zeroed, then size to tot
                a0 := fd
                a1 = 0
                sys_trap sys.SYS_FTRUNCATE
                if r0 <s 0 then
                    goto .close_err
                end
                a0 := fd
                a1 := tot
                sys_trap sys.SYS_FTRUNCATE
                if r0 <s 0 then
                    goto .close_err
                end
                r0 := fd
                goto .done

            .close_err:
                a0 := fd
                sys_trap sys.SYS_CLOSE
                r0 = -1
            .done:
            end
            ret
        end

    // open_image_readonly(path, out_size_bytes) -> fd >= 0 or -1
    align 4
    open_image_readonly:
        do
            let fd @ abi.s0, out_sz @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.s0, abi.s1, locals(st: u8[sys.LinuxStat.SIZE]), align 16
                out_sz := a1
                a1 := a0
                a0 = sys.AT_FDCWD
                movi @a2, sys.O_RDONLY | sys.O_NONBLOCK
                a3 = 0
                if_arch x86
                    mov r10, @a3
                elseif_arch aarch64
                end
                sys_trap sys.SYS_OPENAT
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                fd := r0

                a0 := fd
                addr_stack @a1, frame.st
                sys_trap sys.SYS_FSTAT
                if r0 <s 0 then
                    goto .close_err
                end
                addr_stack @t0, frame.st
                t1:32 = mem32[t0 + sys.LinuxStat.st_mode]
                movi @a0, sys.S_IFMT
                t1 &= a0
                movi @a0, sys.S_IFREG
                if t1 ~= a0 then
                    goto .close_err
                end
                t1 = mem64[t0 + sys.LinuxStat.st_size]
                if t1 <=s 0 then
                    goto .close_err
                end
                if out_sz ~= 0 then
                    mem64[out_sz] = t1
                end
                r0 := fd
                goto .done

            .close_err:
                a0 := fd
                sys_trap sys.SYS_CLOSE
                r0 = -1
            .done:
            end
            ret
        end

    // open_file_ro(dirfd, path, nofollow, out_size_bytes) -> fd >= 0 or -1
    // Opens with O_NONBLOCK and enforces fstat S_IFREG; when nofollow != 0 also enforces O_NOFOLLOW atomically.
    align 4
    open_file_ro:
        do
            let fd @ abi.s0, out_sz @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.s0, abi.s1, locals(st: u8[sys.LinuxStat.SIZE]), align 16
                out_sz := a3
                t0 := a2
                movi @a2, sys.O_RDONLY | sys.O_NONBLOCK
                if t0 ~= 0 then
                    movi @t1, sys.O_NOFOLLOW
                    a2 |= t1
                end
                a3 = 0
                if_arch x86
                    mov r10, @a3
                elseif_arch aarch64
                end
                sys_trap sys.SYS_OPENAT
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                fd := r0

                a0 := fd
                addr_stack @a1, frame.st
                sys_trap sys.SYS_FSTAT
                if r0 <s 0 then
                    goto .close_err
                end
                addr_stack @t0, frame.st
                t1:32 = mem32[t0 + sys.LinuxStat.st_mode]
                movi @a0, sys.S_IFMT
                t1 &= a0
                movi @a0, sys.S_IFREG
                if t1 ~= a0 then
                    goto .close_err
                end
                t1 = mem64[t0 + sys.LinuxStat.st_size]
                if t1 <s 0 then
                    goto .close_err
                end
                if out_sz ~= 0 then
                    mem64[out_sz] = t1
                end
                r0 := fd
                goto .done

            .close_err:
                a0 := fd
                sys_trap sys.SYS_CLOSE
                r0 = -1
            .done:
            end
            ret
        end

    // open_file_rw(path) -> fd >= 0 or -1
    align 4
    open_file_rw:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0

            a1 := a0
            a0 = sys.AT_FDCWD
            a2 = sys.O_RDWR
            a3 = 0
            if_arch x86
                mov r10, @a3
            elseif_arch aarch64
            end
            sys_trap sys.SYS_OPENAT
            if r0 <s 0 then
                r0 = -1
            end
            ret
        end

    // pread_exact(fd, offset, dst, len) -> 0 on exact success, -1 on error/short EOF
    align 4
    pread_exact:
        do
            let fd @ abi.s0, off @ abi.s1, cur @ abi.s2, rem @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                off := a1
                cur := a2
                rem := a3
                while rem ~= 0 do
                    a0 := fd
                    a1 := cur
                    a2 := rem
                    a3 := off
                    if_arch x86
                        mov r10, @a3
                    elseif_arch aarch64
                    end
                    sys_trap sys.SYS_PREAD64
                    if r0 >s 0 then
                        cur += r0
                        off += r0
                        rem -= r0
                    elseif r0 == 0 then
                        r0 = -1
                        goto .done
                    else
                        t0 = -sys.EINTR
                        if r0 ~= t0 then
                            r0 = -1
                            goto .done
                        end
                    end
                end
                r0 = 0
            .done:
            end
            ret
        end

    // pwrite_exact(fd, offset, src, len) -> 0 on exact success, -1 on error
    align 4
    pwrite_exact:
        do
            let fd @ abi.s0, off @ abi.s1, cur @ abi.s2, rem @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                off := a1
                cur := a2
                rem := a3
                while rem ~= 0 do
                    a0 := fd
                    a1 := cur
                    a2 := rem
                    a3 := off
                    if_arch x86
                        mov r10, @a3
                    elseif_arch aarch64
                    end
                    sys_trap sys.SYS_PWRITE64
                    if r0 >s 0 then
                        cur += r0
                        off += r0
                        rem -= r0
                    elseif r0 == 0 then
                        r0 = -1
                        goto .done
                    else
                        t0 = -sys.EINTR
                        if r0 ~= t0 then
                            r0 = -1
                            goto .done
                        end
                    end
                end
                r0 = 0
            .done:
            end
            ret
        end

    // open_dir_at(dirfd, path, nofollow) -> fd >= 0 or negative errno
    align 4
    open_dir_at:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0

            t0 := a2
            movi @a2, sys.O_RDONLY | sys.O_DIRECTORY | sys.O_NONBLOCK
            if t0 ~= 0 then
                movi @t0, sys.O_NOFOLLOW
                a2 |= t0
            end
            a3 = 0
            if_arch x86
                mov r10, @a3
            elseif_arch aarch64
            end
            sys_trap sys.SYS_OPENAT
            ret
        end

    align 4
    getdents64:
        do
            sys_trap sys.SYS_GETDENTS64
            ret
        end

    align 4
    close_fd:
        do
            let a0 @ abi.arg0
            if a0 >=s 0 then
                sys_trap sys.SYS_CLOSE
            end
            ret
        end

    // mkdir_one(path) -> 0 on success or EEXIST, else -1
    align 4
    mkdir_one:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0

            a1 := a0
            a0 = sys.AT_FDCWD
            a2 = 0x1ED // 0755
            sys_trap sys.SYS_MKDIRAT
            if r0 == 0 then
                ret
            end
            t0 = -sys.EEXIST
            if r0 == t0 then
                r0 = 0
                ret
            end
            r0 = -1
            ret
        end

    // unlink_path(path) -> 0 on success or -errno
    align 4
    unlink_path:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            a1 := a0
            a0 = sys.AT_FDCWD
            a2 = 0
            sys_trap sys.SYS_UNLINKAT
            ret
        end

    // get_random_bytes(dst, len) -> bytes filled or -1
    align 4
    get_random_bytes:
        do
            let cur @ abi.s0, rem @ abi.s1, tot @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, align 16
                cur := a0
                rem := a1
                tot := a1
                while rem ~= 0 do
                    a0 := cur
                    a1 := rem
                    a2 = 0
                    sys_trap sys.SYS_GETRANDOM
                    if r0 >s 0 then
                        cur += r0
                        rem -= r0
                    elseif r0 == 0 then
                        r0 = -1
                        goto .done
                    else
                        t0 = -sys.EINTR
                        if r0 ~= t0 then
                            r0 = -1
                            goto .done
                        end
                    end
                end
                r0 := tot
            .done:
            end
            ret
        end

    // clock_realtime_ns() -> i64 nanoseconds since Unix epoch (or monotonic fallback)
    align 4
    clock_realtime_ns:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame locals(ts_sec: u64, ts_nsec: u64), align 16
                a0 = CLOCK_REALTIME
                addr_stack @a1, frame.ts_sec
                sys_trap sys.SYS_CLOCK_GETTIME
                if r0 <s 0 then
                    a0 = sys.CLOCK_MONOTONIC
                    addr_stack @a1, frame.ts_sec
                    sys_trap sys.SYS_CLOCK_GETTIME
                end
                if r0 <s 0 then
                    r0 = 1
                else
                    t0 = mem64[stack + frame.ts_sec]
                    movi @t1, 1000000000
                    t0 *= t1
                    t1 = mem64[stack + frame.ts_nsec]
                    t0 += t1
                    r0 := t0
                end
            end
            ret
        end

    // ========================================================================
    // File-Backed StorageBackend Callbacks & Binder
    // ========================================================================

    align 4
    bind_file_backend:
        do
            let st @ abi.arg0, be @ abi.arg1, fn_p @ abi.t0
            if be == 0 then
                ret
            end
            mem64[be + storage_io.StorageBackend.context] = st
            addr @fn_p, file_read_blocks
            mem64[be + storage_io.StorageBackend.read_blocks_fn] = fn_p
            addr @fn_p, file_write_blocks
            mem64[be + storage_io.StorageBackend.write_blocks_fn] = fn_p
            addr @fn_p, file_flush_media
            mem64[be + storage_io.StorageBackend.flush_media_fn] = fn_p
            addr @fn_p, file_discard_blocks
            mem64[be + storage_io.StorageBackend.discard_blocks_fn] = fn_p
            addr @fn_p, file_alloc_mem
            mem64[be + storage_io.StorageBackend.allocate_memory_fn] = fn_p
            addr @fn_p, file_free_mem
            mem64[be + storage_io.StorageBackend.free_memory_fn] = fn_p
            addr @fn_p, file_now_ns
            mem64[be + storage_io.StorageBackend.now_nanoseconds_fn] = fn_p
            ret
        end

    // file_read_blocks(ctx, block_address, block_count, destination) -> i32
    align 4
    file_read_blocks:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
                if a0 == 0 then
                    r0 = GFS_STATUS_INVALID
                    goto .done
                end
                if a2 == 0 then
                    r0 = GFS_STATUS_OK
                    goto .done
                end
                // Overflow-safe bounds check: block_address + block_count <= total_blocks
                t0 = mem64[a0 + HostFileDiskState.total_blocks]
                if a1 >u t0 then
                    r0 = GFS_STATUS_IO_ERROR
                    goto .done
                end
                t1 := t0
                t1 -= a1
                if a2 >u t1 then
                    r0 = GFS_STATUS_IO_ERROR
                    goto .done
                end

                t0 = mem64[a0 + HostFileDiskState.block_bytes]
                a1 *= t0                        // byte offset
                a2 *= t0                        // byte length
                t1 := a3                        // dst
                a3 := a2                        // arg3 = len
                a2 := t1                        // arg2 = dst
                a0 = mem64[a0 + HostFileDiskState.fd]
                invoke pread_exact
                if r0 ~= 0 then
                    r0 = GFS_STATUS_IO_ERROR
                else
                    r0 = GFS_STATUS_OK
                end
            .done:
            end
            ret
        end

    // file_write_blocks(ctx, block_address, block_count, source, flags) -> i32
    align 4
    file_write_blocks:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
                if a0 == 0 then
                    r0 = GFS_STATUS_INVALID
                    goto .done
                end
                t0 = mem64[a0 + HostFileDiskState.read_only]
                if t0 ~= 0 then
                    r0 = GFS_STATUS_ACCESS_DENIED
                    goto .done
                end
                if a2 == 0 then
                    r0 = GFS_STATUS_OK
                    goto .done
                end
                t0 = mem64[a0 + HostFileDiskState.total_blocks]
                if a1 >u t0 then
                    r0 = GFS_STATUS_IO_ERROR
                    goto .done
                end
                t1 := t0
                t1 -= a1
                if a2 >u t1 then
                    r0 = GFS_STATUS_IO_ERROR
                    goto .done
                end

                t0 = mem64[a0 + HostFileDiskState.block_bytes]
                a1 *= t0                        // byte offset
                a2 *= t0                        // byte length
                t1 := a3                        // src
                a3 := a2                        // arg3 = len
                a2 := t1                        // arg2 = src
                a0 = mem64[a0 + HostFileDiskState.fd]
                invoke pwrite_exact
                if r0 ~= 0 then
                    r0 = GFS_STATUS_IO_ERROR
                else
                    r0 = GFS_STATUS_OK
                end
            .done:
            end
            ret
        end

    // file_flush_media(ctx) -> i32
    align 4
    file_flush_media:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            if a0 == 0 then
                r0 = GFS_STATUS_INVALID
                ret
            end
            t0 = mem64[a0 + HostFileDiskState.read_only]
            if t0 ~= 0 then
                r0 = GFS_STATUS_OK
                ret
            end
            a0 = mem64[a0 + HostFileDiskState.fd]
            sys_trap sys.SYS_FSYNC
            if r0 <s 0 then
                r0 = GFS_STATUS_IO_ERROR
            else
                r0 = GFS_STATUS_OK
            end
            ret
        end

    // file_discard_blocks(ctx, block_address, block_count) -> i32
    align 4
    file_discard_blocks:
        do
            let r0 @ abi.ret0
            r0 = GFS_STATUS_OK
            ret
        end

    // file_alloc_mem(ctx, byte_count) -> *u8
    align 4
    file_alloc_mem:
        do
            let ctx @ abi.s0, sz @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, align 16
                ctx := a0
                sz := a1
                if sz == 0 then
                    r0 = 0
                    goto .done
                end
                a0 := sz
                invoke alloc_anon
                if r0 ~= 0 then
                    if ctx ~= 0 then
                        t0 = mem64[ctx + HostFileDiskState.live_alloc_count]
                        t0 += 1
                        mem64[ctx + HostFileDiskState.live_alloc_count] = t0
                        t0 = mem64[ctx + HostFileDiskState.live_alloc_bytes]
                        t0 += sz
                        mem64[ctx + HostFileDiskState.live_alloc_bytes] = t0
                    end
                end
            .done:
            end
            ret
        end

    // file_free_mem(ctx, ptr, byte_count)
    align 4
    file_free_mem:
        do
            let ctx @ abi.s0, sz @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, align 16
                ctx := a0
                sz := a2
                if a1 == 0 then
                    goto .done
                end
                a0 := a1
                a1 := sz
                invoke free_anon
                if ctx ~= 0 then
                    t0 = mem64[ctx + HostFileDiskState.live_alloc_count]
                    if t0 ~= 0 then
                        t0 -= 1
                        mem64[ctx + HostFileDiskState.live_alloc_count] = t0
                    end
                    t0 = mem64[ctx + HostFileDiskState.live_alloc_bytes]
                    if t0 >=u sz then
                        t0 -= sz
                        mem64[ctx + HostFileDiskState.live_alloc_bytes] = t0
                    end
                end
            .done:
            end
            ret
        end

    // file_now_ns(ctx) -> i64
    align 4
    file_now_ns:
        do
            frame save abi.lr, align 16
                invoke clock_realtime_ns
            end
            ret
        end

    align 4
    exit_process:
        do
            sys_trap sys.SYS_EXIT_GROUP
        end
end
