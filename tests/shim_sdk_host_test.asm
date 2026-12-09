// user/gfs/tests/shim_sdk_host_test.asm — Native Linux x86_64 Host Unit Test for user/gfs/shim/shim_sdk.asm
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o build/shim_sdk_host_test.o user/gfs/tests/shim_sdk_host_test.asm
//        ld -o build/shim_sdk_host_test build/shim_sdk_host_test.o
// Run:   ./build/shim_sdk_host_test

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto
import "user/gfs/core/format.asm" as format
import "user/gfs/protocol/storage_protocol.asm" as protocol
import "user/gfs/shim/shim_sdk.asm" as shim_sdk

bits 64
export _start

region rodata, alloc, align=8
    name_valid:          byte "document.txt"
    name_utf8:           byte "caf", 0xC3, 0xA9, ".txt"
    name_dot:            byte "."
    name_dotdot:         byte ".."
    name_dot_hidden:     byte ".hidden"
    name_dotdot_cfg:     byte "..config"
    name_slash:          byte "dir/file"
    name_nul:            byte "bad", 0x00, "name"
    name_eight:          byte "eightchr"
    name_nine:           byte "ninebytes"
    name_colon:          byte "bad:colon"
    name_backslash:      byte "bad", 0x5C, "slash"
    name_pipe:           byte "bad|pipe"
    name_clean:          byte "clean_file.bin"

    fmt_fat32:           byte "fat32"
    fmt_long:            byte "custom-distributed-archive-v2"

    entry_notes:         byte "notes.md"
    entry_app:           byte "app"
    entry_long:          byte "very_long_filename_exceeding_frame_space"
    entry_long_prefix16: byte "very_long_filena"
    entry_utf8_cut:      byte "aaaaaa", 0xE2, 0x82, 0xAC
    entry_utf8_prefix6:  byte "aaaaaa"

    msg_pass: byte "[GFS SHIM SDK HOST TEST] ALL 6 CHECKS PASSED (COMPONENT_NAME+128B_MASK, REQ_HEADER, RIGHTS+CAPS, REPLY_HEADER, VOLUME_INFO, PACK_DIR_ENTRY)\n"
    MSG_PASS_LEN = 140
    msg_fail: byte "[GFS SHIM SDK HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 39
end

region bss, alloc, write, nobits, align=16
    vol_info:     reserve u8[protocol.VolumeInfo.SIZE]
    req_hdr:      reserve u8[protocol.MessageHeader.SIZE]
    rep_hdr:      reserve u8[protocol.MessageHeader.SIZE]
    vol_buf:      reserve u8[256]
    dir_buf:      reserve u8[128]
    utf8_dir_buf: reserve u8[48]
    entry_spec:   reserve u8[shim_sdk.DirectoryEntrySpec.SIZE]
    dir_cursor:   reserve u32[2]
    fail_ch:      reserve u8[4]
end

region text, alloc, exec, align=16
    fail_step:
        // rdi = ASCII step character
        lea rsi, [rip + fail_ch]
        mov byte [rsi], dil
        mov byte [rsi + 1], 10
        mov eax, 1                  // sys_write
        mov edi, 2                  // stderr
        lea rsi, [rip + msg_fail]
        mov edx, MSG_FAIL_LEN
        syscall
        mov eax, 1
        mov edi, 2
        lea rsi, [rip + fail_ch]
        mov edx, 2
        syscall
        mov eax, 60                 // sys_exit
        mov edi, 1
        syscall

_start:
    and rsp, -16

    // ========================================================================
    // Test 1: validate_component_name (confinement, limits, 128-bit ASCII mask)
    // ========================================================================
.t1:
    lea rdi, [rip + vol_info]
    mov esi, protocol.VolumeInfo.SIZE
    call crypto.zero_bytes

    lea rbx, [rip + vol_info]
    mov dword [rbx + protocol.VolumeInfo.protocol_version], protocol.PROTOCOL_VERSION
    mov qword [rbx + protocol.VolumeInfo.max_name_bytes], 255
    // Set forbidden_ascii_mask[0]: ':' (58) and '<' (60)
    mov rax, 1
    shl rax, 58
    mov rcx, 1
    shl rcx, 60
    or rax, rcx
    mov [rbx + protocol.VolumeInfo.forbidden_ascii_mask + 0], rax
    // Set forbidden_ascii_mask[1]: '\' (92 -> bit 28) and '|' (124 -> bit 60)
    mov rax, 1
    shl rax, 28
    mov rcx, 1
    shl rcx, 60
    or rax, rcx
    mov [rbx + protocol.VolumeInfo.forbidden_ascii_mask + 8], rax

    // Valid ASCII component name -> STATUS_OK
    lea rdi, [rip + name_valid]
    mov esi, 12
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_OK
    jne .t1_fail

    // Valid UTF-8 multibyte name (bytes >= 128 ignored by ASCII mask) -> STATUS_OK
    lea rdi, [rip + name_utf8]
    mov esi, 9
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_OK
    jne .t1_fail

    // Benign dot-prefixed names ".hidden" and "..config" -> STATUS_OK
    lea rdi, [rip + name_dot_hidden]
    mov esi, 7
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_OK
    jne .t1_fail

    lea rdi, [rip + name_dotdot_cfg]
    mov esi, 8
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_OK
    jne .t1_fail

    // Empty name -> STATUS_INVALID
    lea rdi, [rip + name_valid]
    xor esi, esi
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // Null pointer -> STATUS_INVALID
    xor edi, edi
    mov esi, 4
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // "." and ".." -> STATUS_INVALID
    lea rdi, [rip + name_dot]
    mov esi, 1
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    lea rdi, [rip + name_dotdot]
    mov esi, 2
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // Embedded '/' -> STATUS_INVALID
    lea rdi, [rip + name_slash]
    mov esi, 8
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // Embedded NUL -> STATUS_INVALID
    lea rdi, [rip + name_nul]
    mov esi, 8
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // 128-bit forbidden_ascii_mask low word (':' ASCII 58) -> STATUS_INVALID
    lea rdi, [rip + name_colon]
    mov esi, 9
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // 128-bit forbidden_ascii_mask high word ('\' ASCII 92) -> STATUS_INVALID
    lea rdi, [rip + name_backslash]
    mov esi, 9
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // 128-bit forbidden_ascii_mask high word ('|' ASCII 124) -> STATUS_INVALID
    lea rdi, [rip + name_pipe]
    mov esi, 8
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_INVALID
    jne .t1_fail

    // Clean name with mask active -> STATUS_OK
    lea rdi, [rip + name_clean]
    mov esi, 14
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_OK
    jne .t1_fail

    // max_name_bytes boundary: limit = 8 -> 8 passes, 9 fails STATUS_OUT_OF_RANGE
    lea rbx, [rip + vol_info]
    mov qword [rbx + protocol.VolumeInfo.max_name_bytes], 8

    lea rdi, [rip + name_eight]
    mov esi, 8
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_OK
    jne .t1_fail

    lea rdi, [rip + name_nine]
    mov esi, 9
    lea rdx, [rip + vol_info]
    call shim_sdk.validate_component_name
    cmp eax, format.STATUS_OUT_OF_RANGE
    je .t2
.t1_fail:
    mov edi, '1'
    jmp fail_step

    // ========================================================================
    // Test 2: validate_request_header
    // ========================================================================
.t2:
    lea rdi, [rip + req_hdr]
    mov esi, protocol.MessageHeader.SIZE
    call crypto.zero_bytes

    lea rdi, [rip + req_hdr]
    call protocol.write_protocol_magic

    lea rbx, [rip + req_hdr]
    mov rax, 0x1122334455667788
    mov [rbx + protocol.MessageHeader.request_id], rax
    mov qword [rbx + protocol.MessageHeader.object_id], 42
    mov qword [rbx + protocol.MessageHeader.transaction_id], 7
    mov word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_GET_VOLUME_INFO
    mov word [rbx + protocol.MessageHeader.flags], protocol.MESSAGE_FLAG_INLINE_DATA
    mov dword [rbx + protocol.MessageHeader.payload_bytes], 32

    // Exact valid size (48 + 32 = 80) -> STATUS_OK
    lea rdi, [rip + req_hdr]
    mov esi, 80
    call shim_sdk.validate_request_header
    cmp eax, format.STATUS_OK
    jne .t2_fail

    // Payload exceeds total_message_bytes (48 + 32 > 79) -> STATUS_INVALID
    lea rdi, [rip + req_hdr]
    mov esi, 79
    call shim_sdk.validate_request_header
    cmp eax, format.STATUS_INVALID
    jne .t2_fail

    // Header shorter than 48 bytes -> STATUS_INVALID
    lea rdi, [rip + req_hdr]
    mov esi, 47
    call shim_sdk.validate_request_header
    cmp eax, format.STATUS_INVALID
    jne .t2_fail

    // Reject MESSAGE_FLAG_REPLY on incoming request -> STATUS_INVALID
    lea rbx, [rip + req_hdr]
    mov word [rbx + protocol.MessageHeader.flags], protocol.MESSAGE_FLAG_REPLY
    lea rdi, [rip + req_hdr]
    mov esi, 80
    call shim_sdk.validate_request_header
    cmp eax, format.STATUS_INVALID
    jne .t2_fail
    mov word [rbx + protocol.MessageHeader.flags], 0

    // Overflow guard: payload_bytes = 0xFFFFFFFF -> STATUS_INVALID
    mov dword [rbx + protocol.MessageHeader.payload_bytes], 0xFFFFFFFF
    lea rdi, [rip + req_hdr]
    mov esi, 80
    call shim_sdk.validate_request_header
    cmp eax, format.STATUS_INVALID
    jne .t2_fail
    mov dword [rbx + protocol.MessageHeader.payload_bytes], 32

    // Bad magic byte -> STATUS_INVALID
    mov byte [rbx + 7], '2'
    lea rdi, [rip + req_hdr]
    mov esi, 80
    call shim_sdk.validate_request_header
    cmp eax, format.STATUS_INVALID
    jne .t2_fail
    mov byte [rbx + 7], '1'

    // Null header pointer -> STATUS_INVALID
    xor edi, edi
    mov esi, 80
    call shim_sdk.validate_request_header
    cmp eax, format.STATUS_INVALID
    je .t3
.t2_fail:
    mov edi, '2'
    jmp fail_step

    // ========================================================================
    // Test 3: operation_required_rights, operation_required_capability, access & attenuation
    // ========================================================================
.t3:
    mov edi, protocol.OPERATION_GET_VOLUME_INFO
    call shim_sdk.operation_required_rights
    cmp eax, shim_sdk.RIGHT_INSPECT
    jne .t3_fail

    mov edi, protocol.OPERATION_LIST_DIRECTORY
    call shim_sdk.operation_required_rights
    cmp eax, shim_sdk.RIGHT_ENUMERATE
    jne .t3_fail

    mov edi, protocol.OPERATION_READ_BYTES
    call shim_sdk.operation_required_rights
    cmp eax, shim_sdk.RIGHT_READ
    jne .t3_fail

    mov edi, protocol.OPERATION_WRITE_BYTES
    call shim_sdk.operation_required_rights
    cmp eax, shim_sdk.RIGHT_WRITE
    jne .t3_fail

    mov edi, protocol.OPERATION_FLUSH
    call shim_sdk.operation_required_rights
    cmp eax, shim_sdk.RIGHT_FLUSH
    jne .t3_fail

    mov edi, protocol.OPERATION_TRANSACTION_COMMIT
    call shim_sdk.operation_required_rights
    mov ecx, shim_sdk.RIGHT_WRITE | shim_sdk.RIGHT_FLUSH
    cmp eax, ecx
    jne .t3_fail

    mov edi, 0x9999
    call shim_sdk.operation_required_rights
    cmp eax, 0xFFFFFFFF
    jne .t3_fail

    // Capability matrix checks
    mov edi, protocol.OPERATION_READ_BYTES
    call shim_sdk.operation_required_capability
    test rax, rax
    jnz .t3_fail

    mov edi, protocol.OPERATION_READ_SYMBOLIC_LINK
    call shim_sdk.operation_required_capability
    cmp rax, protocol.CAPABILITY_SYMBOLIC_LINKS_READ
    jne .t3_fail

    mov edi, protocol.OPERATION_WRITE_BYTES
    call shim_sdk.operation_required_capability
    cmp rax, protocol.CAPABILITY_WRITABLE
    jne .t3_fail

    mov edi, protocol.OPERATION_FLUSH
    call shim_sdk.operation_required_capability
    cmp rax, protocol.CAPABILITY_DURABLE_FLUSH
    jne .t3_fail

    mov edi, protocol.OPERATION_TRANSACTION_BEGIN
    call shim_sdk.operation_required_capability
    cmp rax, protocol.CAPABILITY_ATOMIC_TRANSACTION
    jne .t3_fail

    mov edi, protocol.OPERATION_CLONE_RANGE
    call shim_sdk.operation_required_capability
    mov rcx, protocol.CAPABILITY_CLONE_RANGE | protocol.CAPABILITY_WRITABLE
    cmp rax, rcx
    jne .t3_fail

    mov edi, 0x9999
    call shim_sdk.operation_required_capability
    cmp rax, -1
    jne .t3_fail

    // check_operation_access: missing capability -> STATUS_UNSUPPORTED
    mov edi, protocol.OPERATION_WRITE_BYTES
    mov esi, shim_sdk.RIGHT_WRITE | shim_sdk.RIGHT_READ
    xor edx, edx
    call shim_sdk.check_operation_access
    cmp eax, format.STATUS_UNSUPPORTED
    jne .t3_fail

    // check_operation_access: capability present, rights missing -> STATUS_ACCESS_DENIED
    mov edi, protocol.OPERATION_WRITE_BYTES
    mov esi, shim_sdk.RIGHT_READ
    mov edx, protocol.CAPABILITY_WRITABLE
    call shim_sdk.check_operation_access
    cmp eax, format.STATUS_ACCESS_DENIED
    jne .t3_fail

    // check_operation_access: both present -> STATUS_OK
    mov edi, protocol.OPERATION_WRITE_BYTES
    mov esi, shim_sdk.RIGHT_READ | shim_sdk.RIGHT_WRITE
    mov edx, protocol.CAPABILITY_WRITABLE
    call shim_sdk.check_operation_access
    cmp eax, format.STATUS_OK
    jne .t3_fail

    // attenuate_rights: monotonic intersection never amplifies rights
    mov edi, shim_sdk.RIGHT_READ | shim_sdk.RIGHT_INSPECT
    mov esi, shim_sdk.RIGHT_READ | shim_sdk.RIGHT_WRITE | shim_sdk.RIGHT_EXEC
    call shim_sdk.attenuate_rights
    cmp eax, shim_sdk.RIGHT_READ
    je .t4
.t3_fail:
    mov edi, '3'
    jmp fail_step

    // ========================================================================
    // Test 4: write_reply_header
    // ========================================================================
.t4:
    lea rdi, [rip + rep_hdr]
    mov esi, protocol.MessageHeader.SIZE
    call crypto.zero_bytes

    lea rdi, [rip + rep_hdr]
    lea rsi, [rip + req_hdr]
    mov edx, format.STATUS_OK
    mov ecx, 117
    mov r8d, 99
    call shim_sdk.write_reply_header

    lea rdi, [rip + rep_hdr]
    call protocol.check_protocol_magic
    cmp eax, 1
    jne .t4_fail

    lea rbx, [rip + rep_hdr]
    mov rax, 0x1122334455667788
    cmp [rbx + protocol.MessageHeader.request_id], rax
    jne .t4_fail
    cmp qword [rbx + protocol.MessageHeader.object_id], 42
    jne .t4_fail
    cmp qword [rbx + protocol.MessageHeader.transaction_id], 7
    jne .t4_fail
    cmp word [rbx + protocol.MessageHeader.operation], protocol.OPERATION_GET_VOLUME_INFO
    jne .t4_fail
    cmp word [rbx + protocol.MessageHeader.flags], protocol.MESSAGE_FLAG_REPLY
    jne .t4_fail
    cmp dword [rbx + protocol.MessageHeader.status], format.STATUS_OK
    jne .t4_fail
    cmp dword [rbx + protocol.MessageHeader.payload_bytes], 117
    jne .t4_fail
    cmp dword [rbx + protocol.MessageHeader.auxiliary], 99
    je .t5
.t4_fail:
    mov edi, '4'
    jmp fail_step

    // ========================================================================
    // Test 5: encode_volume_info_reply (variable-length UTF-8 format_name)
    // ========================================================================
.t5:
    lea rbx, [rip + vol_info]
    mov dword [rbx + protocol.VolumeInfo.protocol_version], protocol.PROTOCOL_VERSION
    mov word [rbx + protocol.VolumeInfo.profile_tier], 1
    mov qword [rbx + protocol.VolumeInfo.capabilities], protocol.CAPABILITY_WRITABLE | protocol.CAPABILITY_DURABLE_FLUSH
    mov dword [rbx + protocol.VolumeInfo.format_name_bytes], 0

    // Encode "fat32" (5 bytes) -> expects 117 bytes returned
    lea rdi, [rip + vol_info]
    lea rsi, [rip + fmt_fat32]
    mov edx, 5
    lea rcx, [rip + vol_buf]
    mov r8d, 256
    call shim_sdk.encode_volume_info_reply
    cmp eax, 117
    jne .t5_fail

    lea rbx, [rip + vol_buf]
    cmp dword [rbx + protocol.VolumeInfo.format_name_bytes], 5
    jne .t5_fail
    cmp word [rbx + protocol.VolumeInfo.profile_tier], 1
    jne .t5_fail

    lea rdi, [rip + vol_buf + 112]
    lea rsi, [rip + fmt_fat32]
    mov edx, 5
    call crypto.compare_bytes
    test eax, eax
    jnz .t5_fail

    // Encode longer format name (29 bytes) -> expects 141 bytes
    lea rdi, [rip + vol_info]
    lea rsi, [rip + fmt_long]
    mov edx, 29
    lea rcx, [rip + vol_buf]
    mov r8d, 256
    call shim_sdk.encode_volume_info_reply
    cmp eax, 141
    jne .t5_fail

    lea rdi, [rip + vol_buf + 112]
    lea rsi, [rip + fmt_long]
    mov edx, 29
    call crypto.compare_bytes
    test eax, eax
    jnz .t5_fail

    // Capacity too small (116 < 117) -> STATUS_OUT_OF_RANGE
    lea rdi, [rip + vol_info]
    lea rsi, [rip + fmt_fat32]
    mov edx, 5
    lea rcx, [rip + vol_buf]
    mov r8d, 116
    call shim_sdk.encode_volume_info_reply
    cmp eax, format.STATUS_OUT_OF_RANGE
    je .t6
.t5_fail:
    mov edi, '5'
    jmp fail_step

    // ========================================================================
    // Test 6: pack_directory_entry (inline, 8B zero-pad, truncation & UTF-8 boundary)
    // ========================================================================
.t6:
    // Fill dir_buf with 0xCC sentinel to verify zero-padding leaves no uninitialized bytes
    lea rdi, [rip + dir_buf]
    mov esi, 0xCC
    mov edx, 128
    call mem.set

    mov dword [rip + dir_cursor], 0

    // Entry 1: "notes.md" (8 bytes) -> offsets [0..40)
    lea rbx, [rip + entry_spec]
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.object_id], 10
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.entry_cookie], 1001
    lea rax, [rip + entry_notes]
    mov [rbx + shim_sdk.DirectoryEntrySpec.name], rax
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.name_bytes], 8
    mov word [rbx + shim_sdk.DirectoryEntrySpec.kind], protocol.OBJECT_KIND_FILE
    mov word [rbx + shim_sdk.DirectoryEntrySpec.flags], 0

    lea rdi, [rip + dir_buf]
    mov esi, 128
    lea rdx, [rip + dir_cursor]
    lea rcx, [rip + entry_spec]
    call shim_sdk.pack_directory_entry
    cmp eax, format.STATUS_OK
    jne .t6_fail
    cmp dword [rip + dir_cursor], 40
    jne .t6_fail

    lea rbx, [rip + dir_buf]
    cmp qword [rbx + protocol.DirectoryListEntry.object_id], 10
    jne .t6_fail
    cmp qword [rbx + protocol.DirectoryListEntry.name_bytes], 8
    jne .t6_fail
    cmp dword [rbx + protocol.DirectoryListEntry.inline_name_bytes], 8
    jne .t6_fail
    cmp word [rbx + protocol.DirectoryListEntry.flags], 0
    jne .t6_fail

    // Entry 2: "app" (3 bytes) -> offsets [40..80), padding bytes [75..79] must be 0x00
    lea rbx, [rip + entry_spec]
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.object_id], 11
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.entry_cookie], 1002
    lea rax, [rip + entry_app]
    mov [rbx + shim_sdk.DirectoryEntrySpec.name], rax
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.name_bytes], 3
    mov word [rbx + shim_sdk.DirectoryEntrySpec.kind], protocol.OBJECT_KIND_DIRECTORY
    mov word [rbx + shim_sdk.DirectoryEntrySpec.flags], 0

    lea rdi, [rip + dir_buf]
    mov esi, 128
    lea rdx, [rip + dir_cursor]
    lea rcx, [rip + entry_spec]
    call shim_sdk.pack_directory_entry
    cmp eax, format.STATUS_OK
    jne .t6_fail
    cmp dword [rip + dir_cursor], 80
    jne .t6_fail

    lea rbx, [rip + dir_buf + 40]
    cmp dword [rbx + protocol.DirectoryListEntry.inline_name_bytes], 3
    jne .t6_fail
    cmp word [rbx + protocol.DirectoryListEntry.flags], 0
    jne .t6_fail
    // Verify bytes [75..79] were zero-padded (overwriting 0xCC)
    lea rbx, [rip + dir_buf]
    cmp byte [rbx + 75], 0
    jne .t6_fail
    cmp byte [rbx + 79], 0
    jne .t6_fail

    // Entry 3: 40-byte long name into remaining 48 bytes (32B header + 16B inline) -> TRUNCATED!
    lea rbx, [rip + entry_spec]
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.object_id], 12
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.entry_cookie], 1003
    lea rax, [rip + entry_long]
    mov [rbx + shim_sdk.DirectoryEntrySpec.name], rax
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.name_bytes], 40
    mov word [rbx + shim_sdk.DirectoryEntrySpec.kind], protocol.OBJECT_KIND_FILE
    mov word [rbx + shim_sdk.DirectoryEntrySpec.flags], 0

    lea rdi, [rip + dir_buf]
    mov esi, 128
    lea rdx, [rip + dir_cursor]
    lea rcx, [rip + entry_spec]
    call shim_sdk.pack_directory_entry
    cmp eax, format.STATUS_OK
    jne .t6_fail
    cmp dword [rip + dir_cursor], 128
    jne .t6_fail

    lea rbx, [rip + dir_buf + 80]
    cmp qword [rbx + protocol.DirectoryListEntry.object_id], 12
    jne .t6_fail
    cmp qword [rbx + protocol.DirectoryListEntry.entry_cookie], 1003
    jne .t6_fail
    cmp qword [rbx + protocol.DirectoryListEntry.name_bytes], 40
    jne .t6_fail
    cmp dword [rbx + protocol.DirectoryListEntry.inline_name_bytes], 16
    jne .t6_fail
    cmp word [rbx + protocol.DirectoryListEntry.flags], protocol.LIST_ENTRY_FLAG_NAME_TRUNCATED
    jne .t6_fail

    lea rdi, [rip + dir_buf + 112]
    lea rsi, [rip + entry_long_prefix16]
    mov edx, 16
    call crypto.compare_bytes
    test eax, eax
    jnz .t6_fail

    // Entry 4: buffer full (128 == 128) -> STATUS_OUT_OF_RANGE, cursor unchanged
    lea rdi, [rip + dir_buf]
    mov esi, 128
    lea rdx, [rip + dir_cursor]
    lea rcx, [rip + entry_spec]
    call shim_sdk.pack_directory_entry
    cmp eax, format.STATUS_OUT_OF_RANGE
    jne .t6_fail
    cmp dword [rip + dir_cursor], 128
    jne .t6_fail

    // UTF-8 safe truncation: "aaaaaa" + 3-byte '€' (9 bytes) into 40-byte buffer (32B header + 8B space)
    // Must back off to 6 valid UTF-8 bytes ("aaaaaa"), NOT split the 3-byte codepoint!
    mov dword [rip + dir_cursor], 0
    lea rbx, [rip + entry_spec]
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.object_id], 13
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.entry_cookie], 1004
    lea rax, [rip + entry_utf8_cut]
    mov [rbx + shim_sdk.DirectoryEntrySpec.name], rax
    mov qword [rbx + shim_sdk.DirectoryEntrySpec.name_bytes], 9
    mov word [rbx + shim_sdk.DirectoryEntrySpec.kind], protocol.OBJECT_KIND_FILE
    mov word [rbx + shim_sdk.DirectoryEntrySpec.flags], 0

    lea rdi, [rip + utf8_dir_buf]
    mov esi, 40
    lea rdx, [rip + dir_cursor]
    lea rcx, [rip + entry_spec]
    call shim_sdk.pack_directory_entry
    cmp eax, format.STATUS_OK
    jne .t6_fail
    cmp dword [rip + dir_cursor], 40
    jne .t6_fail

    lea rbx, [rip + utf8_dir_buf]
    cmp qword [rbx + protocol.DirectoryListEntry.name_bytes], 9
    jne .t6_fail
    cmp dword [rbx + protocol.DirectoryListEntry.inline_name_bytes], 6
    jne .t6_fail
    cmp word [rbx + protocol.DirectoryListEntry.flags], protocol.LIST_ENTRY_FLAG_NAME_TRUNCATED
    jne .t6_fail

    lea rdi, [rip + utf8_dir_buf + 32]
    lea rsi, [rip + entry_utf8_prefix6]
    mov edx, 6
    call crypto.compare_bytes
    test eax, eax
    jz .all_ok
.t6_fail:
    mov edi, '6'
    jmp fail_step

.all_ok:
    mov eax, 1                      // sys_write
    mov edi, 1                      // stdout
    lea rsi, [rip + msg_pass]
    mov edx, MSG_PASS_LEN
    syscall
    mov eax, 60                     // sys_exit
    xor edi, edi
    syscall

emit blake3.text
emit aead.text
emit lz4.text
emit mem.text
emit crypto.text
emit format.text
emit protocol.text
emit shim_sdk.text
end
