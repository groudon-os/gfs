// user/gfs/tests/crypto_host_test.asm — Native Linux x86_64 Host Unit Test for user/gfs/core/crypto.asm
// Build: .kyogre-pinned/kyogre build --target sysv_x64 --emit obj -I . -o build/gfs_crypto_host_test.o user/gfs/tests/crypto_host_test.asm
//        ld -o build/gfs_crypto_host_test build/gfs_crypto_host_test.o
// Run:   ./build/gfs_crypto_host_test

import "std/crypto/blake3.asm" as blake3
import "std/crypto/chacha20_poly1305.asm" as aead
import "std/compress/lz4.asm" as lz4
import "std/mem.asm" as mem
import "user/gfs/core/crypto.asm" as crypto

bits 64
export _start

region rodata, alloc, align=8
    // ---- Official BLAKE3-256 Test Vectors ----
    str_abc:
        byte "abc"
    str_hello_txt:
        byte "hello.txt"

    // BLAKE3("") = af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262
    exp_b3_empty:
        byte 0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6
        byte 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9, 0x49
        byte 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7
        byte 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f, 0x32, 0x62

    // BLAKE3("abc") = 6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85
    exp_b3_abc:
        byte 0x64, 0x37, 0xb3, 0xac, 0x38, 0x46, 0x51, 0x33
        byte 0xff, 0xb6, 0x3b, 0x75, 0x27, 0x3a, 0x8d, 0xb5
        byte 0x48, 0xc5, 0x58, 0x46, 0x5d, 0x79, 0xdb, 0x03
        byte 0xfd, 0x35, 0x9c, 0x6c, 0xd5, 0xbd, 0x9d, 0x85

    // BLAKE3(bytes(i % 251 for i in range(2048))) — 2 full chunks + Merkle parent merge
    exp_b3_2048:
        byte 0xe7, 0x76, 0xb6, 0x02, 0x8c, 0x7c, 0xd2, 0x2a
        byte 0x4d, 0x0b, 0xa1, 0x82, 0xa8, 0xbf, 0x62, 0x20
        byte 0x5d, 0x2e, 0xf5, 0x76, 0x46, 0x7e, 0x83, 0x8e
        byte 0xd6, 0xf2, 0x52, 0x9b, 0x85, 0xfb, 0xa2, 0x4a

    // BLAKE3(bytes(i % 251 for i in range(2500))) — 3 chunks (2 full + 452B tail) + Merkle tree
    exp_b3_2500:
        byte 0x95, 0xe8, 0x09, 0x95, 0x4e, 0xbd, 0xd8, 0x62
        byte 0xde, 0xbe, 0xb3, 0x47, 0xd5, 0x71, 0x5c, 0x09
        byte 0xe7, 0x3d, 0x15, 0x0c, 0xd0, 0x70, 0x4d, 0x4b
        byte 0xbd, 0x83, 0x49, 0x93, 0xa7, 0x30, 0xe2, 0xff

    // Official BLAKE3 keyed test key (32 bytes): "whats the Elvish word for friend"
    key_elvish:
        byte "whats the Elvish word for friend"

    // BLAKE3_KEYED(key_elvish, "") = 92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26
    exp_b3_keyed_empty:
        byte 0x92, 0xb2, 0xb7, 0x56, 0x04, 0xed, 0x3c, 0x76
        byte 0x1f, 0x9d, 0x6f, 0x62, 0x39, 0x2c, 0x8a, 0x92
        byte 0x27, 0xad, 0x0e, 0xa3, 0xf0, 0x95, 0x73, 0xe7
        byte 0x83, 0xf1, 0x49, 0x8a, 0x4e, 0xd6, 0x0d, 0x26

    // BLAKE3_KEYED(key_elvish, pattern_2500) = 2d5b3738e990fc173df66ce4606e09b41396a2c16f6b131cebf13cfc1346f629
    exp_b3_keyed_2500:
        byte 0x2d, 0x5b, 0x37, 0x38, 0xe9, 0x90, 0xfc, 0x17
        byte 0x3d, 0xf6, 0x6c, 0xe4, 0x60, 0x6e, 0x09, 0xb4
        byte 0x13, 0x96, 0xa2, 0xc1, 0x6f, 0x6b, 0x13, 0x1c
        byte 0xeb, 0xf1, 0x3c, 0xfc, 0x13, 0x46, 0xf6, 0x29

    // ---- Official RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD Test Vector ----
    rfc_key:
        byte 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87
        byte 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f
        byte 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97
        byte 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    rfc_nonce:
        byte 0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43
        byte 0x44, 0x45, 0x46, 0x47
    rfc_aad:
        byte 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3
        byte 0xc4, 0xc5, 0xc6, 0xc7
    rfc_plaintext:
        byte "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    rfc_exp_ciphertext:
        byte 0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb
        byte 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2
        byte 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe
        byte 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6
        byte 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12
        byte 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b
        byte 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29
        byte 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36
        byte 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c
        byte 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58
        byte 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94
        byte 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc
        byte 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d
        byte 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b
        byte 0x61, 0x16
    rfc_exp_tag:
        byte 0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a
        byte 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91

    // ---- GFS v1 Per-Block BLAKE3 KDF Test Vector ----
    kdf_master_key:
        byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
        byte 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
        byte 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17
        byte 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    kdf_salt16:
        byte 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7
        byte 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf
    kdf_exp_subkey32:
        byte 0x28, 0xd7, 0xf5, 0x27, 0xe0, 0x61, 0xb6, 0xda
        byte 0xa6, 0x69, 0xa7, 0x50, 0x99, 0xa4, 0x1b, 0x92
        byte 0xc1, 0xd3, 0xe2, 0xd1, 0xfe, 0xba, 0x00, 0xff
        byte 0xd2, 0xda, 0x44, 0xa0, 0xa4, 0x14, 0xf1, 0xd1
    kdf_exp_nonce12:
        byte 0x1f, 0x8f, 0x8e, 0xda, 0x34, 0x99, 0xea, 0x52
        byte 0xb9, 0xe0, 0x7e, 0x8b

    // ---- Byte Compare Unsigned Ordering Vectors ----
    cmp_lo:
        byte 0x10, 0x20, 0x7f, 0x40
    cmp_hi:
        byte 0x10, 0x20, 0x80, 0x40

    hex_digits:
        byte "0123456789abcdef"

    lbl_vec1: byte "[GFS CRYPTO] hash_keyed_u64(0x0102030405060708, \"hello.txt\") = 0x"
    LBL_VEC1_LEN = 65
    lbl_vec2: byte "[GFS CRYPTO] hash_keyed_u64(0x1122334455667788, \"hello.txt\") = 0x"
    LBL_VEC2_LEN = 65
    lbl_vec3: byte "[GFS CRYPTO] hash_keyed_u64(0x0102030405060708, \"\")          = 0x"
    LBL_VEC3_LEN = 65
    lbl_vec4: byte "[GFS CRYPTO] hash_keyed_u64(0x0102030405060708, pat_2500B)   = 0x"
    LBL_VEC4_LEN = 65

    msg_pass: byte "[GFS CRYPTO HOST TEST] ALL 9 CHECKS PASSED (BLAKE3_256, KEYED_BLAKE3, KEYED_U64, LZ4, RFC8439_AEAD, BLOCK_KDF, TAMPER, MEM)\n"
    MSG_PASS_LEN = 124
    msg_fail: byte "[GFS CRYPTO HOST TEST] FAIL at step: "
    MSG_FAIL_LEN = 37
end

region bss, alloc, write, nobits, align=16
    digest_buf:   reserve u8[32]
    pattern_buf:  reserve u8[2500]
    lz4_src:      reserve u8[4096]
    lz4_comp:     reserve u8[4608]
    lz4_decomp:   reserve u8[4096]
    lz4_scratch:  reserve u8[crypto.LZ4_SCRATCH_BYTES]
    aead_req:     reserve u8[crypto.AeadRequest.SIZE]
    aead_plain:   reserve u8[256]
    aead_cipher:  reserve u8[256]
    aead_open:    reserve u8[256]
    aead_aad:     reserve u8[32]
    aead_tag:     reserve u8[16]
    subkey_a:     reserve u8[32]
    nonce_a:      reserve u8[12]
    subkey_b:     reserve u8[32]
    nonce_b:      reserve u8[12]
    mem_src:      reserve u8[160]
    mem_dst:      reserve u8[160]
    hex_line:     reserve u8[24]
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

    // print_hex_u64_line(rdi=label_ptr, rsi=label_len, rdx=value_u64)
    print_hex_u64_line:
        push rbx
        push r12
        mov r12, rdx

        // Write label
        mov eax, 1
        mov rdx, rsi
        mov rsi, rdi
        mov edi, 1
        syscall

        // Format 16 hex digits + '\n' into hex_line
        lea rdi, [rip + hex_line]
        lea rbx, [rip + hex_digits]
        mov ecx, 16
    .hex_lp:
        rol r12, 4
        mov eax, r12d
        and eax, 0x0f
        mov al, byte [rbx + rax]
        mov byte [rdi], al
        add rdi, 1
        sub ecx, 1
        jnz .hex_lp
        mov byte [rdi], 10

        mov eax, 1
        mov edi, 1
        lea rsi, [rip + hex_line]
        mov edx, 17
        syscall

        pop r12
        pop rbx
        ret

_start:
    and rsp, -16

    // Populate 2500-byte official BLAKE3 test pattern: pattern_buf[i] = i % 251
    lea rbx, [rip + pattern_buf]
    xor ecx, ecx
    xor edx, edx
.mk_pat:
    cmp ecx, 2500
    jae .t1
    mov byte [rbx + rcx], dl
    add edx, 1
    cmp edx, 251
    jb .mk_pat_next
    xor edx, edx
.mk_pat_next:
    add ecx, 1
    jmp .mk_pat

.t1:
    // ---- Test 1: Official BLAKE3-256 empty "" (with NULL data pointer, 0 bytes) ----
    xor edi, edi
    xor esi, esi
    lea rdx, [rip + digest_buf]
    call crypto.hash_blake3_256

    lea rdi, [rip + digest_buf]
    lea rsi, [rip + exp_b3_empty]
    mov edx, 32
    call crypto.compare_bytes
    test eax, eax
    jz .t2
    mov edi, '1'
    jmp fail_step

.t2:
    // ---- Test 2: Official BLAKE3-256 "abc" ----
    lea rdi, [rip + str_abc]
    mov esi, 3
    lea rdx, [rip + digest_buf]
    call crypto.hash_blake3_256

    lea rdi, [rip + digest_buf]
    lea rsi, [rip + exp_b3_abc]
    mov edx, 32
    call crypto.compare_bytes
    test eax, eax
    jz .t3
    mov edi, '2'
    jmp fail_step

.t3:
    // ---- Test 3: Official BLAKE3-256 multi-chunk (>1024B: 2048B and 2500B) ----
    lea rdi, [rip + pattern_buf]
    mov esi, 2048
    lea rdx, [rip + digest_buf]
    call crypto.hash_blake3_256

    lea rdi, [rip + digest_buf]
    lea rsi, [rip + exp_b3_2048]
    mov edx, 32
    call crypto.compare_bytes
    test eax, eax
    jnz .t3_fail

    lea rdi, [rip + pattern_buf]
    mov esi, 2500
    lea rdx, [rip + digest_buf]
    call crypto.hash_blake3_256

    lea rdi, [rip + digest_buf]
    lea rsi, [rip + exp_b3_2500]
    mov edx, 32
    call crypto.compare_bytes
    test eax, eax
    jz .t4
.t3_fail:
    mov edi, '3'
    jmp fail_step

.t4:
    // ---- Test 4: Official BLAKE3-256 keyed hash (empty + 2500B multi-chunk) ----
    lea rdi, [rip + key_elvish]
    xor esi, esi
    xor edx, edx
    lea rcx, [rip + digest_buf]
    call crypto.hash_blake3_keyed_256

    lea rdi, [rip + digest_buf]
    lea rsi, [rip + exp_b3_keyed_empty]
    mov edx, 32
    call crypto.compare_bytes
    test eax, eax
    jnz .t4_fail

    lea rdi, [rip + key_elvish]
    lea rsi, [rip + pattern_buf]
    mov edx, 2500
    lea rcx, [rip + digest_buf]
    call crypto.hash_blake3_keyed_256

    lea rdi, [rip + digest_buf]
    lea rsi, [rip + exp_b3_keyed_2500]
    mov edx, 32
    call crypto.compare_bytes
    test eax, eax
    jz .t5
.t4_fail:
    mov edi, '4'
    jmp fail_step

.t5:
    // ---- Test 5: hash_keyed_u64 determinism, salt sensitivity & frozen GFS v1 vectors ----
    mov rdi, 0x0102030405060708
    lea rsi, [rip + str_hello_txt]
    mov edx, 9
    call crypto.hash_keyed_u64
    mov r12, rax

    // Determinism check: calling again yields identical u64
    mov rdi, 0x0102030405060708
    lea rsi, [rip + str_hello_txt]
    mov edx, 9
    call crypto.hash_keyed_u64
    cmp rax, r12
    jne .t5_fail

    // Match official keyed BLAKE3 vector: 0xd324acc8d3e3b4e6
    mov rbx, 0xd324acc8d3e3b4e6
    cmp r12, rbx
    jne .t5_fail

    lea rdi, [rip + lbl_vec1]
    mov esi, LBL_VEC1_LEN
    mov rdx, r12
    call print_hex_u64_line

    // Salt sensitivity: different salt -> different hash (0xdc90665bf9f651a1)
    mov rdi, 0x1122334455667788
    lea rsi, [rip + str_hello_txt]
    mov edx, 9
    call crypto.hash_keyed_u64
    mov r13, rax
    cmp r13, r12
    je .t5_fail
    mov rbx, 0xdc90665bf9f651a1
    cmp r13, rbx
    jne .t5_fail

    lea rdi, [rip + lbl_vec2]
    mov esi, LBL_VEC2_LEN
    mov rdx, r13
    call print_hex_u64_line

    // Empty name with salt1 -> 0x4a2009660b469c52
    mov rdi, 0x0102030405060708
    xor esi, esi
    xor edx, edx
    call crypto.hash_keyed_u64
    mov r14, rax
    cmp r14, r12
    je .t5_fail
    mov rbx, 0x4a2009660b469c52
    cmp r14, rbx
    jne .t5_fail

    lea rdi, [rip + lbl_vec3]
    mov esi, LBL_VEC3_LEN
    mov rdx, r14
    call print_hex_u64_line

    // Multi-chunk 2500B with salt1 -> 0x95641d5ae821afde
    mov rdi, 0x0102030405060708
    lea rsi, [rip + pattern_buf]
    mov edx, 2500
    call crypto.hash_keyed_u64
    mov r15, rax
    mov rbx, 0x95641d5ae821afde
    cmp r15, rbx
    jne .t5_fail

    lea rdi, [rip + lbl_vec4]
    mov esi, LBL_VEC4_LEN
    mov rdx, r15
    call print_hex_u64_line
    jmp .t6
.t5_fail:
    mov edi, '5'
    jmp fail_step

.t6:
    // ---- Test 6: LZ4 compress_bound + compress_lz4 + decompress_lz4 round-trip & bounds ----
    mov edi, 4096
    call crypto.lz4_compress_bound
    cmp rax, 4096
    jb .t6_fail
    cmp rax, 4608
    ja .t6_fail

    // Fill 4096-byte compressible block (128 repetitions of a 32-byte structured record)
    lea rbx, [rip + lz4_src]
    xor ecx, ecx
.mk_lz4:
    cmp ecx, 4096
    jae .run_lz4
    mov eax, ecx
    and eax, 31
    add eax, 0x41
    mov byte [rbx + rcx], al
    add ecx, 1
    jmp .mk_lz4

.run_lz4:
    lea rdi, [rip + lz4_src]
    mov esi, 4096
    lea rdx, [rip + lz4_comp]
    mov ecx, 4608
    lea r8, [rip + lz4_scratch]
    call crypto.compress_lz4
    // rax = written_bytes, rdx = ok (1)
    cmp rdx, 1
    jne .t6_fail
    test rax, rax
    jz .t6_fail
    cmp rax, 1024                   // repeating 32-byte pattern must compress well below 1 KiB
    jae .t6_fail
    mov r12, rax                    // save compressed length

    lea rdi, [rip + lz4_decomp]
    mov esi, 4096
    call crypto.zero_bytes

    lea rdi, [rip + lz4_comp]
    mov rsi, r12
    lea rdx, [rip + lz4_decomp]
    mov ecx, 4096
    call crypto.decompress_lz4
    cmp rdx, 1
    jne .t6_fail
    cmp rax, 4096
    jne .t6_fail

    lea rdi, [rip + lz4_src]
    lea rsi, [rip + lz4_decomp]
    mov edx, 4096
    call crypto.compare_bytes
    test eax, eax
    jnz .t6_fail

    // Negative test: destination capacity too small -> ok == 0
    lea rdi, [rip + lz4_comp]
    mov rsi, r12
    lea rdx, [rip + lz4_decomp]
    mov ecx, 8
    call crypto.decompress_lz4
    test rdx, rdx
    jnz .t6_fail

    // Empty input round-trip -> (0, 1)
    lea rdi, [rip + lz4_src]
    xor esi, esi
    lea rdx, [rip + lz4_comp]
    mov ecx, 64
    lea r8, [rip + lz4_scratch]
    call crypto.compress_lz4
    cmp rdx, 1
    jne .t6_fail
    test rax, rax
    jz .t7
.t6_fail:
    mov edi, '6'
    jmp fail_step

.t7:
    // ---- Test 7: Official RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD seal & open ----
    lea rdi, [rip + aead_req]
    lea rax, [rip + rfc_key]
    mov [rdi + crypto.AeadRequest.key], rax
    lea rax, [rip + rfc_nonce]
    mov [rdi + crypto.AeadRequest.nonce], rax
    lea rax, [rip + rfc_aad]
    mov [rdi + crypto.AeadRequest.associated_data], rax
    mov qword [rdi + crypto.AeadRequest.associated_bytes], 12
    lea rax, [rip + rfc_plaintext]
    mov [rdi + crypto.AeadRequest.input], rax
    lea rax, [rip + aead_cipher]
    mov [rdi + crypto.AeadRequest.output], rax
    mov qword [rdi + crypto.AeadRequest.byte_count], 114
    lea rax, [rip + aead_tag]
    mov [rdi + crypto.AeadRequest.tag], rax
    call crypto.seal_aead
    cmp eax, crypto.RESULT_OK
    jne .t7_fail

    // Verify ciphertext matches RFC 8439 byte-for-byte
    lea rdi, [rip + aead_cipher]
    lea rsi, [rip + rfc_exp_ciphertext]
    mov edx, 114
    call crypto.compare_bytes
    test eax, eax
    jnz .t7_fail

    // Verify tag matches RFC 8439 byte-for-byte
    lea rdi, [rip + aead_tag]
    lea rsi, [rip + rfc_exp_tag]
    mov edx, 16
    call crypto.bytes_equal_constant_time
    cmp eax, 1
    jne .t7_fail

    // Open RFC 8439 ciphertext -> must recover exact plaintext
    lea rdi, [rip + aead_req]
    lea rax, [rip + aead_cipher]
    mov [rdi + crypto.AeadRequest.input], rax
    lea rax, [rip + aead_open]
    mov [rdi + crypto.AeadRequest.output], rax
    call crypto.open_aead
    cmp eax, crypto.RESULT_OK
    jne .t7_fail

    lea rdi, [rip + aead_open]
    lea rsi, [rip + rfc_plaintext]
    mov edx, 114
    call crypto.compare_bytes
    test eax, eax
    jz .t8
.t7_fail:
    mov edi, '7'
    jmp fail_step

.t8:
    // ---- Test 8: derive_block_cipher_material + seal/open + 1-bit ciphertext/AAD/tag tamper ----
    lea rdi, [rip + kdf_master_key]
    lea rsi, [rip + kdf_salt16]
    mov edx, 42
    lea rcx, [rip + subkey_a]
    lea r8, [rip + nonce_a]
    call crypto.derive_block_cipher_material
    cmp eax, crypto.RESULT_OK
    jne .t8_fail

    // Verify exact derived subkey32 and nonce12 against BLAKE3 keyed XOF reference
    lea rdi, [rip + subkey_a]
    lea rsi, [rip + kdf_exp_subkey32]
    mov edx, 32
    call crypto.compare_bytes
    test eax, eax
    jnz .t8_fail

    lea rdi, [rip + nonce_a]
    lea rsi, [rip + kdf_exp_nonce12]
    mov edx, 12
    call crypto.compare_bytes
    test eax, eax
    jnz .t8_fail

    // Generation sensitivity: birth_generation=43 must produce distinct subkey & nonce
    lea rdi, [rip + kdf_master_key]
    lea rsi, [rip + kdf_salt16]
    mov edx, 43
    lea rcx, [rip + subkey_b]
    lea r8, [rip + nonce_b]
    call crypto.derive_block_cipher_material
    cmp eax, crypto.RESULT_OK
    jne .t8_fail

    lea rdi, [rip + subkey_a]
    lea rsi, [rip + subkey_b]
    mov edx, 32
    call crypto.bytes_equal_constant_time
    test eax, eax
    jnz .t8_fail

    // Prepare 256-byte plaintext and 32-byte AAD
    lea rbx, [rip + aead_plain]
    xor ecx, ecx
.mk_pt:
    cmp ecx, 256
    jae .mk_aad
    mov eax, ecx
    xor eax, 0x5a
    mov byte [rbx + rcx], al
    add ecx, 1
    jmp .mk_pt
.mk_aad:
    lea rbx, [rip + aead_aad]
    xor ecx, ecx
.mk_aad_lp:
    cmp ecx, 32
    jae .run_aead
    mov eax, ecx
    add eax, 0x10
    mov byte [rbx + rcx], al
    add ecx, 1
    jmp .mk_aad_lp

.run_aead:
    lea rdi, [rip + aead_req]
    lea rax, [rip + subkey_a]
    mov [rdi + crypto.AeadRequest.key], rax
    lea rax, [rip + nonce_a]
    mov [rdi + crypto.AeadRequest.nonce], rax
    lea rax, [rip + aead_aad]
    mov [rdi + crypto.AeadRequest.associated_data], rax
    mov qword [rdi + crypto.AeadRequest.associated_bytes], 32
    lea rax, [rip + aead_plain]
    mov [rdi + crypto.AeadRequest.input], rax
    lea rax, [rip + aead_cipher]
    mov [rdi + crypto.AeadRequest.output], rax
    mov qword [rdi + crypto.AeadRequest.byte_count], 256
    lea rax, [rip + aead_tag]
    mov [rdi + crypto.AeadRequest.tag], rax
    call crypto.seal_aead
    cmp eax, crypto.RESULT_OK
    jne .t8_fail

    // Ciphertext must differ from plaintext
    lea rdi, [rip + aead_plain]
    lea rsi, [rip + aead_cipher]
    mov edx, 256
    call crypto.bytes_equal_constant_time
    test eax, eax
    jnz .t8_fail

    // Clean open must succeed and match plaintext
    lea rdi, [rip + aead_req]
    lea rax, [rip + aead_cipher]
    mov [rdi + crypto.AeadRequest.input], rax
    lea rax, [rip + aead_open]
    mov [rdi + crypto.AeadRequest.output], rax
    call crypto.open_aead
    cmp eax, crypto.RESULT_OK
    jne .t8_fail

    lea rdi, [rip + aead_plain]
    lea rsi, [rip + aead_open]
    mov edx, 256
    call crypto.compare_bytes
    test eax, eax
    jnz .t8_fail

    // 1-bit ciphertext tamper MUST fail with RESULT_AUTH_FAILED (-10) and zero output!
    lea rax, [rip + aead_cipher]
    xor byte [rax + 17], 0x01
    lea rdi, [rip + aead_req]
    call crypto.open_aead
    cmp eax, crypto.RESULT_AUTH_FAILED
    jne .t8_fail
    // Verify aead_open was scrubbed to zero on failure
    lea rbx, [rip + aead_open]
    xor ecx, ecx
.chk_ct_zero:
    cmp ecx, 256
    jae .restore_ct
    cmp byte [rbx + rcx], 0
    jne .t8_fail
    add ecx, 1
    jmp .chk_ct_zero
.restore_ct:
    lea rax, [rip + aead_cipher]
    xor byte [rax + 17], 0x01

    // 1-bit AAD tamper MUST fail with RESULT_AUTH_FAILED (-10) and zero output!
    lea rdi, [rip + aead_open]
    lea rsi, [rip + aead_plain]
    mov edx, 256
    call crypto.copy_bytes
    lea rax, [rip + aead_aad]
    xor byte [rax + 5], 0x08
    lea rdi, [rip + aead_req]
    call crypto.open_aead
    cmp eax, crypto.RESULT_AUTH_FAILED
    jne .t8_fail
    lea rbx, [rip + aead_open]
    cmp byte [rbx + 0], 0
    jne .t8_fail
    cmp byte [rbx + 255], 0
    jne .t8_fail
    lea rax, [rip + aead_aad]
    xor byte [rax + 5], 0x08

    // 1-bit tag tamper MUST fail with RESULT_AUTH_FAILED (-10)!
    lea rax, [rip + aead_tag]
    xor byte [rax + 15], 0x80
    lea rdi, [rip + aead_req]
    call crypto.open_aead
    cmp eax, crypto.RESULT_AUTH_FAILED
    jne .t8_fail
    lea rax, [rip + aead_tag]
    xor byte [rax + 15], 0x80

    // Null request guard must return RESULT_INVALID (-1)
    xor edi, edi
    call crypto.seal_aead
    cmp eax, crypto.RESULT_INVALID
    jne .t8_fail
    xor edi, edi
    call crypto.open_aead
    cmp eax, crypto.RESULT_INVALID
    je .t9
.t8_fail:
    mov edi, '8'
    jmp fail_step

.t9:
    // ---- Test 9: copy_bytes, zero_bytes, secure_zero_bytes, compare_bytes, bytes_equal_constant_time ----
    lea rbx, [rip + mem_src]
    lea r12, [rip + mem_dst]
    xor ecx, ecx
.mk_mem:
    cmp ecx, 160
    jae .run_mem
    mov eax, ecx
    add eax, 0x21
    mov byte [rbx + rcx], al
    mov byte [r12 + rcx], 0xee
    add ecx, 1
    jmp .mk_mem

.run_mem:
    // Copy 137 bytes (exercises >64B path and exact boundary) without touching guard byte 137
    lea rdi, [rip + mem_dst]
    lea rsi, [rip + mem_src]
    mov edx, 137
    call crypto.copy_bytes

    lea r12, [rip + mem_dst]
    cmp byte [r12 + 137], 0xee
    jne .t9_fail

    lea rdi, [rip + mem_src]
    lea rsi, [rip + mem_dst]
    mov edx, 137
    call crypto.compare_bytes
    test eax, eax
    jnz .t9_fail

    lea rdi, [rip + mem_src]
    lea rsi, [rip + mem_dst]
    mov edx, 137
    call crypto.bytes_equal_constant_time
    cmp eax, 1
    jne .t9_fail

    // Unsigned byte ordering: 0x7f < 0x80 => compare_bytes(cmp_lo, cmp_hi, 4) < 0, reversed > 0
    lea rdi, [rip + cmp_lo]
    lea rsi, [rip + cmp_hi]
    mov edx, 4
    call crypto.compare_bytes
    test eax, eax
    jns .t9_fail

    lea rdi, [rip + cmp_hi]
    lea rsi, [rip + cmp_lo]
    mov edx, 4
    call crypto.compare_bytes
    cmp eax, 0
    jle .t9_fail

    lea rdi, [rip + cmp_lo]
    lea rsi, [rip + cmp_hi]
    mov edx, 4
    call crypto.bytes_equal_constant_time
    test eax, eax
    jnz .t9_fail

    // Zero 100 bytes via zero_bytes -> bytes [0..99] == 0, byte 100 untouched
    lea rdi, [rip + mem_dst]
    mov esi, 100
    call crypto.zero_bytes
    lea r12, [rip + mem_dst]
    xor ecx, ecx
.chk_z1:
    cmp ecx, 100
    jae .chk_z1_guard
    cmp byte [r12 + rcx], 0
    jne .t9_fail
    add ecx, 1
    jmp .chk_z1
.chk_z1_guard:
    mov al, byte [rip + mem_src + 100]
    cmp byte [r12 + 100], al
    jne .t9_fail

    // Zero remaining 37 bytes via secure_zero_bytes -> bytes [100..136] == 0, guard byte 137 == 0xee
    lea rdi, [rip + mem_dst + 100]
    mov esi, 37
    call crypto.secure_zero_bytes
    lea r12, [rip + mem_dst]
    mov ecx, 100
.chk_z2:
    cmp ecx, 137
    jae .chk_z2_guard
    cmp byte [r12 + rcx], 0
    jne .t9_fail
    add ecx, 1
    jmp .chk_z2
.chk_z2_guard:
    cmp byte [r12 + 137], 0xee
    je .all_ok
.t9_fail:
    mov edi, '9'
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
end
