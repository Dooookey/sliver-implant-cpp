/* tests/fixtures/shellcode-linux-x64-writefile.s
 * TaskReq LocalTask test shellcode (Linux x64): writes "ok\n" to /tmp/sliver_task_ok and exits 0.
 * Build: as --64 -o s.o shellcode-linux-x64-writefile.s && objcopy -O binary -j .text s.o shellcode-linux-x64-writefile.bin
 */
.intel_syntax noprefix
.global _start
_start:
    mov eax, 257          /* openat */
    mov edi, -100         /* AT_FDCWD */
    lea rsi, [rip+path]
    mov edx, 0x241        /* O_WRONLY|O_CREAT|O_TRUNC */
    mov r10d, 0x1a4       /* 0644 */
    syscall
    test eax, eax
    js done
    mov edi, eax
    mov eax, 1            /* write */
    lea rsi, [rip+msg]
    mov edx, 3
    syscall
    mov eax, 3            /* close */
    syscall
done:
    mov eax, 60           /* exit(0) */
    xor edi, edi
    syscall
path: .asciz "/tmp/sliver_task_ok"
msg: .ascii "ok\n"
