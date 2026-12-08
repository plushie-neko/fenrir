#include "common.h"
#include "device_config.h"

#define STR_(x) #x
#define STR(x) STR_(x)

// The stage is injected as an unconditional branch at the entry of
// seccfg_get_lock_state() (see devices.py), so x30 still holds the
// return address of the original caller.  If spoofing is enabled we
// report LKS_LOCK and return straight to the caller; otherwise we
// continue with the original body at LOCK_STATE_CONT_ADDR.
//
// This is written as top-level assembly because GCC does not support
// the naked attribute on AArch64 and a normal prologue/epilogue would
// corrupt the caller's registers.
__asm__(
    ".section .text.main,\"ax\",@progbits\n"
    ".global main\n"
    ".type main, %function\n"
    ".balign 4\n"
    "main:\n"
    // Preserve the caller's return address and the out pointer.
    "stp x29, x30, [sp, #-32]!\n"
    "mov x29, sp\n"
    "str x19, [sp, #16]\n"
    "str x20, [sp, #24]\n"
    "cbz x0, 3f\n"
    "mov x19, x0\n"

    // if (get_env(BLDR_SPOOF_ENV) is exactly "1")
    "adrp x0, spoof_env_name\n"
    "add x0, x0, :lo12:spoof_env_name\n"
    "bl get_env\n"
    "cbz x0, 2f\n"
    "ldrb w8, [x0]\n"
    "cmp w8, #'1'\n"
    "b.ne 2f\n"
    "ldrb w8, [x0, #1]\n"
    "cbnz w8, 2f\n"

    // *lock_state = LKS_LOCK; return 0;
    "mov w8, #4\n"
    "str w8, [x19]\n"
    "mov w0, wzr\n"
    "ldr x19, [sp, #16]\n"
    "ldr x20, [sp, #24]\n"
    "ldp x29, x30, [sp], #32\n"
    "ret\n"

    // No spoof: restore the original out pointer (get_env clobbered x0)
    // and continue with the stock getter body.
    "2:\n"
    "mov x0, x19\n"
    "ldr x19, [sp, #16]\n"
    "ldr x20, [sp, #24]\n"
    "ldp x29, x30, [sp], #32\n"
    "ldr x16, =" STR(LOCK_STATE_CONT_ADDR) "\n"
    "br x16\n"
    ".ltorg\n"

    // Matches the stock getter's NULL-output error path.
    "3:\n"
    "mov w0, #6\n"
    "movk w0, #0x100, lsl #16\n"
    "ret\n"
    ".size main, .-main\n"

    ".pushsection .rodata\n"
    "spoof_env_name:\n"
    ".asciz \"" BLDR_SPOOF_ENV "\"\n"
    ".popsection\n"
);
