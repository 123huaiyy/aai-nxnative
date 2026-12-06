/* Auto-generated Real Lifted Functions from Mewgenics.exe with MEW_CHECK_MOD_HOOK */
#include "mew_recomp_runtime.h"

/* Real Mewgenics.exe function RVA 0x6a9b1..0x6a9bd (12B, 4 insns) */
void mew_lifted_sub_006a9b1(MewX64Ctx *ctx) {
    MEW_CHECK_MOD_HOOK(0x14006a9b1ULL, ctx);
    /* 0x6a9b1: mov rbx, qword ptr [rsp + 0x20] */
    ctx->gpr[MEW_REG_RAX] = 0; /* xor eax, eax */
    /* 0x6a9b8: add rsp, 0x28 */
    return;
}

/* Real Mewgenics.exe function RVA 0x18cd29..0x18cd35 (12B, 3 insns) */
void mew_lifted_sub_018cd29(MewX64Ctx *ctx) {
    MEW_CHECK_MOD_HOOK(0x14018cd29ULL, ctx);
    /* 0x18cd29: mov byte ptr [rip + 0x1234b08], 1 */
    /* 0x18cd30: add rsp, 0x28 */
    return;
}

/* Real Mewgenics.exe function RVA 0x2dc0fa..0x2dc108 (14B, 6 insns) */
void mew_lifted_sub_02dc0fa(MewX64Ctx *ctx) {
    MEW_CHECK_MOD_HOOK(0x1402dc0faULL, ctx);
    /* 0x2dc0fa: mov al, 1 */
    /* 0x2dc0fc: add rsp, 0x28 */
    return;
    /* 0x2dc101: xor al, al */
    /* 0x2dc103: add rsp, 0x28 */
    return;
}

/* Real Mewgenics.exe function RVA 0x3570af..0x3570bd (14B, 6 insns) */
void mew_lifted_sub_03570af(MewX64Ctx *ctx) {
    MEW_CHECK_MOD_HOOK(0x1403570afULL, ctx);
    /* 0x3570af: mov al, 1 */
    /* 0x3570b1: add rsp, 0x28 */
    return;
    /* 0x3570b6: xor al, al */
    /* 0x3570b8: add rsp, 0x28 */
    return;
}

/* Real Mewgenics.exe function RVA 0x73cbf0..0x73cbfc (12B, 3 insns) */
void mew_lifted_sub_073cbf0(MewX64Ctx *ctx) {
    MEW_CHECK_MOD_HOOK(0x14073cbf0ULL, ctx);
    /* 0x73cbf0: mov rax, qword ptr [rcx + 0x160] */
    /* 0x73cbf7: add rsp, 0x28 */
    return;
}

/* Real Mewgenics.exe function RVA 0xa2b07a..0xa2b08d (19B, 5 insns) */
void mew_lifted_sub_0a2b07a(MewX64Ctx *ctx) {
    MEW_CHECK_MOD_HOOK(0x140a2b07aULL, ctx);
    /* 0xa2b07a: mov rax, qword ptr [rax + 0x18] */
    /* 0xa2b07e: mov rsi, qword ptr [rsp + 0x48] */
    /* 0xa2b083: mov rdi, qword ptr [rsp + 0x30] */
    /* 0xa2b088: add rsp, 0x38 */
    return;
}

void mew_register_generated_lifted_functions(MewHookBridge *hb) {
    mew_hooks_register_lifted(hb, 0x14006a9b1ULL, mew_lifted_sub_006a9b1, "mew_lifted_sub_006a9b1");
    mew_hooks_register_lifted(hb, 0x14018cd29ULL, mew_lifted_sub_018cd29, "mew_lifted_sub_018cd29");
    mew_hooks_register_lifted(hb, 0x1402dc0faULL, mew_lifted_sub_02dc0fa, "mew_lifted_sub_02dc0fa");
    mew_hooks_register_lifted(hb, 0x1403570afULL, mew_lifted_sub_03570af, "mew_lifted_sub_03570af");
    mew_hooks_register_lifted(hb, 0x14073cbf0ULL, mew_lifted_sub_073cbf0, "mew_lifted_sub_073cbf0");
    mew_hooks_register_lifted(hb, 0x140a2b07aULL, mew_lifted_sub_0a2b07a, "mew_lifted_sub_0a2b07a");
}
