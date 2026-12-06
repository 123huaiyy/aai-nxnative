/*
 * mew_recomp_selftest.c — End-to-End Verification Suite for Mewgenics Static Recompiler,
 * No-JIT x86_64 DLL Mod Interpreter, Fuzzy AOB Auto-Repair, Data Mod AutoFix, and Crash Sentinel.
 *
 * Compiles & runs both as a standalone host test executable (MEW_SELFTEST_MAIN)
 * and inside the native ARM64 iOS Recomp App via `mew_run_builtin_selftest()`.
 */
#include "mew_recomp_runtime.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Simulated Statically Recompiled Mewgenics Game Function (with MEW_CHECK_MOD_HOOK!) ----
 * Represents a lifted `glaiel::CatData::CalcAttackDamage(CatData *cat, int base_dmg)`:
 *   Windows x64 ABI: rcx = CatData* (guest addr), edx = base_dmg
 *   Reads cat->bonus_str at exact PC struct offset +0x148, returns (base_dmg + bonus_str) in eax.
 */
#define TARGET_CALC_DMG_VA  (MEW_GUEST_IMAGE_BASE + 0x1020ULL)

static void lifted_glaiel_CatData_CalcAttackDamage(MewX64Ctx *ctx) {
    MEW_CHECK_MOD_HOOK(TARGET_CALC_DMG_VA, ctx);
    uint64_t cat_ptr = ctx->gpr[MEW_REG_RCX];
    int32_t  base_dmg = (int32_t)ctx->gpr[MEW_REG_RDX];
    int32_t  bonus_str = 0;
    mew_mem_read(ctx->mem, cat_ptr + 0x148ULL, &bonus_str, 4);
    ctx->gpr[MEW_REG_RAX] = (uint32_t)(base_dmg + bonus_str);
}

/* Append log lines into caller buffer */
typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
} LogAcc;

static void acc_log(const char *line, void *ud) {
    LogAcc *a = (LogAcc *)ud;
    if (!a || !a->buf || a->len + 4 >= a->cap) return;
    int n = snprintf(a->buf + a->len, a->cap - a->len, "%s\n", line);
    if (n > 0) a->len += (size_t)n;
}

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

/* Build a real minimal valid x86_64 PE64 DLL binary in memory whose:
 *   - DllMain calls AF_FindPattern() with a VERSION-DRIFTED AOB (mutated disp32 & rel32!)
 *     -> MewAutoFix Fuzzy AOB Relocator resolves it to TARGET_CALC_DMG_VA!
 *   - DllMain calls MJ_InstallHook(found_va, &detour, &g_orig_trampoline) and logs via MJ_Log!
 *   - Detour (real x86_64 machine code executed by No-JIT interpreter!):
 *       1. Calls original lifted ARM64 function via g_orig_trampoline!
 *       2. Reads guest CatData->bonus_str at [rcx + 0x148], adds +100 crit bonus, and doubles result!
 */
static size_t build_real_x64_mod_dll(uint8_t *out, size_t cap, bool make_faulting_detour) {
    memset(out, 0, cap);
    const uint32_t FILE_TEXT = 0x200;
    const uint32_t FILE_RDATA = 0x1200;
    const uint32_t RVA_TEXT = 0x1000;
    const uint32_t RVA_RDATA = 0x2000;

    /* DOS + PE64 headers */
    out[0] = 'M'; out[1] = 'Z';
    wr32(out + 0x3C, 0x80);
    uint8_t *pe = out + 0x80;
    memcpy(pe, "PE\0\0", 4);
    wr16(pe + 4, 0x8664); /* AMD64 */
    wr16(pe + 6, 2);      /* 2 sections */
    wr16(pe + 20, 0xF0);  /* OptHeader size */
    wr16(pe + 22, 0x2022);/* DLL */
    wr16(pe + 24, 0x020B);/* PE32+ */
    wr32(pe + 24 + 16, RVA_TEXT);         /* AddressOfEntryPoint = DllMain @ 0x1000 */
    wr64(pe + 24 + 24, 0x180000000ULL);   /* ImageBase */
    wr32(pe + 24 + 56, 0x3000);           /* SizeOfImage */
    wr32(pe + 24 + 60, 0x200);            /* SizeOfHeaders */
    /* Import Directory (#1) at RVA_RDATA + 0x000 */
    wr32(pe + 24 + 112 + 8, RVA_RDATA);
    wr32(pe + 24 + 112 + 12, 40);

    /* Section .text */
    uint8_t *s0 = pe + 24 + 0xF0;
    memcpy(s0, ".text", 5);
    wr32(s0 + 8, 0x1000); wr32(s0 + 12, RVA_TEXT); wr32(s0 + 16, 0x1000); wr32(s0 + 20, FILE_TEXT);
    wr32(s0 + 36, 0x60000020); /* RX */
    /* Section .rdata (writable for IAT & g_orig_trampoline slot) */
    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rdata", 6);
    wr32(s1 + 8, 0x1000); wr32(s1 + 12, RVA_RDATA); wr32(s1 + 16, 0x1000); wr32(s1 + 20, FILE_RDATA);
    wr32(s1 + 36, 0xC0000040); /* RW */

    /* ---- Build .rdata layout ----
     * +0x000: IMAGE_IMPORT_DESCRIPTOR[2] (40 bytes)
     * +0x040: IAT[4] -> AF_FindPattern, MJ_InstallHook, MJ_Log, 0
     * +0x080: DLL name "version.dll"
     * +0x0A0: Hint/Name entries
     * +0x120: Drifted AOB pattern (16 bytes: intentionally mutated disp32 & rel32!)
     * +0x140: Log string "SuperCatDamageMod hooked via MewAutoFix!"
     * +0x180: g_orig_trampoline (uint64)
     */
    uint8_t *rd = out + FILE_RDATA;
    wr32(rd + 0,  RVA_RDATA + 0x40); /* OriginalFirstThunk */
    wr32(rd + 12, RVA_RDATA + 0x80); /* Name */
    wr32(rd + 16, RVA_RDATA + 0x40); /* FirstThunk (IAT) */
    strcpy((char *)(rd + 0x80), "version.dll");
    wr16(rd + 0xA0, 0); strcpy((char *)(rd + 0xA2), "AF_FindPattern");
    wr16(rd + 0xC0, 0); strcpy((char *)(rd + 0xC2), "MJ_InstallHook");
    wr16(rd + 0xE0, 0); strcpy((char *)(rd + 0xE2), "MJ_Log");
    wr64(rd + 0x40, RVA_RDATA + 0xA0);
    wr64(rd + 0x48, RVA_RDATA + 0xC0);
    wr64(rd + 0x50, RVA_RDATA + 0xE0);
    wr64(rd + 0x58, 0);

    /* Drifted AOB: real .text has `48 8D 15 11 22 33 44 E8 55 66 77 88 8B 81 48 01`
     * Mod has OLD version's disp32 `AA BB CC DD` and rel32 `EE FF 00 11`! */
    const uint8_t drifted_aob[16] = {
        0x48, 0x8D, 0x15, 0xAA, 0xBB, 0xCC, 0xDD,
        0xE8, 0xEE, 0xFF, 0x00, 0x11,
        0x8B, 0x81, 0x48, 0x01
    };
    memcpy(rd + 0x120, drifted_aob, 16);
    strcpy((char *)(rd + 0x140), "SuperCatDamageMod hooked via MewAutoFix!");

    /* ---- Assemble real x86_64 machine code into .text ----
     * DllMain @ RVA 0x1000:
     *   push rbx; sub rsp, 0x20
     *   lea rcx, [rip + drifted_aob]    ; pattern
     *   xor edx, edx                    ; mask = NULL
     *   mov r8d, 16                     ; len = 16
     *   call qword ptr [rip + IAT_AF_FindPattern]
     *   mov rcx, rax                    ; target_va = found
     *   lea rdx, [rip + detour_fn]      ; detour @ RVA 0x1100
     *   lea r8,  [rip + g_orig_tramp]   ; &g_orig_trampoline
     *   call qword ptr [rip + IAT_MJ_InstallHook]
     *   lea rcx, [rip + log_str]
     *   call qword ptr [rip + IAT_MJ_Log]
     *   mov eax, 1
     *   add rsp, 0x20; pop rbx; ret
     */
    uint8_t *t = out + FILE_TEXT;
    uint32_t p = 0;
    t[p++] = 0x53;                                          /* push rbx */
    t[p++] = 0x48; t[p++] = 0x83; t[p++] = 0xEC; t[p++] = 0x20; /* sub rsp, 0x20 */
    /* lea rcx, [rip + (RVA_RDATA+0x120 - next_rva)] */
    t[p++] = 0x48; t[p++] = 0x8D; t[p++] = 0x0D;
    wr32(t + p, (RVA_RDATA + 0x120) - (RVA_TEXT + p + 4)); p += 4;
    t[p++] = 0x31; t[p++] = 0xD2;                           /* xor edx, edx */
    t[p++] = 0x41; t[p++] = 0xB8; wr32(t + p, 16); p += 4;  /* mov r8d, 16 */
    /* call [rip + IAT[0]] */
    t[p++] = 0xFF; t[p++] = 0x15;
    wr32(t + p, (RVA_RDATA + 0x40) - (RVA_TEXT + p + 4)); p += 4;
    t[p++] = 0x48; t[p++] = 0x89; t[p++] = 0xC1;            /* mov rcx, rax */
    /* lea rdx, [rip + detour @ RVA_TEXT+0x100] */
    t[p++] = 0x48; t[p++] = 0x8D; t[p++] = 0x15;
    wr32(t + p, (RVA_TEXT + 0x100) - (RVA_TEXT + p + 4)); p += 4;
    /* lea r8, [rip + g_orig_tramp @ RVA_RDATA+0x180] */
    t[p++] = 0x4C; t[p++] = 0x8D; t[p++] = 0x05;
    wr32(t + p, (RVA_RDATA + 0x180) - (RVA_TEXT + p + 4)); p += 4;
    /* call [rip + IAT[1]] (MJ_InstallHook) */
    t[p++] = 0xFF; t[p++] = 0x15;
    wr32(t + p, (RVA_RDATA + 0x48) - (RVA_TEXT + p + 4)); p += 4;
    /* lea rcx, [rip + log_str] */
    t[p++] = 0x48; t[p++] = 0x8D; t[p++] = 0x0D;
    wr32(t + p, (RVA_RDATA + 0x140) - (RVA_TEXT + p + 4)); p += 4;
    /* call [rip + IAT[2]] (MJ_Log) */
    t[p++] = 0xFF; t[p++] = 0x15;
    wr32(t + p, (RVA_RDATA + 0x50) - (RVA_TEXT + p + 4)); p += 4;
    t[p++] = 0xB8; wr32(t + p, 1); p += 4;                  /* mov eax, 1 */
    t[p++] = 0x48; t[p++] = 0x83; t[p++] = 0xC4; t[p++] = 0x20; /* add rsp, 0x20 */
    t[p++] = 0x5B; t[p++] = 0xC3;                           /* pop rbx; ret */

    /* ---- Detour function @ RVA_TEXT + 0x100 ---- */
    p = 0x100;
    if (make_faulting_detour) {
        /* Deliberately write to unmapped guest address 0x0 to verify Crash Sentinel! */
        t[p++] = 0x31; t[p++] = 0xC0;                       /* xor eax, eax */
        t[p++] = 0xC7; t[p++] = 0x00; wr32(t + p, 0xDEAD); p += 4; /* mov dword [rax], 0xDEAD */
        t[p++] = 0xC3;
    } else {
        /* Real x86_64 mod detour:
         *   push rbx; sub rsp, 0x20
         *   mov rbx, rcx                       ; save CatData*
         *   call qword ptr [rip + g_orig_tramp]; call original statically recompiled ARM64 fn!
         *   add eax, dword ptr [rbx + 0x148]   ; read CatData->bonus_str at exact PC offset +0x148!
         *   add eax, 100                       ; +100 modded damage bonus
         *   add rsp, 0x20; pop rbx; ret
         */
        t[p++] = 0x53;
        t[p++] = 0x48; t[p++] = 0x83; t[p++] = 0xEC; t[p++] = 0x20;
        t[p++] = 0x48; t[p++] = 0x89; t[p++] = 0xCB;        /* mov rbx, rcx */
        t[p++] = 0xFF; t[p++] = 0x15;                       /* call [rip + g_orig_tramp] */
        wr32(t + p, (RVA_RDATA + 0x180) - (RVA_TEXT + p + 4)); p += 4;
        /* add eax, dword ptr [rbx + 0x148] -> 03 83 48 01 00 00 */
        t[p++] = 0x03; t[p++] = 0x83; wr32(t + p, 0x148); p += 4;
        /* add eax, 100 -> 83 C0 64 */
        t[p++] = 0x83; t[p++] = 0xC0; t[p++] = 100;
        t[p++] = 0x48; t[p++] = 0x83; t[p++] = 0xC4; t[p++] = 0x20;
        t[p++] = 0x5B; t[p++] = 0xC3;
    }
    return 0x2200;
}

int mew_run_builtin_selftest(char *out_log, size_t out_log_cap) {
    LogAcc acc = { out_log, out_log_cap, 0 };
    if (out_log && out_log_cap > 0) out_log[0] = '\0';

    MewGuestMem mem;
    MewHookBridge hb;
    MewAutoFixReport rep;
    memset(&rep, 0, sizeof(rep));
    mew_mem_init(&mem);
    mew_hooks_init(&hb, acc_log, &acc);

    acc_log("=== Mewgenics No-JIT Static Recomp + MewAutoFix Self-Test ===", &acc);

    /* 1. Map preserved Mewgenics.exe .text mirror at 0x140000000 */
    mew_mem_map(&mem, MEW_GUEST_IMAGE_BASE, 0x4000, 7, "Mewgenics.exe");
    mem.game_image_base = MEW_GUEST_IMAGE_BASE;
    mem.game_image_size = 0x4000;
    mem.game_text_rva = 0x1000;
    mem.game_text_size = 0x1000;
    /* Place original x86_64 instructions at TARGET_CALC_DMG_VA (0x140001020) */
    const uint8_t orig_x64[16] = {
        0x48, 0x8D, 0x15, 0x11, 0x22, 0x33, 0x44,
        0xE8, 0x55, 0x66, 0x77, 0x88,
        0x8B, 0x81, 0x48, 0x01
    };
    mew_mem_write(&mem, TARGET_CALC_DMG_VA, orig_x64, sizeof(orig_x64));
    mew_hooks_register_lifted(&hb, TARGET_CALC_DMG_VA, lifted_glaiel_CatData_CalcAttackDamage,
                              "glaiel::CatData::CalcAttackDamage");

    /* Allocate a guest CatData struct and set cat->bonus_str (offset +0x148) = 7 */
    uint64_t cat_va = mew_mem_alloc_heap(&mem, 0x400, 16);
    int32_t bonus_str = 7;
    mew_mem_write(&mem, cat_va + 0x148ULL, &bonus_str, 4);

    /* 2. Baseline call without mods: expected 15 + 7 = 22 */
    MewX64Ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.mem = &mem;
    ctx.hooks = &hb;
    ctx.gpr[MEW_REG_RSP] = MEW_GUEST_STACK_BASE + 256 * 1024;
    ctx.gpr[MEW_REG_RCX] = cat_va;
    ctx.gpr[MEW_REG_RDX] = 15;
    lifted_glaiel_CatData_CalcAttackDamage(&ctx);
    if (ctx.gpr[MEW_REG_RAX] != 22) {
        acc_log("[FAIL] Baseline lifted call mismatch", &acc);
        mew_mem_destroy(&mem);
        return 1;
    }
    acc_log("[PASS] Step 1: Statically lifted glaiel::CatData::CalcAttackDamage(15) + str(7) == 22", &acc);

    /* 3. Load real x86_64 PE64 DLL mod with VERSION-DRIFTED AOB -> Fuzzy AOB AutoFix + No-JIT Detour! */
    uint8_t *dll_buf = (uint8_t *)malloc(0x3000);
    size_t dll_len = build_real_x64_mod_dll(dll_buf, 0x3000, false);
    int lrc = mew_autofix_load_dll_mod(&mem, &hb, "SuperCatDamageMod.dll", dll_buf, dll_len, &rep);
    if (lrc != 0 || rep.aob_fuzzy_relocated != 1 || rep.hooks_installed != 1) {
        acc_log("[FAIL] DLL Mod load or Fuzzy AOB relocation failed", &acc);
        free(dll_buf); mew_mem_destroy(&mem); return 2;
    }
    acc_log("[PASS] Step 2: Loaded x86_64 PE64 DLL + MewAutoFix Fuzzy AOB relocated drifted signature -> 0x140001020", &acc);

    /* 4. Call lifted function again -> intercepted by No-JIT x86_64 detour -> calls ARM64 trampoline -> +str(7) + 100 = 129! */
    ctx.gpr[MEW_REG_RCX] = cat_va;
    ctx.gpr[MEW_REG_RDX] = 15;
    lifted_glaiel_CatData_CalcAttackDamage(&ctx);
    if (ctx.gpr[MEW_REG_RAX] != 129) {
        char ebuf[128];
        snprintf(ebuf, sizeof(ebuf), "[FAIL] Hooked result mismatch: got %llu, expected 129", (unsigned long long)ctx.gpr[MEW_REG_RAX]);
        acc_log(ebuf, &acc);
        free(dll_buf); mew_mem_destroy(&mem); return 3;
    }
    acc_log("[PASS] Step 3: No-JIT x86_64 Mod Detour + Original Trampoline + CatData+0x148 read == 129!", &acc);

    /* 5. Test Crash Sentinel on a deliberately faulting x86_64 mod DLL! */
    size_t bad_len = build_real_x64_mod_dll(dll_buf, 0x3000, true);
    mew_autofix_load_dll_mod(&mem, &hb, "BrokenCrashMod.dll", dll_buf, bad_len, &rep);
    ctx.gpr[MEW_REG_RCX] = cat_va;
    ctx.gpr[MEW_REG_RDX] = 15;
    lifted_glaiel_CatData_CalcAttackDamage(&ctx);
    if (hb.quarantined_count != 1 || ctx.gpr[MEW_REG_RAX] != 22) {
        acc_log("[FAIL] Crash Sentinel failed to trap and recover from broken mod", &acc);
        free(dll_buf); mew_mem_destroy(&mem); return 4;
    }
    acc_log("[PASS] Step 4: Crash Sentinel trapped NULL-write in BrokenCrashMod.dll, quarantined it, recovered base=22!", &acc);

    /* 6. Test Data Mod AutoFix (GON typo repair + Windows path normalization + GLSL 150 -> ES 3.00 transpiler) */
    char gon_out[256]; int gon_fixes = 0;
    mew_autofix_repair_gon_text("\xEF\xBB\xBFpitch range [.9, 1.1]\r\n", gon_out, sizeof(gon_out), &gon_fixes);
    char posix_out[128];
    mew_autofix_normalize_path("\\\\data\\\\abilities\\\\fireball.gon", posix_out, sizeof(posix_out));
    char es_out[512]; bool sh_ok = false;
    mew_autofix_transpile_shader_es300("#version 150\nvoid frag(){}\n", "", false, es_out, sizeof(es_out), &sh_ok);
    if (gon_fixes < 2 || !strstr(gon_out, "pitch_range [") || strcmp(posix_out, "data/abilities/fireball.gon") != 0 || !sh_ok || !strstr(es_out, "#version 300 es")) {
        acc_log("[FAIL] Data Mod AutoFix check failed", &acc);
        free(dll_buf); mew_mem_destroy(&mem); return 5;
    }
    acc_log("[PASS] Step 5: Data Mod AutoFix verified (GON typo, APFS path, GLSL 150 -> ES 3.00 Metal)", &acc);
    acc_log("=== ALL 5 STATIC-RECOMP & MEWAUTOFIX CHECKS PASSED (ZERO JIT) ===", &acc);

    free(dll_buf);
    mew_mem_destroy(&mem);
    return 0;
}

#ifdef MEW_SELFTEST_MAIN
int main(void) {
    char log_buf[8192];
    int rc = mew_run_builtin_selftest(log_buf, sizeof(log_buf));
    fputs(log_buf, stdout);
    return rc;
}
#endif
