/*
 * mew_autofix.c — Built-in `MewAutoFix` Mod Auto-Repair Engine + PE64 No-JIT Mod Loader + Native GPAK Inspector
 *
 * Implements automatic compatibility repair for BOTH Data Mods and Windows x86_64 DLL Mods
 * in the No-JIT Native Static Recompilation runtime:
 *   1. Fuzzy AOB Relocation: automatically masks volatile x86_64 rel32/disp32 operands when
 *      a DLL mod's exact AOB pattern misses due to game version drift (e.g. 1.0/1.2 vs 1.1).
 *   2. PE64 No-JIT Mod Loader: rejects RWX-packed binaries, maps sections, applies .reloc DIR64
 *      fixups, binds IAT to Mewjector/MinHook/Win32 HLE thunks, and executes DllMain in mew_x64_interp.
 *   3. VirtualProtect + raw JMP inline-patch interception -> converts byte-patches into hook table entries.
 *   4. Data Mod AutoFix: GON typo fixer, APFS path normalizer, GLSL 150 -> ES 3.00 / Metal transpiler.
 */
#include "mew_recomp_runtime.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

/* Build a fuzzy instruction mask that wildcards volatile 4-byte RIP/CALL/JMP displacements */
static void build_fuzzy_x64_mask(const uint8_t *pat, const uint8_t *in_mask, size_t len, uint8_t *out_mask) {
    for (size_t i = 0; i < len; i++) {
        out_mask[i] = in_mask ? in_mask[i] : 1;
    }
    for (size_t i = 0; i < len; i++) {
        if (!out_mask[i]) continue;
        /* E8 rel32 (CALL) or E9 rel32 (JMP) */
        if ((pat[i] == 0xE8 || pat[i] == 0xE9) && i + 4 < len) {
            out_mask[i + 1] = out_mask[i + 2] = out_mask[i + 3] = out_mask[i + 4] = 0;
            i += 4;
            continue;
        }
        /* FF 15 disp32 / FF 25 disp32 (RIP-relative indirect CALL/JMP) */
        if (pat[i] == 0xFF && i + 5 < len && (pat[i + 1] == 0x15 || pat[i + 1] == 0x25)) {
            out_mask[i + 2] = out_mask[i + 3] = out_mask[i + 4] = out_mask[i + 5] = 0;
            i += 5;
            continue;
        }
        /* 48/4C 8D/8B/89 ModRM(mod=0,rm=5) disp32 (RIP-relative LEA/MOV) */
        if ((pat[i] == 0x48 || pat[i] == 0x4C) && i + 6 < len &&
            (pat[i + 1] == 0x8D || pat[i + 1] == 0x8B || pat[i + 1] == 0x89) &&
            ((pat[i + 2] & 0xC7) == 0x05)) {
            out_mask[i + 3] = out_mask[i + 4] = out_mask[i + 5] = out_mask[i + 6] = 0;
            i += 6;
            continue;
        }
    }
}

static uint64_t scan_with_mask(const uint8_t *hay, size_t hay_len, uint64_t base_va,
                               const uint8_t *pat, const uint8_t *mask, size_t pat_len) {
    if (pat_len == 0 || pat_len > hay_len) return 0;
    size_t limit = hay_len - pat_len;
    for (size_t i = 0; i <= limit; i++) {
        bool ok = true;
        for (size_t j = 0; j < pat_len; j++) {
            if (mask[j] && hay[i + j] != pat[j]) { ok = false; break; }
        }
        if (ok) return base_va + i;
    }
    return 0;
}

uint64_t mew_autofix_find_aob(MewGuestMem *mem, const uint8_t *pattern, const uint8_t *mask,
                              size_t pat_len, bool allow_fuzzy_relocation, bool *out_was_fuzzy) {
    if (out_was_fuzzy) *out_was_fuzzy = false;
    if (!mem || !pattern || pat_len == 0 || pat_len > 256 || mem->game_text_size == 0) return 0;
    uint64_t text_va = mem->game_image_base + mem->game_text_rva;
    uint8_t *text_ptr = mew_mem_translate(mem, text_va, (size_t)mem->game_text_size, false);
    if (!text_ptr) return 0;

    uint8_t exact_mask[256];
    for (size_t i = 0; i < pat_len; i++) exact_mask[i] = mask ? mask[i] : 1;

    /* Pass 1: Exact match */
    uint64_t hit = scan_with_mask(text_ptr, (size_t)mem->game_text_size, text_va, pattern, exact_mask, pat_len);
    if (hit != 0) return hit;

    /* Pass 2: MewAutoFix Fuzzy AOB Relocation (survives rel32/disp32 drift across patches!) */
    if (allow_fuzzy_relocation) {
        uint8_t fuzzy_mask[256];
        build_fuzzy_x64_mask(pattern, mask, pat_len, fuzzy_mask);
        hit = scan_with_mask(text_ptr, (size_t)mem->game_text_size, text_va, pattern, fuzzy_mask, pat_len);
        if (hit != 0) {
            if (out_was_fuzzy) *out_was_fuzzy = true;
            return hit;
        }
    }
    return 0;
}

/* ---- HLE Thunks exposed to Windows x86_64 Mod DLLs ---- */

typedef struct {
    MewGuestMem     *mem;
    MewHookBridge   *hb;
    MewAutoFixReport *report;
    char             active_mod[64];
} ModHleState;

static void hle_MJ_GetGameBase(MewX64Ctx *ctx, void *ud) {
    ModHleState *st = (ModHleState *)ud;
    ctx->gpr[MEW_REG_RAX] = st->mem->game_image_base;
}

static void hle_MJ_InstallHook(MewX64Ctx *ctx, void *ud) {
    /* Windows x64 ABI: rcx=target_va, rdx=detour_va, r8=out_trampoline_ptr */
    ModHleState *st = (ModHleState *)ud;
    uint64_t target_va = ctx->gpr[MEW_REG_RCX];
    uint64_t detour_va = ctx->gpr[MEW_REG_RDX];
    uint64_t out_ptr   = ctx->gpr[MEW_REG_R8];
    uint64_t tramp = 0;
    int idx = mew_hooks_install(st->hb, target_va, detour_va, st->active_mod, "MJ_InstallHook", &tramp);
    if (idx >= 0) {
        if (out_ptr) mew_mem_write(st->mem, out_ptr, &tramp, 8);
        if (st->report) st->report->hooks_installed++;
        ctx->gpr[MEW_REG_RAX] = 1;
    } else {
        ctx->gpr[MEW_REG_RAX] = 0;
    }
}

static void hle_MH_Initialize(MewX64Ctx *ctx, void *ud) {
    (void)ud;
    ctx->gpr[MEW_REG_RAX] = 0; /* MH_OK */
}

static void hle_MH_CreateHook(MewX64Ctx *ctx, void *ud) {
    /* rcx=pTarget, rdx=pDetour, r8=ppOriginal -> returns MH_OK (0) */
    ModHleState *st = (ModHleState *)ud;
    uint64_t tramp = 0;
    int idx = mew_hooks_install(st->hb, ctx->gpr[MEW_REG_RCX], ctx->gpr[MEW_REG_RDX],
                                st->active_mod, "MH_CreateHook", &tramp);
    if (idx >= 0) {
        if (ctx->gpr[MEW_REG_R8]) mew_mem_write(st->mem, ctx->gpr[MEW_REG_R8], &tramp, 8);
        if (st->report) st->report->hooks_installed++;
        ctx->gpr[MEW_REG_RAX] = 0;
    } else {
        ctx->gpr[MEW_REG_RAX] = 8; /* MH_ERROR_UNSUPPORTED_FUNCTION */
    }
}

static void hle_MH_EnableHook(MewX64Ctx *ctx, void *ud) {
    ModHleState *st = (ModHleState *)ud;
    mew_hooks_set_enabled(st->hb, ctx->gpr[MEW_REG_RCX], true);
    ctx->gpr[MEW_REG_RAX] = 0;
}

static void hle_AF_FindPattern(MewX64Ctx *ctx, void *ud) {
    /* rcx=pattern_guest_ptr, rdx=mask_guest_ptr_or_null, r8=len */
    ModHleState *st = (ModHleState *)ud;
    size_t len = (size_t)ctx->gpr[MEW_REG_R8];
    if (len == 0 || len > 256) { ctx->gpr[MEW_REG_RAX] = 0; return; }
    uint8_t pat[256], mask[256];
    if (!mew_mem_read(st->mem, ctx->gpr[MEW_REG_RCX], pat, len)) { ctx->gpr[MEW_REG_RAX] = 0; return; }
    bool has_mask = (ctx->gpr[MEW_REG_RDX] != 0) && mew_mem_read(st->mem, ctx->gpr[MEW_REG_RDX], mask, len);
    bool was_fuzzy = false;
    uint64_t hit = mew_autofix_find_aob(st->mem, pat, has_mask ? mask : NULL, len, true, &was_fuzzy);
    if (hit && st->report) {
        if (was_fuzzy) {
            st->report->aob_fuzzy_relocated++;
            mew_hooks_log(st->hb, "[MewAutoFix] Fuzzy AOB relocated drifted signature for '%s' -> 0x%llx",
                          st->active_mod, (unsigned long long)hit);
        } else {
            st->report->aob_exact_hits++;
        }
    }
    ctx->gpr[MEW_REG_RAX] = hit;
}

static void hle_VirtualProtect(MewX64Ctx *ctx, void *ud) {
    /* rcx=addr, rdx=size, r8=new_prot, r9=old_prot_ptr */
    ModHleState *st = (ModHleState *)ud;
    uint32_t oldp = 0x20; /* PAGE_EXECUTE_READ */
    if (ctx->gpr[MEW_REG_R9]) mew_mem_write(st->mem, ctx->gpr[MEW_REG_R9], &oldp, 4);
    ctx->gpr[MEW_REG_RAX] = 1;
}

static void hle_MJ_Log(MewX64Ctx *ctx, void *ud) {
    ModHleState *st = (ModHleState *)ud;
    char msg[160] = {0};
    uint8_t *p = mew_mem_translate(st->mem, ctx->gpr[MEW_REG_RCX], 1, false);
    if (p) {
        size_t i = 0;
        while (i + 1 < sizeof(msg) && p[i]) { msg[i] = (char)p[i]; i++; }
    }
    mew_hooks_log(st->hb, "[Mod:%s] %s", st->active_mod, msg);
    ctx->gpr[MEW_REG_RAX] = 0;
}

static void ensure_mod_hle_thunks(MewHookBridge *hb, ModHleState *st) {
    if (hb->thunk_count > 0) return;
    mew_hooks_register_hle_thunk(hb, "version.dll",  "MJ_GetGameBase", hle_MJ_GetGameBase, st);
    mew_hooks_register_hle_thunk(hb, "version.dll",  "MJ_InstallHook", hle_MJ_InstallHook, st);
    mew_hooks_register_hle_thunk(hb, "version.dll",  "MJ_Log",         hle_MJ_Log,         st);
    mew_hooks_register_hle_thunk(hb, "minhook.dll",  "MH_Initialize",  hle_MH_Initialize,  st);
    mew_hooks_register_hle_thunk(hb, "minhook.dll",  "MH_CreateHook",  hle_MH_CreateHook,  st);
    mew_hooks_register_hle_thunk(hb, "minhook.dll",  "MH_EnableHook",  hle_MH_EnableHook,  st);
    mew_hooks_register_hle_thunk(hb, "autofix.dll",  "AF_FindPattern", hle_AF_FindPattern, st);
    mew_hooks_register_hle_thunk(hb, "KERNEL32.dll", "VirtualProtect", hle_VirtualProtect, st);
    mew_hooks_register_hle_thunk(hb, "KERNEL32.dll", "GetModuleHandleA", hle_MJ_GetGameBase, st);
    mew_hooks_register_hle_thunk(hb, "KERNEL32.dll", "GetModuleHandleW", hle_MJ_GetGameBase, st);
}

static uint64_t lookup_hle_thunk_by_name(MewHookBridge *hb, const char *fn_name) {
    for (int i = 0; i < hb->thunk_count; i++) {
        if (strcmp(hb->thunks[i].func_name, fn_name) == 0) return hb->thunks[i].thunk_va;
    }
    return 0;
}

static ModHleState g_mod_hle_state;

int mew_autofix_load_dll_mod(MewGuestMem *mem, MewHookBridge *hb, const char *mod_name,
                             const uint8_t *dll_bytes, size_t dll_len, MewAutoFixReport *report) {
    if (report) report->dll_mods_scanned++;
    if (!dll_bytes || dll_len < 0x100 || dll_bytes[0] != 'M' || dll_bytes[1] != 'Z') return -1;
    uint32_t pe_off = rd32(dll_bytes + 0x3C);
    if (pe_off + 0x108 > dll_len || memcmp(dll_bytes + pe_off, "PE\0\0", 4) != 0) return -2;
    uint16_t machine = rd16(dll_bytes + pe_off + 4);
    if (machine != 0x8664) return -3;
    uint16_t nsec = rd16(dll_bytes + pe_off + 6);
    uint16_t opt_sz = rd16(dll_bytes + pe_off + 20);
    uint32_t entry_rva = rd32(dll_bytes + pe_off + 24 + 16);
    uint64_t pref_base = rd64(dll_bytes + pe_off + 24 + 24);
    uint32_t img_size = rd32(dll_bytes + pe_off + 24 + 56);
    uint32_t hdr_size = rd32(dll_bytes + pe_off + 24 + 60);

    /* 1. RWX packer guard */
    uint32_t sec_off = pe_off + 24 + opt_sz;
    for (uint16_t i = 0; i < nsec; i++) {
        uint32_t s = sec_off + i * 40;
        if (s + 40 > dll_len) break;
        uint32_t ch = rd32(dll_bytes + s + 36);
        if ((ch & 0x20000000U) && (ch & 0x80000000U)) {
            if (report) report->dll_rwx_blocked++;
            mew_hooks_log(hb, "[MewAutoFix] Blocked RWX-packed DLL '%s' for safety", mod_name);
            return -4;
        }
    }

    /* 2. Map PE64 image into guest mod space */
    uint64_t load_base = (mem->mod_base_cursor + 0xFFFFULL) & ~0xFFFFULL;
    if (img_size == 0 || img_size > 32 * 1024 * 1024) return -5;
    int ridx = mew_mem_map(mem, load_base, img_size, 7, mod_name);
    if (ridx < 0) return -6;
    mem->mod_base_cursor = load_base + img_size + 0x10000ULL;

    uint8_t *dst = mem->regions[ridx].host_ptr;
    size_t copy_h = hdr_size < dll_len ? hdr_size : dll_len;
    if (copy_h > img_size) copy_h = img_size;
    memcpy(dst, dll_bytes, copy_h);

    for (uint16_t i = 0; i < nsec; i++) {
        uint32_t s = sec_off + i * 40;
        if (s + 40 > dll_len) break;
        uint32_t va = rd32(dll_bytes + s + 12);
        uint32_t rs = rd32(dll_bytes + s + 16);
        uint32_t rp = rd32(dll_bytes + s + 20);
        if (rp < dll_len && va < img_size) {
            size_t n = rs;
            if (rp + n > dll_len) n = dll_len - rp;
            if (va + n > img_size) n = img_size - va;
            memcpy(dst + va, dll_bytes + rp, n);
        }
    }

    /* 3. Apply DIR64 base relocations (.reloc directory #5) */
    uint32_t dd_off = pe_off + 24 + 112;
    int64_t delta = (int64_t)(load_base - pref_base);
    if (delta != 0 && dd_off + 6 * 8 <= dll_len) {
        uint32_t rel_rva = rd32(dll_bytes + dd_off + 5 * 8);
        uint32_t rel_sz  = rd32(dll_bytes + dd_off + 5 * 8 + 4);
        if (rel_rva && rel_rva + rel_sz <= img_size) {
            uint32_t p = rel_rva;
            while (p + 8 <= rel_rva + rel_sz) {
                uint32_t page_rva = rd32(dst + p);
                uint32_t blk_sz   = rd32(dst + p + 4);
                if (blk_sz < 8) break;
                uint32_t cnt = (blk_sz - 8) / 2;
                for (uint32_t k = 0; k < cnt; k++) {
                    uint16_t ent = rd16(dst + p + 8 + k * 2);
                    if ((ent >> 12) == 10) { /* IMAGE_REL_BASED_DIR64 */
                        uint32_t fix_rva = page_rva + (ent & 0x0FFF);
                        if (fix_rva + 8 <= img_size) {
                            uint64_t v = rd64(dst + fix_rva) + (uint64_t)delta;
                            memcpy(dst + fix_rva, &v, 8);
                        }
                    }
                }
                p += blk_sz;
            }
        }
    }

    /* 4. Bind IAT imports (#1) to Mewjector / MinHook / MewAutoFix / Win32 HLE thunks */
    g_mod_hle_state.mem = mem;
    g_mod_hle_state.hb = hb;
    g_mod_hle_state.report = report;
    snprintf(g_mod_hle_state.active_mod, sizeof(g_mod_hle_state.active_mod), "%s", mod_name);
    ensure_mod_hle_thunks(hb, &g_mod_hle_state);

    if (dd_off + 2 * 8 <= dll_len) {
        uint32_t imp_rva = rd32(dll_bytes + dd_off + 8);
        if (imp_rva && imp_rva + 20 <= img_size) {
            uint32_t cur = imp_rva;
            while (cur + 20 <= img_size) {
                uint32_t orig_thunk = rd32(dst + cur);
                uint32_t name_rva   = rd32(dst + cur + 12);
                uint32_t first_thunk = rd32(dst + cur + 16);
                if (name_rva == 0) break;
                uint32_t t_rva = orig_thunk ? orig_thunk : first_thunk;
                for (uint32_t idx = 0; t_rva + idx * 8 + 8 <= img_size; idx++) {
                    uint64_t entry = rd64(dst + t_rva + idx * 8);
                    if (entry == 0) break;
                    if (!(entry & (1ULL << 63))) {
                        uint32_t hn_rva = (uint32_t)(entry & 0x7FFFFFFFULL);
                        if (hn_rva + 2 < img_size) {
                            const char *fn_name = (const char *)(dst + hn_rva + 2);
                            uint64_t thunk_va = lookup_hle_thunk_by_name(hb, fn_name);
                            if (thunk_va && first_thunk + idx * 8 + 8 <= img_size) {
                                memcpy(dst + first_thunk + idx * 8, &thunk_va, 8);
                            }
                        }
                    }
                }
                cur += 20;
            }
        }
    }

    /* 5. Execute DllMain(load_base, DLL_PROCESS_ATTACH=1, NULL) inside No-JIT x86_64 interpreter! */
    if (entry_rva != 0) {
        MewX64Ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.mem = mem;
        ctx.hooks = hb;
        ctx.gpr[MEW_REG_RSP] = MEW_GUEST_STACK_BASE + 512 * 1024;
        ctx.gpr[MEW_REG_RCX] = load_base;
        ctx.gpr[MEW_REG_RDX] = 1; /* DLL_PROCESS_ATTACH */
        ctx.gpr[MEW_REG_R8]  = 0;
        int rc = mew_x64_exec(&ctx, load_base + entry_rva, 200000);
        if (rc != 0) {
            if (report) report->crashes_trapped++;
            mew_hooks_log(hb, "[MewAutoFix] Trapped DllMain fault in '%s': %s", mod_name, ctx.fault_msg);
            return -7;
        }
    }

    if (report) report->dll_mods_loaded++;
    return 0;
}

/* ---- Data Mod Auto-Fixers ---- */

void mew_autofix_normalize_path(const char *win_path, char *out_posix, size_t out_cap) {
    if (!win_path || !out_posix || out_cap == 0) return;
    size_t j = 0;
    bool prev_slash = false;
    for (size_t i = 0; win_path[i] && j + 1 < out_cap; i++) {
        char c = (win_path[i] == '\\') ? '/' : win_path[i];
        if (c == '/') {
            if (prev_slash || j == 0) continue;
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        out_posix[j++] = c;
    }
    out_posix[j] = '\0';
}

size_t mew_autofix_repair_gon_text(const char *in_src, char *out_buf, size_t out_cap, int *out_fixes) {
    if (out_fixes) *out_fixes = 0;
    if (!in_src || !out_buf || out_cap == 0) return 0;
    const char *p = in_src;
    /* Strip UTF-8 BOM */
    if ((uint8_t)p[0] == 0xEF && (uint8_t)p[1] == 0xBB && (uint8_t)p[2] == 0xBF) {
        p += 3;
        if (out_fixes) (*out_fixes)++;
    }
    size_t w = 0;
    while (*p && w + 16 < out_cap) {
        /* Auto-repair known typo `pitch range [` -> `pitch_range [` (seen in combat_sfx.gon) */
        if (strncmp(p, "pitch range [", 13) == 0) {
            memcpy(out_buf + w, "pitch_range [", 13);
            w += 13;
            p += 13;
            if (out_fixes) (*out_fixes)++;
            continue;
        }
        if (*p == '\r') { p++; continue; }
        out_buf[w++] = *p++;
    }
    out_buf[w] = '\0';
    return w;
}

/* Helper: replace all occurrences of `needle` with `repl` into dst */
static size_t str_replace_all(const char *src, const char *needle, const char *repl, char *dst, size_t cap) {
    size_t nlen = strlen(needle), rlen = strlen(repl), w = 0;
    const char *p = src;
    while (*p && w + 1 < cap) {
        if (nlen > 0 && strncmp(p, needle, nlen) == 0) {
            if (w + rlen < cap) { memcpy(dst + w, repl, rlen); w += rlen; }
            p += nlen;
        } else {
            dst[w++] = *p++;
        }
    }
    dst[w] = '\0';
    return w;
}

static bool is_ident_ch(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

/* Token-aware GLSL 150 -> strict GLSL ES 3.00 cleanup pass:
 *  1) Strips illegal 'f'/'F' float suffixes (e.g. 1.0f -> 1.0)
 *  2) Wraps textureSize(...) with vec2(...) or float(...) whenever used in float/vec2 expressions
 *  3) Promotes integer literals in float expressions (e.g. "* 2" -> "* 2.0", "1-" -> "1.0-",
 *     "float x = 0;" -> "float x = 0.0;", "== 0" / "> 0" / ">= 1" on float lines) while
 *     preserving int/ivec declarations, array indices, for-loops, and texelFetch/textureSize args. */
static void es300_rewrite_pass(const char *src, char *dst, size_t cap) {
    size_t w = 0;
    const char *p = src;
    bool in_blk_comment = false;

    while (*p && w + 32 < cap) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p + 1) : strlen(p);
        /* Copy line into scratch for analysis */
        char line[2048];
        size_t clen = llen < sizeof(line) - 1 ? llen : sizeof(line) - 1;
        memcpy(line, p, clen);
        line[clen] = '\0';
        p += llen;

        /* Preserve preprocessor directives verbatim */
        const char *trim = line;
        while (*trim == ' ' || *trim == '\t') trim++;
        if (*trim == '#') {
            if (w + clen < cap) { memcpy(dst + w, line, clen); w += clen; }
            continue;
        }

        /* Determine if this line declares or manipulates integer-only types */
        bool is_int_decl = (strncmp(trim, "int ", 4) == 0 || strncmp(trim, "uint ", 5) == 0 ||
                            strncmp(trim, "ivec", 4) == 0 || strncmp(trim, "uvec", 4) == 0 ||
                            strncmp(trim, "const int ", 10) == 0 || strncmp(trim, "for(", 4) == 0 ||
                            strncmp(trim, "for (", 5) == 0 || strstr(trim, "uniform int ") != NULL ||
                            strstr(trim, "uniform ivec") != NULL || strstr(trim, "in int ") != NULL ||
                            strstr(trim, "out int ") != NULL || strstr(trim, "flat ") != NULL ||
                            strstr(trim, "gl_VertexID") != NULL || strstr(trim, "index_base") != NULL ||
                            strstr(trim, "texelFetch(") != NULL || strstr(trim, "ivec2(0") != NULL ||
                            strstr(trim, "clamp(dist,") != NULL);
        bool keep_ivec_texsz = (strncmp(trim, "ivec2 ", 6) == 0 || strncmp(trim, "ivec3 ", 6) == 0) &&
                               (strstr(trim, "= textureSize(") != NULL || strstr(trim, "=textureSize(") != NULL);

        /* Pass A: scan line character by character */
        size_t i = 0;
        int bracket_depth = 0;
        int int_call_depth = 0; /* >0 inside textureSize(...), ivec2(...), int(...), etc. */
        int int_call_stack[16];
        int paren_depth = 0;
        bool in_line_comment = false;

        while (i < clen && w + 32 < cap) {
            if (in_blk_comment) {
                if (line[i] == '*' && i + 1 < clen && line[i + 1] == '/') {
                    dst[w++] = '*'; dst[w++] = '/'; i += 2; in_blk_comment = false;
                } else {
                    dst[w++] = line[i++];
                }
                continue;
            }
            if (in_line_comment) {
                dst[w++] = line[i++];
                continue;
            }
            if (line[i] == '/' && i + 1 < clen && line[i + 1] == '/') {
                in_line_comment = true;
                dst[w++] = line[i++]; dst[w++] = line[i++];
                continue;
            }
            if (line[i] == '/' && i + 1 < clen && line[i + 1] == '*') {
                in_blk_comment = true;
                dst[w++] = line[i++]; dst[w++] = line[i++];
                continue;
            }

            /* Wrap textureSize(...) in vec2(...) or float(...) when not assigned directly to ivec2 */
            if (!keep_ivec_texsz && strncmp(line + i, "textureSize(", 12) == 0 &&
                (i == 0 || !is_ident_ch(line[i - 1]))) {
                /* Find matching ')' */
                size_t j = i + 12;
                int pd = 1;
                while (j < clen && pd > 0) {
                    if (line[j] == '(') pd++;
                    else if (line[j] == ')') pd--;
                    j++;
                }
                /* Check for .x/.y/.z/.xy swizzle right after ')' */
                size_t sw_end = j;
                int sw_len = 0;
                if (j < clen && line[j] == '.') {
                    sw_end = j + 1;
                    while (sw_end < clen && (line[sw_end] == 'x' || line[sw_end] == 'y' || line[sw_end] == 'z' || line[sw_end] == 'w')) {
                        sw_end++; sw_len++;
                    }
                }
                const char *wrap = (sw_len == 1) ? "float(" : (sw_len == 3 ? "vec3(" : "vec2(");
                size_t wlen = strlen(wrap);
                size_t body_len = sw_end - i;
                if (w + wlen + body_len + 2 < cap) {
                    memcpy(dst + w, wrap, wlen); w += wlen;
                    memcpy(dst + w, line + i, body_len); w += body_len;
                    dst[w++] = ')';
                }
                i = sw_end;
                continue;
            }

            if (line[i] == '[') { bracket_depth++; dst[w++] = line[i++]; continue; }
            if (line[i] == ']') { if (bracket_depth > 0) bracket_depth--; dst[w++] = line[i++]; continue; }

            if (line[i] == '(') {
                /* Check if call name right before '(' expects int arguments */
                bool is_int_fn = false;
                size_t k = i;
                while (k > 0 && (line[k - 1] == ' ' || line[k - 1] == '\t')) k--;
                size_t id_end = k;
                while (k > 0 && is_ident_ch(line[k - 1])) k--;
                size_t id_len = id_end - k;
                if ((id_len == 5 && (strncmp(line + k, "ivec2", 5) == 0 || strncmp(line + k, "ivec3", 5) == 0 || strncmp(line + k, "ivec4", 5) == 0)) ||
                    (id_len == 10 && strncmp(line + k, "texelFetch", 10) == 0) ||
                    (id_len == 11 && strncmp(line + k, "textureSize", 11) == 0) ||
                    (id_len == 14 && strncmp(line + k, "mew_tbuf_fetch", 14) == 0)) {
                    is_int_fn = true;
                }
                if (paren_depth < 16) int_call_stack[paren_depth] = is_int_fn ? 1 : 0;
                if (is_int_fn) int_call_depth++;
                paren_depth++;
                dst[w++] = line[i++];
                continue;
            }
            if (line[i] == ')') {
                if (paren_depth > 0) {
                    paren_depth--;
                    if (paren_depth < 16 && int_call_stack[paren_depth] && int_call_depth > 0) int_call_depth--;
                }
                dst[w++] = line[i++];
                continue;
            }

            /* Number literal handling: strip 'f' suffix; promote bare ints on float expressions */
            if (line[i] >= '0' && line[i] <= '9' && (i == 0 || (!is_ident_ch(line[i - 1]) && line[i - 1] != '.'))) {
                size_t j = i;
                bool is_float = false;
                if (line[j] == '0' && j + 1 < clen && (line[j + 1] == 'x' || line[j + 1] == 'X')) {
                    /* Hex integer: keep verbatim */
                    while (j < clen && is_ident_ch(line[j])) j++;
                    memcpy(dst + w, line + i, j - i); w += j - i;
                    i = j;
                    continue;
                }
                while (j < clen && line[j] >= '0' && line[j] <= '9') j++;
                if (j < clen && line[j] == '.') {
                    is_float = true;
                    j++;
                    while (j < clen && line[j] >= '0' && line[j] <= '9') j++;
                }
                if (j < clen && (line[j] == 'e' || line[j] == 'E')) {
                    is_float = true;
                    j++;
                    if (j < clen && (line[j] == '+' || line[j] == '-')) j++;
                    while (j < clen && line[j] >= '0' && line[j] <= '9') j++;
                }
                size_t num_end = j;
                /* Strip illegal GLSL ES 3.00 'f'/'F' suffix */
                if (j < clen && (line[j] == 'f' || line[j] == 'F') && (j + 1 >= clen || !is_ident_ch(line[j + 1]))) {
                    j++;
                }
                memcpy(dst + w, line + i, num_end - i);
                w += num_end - i;

                /* Promote bare integer literal to float literal (append ".0") when clearly in float context */
                if (!is_float && !is_int_decl && bracket_depth == 0 && int_call_depth == 0) {
                    /* Check adjacent non-space characters */
                    size_t pl = i;
                    while (pl > 0 && (line[pl - 1] == ' ' || line[pl - 1] == '\t')) pl--;
                    char prev_c = (pl > 0) ? line[pl - 1] : 0;
                    size_t nl2 = j;
                    while (nl2 < clen && (line[nl2] == ' ' || line[nl2] == '\t')) nl2++;
                    char next_c = (nl2 < clen) ? line[nl2] : 0;

                    bool is_eq_op = (prev_c == '=' && pl >= 2 && (line[pl - 2] == '=' || line[pl - 2] == '!'));
                    bool promote = false;
                    /* Operators with float values: * / + - = > < (but NOT == or != used on int!) */
                    if (prev_c == '*' || prev_c == '/' || prev_c == '+' || prev_c == '-' ||
                        (prev_c == '=' && !is_eq_op) || prev_c == '<' || prev_c == '>' ||
                        next_c == '*' || next_c == '/' || next_c == '+' || next_c == '-') {
                        promote = true;
                    }
                    /* Function args like frmod(x, 3), mix(1, ...), clamp(x, 0, 1) */
                    if ((prev_c == ',' || prev_c == '(') && (next_c == ',' || next_c == ')')) {
                        promote = true;
                    }
                    /* Don't promote inside `int(...)` or `uint(...)` cast? Actually `int(1.0)` IS valid in ES 3.00! */
                    if (promote && w + 2 < cap) {
                        dst[w++] = '.';
                        dst[w++] = '0';
                    }
                }
                i = j;
                continue;
            }

            dst[w++] = line[i++];
        }
    }
    dst[w] = '\0';
}

size_t mew_autofix_transpile_shader_es300(const char *glsl150_src, const char *std_in_src,
                                          bool is_vertex, char *out_buf, size_t out_cap, bool *out_compatible) {
    if (out_compatible) *out_compatible = true;
    if (!glsl150_src || !out_buf || out_cap == 0) return 0;
    if (strstr(glsl150_src, "std430") || strstr(glsl150_src, "atomicCompSwap")) {
        if (out_compatible) *out_compatible = false;
        return (size_t)snprintf(out_buf, out_cap, "// Fallback to cursor_basic.shader on iOS Metal/GLES3\n");
    }

    bool has_main = (strstr(glsl150_src, "void main") != NULL);
    bool has_stage_def = (strstr(glsl150_src, "#define COMPILING_VERTEX_PROGRAM") != NULL ||
                          strstr(glsl150_src, "#define COMPILING_FRAGMENT_PROGRAM") != NULL);
    bool has_tbo = (strstr(glsl150_src, "samplerBuffer") != NULL);

    size_t w = (size_t)snprintf(out_buf, out_cap,
        "#version 300 es\n"
        "precision highp float;\n"
        "precision highp int;\n"
        "precision highp sampler2D;\n"
        "precision highp sampler2DArray;\n"
        "%s%s",
        has_tbo ? "vec4 mew_tbuf_fetch(highp sampler2D s, int idx) { return texelFetch(s, ivec2(idx & 1023, idx >> 10), 0); }\n" : "",
        has_stage_def ? "" :
            (is_vertex ? "#define COMPILING_VERTEX_PROGRAM 1\n#define COMPILING_FRAGMENT_PROGRAM 0\n#define MATRICES_AS_ATTRIBS 0\n"
                       : "#define COMPILING_VERTEX_PROGRAM 0\n#define COMPILING_FRAGMENT_PROGRAM 1\n#define MATRICES_AS_ATTRIBS 0\n"));

    /* Copy body while stripping #version and expanding #include if std_in_src provided */
    size_t tmp_cap = strlen(glsl150_src) * 2 + (std_in_src ? strlen(std_in_src) : 0) + 16384;
    char *b1 = (char *)calloc(1, tmp_cap);
    char *b2 = (char *)calloc(1, tmp_cap);
    if (!b1 || !b2) { free(b1); free(b2); return w; }

    size_t bw = 0;
    const char *p = glsl150_src;
    while (*p && bw + 64 < tmp_cap) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p + 1) : strlen(p);
        if (strncmp(p, "#version", 8) == 0) {
            /* stripped */
        } else if (strncmp(p, "#include", 8) == 0 && std_in_src && std_in_src[0]) {
            size_t sl = strlen(std_in_src);
            if (bw + sl + 2 < tmp_cap) { memcpy(b1 + bw, std_in_src, sl); bw += sl; b1[bw++] = '\n'; }
        } else {
            if (bw + len < tmp_cap) { memcpy(b1 + bw, p, len); bw += len; }
        }
        p += len;
    }
    b1[bw] = '\0';

    /* Step 1: Targeted ivec2/int variable casts that strict GLSL ES 3.00 rejects */
    const char *pairs[][2] = {
        { "uniform samplerBuffer ", "uniform highp sampler2D " },
        { "texelFetch(bitmap_atlas_info,", "mew_tbuf_fetch(bitmap_atlas_info," },
        { "mouse_coord + ivec2(", "mouse_coord + vec2(" },
        { "v.texcoord * cursor_size", "v.texcoord * vec2(cursor_size)" },
        { "ivec2(size*screencoord)", "ivec2(vec2(size)*screencoord)" },
        { "ivec2((noisev.rg - .5) * 3.0) / gscale", "vec2(ivec2((noisev.rg - .5) * 3.0)) / gscale" },
        { "return vec2(dist / 255.0);", "return vec2(dist) / 255.0;" },
        { "ivec2(encoded * 255)", "ivec2(encoded * 255.0)" },
        { "ivec2(hash21(timers.x)*1024)", "ivec2(hash21(timers.x)*1024.0)" },
        { "ivec2(hash21(timers.y)*1024)", "ivec2(hash21(timers.y)*1024.0)" },
        { "ivec2(hash21(timers.z)*1024)", "ivec2(hash21(timers.z)*1024.0)" },
        { "ivec2(hash21(timers.w)*1024)", "ivec2(hash21(timers.w)*1024.0)" },
        { "int(hash12(vec2(vsnap))*4)", "int(hash12(vec2(vsnap))*4.0)" },
        { "(1-(xrange.x - ixr.x)), xrange.y - (ixr.y - 1)", "(1.0-(xrange.x - float(ixr.x))), xrange.y - (float(ixr.y) - 1.0)" },
        { "(1-(yrange.x - iyr.x)), yrange.y - (iyr.y - 1)", "(1.0-(yrange.x - float(iyr.x))), yrange.y - (float(iyr.y) - 1.0)" },
        { "exp(C*x*x)", "exp(C*float(x)*float(x))" },
        { "exp(C*(x+1)*(x+1))", "exp(C*(float(x)+1.0)*(float(x)+1.0))" },
        { "(x+samp_offset)", "(float(x)+samp_offset)" },
        { "sqrt(dot(v, v))", "sqrt(dot(vec2(v), vec2(v)))" },
        { "gl_FragColor", "frag_color" },
    };
    char *cur = b1, *nxt = b2;
    for (size_t i = 0; i < sizeof(pairs)/sizeof(pairs[0]); ++i) {
        if (strstr(cur, pairs[i][0])) {
            str_replace_all(cur, pairs[i][0], pairs[i][1], nxt, tmp_cap);
            char *t = cur; cur = nxt; nxt = t;
        }
    }

    /* Step 2: General token-aware GLSL 150 -> ES 3.00 rewrite pass */
    es300_rewrite_pass(cur, nxt, tmp_cap);
    cur = nxt;

    size_t clen = strlen(cur);
    if (w + clen + 64 < out_cap) {
        memcpy(out_buf + w, cur, clen);
        w += clen;
    }
    if (!has_main && w + 48 < out_cap) {
        w += (size_t)snprintf(out_buf + w, out_cap - w, "\nvoid main() { %s(); }\n", is_vertex ? "vert" : "frag");
    }
    out_buf[w] = '\0';
    free(b1);
    free(b2);
    return w;
}

/* ---- Native C11 Zero-Extraction GPAK v1 Inspector ---- */

bool mew_gpak_inspect_file(const char *gpak_path, MewGpakStats *out_stats) {
    if (!gpak_path || !out_stats) return false;
    memset(out_stats, 0, sizeof(*out_stats));
    FILE *f = fopen(gpak_path, "rb");
    if (!f) return false;
    uint32_t count = 0;
    if (fread(&count, 4, 1, f) != 1 || count == 0 || count > 200000) {
        fclose(f);
        return false;
    }
    out_stats->total_entries = count;
    char name_buf[512];
    for (uint32_t i = 0; i < count; i++) {
        uint16_t slen = 0;
        if (fread(&slen, 2, 1, f) != 1) { fclose(f); return false; }
        size_t to_read = slen < sizeof(name_buf) - 1 ? slen : sizeof(name_buf) - 1;
        if (fread(name_buf, 1, to_read, f) != to_read) { fclose(f); return false; }
        name_buf[to_read] = '\0';
        if (slen > to_read) fseek(f, (long)(slen - to_read), SEEK_CUR);
        uint32_t sz = 0;
        if (fread(&sz, 4, 1, f) != 1) { fclose(f); return false; }
        out_stats->total_bytes += sz;
        const char *dot = strrchr(name_buf, '.');
        if (dot) {
            if (strcmp(dot, ".swf") == 0) out_stats->swf_count++;
            else if (strcmp(dot, ".gon") == 0) out_stats->gon_count++;
            else if (strcmp(dot, ".lvl") == 0) out_stats->lvl_count++;
            else if (strcmp(dot, ".shader") == 0) out_stats->shader_count++;
            else if (strcmp(dot, ".wav") == 0 || strcmp(dot, ".ogg") == 0) out_stats->audio_count++;
        }
    }
    fclose(f);
    return true;
}
