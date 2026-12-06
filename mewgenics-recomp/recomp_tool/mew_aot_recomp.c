/*
 * Mewgenics Full-Coverage Offline x86_64 -> C11 AOT Static Recompiler (mew_aot_recomp.c)
 *
 * Reads a Windows PE64 executable (e.g. Mewgenics.exe), discovers all .pdata functions
 * plus direct-CALL leaf functions (automatically excluding HLE-hooked SDL3/FAudio exports),
 * decodes them using the exact battle-tested mew_x64_decode_one() decoder, performs
 * intra-function BFS reachability, basic-block dead-flag elimination, and CMP/TEST+JCC
 * branch fusion, and emits sharded pure-C11 source files that compile directly to native
 * ARM64 (iOS 16+) or x86_64 machine code with ZERO JIT.
 */
#include "mew_x64_ops.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR(p) mkdir((p), 0755)
#endif

/* ---------- PE64 Reader Helpers ---------- */
typedef struct {
    uint32_t va, vs, ra, rs;
    char     name[9];
} PeSec;

typedef struct {
    uint8_t *data;
    size_t   size;
    uint64_t img_base;
    uint32_t img_size;
    uint32_t entry_rva;
    PeSec    secs[32];
    uint32_t nsec;
    uint32_t text_va, text_rs, text_ra;
    uint32_t exc_rva, exc_sz;
    uint32_t exp_rva, exp_sz;
} PeFile;

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

static uint32_t pe_r2f(const PeFile *pe, uint32_t rva, bool *ok) {
    for (uint32_t i = 0; i < pe->nsec; ++i) {
        uint32_t span = pe->secs[i].vs > pe->secs[i].rs ? pe->secs[i].vs : pe->secs[i].rs;
        if (rva >= pe->secs[i].va && rva < pe->secs[i].va + span) {
            uint32_t off = pe->secs[i].ra + (rva - pe->secs[i].va);
            if (off < pe->size) { if (ok) *ok = true; return off; }
        }
    }
    if (ok) *ok = false;
    return 0;
}

static bool pe_load(PeFile *pe, const char *path) {
    memset(pe, 0, sizeof(*pe));
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "[aot] Failed to open %s\n", path); return false; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0x200) { fclose(f); return false; }
    pe->data = (uint8_t *)malloc((size_t)sz);
    pe->size = (size_t)sz;
    if (!pe->data || fread(pe->data, 1, pe->size, f) != pe->size) { fclose(f); free(pe->data); return false; }
    fclose(f);

    uint32_t pe_off = rd32(pe->data + 0x3C);
    if (pe_off + 0x100 > pe->size || memcmp(pe->data + pe_off, "PE\0\0", 4) != 0) return false;
    pe->nsec = rd16(pe->data + pe_off + 6);
    if (pe->nsec > 32) pe->nsec = 32;
    uint16_t opt_sz = rd16(pe->data + pe_off + 20);
    const uint8_t *opt = pe->data + pe_off + 24;
    pe->entry_rva = rd32(opt + 16);
    pe->img_base  = rd64(opt + 24);
    pe->img_size  = rd32(opt + 56);
    pe->exp_rva   = rd32(opt + 112);
    pe->exp_sz    = rd32(opt + 116);
    pe->exc_rva   = rd32(opt + 136);
    pe->exc_sz    = rd32(opt + 140);

    const uint8_t *sh = opt + opt_sz;
    for (uint32_t i = 0; i < pe->nsec; ++i) {
        const uint8_t *s = sh + i * 40;
        memcpy(pe->secs[i].name, s, 8);
        pe->secs[i].vs = rd32(s + 8);
        pe->secs[i].va = rd32(s + 12);
        pe->secs[i].rs = rd32(s + 16);
        pe->secs[i].ra = rd32(s + 20);
        if (i == 0) {
            pe->text_va = pe->secs[i].va;
            pe->text_rs = pe->secs[i].rs;
            pe->text_ra = pe->secs[i].ra;
        }
    }
    return true;
}

/* ---------- Function Table & Bitsets ---------- */
typedef struct {
    uint32_t begin_rva;
    uint32_t end_rva;
    bool     is_leaf;
    bool     lifted;
} FnDesc;

static inline bool bs_get(const uint8_t *bs, uint32_t i) { return (bs[i >> 3] & (1u << (i & 7))) != 0; }
static inline void bs_set(uint8_t *bs, uint32_t i) { bs[i >> 3] |= (uint8_t)(1u << (i & 7)); }

static int cmp_fn_desc(const void *a, const void *b) {
    const FnDesc *fa = (const FnDesc *)a, *fb = (const FnDesc *)b;
    if (fa->begin_rva < fb->begin_rva) return -1;
    if (fa->begin_rva > fb->begin_rva) return 1;
    return 0;
}

static bool is_hle_export_name(const char *nm) {
    return strncmp(nm, "SDL_", 4) == 0 ||
           strncmp(nm, "FAudio", 6) == 0 ||
           strncmp(nm, "FAPO", 4) == 0 ||
           strncmp(nm, "CreateFAPO", 10) == 0 ||
           strncmp(nm, "Reverb", 6) == 0;
}

/* ---------- Code Emitter Helpers ---------- */
static void emit_ea(FILE *f, const MewDecInsn *ins, uint64_t next_rip) {
    bool first = true;
    fputs("(", f);
    if (ins->rm_reg == MDEC_REG_RIP) {
        fprintf(f, "0x%llxULL", (unsigned long long)(next_rip + (uint64_t)(int64_t)ins->disp));
        first = false;
    } else {
        if (ins->rm_reg != MDEC_REG_NONE) {
            fprintf(f, "r[%u]", ins->rm_reg & 15u);
            first = false;
        }
        if (ins->idx_reg != MDEC_REG_NONE) {
            uint8_t sc = ins->flags >> MDEC_SCALE_SH;
            if (!first) fputs(" + ", f);
            if (sc) fprintf(f, "(r[%u] << %u)", ins->idx_reg & 15u, sc);
            else    fprintf(f, "r[%u]", ins->idx_reg & 15u);
            first = false;
        }
        if (ins->disp != 0 || first) {
            if (!first) {
                if (ins->disp > 0) fprintf(f, " + 0x%xULL", (unsigned)ins->disp);
                else fprintf(f, " - 0x%llxULL", (unsigned long long)(-(int64_t)ins->disp));
            } else {
                fprintf(f, "0x%llxULL", (unsigned long long)(int64_t)ins->disp);
            }
            first = false;
        }
    }
    if (ins->flags & MDEC_SEG_GS) fprintf(f, " + c->gs_base");
    else if (ins->flags & MDEC_SEG_FS) fprintf(f, " + c->fs_base");
    fputs(")", f);
}

static void emit_read_gpr_expr(FILE *f, uint8_t reg, uint8_t sz) {
    if (sz == 8) fprintf(f, "r[%u]", reg & 15u);
    else if (sz == 4) fprintf(f, "(uint32_t)r[%u]", reg & 15u);
    else if (sz == 2) fprintf(f, "(r[%u] & 0xFFFFULL)", reg & 15u);
    else if (reg >= MDEC_REG_AH) fprintf(f, "((r[%u] >> 8) & 0xFFULL)", reg - MDEC_REG_AH);
    else fprintf(f, "(r[%u] & 0xFFULL)", reg & 15u);
}

static void emit_write_gpr_stmt(FILE *f, uint8_t reg, uint8_t sz, const char *val_expr) {
    if (sz == 8) fprintf(f, "r[%u] = (%s);", reg & 15u, val_expr);
    else if (sz == 4) fprintf(f, "r[%u] = (uint32_t)(%s);", reg & 15u, val_expr);
    else if (sz == 2) fprintf(f, "r[%u] = (r[%u] & ~0xFFFFULL) | ((%s) & 0xFFFFULL);", reg & 15u, reg & 15u, val_expr);
    else if (reg >= MDEC_REG_AH) {
        uint8_t b = reg - MDEC_REG_AH;
        fprintf(f, "r[%u] = (r[%u] & ~0xFF00ULL) | (((%s) & 0xFFULL) << 8);", b, b, val_expr);
    } else {
        fprintf(f, "r[%u] = (r[%u] & ~0xFFULL) | ((%s) & 0xFFULL);", reg & 15u, reg & 15u, val_expr);
    }
}

static const PeFile *g_emit_pe = NULL;
static uint64_t      g_emit_next_rip = 0;

static bool is_stack_mem_op(const MewDecInsn *ins) {
    return (ins->flags & MDEC_HAS_MEM) &&
           ins->rm_reg == MEW_RSP &&
           ins->idx_reg == MDEC_REG_NONE &&
           !(ins->flags & (MDEC_SEG_GS | MDEC_SEG_FS));
}

static bool is_exe_rip_mem_op(const PeFile *pe, const MewDecInsn *ins, uint64_t next_rip, uint8_t sz, uint64_t *out_off) {
    if (!pe || !(ins->flags & MDEC_HAS_MEM) || ins->rm_reg != MDEC_REG_RIP || ins->idx_reg != MDEC_REG_NONE) return false;
    if (ins->flags & (MDEC_SEG_GS | MDEC_SEG_FS)) return false;
    uint64_t ea = next_rip + (uint64_t)(int64_t)ins->disp;
    if (ea >= pe->img_base && ea + (uint64_t)sz <= pe->img_base + (uint64_t)pe->img_size) {
        if (out_off) *out_off = ea - pe->img_base;
        return true;
    }
    return false;
}

static const char *rd_fn_for(uint8_t sz) {
    if (sz == 8) return "aot_rd64";
    if (sz == 4) return "aot_rd32";
    if (sz == 2) return "aot_rd16";
    return "aot_rd8";
}
static const char *wr_fn_for(uint8_t sz) {
    if (sz == 8) return "aot_wr64";
    if (sz == 4) return "aot_wr32";
    if (sz == 2) return "aot_wr16";
    return "aot_wr8";
}
static const char *stk_rd_fn_for(uint8_t sz) {
    if (sz == 8) return "aot_stk_rd64";
    if (sz == 4) return "aot_stk_rd32";
    if (sz == 2) return "aot_stk_rd16";
    return "aot_stk_rd8";
}
static const char *stk_wr_fn_for(uint8_t sz) {
    if (sz == 8) return "aot_stk_wr64";
    if (sz == 4) return "aot_stk_wr32";
    if (sz == 2) return "aot_stk_wr16";
    return "aot_stk_wr8";
}
static const char *exe_rd_fn_for(uint8_t sz) {
    if (sz == 8) return "aot_exe_rd64";
    if (sz == 4) return "aot_exe_rd32";
    if (sz == 2) return "aot_exe_rd16";
    return "aot_exe_rd8";
}
static const char *exe_wr_fn_for(uint8_t sz) {
    if (sz == 8) return "aot_exe_wr64";
    if (sz == 4) return "aot_exe_wr32";
    if (sz == 2) return "aot_exe_wr16";
    return "aot_exe_wr8";
}

static void emit_read_rm_ex(FILE *f, const MewDecInsn *ins, uint64_t rip, uint64_t next_rip, uint8_t sz, const char *dst_var, bool save_ea, bool unlock_on_fault) {
    if (!(ins->flags & MDEC_HAS_MEM)) {
        fprintf(f, "%s = ", dst_var);
        emit_read_gpr_expr(f, ins->rm_reg, sz);
        fputs("; ", f);
    } else {
        uint64_t exe_off = 0;
        if (!unlock_on_fault && is_exe_rip_mem_op(g_emit_pe, ins, next_rip, sz, &exe_off)) {
            fprintf(f, "%s = %s(vm, 0x%llxULL); ", dst_var, exe_rd_fn_for(sz), (unsigned long long)exe_off);
            return;
        }
        const char *rfn = (!unlock_on_fault && is_stack_mem_op(ins)) ? stk_rd_fn_for(sz) : rd_fn_for(sz);
        const char *fail = unlock_on_fault ? "{ mew_vm_unlock(vm); return; }" : "return;";
        if (save_ea) {
            fputs("ea = ", f); emit_ea(f, ins, next_rip);
            fprintf(f, "; if (!%s(vm, c, ea, 0x%llxULL, &%s)) %s ", rfn, (unsigned long long)rip, dst_var, fail);
        } else {
            fprintf(f, "if (!%s(vm, c, ", rfn);
            emit_ea(f, ins, next_rip);
            fprintf(f, ", 0x%llxULL, &%s)) %s ", (unsigned long long)rip, dst_var, fail);
        }
    }
}
static void emit_read_rm(FILE *f, const MewDecInsn *ins, uint64_t rip, uint64_t next_rip, uint8_t sz, const char *dst_var, bool save_ea) {
    emit_read_rm_ex(f, ins, rip, next_rip, sz, dst_var, save_ea, false);
}

static void emit_write_rm_ea(FILE *f, const MewDecInsn *ins, uint64_t rip, uint8_t sz, const char *val_expr) {
    if (!(ins->flags & MDEC_HAS_MEM)) {
        emit_write_gpr_stmt(f, ins->rm_reg, sz, val_expr);
        fputc(' ', f);
    } else {
        uint64_t exe_off = 0;
        if (is_exe_rip_mem_op(g_emit_pe, ins, g_emit_next_rip, sz, &exe_off)) {
            fprintf(f, "%s(vm, 0x%llxULL, %s); ", exe_wr_fn_for(sz), (unsigned long long)exe_off, val_expr);
            return;
        }
        const char *wfn = is_stack_mem_op(ins) ? stk_wr_fn_for(sz) : wr_fn_for(sz);
        fprintf(f, "if (!%s(vm, c, ea, 0x%llxULL, %s)) return; ", wfn, (unsigned long long)rip, val_expr);
    }
}

static void emit_read_xm(FILE *f, const MewDecInsn *ins, uint64_t rip, uint64_t next_rip, uint8_t sz, const char *dst_var) {
    if (!(ins->flags & MDEC_HAS_MEM)) {
        fprintf(f, "%s = x[%u]; ", dst_var, ins->rm_reg & 15u);
    } else {
        uint64_t exe_off = 0;
        if (is_exe_rip_mem_op(g_emit_pe, ins, next_rip, sz, &exe_off)) {
            fprintf(f, "aot_exe_rdx(vm, 0x%llxULL, %u, &%s); ", (unsigned long long)exe_off, sz, dst_var);
            return;
        }
        const char *rfn = is_stack_mem_op(ins) ? "aot_stk_rdx" : "aot_rdx";
        fprintf(f, "if (!%s(vm, c, ", rfn); emit_ea(f, ins, next_rip);
        fprintf(f, ", 0x%llxULL, %u, &%s)) return; ", (unsigned long long)rip, sz, dst_var);
    }
}

static bool op_reads_flags(uint16_t op) {
    switch (op) {
        case MOP_ADC_RM_R: case MOP_ADC_R_RM: case MOP_ADC_RM_I:
        case MOP_SBB_RM_R: case MOP_SBB_R_RM: case MOP_SBB_RM_I:
        case MOP_RCL_RM: case MOP_RCR_RM:
        case MOP_JCC_REL: case MOP_CMOVCC: case MOP_SETCC:
        case MOP_LOOPE: case MOP_LOOPNE:
        case MOP_PUSHFQ: case MOP_LAHF: case MOP_CMC:
            return true;
        default: return false;
    }
}

static bool op_clobbers_all_arith_flags(uint16_t op) {
    switch (op) {
        case MOP_ADD_RM_R: case MOP_ADD_R_RM: case MOP_ADD_RM_I:
        case MOP_SUB_RM_R: case MOP_SUB_R_RM: case MOP_SUB_RM_I:
        case MOP_AND_RM_R: case MOP_AND_R_RM: case MOP_AND_RM_I:
        case MOP_OR_RM_R:  case MOP_OR_R_RM:  case MOP_OR_RM_I:
        case MOP_XOR_RM_R: case MOP_XOR_R_RM: case MOP_XOR_RM_I:
        case MOP_CMP_RM_R: case MOP_CMP_R_RM: case MOP_CMP_RM_I:
        case MOP_TEST_RM_R: case MOP_TEST_RM_I:
        case MOP_NEG_RM:
        case MOP_COMISS: case MOP_COMISD: case MOP_UCOMISS: case MOP_UCOMISD:
            return true;
        default: return false;
    }
}

static bool can_fuse_cmp_cc(uint8_t cc) {
    cc &= 0xFu;
    return (cc >= 0x2 && cc <= 0x7) || (cc >= 0xC && cc <= 0xF);
}
static bool can_fuse_test_cc(uint8_t cc) {
    cc &= 0xFu;
    return cc == 0x4 || cc == 0x5 || cc == 0x8 || cc == 0x9 || (cc >= 0xC && cc <= 0xF);
}

static void emit_fused_cmp_cond(FILE *f, uint8_t cc, uint8_t sz) {
    const char *st = (sz == 8) ? "int64_t" : (sz == 4 ? "int32_t" : (sz == 2 ? "int16_t" : "int8_t"));
    switch (cc & 0xFu) {
        case 0x2: fputs("a < b", f); break;
        case 0x3: fputs("a >= b", f); break;
        case 0x4: fputs("a == b", f); break;
        case 0x5: fputs("a != b", f); break;
        case 0x6: fputs("a <= b", f); break;
        case 0x7: fputs("a > b", f); break;
        case 0xC: fprintf(f, "(%s)a < (%s)b", st, st); break;
        case 0xD: fprintf(f, "(%s)a >= (%s)b", st, st); break;
        case 0xE: fprintf(f, "(%s)a <= (%s)b", st, st); break;
        case 0xF: fprintf(f, "(%s)a > (%s)b", st, st); break;
    }
}

static void emit_fused_test_cond(FILE *f, uint8_t cc, uint8_t sz) {
    const char *st = (sz == 8) ? "int64_t" : (sz == 4 ? "int32_t" : (sz == 2 ? "int16_t" : "int8_t"));
    switch (cc & 0xFu) {
        case 0x4: fputs("t == 0", f); break;
        case 0x5: fputs("t != 0", f); break;
        case 0x8: case 0xC: fprintf(f, "(%s)t < 0", st); break;
        case 0x9: case 0xD: fprintf(f, "(%s)t >= 0", st); break;
        case 0xE: fprintf(f, "(%s)t <= 0", st); break;
        case 0xF: fprintf(f, "(%s)t > 0", st); break;
    }
}

/* ---------- Decode & Lift One Function ---------- */
typedef struct {
    uint32_t   off;
    MewDecInsn ins;
} DecItem;

static int cmp_dec_item(const void *a, const void *b) {
    const DecItem *da = (const DecItem *)a, *db = (const DecItem *)b;
    return (da->off < db->off) ? -1 : (da->off > db->off ? 1 : 0);
}

static void try_add_switch_table(const PeFile *pe, uint32_t begin_rva, uint32_t end_rva,
                                 uint32_t table_rva, bool table_relative,
                                 uint8_t *vis, uint8_t *labels, uint8_t *sw_targets,
                                 uint32_t *q, size_t *qt) {
    bool ok = false;
    uint32_t fo = pe_r2f(pe, table_rva, &ok);
    if (!ok || fo + 8 > pe->size) return;
    /* Require at least 2 consecutive valid intra-function targets to avoid false positives */
    uint32_t valid = 0;
    for (uint32_t k = 0; k < 1024 && fo + (k + 1) * 4 <= pe->size; ++k) {
        uint32_t raw = rd32(pe->data + fo + k * 4);
        uint32_t trva = table_relative ? (uint32_t)((int64_t)table_rva + (int32_t)raw) : raw;
        if (trva >= begin_rva && trva < end_rva) valid++;
        else break;
    }
    if (valid < 2) return;
    for (uint32_t k = 0; k < valid; ++k) {
        uint32_t raw = rd32(pe->data + fo + k * 4);
        uint32_t trva = table_relative ? (uint32_t)((int64_t)table_rva + (int32_t)raw) : raw;
        uint32_t toff = trva - begin_rva;
        labels[toff] = 1;
        if (sw_targets) sw_targets[toff] = 1;
        if (vis[toff] == 0) { vis[toff] = 2; q[(*qt)++] = toff; }
    }
}

static bool decode_function_bfs(const PeFile *pe, uint32_t begin_rva, uint32_t end_rva,
                                DecItem **out_items, size_t *out_count, uint8_t **out_labels,
                                uint8_t **out_sw_targets) {
    if (end_rva <= begin_rva) return false;
    uint32_t fn_sz = end_rva - begin_rva;
    if (begin_rva < pe->text_va || end_rva > pe->text_va + pe->text_rs) return false;
    const uint8_t *code = pe->data + pe->text_ra + (begin_rva - pe->text_va);
    uint64_t fn_va = pe->img_base + begin_rva;

    uint8_t *vis    = (uint8_t *)calloc(fn_sz, 1);
    uint8_t *labels = (uint8_t *)calloc(fn_sz, 1);
    uint8_t *sw_tg  = out_sw_targets ? (uint8_t *)calloc(fn_sz, 1) : NULL;
    uint32_t *q     = (uint32_t *)malloc(fn_sz * sizeof(uint32_t));
    size_t qh = 0, qt = 0;
    size_t cap = (fn_sz / 2u) + 32u, cnt = 0;
    DecItem *items = (DecItem *)malloc(cap * sizeof(DecItem));
    if (!vis || !labels || !q || !items || (out_sw_targets && !sw_tg)) {
        free(vis); free(labels); free(sw_tg); free(q); free(items); return false;
    }

    q[qt++] = 0;
    vis[0] = 2; /* queued */

    while (qh < qt) {
        uint32_t off = q[qh++];
        while (off < fn_sz) {
            if (vis[off] == 1) break;
            MewDecInsn ins;
            size_t avail = fn_sz - off;
            if (!mew_x64_decode_one(code + off, avail > 15 ? 15 : avail, fn_va + off, &ins) || ins.len == 0 || off + ins.len > fn_sz) {
                /* Hit padding/data or undecodable tail -> stop this path cleanly */
                break;
            }
            vis[off] = 1;
            if (cnt >= cap) { cap *= 2; items = (DecItem *)realloc(items, cap * sizeof(DecItem)); }
            items[cnt].off = off;
            items[cnt].ins = ins;
            cnt++;

            uint64_t next_rip = fn_va + off + ins.len;
            if (ins.op == MOP_JMP_RM && !(ins.flags & MDEC_HAS_MEM)) {
                /* Recover MSVC x64 switch jump tables! Scan preceding 1..8 instructions for table RVA */
                size_t scan_lim = cnt > 9 ? cnt - 9 : 0;
                for (size_t s = cnt - 1; s > scan_lim; --s) {
                    const MewDecInsn *p = &items[s - 1].ins;
                    if ((p->op == MOP_MOV_R_RM || p->op == MOP_MOVSXD_R_RM32) &&
                        (p->flags & MDEC_HAS_MEM) && ((p->flags >> MDEC_SCALE_SH) == 2) &&
                        (uint32_t)p->disp >= pe->text_va) {
                        try_add_switch_table(pe, begin_rva, end_rva, (uint32_t)p->disp, false,
                                             vis, labels, sw_tg, q, &qt);
                    } else if (p->op == MOP_LEA && p->rm_reg == MDEC_REG_RIP) {
                        uint64_t lea_next = fn_va + items[s - 1].off + p->len;
                        uint64_t tva = lea_next + (int64_t)p->disp;
                        if (tva > pe->img_base + pe->text_va && tva < pe->img_base + 0x2000000ULL) {
                            uint32_t trva = (uint32_t)(tva - pe->img_base);
                            try_add_switch_table(pe, begin_rva, end_rva, trva, false,
                                                 vis, labels, sw_tg, q, &qt);
                            try_add_switch_table(pe, begin_rva, end_rva, trva, true,
                                                 vis, labels, sw_tg, q, &qt);
                        }
                    }
                }
                break;
            }
            if (ins.op == MOP_RET || ins.op == MOP_RET_I || ins.op == MOP_INT3 || ins.op == MOP_JMP_RM) {
                break;
            }
            if (ins.op == MOP_JMP_REL) {
                uint64_t tva = next_rip + (int64_t)ins.disp;
                if (tva >= fn_va && tva < fn_va + fn_sz) {
                    uint32_t toff = (uint32_t)(tva - fn_va);
                    labels[toff] = 1;
                    if (vis[toff] == 0) { vis[toff] = 2; q[qt++] = toff; }
                }
                break;
            }
            if (ins.op == MOP_JCC_REL || ins.op == MOP_JRCXZ || ins.op == MOP_LOOP || ins.op == MOP_LOOPE || ins.op == MOP_LOOPNE) {
                uint64_t tva = next_rip + (int64_t)ins.disp;
                if (tva >= fn_va && tva < fn_va + fn_sz) {
                    uint32_t toff = (uint32_t)(tva - fn_va);
                    labels[toff] = 1;
                    if (vis[toff] == 0) { vis[toff] = 2; q[qt++] = toff; }
                }
            }
            off += ins.len;
        }
    }

    for (uint32_t k = 0; k < fn_sz; ++k) {
        if (labels[k] && vis[k] != 1) labels[k] = 0;
        if (sw_tg && sw_tg[k] && vis[k] != 1) sw_tg[k] = 0;
    }
    free(vis);
    free(q);
    if (cnt == 0) { free(labels); free(sw_tg); free(items); return false; }
    qsort(items, cnt, sizeof(DecItem), cmp_dec_item);
    *out_items = items;
    *out_count = cnt;
    *out_labels = labels;
    if (out_sw_targets) *out_sw_targets = sw_tg;
    return true;
}

static void emit_bb_count(FILE *f, uint32_t *bb_insns) {
    if (*bb_insns > 0) {
        fprintf(f, "c->aot_insn_count += %u; ", *bb_insns);
        *bb_insns = 0;
    }
}

static void emit_write_xm_mem(FILE *f, const MewDecInsn *ins, uint64_t rip, uint64_t next_rip, uint8_t sz, const char *src_expr) {
    uint64_t exe_off = 0;
    if (is_exe_rip_mem_op(g_emit_pe, ins, next_rip, sz, &exe_off)) {
        if (sz == 4) fprintf(f, "aot_exe_wr32(vm, 0x%llxULL, %s);\n", (unsigned long long)exe_off, src_expr);
        else if (sz == 8) fprintf(f, "aot_exe_wr64(vm, 0x%llxULL, %s);\n", (unsigned long long)exe_off, src_expr);
        else fprintf(f, "aot_exe_wrx(vm, 0x%llxULL, %u, %s);\n", (unsigned long long)exe_off, sz, src_expr);
        return;
    }
    fputs("ea = ", f); emit_ea(f, ins, next_rip);
    bool is_stk = is_stack_mem_op(ins);
    if (sz == 4) fprintf(f, "; if (!%s(vm, c, ea, 0x%llxULL, %s)) return;\n", is_stk ? "aot_stk_wr32" : "aot_wr32", (unsigned long long)rip, src_expr);
    else if (sz == 8) fprintf(f, "; if (!%s(vm, c, ea, 0x%llxULL, %s)) return;\n", is_stk ? "aot_stk_wr64" : "aot_wr64", (unsigned long long)rip, src_expr);
    else fprintf(f, "; if (!%s(vm, c, ea, 0x%llxULL, %u, %s)) return;\n", is_stk ? "aot_stk_wrx" : "aot_wrx", (unsigned long long)rip, sz, src_expr);
}

static void emit_function_c(FILE *f, const PeFile *pe, const uint8_t *lifted_bs,
                            uint32_t begin_rva, uint32_t end_rva,
                            const DecItem *items, size_t cnt, const uint8_t *labels,
                            const uint8_t *sw_targets) {
    g_emit_pe = pe;
    uint64_t fn_va = pe->img_base + begin_rva;
    uint32_t fn_sz = end_rva - begin_rva;
    bool has_sw_targets = false;
    if (sw_targets) {
        for (uint32_t k = 0; k < fn_sz; ++k) { if (sw_targets[k]) { has_sw_targets = true; break; } }
    }

    /* Pre-scan function properties: calls, back-edges, loop headers, non-stack/exe mem */
    bool has_call = false, has_back_edge = false, uses_tlb_mem = false;
    uint8_t *back_targets = (uint8_t *)calloc(fn_sz, 1);
    for (size_t i = 0; i < cnt; ++i) {
        const MewDecInsn *ins = &items[i].ins;
        uint64_t rip = fn_va + items[i].off;
        uint64_t next_rip = rip + ins->len;
        if (ins->op == MOP_CALL_REL || ins->op == MOP_CALL_RM) has_call = true;
        if (ins->op == MOP_JMP_REL || ins->op == MOP_JCC_REL || ins->op == MOP_JRCXZ ||
            ins->op == MOP_LOOP || ins->op == MOP_LOOPE || ins->op == MOP_LOOPNE) {
            uint64_t tva = next_rip + (int64_t)ins->disp;
            if (tva >= fn_va && tva < fn_va + fn_sz && labels[tva - fn_va] && tva <= rip) {
                has_back_edge = true;
                back_targets[tva - fn_va] = 1;
            }
        }
        if ((ins->flags & MDEC_HAS_MEM) && ins->op != MOP_LEA) {
            uint8_t msz = ins->opsize ? ins->opsize : 8;
            if (!is_stack_mem_op(ins) && !is_exe_rip_mem_op(pe, ins, next_rip, msz, NULL)) {
                uses_tlb_mem = true;
            }
        }
        if (ins->op == MOP_MOVS || ins->op == MOP_STOS || ins->op == MOP_LODS ||
            ins->op == MOP_CMPS || ins->op == MOP_SCAS ||
            ins->op == MOP_XCHG_RM_R || ins->op == MOP_CMPXCHG_RM_R ||
            ins->op == MOP_CMPXCHG16B || ins->op == MOP_XADD_RM_R) {
            uses_tlb_mem = true;
        }
    }

    /* Exact intra-function CFG backward flag-liveness fixed-point with Win64 ABI CALL/RET dead flags! */
    int32_t *off_to_idx = (int32_t *)malloc(fn_sz * sizeof(int32_t));
    for (uint32_t k = 0; k < fn_sz; ++k) off_to_idx[k] = -1;
    for (size_t i = 0; i < cnt; ++i) off_to_idx[items[i].off] = (int32_t)i;

    uint8_t *live_in    = (uint8_t *)calloc(cnt, 1);
    uint8_t *need_flags = (uint8_t *)calloc(cnt, 1);
    for (int iter = 0; iter < 32; ++iter) {
        bool changed = false;
        for (size_t idx = cnt; idx > 0; --idx) {
            size_t i = idx - 1;
            const MewDecInsn *ins = &items[i].ins;
            bool has_ft = (i + 1 < cnt) && (items[i].off + ins->len == items[i + 1].off);
            uint8_t out = 0;
            if (ins->op == MOP_RET || ins->op == MOP_RET_I ||
                ins->op == MOP_CALL_REL || ins->op == MOP_CALL_RM) {
                out = 0; /* Win64 x64 ABI: arithmetic flags are caller-clobbered across CALL and RET! */
            } else if (ins->op == MOP_INT3 || ins->op == MOP_JMP_RM || ins->op == MOP_HLE) {
                out = 1;
            } else if (ins->op == MOP_JMP_REL) {
                uint64_t tva = fn_va + items[i].off + ins->len + (int64_t)ins->disp;
                int32_t tidx = (tva >= fn_va && tva < fn_va + fn_sz) ? off_to_idx[tva - fn_va] : -1;
                out = (tidx >= 0) ? live_in[tidx] : 1u;
            } else if (ins->op == MOP_JCC_REL || ins->op == MOP_JRCXZ ||
                       ins->op == MOP_LOOP || ins->op == MOP_LOOPE || ins->op == MOP_LOOPNE) {
                uint8_t ft = has_ft ? live_in[i + 1] : 1u;
                uint64_t tva = fn_va + items[i].off + ins->len + (int64_t)ins->disp;
                int32_t tidx = (tva >= fn_va && tva < fn_va + fn_sz) ? off_to_idx[tva - fn_va] : -1;
                uint8_t tg = (tidx >= 0) ? live_in[tidx] : 1u;
                out = (uint8_t)(ft | tg);
            } else {
                out = has_ft ? live_in[i + 1] : 1u;
            }
            uint8_t in_v = op_reads_flags(ins->op) ? 1u
                         : (op_clobbers_all_arith_flags(ins->op) ? 0u : out);
            if (out != need_flags[i] || in_v != live_in[i]) {
                need_flags[i] = out;
                live_in[i] = in_v;
                changed = true;
            }
        }
        if (!changed) break;
    }
    free(off_to_idx);
    free(live_in);

    fprintf(f, "void mew_fn_%llx(MewVm *restrict vm, MewCpu *restrict c) {\n", (unsigned long long)fn_va);
    fputs("    uint64_t *restrict r = c->gpr; MewXmm *restrict x = c->xmm;\n", f);
    fputs("    uint64_t a=0, b=0, t=0, ea=0; MewXmm xa, xb;\n", f);
    fputs("    (void)vm;(void)r;(void)x;(void)a;(void)b;(void)t;(void)ea;(void)xa;(void)xb;\n", f);
    if (uses_tlb_mem) fputs("    aot_tlb_sync(vm, c);\n", f);
    if (has_call || has_back_edge) {
        fprintf(f, "    if (__builtin_expect(vm->quit_requested, 0)) { c->rip = 0x%llxULL; return; }\n", (unsigned long long)fn_va);
    }

    uint32_t bb_insns = 0;

    for (size_t i = 0; i < cnt; ++i) {
        uint32_t off = items[i].off;
        const MewDecInsn *ins = &items[i].ins;
        uint64_t rip = fn_va + off;
        uint64_t next_rip = rip + ins->len;
        g_emit_next_rip = next_rip;
        uint8_t sz = ins->opsize;
        bool nf = need_flags[i] != 0;
        bool locked = ((ins->flags & (MDEC_LOCK | MDEC_HAS_MEM)) == (MDEC_LOCK | MDEC_HAS_MEM));

        if (labels[off]) {
            if (bb_insns > 0 && back_targets[off]) { fputs("    ", f); emit_bb_count(f, &bb_insns); fputc('\n', f); }
            fprintf(f, "L_%llx:\n", (unsigned long long)rip);
        }

        /* Check CMP/TEST + JCC fusion! */
        if (i + 1 < cnt && (items[i + 1].off == off + ins->len) && !labels[items[i + 1].off] &&
            items[i + 1].ins.op == MOP_JCC_REL && !need_flags[i + 1]) {
            const MewDecInsn *jcc = &items[i + 1].ins;
            uint64_t j_next = next_rip + jcc->len;
            uint64_t j_targ = j_next + (int64_t)jcc->disp;
            bool in_fn = (j_targ >= fn_va && j_targ < fn_va + fn_sz && labels[j_targ - fn_va]);
            if (in_fn && (ins->op == MOP_CMP_RM_R || ins->op == MOP_CMP_R_RM || ins->op == MOP_CMP_RM_I) && can_fuse_cmp_cc(jcc->reg)) {
                bb_insns += 2;
                fputs("    ", f);
                if (ins->op == MOP_CMP_RM_R) {
                    emit_read_rm(f, ins, rip, next_rip, sz, "a", false);
                    fputs("b = ", f); emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                } else if (ins->op == MOP_CMP_R_RM) {
                    fputs("a = ", f); emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                    emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                } else {
                    emit_read_rm(f, ins, rip, next_rip, sz, "a", false);
                    fprintf(f, "b = 0x%llxULL; ", (unsigned long long)((uint64_t)ins->imm & ((sz==8)?~0ULL:((1ULL<<(sz*8))-1ULL))));
                }
                if (j_targ <= rip) {
                    emit_bb_count(f, &bb_insns);
                    fputs("if (", f); emit_fused_cmp_cond(f, jcc->reg, sz);
                    fprintf(f, ") { aot_tlb_sync(vm, c); if (__builtin_expect(vm->quit_requested, 0)) { c->rip = 0x%llxULL; return; } goto L_%llx; }\n", (unsigned long long)j_targ, (unsigned long long)j_targ);
                } else {
                    fputs("if (", f); emit_fused_cmp_cond(f, jcc->reg, sz);
                    fprintf(f, ") goto L_%llx;\n", (unsigned long long)j_targ);
                }
                i++;
                continue;
            }
            if (in_fn && (ins->op == MOP_TEST_RM_R || ins->op == MOP_TEST_RM_I) && can_fuse_test_cc(jcc->reg)) {
                bb_insns += 2;
                fputs("    ", f);
                emit_read_rm(f, ins, rip, next_rip, sz, "a", false);
                if (ins->op == MOP_TEST_RM_R) {
                    fputs("t = a & ", f); emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                } else {
                    fprintf(f, "t = a & 0x%llxULL; ", (unsigned long long)((uint64_t)ins->imm & ((sz==8)?~0ULL:((1ULL<<(sz*8))-1ULL))));
                }
                if (j_targ <= rip) {
                    emit_bb_count(f, &bb_insns);
                    fputs("if (", f); emit_fused_test_cond(f, jcc->reg, sz);
                    fprintf(f, ") { aot_tlb_sync(vm, c); if (__builtin_expect(vm->quit_requested, 0)) { c->rip = 0x%llxULL; return; } goto L_%llx; }\n", (unsigned long long)j_targ, (unsigned long long)j_targ);
                } else {
                    fputs("if (", f); emit_fused_test_cond(f, jcc->reg, sz);
                    fprintf(f, ") goto L_%llx;\n", (unsigned long long)j_targ);
                }
                i++;
                continue;
            }
        }

        bb_insns++;
        fputs("    ", f);

        switch (ins->op) {
            case MOP_NOP: fputs("/* nop */\n", f); break;
            case MOP_PAUSE: fputs("mew_aot_pause();\n", f); break;
            case MOP_INT3:
                emit_bb_count(f, &bb_insns);
                fprintf(f, "c->rip = 0x%llxULL; c->fault_code = MEW_RUN_HALTED; return;\n", (unsigned long long)next_rip);
                break;

            /* ---- MOV & LEA ---- */
            case MOP_MOV_RM_R:
                if (ins->flags & MDEC_HAS_MEM) {
                    fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; b = ", f);
                    emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                    emit_write_rm_ea(f, ins, rip, sz, "b");
                } else {
                    fputs("b = ", f); emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                    emit_write_gpr_stmt(f, ins->rm_reg, sz, "b");
                }
                fputc('\n', f); break;
            case MOP_MOV_R_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                emit_write_gpr_stmt(f, ins->reg, sz, "b");
                fputc('\n', f); break;
            case MOP_MOV_RM_I: {
                char ib[32]; snprintf(ib, sizeof(ib), "0x%llxULL", (unsigned long long)(uint64_t)ins->imm);
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; ", f); }
                emit_write_rm_ea(f, ins, rip, sz, ib);
                fputc('\n', f); break;
            }
            case MOP_MOV_R_I: {
                char ib[32]; snprintf(ib, sizeof(ib), "0x%llxULL", (unsigned long long)(uint64_t)ins->imm);
                emit_write_gpr_stmt(f, ins->reg, sz, ib);
                fputc('\n', f); break;
            }
            case MOP_MOVZX_R_RM8:
                emit_read_rm(f, ins, rip, next_rip, 1, "b", false);
                emit_write_gpr_stmt(f, ins->reg, sz, "b & 0xFFULL");
                fputc('\n', f); break;
            case MOP_MOVZX_R_RM16:
                emit_read_rm(f, ins, rip, next_rip, 2, "b", false);
                emit_write_gpr_stmt(f, ins->reg, sz, "b & 0xFFFFULL");
                fputc('\n', f); break;
            case MOP_MOVSX_R_RM8:
                emit_read_rm(f, ins, rip, next_rip, 1, "b", false);
                emit_write_gpr_stmt(f, ins->reg, sz, "(uint64_t)(int64_t)(int8_t)b");
                fputc('\n', f); break;
            case MOP_MOVSX_R_RM16:
                emit_read_rm(f, ins, rip, next_rip, 2, "b", false);
                emit_write_gpr_stmt(f, ins->reg, sz, "(uint64_t)(int64_t)(int16_t)b");
                fputc('\n', f); break;
            case MOP_MOVSXD_R_RM32:
                emit_read_rm(f, ins, rip, next_rip, 4, "b", false);
                emit_write_gpr_stmt(f, ins->reg, sz, "(uint64_t)(int64_t)(int32_t)b");
                fputc('\n', f); break;
            case MOP_LEA:
                fputs("t = ", f); emit_ea(f, ins, next_rip); fputs("; ", f);
                emit_write_gpr_stmt(f, ins->reg, sz, "t");
                fputc('\n', f); break;

            /* ---- ALU (with Dead-Flag Elimination + LOCK safety!) ---- */
            case MOP_ADD_RM_R: case MOP_SUB_RM_R: case MOP_AND_RM_R: case MOP_OR_RM_R: case MOP_XOR_RM_R:
            case MOP_ADC_RM_R: case MOP_SBB_RM_R: {
                if (locked) fputs("mew_vm_lock(vm); ", f);
                emit_read_rm_ex(f, ins, rip, next_rip, sz, "a", true, locked);
                fputs("b = ", f); emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                if (ins->op == MOP_ADD_RM_R)      fprintf(f, nf ? "t = aot_add(c, a, b, 0, %u); " : "t = a + b; ", sz);
                else if (ins->op == MOP_SUB_RM_R) fprintf(f, nf ? "t = aot_sub(c, a, b, 0, %u); " : "t = a - b; ", sz);
                else if (ins->op == MOP_ADC_RM_R) fprintf(f, "t = aot_add(c, a, b, (c->rflags & MEW_FLAG_CF)?1:0, %u); ", sz);
                else if (ins->op == MOP_SBB_RM_R) fprintf(f, "t = aot_sub(c, a, b, (c->rflags & MEW_FLAG_CF)?1:0, %u); ", sz);
                else if (ins->op == MOP_AND_RM_R) fprintf(f, nf ? "t = aot_logic(c, a & b, %u); " : "t = a & b; ", sz);
                else if (ins->op == MOP_OR_RM_R)  fprintf(f, nf ? "t = aot_logic(c, a | b, %u); " : "t = a | b; ", sz);
                else                              fprintf(f, nf ? "t = aot_logic(c, a ^ b, %u); " : "t = a ^ b; ", sz);
                if (locked) {
                    fprintf(f, "if (!%s(vm, c, ea, 0x%llxULL, t)) { mew_vm_unlock(vm); return; } mew_vm_unlock(vm);\n", wr_fn_for(sz), (unsigned long long)rip);
                } else {
                    emit_write_rm_ea(f, ins, rip, sz, "t"); fputc('\n', f);
                }
                break;
            }
            case MOP_ADD_R_RM: case MOP_SUB_R_RM: case MOP_AND_R_RM: case MOP_OR_R_RM: case MOP_XOR_R_RM:
            case MOP_ADC_R_RM: case MOP_SBB_R_RM: {
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fputs("a = ", f); emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                if (ins->op == MOP_ADD_R_RM)      fprintf(f, nf ? "t = aot_add(c, a, b, 0, %u); " : "t = a + b; ", sz);
                else if (ins->op == MOP_SUB_R_RM) fprintf(f, nf ? "t = aot_sub(c, a, b, 0, %u); " : "t = a - b; ", sz);
                else if (ins->op == MOP_ADC_R_RM) fprintf(f, "t = aot_add(c, a, b, (c->rflags & MEW_FLAG_CF)?1:0, %u); ", sz);
                else if (ins->op == MOP_SBB_R_RM) fprintf(f, "t = aot_sub(c, a, b, (c->rflags & MEW_FLAG_CF)?1:0, %u); ", sz);
                else if (ins->op == MOP_AND_R_RM) fprintf(f, nf ? "t = aot_logic(c, a & b, %u); " : "t = a & b; ", sz);
                else if (ins->op == MOP_OR_R_RM)  fprintf(f, nf ? "t = aot_logic(c, a | b, %u); " : "t = a | b; ", sz);
                else                              fprintf(f, nf ? "t = aot_logic(c, a ^ b, %u); " : "t = a ^ b; ", sz);
                emit_write_gpr_stmt(f, ins->reg, sz, "t"); fputc('\n', f);
                break;
            }
            case MOP_ADD_RM_I: case MOP_SUB_RM_I: case MOP_AND_RM_I: case MOP_OR_RM_I: case MOP_XOR_RM_I:
            case MOP_ADC_RM_I: case MOP_SBB_RM_I: {
                uint64_t im = (uint64_t)ins->imm;
                if (locked) fputs("mew_vm_lock(vm); ", f);
                emit_read_rm_ex(f, ins, rip, next_rip, sz, "a", true, locked);
                if (ins->op == MOP_ADD_RM_I)      fprintf(f, nf ? "t = aot_add(c, a, 0x%llxULL, 0, %u); " : "t = a + 0x%llxULL; ", (unsigned long long)im, sz);
                else if (ins->op == MOP_SUB_RM_I) fprintf(f, nf ? "t = aot_sub(c, a, 0x%llxULL, 0, %u); " : "t = a - 0x%llxULL; ", (unsigned long long)im, sz);
                else if (ins->op == MOP_ADC_RM_I) fprintf(f, "t = aot_add(c, a, 0x%llxULL, (c->rflags & MEW_FLAG_CF)?1:0, %u); ", (unsigned long long)im, sz);
                else if (ins->op == MOP_SBB_RM_I) fprintf(f, "t = aot_sub(c, a, 0x%llxULL, (c->rflags & MEW_FLAG_CF)?1:0, %u); ", (unsigned long long)im, sz);
                else if (ins->op == MOP_AND_RM_I) fprintf(f, nf ? "t = aot_logic(c, a & 0x%llxULL, %u); " : "t = a & 0x%llxULL; ", (unsigned long long)im, sz);
                else if (ins->op == MOP_OR_RM_I)  fprintf(f, nf ? "t = aot_logic(c, a | 0x%llxULL, %u); " : "t = a | 0x%llxULL; ", (unsigned long long)im, sz);
                else                              fprintf(f, nf ? "t = aot_logic(c, a ^ 0x%llxULL, %u); " : "t = a ^ 0x%llxULL; ", (unsigned long long)im, sz);
                if (locked) {
                    fprintf(f, "if (!%s(vm, c, ea, 0x%llxULL, t)) { mew_vm_unlock(vm); return; } mew_vm_unlock(vm);\n", wr_fn_for(sz), (unsigned long long)rip);
                } else {
                    emit_write_rm_ea(f, ins, rip, sz, "t"); fputc('\n', f);
                }
                break;
            }
            case MOP_CMP_RM_R:
                emit_read_rm(f, ins, rip, next_rip, sz, "a", false);
                fputs("b = ", f); emit_read_gpr_expr(f, ins->reg, sz);
                fprintf(f, "; (void)aot_sub(c, a, b, 0, %u);\n", sz); break;
            case MOP_CMP_R_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fputs("a = ", f); emit_read_gpr_expr(f, ins->reg, sz);
                fprintf(f, "; (void)aot_sub(c, a, b, 0, %u);\n", sz); break;
            case MOP_CMP_RM_I:
                emit_read_rm(f, ins, rip, next_rip, sz, "a", false);
                fprintf(f, "(void)aot_sub(c, a, 0x%llxULL, 0, %u);\n", (unsigned long long)(uint64_t)ins->imm, sz); break;
            case MOP_TEST_RM_R:
                emit_read_rm(f, ins, rip, next_rip, sz, "a", false);
                fputs("b = ", f); emit_read_gpr_expr(f, ins->reg, sz);
                fprintf(f, "; (void)aot_logic(c, a & b, %u);\n", sz); break;
            case MOP_TEST_RM_I:
                emit_read_rm(f, ins, rip, next_rip, sz, "a", false);
                fprintf(f, "(void)aot_logic(c, a & 0x%llxULL, %u);\n", (unsigned long long)(uint64_t)ins->imm, sz); break;

            /* ---- Unary / Mul / Div ---- */
            case MOP_INC_RM: case MOP_DEC_RM: case MOP_NEG_RM: case MOP_NOT_RM:
                if (locked) fputs("mew_vm_lock(vm); ", f);
                emit_read_rm_ex(f, ins, rip, next_rip, sz, "a", true, locked);
                if (ins->op == MOP_INC_RM) fprintf(f, nf ? "t = aot_inc(c, a, %u); " : "t = a + 1; ", sz);
                else if (ins->op == MOP_DEC_RM) fprintf(f, nf ? "t = aot_dec(c, a, %u); " : "t = a - 1; ", sz);
                else if (ins->op == MOP_NEG_RM) fprintf(f, nf ? "t = aot_sub(c, 0, a, 0, %u); " : "t = (uint64_t)(-(int64_t)a); ", sz);
                else fputs("t = ~a; ", f);
                if (locked) {
                    fprintf(f, "if (!%s(vm, c, ea, 0x%llxULL, t)) { mew_vm_unlock(vm); return; } mew_vm_unlock(vm);\n", wr_fn_for(sz), (unsigned long long)rip);
                } else {
                    emit_write_rm_ea(f, ins, rip, sz, "t"); fputc('\n', f);
                }
                break;
            case MOP_MUL_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fprintf(f, "aot_mul(c, b, %u);\n", sz); break;
            case MOP_IMUL_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fprintf(f, "aot_imul1(c, b, %u);\n", sz); break;
            case MOP_IMUL_R_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fputs("a = ", f); emit_read_gpr_expr(f, ins->reg, sz);
                if (!nf) fputs("; t = a * b; ", f);
                else fprintf(f, "; t = aot_imul2(c, a, b, %u); ", sz);
                emit_write_gpr_stmt(f, ins->reg, sz, "t"); fputc('\n', f); break;
            case MOP_IMUL_R_RM_I:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                if (!nf) fprintf(f, "t = b * 0x%llxULL; ", (unsigned long long)(uint64_t)ins->imm);
                else fprintf(f, "t = aot_imul2(c, b, 0x%llxULL, %u); ", (unsigned long long)(uint64_t)ins->imm, sz);
                emit_write_gpr_stmt(f, ins->reg, sz, "t"); fputc('\n', f); break;
            case MOP_DIV_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fprintf(f, "if (!aot_div(c, b, %u, 0x%llxULL)) return;\n", sz, (unsigned long long)rip); break;
            case MOP_IDIV_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fprintf(f, "if (!aot_idiv(c, b, %u, 0x%llxULL)) return;\n", sz, (unsigned long long)rip); break;

            /* ---- Atomics / BSWAP / Sign Extend ---- */
            case MOP_XCHG_RM_R:
                if (ins->flags & MDEC_HAS_MEM) {
                    fputs("ea = ", f); emit_ea(f, ins, next_rip);
                    fprintf(f, "; if (!mew_aot_xchg_mem(vm, c, ea, %u, %u)) return;\n", ins->reg, sz);
                } else {
                    fputs("a = ", f); emit_read_gpr_expr(f, ins->rm_reg, sz);
                    fputs("; b = ", f); emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                    emit_write_gpr_stmt(f, ins->rm_reg, sz, "b"); fputc(' ', f);
                    emit_write_gpr_stmt(f, ins->reg, sz, "a"); fputc('\n', f);
                }
                break;
            case MOP_CMPXCHG_RM_R:
                if (ins->flags & MDEC_HAS_MEM) {
                    fputs("ea = ", f); emit_ea(f, ins, next_rip);
                    fprintf(f, "; if (!mew_aot_cmpxchg_mem(vm, c, ea, %u, %u, %d)) return;\n", ins->reg, sz, locked ? 1 : 0);
                } else {
                    fputs("a = ", f); emit_read_gpr_expr(f, ins->rm_reg, sz);
                    fputs("; b = ", f); emit_read_gpr_expr(f, MEW_RAX, sz);
                    fprintf(f, "; (void)aot_sub(c, b, a, 0, %u); if (b == a) { t = ", sz);
                    emit_read_gpr_expr(f, ins->reg, sz); fputs("; ", f);
                    emit_write_gpr_stmt(f, ins->rm_reg, sz, "t");
                    fputs(" } else { ", f); emit_write_gpr_stmt(f, MEW_RAX, sz, "a"); fputs(" }\n", f);
                }
                break;
            case MOP_CMPXCHG16B:
                fputs("ea = ", f); emit_ea(f, ins, next_rip);
                fprintf(f, "; if (!mew_aot_cmpxchg16b(vm, c, ea, %u, %d)) return;\n", sz, locked ? 1 : 0);
                break;
            case MOP_XADD_RM_R:
                if (ins->flags & MDEC_HAS_MEM) {
                    fputs("ea = ", f); emit_ea(f, ins, next_rip);
                    fprintf(f, "; if (!mew_aot_xadd_mem(vm, c, ea, %u, %u, %d)) return;\n", ins->reg, sz, locked ? 1 : 0);
                } else {
                    fputs("a = ", f); emit_read_gpr_expr(f, ins->rm_reg, sz);
                    fputs("; b = ", f); emit_read_gpr_expr(f, ins->reg, sz);
                    fprintf(f, "; t = aot_add(c, a, b, 0, %u); ", sz);
                    emit_write_gpr_stmt(f, ins->reg, sz, "a"); fputc(' ', f);
                    emit_write_gpr_stmt(f, ins->rm_reg, sz, "t"); fputc('\n', f);
                }
                break;
            case MOP_BSWAP:
                fputs("a = ", f); emit_read_gpr_expr(f, ins->rm_reg, sz);
                fprintf(f, "; t = %s; ", sz == 8 ? "__builtin_bswap64(a)" : "__builtin_bswap32((uint32_t)a)");
                emit_write_gpr_stmt(f, ins->rm_reg, sz, "t"); fputc('\n', f); break;
            case MOP_CBW_CWDE_CDQE:
                if (sz == 2) emit_write_gpr_stmt(f, MEW_RAX, 2, "(uint16_t)(int16_t)(int8_t)r[0]");
                else if (sz == 4) emit_write_gpr_stmt(f, MEW_RAX, 4, "(uint32_t)(int32_t)(int16_t)r[0]");
                else fputs("r[0] = (uint64_t)(int64_t)(int32_t)r[0];", f);
                fputc('\n', f); break;
            case MOP_CWD_CDQ_CQO:
                if (sz == 2) emit_write_gpr_stmt(f, MEW_RDX, 2, "((int16_t)r[0] < 0) ? 0xFFFFu : 0u");
                else if (sz == 4) emit_write_gpr_stmt(f, MEW_RDX, 4, "((int32_t)r[0] < 0) ? 0xFFFFFFFFu : 0u");
                else fputs("r[2] = ((int64_t)r[0] < 0) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;", f);
                fputc('\n', f); break;

            /* ---- Stack & Flags (Contiguous Stack Fast Path!) ---- */
            case MOP_PUSH_R:
                fprintf(f, "a = r[%u]; r[4] -= 8; if (!aot_stk_wr64(vm, c, r[4], 0x%llxULL, a)) return;\n",
                        ins->rm_reg & 15u, (unsigned long long)rip); break;
            case MOP_PUSH_RM:
                emit_read_rm(f, ins, rip, next_rip, 8, "a", false);
                fprintf(f, "r[4] -= 8; if (!aot_stk_wr64(vm, c, r[4], 0x%llxULL, a)) return;\n", (unsigned long long)rip); break;
            case MOP_PUSH_I:
                fprintf(f, "r[4] -= 8; if (!aot_stk_wr64(vm, c, r[4], 0x%llxULL, 0x%llxULL)) return;\n",
                        (unsigned long long)rip, (unsigned long long)(uint64_t)ins->imm); break;
            case MOP_POP_R:
                fprintf(f, "if (!aot_stk_rd64(vm, c, r[4], 0x%llxULL, &a)) return; r[4] += 8; r[%u] = a;\n",
                        (unsigned long long)rip, ins->rm_reg & 15u); break;
            case MOP_POP_RM:
                fprintf(f, "if (!aot_stk_rd64(vm, c, r[4], 0x%llxULL, &a)) return; r[4] += 8; ", (unsigned long long)rip);
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; ", f); }
                emit_write_rm_ea(f, ins, rip, 8, "a"); fputc('\n', f); break;
            case MOP_LEAVE:
                fprintf(f, "r[4] = r[5]; if (!aot_stk_rd64(vm, c, r[4], 0x%llxULL, &a)) return; r[4] += 8; r[5] = a;\n",
                        (unsigned long long)rip); break;
            case MOP_PUSHFQ:
                fprintf(f, "a = (uint64_t)c->rflags | 0x202ULL; r[4] -= 8; if (!aot_stk_wr64(vm, c, r[4], 0x%llxULL, a)) return;\n",
                        (unsigned long long)rip); break;
            case MOP_POPFQ:
                fprintf(f, "if (!aot_stk_rd64(vm, c, r[4], 0x%llxULL, &a)) return; r[4] += 8; c->rflags = (uint32_t)(a & 0x0FFFULL) | 0x202u;\n",
                        (unsigned long long)rip); break;
            case MOP_SAHF: fputs("c->rflags = (c->rflags & ~0xD5u) | (((uint32_t)(r[0] >> 8)) & 0xD5u);\n", f); break;
            case MOP_LAHF: emit_write_gpr_stmt(f, MDEC_REG_AH, 1, "(c->rflags & 0xD5u) | 2u"); fputc('\n', f); break;

            /* ---- Shifts & Rotates (Inline Dead-Flag Imm + CL + Rotates!) ---- */
            case MOP_SHL_RM: case MOP_SHR_RM: case MOP_SAR_RM:
            case MOP_ROL_RM: case MOP_ROR_RM: case MOP_RCL_RM: case MOP_RCR_RM: {
                uint8_t k = (ins->op == MOP_SHL_RM) ? 0 : (ins->op == MOP_SHR_RM ? 1 : (ins->op == MOP_SAR_RM ? 2 :
                            (ins->op == MOP_ROL_RM ? 3 : (ins->op == MOP_ROR_RM ? 4 : (ins->op == MOP_RCL_RM ? 5 : 6)))));
                emit_read_rm(f, ins, rip, next_rip, sz, "a", true);
                if (!nf && k <= 2 && ins->imm >= 0 && (uint32_t)ins->imm < (uint32_t)(sz * 8u)) {
                    uint32_t c_imm = (uint32_t)ins->imm;
                    if (k == 0) fprintf(f, "t = a << %u; ", c_imm);
                    else if (k == 1) fprintf(f, "t = a >> %u; ", c_imm);
                    else fprintf(f, "t = (uint64_t)(aot_sext(a, %u) >> %u); ", sz, c_imm);
                } else if (!nf && k <= 2 && ins->imm < 0 && (sz == 4 || sz == 8)) {
                    uint32_t sm = (sz == 8) ? 63u : 31u;
                    if (k == 0) fprintf(f, "t = a << ((uint32_t)r[1] & %uu); ", sm);
                    else if (k == 1) fprintf(f, "t = a >> ((uint32_t)r[1] & %uu); ", sm);
                    else if (sz == 8) fputs("t = (uint64_t)((int64_t)a >> ((uint32_t)r[1] & 63u)); ", f);
                    else fputs("t = (uint32_t)((int32_t)a >> ((uint32_t)r[1] & 31u)); ", f);
                } else if (!nf && (k == 3 || k == 4) && ins->imm >= 0 && (sz == 4 || sz == 8)) {
                    uint32_t bits = sz * 8u;
                    uint32_t rc = (uint32_t)ins->imm & (bits - 1u);
                    if (rc == 0) fputs("t = a; ", f);
                    else if (k == 3) fprintf(f, "t = (a << %uu) | (a >> %uu); ", rc, bits - rc);
                    else             fprintf(f, "t = (a >> %uu) | (a << %uu); ", rc, bits - rc);
                } else {
                    if (ins->imm < 0) fprintf(f, "t = aot_shift(c, %u, a, (uint32_t)(r[1] & 0xFFu), %u); ", k, sz);
                    else              fprintf(f, "t = aot_shift(c, %u, a, %uu, %u); ", k, (unsigned)ins->imm, sz);
                }
                emit_write_rm_ea(f, ins, rip, sz, "t"); fputc('\n', f); break;
            }
            case MOP_SHLD: case MOP_SHRD:
                emit_read_rm(f, ins, rip, next_rip, sz, "a", true);
                fputs("b = ", f); emit_read_gpr_expr(f, ins->reg, sz);
                if (ins->imm < 0) fprintf(f, "; t = aot_shld_shrd(c, %d, a, b, (uint32_t)(r[1] & 0xFFu), %u); ", ins->op == MOP_SHLD ? 1 : 0, sz);
                else              fprintf(f, "; t = aot_shld_shrd(c, %d, a, b, %uu, %u); ", ins->op == MOP_SHLD ? 1 : 0, (unsigned)ins->imm, sz);
                emit_write_rm_ea(f, ins, rip, sz, "t"); fputc('\n', f); break;

            /* ---- Bit Ops ---- */
            case MOP_BT_RM_R: case MOP_BTS_RM_R: case MOP_BTR_RM_R: case MOP_BTC_RM_R:
            case MOP_BT_RM_I: case MOP_BTS_RM_I: case MOP_BTR_RM_I: case MOP_BTC_RM_I: {
                bool is_imm = (ins->op >= MOP_BT_RM_I);
                uint8_t mode = (uint8_t)((ins->op - (is_imm ? MOP_BT_RM_I : MOP_BT_RM_R)) & 3u);
                if (ins->flags & MDEC_HAS_MEM) {
                    if (locked) fputs("mew_vm_lock(vm); ", f);
                    fputs("ea = ", f); emit_ea(f, ins, next_rip);
                    if (is_imm) fprintf(f, "; b = (uint64_t)(int64_t)%lldLL; ", (long long)ins->imm);
                    else { fputs("; b = (uint64_t)aot_sext(", f); emit_read_gpr_expr(f, ins->reg, sz); fprintf(f, ", %u); ", sz); }
                    if (locked) fprintf(f, "if (!mew_aot_bt_mem(vm, c, ea, (int64_t)b, %u, %u, %d)) { mew_vm_unlock(vm); return; } mew_vm_unlock(vm);\n", sz, mode, is_imm?1:0);
                    else        fprintf(f, "if (!mew_aot_bt_mem(vm, c, ea, (int64_t)b, %u, %u, %d)) return;\n", sz, mode, is_imm?1:0);
                } else {
                    fputs("a = ", f); emit_read_gpr_expr(f, ins->rm_reg, sz);
                    if (is_imm) fprintf(f, "; b = %uu; ", (unsigned)(ins->imm & (sz * 8 - 1)));
                    else { fputs("; b = (", f); emit_read_gpr_expr(f, ins->reg, sz); fprintf(f, ") & %uu; ", (unsigned)(sz * 8 - 1)); }
                    fputs("c->rflags = (c->rflags & ~MEW_FLAG_CF) | (((a >> b) & 1u) ? MEW_FLAG_CF : 0); ", f);
                    if (mode == 1) { emit_write_gpr_stmt(f, ins->rm_reg, sz, "a | (1ULL << b)"); }
                    else if (mode == 2) { emit_write_gpr_stmt(f, ins->rm_reg, sz, "a & ~(1ULL << b)"); }
                    else if (mode == 3) { emit_write_gpr_stmt(f, ins->rm_reg, sz, "a ^ (1ULL << b)"); }
                    fputc('\n', f);
                }
                break;
            }
            case MOP_BSF: case MOP_TZCNT:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fputs("if (b == 0) { c->rflags |= MEW_FLAG_ZF; ", f);
                if (ins->op == MOP_TZCNT) { char sb[16]; snprintf(sb, sizeof(sb), "%uu", (unsigned)(sz * 8u)); emit_write_gpr_stmt(f, ins->reg, sz, sb); fputs(" c->rflags |= MEW_FLAG_CF; ", f); }
                fputs("} else { c->rflags &= ~(MEW_FLAG_ZF|MEW_FLAG_CF); ", f);
                emit_write_gpr_stmt(f, ins->reg, sz, "(uint64_t)__builtin_ctzll(b)"); fputs(" }\n", f); break;
            case MOP_BSR: case MOP_LZCNT:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fputs("if (b == 0) { c->rflags |= MEW_FLAG_ZF; ", f);
                if (ins->op == MOP_LZCNT) { char sb[16]; snprintf(sb, sizeof(sb), "%uu", (unsigned)(sz * 8u)); emit_write_gpr_stmt(f, ins->reg, sz, sb); fputs(" c->rflags |= MEW_FLAG_CF; ", f); }
                fputs("} else { c->rflags &= ~(MEW_FLAG_ZF|MEW_FLAG_CF); t = 63u - (uint32_t)__builtin_clzll(b); ", f);
                if (ins->op == MOP_LZCNT) { char sb[32]; snprintf(sb, sizeof(sb), "%uu - t", (unsigned)(sz * 8u - 1u)); emit_write_gpr_stmt(f, ins->reg, sz, sb); }
                else emit_write_gpr_stmt(f, ins->reg, sz, "t");
                fputs(" }\n", f); break;
            case MOP_POPCNT:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fputs("t = (uint64_t)__builtin_popcountll(b); ", f);
                emit_write_gpr_stmt(f, ins->reg, sz, "t");
                fputs(" c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_SF|MEW_FLAG_AF|MEW_FLAG_PF|MEW_FLAG_ZF)) | (t == 0 ? MEW_FLAG_ZF : 0);\n", f); break;

            /* ---- Control Flow ---- */
            case MOP_JMP_REL: {
                uint64_t tva = next_rip + (int64_t)ins->disp;
                if (tva >= fn_va && tva < fn_va + fn_sz && labels[tva - fn_va]) {
                    if (tva <= rip) {
                        emit_bb_count(f, &bb_insns);
                        fprintf(f, "aot_tlb_sync(vm, c); if (__builtin_expect(vm->quit_requested, 0)) { c->rip = 0x%llxULL; return; } goto L_%llx;\n", (unsigned long long)tva, (unsigned long long)tva);
                    } else {
                        fprintf(f, "goto L_%llx;\n", (unsigned long long)tva);
                    }
                } else if (tva >= pe->img_base + pe->text_va && tva < pe->img_base + pe->text_va + pe->text_rs &&
                           bs_get(lifted_bs, (uint32_t)(tva - (pe->img_base + pe->text_va)))) {
                    emit_bb_count(f, &bb_insns);
                    fprintf(f, "c->rip = 0x%llxULL; mew_fn_%llx(vm, c); return;\n", (unsigned long long)tva, (unsigned long long)tva);
                } else {
                    emit_bb_count(f, &bb_insns);
                    fprintf(f, "c->rip = 0x%llxULL; return;\n", (unsigned long long)tva);
                }
                break;
            }
            case MOP_JMP_RM:
                emit_read_rm(f, ins, rip, next_rip, 8, "a", false);
                emit_bb_count(f, &bb_insns);
                if (has_sw_targets && !(ins->flags & MDEC_HAS_MEM)) {
                    fputs("switch (a) { ", f);
                    for (uint32_t k = 0; k < fn_sz; ++k) {
                        if (sw_targets[k]) {
                            uint64_t tva = fn_va + k;
                            fprintf(f, "case 0x%llxULL: goto L_%llx; ", (unsigned long long)tva, (unsigned long long)tva);
                        }
                    }
                    fputs("default: c->rip = a; return; }\n", f);
                } else {
                    fputs("c->rip = a; return;\n", f);
                }
                break;
            case MOP_JCC_REL: {
                uint64_t tva = next_rip + (int64_t)ins->disp;
                if (tva >= fn_va && tva < fn_va + fn_sz && labels[tva - fn_va]) {
                    if (tva <= rip) {
                        emit_bb_count(f, &bb_insns);
                        fprintf(f, "if (aot_cc(c->rflags, %u)) { aot_tlb_sync(vm, c); if (__builtin_expect(vm->quit_requested, 0)) { c->rip = 0x%llxULL; return; } goto L_%llx; }\n", ins->reg, (unsigned long long)tva, (unsigned long long)tva);
                    } else {
                        fprintf(f, "if (aot_cc(c->rflags, %u)) goto L_%llx;\n", ins->reg, (unsigned long long)tva);
                    }
                } else {
                    emit_bb_count(f, &bb_insns);
                    fprintf(f, "if (aot_cc(c->rflags, %u)) { c->rip = 0x%llxULL; return; }\n", ins->reg, (unsigned long long)tva);
                }
                break;
            }
            case MOP_JRCXZ: {
                uint64_t tva = next_rip + (int64_t)ins->disp;
                if (tva >= fn_va && tva < fn_va + fn_sz && labels[tva - fn_va]) {
                    if (tva <= rip) {
                        emit_bb_count(f, &bb_insns);
                        fprintf(f, "if (r[1] == 0) { aot_tlb_sync(vm, c); goto L_%llx; }\n", (unsigned long long)tva);
                    } else {
                        fprintf(f, "if (r[1] == 0) goto L_%llx;\n", (unsigned long long)tva);
                    }
                } else {
                    emit_bb_count(f, &bb_insns);
                    fprintf(f, "if (r[1] == 0) { c->rip = 0x%llxULL; return; }\n", (unsigned long long)tva);
                }
                break;
            }
            case MOP_LOOP: case MOP_LOOPE: case MOP_LOOPNE: {
                uint64_t tva = next_rip + (int64_t)ins->disp;
                emit_bb_count(f, &bb_insns);
                const char *cond = (ins->op == MOP_LOOP) ? "(--r[1] != 0)" :
                                   (ins->op == MOP_LOOPE ? "(--r[1] != 0 && (c->rflags & MEW_FLAG_ZF))" :
                                                           "(--r[1] != 0 && !(c->rflags & MEW_FLAG_ZF))");
                if (tva >= fn_va && tva < fn_va + fn_sz && labels[tva - fn_va])
                    fprintf(f, "if (%s) { aot_tlb_sync(vm, c); goto L_%llx; }\n", cond, (unsigned long long)tva);
                else
                    fprintf(f, "if (%s) { c->rip = 0x%llxULL; return; }\n", cond, (unsigned long long)tva);
                break;
            }
            case MOP_CALL_REL: {
                uint64_t tva = next_rip + (int64_t)ins->disp;
                emit_bb_count(f, &bb_insns);
                fprintf(f, "t = r[4]; r[4] = t - 8; if (!aot_stk_wr64(vm, c, r[4], 0x%llxULL, 0x%llxULL)) return; ",
                        (unsigned long long)rip, (unsigned long long)next_rip);
                if (tva >= pe->img_base + pe->text_va && tva < pe->img_base + pe->text_va + pe->text_rs &&
                    bs_get(lifted_bs, (uint32_t)(tva - (pe->img_base + pe->text_va)))) {
                    fprintf(f, "mew_fn_%llx(vm, c); if (__builtin_expect(c->rip != 0x%llxULL || c->fault_code || vm->quit_requested, 0)) { if (!c->fault_code && !vm->quit_requested) mew_aot_dispatch_call(vm, c, 0x%llxULL, t); if (c->rip != 0x%llxULL || c->fault_code || vm->quit_requested) return; } aot_tlb_sync(vm, c);\n",
                            (unsigned long long)tva, (unsigned long long)next_rip, (unsigned long long)next_rip, (unsigned long long)next_rip);
                } else {
                    fprintf(f, "mew_aot_call_hle_at(vm, c, 0x%llxULL, 0x%llxULL, t); if (__builtin_expect(c->rip != 0x%llxULL || c->fault_code || vm->quit_requested, 0)) return; aot_tlb_sync(vm, c);\n",
                            (unsigned long long)tva, (unsigned long long)next_rip, (unsigned long long)next_rip);
                }
                break;
            }
            case MOP_CALL_RM:
                emit_read_rm(f, ins, rip, next_rip, 8, "a", false);
                emit_bb_count(f, &bb_insns);
                fprintf(f, "t = r[4]; r[4] = t - 8; if (!aot_stk_wr64(vm, c, r[4], 0x%llxULL, 0x%llxULL)) return; c->rip = a; mew_aot_dispatch_call(vm, c, 0x%llxULL, t); if (__builtin_expect(c->rip != 0x%llxULL || c->fault_code || vm->quit_requested, 0)) return; aot_tlb_sync(vm, c);\n",
                        (unsigned long long)rip, (unsigned long long)next_rip, (unsigned long long)next_rip, (unsigned long long)next_rip);
                break;
            case MOP_RET:
                if (bb_insns == 0) bb_insns = 1;
                emit_bb_count(f, &bb_insns);
                fprintf(f, "if (!aot_stk_rd64(vm, c, r[4], 0x%llxULL, &a)) return; r[4] += 8; c->rip = a; return;\n", (unsigned long long)rip);
                break;
            case MOP_RET_I:
                if (bb_insns == 0) bb_insns = 1;
                emit_bb_count(f, &bb_insns);
                fprintf(f, "if (!aot_stk_rd64(vm, c, r[4], 0x%llxULL, &a)) return; r[4] += %lluULL; c->rip = a; return;\n",
                        (unsigned long long)rip, (unsigned long long)(8ULL + (uint64_t)ins->imm));
                break;

            /* ---- CMOVcc / SETcc / Misc Flags / CPUID ---- */
            case MOP_CMOVCC:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fprintf(f, "if (aot_cc(c->rflags, %u)) { ", (unsigned)(ins->imm & 0xFu));
                emit_write_gpr_stmt(f, ins->reg, sz, "b");
                if (sz == 4) fprintf(f, " } else { r[%u] = (uint32_t)r[%u]; }\n", ins->reg & 15u, ins->reg & 15u);
                else fputs(" }\n", f);
                break;
            case MOP_SETCC:
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; ", f); }
                fprintf(f, "t = aot_cc(c->rflags, %u) ? 1u : 0u; ", ins->reg);
                emit_write_rm_ea(f, ins, rip, 1, "t"); fputc('\n', f); break;
            case MOP_CMC: fputs("c->rflags ^= MEW_FLAG_CF;\n", f); break;
            case MOP_CLC: fputs("c->rflags &= ~MEW_FLAG_CF;\n", f); break;
            case MOP_STC: fputs("c->rflags |= MEW_FLAG_CF;\n", f); break;
            case MOP_CLD: fputs("c->rflags &= ~MEW_FLAG_DF;\n", f); break;
            case MOP_STD: fputs("c->rflags |= MEW_FLAG_DF;\n", f); break;
            case MOP_LDMXCSR:
                emit_read_rm(f, ins, rip, next_rip, 4, "a", false);
                fputs("c->mxcsr = (uint32_t)a;\n", f); break;
            case MOP_STMXCSR:
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; ", f); }
                emit_write_rm_ea(f, ins, rip, 4, "c->mxcsr"); fputc('\n', f); break;
            case MOP_FNSTCW:
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; ", f); }
                emit_write_rm_ea(f, ins, rip, 2, "0x027Fu"); fputc('\n', f); break;
            case MOP_FNSTSW:
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; ", f); }
                emit_write_rm_ea(f, ins, rip, 2, "0u"); fputc('\n', f); break;
            case MOP_RDTSC:
                fputs("t = (c->insn_count + c->aot_insn_count) * 4ULL + 0x100000ULL; r[0] = (uint32_t)t; r[2] = (uint32_t)(t >> 32);\n", f); break;
            case MOP_XGETBV:
                fputs("r[0] = 3; r[2] = 0;\n", f); break;
            case MOP_CPUID:
                fputs("mew_aot_cpuid(c);\n", f); break;

            /* ---- String Ops ---- */
            case MOP_MOVS: fprintf(f, "if (!mew_aot_movs(vm, c, %u, %d)) return;\n", sz, (ins->flags & (MDEC_REP|MDEC_REPNE)) ? 1 : 0); break;
            case MOP_STOS: fprintf(f, "if (!mew_aot_stos(vm, c, %u, %d)) return;\n", sz, (ins->flags & (MDEC_REP|MDEC_REPNE)) ? 1 : 0); break;
            case MOP_LODS: fprintf(f, "if (!mew_aot_lods(vm, c, %u, %d)) return;\n", sz, (ins->flags & (MDEC_REP|MDEC_REPNE)) ? 1 : 0); break;
            case MOP_CMPS: fprintf(f, "if (!mew_aot_cmps(vm, c, %u, %u)) return;\n", sz, (ins->flags & MDEC_REP) ? 1u : ((ins->flags & MDEC_REPNE) ? 2u : 0u)); break;
            case MOP_SCAS: fprintf(f, "if (!mew_aot_scas(vm, c, %u, %u)) return;\n", sz, (ins->flags & MDEC_REP) ? 1u : ((ins->flags & MDEC_REPNE) ? 2u : 0u)); break;

            /* ---- SSE / SSE2 Moves ---- */
            case MOP_MOVUPS_X_XM:
                emit_read_xm(f, ins, rip, next_rip, 16, "xb");
                fprintf(f, "x[%u] = xb;\n", ins->reg & 15u); break;
            case MOP_MOVUPS_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    char eb[32]; snprintf(eb, sizeof(eb), "x[%u].u8", ins->reg & 15u);
                    emit_write_xm_mem(f, ins, rip, next_rip, 16, eb);
                } else fprintf(f, "x[%u] = x[%u];\n", ins->rm_reg & 15u, ins->reg & 15u);
                break;
            case MOP_MOVSS_X_XM:
                if (ins->flags & MDEC_HAS_MEM) { emit_read_xm(f, ins, rip, next_rip, 4, "xb"); fprintf(f, "x[%u] = xb;\n", ins->reg & 15u); }
                else fprintf(f, "x[%u].u32[0] = x[%u].u32[0];\n", ins->reg & 15u, ins->rm_reg & 15u);
                break;
            case MOP_MOVSS_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    char eb[32]; snprintf(eb, sizeof(eb), "x[%u].u32[0]", ins->reg & 15u);
                    emit_write_xm_mem(f, ins, rip, next_rip, 4, eb);
                } else fprintf(f, "x[%u].u32[0] = x[%u].u32[0];\n", ins->rm_reg & 15u, ins->reg & 15u);
                break;
            case MOP_MOVSD_X_XM:
                if (ins->flags & MDEC_HAS_MEM) { emit_read_xm(f, ins, rip, next_rip, 8, "xb"); fprintf(f, "x[%u] = xb;\n", ins->reg & 15u); }
                else fprintf(f, "x[%u].u64[0] = x[%u].u64[0];\n", ins->reg & 15u, ins->rm_reg & 15u);
                break;
            case MOP_MOVSD_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    char eb[32]; snprintf(eb, sizeof(eb), "x[%u].u64[0]", ins->reg & 15u);
                    emit_write_xm_mem(f, ins, rip, next_rip, 8, eb);
                } else fprintf(f, "x[%u].u64[0] = x[%u].u64[0];\n", ins->rm_reg & 15u, ins->reg & 15u);
                break;
            case MOP_MOVD_X_RM:
                emit_read_rm(f, ins, rip, next_rip, sz, "b", false);
                fprintf(f, "x[%u].u64[0] = %s; x[%u].u64[1] = 0;\n", ins->reg & 15u, sz == 8 ? "b" : "(uint32_t)b", ins->reg & 15u); break;
            case MOP_MOVD_RM_X:
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ", f); emit_ea(f, ins, next_rip); fputs("; ", f); }
                fprintf(f, "t = x[%u].u64[0]; ", ins->reg & 15u);
                emit_write_rm_ea(f, ins, rip, sz, "t"); fputc('\n', f); break;
            case MOP_MOVQ_X_XM:
                emit_read_xm(f, ins, rip, next_rip, 8, "xb");
                fprintf(f, "x[%u].u64[0] = xb.u64[0]; x[%u].u64[1] = 0;\n", ins->reg & 15u, ins->reg & 15u); break;
            case MOP_MOVQ_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    char eb[32]; snprintf(eb, sizeof(eb), "x[%u].u64[0]", ins->reg & 15u);
                    emit_write_xm_mem(f, ins, rip, next_rip, 8, eb);
                } else fprintf(f, "x[%u].u64[0] = x[%u].u64[0]; x[%u].u64[1] = 0;\n", ins->rm_reg & 15u, ins->reg & 15u, ins->rm_reg & 15u);
                break;
            case MOP_MOVLPS_X_M:
                if (ins->flags & MDEC_HAS_MEM) { emit_read_xm(f, ins, rip, next_rip, 8, "xb"); fprintf(f, "x[%u].u64[0] = xb.u64[0];\n", ins->reg & 15u); }
                else fprintf(f, "x[%u].u64[0] = x[%u].u64[1];\n", ins->reg & 15u, ins->rm_reg & 15u);
                break;
            case MOP_MOVLPS_M_X: {
                char eb[32]; snprintf(eb, sizeof(eb), "x[%u].u64[0]", ins->reg & 15u);
                emit_write_xm_mem(f, ins, rip, next_rip, 8, eb); break;
            }
            case MOP_MOVHPS_X_M:
                if (ins->flags & MDEC_HAS_MEM) { emit_read_xm(f, ins, rip, next_rip, 8, "xb"); fprintf(f, "x[%u].u64[1] = xb.u64[0];\n", ins->reg & 15u); }
                else fprintf(f, "x[%u].u64[1] = x[%u].u64[0];\n", ins->reg & 15u, ins->rm_reg & 15u);
                break;
            case MOP_MOVHPS_M_X: {
                char eb[32]; snprintf(eb, sizeof(eb), "x[%u].u64[1]", ins->reg & 15u);
                emit_write_xm_mem(f, ins, rip, next_rip, 8, eb); break;
            }
            case MOP_MOVDDUP:
                emit_read_xm(f, ins, rip, next_rip, 8, "xb");
                fprintf(f, "x[%u].u64[0] = xb.u64[0]; x[%u].u64[1] = xb.u64[0];\n", ins->reg & 15u, ins->reg & 15u); break;
            case MOP_MOVSLDUP:
                emit_read_xm(f, ins, rip, next_rip, 16, "xb");
                fprintf(f, "x[%u].u32[0]=xb.u32[0]; x[%u].u32[1]=xb.u32[0]; x[%u].u32[2]=xb.u32[2]; x[%u].u32[3]=xb.u32[2];\n",
                        ins->reg&15u, ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MOVSHDUP:
                emit_read_xm(f, ins, rip, next_rip, 16, "xb");
                fprintf(f, "x[%u].u32[0]=xb.u32[1]; x[%u].u32[1]=xb.u32[1]; x[%u].u32[2]=xb.u32[3]; x[%u].u32[3]=xb.u32[3];\n",
                        ins->reg&15u, ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MOVMSKPS:
                fprintf(f, "xb = x[%u]; t = ((xb.u32[0]>>31)&1u)|(((xb.u32[1]>>31)&1u)<<1)|(((xb.u32[2]>>31)&1u)<<2)|(((xb.u32[3]>>31)&1u)<<3); ", ins->rm_reg & 15u);
                emit_write_gpr_stmt(f, ins->reg, 4, "t"); fputc('\n', f); break;
            case MOP_MOVMSKPD:
                fprintf(f, "xb = x[%u]; t = ((xb.u64[0]>>63)&1u)|(((xb.u64[1]>>63)&1u)<<1); ", ins->rm_reg & 15u);
                emit_write_gpr_stmt(f, ins->reg, 4, "t"); fputc('\n', f); break;
            case MOP_PMOVMSKB:
                fprintf(f, "xb = x[%u]; t = 0; for (int k=0;k<16;k++) if (xb.u8[k]&0x80u) t |= (1u<<k); ", ins->rm_reg & 15u);
                emit_write_gpr_stmt(f, ins->reg, 4, "t"); fputc('\n', f); break;

            /* ---- SSE / SSE2 FP Arithmetic ---- */
            case MOP_ADDSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] += xb.f32[0];\n", ins->reg&15u); break;
            case MOP_ADDSD: emit_read_xm(f,ins,rip,next_rip,8,"xb");  fprintf(f,"x[%u].f64[0] += xb.f64[0];\n", ins->reg&15u); break;
            case MOP_ADDPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] += xb.f32[k];\n", ins->reg&15u); break;
            case MOP_ADDPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k] += xb.f64[k];\n", ins->reg&15u); break;
            case MOP_SUBSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] -= xb.f32[0];\n", ins->reg&15u); break;
            case MOP_SUBSD: emit_read_xm(f,ins,rip,next_rip,8,"xb");  fprintf(f,"x[%u].f64[0] -= xb.f64[0];\n", ins->reg&15u); break;
            case MOP_SUBPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] -= xb.f32[k];\n", ins->reg&15u); break;
            case MOP_SUBPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k] -= xb.f64[k];\n", ins->reg&15u); break;
            case MOP_MULSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] *= xb.f32[0];\n", ins->reg&15u); break;
            case MOP_MULSD: emit_read_xm(f,ins,rip,next_rip,8,"xb");  fprintf(f,"x[%u].f64[0] *= xb.f64[0];\n", ins->reg&15u); break;
            case MOP_MULPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] *= xb.f32[k];\n", ins->reg&15u); break;
            case MOP_MULPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k] *= xb.f64[k];\n", ins->reg&15u); break;
            case MOP_DIVSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] /= xb.f32[0];\n", ins->reg&15u); break;
            case MOP_DIVSD: emit_read_xm(f,ins,rip,next_rip,8,"xb");  fprintf(f,"x[%u].f64[0] /= xb.f64[0];\n", ins->reg&15u); break;
            case MOP_DIVPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] /= xb.f32[k];\n", ins->reg&15u); break;
            case MOP_DIVPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k] /= xb.f64[k];\n", ins->reg&15u); break;
            case MOP_MINSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] = (x[%u].f32[0] < xb.f32[0]) ? x[%u].f32[0] : xb.f32[0];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MINSD: emit_read_xm(f,ins,rip,next_rip,8,"xb");  fprintf(f,"x[%u].f64[0] = (x[%u].f64[0] < xb.f64[0]) ? x[%u].f64[0] : xb.f64[0];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MINPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] = (x[%u].f32[k] < xb.f32[k]) ? x[%u].f32[k] : xb.f32[k];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MINPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k] = (x[%u].f64[k] < xb.f64[k]) ? x[%u].f64[k] : xb.f64[k];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MAXSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] = (x[%u].f32[0] > xb.f32[0]) ? x[%u].f32[0] : xb.f32[0];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MAXSD: emit_read_xm(f,ins,rip,next_rip,8,"xb");  fprintf(f,"x[%u].f64[0] = (x[%u].f64[0] > xb.f64[0]) ? x[%u].f64[0] : xb.f64[0];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MAXPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] = (x[%u].f32[k] > xb.f32[k]) ? x[%u].f32[k] : xb.f32[k];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_MAXPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k] = (x[%u].f64[k] > xb.f64[k]) ? x[%u].f64[k] : xb.f64[k];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_SQRTSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] = sqrtf(xb.f32[0]);\n", ins->reg&15u); break;
            case MOP_SQRTSD: emit_read_xm(f,ins,rip,next_rip,8,"xb");  fprintf(f,"x[%u].f64[0] = sqrt(xb.f64[0]);\n", ins->reg&15u); break;
            case MOP_SQRTPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] = sqrtf(xb.f32[k]);\n", ins->reg&15u); break;
            case MOP_SQRTPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k] = sqrt(xb.f64[k]);\n", ins->reg&15u); break;
            case MOP_RSQRTSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] = 1.0f / sqrtf(xb.f32[0]);\n", ins->reg&15u); break;
            case MOP_RSQRTPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] = 1.0f / sqrtf(xb.f32[k]);\n", ins->reg&15u); break;
            case MOP_RCPSS: emit_read_xm(f,ins,rip,next_rip,4,"xb");  fprintf(f,"x[%u].f32[0] = 1.0f / xb.f32[0];\n", ins->reg&15u); break;
            case MOP_RCPPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k] = 1.0f / xb.f32[k];\n", ins->reg&15u); break;
            case MOP_ANDPS: case MOP_PAND: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u64[0] &= xb.u64[0]; x[%u].u64[1] &= xb.u64[1];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_ANDNPS: case MOP_PANDN: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u64[0] = (~x[%u].u64[0]) & xb.u64[0]; x[%u].u64[1] = (~x[%u].u64[1]) & xb.u64[1];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_ORPS: case MOP_POR: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u64[0] |= xb.u64[0]; x[%u].u64[1] |= xb.u64[1];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_XORPS: case MOP_PXOR:
                if (!(ins->flags & MDEC_HAS_MEM) && (ins->reg & 15u) == (ins->rm_reg & 15u)) {
                    fprintf(f, "x[%u].u64[0] = 0; x[%u].u64[1] = 0;\n", ins->reg&15u, ins->reg&15u);
                } else {
                    emit_read_xm(f,ins,rip,next_rip,16,"xb");
                    fprintf(f,"x[%u].u64[0] ^= xb.u64[0]; x[%u].u64[1] ^= xb.u64[1];\n", ins->reg&15u, ins->reg&15u);
                }
                break;
            case MOP_COMISS: case MOP_UCOMISS:
                emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"aot_comiss(c, x[%u].f32[0], xb.f32[0]);\n", ins->reg&15u); break;
            case MOP_COMISD: case MOP_UCOMISD:
                emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"aot_comisd(c, x[%u].f64[0], xb.f64[0]);\n", ins->reg&15u); break;
            case MOP_CMPSS: emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"x[%u].u32[0] = aot_sse_cmp_f32(x[%u].f32[0], xb.f32[0], %u) ? 0xFFFFFFFFu : 0u;\n", ins->reg&15u, ins->reg&15u, (unsigned)(ins->imm&7)); break;
            case MOP_CMPSD_SSE: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"x[%u].u64[0] = aot_sse_cmp_f64(x[%u].f64[0], xb.f64[0], %u) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;\n", ins->reg&15u, ins->reg&15u, (unsigned)(ins->imm&7)); break;
            case MOP_CMPPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k] = aot_sse_cmp_f32(x[%u].f32[k], xb.f32[k], %u) ? 0xFFFFFFFFu : 0u;\n", ins->reg&15u, ins->reg&15u, (unsigned)(ins->imm&7)); break;
            case MOP_CMPPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k] = aot_sse_cmp_f64(x[%u].f64[k], xb.f64[k], %u) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;\n", ins->reg&15u, ins->reg&15u, (unsigned)(ins->imm&7)); break;
            case MOP_SHUFPS: {
                uint8_t m = (uint8_t)ins->imm, d = ins->reg & 15u;
                emit_read_xm(f,ins,rip,next_rip,16,"xb");
                fprintf(f,"xa = x[%u]; x[%u].u32[0]=xa.u32[%u]; x[%u].u32[1]=xa.u32[%u]; x[%u].u32[2]=xb.u32[%u]; x[%u].u32[3]=xb.u32[%u];\n",
                        d, d, m&3, d, (m>>2)&3, d, (m>>4)&3, d, (m>>6)&3); break;
            }
            case MOP_SHUFPD: {
                uint8_t m = (uint8_t)ins->imm, d = ins->reg & 15u;
                emit_read_xm(f,ins,rip,next_rip,16,"xb");
                fprintf(f,"xa = x[%u]; x[%u].u64[0]=xa.u64[%u]; x[%u].u64[1]=xb.u64[%u];\n", d, d, m&1, d, (m>>1)&1); break;
            }
            case MOP_UNPCKLPS: case MOP_PUNPCKLDQ: { uint8_t d = ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; x[%u].u32[0]=xa.u32[0]; x[%u].u32[1]=xb.u32[0]; x[%u].u32[2]=xa.u32[1]; x[%u].u32[3]=xb.u32[1];\n",d,d,d,d,d); break; }
            case MOP_UNPCKHPS: case MOP_PUNPCKHDQ: { uint8_t d = ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; x[%u].u32[0]=xa.u32[2]; x[%u].u32[1]=xb.u32[2]; x[%u].u32[2]=xa.u32[3]; x[%u].u32[3]=xb.u32[3];\n",d,d,d,d,d); break; }
            case MOP_UNPCKLPD: case MOP_PUNPCKLQDQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u64[1]=xb.u64[0];\n", ins->reg&15u); break;
            case MOP_UNPCKHPD: case MOP_PUNPCKHQDQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u64[0]=x[%u].u64[1]; x[%u].u64[1]=xb.u64[1];\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_HADDPS: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; x[%u].f32[0]=xa.f32[0]+xa.f32[1]; x[%u].f32[1]=xa.f32[2]+xa.f32[3]; x[%u].f32[2]=xb.f32[0]+xb.f32[1]; x[%u].f32[3]=xb.f32[2]+xb.f32[3];\n",d,d,d,d,d); break; }
            case MOP_HADDPD: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; x[%u].f64[0]=xa.f64[0]+xa.f64[1]; x[%u].f64[1]=xb.f64[0]+xb.f64[1];\n",d,d,d); break; }

            /* ---- SSE / SSE2 Conversions ---- */
            case MOP_CVTSI2SS: emit_read_rm(f,ins,rip,next_rip,sz,"b",false); fprintf(f,"x[%u].f32[0] = (float)aot_sext(b, %u);\n", ins->reg&15u, sz); break;
            case MOP_CVTSI2SD: emit_read_rm(f,ins,rip,next_rip,sz,"b",false); fprintf(f,"x[%u].f64[0] = (double)aot_sext(b, %u);\n", ins->reg&15u, sz); break;
            case MOP_CVTTSS2SI: emit_read_xm(f,ins,rip,next_rip,4,"xb"); emit_write_gpr_stmt(f,ins->reg,sz, sz==8?"(uint64_t)(int64_t)xb.f32[0]":"(uint32_t)(int32_t)xb.f32[0]"); fputc('\n',f); break;
            case MOP_CVTTSD2SI: emit_read_xm(f,ins,rip,next_rip,8,"xb"); emit_write_gpr_stmt(f,ins->reg,sz, sz==8?"(uint64_t)(int64_t)xb.f64[0]":"(uint32_t)(int32_t)xb.f64[0]"); fputc('\n',f); break;
            case MOP_CVTSS2SI:  emit_read_xm(f,ins,rip,next_rip,4,"xb"); emit_write_gpr_stmt(f,ins->reg,sz, sz==8?"(uint64_t)llrintf(xb.f32[0])":"(uint32_t)(int32_t)lrintf(xb.f32[0])"); fputc('\n',f); break;
            case MOP_CVTSD2SI:  emit_read_xm(f,ins,rip,next_rip,8,"xb"); emit_write_gpr_stmt(f,ins->reg,sz, sz==8?"(uint64_t)llrint(xb.f64[0])":"(uint32_t)(int32_t)lrint(xb.f64[0])"); fputc('\n',f); break;
            case MOP_CVTSS2SD: emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"x[%u].f64[0] = (double)xb.f32[0];\n", ins->reg&15u); break;
            case MOP_CVTSD2SS: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"x[%u].f32[0] = (float)xb.f64[0];\n", ins->reg&15u); break;
            case MOP_CVTPS2PD: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"x[%u].f64[0]=(double)xb.f32[0]; x[%u].f64[1]=(double)xb.f32[1];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_CVTPD2PS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].f32[0]=(float)xb.f64[0]; x[%u].f32[1]=(float)xb.f64[1]; x[%u].u64[1]=0;\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_CVTDQ2PS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k]=(float)xb.i32[k];\n", ins->reg&15u); break;
            case MOP_CVTPS2DQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].i32[k]=(int32_t)lrintf(xb.f32[k]);\n", ins->reg&15u); break;
            case MOP_CVTTPS2DQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].i32[k]=(int32_t)xb.f32[k];\n", ins->reg&15u); break;
            case MOP_CVTDQ2PD: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"x[%u].f64[0]=(double)xb.i32[0]; x[%u].f64[1]=(double)xb.i32[1];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_CVTPD2DQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].i32[0]=(int32_t)lrint(xb.f64[0]); x[%u].i32[1]=(int32_t)lrint(xb.f64[1]); x[%u].u64[1]=0;\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;
            case MOP_CVTTPD2DQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].i32[0]=(int32_t)xb.f64[0]; x[%u].i32[1]=(int32_t)xb.f64[1]; x[%u].u64[1]=0;\n", ins->reg&15u, ins->reg&15u, ins->reg&15u); break;

            /* ---- SSE2 / SSSE3 / SSE4.1 / SSE4.2 Integer SIMD ---- */
            case MOP_PADDB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]+=xb.u8[k];\n", ins->reg&15u); break;
            case MOP_PADDW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]+=xb.u16[k];\n", ins->reg&15u); break;
            case MOP_PADDD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]+=xb.u32[k];\n", ins->reg&15u); break;
            case MOP_PADDQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]+=xb.u64[k];\n", ins->reg&15u); break;
            case MOP_PADDSB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].i8[k]=aot_sat_i8((int32_t)x[%u].i8[k]+xb.i8[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PADDSW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].i16[k]=aot_sat_i16((int32_t)x[%u].i16[k]+xb.i16[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PADDUSB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]=aot_sat_u8((int32_t)x[%u].u8[k]+xb.u8[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PADDUSW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=aot_sat_u16((int32_t)x[%u].u16[k]+xb.u16[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PSUBB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]-=xb.u8[k];\n", ins->reg&15u); break;
            case MOP_PSUBW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]-=xb.u16[k];\n", ins->reg&15u); break;
            case MOP_PSUBD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]-=xb.u32[k];\n", ins->reg&15u); break;
            case MOP_PSUBQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]-=xb.u64[k];\n", ins->reg&15u); break;
            case MOP_PSUBSB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].i8[k]=aot_sat_i8((int32_t)x[%u].i8[k]-xb.i8[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PSUBSW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].i16[k]=aot_sat_i16((int32_t)x[%u].i16[k]-xb.i16[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PSUBUSB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]=aot_sat_u8((int32_t)x[%u].u8[k]-xb.u8[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PSUBUSW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=aot_sat_u16((int32_t)x[%u].u16[k]-xb.u16[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMULLW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(uint16_t)(x[%u].i16[k]*xb.i16[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMULLD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=(uint32_t)(x[%u].i32[k]*xb.i32[k]);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMULHW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(uint16_t)(((int32_t)x[%u].i16[k]*xb.i16[k])>>16);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMULHUW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(uint16_t)(((uint32_t)x[%u].u16[k]*xb.u16[k])>>16);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMULUDQ: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; x[%u].u64[0]=(uint64_t)xa.u32[0]*xb.u32[0]; x[%u].u64[1]=(uint64_t)xa.u32[2]*xb.u32[2];\n",d,d,d); break; }
            case MOP_PMULDQ:  { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; x[%u].i64[0]=(int64_t)xa.i32[0]*xb.i32[0]; x[%u].i64[1]=(int64_t)xa.i32[2]*xb.i32[2];\n",d,d,d); break; }
            case MOP_PMADDWD: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<4;k++) x[%u].i32[k]=(int32_t)xa.i16[2*k]*xb.i16[2*k]+(int32_t)xa.i16[2*k+1]*xb.i16[2*k+1];\n",d,d); break; }
            case MOP_PCMPEQB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]=(x[%u].u8[k]==xb.u8[k])?0xFFu:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PCMPEQW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(x[%u].u16[k]==xb.u16[k])?0xFFFFu:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PCMPEQD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=(x[%u].u32[k]==xb.u32[k])?0xFFFFFFFFu:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PCMPEQQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]=(x[%u].u64[k]==xb.u64[k])?0xFFFFFFFFFFFFFFFFULL:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PCMPGTB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]=(x[%u].i8[k]>xb.i8[k])?0xFFu:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PCMPGTW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(x[%u].i16[k]>xb.i16[k])?0xFFFFu:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PCMPGTD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=(x[%u].i32[k]>xb.i32[k])?0xFFFFFFFFu:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PCMPGTQ: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]=(x[%u].i64[k]>xb.i64[k])?0xFFFFFFFFFFFFFFFFULL:0;\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMINUB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) if(xb.u8[k]<x[%u].u8[k]) x[%u].u8[k]=xb.u8[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMAXUB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) if(xb.u8[k]>x[%u].u8[k]) x[%u].u8[k]=xb.u8[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMINSW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) if(xb.i16[k]<x[%u].i16[k]) x[%u].i16[k]=xb.i16[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMAXSW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) if(xb.i16[k]>x[%u].i16[k]) x[%u].i16[k]=xb.i16[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMINSB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) if(xb.i8[k]<x[%u].i8[k]) x[%u].i8[k]=xb.i8[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMAXSB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) if(xb.i8[k]>x[%u].i8[k]) x[%u].i8[k]=xb.i8[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMINUW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) if(xb.u16[k]<x[%u].u16[k]) x[%u].u16[k]=xb.u16[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMAXUW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) if(xb.u16[k]>x[%u].u16[k]) x[%u].u16[k]=xb.u16[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMINSD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) if(xb.i32[k]<x[%u].i32[k]) x[%u].i32[k]=xb.i32[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMAXSD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) if(xb.i32[k]>x[%u].i32[k]) x[%u].i32[k]=xb.i32[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMINUD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) if(xb.u32[k]<x[%u].u32[k]) x[%u].u32[k]=xb.u32[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PMAXUD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) if(xb.u32[k]>x[%u].u32[k]) x[%u].u32[k]=xb.u32[k];\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PAVGB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]=(uint8_t)(((uint32_t)x[%u].u8[k]+xb.u8[k]+1u)>>1);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PAVGW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(uint16_t)(((uint32_t)x[%u].u16[k]+xb.u16[k]+1u)>>1);\n", ins->reg&15u, ins->reg&15u); break;
            case MOP_PUNPCKLBW: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<8;k++){x[%u].u8[2*k]=xa.u8[k]; x[%u].u8[2*k+1]=xb.u8[k];}\n",d,d,d); break; }
            case MOP_PUNPCKHBW: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<8;k++){x[%u].u8[2*k]=xa.u8[8+k]; x[%u].u8[2*k+1]=xb.u8[8+k];}\n",d,d,d); break; }
            case MOP_PUNPCKLWD: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<4;k++){x[%u].u16[2*k]=xa.u16[k]; x[%u].u16[2*k+1]=xb.u16[k];}\n",d,d,d); break; }
            case MOP_PUNPCKHWD: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<4;k++){x[%u].u16[2*k]=xa.u16[4+k]; x[%u].u16[2*k+1]=xb.u16[4+k];}\n",d,d,d); break; }
            case MOP_PACKSSWB:  { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<8;k++){x[%u].i8[k]=aot_sat_i8(xa.i16[k]); x[%u].i8[8+k]=aot_sat_i8(xb.i16[k]);}\n",d,d,d); break; }
            case MOP_PACKUSWB:  { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<8;k++){x[%u].u8[k]=aot_sat_u8(xa.i16[k]); x[%u].u8[8+k]=aot_sat_u8(xb.i16[k]);}\n",d,d,d); break; }
            case MOP_PACKSSDW:  { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<4;k++){x[%u].i16[k]=aot_sat_i16(xa.i32[k]); x[%u].i16[4+k]=aot_sat_i16(xb.i32[k]);}\n",d,d,d); break; }
            case MOP_PACKUSDW:  { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<4;k++){x[%u].u16[k]=aot_sat_u16(xa.i32[k]); x[%u].u16[4+k]=aot_sat_u16(xb.i32[k]);}\n",d,d,d); break; }
            case MOP_PSHUFD: { uint8_t d=ins->reg&15u, m=(uint8_t)ins->imm; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u32[0]=xb.u32[%u]; x[%u].u32[1]=xb.u32[%u]; x[%u].u32[2]=xb.u32[%u]; x[%u].u32[3]=xb.u32[%u];\n",d,m&3,d,(m>>2)&3,d,(m>>4)&3,d,(m>>6)&3); break; }
            case MOP_PSHUFLW: { uint8_t d=ins->reg&15u, m=(uint8_t)ins->imm; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u16[0]=xb.u16[%u]; x[%u].u16[1]=xb.u16[%u]; x[%u].u16[2]=xb.u16[%u]; x[%u].u16[3]=xb.u16[%u]; x[%u].u64[1]=xb.u64[1];\n",d,m&3,d,(m>>2)&3,d,(m>>4)&3,d,(m>>6)&3,d); break; }
            case MOP_PSHUFHW: { uint8_t d=ins->reg&15u, m=(uint8_t)ins->imm; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"x[%u].u64[0]=xb.u64[0]; x[%u].u16[4]=xb.u16[%u]; x[%u].u16[5]=xb.u16[%u]; x[%u].u16[6]=xb.u16[%u]; x[%u].u16[7]=xb.u16[%u];\n",d,d,4+(m&3),d,4+((m>>2)&3),d,4+((m>>4)&3),d,4+((m>>6)&3)); break; }
            case MOP_PSHUFB: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"xa=x[%u]; for(int k=0;k<16;k++) x[%u].u8[k]=(xb.u8[k]&0x80u)?0:xa.u8[xb.u8[k]&15u];\n",d,d); break; }

            /* SIMD shifts */
            case MOP_PSLLW: case MOP_PSLLW_I: case MOP_PSLLD: case MOP_PSLLD_I: case MOP_PSLLQ: case MOP_PSLLQ_I:
            case MOP_PSRLW: case MOP_PSRLW_I: case MOP_PSRLD: case MOP_PSRLD_I: case MOP_PSRLQ: case MOP_PSRLQ_I:
            case MOP_PSRAW: case MOP_PSRAW_I: case MOP_PSRAD: case MOP_PSRAD_I: {
                bool is_i = (ins->op==MOP_PSLLW_I||ins->op==MOP_PSLLD_I||ins->op==MOP_PSLLQ_I||
                             ins->op==MOP_PSRLW_I||ins->op==MOP_PSRLD_I||ins->op==MOP_PSRLQ_I||
                             ins->op==MOP_PSRAW_I||ins->op==MOP_PSRAD_I);
                uint8_t d = is_i ? (ins->rm_reg & 15u) : (ins->reg & 15u);
                if (is_i) fprintf(f, "t = %lluULL; ", (unsigned long long)(uint64_t)ins->imm);
                else { emit_read_xm(f, ins, rip, next_rip, 16, "xb"); fputs("t = xb.u64[0]; ", f); }
                if (ins->op==MOP_PSLLW||ins->op==MOP_PSLLW_I)      fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(t>=16)?0:(uint16_t)(x[%u].u16[k]<<t);\n",d,d);
                else if (ins->op==MOP_PSLLD||ins->op==MOP_PSLLD_I) fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=(t>=32)?0:(x[%u].u32[k]<<t);\n",d,d);
                else if (ins->op==MOP_PSLLQ||ins->op==MOP_PSLLQ_I) fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]=(t>=64)?0:(x[%u].u64[k]<<t);\n",d,d);
                else if (ins->op==MOP_PSRLW||ins->op==MOP_PSRLW_I) fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(t>=16)?0:(uint16_t)(x[%u].u16[k]>>t);\n",d,d);
                else if (ins->op==MOP_PSRLD||ins->op==MOP_PSRLD_I) fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=(t>=32)?0:(x[%u].u32[k]>>t);\n",d,d);
                else if (ins->op==MOP_PSRLQ||ins->op==MOP_PSRLQ_I) fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]=(t>=64)?0:(x[%u].u64[k]>>t);\n",d,d);
                else if (ins->op==MOP_PSRAW||ins->op==MOP_PSRAW_I) fprintf(f,"if(t>15)t=15; for(int k=0;k<8;k++) x[%u].i16[k]=(int16_t)(x[%u].i16[k]>>t);\n",d,d);
                else                                                fprintf(f,"if(t>31)t=31; for(int k=0;k<4;k++) x[%u].i32[k]=(x[%u].i32[k]>>t);\n",d,d);
                break;
            }
            case MOP_PSLLDQ: { uint8_t d=ins->rm_reg&15u; uint32_t sh=(uint32_t)ins->imm; if (sh<16) fprintf(f,"xa.u64[0]=0; xa.u64[1]=0; memcpy(xa.u8+%u, x[%u].u8, %u); x[%u]=xa;\n", sh, d, 16-sh, d); else fprintf(f,"x[%u].u64[0]=0; x[%u].u64[1]=0;\n", d, d); break; }
            case MOP_PSRLDQ: { uint8_t d=ins->rm_reg&15u; uint32_t sh=(uint32_t)ins->imm; if (sh<16) fprintf(f,"xa.u64[0]=0; xa.u64[1]=0; memcpy(xa.u8, x[%u].u8+%u, %u); x[%u]=xa;\n", d, sh, 16-sh, d); else fprintf(f,"x[%u].u64[0]=0; x[%u].u64[1]=0;\n", d, d); break; }

            /* SSE4.1 / SSSE3 / SSE4.2 */
            case MOP_PINSRB: emit_read_rm(f,ins,rip,next_rip,1,"b",false); fprintf(f,"x[%u].u8[%u]=(uint8_t)b;\n", ins->reg&15u, (unsigned)(ins->imm&15)); break;
            case MOP_PINSRW: emit_read_rm(f,ins,rip,next_rip,2,"b",false); fprintf(f,"x[%u].u16[%u]=(uint16_t)b;\n", ins->reg&15u, (unsigned)(ins->imm&7)); break;
            case MOP_PINSRD: emit_read_rm(f,ins,rip,next_rip,sz,"b",false); if (sz==8) fprintf(f,"x[%u].u64[%u]=b;\n",ins->reg&15u,(unsigned)(ins->imm&1)); else fprintf(f,"x[%u].u32[%u]=(uint32_t)b;\n",ins->reg&15u,(unsigned)(ins->imm&3)); break;
            case MOP_PEXTRB:
                fprintf(f,"t = x[%u].u8[%u]; ", ins->reg&15u, (unsigned)(ins->imm&15));
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ",f); emit_ea(f,ins,next_rip); fprintf(f,"; if (!aot_wr8(vm,c,ea,0x%llxULL,t)) return;\n",(unsigned long long)rip); }
                else { emit_write_gpr_stmt(f,ins->rm_reg,4,"t"); fputc('\n',f); }
                break;
            case MOP_PEXTRW_R: fprintf(f,"t = x[%u].u16[%u]; ", ins->rm_reg&15u, (unsigned)(ins->imm&7)); emit_write_gpr_stmt(f,ins->reg,4,"t"); fputc('\n',f); break;
            case MOP_PEXTRW_M:
                fprintf(f,"t = x[%u].u16[%u]; ", ins->reg&15u, (unsigned)(ins->imm&7));
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ",f); emit_ea(f,ins,next_rip); fprintf(f,"; if (!aot_wr16(vm,c,ea,0x%llxULL,t)) return;\n",(unsigned long long)rip); }
                else { emit_write_gpr_stmt(f,ins->rm_reg,4,"t"); fputc('\n',f); }
                break;
            case MOP_PEXTRD: case MOP_EXTRACTPS:
                if (sz==8) fprintf(f,"t = x[%u].u64[%u]; ", ins->reg&15u, (unsigned)(ins->imm&1));
                else       fprintf(f,"t = x[%u].u32[%u]; ", ins->reg&15u, (unsigned)(ins->imm&3));
                if (ins->flags & MDEC_HAS_MEM) { fputs("ea = ",f); emit_ea(f,ins,next_rip); fputs("; ",f); }
                emit_write_rm_ea(f,ins,rip,sz,"t"); fputc('\n',f); break;
            case MOP_PMOVSXBW: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].i16[k]=xb.i8[k];\n", ins->reg&15u); break;
            case MOP_PMOVSXBD: emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].i32[k]=xb.i8[k];\n", ins->reg&15u); break;
            case MOP_PMOVSXBQ: emit_read_xm(f,ins,rip,next_rip,2,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].i64[k]=xb.i8[k];\n", ins->reg&15u); break;
            case MOP_PMOVSXWD: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].i32[k]=xb.i16[k];\n", ins->reg&15u); break;
            case MOP_PMOVSXWQ: emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].i64[k]=xb.i16[k];\n", ins->reg&15u); break;
            case MOP_PMOVSXDQ: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].i64[k]=xb.i32[k];\n", ins->reg&15u); break;
            case MOP_PMOVZXBW: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=xb.u8[k];\n", ins->reg&15u); break;
            case MOP_PMOVZXBD: emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=xb.u8[k];\n", ins->reg&15u); break;
            case MOP_PMOVZXBQ: emit_read_xm(f,ins,rip,next_rip,2,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]=xb.u8[k];\n", ins->reg&15u); break;
            case MOP_PMOVZXWD: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=xb.u16[k];\n", ins->reg&15u); break;
            case MOP_PMOVZXWQ: emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]=xb.u16[k];\n", ins->reg&15u); break;
            case MOP_PMOVZXDQ: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].u64[k]=xb.u32[k];\n", ins->reg&15u); break;
            case MOP_PTEST:
                emit_read_xm(f,ins,rip,next_rip,16,"xb");
                fprintf(f,"xa=x[%u]; c->rflags=(c->rflags&~(MEW_FLAG_ZF|MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_SF|MEW_FLAG_AF|MEW_FLAG_PF))|((((xa.u64[0]&xb.u64[0])|(xa.u64[1]&xb.u64[1]))==0)?MEW_FLAG_ZF:0)|((((~xa.u64[0]&xb.u64[0])|(~xa.u64[1]&xb.u64[1]))==0)?MEW_FLAG_CF:0);\n", ins->reg&15u); break;
            case MOP_PABSB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) x[%u].u8[k]=(uint8_t)(xb.i8[k]<0?-xb.i8[k]:xb.i8[k]);\n", ins->reg&15u); break;
            case MOP_PABSW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) x[%u].u16[k]=(uint16_t)(xb.i16[k]<0?-xb.i16[k]:xb.i16[k]);\n", ins->reg&15u); break;
            case MOP_PABSD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].u32[k]=(uint32_t)(xb.i32[k]<0?-xb.i32[k]:xb.i32[k]);\n", ins->reg&15u); break;
            case MOP_ROUNDPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) x[%u].f32[k]=(float)aot_sse_round_d(xb.f32[k],%u);\n", ins->reg&15u, (unsigned)(ins->imm&3)); break;
            case MOP_ROUNDPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) x[%u].f64[k]=aot_sse_round_d(xb.f64[k],%u);\n", ins->reg&15u, (unsigned)(ins->imm&3)); break;
            case MOP_ROUNDSS: emit_read_xm(f,ins,rip,next_rip,4,"xb"); fprintf(f,"x[%u].f32[0]=(float)aot_sse_round_d(xb.f32[0],%u);\n", ins->reg&15u, (unsigned)(ins->imm&3)); break;
            case MOP_ROUNDSD: emit_read_xm(f,ins,rip,next_rip,8,"xb"); fprintf(f,"x[%u].f64[0]=aot_sse_round_d(xb.f64[0],%u);\n", ins->reg&15u, (unsigned)(ins->imm&3)); break;
            case MOP_BLENDPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) if(%u&(1u<<k)) x[%u].u32[k]=xb.u32[k];\n", (unsigned)(ins->imm&15), ins->reg&15u); break;
            case MOP_BLENDPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) if(%u&(1u<<k)) x[%u].u64[k]=xb.u64[k];\n", (unsigned)(ins->imm&3), ins->reg&15u); break;
            case MOP_PBLENDW: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<8;k++) if(%u&(1u<<k)) x[%u].u16[k]=xb.u16[k];\n", (unsigned)(ins->imm&255), ins->reg&15u); break;
            case MOP_PBLENDVB: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<16;k++) if(x[0].u8[k]&0x80u) x[%u].u8[k]=xb.u8[k];\n", ins->reg&15u); break;
            case MOP_BLENDVPS: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<4;k++) if(x[0].u32[k]&0x80000000u) x[%u].u32[k]=xb.u32[k];\n", ins->reg&15u); break;
            case MOP_BLENDVPD: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"for(int k=0;k<2;k++) if(x[0].u64[k]&0x8000000000000000ULL) x[%u].u64[k]=xb.u64[k];\n", ins->reg&15u); break;
            case MOP_PALIGNR: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"{ uint8_t cat[32]; memcpy(cat,xb.u8,16); memcpy(cat+16,x[%u].u8,16); memset(x[%u].u8,0,16); for(int k=0;k<16;k++) if(%u+(unsigned)k<32) x[%u].u8[k]=cat[%u+k]; }\n",d,d,(unsigned)ins->imm,d,(unsigned)ins->imm); break; }
            case MOP_INSERTPS: {
                uint8_t d=ins->reg&15u, m=(uint8_t)ins->imm;
                emit_read_xm(f,ins,rip,next_rip,(ins->flags&MDEC_HAS_MEM)?4:16,"xb");
                if (ins->flags & MDEC_HAS_MEM) fprintf(f,"x[%u].f32[%u] = xb.f32[0]; ", d, (m>>4)&3);
                else fprintf(f,"x[%u].f32[%u] = xb.f32[%u]; ", d, (m>>4)&3, (m>>6)&3);
                for (int k=0;k<4;k++) if (m&(1u<<k)) fprintf(f,"x[%u].u32[%d]=0; ", d, k);
                fputc('\n', f); break;
            }
            case MOP_DPPS: { uint8_t d=ins->reg&15u, m=(uint8_t)ins->imm; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"{ float s=0; for(int k=0;k<4;k++) if(%u&(1u<<(4+k))) s+=x[%u].f32[k]*xb.f32[k]; for(int k=0;k<4;k++) x[%u].f32[k]=(%u&(1u<<k))?s:0.0f; }\n",m,d,d,m); break; }
            case MOP_DPPD: { uint8_t d=ins->reg&15u, m=(uint8_t)ins->imm; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"{ double s=0; for(int k=0;k<2;k++) if(%u&(1u<<(4+k))) s+=x[%u].f64[k]*xb.f64[k]; for(int k=0;k<2;k++) x[%u].f64[k]=(%u&(1u<<k))?s:0.0; }\n",m,d,d,m); break; }
            case MOP_PSADBW: { uint8_t d=ins->reg&15u; emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"{ uint16_t s0=0,s1=0; for(int k=0;k<8;k++){int dd=(int)x[%u].u8[k]-(int)xb.u8[k]; s0+=(uint16_t)(dd<0?-dd:dd);} for(int k=8;k<16;k++){int dd=(int)x[%u].u8[k]-(int)xb.u8[k]; s1+=(uint16_t)(dd<0?-dd:dd);} x[%u].u64[0]=s0; x[%u].u64[1]=s1; }\n",d,d,d,d); break; }
            case MOP_PCMPISTRI: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"mew_aot_pcmpstr(c,&x[%u],&xb,%u,false,false);\n",ins->reg&15u,(unsigned)(ins->imm&255)); break;
            case MOP_PCMPISTRM: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"mew_aot_pcmpstr(c,&x[%u],&xb,%u,false,true);\n",ins->reg&15u,(unsigned)(ins->imm&255)); break;
            case MOP_PCMPESTRI: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"mew_aot_pcmpstr(c,&x[%u],&xb,%u,true,false);\n",ins->reg&15u,(unsigned)(ins->imm&255)); break;
            case MOP_PCMPESTRM: emit_read_xm(f,ins,rip,next_rip,16,"xb"); fprintf(f,"mew_aot_pcmpstr(c,&x[%u],&xb,%u,true,true);\n",ins->reg&15u,(unsigned)(ins->imm&255)); break;

            default:
                /* Seamless interpreter fallback for any unexpected opcode */
                emit_bb_count(f, &bb_insns);
                fprintf(f, "c->rip = 0x%llxULL; return;\n", (unsigned long long)rip);
                break;
        }

        /* If linear execution reaches a gap (non-contiguous next decoded item), safely exit to interpreter */
        if (i + 1 < cnt && (off + ins->len != items[i + 1].off) &&
            ins->op != MOP_RET && ins->op != MOP_RET_I && ins->op != MOP_JMP_REL && ins->op != MOP_JMP_RM && ins->op != MOP_INT3) {
            fputs("    ", f); emit_bb_count(f, &bb_insns);
            fprintf(f, "c->rip = 0x%llxULL; return;\n", (unsigned long long)next_rip);
        }
    }

    fputs("    ", f); emit_bb_count(f, &bb_insns);
    uint64_t fallthrough_rip = fn_va + items[cnt - 1].off + items[cnt - 1].ins.len;
    fprintf(f, "c->rip = 0x%llxULL;\n}\n\n", (unsigned long long)fallthrough_rip);
    free(back_targets);
    free(need_flags);
}

int main(int argc, char **argv) {
    const char *exe_path = NULL;
    const char *out_dir  = NULL;
    uint32_t num_shards  = 64;
    uint32_t max_fn_sz   = 65536;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--exe") == 0 && i + 1 < argc) exe_path = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_dir = argv[++i];
        else if (strcmp(argv[i], "--shards") == 0 && i + 1 < argc) num_shards = (uint32_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--max-fn-sz") == 0 && i + 1 < argc) max_fn_sz = (uint32_t)atoi(argv[++i]);
    }
    if (!exe_path || !out_dir) {
        fprintf(stderr, "Usage: mew_aot_recomp --exe <Mewgenics.exe> --out <aot_gen_dir> [--shards 64] [--max-fn-sz 65536]\n");
        return 1;
    }
    if (num_shards < 1) num_shards = 1;
    if (num_shards > 256) num_shards = 256;

    PeFile pe;
    if (!pe_load(&pe, exe_path)) return 1;
    printf("[aot] Loaded PE64 %s: img_base=0x%llx .text=0x%x+%uB\n",
           exe_path, (unsigned long long)pe.img_base, pe.text_va, pe.text_rs);

    uint8_t *hle_bs    = (uint8_t *)calloc((pe.text_rs >> 3) + 16, 1);
    uint8_t *lifted_bs = (uint8_t *)calloc((pe.text_rs >> 3) + 16, 1);

    /* 1. Mark all exported SDL3 / FAudio RVAs so they stay native HLE stubs! */
    uint32_t hle_skipped = 0;
    if (pe.exp_rva && pe.exp_sz) {
        bool ok = false;
        uint32_t eo = pe_r2f(&pe, pe.exp_rva, &ok);
        if (ok) {
            uint32_t num_names = rd32(pe.data + eo + 24);
            uint32_t fn_rva  = rd32(pe.data + eo + 28);
            uint32_t nm_rva  = rd32(pe.data + eo + 32);
            uint32_t ord_rva = rd32(pe.data + eo + 36);
            bool ok1=false, ok2=false, ok3=false;
            uint32_t fno = pe_r2f(&pe, fn_rva, &ok1);
            uint32_t nmo = pe_r2f(&pe, nm_rva, &ok2);
            uint32_t oro = pe_r2f(&pe, ord_rva, &ok3);
            if (ok1 && ok2 && ok3) {
                for (uint32_t i = 0; i < num_names; ++i) {
                    bool okn = false;
                    uint32_t sno = pe_r2f(&pe, rd32(pe.data + nmo + i * 4), &okn);
                    if (!okn) continue;
                    const char *nm = (const char *)(pe.data + sno);
                    if (is_hle_export_name(nm)) {
                        uint16_t ord = rd16(pe.data + oro + i * 2);
                        uint32_t target_rva = rd32(pe.data + fno + (uint32_t)ord * 4);
                        if (target_rva >= pe.text_va && target_rva < pe.text_va + pe.text_rs) {
                            bs_set(hle_bs, target_rva - pe.text_va);
                            hle_skipped++;
                        }
                    }
                }
            }
        }
    }
    printf("[aot] Excluded %u HLE-hooked SDL3/FAudio export entries from AOT lifting\n", hle_skipped);

    /* 2. Collect all .pdata functions */
    bool exc_ok = false;
    uint32_t po = pe_r2f(&pe, pe.exc_rva, &exc_ok);
    if (!exc_ok || pe.exc_sz < 12) { fprintf(stderr, "[aot] No .pdata found\n"); return 1; }
    uint32_t pdata_n = pe.exc_sz / 12;
    size_t fn_cap = pdata_n + 16384;
    FnDesc *fns = (FnDesc *)calloc(fn_cap, sizeof(FnDesc));
    size_t fn_n = 0;
    uint32_t oversized = 0;

    uint8_t *covered_bs = (uint8_t *)calloc((pe.text_rs >> 3) + 16, 1);

    for (uint32_t i = 0; i < pdata_n; ++i) {
        uint32_t b = rd32(pe.data + po + i * 12);
        uint32_t e = rd32(pe.data + po + i * 12 + 4);
        if (b < pe.text_va || e <= b || e > pe.text_va + pe.text_rs) continue;
        /* Mark ALL .pdata ranges (even HLE & oversized >max_fn_sz!) so leaf discovery never truncates them */
        for (uint32_t r = b; r < e; ++r) bs_set(covered_bs, r - pe.text_va);
        if (bs_get(hle_bs, b - pe.text_va)) continue;
        if (e - b > max_fn_sz) { oversized++; continue; }
        fns[fn_n].begin_rva = b;
        fns[fn_n].end_rva   = e;
        fn_n++;
    }
    qsort(fns, fn_n, sizeof(FnDesc), cmp_fn_desc);
    /* Deduplicate identical begin_rva */
    size_t uniq = 0;
    for (size_t i = 0; i < fn_n; ++i) {
        if (uniq == 0 || fns[i].begin_rva != fns[uniq - 1].begin_rva) fns[uniq++] = fns[i];
        else if (fns[i].end_rva > fns[uniq - 1].end_rva) fns[uniq - 1].end_rva = fns[i].end_rva;
    }
    fn_n = uniq;

    for (size_t i = 0; i < fn_n; ++i) {
        bs_set(lifted_bs, fns[i].begin_rva - pe.text_va);
    }

    /* 3. Discover direct-CALL leaf functions not present in .pdata! */
    uint32_t *leaf_rvas = (uint32_t *)malloc(32768 * sizeof(uint32_t));
    size_t leaf_n = 0, leaf_cap = 32768;
    for (size_t i = 0; i < fn_n; ++i) {
        DecItem *items = NULL; size_t icnt = 0; uint8_t *lbl = NULL;
        if (!decode_function_bfs(&pe, fns[i].begin_rva, fns[i].end_rva, &items, &icnt, &lbl, NULL)) continue;
        uint64_t fn_va = pe.img_base + fns[i].begin_rva;
        for (size_t k = 0; k < icnt; ++k) {
            if (items[k].ins.op == MOP_CALL_REL || items[k].ins.op == MOP_JMP_REL) {
                uint64_t tva = fn_va + items[k].off + items[k].ins.len + (int64_t)items[k].ins.disp;
                if (tva >= pe.img_base + pe.text_va && tva < pe.img_base + pe.text_va + pe.text_rs) {
                    uint32_t trva = (uint32_t)(tva - pe.img_base);
                    uint32_t toff = trva - pe.text_va;
                    if (!bs_get(hle_bs, toff) && !bs_get(covered_bs, toff) && !bs_get(lifted_bs, toff)) {
                        bs_set(lifted_bs, toff);
                        if (leaf_n >= leaf_cap) { leaf_cap *= 2; leaf_rvas = (uint32_t *)realloc(leaf_rvas, leaf_cap * sizeof(uint32_t)); }
                        leaf_rvas[leaf_n++] = trva;
                    }
                }
            }
        }
        free(items); free(lbl);
    }
    /* Compute bounded end_rva for each discovered leaf function (stop at covered_bs or next leaf or 4KB;
     * never scan raw bytes for 0xCC since 0xCC occurs inside normal disp32/rel32 operands!) */
    for (size_t i = 0; i < leaf_n; ++i) {
        uint32_t b = leaf_rvas[i];
        uint32_t e = b;
        uint32_t lim = b + 4096;
        if (lim > pe.text_va + pe.text_rs) lim = pe.text_va + pe.text_rs;
        while (e < lim) {
            if (e > b && (bs_get(covered_bs, e - pe.text_va) || bs_get(lifted_bs, e - pe.text_va))) break;
            e++;
        }
        if (e > b) {
            if (fn_n >= fn_cap) { fn_cap *= 2; fns = (FnDesc *)realloc(fns, fn_cap * sizeof(FnDesc)); }
            fns[fn_n].begin_rva = b;
            fns[fn_n].end_rva   = e;
            fns[fn_n].is_leaf   = true;
            fn_n++;
        }
    }
    free(leaf_rvas);
    free(covered_bs);
    qsort(fns, fn_n, sizeof(FnDesc), cmp_fn_desc);

    /* Recompute exact lifted_bs only for functions that decode cleanly! */
    memset(lifted_bs, 0, (pe.text_rs >> 3) + 16);
    size_t valid_fns = 0;
    for (size_t i = 0; i < fn_n; ++i) {
        DecItem *items = NULL; size_t icnt = 0; uint8_t *lbl = NULL;
        if (decode_function_bfs(&pe, fns[i].begin_rva, fns[i].end_rva, &items, &icnt, &lbl, NULL)) {
            fns[i].lifted = true;
            bs_set(lifted_bs, fns[i].begin_rva - pe.text_va);
            valid_fns++;
            free(items); free(lbl);
        }
    }
    printf("[aot] Lifting %zu native C11 functions (%zu .pdata + leaf, %u >%uB skipped) into %u shards...\n",
           valid_fns, fn_n, oversized, max_fn_sz, num_shards);

    MKDIR(out_dir);

    /* 4. Emit aot_protos.h */
    char pbuf[512];
    snprintf(pbuf, sizeof(pbuf), "%s/aot_protos.h", out_dir);
    FILE *fp_h = fopen(pbuf, "w");
    if (!fp_h) { fprintf(stderr, "[aot] Failed to write %s\n", pbuf); return 1; }
    fputs("#pragma once\n#include \"mew_aot_runtime.h\"\n\n#ifdef MEW_AOT_DYLIB\n#pragma GCC visibility push(hidden)\n#endif\n\n", fp_h);
    for (size_t i = 0; i < fn_n; ++i) {
        if (!fns[i].lifted) continue;
        fprintf(fp_h, "void mew_fn_%llx(MewVm *restrict vm, MewCpu *restrict c);\n", (unsigned long long)(pe.img_base + fns[i].begin_rva));
    }
    fputs("\n#ifdef MEW_AOT_DYLIB\n#pragma GCC visibility pop\n__attribute__((visibility(\"default\")))\nuint32_t mew_aot_dylib_init(MewVm *vm, const MewAotHostApi *api);\n#else\nvoid mew_aot_register_all(MewVm *vm);\n#endif\n", fp_h);
    fclose(fp_h);

    /* 5. Emit sharded C11 files */
    FILE **shards = (FILE **)calloc(num_shards, sizeof(FILE *));
    for (uint32_t s = 0; s < num_shards; ++s) {
        snprintf(pbuf, sizeof(pbuf), "%s/aot_shard_%03u.c", out_dir, s);
        shards[s] = fopen(pbuf, "w");
        if (!shards[s]) { fprintf(stderr, "[aot] Failed to write %s\n", pbuf); return 1; }
        fputs("#include \"aot_protos.h\"\n\n", shards[s]);
    }

    uint64_t total_insns = 0;
    uint32_t sw_fns = 0;
    size_t emitted = 0;
    for (size_t i = 0; i < fn_n; ++i) {
        if (!fns[i].lifted) continue;
        DecItem *items = NULL; size_t icnt = 0; uint8_t *lbl = NULL; uint8_t *sw_tg = NULL;
        if (!decode_function_bfs(&pe, fns[i].begin_rva, fns[i].end_rva, &items, &icnt, &lbl, &sw_tg)) continue;
        uint32_t fsz = fns[i].end_rva - fns[i].begin_rva;
        for (uint32_t k = 0; k < fsz; ++k) { if (sw_tg[k]) { sw_fns++; break; } }
        FILE *sf = shards[(fns[i].begin_rva >> 4) % num_shards];
        emit_function_c(sf, &pe, lifted_bs, fns[i].begin_rva, fns[i].end_rva, items, icnt, lbl, sw_tg);
        total_insns += icnt;
        emitted++;
        free(items); free(lbl); free(sw_tg);
    }
    printf("[aot] Recovered %u functions with native C11 switch jump tables!\n", sw_fns);
    for (uint32_t s = 0; s < num_shards; ++s) fclose(shards[s]);
    free(shards);

    /* 6. Emit aot_dispatch.c */
    snprintf(pbuf, sizeof(pbuf), "%s/aot_dispatch.c", out_dir);
    FILE *fp_d = fopen(pbuf, "w");
    if (!fp_d) { fprintf(stderr, "[aot] Failed to write %s\n", pbuf); return 1; }
    fputs("#include \"aot_protos.h\"\n\n", fp_d);
    fputs("static const MewAotSlot kMewAotTable[] = {\n", fp_d);
    for (size_t i = 0; i < fn_n; ++i) {
        if (!fns[i].lifted) continue;
        uint64_t va = pe.img_base + fns[i].begin_rva;
        fprintf(fp_d, "    { 0x%llxULL, mew_fn_%llx },\n", (unsigned long long)va, (unsigned long long)va);
    }
    fputs("};\n\n", fp_d);
    fputs("#ifdef MEW_AOT_DYLIB\n", fp_d);
    fputs("MewAotHostApi g_mew_aot_api __attribute__((visibility(\"hidden\")));\n", fp_d);
    fputs("__attribute__((visibility(\"hidden\"))) void *memcpy(void *dst, const void *src, size_t n) {\n", fp_d);
    fputs("    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;\n", fp_d);
    fputs("    for (size_t i = 0; i < n; ++i) d[i] = s[i];\n", fp_d);
    fputs("    return dst;\n}\n", fp_d);
    fputs("__attribute__((visibility(\"hidden\"))) void *memset(void *dst, int v, size_t n) {\n", fp_d);
    fputs("    uint8_t *d = (uint8_t *)dst;\n", fp_d);
    fputs("    for (size_t i = 0; i < n; ++i) d[i] = (uint8_t)v;\n", fp_d);
    fputs("    return dst;\n}\n", fp_d);
    fputs("__attribute__((visibility(\"default\")))\n", fp_d);
    fputs("uint32_t mew_aot_dylib_init(MewVm *vm, const MewAotHostApi *api) {\n", fp_d);
    fputs("    if (!vm || !api || api->abi_version != MEW_AOT_HOST_API_VERSION ||\n", fp_d);
    fputs("        api->struct_size != sizeof(MewAotHostApi) ||\n", fp_d);
    fputs("        api->vm_size != sizeof(MewVm) || api->cpu_size != sizeof(MewCpu) ||\n", fp_d);
    fputs("        api->off_tlb_epoch != offsetof(MewVm, tlb_epoch) ||\n", fp_d);
    fputs("        api->off_quit_req != offsetof(MewVm, quit_requested) ||\n", fp_d);
    fputs("        api->off_exe_host != offsetof(MewVm, exe_host) ||\n", fp_d);
    fputs("        api->off_cpu_stack_host != offsetof(MewCpu, stack_host) ||\n", fp_d);
    fputs("        api->off_cpu_tlb != offsetof(MewCpu, tlb)) return 0;\n", fp_d);
    fputs("    g_mew_aot_api = *api;\n", fp_d);
    fputs("    const size_t n = sizeof(kMewAotTable) / sizeof(kMewAotTable[0]);\n", fp_d);
    fputs("    for (size_t i = 0; i < n; ++i) g_mew_aot_api.register_fn(vm, kMewAotTable[i].va, kMewAotTable[i].fn);\n", fp_d);
    fputs("    return (uint32_t)n;\n}\n", fp_d);
    fputs("#else\n", fp_d);
    fputs("void mew_aot_register_all(MewVm *vm) {\n", fp_d);
    fputs("    const size_t n = sizeof(kMewAotTable) / sizeof(kMewAotTable[0]);\n", fp_d);
    fputs("    for (size_t i = 0; i < n; ++i) mew_aot_register_fn(vm, kMewAotTable[i].va, kMewAotTable[i].fn);\n", fp_d);
    fputs("    mew_vm_log(vm, \"[aot] Registered %zu native compiled AOT functions (ZERO JIT)!\", n);\n", fp_d);
    fputs("}\n#endif\n", fp_d);
    fclose(fp_d);

    printf("[aot] SUCCESS! Emitted %zu functions (%llu x86_64 instructions) into %u shards at %s\n",
           emitted, (unsigned long long)total_insns, num_shards, out_dir);

    free(fns);
    free(hle_bs);
    free(lifted_bs);
    free(pe.data);
    return 0;
}
