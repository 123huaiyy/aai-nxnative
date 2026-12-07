/*
 * Full-Coverage Zero-JIT Pre-Decoded Threaded x86_64 Executor (mew_x64_exec.c)
 *
 * Pure C11, ZERO JIT (no mprotect PROT_EXEC / no dynamic code generation).
 * Lazily caches decoded MewDecInsn per executed 64 KB code page for high throughput.
 */
#include "mew_x64_ops.h"
#include "mew_host_ext.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sched.h>
#endif

/* ---------- Fast Inline Guest Memory Access ---------- */
static inline bool g_read(MewVm *vm, uint64_t va, void *dst, size_t n) {
    uint8_t *pg = mew_vm_get_page(vm, va >> MEW_VM_PAGE_SHIFT);
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    if (__builtin_expect(pg != NULL && off + n <= MEW_VM_PAGE_SIZE, 1)) {
        memcpy(dst, pg + off, n);
        return true;
    }
    return mew_vm_read(vm, va, dst, n);
}

static inline bool g_write(MewVm *vm, uint64_t va, const void *src, size_t n) {
    uint8_t *pg = mew_vm_get_page(vm, va >> MEW_VM_PAGE_SHIFT);
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    if (__builtin_expect(pg != NULL && off + n <= MEW_VM_PAGE_SIZE, 1)) {
        memcpy(pg + off, src, n);
        return true;
    }
    return mew_vm_write(vm, va, src, n);
}

static inline uint64_t g_mask(uint8_t sz) {
    if (sz == 8) return 0xFFFFFFFFFFFFFFFFULL;
    if (sz == 4) return 0xFFFFFFFFULL;
    if (sz == 2) return 0xFFFFULL;
    return 0xFFULL;
}

static inline uint64_t g_signbit(uint8_t sz) {
    if (sz == 8) return 1ULL << 63;
    if (sz == 4) return 1ULL << 31;
    if (sz == 2) return 1ULL << 15;
    return 1ULL << 7;
}

static inline int64_t g_sext(uint64_t v, uint8_t sz) {
    if (sz == 1) return (int64_t)(int8_t)v;
    if (sz == 2) return (int64_t)(int16_t)v;
    if (sz == 4) return (int64_t)(int32_t)v;
    return (int64_t)v;
}

static inline uint64_t read_gpr(const MewCpu *c, uint8_t r, uint8_t sz) {
    if (sz == 1 && r >= MDEC_REG_AH) return (c->gpr[r - MDEC_REG_AH] >> 8) & 0xFFULL;
    return c->gpr[r & 15u] & g_mask(sz);
}

static inline void write_gpr(MewCpu *c, uint8_t r, uint8_t sz, uint64_t v) {
    if (sz == 8) {
        c->gpr[r & 15u] = v;
    } else if (sz == 4) {
        c->gpr[r & 15u] = (uint32_t)v; /* 32-bit writes zero-extend to 64-bit! */
    } else if (sz == 2) {
        c->gpr[r & 15u] = (c->gpr[r & 15u] & ~0xFFFFULL) | (v & 0xFFFFULL);
    } else {
        if (r >= MDEC_REG_AH) {
            uint8_t base = r - MDEC_REG_AH;
            c->gpr[base] = (c->gpr[base] & ~0xFF00ULL) | ((v & 0xFFULL) << 8);
        } else {
            c->gpr[r & 15u] = (c->gpr[r & 15u] & ~0xFFULL) | (v & 0xFFULL);
        }
    }
}

static inline uint64_t calc_ea(const MewCpu *c, const MewDecInsn *ins, uint64_t next_rip) {
    uint64_t ea = (uint64_t)(int64_t)ins->disp;
    if (ins->rm_reg == MDEC_REG_RIP) {
        ea += next_rip;
    } else if (ins->rm_reg != MDEC_REG_NONE) {
        ea += c->gpr[ins->rm_reg & 15u];
    }
    if (ins->idx_reg != MDEC_REG_NONE) {
        ea += c->gpr[ins->idx_reg & 15u] << (ins->flags >> MDEC_SCALE_SH);
    }
    if (__builtin_expect(ins->flags & (MDEC_SEG_GS | MDEC_SEG_FS), 0)) {
        if (ins->flags & MDEC_SEG_GS) ea += c->gs_base;
        else if (ins->flags & MDEC_SEG_FS) ea += c->fs_base;
    }
    return ea;
}

static inline bool read_rm(MewVm *vm, MewCpu *c, const MewDecInsn *ins, uint64_t next_rip, uint8_t sz, uint64_t *out, uint64_t *out_ea) {
    if (!(ins->flags & MDEC_HAS_MEM)) {
        *out = read_gpr(c, ins->rm_reg, sz);
        return true;
    }
    uint64_t ea = calc_ea(c, ins, next_rip);
    if (out_ea) *out_ea = ea;
    uint64_t val = 0;
    if (!g_read(vm, ea, &val, sz)) {
        c->fault_code = MEW_RUN_MEM_FAULT;
        c->fault_va = ea;
        snprintf(c->fault_msg, sizeof(c->fault_msg), "Read fault at 0x%llx (RIP=0x%llx, sz=%u)",
                 (unsigned long long)ea, (unsigned long long)c->rip, sz);
        return false;
    }
    *out = val & g_mask(sz);
    return true;
}

static inline bool write_rm_ea(MewVm *vm, MewCpu *c, const MewDecInsn *ins, uint64_t ea, uint8_t sz, uint64_t v) {
    if (!(ins->flags & MDEC_HAS_MEM)) {
        write_gpr(c, ins->rm_reg, sz, v);
        return true;
    }
    if (!g_write(vm, ea, &v, sz)) {
        c->fault_code = MEW_RUN_MEM_FAULT;
        c->fault_va = ea;
        snprintf(c->fault_msg, sizeof(c->fault_msg), "Write fault at 0x%llx (RIP=0x%llx, sz=%u)",
                 (unsigned long long)ea, (unsigned long long)c->rip, sz);
        return false;
    }
    return true;
}

static inline bool read_xm(MewVm *vm, MewCpu *c, const MewDecInsn *ins, uint64_t next_rip, uint8_t sz, MewXmm *out) {
    if (!(ins->flags & MDEC_HAS_MEM)) {
        *out = c->xmm[ins->rm_reg & 15u];
        return true;
    }
    uint64_t ea = calc_ea(c, ins, next_rip);
    out->u64[0] = 0; out->u64[1] = 0;
    if (!g_read(vm, ea, out->u8, sz)) {
        c->fault_code = MEW_RUN_MEM_FAULT;
        c->fault_va = ea;
        snprintf(c->fault_msg, sizeof(c->fault_msg), "XMM read fault at 0x%llx (RIP=0x%llx)",
                 (unsigned long long)ea, (unsigned long long)c->rip);
        return false;
    }
    return true;
}

/* ---------- Exact x86_64 Flags Helpers ---------- */
static const uint8_t kParity[256] = {
    1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
    0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
    0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
    1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
    0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,
    1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
    1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,
    0,1,1,0,1,0,0,1,1,0,0,1,0,1,1,0,1,0,0,1,0,1,1,0,0,1,1,0,1,0,0,1
};

static inline uint32_t flags_zsp(uint64_t r, uint8_t sz) {
    uint64_t m = g_mask(sz);
    uint64_t sb = g_signbit(sz);
    r &= m;
    uint32_t f = 0;
    if (r == 0) f |= MEW_FLAG_ZF;
    if (r & sb) f |= MEW_FLAG_SF;
    if (kParity[r & 0xFFu]) f |= MEW_FLAG_PF;
    return f;
}

static inline uint64_t alu_add(MewCpu *c, uint64_t a, uint64_t b, uint64_t cin, uint8_t sz) {
    uint64_t m = g_mask(sz), sb = g_signbit(sz);
    a &= m; b &= m;
    uint64_t r = (a + b + cin) & m;
    uint32_t f = (c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_PF | MEW_FLAG_AF | MEW_FLAG_ZF | MEW_FLAG_SF | MEW_FLAG_OF));
    f |= flags_zsp(r, sz);
    if ((a ^ b ^ r) & 0x10u) f |= MEW_FLAG_AF;
    bool cf = (sz == 8) ? (cin ? (r <= a) : (r < a)) : (((a + b + cin) >> (sz * 8)) != 0);
    if (cf) f |= MEW_FLAG_CF;
    if ((~(a ^ b) & (a ^ r)) & sb) f |= MEW_FLAG_OF;
    c->rflags = f;
    return r;
}

static inline uint64_t alu_sub(MewCpu *c, uint64_t a, uint64_t b, uint64_t cin, uint8_t sz) {
    uint64_t m = g_mask(sz), sb = g_signbit(sz);
    a &= m; b &= m;
    uint64_t r = (a - b - cin) & m;
    uint32_t f = (c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_PF | MEW_FLAG_AF | MEW_FLAG_ZF | MEW_FLAG_SF | MEW_FLAG_OF));
    f |= flags_zsp(r, sz);
    if ((a ^ b ^ r) & 0x10u) f |= MEW_FLAG_AF;
    bool cf = cin ? (a <= b) : (a < b);
    if (cf) f |= MEW_FLAG_CF;
    if (((a ^ b) & (a ^ r)) & sb) f |= MEW_FLAG_OF;
    c->rflags = f;
    return r;
}

static inline uint64_t alu_logic(MewCpu *c, uint64_t r, uint8_t sz) {
    uint32_t f = (c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_PF | MEW_FLAG_AF | MEW_FLAG_ZF | MEW_FLAG_SF | MEW_FLAG_OF));
    f |= flags_zsp(r, sz);
    c->rflags = f;
    return r & g_mask(sz);
}

static inline bool eval_cc(uint32_t f, uint8_t cc) {
    bool cf = (f & MEW_FLAG_CF) != 0;
    bool zf = (f & MEW_FLAG_ZF) != 0;
    bool sf = (f & MEW_FLAG_SF) != 0;
    bool of = (f & MEW_FLAG_OF) != 0;
    bool pf = (f & MEW_FLAG_PF) != 0;
    switch (cc & 0x0Fu) {
        case 0x0: return of;
        case 0x1: return !of;
        case 0x2: return cf;
        case 0x3: return !cf;
        case 0x4: return zf;
        case 0x5: return !zf;
        case 0x6: return cf || zf;
        case 0x7: return !cf && !zf;
        case 0x8: return sf;
        case 0x9: return !sf;
        case 0xA: return pf;
        case 0xB: return !pf;
        case 0xC: return sf != of;
        case 0xD: return sf == of;
        case 0xE: return zf || (sf != of);
        case 0xF: return !zf && (sf == of);
    }
    return false;
}

static inline bool sse_cmp_f32(float a, float b, uint8_t pred) {
    bool unord = isnan(a) || isnan(b);
    switch (pred & 7u) {
        case 0: return !unord && a == b;
        case 1: return !unord && a < b;
        case 2: return !unord && a <= b;
        case 3: return unord;
        case 4: return unord || a != b;
        case 5: return unord || !(a < b);
        case 6: return unord || !(a <= b);
        case 7: return !unord;
    }
    return false;
}

static inline bool sse_cmp_f64(double a, double b, uint8_t pred) {
    bool unord = isnan(a) || isnan(b);
    switch (pred & 7u) {
        case 0: return !unord && a == b;
        case 1: return !unord && a < b;
        case 2: return !unord && a <= b;
        case 3: return unord;
        case 4: return unord || a != b;
        case 5: return unord || !(a < b);
        case 6: return unord || !(a <= b);
        case 7: return !unord;
    }
    return false;
}

static inline double sse_round_d(double v, uint8_t imm) {
    switch (imm & 3u) {
        case 0: return rint(v);
        case 1: return floor(v);
        case 2: return ceil(v);
        case 3: return trunc(v);
    }
    return v;
}

static inline int8_t sat_i8(int32_t v) { return (v > 127) ? 127 : (v < -128 ? -128 : (int8_t)v); }
static inline int16_t sat_i16(int32_t v) { return (v > 32767) ? 32767 : (v < -32768 ? -32768 : (int16_t)v); }
static inline uint8_t sat_u8(int32_t v) { return (v > 255) ? 255 : (v < 0 ? 0 : (uint8_t)v); }
static inline uint16_t sat_u16(int32_t v) { return (v > 65535) ? 65535 : (v < 0 ? 0 : (uint16_t)v); }

/* SSE4.2 PCMPxSTRx (used heavily by MSVC ucrt strlen/memchr/strchr/strcmp!) */
static void exec_pcmpstr(MewCpu *c, const MewXmm *a, const MewXmm *b, uint8_t imm8, bool explicit_len, bool mask_out) {
    bool is_word = (imm8 & 1u) != 0;
    bool is_signed = (imm8 & 2u) != 0;
    uint8_t agg = (imm8 >> 2) & 3u;
    uint8_t pol = (imm8 >> 4) & 3u;
    bool sel_msb = (imm8 & 0x40u) != 0;
    int max_lanes = is_word ? 8 : 16;

    int la = 0, lb = 0;
    if (explicit_len) {
        int32_t ea = (int32_t)c->gpr[MEW_RAX];
        int32_t ed = (int32_t)c->gpr[MEW_RDX];
        la = ea < 0 ? -ea : ea; if (la > max_lanes) la = max_lanes;
        lb = ed < 0 ? -ed : ed; if (lb > max_lanes) lb = max_lanes;
    } else {
        while (la < max_lanes && (is_word ? a->u16[la] : a->u8[la]) != 0) la++;
        while (lb < max_lanes && (is_word ? b->u16[lb] : b->u8[lb]) != 0) lb++;
    }

    int32_t va[16], vb[16];
    for (int i = 0; i < max_lanes; ++i) {
        if (is_word) {
            va[i] = is_signed ? (int32_t)a->i16[i] : (int32_t)a->u16[i];
            vb[i] = is_signed ? (int32_t)b->i16[i] : (int32_t)b->u16[i];
        } else {
            va[i] = is_signed ? (int32_t)a->i8[i] : (int32_t)a->u8[i];
            vb[i] = is_signed ? (int32_t)b->i8[i] : (int32_t)b->u8[i];
        }
    }

    uint32_t res1 = 0;
    if (agg == 0) { /* Equal any */
        for (int j = 0; j < lb; ++j) {
            for (int i = 0; i < la; ++i) {
                if (va[i] == vb[j]) { res1 |= (1u << j); break; }
            }
        }
    } else if (agg == 1) { /* Ranges */
        for (int j = 0; j < lb; ++j) {
            for (int i = 0; i + 1 < la; i += 2) {
                if (vb[j] >= va[i] && vb[j] <= va[i + 1]) { res1 |= (1u << j); break; }
            }
        }
    } else if (agg == 2) { /* Equal each */
        for (int i = 0; i < max_lanes; ++i) {
            bool valid_a = i < la, valid_b = i < lb;
            if (!valid_a && !valid_b) res1 |= (1u << i);
            else if (valid_a && valid_b && va[i] == vb[i]) res1 |= (1u << i);
        }
    } else { /* Equal ordered (substring) */
        for (int j = 0; j < max_lanes; ++j) {
            bool ok = true;
            for (int k = 0; k < la; ++k) {
                if (j + k >= max_lanes) break;
                if (j + k >= lb || va[k] != vb[j + k]) { ok = false; break; }
            }
            if (j >= lb && la > 0) ok = false;
            if (ok) res1 |= (1u << j);
        }
    }

    uint32_t full_mask = (1u << max_lanes) - 1u;
    uint32_t res2 = res1;
    if (pol == 1) {
        res2 = (~res1) & full_mask;
    } else if (pol == 3) {
        uint32_t valid_b_mask = (lb >= max_lanes) ? full_mask : ((1u << lb) - 1u);
        res2 = (res1 & ~valid_b_mask) | ((~res1) & valid_b_mask);
    }

    if (mask_out) {
        MewXmm out;
        memset(&out, 0, sizeof(out));
        if (!sel_msb) {
            out.u32[0] = res2;
        } else if (is_word) {
            for (int i = 0; i < 8; ++i) out.u16[i] = (res2 & (1u << i)) ? 0xFFFFu : 0u;
        } else {
            for (int i = 0; i < 16; ++i) out.u8[i] = (res2 & (1u << i)) ? 0xFFu : 0u;
        }
        c->xmm[0] = out;
    } else {
        int idx = max_lanes;
        if (res2 != 0) {
            if (!sel_msb) {
                for (int i = 0; i < max_lanes; ++i) if (res2 & (1u << i)) { idx = i; break; }
            } else {
                for (int i = max_lanes - 1; i >= 0; --i) if (res2 & (1u << i)) { idx = i; break; }
            }
        }
        c->gpr[MEW_RCX] = (uint64_t)idx;
    }

    uint32_t f = c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_ZF | MEW_FLAG_SF | MEW_FLAG_OF | MEW_FLAG_AF | MEW_FLAG_PF);
    if (res2 != 0) f |= MEW_FLAG_CF;
    if (lb < max_lanes) f |= MEW_FLAG_ZF;
    if (la < max_lanes) f |= MEW_FLAG_SF;
    if (res2 & 1u) f |= MEW_FLAG_OF;
    c->rflags = f;
}

/* ---------- Pre-Decoded Instruction Cache Lookup ---------- */
static inline const MewDecInsn *fetch_decode(MewVm *vm, MewCpu *c, uint64_t rip) {
    uint64_t p = rip >> MEW_VM_PAGE_SHIFT;
    uint8_t *pg = mew_vm_get_page(vm, p);
    if (__builtin_expect(!pg, 0)) {
        uint64_t ret_va = 0;
        g_read(vm, c->gpr[MEW_RSP], &ret_va, 8);
        c->fault_code = MEW_RUN_MEM_FAULT;
        c->fault_va = rip;
        snprintf(c->fault_msg, sizeof(c->fault_msg), "Code fetch fault at RIP=0x%llx (caller [RSP]=0x%llx, RSP=0x%llx)",
                 (unsigned long long)rip, (unsigned long long)ret_va, (unsigned long long)c->gpr[MEW_RSP]);
        return NULL;
    }
    MewDecPage *dp = mew_vm_get_dec_page(vm, p);
    if (__builtin_expect(!dp, 0)) {
        mew_vm_lock(vm);
        uint64_t l1 = p >> MEW_VM_L2_BITS;
        uint64_t l2 = p & MEW_VM_L2_MASK;
        MewDecL2 *dt = vm->l1_dec[l1];
        if (!dt) {
            dt = (MewDecL2 *)calloc(1, sizeof(MewDecL2));
            if (dt) __atomic_store_n(&vm->l1_dec[l1], dt, __ATOMIC_RELEASE);
        }
        if (dt) {
            dp = dt->dec[l2];
            if (!dp) {
                dp = (MewDecPage *)calloc(1, sizeof(MewDecPage));
                if (dp) {
                    /* Allocate 128-entry pointer table for 512-byte micro-blocks (1 KB vs 1.5 MB!) */
                    dp->slots = (MewDecInsn *)calloc(MEW_DEC_BLK_COUNT, sizeof(MewDecInsn *));
                    __atomic_store_n(&dt->dec[l2], dp, __ATOMIC_RELEASE);
                }
            }
        }
        mew_vm_unlock(vm);
        if (!dp || !dp->slots) return NULL;
    }
    size_t off = (size_t)(rip & MEW_VM_PAGE_MASK);
    MewDecInsn **blks = (MewDecInsn **)(void *)dp->slots;
    size_t bi = off >> MEW_DEC_BLK_SHIFT;
    MewDecInsn *blk = __atomic_load_n(&blks[bi], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!blk, 0)) {
        mew_vm_lock(vm);
        blk = blks[bi];
        if (!blk) {
            blk = (MewDecInsn *)calloc(MEW_DEC_BLK_SIZE, sizeof(MewDecInsn));
            if (blk) __atomic_store_n(&blks[bi], blk, __ATOMIC_RELEASE);
        }
        mew_vm_unlock(vm);
        if (!blk) return NULL;
    }
    MewDecInsn *slot = &blk[off & MEW_DEC_BLK_MASK];
    if (__builtin_expect(__atomic_load_n(&slot->len, __ATOMIC_ACQUIRE) != 0, 1)) return slot;

    uint8_t bytes[16];
    size_t avail = MEW_VM_PAGE_SIZE - off;
    if (avail >= 15) {
        memcpy(bytes, pg + off, 15);
        avail = 15;
    } else {
        size_t i = 0;
        for (; i < 15; ++i) {
            if (!g_read(vm, rip + i, &bytes[i], 1)) break;
        }
        avail = i;
    }
    MewDecInsn tmp;
    if (!mew_x64_decode_one(bytes, avail, rip, &tmp)) {
        c->fault_code = MEW_RUN_BAD_OPCODE;
        c->fault_va = rip;
        snprintf(c->fault_msg, sizeof(c->fault_msg),
                 "Unhandled x86_64 opcode at RIP=0x%llx bytes=%02x %02x %02x %02x %02x %02x",
                 (unsigned long long)rip, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
        return NULL;
    }
    mew_vm_lock(vm);
    if (__atomic_load_n(&slot->len, __ATOMIC_RELAXED) == 0) {
        uint8_t slen = tmp.len;
        tmp.len = 0;
        *slot = tmp;
        __atomic_store_n(&slot->len, slen, __ATOMIC_RELEASE);
    }
    mew_vm_unlock(vm);
    return slot;
}

/* ---------- Main Zero-JIT Execution Loop (with O(1) AOT Native Dispatch!) ---------- */
static int mew_x64_run_impl(MewVm *vm, MewCpu *c, uint64_t max_insns, uint64_t stop_rip, uint64_t stop_rsp) {
    if (!vm || !c) return MEW_RUN_MEM_FAULT;
    c->fault_code = MEW_RUN_OK;
    uint64_t executed = 0;

    while (max_insns == 0 || executed < max_insns) {
        if (__builtin_expect(c->stop_requested || vm->quit_requested, 0)) {
            return vm->quit_requested ? MEW_RUN_EXIT_PROC : MEW_RUN_HALTED;
        }
        if (__builtin_expect(c->rip == 0x0000DEAD00000000ULL, 0)) {
            return MEW_RUN_HALTED;
        }
        if (__builtin_expect(stop_rip != 0 && ((c->rip == stop_rip && c->gpr[MEW_RSP] == stop_rsp) ||
                                               (stop_rsp != 0 && c->gpr[MEW_RSP] > stop_rsp)), 0)) {
            return MEW_RUN_OK;
        }

        MewAotFn aot = mew_aot_lookup(vm, c->rip);
        if (__builtin_expect(aot != NULL, 0)) {
            uint64_t before = c->aot_insn_count;
            aot(vm, c);
            uint64_t delta = c->aot_insn_count - before;
            executed += delta ? delta : 1ULL;
            if (c->fault_code != MEW_RUN_OK) return c->fault_code;
            continue;
        }

        const MewDecInsn *ins = fetch_decode(vm, c, c->rip);
        if (__builtin_expect(!ins, 0)) return c->fault_code;

        uint64_t next_rip = c->rip + ins->len;
        uint8_t sz = ins->opsize;
        uint64_t a = 0, b = 0, r = 0, ea = 0;
        MewXmm xa, xb;

        switch (ins->op) {
            case MOP_NOP:
                c->rip = next_rip; break;

            case MOP_PAUSE:
#ifdef _WIN32
                SwitchToThread();
#else
                sched_yield();
#endif
                c->rip = next_rip; break;

            case MOP_INT3:
                c->rip = next_rip;
                c->fault_code = MEW_RUN_HALTED;
                snprintf(c->fault_msg, sizeof(c->fault_msg), "INT3 at 0x%llx", (unsigned long long)(next_rip - 1));
                return MEW_RUN_HALTED;

            case MOP_HLE: {
                uint32_t id = (uint32_t)ins->imm;
                c->rip = next_rip;
                if (id < vm->hle_count && vm->hle[id].fn) {
                    if (__builtin_expect(vm->trace_hle, 0)) {
                        mew_vm_log(vm, "[hle] %s(rcx=0x%llx, rdx=0x%llx, r8=0x%llx, r9=0x%llx)",
                                   vm->hle[id].name,
                                   (unsigned long long)c->gpr[MEW_RCX], (unsigned long long)c->gpr[MEW_RDX],
                                   (unsigned long long)c->gpr[MEW_R8], (unsigned long long)c->gpr[MEW_R9]);
                    }
                    vm->hle[id].fn(vm, c, id, vm->hle[id].userdata);
                    if (c->fault_code != MEW_RUN_OK) return c->fault_code;
                } else {
                    c->fault_code = MEW_RUN_UNHANDLED_HLE;
                    snprintf(c->fault_msg, sizeof(c->fault_msg), "Invalid HLE id %u", id);
                    return MEW_RUN_UNHANDLED_HLE;
                }
                break;
            }

            /* ---- MOV & LEA ---- */
            case MOP_MOV_RM_R:
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, sz, read_gpr(c, ins->reg, sz))) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_MOV_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, b);
                c->rip = next_rip; break;
            case MOP_MOV_RM_I:
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, sz, (uint64_t)ins->imm)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_MOV_R_I:
                write_gpr(c, ins->reg, sz, (uint64_t)ins->imm);
                c->rip = next_rip; break;
            case MOP_MOVZX_R_RM8:
                if (!read_rm(vm, c, ins, next_rip, 1, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, b & 0xFFULL);
                c->rip = next_rip; break;
            case MOP_MOVZX_R_RM16:
                if (!read_rm(vm, c, ins, next_rip, 2, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, b & 0xFFFFULL);
                c->rip = next_rip; break;
            case MOP_MOVSX_R_RM8:
                if (!read_rm(vm, c, ins, next_rip, 1, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, (uint64_t)(int64_t)(int8_t)b);
                c->rip = next_rip; break;
            case MOP_MOVSX_R_RM16:
                if (!read_rm(vm, c, ins, next_rip, 2, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, (uint64_t)(int64_t)(int16_t)b);
                c->rip = next_rip; break;
            case MOP_MOVSXD_R_RM32:
                if (!read_rm(vm, c, ins, next_rip, 4, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, (uint64_t)(int64_t)(int32_t)b);
                c->rip = next_rip; break;
            case MOP_LEA:
                write_gpr(c, ins->reg, sz, calc_ea(c, ins, next_rip));
                c->rip = next_rip; break;

            /* ---- ALU ---- */
            case MOP_ADD_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_add(c, a, read_gpr(c, ins->reg, sz), 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_ADD_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, alu_add(c, read_gpr(c, ins->reg, sz), b, 0, sz));
                c->rip = next_rip; break;
            case MOP_ADD_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_add(c, a, (uint64_t)ins->imm, 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_ADC_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_add(c, a, read_gpr(c, ins->reg, sz), (c->rflags & MEW_FLAG_CF) ? 1 : 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_ADC_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, alu_add(c, read_gpr(c, ins->reg, sz), b, (c->rflags & MEW_FLAG_CF) ? 1 : 0, sz));
                c->rip = next_rip; break;
            case MOP_ADC_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_add(c, a, (uint64_t)ins->imm, (c->rflags & MEW_FLAG_CF) ? 1 : 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_SUB_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_sub(c, a, read_gpr(c, ins->reg, sz), 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_SUB_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, alu_sub(c, read_gpr(c, ins->reg, sz), b, 0, sz));
                c->rip = next_rip; break;
            case MOP_SUB_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_sub(c, a, (uint64_t)ins->imm, 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_SBB_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_sub(c, a, read_gpr(c, ins->reg, sz), (c->rflags & MEW_FLAG_CF) ? 1 : 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_SBB_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, alu_sub(c, read_gpr(c, ins->reg, sz), b, (c->rflags & MEW_FLAG_CF) ? 1 : 0, sz));
                c->rip = next_rip; break;
            case MOP_SBB_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_sub(c, a, (uint64_t)ins->imm, (c->rflags & MEW_FLAG_CF) ? 1 : 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_OR_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_logic(c, a | read_gpr(c, ins->reg, sz), sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_OR_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, alu_logic(c, read_gpr(c, ins->reg, sz) | b, sz));
                c->rip = next_rip; break;
            case MOP_OR_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_logic(c, a | ((uint64_t)ins->imm & g_mask(sz)), sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_AND_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_logic(c, a & read_gpr(c, ins->reg, sz), sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_AND_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, alu_logic(c, read_gpr(c, ins->reg, sz) & b, sz));
                c->rip = next_rip; break;
            case MOP_AND_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_logic(c, a & ((uint64_t)ins->imm & g_mask(sz)), sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_XOR_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_logic(c, a ^ read_gpr(c, ins->reg, sz), sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_XOR_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                write_gpr(c, ins->reg, sz, alu_logic(c, read_gpr(c, ins->reg, sz) ^ b, sz));
                c->rip = next_rip; break;
            case MOP_XOR_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_logic(c, a ^ ((uint64_t)ins->imm & g_mask(sz)), sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_CMP_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, NULL)) return c->fault_code;
                (void)alu_sub(c, a, read_gpr(c, ins->reg, sz), 0, sz);
                c->rip = next_rip; break;
            case MOP_CMP_R_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                (void)alu_sub(c, read_gpr(c, ins->reg, sz), b, 0, sz);
                c->rip = next_rip; break;
            case MOP_CMP_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, NULL)) return c->fault_code;
                (void)alu_sub(c, a, (uint64_t)ins->imm, 0, sz);
                c->rip = next_rip; break;
            case MOP_TEST_RM_R:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, NULL)) return c->fault_code;
                (void)alu_logic(c, a & read_gpr(c, ins->reg, sz), sz);
                c->rip = next_rip; break;
            case MOP_TEST_RM_I:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, NULL)) return c->fault_code;
                (void)alu_logic(c, a & ((uint64_t)ins->imm & g_mask(sz)), sz);
                c->rip = next_rip; break;

            /* ---- Unary / Mul / Div ---- */
            case MOP_INC_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                uint32_t old_cf = c->rflags & MEW_FLAG_CF;
                r = alu_add(c, a, 1, 0, sz);
                c->rflags = (c->rflags & ~MEW_FLAG_CF) | old_cf;
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            }
            case MOP_DEC_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                uint32_t old_cf = c->rflags & MEW_FLAG_CF;
                r = alu_sub(c, a, 1, 0, sz);
                c->rflags = (c->rflags & ~MEW_FLAG_CF) | old_cf;
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;
            }
            case MOP_NOT_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                if (!write_rm_ea(vm, c, ins, ea, sz, (~a) & g_mask(sz))) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_NEG_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                r = alu_sub(c, 0, a, 0, sz);
                if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                c->rip = next_rip; break;

            case MOP_MUL_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                a = read_gpr(c, MEW_RAX, sz);
                bool ov = false;
                if (sz == 1) { uint16_t p = (uint16_t)(a * b); write_gpr(c, MEW_RAX, 2, p); ov = (p >> 8) != 0; }
                else if (sz == 2) { uint32_t p = (uint32_t)(a * b); write_gpr(c, MEW_RAX, 2, p); write_gpr(c, MEW_RDX, 2, p >> 16); ov = (p >> 16) != 0; }
                else if (sz == 4) { uint64_t p = a * b; write_gpr(c, MEW_RAX, 4, p); write_gpr(c, MEW_RDX, 4, p >> 32); ov = (p >> 32) != 0; }
                else { unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b; c->gpr[MEW_RAX] = (uint64_t)p; c->gpr[MEW_RDX] = (uint64_t)(p >> 64); ov = c->gpr[MEW_RDX] != 0; }
                c->rflags = (c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_OF)) | (ov ? (MEW_FLAG_CF | MEW_FLAG_OF) : 0);
                c->rip = next_rip; break;
            }
            case MOP_IMUL_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                int64_t sa = g_sext(read_gpr(c, MEW_RAX, sz), sz), sb = g_sext(b, sz);
                bool ov = false;
                if (sz == 1) { int16_t p = (int16_t)(sa * sb); write_gpr(c, MEW_RAX, 2, (uint16_t)p); ov = p != (int16_t)(int8_t)p; }
                else if (sz == 2) { int32_t p = (int32_t)(sa * sb); write_gpr(c, MEW_RAX, 2, (uint16_t)p); write_gpr(c, MEW_RDX, 2, (uint16_t)(p >> 16)); ov = p != (int32_t)(int16_t)p; }
                else if (sz == 4) { int64_t p = sa * sb; write_gpr(c, MEW_RAX, 4, (uint32_t)p); write_gpr(c, MEW_RDX, 4, (uint32_t)((uint64_t)p >> 32)); ov = p != (int64_t)(int32_t)p; }
                else { __int128 p = (__int128)sa * (__int128)sb; c->gpr[MEW_RAX] = (uint64_t)p; c->gpr[MEW_RDX] = (uint64_t)((unsigned __int128)p >> 64); ov = p != (__int128)(int64_t)p; }
                c->rflags = (c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_OF)) | (ov ? (MEW_FLAG_CF | MEW_FLAG_OF) : 0);
                c->rip = next_rip; break;
            }
            case MOP_IMUL_R_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                int64_t sa = g_sext(read_gpr(c, ins->reg, sz), sz), sb = g_sext(b, sz);
                __int128 p = (__int128)sa * (__int128)sb;
                write_gpr(c, ins->reg, sz, (uint64_t)p);
                bool ov = p != (__int128)g_sext((uint64_t)p, sz);
                c->rflags = (c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_OF)) | (ov ? (MEW_FLAG_CF | MEW_FLAG_OF) : 0);
                c->rip = next_rip; break;
            }
            case MOP_IMUL_R_RM_I: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                int64_t sb = g_sext(b, sz), si = ins->imm;
                __int128 p = (__int128)sb * (__int128)si;
                write_gpr(c, ins->reg, sz, (uint64_t)p);
                bool ov = p != (__int128)g_sext((uint64_t)p, sz);
                c->rflags = (c->rflags & ~(MEW_FLAG_CF | MEW_FLAG_OF)) | (ov ? (MEW_FLAG_CF | MEW_FLAG_OF) : 0);
                c->rip = next_rip; break;
            }
            case MOP_DIV_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                if (b == 0) { c->fault_code = MEW_RUN_DIV_ZERO; return MEW_RUN_DIV_ZERO; }
                if (sz == 1) { uint16_t n = (uint16_t)c->gpr[MEW_RAX]; write_gpr(c, MEW_RAX, 2, (uint16_t)((n / b) | ((n % b) << 8))); }
                else if (sz == 2) { uint32_t n = ((uint32_t)(c->gpr[MEW_RDX] & 0xFFFF) << 16) | (uint32_t)(c->gpr[MEW_RAX] & 0xFFFF); write_gpr(c, MEW_RAX, 2, n / b); write_gpr(c, MEW_RDX, 2, n % b); }
                else if (sz == 4) { uint64_t n = ((uint64_t)(uint32_t)c->gpr[MEW_RDX] << 32) | (uint32_t)c->gpr[MEW_RAX]; write_gpr(c, MEW_RAX, 4, n / b); write_gpr(c, MEW_RDX, 4, n % b); }
                else { unsigned __int128 n = ((unsigned __int128)c->gpr[MEW_RDX] << 64) | c->gpr[MEW_RAX]; c->gpr[MEW_RAX] = (uint64_t)(n / b); c->gpr[MEW_RDX] = (uint64_t)(n % b); }
                c->rip = next_rip; break;
            }
            case MOP_IDIV_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                int64_t d = g_sext(b, sz);
                if (d == 0) { c->fault_code = MEW_RUN_DIV_ZERO; return MEW_RUN_DIV_ZERO; }
                if (sz == 1) { int16_t n = (int16_t)c->gpr[MEW_RAX]; write_gpr(c, MEW_RAX, 2, (uint16_t)(((uint8_t)(n / d)) | ((uint16_t)(uint8_t)(n % d) << 8))); }
                else if (sz == 2) { int32_t n = (int32_t)(((uint32_t)(c->gpr[MEW_RDX] & 0xFFFF) << 16) | (uint32_t)(c->gpr[MEW_RAX] & 0xFFFF)); write_gpr(c, MEW_RAX, 2, (uint16_t)(n / d)); write_gpr(c, MEW_RDX, 2, (uint16_t)(n % d)); }
                else if (sz == 4) { int64_t n = (int64_t)(((uint64_t)(uint32_t)c->gpr[MEW_RDX] << 32) | (uint32_t)c->gpr[MEW_RAX]); write_gpr(c, MEW_RAX, 4, (uint32_t)(n / d)); write_gpr(c, MEW_RDX, 4, (uint32_t)(n % d)); }
                else { __int128 n = ((__int128)(int64_t)c->gpr[MEW_RDX] << 64) | c->gpr[MEW_RAX]; c->gpr[MEW_RAX] = (uint64_t)(int64_t)(n / d); c->gpr[MEW_RDX] = (uint64_t)(int64_t)(n % d); }
                c->rip = next_rip; break;
            }

            /* ---- Atomics / XCHG / Sign-extend ---- */
            case MOP_XCHG_RM_R: {
                if (ins->flags & MDEC_HAS_MEM) {
                    /* x86_64 XCHG with memory operand ALWAYS asserts implicit LOCK! */
                    ea = calc_ea(c, ins, next_rip);
                    uint8_t *pg = mew_vm_get_page(vm, ea >> MEW_VM_PAGE_SHIFT);
                    size_t off = (size_t)(ea & MEW_VM_PAGE_MASK);
                    b = read_gpr(c, ins->reg, sz);
                    if (__builtin_expect(pg != NULL && off + sz <= MEW_VM_PAGE_SIZE, 1)) {
                        uint8_t *hp = pg + off;
                        if (sz == 1) a = __atomic_exchange_n((uint8_t *)hp, (uint8_t)b, __ATOMIC_SEQ_CST);
                        else if (sz == 2 && !(off & 1)) a = __atomic_exchange_n((uint16_t *)hp, (uint16_t)b, __ATOMIC_SEQ_CST);
                        else if (sz == 4 && !(off & 3)) a = __atomic_exchange_n((uint32_t *)hp, (uint32_t)b, __ATOMIC_SEQ_CST);
                        else if (sz == 8 && !(off & 7)) a = __atomic_exchange_n((uint64_t *)hp, b, __ATOMIC_SEQ_CST);
                        else {
                            mew_vm_lock(vm);
                            bool ok = g_read(vm, ea, &a, sz) && g_write(vm, ea, &b, sz);
                            mew_vm_unlock(vm);
                            if (!ok) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                        }
                    } else {
                        mew_vm_lock(vm);
                        bool ok = g_read(vm, ea, &a, sz) && g_write(vm, ea, &b, sz);
                        mew_vm_unlock(vm);
                        if (!ok) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                    }
                    write_gpr(c, ins->reg, sz, a);
                } else {
                    a = read_gpr(c, ins->rm_reg, sz);
                    b = read_gpr(c, ins->reg, sz);
                    write_gpr(c, ins->rm_reg, sz, b);
                    write_gpr(c, ins->reg, sz, a);
                }
                c->rip = next_rip; break;
            }
            case MOP_CMPXCHG_RM_R: {
                if (ins->flags & MDEC_LOCK) mew_vm_lock(vm);
                bool ok = read_rm(vm, c, ins, next_rip, sz, &a, &ea);
                if (ok) {
                    uint64_t acc = read_gpr(c, MEW_RAX, sz);
                    (void)alu_sub(c, acc, a, 0, sz);
                    if (acc == a) {
                        ok = write_rm_ea(vm, c, ins, ea, sz, read_gpr(c, ins->reg, sz));
                    } else {
                        write_gpr(c, MEW_RAX, sz, a);
                    }
                }
                if (ins->flags & MDEC_LOCK) mew_vm_unlock(vm);
                if (!ok) return c->fault_code;
                c->rip = next_rip; break;
            }
            case MOP_CMPXCHG16B: {
                if (ins->flags & MDEC_LOCK) mew_vm_lock(vm);
                ea = calc_ea(c, ins, next_rip);
                uint64_t cur[2] = {0, 0};
                bool ok = g_read(vm, ea, cur, sz);
                if (ok) {
                    if (sz == 16) {
                        if (cur[0] == c->gpr[MEW_RAX] && cur[1] == c->gpr[MEW_RDX]) {
                            uint64_t nw[2] = { c->gpr[MEW_RBX], c->gpr[MEW_RCX] };
                            ok = g_write(vm, ea, nw, 16);
                            c->rflags |= MEW_FLAG_ZF;
                        } else {
                            c->gpr[MEW_RAX] = cur[0]; c->gpr[MEW_RDX] = cur[1];
                            c->rflags &= ~MEW_FLAG_ZF;
                        }
                    } else {
                        uint64_t exp = ((uint64_t)(uint32_t)c->gpr[MEW_RDX] << 32) | (uint32_t)c->gpr[MEW_RAX];
                        if (cur[0] == exp) {
                            uint64_t nw = ((uint64_t)(uint32_t)c->gpr[MEW_RCX] << 32) | (uint32_t)c->gpr[MEW_RBX];
                            ok = g_write(vm, ea, &nw, 8);
                            c->rflags |= MEW_FLAG_ZF;
                        } else {
                            c->gpr[MEW_RAX] = (uint32_t)cur[0]; c->gpr[MEW_RDX] = (uint32_t)(cur[0] >> 32);
                            c->rflags &= ~MEW_FLAG_ZF;
                        }
                    }
                }
                if (ins->flags & MDEC_LOCK) mew_vm_unlock(vm);
                if (!ok) return c->fault_code;
                c->rip = next_rip; break;
            }
            case MOP_XADD_RM_R: {
                if (ins->flags & MDEC_LOCK) mew_vm_lock(vm);
                bool ok = read_rm(vm, c, ins, next_rip, sz, &a, &ea);
                if (ok) {
                    b = read_gpr(c, ins->reg, sz);
                    r = alu_add(c, a, b, 0, sz);
                    write_gpr(c, ins->reg, sz, a);
                    ok = write_rm_ea(vm, c, ins, ea, sz, r);
                }
                if (ins->flags & MDEC_LOCK) mew_vm_unlock(vm);
                if (!ok) return c->fault_code;
                c->rip = next_rip; break;
            }
            case MOP_BSWAP: {
                a = read_gpr(c, ins->rm_reg, sz);
                if (sz == 8) r = __builtin_bswap64(a);
                else r = __builtin_bswap32((uint32_t)a);
                write_gpr(c, ins->rm_reg, sz, r);
                c->rip = next_rip; break;
            }
            case MOP_CBW_CWDE_CDQE:
                if (sz == 2) write_gpr(c, MEW_RAX, 2, (uint16_t)(int16_t)(int8_t)c->gpr[MEW_RAX]);
                else if (sz == 4) write_gpr(c, MEW_RAX, 4, (uint32_t)(int32_t)(int16_t)c->gpr[MEW_RAX]);
                else c->gpr[MEW_RAX] = (uint64_t)(int64_t)(int32_t)c->gpr[MEW_RAX];
                c->rip = next_rip; break;
            case MOP_CWD_CDQ_CQO:
                if (sz == 2) write_gpr(c, MEW_RDX, 2, ((int16_t)c->gpr[MEW_RAX] < 0) ? 0xFFFFu : 0u);
                else if (sz == 4) write_gpr(c, MEW_RDX, 4, ((int32_t)c->gpr[MEW_RAX] < 0) ? 0xFFFFFFFFu : 0u);
                else c->gpr[MEW_RDX] = ((int64_t)c->gpr[MEW_RAX] < 0) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;
                c->rip = next_rip; break;

            /* ---- Stack & Flags ---- */
            case MOP_PUSH_R:
                a = c->gpr[ins->rm_reg & 15u];
                c->gpr[MEW_RSP] -= 8;
                if (!g_write(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->rip = next_rip; break;
            case MOP_PUSH_RM:
                if (!read_rm(vm, c, ins, next_rip, 8, &a, NULL)) return c->fault_code;
                c->gpr[MEW_RSP] -= 8;
                if (!g_write(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->rip = next_rip; break;
            case MOP_PUSH_I:
                a = (uint64_t)ins->imm;
                c->gpr[MEW_RSP] -= 8;
                if (!g_write(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->rip = next_rip; break;
            case MOP_POP_R:
                if (!g_read(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->gpr[MEW_RSP] += 8;
                c->gpr[ins->rm_reg & 15u] = a;
                c->rip = next_rip; break;
            case MOP_POP_RM:
                if (!g_read(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->gpr[MEW_RSP] += 8;
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, 8, a)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_LEAVE:
                c->gpr[MEW_RSP] = c->gpr[MEW_RBP];
                if (!g_read(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->gpr[MEW_RSP] += 8;
                c->gpr[MEW_RBP] = a;
                c->rip = next_rip; break;
            case MOP_PUSHFQ:
                a = (uint64_t)c->rflags | 0x202ULL;
                c->gpr[MEW_RSP] -= 8;
                if (!g_write(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->rip = next_rip; break;
            case MOP_POPFQ:
                if (!g_read(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->gpr[MEW_RSP] += 8;
                c->rflags = (uint32_t)(a & 0x0FFFULL) | 0x202u;
                c->rip = next_rip; break;
            case MOP_SAHF:
                c->rflags = (c->rflags & ~0xD5u) | (((uint32_t)(c->gpr[MEW_RAX] >> 8)) & 0xD5u);
                c->rip = next_rip; break;
            case MOP_LAHF:
                write_gpr(c, MDEC_REG_AH, 1, (c->rflags & 0xD5u) | 2u);
                c->rip = next_rip; break;

            /* ---- Shifts & Rotates ---- */
            case MOP_SHL_RM: case MOP_SHR_RM: case MOP_SAR_RM:
            case MOP_ROL_RM: case MOP_ROR_RM: case MOP_RCL_RM: case MOP_RCR_RM: {
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                uint32_t bits = sz * 8u;
                uint32_t cnt = (uint32_t)((ins->imm < 0) ? (c->gpr[MEW_RCX] & 0xFFu) : (uint64_t)ins->imm);
                cnt &= (sz == 8) ? 63u : 31u;
                if (cnt != 0) {
                    uint64_t m = g_mask(sz), sb = g_signbit(sz);
                    bool cf = (c->rflags & MEW_FLAG_CF) != 0, of = (c->rflags & MEW_FLAG_OF) != 0;
                    if (ins->op == MOP_SHL_RM) {
                        cf = (cnt <= bits) ? (((a >> (bits - cnt)) & 1u) != 0) : false;
                        r = (cnt < bits) ? ((a << cnt) & m) : 0;
                        of = (((r & sb) != 0) != cf);
                        c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF))
                                  | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
                    } else if (ins->op == MOP_SHR_RM) {
                        cf = (cnt <= bits) ? (((a >> (cnt - 1)) & 1u) != 0) : false;
                        r = (cnt < bits) ? (a >> cnt) : 0;
                        of = (a & sb) != 0;
                        c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF))
                                  | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
                    } else if (ins->op == MOP_SAR_RM) {
                        int64_t sa = g_sext(a, sz);
                        uint32_t ec = cnt >= bits ? (bits - 1) : cnt;
                        cf = (((uint64_t)sa >> (ec - 1)) & 1u) != 0;
                        r = (cnt >= bits) ? ((sa < 0) ? m : 0) : ((uint64_t)(sa >> cnt) & m);
                        c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF))
                                  | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0);
                    } else if (ins->op == MOP_ROL_RM) {
                        uint32_t rc = cnt % bits;
                        r = rc ? (((a << rc) | (a >> (bits - rc))) & m) : a;
                        cf = (r & 1u) != 0;
                        of = (((r & sb) != 0) != cf);
                        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
                    } else if (ins->op == MOP_ROR_RM) {
                        uint32_t rc = cnt % bits;
                        r = rc ? (((a >> rc) | (a << (bits - rc))) & m) : a;
                        cf = (r & sb) != 0;
                        of = (((r & sb) != 0) != ((r & (sb >> 1)) != 0));
                        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
                    } else if (ins->op == MOP_RCL_RM) {
                        r = a;
                        uint32_t rc = cnt % (bits + 1);
                        for (uint32_t k = 0; k < rc; ++k) {
                            bool ncf = (r & sb) != 0;
                            r = ((r << 1) | (cf ? 1u : 0u)) & m;
                            cf = ncf;
                        }
                        of = (((r & sb) != 0) != cf);
                        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
                    } else { /* RCR */
                        r = a;
                        uint32_t rc = cnt % (bits + 1);
                        for (uint32_t k = 0; k < rc; ++k) {
                            bool ncf = (r & 1u) != 0;
                            r = (r >> 1) | (cf ? sb : 0ULL);
                            cf = ncf;
                        }
                        of = (((r & sb) != 0) != ((r & (sb >> 1)) != 0));
                        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
                    }
                    if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                }
                c->rip = next_rip; break;
            }

            case MOP_SHLD: case MOP_SHRD: {
                if (!read_rm(vm, c, ins, next_rip, sz, &a, &ea)) return c->fault_code;
                b = read_gpr(c, ins->reg, sz);
                uint32_t bits = sz * 8u;
                uint32_t cnt = (uint32_t)((ins->imm < 0) ? (c->gpr[MEW_RCX] & 0xFFu) : (uint64_t)ins->imm);
                cnt &= (sz == 8) ? 63u : 31u;
                if (cnt > 0 && cnt < bits) {
                    bool cf;
                    if (ins->op == MOP_SHLD) {
                        cf = ((a >> (bits - cnt)) & 1u) != 0;
                        r = ((a << cnt) | (b >> (bits - cnt))) & g_mask(sz);
                    } else {
                        cf = ((a >> (cnt - 1)) & 1u) != 0;
                        r = ((a >> cnt) | (b << (bits - cnt))) & g_mask(sz);
                    }
                    c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF|MEW_FLAG_OF))
                              | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0);
                    if (!write_rm_ea(vm, c, ins, ea, sz, r)) return c->fault_code;
                }
                c->rip = next_rip; break;
            }

            /* ---- Bit Ops ---- */
            case MOP_BT_RM_R: case MOP_BTS_RM_R: case MOP_BTR_RM_R: case MOP_BTC_RM_R:
            case MOP_BT_RM_I: case MOP_BTS_RM_I: case MOP_BTR_RM_I: case MOP_BTC_RM_I: {
                bool is_imm = (ins->op >= MOP_BT_RM_I);
                int64_t bit_idx = is_imm ? ins->imm : g_sext(read_gpr(c, ins->reg, sz), sz);
                uint32_t bits = sz * 8u;
                if (ins->flags & MDEC_HAS_MEM) {
                    ea = calc_ea(c, ins, next_rip);
                    if (!is_imm) {
                        int64_t byte_off = (bit_idx >= 0) ? (bit_idx / (int64_t)bits) * sz : ((bit_idx - (int64_t)bits + 1) / (int64_t)bits) * sz;
                        ea += (uint64_t)byte_off;
                    }
                    if (!g_read(vm, ea, &a, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                } else {
                    a = read_gpr(c, ins->rm_reg, sz);
                }
                uint32_t pos = ((uint32_t)bit_idx) & (bits - 1u);
                bool old_bit = ((a >> pos) & 1u) != 0;
                c->rflags = (c->rflags & ~MEW_FLAG_CF) | (old_bit ? MEW_FLAG_CF : 0);
                if (ins->op == MOP_BTS_RM_R || ins->op == MOP_BTS_RM_I) {
                    if (!write_rm_ea(vm, c, ins, ea, sz, a | (1ULL << pos))) return c->fault_code;
                } else if (ins->op == MOP_BTR_RM_R || ins->op == MOP_BTR_RM_I) {
                    if (!write_rm_ea(vm, c, ins, ea, sz, a & ~(1ULL << pos))) return c->fault_code;
                } else if (ins->op == MOP_BTC_RM_R || ins->op == MOP_BTC_RM_I) {
                    if (!write_rm_ea(vm, c, ins, ea, sz, a ^ (1ULL << pos))) return c->fault_code;
                }
                c->rip = next_rip; break;
            }
            case MOP_BSF: case MOP_TZCNT: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                if (b == 0) {
                    c->rflags |= MEW_FLAG_ZF;
                    if (ins->op == MOP_TZCNT) { write_gpr(c, ins->reg, sz, sz * 8u); c->rflags |= MEW_FLAG_CF; }
                } else {
                    c->rflags &= ~(MEW_FLAG_ZF | MEW_FLAG_CF);
                    write_gpr(c, ins->reg, sz, (uint64_t)__builtin_ctzll(b));
                }
                c->rip = next_rip; break;
            }
            case MOP_BSR: case MOP_LZCNT: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                uint32_t bits = sz * 8u;
                if (b == 0) {
                    c->rflags |= MEW_FLAG_ZF;
                    if (ins->op == MOP_LZCNT) { write_gpr(c, ins->reg, sz, bits); c->rflags |= MEW_FLAG_CF; }
                } else {
                    c->rflags &= ~(MEW_FLAG_ZF | MEW_FLAG_CF);
                    uint32_t msb = 63u - (uint32_t)__builtin_clzll(b);
                    write_gpr(c, ins->reg, sz, (ins->op == MOP_LZCNT) ? (bits - 1u - msb) : msb);
                }
                c->rip = next_rip; break;
            }
            case MOP_POPCNT: {
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                uint64_t cnt = (uint64_t)__builtin_popcountll(b & g_mask(sz));
                write_gpr(c, ins->reg, sz, cnt);
                c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_SF|MEW_FLAG_AF|MEW_FLAG_PF|MEW_FLAG_ZF)) | (cnt == 0 ? MEW_FLAG_ZF : 0);
                c->rip = next_rip; break;
            }

            /* ---- Control Flow ---- */
            case MOP_JMP_REL:
                c->rip = next_rip + (int64_t)ins->disp; break;
            case MOP_JMP_RM:
                if (!read_rm(vm, c, ins, next_rip, 8, &a, NULL)) return c->fault_code;
                c->rip = a; break;
            case MOP_JCC_REL:
                c->rip = eval_cc(c->rflags, ins->reg) ? (next_rip + (int64_t)ins->disp) : next_rip; break;
            case MOP_JRCXZ:
                c->rip = (c->gpr[MEW_RCX] == 0) ? (next_rip + (int64_t)ins->disp) : next_rip; break;
            case MOP_LOOP:
                c->gpr[MEW_RCX]--;
                c->rip = (c->gpr[MEW_RCX] != 0) ? (next_rip + (int64_t)ins->disp) : next_rip; break;
            case MOP_LOOPE:
                c->gpr[MEW_RCX]--;
                c->rip = (c->gpr[MEW_RCX] != 0 && (c->rflags & MEW_FLAG_ZF)) ? (next_rip + (int64_t)ins->disp) : next_rip; break;
            case MOP_LOOPNE:
                c->gpr[MEW_RCX]--;
                c->rip = (c->gpr[MEW_RCX] != 0 && !(c->rflags & MEW_FLAG_ZF)) ? (next_rip + (int64_t)ins->disp) : next_rip; break;
            case MOP_CALL_REL:
                c->gpr[MEW_RSP] -= 8;
                if (!g_write(vm, c->gpr[MEW_RSP], &next_rip, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->rip = next_rip + (int64_t)ins->disp; break;
            case MOP_CALL_RM:
                if (!read_rm(vm, c, ins, next_rip, 8, &a, NULL)) return c->fault_code;
                c->gpr[MEW_RSP] -= 8;
                if (!g_write(vm, c->gpr[MEW_RSP], &next_rip, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->rip = a; break;
            case MOP_RET:
                if (!g_read(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->gpr[MEW_RSP] += 8;
                c->rip = a; break;
            case MOP_RET_I:
                if (!g_read(vm, c->gpr[MEW_RSP], &a, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return MEW_RUN_MEM_FAULT; }
                c->gpr[MEW_RSP] += 8 + (uint64_t)ins->imm;
                c->rip = a; break;

            /* ---- CMOVcc / SETcc / Flags / CPUID ---- */
            case MOP_CMOVCC:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                if (eval_cc(c->rflags, (uint8_t)ins->imm)) {
                    write_gpr(c, ins->reg, sz, b);
                } else if (sz == 4) {
                    /* Intel SDM: 32-bit CMOVcc still zero-extends upper 32 bits even when false! */
                    c->gpr[ins->reg & 15u] = (uint32_t)c->gpr[ins->reg & 15u];
                }
                c->rip = next_rip; break;
            case MOP_SETCC:
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, 1, eval_cc(c->rflags, ins->reg) ? 1u : 0u)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_CMC: c->rflags ^= MEW_FLAG_CF; c->rip = next_rip; break;
            case MOP_CLC: c->rflags &= ~MEW_FLAG_CF; c->rip = next_rip; break;
            case MOP_STC: c->rflags |= MEW_FLAG_CF; c->rip = next_rip; break;
            case MOP_CLD: c->rflags &= ~MEW_FLAG_DF; c->rip = next_rip; break;
            case MOP_STD: c->rflags |= MEW_FLAG_DF; c->rip = next_rip; break;
            case MOP_LDMXCSR:
                if (!read_rm(vm, c, ins, next_rip, 4, &a, NULL)) return c->fault_code;
                c->mxcsr = (uint32_t)a; c->rip = next_rip; break;
            case MOP_STMXCSR:
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, 4, c->mxcsr)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_FNSTCW:
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, 2, 0x027Fu)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_FNSTSW:
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, 2, 0u)) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_RDTSC: {
                uint64_t t = c->insn_count * 4ULL + 0x100000ULL;
                c->gpr[MEW_RAX] = (uint32_t)t;
                c->gpr[MEW_RDX] = (uint32_t)(t >> 32);
                c->rip = next_rip; break;
            }
            case MOP_XGETBV:
                c->gpr[MEW_RAX] = 0x3; /* x87 + SSE only (NO AVX!) */
                c->gpr[MEW_RDX] = 0;
                c->rip = next_rip; break;
            case MOP_CPUID: {
                /* Report clean x86_64 CPU with SSE..SSE4.2 + POPCNT, deliberately NO AVX/AVX2/FMA
                   so MSVC CRT math always selects the clean SSE2 path! */
                uint32_t leaf = (uint32_t)c->gpr[MEW_RAX];
                if (leaf == 0) {
                    c->gpr[MEW_RAX] = 7;
                    c->gpr[MEW_RBX] = 0x756e6547u; /* Genu */
                    c->gpr[MEW_RDX] = 0x49656e69u; /* ineI */
                    c->gpr[MEW_RCX] = 0x6c65746eu; /* ntel */
                } else if (leaf == 1) {
                    c->gpr[MEW_RAX] = 0x000206A7u;
                    c->gpr[MEW_RBX] = 0x00100800u;
                    c->gpr[MEW_RCX] = (1u<<0)|(1u<<9)|(1u<<13)|(1u<<19)|(1u<<20)|(1u<<23); /* SSE3,SSSE3,CX16,SSE4.1,SSE4.2,POPCNT (NO AVX!) */
                    c->gpr[MEW_RDX] = (1u<<0)|(1u<<4)|(1u<<8)|(1u<<15)|(1u<<23)|(1u<<24)|(1u<<25)|(1u<<26); /* SSE,SSE2,CMOV,FXSR */
                } else if (leaf == 7) {
                    c->gpr[MEW_RAX] = 0; c->gpr[MEW_RBX] = 0; c->gpr[MEW_RCX] = 0; c->gpr[MEW_RDX] = 0;
                } else if (leaf == 0x80000000u) {
                    c->gpr[MEW_RAX] = 0x80000001u; c->gpr[MEW_RBX] = c->gpr[MEW_RCX] = c->gpr[MEW_RDX] = 0;
                } else if (leaf == 0x80000001u) {
                    c->gpr[MEW_RAX] = 0; c->gpr[MEW_RBX] = 0; c->gpr[MEW_RCX] = (1u<<0)|(1u<<5); /* LAHF, LZCNT */
                    c->gpr[MEW_RDX] = (1u<<29); /* LM */
                } else {
                    c->gpr[MEW_RAX] = c->gpr[MEW_RBX] = c->gpr[MEW_RCX] = c->gpr[MEW_RDX] = 0;
                }
                c->rip = next_rip; break;
            }

            /* ---- String Operations (fast bulk paths for REP MOVS / REP STOS!) ---- */
            case MOP_MOVS: {
                int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
                uint64_t cnt = (ins->flags & (MDEC_REP | MDEC_REPNE)) ? c->gpr[MEW_RCX] : 1;
                if (step > 0 && cnt > 0) {
                    uint64_t total = cnt * sz;
                    uint8_t tmp[4096];
                    while (total > 0) {
                        size_t chunk = total > sizeof(tmp) ? sizeof(tmp) : (size_t)total;
                        if (!g_read(vm, c->gpr[MEW_RSI], tmp, chunk) || !g_write(vm, c->gpr[MEW_RDI], tmp, chunk)) {
                            c->fault_code = MEW_RUN_MEM_FAULT; return MEW_RUN_MEM_FAULT;
                        }
                        c->gpr[MEW_RSI] += chunk;
                        c->gpr[MEW_RDI] += chunk;
                        total -= chunk;
                    }
                    if (ins->flags & (MDEC_REP | MDEC_REPNE)) c->gpr[MEW_RCX] = 0;
                } else {
                    while (cnt--) {
                        uint64_t v = 0;
                        if (!g_read(vm, c->gpr[MEW_RSI], &v, sz) || !g_write(vm, c->gpr[MEW_RDI], &v, sz)) {
                            c->fault_code = MEW_RUN_MEM_FAULT; return MEW_RUN_MEM_FAULT;
                        }
                        c->gpr[MEW_RSI] += (uint64_t)step;
                        c->gpr[MEW_RDI] += (uint64_t)step;
                    }
                    if (ins->flags & (MDEC_REP | MDEC_REPNE)) c->gpr[MEW_RCX] = 0;
                }
                c->rip = next_rip; break;
            }
            case MOP_STOS: {
                int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
                uint64_t cnt = (ins->flags & (MDEC_REP | MDEC_REPNE)) ? c->gpr[MEW_RCX] : 1;
                uint64_t v = read_gpr(c, MEW_RAX, sz);
                if (sz == 1 && step > 0 && cnt > 16) {
                    uint8_t buf[4096];
                    memset(buf, (int)(v & 0xFF), sizeof(buf));
                    while (cnt > 0) {
                        size_t chunk = cnt > sizeof(buf) ? sizeof(buf) : (size_t)cnt;
                        if (!g_write(vm, c->gpr[MEW_RDI], buf, chunk)) { c->fault_code = MEW_RUN_MEM_FAULT; return MEW_RUN_MEM_FAULT; }
                        c->gpr[MEW_RDI] += chunk;
                        cnt -= chunk;
                    }
                } else {
                    while (cnt--) {
                        if (!g_write(vm, c->gpr[MEW_RDI], &v, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; return MEW_RUN_MEM_FAULT; }
                        c->gpr[MEW_RDI] += (uint64_t)step;
                    }
                }
                if (ins->flags & (MDEC_REP | MDEC_REPNE)) c->gpr[MEW_RCX] = 0;
                c->rip = next_rip; break;
            }
            case MOP_LODS: {
                int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
                uint64_t cnt = (ins->flags & (MDEC_REP | MDEC_REPNE)) ? c->gpr[MEW_RCX] : 1;
                while (cnt--) {
                    uint64_t v = 0;
                    if (!g_read(vm, c->gpr[MEW_RSI], &v, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; return MEW_RUN_MEM_FAULT; }
                    write_gpr(c, MEW_RAX, sz, v);
                    c->gpr[MEW_RSI] += (uint64_t)step;
                }
                if (ins->flags & (MDEC_REP | MDEC_REPNE)) c->gpr[MEW_RCX] = 0;
                c->rip = next_rip; break;
            }
            case MOP_CMPS: {
                int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
                bool rep = (ins->flags & (MDEC_REP | MDEC_REPNE)) != 0;
                uint64_t cnt = rep ? c->gpr[MEW_RCX] : 1;
                while (cnt > 0) {
                    uint64_t s1 = 0, s2 = 0;
                    if (!g_read(vm, c->gpr[MEW_RSI], &s1, sz) || !g_read(vm, c->gpr[MEW_RDI], &s2, sz)) {
                        c->fault_code = MEW_RUN_MEM_FAULT; return MEW_RUN_MEM_FAULT;
                    }
                    c->gpr[MEW_RSI] += (uint64_t)step;
                    c->gpr[MEW_RDI] += (uint64_t)step;
                    cnt--;
                    (void)alu_sub(c, s1, s2, 0, sz);
                    if (ins->flags & MDEC_REP) { if (!(c->rflags & MEW_FLAG_ZF)) break; }
                    else if (ins->flags & MDEC_REPNE) { if (c->rflags & MEW_FLAG_ZF) break; }
                }
                if (rep) c->gpr[MEW_RCX] = cnt;
                c->rip = next_rip; break;
            }
            case MOP_SCAS: {
                int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
                bool rep = (ins->flags & (MDEC_REP | MDEC_REPNE)) != 0;
                uint64_t cnt = rep ? c->gpr[MEW_RCX] : 1;
                uint64_t acc = read_gpr(c, MEW_RAX, sz);
                while (cnt > 0) {
                    uint64_t s2 = 0;
                    if (!g_read(vm, c->gpr[MEW_RDI], &s2, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; return MEW_RUN_MEM_FAULT; }
                    c->gpr[MEW_RDI] += (uint64_t)step;
                    cnt--;
                    (void)alu_sub(c, acc, s2, 0, sz);
                    if (ins->flags & MDEC_REP) { if (!(c->rflags & MEW_FLAG_ZF)) break; }
                    else if (ins->flags & MDEC_REPNE) { if (c->rflags & MEW_FLAG_ZF) break; }
                }
                if (rep) c->gpr[MEW_RCX] = cnt;
                c->rip = next_rip; break;
            }

            /* ---- SSE / SSE2 Moves ---- */
            case MOP_MOVUPS_X_XM:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                c->xmm[ins->reg & 15u] = xb;
                c->rip = next_rip; break;
            case MOP_MOVUPS_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    ea = calc_ea(c, ins, next_rip);
                    if (!g_write(vm, ea, c->xmm[ins->reg & 15u].u8, 16)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                } else {
                    c->xmm[ins->rm_reg & 15u] = c->xmm[ins->reg & 15u];
                }
                c->rip = next_rip; break;
            case MOP_MOVSS_X_XM:
                if (ins->flags & MDEC_HAS_MEM) {
                    if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code;
                    c->xmm[ins->reg & 15u] = xb; /* zero-extends upper 96 bits */
                } else {
                    c->xmm[ins->reg & 15u].u32[0] = c->xmm[ins->rm_reg & 15u].u32[0];
                }
                c->rip = next_rip; break;
            case MOP_MOVSS_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    ea = calc_ea(c, ins, next_rip);
                    if (!g_write(vm, ea, &c->xmm[ins->reg & 15u].u32[0], 4)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                } else {
                    c->xmm[ins->rm_reg & 15u].u32[0] = c->xmm[ins->reg & 15u].u32[0];
                }
                c->rip = next_rip; break;
            case MOP_MOVSD_X_XM:
                if (ins->flags & MDEC_HAS_MEM) {
                    if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code;
                    c->xmm[ins->reg & 15u] = xb; /* zero-extends upper 64 bits */
                } else {
                    c->xmm[ins->reg & 15u].u64[0] = c->xmm[ins->rm_reg & 15u].u64[0];
                }
                c->rip = next_rip; break;
            case MOP_MOVSD_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    ea = calc_ea(c, ins, next_rip);
                    if (!g_write(vm, ea, &c->xmm[ins->reg & 15u].u64[0], 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                } else {
                    c->xmm[ins->rm_reg & 15u].u64[0] = c->xmm[ins->reg & 15u].u64[0];
                }
                c->rip = next_rip; break;
            case MOP_MOVD_X_RM:
                if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code;
                c->xmm[ins->reg & 15u].u64[0] = (sz == 8) ? b : (uint32_t)b;
                c->xmm[ins->reg & 15u].u64[1] = 0;
                c->rip = next_rip; break;
            case MOP_MOVD_RM_X:
                if (ins->flags & MDEC_HAS_MEM) ea = calc_ea(c, ins, next_rip);
                if (!write_rm_ea(vm, c, ins, ea, sz, c->xmm[ins->reg & 15u].u64[0])) return c->fault_code;
                c->rip = next_rip; break;
            case MOP_MOVQ_X_XM:
                if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code;
                c->xmm[ins->reg & 15u].u64[0] = xb.u64[0];
                c->xmm[ins->reg & 15u].u64[1] = 0;
                c->rip = next_rip; break;
            case MOP_MOVQ_XM_X:
                if (ins->flags & MDEC_HAS_MEM) {
                    ea = calc_ea(c, ins, next_rip);
                    if (!g_write(vm, ea, &c->xmm[ins->reg & 15u].u64[0], 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                } else {
                    c->xmm[ins->rm_reg & 15u].u64[0] = c->xmm[ins->reg & 15u].u64[0];
                    c->xmm[ins->rm_reg & 15u].u64[1] = 0;
                }
                c->rip = next_rip; break;
            case MOP_MOVLPS_X_M:
                if (ins->flags & MDEC_HAS_MEM) {
                    if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code;
                    c->xmm[ins->reg & 15u].u64[0] = xb.u64[0];
                } else { /* MOVHLPS */
                    c->xmm[ins->reg & 15u].u64[0] = c->xmm[ins->rm_reg & 15u].u64[1];
                }
                c->rip = next_rip; break;
            case MOP_MOVLPS_M_X:
                ea = calc_ea(c, ins, next_rip);
                if (!g_write(vm, ea, &c->xmm[ins->reg & 15u].u64[0], 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                c->rip = next_rip; break;
            case MOP_MOVHPS_X_M:
                if (ins->flags & MDEC_HAS_MEM) {
                    if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code;
                    c->xmm[ins->reg & 15u].u64[1] = xb.u64[0];
                } else { /* MOVLHPS */
                    c->xmm[ins->reg & 15u].u64[1] = c->xmm[ins->rm_reg & 15u].u64[0];
                }
                c->rip = next_rip; break;
            case MOP_MOVHPS_M_X:
                ea = calc_ea(c, ins, next_rip);
                if (!g_write(vm, ea, &c->xmm[ins->reg & 15u].u64[1], 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return MEW_RUN_MEM_FAULT; }
                c->rip = next_rip; break;
            case MOP_MOVDDUP:
                if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code;
                c->xmm[ins->reg & 15u].u64[0] = xb.u64[0];
                c->xmm[ins->reg & 15u].u64[1] = xb.u64[0];
                c->rip = next_rip; break;
            case MOP_MOVSLDUP:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                c->xmm[ins->reg & 15u].u32[0] = xb.u32[0]; c->xmm[ins->reg & 15u].u32[1] = xb.u32[0];
                c->xmm[ins->reg & 15u].u32[2] = xb.u32[2]; c->xmm[ins->reg & 15u].u32[3] = xb.u32[2];
                c->rip = next_rip; break;
            case MOP_MOVSHDUP:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                c->xmm[ins->reg & 15u].u32[0] = xb.u32[1]; c->xmm[ins->reg & 15u].u32[1] = xb.u32[1];
                c->xmm[ins->reg & 15u].u32[2] = xb.u32[3]; c->xmm[ins->reg & 15u].u32[3] = xb.u32[3];
                c->rip = next_rip; break;
            case MOP_MOVMSKPS: {
                xb = c->xmm[ins->rm_reg & 15u];
                uint32_t m = ((xb.u32[0]>>31)&1u) | (((xb.u32[1]>>31)&1u)<<1) | (((xb.u32[2]>>31)&1u)<<2) | (((xb.u32[3]>>31)&1u)<<3);
                write_gpr(c, ins->reg, 4, m); c->rip = next_rip; break;
            }
            case MOP_MOVMSKPD: {
                xb = c->xmm[ins->rm_reg & 15u];
                uint32_t m = ((xb.u64[0]>>63)&1u) | (((xb.u64[1]>>63)&1u)<<1);
                write_gpr(c, ins->reg, 4, m); c->rip = next_rip; break;
            }
            case MOP_PMOVMSKB: {
                xb = c->xmm[ins->rm_reg & 15u];
                uint32_t m = 0;
                for (int i = 0; i < 16; ++i) if (xb.u8[i] & 0x80u) m |= (1u << i);
                write_gpr(c, ins->reg, 4, m); c->rip = next_rip; break;
            }

            /* ---- SSE / SSE2 FP Arithmetic ---- */
            case MOP_ADDSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] += xb.f32[0]; c->rip = next_rip; break;
            case MOP_ADDSD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] += xb.f64[0]; c->rip = next_rip; break;
            case MOP_ADDPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] += xb.f32[i]; c->rip = next_rip; break;
            case MOP_ADDPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].f64[i] += xb.f64[i]; c->rip = next_rip; break;
            case MOP_SUBSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] -= xb.f32[0]; c->rip = next_rip; break;
            case MOP_SUBSD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] -= xb.f64[0]; c->rip = next_rip; break;
            case MOP_SUBPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] -= xb.f32[i]; c->rip = next_rip; break;
            case MOP_SUBPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].f64[i] -= xb.f64[i]; c->rip = next_rip; break;
            case MOP_MULSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] *= xb.f32[0]; c->rip = next_rip; break;
            case MOP_MULSD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] *= xb.f64[0]; c->rip = next_rip; break;
            case MOP_MULPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] *= xb.f32[i]; c->rip = next_rip; break;
            case MOP_MULPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].f64[i] *= xb.f64[i]; c->rip = next_rip; break;
            case MOP_DIVSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] /= xb.f32[0]; c->rip = next_rip; break;
            case MOP_DIVSD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] /= xb.f64[0]; c->rip = next_rip; break;
            case MOP_DIVPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] /= xb.f32[i]; c->rip = next_rip; break;
            case MOP_DIVPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].f64[i] /= xb.f64[i]; c->rip = next_rip; break;
            case MOP_MINSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; { float x = c->xmm[ins->reg&15].f32[0], y = xb.f32[0]; c->xmm[ins->reg&15].f32[0] = (x < y) ? x : y; } c->rip = next_rip; break;
            case MOP_MINSD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; { double x = c->xmm[ins->reg&15].f64[0], y = xb.f64[0]; c->xmm[ins->reg&15].f64[0] = (x < y) ? x : y; } c->rip = next_rip; break;
            case MOP_MINPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) { float x = c->xmm[ins->reg&15].f32[i], y = xb.f32[i]; c->xmm[ins->reg&15].f32[i] = (x < y) ? x : y; } c->rip = next_rip; break;
            case MOP_MINPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) { double x = c->xmm[ins->reg&15].f64[i], y = xb.f64[i]; c->xmm[ins->reg&15].f64[i] = (x < y) ? x : y; } c->rip = next_rip; break;
            case MOP_MAXSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; { float x = c->xmm[ins->reg&15].f32[0], y = xb.f32[0]; c->xmm[ins->reg&15].f32[0] = (x > y) ? x : y; } c->rip = next_rip; break;
            case MOP_MAXSD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; { double x = c->xmm[ins->reg&15].f64[0], y = xb.f64[0]; c->xmm[ins->reg&15].f64[0] = (x > y) ? x : y; } c->rip = next_rip; break;
            case MOP_MAXPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) { float x = c->xmm[ins->reg&15].f32[i], y = xb.f32[i]; c->xmm[ins->reg&15].f32[i] = (x > y) ? x : y; } c->rip = next_rip; break;
            case MOP_MAXPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) { double x = c->xmm[ins->reg&15].f64[i], y = xb.f64[i]; c->xmm[ins->reg&15].f64[i] = (x > y) ? x : y; } c->rip = next_rip; break;
            case MOP_SQRTSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] = sqrtf(xb.f32[0]); c->rip = next_rip; break;
            case MOP_SQRTSD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] = sqrt(xb.f64[0]); c->rip = next_rip; break;
            case MOP_SQRTPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] = sqrtf(xb.f32[i]); c->rip = next_rip; break;
            case MOP_SQRTPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].f64[i] = sqrt(xb.f64[i]); c->rip = next_rip; break;
            case MOP_RSQRTSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] = 1.0f / sqrtf(xb.f32[0]); c->rip = next_rip; break;
            case MOP_RSQRTPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] = 1.0f / sqrtf(xb.f32[i]); c->rip = next_rip; break;
            case MOP_RCPSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] = 1.0f / xb.f32[0]; c->rip = next_rip; break;
            case MOP_RCPPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] = 1.0f / xb.f32[i]; c->rip = next_rip; break;
            case MOP_ANDPS: case MOP_PAND: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; c->xmm[ins->reg&15].u64[0] &= xb.u64[0]; c->xmm[ins->reg&15].u64[1] &= xb.u64[1]; c->rip = next_rip; break;
            case MOP_ANDNPS: case MOP_PANDN: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; c->xmm[ins->reg&15].u64[0] = (~c->xmm[ins->reg&15].u64[0]) & xb.u64[0]; c->xmm[ins->reg&15].u64[1] = (~c->xmm[ins->reg&15].u64[1]) & xb.u64[1]; c->rip = next_rip; break;
            case MOP_ORPS: case MOP_POR: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; c->xmm[ins->reg&15].u64[0] |= xb.u64[0]; c->xmm[ins->reg&15].u64[1] |= xb.u64[1]; c->rip = next_rip; break;
            case MOP_XORPS: case MOP_PXOR: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; c->xmm[ins->reg&15].u64[0] ^= xb.u64[0]; c->xmm[ins->reg&15].u64[1] ^= xb.u64[1]; c->rip = next_rip; break;

            case MOP_COMISS: case MOP_UCOMISS: {
                if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code;
                float x = c->xmm[ins->reg&15].f32[0], y = xb.f32[0];
                uint32_t f = c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_PF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_OF|MEW_FLAG_AF);
                if (isnan(x) || isnan(y)) f |= MEW_FLAG_ZF | MEW_FLAG_PF | MEW_FLAG_CF;
                else if (x < y) f |= MEW_FLAG_CF;
                else if (x == y) f |= MEW_FLAG_ZF;
                c->rflags = f; c->rip = next_rip; break;
            }
            case MOP_COMISD: case MOP_UCOMISD: {
                if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code;
                double x = c->xmm[ins->reg&15].f64[0], y = xb.f64[0];
                uint32_t f = c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_PF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_OF|MEW_FLAG_AF);
                if (isnan(x) || isnan(y)) f |= MEW_FLAG_ZF | MEW_FLAG_PF | MEW_FLAG_CF;
                else if (x < y) f |= MEW_FLAG_CF;
                else if (x == y) f |= MEW_FLAG_ZF;
                c->rflags = f; c->rip = next_rip; break;
            }
            case MOP_CMPSS: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].u32[0] = sse_cmp_f32(c->xmm[ins->reg&15].f32[0], xb.f32[0], (uint8_t)ins->imm) ? 0xFFFFFFFFu : 0u; c->rip = next_rip; break;
            case MOP_CMPSD_SSE: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].u64[0] = sse_cmp_f64(c->xmm[ins->reg&15].f64[0], xb.f64[0], (uint8_t)ins->imm) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL; c->rip = next_rip; break;
            case MOP_CMPPS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i] = sse_cmp_f32(c->xmm[ins->reg&15].f32[i], xb.f32[i], (uint8_t)ins->imm) ? 0xFFFFFFFFu : 0u; c->rip = next_rip; break;
            case MOP_CMPPD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i] = sse_cmp_f64(c->xmm[ins->reg&15].f64[i], xb.f64[i], (uint8_t)ins->imm) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL; c->rip = next_rip; break;
            case MOP_SHUFPS: {
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15]; uint8_t m = (uint8_t)ins->imm;
                c->xmm[ins->reg&15].u32[0] = xa.u32[m & 3]; c->xmm[ins->reg&15].u32[1] = xa.u32[(m>>2) & 3];
                c->xmm[ins->reg&15].u32[2] = xb.u32[(m>>4) & 3]; c->xmm[ins->reg&15].u32[3] = xb.u32[(m>>6) & 3];
                c->rip = next_rip; break;
            }
            case MOP_SHUFPD: {
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15]; uint8_t m = (uint8_t)ins->imm;
                c->xmm[ins->reg&15].u64[0] = xa.u64[m & 1]; c->xmm[ins->reg&15].u64[1] = xb.u64[(m>>1) & 1];
                c->rip = next_rip; break;
            }
            case MOP_UNPCKLPS: case MOP_PUNPCKLDQ:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15];
                c->xmm[ins->reg&15].u32[0]=xa.u32[0]; c->xmm[ins->reg&15].u32[1]=xb.u32[0];
                c->xmm[ins->reg&15].u32[2]=xa.u32[1]; c->xmm[ins->reg&15].u32[3]=xb.u32[1]; c->rip = next_rip; break;
            case MOP_UNPCKHPS: case MOP_PUNPCKHDQ:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15];
                c->xmm[ins->reg&15].u32[0]=xa.u32[2]; c->xmm[ins->reg&15].u32[1]=xb.u32[2];
                c->xmm[ins->reg&15].u32[2]=xa.u32[3]; c->xmm[ins->reg&15].u32[3]=xb.u32[3]; c->rip = next_rip; break;
            case MOP_UNPCKLPD: case MOP_PUNPCKLQDQ:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                c->xmm[ins->reg&15].u64[1] = xb.u64[0]; c->rip = next_rip; break;
            case MOP_UNPCKHPD: case MOP_PUNPCKHQDQ:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                c->xmm[ins->reg&15].u64[0] = c->xmm[ins->reg&15].u64[1]; c->xmm[ins->reg&15].u64[1] = xb.u64[1]; c->rip = next_rip; break;
            case MOP_HADDPS:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15];
                c->xmm[ins->reg&15].f32[0]=xa.f32[0]+xa.f32[1]; c->xmm[ins->reg&15].f32[1]=xa.f32[2]+xa.f32[3];
                c->xmm[ins->reg&15].f32[2]=xb.f32[0]+xb.f32[1]; c->xmm[ins->reg&15].f32[3]=xb.f32[2]+xb.f32[3]; c->rip = next_rip; break;
            case MOP_HADDPD:
                if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15];
                c->xmm[ins->reg&15].f64[0]=xa.f64[0]+xa.f64[1]; c->xmm[ins->reg&15].f64[1]=xb.f64[0]+xb.f64[1]; c->rip = next_rip; break;

            /* ---- SSE / SSE2 Conversions ---- */
            case MOP_CVTSI2SS: if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code; c->xmm[ins->reg&15].f32[0] = (float)g_sext(b, sz); c->rip = next_rip; break;
            case MOP_CVTSI2SD: if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code; c->xmm[ins->reg&15].f64[0] = (double)g_sext(b, sz); c->rip = next_rip; break;
            case MOP_CVTTSS2SI: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; write_gpr(c, ins->reg, sz, (sz == 8) ? (uint64_t)(int64_t)xb.f32[0] : (uint32_t)(int32_t)xb.f32[0]); c->rip = next_rip; break;
            case MOP_CVTTSD2SI: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; write_gpr(c, ins->reg, sz, (sz == 8) ? (uint64_t)(int64_t)xb.f64[0] : (uint32_t)(int32_t)xb.f64[0]); c->rip = next_rip; break;
            case MOP_CVTSS2SI: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; write_gpr(c, ins->reg, sz, (sz == 8) ? (uint64_t)llrintf(xb.f32[0]) : (uint32_t)(int32_t)lrintf(xb.f32[0])); c->rip = next_rip; break;
            case MOP_CVTSD2SI: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; write_gpr(c, ins->reg, sz, (sz == 8) ? (uint64_t)llrint(xb.f64[0]) : (uint32_t)(int32_t)lrint(xb.f64[0])); c->rip = next_rip; break;
            case MOP_CVTSS2SD: if (!read_xm(vm, c, ins, next_rip, 4, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] = (double)xb.f32[0]; c->rip = next_rip; break;
            case MOP_CVTSD2SS: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] = (float)xb.f64[0]; c->rip = next_rip; break;
            case MOP_CVTPS2PD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] = (double)xb.f32[0]; c->xmm[ins->reg&15].f64[1] = (double)xb.f32[1]; c->rip = next_rip; break;
            case MOP_CVTPD2PS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0] = (float)xb.f64[0]; c->xmm[ins->reg&15].f32[1] = (float)xb.f64[1]; c->xmm[ins->reg&15].u64[1] = 0; c->rip = next_rip; break;
            case MOP_CVTDQ2PS: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] = (float)xb.i32[i]; c->rip = next_rip; break;
            case MOP_CVTPS2DQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].i32[i] = (int32_t)lrintf(xb.f32[i]); c->rip = next_rip; break;
            case MOP_CVTTPS2DQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].i32[i] = (int32_t)xb.f32[i]; c->rip = next_rip; break;
            case MOP_CVTDQ2PD: if (!read_xm(vm, c, ins, next_rip, 8, &xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0] = (double)xb.i32[0]; c->xmm[ins->reg&15].f64[1] = (double)xb.i32[1]; c->rip = next_rip; break;
            case MOP_CVTPD2DQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; c->xmm[ins->reg&15].i32[0] = (int32_t)lrint(xb.f64[0]); c->xmm[ins->reg&15].i32[1] = (int32_t)lrint(xb.f64[1]); c->xmm[ins->reg&15].u64[1] = 0; c->rip = next_rip; break;
            case MOP_CVTTPD2DQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; c->xmm[ins->reg&15].i32[0] = (int32_t)xb.f64[0]; c->xmm[ins->reg&15].i32[1] = (int32_t)xb.f64[1]; c->xmm[ins->reg&15].u64[1] = 0; c->rip = next_rip; break;

            /* ---- SSE2 / SSSE3 / SSE4.1 / SSE4.2 Integer SIMD ---- */
            case MOP_PADDB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]+=xb.u8[i]; c->rip=next_rip; break;
            case MOP_PADDW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]+=xb.u16[i]; c->rip=next_rip; break;
            case MOP_PADDD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]+=xb.u32[i]; c->rip=next_rip; break;
            case MOP_PADDQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i]+=xb.u64[i]; c->rip=next_rip; break;
            case MOP_PADDSB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].i8[i]=sat_i8((int32_t)c->xmm[ins->reg&15].i8[i]+xb.i8[i]); c->rip=next_rip; break;
            case MOP_PADDSW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].i16[i]=sat_i16((int32_t)c->xmm[ins->reg&15].i16[i]+xb.i16[i]); c->rip=next_rip; break;
            case MOP_PADDUSB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]=sat_u8((int32_t)c->xmm[ins->reg&15].u8[i]+xb.u8[i]); c->rip=next_rip; break;
            case MOP_PADDUSW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=sat_u16((int32_t)c->xmm[ins->reg&15].u16[i]+xb.u16[i]); c->rip=next_rip; break;
            case MOP_PSUBB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]-=xb.u8[i]; c->rip=next_rip; break;
            case MOP_PSUBW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]-=xb.u16[i]; c->rip=next_rip; break;
            case MOP_PSUBD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]-=xb.u32[i]; c->rip=next_rip; break;
            case MOP_PSUBQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i]-=xb.u64[i]; c->rip=next_rip; break;
            case MOP_PSUBSB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].i8[i]=sat_i8((int32_t)c->xmm[ins->reg&15].i8[i]-xb.i8[i]); c->rip=next_rip; break;
            case MOP_PSUBSW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].i16[i]=sat_i16((int32_t)c->xmm[ins->reg&15].i16[i]-xb.i16[i]); c->rip=next_rip; break;
            case MOP_PSUBUSB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]=sat_u8((int32_t)c->xmm[ins->reg&15].u8[i]-xb.u8[i]); c->rip=next_rip; break;
            case MOP_PSUBUSW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=sat_u16((int32_t)c->xmm[ins->reg&15].u16[i]-xb.u16[i]); c->rip=next_rip; break;
            case MOP_PMULLW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=(uint16_t)(c->xmm[ins->reg&15].i16[i]*xb.i16[i]); c->rip=next_rip; break;
            case MOP_PMULLD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]=(uint32_t)(c->xmm[ins->reg&15].i32[i]*xb.i32[i]); c->rip=next_rip; break;
            case MOP_PMULHW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=(uint16_t)(((int32_t)c->xmm[ins->reg&15].i16[i]*xb.i16[i])>>16); c->rip=next_rip; break;
            case MOP_PMULHUW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=(uint16_t)(((uint32_t)c->xmm[ins->reg&15].u16[i]*xb.u16[i])>>16); c->rip=next_rip; break;
            case MOP_PMULUDQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; c->xmm[ins->reg&15].u64[0]=(uint64_t)xa.u32[0]*xb.u32[0]; c->xmm[ins->reg&15].u64[1]=(uint64_t)xa.u32[2]*xb.u32[2]; c->rip=next_rip; break;
            case MOP_PMULDQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; c->xmm[ins->reg&15].i64[0]=(int64_t)xa.i32[0]*xb.i32[0]; c->xmm[ins->reg&15].i64[1]=(int64_t)xa.i32[2]*xb.i32[2]; c->rip=next_rip; break;
            case MOP_PMADDWD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<4;i++) c->xmm[ins->reg&15].i32[i]=(int32_t)xa.i16[2*i]*xb.i16[2*i]+(int32_t)xa.i16[2*i+1]*xb.i16[2*i+1]; c->rip=next_rip; break;
            case MOP_PCMPEQB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]=(c->xmm[ins->reg&15].u8[i]==xb.u8[i])?0xFFu:0; c->rip=next_rip; break;
            case MOP_PCMPEQW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=(c->xmm[ins->reg&15].u16[i]==xb.u16[i])?0xFFFFu:0; c->rip=next_rip; break;
            case MOP_PCMPEQD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]=(c->xmm[ins->reg&15].u32[i]==xb.u32[i])?0xFFFFFFFFu:0; c->rip=next_rip; break;
            case MOP_PCMPEQQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i]=(c->xmm[ins->reg&15].u64[i]==xb.u64[i])?0xFFFFFFFFFFFFFFFFULL:0; c->rip=next_rip; break;
            case MOP_PCMPGTB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]=(c->xmm[ins->reg&15].i8[i]>xb.i8[i])?0xFFu:0; c->rip=next_rip; break;
            case MOP_PCMPGTW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=(c->xmm[ins->reg&15].i16[i]>xb.i16[i])?0xFFFFu:0; c->rip=next_rip; break;
            case MOP_PCMPGTD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]=(c->xmm[ins->reg&15].i32[i]>xb.i32[i])?0xFFFFFFFFu:0; c->rip=next_rip; break;
            case MOP_PCMPGTQ: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i]=(c->xmm[ins->reg&15].i64[i]>xb.i64[i])?0xFFFFFFFFFFFFFFFFULL:0; c->rip=next_rip; break;
            case MOP_PMINUB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) if (xb.u8[i]<c->xmm[ins->reg&15].u8[i]) c->xmm[ins->reg&15].u8[i]=xb.u8[i]; c->rip=next_rip; break;
            case MOP_PMAXUB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) if (xb.u8[i]>c->xmm[ins->reg&15].u8[i]) c->xmm[ins->reg&15].u8[i]=xb.u8[i]; c->rip=next_rip; break;
            case MOP_PMINSW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) if (xb.i16[i]<c->xmm[ins->reg&15].i16[i]) c->xmm[ins->reg&15].i16[i]=xb.i16[i]; c->rip=next_rip; break;
            case MOP_PMAXSW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) if (xb.i16[i]>c->xmm[ins->reg&15].i16[i]) c->xmm[ins->reg&15].i16[i]=xb.i16[i]; c->rip=next_rip; break;
            case MOP_PMINSB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) if (xb.i8[i]<c->xmm[ins->reg&15].i8[i]) c->xmm[ins->reg&15].i8[i]=xb.i8[i]; c->rip=next_rip; break;
            case MOP_PMAXSB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) if (xb.i8[i]>c->xmm[ins->reg&15].i8[i]) c->xmm[ins->reg&15].i8[i]=xb.i8[i]; c->rip=next_rip; break;
            case MOP_PMINUW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) if (xb.u16[i]<c->xmm[ins->reg&15].u16[i]) c->xmm[ins->reg&15].u16[i]=xb.u16[i]; c->rip=next_rip; break;
            case MOP_PMAXUW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) if (xb.u16[i]>c->xmm[ins->reg&15].u16[i]) c->xmm[ins->reg&15].u16[i]=xb.u16[i]; c->rip=next_rip; break;
            case MOP_PMINSD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) if (xb.i32[i]<c->xmm[ins->reg&15].i32[i]) c->xmm[ins->reg&15].i32[i]=xb.i32[i]; c->rip=next_rip; break;
            case MOP_PMAXSD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) if (xb.i32[i]>c->xmm[ins->reg&15].i32[i]) c->xmm[ins->reg&15].i32[i]=xb.i32[i]; c->rip=next_rip; break;
            case MOP_PMINUD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) if (xb.u32[i]<c->xmm[ins->reg&15].u32[i]) c->xmm[ins->reg&15].u32[i]=xb.u32[i]; c->rip=next_rip; break;
            case MOP_PMAXUD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<4;i++) if (xb.u32[i]>c->xmm[ins->reg&15].u32[i]) c->xmm[ins->reg&15].u32[i]=xb.u32[i]; c->rip=next_rip; break;
            case MOP_PAVGB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]=(uint8_t)(((uint32_t)c->xmm[ins->reg&15].u8[i]+xb.u8[i]+1u)>>1); c->rip=next_rip; break;
            case MOP_PAVGW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; for (int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=(uint16_t)(((uint32_t)c->xmm[ins->reg&15].u16[i]+xb.u16[i]+1u)>>1); c->rip=next_rip; break;
            case MOP_PUNPCKLBW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<8;i++) { c->xmm[ins->reg&15].u8[2*i]=xa.u8[i]; c->xmm[ins->reg&15].u8[2*i+1]=xb.u8[i]; } c->rip=next_rip; break;
            case MOP_PUNPCKHBW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<8;i++) { c->xmm[ins->reg&15].u8[2*i]=xa.u8[8+i]; c->xmm[ins->reg&15].u8[2*i+1]=xb.u8[8+i]; } c->rip=next_rip; break;
            case MOP_PUNPCKLWD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<4;i++) { c->xmm[ins->reg&15].u16[2*i]=xa.u16[i]; c->xmm[ins->reg&15].u16[2*i+1]=xb.u16[i]; } c->rip=next_rip; break;
            case MOP_PUNPCKHWD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<4;i++) { c->xmm[ins->reg&15].u16[2*i]=xa.u16[4+i]; c->xmm[ins->reg&15].u16[2*i+1]=xb.u16[4+i]; } c->rip=next_rip; break;
            case MOP_PACKSSWB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<8;i++) { c->xmm[ins->reg&15].i8[i]=sat_i8(xa.i16[i]); c->xmm[ins->reg&15].i8[8+i]=sat_i8(xb.i16[i]); } c->rip=next_rip; break;
            case MOP_PACKUSWB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<8;i++) { c->xmm[ins->reg&15].u8[i]=sat_u8(xa.i16[i]); c->xmm[ins->reg&15].u8[8+i]=sat_u8(xb.i16[i]); } c->rip=next_rip; break;
            case MOP_PACKSSDW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<4;i++) { c->xmm[ins->reg&15].i16[i]=sat_i16(xa.i32[i]); c->xmm[ins->reg&15].i16[4+i]=sat_i16(xb.i32[i]); } c->rip=next_rip; break;
            case MOP_PACKUSDW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<4;i++) { c->xmm[ins->reg&15].u16[i]=sat_u16(xa.i32[i]); c->xmm[ins->reg&15].u16[4+i]=sat_u16(xb.i32[i]); } c->rip=next_rip; break;
            case MOP_PSHUFD: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; { uint8_t m=(uint8_t)ins->imm; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]=xb.u32[(m>>(2*i))&3]; } c->rip=next_rip; break;
            case MOP_PSHUFLW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; { uint8_t m=(uint8_t)ins->imm; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u16[i]=xb.u16[(m>>(2*i))&3]; c->xmm[ins->reg&15].u64[1]=xb.u64[1]; } c->rip=next_rip; break;
            case MOP_PSHUFHW: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; { uint8_t m=(uint8_t)ins->imm; c->xmm[ins->reg&15].u64[0]=xb.u64[0]; for (int i=0;i<4;i++) c->xmm[ins->reg&15].u16[4+i]=xb.u16[4+((m>>(2*i))&3)]; } c->rip=next_rip; break;
            case MOP_PSHUFB: if (!read_xm(vm, c, ins, next_rip, 16, &xb)) return c->fault_code; xa=c->xmm[ins->reg&15]; for (int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]=(xb.u8[i]&0x80u)?0:xa.u8[xb.u8[i]&15u]; c->rip=next_rip; break;

            /* SIMD shifts */
            case MOP_PSLLW: case MOP_PSLLW_I: { uint64_t sh = (ins->op==MOP_PSLLW_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSLLW_I)?(ins->rm_reg&15):(ins->reg&15); for (int i=0;i<8;i++) c->xmm[dst].u16[i]=(sh>=16)?0:(uint16_t)(c->xmm[dst].u16[i]<<sh); c->rip=next_rip; break; }
            case MOP_PSLLD: case MOP_PSLLD_I: { uint64_t sh = (ins->op==MOP_PSLLD_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSLLD_I)?(ins->rm_reg&15):(ins->reg&15); for (int i=0;i<4;i++) c->xmm[dst].u32[i]=(sh>=32)?0:(c->xmm[dst].u32[i]<<sh); c->rip=next_rip; break; }
            case MOP_PSLLQ: case MOP_PSLLQ_I: { uint64_t sh = (ins->op==MOP_PSLLQ_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSLLQ_I)?(ins->rm_reg&15):(ins->reg&15); for (int i=0;i<2;i++) c->xmm[dst].u64[i]=(sh>=64)?0:(c->xmm[dst].u64[i]<<sh); c->rip=next_rip; break; }
            case MOP_PSRLW: case MOP_PSRLW_I: { uint64_t sh = (ins->op==MOP_PSRLW_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSRLW_I)?(ins->rm_reg&15):(ins->reg&15); for (int i=0;i<8;i++) c->xmm[dst].u16[i]=(sh>=16)?0:(uint16_t)(c->xmm[dst].u16[i]>>sh); c->rip=next_rip; break; }
            case MOP_PSRLD: case MOP_PSRLD_I: { uint64_t sh = (ins->op==MOP_PSRLD_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSRLD_I)?(ins->rm_reg&15):(ins->reg&15); for (int i=0;i<4;i++) c->xmm[dst].u32[i]=(sh>=32)?0:(c->xmm[dst].u32[i]>>sh); c->rip=next_rip; break; }
            case MOP_PSRLQ: case MOP_PSRLQ_I: { uint64_t sh = (ins->op==MOP_PSRLQ_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSRLQ_I)?(ins->rm_reg&15):(ins->reg&15); for (int i=0;i<2;i++) c->xmm[dst].u64[i]=(sh>=64)?0:(c->xmm[dst].u64[i]>>sh); c->rip=next_rip; break; }
            case MOP_PSRAW: case MOP_PSRAW_I: { uint64_t sh = (ins->op==MOP_PSRAW_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSRAW_I)?(ins->rm_reg&15):(ins->reg&15); if (sh>15) sh=15; for (int i=0;i<8;i++) c->xmm[dst].i16[i]=(int16_t)(c->xmm[dst].i16[i]>>sh); c->rip=next_rip; break; }
            case MOP_PSRAD: case MOP_PSRAD_I: { uint64_t sh = (ins->op==MOP_PSRAD_I) ? (uint64_t)ins->imm : (read_xm(vm,c,ins,next_rip,16,&xb), xb.u64[0]); uint8_t dst=(ins->op==MOP_PSRAD_I)?(ins->rm_reg&15):(ins->reg&15); if (sh>31) sh=31; for (int i=0;i<4;i++) c->xmm[dst].i32[i]=(c->xmm[dst].i32[i]>>sh); c->rip=next_rip; break; }
            case MOP_PSLLDQ: { uint8_t dst = ins->rm_reg & 15; uint32_t sh = (uint32_t)ins->imm; MewXmm z; memset(&z,0,sizeof(z)); if (sh < 16) memcpy(z.u8 + sh, c->xmm[dst].u8, 16 - sh); c->xmm[dst] = z; c->rip=next_rip; break; }
            case MOP_PSRLDQ: { uint8_t dst = ins->rm_reg & 15; uint32_t sh = (uint32_t)ins->imm; MewXmm z; memset(&z,0,sizeof(z)); if (sh < 16) memcpy(z.u8, c->xmm[dst].u8 + sh, 16 - sh); c->xmm[dst] = z; c->rip=next_rip; break; }

            /* SSE4.1 / SSSE3 Insert / Extract / Sign-Zero Extend / Round / Blend / Dot / PCMPxSTRx */
            case MOP_PINSRB: if (!read_rm(vm, c, ins, next_rip, 1, &b, NULL)) return c->fault_code; c->xmm[ins->reg&15].u8[ins->imm&15]=(uint8_t)b; c->rip=next_rip; break;
            case MOP_PINSRW: if (!read_rm(vm, c, ins, next_rip, 2, &b, NULL)) return c->fault_code; c->xmm[ins->reg&15].u16[ins->imm&7]=(uint16_t)b; c->rip=next_rip; break;
            case MOP_PINSRD: if (!read_rm(vm, c, ins, next_rip, sz, &b, NULL)) return c->fault_code; if (sz==8) c->xmm[ins->reg&15].u64[ins->imm&1]=b; else c->xmm[ins->reg&15].u32[ins->imm&3]=(uint32_t)b; c->rip=next_rip; break;
            case MOP_PEXTRB: { uint8_t v = c->xmm[ins->reg&15].u8[ins->imm&15]; if (ins->flags&MDEC_HAS_MEM) { ea=calc_ea(c,ins,next_rip); if(!g_write(vm,ea,&v,1)) return MEW_RUN_MEM_FAULT; } else write_gpr(c,ins->rm_reg,4,v); c->rip=next_rip; break; }
            case MOP_PEXTRW_R: write_gpr(c, ins->reg, 4, c->xmm[ins->rm_reg&15].u16[ins->imm&7]); c->rip=next_rip; break;
            case MOP_PEXTRW_M: { uint16_t v = c->xmm[ins->reg&15].u16[ins->imm&7]; if (ins->flags&MDEC_HAS_MEM) { ea=calc_ea(c,ins,next_rip); if(!g_write(vm,ea,&v,2)) return MEW_RUN_MEM_FAULT; } else write_gpr(c,ins->rm_reg,4,v); c->rip=next_rip; break; }
            case MOP_PEXTRD: case MOP_EXTRACTPS: {
                uint64_t v = (sz==8) ? c->xmm[ins->reg&15].u64[ins->imm&1] : c->xmm[ins->reg&15].u32[ins->imm&3];
                if (ins->flags&MDEC_HAS_MEM) ea=calc_ea(c,ins,next_rip);
                if (!write_rm_ea(vm, c, ins, ea, sz, v)) return c->fault_code; c->rip=next_rip; break;
            }
            case MOP_PMOVSXBW: if (!read_xm(vm,c,ins,next_rip,8,&xb)) return c->fault_code; for(int i=0;i<8;i++) c->xmm[ins->reg&15].i16[i]=xb.i8[i]; c->rip=next_rip; break;
            case MOP_PMOVSXBD: if (!read_xm(vm,c,ins,next_rip,4,&xb)) return c->fault_code; for(int i=0;i<4;i++) c->xmm[ins->reg&15].i32[i]=xb.i8[i]; c->rip=next_rip; break;
            case MOP_PMOVSXBQ: if (!read_xm(vm,c,ins,next_rip,2,&xb)) return c->fault_code; for(int i=0;i<2;i++) c->xmm[ins->reg&15].i64[i]=xb.i8[i]; c->rip=next_rip; break;
            case MOP_PMOVSXWD: if (!read_xm(vm,c,ins,next_rip,8,&xb)) return c->fault_code; for(int i=0;i<4;i++) c->xmm[ins->reg&15].i32[i]=xb.i16[i]; c->rip=next_rip; break;
            case MOP_PMOVSXWQ: if (!read_xm(vm,c,ins,next_rip,4,&xb)) return c->fault_code; for(int i=0;i<2;i++) c->xmm[ins->reg&15].i64[i]=xb.i16[i]; c->rip=next_rip; break;
            case MOP_PMOVSXDQ: if (!read_xm(vm,c,ins,next_rip,8,&xb)) return c->fault_code; for(int i=0;i<2;i++) c->xmm[ins->reg&15].i64[i]=xb.i32[i]; c->rip=next_rip; break;
            case MOP_PMOVZXBW: if (!read_xm(vm,c,ins,next_rip,8,&xb)) return c->fault_code; for(int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=xb.u8[i]; c->rip=next_rip; break;
            case MOP_PMOVZXBD: if (!read_xm(vm,c,ins,next_rip,4,&xb)) return c->fault_code; for(int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]=xb.u8[i]; c->rip=next_rip; break;
            case MOP_PMOVZXBQ: if (!read_xm(vm,c,ins,next_rip,2,&xb)) return c->fault_code; for(int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i]=xb.u8[i]; c->rip=next_rip; break;
            case MOP_PMOVZXWD: if (!read_xm(vm,c,ins,next_rip,8,&xb)) return c->fault_code; for(int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]=xb.u16[i]; c->rip=next_rip; break;
            case MOP_PMOVZXWQ: if (!read_xm(vm,c,ins,next_rip,4,&xb)) return c->fault_code; for(int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i]=xb.u16[i]; c->rip=next_rip; break;
            case MOP_PMOVZXDQ: if (!read_xm(vm,c,ins,next_rip,8,&xb)) return c->fault_code; for(int i=0;i<2;i++) c->xmm[ins->reg&15].u64[i]=xb.u32[i]; c->rip=next_rip; break;
            case MOP_PTEST: {
                if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15];
                uint32_t f = c->rflags & ~(MEW_FLAG_ZF|MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_SF|MEW_FLAG_AF|MEW_FLAG_PF);
                if (((xa.u64[0]&xb.u64[0]) | (xa.u64[1]&xb.u64[1])) == 0) f |= MEW_FLAG_ZF;
                if (((~xa.u64[0]&xb.u64[0]) | (~xa.u64[1]&xb.u64[1])) == 0) f |= MEW_FLAG_CF;
                c->rflags = f; c->rip=next_rip; break;
            }
            case MOP_PABSB: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<16;i++) c->xmm[ins->reg&15].u8[i]=(uint8_t)(xb.i8[i]<0?-xb.i8[i]:xb.i8[i]); c->rip=next_rip; break;
            case MOP_PABSW: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<8;i++) c->xmm[ins->reg&15].u16[i]=(uint16_t)(xb.i16[i]<0?-xb.i16[i]:xb.i16[i]); c->rip=next_rip; break;
            case MOP_PABSD: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<4;i++) c->xmm[ins->reg&15].u32[i]=(uint32_t)(xb.i32[i]<0?-xb.i32[i]:xb.i32[i]); c->rip=next_rip; break;
            case MOP_ROUNDPS: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i]=(float)sse_round_d(xb.f32[i],(uint8_t)ins->imm); c->rip=next_rip; break;
            case MOP_ROUNDPD: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<2;i++) c->xmm[ins->reg&15].f64[i]=sse_round_d(xb.f64[i],(uint8_t)ins->imm); c->rip=next_rip; break;
            case MOP_ROUNDSS: if (!read_xm(vm,c,ins,next_rip,4,&xb)) return c->fault_code; c->xmm[ins->reg&15].f32[0]=(float)sse_round_d(xb.f32[0],(uint8_t)ins->imm); c->rip=next_rip; break;
            case MOP_ROUNDSD: if (!read_xm(vm,c,ins,next_rip,8,&xb)) return c->fault_code; c->xmm[ins->reg&15].f64[0]=sse_round_d(xb.f64[0],(uint8_t)ins->imm); c->rip=next_rip; break;
            case MOP_BLENDPS: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<4;i++) if(ins->imm&(1<<i)) c->xmm[ins->reg&15].u32[i]=xb.u32[i]; c->rip=next_rip; break;
            case MOP_BLENDPD: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<2;i++) if(ins->imm&(1<<i)) c->xmm[ins->reg&15].u64[i]=xb.u64[i]; c->rip=next_rip; break;
            case MOP_PBLENDW: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<8;i++) if(ins->imm&(1<<i)) c->xmm[ins->reg&15].u16[i]=xb.u16[i]; c->rip=next_rip; break;
            case MOP_PBLENDVB: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<16;i++) if(c->xmm[0].u8[i]&0x80u) c->xmm[ins->reg&15].u8[i]=xb.u8[i]; c->rip=next_rip; break;
            case MOP_BLENDVPS: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<4;i++) if(c->xmm[0].u32[i]&0x80000000u) c->xmm[ins->reg&15].u32[i]=xb.u32[i]; c->rip=next_rip; break;
            case MOP_BLENDVPD: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; for(int i=0;i<2;i++) if(c->xmm[0].u64[i]&0x8000000000000000ULL) c->xmm[ins->reg&15].u64[i]=xb.u64[i]; c->rip=next_rip; break;
            case MOP_PALIGNR: {
                if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code;
                uint8_t cat[32]; memcpy(cat, xb.u8, 16); memcpy(cat+16, c->xmm[ins->reg&15].u8, 16);
                uint32_t sh = (uint32_t)ins->imm;
                memset(c->xmm[ins->reg&15].u8, 0, 16);
                for (int i=0;i<16;i++) if (sh + (uint32_t)i < 32) c->xmm[ins->reg&15].u8[i] = cat[sh + i];
                c->rip=next_rip; break;
            }
            case MOP_INSERTPS: {
                if (!read_xm(vm,c,ins,next_rip, (ins->flags&MDEC_HAS_MEM)?4:16, &xb)) return c->fault_code;
                uint8_t m = (uint8_t)ins->imm;
                float val = (ins->flags&MDEC_HAS_MEM) ? xb.f32[0] : xb.f32[(m>>6)&3];
                c->xmm[ins->reg&15].f32[(m>>4)&3] = val;
                for (int i=0;i<4;i++) if (m & (1u<<i)) c->xmm[ins->reg&15].u32[i] = 0;
                c->rip=next_rip; break;
            }
            case MOP_DPPS: {
                if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15]; uint8_t m = (uint8_t)ins->imm; float s = 0.0f;
                for (int i=0;i<4;i++) if (m & (1u<<(4+i))) s += xa.f32[i] * xb.f32[i];
                for (int i=0;i<4;i++) c->xmm[ins->reg&15].f32[i] = (m & (1u<<i)) ? s : 0.0f;
                c->rip=next_rip; break;
            }
            case MOP_DPPD: {
                if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15]; uint8_t m = (uint8_t)ins->imm; double s = 0.0;
                for (int i=0;i<2;i++) if (m & (1u<<(4+i))) s += xa.f64[i] * xb.f64[i];
                for (int i=0;i<2;i++) c->xmm[ins->reg&15].f64[i] = (m & (1u<<i)) ? s : 0.0;
                c->rip=next_rip; break;
            }
            case MOP_PSADBW: {
                if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code;
                xa = c->xmm[ins->reg&15]; uint16_t s0=0, s1=0;
                for (int i=0;i<8;i++) { int d=(int)xa.u8[i]-(int)xb.u8[i]; s0+=(uint16_t)(d<0?-d:d); }
                for (int i=8;i<16;i++) { int d=(int)xa.u8[i]-(int)xb.u8[i]; s1+=(uint16_t)(d<0?-d:d); }
                c->xmm[ins->reg&15].u64[0]=s0; c->xmm[ins->reg&15].u64[1]=s1; c->rip=next_rip; break;
            }
            case MOP_PCMPISTRI: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; exec_pcmpstr(c,&c->xmm[ins->reg&15],&xb,(uint8_t)ins->imm,false,false); c->rip=next_rip; break;
            case MOP_PCMPISTRM: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; exec_pcmpstr(c,&c->xmm[ins->reg&15],&xb,(uint8_t)ins->imm,false,true); c->rip=next_rip; break;
            case MOP_PCMPESTRI: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; exec_pcmpstr(c,&c->xmm[ins->reg&15],&xb,(uint8_t)ins->imm,true,false); c->rip=next_rip; break;
            case MOP_PCMPESTRM: if (!read_xm(vm,c,ins,next_rip,16,&xb)) return c->fault_code; exec_pcmpstr(c,&c->xmm[ins->reg&15],&xb,(uint8_t)ins->imm,true,true); c->rip=next_rip; break;

            default:
                c->fault_code = MEW_RUN_BAD_OPCODE;
                c->fault_va = c->rip;
                snprintf(c->fault_msg, sizeof(c->fault_msg), "Unimplemented op %u at RIP=0x%llx",
                         ins->op, (unsigned long long)c->rip);
                return MEW_RUN_BAD_OPCODE;
        }

        executed++;
        c->insn_count++;
    }
    return MEW_RUN_STEP_LIMIT;
}

int mew_x64_run(MewVm *vm, MewCpu *c, uint64_t max_insns) {
    return mew_x64_run_impl(vm, c, max_insns, 0, 0);
}

int mew_x64_run_until(MewVm *vm, MewCpu *c, uint64_t stop_rip, uint64_t stop_rsp) {
    return mew_x64_run_impl(vm, c, 0, stop_rip, stop_rsp);
}

/* ---------- AOT Runtime Out-of-Line Helpers ---------- */
void mew_aot_dispatch_call(MewVm *vm, MewCpu *c, uint64_t ret_va, uint64_t ret_rsp) {
    for (;;) {
        if (__builtin_expect(c->fault_code != MEW_RUN_OK || vm->quit_requested || c->stop_requested, 0)) return;
        if (__builtin_expect(c->rip == ret_va && c->gpr[MEW_RSP] == ret_rsp, 0)) return;
        if (__builtin_expect(ret_rsp != 0 && c->gpr[MEW_RSP] > ret_rsp, 0)) return;
        if (__builtin_expect(c->rip == 0x0000DEAD00000000ULL, 0)) return;

        MewAotFn aot = mew_aot_lookup(vm, c->rip);
        if (__builtin_expect(aot != NULL, 1)) {
            aot(vm, c);
            continue;
        }

        /* Fast direct IAT/SDL3 thunk (FF 25 disp32) + HLE trap (0F 0B id16 C3) check */
        uint8_t *pg = mew_vm_get_page(vm, c->rip >> MEW_VM_PAGE_SHIFT);
        size_t off = (size_t)(c->rip & MEW_VM_PAGE_MASK);
        if (pg && off + 6u <= MEW_VM_PAGE_SIZE && pg[off] == 0xFFu && pg[off + 1] == 0x25u) {
            int32_t disp = 0;
            memcpy(&disp, pg + off + 2, 4);
            uint64_t ptr_va = c->rip + 6ULL + (uint64_t)(int64_t)disp;
            uint64_t target = 0;
            if (g_read(vm, ptr_va, &target, 8)) {
                c->rip = target;
                c->aot_insn_count++;
                pg = mew_vm_get_page(vm, c->rip >> MEW_VM_PAGE_SHIFT);
                off = (size_t)(c->rip & MEW_VM_PAGE_MASK);
            }
        }
        if (pg && off + 5u <= MEW_VM_PAGE_SIZE && pg[off] == 0x0Fu && pg[off + 1] == 0x0Bu && pg[off + 4] == 0xC3u) {
            uint32_t id = (uint32_t)pg[off + 2] | ((uint32_t)pg[off + 3] << 8);
            uint64_t next_rip = c->rip + 4;
            c->rip = next_rip;
            c->aot_insn_count++;
            if (id < vm->hle_count && vm->hle[id].fn) {
                if (__builtin_expect(vm->trace_hle, 0)) {
                    mew_vm_log(vm, "[hle-aot] %s(rcx=0x%llx, rdx=0x%llx, r8=0x%llx, r9=0x%llx)",
                               vm->hle[id].name,
                               (unsigned long long)c->gpr[MEW_RCX], (unsigned long long)c->gpr[MEW_RDX],
                               (unsigned long long)c->gpr[MEW_R8], (unsigned long long)c->gpr[MEW_R9]);
                }
                vm->hle[id].fn(vm, c, id, vm->hle[id].userdata);
                if (c->fault_code != MEW_RUN_OK || vm->quit_requested || c->stop_requested) return;
                if (c->rip == next_rip) {
                    uint64_t rva = 0;
                    if (!g_read(vm, c->gpr[MEW_RSP], &rva, 8)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = c->gpr[MEW_RSP]; return; }
                    c->gpr[MEW_RSP] += 8;
                    c->rip = rva;
                }
                continue;
            }
        }

        /* Fallback to pre-decoded interpreter until returning to (ret_va, ret_rsp) */
        mew_x64_run_impl(vm, c, 0, ret_va, ret_rsp);
        return;
    }
}

void mew_aot_call_hle_at(MewVm *vm, MewCpu *c, uint64_t target_va, uint64_t ret_va, uint64_t ret_rsp) {
    c->rip = target_va;
    mew_aot_dispatch_call(vm, c, ret_va, ret_rsp);
}

/* Cold out-of-line TLB flush, miss, cross-page, fault, shift/mul/div helpers */
void mew_aot_tlb_flush(MewVm *vm, MewCpu *c) {
    uint64_t ep = __atomic_load_n(&vm->tlb_epoch, __ATOMIC_ACQUIRE);
    c->tlb_epoch = ep;
    for (uint32_t i = 0; i < MEW_CPU_TLB_SIZE; ++i) c->tlb[i].tag = ~0ULL;
}

uint8_t *mew_aot_tlb_miss(MewVm *vm, MewCpu *c, uint64_t p) {
    uint64_t ep = __atomic_load_n(&vm->tlb_epoch, __ATOMIC_ACQUIRE);
    if (__builtin_expect(ep != c->tlb_epoch, 0)) {
        c->tlb_epoch = ep;
        for (uint32_t i = 0; i < MEW_CPU_TLB_SIZE; ++i) c->tlb[i].tag = ~0ULL;
    }
    uint8_t *pg = mew_vm_get_page(vm, p);
    if (__builtin_expect(pg != NULL, 1)) {
        uint32_t s = (uint32_t)p & MEW_CPU_TLB_MASK;
        c->tlb[s].tag = p;
        c->tlb[s].ptr = pg;
    }
    return pg;
}

static void aot_set_mem_fault(MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, bool is_write) {
    c->fault_code = MEW_RUN_MEM_FAULT;
    c->fault_va = va;
    c->rip = rip;
    snprintf(c->fault_msg, sizeof(c->fault_msg), "%s fault at 0x%llx (AOT RIP=0x%llx, sz=%u)",
             is_write ? "Write" : "Read", (unsigned long long)va, (unsigned long long)rip, sz);
}

bool mew_aot_rd_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, uint64_t *out) {
    uint64_t v = 0;
    if (g_read(vm, va, &v, sz)) { *out = v; return true; }
    aot_set_mem_fault(c, va, rip, sz, false);
    return false;
}

bool mew_aot_wr_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, uint64_t v) {
    if (g_write(vm, va, &v, sz)) return true;
    aot_set_mem_fault(c, va, rip, sz, true);
    return false;
}

bool mew_aot_rdx_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, MewXmm *out) {
    if (g_read(vm, va, out->u8, sz)) return true;
    aot_set_mem_fault(c, va, rip, sz, false);
    return false;
}

bool mew_aot_wrx_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, const void *src) {
    if (g_write(vm, va, src, sz)) return true;
    aot_set_mem_fault(c, va, rip, sz, true);
    return false;
}

uint64_t aot_shift(MewCpu *c, uint8_t kind, uint64_t a, uint32_t raw_cnt, uint8_t sz) {
    uint32_t bits = sz * 8u;
    uint32_t cnt = raw_cnt & ((sz == 8) ? 63u : 31u);
    if (cnt == 0) return a & g_mask(sz);
    uint64_t m = g_mask(sz), sb = g_signbit(sz), r = 0;
    a &= m;
    bool cf = (c->rflags & MEW_FLAG_CF) != 0, of = (c->rflags & MEW_FLAG_OF) != 0;
    if (kind == 0) {
        cf = (cnt <= bits) ? (((a >> (bits - cnt)) & 1u) != 0) : false;
        r = (cnt < bits) ? ((a << cnt) & m) : 0;
        of = (((r & sb) != 0) != cf);
        c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF))
                  | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
    } else if (kind == 1) {
        cf = (cnt <= bits) ? (((a >> (cnt - 1)) & 1u) != 0) : false;
        r = (cnt < bits) ? (a >> cnt) : 0;
        of = (a & sb) != 0;
        c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF))
                  | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
    } else if (kind == 2) {
        int64_t sa = g_sext(a, sz);
        uint32_t ec = cnt >= bits ? (bits - 1) : cnt;
        cf = (((uint64_t)sa >> (ec - 1)) & 1u) != 0;
        r = (cnt >= bits) ? ((sa < 0) ? m : 0) : ((uint64_t)(sa >> cnt) & m);
        c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF))
                  | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0);
    } else if (kind == 3) {
        uint32_t rc = cnt % bits;
        r = rc ? (((a << rc) | (a >> (bits - rc))) & m) : a;
        cf = (r & 1u) != 0; of = (((r & sb) != 0) != cf);
        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
    } else if (kind == 4) {
        uint32_t rc = cnt % bits;
        r = rc ? (((a >> rc) | (a << (bits - rc))) & m) : a;
        cf = (r & sb) != 0; of = (((r & sb) != 0) != ((r & (sb >> 1)) != 0));
        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
    } else if (kind == 5) {
        r = a; uint32_t rc = cnt % (bits + 1);
        for (uint32_t k = 0; k < rc; ++k) { bool ncf = (r & sb) != 0; r = ((r << 1) | (cf ? 1u : 0u)) & m; cf = ncf; }
        of = (((r & sb) != 0) != cf);
        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
    } else {
        r = a; uint32_t rc = cnt % (bits + 1);
        for (uint32_t k = 0; k < rc; ++k) { bool ncf = (r & 1u) != 0; r = (r >> 1) | (cf ? sb : 0ULL); cf = ncf; }
        of = (((r & sb) != 0) != ((r & (sb >> 1)) != 0));
        c->rflags = (c->rflags & ~(MEW_FLAG_CF | (cnt == 1 ? MEW_FLAG_OF : 0)))
                  | (cf ? MEW_FLAG_CF : 0) | ((cnt == 1 && of) ? MEW_FLAG_OF : 0);
    }
    return r;
}

uint64_t aot_shld_shrd(MewCpu *c, bool is_shld, uint64_t a, uint64_t b, uint32_t raw_cnt, uint8_t sz) {
    uint32_t bits = sz * 8u;
    uint32_t cnt = raw_cnt & ((sz == 8) ? 63u : 31u);
    if (cnt == 0 || cnt >= bits) return a & g_mask(sz);
    a &= g_mask(sz); b &= g_mask(sz);
    bool cf; uint64_t r;
    if (is_shld) { cf = ((a >> (bits - cnt)) & 1u) != 0; r = ((a << cnt) | (b >> (bits - cnt))) & g_mask(sz); }
    else         { cf = ((a >> (cnt - 1)) & 1u) != 0;    r = ((a >> cnt) | (b << (bits - cnt))) & g_mask(sz); }
    c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_PF|MEW_FLAG_OF))
              | flags_zsp(r, sz) | (cf ? MEW_FLAG_CF : 0);
    return r;
}

void aot_mul(MewCpu *c, uint64_t b, uint8_t sz) {
    uint64_t a = c->gpr[MEW_RAX] & g_mask(sz); b &= g_mask(sz);
    bool ov = false;
    if (sz == 1) { uint16_t p = (uint16_t)(a * b); c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | p; ov = (p >> 8) != 0; }
    else if (sz == 2) { uint32_t p = (uint32_t)(a * b); c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | (p & 0xFFFFu); c->gpr[MEW_RDX] = (c->gpr[MEW_RDX] & ~0xFFFFULL) | (p >> 16); ov = (p >> 16) != 0; }
    else if (sz == 4) { uint64_t p = a * b; c->gpr[MEW_RAX] = (uint32_t)p; c->gpr[MEW_RDX] = (uint32_t)(p >> 32); ov = (p >> 32) != 0; }
    else { unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b; c->gpr[MEW_RAX] = (uint64_t)p; c->gpr[MEW_RDX] = (uint64_t)(p >> 64); ov = c->gpr[MEW_RDX] != 0; }
    c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF)) | (ov ? (MEW_FLAG_CF|MEW_FLAG_OF) : 0);
}

void aot_imul1(MewCpu *c, uint64_t b, uint8_t sz) {
    int64_t sa = g_sext(c->gpr[MEW_RAX], sz), sb = g_sext(b, sz);
    bool ov = false;
    if (sz == 1) { int16_t p = (int16_t)(sa * sb); c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | (uint16_t)p; ov = p != (int16_t)(int8_t)p; }
    else if (sz == 2) { int32_t p = (int32_t)(sa * sb); c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | (uint16_t)p; c->gpr[MEW_RDX] = (c->gpr[MEW_RDX] & ~0xFFFFULL) | (uint16_t)(p >> 16); ov = p != (int32_t)(int16_t)p; }
    else if (sz == 4) { int64_t p = sa * sb; c->gpr[MEW_RAX] = (uint32_t)p; c->gpr[MEW_RDX] = (uint32_t)((uint64_t)p >> 32); ov = p != (int64_t)(int32_t)p; }
    else { __int128 p = (__int128)sa * (__int128)sb; c->gpr[MEW_RAX] = (uint64_t)p; c->gpr[MEW_RDX] = (uint64_t)((unsigned __int128)p >> 64); ov = p != (__int128)(int64_t)p; }
    c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF)) | (ov ? (MEW_FLAG_CF|MEW_FLAG_OF) : 0);
}

uint64_t aot_imul2(MewCpu *c, uint64_t a, uint64_t b, uint8_t sz) {
    __int128 p = (__int128)g_sext(a, sz) * (__int128)g_sext(b, sz);
    bool ov = p != (__int128)g_sext((uint64_t)p, sz);
    c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_OF)) | (ov ? (MEW_FLAG_CF|MEW_FLAG_OF) : 0);
    return (uint64_t)p & g_mask(sz);
}

bool aot_div(MewCpu *c, uint64_t b, uint8_t sz, uint64_t rip) {
    b &= g_mask(sz);
    if (__builtin_expect(b == 0, 0)) { c->fault_code = MEW_RUN_DIV_ZERO; c->rip = rip; return false; }
    if (sz == 1) { uint16_t n = (uint16_t)c->gpr[MEW_RAX]; c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | (uint16_t)((n / b) | ((n % b) << 8)); }
    else if (sz == 2) { uint32_t n = ((uint32_t)(c->gpr[MEW_RDX] & 0xFFFF) << 16) | (uint32_t)(c->gpr[MEW_RAX] & 0xFFFF); c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | (uint16_t)(n / b); c->gpr[MEW_RDX] = (c->gpr[MEW_RDX] & ~0xFFFFULL) | (uint16_t)(n % b); }
    else if (sz == 4) { uint64_t n = ((uint64_t)(uint32_t)c->gpr[MEW_RDX] << 32) | (uint32_t)c->gpr[MEW_RAX]; c->gpr[MEW_RAX] = (uint32_t)(n / b); c->gpr[MEW_RDX] = (uint32_t)(n % b); }
    else { unsigned __int128 n = ((unsigned __int128)c->gpr[MEW_RDX] << 64) | c->gpr[MEW_RAX]; c->gpr[MEW_RAX] = (uint64_t)(n / b); c->gpr[MEW_RDX] = (uint64_t)(n % b); }
    return true;
}

bool aot_idiv(MewCpu *c, uint64_t b, uint8_t sz, uint64_t rip) {
    int64_t d = g_sext(b, sz);
    if (__builtin_expect(d == 0, 0)) { c->fault_code = MEW_RUN_DIV_ZERO; c->rip = rip; return false; }
    if (sz == 1) { int16_t n = (int16_t)c->gpr[MEW_RAX]; c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | (uint16_t)(((uint8_t)(n / d)) | ((uint16_t)(uint8_t)(n % d) << 8)); }
    else if (sz == 2) { int32_t n = (int32_t)(((uint32_t)(c->gpr[MEW_RDX] & 0xFFFF) << 16) | (uint32_t)(c->gpr[MEW_RAX] & 0xFFFF)); c->gpr[MEW_RAX] = (c->gpr[MEW_RAX] & ~0xFFFFULL) | (uint16_t)(n / d); c->gpr[MEW_RDX] = (c->gpr[MEW_RDX] & ~0xFFFFULL) | (uint16_t)(n % d); }
    else if (sz == 4) { int64_t n = (int64_t)(((uint64_t)(uint32_t)c->gpr[MEW_RDX] << 32) | (uint32_t)c->gpr[MEW_RAX]); c->gpr[MEW_RAX] = (uint32_t)(n / d); c->gpr[MEW_RDX] = (uint32_t)(n % d); }
    else { __int128 n = ((__int128)(int64_t)c->gpr[MEW_RDX] << 64) | c->gpr[MEW_RAX]; c->gpr[MEW_RAX] = (uint64_t)(int64_t)(n / d); c->gpr[MEW_RDX] = (uint64_t)(int64_t)(n % d); }
    return true;
}

void mew_aot_pause(void) {
#ifdef _WIN32
    SwitchToThread();
#else
    sched_yield();
#endif
}

void mew_aot_cpuid(MewCpu *c) {
    uint32_t leaf = (uint32_t)c->gpr[MEW_RAX];
    if (leaf == 0) {
        c->gpr[MEW_RAX] = 7;
        c->gpr[MEW_RBX] = 0x756e6547u; c->gpr[MEW_RDX] = 0x49656e69u; c->gpr[MEW_RCX] = 0x6c65746eu;
    } else if (leaf == 1) {
        c->gpr[MEW_RAX] = 0x000206A7u; c->gpr[MEW_RBX] = 0x00100800u;
        c->gpr[MEW_RCX] = (1u<<0)|(1u<<9)|(1u<<13)|(1u<<19)|(1u<<20)|(1u<<23);
        c->gpr[MEW_RDX] = (1u<<0)|(1u<<4)|(1u<<8)|(1u<<15)|(1u<<23)|(1u<<24)|(1u<<25)|(1u<<26);
    } else if (leaf == 0x80000000u) {
        c->gpr[MEW_RAX] = 0x80000001u; c->gpr[MEW_RBX] = c->gpr[MEW_RCX] = c->gpr[MEW_RDX] = 0;
    } else if (leaf == 0x80000001u) {
        c->gpr[MEW_RAX] = 0; c->gpr[MEW_RBX] = 0; c->gpr[MEW_RCX] = (1u<<0)|(1u<<5); c->gpr[MEW_RDX] = (1u<<29);
    } else {
        c->gpr[MEW_RAX] = c->gpr[MEW_RBX] = c->gpr[MEW_RCX] = c->gpr[MEW_RDX] = 0;
    }
}

void mew_aot_pcmpstr(MewCpu *c, const MewXmm *a, const MewXmm *b, uint8_t imm8, bool explicit_len, bool mask_out) {
    exec_pcmpstr(c, a, b, imm8, explicit_len, mask_out);
}

bool mew_aot_movs(MewVm *vm, MewCpu *c, uint8_t sz, bool rep) {
    int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
    uint64_t cnt = rep ? c->gpr[MEW_RCX] : 1;
    if (step > 0 && cnt > 0) {
        uint64_t total = cnt * sz;
        uint8_t tmp[4096];
        while (total > 0) {
            size_t chunk = total > sizeof(tmp) ? sizeof(tmp) : (size_t)total;
            if (!g_read(vm, c->gpr[MEW_RSI], tmp, chunk) || !g_write(vm, c->gpr[MEW_RDI], tmp, chunk)) {
                c->fault_code = MEW_RUN_MEM_FAULT; return false;
            }
            c->gpr[MEW_RSI] += chunk; c->gpr[MEW_RDI] += chunk; total -= chunk;
        }
        if (rep) c->gpr[MEW_RCX] = 0;
    } else {
        while (cnt--) {
            uint64_t v = 0;
            if (!g_read(vm, c->gpr[MEW_RSI], &v, sz) || !g_write(vm, c->gpr[MEW_RDI], &v, sz)) {
                c->fault_code = MEW_RUN_MEM_FAULT; return false;
            }
            c->gpr[MEW_RSI] += (uint64_t)step; c->gpr[MEW_RDI] += (uint64_t)step;
        }
        if (rep) c->gpr[MEW_RCX] = 0;
    }
    return true;
}

bool mew_aot_stos(MewVm *vm, MewCpu *c, uint8_t sz, bool rep) {
    int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
    uint64_t cnt = rep ? c->gpr[MEW_RCX] : 1;
    uint64_t v = read_gpr(c, MEW_RAX, sz);
    if (sz == 1 && step > 0 && cnt > 16) {
        uint8_t buf[4096]; memset(buf, (int)(v & 0xFF), sizeof(buf));
        while (cnt > 0) {
            size_t chunk = cnt > sizeof(buf) ? sizeof(buf) : (size_t)cnt;
            if (!g_write(vm, c->gpr[MEW_RDI], buf, chunk)) { c->fault_code = MEW_RUN_MEM_FAULT; return false; }
            c->gpr[MEW_RDI] += chunk; cnt -= chunk;
        }
    } else {
        while (cnt--) {
            if (!g_write(vm, c->gpr[MEW_RDI], &v, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; return false; }
            c->gpr[MEW_RDI] += (uint64_t)step;
        }
    }
    if (rep) c->gpr[MEW_RCX] = 0;
    return true;
}

bool mew_aot_lods(MewVm *vm, MewCpu *c, uint8_t sz, bool rep) {
    int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
    uint64_t cnt = rep ? c->gpr[MEW_RCX] : 1;
    while (cnt--) {
        uint64_t v = 0;
        if (!g_read(vm, c->gpr[MEW_RSI], &v, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; return false; }
        write_gpr(c, MEW_RAX, sz, v); c->gpr[MEW_RSI] += (uint64_t)step;
    }
    if (rep) c->gpr[MEW_RCX] = 0;
    return true;
}

bool mew_aot_cmps(MewVm *vm, MewCpu *c, uint8_t sz, uint8_t rep_mode) {
    int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
    uint64_t cnt = rep_mode ? c->gpr[MEW_RCX] : 1;
    while (cnt > 0) {
        uint64_t s1 = 0, s2 = 0;
        if (!g_read(vm, c->gpr[MEW_RSI], &s1, sz) || !g_read(vm, c->gpr[MEW_RDI], &s2, sz)) {
            c->fault_code = MEW_RUN_MEM_FAULT; return false;
        }
        c->gpr[MEW_RSI] += (uint64_t)step; c->gpr[MEW_RDI] += (uint64_t)step; cnt--;
        (void)alu_sub(c, s1, s2, 0, sz);
        if (rep_mode == 1) { if (!(c->rflags & MEW_FLAG_ZF)) break; }
        else if (rep_mode == 2) { if (c->rflags & MEW_FLAG_ZF) break; }
    }
    if (rep_mode) c->gpr[MEW_RCX] = cnt;
    return true;
}

bool mew_aot_scas(MewVm *vm, MewCpu *c, uint8_t sz, uint8_t rep_mode) {
    int64_t step = (c->rflags & MEW_FLAG_DF) ? -(int64_t)sz : (int64_t)sz;
    uint64_t cnt = rep_mode ? c->gpr[MEW_RCX] : 1;
    uint64_t acc = read_gpr(c, MEW_RAX, sz);
    while (cnt > 0) {
        uint64_t s2 = 0;
        if (!g_read(vm, c->gpr[MEW_RDI], &s2, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; return false; }
        c->gpr[MEW_RDI] += (uint64_t)step; cnt--;
        (void)alu_sub(c, acc, s2, 0, sz);
        if (rep_mode == 1) { if (!(c->rflags & MEW_FLAG_ZF)) break; }
        else if (rep_mode == 2) { if (c->rflags & MEW_FLAG_ZF) break; }
    }
    if (rep_mode) c->gpr[MEW_RCX] = cnt;
    return true;
}

bool mew_aot_xchg_mem(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz) {
    uint8_t *pg = mew_vm_get_page(vm, ea >> MEW_VM_PAGE_SHIFT);
    size_t off = (size_t)(ea & MEW_VM_PAGE_MASK);
    uint64_t b = read_gpr(c, reg, sz), a = 0;
    if (__builtin_expect(pg != NULL && off + sz <= MEW_VM_PAGE_SIZE, 1)) {
        uint8_t *hp = pg + off;
        if (sz == 1) a = __atomic_exchange_n((uint8_t *)hp, (uint8_t)b, __ATOMIC_SEQ_CST);
        else if (sz == 2 && !(off & 1)) a = __atomic_exchange_n((uint16_t *)hp, (uint16_t)b, __ATOMIC_SEQ_CST);
        else if (sz == 4 && !(off & 3)) a = __atomic_exchange_n((uint32_t *)hp, (uint32_t)b, __ATOMIC_SEQ_CST);
        else if (sz == 8 && !(off & 7)) a = __atomic_exchange_n((uint64_t *)hp, b, __ATOMIC_SEQ_CST);
        else {
            mew_vm_lock(vm); bool ok = g_read(vm, ea, &a, sz) && g_write(vm, ea, &b, sz); mew_vm_unlock(vm);
            if (!ok) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return false; }
        }
    } else {
        mew_vm_lock(vm); bool ok = g_read(vm, ea, &a, sz) && g_write(vm, ea, &b, sz); mew_vm_unlock(vm);
        if (!ok) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return false; }
    }
    write_gpr(c, reg, sz, a);
    return true;
}

bool mew_aot_cmpxchg_mem(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz, bool locked) {
    /* Lock-free native atomic fast path for aligned in-page LOCK CMPXCHG (zero global vm->lock stalls!) */
    uint8_t *pg = mew_vm_get_page(vm, ea >> MEW_VM_PAGE_SHIFT);
    size_t off = (size_t)(ea & MEW_VM_PAGE_MASK);
    if (__builtin_expect(pg != NULL && off + sz <= MEW_VM_PAGE_SIZE && (off & (sz - 1u)) == 0, 1)) {
        uint8_t *hp = pg + off;
        uint64_t acc = read_gpr(c, MEW_RAX, sz);
        uint64_t nv  = read_gpr(c, reg, sz);
        uint64_t old = acc;
        bool eq = false;
        if (sz == 1) {
            uint8_t exp = (uint8_t)acc;
            eq = __atomic_compare_exchange_n((uint8_t *)hp, &exp, (uint8_t)nv, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
        } else if (sz == 2) {
            uint16_t exp = (uint16_t)acc;
            eq = __atomic_compare_exchange_n((uint16_t *)hp, &exp, (uint16_t)nv, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
        } else if (sz == 4) {
            uint32_t exp = (uint32_t)acc;
            eq = __atomic_compare_exchange_n((uint32_t *)hp, &exp, (uint32_t)nv, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
        } else {
            uint64_t exp = acc;
            eq = __atomic_compare_exchange_n((uint64_t *)hp, &exp, nv, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
            old = exp;
        }
        (void)alu_sub(c, acc, old, 0, sz);
        if (!eq) write_gpr(c, MEW_RAX, sz, old);
        return true;
    }
    if (locked) mew_vm_lock(vm);
    uint64_t a = 0;
    bool ok = g_read(vm, ea, &a, sz);
    if (ok) {
        a &= g_mask(sz);
        uint64_t acc = read_gpr(c, MEW_RAX, sz);
        (void)alu_sub(c, acc, a, 0, sz);
        if (acc == a) {
            uint64_t nv = read_gpr(c, reg, sz);
            ok = g_write(vm, ea, &nv, sz);
        } else {
            write_gpr(c, MEW_RAX, sz, a);
        }
    }
    if (locked) mew_vm_unlock(vm);
    if (!ok) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return false; }
    return true;
}

bool mew_aot_cmpxchg16b(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t sz, bool locked) {
    if (locked) mew_vm_lock(vm);
    uint64_t cur[2] = {0, 0};
    bool ok = g_read(vm, ea, cur, sz);
    if (ok) {
        if (sz == 16) {
            if (cur[0] == c->gpr[MEW_RAX] && cur[1] == c->gpr[MEW_RDX]) {
                uint64_t nw[2] = { c->gpr[MEW_RBX], c->gpr[MEW_RCX] };
                ok = g_write(vm, ea, nw, 16); c->rflags |= MEW_FLAG_ZF;
            } else {
                c->gpr[MEW_RAX] = cur[0]; c->gpr[MEW_RDX] = cur[1]; c->rflags &= ~MEW_FLAG_ZF;
            }
        } else {
            uint64_t exp = ((uint64_t)(uint32_t)c->gpr[MEW_RDX] << 32) | (uint32_t)c->gpr[MEW_RAX];
            if (cur[0] == exp) {
                uint64_t nw = ((uint64_t)(uint32_t)c->gpr[MEW_RCX] << 32) | (uint32_t)c->gpr[MEW_RBX];
                ok = g_write(vm, ea, &nw, 8); c->rflags |= MEW_FLAG_ZF;
            } else {
                c->gpr[MEW_RAX] = (uint32_t)cur[0]; c->gpr[MEW_RDX] = (uint32_t)(cur[0] >> 32); c->rflags &= ~MEW_FLAG_ZF;
            }
        }
    }
    if (locked) mew_vm_unlock(vm);
    if (!ok) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return false; }
    return true;
}

bool mew_aot_xadd_mem(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz, bool locked) {
    /* Lock-free native atomic fast path for aligned in-page LOCK XADD (shared_ptr refcounts!) */
    uint8_t *pg = mew_vm_get_page(vm, ea >> MEW_VM_PAGE_SHIFT);
    size_t off = (size_t)(ea & MEW_VM_PAGE_MASK);
    if (__builtin_expect(pg != NULL && off + sz <= MEW_VM_PAGE_SIZE && (off & (sz - 1u)) == 0, 1)) {
        uint8_t *hp = pg + off;
        uint64_t b = read_gpr(c, reg, sz);
        uint64_t a = 0;
        if (sz == 1)      a = __atomic_fetch_add((uint8_t *)hp, (uint8_t)b, __ATOMIC_SEQ_CST);
        else if (sz == 2) a = __atomic_fetch_add((uint16_t *)hp, (uint16_t)b, __ATOMIC_SEQ_CST);
        else if (sz == 4) a = __atomic_fetch_add((uint32_t *)hp, (uint32_t)b, __ATOMIC_SEQ_CST);
        else              a = __atomic_fetch_add((uint64_t *)hp, b, __ATOMIC_SEQ_CST);
        (void)alu_add(c, a, b, 0, sz);
        write_gpr(c, reg, sz, a);
        return true;
    }
    if (locked) mew_vm_lock(vm);
    uint64_t a = 0;
    bool ok = g_read(vm, ea, &a, sz);
    if (ok) {
        a &= g_mask(sz);
        uint64_t b = read_gpr(c, reg, sz);
        uint64_t r = alu_add(c, a, b, 0, sz);
        write_gpr(c, reg, sz, a);
        ok = g_write(vm, ea, &r, sz);
    }
    if (locked) mew_vm_unlock(vm);
    if (!ok) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return false; }
    return true;
}

bool mew_aot_bt_mem(MewVm *vm, MewCpu *c, uint64_t ea, int64_t bit_idx, uint8_t sz, uint8_t mode, bool is_imm) {
    uint32_t bits = sz * 8u;
    if (!is_imm) {
        int64_t bo = (bit_idx >= 0) ? (bit_idx / (int64_t)bits) * sz : ((bit_idx - (int64_t)bits + 1) / (int64_t)bits) * sz;
        ea += (uint64_t)bo;
    }
    uint64_t a = 0;
    if (!g_read(vm, ea, &a, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return false; }
    uint32_t pos = ((uint32_t)bit_idx) & (bits - 1u);
    bool old_bit = ((a >> pos) & 1u) != 0;
    c->rflags = (c->rflags & ~MEW_FLAG_CF) | (old_bit ? MEW_FLAG_CF : 0);
    if (mode == 1) a |= (1ULL << pos);
    else if (mode == 2) a &= ~(1ULL << pos);
    else if (mode == 3) a ^= (1ULL << pos);
    if (mode != 0 && !g_write(vm, ea, &a, sz)) { c->fault_code = MEW_RUN_MEM_FAULT; c->fault_va = ea; return false; }
    return true;
}

/* Populate host runtime callback table for dynamically loaded MewAotEngine.framework */
void mew_aot_fill_host_api(MewAotHostApi *api) {
    if (!api) return;
    memset(api, 0, sizeof(*api));
    api->abi_version        = MEW_AOT_HOST_API_VERSION;
    api->struct_size        = (uint32_t)sizeof(*api);
    api->vm_size            = (uint32_t)sizeof(MewVm);
    api->cpu_size           = (uint32_t)sizeof(MewCpu);
    api->off_tlb_epoch      = (uint32_t)offsetof(MewVm, tlb_epoch);
    api->off_quit_req       = (uint32_t)offsetof(MewVm, quit_requested);
    api->off_exe_host       = (uint32_t)offsetof(MewVm, exe_host);
    api->off_cpu_stack_host = (uint32_t)offsetof(MewCpu, stack_host);
    api->off_cpu_tlb        = (uint32_t)offsetof(MewCpu, tlb);
    api->register_fn        = mew_aot_register_fn;
    api->vm_lock            = mew_vm_lock;
    api->vm_unlock          = mew_vm_unlock;
    api->dispatch_call      = mew_aot_dispatch_call;
    api->call_hle_at        = mew_aot_call_hle_at;
    api->tlb_miss           = mew_aot_tlb_miss;
    api->tlb_flush          = mew_aot_tlb_flush;
    api->rd_slow            = mew_aot_rd_slow;
    api->wr_slow       = mew_aot_wr_slow;
    api->rdx_slow      = mew_aot_rdx_slow;
    api->wrx_slow      = mew_aot_wrx_slow;
    api->shift         = aot_shift;
    api->shld_shrd     = aot_shld_shrd;
    api->mul           = aot_mul;
    api->imul1         = aot_imul1;
    api->imul2         = aot_imul2;
    api->div_u         = aot_div;
    api->idiv_s        = aot_idiv;
    api->pause_fn      = mew_aot_pause;
    api->cpuid_fn      = mew_aot_cpuid;
    api->movs          = mew_aot_movs;
    api->stos          = mew_aot_stos;
    api->lods          = mew_aot_lods;
    api->cmps          = mew_aot_cmps;
    api->scas          = mew_aot_scas;
    api->pcmpstr       = mew_aot_pcmpstr;
    api->cmpxchg16b    = mew_aot_cmpxchg16b;
    api->xchg_mem      = mew_aot_xchg_mem;
    api->cmpxchg_mem   = mew_aot_cmpxchg_mem;
    api->xadd_mem      = mew_aot_xadd_mem;
    api->bt_mem        = mew_aot_bt_mem;
}

/* Re-entrant helper to call a guest function (e.g. TLS callbacks, SDL_main, ThreadProc) */
int mew_x64_call_guest(MewVm *vm, MewCpu *c, uint64_t fn_va,
                       uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                       uint64_t max_insns) {
    uint64_t saved_rip = c->rip;
    uint64_t saved_rsp = c->gpr[MEW_RSP];
    uint64_t sentinel  = 0x0000DEAD00000000ULL;

    /* Align stack to 16 bytes, allocate 32-byte Win64 shadow space, push sentinel return address */
    uint64_t sp = (c->gpr[MEW_RSP] - 0x40) & ~15ULL;
    sp -= 8; /* Win64 ABI: at function entry RSP % 16 == 8 */
    mew_vm_write(vm, sp, &sentinel, 8);
    c->gpr[MEW_RSP] = sp;
    c->gpr[MEW_RCX] = rcx;
    c->gpr[MEW_RDX] = rdx;
    c->gpr[MEW_R8]  = r8;
    c->gpr[MEW_R9]  = r9;
    c->rip = fn_va;

    int rc = mew_x64_run(vm, c, max_insns);
    c->rip = saved_rip;
    c->gpr[MEW_RSP] = saved_rsp;
    return rc;
}
