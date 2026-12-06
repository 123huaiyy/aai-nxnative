#pragma once
/*
 * Mewgenics AOT Static Recompiler Native Runtime Header (mew_aot_runtime.h)
 *
 * Included by every AOT-generated C11 shard compiled into native ARM64 / x86_64
 * machine code (ZERO JIT, pure C11). Supports BOTH:
 *   - Static linking into the host binary (default)
 *   - Self-contained zero-undef iOS ARM64 Mach-O dylib (-DMEW_AOT_DYLIB)
 */
#include "mew_vm.h"

#ifdef MEW_AOT_DYLIB
/* Freestanding zero-external-header ARM64 hardware FP & memory helpers! */
void *memcpy(void *dst, const void *src, size_t n) __attribute__((visibility("hidden")));
void *memset(void *dst, int c, size_t n) __attribute__((visibility("hidden")));
#define isnan(x) __builtin_isnan(x)
#if defined(__aarch64__)
static inline float   sqrtf(float x)   { float r;   __asm__("fsqrt %s0, %s1"  : "=w"(r) : "w"(x)); return r; }
static inline double  sqrt(double x)   { double r;  __asm__("fsqrt %d0, %d1"  : "=w"(r) : "w"(x)); return r; }
static inline double  floor(double x)  { double r;  __asm__("frintm %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double  ceil(double x)   { double r;  __asm__("frintp %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double  trunc(double x)  { double r;  __asm__("frintz %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline double  rint(double x)   { double r;  __asm__("frintn %d0, %d1" : "=w"(r) : "w"(x)); return r; }
static inline long    lrintf(float x)  { int64_t r; __asm__("fcvtns %0, %s1"  : "=r"(r) : "w"(x)); return (long)r; }
static inline long    lrint(double x)  { int64_t r; __asm__("fcvtns %0, %d1"  : "=r"(r) : "w"(x)); return (long)r; }
static inline long long llrintf(float x)  { int64_t r; __asm__("fcvtns %0, %s1" : "=r"(r) : "w"(x)); return (long long)r; }
static inline long long llrint(double x)  { int64_t r; __asm__("fcvtns %0, %d1" : "=r"(r) : "w"(x)); return (long long)r; }
#else
#include <math.h>
#endif

extern MewAotHostApi g_mew_aot_api __attribute__((visibility("hidden")));

#define mew_vm_lock           (g_mew_aot_api.vm_lock)
#define mew_vm_unlock         (g_mew_aot_api.vm_unlock)
#define mew_aot_dispatch_call (g_mew_aot_api.dispatch_call)
#define mew_aot_call_hle_at   (g_mew_aot_api.call_hle_at)
#define mew_aot_tlb_miss      (g_mew_aot_api.tlb_miss)
#define mew_aot_tlb_flush     (g_mew_aot_api.tlb_flush)
#define mew_aot_rd_slow       (g_mew_aot_api.rd_slow)
#define mew_aot_wr_slow       (g_mew_aot_api.wr_slow)
#define mew_aot_rdx_slow      (g_mew_aot_api.rdx_slow)
#define mew_aot_wrx_slow      (g_mew_aot_api.wrx_slow)
#define aot_shift             (g_mew_aot_api.shift)
#define aot_shld_shrd         (g_mew_aot_api.shld_shrd)
#define aot_mul               (g_mew_aot_api.mul)
#define aot_imul1             (g_mew_aot_api.imul1)
#define aot_imul2             (g_mew_aot_api.imul2)
#define aot_div               (g_mew_aot_api.div_u)
#define aot_idiv              (g_mew_aot_api.idiv_s)
#define mew_aot_pause         (g_mew_aot_api.pause_fn)
#define mew_aot_cpuid         (g_mew_aot_api.cpuid_fn)
#define mew_aot_movs          (g_mew_aot_api.movs)
#define mew_aot_stos          (g_mew_aot_api.stos)
#define mew_aot_lods          (g_mew_aot_api.lods)
#define mew_aot_cmps          (g_mew_aot_api.cmps)
#define mew_aot_scas          (g_mew_aot_api.scas)
#define mew_aot_pcmpstr       (g_mew_aot_api.pcmpstr)
#define mew_aot_cmpxchg16b    (g_mew_aot_api.cmpxchg16b)
#define mew_aot_xchg_mem      (g_mew_aot_api.xchg_mem)
#define mew_aot_cmpxchg_mem   (g_mew_aot_api.cmpxchg_mem)
#define mew_aot_xadd_mem      (g_mew_aot_api.xadd_mem)
#define mew_aot_bt_mem        (g_mew_aot_api.bt_mem)

#else /* Static-linked build */
#include <math.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

uint8_t *mew_aot_tlb_miss(MewVm *vm, MewCpu *c, uint64_t p) __attribute__((cold));
void     mew_aot_tlb_flush(MewVm *vm, MewCpu *c) __attribute__((cold));
bool     mew_aot_rd_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, uint64_t *out) __attribute__((cold));
bool     mew_aot_wr_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, uint64_t v) __attribute__((cold));
bool     mew_aot_rdx_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, MewXmm *out) __attribute__((cold));
bool     mew_aot_wrx_slow(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, const void *src) __attribute__((cold));

uint64_t aot_shift(MewCpu *c, uint8_t kind, uint64_t a, uint32_t raw_cnt, uint8_t sz);
uint64_t aot_shld_shrd(MewCpu *c, bool is_shld, uint64_t a, uint64_t b, uint32_t raw_cnt, uint8_t sz);
void     aot_mul(MewCpu *c, uint64_t b, uint8_t sz);
void     aot_imul1(MewCpu *c, uint64_t b, uint8_t sz);
uint64_t aot_imul2(MewCpu *c, uint64_t a, uint64_t b, uint8_t sz);
bool     aot_div(MewCpu *c, uint64_t b, uint8_t sz, uint64_t rip);
bool     aot_idiv(MewCpu *c, uint64_t b, uint8_t sz, uint64_t rip);

void mew_aot_pause(void);
void mew_aot_cpuid(MewCpu *c);
bool mew_aot_movs(MewVm *vm, MewCpu *c, uint8_t sz, bool rep);
bool mew_aot_stos(MewVm *vm, MewCpu *c, uint8_t sz, bool rep);
bool mew_aot_lods(MewVm *vm, MewCpu *c, uint8_t sz, bool rep);
bool mew_aot_cmps(MewVm *vm, MewCpu *c, uint8_t sz, uint8_t rep_mode);
bool mew_aot_scas(MewVm *vm, MewCpu *c, uint8_t sz, uint8_t rep_mode);
void mew_aot_pcmpstr(MewCpu *c, const MewXmm *a, const MewXmm *b, uint8_t imm8, bool explicit_len, bool mask_out);
bool mew_aot_cmpxchg16b(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t sz, bool locked);
bool mew_aot_xchg_mem(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz);
bool mew_aot_cmpxchg_mem(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz, bool locked);
bool mew_aot_xadd_mem(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz, bool locked);
bool mew_aot_bt_mem(MewVm *vm, MewCpu *c, uint64_t ea, int64_t bit_idx, uint8_t sz, uint8_t mode, bool is_imm);

#ifdef __cplusplus
}
#endif
#endif /* MEW_AOT_DYLIB */

/* ---------- Per-Thread 1024-Entry AoS L1 TLB + Contiguous Stack & EXE Direct Fast Paths ---------- */
static inline void aot_tlb_sync(MewVm *vm, MewCpu *c) {
    if (__builtin_expect(__atomic_load_n(&vm->tlb_epoch, __ATOMIC_RELAXED) != c->tlb_epoch, 0)) {
        mew_aot_tlb_flush(vm, c);
    }
}

static inline bool aot_rd8(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_rd_slow(vm, c, va, rip, 1, out);
    }
    *out = pg[va & MEW_VM_PAGE_MASK];
    return true;
}

static inline bool aot_rd16(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_rd_slow(vm, c, va, rip, 2, out);
    }
    if (__builtin_expect(off <= MEW_VM_PAGE_SIZE - 2u, 1)) {
        uint16_t v; __builtin_memcpy(&v, pg + off, 2); *out = v; return true;
    }
    return mew_aot_rd_slow(vm, c, va, rip, 2, out);
}

static inline bool aot_rd32(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_rd_slow(vm, c, va, rip, 4, out);
    }
    if (__builtin_expect(off <= MEW_VM_PAGE_SIZE - 4u, 1)) {
        uint32_t v; __builtin_memcpy(&v, pg + off, 4); *out = v; return true;
    }
    return mew_aot_rd_slow(vm, c, va, rip, 4, out);
}

static inline bool aot_rd64(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_rd_slow(vm, c, va, rip, 8, out);
    }
    if (__builtin_expect(off <= MEW_VM_PAGE_SIZE - 8u, 1)) {
        uint64_t v; __builtin_memcpy(&v, pg + off, 8); *out = v; return true;
    }
    return mew_aot_rd_slow(vm, c, va, rip, 8, out);
}

static inline bool aot_rdx(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, MewXmm *out) {
    out->u64[0] = 0; out->u64[1] = 0;
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_rdx_slow(vm, c, va, rip, sz, out);
    }
    if (__builtin_expect(off + sz <= MEW_VM_PAGE_SIZE, 1)) {
        __builtin_memcpy(out->u8, pg + off, sz); return true;
    }
    return mew_aot_rdx_slow(vm, c, va, rip, sz, out);
}

static inline bool aot_wr8(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_wr_slow(vm, c, va, rip, 1, v);
    }
    pg[va & MEW_VM_PAGE_MASK] = (uint8_t)v;
    return true;
}

static inline bool aot_wr16(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint16_t t = (uint16_t)v;
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_wr_slow(vm, c, va, rip, 2, v);
    }
    if (__builtin_expect(off <= MEW_VM_PAGE_SIZE - 2u, 1)) { __builtin_memcpy(pg + off, &t, 2); return true; }
    return mew_aot_wr_slow(vm, c, va, rip, 2, v);
}

static inline bool aot_wr32(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint32_t t = (uint32_t)v;
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_wr_slow(vm, c, va, rip, 4, v);
    }
    if (__builtin_expect(off <= MEW_VM_PAGE_SIZE - 4u, 1)) { __builtin_memcpy(pg + off, &t, 4); return true; }
    return mew_aot_wr_slow(vm, c, va, rip, 4, v);
}

static inline bool aot_wr64(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_wr_slow(vm, c, va, rip, 8, v);
    }
    if (__builtin_expect(off <= MEW_VM_PAGE_SIZE - 8u, 1)) { __builtin_memcpy(pg + off, &v, 8); return true; }
    return mew_aot_wr_slow(vm, c, va, rip, 8, v);
}

static inline bool aot_wrx(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, const void *src) {
    uint64_t p = va >> MEW_VM_PAGE_SHIFT;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    const MewTlbEntry *e = &c->tlb[(uint32_t)p & MEW_CPU_TLB_MASK];
    uint8_t *pg;
    if (__builtin_expect(e->tag == p, 1)) {
        pg = e->ptr;
    } else {
        pg = mew_aot_tlb_miss(vm, c, p);
        if (__builtin_expect(!pg, 0)) return mew_aot_wrx_slow(vm, c, va, rip, sz, src);
    }
    if (__builtin_expect(off + sz <= MEW_VM_PAGE_SIZE, 1)) { __builtin_memcpy(pg + off, src, sz); return true; }
    return mew_aot_wrx_slow(vm, c, va, rip, sz, src);
}

/* Direct Contiguous Stack Fast Path (4 ARM64 insns, zero TLB lookup, zero cross-page slow path!) */
static inline bool aot_stk_rd8(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off < c->stack_size, 1)) { *out = c->stack_host[off]; return true; }
    return aot_rd8(vm, c, va, rip, out);
}
static inline bool aot_stk_rd16(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - 2u, 1)) { uint16_t v; __builtin_memcpy(&v, c->stack_host + off, 2); *out = v; return true; }
    return aot_rd16(vm, c, va, rip, out);
}
static inline bool aot_stk_rd32(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - 4u, 1)) { uint32_t v; __builtin_memcpy(&v, c->stack_host + off, 4); *out = v; return true; }
    return aot_rd32(vm, c, va, rip, out);
}
static inline bool aot_stk_rd64(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t *out) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - 8u, 1)) { uint64_t v; __builtin_memcpy(&v, c->stack_host + off, 8); *out = v; return true; }
    return aot_rd64(vm, c, va, rip, out);
}
static inline bool aot_stk_rdx(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, MewXmm *out) {
    out->u64[0] = 0; out->u64[1] = 0;
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - (uint64_t)sz, 1)) { __builtin_memcpy(out->u8, c->stack_host + off, sz); return true; }
    return aot_rdx(vm, c, va, rip, sz, out);
}
static inline bool aot_stk_wr8(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off < c->stack_size, 1)) { c->stack_host[off] = (uint8_t)v; return true; }
    return aot_wr8(vm, c, va, rip, v);
}
static inline bool aot_stk_wr16(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - 2u, 1)) { uint16_t t = (uint16_t)v; __builtin_memcpy(c->stack_host + off, &t, 2); return true; }
    return aot_wr16(vm, c, va, rip, v);
}
static inline bool aot_stk_wr32(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - 4u, 1)) { uint32_t t = (uint32_t)v; __builtin_memcpy(c->stack_host + off, &t, 4); return true; }
    return aot_wr32(vm, c, va, rip, v);
}
static inline bool aot_stk_wr64(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint64_t v) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - 8u, 1)) { __builtin_memcpy(c->stack_host + off, &v, 8); return true; }
    return aot_wr64(vm, c, va, rip, v);
}
static inline bool aot_stk_wrx(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, const void *src) {
    uint64_t off = va - c->stack_low;
    if (__builtin_expect(off <= c->stack_size - (uint64_t)sz, 1)) { __builtin_memcpy(c->stack_host + off, src, sz); return true; }
    return aot_wrx(vm, c, va, rip, sz, src);
}

/* Direct Contiguous PE Image (.rdata/.data) Fast Path (2 ARM64 insns, zero TLB lookup, never faults!) */
static inline uint64_t aot_exe_rd8(const MewVm *vm, uint64_t off)  { return vm->exe_host[off]; }
static inline uint64_t aot_exe_rd16(const MewVm *vm, uint64_t off) { uint16_t v; __builtin_memcpy(&v, vm->exe_host + off, 2); return v; }
static inline uint64_t aot_exe_rd32(const MewVm *vm, uint64_t off) { uint32_t v; __builtin_memcpy(&v, vm->exe_host + off, 4); return v; }
static inline uint64_t aot_exe_rd64(const MewVm *vm, uint64_t off) { uint64_t v; __builtin_memcpy(&v, vm->exe_host + off, 8); return v; }
static inline void aot_exe_rdx(const MewVm *vm, uint64_t off, uint8_t sz, MewXmm *out) {
    out->u64[0] = 0; out->u64[1] = 0; __builtin_memcpy(out->u8, vm->exe_host + off, sz);
}
static inline void aot_exe_wr8(MewVm *vm, uint64_t off, uint64_t v)  { vm->exe_host[off] = (uint8_t)v; }
static inline void aot_exe_wr16(MewVm *vm, uint64_t off, uint64_t v) { uint16_t t = (uint16_t)v; __builtin_memcpy(vm->exe_host + off, &t, 2); }
static inline void aot_exe_wr32(MewVm *vm, uint64_t off, uint64_t v) { uint32_t t = (uint32_t)v; __builtin_memcpy(vm->exe_host + off, &t, 4); }
static inline void aot_exe_wr64(MewVm *vm, uint64_t off, uint64_t v) { __builtin_memcpy(vm->exe_host + off, &v, 8); }
static inline void aot_exe_wrx(MewVm *vm, uint64_t off, uint8_t sz, const void *src) { __builtin_memcpy(vm->exe_host + off, src, sz); }

/* ---------- Exact x86_64 Register & Flag Helpers ---------- */
static inline uint64_t aot_mask(uint8_t sz) {
    if (sz == 8) return 0xFFFFFFFFFFFFFFFFULL;
    if (sz == 4) return 0xFFFFFFFFULL;
    if (sz == 2) return 0xFFFFULL;
    return 0xFFULL;
}
static inline uint64_t aot_signbit(uint8_t sz) {
    if (sz == 8) return 1ULL << 63;
    if (sz == 4) return 1ULL << 31;
    if (sz == 2) return 1ULL << 15;
    return 1ULL << 7;
}
static inline int64_t aot_sext(uint64_t v, uint8_t sz) {
    if (sz == 1) return (int64_t)(int8_t)v;
    if (sz == 2) return (int64_t)(int16_t)v;
    if (sz == 4) return (int64_t)(int32_t)v;
    return (int64_t)v;
}

static inline uint32_t aot_parity(uint8_t v) {
    v ^= v >> 4; v ^= v >> 2; v ^= v >> 1;
    return ((~v) & 1u) ? MEW_FLAG_PF : 0u;
}

static inline uint32_t aot_zsp(uint64_t r, uint8_t sz) {
    uint64_t m = aot_mask(sz), sb = aot_signbit(sz);
    r &= m;
    uint32_t f = aot_parity((uint8_t)r);
    if (r == 0) f |= MEW_FLAG_ZF;
    if (r & sb) f |= MEW_FLAG_SF;
    return f;
}

static inline uint64_t aot_add(MewCpu *c, uint64_t a, uint64_t b, uint64_t cin, uint8_t sz) {
    uint64_t m = aot_mask(sz), sb = aot_signbit(sz);
    a &= m; b &= m;
    uint64_t r = (a + b + cin) & m;
    uint32_t f = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_PF|MEW_FLAG_AF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_OF)) | aot_zsp(r, sz);
    if ((a ^ b ^ r) & 0x10u) f |= MEW_FLAG_AF;
    bool cf = (sz == 8) ? (cin ? (r <= a) : (r < a)) : (((a + b + cin) >> (sz * 8u)) != 0);
    if (cf) f |= MEW_FLAG_CF;
    if ((~(a ^ b) & (a ^ r)) & sb) f |= MEW_FLAG_OF;
    c->rflags = f;
    return r;
}

static inline uint64_t aot_sub(MewCpu *c, uint64_t a, uint64_t b, uint64_t cin, uint8_t sz) {
    uint64_t m = aot_mask(sz), sb = aot_signbit(sz);
    a &= m; b &= m;
    uint64_t r = (a - b - cin) & m;
    uint32_t f = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_PF|MEW_FLAG_AF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_OF)) | aot_zsp(r, sz);
    if ((a ^ b ^ r) & 0x10u) f |= MEW_FLAG_AF;
    bool cf = cin ? (a <= b) : (a < b);
    if (cf) f |= MEW_FLAG_CF;
    if (((a ^ b) & (a ^ r)) & sb) f |= MEW_FLAG_OF;
    c->rflags = f;
    return r;
}

static inline uint64_t aot_logic(MewCpu *c, uint64_t r, uint8_t sz) {
    c->rflags = (c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_PF|MEW_FLAG_AF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_OF)) | aot_zsp(r, sz);
    return r & aot_mask(sz);
}

static inline uint64_t aot_inc(MewCpu *c, uint64_t a, uint8_t sz) {
    uint32_t cf = c->rflags & MEW_FLAG_CF;
    uint64_t r = aot_add(c, a, 1, 0, sz);
    c->rflags = (c->rflags & ~MEW_FLAG_CF) | cf;
    return r;
}

static inline uint64_t aot_dec(MewCpu *c, uint64_t a, uint8_t sz) {
    uint32_t cf = c->rflags & MEW_FLAG_CF;
    uint64_t r = aot_sub(c, a, 1, 0, sz);
    c->rflags = (c->rflags & ~MEW_FLAG_CF) | cf;
    return r;
}

static inline bool aot_cc(uint32_t f, uint8_t cc) {
    bool cf = (f & MEW_FLAG_CF) != 0, zf = (f & MEW_FLAG_ZF) != 0;
    bool sf = (f & MEW_FLAG_SF) != 0, of = (f & MEW_FLAG_OF) != 0, pf = (f & MEW_FLAG_PF) != 0;
    switch (cc & 0xFu) {
        case 0x0: return of;          case 0x1: return !of;
        case 0x2: return cf;          case 0x3: return !cf;
        case 0x4: return zf;          case 0x5: return !zf;
        case 0x6: return cf || zf;    case 0x7: return !cf && !zf;
        case 0x8: return sf;          case 0x9: return !sf;
        case 0xA: return pf;          case 0xB: return !pf;
        case 0xC: return sf != of;    case 0xD: return sf == of;
        case 0xE: return zf || (sf != of);
        case 0xF: return !zf && (sf == of);
    }
    return false;
}

static inline void aot_comiss(MewCpu *c, float x, float y) {
    uint32_t f = c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_PF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_OF|MEW_FLAG_AF);
    if (isnan(x) || isnan(y)) f |= MEW_FLAG_ZF | MEW_FLAG_PF | MEW_FLAG_CF;
    else if (x < y) f |= MEW_FLAG_CF;
    else if (x == y) f |= MEW_FLAG_ZF;
    c->rflags = f;
}
static inline void aot_comisd(MewCpu *c, double x, double y) {
    uint32_t f = c->rflags & ~(MEW_FLAG_CF|MEW_FLAG_PF|MEW_FLAG_ZF|MEW_FLAG_SF|MEW_FLAG_OF|MEW_FLAG_AF);
    if (isnan(x) || isnan(y)) f |= MEW_FLAG_ZF | MEW_FLAG_PF | MEW_FLAG_CF;
    else if (x < y) f |= MEW_FLAG_CF;
    else if (x == y) f |= MEW_FLAG_ZF;
    c->rflags = f;
}
static inline bool aot_sse_cmp_f32(float a, float b, uint8_t pred) {
    bool u = isnan(a) || isnan(b);
    switch (pred & 7u) {
        case 0: return !u && a == b; case 1: return !u && a < b; case 2: return !u && a <= b; case 3: return u;
        case 4: return u || a != b;  case 5: return u || !(a < b); case 6: return u || !(a <= b); case 7: return !u;
    }
    return false;
}
static inline bool aot_sse_cmp_f64(double a, double b, uint8_t pred) {
    bool u = isnan(a) || isnan(b);
    switch (pred & 7u) {
        case 0: return !u && a == b; case 1: return !u && a < b; case 2: return !u && a <= b; case 3: return u;
        case 4: return u || a != b;  case 5: return u || !(a < b); case 6: return u || !(a <= b); case 7: return !u;
    }
    return false;
}
static inline double aot_sse_round_d(double v, uint8_t imm) {
    switch (imm & 3u) { case 0: return rint(v); case 1: return floor(v); case 2: return ceil(v); case 3: return trunc(v); }
    return v;
}
static inline int8_t   aot_sat_i8(int32_t v)  { return (v > 127) ? 127 : (v < -128 ? -128 : (int8_t)v); }
static inline int16_t  aot_sat_i16(int32_t v) { return (v > 32767) ? 32767 : (v < -32768 ? -32768 : (int16_t)v); }
static inline uint8_t  aot_sat_u8(int32_t v)  { return (v > 255) ? 255 : (v < 0 ? 0 : (uint8_t)v); }
static inline uint16_t aot_sat_u16(int32_t v) { return (v > 65535) ? 65535 : (v < 0 ? 0 : (uint16_t)v); }
