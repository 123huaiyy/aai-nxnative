/*
 * mew_x64_interp.c — Pure C11 No-JIT x86_64 Machine-Code Interpreter for PC DLL Mods on iOS
 *
 * Allows closed-source Windows x86_64 DLL mods (Mewjector / MinHook detours) to execute
 * natively on iOS ARM64 with ZERO JIT entitlement, sharing the exact same `MewX64Ctx`
 * register state and `MewGuestMem` struct layout as statically recompiled game code.
 *
 * Every memory access is bounds-checked and instruction-budgeted so a buggy mod
 * cleanly triggers Crash Sentinel fault trapping instead of crashing the iOS app.
 */
#include "mew_recomp_runtime.h"
#include <string.h>
#include <stdio.h>

static inline void set_fault(MewX64Ctx *ctx, int code, const char *msg) {
    ctx->fault_code = code;
    snprintf(ctx->fault_msg, sizeof(ctx->fault_msg), "%s (RIP=0x%llx)", msg, (unsigned long long)ctx->rip);
}

static inline uint64_t read_gpr(const MewX64Ctx *ctx, int reg, int size) {
    uint64_t v = ctx->gpr[reg & 15];
    if (size == 1) return v & 0xFFULL;
    if (size == 2) return v & 0xFFFFULL;
    if (size == 4) return v & 0xFFFFFFFFULL;
    return v;
}

static inline void write_gpr(MewX64Ctx *ctx, int reg, int size, uint64_t val) {
    reg &= 15;
    if (size == 1) ctx->gpr[reg] = (ctx->gpr[reg] & ~0xFFULL) | (val & 0xFFULL);
    else if (size == 2) ctx->gpr[reg] = (ctx->gpr[reg] & ~0xFFFFULL) | (val & 0xFFFFULL);
    else if (size == 4) ctx->gpr[reg] = (uint32_t)val; /* x86_64 zero-extends 32-bit writes! */
    else ctx->gpr[reg] = val;
}

static inline bool read_u(MewX64Ctx *ctx, uint64_t addr, int size, uint64_t *out) {
    uint64_t tmp = 0;
    if (!mew_mem_read(ctx->mem, addr, &tmp, (size_t)size)) {
        set_fault(ctx, 1, "Guest memory read fault");
        return false;
    }
    *out = tmp;
    return true;
}

static inline bool write_u(MewX64Ctx *ctx, uint64_t addr, int size, uint64_t val) {
    if (!mew_mem_write(ctx->mem, addr, &val, (size_t)size)) {
        set_fault(ctx, 2, "Guest memory write fault");
        return false;
    }
    return true;
}

static inline bool fetch_u8(MewX64Ctx *ctx, uint8_t *out) {
    if (!mew_mem_read(ctx->mem, ctx->rip, out, 1)) { set_fault(ctx, 3, "Instruction fetch fault"); return false; }
    ctx->rip += 1;
    return true;
}
static inline bool fetch_i32(MewX64Ctx *ctx, int32_t *out) {
    if (!mew_mem_read(ctx->mem, ctx->rip, out, 4)) { set_fault(ctx, 3, "Imm32 fetch fault"); return false; }
    ctx->rip += 4;
    return true;
}
static inline bool fetch_u64(MewX64Ctx *ctx, uint64_t *out) {
    if (!mew_mem_read(ctx->mem, ctx->rip, out, 8)) { set_fault(ctx, 3, "Imm64 fetch fault"); return false; }
    ctx->rip += 8;
    return true;
}

static void update_flags_sub(MewX64Ctx *ctx, uint64_t a, uint64_t b, uint64_t res, int size) {
    uint64_t mask = (size == 1) ? 0xFFULL : (size == 2) ? 0xFFFFULL : (size == 4) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (size == 1) ? 0x80ULL : (size == 2) ? 0x8000ULL : (size == 4) ? 0x80000000ULL : (1ULL << 63);
    a &= mask; b &= mask; res &= mask;
    uint64_t fl = 0;
    if (res == 0) fl |= MEW_FLAG_ZF;
    if (res & sign) fl |= MEW_FLAG_SF;
    if (a < b) fl |= MEW_FLAG_CF;
    if (((a ^ b) & (a ^ res) & sign) != 0) fl |= MEW_FLAG_OF;
    ctx->rflags = fl;
}

static void update_flags_add(MewX64Ctx *ctx, uint64_t a, uint64_t b, uint64_t res, int size) {
    uint64_t mask = (size == 1) ? 0xFFULL : (size == 2) ? 0xFFFFULL : (size == 4) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (size == 1) ? 0x80ULL : (size == 2) ? 0x8000ULL : (size == 4) ? 0x80000000ULL : (1ULL << 63);
    a &= mask; b &= mask; res &= mask;
    uint64_t fl = 0;
    if (res == 0) fl |= MEW_FLAG_ZF;
    if (res & sign) fl |= MEW_FLAG_SF;
    if (res < a) fl |= MEW_FLAG_CF;
    if ((~(a ^ b) & (a ^ res) & sign) != 0) fl |= MEW_FLAG_OF;
    ctx->rflags = fl;
}

static void update_flags_logic(MewX64Ctx *ctx, uint64_t res, int size) {
    uint64_t mask = (size == 1) ? 0xFFULL : (size == 2) ? 0xFFFFULL : (size == 4) ? 0xFFFFFFFFULL : ~0ULL;
    uint64_t sign = (size == 1) ? 0x80ULL : (size == 2) ? 0x8000ULL : (size == 4) ? 0x80000000ULL : (1ULL << 63);
    res &= mask;
    uint64_t fl = 0;
    if (res == 0) fl |= MEW_FLAG_ZF;
    if (res & sign) fl |= MEW_FLAG_SF;
    ctx->rflags = fl;
}

static bool eval_cc(const MewX64Ctx *ctx, uint8_t cc) {
    bool cf = (ctx->rflags & MEW_FLAG_CF) != 0;
    bool zf = (ctx->rflags & MEW_FLAG_ZF) != 0;
    bool sf = (ctx->rflags & MEW_FLAG_SF) != 0;
    bool of = (ctx->rflags & MEW_FLAG_OF) != 0;
    switch (cc & 0x0F) {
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
        case 0xC: return sf != of;
        case 0xD: return sf == of;
        case 0xE: return zf || (sf != of);
        case 0xF: return !zf && (sf == of);
        default: return false;
    }
}

typedef struct {
    bool     is_mem;
    int      reg;       /* reg index if !is_mem */
    uint64_t ea;        /* effective address if is_mem */
    int      reg_field; /* ModRM.reg (+ REX.R) */
} DecodedRM;

static bool decode_modrm(MewX64Ctx *ctx, uint8_t rex, DecodedRM *out, int imm_follow_bytes) {
    uint8_t modrm = 0;
    if (!fetch_u8(ctx, &modrm)) return false;
    int mod = (modrm >> 6) & 3;
    int reg = ((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0);
    int rm  = (modrm & 7) | ((rex & 1) ? 8 : 0);
    out->reg_field = reg;
    if (mod == 3) {
        out->is_mem = false;
        out->reg = rm;
        out->ea = 0;
        return true;
    }
    out->is_mem = true;
    uint64_t ea = 0;
    if ((rm & 7) == 4) {
        /* SIB byte */
        uint8_t sib = 0;
        if (!fetch_u8(ctx, &sib)) return false;
        int scale = 1 << ((sib >> 6) & 3);
        int index = ((sib >> 3) & 7) | ((rex & 2) ? 8 : 0);
        int base  = (sib & 7) | ((rex & 1) ? 8 : 0);
        if (mod == 0 && (base & 7) == 5) {
            int32_t disp32 = 0;
            if (!fetch_i32(ctx, &disp32)) return false;
            ea = (uint64_t)(int64_t)disp32;
        } else {
            ea = ctx->gpr[base];
        }
        if (index != 4) ea += ctx->gpr[index] * (uint64_t)scale;
    } else if (mod == 0 && (rm & 7) == 5) {
        /* RIP-relative addressing */
        int32_t disp32 = 0;
        if (!fetch_i32(ctx, &disp32)) return false;
        out->ea = (uint64_t)((int64_t)(ctx->rip + (uint64_t)imm_follow_bytes) + (int64_t)disp32);
        return true;
    } else {
        ea = ctx->gpr[rm];
    }
    if (mod == 1) {
        uint8_t d8 = 0;
        if (!fetch_u8(ctx, &d8)) return false;
        ea += (uint64_t)(int64_t)(int8_t)d8;
    } else if (mod == 2) {
        int32_t d32 = 0;
        if (!fetch_i32(ctx, &d32)) return false;
        ea += (uint64_t)(int64_t)d32;
    }
    out->ea = ea;
    return true;
}

static bool rm_read(MewX64Ctx *ctx, const DecodedRM *d, int size, uint64_t *val) {
    if (!d->is_mem) { *val = read_gpr(ctx, d->reg, size); return true; }
    return read_u(ctx, d->ea, size, val);
}

static bool rm_write(MewX64Ctx *ctx, const DecodedRM *d, int size, uint64_t val) {
    if (!d->is_mem) { write_gpr(ctx, d->reg, size, val); return true; }
    return write_u(ctx, d->ea, size, val);
}

static bool push64(MewX64Ctx *ctx, uint64_t val) {
    ctx->gpr[MEW_REG_RSP] -= 8;
    return write_u(ctx, ctx->gpr[MEW_REG_RSP], 8, val);
}

static bool pop64(MewX64Ctx *ctx, uint64_t *out) {
    if (!read_u(ctx, ctx->gpr[MEW_REG_RSP], 8, out)) return false;
    ctx->gpr[MEW_REG_RSP] += 8;
    return true;
}

/* Dispatch a CALL target: HLE thunk, Original Trampoline, Statically Recompiled fn, or Guest x64 code */
static bool dispatch_call(MewX64Ctx *ctx, uint64_t target_va, uint64_t return_va) {
    if (ctx->hooks) {
        MewHleSlot *hle = mew_hooks_find_hle_thunk(ctx->hooks, target_va);
        if (hle) {
            hle->fn(ctx, hle->user_data);
            ctx->rip = return_va;
            return ctx->fault_code == 0;
        }
        if (target_va >= MEW_TRAMPOLINE_BASE && target_va < MEW_HLE_THUNK_BASE) {
            if (!mew_hooks_call_trampoline(ctx, target_va)) {
                set_fault(ctx, 10, "Invalid hook trampoline target");
                return false;
            }
            ctx->rip = return_va;
            return ctx->fault_code == 0;
        }
        MewLiftedFn lifted = mew_hooks_find_lifted(ctx->hooks, target_va);
        if (lifted) {
            lifted(ctx);
            ctx->rip = return_va;
            return ctx->fault_code == 0;
        }
    }
    /* Regular guest x64 call */
    if (!push64(ctx, return_va)) return false;
    ctx->rip = target_va;
    return true;
}

int mew_x64_exec(MewX64Ctx *ctx, uint64_t entry_va, uint64_t max_insns) {
    const uint64_t SENTINEL_RET = 0x7FFFDEAD00000001ULL;
    if (!push64(ctx, SENTINEL_RET)) return -1;
    ctx->rip = entry_va;
    ctx->fault_code = 0;
    ctx->fault_msg[0] = '\0';
    ctx->insn_budget = max_insns > 0 ? max_insns : 500000;
    ctx->insn_executed = 0;

    while (ctx->rip != SENTINEL_RET) {
        if (++ctx->insn_executed > ctx->insn_budget) {
            set_fault(ctx, 99, "Mod instruction budget exceeded (infinite loop guard)");
            return ctx->fault_code;
        }

        uint8_t op = 0;
        uint8_t rex = 0;
        bool pfx_66 = false, pfx_f2 = false, pfx_f3 = false;

        for (;;) {
            if (!fetch_u8(ctx, &op)) return ctx->fault_code;
            if (op == 0x66) { pfx_66 = true; continue; }
            if (op == 0xF2) { pfx_f2 = true; continue; }
            if (op == 0xF3) { pfx_f3 = true; continue; }
            if (op >= 0x40 && op <= 0x4F) { rex = op; continue; }
            break;
        }

        int osz = (rex & 8) ? 8 : (pfx_66 ? 2 : 4);

        /* Two-byte opcodes (0x0F ...) */
        if (op == 0x0F) {
            uint8_t op2 = 0;
            if (!fetch_u8(ctx, &op2)) return ctx->fault_code;
            if (op2 >= 0x80 && op2 <= 0x8F) {
                int32_t rel = 0;
                if (!fetch_i32(ctx, &rel)) return ctx->fault_code;
                if (eval_cc(ctx, op2)) ctx->rip = (uint64_t)((int64_t)ctx->rip + rel);
                continue;
            }
            if (op2 >= 0x90 && op2 <= 0x9F) {
                DecodedRM d;
                if (!decode_modrm(ctx, rex, &d, 0)) return ctx->fault_code;
                if (!rm_write(ctx, &d, 1, eval_cc(ctx, op2) ? 1 : 0)) return ctx->fault_code;
                continue;
            }
            if (op2 >= 0x40 && op2 <= 0x4F) {
                DecodedRM d;
                uint64_t v = 0;
                if (!decode_modrm(ctx, rex, &d, 0) || !rm_read(ctx, &d, osz, &v)) return ctx->fault_code;
                if (eval_cc(ctx, op2)) write_gpr(ctx, d.reg_field, osz, v);
                continue;
            }
            if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) {
                DecodedRM d;
                uint64_t v = 0;
                int ssz = (op2 == 0xB6 || op2 == 0xBE) ? 1 : 2;
                if (!decode_modrm(ctx, rex, &d, 0) || !rm_read(ctx, &d, ssz, &v)) return ctx->fault_code;
                if (op2 == 0xBE) v = (uint64_t)(int64_t)(int8_t)v;
                else if (op2 == 0xBF) v = (uint64_t)(int64_t)(int16_t)v;
                write_gpr(ctx, d.reg_field, osz, v);
                continue;
            }
            if (op2 == 0xAF) { /* IMUL r, r/m */
                DecodedRM d;
                uint64_t rhs = 0;
                if (!decode_modrm(ctx, rex, &d, 0) || !rm_read(ctx, &d, osz, &rhs)) return ctx->fault_code;
                int64_t lhs = (osz == 4) ? (int64_t)(int32_t)read_gpr(ctx, d.reg_field, 4) : (int64_t)read_gpr(ctx, d.reg_field, 8);
                int64_t rv  = (osz == 4) ? (int64_t)(int32_t)rhs : (int64_t)rhs;
                write_gpr(ctx, d.reg_field, osz, (uint64_t)(lhs * rv));
                continue;
            }
            if (op2 == 0x1F) { /* multi-byte NOP */
                DecodedRM d;
                if (!decode_modrm(ctx, rex, &d, 0)) return ctx->fault_code;
                continue;
            }
            /* Scalar SSE2 float/double ops (F3 0F 10/11/58/59/5C/5E, F2 0F 10/11/58/59/5C/5E) */
            if ((pfx_f3 || pfx_f2) && (op2 == 0x10 || op2 == 0x11 || op2 == 0x58 || op2 == 0x59 || op2 == 0x5C || op2 == 0x5E)) {
                DecodedRM d;
                if (!decode_modrm(ctx, rex, &d, 0)) return ctx->fault_code;
                int xr = d.reg_field & 15;
                if (pfx_f3) {
                    if (op2 == 0x11) {
                        uint32_t bits = ctx->xmm[xr].u32[0];
                        if (d.is_mem) { if (!write_u(ctx, d.ea, 4, bits)) return ctx->fault_code; }
                        else ctx->xmm[d.reg & 15].u32[0] = bits;
                    } else {
                        float rhs = 0.0f;
                        if (d.is_mem) {
                            uint64_t raw = 0;
                            if (!read_u(ctx, d.ea, 4, &raw)) return ctx->fault_code;
                            uint32_t b32 = (uint32_t)raw;
                            memcpy(&rhs, &b32, 4);
                        } else rhs = ctx->xmm[d.reg & 15].f32[0];
                        if (op2 == 0x10) ctx->xmm[xr].f32[0] = rhs;
                        else if (op2 == 0x58) ctx->xmm[xr].f32[0] += rhs;
                        else if (op2 == 0x59) ctx->xmm[xr].f32[0] *= rhs;
                        else if (op2 == 0x5C) ctx->xmm[xr].f32[0] -= rhs;
                        else if (op2 == 0x5E) ctx->xmm[xr].f32[0] /= rhs;
                    }
                } else {
                    if (op2 == 0x11) {
                        uint64_t bits = ctx->xmm[xr].u64[0];
                        if (d.is_mem) { if (!write_u(ctx, d.ea, 8, bits)) return ctx->fault_code; }
                        else ctx->xmm[d.reg & 15].u64[0] = bits;
                    } else {
                        double rhs = 0.0;
                        if (d.is_mem) {
                            uint64_t raw = 0;
                            if (!read_u(ctx, d.ea, 8, &raw)) return ctx->fault_code;
                            memcpy(&rhs, &raw, 8);
                        } else rhs = ctx->xmm[d.reg & 15].f64[0];
                        if (op2 == 0x10) ctx->xmm[xr].f64[0] = rhs;
                        else if (op2 == 0x58) ctx->xmm[xr].f64[0] += rhs;
                        else if (op2 == 0x59) ctx->xmm[xr].f64[0] *= rhs;
                        else if (op2 == 0x5C) ctx->xmm[xr].f64[0] -= rhs;
                        else if (op2 == 0x5E) ctx->xmm[xr].f64[0] /= rhs;
                    }
                }
                continue;
            }
            char m[64];
            snprintf(m, sizeof(m), "Unsupported 0F %02X opcode in mod", op2);
            set_fault(ctx, 4, m);
            return ctx->fault_code;
        }

        /* Single-byte opcodes */
        if (op == 0x90) continue; /* NOP */
        if (op == 0xC3) { /* RET */
            uint64_t ret_va = 0;
            if (!pop64(ctx, &ret_va)) return ctx->fault_code;
            ctx->rip = ret_va;
            continue;
        }
        if (op == 0xCC) { /* INT3 */
            set_fault(ctx, 5, "Hit INT3 breakpoint in mod");
            return ctx->fault_code;
        }
        if (op >= 0x50 && op <= 0x57) { /* PUSH r64 */
            int r = (op - 0x50) | ((rex & 1) ? 8 : 0);
            if (!push64(ctx, ctx->gpr[r])) return ctx->fault_code;
            continue;
        }
        if (op >= 0x58 && op <= 0x5F) { /* POP r64 */
            int r = (op - 0x58) | ((rex & 1) ? 8 : 0);
            uint64_t v = 0;
            if (!pop64(ctx, &v)) return ctx->fault_code;
            ctx->gpr[r] = v;
            continue;
        }
        if (op >= 0xB8 && op <= 0xBF) { /* MOV r, imm32/imm64 */
            int r = (op - 0xB8) | ((rex & 1) ? 8 : 0);
            if (rex & 8) {
                uint64_t imm64 = 0;
                if (!fetch_u64(ctx, &imm64)) return ctx->fault_code;
                ctx->gpr[r] = imm64;
            } else {
                int32_t imm32 = 0;
                if (!fetch_i32(ctx, &imm32)) return ctx->fault_code;
                write_gpr(ctx, r, 4, (uint32_t)imm32);
            }
            continue;
        }
        if (op == 0x89 || op == 0x88) { /* MOV r/m, r */
            int sz = (op == 0x88) ? 1 : osz;
            DecodedRM d;
            if (!decode_modrm(ctx, rex, &d, 0)) return ctx->fault_code;
            if (!rm_write(ctx, &d, sz, read_gpr(ctx, d.reg_field, sz))) return ctx->fault_code;
            continue;
        }
        if (op == 0x8B || op == 0x8A) { /* MOV r, r/m */
            int sz = (op == 0x8A) ? 1 : osz;
            DecodedRM d;
            uint64_t v = 0;
            if (!decode_modrm(ctx, rex, &d, 0) || !rm_read(ctx, &d, sz, &v)) return ctx->fault_code;
            write_gpr(ctx, d.reg_field, sz, v);
            continue;
        }
        if (op == 0x63) { /* MOVSXD r64, r/m32 */
            DecodedRM d;
            uint64_t v = 0;
            if (!decode_modrm(ctx, rex, &d, 0) || !rm_read(ctx, &d, 4, &v)) return ctx->fault_code;
            write_gpr(ctx, d.reg_field, osz, (uint64_t)(int64_t)(int32_t)v);
            continue;
        }
        if (op == 0x8D) { /* LEA r, m */
            DecodedRM d;
            if (!decode_modrm(ctx, rex, &d, 0)) return ctx->fault_code;
            write_gpr(ctx, d.reg_field, osz, d.ea);
            continue;
        }
        if (op == 0xC7 || op == 0xC6) { /* MOV r/m, imm */
            int sz = (op == 0xC6) ? 1 : osz;
            int imm_bytes = (op == 0xC6) ? 1 : 4;
            DecodedRM d;
            if (!decode_modrm(ctx, rex, &d, imm_bytes)) return ctx->fault_code;
            uint64_t imm = 0;
            if (op == 0xC6) { uint8_t b = 0; if (!fetch_u8(ctx, &b)) return ctx->fault_code; imm = b; }
            else { int32_t i32 = 0; if (!fetch_i32(ctx, &i32)) return ctx->fault_code; imm = (uint64_t)(int64_t)i32; }
            if (!rm_write(ctx, &d, sz, imm)) return ctx->fault_code;
            continue;
        }
        /* ALU r/m, r and r, r/m: ADD(01/03), OR(09/0B), AND(21/23), SUB(29/2B), XOR(31/33), CMP(39/3B) */
        if (op == 0x01 || op == 0x03 || op == 0x09 || op == 0x0B ||
            op == 0x21 || op == 0x23 || op == 0x29 || op == 0x2B ||
            op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3B) {
            DecodedRM d;
            uint64_t rmv = 0;
            if (!decode_modrm(ctx, rex, &d, 0) || !rm_read(ctx, &d, osz, &rmv)) return ctx->fault_code;
            uint64_t regv = read_gpr(ctx, d.reg_field, osz);
            bool dir_reg = (op & 2) != 0;
            uint64_t a = dir_reg ? regv : rmv;
            uint64_t b = dir_reg ? rmv : regv;
            uint64_t res = 0;
            int alu = (op >> 3) & 7;
            if (alu == 0) { res = a + b; update_flags_add(ctx, a, b, res, osz); }
            else if (alu == 1) { res = a | b; update_flags_logic(ctx, res, osz); }
            else if (alu == 4) { res = a & b; update_flags_logic(ctx, res, osz); }
            else if (alu == 5 || alu == 7) { res = a - b; update_flags_sub(ctx, a, b, res, osz); }
            else if (alu == 6) { res = a ^ b; update_flags_logic(ctx, res, osz); }
            if (alu != 7) {
                if (dir_reg) write_gpr(ctx, d.reg_field, osz, res);
                else if (!rm_write(ctx, &d, osz, res)) return ctx->fault_code;
            }
            continue;
        }
        if (op == 0x81 || op == 0x83) { /* ALU r/m, imm32 / imm8 */
            int imm_bytes = (op == 0x83) ? 1 : 4;
            DecodedRM d;
            uint64_t a = 0;
            if (!decode_modrm(ctx, rex, &d, imm_bytes) || !rm_read(ctx, &d, osz, &a)) return ctx->fault_code;
            uint64_t b = 0;
            if (op == 0x83) { uint8_t b8 = 0; if (!fetch_u8(ctx, &b8)) return ctx->fault_code; b = (uint64_t)(int64_t)(int8_t)b8; }
            else { int32_t i32 = 0; if (!fetch_i32(ctx, &i32)) return ctx->fault_code; b = (uint64_t)(int64_t)i32; }
            int alu = d.reg_field & 7;
            uint64_t res = 0;
            if (alu == 0) { res = a + b; update_flags_add(ctx, a, b, res, osz); }
            else if (alu == 1) { res = a | b; update_flags_logic(ctx, res, osz); }
            else if (alu == 4) { res = a & b; update_flags_logic(ctx, res, osz); }
            else if (alu == 5 || alu == 7) { res = a - b; update_flags_sub(ctx, a, b, res, osz); }
            else if (alu == 6) { res = a ^ b; update_flags_logic(ctx, res, osz); }
            if (alu != 7) { if (!rm_write(ctx, &d, osz, res)) return ctx->fault_code; }
            continue;
        }
        if (op == 0x85 || op == 0x84) { /* TEST r/m, r */
            int sz = (op == 0x84) ? 1 : osz;
            DecodedRM d;
            uint64_t a = 0;
            if (!decode_modrm(ctx, rex, &d, 0) || !rm_read(ctx, &d, sz, &a)) return ctx->fault_code;
            update_flags_logic(ctx, a & read_gpr(ctx, d.reg_field, sz), sz);
            continue;
        }
        if (op == 0xC1 || op == 0xD1) { /* SHL/SHR/SAR r/m, imm8/1 */
            DecodedRM d;
            uint64_t a = 0;
            if (!decode_modrm(ctx, rex, &d, (op == 0xC1) ? 1 : 0) || !rm_read(ctx, &d, osz, &a)) return ctx->fault_code;
            uint8_t cnt = 1;
            if (op == 0xC1 && !fetch_u8(ctx, &cnt)) return ctx->fault_code;
            cnt &= (osz == 8) ? 63 : 31;
            int kind = d.reg_field & 7;
            uint64_t res = a;
            if (kind == 4) res = a << cnt;
            else if (kind == 5) res = (osz == 4 ? (uint64_t)((uint32_t)a >> cnt) : (a >> cnt));
            else if (kind == 7) res = (osz == 4 ? (uint64_t)(uint32_t)((int32_t)a >> cnt) : (uint64_t)((int64_t)a >> cnt));
            update_flags_logic(ctx, res, osz);
            if (!rm_write(ctx, &d, osz, res)) return ctx->fault_code;
            continue;
        }
        if (op == 0xE8) { /* CALL rel32 */
            int32_t rel = 0;
            if (!fetch_i32(ctx, &rel)) return ctx->fault_code;
            uint64_t ret_va = ctx->rip;
            uint64_t target = (uint64_t)((int64_t)ret_va + rel);
            if (!dispatch_call(ctx, target, ret_va)) return ctx->fault_code;
            continue;
        }
        if (op == 0xE9) { /* JMP rel32 */
            int32_t rel = 0;
            if (!fetch_i32(ctx, &rel)) return ctx->fault_code;
            ctx->rip = (uint64_t)((int64_t)ctx->rip + rel);
            continue;
        }
        if (op == 0xEB) { /* JMP rel8 */
            uint8_t rel8 = 0;
            if (!fetch_u8(ctx, &rel8)) return ctx->fault_code;
            ctx->rip = (uint64_t)((int64_t)ctx->rip + (int8_t)rel8);
            continue;
        }
        if (op >= 0x70 && op <= 0x7F) { /* Jcc rel8 */
            uint8_t rel8 = 0;
            if (!fetch_u8(ctx, &rel8)) return ctx->fault_code;
            if (eval_cc(ctx, op)) ctx->rip = (uint64_t)((int64_t)ctx->rip + (int8_t)rel8);
            continue;
        }
        if (op == 0xFF) { /* INC/DEC/CALL r/m64/JMP r/m64/PUSH r/m64 */
            DecodedRM d;
            uint64_t v = 0;
            if (!decode_modrm(ctx, rex, &d, 0)) return ctx->fault_code;
            int sub = d.reg_field & 7;
            if (sub == 0 || sub == 1) {
                if (!rm_read(ctx, &d, osz, &v)) return ctx->fault_code;
                uint64_t res = (sub == 0) ? (v + 1) : (v - 1);
                if (sub == 0) update_flags_add(ctx, v, 1, res, osz);
                else update_flags_sub(ctx, v, 1, res, osz);
                if (!rm_write(ctx, &d, osz, res)) return ctx->fault_code;
            } else if (sub == 2) { /* CALL r/m64 */
                if (!rm_read(ctx, &d, 8, &v)) return ctx->fault_code;
                if (!dispatch_call(ctx, v, ctx->rip)) return ctx->fault_code;
            } else if (sub == 4) { /* JMP r/m64 */
                if (!rm_read(ctx, &d, 8, &v)) return ctx->fault_code;
                /* Support tail-call into HLE/trampoline/lifted fn! */
                if (ctx->hooks && (mew_hooks_find_hle_thunk(ctx->hooks, v) ||
                                   (v >= MEW_TRAMPOLINE_BASE && v < MEW_HLE_THUNK_BASE) ||
                                   mew_hooks_find_lifted(ctx->hooks, v))) {
                    uint64_t ret_va = 0;
                    if (!pop64(ctx, &ret_va)) return ctx->fault_code;
                    if (!dispatch_call(ctx, v, ret_va)) return ctx->fault_code;
                } else {
                    ctx->rip = v;
                }
            } else if (sub == 6) { /* PUSH r/m64 */
                if (!rm_read(ctx, &d, 8, &v) || !push64(ctx, v)) return ctx->fault_code;
            } else {
                set_fault(ctx, 6, "Unsupported FF sub-opcode in mod");
                return ctx->fault_code;
            }
            continue;
        }

        char m[64];
        snprintf(m, sizeof(m), "Unsupported opcode %02X in mod", op);
        set_fault(ctx, 4, m);
        return ctx->fault_code;
    }
    return 0;
}
