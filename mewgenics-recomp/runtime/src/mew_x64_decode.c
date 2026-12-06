/*
 * Full-Coverage Zero-JIT x86_64 Instruction Decoder (mew_x64_decode.c)
 * Decodes Intel 64-bit integer + SSE/SSE2/SSSE3/SSE4.1/SSE4.2 instructions
 * into compact 24-byte MewDecInsn structures for zero-JIT threaded execution.
 */
#include "mew_x64_ops.h"
#include <string.h>

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    uint8_t rex;
    bool has_rex;
    bool p66, p67, pf2, pf3;
    uint8_t flags;
} DecState;

static inline bool dec_need(DecState *d, size_t n) { return d->pos + n <= d->len; }
static inline uint8_t dec_u8(DecState *d) { return d->buf[d->pos++]; }
static inline int8_t dec_i8(DecState *d) { return (int8_t)d->buf[d->pos++]; }
static inline uint16_t dec_u16(DecState *d) {
    uint16_t v = (uint16_t)d->buf[d->pos] | ((uint16_t)d->buf[d->pos + 1] << 8);
    d->pos += 2;
    return v;
}
static inline uint32_t dec_u32(DecState *d) {
    uint32_t v = (uint32_t)d->buf[d->pos] | ((uint32_t)d->buf[d->pos + 1] << 8) |
                 ((uint32_t)d->buf[d->pos + 2] << 16) | ((uint32_t)d->buf[d->pos + 3] << 24);
    d->pos += 4;
    return v;
}
static inline int32_t dec_i32(DecState *d) { return (int32_t)dec_u32(d); }
static inline uint64_t dec_u64(DecState *d) {
    uint64_t lo = dec_u32(d), hi = dec_u32(d);
    return lo | (hi << 32);
}

static inline uint8_t rex_w(const DecState *d) { return (d->rex >> 3) & 1u; }
static inline uint8_t rex_r(const DecState *d) { return (d->rex >> 2) & 1u; }
static inline uint8_t rex_x(const DecState *d) { return (d->rex >> 1) & 1u; }
static inline uint8_t rex_b(const DecState *d) { return d->rex & 1u; }

static inline uint8_t gpr8_reg(const DecState *d, uint8_t r3, uint8_t rex_bit) {
    if (!d->has_rex && r3 >= 4 && r3 <= 7) return (uint8_t)(MDEC_REG_AH + (r3 - 4));
    return (uint8_t)(r3 | (rex_bit << 3));
}

static inline uint8_t opsize_default(const DecState *d) {
    if (rex_w(d)) return 8;
    if (d->p66) return 2;
    return 4;
}

static bool dec_modrm(DecState *d, MewDecInsn *out, uint8_t *out_reg3, bool reg_is_gpr8, bool rm_is_gpr8) {
    if (!dec_need(d, 1)) return false;
    uint8_t modrm = dec_u8(d);
    uint8_t mod = (modrm >> 6) & 3u;
    uint8_t reg = (modrm >> 3) & 7u;
    uint8_t rm  = modrm & 7u;
    if (out_reg3) *out_reg3 = reg;

    out->reg = reg_is_gpr8 ? gpr8_reg(d, reg, rex_r(d)) : (uint8_t)(reg | (rex_r(d) << 3));
    out->idx_reg = MDEC_REG_NONE;
    out->disp = 0;

    if (mod == 3) {
        out->rm_reg = rm_is_gpr8 ? gpr8_reg(d, rm, rex_b(d)) : (uint8_t)(rm | (rex_b(d) << 3));
        return true;
    }

    out->flags |= MDEC_HAS_MEM;
    if (rm == 4) {
        if (!dec_need(d, 1)) return false;
        uint8_t sib = dec_u8(d);
        uint8_t scale = (sib >> 6) & 3u;
        uint8_t index = (sib >> 3) & 7u;
        uint8_t base  = sib & 7u;
        out->flags |= (uint8_t)(scale << MDEC_SCALE_SH);
        if (index == 4 && !rex_x(d)) {
            out->idx_reg = MDEC_REG_NONE;
        } else {
            out->idx_reg = (uint8_t)(index | (rex_x(d) << 3));
        }
        if (base == 5 && mod == 0) {
            out->rm_reg = MDEC_REG_NONE;
            if (!dec_need(d, 4)) return false;
            out->disp = dec_i32(d);
            return true;
        }
        out->rm_reg = (uint8_t)(base | (rex_b(d) << 3));
    } else if (rm == 5 && mod == 0) {
        out->rm_reg = MDEC_REG_RIP;
        if (!dec_need(d, 4)) return false;
        out->disp = dec_i32(d);
        return true;
    } else {
        out->rm_reg = (uint8_t)(rm | (rex_b(d) << 3));
    }

    if (mod == 1) {
        if (!dec_need(d, 1)) return false;
        out->disp = (int32_t)dec_i8(d);
    } else if (mod == 2) {
        if (!dec_need(d, 4)) return false;
        out->disp = dec_i32(d);
    }
    return true;
}

static bool dec_imm_signed(DecState *d, uint8_t sz, int64_t *val) {
    if (sz == 1) { if (!dec_need(d, 1)) return false; *val = (int64_t)dec_i8(d); return true; }
    if (sz == 2) { if (!dec_need(d, 2)) return false; *val = (int64_t)(int16_t)dec_u16(d); return true; }
    if (sz == 4 || sz == 8) { if (!dec_need(d, 4)) return false; *val = (int64_t)dec_i32(d); return true; }
    return false;
}

static const uint16_t kAluRmR[8] = {
    MOP_ADD_RM_R, MOP_OR_RM_R, MOP_ADC_RM_R, MOP_SBB_RM_R,
    MOP_AND_RM_R, MOP_SUB_RM_R, MOP_XOR_RM_R, MOP_CMP_RM_R
};
static const uint16_t kAluRRm[8] = {
    MOP_ADD_R_RM, MOP_OR_R_RM, MOP_ADC_R_RM, MOP_SBB_R_RM,
    MOP_AND_R_RM, MOP_SUB_R_RM, MOP_XOR_R_RM, MOP_CMP_R_RM
};
static const uint16_t kAluRmI[8] = {
    MOP_ADD_RM_I, MOP_OR_RM_I, MOP_ADC_RM_I, MOP_SBB_RM_I,
    MOP_AND_RM_I, MOP_SUB_RM_I, MOP_XOR_RM_I, MOP_CMP_RM_I
};
static const uint16_t kShiftOps[8] = {
    MOP_ROL_RM, MOP_ROR_RM, MOP_RCL_RM, MOP_RCR_RM,
    MOP_SHL_RM, MOP_SHR_RM, MOP_SHL_RM, MOP_SAR_RM
};

static bool dec_0f38(DecState *d, MewDecInsn *out) {
    if (!dec_need(d, 1)) return false;
    uint8_t op = dec_u8(d);
    uint8_t r3 = 0;
    if (!dec_modrm(d, out, &r3, false, false)) return false;
    out->opsize = 16;
    switch (op) {
        case 0x00: out->op = MOP_PSHUFB; return true;
        case 0x10: out->op = MOP_PBLENDVB; return true;
        case 0x14: out->op = MOP_BLENDVPS; return true;
        case 0x15: out->op = MOP_BLENDVPD; return true;
        case 0x17: out->op = MOP_PTEST; return true;
        case 0x1C: out->op = MOP_PABSB; return true;
        case 0x1D: out->op = MOP_PABSW; return true;
        case 0x1E: out->op = MOP_PABSD; return true;
        case 0x20: out->op = MOP_PMOVSXBW; return true;
        case 0x21: out->op = MOP_PMOVSXBD; return true;
        case 0x22: out->op = MOP_PMOVSXBQ; return true;
        case 0x23: out->op = MOP_PMOVSXWD; return true;
        case 0x24: out->op = MOP_PMOVSXWQ; return true;
        case 0x25: out->op = MOP_PMOVSXDQ; return true;
        case 0x28: out->op = MOP_PMULDQ; return true;
        case 0x29: out->op = MOP_PCMPEQQ; return true;
        case 0x2B: out->op = MOP_PACKUSDW; return true;
        case 0x30: out->op = MOP_PMOVZXBW; return true;
        case 0x31: out->op = MOP_PMOVZXBD; return true;
        case 0x32: out->op = MOP_PMOVZXBQ; return true;
        case 0x33: out->op = MOP_PMOVZXWD; return true;
        case 0x34: out->op = MOP_PMOVZXWQ; return true;
        case 0x35: out->op = MOP_PMOVZXDQ; return true;
        case 0x37: out->op = MOP_PCMPGTQ; return true;
        case 0x38: out->op = MOP_PMINSB; return true;
        case 0x39: out->op = MOP_PMINSD; return true;
        case 0x3A: out->op = MOP_PMINUW; return true;
        case 0x3B: out->op = MOP_PMINUD; return true;
        case 0x3C: out->op = MOP_PMAXSB; return true;
        case 0x3D: out->op = MOP_PMAXSD; return true;
        case 0x3E: out->op = MOP_PMAXUW; return true;
        case 0x3F: out->op = MOP_PMAXUD; return true;
        case 0x40: out->op = MOP_PMULLD; return true;
        default: return false;
    }
}

static bool dec_0f3a(DecState *d, MewDecInsn *out) {
    if (!dec_need(d, 1)) return false;
    uint8_t op = dec_u8(d);
    uint8_t r3 = 0;
    if (!dec_modrm(d, out, &r3, false, false)) return false;
    if (!dec_need(d, 1)) return false;
    out->imm = dec_u8(d);
    out->opsize = 16;
    switch (op) {
        case 0x08: out->op = MOP_ROUNDPS; return true;
        case 0x09: out->op = MOP_ROUNDPD; return true;
        case 0x0A: out->op = MOP_ROUNDSS; return true;
        case 0x0B: out->op = MOP_ROUNDSD; return true;
        case 0x0C: out->op = MOP_BLENDPS; return true;
        case 0x0D: out->op = MOP_BLENDPD; return true;
        case 0x0E: out->op = MOP_PBLENDW; return true;
        case 0x0F: out->op = MOP_PALIGNR; return true;
        case 0x14: out->op = MOP_PEXTRB; out->opsize = 1; return true;
        case 0x15: out->op = MOP_PEXTRW_M; out->opsize = 2; return true;
        case 0x16: out->op = MOP_PEXTRD; out->opsize = rex_w(d) ? 8 : 4; return true;
        case 0x17: out->op = MOP_EXTRACTPS; out->opsize = 4; return true;
        case 0x20: out->op = MOP_PINSRB; out->opsize = 1; return true;
        case 0x21: out->op = MOP_INSERTPS; out->opsize = 4; return true;
        case 0x22: out->op = MOP_PINSRD; out->opsize = rex_w(d) ? 8 : 4; return true;
        case 0x40: out->op = MOP_DPPS; return true;
        case 0x41: out->op = MOP_DPPD; return true;
        case 0x60: out->op = MOP_PCMPESTRM; return true;
        case 0x61: out->op = MOP_PCMPESTRI; return true;
        case 0x62: out->op = MOP_PCMPISTRM; return true;
        case 0x63: out->op = MOP_PCMPISTRI; return true;
        default: return false;
    }
}

static bool dec_0f(DecState *d, MewDecInsn *out) {
    if (!dec_need(d, 1)) return false;
    uint8_t op = dec_u8(d);
    uint8_t r3 = 0;

    if (op == 0x38) return dec_0f38(d, out);
    if (op == 0x3A) return dec_0f3a(d, out);

    /* Our custom HLE Trap: 0F 0B <imm16> */
    if (op == 0x0B) {
        if (dec_need(d, 2)) {
            out->op = MOP_HLE;
            out->imm = dec_u16(d);
            return true;
        }
        return false;
    }

    /* Prefetch / multi-byte NOP (0F 0D, 0F 18..1F) */
    if (op == 0x0D || (op >= 0x18 && op <= 0x1F)) {
        if (!dec_modrm(d, out, &r3, false, false)) return false;
        out->op = MOP_NOP;
        return true;
    }

    /* Jcc rel32 (0F 80..8F) */
    if (op >= 0x80 && op <= 0x8F) {
        if (!dec_need(d, 4)) return false;
        out->op = MOP_JCC_REL;
        out->reg = op & 0x0F;
        out->disp = dec_i32(d);
        return true;
    }

    /* CMOVcc (0F 40..4F) */
    if (op >= 0x40 && op <= 0x4F) {
        if (!dec_modrm(d, out, &r3, false, false)) return false;
        out->op = MOP_CMOVCC;
        out->opsize = opsize_default(d);
        out->imm = op & 0x0F; /* store cc in imm, dst in out->reg */
        return true;
    }

    /* SETcc (0F 90..9F) */
    if (op >= 0x90 && op <= 0x9F) {
        if (!dec_modrm(d, out, &r3, false, true)) return false;
        out->op = MOP_SETCC;
        out->opsize = 1;
        out->reg = op & 0x0F;
        return true;
    }

    /* BSWAP (0F C8..CF) */
    if (op >= 0xC8 && op <= 0xCF) {
        out->op = MOP_BSWAP;
        out->opsize = rex_w(d) ? 8 : 4;
        out->rm_reg = (uint8_t)((op & 7u) | (rex_b(d) << 3));
        return true;
    }

    switch (op) {
        case 0x01: /* XGETBV / RDTSCP / etc. */
            if (!dec_need(d, 1)) return false;
            {
                uint8_t m = dec_u8(d);
                if (m == 0xD0) { out->op = MOP_XGETBV; return true; }
                if (m == 0xF9) { out->op = MOP_RDTSC; return true; }
            }
            return false;

        case 0x31: out->op = MOP_RDTSC; return true;
        case 0xA2: out->op = MOP_CPUID; return true;

        /* SSE/SSE2 Moves */
        case 0x10:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_MOVSS_X_XM : (d->pf2 ? MOP_MOVSD_X_XM : MOP_MOVUPS_X_XM);
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16);
            return true;
        case 0x11:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_MOVSS_XM_X : (d->pf2 ? MOP_MOVSD_XM_X : MOP_MOVUPS_XM_X);
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16);
            return true;
        case 0x12:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf2 ? MOP_MOVDDUP : (d->pf3 ? MOP_MOVSLDUP : MOP_MOVLPS_X_M);
            out->opsize = (d->pf3 || (d->pf2 && !(out->flags & MDEC_HAS_MEM))) ? 16 : 8;
            return true;
        case 0x13:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOVLPS_M_X; out->opsize = 8; return true;
        case 0x14:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->p66 ? MOP_UNPCKLPD : MOP_UNPCKLPS; out->opsize = 16; return true;
        case 0x15:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->p66 ? MOP_UNPCKHPD : MOP_UNPCKHPS; out->opsize = 16; return true;
        case 0x16:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_MOVSHDUP : MOP_MOVHPS_X_M;
            out->opsize = d->pf3 ? 16 : 8; return true;
        case 0x17:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOVHPS_M_X; out->opsize = 8; return true;
        case 0x28: case 0x6F:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOVUPS_X_XM; out->opsize = 16; return true;
        case 0x29: case 0x2B: case 0x7F: case 0xE7:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOVUPS_XM_X; out->opsize = 16; return true;

        /* Conversions & Compare */
        case 0x2A:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf2 ? MOP_CVTSI2SD : MOP_CVTSI2SS;
            out->opsize = rex_w(d) ? 8 : 4; return true;
        case 0x2C:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf2 ? MOP_CVTTSD2SI : MOP_CVTTSS2SI;
            out->opsize = rex_w(d) ? 8 : 4; return true;
        case 0x2D:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf2 ? MOP_CVTSD2SI : MOP_CVTSS2SI;
            out->opsize = rex_w(d) ? 8 : 4; return true;
        case 0x2E:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->p66 ? MOP_UCOMISD : MOP_UCOMISS; out->opsize = d->p66 ? 8 : 4; return true;
        case 0x2F:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->p66 ? MOP_COMISD : MOP_COMISS; out->opsize = d->p66 ? 8 : 4; return true;

        case 0x50:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->p66 ? MOP_MOVMSKPD : MOP_MOVMSKPS; out->opsize = 4; return true;
        case 0x51:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_SQRTSS : (d->pf2 ? MOP_SQRTSD : (d->p66 ? MOP_SQRTPD : MOP_SQRTPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;
        case 0x52:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_RSQRTSS : MOP_RSQRTPS; out->opsize = d->pf3 ? 4 : 16; return true;
        case 0x53:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_RCPSS : MOP_RCPPS; out->opsize = d->pf3 ? 4 : 16; return true;
        case 0x54:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_ANDPS; out->opsize = 16; return true;
        case 0x55:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_ANDNPS; out->opsize = 16; return true;
        case 0x56:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_ORPS; out->opsize = 16; return true;
        case 0x57:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_XORPS; out->opsize = 16; return true;
        case 0x58:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_ADDSS : (d->pf2 ? MOP_ADDSD : (d->p66 ? MOP_ADDPD : MOP_ADDPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;
        case 0x59:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_MULSS : (d->pf2 ? MOP_MULSD : (d->p66 ? MOP_MULPD : MOP_MULPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;
        case 0x5A:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_CVTSS2SD : (d->pf2 ? MOP_CVTSD2SS : (d->p66 ? MOP_CVTPD2PS : MOP_CVTPS2PD));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : (d->p66 ? 16 : 8)); return true;
        case 0x5B:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_CVTTPS2DQ : (d->p66 ? MOP_CVTPS2DQ : MOP_CVTDQ2PS);
            out->opsize = 16; return true;
        case 0x5C:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_SUBSS : (d->pf2 ? MOP_SUBSD : (d->p66 ? MOP_SUBPD : MOP_SUBPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;
        case 0x5D:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_MINSS : (d->pf2 ? MOP_MINSD : (d->p66 ? MOP_MINPD : MOP_MINPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;
        case 0x5E:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_DIVSS : (d->pf2 ? MOP_DIVSD : (d->p66 ? MOP_DIVPD : MOP_DIVPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;
        case 0x5F:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_MAXSS : (d->pf2 ? MOP_MAXSD : (d->p66 ? MOP_MAXPD : MOP_MAXPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;

        /* Integer SIMD */
        case 0x60: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKLBW; out->opsize = 16; return true;
        case 0x61: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKLWD; out->opsize = 16; return true;
        case 0x62: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKLDQ; out->opsize = 16; return true;
        case 0x63: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PACKSSWB; out->opsize = 16; return true;
        case 0x64: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PCMPGTB; out->opsize = 16; return true;
        case 0x65: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PCMPGTW; out->opsize = 16; return true;
        case 0x66: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PCMPGTD; out->opsize = 16; return true;
        case 0x67: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PACKUSWB; out->opsize = 16; return true;
        case 0x68: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKHBW; out->opsize = 16; return true;
        case 0x69: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKHWD; out->opsize = 16; return true;
        case 0x6A: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKHDQ; out->opsize = 16; return true;
        case 0x6B: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PACKSSDW; out->opsize = 16; return true;
        case 0x6C: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKLQDQ; out->opsize = 16; return true;
        case 0x6D: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PUNPCKHQDQ; out->opsize = 16; return true;
        case 0x6E:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOVD_X_RM; out->opsize = rex_w(d) ? 8 : 4; return true;
        case 0x70:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d);
            out->op = d->pf3 ? MOP_PSHUFHW : (d->pf2 ? MOP_PSHUFLW : MOP_PSHUFD);
            out->opsize = 16; return true;
        case 0x71: case 0x72: case 0x73:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d);
            out->opsize = 16;
            if (op == 0x71) {
                if (r3 == 2) out->op = MOP_PSRLW_I;
                else if (r3 == 4) out->op = MOP_PSRAW_I;
                else if (r3 == 6) out->op = MOP_PSLLW_I;
                else return false;
            } else if (op == 0x72) {
                if (r3 == 2) out->op = MOP_PSRLD_I;
                else if (r3 == 4) out->op = MOP_PSRAD_I;
                else if (r3 == 6) out->op = MOP_PSLLD_I;
                else return false;
            } else {
                if (r3 == 2) out->op = MOP_PSRLQ_I;
                else if (r3 == 3) out->op = MOP_PSRLDQ;
                else if (r3 == 6) out->op = MOP_PSLLQ_I;
                else if (r3 == 7) out->op = MOP_PSLLDQ;
                else return false;
            }
            return true;
        case 0x74: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PCMPEQB; out->opsize = 16; return true;
        case 0x75: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PCMPEQW; out->opsize = 16; return true;
        case 0x76: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PCMPEQD; out->opsize = 16; return true;
        case 0x7C:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf2 ? MOP_HADDPS : MOP_HADDPD; out->opsize = 16; return true;
        case 0x7E:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (d->pf3) { out->op = MOP_MOVQ_X_XM; out->opsize = 8; }
            else { out->op = MOP_MOVD_RM_X; out->opsize = rex_w(d) ? 8 : 4; }
            return true;

        /* Bit / Shift / Atomic / Zero-Sign extend */
        case 0xA3: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_BT_RM_R; out->opsize = opsize_default(d); return true;
        case 0xA4:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d); out->op = MOP_SHLD; out->opsize = opsize_default(d); return true;
        case 0xA5:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->imm = -1; out->op = MOP_SHLD; out->opsize = opsize_default(d); return true;
        case 0xAB: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_BTS_RM_R; out->opsize = opsize_default(d); return true;
        case 0xAC:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d); out->op = MOP_SHRD; out->opsize = opsize_default(d); return true;
        case 0xAD:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->imm = -1; out->op = MOP_SHRD; out->opsize = opsize_default(d); return true;
        case 0xAE:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (r3 == 2) { out->op = MOP_LDMXCSR; out->opsize = 4; }
            else if (r3 == 3) { out->op = MOP_STMXCSR; out->opsize = 4; }
            else { out->op = MOP_NOP; } /* LFENCE/MFENCE/SFENCE/CLFLUSH */
            return true;
        case 0xAF:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_IMUL_R_RM; out->opsize = opsize_default(d); return true;
        case 0xB0:
            if (!dec_modrm(d, out, &r3, true, true)) return false;
            out->op = MOP_CMPXCHG_RM_R; out->opsize = 1; return true;
        case 0xB1:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_CMPXCHG_RM_R; out->opsize = opsize_default(d); return true;
        case 0xB3: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_BTR_RM_R; out->opsize = opsize_default(d); return true;
        case 0xB6:
            if (!dec_modrm(d, out, &r3, false, true)) return false;
            out->op = MOP_MOVZX_R_RM8; out->opsize = opsize_default(d); return true;
        case 0xB7:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOVZX_R_RM16; out->opsize = opsize_default(d); return true;
        case 0xB8:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_POPCNT; out->opsize = opsize_default(d); return true;
        case 0xBA:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d);
            out->opsize = opsize_default(d);
            if (r3 == 4) out->op = MOP_BT_RM_I;
            else if (r3 == 5) out->op = MOP_BTS_RM_I;
            else if (r3 == 6) out->op = MOP_BTR_RM_I;
            else if (r3 == 7) out->op = MOP_BTC_RM_I;
            else return false;
            return true;
        case 0xBB: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_BTC_RM_R; out->opsize = opsize_default(d); return true;
        case 0xBC:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_TZCNT : MOP_BSF; out->opsize = opsize_default(d); return true;
        case 0xBD:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_LZCNT : MOP_BSR; out->opsize = opsize_default(d); return true;
        case 0xBE:
            if (!dec_modrm(d, out, &r3, false, true)) return false;
            out->op = MOP_MOVSX_R_RM8; out->opsize = opsize_default(d); return true;
        case 0xBF:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOVSX_R_RM16; out->opsize = opsize_default(d); return true;
        case 0xC0:
            if (!dec_modrm(d, out, &r3, true, true)) return false;
            out->op = MOP_XADD_RM_R; out->opsize = 1; return true;
        case 0xC1:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_XADD_RM_R; out->opsize = opsize_default(d); return true;
        case 0xC2:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d);
            out->op = d->pf3 ? MOP_CMPSS : (d->pf2 ? MOP_CMPSD_SSE : (d->p66 ? MOP_CMPPD : MOP_CMPPS));
            out->opsize = d->pf3 ? 4 : (d->pf2 ? 8 : 16); return true;
        case 0xC3: /* MOVNTI */
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = MOP_MOV_RM_R; out->opsize = rex_w(d) ? 8 : 4; return true;
        case 0xC4:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d); out->op = MOP_PINSRW; out->opsize = 2; return true;
        case 0xC5:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d); out->op = MOP_PEXTRW_R; out->opsize = 2; return true;
        case 0xC6:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (!dec_need(d, 1)) return false;
            out->imm = dec_u8(d);
            out->op = d->p66 ? MOP_SHUFPD : MOP_SHUFPS; out->opsize = 16; return true;
        case 0xC7:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            if (r3 == 1) { out->op = MOP_CMPXCHG16B; out->opsize = rex_w(d) ? 16 : 8; return true; }
            return false;

        /* Remaining SSE2 Integer ops D0..FF */
        case 0xD1: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSRLW; out->opsize = 16; return true;
        case 0xD2: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSRLD; out->opsize = 16; return true;
        case 0xD3: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSRLQ; out->opsize = 16; return true;
        case 0xD4: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDQ; out->opsize = 16; return true;
        case 0xD5: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMULLW; out->opsize = 16; return true;
        case 0xD6: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_MOVQ_XM_X; out->opsize = 8; return true;
        case 0xD7: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMOVMSKB; out->opsize = 4; return true;
        case 0xD8: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBUSB; out->opsize = 16; return true;
        case 0xD9: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBUSW; out->opsize = 16; return true;
        case 0xDA: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMINUB; out->opsize = 16; return true;
        case 0xDB: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PAND; out->opsize = 16; return true;
        case 0xDC: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDUSB; out->opsize = 16; return true;
        case 0xDD: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDUSW; out->opsize = 16; return true;
        case 0xDE: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMAXUB; out->opsize = 16; return true;
        case 0xDF: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PANDN; out->opsize = 16; return true;
        case 0xE0: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PAVGB; out->opsize = 16; return true;
        case 0xE1: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSRAW; out->opsize = 16; return true;
        case 0xE2: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSRAD; out->opsize = 16; return true;
        case 0xE3: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PAVGW; out->opsize = 16; return true;
        case 0xE4: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMULHUW; out->opsize = 16; return true;
        case 0xE5: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMULHW; out->opsize = 16; return true;
        case 0xE6:
            if (!dec_modrm(d, out, &r3, false, false)) return false;
            out->op = d->pf3 ? MOP_CVTDQ2PD : (d->pf2 ? MOP_CVTPD2DQ : MOP_CVTTPD2DQ);
            out->opsize = d->pf3 ? 8 : 16; return true;
        case 0xE8: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBSB; out->opsize = 16; return true;
        case 0xE9: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBSW; out->opsize = 16; return true;
        case 0xEA: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMINSW; out->opsize = 16; return true;
        case 0xEB: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_POR; out->opsize = 16; return true;
        case 0xEC: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDSB; out->opsize = 16; return true;
        case 0xED: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDSW; out->opsize = 16; return true;
        case 0xEE: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMAXSW; out->opsize = 16; return true;
        case 0xEF: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PXOR; out->opsize = 16; return true;
        case 0xF1: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSLLW; out->opsize = 16; return true;
        case 0xF2: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSLLD; out->opsize = 16; return true;
        case 0xF3: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSLLQ; out->opsize = 16; return true;
        case 0xF4: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMULUDQ; out->opsize = 16; return true;
        case 0xF5: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PMADDWD; out->opsize = 16; return true;
        case 0xF6: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSADBW; out->opsize = 16; return true;
        case 0xF8: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBB; out->opsize = 16; return true;
        case 0xF9: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBW; out->opsize = 16; return true;
        case 0xFA: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBD; out->opsize = 16; return true;
        case 0xFB: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PSUBQ; out->opsize = 16; return true;
        case 0xFC: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDB; out->opsize = 16; return true;
        case 0xFD: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDW; out->opsize = 16; return true;
        case 0xFE: if (!dec_modrm(d, out, &r3, false, false)) return false; out->op = MOP_PADDD; out->opsize = 16; return true;
        default: return false;
    }
}

bool mew_x64_decode_one(const uint8_t *code, size_t avail, uint64_t rip, MewDecInsn *out) {
    (void)rip;
    if (!code || avail == 0 || !out) return false;
    memset(out, 0, sizeof(*out));
    out->rm_reg = MDEC_REG_NONE;
    out->idx_reg = MDEC_REG_NONE;

    DecState d;
    memset(&d, 0, sizeof(d));
    d.buf = code;
    d.len = avail > 15 ? 15 : avail;

    /* 1. Legacy prefixes */
    for (;;) {
        if (!dec_need(&d, 1)) return false;
        uint8_t b = d.buf[d.pos];
        if (b == 0x66) { d.p66 = true; d.pos++; }
        else if (b == 0x67) { d.p67 = true; d.pos++; }
        else if (b == 0xF0) { d.flags |= MDEC_LOCK; d.pos++; }
        else if (b == 0xF2) { d.pf2 = true; d.flags |= MDEC_REPNE; d.pos++; }
        else if (b == 0xF3) { d.pf3 = true; d.flags |= MDEC_REP; d.pos++; }
        else if (b == 0x64) { d.flags |= MDEC_SEG_FS; d.pos++; }
        else if (b == 0x65) { d.flags |= MDEC_SEG_GS; d.pos++; }
        else if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E) { d.pos++; }
        else break;
    }

    /* 2. REX prefix (last REX wins per Intel SDM) */
    while (dec_need(&d, 1) && (d.buf[d.pos] & 0xF0) == 0x40) {
        d.rex = d.buf[d.pos++];
        d.has_rex = true;
    }
    out->flags = d.flags;

    /* 3. Primary opcode */
    if (!dec_need(&d, 1)) return false;
    uint8_t op = dec_u8(&d);
    uint8_t r3 = 0;
    bool ok = false;

    if (op == 0x0F) {
        ok = dec_0f(&d, out);
    } else if (op < 0x40 && (op & 7u) <= 5u) {
        /* 00..3F: Standard 8 ALU ops */
        uint8_t alu = (op >> 3) & 7u;
        uint8_t sub = op & 7u;
        if (sub == 0) { ok = dec_modrm(&d, out, &r3, true, true); out->op = kAluRmR[alu]; out->opsize = 1; }
        else if (sub == 1) { ok = dec_modrm(&d, out, &r3, false, false); out->op = kAluRmR[alu]; out->opsize = opsize_default(&d); }
        else if (sub == 2) { ok = dec_modrm(&d, out, &r3, true, true); out->op = kAluRRm[alu]; out->opsize = 1; }
        else if (sub == 3) { ok = dec_modrm(&d, out, &r3, false, false); out->op = kAluRRm[alu]; out->opsize = opsize_default(&d); }
        else if (sub == 4) {
            out->op = kAluRmI[alu]; out->opsize = 1; out->rm_reg = MEW_RAX;
            ok = dec_imm_signed(&d, 1, &out->imm);
        } else {
            out->op = kAluRmI[alu]; out->opsize = opsize_default(&d); out->rm_reg = MEW_RAX;
            ok = dec_imm_signed(&d, out->opsize, &out->imm);
        }
    } else if (op >= 0x50 && op <= 0x57) {
        out->op = MOP_PUSH_R; out->opsize = 8; out->rm_reg = (uint8_t)((op & 7u) | (rex_b(&d) << 3)); ok = true;
    } else if (op >= 0x58 && op <= 0x5F) {
        out->op = MOP_POP_R; out->opsize = 8; out->rm_reg = (uint8_t)((op & 7u) | (rex_b(&d) << 3)); ok = true;
    } else if (op >= 0x70 && op <= 0x7F) {
        if (dec_need(&d, 1)) { out->op = MOP_JCC_REL; out->reg = op & 0x0F; out->disp = (int32_t)dec_i8(&d); ok = true; }
    } else if (op >= 0x90 && op <= 0x97) {
        uint8_t r = (uint8_t)((op & 7u) | (rex_b(&d) << 3));
        if (r == 0) { out->op = d.pf3 ? MOP_PAUSE : MOP_NOP; ok = true; }
        else { out->op = MOP_XCHG_RM_R; out->opsize = opsize_default(&d); out->reg = MEW_RAX; out->rm_reg = r; ok = true; }
    } else if (op >= 0xB0 && op <= 0xB7) {
        if (dec_need(&d, 1)) {
            out->op = MOP_MOV_R_I; out->opsize = 1;
            out->reg = gpr8_reg(&d, op & 7u, rex_b(&d));
            out->imm = dec_u8(&d);
            ok = true;
        }
    } else if (op >= 0xB8 && op <= 0xBF) {
        out->op = MOP_MOV_R_I;
        out->opsize = opsize_default(&d);
        out->reg = (uint8_t)((op & 7u) | (rex_b(&d) << 3));
        if (out->opsize == 8) { if (dec_need(&d, 8)) { out->imm = (int64_t)dec_u64(&d); ok = true; } }
        else if (out->opsize == 2) { if (dec_need(&d, 2)) { out->imm = dec_u16(&d); ok = true; } }
        else { if (dec_need(&d, 4)) { out->imm = dec_u32(&d); ok = true; } }
    } else {
        switch (op) {
            case 0x63:
                ok = dec_modrm(&d, out, &r3, false, false);
                out->op = MOP_MOVSXD_R_RM32; out->opsize = opsize_default(&d); break;
            case 0x68:
                out->op = MOP_PUSH_I; out->opsize = 8; ok = dec_imm_signed(&d, 4, &out->imm); break;
            case 0x6A:
                out->op = MOP_PUSH_I; out->opsize = 8; ok = dec_imm_signed(&d, 1, &out->imm); break;
            case 0x69:
                out->op = MOP_IMUL_R_RM_I; out->opsize = opsize_default(&d);
                ok = dec_modrm(&d, out, &r3, false, false) && dec_imm_signed(&d, out->opsize, &out->imm); break;
            case 0x6B:
                out->op = MOP_IMUL_R_RM_I; out->opsize = opsize_default(&d);
                ok = dec_modrm(&d, out, &r3, false, false) && dec_imm_signed(&d, 1, &out->imm); break;
            case 0x80: case 0x82:
                ok = dec_modrm(&d, out, &r3, false, true) && dec_imm_signed(&d, 1, &out->imm);
                out->op = kAluRmI[r3]; out->opsize = 1; break;
            case 0x81:
                out->opsize = opsize_default(&d);
                ok = dec_modrm(&d, out, &r3, false, false) && dec_imm_signed(&d, out->opsize, &out->imm);
                out->op = kAluRmI[r3]; break;
            case 0x83:
                out->opsize = opsize_default(&d);
                ok = dec_modrm(&d, out, &r3, false, false) && dec_imm_signed(&d, 1, &out->imm);
                out->op = kAluRmI[r3]; break;
            case 0x84: ok = dec_modrm(&d, out, &r3, true, true); out->op = MOP_TEST_RM_R; out->opsize = 1; break;
            case 0x85: ok = dec_modrm(&d, out, &r3, false, false); out->op = MOP_TEST_RM_R; out->opsize = opsize_default(&d); break;
            case 0x86: ok = dec_modrm(&d, out, &r3, true, true); out->op = MOP_XCHG_RM_R; out->opsize = 1; break;
            case 0x87: ok = dec_modrm(&d, out, &r3, false, false); out->op = MOP_XCHG_RM_R; out->opsize = opsize_default(&d); break;
            case 0x88: ok = dec_modrm(&d, out, &r3, true, true); out->op = MOP_MOV_RM_R; out->opsize = 1; break;
            case 0x89: ok = dec_modrm(&d, out, &r3, false, false); out->op = MOP_MOV_RM_R; out->opsize = opsize_default(&d); break;
            case 0x8A: ok = dec_modrm(&d, out, &r3, true, true); out->op = MOP_MOV_R_RM; out->opsize = 1; break;
            case 0x8B: ok = dec_modrm(&d, out, &r3, false, false); out->op = MOP_MOV_R_RM; out->opsize = opsize_default(&d); break;
            case 0x8D: ok = dec_modrm(&d, out, &r3, false, false); out->op = MOP_LEA; out->opsize = opsize_default(&d); break;
            case 0x8F: ok = dec_modrm(&d, out, &r3, false, false) && (r3 == 0); out->op = MOP_POP_RM; out->opsize = 8; break;
            case 0x98: out->op = MOP_CBW_CWDE_CDQE; out->opsize = opsize_default(&d); ok = true; break;
            case 0x99: out->op = MOP_CWD_CDQ_CQO; out->opsize = opsize_default(&d); ok = true; break;
            case 0x9B: out->op = MOP_NOP; ok = true; break; /* FWAIT */
            case 0x9C: out->op = MOP_PUSHFQ; ok = true; break;
            case 0x9D: out->op = MOP_POPFQ; ok = true; break;
            case 0x9E: out->op = MOP_SAHF; ok = true; break;
            case 0x9F: out->op = MOP_LAHF; ok = true; break;
            case 0xA0: case 0xA1: case 0xA2: case 0xA3:
                if (dec_need(&d, d.p67 ? 4 : 8)) {
                    out->imm = d.p67 ? (int64_t)dec_u32(&d) : (int64_t)dec_u64(&d);
                    out->opsize = (op & 1) ? opsize_default(&d) : 1;
                    out->reg = MEW_RAX;
                    out->rm_reg = MDEC_REG_NONE;
                    out->flags |= MDEC_HAS_MEM;
                    out->disp = (int32_t)out->imm;
                    out->op = (op <= 0xA1) ? MOP_MOV_R_RM : MOP_MOV_RM_R;
                    ok = true;
                }
                break;
            case 0xA4: out->op = MOP_MOVS; out->opsize = 1; ok = true; break;
            case 0xA5: out->op = MOP_MOVS; out->opsize = opsize_default(&d); ok = true; break;
            case 0xA6: out->op = MOP_CMPS; out->opsize = 1; ok = true; break;
            case 0xA7: out->op = MOP_CMPS; out->opsize = opsize_default(&d); ok = true; break;
            case 0xA8: out->op = MOP_TEST_RM_I; out->opsize = 1; out->rm_reg = MEW_RAX; ok = dec_imm_signed(&d, 1, &out->imm); break;
            case 0xA9: out->op = MOP_TEST_RM_I; out->opsize = opsize_default(&d); out->rm_reg = MEW_RAX; ok = dec_imm_signed(&d, out->opsize, &out->imm); break;
            case 0xAA: out->op = MOP_STOS; out->opsize = 1; ok = true; break;
            case 0xAB: out->op = MOP_STOS; out->opsize = opsize_default(&d); ok = true; break;
            case 0xAC: out->op = MOP_LODS; out->opsize = 1; ok = true; break;
            case 0xAD: out->op = MOP_LODS; out->opsize = opsize_default(&d); ok = true; break;
            case 0xAE: out->op = MOP_SCAS; out->opsize = 1; ok = true; break;
            case 0xAF: out->op = MOP_SCAS; out->opsize = opsize_default(&d); ok = true; break;
            case 0xC0:
                ok = dec_modrm(&d, out, &r3, false, true) && dec_need(&d, 1);
                if (ok) { out->op = kShiftOps[r3]; out->opsize = 1; out->imm = dec_u8(&d); } break;
            case 0xC1:
                ok = dec_modrm(&d, out, &r3, false, false) && dec_need(&d, 1);
                if (ok) { out->op = kShiftOps[r3]; out->opsize = opsize_default(&d); out->imm = dec_u8(&d); } break;
            case 0xC2: if (dec_need(&d, 2)) { out->op = MOP_RET_I; out->imm = dec_u16(&d); ok = true; } break;
            case 0xC3: out->op = MOP_RET; ok = true; break;
            case 0xC6:
                ok = dec_modrm(&d, out, &r3, false, true) && (r3 == 0) && dec_imm_signed(&d, 1, &out->imm);
                out->op = MOP_MOV_RM_I; out->opsize = 1; break;
            case 0xC7:
                out->opsize = opsize_default(&d);
                ok = dec_modrm(&d, out, &r3, false, false) && (r3 == 0) && dec_imm_signed(&d, out->opsize, &out->imm);
                out->op = MOP_MOV_RM_I; break;
            case 0xC9: out->op = MOP_LEAVE; ok = true; break;
            case 0xCC: out->op = MOP_INT3; ok = true; break;
            case 0xD0:
                ok = dec_modrm(&d, out, &r3, false, true);
                out->op = kShiftOps[r3]; out->opsize = 1; out->imm = 1; break;
            case 0xD1:
                ok = dec_modrm(&d, out, &r3, false, false);
                out->op = kShiftOps[r3]; out->opsize = opsize_default(&d); out->imm = 1; break;
            case 0xD2:
                ok = dec_modrm(&d, out, &r3, false, true);
                out->op = kShiftOps[r3]; out->opsize = 1; out->imm = -1; break;
            case 0xD3:
                ok = dec_modrm(&d, out, &r3, false, false);
                out->op = kShiftOps[r3]; out->opsize = opsize_default(&d); out->imm = -1; break;
            case 0xD9:
                ok = dec_modrm(&d, out, &r3, false, false);
                if (ok) {
                    if (r3 == 7) { out->op = MOP_FNSTCW; out->opsize = 2; }
                    else if (r3 == 5) { out->op = MOP_NOP; } /* FLDCW */
                    else ok = false;
                }
                break;
            case 0xDB:
                if (dec_need(&d, 1) && d.buf[d.pos] == 0xE2) { d.pos++; out->op = MOP_NOP; ok = true; } /* FNCLEX */
                break;
            case 0xDD:
                ok = dec_modrm(&d, out, &r3, false, false);
                if (ok && r3 == 7) { out->op = MOP_FNSTSW; out->opsize = 2; } else ok = false;
                break;
            case 0xDF:
                if (dec_need(&d, 1) && d.buf[d.pos] == 0xE0) { d.pos++; out->op = MOP_FNSTSW; out->opsize = 2; out->rm_reg = MEW_RAX; ok = true; }
                break;
            case 0xE0: if (dec_need(&d, 1)) { out->op = MOP_LOOPNE; out->disp = (int32_t)dec_i8(&d); ok = true; } break;
            case 0xE1: if (dec_need(&d, 1)) { out->op = MOP_LOOPE; out->disp = (int32_t)dec_i8(&d); ok = true; } break;
            case 0xE2: if (dec_need(&d, 1)) { out->op = MOP_LOOP; out->disp = (int32_t)dec_i8(&d); ok = true; } break;
            case 0xE3: if (dec_need(&d, 1)) { out->op = MOP_JRCXZ; out->disp = (int32_t)dec_i8(&d); ok = true; } break;
            case 0xE8: if (dec_need(&d, 4)) { out->op = MOP_CALL_REL; out->disp = dec_i32(&d); ok = true; } break;
            case 0xE9: if (dec_need(&d, 4)) { out->op = MOP_JMP_REL; out->disp = dec_i32(&d); ok = true; } break;
            case 0xEB: if (dec_need(&d, 1)) { out->op = MOP_JMP_REL; out->disp = (int32_t)dec_i8(&d); ok = true; } break;
            case 0xF5: out->op = MOP_CMC; ok = true; break;
            case 0xF8: out->op = MOP_CLC; ok = true; break;
            case 0xF9: out->op = MOP_STC; ok = true; break;
            case 0xFC: out->op = MOP_CLD; ok = true; break;
            case 0xFD: out->op = MOP_STD; ok = true; break;
            case 0xF6:
                ok = dec_modrm(&d, out, &r3, false, true);
                out->opsize = 1;
                if (ok) {
                    if (r3 <= 1) { out->op = MOP_TEST_RM_I; ok = dec_imm_signed(&d, 1, &out->imm); }
                    else if (r3 == 2) out->op = MOP_NOT_RM;
                    else if (r3 == 3) out->op = MOP_NEG_RM;
                    else if (r3 == 4) out->op = MOP_MUL_RM;
                    else if (r3 == 5) out->op = MOP_IMUL_RM;
                    else if (r3 == 6) out->op = MOP_DIV_RM;
                    else out->op = MOP_IDIV_RM;
                }
                break;
            case 0xF7:
                ok = dec_modrm(&d, out, &r3, false, false);
                out->opsize = opsize_default(&d);
                if (ok) {
                    if (r3 <= 1) { out->op = MOP_TEST_RM_I; ok = dec_imm_signed(&d, out->opsize, &out->imm); }
                    else if (r3 == 2) out->op = MOP_NOT_RM;
                    else if (r3 == 3) out->op = MOP_NEG_RM;
                    else if (r3 == 4) out->op = MOP_MUL_RM;
                    else if (r3 == 5) out->op = MOP_IMUL_RM;
                    else if (r3 == 6) out->op = MOP_DIV_RM;
                    else out->op = MOP_IDIV_RM;
                }
                break;
            case 0xFE:
                ok = dec_modrm(&d, out, &r3, false, true);
                out->opsize = 1;
                if (r3 == 0) out->op = MOP_INC_RM;
                else if (r3 == 1) out->op = MOP_DEC_RM;
                else ok = false;
                break;
            case 0xFF:
                ok = dec_modrm(&d, out, &r3, false, false);
                if (r3 == 0) { out->op = MOP_INC_RM; out->opsize = opsize_default(&d); }
                else if (r3 == 1) { out->op = MOP_DEC_RM; out->opsize = opsize_default(&d); }
                else if (r3 == 2) { out->op = MOP_CALL_RM; out->opsize = 8; }
                else if (r3 == 4) { out->op = MOP_JMP_RM; out->opsize = 8; }
                else if (r3 == 6) { out->op = MOP_PUSH_RM; out->opsize = 8; }
                else ok = false;
                break;
            default:
                ok = false;
                break;
        }
    }

    if (!ok) {
        out->op = MOP_INVALID;
        out->len = 0;
        return false;
    }
    out->len = (uint8_t)d.pos;
    return true;
}
