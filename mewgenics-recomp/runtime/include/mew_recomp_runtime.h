/*
 * mew_recomp_runtime.h — Unified C11 Header for Mewgenics No-JIT Native Static Recompilation
 * & Built-in `MewAutoFix` Mod Auto-Repair + No-JIT x86_64 DLL Mod Interpreter Runtime.
 *
 * Compiles cleanly to native iOS ARM64 (Xcode 27, ZERO JIT) and desktop x64/ARM64 hosts.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MEW_GUEST_IMAGE_BASE    0x140000000ULL
#define MEW_GUEST_MOD_BASE      0x180000000ULL
#define MEW_GUEST_HEAP_BASE     0x200000000ULL
#define MEW_GUEST_STACK_BASE    0x280000000ULL
#define MEW_TRAMPOLINE_BASE     0x7F0000000000ULL
#define MEW_HLE_THUNK_BASE      0x7F1000000000ULL

/* Flag bits in EFLAGS */
#ifndef MEW_FLAG_CF
#define MEW_FLAG_CF (1ULL << 0)
#define MEW_FLAG_ZF (1ULL << 6)
#define MEW_FLAG_SF (1ULL << 7)
#define MEW_FLAG_OF (1ULL << 11)
#endif

/* Register index order matching x86_64 ModRM/REX encoding */
enum {
    MEW_REG_RAX = 0, MEW_REG_RCX = 1, MEW_REG_RDX = 2, MEW_REG_RBX = 3,
    MEW_REG_RSP = 4, MEW_REG_RBP = 5, MEW_REG_RSI = 6, MEW_REG_RDI = 7,
    MEW_REG_R8  = 8, MEW_REG_R9  = 9, MEW_REG_R10 = 10, MEW_REG_R11 = 11,
    MEW_REG_R12 = 12, MEW_REG_R13 = 13, MEW_REG_R14 = 14, MEW_REG_R15 = 15
};

typedef union {
    float    f32[4];
    double   f64[2];
    uint64_t u64[2];
    uint32_t u32[4];
    uint8_t  u8[16];
} MewXmmReg;

typedef struct MewGuestMem MewGuestMem;
typedef struct MewHookBridge MewHookBridge;

/* Shared CPU context passed between statically recompiled ARM64 functions and No-JIT x86_64 Mod Interpreter */
typedef struct MewX64Ctx {
    uint64_t       gpr[16];
    MewXmmReg      xmm[16];
    uint64_t       rip;
    uint64_t       rflags;
    MewGuestMem   *mem;
    MewHookBridge *hooks;
    int            fault_code;       /* 0 = OK, non-zero = trapped mod fault (Crash Sentinel) */
    char           fault_msg[160];
    uint64_t       insn_budget;      /* Max instructions per mod detour call to prevent hangs */
    uint64_t       insn_executed;
} MewX64Ctx;

typedef void (*MewLiftedFn)(MewX64Ctx *ctx);
typedef void (*MewHleThunkFn)(MewX64Ctx *ctx, void *user_data);

/* ---- Guest Virtual Memory (Preserved x86_64 ABI & Read-Only .text Mirror for AOB Scans) ---- */

typedef struct MewMemRegion {
    uint64_t guest_base;
    uint64_t size;
    uint8_t *host_ptr;
    uint32_t prot;       /* 1=R, 2=W, 4=X */
    char     label[48];
} MewMemRegion;

#define MEW_MAX_REGIONS 64

struct MewGuestMem {
    MewMemRegion regions[MEW_MAX_REGIONS];
    int          region_count;
    uint64_t     heap_cursor;
    uint64_t     mod_base_cursor;
    uint64_t     game_image_base;
    uint64_t     game_image_size;
    uint64_t     game_text_rva;
    uint64_t     game_text_size;
};

void     mew_mem_init(MewGuestMem *mem);
void     mew_mem_destroy(MewGuestMem *mem);
int      mew_mem_map(MewGuestMem *mem, uint64_t guest_base, uint64_t size, uint32_t prot, const char *label);
uint8_t *mew_mem_translate(MewGuestMem *mem, uint64_t guest_addr, size_t len, bool write);
uint64_t mew_mem_alloc_heap(MewGuestMem *mem, size_t size, size_t align);
bool     mew_mem_read(MewGuestMem *mem, uint64_t addr, void *out, size_t len);
bool     mew_mem_write(MewGuestMem *mem, uint64_t addr, const void *in, size_t len);
bool     mew_mem_load_game_pe_mirror(MewGuestMem *mem, const uint8_t *pe_bytes, size_t pe_len);

/* ---- Hook Bridge & Static-Recomp Dispatch Table (Mewjector + MinHook + VirtualProtect) ---- */

#define MEW_MAX_HOOKS 512
#define MEW_MAX_LIFTED_FNS 4096
#define MEW_MAX_HLE_THUNKS 128

typedef struct MewHookEntry {
    uint64_t    target_va;          /* Original Mewgenics.exe VA (0x140xxxxxx) */
    uint64_t    detour_guest_va;    /* Mod x86_64 detour VA (executed via No-JIT interpreter) */
    uint64_t    trampoline_va;      /* Synthetic VA passed to mod as *ppOriginal */
    MewLiftedFn original_fn;        /* Statically recompiled ARM64 function */
    bool        enabled;
    bool        in_original_call;   /* Re-entrancy guard when detour calls trampoline */
    char        mod_name[64];
    char        symbol_hint[96];
} MewHookEntry;

typedef struct MewLiftedSlot {
    uint64_t    va;
    MewLiftedFn fn;
    const char *name;
} MewLiftedSlot;

typedef struct MewHleSlot {
    uint64_t      thunk_va;
    const char   *dll_name;
    const char   *func_name;
    MewHleThunkFn fn;
    void         *user_data;
} MewHleSlot;

typedef void (*MewLogCallback)(const char *line, void *user);

struct MewHookBridge {
    MewHookEntry   hooks[MEW_MAX_HOOKS];
    int            hook_count;
    MewLiftedSlot  lifted[MEW_MAX_LIFTED_FNS];
    int            lifted_count;
    MewHleSlot     thunks[MEW_MAX_HLE_THUNKS];
    int            thunk_count;
    MewLogCallback log_cb;
    void          *log_user;
    /* Crash Sentinel counters */
    int            quarantined_count;
    char           quarantined_mods[32][64];
};

void        mew_hooks_init(MewHookBridge *hb, MewLogCallback log_cb, void *log_user);
void        mew_hooks_log(MewHookBridge *hb, const char *fmt, ...);
void        mew_hooks_register_lifted(MewHookBridge *hb, uint64_t va, MewLiftedFn fn, const char *name);
MewLiftedFn mew_hooks_find_lifted(MewHookBridge *hb, uint64_t va);
uint64_t    mew_hooks_register_hle_thunk(MewHookBridge *hb, const char *dll, const char *name, MewHleThunkFn fn, void *ud);
MewHleSlot *mew_hooks_find_hle_thunk(MewHookBridge *hb, uint64_t va);
int         mew_hooks_install(MewHookBridge *hb, uint64_t target_va, uint64_t detour_va,
                              const char *mod_name, const char *symbol_hint, uint64_t *out_trampoline);
bool        mew_hooks_set_enabled(MewHookBridge *hb, uint64_t target_va, bool enabled);
bool        mew_hooks_try_dispatch(MewX64Ctx *ctx, uint64_t target_va);
bool        mew_hooks_call_trampoline(MewX64Ctx *ctx, uint64_t trampoline_va);

/* Fast-path macro inserted at the prologue of EVERY statically recompiled game function */
#define MEW_CHECK_MOD_HOOK(va_literal, ctx_ptr) \
    do { \
        if ((ctx_ptr)->hooks && (ctx_ptr)->hooks->hook_count > 0) { \
            if (mew_hooks_try_dispatch((ctx_ptr), (va_literal))) return; \
        } \
    } while (0)

/* ---- No-JIT x86_64 Machine-Code Interpreter (for Closed-Source PC DLL Mods on iOS) ---- */

int mew_x64_exec(MewX64Ctx *ctx, uint64_t entry_va, uint64_t max_insns);

/* ---- Built-in `MewAutoFix` Mod Auto-Repair Engine ---- */

typedef struct MewAutoFixReport {
    int  data_mods_scanned;
    int  gon_typos_repaired;
    int  paths_normalized;
    int  modinfo_versions_soft_bypassed;
    int  shaders_transpiled_es300;
    int  dll_mods_scanned;
    int  dll_mods_loaded;
    int  dll_rwx_blocked;
    int  aob_exact_hits;
    int  aob_fuzzy_relocated;
    int  hooks_installed;
    int  crashes_trapped;
    char summary_log[4096];
} MewAutoFixReport;

/* Fuzzy AOB matcher: masks volatile RIP-relative disp32 / CALL rel32 operands to survive patch drift! */
uint64_t mew_autofix_find_aob(MewGuestMem *mem, const uint8_t *pattern, const uint8_t *mask,
                              size_t pat_len, bool allow_fuzzy_relocation, bool *out_was_fuzzy);

/* Load a real Windows x86_64 PE64 DLL into GuestMem, bind IAT to Mewjector/MinHook/Win32 HLE, and run DllMain via No-JIT interpreter */
int mew_autofix_load_dll_mod(MewGuestMem *mem, MewHookBridge *hb, const char *mod_name,
                             const uint8_t *dll_bytes, size_t dll_len, MewAutoFixReport *report);

/* Data Mod Auto-Fixers (GON syntax repair, Windows path normalization, GLSL 150 -> ES 3.00 / Metal shader transpilation) */
size_t mew_autofix_repair_gon_text(const char *in_src, char *out_buf, size_t out_cap, int *out_fixes);
size_t mew_autofix_transpile_shader_es300(const char *glsl150_src, const char *std_in_src,
                                          bool is_vertex, char *out_buf, size_t out_cap, bool *out_compatible);
void   mew_autofix_normalize_path(const char *win_path, char *out_posix, size_t out_cap);

/* Native C11 GPAK v1 Reader (for iOS Recomp App direct asset verification) */
typedef struct MewGpakIndexEntry {
    char     name[160];
    uint64_t offset;
    uint32_t size;
} MewGpakIndexEntry;

typedef struct MewGpakStats {
    uint32_t total_entries;
    uint32_t swf_count;
    uint32_t gon_count;
    uint32_t lvl_count;
    uint32_t shader_count;
    uint32_t audio_count;
    uint64_t total_bytes;
} MewGpakStats;

bool mew_gpak_inspect_file(const char *gpak_path, MewGpakStats *out_stats);

/* Run built-in end-to-end Recomp + MewAutoFix + No-JIT x86_64 Mod Interpreter verification (callable from Swift on iOS!) */
int mew_run_builtin_selftest(char *out_log, size_t out_log_cap);

#ifdef __cplusplus
}
#endif
