#pragma once
/*
 * Mewgenics Zero-JIT x86_64 Execution & Recompilation Runtime (mew_vm.h)
 *
 * Pure C11, ZERO JIT (no PROT_EXEC / no mprotect RWX / no dynamic codegen).
 * Works identically on Windows x64 (local bring-up & debugging), macOS arm64
 * (ASAN verification), and stock iOS 16+ arm64 without JIT entitlements.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 8 TB guest virtual address space via 2-level 64 KB page table:
 * L1 = 131,072 entries (1 MB), L2 = 1,024 pages (64 MB per L2, allocated lazily on commit!)
 * Allows Mewgenics's 2,246 x 1 GB MEM_RESERVE PoolAllocators with ZERO wasted physical RAM! */
#define MEW_VM_PAGE_SHIFT     16u
#define MEW_VM_PAGE_SIZE      (1u << MEW_VM_PAGE_SHIFT)
#define MEW_VM_PAGE_MASK      (MEW_VM_PAGE_SIZE - 1u)
#define MEW_VM_L2_BITS        10u
#define MEW_VM_L2_COUNT       (1u << MEW_VM_L2_BITS)      /* 1024 pages = 64 MB per L2 */
#define MEW_VM_L2_MASK        (MEW_VM_L2_COUNT - 1u)
#define MEW_VM_L1_COUNT       131072u                     /* 131072 * 64 MB = 8 TB */
#define MEW_VM_PAGE_COUNT     ((uint64_t)MEW_VM_L1_COUNT << MEW_VM_L2_BITS)
#define MEW_VM_MAX_ADDR       (MEW_VM_PAGE_COUNT << MEW_VM_PAGE_SHIFT)

/* Fixed Guest Virtual Memory Layout (matches Mewgenics.exe ImageBase 0x140000000!) */
#define MEW_VA_TEB_BASE       0x000100000000ULL /* Per-thread TEB/PEB/TLS */
#define MEW_VA_HLE_BASE       0x000108000000ULL /* HLE trap stubs (0x0F 0x0B id16) */
#define MEW_VA_STACK_BASE     0x000110000000ULL /* Thread stacks (4 MB each) */
#define MEW_VA_EXE_BASE       0x000140000000ULL /* Mewgenics.exe preferred ImageBase */
#define MEW_VA_DLL_BASE       0x000180000000ULL /* PC DLL Mods loaded via MewAutoFix */
#define MEW_VA_HEAP_BASE      0x000200000000ULL /* Guest Heap / VirtualAlloc arena (8 GB) */

/* RFLAGS bits */
#define MEW_FLAG_CF  (1u << 0)
#define MEW_FLAG_PF  (1u << 2)
#define MEW_FLAG_AF  (1u << 4)
#define MEW_FLAG_ZF  (1u << 6)
#define MEW_FLAG_SF  (1u << 7)
#define MEW_FLAG_DF  (1u << 10)
#define MEW_FLAG_OF  (1u << 11)

/* Register indices matching Intel encoding */
enum {
    MEW_RAX = 0, MEW_RCX = 1, MEW_RDX = 2, MEW_RBX = 3,
    MEW_RSP = 4, MEW_RBP = 5, MEW_RSI = 6, MEW_RDI = 7,
    MEW_R8  = 8, MEW_R9  = 9, MEW_R10 = 10, MEW_R11 = 11,
    MEW_R12 = 12, MEW_R13 = 13, MEW_R14 = 14, MEW_R15 = 15
};

typedef union {
    uint8_t  u8[16];
    int8_t   i8[16];
    uint16_t u16[8];
    int16_t  i16[8];
    uint32_t u32[4];
    int32_t  i32[4];
    uint64_t u64[2];
    int64_t  i64[2];
    float    f32[4];
    double   f64[2];
} MewXmm;

typedef struct MewVm MewVm;
typedef struct MewCpu MewCpu;

/* Decoded instruction cache entry (24 bytes, Zero-JIT pre-decoded representation) */
typedef struct {
    uint16_t op;       /* Internal decoded opcode enum */
    uint8_t  len;      /* Byte length of original x86_64 instruction (1..15) */
    uint8_t  opsize;   /* 1, 2, 4, 8, or 16 */
    uint8_t  reg;      /* Register operand / reg field / condition code */
    uint8_t  rm_reg;   /* Base register (0..15) or 0xFF if none / RIP-rel = 0xFE */
    uint8_t  idx_reg;  /* Index register (0..15) or 0xFF if none */
    uint8_t  flags;    /* bit0=has_mem, bit1=lock, bit2=rep, bit3=repne, bit4=seg_gs, bit5=seg_fs, bit6..7=scale */
    int32_t  disp;     /* Memory displacement or branch rel32 */
    int64_t  imm;      /* Immediate operand (or HLE id) */
} MewDecInsn;

/* Per-64KB page decoded instruction cache (allocated lazily only for executed code pages) */
typedef struct {
    MewDecInsn *slots; /* Array of 65536 entries indexed by (va & 0xFFFF); len==0 means undecoded */
} MewDecPage;

/* HLE callback function pointer */
typedef void (*MewHleFn)(MewVm *vm, MewCpu *cpu, uint32_t hle_id, void *userdata);

#define MEW_MAX_HLE_FUNCS 4096u

typedef struct {
    MewHleFn    fn;
    void       *userdata;
    const char *name;
    uint64_t    stub_va;
} MewHleEntry;

/* Runtime fault codes */
enum {
    MEW_RUN_OK          = 0,
    MEW_RUN_HALTED      = 1,
    MEW_RUN_STEP_LIMIT  = 2,
    MEW_RUN_MEM_FAULT   = -1,
    MEW_RUN_BAD_OPCODE  = -2,
    MEW_RUN_DIV_ZERO    = -3,
    MEW_RUN_UNHANDLED_HLE = -4,
    MEW_RUN_EXIT_PROC   = 3,
};

/* AOT Static Recompiler native function pointer & O(1) dispatch slot */
typedef void (*MewAotFn)(MewVm *vm, MewCpu *c);
typedef struct {
    uint64_t va;
    MewAotFn fn;
} MewAotSlot;

#define MEW_AOT_HASH_BITS 18u
#define MEW_AOT_HASH_SIZE (1u << MEW_AOT_HASH_BITS) /* 262,144 slots */
#define MEW_AOT_HASH_MASK (MEW_AOT_HASH_SIZE - 1u)

#define MEW_CPU_TLB_SIZE  1024u
#define MEW_CPU_TLB_MASK  (MEW_CPU_TLB_SIZE - 1u)

typedef struct {
    uint64_t tag;
    uint8_t *ptr;
} MewTlbEntry;

/* Per-thread CPU execution state (hot AOT fields first for single-instruction ARM64 immediate loads!) */
struct MewCpu {
    uint64_t    gpr[16];
    MewXmm      xmm[16];
    uint64_t    rip;
    uint32_t    rflags;
    uint32_t    mxcsr;
    uint64_t    gs_base;      /* Win64 TEB guest VA */
    uint64_t    fs_base;
    uint8_t    *stack_host;   /* Contiguous host backing for [stack_low, stack_low + stack_size) */
    uint64_t    stack_low;    /* Allocated stack base VA (freed on thread exit) */
    uint64_t    stack_size;
    uint64_t    tlb_epoch;
    uint64_t    insn_count;     /* Instructions executed in interpreter */
    uint64_t    aot_insn_count; /* Instructions executed in native compiled AOT C11 code */
    uint32_t    thread_id;
    uint32_t    last_error;
    int         fault_code;
    bool        stop_requested;
    uint64_t    fault_va;
    /* Per-thread 1024-entry (64 MB working set) AoS direct-mapped guest-page TLB (single ARM64 ldp!) */
    MewTlbEntry tlb[MEW_CPU_TLB_SIZE];
    char        fault_msg[256];
    uint64_t    tls_slots[128];
    uint64_t    fls_slots[128];
};

/* Platform host graphics / audio / input callbacks (Windows WGL or iOS EAGL/UIKit) */
typedef struct {
    bool (*create_window)(void *host_ctx, const char *title, int w, int h, int *out_w, int *out_h);
    bool (*create_gl_context)(void *host_ctx);
    void (*swap_buffers)(void *host_ctx);
    void (*pump_events)(void *host_ctx, MewVm *vm);
    void (*get_window_size)(void *host_ctx, int *out_w, int *out_h);
    void (*log_line)(void *host_ctx, const char *line);
    void *(*gl_get_proc)(void *host_ctx, const char *name);
    void  *host_ctx;
    bool   is_gles3;       /* true on iOS OpenGLES 3.0 -> enables live GLSL 150 -> ES 3.00 transpilation */
    uint32_t default_fbo;  /* iOS EAGLContext screen FBO ID (replaces desktop GL FBO 0!) */
} MewHostPlatform;

/* SDL3 Event Queue entry (host -> guest SDL_PollEvent) */
#define MEW_SDL_EVENT_QUEUE_CAP 512u
typedef struct {
    uint8_t raw[128];      /* Exact SDL3 SDL_Event (128 bytes) */
} MewSdlEvent;

/* Guest VirtualAlloc / Heap block metadata */
typedef struct MewAllocRec {
    uint64_t va;
    uint64_t size;
    uint32_t pages;
    uint32_t flags;
    uint8_t *contiguous_host; /* Non-NULL if all pages belong to one contiguous host buffer (e.g. thread stack) */
    struct MewAllocRec *next;
} MewAllocRec;

/* Guest .pdata runtime function table entry for Win64 unwinding */
typedef struct {
    uint32_t begin_rva;
    uint32_t end_rva;
    uint32_t unwind_rva;
} MewPdataEntry;

/* 2-level page table chunks (8 KB each, allocated lazily only for committed 64 MB regions) */
typedef struct {
    uint8_t *pages[MEW_VM_L2_COUNT];
} MewPageL2;

typedef struct {
    MewDecPage *dec[MEW_VM_L2_COUNT];
} MewDecL2;

/* Guest VA allocator hash table size (O(1) VirtualFree / free_pages!) */
#define MEW_ALLOC_BUCKETS 4096u

/* Main Zero-JIT VM instance (hot AOT fields at offset 0..127 for 1-instruction ARM64 loads!) */
struct MewVm {
    bool        quit_requested;
    int         exit_code;
    uint8_t    *exe_host;        /* Contiguous host backing for [exe_base, exe_base + exe_host_size) */
    uint64_t    exe_base;
    uint64_t    exe_size;
    uint64_t    exe_host_size;
    MewAotSlot *aot_slots;
    uint32_t    aot_fn_count;
    uint32_t    _hot_pad0;
    uint64_t    _hot_pad1;

    /* Dedicated 64-byte cacheline (offset 64) for global page-unmap TLB invalidation epoch! */
    uint64_t    tlb_epoch;
    uint64_t    _tlb_pad[7];

    MewPageL2  *l1_pages[MEW_VM_L1_COUNT];
    MewDecL2   *l1_dec[MEW_VM_L1_COUNT];
    uint64_t    committed_pages;
    uint64_t    peak_committed_pages;

    /* Guest VA allocators */
    uint64_t    heap_cursor;
    uint64_t    stack_cursor;
    uint64_t    dll_cursor;
    uint64_t    teb_cursor;
    MewAllocRec *allocs;
    MewAllocRec *alloc_buckets[MEW_ALLOC_BUCKETS];
    void        *heap_state;
    void        *free_vas;
    void        *page_quarantine[64];
    uint32_t     page_quarantine_pos;

    /* Loaded main executable info */
    uint64_t    exe_entry;
    uint32_t    pdata_rva;
    uint32_t    pdata_size;
    uint64_t    tls_raw_start;
    uint64_t    tls_raw_end;
    uint64_t    tls_index_va;
    uint64_t    tls_callbacks_va;

    /* HLE registry */
    MewHleEntry hle[MEW_MAX_HLE_FUNCS];
    uint32_t    hle_count;

    /* Paths (UTF-8 host paths) */
    char        game_dir[512];
    char        pref_dir[512];
    char        mods_dir[512];
    char        dll_mods_dir[512];
    char        exe_host_path[512];

    /* Platform callbacks */
    MewHostPlatform host;

    /* Input & SDL3 shared state */
    MewSdlEvent event_q[MEW_SDL_EVENT_QUEUE_CAP];
    uint32_t    event_head;
    uint32_t    event_tail;
    float       mouse_x;
    float       mouse_y;
    uint32_t    mouse_buttons;
    int         win_w;
    int         win_h;
    uint64_t    frame_count;
    uint64_t    draw_call_count;

    /* Opaque subsystems (Win32 handles/TLS/sync, GL state, FAudio state) */
    void       *win32_state;
    void       *gl_state;
    void       *audio_state;

    /* Mutex for multithreaded VM guest memory & HLE safety */
    void       *vm_lock;
    bool        trace_hle;
    bool        trace_insns;
};

/* ---------- VM Lifecycle & Memory API (mew_vm_mem.c) ---------- */
MewVm   *mew_vm_create(void);
void     mew_vm_destroy(MewVm *vm);
void     mew_vm_lock(MewVm *vm);
void     mew_vm_unlock(MewVm *vm);

/* Fast lock-free ARM64-safe 2-level page table lookup */
static inline uint8_t *mew_vm_get_page(const MewVm *vm, uint64_t p) {
    uint64_t l1 = p >> MEW_VM_L2_BITS;
    if (__builtin_expect(l1 >= MEW_VM_L1_COUNT, 0)) return NULL;
    MewPageL2 *t = __atomic_load_n(&vm->l1_pages[l1], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) return NULL;
    return __atomic_load_n(&t->pages[p & MEW_VM_L2_MASK], __ATOMIC_ACQUIRE);
}

static inline MewDecPage *mew_vm_get_dec_page(const MewVm *vm, uint64_t p) {
    uint64_t l1 = p >> MEW_VM_L2_BITS;
    if (__builtin_expect(l1 >= MEW_VM_L1_COUNT, 0)) return NULL;
    MewDecL2 *t = __atomic_load_n(&vm->l1_dec[l1], __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) return NULL;
    return __atomic_load_n(&t->dec[p & MEW_VM_L2_MASK], __ATOMIC_ACQUIRE);
}

uint64_t mew_vm_map_at(MewVm *vm, uint64_t va, uint64_t size, uint8_t prot);
uint64_t mew_vm_reserve_va(MewVm *vm, uint64_t size);
uint64_t mew_vm_alloc_pages(MewVm *vm, uint64_t size, uint8_t prot);
void     mew_vm_decommit_pages(MewVm *vm, uint64_t va, uint64_t size);
void     mew_vm_free_pages(MewVm *vm, uint64_t va);
uint64_t mew_vm_heap_alloc(MewVm *vm, uint64_t size, bool zero_init);
uint64_t mew_vm_heap_realloc(MewVm *vm, uint64_t va, uint64_t new_size, bool zero_init);
bool     mew_vm_heap_free(MewVm *vm, uint64_t va);
uint64_t mew_vm_heap_size(MewVm *vm, uint64_t va);
void     mew_vm_invalidate_code(MewVm *vm, uint64_t va, uint64_t size);

/* Fast guest memory accessors */
void    *mew_vm_ptr(MewVm *vm, uint64_t va);
bool     mew_vm_read(MewVm *vm, uint64_t va, void *dst, size_t n);
bool     mew_vm_write(MewVm *vm, uint64_t va, const void *src, size_t n);
bool     mew_vm_read_cstr(MewVm *vm, uint64_t va, char *buf, size_t cap);
bool     mew_vm_read_wstr_utf8(MewVm *vm, uint64_t va, char *buf, size_t cap);
uint64_t mew_vm_alloc_cstr(MewVm *vm, const char *s);
uint64_t mew_vm_alloc_wstr(MewVm *vm, const char *utf8);

/* Register an HLE stub and get its executable guest VA */
uint64_t mew_vm_register_hle(MewVm *vm, const char *name, MewHleFn fn, void *userdata);

/* Load Mewgenics.exe (PE64) into VM and wire IAT + SDL3 + FAudio HLE */
bool     mew_vm_load_exe(MewVm *vm, const char *exe_path);

/* Initialize / destroy a CPU thread context (allocates stack + Win64 TEB + TLS copy) */
bool     mew_cpu_init_thread(MewVm *vm, MewCpu *cpu, uint64_t start_rip, uint64_t arg_rcx);
bool     mew_cpu_init_worker(MewVm *vm, MewCpu *cpu, uint64_t start_rip, uint64_t arg_rcx);
void     mew_cpu_destroy_thread(MewVm *vm, MewCpu *cpu);

/* ---------- Zero-JIT x86_64 Decoder, Executor & AOT Dispatch ---------- */
bool     mew_x64_decode_one(const uint8_t *code, size_t avail, uint64_t rip, MewDecInsn *out);
int      mew_x64_run(MewVm *vm, MewCpu *cpu, uint64_t max_insns);
int      mew_x64_run_until(MewVm *vm, MewCpu *cpu, uint64_t stop_rip, uint64_t stop_rsp);
int      mew_x64_call_guest(MewVm *vm, MewCpu *cpu, uint64_t fn_va,
                            uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9,
                            uint64_t max_insns);

/* AOT native function registry (populated by static lib OR dynamic MewAotEngine.framework) */
#define MEW_AOT_HOST_API_VERSION 2u
typedef struct MewAotHostApi {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t vm_size;
    uint32_t cpu_size;
    uint32_t off_tlb_epoch;
    uint32_t off_quit_req;
    uint32_t off_exe_host;
    uint32_t off_cpu_stack_host;
    uint32_t off_cpu_tlb;
    uint32_t _pad0;
    void     (*register_fn)(MewVm *vm, uint64_t va, MewAotFn fn);
    void     (*vm_lock)(MewVm *vm);
    void     (*vm_unlock)(MewVm *vm);
    void     (*dispatch_call)(MewVm *vm, MewCpu *c, uint64_t ret_va, uint64_t ret_rsp);
    void     (*call_hle_at)(MewVm *vm, MewCpu *c, uint64_t target_va, uint64_t ret_va, uint64_t ret_rsp);
    uint8_t *(*tlb_miss)(MewVm *vm, MewCpu *c, uint64_t p);
    void     (*tlb_flush)(MewVm *vm, MewCpu *c);
    bool     (*rd_slow)(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, uint64_t *out);
    bool     (*wr_slow)(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, uint64_t v);
    bool     (*rdx_slow)(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, MewXmm *out);
    bool     (*wrx_slow)(MewVm *vm, MewCpu *c, uint64_t va, uint64_t rip, uint8_t sz, const void *src);
    uint64_t (*shift)(MewCpu *c, uint8_t kind, uint64_t a, uint32_t raw_cnt, uint8_t sz);
    uint64_t (*shld_shrd)(MewCpu *c, bool is_shld, uint64_t a, uint64_t b, uint32_t raw_cnt, uint8_t sz);
    void     (*mul)(MewCpu *c, uint64_t b, uint8_t sz);
    void     (*imul1)(MewCpu *c, uint64_t b, uint8_t sz);
    uint64_t (*imul2)(MewCpu *c, uint64_t a, uint64_t b, uint8_t sz);
    bool     (*div_u)(MewCpu *c, uint64_t b, uint8_t sz, uint64_t rip);
    bool     (*idiv_s)(MewCpu *c, uint64_t b, uint8_t sz, uint64_t rip);
    void     (*pause_fn)(void);
    void     (*cpuid_fn)(MewCpu *c);
    bool     (*movs)(MewVm *vm, MewCpu *c, uint8_t sz, bool rep);
    bool     (*stos)(MewVm *vm, MewCpu *c, uint8_t sz, bool rep);
    bool     (*lods)(MewVm *vm, MewCpu *c, uint8_t sz, bool rep);
    bool     (*cmps)(MewVm *vm, MewCpu *c, uint8_t sz, uint8_t rep_mode);
    bool     (*scas)(MewVm *vm, MewCpu *c, uint8_t sz, uint8_t rep_mode);
    void     (*pcmpstr)(MewCpu *c, const MewXmm *a, const MewXmm *b, uint8_t imm8, bool explicit_len, bool mask_out);
    bool     (*cmpxchg16b)(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t sz, bool locked);
    bool     (*xchg_mem)(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz);
    bool     (*cmpxchg_mem)(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz, bool locked);
    bool     (*xadd_mem)(MewVm *vm, MewCpu *c, uint64_t ea, uint8_t reg, uint8_t sz, bool locked);
    bool     (*bt_mem)(MewVm *vm, MewCpu *c, uint64_t ea, int64_t bit_idx, uint8_t sz, uint8_t mode, bool is_imm);
} MewAotHostApi;

typedef uint32_t (*MewAotDylibInitFn)(MewVm *vm, const MewAotHostApi *api);

void     mew_aot_fill_host_api(MewAotHostApi *api);
void     mew_aot_register_fn(MewVm *vm, uint64_t va, MewAotFn fn);
void     mew_aot_init_builtin(MewVm *vm);
void     mew_aot_dispatch_call(MewVm *vm, MewCpu *c, uint64_t ret_va, uint64_t ret_rsp);
void     mew_aot_call_hle_at(MewVm *vm, MewCpu *c, uint64_t target_va, uint64_t ret_va, uint64_t ret_rsp);

static inline MewAotFn mew_aot_lookup(const MewVm *vm, uint64_t va) {
    const MewAotSlot *tab = vm->aot_slots;
    if (__builtin_expect(!tab, 0)) return NULL;
    uint32_t idx = (uint32_t)(((va * 0x9E3779B97F4A7C15ULL) >> (64u - MEW_AOT_HASH_BITS)) & MEW_AOT_HASH_MASK);
    for (;;) {
        uint64_t k = tab[idx].va;
        if (__builtin_expect(k == va, 1)) return tab[idx].fn;
        if (k == 0) return NULL;
        idx = (idx + 1u) & MEW_AOT_HASH_MASK;
    }
}

/* ---------- Subsystems (mew_win32_hle.c & mew_sdl_gl_hle.c) ---------- */
void     mew_win32_init(MewVm *vm);
void     mew_win32_destroy(MewVm *vm);
uint64_t mew_win32_resolve_import(MewVm *vm, const char *dll_name, const char *func_name);

void     mew_sdl_gl_init(MewVm *vm);
void     mew_sdl_gl_destroy(MewVm *vm);
uint64_t mew_sdl_gl_resolve_export(MewVm *vm, const char *export_name);
uint64_t mew_gl_resolve_proc(MewVm *vm, const char *gl_name);
void     mew_sdl_push_mouse_motion(MewVm *vm, float x, float y, float dx, float dy, uint32_t buttons);
void     mew_sdl_push_mouse_button(MewVm *vm, uint8_t button, bool down, float x, float y);
void     mew_sdl_push_mouse_wheel(MewVm *vm, float dx, float dy);
void     mew_sdl_push_key(MewVm *vm, uint32_t scancode, uint32_t keycode, bool down);
void     mew_sdl_push_quit(MewVm *vm);
void     mew_sdl_push_window_resized(MewVm *vm, int w, int h);

/* Logging helper */
void     mew_vm_log(MewVm *vm, const char *fmt, ...);

#ifdef __cplusplus
}
#endif
