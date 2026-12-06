/*
 * Cross-Platform Win32, CRT, File I/O, Threading, TLS/FLS & Steamworks HLE (mew_win32_hle.c)
 *
 * Implements the ~125 Windows APIs used by Mewgenics.exe and its statically-linked MSVC CRT
 * in pure portable C11 (Windows + macOS + iOS 16+ ARM64, ZERO JIT).
 */
#include "mew_vm.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <direct.h>
#include <io.h>
#define mew_mkdir(p) _mkdir(p)
#define mew_strcasecmp _stricmp
#else
#include <dirent.h>
#include <pthread.h>
#include <strings.h>
#include <sys/time.h>
#include <unistd.h>
#define mew_mkdir(p) mkdir((p), 0755)
#define mew_strcasecmp strcasecmp
#endif

/* Win64 calling convention helper: args 1..4 in RCX, RDX, R8, R9; args 5+ at [RSP+0x28 + (n-5)*8] */
static inline uint64_t win64_arg(MewVm *vm, MewCpu *c, int idx) {
    if (idx == 0) return c->gpr[MEW_RCX];
    if (idx == 1) return c->gpr[MEW_RDX];
    if (idx == 2) return c->gpr[MEW_R8];
    if (idx == 3) return c->gpr[MEW_R9];
    uint64_t v = 0;
    mew_vm_read(vm, c->gpr[MEW_RSP] + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, &v, 8);
    return v;
}

static inline void win64_ret(MewCpu *c, uint64_t val) { c->gpr[MEW_RAX] = val; }

/* ---------- Handle Table (Files, Finders, Semaphores, Events, Threads) ---------- */
enum {
    H_NONE = 0, H_FILE, H_FIND, H_SEM, H_EVENT, H_THREAD, H_STDIO
};

#define MAX_HANDLES 1024
#define MAX_TLS_SLOTS 128

typedef struct {
    int type;
    FILE *fp;
    char path[512];
    int64_t sem_count;
    bool signaled;
    bool manual_reset;
    uint32_t exit_code;
    bool done;
    /* FindFirstFile state */
    char **find_names;
    size_t find_count;
    size_t find_idx;
    char   find_dir[512];
} MewHandle;

typedef struct {
    MewHandle handles[MAX_HANDLES];
    uint64_t  tls_vals[MAX_TLS_SLOTS];
    bool      tls_used[MAX_TLS_SLOTS];
    uint64_t  fls_vals[MAX_TLS_SLOTS];
    uint64_t  fls_cbs[MAX_TLS_SLOTS];
    bool      fls_used[MAX_TLS_SLOTS];
    uint64_t  cmdline_a;
    uint64_t  cmdline_w;
    uint64_t  env_w;
    uint64_t  steam_iface_va;
    uint64_t  steam_lang_va;
    uint64_t  steam_stub_vtable;
    char      cwd[512];
    uint64_t  start_ticks_us;
} Win32State;

static uint64_t host_time_us(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, cnt;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&cnt);
    uint64_t f = (uint64_t)freq.QuadPart;
    uint64_t t = (uint64_t)cnt.QuadPart;
    if (f == 0) return 0;
    return (t / f) * 1000000ULL + ((t % f) * 1000000ULL) / f;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
#endif
}

static uint32_t alloc_handle(Win32State *ws, int type) {
    for (uint32_t i = 16; i < MAX_HANDLES; ++i) {
        if (ws->handles[i].type == H_NONE) {
            memset(&ws->handles[i], 0, sizeof(MewHandle));
            ws->handles[i].type = type;
            return i + 0x1000u;
        }
    }
    return 0;
}

static MewHandle *get_handle(Win32State *ws, uint64_t h) {
    if (h < 0x1010u || h >= 0x1000u + MAX_HANDLES) return NULL;
    MewHandle *mh = &ws->handles[h - 0x1000u];
    return mh->type == H_NONE ? NULL : mh;
}

static void free_handle(Win32State *ws, uint64_t h) {
    MewHandle *mh = get_handle(ws, h);
    if (!mh) return;
    if (mh->type == H_FILE && mh->fp) fclose(mh->fp);
    if (mh->type == H_FIND && mh->find_names) {
        for (size_t i = 0; i < mh->find_count; ++i) free(mh->find_names[i]);
        free(mh->find_names);
    }
    memset(mh, 0, sizeof(*mh));
}

/* ---------- Windows Path -> Host Path (with APFS case-insensitive fallback!) ---------- */
static void normalize_guest_path(MewVm *vm, const char *win_path, char *out, size_t cap) {
    Win32State *ws = (Win32State *)vm->win32_state;
    const char *p = win_path;
    if (!p) { out[0] = '\0'; return; }
    if (strncmp(p, "\\\\?\\", 4) == 0) p += 4;

    char clean[512];
    size_t ci = 0;
    for (; *p && ci + 1 < sizeof(clean); ++p) {
        clean[ci++] = (*p == '\\') ? '/' : *p;
    }
    clean[ci] = '\0';

    /* Strip leading drive letter "C:/mewgenics/" or "Z:/..." -> map to game_dir or direct host path */
    if (isalpha((unsigned char)clean[0]) && clean[1] == ':') {
#ifdef _WIN32
        /* On Windows host, drive-letter paths (e.g. C:/Users/.../Temp/mew_recomp_pref/...)
           are already valid real host paths — even when creating brand-new save files/dirs! */
        snprintf(out, cap, "%s", clean);
        return;
#else
        const char *rest = clean + 2;
        while (*rest == '/') rest++;
        if (vm->game_dir[0]) snprintf(out, cap, "%s/%s", vm->game_dir, rest);
        else snprintf(out, cap, "%s", clean);
#endif
    } else if (clean[0] == '/') {
        snprintf(out, cap, "%s", clean);
    } else {
        const char *base = ws->cwd[0] ? ws->cwd : (vm->game_dir[0] ? vm->game_dir : ".");
        if (clean[0] == '.' && clean[1] == '/') {
            snprintf(out, cap, "%s/%s", base, clean + 2);
        } else {
            snprintf(out, cap, "%s/%s", base, clean);
        }
    }

#ifndef _WIN32
    /* Case-insensitive APFS component repair on iOS/macOS when exact path doesn't exist */
    struct stat st;
    if (stat(out, &st) == 0) return;
    char built[512] = {0};
    char copy[512];
    snprintf(copy, sizeof(copy), "%s", out);
    char *tok = copy;
    if (*tok == '/') { built[0] = '/'; built[1] = '\0'; tok++; }
    while (*tok) {
        char *slash = strchr(tok, '/');
        if (slash) *slash = '\0';
        if (*tok) {
            char probe[512];
            snprintf(probe, sizeof(probe), "%s%s%s", built, (built[0] && built[strlen(built)-1] != '/') ? "/" : "", tok);
            if (stat(probe, &st) == 0) {
                snprintf(built, sizeof(built), "%s", probe);
            } else {
                DIR *dir = opendir(built[0] ? built : ".");
                bool found = false;
                if (dir) {
                    struct dirent *de;
                    while ((de = readdir(dir)) != NULL) {
                        if (mew_strcasecmp(de->d_name, tok) == 0) {
                            snprintf(built, sizeof(built), "%s%s%s", built,
                                     (built[0] && built[strlen(built)-1] != '/') ? "/" : "", de->d_name);
                            found = true;
                            break;
                        }
                    }
                    closedir(dir);
                }
                if (!found) snprintf(built, sizeof(built), "%s", probe);
            }
        }
        if (!slash) break;
        tok = slash + 1;
    }
    snprintf(out, cap, "%s", built);
#endif
}

/* ---------- UTF-16 helpers ---------- */
static size_t write_utf8_as_wstr(MewVm *vm, uint64_t dst_va, size_t max_chars, const char *utf8) {
    if (!dst_va || max_chars == 0) return strlen(utf8) + 1;
    size_t o = 0;
    const uint8_t *p = (const uint8_t *)utf8;
    while (*p && o + 1 < max_chars) {
        uint32_t cp = *p++;
        if (cp >= 0xE0 && p[0] && p[1]) {
            cp = ((cp & 0x0F) << 12) | ((p[0] & 0x3F) << 6) | (p[1] & 0x3F); p += 2;
        } else if (cp >= 0xC0 && p[0]) {
            cp = ((cp & 0x1F) << 6) | (p[0] & 0x3F); p += 1;
        }
        uint16_t w = (uint16_t)cp;
        mew_vm_write(vm, dst_va + o * 2ULL, &w, 2);
        o++;
    }
    uint16_t nul = 0;
    mew_vm_write(vm, dst_va + o * 2ULL, &nul, 2);
    return o;
}

/* ---------- Win32 API Implementations ---------- */
static void hle_unimplemented(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)ud;
    mew_vm_log(vm, "[win32-stub] Unimplemented %s(rcx=0x%llx, rdx=0x%llx) -> 0",
               vm->hle[id].name, (unsigned long long)c->gpr[MEW_RCX], (unsigned long long)c->gpr[MEW_RDX]);
    win64_ret(c, 0);
}

static void hle_ret0(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, 0); }
static void hle_ret1(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, 1); }

/* Heap & Memory */
static void hle_GetProcessHeap(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, 0x10010ULL); }
static void hle_HeapAlloc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t flags = (uint32_t)win64_arg(vm, c, 1);
    uint64_t size  = win64_arg(vm, c, 2);
    win64_ret(c, mew_vm_heap_alloc(vm, size, (flags & 8u) != 0));
}
static void hle_HeapReAlloc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t flags = (uint32_t)win64_arg(vm, c, 1);
    uint64_t ptr   = win64_arg(vm, c, 2);
    uint64_t size  = win64_arg(vm, c, 3);
    win64_ret(c, mew_vm_heap_realloc(vm, ptr, size, (flags & 8u) != 0));
}
static void hle_HeapFree(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    win64_ret(c, mew_vm_heap_free(vm, win64_arg(vm, c, 2)) ? 1 : 0);
}
static void hle_HeapSize(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    win64_ret(c, mew_vm_heap_size(vm, win64_arg(vm, c, 2)));
}
static void hle_VirtualAlloc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t addr = win64_arg(vm, c, 0);
    uint64_t size = win64_arg(vm, c, 1);
    uint32_t alloc_type = (uint32_t)win64_arg(vm, c, 2);
    if (size == 0) size = MEW_VM_PAGE_SIZE;
    bool want_commit  = (alloc_type & 0x1000u) != 0; /* MEM_COMMIT */
    bool want_reserve = (alloc_type & 0x2000u) != 0; /* MEM_RESERVE */

    uint64_t res = 0;
    if (addr) {
        if (want_commit || !want_reserve) {
            if (mew_vm_map_at(vm, addr, size, 7)) {
                res = addr & ~0xFFFULL; /* Win32 MEM_COMMIT returns 4KB-aligned base */
            }
        } else {
            res = addr & ~(uint64_t)MEW_VM_PAGE_MASK;
        }
    } else {
        if (want_reserve && !want_commit) {
            /* Pure MEM_RESERVE: reserve guest VA ONLY — 0 bytes physical RAM! */
            res = mew_vm_reserve_va(vm, size);
        } else {
            res = mew_vm_alloc_pages(vm, size, 7);
        }
    }
    if (!res) {
        mew_vm_log(vm, "[win32-warn] VirtualAlloc FAILED addr=0x%llx size=0x%llx type=0x%x (committed=%llu MB)",
                   (unsigned long long)addr, (unsigned long long)size, alloc_type,
                   (unsigned long long)(vm->committed_pages * 64ULL / 1024ULL));
    }
    win64_ret(c, res);
}
static void hle_VirtualFree(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t addr = win64_arg(vm, c, 0);
    uint64_t size = win64_arg(vm, c, 1);
    uint32_t free_type = (uint32_t)win64_arg(vm, c, 2);
    if (free_type & 0x8000u) mew_vm_free_pages(vm, addr);       /* MEM_RELEASE */
    else if (free_type & 0x4000u) mew_vm_decommit_pages(vm, addr, size); /* MEM_DECOMMIT */
    win64_ret(c, 1);
}
static void hle_VirtualProtect(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t addr = win64_arg(vm, c, 0);
    uint64_t sz   = win64_arg(vm, c, 1);
    uint64_t oldp = win64_arg(vm, c, 3);
    if (oldp) { uint32_t old = 0x40; mew_vm_write(vm, oldp, &old, 4); }
    mew_vm_invalidate_code(vm, addr, sz ? sz : 4096);
    win64_ret(c, 1);
}
static void hle_GlobalAlloc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    win64_ret(c, mew_vm_heap_alloc(vm, win64_arg(vm, c, 1), true));
}
static void hle_GlobalLock(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud; win64_ret(c, win64_arg(vm, c, 0));
}
static void hle_GlobalFree(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud; mew_vm_heap_free(vm, win64_arg(vm, c, 0)); win64_ret(c, 0);
}

/* Process / Thread / Error / Pointers / Time */
static void hle_GetLastError(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, c->last_error); }
static void hle_SetLastError(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; c->last_error = (uint32_t)c->gpr[MEW_RCX]; }
static void hle_EncodeDecodePtr(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, c->gpr[MEW_RCX] ^ 0x5A5A5A5A5A5A5A5AULL); }
static void hle_GetCurrentProcess(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, 0xFFFFFFFFFFFFFFFFULL); }
static void hle_GetCurrentThread(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, 0xFFFFFFFFFFFFFFFEULL); }
static void hle_GetCurrentProcessId(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, 4242); }
static void hle_GetCurrentThreadId(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, c->thread_id); }
static void hle_ExitProcess(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    vm->exit_code = (int)c->gpr[MEW_RCX];
    vm->quit_requested = true;
    c->fault_code = MEW_RUN_EXIT_PROC;
}
static void hle_IsProcessorFeaturePresent(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t feat = (uint32_t)c->gpr[MEW_RCX];
    /* 6=SSE, 10=SSE2, 13=SSE3, 12=CMPXCHG8B, 23=FASTFAIL; say NO to AVX/AVX2(39/40)! */
    bool ok = (feat == 6 || feat == 10 || feat == 12 || feat == 13 || feat == 14 || feat == 23);
    win64_ret(c, ok ? 1 : 0);
}
static void hle_GetSystemInfo(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t p = win64_arg(vm, c, 0);
    if (!p) return;
    uint8_t si[48];
    memset(si, 0, sizeof(si));
    uint16_t arch = 9; /* PROCESSOR_ARCHITECTURE_AMD64 */
    uint32_t page_sz = 4096, ncpu = 4, gran = 65536;
    uint64_t min_app = 0x10000ULL, max_app = 0x3FFFFFFFFULL, mask = 0xFULL;
    memcpy(si + 0, &arch, 2);
    memcpy(si + 4, &page_sz, 4);
    memcpy(si + 8, &min_app, 8);
    memcpy(si + 16, &max_app, 8);
    memcpy(si + 24, &mask, 8);
    memcpy(si + 32, &ncpu, 4);
    memcpy(si + 40, &gran, 4);
    mew_vm_write(vm, p, si, sizeof(si));
}
static void hle_QueryPerformanceFrequency(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t f = 1000000ULL;
    mew_vm_write(vm, win64_arg(vm, c, 0), &f, 8);
    win64_ret(c, 1);
}
static void hle_QueryPerformanceCounter(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t t = host_time_us();
    mew_vm_write(vm, win64_arg(vm, c, 0), &t, 8);
    win64_ret(c, 1);
}
static void hle_GetSystemTimeAsFileTime(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t ft = ((uint64_t)time(NULL) + 11644473600ULL) * 10000000ULL;
    mew_vm_write(vm, win64_arg(vm, c, 0), &ft, 8);
}
static void hle_GetTickCount64(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    win64_ret(c, (host_time_us() - ws->start_ticks_us) / 1000ULL);
}
static void hle_Sleep(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t ms = (uint32_t)c->gpr[MEW_RCX];
    if (ms > 100) ms = 100;
#ifdef _WIN32
    Sleep(ms);
#else
    usleep(ms * 1000u);
#endif
}

/* TLS / FLS */
static void hle_TlsAlloc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    for (uint32_t i = 0; i < MAX_TLS_SLOTS; ++i) {
        if (!ws->tls_used[i]) { ws->tls_used[i] = true; ws->tls_vals[i] = 0; mew_vm_unlock(vm); win64_ret(c, i); return; }
    }
    mew_vm_unlock(vm);
    win64_ret(c, 0xFFFFFFFFULL);
}
static void hle_TlsGetValue(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t idx = (uint32_t)c->gpr[MEW_RCX];
    c->last_error = 0;
    win64_ret(c, (idx < MAX_TLS_SLOTS) ? c->tls_slots[idx] : 0);
}
static void hle_TlsSetValue(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t idx = (uint32_t)c->gpr[MEW_RCX];
    if (idx < MAX_TLS_SLOTS) { c->tls_slots[idx] = c->gpr[MEW_RDX]; win64_ret(c, 1); }
    else win64_ret(c, 0);
}
static void hle_TlsFree(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint32_t idx = (uint32_t)c->gpr[MEW_RCX];
    if (idx < MAX_TLS_SLOTS) { ws->tls_used[idx] = false; win64_ret(c, 1); } else win64_ret(c, 0);
}
static void hle_FlsAlloc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    for (uint32_t i = 0; i < MAX_TLS_SLOTS; ++i) {
        if (!ws->fls_used[i]) { ws->fls_used[i] = true; ws->fls_cbs[i] = c->gpr[MEW_RCX]; mew_vm_unlock(vm); win64_ret(c, i); return; }
    }
    mew_vm_unlock(vm);
    win64_ret(c, 0xFFFFFFFFULL);
}
static void hle_FlsGetValue(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t idx = (uint32_t)c->gpr[MEW_RCX];
    c->last_error = 0;
    win64_ret(c, (idx < MAX_TLS_SLOTS) ? c->fls_slots[idx] : 0);
}
static void hle_FlsSetValue(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t idx = (uint32_t)c->gpr[MEW_RCX];
    if (idx < MAX_TLS_SLOTS) { c->fls_slots[idx] = c->gpr[MEW_RDX]; win64_ret(c, 1); }
    else win64_ret(c, 0);
}
static void hle_FlsFree(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint32_t idx = (uint32_t)c->gpr[MEW_RCX];
    if (idx < MAX_TLS_SLOTS) { ws->fls_used[idx] = false; win64_ret(c, 1); } else win64_ret(c, 0);
}

/* Synchronization & InitOnce & SList & Threads */
static void hle_InitOnceBeginInitialize(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t io_va = win64_arg(vm, c, 0);
    uint64_t pend_va = win64_arg(vm, c, 2);
    uint64_t ctx_va = win64_arg(vm, c, 3);
    mew_vm_lock(vm);
    uint64_t state = 0;
    mew_vm_read(vm, io_va, &state, 8);
    uint32_t pending = 0;
    if ((state & 1ULL) == 0) {
        pending = 1;
    } else {
        pending = 0;
        if (ctx_va) { uint64_t val = state & ~3ULL; mew_vm_write(vm, ctx_va, &val, 8); }
    }
    if (pend_va) mew_vm_write(vm, pend_va, &pending, 4);
    mew_vm_unlock(vm);
    win64_ret(c, 1);
}
static void hle_InitOnceComplete(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t io_va = win64_arg(vm, c, 0);
    uint64_t ctx = win64_arg(vm, c, 2);
    uint64_t state = (ctx & ~3ULL) | 1ULL;
    mew_vm_write(vm, io_va, &state, 8);
    win64_ret(c, 1);
}
static void hle_InitializeSListHead(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint8_t z[16] = {0};
    mew_vm_write(vm, win64_arg(vm, c, 0), z, 16);
}
static void hle_CreateSemaphoreW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    uint32_t h = alloc_handle(ws, H_SEM);
    MewHandle *mh = get_handle(ws, h);
    if (mh) mh->sem_count = (int32_t)win64_arg(vm, c, 1);
    mew_vm_unlock(vm);
    win64_ret(c, h);
}
static void hle_ReleaseSemaphore(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    int32_t rel = (int32_t)win64_arg(vm, c, 1);
    uint64_t prev_va = win64_arg(vm, c, 2);
    if (mh && mh->type == H_SEM) {
        if (prev_va) { int32_t pv = (int32_t)mh->sem_count; mew_vm_write(vm, prev_va, &pv, 4); }
        mh->sem_count += rel;
        mew_vm_unlock(vm);
        win64_ret(c, 1);
        return;
    }
    mew_vm_unlock(vm);
    win64_ret(c, 1);
}
static void hle_WaitForSingleObject(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint32_t ms = (uint32_t)win64_arg(vm, c, 1);
    uint64_t deadline = (ms == 0xFFFFFFFFu) ? 0 : (host_time_us() + (uint64_t)ms * 1000ULL);
    for (;;) {
        mew_vm_lock(vm);
        MewHandle *mh = get_handle(ws, h);
        if (!mh) { mew_vm_unlock(vm); win64_ret(c, 0); return; }
        if (mh->type == H_SEM && mh->sem_count > 0) { mh->sem_count--; mew_vm_unlock(vm); win64_ret(c, 0); return; }
        if (mh->type == H_THREAD && mh->done) { mew_vm_unlock(vm); win64_ret(c, 0); return; }
        if (mh->type == H_EVENT && mh->signaled) { if (!mh->manual_reset) mh->signaled = false; mew_vm_unlock(vm); win64_ret(c, 0); return; }
        mew_vm_unlock(vm);
        if (ms == 0 || (deadline && host_time_us() >= deadline) || vm->quit_requested) {
            win64_ret(c, 0x102ULL /* WAIT_TIMEOUT */); return;
        }
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
}

typedef struct {
    MewVm *vm;
    uint64_t start_va;
    uint64_t param;
    uint32_t handle;
} ThreadArgs;

static volatile int g_active_guest_threads = 0;

#ifdef _WIN32
static DWORD WINAPI guest_thread_trampoline(LPVOID arg)
#else
static void *guest_thread_trampoline(void *arg)
#endif
{
#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
#endif
    ThreadArgs *ta = (ThreadArgs *)arg;
    MewCpu cpu;
    mew_cpu_init_worker(ta->vm, &cpu, ta->start_va, ta->param);
    mew_vm_log(ta->vm, "[thread] Worker #%u started at RIP=0x%llx param=0x%llx",
               cpu.thread_id, (unsigned long long)ta->start_va, (unsigned long long)ta->param);
    int rc = mew_x64_run(ta->vm, &cpu, 0);
    mew_vm_log(ta->vm, "[thread] Worker #%u ended rc=%d insns=%llu (AOT=%llu) RIP=0x%llx %s",
               cpu.thread_id, rc, (unsigned long long)(cpu.insn_count + cpu.aot_insn_count),
               (unsigned long long)cpu.aot_insn_count,
               (unsigned long long)cpu.rip, cpu.fault_msg);
    mew_cpu_destroy_thread(ta->vm, &cpu);
    Win32State *ws = (Win32State *)ta->vm->win32_state;
    mew_vm_lock(ta->vm);
    if (ws) {
        MewHandle *mh = get_handle(ws, ta->handle);
        if (mh) { mh->exit_code = (uint32_t)cpu.gpr[MEW_RAX]; mh->done = true; }
    }
    mew_vm_unlock(ta->vm);
    __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST);
    free(ta);
    return 0;
}

/* Non-intrusive O(1) hash lock table keyed by guest VA (16,384 slots handles all 2,246+ PoolAllocator locks!) */
#define MAX_GUEST_LOCKS 16384u
#define MAX_GUEST_LOCKS_MASK (MAX_GUEST_LOCKS - 1u)
typedef struct {
    uint64_t va; /* 0 = empty, 1 = tombstone */
    uint32_t owner_tid;
    uint32_t depth;
} GuestLockSlot;

static GuestLockSlot g_locks[MAX_GUEST_LOCKS];

static GuestLockSlot *find_or_create_lock(uint64_t va) {
    if (va < 2) return NULL;
    uint32_t h = (uint32_t)(((va >> 3) * 0x9e3779b97f4a7c15ULL) >> 50) & MAX_GUEST_LOCKS_MASK;
    GuestLockSlot *first_free = NULL;
    for (uint32_t i = 0; i < MAX_GUEST_LOCKS; ++i) {
        GuestLockSlot *s = &g_locks[(h + i) & MAX_GUEST_LOCKS_MASK];
        if (s->va == va) return s;
        if (s->va == 0) {
            GuestLockSlot *dst = first_free ? first_free : s;
            dst->va = va; dst->owner_tid = 0; dst->depth = 0;
            return dst;
        }
        if (s->va == 1 && !first_free) first_free = s;
    }
    return NULL;
}

static void hle_LockAcquire(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    if (!va) { win64_ret(c, 1); return; }
    uint32_t tid = c->thread_id;
    for (;;) {
        mew_vm_lock(vm);
        GuestLockSlot *s = find_or_create_lock(va);
        if (!s || s->owner_tid == 0 || s->owner_tid == tid) {
            if (s) { s->owner_tid = tid; s->depth++; }
            mew_vm_unlock(vm);
            win64_ret(c, 1);
            return;
        }
        mew_vm_unlock(vm);
        if (vm->quit_requested) { win64_ret(c, 0); return; }
#ifdef _WIN32
        Sleep(0);
#else
        usleep(50);
#endif
    }
}
static void hle_LockTryAcquire(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    if (!va) { win64_ret(c, 1); return; }
    uint32_t tid = c->thread_id;
    mew_vm_lock(vm);
    GuestLockSlot *s = find_or_create_lock(va);
    if (!s || s->owner_tid == 0 || s->owner_tid == tid) {
        if (s) { s->owner_tid = tid; s->depth++; }
        mew_vm_unlock(vm);
        win64_ret(c, 1);
        return;
    }
    mew_vm_unlock(vm);
    win64_ret(c, 0);
}
static void hle_LockRelease(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    if (!va) { win64_ret(c, 1); return; }
    mew_vm_lock(vm);
    GuestLockSlot *s = find_or_create_lock(va);
    if (s) {
        if (s->depth > 0) s->depth--;
        if (s->depth == 0) s->owner_tid = 0;
    }
    mew_vm_unlock(vm);
    win64_ret(c, 1);
}
static void hle_LockInit(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    mew_vm_lock(vm);
    GuestLockSlot *s = find_or_create_lock(va);
    if (s) { s->owner_tid = 0; s->depth = 0; }
    mew_vm_unlock(vm);
    win64_ret(c, 1);
}
static void hle_LockDelete(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    if (va >= 2) {
        mew_vm_lock(vm);
        uint32_t h = (uint32_t)(((va >> 3) * 0x9e3779b97f4a7c15ULL) >> 50) & MAX_GUEST_LOCKS_MASK;
        for (uint32_t i = 0; i < MAX_GUEST_LOCKS; ++i) {
            GuestLockSlot *s = &g_locks[(h + i) & MAX_GUEST_LOCKS_MASK];
            if (s->va == 0) break;
            if (s->va == va) { s->va = 1; s->owner_tid = 0; s->depth = 0; break; }
        }
        mew_vm_unlock(vm);
    }
    win64_ret(c, 1);
}
static void hle_SleepCondVarSRW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t srw = win64_arg(vm, c, 1);
    uint32_t ms = (uint32_t)win64_arg(vm, c, 2);
    /* Release SRW lock, yield briefly, reacquire */
    uint64_t saved_rcx = c->gpr[MEW_RCX];
    c->gpr[MEW_RCX] = srw;
    hle_LockRelease(vm, c, 0, NULL);
#ifdef _WIN32
    Sleep(ms == 0 ? 0 : (ms > 2 ? 2 : ms));
#else
    usleep(ms == 0 ? 50 : (ms > 2 ? 2000 : ms * 1000u));
#endif
    c->gpr[MEW_RCX] = srw;
    hle_LockAcquire(vm, c, 0, NULL);
    c->gpr[MEW_RCX] = saved_rcx;
    win64_ret(c, 1);
}
/* Thread exit & Win32 ThreadpoolWork (used by MSVC std::async / parallel asset loader) */
static void hle_ExitThread(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    c->stop_requested = true;
}
static void hle_FreeLibraryAndExitThread(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    c->stop_requested = true;
}

typedef struct {
    MewVm   *vm;
    uint64_t fn_va;
    uint64_t ctx_va;
    uint64_t work_handle;
    volatile int pending;
} TpWork;

static volatile int g_active_tp_workers = 0;

#ifdef _WIN32
static DWORD WINAPI tp_work_runner(LPVOID arg)
#else
static void *tp_work_runner(void *arg)
#endif
{
#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
#endif
    TpWork *w = (TpWork *)arg;
#ifdef _WIN32
    const int max_tp = 6;
#else
    const int max_tp = 4;
#endif
    while (g_active_tp_workers >= max_tp && !w->vm->quit_requested) {
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
    if (!w->vm->quit_requested) {
        mew_vm_lock(w->vm); g_active_tp_workers++; mew_vm_unlock(w->vm);
        MewCpu cpu;
        mew_cpu_init_worker(w->vm, &cpu, w->fn_va, 0);
        cpu.gpr[MEW_RCX] = 0;              /* PTP_CALLBACK_INSTANCE */
        cpu.gpr[MEW_RDX] = w->ctx_va;      /* PVOID Context */
        cpu.gpr[MEW_R8]  = w->work_handle; /* PTP_WORK Work */
        int tp_rc = mew_x64_run(w->vm, &cpu, 0);
        if (tp_rc != MEW_RUN_OK && tp_rc != MEW_RUN_HALTED && tp_rc != MEW_RUN_EXIT_PROC) {
            mew_vm_log(w->vm, "[thread] TPWork #%u FAULT rc=%d insns=%llu RIP=0x%llx %s",
                       cpu.thread_id, tp_rc, (unsigned long long)(cpu.insn_count + cpu.aot_insn_count),
                       (unsigned long long)cpu.rip, cpu.fault_msg);
        }
        mew_cpu_destroy_thread(w->vm, &cpu);
        mew_vm_lock(w->vm);
        g_active_tp_workers--;
        mew_vm_unlock(w->vm);
    }
    mew_vm_lock(w->vm);
    w->pending--;
    mew_vm_unlock(w->vm);
    __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST);
    return 0;
}

static void hle_CreateThreadpoolWork(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    TpWork *w = (TpWork *)calloc(1, sizeof(TpWork));
    w->vm = vm;
    w->fn_va = win64_arg(vm, c, 0);
    w->ctx_va = win64_arg(vm, c, 1);
    /* Store pointer in guest heap so handle is a valid unique 64-bit guest token */
    uint64_t h = mew_vm_heap_alloc(vm, 16, true);
    uint64_t host_ptr = (uint64_t)(uintptr_t)w;
    mew_vm_write(vm, h, &host_ptr, 8);
    w->work_handle = h;
    win64_ret(c, h);
}
static void hle_SubmitThreadpoolWork(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t host_ptr = 0;
    if (!h || !mew_vm_read(vm, h, &host_ptr, 8) || !host_ptr) return;
    TpWork *w = (TpWork *)(uintptr_t)host_ptr;
    mew_vm_lock(vm);
    w->pending++;
    mew_vm_unlock(vm);
    __atomic_add_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST);
#ifdef _WIN32
    HANDLE ht = CreateThread(NULL, 0, tp_work_runner, w, 0, NULL);
    if (ht) CloseHandle(ht);
    else { __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST); mew_vm_lock(vm); w->pending--; mew_vm_unlock(vm); }
#else
    pthread_t pt;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 4 * 1024 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int prc = pthread_create(&pt, &attr, tp_work_runner, w);
    pthread_attr_destroy(&attr);
    if (prc != 0) { __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST); mew_vm_lock(vm); w->pending--; mew_vm_unlock(vm); }
#endif
}
static void hle_WaitForThreadpoolWorkCallbacks(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t host_ptr = 0;
    if (!h || !mew_vm_read(vm, h, &host_ptr, 8) || !host_ptr) return;
    TpWork *w = (TpWork *)(uintptr_t)host_ptr;
    while (w->pending > 0 && !vm->quit_requested) {
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
}
static void hle_CloseThreadpoolWork(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t host_ptr = 0;
    if (!h || !mew_vm_read(vm, h, &host_ptr, 8) || !host_ptr) return;
    TpWork *w = (TpWork *)(uintptr_t)host_ptr;
    while (w->pending > 0 && !vm->quit_requested) {
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
    free(w);
    mew_vm_heap_free(vm, h);
}

static void hle_CreateThread(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t start_va = win64_arg(vm, c, 2);
    uint64_t param    = win64_arg(vm, c, 3);
    uint64_t tid_va   = win64_arg(vm, c, 5);
    mew_vm_lock(vm);
    uint32_t h = alloc_handle(ws, H_THREAD);
    mew_vm_unlock(vm);
    ThreadArgs *ta = (ThreadArgs *)calloc(1, sizeof(ThreadArgs));
    ta->vm = vm; ta->start_va = start_va; ta->param = param; ta->handle = h;
    if (tid_va) { uint32_t t = h; mew_vm_write(vm, tid_va, &t, 4); }
    __atomic_add_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST);
#ifdef _WIN32
    HANDLE ht = CreateThread(NULL, 0, guest_thread_trampoline, ta, 0, NULL);
    if (ht) CloseHandle(ht);
    else { __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST); free(ta); }
#else
    pthread_t pt;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 4 * 1024 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int prc = pthread_create(&pt, &attr, guest_thread_trampoline, ta);
    pthread_attr_destroy(&attr);
    if (prc != 0) { __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST); free(ta); }
#endif
    win64_ret(c, h);
}

/* Modules, CommandLine, Environment, StartupInfo */
static void hle_GetModuleHandleW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t name_va = win64_arg(vm, c, 0);
    if (!name_va) { win64_ret(c, vm->exe_base); return; }
    char name[256] = {0};
    mew_vm_read_wstr_utf8(vm, name_va, name, sizeof(name));
    if (mew_strcasecmp(name, "kernel32.dll") == 0 || mew_strcasecmp(name, "kernel32") == 0) { win64_ret(c, 0x7FF000010000ULL); return; }
    if (mew_strcasecmp(name, "opengl32.dll") == 0 || mew_strcasecmp(name, "opengl32") == 0) { win64_ret(c, 0x7FF000020000ULL); return; }
    if (mew_strcasecmp(name, "user32.dll") == 0 || mew_strcasecmp(name, "user32") == 0) { win64_ret(c, 0x7FF000030000ULL); return; }
    if (strstr(name, "Mewgenics")) { win64_ret(c, vm->exe_base); return; }
    win64_ret(c, 0);
}
static void hle_GetModuleHandleExW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t out_va = win64_arg(vm, c, 2);
    uint64_t h = vm->exe_base;
    if (out_va) mew_vm_write(vm, out_va, &h, 8);
    win64_ret(c, 1);
}
static void hle_LoadLibraryA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char name[256] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), name, sizeof(name));
    if (mew_strcasecmp(name, "opengl32.dll") == 0 || mew_strcasecmp(name, "opengl32") == 0) { win64_ret(c, 0x7FF000020000ULL); return; }
    if (mew_strcasecmp(name, "kernel32.dll") == 0) { win64_ret(c, 0x7FF000010000ULL); return; }
    win64_ret(c, 0x7FF000090000ULL);
}
static void hle_LoadLibraryW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char name[256] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), name, sizeof(name));
    if (mew_strcasecmp(name, "opengl32.dll") == 0) { win64_ret(c, 0x7FF000020000ULL); return; }
    win64_ret(c, 0x7FF000090000ULL);
}
static void hle_GetProcAddress(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t mod = win64_arg(vm, c, 0);
    uint64_t name_va = win64_arg(vm, c, 1);
    if (name_va < 0x10000ULL) { win64_ret(c, 0); return; }
    char name[192] = {0};
    mew_vm_read_cstr(vm, name_va, name, sizeof(name));
    if (mod == 0x7FF000020000ULL || strncmp(name, "gl", 2) == 0 || strncmp(name, "wgl", 3) == 0) {
        win64_ret(c, mew_gl_resolve_proc(vm, name));
        return;
    }
    /* Known optional Win32 dynamic CRT queries */
    if (strcmp(name, "FlsAlloc") == 0 || strcmp(name, "FlsGetValue") == 0 ||
        strcmp(name, "FlsSetValue") == 0 || strcmp(name, "FlsFree") == 0 ||
        strcmp(name, "InitializeCriticalSectionEx") == 0 ||
        strcmp(name, "GetLocaleInfoEx") == 0 || strcmp(name, "LCMapStringEx") == 0 ||
        strcmp(name, "CompareStringEx") == 0 || strcmp(name, "GetSystemTimePreciseAsFileTime") == 0) {
        win64_ret(c, mew_win32_resolve_import(vm, "KERNEL32.dll", name));
        return;
    }
    win64_ret(c, 0);
}
static void hle_GetModuleFileNameA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t buf = win64_arg(vm, c, 1);
    uint32_t cap = (uint32_t)win64_arg(vm, c, 2);
    char path[512];
    snprintf(path, sizeof(path), "%s\\Mewgenics.exe", vm->game_dir[0] ? vm->game_dir : ".");
    size_t n = strlen(path);
    if (n >= cap) n = cap ? cap - 1 : 0;
    if (buf && cap) { mew_vm_write(vm, buf, path, n); uint8_t z = 0; mew_vm_write(vm, buf + n, &z, 1); }
    win64_ret(c, n);
}
static void hle_GetModuleFileNameW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t buf = win64_arg(vm, c, 1);
    uint32_t cap = (uint32_t)win64_arg(vm, c, 2);
    char path[512];
    snprintf(path, sizeof(path), "%s\\Mewgenics.exe", vm->game_dir[0] ? vm->game_dir : ".");
#ifdef _WIN32
    wchar_t wbuf[512];
    int wn = MultiByteToWideChar(CP_ACP, 0, path, -1, wbuf, 512);
    if (wn > 0) {
        uint32_t n = (uint32_t)(wn - 1);
        if (cap == 0) { win64_ret(c, 0); return; }
        if (n >= cap) n = cap - 1;
        if (buf) {
            mew_vm_write(vm, buf, wbuf, (size_t)n * 2u);
            uint16_t z = 0;
            mew_vm_write(vm, buf + (uint64_t)n * 2u, &z, 2);
        }
        win64_ret(c, n);
        return;
    }
#endif
    win64_ret(c, write_utf8_as_wstr(vm, buf, cap, path));
}
static void hle_GetCommandLineA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    if (!ws->cmdline_a) ws->cmdline_a = mew_vm_alloc_cstr(vm, "\"Mewgenics.exe\"");
    win64_ret(c, ws->cmdline_a);
}
static void hle_GetCommandLineW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    if (!ws->cmdline_w) ws->cmdline_w = mew_vm_alloc_wstr(vm, "\"Mewgenics.exe\"");
    win64_ret(c, ws->cmdline_w);
}
static void hle_GetEnvironmentStringsW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    if (!ws->env_w) {
        /* Double-NUL terminated UTF-16 block: "PATH=.\0\0" */
        uint16_t env[] = {'P','A','T','H','=','.',0,0};
        ws->env_w = mew_vm_heap_alloc(vm, sizeof(env), true);
        mew_vm_write(vm, ws->env_w, env, sizeof(env));
    }
    win64_ret(c, ws->env_w);
}
static void hle_GetStartupInfoW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t p = win64_arg(vm, c, 0);
    if (!p) return;
    uint8_t si[104] = {0};
    uint32_t cb = 104;
    memcpy(si, &cb, 4);
    mew_vm_write(vm, p, si, sizeof(si));
}

/* File I/O */
static void hle_GetStdHandle(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t n = (uint32_t)c->gpr[MEW_RCX];
    if (n == (uint32_t)-10) win64_ret(c, 0x1001);
    else if (n == (uint32_t)-11) win64_ret(c, 0x1002);
    else if (n == (uint32_t)-12) win64_ret(c, 0x1003);
    else win64_ret(c, 0);
}
static void hle_GetFileType(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t h = win64_arg(vm, c, 0);
    if (h >= 0x1001 && h <= 0x1003) { win64_ret(c, 2 /* FILE_TYPE_CHAR */); return; }
    win64_ret(c, 1 /* FILE_TYPE_DISK */);
}
static void ensure_dirs_recursive(const char *dir_path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", dir_path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            if (i == 2 && tmp[1] == ':') continue; /* Windows drive root C:/ */
            tmp[i] = '\0';
            mew_mkdir(tmp);
            tmp[i] = '/';
        }
    }
    mew_mkdir(tmp);
}
static void ensure_parent_dirs(const char *file_path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", file_path);
    char *sl = strrchr(tmp, '/');
    if (sl && sl != tmp) {
        *sl = '\0';
        ensure_dirs_recursive(tmp);
    }
}
static void hle_CreateFileCommon(MewVm *vm, MewCpu *c, const char *raw_path) {
    Win32State *ws = (Win32State *)vm->win32_state;
    uint32_t access = (uint32_t)win64_arg(vm, c, 1);
    uint32_t disp   = (uint32_t)win64_arg(vm, c, 4);
    char host_path[512];
    normalize_guest_path(vm, raw_path, host_path, sizeof(host_path));

    bool want_write = (access & 0x40000000u) != 0;
    const char *mode = "rb";
    if (disp == 2 /* CREATE_ALWAYS */ || disp == 1 /* CREATE_NEW */) mode = "w+b";
    else if (disp == 4 /* OPEN_ALWAYS */) mode = want_write ? "r+b" : "rb";
    else if (disp == 5 /* TRUNCATE_EXISTING */) mode = "w+b";
    else mode = want_write ? "r+b" : "rb";

    if (want_write || disp == 1 || disp == 2 || disp == 4) {
        ensure_parent_dirs(host_path);
    }

    FILE *fp = fopen(host_path, mode);
    if (!fp && disp == 4 && want_write) fp = fopen(host_path, "w+b");
    if (!fp) {
        if (want_write) {
            mew_vm_log(vm, "[win32-file] CreateFile(write) FAILED raw='%s' host='%s' disp=%u errno=%d",
                       raw_path, host_path, disp, errno);
        }
        c->last_error = 2; /* ERROR_FILE_NOT_FOUND */
        win64_ret(c, 0xFFFFFFFFFFFFFFFFULL);
        return;
    }
    mew_vm_lock(vm);
    uint32_t h = alloc_handle(ws, H_FILE);
    MewHandle *mh = get_handle(ws, h);
    if (mh) { mh->fp = fp; snprintf(mh->path, sizeof(mh->path), "%s", host_path); }
    mew_vm_unlock(vm);
    c->last_error = 0;
    win64_ret(c, h);
}
static void hle_CreateFileA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), p, sizeof(p));
    hle_CreateFileCommon(vm, c, p);
}
static void hle_CreateFileW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    hle_CreateFileCommon(vm, c, p);
}
static void apply_overlapped_offset(MewVm *vm, FILE *fp, uint64_t ov_va) {
    if (!ov_va || !fp) return;
    uint32_t lo = 0, hi = 0;
    mew_vm_read(vm, ov_va + 16, &lo, 4);
    mew_vm_read(vm, ov_va + 20, &hi, 4);
    int64_t off = ((int64_t)hi << 32) | (int64_t)lo;
#ifdef _WIN32
    _fseeki64(fp, off, SEEK_SET);
#else
    fseeko(fp, (off_t)off, SEEK_SET);
#endif
}
static void hle_ReadFile(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t buf_va = win64_arg(vm, c, 1);
    uint32_t to_read = (uint32_t)win64_arg(vm, c, 2);
    uint64_t read_va = win64_arg(vm, c, 3);
    uint64_t ov_va   = win64_arg(vm, c, 4);
    MewHandle *mh = get_handle(ws, h);
    if (!mh || mh->type != H_FILE || !mh->fp) { win64_ret(c, 0); return; }
    if (ov_va) apply_overlapped_offset(vm, mh->fp, ov_va);
    uint8_t *tmp = (uint8_t *)malloc(to_read ? to_read : 1);
    size_t got = fread(tmp, 1, to_read, mh->fp);
    if (got > 0) mew_vm_write(vm, buf_va, tmp, got);
    free(tmp);
    if (read_va) { uint32_t g32 = (uint32_t)got; mew_vm_write(vm, read_va, &g32, 4); }
    c->last_error = 0;
    win64_ret(c, 1);
}
static void hle_WriteFile(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t buf_va = win64_arg(vm, c, 1);
    uint32_t to_write = (uint32_t)win64_arg(vm, c, 2);
    uint64_t written_va = win64_arg(vm, c, 3);
    uint64_t ov_va      = win64_arg(vm, c, 4);
    uint8_t *tmp = (uint8_t *)malloc(to_write ? to_write + 1 : 1);
    if (to_write) mew_vm_read(vm, buf_va, tmp, to_write);
    tmp[to_write] = '\0';
    if (h == 0x1002 || h == 0x1003) {
        if (to_write) mew_vm_log(vm, "[stdout] %.*s", (int)to_write, (char *)tmp);
        free(tmp);
        if (written_va) mew_vm_write(vm, written_va, &to_write, 4);
        win64_ret(c, 1); return;
    }
    MewHandle *mh = get_handle(ws, h);
    if (!mh || mh->type != H_FILE || !mh->fp) { free(tmp); win64_ret(c, 0); return; }
    if (ov_va) apply_overlapped_offset(vm, mh->fp, ov_va);
    size_t put = fwrite(tmp, 1, to_write, mh->fp);
    free(tmp);
    if (written_va) { uint32_t p32 = (uint32_t)put; mew_vm_write(vm, written_va, &p32, 4); }
    c->last_error = 0;
    win64_ret(c, 1);
}
static void hle_SetFilePointerEx(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    int64_t dist = (int64_t)win64_arg(vm, c, 1);
    uint64_t out_va = win64_arg(vm, c, 2);
    uint32_t method = (uint32_t)win64_arg(vm, c, 3);
    if (!mh || mh->type != H_FILE || !mh->fp) { win64_ret(c, 0); return; }
    int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
#ifdef _WIN32
    _fseeki64(mh->fp, dist, whence);
    int64_t pos = _ftelli64(mh->fp);
#else
    fseeko(mh->fp, (off_t)dist, whence);
    int64_t pos = (int64_t)ftello(mh->fp);
#endif
    if (out_va) mew_vm_write(vm, out_va, &pos, 8);
    win64_ret(c, 1);
}
static void hle_GetFileSizeEx(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    uint64_t out_va = win64_arg(vm, c, 1);
    if (!mh || mh->type != H_FILE || !mh->fp) { win64_ret(c, 0); return; }
#ifdef _WIN32
    int64_t cur = _ftelli64(mh->fp); _fseeki64(mh->fp, 0, SEEK_END);
    int64_t sz = _ftelli64(mh->fp); _fseeki64(mh->fp, cur, SEEK_SET);
#else
    off_t cur = ftello(mh->fp); fseeko(mh->fp, 0, SEEK_END);
    int64_t sz = (int64_t)ftello(mh->fp); fseeko(mh->fp, cur, SEEK_SET);
#endif
    if (out_va) mew_vm_write(vm, out_va, &sz, 8);
    win64_ret(c, 1);
}
static void hle_FlushFileBuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    if (mh && mh->type == H_FILE && mh->fp) fflush(mh->fp);
    win64_ret(c, 1);
}
static void hle_CloseHandle(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    free_handle(ws, win64_arg(vm, c, 0));
    mew_vm_unlock(vm);
    win64_ret(c, 1);
}
static void hle_GetFileAttributesW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0}, hp[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    normalize_guest_path(vm, p, hp, sizeof(hp));
    struct stat st;
    if (stat(hp, &st) != 0) { c->last_error = 2; win64_ret(c, 0xFFFFFFFFULL); return; }
    win64_ret(c, (st.st_mode & S_IFDIR) ? 0x10 : 0x80);
}
static void hle_GetFileAttributesExW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0}, hp[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    uint64_t dst = win64_arg(vm, c, 2);
    normalize_guest_path(vm, p, hp, sizeof(hp));
    struct stat st;
    if (stat(hp, &st) != 0) { c->last_error = 2; win64_ret(c, 0); return; }
    uint8_t info[36] = {0};
    uint32_t attr = (st.st_mode & S_IFDIR) ? 0x10u : 0x80u;
    uint64_t ft = ((uint64_t)st.st_mtime + 11644473600ULL) * 10000000ULL;
    uint64_t sz = (uint64_t)st.st_size;
    uint32_t sz_hi = (uint32_t)(sz >> 32), sz_lo = (uint32_t)(sz & 0xFFFFFFFFu);
    memcpy(info + 0, &attr, 4);
    memcpy(info + 4, &ft, 8); memcpy(info + 12, &ft, 8); memcpy(info + 20, &ft, 8);
    memcpy(info + 28, &sz_hi, 4); memcpy(info + 32, &sz_lo, 4);
    if (dst) mew_vm_write(vm, dst, info, sizeof(info));
    c->last_error = 0;
    win64_ret(c, 1);
}
static void hle_FindFirstFileExW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    c->last_error = 2;
    win64_ret(c, 0xFFFFFFFFFFFFFFFFULL);
}
static void hle_CreateDirectoryW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0}, hp[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    normalize_guest_path(vm, p, hp, sizeof(hp));
    ensure_dirs_recursive(hp);
    c->last_error = 0;
    win64_ret(c, 1);
}
/* Complete SQLite3 + std::filesystem Win32 File & Path APIs */
static void hle_GetFullPathNameW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char raw[512] = {0}, hp[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), raw, sizeof(raw));
    uint32_t cap = (uint32_t)win64_arg(vm, c, 1);
    uint64_t dst = win64_arg(vm, c, 2);
    uint64_t file_part_ptr = win64_arg(vm, c, 3);
    normalize_guest_path(vm, raw, hp, sizeof(hp));
    size_t need = write_utf8_as_wstr(vm, 0, 0, hp); /* includes NUL */
    if (!dst || cap < (uint32_t)need) {
        win64_ret(c, need);
        return;
    }
    size_t written = write_utf8_as_wstr(vm, dst, cap, hp);
    if (file_part_ptr) {
        const char *sl = strrchr(hp, '/');
        uint64_t fp = (sl && sl[1]) ? (dst + (uint64_t)(sl - hp + 1) * 2ULL) : 0;
        mew_vm_write(vm, file_part_ptr, &fp, 8);
    }
    c->last_error = 0;
    win64_ret(c, written);
}
static void hle_GetFullPathNameA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char raw[512] = {0}, hp[512] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), raw, sizeof(raw));
    uint32_t cap = (uint32_t)win64_arg(vm, c, 1);
    uint64_t dst = win64_arg(vm, c, 2);
    uint64_t file_part_ptr = win64_arg(vm, c, 3);
    normalize_guest_path(vm, raw, hp, sizeof(hp));
    size_t len = strlen(hp);
    if (!dst || cap < (uint32_t)(len + 1)) { win64_ret(c, len + 1); return; }
    mew_vm_write(vm, dst, hp, len + 1);
    if (file_part_ptr) {
        const char *sl = strrchr(hp, '/');
        uint64_t fp = (sl && sl[1]) ? (dst + (uint64_t)(sl - hp + 1)) : 0;
        mew_vm_write(vm, file_part_ptr, &fp, 8);
    }
    c->last_error = 0;
    win64_ret(c, len);
}
static void hle_GetCurrentDirectoryW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t cap = (uint32_t)win64_arg(vm, c, 0);
    uint64_t dst = win64_arg(vm, c, 1);
    const char *dir = vm->game_dir[0] ? vm->game_dir : ".";
    size_t need = write_utf8_as_wstr(vm, 0, 0, dir);
    if (!dst || cap < (uint32_t)need) { win64_ret(c, need); return; }
    win64_ret(c, write_utf8_as_wstr(vm, dst, cap, dir));
}
static void hle_GetTempPathW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t cap = (uint32_t)win64_arg(vm, c, 0);
    uint64_t dst = win64_arg(vm, c, 1);
    char dir[520];
    snprintf(dir, sizeof(dir), "%s/", vm->pref_dir[0] ? vm->pref_dir : (vm->game_dir[0] ? vm->game_dir : "."));
    size_t need = write_utf8_as_wstr(vm, 0, 0, dir);
    if (!dst || cap < (uint32_t)need) { win64_ret(c, need); return; }
    win64_ret(c, write_utf8_as_wstr(vm, dst, cap, dir));
}
static void hle_GetTempPathA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t cap = (uint32_t)win64_arg(vm, c, 0);
    uint64_t dst = win64_arg(vm, c, 1);
    char dir[520];
    snprintf(dir, sizeof(dir), "%s/", vm->pref_dir[0] ? vm->pref_dir : (vm->game_dir[0] ? vm->game_dir : "."));
    size_t len = strlen(dir);
    if (!dst || cap < (uint32_t)(len + 1)) { win64_ret(c, len + 1); return; }
    mew_vm_write(vm, dst, dir, len + 1);
    win64_ret(c, len);
}
static void hle_GetFileAttributesA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0}, hp[512] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), p, sizeof(p));
    normalize_guest_path(vm, p, hp, sizeof(hp));
    struct stat st;
    if (stat(hp, &st) != 0) { c->last_error = 2; win64_ret(c, 0xFFFFFFFFULL); return; }
    win64_ret(c, (st.st_mode & S_IFDIR) ? 0x10 : 0x80);
}
static void hle_DeleteFileW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0}, hp[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    normalize_guest_path(vm, p, hp, sizeof(hp));
    int ok = (remove(hp) == 0);
    if (!ok) c->last_error = 2;
    win64_ret(c, ok ? 1 : 0);
}
static void hle_DeleteFileA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0}, hp[512] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), p, sizeof(p));
    normalize_guest_path(vm, p, hp, sizeof(hp));
    int ok = (remove(hp) == 0);
    if (!ok) c->last_error = 2;
    win64_ret(c, ok ? 1 : 0);
}
static void hle_MoveFileExW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p1[512] = {0}, p2[512] = {0}, hp1[512] = {0}, hp2[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p1, sizeof(p1));
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 1), p2, sizeof(p2));
    normalize_guest_path(vm, p1, hp1, sizeof(hp1));
    normalize_guest_path(vm, p2, hp2, sizeof(hp2));
    remove(hp2);
    win64_ret(c, rename(hp1, hp2) == 0 ? 1 : 0);
}
static void hle_GetFileSize(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    uint64_t hi_va = win64_arg(vm, c, 1);
    if (!mh || mh->type != H_FILE || !mh->fp) { win64_ret(c, 0xFFFFFFFFULL); return; }
#ifdef _WIN32
    int64_t cur = _ftelli64(mh->fp); _fseeki64(mh->fp, 0, SEEK_END);
    int64_t sz = _ftelli64(mh->fp); _fseeki64(mh->fp, cur, SEEK_SET);
#else
    off_t cur = ftello(mh->fp); fseeko(mh->fp, 0, SEEK_END);
    int64_t sz = (int64_t)ftello(mh->fp); fseeko(mh->fp, cur, SEEK_SET);
#endif
    if (hi_va) { uint32_t hi = (uint32_t)((uint64_t)sz >> 32); mew_vm_write(vm, hi_va, &hi, 4); }
    win64_ret(c, (uint32_t)sz);
}
static void hle_SetFilePointer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    int32_t lo = (int32_t)win64_arg(vm, c, 1);
    uint64_t hi_va = win64_arg(vm, c, 2);
    uint32_t method = (uint32_t)win64_arg(vm, c, 3);
    if (!mh || mh->type != H_FILE || !mh->fp) { win64_ret(c, 0xFFFFFFFFULL); return; }
    int64_t dist = lo;
    if (hi_va) {
        int32_t hi = 0; mew_vm_read(vm, hi_va, &hi, 4);
        dist = ((int64_t)hi << 32) | (uint32_t)lo;
    }
    int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
#ifdef _WIN32
    _fseeki64(mh->fp, dist, whence);
    int64_t pos = _ftelli64(mh->fp);
#else
    fseeko(mh->fp, (off_t)dist, whence);
    int64_t pos = (int64_t)ftello(mh->fp);
#endif
    if (hi_va) { int32_t nhi = (int32_t)(pos >> 32); mew_vm_write(vm, hi_va, &nhi, 4); }
    c->last_error = 0;
    win64_ret(c, (uint32_t)pos);
}
static void hle_SetEndOfFile(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    if (!mh || mh->type != H_FILE || !mh->fp) { win64_ret(c, 0); return; }
    fflush(mh->fp);
#ifdef _WIN32
    int64_t pos = _ftelli64(mh->fp);
    int ok = (_chsize_s(_fileno(mh->fp), pos) == 0);
#else
    off_t pos = ftello(mh->fp);
    int ok = (ftruncate(fileno(mh->fp), pos) == 0);
#endif
    win64_ret(c, ok ? 1 : 0);
}
static void hle_GetDiskFreeSpace(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t p_spc = win64_arg(vm, c, 1), p_bps = win64_arg(vm, c, 2),
             p_free = win64_arg(vm, c, 3), p_tot = win64_arg(vm, c, 4);
    uint32_t spc = 1, bps = 4096, free_c = 1048576, tot_c = 2097152;
    if (p_spc) mew_vm_write(vm, p_spc, &spc, 4);
    if (p_bps) mew_vm_write(vm, p_bps, &bps, 4);
    if (p_free) mew_vm_write(vm, p_free, &free_c, 4);
    if (p_tot) mew_vm_write(vm, p_tot, &tot_c, 4);
    win64_ret(c, 1);
}
static void hle_GetSystemTime(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t dst = win64_arg(vm, c, 0);
    if (!dst) return;
    time_t now = time(NULL);
    struct tm *t = gmtime(&now);
    uint16_t st[8] = {
        (uint16_t)(t ? t->tm_year + 1900 : 2026), (uint16_t)(t ? t->tm_mon + 1 : 1),
        (uint16_t)(t ? t->tm_wday : 0), (uint16_t)(t ? t->tm_mday : 1),
        (uint16_t)(t ? t->tm_hour : 0), (uint16_t)(t ? t->tm_min : 0),
        (uint16_t)(t ? t->tm_sec : 0), 0
    };
    mew_vm_write(vm, dst, st, sizeof(st));
}
static void hle_GlobalMemoryStatusEx(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t dst = win64_arg(vm, c, 0);
    if (!dst) { win64_ret(c, 0); return; }
    uint8_t ms[64] = {0};
    uint32_t len = 64, load = 30;
    uint64_t tot = 4ULL << 30, avail = 2ULL << 30, virt = 128ULL << 30;
    memcpy(ms + 0, &len, 4); memcpy(ms + 4, &load, 4);
    memcpy(ms + 8, &tot, 8); memcpy(ms + 16, &avail, 8);
    memcpy(ms + 24, &tot, 8); memcpy(ms + 32, &avail, 8);
    memcpy(ms + 40, &virt, 8); memcpy(ms + 48, &virt, 8);
    mew_vm_write(vm, dst, ms, sizeof(ms));
    win64_ret(c, 1);
}
static void hle_CreateEventW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    uint32_t h = alloc_handle(ws, H_EVENT);
    MewHandle *mh = get_handle(ws, h);
    if (mh) { mh->manual_reset = win64_arg(vm, c, 1) != 0; mh->signaled = win64_arg(vm, c, 2) != 0; }
    mew_vm_unlock(vm);
    win64_ret(c, h);
}
static void hle_SetEvent(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    if (mh && mh->type == H_EVENT) mh->signaled = true;
    mew_vm_unlock(vm);
    win64_ret(c, 1);
}
static void hle_ResetEvent(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    mew_vm_lock(vm);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    if (mh && mh->type == H_EVENT) mh->signaled = false;
    mew_vm_unlock(vm);
    win64_ret(c, 1);
}
static void hle_GetExitCodeThread(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t out_va = win64_arg(vm, c, 1);
    mew_vm_lock(vm);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    uint32_t ec = (mh && mh->type == H_THREAD) ? (mh->done ? mh->exit_code : 259u /* STILL_ACTIVE */) : 0u;
    mew_vm_unlock(vm);
    if (out_va) mew_vm_write(vm, out_va, &ec, 4);
    win64_ret(c, 1);
}
static void hle_FormatMessageW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t flags = (uint32_t)win64_arg(vm, c, 0);
    uint64_t buf_va = win64_arg(vm, c, 4);
    uint32_t nsize = (uint32_t)win64_arg(vm, c, 5);
    const char *msg = "Win32 error";
    if (flags & 0x100u /* FORMAT_MESSAGE_ALLOCATE_BUFFER */) {
        uint64_t s = mew_vm_alloc_wstr(vm, msg);
        if (buf_va) mew_vm_write(vm, buf_va, &s, 8);
        win64_ret(c, strlen(msg));
        return;
    }
    if (buf_va && nsize > 0) win64_ret(c, write_utf8_as_wstr(vm, buf_va, nsize, msg));
    else win64_ret(c, 0);
}
static void hle_OutputDebugStringA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char s[512] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), s, sizeof(s));
    if (s[0]) mew_vm_log(vm, "[debug] %s", s);
}

/* String / Codepage / Locale */
static void hle_MultiByteToWideChar(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t src_va = win64_arg(vm, c, 2);
    int32_t  src_n  = (int32_t)win64_arg(vm, c, 3);
    uint64_t dst_va = win64_arg(vm, c, 4);
    int32_t  dst_n  = (int32_t)win64_arg(vm, c, 5);
    if (!src_va) { win64_ret(c, 0); return; }
    size_t slen = (src_n < 0) ? 0 : (size_t)src_n;
    char stack_buf[1024];
    char *buf = stack_buf;
    if (src_n < 0) {
        mew_vm_read_cstr(vm, src_va, stack_buf, sizeof(stack_buf));
        slen = strlen(stack_buf) + 1;
    } else {
        if (slen >= sizeof(stack_buf)) buf = (char *)malloc(slen + 1);
        mew_vm_read(vm, src_va, buf, slen);
        buf[slen] = '\0';
    }
    size_t out_cnt = 0;
    const uint8_t *p = (const uint8_t *)buf;
    const uint8_t *end = p + slen;
    while (p < end) {
        uint32_t cp = *p++;
        if (cp >= 0xE0 && p + 1 < end) { cp = ((cp & 0x0F)<<12)|((p[0]&0x3F)<<6)|(p[1]&0x3F); p += 2; }
        else if (cp >= 0xC0 && p < end) { cp = ((cp & 0x1F)<<6)|(p[0]&0x3F); p += 1; }
        if (dst_va && dst_n > 0 && (int32_t)out_cnt < dst_n) {
            uint16_t w = (uint16_t)cp;
            mew_vm_write(vm, dst_va + out_cnt * 2ULL, &w, 2);
        }
        out_cnt++;
    }
    if (buf != stack_buf) free(buf);
    win64_ret(c, out_cnt);
}
static void hle_WideCharToMultiByte(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t src_va = win64_arg(vm, c, 2);
    int32_t  src_n  = (int32_t)win64_arg(vm, c, 3);
    uint64_t dst_va = win64_arg(vm, c, 4);
    int32_t  dst_n  = (int32_t)win64_arg(vm, c, 5);
    if (!src_va) { win64_ret(c, 0); return; }
    size_t out_cnt = 0;
    for (int32_t i = 0; src_n < 0 || i < src_n; ++i) {
        uint16_t w = 0;
        if (!mew_vm_read(vm, src_va + (uint64_t)i * 2ULL, &w, 2)) break;
        uint8_t utf[4]; size_t ulen = 0;
        if (w < 0x80) { utf[0] = (uint8_t)w; ulen = 1; }
        else if (w < 0x800) { utf[0] = (uint8_t)(0xC0|(w>>6)); utf[1] = (uint8_t)(0x80|(w&0x3F)); ulen = 2; }
        else { utf[0] = (uint8_t)(0xE0|(w>>12)); utf[1] = (uint8_t)(0x80|((w>>6)&0x3F)); utf[2] = (uint8_t)(0x80|(w&0x3F)); ulen = 3; }
        if (dst_va && dst_n > 0) {
            for (size_t k = 0; k < ulen && (int32_t)(out_cnt + k) < dst_n; ++k)
                mew_vm_write(vm, dst_va + out_cnt + k, &utf[k], 1);
        }
        out_cnt += ulen;
        if (src_n < 0 && w == 0) break;
    }
    win64_ret(c, out_cnt);
}
static void hle_GetACP(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; win64_ret(c, 65001); }
static void hle_GetCPInfo(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t p = win64_arg(vm, c, 1);
    uint8_t info[20] = {0};
    uint32_t max_ch = 1;
    memcpy(info, &max_ch, 4); info[4] = '?';
    if (p) mew_vm_write(vm, p, info, sizeof(info));
    win64_ret(c, 1);
}
static void hle_GetStringTypeW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t src = win64_arg(vm, c, 1);
    int32_t n = (int32_t)win64_arg(vm, c, 2);
    uint64_t dst = win64_arg(vm, c, 3);
    if (n < 0) n = 0;
    for (int32_t i = 0; i < n; ++i) {
        uint16_t w = 0, t = 0;
        mew_vm_read(vm, src + (uint64_t)i * 2ULL, &w, 2);
        if (w < 128) {
            if (isupper(w)) t |= 0x0001;
            if (islower(w)) t |= 0x0002;
            if (isdigit(w)) t |= 0x0004;
            if (isspace(w)) t |= 0x0008;
            if (ispunct(w)) t |= 0x0010;
            if (iscntrl(w)) t |= 0x0020;
            if (w == ' ' || w == '\t') t |= 0x0040;
            if (isxdigit(w)) t |= 0x0080;
            if (isalpha(w)) t |= 0x0100;
        }
        mew_vm_write(vm, dst + (uint64_t)i * 2ULL, &t, 2);
    }
    win64_ret(c, 1);
}
static void hle_LCMapStringW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t flags = (uint32_t)win64_arg(vm, c, 1);
    uint64_t src = win64_arg(vm, c, 2);
    int32_t  sn  = (int32_t)win64_arg(vm, c, 3);
    uint64_t dst = win64_arg(vm, c, 4);
    int32_t  dn  = (int32_t)win64_arg(vm, c, 5);
    int32_t cnt = 0;
    for (int32_t i = 0; sn < 0 || i < sn; ++i) {
        uint16_t w = 0; mew_vm_read(vm, src + (uint64_t)i * 2ULL, &w, 2);
        uint16_t o = w;
        if ((flags & 0x100u) && w < 128) o = (uint16_t)tolower(w);
        if ((flags & 0x200u) && w < 128) o = (uint16_t)toupper(w);
        if (dst && dn > 0 && cnt < dn) mew_vm_write(vm, dst + (uint64_t)cnt * 2ULL, &o, 2);
        cnt++;
        if (sn < 0 && w == 0) break;
    }
    win64_ret(c, (uint64_t)cnt);
}
static void hle_CompareStringW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t s1 = win64_arg(vm, c, 2); int32_t n1 = (int32_t)win64_arg(vm, c, 3);
    uint64_t s2 = win64_arg(vm, c, 4); int32_t n2 = (int32_t)win64_arg(vm, c, 5);
    for (int32_t i = 0; ; ++i) {
        bool e1 = (n1 >= 0 && i >= n1), e2 = (n2 >= 0 && i >= n2);
        uint16_t c1 = 0, c2 = 0;
        if (!e1) { mew_vm_read(vm, s1 + (uint64_t)i*2ULL, &c1, 2); if (n1 < 0 && c1 == 0) e1 = true; }
        if (!e2) { mew_vm_read(vm, s2 + (uint64_t)i*2ULL, &c2, 2); if (n2 < 0 && c2 == 0) e2 = true; }
        if (e1 && e2) { win64_ret(c, 2 /* CSTR_EQUAL */); return; }
        if (e1) { win64_ret(c, 1 /* CSTR_LESS_THAN */); return; }
        if (e2) { win64_ret(c, 3 /* CSTR_GREATER_THAN */); return; }
        if (c1 < c2) { win64_ret(c, 1); return; }
        if (c1 > c2) { win64_ret(c, 3); return; }
    }
}

/* Win64 SEH / .pdata Runtime Function Lookup */
static void hle_RtlLookupFunctionEntry(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t pc = win64_arg(vm, c, 0);
    uint64_t out_base = win64_arg(vm, c, 1);
    if (out_base) mew_vm_write(vm, out_base, &vm->exe_base, 8);
    if (pc < vm->exe_base || pc >= vm->exe_base + vm->exe_size || !vm->pdata_rva) { win64_ret(c, 0); return; }
    uint32_t rva = (uint32_t)(pc - vm->exe_base);
    uint32_t n = vm->pdata_size / 12u;
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        uint64_t eva = vm->exe_base + vm->pdata_rva + (uint64_t)mid * 12ULL;
        MewPdataEntry e;
        mew_vm_read(vm, eva, &e, sizeof(e));
        if (rva < e.begin_rva) hi = mid;
        else if (rva >= e.end_rva) lo = mid + 1;
        else { win64_ret(c, eva); return; }
    }
    win64_ret(c, 0);
}
static void hle_RtlPcToFileHeader(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t pc = win64_arg(vm, c, 0);
    uint64_t out = win64_arg(vm, c, 1);
    uint64_t b = (pc >= vm->exe_base && pc < vm->exe_base + vm->exe_size) ? vm->exe_base : 0;
    if (out) mew_vm_write(vm, out, &b, 8);
    win64_ret(c, b);
}
static void hle_RaiseException(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t code = (uint32_t)win64_arg(vm, c, 0);
    mew_vm_log(vm, "[win32] RaiseException(code=0x%08x) at RIP=0x%llx RSP=0x%llx",
               code, (unsigned long long)c->rip, (unsigned long long)c->gpr[MEW_RSP]);
}

/* Steamworks Clean HLE (steam_api64.dll — all 7 imports!) */
static void hle_steam_vmethod(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id;
    Win32State *ws = (Win32State *)vm->win32_state;
    uintptr_t slot = (uintptr_t)ud;
    /* Slot 2 on ISteamUser = CSteamID GetSteamID() (MSVC x64 hidden sret in RDX, returns RDX in RAX!) */
    if (slot == 2) {
        uint64_t out_ptr = c->gpr[MEW_RDX];
        uint64_t steam_id = 76561198000068606ULL;
        if (out_ptr >= 0x10000ULL && mew_vm_ptr(vm, out_ptr)) {
            mew_vm_write(vm, out_ptr, &steam_id, 8);
            win64_ret(c, out_ptr);
        } else {
            win64_ret(c, steam_id);
        }
        return;
    }
    /* Slot 4 on ISteamApps = GetCurrentGameLanguage(), Slot 0/12 = persona/lang string getters */
    if (slot == 4 || slot == 12 || slot == 0) {
        win64_ret(c, ws->steam_lang_va);
        return;
    }
    win64_ret(c, 0);
}
static void ensure_steam_object(MewVm *vm) {
    Win32State *ws = (Win32State *)vm->win32_state;
    if (ws->steam_iface_va) return;
    ws->steam_lang_va = mew_vm_alloc_cstr(vm, "brazilian"); /* Matches loose CN CSV patch! */
    ws->steam_stub_vtable = mew_vm_heap_alloc(vm, 128 * 8, true);
    for (uint32_t i = 0; i < 128; ++i) {
        char nm[48];
        snprintf(nm, sizeof(nm), "SteamIface::vfn_%u", i);
        uint64_t fn = mew_vm_register_hle(vm, nm, hle_steam_vmethod, (void *)(uintptr_t)i);
        mew_vm_write(vm, ws->steam_stub_vtable + (uint64_t)i * 8ULL, &fn, 8);
    }
    ws->steam_iface_va = mew_vm_heap_alloc(vm, 64, true);
    mew_vm_write(vm, ws->steam_iface_va, &ws->steam_stub_vtable, 8);
}
static void hle_SteamInternal_ContextInit(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    ensure_steam_object(vm);
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t ctx = win64_arg(vm, c, 0);
    /* Context struct layout: [0]=init_fn, [8]=counter, [16..]=interface pointers */
    if (ctx) {
        uint64_t one = 1;
        mew_vm_write(vm, ctx + 8, &one, 8);
        for (int i = 0; i < 8; ++i) mew_vm_write(vm, ctx + 16 + (uint64_t)i * 8ULL, &ws->steam_iface_va, 8);
        win64_ret(c, ctx + 16);
    } else {
        win64_ret(c, ws->steam_iface_va);
    }
}
static void hle_SteamInternal_FindOrCreateUserInterface(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    ensure_steam_object(vm);
    win64_ret(c, ((Win32State *)vm->win32_state)->steam_iface_va);
}

/* ---------- Subsystem Init / Destroy & Import Resolver ---------- */
void mew_win32_init(MewVm *vm) {
    memset(g_locks, 0, sizeof(g_locks));
    g_active_tp_workers = 0;
    g_active_guest_threads = 0;
    Win32State *ws = (Win32State *)calloc(1, sizeof(Win32State));
    ws->start_ticks_us = host_time_us();
    vm->win32_state = ws;
}

void mew_win32_destroy(MewVm *vm) {
    vm->quit_requested = true;
    for (int i = 0; i < 500 && __atomic_load_n(&g_active_guest_threads, __ATOMIC_SEQ_CST) > 0; ++i) {
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
    Win32State *ws = (Win32State *)vm->win32_state;
    if (!ws) return;
    for (uint32_t i = 16; i < MAX_HANDLES; ++i) free_handle(ws, i + 0x1000u);
    free(ws);
    vm->win32_state = NULL;
}

uint64_t mew_win32_resolve_import(MewVm *vm, const char *dll_name, const char *fn) {
    if (!dll_name || !fn) return 0;

    /* Route OpenGL32.dll straight to mew_sdl_gl_hle.c! */
    if (mew_strcasecmp(dll_name, "OPENGL32.dll") == 0) {
        return mew_gl_resolve_proc(vm, fn);
    }

    char full[256];
    snprintf(full, sizeof(full), "%s!%s", dll_name, fn);

    /* Steamworks */
    if (mew_strcasecmp(dll_name, "steam_api64.dll") == 0) {
        if (strcmp(fn, "SteamInternal_SteamAPI_Init") == 0) return mew_vm_register_hle(vm, full, hle_ret0, NULL);
        if (strcmp(fn, "SteamAPI_RestartAppIfNecessary") == 0) return mew_vm_register_hle(vm, full, hle_ret0, NULL);
        if (strcmp(fn, "SteamAPI_GetHSteamUser") == 0) return mew_vm_register_hle(vm, full, hle_ret1, NULL);
        if (strcmp(fn, "SteamInternal_ContextInit") == 0) return mew_vm_register_hle(vm, full, hle_SteamInternal_ContextInit, NULL);
        if (strcmp(fn, "SteamInternal_FindOrCreateUserInterface") == 0) return mew_vm_register_hle(vm, full, hle_SteamInternal_FindOrCreateUserInterface, NULL);
        return mew_vm_register_hle(vm, full, hle_ret0, NULL);
    }

    /* Memory */
    if (strcmp(fn, "GetProcessHeap") == 0 || strcmp(fn, "HeapCreate") == 0) return mew_vm_register_hle(vm, full, hle_GetProcessHeap, NULL);
    if (strcmp(fn, "HeapAlloc") == 0) return mew_vm_register_hle(vm, full, hle_HeapAlloc, NULL);
    if (strcmp(fn, "HeapReAlloc") == 0) return mew_vm_register_hle(vm, full, hle_HeapReAlloc, NULL);
    if (strcmp(fn, "HeapFree") == 0) return mew_vm_register_hle(vm, full, hle_HeapFree, NULL);
    if (strcmp(fn, "HeapSize") == 0) return mew_vm_register_hle(vm, full, hle_HeapSize, NULL);
    if (strcmp(fn, "HeapValidate") == 0 || strcmp(fn, "HeapDestroy") == 0 || strcmp(fn, "HeapCompact") == 0) return mew_vm_register_hle(vm, full, hle_ret1, NULL);
    if (strcmp(fn, "VirtualAlloc") == 0) return mew_vm_register_hle(vm, full, hle_VirtualAlloc, NULL);
    if (strcmp(fn, "VirtualFree") == 0) return mew_vm_register_hle(vm, full, hle_VirtualFree, NULL);
    if (strcmp(fn, "VirtualProtect") == 0) return mew_vm_register_hle(vm, full, hle_VirtualProtect, NULL);
    if (strcmp(fn, "GlobalAlloc") == 0) return mew_vm_register_hle(vm, full, hle_GlobalAlloc, NULL);
    if (strcmp(fn, "GlobalLock") == 0) return mew_vm_register_hle(vm, full, hle_GlobalLock, NULL);
    if (strcmp(fn, "GlobalUnlock") == 0) return mew_vm_register_hle(vm, full, hle_ret1, NULL);
    if (strcmp(fn, "GlobalFree") == 0) return mew_vm_register_hle(vm, full, hle_GlobalFree, NULL);

    /* Process / Thread / Sync */
    if (strcmp(fn, "GetLastError") == 0) return mew_vm_register_hle(vm, full, hle_GetLastError, NULL);
    if (strcmp(fn, "SetLastError") == 0) return mew_vm_register_hle(vm, full, hle_SetLastError, NULL);
    if (strcmp(fn, "EncodePointer") == 0 || strcmp(fn, "DecodePointer") == 0) return mew_vm_register_hle(vm, full, hle_EncodeDecodePtr, NULL);
    if (strcmp(fn, "GetCurrentProcess") == 0) return mew_vm_register_hle(vm, full, hle_GetCurrentProcess, NULL);
    if (strcmp(fn, "GetCurrentThread") == 0) return mew_vm_register_hle(vm, full, hle_GetCurrentThread, NULL);
    if (strcmp(fn, "GetCurrentProcessId") == 0) return mew_vm_register_hle(vm, full, hle_GetCurrentProcessId, NULL);
    if (strcmp(fn, "GetCurrentThreadId") == 0) return mew_vm_register_hle(vm, full, hle_GetCurrentThreadId, NULL);
    if (strcmp(fn, "ExitProcess") == 0 || strcmp(fn, "TerminateProcess") == 0) return mew_vm_register_hle(vm, full, hle_ExitProcess, NULL);
    if (strcmp(fn, "IsDebuggerPresent") == 0) return mew_vm_register_hle(vm, full, hle_ret0, NULL);
    if (strcmp(fn, "IsProcessorFeaturePresent") == 0) return mew_vm_register_hle(vm, full, hle_IsProcessorFeaturePresent, NULL);
    if (strcmp(fn, "GetSystemInfo") == 0 || strcmp(fn, "GetNativeSystemInfo") == 0) return mew_vm_register_hle(vm, full, hle_GetSystemInfo, NULL);
    if (strcmp(fn, "QueryPerformanceFrequency") == 0) return mew_vm_register_hle(vm, full, hle_QueryPerformanceFrequency, NULL);
    if (strcmp(fn, "QueryPerformanceCounter") == 0) return mew_vm_register_hle(vm, full, hle_QueryPerformanceCounter, NULL);
    if (strcmp(fn, "GetSystemTimeAsFileTime") == 0 || strcmp(fn, "GetSystemTimePreciseAsFileTime") == 0) return mew_vm_register_hle(vm, full, hle_GetSystemTimeAsFileTime, NULL);
    if (strcmp(fn, "GetTickCount") == 0 || strcmp(fn, "GetTickCount64") == 0 || strcmp(fn, "timeGetTime") == 0) return mew_vm_register_hle(vm, full, hle_GetTickCount64, NULL);
    if (strcmp(fn, "Sleep") == 0) return mew_vm_register_hle(vm, full, hle_Sleep, NULL);
    if (strcmp(fn, "TlsAlloc") == 0) return mew_vm_register_hle(vm, full, hle_TlsAlloc, NULL);
    if (strcmp(fn, "TlsGetValue") == 0) return mew_vm_register_hle(vm, full, hle_TlsGetValue, NULL);
    if (strcmp(fn, "TlsSetValue") == 0) return mew_vm_register_hle(vm, full, hle_TlsSetValue, NULL);
    if (strcmp(fn, "TlsFree") == 0) return mew_vm_register_hle(vm, full, hle_TlsFree, NULL);
    if (strcmp(fn, "FlsAlloc") == 0) return mew_vm_register_hle(vm, full, hle_FlsAlloc, NULL);
    if (strcmp(fn, "FlsGetValue") == 0) return mew_vm_register_hle(vm, full, hle_FlsGetValue, NULL);
    if (strcmp(fn, "FlsSetValue") == 0) return mew_vm_register_hle(vm, full, hle_FlsSetValue, NULL);
    if (strcmp(fn, "FlsFree") == 0) return mew_vm_register_hle(vm, full, hle_FlsFree, NULL);
    if (strcmp(fn, "InitOnceBeginInitialize") == 0) return mew_vm_register_hle(vm, full, hle_InitOnceBeginInitialize, NULL);
    if (strcmp(fn, "InitOnceComplete") == 0) return mew_vm_register_hle(vm, full, hle_InitOnceComplete, NULL);
    if (strcmp(fn, "InitializeSListHead") == 0) return mew_vm_register_hle(vm, full, hle_InitializeSListHead, NULL);
    if (strcmp(fn, "CreateSemaphoreW") == 0 || strcmp(fn, "CreateSemaphoreA") == 0) return mew_vm_register_hle(vm, full, hle_CreateSemaphoreW, NULL);
    if (strcmp(fn, "ReleaseSemaphore") == 0) return mew_vm_register_hle(vm, full, hle_ReleaseSemaphore, NULL);
    if (strcmp(fn, "WaitForSingleObject") == 0 || strcmp(fn, "WaitForSingleObjectEx") == 0) return mew_vm_register_hle(vm, full, hle_WaitForSingleObject, NULL);
    if (strcmp(fn, "CreateThread") == 0) return mew_vm_register_hle(vm, full, hle_CreateThread, NULL);
    if (strcmp(fn, "ExitThread") == 0) return mew_vm_register_hle(vm, full, hle_ExitThread, NULL);
    if (strcmp(fn, "FreeLibraryAndExitThread") == 0) return mew_vm_register_hle(vm, full, hle_FreeLibraryAndExitThread, NULL);
    if (strcmp(fn, "CreateThreadpoolWork") == 0) return mew_vm_register_hle(vm, full, hle_CreateThreadpoolWork, NULL);
    if (strcmp(fn, "SubmitThreadpoolWork") == 0) return mew_vm_register_hle(vm, full, hle_SubmitThreadpoolWork, NULL);
    if (strcmp(fn, "WaitForThreadpoolWorkCallbacks") == 0) return mew_vm_register_hle(vm, full, hle_WaitForThreadpoolWorkCallbacks, NULL);
    if (strcmp(fn, "CloseThreadpoolWork") == 0) return mew_vm_register_hle(vm, full, hle_CloseThreadpoolWork, NULL);

    /* Real thread-safe CriticalSection / SRWLock / ConditionVariable */
    if (strcmp(fn, "InitializeCriticalSection") == 0 || strcmp(fn, "InitializeCriticalSectionAndSpinCount") == 0 ||
        strcmp(fn, "InitializeCriticalSectionEx") == 0 || strcmp(fn, "InitializeSRWLock") == 0) {
        return mew_vm_register_hle(vm, full, hle_LockInit, NULL);
    }
    if (strcmp(fn, "DeleteCriticalSection") == 0) {
        return mew_vm_register_hle(vm, full, hle_LockDelete, NULL);
    }
    if (strcmp(fn, "EnterCriticalSection") == 0 || strcmp(fn, "AcquireSRWLockExclusive") == 0 || strcmp(fn, "AcquireSRWLockShared") == 0) {
        return mew_vm_register_hle(vm, full, hle_LockAcquire, NULL);
    }
    if (strcmp(fn, "TryEnterCriticalSection") == 0 || strcmp(fn, "TryAcquireSRWLockExclusive") == 0 || strcmp(fn, "TryAcquireSRWLockShared") == 0) {
        return mew_vm_register_hle(vm, full, hle_LockTryAcquire, NULL);
    }
    if (strcmp(fn, "LeaveCriticalSection") == 0 || strcmp(fn, "ReleaseSRWLockExclusive") == 0 || strcmp(fn, "ReleaseSRWLockShared") == 0) {
        return mew_vm_register_hle(vm, full, hle_LockRelease, NULL);
    }
    if (strcmp(fn, "SleepConditionVariableSRW") == 0) {
        return mew_vm_register_hle(vm, full, hle_SleepCondVarSRW, NULL);
    }
    if (strstr(fn, "CriticalSection") || strstr(fn, "SRWLock") || strstr(fn, "ConditionVariable") ||
        strcmp(fn, "SetUnhandledExceptionFilter") == 0 || strcmp(fn, "SetConsoleCtrlHandler") == 0 ||
        strcmp(fn, "SetEnvironmentVariableA") == 0 || strcmp(fn, "SetEnvironmentVariableW") == 0 ||
        strcmp(fn, "FreeEnvironmentStringsW") == 0 || strcmp(fn, "FreeLibrary") == 0 ||
        strcmp(fn, "SetStdHandle") == 0 || strcmp(fn, "SetThreadPriority") == 0) {
        return mew_vm_register_hle(vm, full, hle_ret1, NULL);
    }

    /* Modules / Startup / Env */
    if (strcmp(fn, "GetModuleHandleW") == 0) return mew_vm_register_hle(vm, full, hle_GetModuleHandleW, NULL);
    if (strcmp(fn, "GetModuleHandleExW") == 0) return mew_vm_register_hle(vm, full, hle_GetModuleHandleExW, NULL);
    if (strcmp(fn, "LoadLibraryA") == 0) return mew_vm_register_hle(vm, full, hle_LoadLibraryA, NULL);
    if (strcmp(fn, "LoadLibraryW") == 0 || strcmp(fn, "LoadLibraryExW") == 0) return mew_vm_register_hle(vm, full, hle_LoadLibraryW, NULL);
    if (strcmp(fn, "GetProcAddress") == 0) return mew_vm_register_hle(vm, full, hle_GetProcAddress, NULL);
    if (strcmp(fn, "GetModuleFileNameA") == 0) return mew_vm_register_hle(vm, full, hle_GetModuleFileNameA, NULL);
    if (strcmp(fn, "GetModuleFileNameW") == 0) return mew_vm_register_hle(vm, full, hle_GetModuleFileNameW, NULL);
    if (strcmp(fn, "GetCommandLineA") == 0) return mew_vm_register_hle(vm, full, hle_GetCommandLineA, NULL);
    if (strcmp(fn, "GetCommandLineW") == 0) return mew_vm_register_hle(vm, full, hle_GetCommandLineW, NULL);
    if (strcmp(fn, "GetEnvironmentStringsW") == 0) return mew_vm_register_hle(vm, full, hle_GetEnvironmentStringsW, NULL);
    if (strcmp(fn, "GetStartupInfoW") == 0) return mew_vm_register_hle(vm, full, hle_GetStartupInfoW, NULL);

    /* File I/O */
    if (strcmp(fn, "GetStdHandle") == 0) return mew_vm_register_hle(vm, full, hle_GetStdHandle, NULL);
    if (strcmp(fn, "GetFileType") == 0) return mew_vm_register_hle(vm, full, hle_GetFileType, NULL);
    if (strcmp(fn, "CreateFileA") == 0) return mew_vm_register_hle(vm, full, hle_CreateFileA, NULL);
    if (strcmp(fn, "CreateFileW") == 0) return mew_vm_register_hle(vm, full, hle_CreateFileW, NULL);
    if (strcmp(fn, "ReadFile") == 0) return mew_vm_register_hle(vm, full, hle_ReadFile, NULL);
    if (strcmp(fn, "WriteFile") == 0) return mew_vm_register_hle(vm, full, hle_WriteFile, NULL);
    if (strcmp(fn, "SetFilePointerEx") == 0) return mew_vm_register_hle(vm, full, hle_SetFilePointerEx, NULL);
    if (strcmp(fn, "GetFileSizeEx") == 0) return mew_vm_register_hle(vm, full, hle_GetFileSizeEx, NULL);
    if (strcmp(fn, "FlushFileBuffers") == 0) return mew_vm_register_hle(vm, full, hle_FlushFileBuffers, NULL);
    if (strcmp(fn, "CloseHandle") == 0) return mew_vm_register_hle(vm, full, hle_CloseHandle, NULL);
    if (strcmp(fn, "GetFileAttributesW") == 0) return mew_vm_register_hle(vm, full, hle_GetFileAttributesW, NULL);
    if (strcmp(fn, "GetFileAttributesA") == 0) return mew_vm_register_hle(vm, full, hle_GetFileAttributesA, NULL);
    if (strcmp(fn, "GetFileAttributesExW") == 0) return mew_vm_register_hle(vm, full, hle_GetFileAttributesExW, NULL);
    if (strcmp(fn, "FindFirstFileExW") == 0 || strcmp(fn, "FindFirstFileW") == 0) return mew_vm_register_hle(vm, full, hle_FindFirstFileExW, NULL);
    if (strcmp(fn, "FindNextFileW") == 0 || strcmp(fn, "FindClose") == 0) return mew_vm_register_hle(vm, full, hle_ret0, NULL);
    if (strcmp(fn, "SetEndOfFile") == 0) return mew_vm_register_hle(vm, full, hle_SetEndOfFile, NULL);
    if (strcmp(fn, "CreateDirectoryW") == 0) return mew_vm_register_hle(vm, full, hle_CreateDirectoryW, NULL);
    if (strcmp(fn, "GetFullPathNameW") == 0) return mew_vm_register_hle(vm, full, hle_GetFullPathNameW, NULL);
    if (strcmp(fn, "GetFullPathNameA") == 0) return mew_vm_register_hle(vm, full, hle_GetFullPathNameA, NULL);
    if (strcmp(fn, "GetCurrentDirectoryW") == 0) return mew_vm_register_hle(vm, full, hle_GetCurrentDirectoryW, NULL);
    if (strcmp(fn, "GetTempPathW") == 0) return mew_vm_register_hle(vm, full, hle_GetTempPathW, NULL);
    if (strcmp(fn, "GetTempPathA") == 0) return mew_vm_register_hle(vm, full, hle_GetTempPathA, NULL);
    if (strcmp(fn, "DeleteFileW") == 0 || strcmp(fn, "RemoveDirectoryW") == 0) return mew_vm_register_hle(vm, full, hle_DeleteFileW, NULL);
    if (strcmp(fn, "DeleteFileA") == 0) return mew_vm_register_hle(vm, full, hle_DeleteFileA, NULL);
    if (strcmp(fn, "MoveFileExW") == 0) return mew_vm_register_hle(vm, full, hle_MoveFileExW, NULL);
    if (strcmp(fn, "GetFileSize") == 0) return mew_vm_register_hle(vm, full, hle_GetFileSize, NULL);
    if (strcmp(fn, "SetFilePointer") == 0) return mew_vm_register_hle(vm, full, hle_SetFilePointer, NULL);
    if (strcmp(fn, "GetDiskFreeSpaceW") == 0 || strcmp(fn, "GetDiskFreeSpaceA") == 0) return mew_vm_register_hle(vm, full, hle_GetDiskFreeSpace, NULL);
    if (strcmp(fn, "AreFileApisANSI") == 0 || strcmp(fn, "LockFile") == 0 || strcmp(fn, "UnlockFile") == 0 ||
        strcmp(fn, "LockFileEx") == 0 || strcmp(fn, "UnlockFileEx") == 0) return mew_vm_register_hle(vm, full, hle_ret1, NULL);
    if (strcmp(fn, "GetSystemTime") == 0) return mew_vm_register_hle(vm, full, hle_GetSystemTime, NULL);
    if (strcmp(fn, "GlobalMemoryStatusEx") == 0) return mew_vm_register_hle(vm, full, hle_GlobalMemoryStatusEx, NULL);
    if (strcmp(fn, "CreateEventW") == 0 || strcmp(fn, "CreateMutexW") == 0) return mew_vm_register_hle(vm, full, hle_CreateEventW, NULL);
    if (strcmp(fn, "SetEvent") == 0) return mew_vm_register_hle(vm, full, hle_SetEvent, NULL);
    if (strcmp(fn, "ResetEvent") == 0) return mew_vm_register_hle(vm, full, hle_ResetEvent, NULL);
    if (strcmp(fn, "GetExitCodeThread") == 0) return mew_vm_register_hle(vm, full, hle_GetExitCodeThread, NULL);
    if (strcmp(fn, "FormatMessageW") == 0) return mew_vm_register_hle(vm, full, hle_FormatMessageW, NULL);
    if (strcmp(fn, "LocalFree") == 0) return mew_vm_register_hle(vm, full, hle_GlobalFree, NULL);
    if (strcmp(fn, "OutputDebugStringA") == 0) return mew_vm_register_hle(vm, full, hle_OutputDebugStringA, NULL);
    if (strcmp(fn, "RtlCaptureStackBackTrace") == 0 || strcmp(fn, "OutputDebugStringW") == 0 ||
        strcmp(fn, "timeBeginPeriod") == 0 || strcmp(fn, "timeEndPeriod") == 0 ||
        strcmp(fn, "SetThreadExecutionState") == 0 || strcmp(fn, "SetErrorMode") == 0) return mew_vm_register_hle(vm, full, hle_ret0, NULL);

    /* Strings & Locale */
    if (strcmp(fn, "MultiByteToWideChar") == 0) return mew_vm_register_hle(vm, full, hle_MultiByteToWideChar, NULL);
    if (strcmp(fn, "WideCharToMultiByte") == 0) return mew_vm_register_hle(vm, full, hle_WideCharToMultiByte, NULL);
    if (strcmp(fn, "GetACP") == 0 || strcmp(fn, "GetOEMCP") == 0 || strcmp(fn, "GetConsoleOutputCP") == 0) return mew_vm_register_hle(vm, full, hle_GetACP, NULL);
    if (strcmp(fn, "GetCPInfo") == 0) return mew_vm_register_hle(vm, full, hle_GetCPInfo, NULL);
    if (strcmp(fn, "IsValidCodePage") == 0 || strcmp(fn, "IsValidLocale") == 0) return mew_vm_register_hle(vm, full, hle_ret1, NULL);
    if (strcmp(fn, "GetStringTypeW") == 0) return mew_vm_register_hle(vm, full, hle_GetStringTypeW, NULL);
    if (strcmp(fn, "LCMapStringW") == 0 || strcmp(fn, "LCMapStringEx") == 0) return mew_vm_register_hle(vm, full, hle_LCMapStringW, NULL);
    if (strcmp(fn, "CompareStringW") == 0 || strcmp(fn, "CompareStringEx") == 0) return mew_vm_register_hle(vm, full, hle_CompareStringW, NULL);
    if (strcmp(fn, "GetConsoleMode") == 0 || strcmp(fn, "WriteConsoleW") == 0 || strcmp(fn, "ReadConsoleW") == 0 ||
        strcmp(fn, "GetLocaleInfoW") == 0 || strcmp(fn, "GetLocaleInfoEx") == 0 ||
        strcmp(fn, "GetUserDefaultLCID") == 0 || strcmp(fn, "GetTimeZoneInformation") == 0 ||
        strcmp(fn, "EnumSystemLocalesW") == 0 || strcmp(fn, "GetDateFormatW") == 0 || strcmp(fn, "GetTimeFormatW") == 0) {
        return mew_vm_register_hle(vm, full, hle_ret0, NULL);
    }

    /* SEH / Unwind */
    if (strcmp(fn, "RtlLookupFunctionEntry") == 0) return mew_vm_register_hle(vm, full, hle_RtlLookupFunctionEntry, NULL);
    if (strcmp(fn, "RtlPcToFileHeader") == 0) return mew_vm_register_hle(vm, full, hle_RtlPcToFileHeader, NULL);
    if (strcmp(fn, "RaiseException") == 0) return mew_vm_register_hle(vm, full, hle_RaiseException, NULL);
    if (strcmp(fn, "RtlCaptureContext") == 0 || strcmp(fn, "RtlVirtualUnwind") == 0 ||
        strcmp(fn, "RtlUnwind") == 0 || strcmp(fn, "RtlUnwindEx") == 0) {
        return mew_vm_register_hle(vm, full, hle_ret0, NULL);
    }

    /* Clipboard / MessageBox / Shell */
    if (strstr(fn, "Clipboard") || strcmp(fn, "MessageBoxA") == 0 || strcmp(fn, "ShellExecuteA") == 0) {
        return mew_vm_register_hle(vm, full, hle_ret0, NULL);
    }

    return mew_vm_register_hle(vm, full, hle_unimplemented, NULL);
}
