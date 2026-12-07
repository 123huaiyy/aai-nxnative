/*
 * Cross-Platform Win32, CRT, File I/O, Threading, TLS/FLS & Steamworks HLE (mew_win32_hle.c)
 *
 * Implements the ~125 Windows APIs used by Mewgenics.exe and its statically-linked MSVC CRT
 * in pure portable C11 (Windows + macOS + iOS 16+ ARM64, ZERO JIT).
 */
#include "mew_vm.h"
#include "mew_host_ext.h"
#include "mew_recomp_runtime.h"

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

#define MEW_MAX_LIVE_MOD_HOOKS 256
typedef struct {
    uint64_t target_va;
    uint64_t detour_va;
    uint64_t tramp_va;
    MewAotFn orig_aot;
    bool     enabled;
    bool     quarantined;
    bool     in_call;
    char     mod_name[64];
} MewLiveModHook;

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
    /* Dedicated sync lock + 4 isolated condition variables (ZERO thundering herd!) */
#ifdef _WIN32
    CRITICAL_SECTION   sync_mtx;
    CONDITION_VARIABLE lock_cv;
    CONDITION_VARIABLE cond_cv;
    CONDITION_VARIABLE wait_cv;
    CONDITION_VARIABLE tp_cv;
#else
    pthread_mutex_t    sync_mtx;
    pthread_cond_t     lock_cv;
    pthread_cond_t     cond_cv;
    pthread_cond_t     wait_cv;
    pthread_cond_t     tp_cv;
#endif
    /* Negative missing-directory cache for POSIX/iOS APFS path probes */
    char      miss_dirs[128][256];
    uint32_t  miss_dir_pos;
    /* Active Data + DLL Mod tracking & live hooks (allocated lazily only if DLL mods install hooks) */
    uint32_t  data_mod_count;
    uint32_t  dll_mod_count;
    char      cmdline_str[4096];
    char      active_dll_mod[64];
    MewLiveModHook *mod_hooks;
    uint32_t  mod_hook_count;
} Win32State;

#ifdef _WIN32
typedef CONDITION_VARIABLE MewCondVar;
#else
typedef pthread_cond_t MewCondVar;
#endif

static inline void sync_lock(Win32State *ws) {
#ifdef _WIN32
    EnterCriticalSection(&ws->sync_mtx);
#else
    pthread_mutex_lock(&ws->sync_mtx);
#endif
}
static inline void sync_unlock(Win32State *ws) {
#ifdef _WIN32
    LeaveCriticalSection(&ws->sync_mtx);
#else
    pthread_mutex_unlock(&ws->sync_mtx);
#endif
}
static inline void cv_wake_all(MewCondVar *cv) {
#ifdef _WIN32
    WakeAllConditionVariable(cv);
#else
    pthread_cond_broadcast(cv);
#endif
}
static inline void cv_wait_ms(Win32State *ws, MewCondVar *cv, uint32_t ms) {
#ifdef _WIN32
    SleepConditionVariableCS(cv, &ws->sync_mtx, ms);
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint64_t usec = (uint64_t)tv.tv_usec + (uint64_t)ms * 1000ULL;
    struct timespec ts;
    ts.tv_sec  = tv.tv_sec + (time_t)(usec / 1000000ULL);
    ts.tv_nsec = (long)((usec % 1000000ULL) * 1000ULL);
    pthread_cond_timedwait(cv, &ws->sync_mtx, &ts);
#endif
}
static inline void sync_wake_shutdown(Win32State *ws) {
    cv_wake_all(&ws->lock_cv);
    cv_wake_all(&ws->cond_cv);
    cv_wake_all(&ws->wait_cv);
    cv_wake_all(&ws->tp_cv);
}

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
    /* Case-insensitive APFS component repair on iOS/macOS with missing-dir cache (zero opendir spam!) */
    struct stat st;
    if (stat(out, &st) == 0) return;

    /* Fast check: if parent directory is known-missing, skip opendir/readdir completely! */
    char parent[256] = {0};
    const char *last_sl = strrchr(out, '/');
    if (last_sl && last_sl > out) {
        size_t plen = (size_t)(last_sl - out);
        if (plen < sizeof(parent)) {
            memcpy(parent, out, plen);
            parent[plen] = '\0';
            sync_lock(ws);
            for (uint32_t i = 0; i < 128u; ++i) {
                if (ws->miss_dirs[i][0] && strcmp(ws->miss_dirs[i], parent) == 0) {
                    sync_unlock(ws);
                    return;
                }
            }
            sync_unlock(ws);
        }
    }

    char built[512] = {0};
    char copy[512];
    snprintf(copy, sizeof(copy), "%s", out);
    char *tok = copy;
    if (*tok == '/') { built[0] = '/'; built[1] = '\0'; tok++; }
    bool any_missing_parent = false;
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
                if (!found) {
                    snprintf(built, sizeof(built), "%s", probe);
                    if (slash) {
                        /* Parent directory itself doesn't exist — stop scanning deeper & cache miss! */
                        any_missing_parent = true;
                        if (slash[1]) {
                            size_t bl = strlen(built);
                            snprintf(built + bl, sizeof(built) - bl, "/%s", slash + 1);
                        }
                        break;
                    }
                }
            }
        }
        if (!slash) break;
        tok = slash + 1;
    }
    if (any_missing_parent && parent[0]) {
        sync_lock(ws);
        snprintf(ws->miss_dirs[ws->miss_dir_pos & 127u], sizeof(ws->miss_dirs[0]), "%s", parent);
        ws->miss_dir_pos = (ws->miss_dir_pos + 1u) & 127u;
        sync_unlock(ws);
    }
    snprintf(out, cap, "%s", built);
#endif
}

static void invalidate_miss_dir_cache(Win32State *ws) {
    if (!ws) return;
    sync_lock(ws);
    memset(ws->miss_dirs, 0, sizeof(ws->miss_dirs));
    sync_unlock(ws);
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
    sync_lock(ws);
    uint32_t h = alloc_handle(ws, H_SEM);
    MewHandle *mh = get_handle(ws, h);
    if (mh) mh->sem_count = (int32_t)win64_arg(vm, c, 1);
    sync_unlock(ws);
    win64_ret(c, h);
}
static void hle_ReleaseSemaphore(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    sync_lock(ws);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    int32_t rel = (int32_t)win64_arg(vm, c, 1);
    uint64_t prev_va = win64_arg(vm, c, 2);
    if (mh && mh->type == H_SEM) {
        if (prev_va) { int32_t pv = (int32_t)mh->sem_count; mew_vm_write(vm, prev_va, &pv, 4); }
        mh->sem_count += rel;
        cv_wake_all(&ws->wait_cv);
        sync_unlock(ws);
        win64_ret(c, 1);
        return;
    }
    sync_unlock(ws);
    win64_ret(c, 1);
}
static void hle_WaitForSingleObject(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint32_t ms = (uint32_t)win64_arg(vm, c, 1);
    uint64_t deadline = (ms == 0xFFFFFFFFu) ? 0 : (host_time_us() + (uint64_t)ms * 1000ULL);
    sync_lock(ws);
    for (;;) {
        MewHandle *mh = get_handle(ws, h);
        if (!mh) { sync_unlock(ws); win64_ret(c, 0); return; }
        if (mh->type == H_SEM && mh->sem_count > 0) { mh->sem_count--; sync_unlock(ws); win64_ret(c, 0); return; }
        if (mh->type == H_THREAD && mh->done) { sync_unlock(ws); win64_ret(c, 0); return; }
        if (mh->type == H_EVENT && mh->signaled) { if (!mh->manual_reset) mh->signaled = false; sync_unlock(ws); win64_ret(c, 0); return; }
        if (ms == 0 || vm->quit_requested) {
            sync_unlock(ws);
            win64_ret(c, 0x102ULL /* WAIT_TIMEOUT */);
            return;
        }
        uint32_t wait_ms = 50;
        if (deadline) {
            uint64_t now = host_time_us();
            if (now >= deadline) {
                sync_unlock(ws);
                win64_ret(c, 0x102ULL);
                return;
            }
            uint64_t rem_ms = (deadline - now + 999ULL) / 1000ULL;
            if (rem_ms < wait_ms) wait_ms = (uint32_t)rem_ms;
            if (wait_ms == 0) wait_ms = 1;
        }
        cv_wait_ms(ws, &ws->wait_cv, wait_ms);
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
    if (ws) {
        sync_lock(ws);
        MewHandle *mh = get_handle(ws, ta->handle);
        if (mh) { mh->exit_code = (uint32_t)cpu.gpr[MEW_RAX]; mh->done = true; }
        cv_wake_all(&ws->wait_cv);
        sync_unlock(ws);
    }
    __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST);
    free(ta);
    return 0;
}

/* Non-intrusive O(1) hash lock table keyed by guest VA (dedicated lock_cv + waiter guard!) */
#define MAX_GUEST_LOCKS 16384u
#define MAX_GUEST_LOCKS_MASK (MAX_GUEST_LOCKS - 1u)
typedef struct {
    uint64_t va; /* 0 = empty, 1 = tombstone */
    uint32_t owner_tid;
    uint32_t depth;
    uint32_t waiters;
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
            dst->va = va; dst->owner_tid = 0; dst->depth = 0; dst->waiters = 0;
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
    Win32State *ws = (Win32State *)vm->win32_state;
    uint32_t tid = c->thread_id;
    sync_lock(ws);
    for (;;) {
        GuestLockSlot *s = find_or_create_lock(va);
        if (!s || s->owner_tid == 0 || s->owner_tid == tid) {
            if (s) { s->owner_tid = tid; s->depth++; }
            sync_unlock(ws);
            win64_ret(c, 1);
            return;
        }
        if (vm->quit_requested) { sync_unlock(ws); win64_ret(c, 0); return; }
        s->waiters++;
        cv_wait_ms(ws, &ws->lock_cv, 5);
        s = find_or_create_lock(va);
        if (s && s->waiters > 0) s->waiters--;
    }
}
static void hle_LockTryAcquire(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    if (!va) { win64_ret(c, 1); return; }
    Win32State *ws = (Win32State *)vm->win32_state;
    uint32_t tid = c->thread_id;
    sync_lock(ws);
    GuestLockSlot *s = find_or_create_lock(va);
    if (!s || s->owner_tid == 0 || s->owner_tid == tid) {
        if (s) { s->owner_tid = tid; s->depth++; }
        sync_unlock(ws);
        win64_ret(c, 1);
        return;
    }
    sync_unlock(ws);
    win64_ret(c, 0);
}
static void hle_LockRelease(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    if (!va) { win64_ret(c, 1); return; }
    Win32State *ws = (Win32State *)vm->win32_state;
    sync_lock(ws);
    GuestLockSlot *s = find_or_create_lock(va);
    if (s) {
        if (s->depth > 0) s->depth--;
        if (s->depth == 0) {
            s->owner_tid = 0;
            if (s->waiters > 0) cv_wake_all(&ws->lock_cv);
        }
    }
    sync_unlock(ws);
    win64_ret(c, 1);
}
static void hle_LockInit(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    Win32State *ws = (Win32State *)vm->win32_state;
    sync_lock(ws);
    GuestLockSlot *s = find_or_create_lock(va);
    if (s) { s->owner_tid = 0; s->depth = 0; s->waiters = 0; }
    sync_unlock(ws);
    win64_ret(c, 1);
}
static void hle_LockDelete(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t va = win64_arg(vm, c, 0);
    if (va >= 2) {
        Win32State *ws = (Win32State *)vm->win32_state;
        sync_lock(ws);
        uint32_t h = (uint32_t)(((va >> 3) * 0x9e3779b97f4a7c15ULL) >> 50) & MAX_GUEST_LOCKS_MASK;
        for (uint32_t i = 0; i < MAX_GUEST_LOCKS; ++i) {
            GuestLockSlot *s = &g_locks[(h + i) & MAX_GUEST_LOCKS_MASK];
            if (s->va == 0) break;
            if (s->va == va) {
                bool had_waiters = (s->waiters > 0);
                s->va = 1; s->owner_tid = 0; s->depth = 0; s->waiters = 0;
                if (had_waiters) cv_wake_all(&ws->lock_cv);
                break;
            }
        }
        sync_unlock(ws);
    }
    win64_ret(c, 1);
}
static void hle_WakeCondVar(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    sync_lock(ws);
    cv_wake_all(&ws->cond_cv);
    sync_unlock(ws);
    win64_ret(c, 1);
}
static void hle_SleepCondVarSRW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t srw = win64_arg(vm, c, 1);
    uint32_t ms = (uint32_t)win64_arg(vm, c, 2);
    uint32_t tid = c->thread_id;
    sync_lock(ws);
    GuestLockSlot *s = find_or_create_lock(srw);
    if (s && s->owner_tid == tid) {
        if (s->depth > 0) s->depth--;
        if (s->depth == 0) {
            s->owner_tid = 0;
            if (s->waiters > 0) cv_wake_all(&ws->lock_cv);
        }
    }
    if (!vm->quit_requested) {
        uint32_t wms = (ms == 0xFFFFFFFFu || ms > 50) ? 50 : (ms == 0 ? 1 : ms);
        cv_wait_ms(ws, &ws->cond_cv, wms);
    }
    for (;;) {
        s = find_or_create_lock(srw);
        if (!s || s->owner_tid == 0 || s->owner_tid == tid) {
            if (s) { s->owner_tid = tid; s->depth++; }
            break;
        }
        if (vm->quit_requested) break;
        s->waiters++;
        cv_wait_ms(ws, &ws->lock_cv, 5);
        s = find_or_create_lock(srw);
        if (s && s->waiters > 0) s->waiters--;
    }
    sync_unlock(ws);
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
    Win32State *ws = (Win32State *)w->vm->win32_state;
    sync_lock(ws);
    while (g_active_tp_workers >= max_tp && !w->vm->quit_requested) {
        cv_wait_ms(ws, &ws->tp_cv, 20);
    }
    if (!w->vm->quit_requested) {
        g_active_tp_workers++;
        sync_unlock(ws);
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
        sync_lock(ws);
        g_active_tp_workers--;
    }
    w->pending--;
    cv_wake_all(&ws->tp_cv);
    sync_unlock(ws);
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
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t host_ptr = 0;
    if (!h || !mew_vm_read(vm, h, &host_ptr, 8) || !host_ptr) return;
    TpWork *w = (TpWork *)(uintptr_t)host_ptr;
    sync_lock(ws);
    w->pending++;
    sync_unlock(ws);
    __atomic_add_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST);
#ifdef _WIN32
    HANDLE ht = CreateThread(NULL, 0, tp_work_runner, w, 0, NULL);
    if (ht) CloseHandle(ht);
    else { __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST); sync_lock(ws); w->pending--; cv_wake_all(&ws->tp_cv); sync_unlock(ws); }
#else
    pthread_t pt;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 4 * 1024 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int prc = pthread_create(&pt, &attr, tp_work_runner, w);
    pthread_attr_destroy(&attr);
    if (prc != 0) { __atomic_sub_fetch(&g_active_guest_threads, 1, __ATOMIC_SEQ_CST); sync_lock(ws); w->pending--; cv_wake_all(&ws->tp_cv); sync_unlock(ws); }
#endif
}
static void hle_WaitForThreadpoolWorkCallbacks(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t host_ptr = 0;
    if (!h || !mew_vm_read(vm, h, &host_ptr, 8) || !host_ptr) return;
    TpWork *w = (TpWork *)(uintptr_t)host_ptr;
    sync_lock(ws);
    while (w->pending > 0 && !vm->quit_requested) {
        cv_wait_ms(ws, &ws->tp_cv, 20);
    }
    sync_unlock(ws);
}
static void hle_CloseThreadpoolWork(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t host_ptr = 0;
    if (!h || !mew_vm_read(vm, h, &host_ptr, 8) || !host_ptr) return;
    TpWork *w = (TpWork *)(uintptr_t)host_ptr;
    sync_lock(ws);
    while (w->pending > 0 && !vm->quit_requested) {
        cv_wait_ms(ws, &ws->tp_cv, 20);
    }
    sync_unlock(ws);
    free(w);
    mew_vm_heap_free(vm, h);
}

static void hle_CreateThread(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t start_va = win64_arg(vm, c, 2);
    uint64_t param    = win64_arg(vm, c, 3);
    uint64_t tid_va   = win64_arg(vm, c, 5);
    sync_lock(ws);
    uint32_t h = alloc_handle(ws, H_THREAD);
    sync_unlock(ws);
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
    if (!ws->cmdline_a) {
        const char *cmd = ws->cmdline_str[0] ? ws->cmdline_str : "\"Mewgenics.exe\"";
        ws->cmdline_a = mew_vm_alloc_cstr(vm, cmd);
    }
    win64_ret(c, ws->cmdline_a);
}
static void hle_GetCommandLineW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    if (!ws->cmdline_w) {
        const char *cmd = ws->cmdline_str[0] ? ws->cmdline_str : "\"Mewgenics.exe\"";
        ws->cmdline_w = mew_vm_alloc_wstr(vm, cmd);
    }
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
/* Transparent on-open .gon AutoFix for mod files (fixes UTF-8 BOM & known typos like `pitch range [`) */
static bool maybe_autofix_mod_gon(MewVm *vm, const char *host_path, char *out_path, size_t out_cap) {
    if (!vm || !vm->mods_dir[0] || !host_path) return false;
    char norm_mods[512];
    snprintf(norm_mods, sizeof(norm_mods), "%s", vm->mods_dir);
    for (char *q = norm_mods; *q; ++q) if (*q == '\\') *q = '/';
    size_t ml = strlen(norm_mods);
    while (ml > 1 && norm_mods[ml - 1] == '/') norm_mods[--ml] = '\0';
    if (ml == 0 || strncmp(host_path, norm_mods, ml) != 0) return false;
    size_t hl = strlen(host_path);
    if (hl < 4 || mew_strcasecmp(host_path + hl - 4, ".gon") != 0) return false;

    struct stat st;
    if (stat(host_path, &st) != 0 || st.st_size <= 0 || st.st_size > 1024 * 1024) return false;
    FILE *f = fopen(host_path, "rb");
    if (!f) return false;
    size_t sz = (size_t)st.st_size;
    char *raw = (char *)malloc(sz + 1);
    if (!raw) { fclose(f); return false; }
    size_t rd = fread(raw, 1, sz, f);
    fclose(f);
    raw[rd] = '\0';

    bool has_bom = (rd >= 3 && (uint8_t)raw[0] == 0xEF && (uint8_t)raw[1] == 0xBB && (uint8_t)raw[2] == 0xBF);
    bool has_typo = (strstr(raw, "pitch range [") != NULL);
    if (!has_bom && !has_typo) { free(raw); return false; }

    size_t rcap = rd + 256;
    char *fixed = (char *)malloc(rcap);
    if (!fixed) { free(raw); return false; }
    int nfix = 0;
    size_t flen = mew_autofix_repair_gon_text(raw, fixed, rcap, &nfix);
    free(raw);
    if (nfix <= 0 || flen == 0) { free(fixed); return false; }

    uint64_t h = 1469598103934665603ULL;
    for (const char *q = host_path; *q; ++q) { h ^= (uint8_t)*q; h *= 1099511628211ULL; }
    const char *base_dir = vm->pref_dir[0] ? vm->pref_dir : vm->mods_dir;
    snprintf(out_path, out_cap, "%s/repaired_gon/mod_%016llx.gon", base_dir, (unsigned long long)h);
    ensure_parent_dirs(out_path);
    FILE *wf = fopen(out_path, "wb");
    if (!wf) { free(fixed); return false; }
    fwrite(fixed, 1, flen, wf);
    fclose(wf);
    free(fixed);
    mew_vm_log(vm, "[MewAutoFix] Live-repaired mod GON (%d fix(es)): %s", nfix, host_path);
    return true;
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
        invalidate_miss_dir_cache(ws);
    }

    char open_path[512];
    if (!want_write && maybe_autofix_mod_gon(vm, host_path, open_path, sizeof(open_path))) {
        snprintf(host_path, sizeof(host_path), "%s", open_path);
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
    /* 1 MB stdio read buffer for .gpak (5.13 GB) avoids 32-bit st_size overflow & speeds up reads 5x+! */
    if (!want_write && strstr(host_path, ".gpak")) {
        setvbuf(fp, NULL, _IOFBF, 1024 * 1024);
    }
    sync_lock(ws);
    uint32_t h = alloc_handle(ws, H_FILE);
    MewHandle *mh = get_handle(ws, h);
    if (mh) { mh->fp = fp; snprintf(mh->path, sizeof(mh->path), "%s", host_path); }
    sync_unlock(ws);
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
    /* Zero-copy direct-to-guest-page fread (eliminates 100+ MB temp malloc RAM spikes!) */
    uint32_t total_got = 0;
    uint64_t cur_va = buf_va;
    uint32_t rem = to_read;
    while (rem > 0) {
        uint8_t *pg = mew_vm_get_page(vm, cur_va >> MEW_VM_PAGE_SHIFT);
        if (!pg) break;
        size_t off = (size_t)(cur_va & MEW_VM_PAGE_MASK);
        size_t avail = MEW_VM_PAGE_SIZE - off;
        size_t take = rem < avail ? (size_t)rem : avail;
        size_t got = fread(pg + off, 1, take, mh->fp);
        total_got += (uint32_t)got;
        cur_va += got;
        rem -= (uint32_t)got;
        if (got < take) break;
    }
    if (read_va) mew_vm_write(vm, read_va, &total_got, 4);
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
    if (h == 0x1002 || h == 0x1003) {
        char stack_log[1024];
        size_t take = to_write < sizeof(stack_log) - 1 ? to_write : sizeof(stack_log) - 1;
        if (take > 0) {
            mew_vm_read(vm, buf_va, stack_log, take);
            stack_log[take] = '\0';
            mew_vm_log(vm, "[stdout] %.*s", (int)take, stack_log);
        }
        if (written_va) mew_vm_write(vm, written_va, &to_write, 4);
        win64_ret(c, 1); return;
    }
    MewHandle *mh = get_handle(ws, h);
    if (!mh || mh->type != H_FILE || !mh->fp) { win64_ret(c, 0); return; }
    if (ov_va) apply_overlapped_offset(vm, mh->fp, ov_va);
    /* Zero-copy direct-from-guest-page fwrite */
    uint32_t total_put = 0;
    uint64_t cur_va = buf_va;
    uint32_t rem = to_write;
    while (rem > 0) {
        uint8_t *pg = mew_vm_get_page(vm, cur_va >> MEW_VM_PAGE_SHIFT);
        if (!pg) break;
        size_t off = (size_t)(cur_va & MEW_VM_PAGE_MASK);
        size_t avail = MEW_VM_PAGE_SIZE - off;
        size_t take = rem < avail ? (size_t)rem : avail;
        size_t put = fwrite(pg + off, 1, take, mh->fp);
        total_put += (uint32_t)put;
        cur_va += put;
        rem -= (uint32_t)put;
        if (put < take) break;
    }
    if (written_va) mew_vm_write(vm, written_va, &total_put, 4);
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
    sync_lock(ws);
    free_handle(ws, win64_arg(vm, c, 0));
    sync_unlock(ws);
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
/* ---------- Real Directory Enumeration (FindFirstFileExW/W/A, FindNextFileW/A, FindClose) ---------- */
static bool wildcard_match_ci(const char *pat, const char *str) {
    if (!pat || strcmp(pat, "*") == 0 || strcmp(pat, "*.*") == 0) return true;
    const char *p = pat, *s = str, *star_p = NULL, *star_s = NULL;
    while (*s) {
        if (*p == '*') {
            star_p = p++;
            star_s = s;
        } else if (*p == '?' || tolower((unsigned char)*p) == tolower((unsigned char)*s)) {
            p++; s++;
        } else if (star_p) {
            p = star_p + 1;
            s = ++star_s;
        } else {
            return false;
        }
    }
    while (*p == '*') p++;
    return *p == '\0';
}

static int cmp_cstr_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return mew_strcasecmp(sa, sb);
}

static bool write_find_data(MewVm *vm, uint64_t dst, const char *dir, const char *name, bool wide) {
    if (!dst || !name) return false;
    char full[768];
    snprintf(full, sizeof(full), "%s/%s", dir, name);
    struct stat st;
    memset(&st, 0, sizeof(st));
    stat(full, &st);
    uint32_t attr = (st.st_mode & S_IFDIR) ? 0x10u : 0x80u;
    uint64_t ft   = ((uint64_t)(st.st_mtime ? st.st_mtime : 1700000000ULL) + 11644473600ULL) * 10000000ULL;
    uint64_t sz   = (st.st_mode & S_IFDIR) ? 0ULL : (uint64_t)st.st_size;
    uint32_t sz_hi = (uint32_t)(sz >> 32), sz_lo = (uint32_t)(sz & 0xFFFFFFFFu);

    if (wide) {
        uint8_t fd[592];
        memset(fd, 0, sizeof(fd));
        memcpy(fd + 0,  &attr, 4);
        memcpy(fd + 4,  &ft, 8);
        memcpy(fd + 12, &ft, 8);
        memcpy(fd + 20, &ft, 8);
        memcpy(fd + 28, &sz_hi, 4);
        memcpy(fd + 32, &sz_lo, 4);
        mew_vm_write(vm, dst, fd, sizeof(fd));
        write_utf8_as_wstr(vm, dst + 44, 260, name);
    } else {
        uint8_t fd[320];
        memset(fd, 0, sizeof(fd));
        memcpy(fd + 0,  &attr, 4);
        memcpy(fd + 4,  &ft, 8);
        memcpy(fd + 12, &ft, 8);
        memcpy(fd + 20, &ft, 8);
        memcpy(fd + 28, &sz_hi, 4);
        memcpy(fd + 32, &sz_lo, 4);
        snprintf((char *)(fd + 44), 260, "%s", name);
        mew_vm_write(vm, dst, fd, sizeof(fd));
    }
    return true;
}

static uint64_t find_first_common(MewVm *vm, MewCpu *c, const char *raw_pat, uint64_t dst, bool wide) {
    Win32State *ws = (Win32State *)vm->win32_state;
    char hp[512] = {0};
    normalize_guest_path(vm, raw_pat, hp, sizeof(hp));

    /* Split host path into directory + filename pattern */
    char dir[512] = {0}, pat[256] = {0};
    char *sl = strrchr(hp, '/');
    if (sl) {
        size_t dl = (size_t)(sl - hp);
        if (dl == 0) { dir[0] = '/'; dir[1] = '\0'; }
        else { if (dl >= sizeof(dir)) dl = sizeof(dir) - 1; memcpy(dir, hp, dl); dir[dl] = '\0'; }
        snprintf(pat, sizeof(pat), "%s", sl + 1);
    } else {
        snprintf(dir, sizeof(dir), "%s", vm->game_dir[0] ? vm->game_dir : ".");
        snprintf(pat, sizeof(pat), "%s", hp);
    }
    if (!pat[0]) snprintf(pat, sizeof(pat), "*");

    /* Collect matching directory entries */
    char **names = NULL;
    size_t count = 0, cap = 0;

#ifdef _WIN32
    char search[600];
    snprintf(search, sizeof(search), "%s\\*", dir);
    WIN32_FIND_DATAA wfd;
    HANDLE hf = FindFirstFileA(search, &wfd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(wfd.cFileName, ".") == 0 || strcmp(wfd.cFileName, "..") == 0) continue;
            if (!wildcard_match_ci(pat, wfd.cFileName)) continue;
            if (count == cap) {
                cap = cap ? cap * 2 : 32;
                names = (char **)realloc(names, cap * sizeof(char *));
            }
            size_t nl = strlen(wfd.cFileName) + 1;
            names[count] = (char *)malloc(nl);
            if (names[count]) { memcpy(names[count], wfd.cFileName, nl); count++; }
        } while (FindNextFileA(hf, &wfd));
        FindClose(hf);
    }
#else
    DIR *dp = opendir(dir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            if (!wildcard_match_ci(pat, de->d_name)) continue;
            if (count == cap) {
                cap = cap ? cap * 2 : 32;
                names = (char **)realloc(names, cap * sizeof(char *));
            }
            size_t nl = strlen(de->d_name) + 1;
            names[count] = (char *)malloc(nl);
            if (names[count]) { memcpy(names[count], de->d_name, nl); count++; }
        }
        closedir(dp);
    }
#endif

    if (count == 0) {
        free(names);
        c->last_error = 2; /* ERROR_FILE_NOT_FOUND */
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    qsort(names, count, sizeof(char *), cmp_cstr_ptr);

    sync_lock(ws);
    uint32_t h = alloc_handle(ws, H_FIND);
    MewHandle *mh = get_handle(ws, h);
    if (!mh) {
        sync_unlock(ws);
        for (size_t i = 0; i < count; ++i) free(names[i]);
        free(names);
        c->last_error = 2;
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    mh->find_names = names;
    mh->find_count = count;
    mh->find_idx   = 1;
    snprintf(mh->find_dir, sizeof(mh->find_dir), "%s", dir);
    sync_unlock(ws);

    write_find_data(vm, dst, dir, names[0], wide);
    c->last_error = 0;
    return h;
}

static void hle_FindFirstFileExW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    /* FindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, ...) -> dst is arg 2 */
    win64_ret(c, find_first_common(vm, c, p, win64_arg(vm, c, 2), true));
}
static void hle_FindFirstFileW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    win64_ret(c, find_first_common(vm, c, p, win64_arg(vm, c, 1), true));
}
static void hle_FindFirstFileA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char p[512] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), p, sizeof(p));
    win64_ret(c, find_first_common(vm, c, p, win64_arg(vm, c, 1), false));
}
static void find_next_common(MewVm *vm, MewCpu *c, bool wide) {
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t h = win64_arg(vm, c, 0);
    uint64_t dst = win64_arg(vm, c, 1);
    sync_lock(ws);
    MewHandle *mh = get_handle(ws, h);
    if (!mh || mh->type != H_FIND || mh->find_idx >= mh->find_count) {
        sync_unlock(ws);
        c->last_error = 18; /* ERROR_NO_MORE_FILES */
        win64_ret(c, 0);
        return;
    }
    const char *name = mh->find_names[mh->find_idx++];
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", mh->find_dir);
    sync_unlock(ws);
    write_find_data(vm, dst, dir, name, wide);
    c->last_error = 0;
    win64_ret(c, 1);
}
static void hle_FindNextFileW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)id; (void)ud; find_next_common(vm, c, true); }
static void hle_FindNextFileA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)id; (void)ud; find_next_common(vm, c, false); }
static void hle_FindClose(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    sync_lock(ws);
    free_handle(ws, win64_arg(vm, c, 0));
    sync_unlock(ws);
    win64_ret(c, 1);
}
static void hle_CreateDirectoryW(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    char p[512] = {0}, hp[512] = {0};
    mew_vm_read_wstr_utf8(vm, win64_arg(vm, c, 0), p, sizeof(p));
    normalize_guest_path(vm, p, hp, sizeof(hp));
    ensure_dirs_recursive(hp);
    invalidate_miss_dir_cache(ws);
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
    sync_lock(ws);
    uint32_t h = alloc_handle(ws, H_EVENT);
    MewHandle *mh = get_handle(ws, h);
    if (mh) { mh->manual_reset = win64_arg(vm, c, 1) != 0; mh->signaled = win64_arg(vm, c, 2) != 0; }
    sync_unlock(ws);
    win64_ret(c, h);
}
static void hle_SetEvent(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    sync_lock(ws);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    if (mh && mh->type == H_EVENT) { mh->signaled = true; cv_wake_all(&ws->wait_cv); }
    sync_unlock(ws);
    win64_ret(c, 1);
}
static void hle_ResetEvent(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    sync_lock(ws);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    if (mh && mh->type == H_EVENT) mh->signaled = false;
    sync_unlock(ws);
    win64_ret(c, 1);
}
static void hle_GetExitCodeThread(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t out_va = win64_arg(vm, c, 1);
    sync_lock(ws);
    MewHandle *mh = get_handle(ws, win64_arg(vm, c, 0));
    uint32_t ec = (mh && mh->type == H_THREAD) ? (mh->done ? mh->exit_code : 259u /* STILL_ACTIVE */) : 0u;
    sync_unlock(ws);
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
#ifdef _WIN32
    InitializeCriticalSection(&ws->sync_mtx);
    InitializeConditionVariable(&ws->lock_cv);
    InitializeConditionVariable(&ws->cond_cv);
    InitializeConditionVariable(&ws->wait_cv);
    InitializeConditionVariable(&ws->tp_cv);
#else
    pthread_mutex_init(&ws->sync_mtx, NULL);
    pthread_cond_init(&ws->lock_cv, NULL);
    pthread_cond_init(&ws->cond_cv, NULL);
    pthread_cond_init(&ws->wait_cv, NULL);
    pthread_cond_init(&ws->tp_cv, NULL);
#endif
    vm->win32_state = ws;
}

void mew_win32_destroy(MewVm *vm) {
    vm->quit_requested = true;
    Win32State *ws = (Win32State *)vm->win32_state;
    if (ws) {
        sync_lock(ws);
        sync_wake_shutdown(ws);
        sync_unlock(ws);
    }
    for (int i = 0; i < 500 && __atomic_load_n(&g_active_guest_threads, __ATOMIC_SEQ_CST) > 0; ++i) {
        if (ws && (i % 10) == 0) {
            sync_lock(ws);
            sync_wake_shutdown(ws);
            sync_unlock(ws);
        }
#ifdef _WIN32
        Sleep(1);
#else
        usleep(1000);
#endif
    }
    if (!ws) return;
    for (uint32_t i = 16; i < MAX_HANDLES; ++i) free_handle(ws, i + 0x1000u);
    free(ws->mod_hooks);
#ifdef _WIN32
    DeleteCriticalSection(&ws->sync_mtx);
#else
    pthread_cond_destroy(&ws->lock_cv);
    pthread_cond_destroy(&ws->cond_cv);
    pthread_cond_destroy(&ws->wait_cv);
    pthread_cond_destroy(&ws->tp_cv);
    pthread_mutex_destroy(&ws->sync_mtx);
#endif
    free(ws);
    vm->win32_state = NULL;
}

static void hle_GetModuleHandleA(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t name_va = win64_arg(vm, c, 0);
    if (!name_va) { win64_ret(c, vm->exe_base); return; }
    char name[256] = {0};
    mew_vm_read_cstr(vm, name_va, name, sizeof(name));
    if (mew_strcasecmp(name, "kernel32.dll") == 0 || mew_strcasecmp(name, "kernel32") == 0) { win64_ret(c, 0x7FF000010000ULL); return; }
    if (mew_strcasecmp(name, "opengl32.dll") == 0 || mew_strcasecmp(name, "opengl32") == 0) { win64_ret(c, 0x7FF000020000ULL); return; }
    if (mew_strcasecmp(name, "user32.dll") == 0 || mew_strcasecmp(name, "user32") == 0) { win64_ret(c, 0x7FF000030000ULL); return; }
    if (strstr(name, "Mewgenics")) { win64_ret(c, vm->exe_base); return; }
    win64_ret(c, 0);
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
    if (strcmp(fn, "SleepConditionVariableSRW") == 0 || strcmp(fn, "SleepConditionVariableCS") == 0) {
        return mew_vm_register_hle(vm, full, hle_SleepCondVarSRW, NULL);
    }
    if (strcmp(fn, "WakeConditionVariable") == 0 || strcmp(fn, "WakeAllConditionVariable") == 0) {
        return mew_vm_register_hle(vm, full, hle_WakeCondVar, NULL);
    }
    if (strstr(fn, "CriticalSection") || strstr(fn, "SRWLock") || strstr(fn, "ConditionVariable") ||
        strcmp(fn, "SetUnhandledExceptionFilter") == 0 || strcmp(fn, "SetConsoleCtrlHandler") == 0 ||
        strcmp(fn, "SetEnvironmentVariableA") == 0 || strcmp(fn, "SetEnvironmentVariableW") == 0 ||
        strcmp(fn, "FreeEnvironmentStringsW") == 0 || strcmp(fn, "FreeLibrary") == 0 ||
        strcmp(fn, "SetStdHandle") == 0 || strcmp(fn, "SetThreadPriority") == 0) {
        return mew_vm_register_hle(vm, full, hle_ret1, NULL);
    }

    /* Modules / Startup / Env */
    if (strcmp(fn, "GetModuleHandleA") == 0) return mew_vm_register_hle(vm, full, hle_GetModuleHandleA, NULL);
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
    if (strcmp(fn, "FindFirstFileExW") == 0) return mew_vm_register_hle(vm, full, hle_FindFirstFileExW, NULL);
    if (strcmp(fn, "FindFirstFileW") == 0) return mew_vm_register_hle(vm, full, hle_FindFirstFileW, NULL);
    if (strcmp(fn, "FindFirstFileA") == 0) return mew_vm_register_hle(vm, full, hle_FindFirstFileA, NULL);
    if (strcmp(fn, "FindNextFileW") == 0) return mew_vm_register_hle(vm, full, hle_FindNextFileW, NULL);
    if (strcmp(fn, "FindNextFileA") == 0) return mew_vm_register_hle(vm, full, hle_FindNextFileA, NULL);
    if (strcmp(fn, "FindClose") == 0) return mew_vm_register_hle(vm, full, hle_FindClose, NULL);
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

/* ============================================================================
 * ALL-MODS INTEGRATION:
 *   1. Native Data / Workshop / GPAK / Patch Mod Collector (-modpaths)
 *   2. Live Zero-JIT Windows x86_64 .dll Mod Loader + Fuzzy AOB + Crash Sentinel
 * ============================================================================ */

static bool path_is_dir(const char *p) {
    struct stat st;
    return p && p[0] && stat(p, &st) == 0 && (st.st_mode & S_IFDIR) != 0;
}

static bool dir_has_mod_payload(const char *dir) {
    static const char *kMarkers[] = { "data", "swfs", "shaders", "audio", "mod.gon", "info.gon", "modinfo.gon" };
    char probe[640];
    for (size_t i = 0; i < sizeof(kMarkers)/sizeof(kMarkers[0]); ++i) {
        snprintf(probe, sizeof(probe), "%s/%s", dir, kMarkers[i]);
        struct stat st;
        if (stat(probe, &st) == 0) return true;
    }
    return false;
}

/* If a user unzipped a mod archive into mods/MyMod/MyMod/data/..., auto-unwrap to the real root! */
static void resolve_mod_root(const char *cand, char *out, size_t out_cap) {
    snprintf(out, out_cap, "%s", cand);
    if (dir_has_mod_payload(cand)) return;
    char only_sub[512] = {0};
    int sub_dirs = 0, files = 0;
#ifdef _WIN32
    char search[600];
    snprintf(search, sizeof(search), "%s\\*", cand);
    WIN32_FIND_DATAA wfd;
    HANDLE hf = FindFirstFileA(search, &wfd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wfd.cFileName[0] == '.') continue;
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (mew_strcasecmp(wfd.cFileName, "__MACOSX") == 0) continue;
                sub_dirs++;
                snprintf(only_sub, sizeof(only_sub), "%s/%s", cand, wfd.cFileName);
            } else {
                files++;
            }
        } while (FindNextFileA(hf, &wfd));
        FindClose(hf);
    }
#else
    DIR *dp = opendir(cand);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char full[640];
            snprintf(full, sizeof(full), "%s/%s", cand, de->d_name);
            struct stat st;
            if (stat(full, &st) == 0 && (st.st_mode & S_IFDIR)) {
                if (mew_strcasecmp(de->d_name, "__MACOSX") == 0) continue;
                sub_dirs++;
                snprintf(only_sub, sizeof(only_sub), "%s", full);
            } else {
                files++;
            }
        }
        closedir(dp);
    }
#endif
    if (sub_dirs == 1 && files == 0 && only_sub[0] && dir_has_mod_payload(only_sub)) {
        snprintf(out, out_cap, "%s", only_sub);
    }
}

int mew_vm_collect_data_mods(MewVm *vm, char out_paths[][512], int max_mods) {
    if (!vm || !vm->mods_dir[0] || max_mods <= 0) return 0;
    if (!path_is_dir(vm->mods_dir)) return 0;

    int count = 0;
    /* 1. If user configured mod_order.txt via Mod Manager UI, obey exact enabled list & order! */
    char order_path[600];
    snprintf(order_path, sizeof(order_path), "%s/mod_order.txt", vm->mods_dir);
    FILE *of = fopen(order_path, "rb");
    if (of) {
        char line[512];
        while (fgets(line, sizeof(line), of) && count < max_mods) {
            size_t n = strlen(line);
            while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == '\n' || line[n - 1] == ' ' || line[n - 1] == '\t')) line[--n] = '\0';
            char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (!*p || *p == '#') continue;
            char cand[600];
            if (strcmp(p, ".") == 0) snprintf(cand, sizeof(cand), "%s", vm->mods_dir);
            else snprintf(cand, sizeof(cand), "%s/%s", vm->mods_dir, p);
            if (path_is_dir(cand)) {
                resolve_mod_root(cand, out_paths[count], 512);
                count++;
            }
        }
        fclose(of);
        return count;
    }

    /* 2. Auto-discover all mod subdirectories (sorted alphabetically) + loose payload directly in mods/ */
    if (dir_has_mod_payload(vm->mods_dir) && count < max_mods) {
        snprintf(out_paths[count++], 512, "%s", vm->mods_dir);
    }
    char **subs = NULL;
    size_t nsub = 0, cap = 0;
#ifdef _WIN32
    char search[600];
    snprintf(search, sizeof(search), "%s\\*", vm->mods_dir);
    WIN32_FIND_DATAA wfd;
    HANDLE hf = FindFirstFileA(search, &wfd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wfd.cFileName[0] == '.') continue;
            if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (mew_strcasecmp(wfd.cFileName, "__MACOSX") == 0) continue;
            if (mew_strcasecmp(wfd.cFileName, "data") == 0 || mew_strcasecmp(wfd.cFileName, "swfs") == 0 ||
                mew_strcasecmp(wfd.cFileName, "shaders") == 0 || mew_strcasecmp(wfd.cFileName, "audio") == 0) continue;
            if (nsub == cap) { cap = cap ? cap * 2 : 16; subs = (char **)realloc(subs, cap * sizeof(char *)); }
            size_t nl = strlen(wfd.cFileName) + 1;
            subs[nsub] = (char *)malloc(nl);
            if (subs[nsub]) { memcpy(subs[nsub], wfd.cFileName, nl); nsub++; }
        } while (FindNextFileA(hf, &wfd));
        FindClose(hf);
    }
#else
    DIR *dp = opendir(vm->mods_dir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] == '.') continue;
            if (mew_strcasecmp(de->d_name, "__MACOSX") == 0) continue;
            if (mew_strcasecmp(de->d_name, "data") == 0 || mew_strcasecmp(de->d_name, "swfs") == 0 ||
                mew_strcasecmp(de->d_name, "shaders") == 0 || mew_strcasecmp(de->d_name, "audio") == 0) continue;
            char cand[600];
            snprintf(cand, sizeof(cand), "%s/%s", vm->mods_dir, de->d_name);
            if (!path_is_dir(cand)) continue;
            if (nsub == cap) { cap = cap ? cap * 2 : 16; subs = (char **)realloc(subs, cap * sizeof(char *)); }
            size_t nl = strlen(de->d_name) + 1;
            subs[nsub] = (char *)malloc(nl);
            if (subs[nsub]) { memcpy(subs[nsub], de->d_name, nl); nsub++; }
        }
        closedir(dp);
    }
#endif
    if (nsub > 1) qsort(subs, nsub, sizeof(char *), cmp_cstr_ptr);
    for (size_t i = 0; i < nsub && count < max_mods; ++i) {
        char cand[600];
        snprintf(cand, sizeof(cand), "%s/%s", vm->mods_dir, subs[i]);
        resolve_mod_root(cand, out_paths[count], 512);
        count++;
    }
    for (size_t i = 0; i < nsub; ++i) free(subs[i]);
    free(subs);
    return count;
}

void mew_vm_record_data_mods(MewVm *vm, int mod_count, char mod_paths[][512]) {
    if (!vm || !vm->win32_state) return;
    Win32State *ws = (Win32State *)vm->win32_state;
    ws->data_mod_count = (uint32_t)(mod_count > 0 ? mod_count : 0);
    size_t pos = (size_t)snprintf(ws->cmdline_str, sizeof(ws->cmdline_str), "\"Mewgenics.exe\"");
    if (mod_count > 0 && pos + 32 < sizeof(ws->cmdline_str)) {
        pos += (size_t)snprintf(ws->cmdline_str + pos, sizeof(ws->cmdline_str) - pos, " -modpaths %d", mod_count);
        for (int i = 0; i < mod_count && pos + 16 < sizeof(ws->cmdline_str); ++i) {
            pos += (size_t)snprintf(ws->cmdline_str + pos, sizeof(ws->cmdline_str) - pos, " \"%s\"", mod_paths[i]);
        }
    }
    ws->cmdline_a = 0;
    ws->cmdline_w = 0;
}

uint32_t mew_vm_get_loaded_data_mod_count(const MewVm *vm) {
    if (!vm || !vm->win32_state) return 0;
    return ((const Win32State *)vm->win32_state)->data_mod_count;
}
uint32_t mew_vm_get_loaded_dll_mod_count(const MewVm *vm) {
    if (!vm || !vm->win32_state) return 0;
    return ((const Win32State *)vm->win32_state)->dll_mod_count;
}
uint32_t mew_vm_get_live_hook_count(const MewVm *vm) {
    if (!vm || !vm->win32_state) return 0;
    return ((const Win32State *)vm->win32_state)->mod_hook_count;
}

/* ---- Live Zero-JIT PE64 DLL Mod Loader & AOT Hook Bridge (with Fuzzy AOB + Crash Sentinel!) ---- */
static uint16_t pe_rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t pe_rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t pe_rd64(const uint8_t *p) { return (uint64_t)pe_rd32(p) | ((uint64_t)pe_rd32(p + 4) << 32); }

static void live_mod_trampoline_hle(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id;
    Win32State *ws = (Win32State *)vm->win32_state;
    uint32_t idx = (uint32_t)(uintptr_t)ud;
    if (!ws || !ws->mod_hooks || idx >= ws->mod_hook_count) return;
    MewLiveModHook *hk = &ws->mod_hooks[idx];
    if (hk->orig_aot) {
        /* AOT function expects caller's return address on [RSP] and pops it on RET.
         * Inside HLE stub (UD2+id+RET), [RSP] is ALREADY the detour's return address! */
        uint64_t detour_ret = 0;
        uint64_t entry_rsp = c->gpr[MEW_RSP];
        mew_vm_read(vm, entry_rsp, &detour_ret, 8);
        c->rip = hk->target_va;
        hk->orig_aot(vm, c);
        /* If orig_aot tail-called another function, finish executing until detour_ret! */
        if (c->fault_code == MEW_RUN_OK && !vm->quit_requested && !c->stop_requested &&
            (c->rip != detour_ret || c->gpr[MEW_RSP] != entry_rsp + 8ULL)) {
            mew_x64_run_until(vm, c, detour_ret, entry_rsp + 8ULL);
        }
        /* Now c->rip == detour_ret and RSP == entry_rsp + 8, so both MOP_HLE and
         * mew_aot_dispatch_call resume directly at detour_ret with balanced stack! */
    }
}

static void live_mod_hook_bridge(MewVm *vm, MewCpu *c) {
    Win32State *ws = (Win32State *)vm->win32_state;
    uint64_t target_va = c->rip;
    if (!ws || !ws->mod_hooks) return;

    MewLiveModHook *hk = NULL;
    for (uint32_t i = 0; i < ws->mod_hook_count; ++i) {
        if (ws->mod_hooks[i].target_va == target_va) { hk = &ws->mod_hooks[i]; break; }
    }
    if (!hk) return;
    if (!hk->enabled || hk->quarantined || hk->in_call) {
        if (hk->orig_aot) hk->orig_aot(vm, c);
        return;
    }

    /* Save full entry state for Crash Sentinel recovery */
    uint64_t saved_gpr[16];
    MewXmm   saved_xmm[16];
    memcpy(saved_gpr, c->gpr, sizeof(saved_gpr));
    memcpy(saved_xmm, c->xmm, sizeof(saved_xmm));
    uint64_t caller_ret = 0;
    mew_vm_read(vm, c->gpr[MEW_RSP], &caller_ret, 8);
    uint64_t sentinel = 0x0000DEAD00000000ULL;
    mew_vm_write(vm, c->gpr[MEW_RSP], &sentinel, 8);

    hk->in_call = true;
    c->rip = hk->detour_va;
    int rc = mew_x64_run(vm, c, 2000000ULL);
    hk->in_call = false;

    if (rc == MEW_RUN_HALTED && c->fault_code == MEW_RUN_OK) {
        c->rip = caller_ret;
        return;
    }

    /* Crash Sentinel: quarantine misbehaving DLL hook and fall through seamlessly to native AOT! */
    hk->quarantined = true;
    hk->enabled = false;
    mew_vm_log(vm, "[crash-sentinel] Quarantined DLL mod '%s' hook at 0x%llx (rc=%d, %s); restoring native AOT",
               hk->mod_name, (unsigned long long)target_va, rc, c->fault_msg);
    memcpy(c->gpr, saved_gpr, sizeof(saved_gpr));
    memcpy(c->xmm, saved_xmm, sizeof(saved_xmm));
    mew_vm_write(vm, c->gpr[MEW_RSP], &caller_ret, 8);
    c->fault_code = MEW_RUN_OK;
    c->fault_msg[0] = '\0';
    c->rip = target_va;
    if (hk->orig_aot) hk->orig_aot(vm, c);
}

static int install_live_mod_hook(MewVm *vm, uint64_t target_va, uint64_t detour_va, uint64_t *out_tramp) {
    Win32State *ws = (Win32State *)vm->win32_state;
    if (!ws || !target_va || !detour_va) return -1;
    if (!ws->mod_hooks) {
        ws->mod_hooks = (MewLiveModHook *)calloc(MEW_MAX_LIVE_MOD_HOOKS, sizeof(MewLiveModHook));
        if (!ws->mod_hooks) return -1;
    }
    if (ws->mod_hook_count >= MEW_MAX_LIVE_MOD_HOOKS) return -1;

    uint32_t idx = ws->mod_hook_count++;
    MewLiveModHook *hk = &ws->mod_hooks[idx];
    hk->target_va   = target_va;
    hk->detour_va   = detour_va;
    hk->enabled     = true;
    hk->quarantined = false;
    hk->in_call     = false;
    snprintf(hk->mod_name, sizeof(hk->mod_name), "%s", ws->active_dll_mod[0] ? ws->active_dll_mod : "dll_mod");

    char tname[64];
    snprintf(tname, sizeof(tname), "ModTramp_%u", idx);
    hk->tramp_va = mew_vm_register_hle(vm, tname, live_mod_trampoline_hle, (void *)(uintptr_t)idx);
    hk->orig_aot = mew_aot_replace_fn(vm, target_va, live_mod_hook_bridge);
    if (out_tramp) *out_tramp = hk->tramp_va;
    mew_vm_log(vm, "[dll-mod] Installed live hook #%u (%s): target=0x%llx -> detour=0x%llx (tramp=0x%llx)",
               idx, hk->mod_name, (unsigned long long)target_va, (unsigned long long)detour_va,
               (unsigned long long)hk->tramp_va);
    return (int)idx;
}

static void hle_mod_MJ_GetGameBase(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    win64_ret(c, vm->exe_base);
}
static void hle_mod_MJ_InstallHook(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t target = win64_arg(vm, c, 0), detour = win64_arg(vm, c, 1), out_pp = win64_arg(vm, c, 2);
    uint64_t tramp = 0;
    int idx = install_live_mod_hook(vm, target, detour, &tramp);
    if (idx >= 0) {
        if (out_pp) mew_vm_write(vm, out_pp, &tramp, 8);
        win64_ret(c, 1);
    } else {
        win64_ret(c, 0);
    }
}
static void hle_mod_MJ_Log(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    Win32State *ws = (Win32State *)vm->win32_state;
    char msg[256] = {0};
    mew_vm_read_cstr(vm, win64_arg(vm, c, 0), msg, sizeof(msg));
    mew_vm_log(vm, "[Mod:%s] %s", ws->active_dll_mod[0] ? ws->active_dll_mod : "dll", msg);
    win64_ret(c, 0);
}
static void hle_mod_MH_CreateHook(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t target = win64_arg(vm, c, 0), detour = win64_arg(vm, c, 1), out_pp = win64_arg(vm, c, 2);
    uint64_t tramp = 0;
    int idx = install_live_mod_hook(vm, target, detour, &tramp);
    if (idx >= 0) {
        if (out_pp) mew_vm_write(vm, out_pp, &tramp, 8);
        win64_ret(c, 0 /* MH_OK */);
    } else {
        win64_ret(c, 8);
    }
}
static void hle_mod_MH_SetEnabled(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id;
    bool en = ((uintptr_t)ud != 0);
    uint64_t target = win64_arg(vm, c, 0);
    Win32State *ws = (Win32State *)vm->win32_state;
    if (ws && ws->mod_hooks) {
        for (uint32_t i = 0; i < ws->mod_hook_count; ++i) {
            if ((target == 0 || ws->mod_hooks[i].target_va == target) && !ws->mod_hooks[i].quarantined) {
                ws->mod_hooks[i].enabled = en;
            }
        }
    }
    win64_ret(c, 0 /* MH_OK */);
}
static uint64_t scan_exe_aob(const uint8_t *hay, size_t hay_len, uint64_t base_va,
                             const uint8_t *pat, const uint8_t *mask, size_t pat_len) {
    if (!hay || pat_len == 0 || pat_len > hay_len) return 0;
    size_t limit = hay_len - pat_len;
    for (size_t i = 0; i <= limit; ++i) {
        bool ok = true;
        for (size_t j = 0; j < pat_len; ++j) {
            if (mask[j] && hay[i + j] != pat[j]) { ok = false; break; }
        }
        if (ok) return base_va + i;
    }
    return 0;
}
static void hle_mod_AF_FindPattern(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    size_t len = (size_t)win64_arg(vm, c, 2);
    if (!vm->exe_host || vm->exe_size == 0 || len == 0 || len > 256) { win64_ret(c, 0); return; }
    uint8_t pat[256], mask[256];
    if (!mew_vm_read(vm, win64_arg(vm, c, 0), pat, len)) { win64_ret(c, 0); return; }
    uint64_t mask_va = win64_arg(vm, c, 1);
    bool has_mask = (mask_va != 0) && mew_vm_read(vm, mask_va, mask, len);
    if (!has_mask) memset(mask, 1, len);
    /* Pass 1: exact AOB scan */
    uint64_t hit = scan_exe_aob(vm->exe_host, (size_t)vm->exe_size, vm->exe_base, pat, mask, len);
    if (hit) { win64_ret(c, hit); return; }
    /* Pass 2: MewAutoFix Fuzzy AOB relocation (wildcards volatile rel32/disp32 operands!) */
    uint8_t fmask[256];
    memcpy(fmask, mask, len);
    for (size_t i = 0; i < len; ++i) {
        if (!fmask[i]) continue;
        if ((pat[i] == 0xE8 || pat[i] == 0xE9) && i + 4 < len) {
            fmask[i+1] = fmask[i+2] = fmask[i+3] = fmask[i+4] = 0; i += 4;
        } else if (pat[i] == 0xFF && i + 5 < len && (pat[i+1] == 0x15 || pat[i+1] == 0x25)) {
            fmask[i+2] = fmask[i+3] = fmask[i+4] = fmask[i+5] = 0; i += 5;
        } else if ((pat[i] == 0x48 || pat[i] == 0x4C) && i + 6 < len &&
                   (pat[i+1] == 0x8D || pat[i+1] == 0x8B || pat[i+1] == 0x89) && ((pat[i+2] & 0xC7) == 0x05)) {
            fmask[i+3] = fmask[i+4] = fmask[i+5] = fmask[i+6] = 0; i += 6;
        }
    }
    hit = scan_exe_aob(vm->exe_host, (size_t)vm->exe_size, vm->exe_base, pat, fmask, len);
    if (hit) {
        Win32State *ws = (Win32State *)vm->win32_state;
        mew_vm_log(vm, "[MewAutoFix] Fuzzy AOB relocated drifted signature for '%s' -> 0x%llx",
                   ws->active_dll_mod, (unsigned long long)hit);
    }
    win64_ret(c, hit);
}

static uint64_t resolve_dll_mod_import(MewVm *vm, const char *dll_name, const char *fn) {
    if (strcmp(fn, "MJ_GetGameBase") == 0) return mew_vm_register_hle(vm, "version.dll!MJ_GetGameBase", hle_mod_MJ_GetGameBase, NULL);
    if (strcmp(fn, "MJ_InstallHook") == 0) return mew_vm_register_hle(vm, "version.dll!MJ_InstallHook", hle_mod_MJ_InstallHook, NULL);
    if (strcmp(fn, "MJ_Log") == 0)         return mew_vm_register_hle(vm, "version.dll!MJ_Log",         hle_mod_MJ_Log, NULL);
    if (strcmp(fn, "MH_Initialize") == 0 || strcmp(fn, "MH_Uninitialize") == 0 || strcmp(fn, "MH_RemoveHook") == 0)
        return mew_vm_register_hle(vm, "minhook.dll!MH_Ok", hle_ret0, NULL);
    if (strcmp(fn, "MH_CreateHook") == 0)  return mew_vm_register_hle(vm, "minhook.dll!MH_CreateHook",  hle_mod_MH_CreateHook, NULL);
    if (strcmp(fn, "MH_EnableHook") == 0)  return mew_vm_register_hle(vm, "minhook.dll!MH_EnableHook",  hle_mod_MH_SetEnabled, (void*)1);
    if (strcmp(fn, "MH_DisableHook") == 0) return mew_vm_register_hle(vm, "minhook.dll!MH_DisableHook", hle_mod_MH_SetEnabled, (void*)0);
    if (strcmp(fn, "AF_FindPattern") == 0) return mew_vm_register_hle(vm, "autofix.dll!AF_FindPattern", hle_mod_AF_FindPattern, NULL);
    uint64_t sdl = mew_sdl_gl_resolve_export(vm, fn);
    if (sdl) return sdl;
    return mew_win32_resolve_import(vm, dll_name, fn);
}

static bool load_one_live_dll_mod(MewVm *vm, const char *dll_path, const char *mod_name) {
    FILE *fp = fopen(dll_path, "rb");
    if (!fp) return false;
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (fsz < 0x100 || fsz > 32 * 1024 * 1024) { fclose(fp); return false; }
    uint8_t *raw = (uint8_t *)malloc((size_t)fsz);
    if (!raw) { fclose(fp); return false; }
    if (fread(raw, 1, (size_t)fsz, fp) != (size_t)fsz) { free(raw); fclose(fp); return false; }
    fclose(fp);

    if (raw[0] != 'M' || raw[1] != 'Z') { free(raw); return false; }
    uint32_t pe_off = pe_rd32(raw + 0x3C);
    if (pe_off + 0x108 > (uint32_t)fsz || memcmp(raw + pe_off, "PE\0\0", 4) != 0) { free(raw); return false; }
    if (pe_rd16(raw + pe_off + 4) != 0x8664) {
        mew_vm_log(vm, "[dll-mod] Skipped non-x86_64 DLL '%s'", mod_name);
        free(raw); return false;
    }
    uint16_t nsec = pe_rd16(raw + pe_off + 6);
    uint16_t opt_sz = pe_rd16(raw + pe_off + 20);
    uint32_t entry_rva = pe_rd32(raw + pe_off + 24 + 16);
    uint64_t pref_base = pe_rd64(raw + pe_off + 24 + 24);
    uint32_t img_size = pe_rd32(raw + pe_off + 24 + 56);
    uint32_t hdr_size = pe_rd32(raw + pe_off + 24 + 60);
    uint32_t sec_off = pe_off + 24 + opt_sz;

    /* RWX Packer safety guard */
    for (uint16_t i = 0; i < nsec; ++i) {
        uint32_t s = sec_off + i * 40;
        if (s + 40 > (uint32_t)fsz) break;
        uint32_t ch = pe_rd32(raw + s + 36);
        if ((ch & 0x20000000U) && (ch & 0x80000000U)) {
            mew_vm_log(vm, "[MewAutoFix] Blocked RWX-packed DLL '%s' for safety", mod_name);
            free(raw); return false;
        }
    }
    if (img_size == 0 || img_size > 32 * 1024 * 1024) { free(raw); return false; }

    /* Map PE64 directly into live MewVm (ZERO separate MewGuestMem overhead!) */
    uint64_t load_base = (vm->dll_cursor + 0xFFFFULL) & ~0xFFFFULL;
    if (!mew_vm_map_at(vm, load_base, img_size, 7)) { free(raw); return false; }
    vm->dll_cursor = ((load_base + img_size + 0xFFFFULL) & ~0xFFFFULL) + 0x10000ULL;

    mew_vm_write(vm, load_base, raw, hdr_size < (uint32_t)fsz ? hdr_size : (uint32_t)fsz);
    for (uint16_t i = 0; i < nsec; ++i) {
        uint32_t s = sec_off + i * 40;
        if (s + 40 > (uint32_t)fsz) break;
        uint32_t va = pe_rd32(raw + s + 12), rs = pe_rd32(raw + s + 16), rp = pe_rd32(raw + s + 20);
        if (rp < (uint32_t)fsz && va < img_size && rs > 0) {
            size_t n = rs;
            if (rp + n > (size_t)fsz) n = (size_t)fsz - rp;
            if (va + n > img_size) n = img_size - va;
            mew_vm_write(vm, load_base + va, raw + rp, n);
        }
    }

    /* Apply DIR64 base relocations */
    uint32_t dd_off = pe_off + 24 + 112;
    int64_t delta = (int64_t)(load_base - pref_base);
    if (delta != 0 && dd_off + 6 * 8 <= (uint32_t)fsz) {
        uint32_t rel_rva = pe_rd32(raw + dd_off + 5 * 8);
        uint32_t rel_sz  = pe_rd32(raw + dd_off + 5 * 8 + 4);
        if (rel_rva && rel_rva + rel_sz <= img_size) {
            uint32_t p = rel_rva;
            while (p + 8 <= rel_rva + rel_sz) {
                uint32_t page_rva = 0, blk_sz = 0;
                mew_vm_read(vm, load_base + p, &page_rva, 4);
                mew_vm_read(vm, load_base + p + 4, &blk_sz, 4);
                if (blk_sz < 8) break;
                uint32_t cnt = (blk_sz - 8) / 2;
                for (uint32_t k = 0; k < cnt; ++k) {
                    uint16_t ent = 0;
                    mew_vm_read(vm, load_base + p + 8 + k * 2, &ent, 2);
                    if ((ent >> 12) == 10) {
                        uint32_t fix_rva = page_rva + (ent & 0x0FFF);
                        if (fix_rva + 8 <= img_size) {
                            uint64_t v = 0;
                            mew_vm_read(vm, load_base + fix_rva, &v, 8);
                            v += (uint64_t)delta;
                            mew_vm_write(vm, load_base + fix_rva, &v, 8);
                        }
                    }
                }
                p += blk_sz;
            }
        }
    }

    /* Bind IAT imports */
    Win32State *ws = (Win32State *)vm->win32_state;
    snprintf(ws->active_dll_mod, sizeof(ws->active_dll_mod), "%s", mod_name);
    if (dd_off + 2 * 8 <= (uint32_t)fsz) {
        uint32_t imp_rva = pe_rd32(raw + dd_off + 8);
        if (imp_rva && imp_rva + 20 <= img_size) {
            uint32_t cur = imp_rva;
            while (cur + 20 <= img_size) {
                uint32_t desc[5] = {0};
                mew_vm_read(vm, load_base + cur, desc, sizeof(desc));
                if (desc[0] == 0 && desc[3] == 0 && desc[4] == 0) break;
                char imp_dll[128] = {0};
                mew_vm_read_cstr(vm, load_base + desc[3], imp_dll, sizeof(imp_dll));
                uint32_t ilt_rva = desc[0] ? desc[0] : desc[4];
                uint32_t iat_rva = desc[4];
                for (uint32_t k = 0; ilt_rva + k * 8 + 8 <= img_size; ++k) {
                    uint64_t thunk = 0;
                    mew_vm_read(vm, load_base + ilt_rva + k * 8ULL, &thunk, 8);
                    if (thunk == 0) break;
                    char fn_name[192] = {0};
                    if (thunk & (1ULL << 63)) snprintf(fn_name, sizeof(fn_name), "#%u", (unsigned)(thunk & 0xFFFF));
                    else mew_vm_read_cstr(vm, load_base + (thunk & 0x7FFFFFFFULL) + 2, fn_name, sizeof(fn_name));
                    uint64_t stub = resolve_dll_mod_import(vm, imp_dll, fn_name);
                    if (stub && iat_rva + k * 8 + 8 <= img_size) {
                        mew_vm_write(vm, load_base + iat_rva + k * 8ULL, &stub, 8);
                    }
                }
                cur += 20;
            }
        }
    }
    free(raw);

    /* Run DllMain(load_base, DLL_PROCESS_ATTACH=1, 0) in Zero-JIT interpreter with Crash Sentinel! */
    if (entry_rva != 0) {
        MewCpu mcpu;
        if (mew_cpu_init_worker(vm, &mcpu, load_base + entry_rva, load_base)) {
            int rc = mew_x64_call_guest(vm, &mcpu, load_base + entry_rva, load_base, 1, 0, 0, 500000ULL);
            mew_cpu_destroy_thread(vm, &mcpu);
            if (rc != MEW_RUN_HALTED && rc != MEW_RUN_OK) {
                mew_vm_log(vm, "[crash-sentinel] DllMain fault in '%s' (rc=%d, %s); mod isolated safely",
                           mod_name, rc, mcpu.fault_msg);
                ws->active_dll_mod[0] = '\0';
                return false;
            }
        }
    }
    ws->active_dll_mod[0] = '\0';
    mew_vm_log(vm, "[dll-mod] Loaded live x86_64 DLL mod '%s' at 0x%llx (Zero-JIT)",
               mod_name, (unsigned long long)load_base);
    return true;
}

int mew_vm_load_dll_mods(MewVm *vm) {
    if (!vm || !vm->dll_mods_dir[0] || !path_is_dir(vm->dll_mods_dir)) return 0;
    Win32State *ws = (Win32State *)vm->win32_state;
    if (!ws) return 0;

    int loaded = 0;
    char order_path[600];
    snprintf(order_path, sizeof(order_path), "%s/dll_order.txt", vm->dll_mods_dir);
    FILE *of = fopen(order_path, "rb");
    if (of) {
        char line[512];
        while (fgets(line, sizeof(line), of)) {
            size_t n = strlen(line);
            while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == '\n' || line[n - 1] == ' ' || line[n - 1] == '\t')) line[--n] = '\0';
            char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (!*p || *p == '#') continue;
            char full[640];
            snprintf(full, sizeof(full), "%s/%s", vm->dll_mods_dir, p);
            if (load_one_live_dll_mod(vm, full, p)) loaded++;
        }
        fclose(of);
        ws->dll_mod_count = (uint32_t)loaded;
        return loaded;
    }

    char **dlls = NULL;
    size_t ndll = 0, cap = 0;
#ifdef _WIN32
    char search[600];
    snprintf(search, sizeof(search), "%s\\*.dll", vm->dll_mods_dir);
    WIN32_FIND_DATAA wfd;
    HANDLE hf = FindFirstFileA(search, &wfd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wfd.cFileName[0] == '.' || (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (ndll == cap) { cap = cap ? cap * 2 : 8; dlls = (char **)realloc(dlls, cap * sizeof(char *)); }
            size_t nl = strlen(wfd.cFileName) + 1;
            dlls[ndll] = (char *)malloc(nl);
            if (dlls[ndll]) { memcpy(dlls[ndll], wfd.cFileName, nl); ndll++; }
        } while (FindNextFileA(hf, &wfd));
        FindClose(hf);
    }
#else
    DIR *dp = opendir(vm->dll_mods_dir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (de->d_name[0] == '.') continue;
            size_t nl = strlen(de->d_name);
            if (nl < 4 || mew_strcasecmp(de->d_name + nl - 4, ".dll") != 0) continue;
            if (ndll == cap) { cap = cap ? cap * 2 : 8; dlls = (char **)realloc(dlls, cap * sizeof(char *)); }
            dlls[ndll] = (char *)malloc(nl + 1);
            if (dlls[ndll]) { memcpy(dlls[ndll], de->d_name, nl + 1); ndll++; }
        }
        closedir(dp);
    }
#endif
    if (ndll > 1) qsort(dlls, ndll, sizeof(char *), cmp_cstr_ptr);
    for (size_t i = 0; i < ndll; ++i) {
        char full[640];
        snprintf(full, sizeof(full), "%s/%s", vm->dll_mods_dir, dlls[i]);
        if (load_one_live_dll_mod(vm, full, dlls[i])) loaded++;
        free(dlls[i]);
    }
    free(dlls);
    ws->dll_mod_count = (uint32_t)loaded;
    return loaded;
}
