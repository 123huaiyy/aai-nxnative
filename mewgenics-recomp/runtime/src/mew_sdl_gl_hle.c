/*
 * Cross-Platform SDL3 + OpenGL 3.2/GLES 3.0 + FAudio HLE Layer (mew_sdl_gl_hle.c)
 *
 * Bridges Mewgenics.exe's 68 SDL3 calls, 25 FAudio calls, and OpenGL 3.2 calls
 * directly onto native hardware APIs:
 *  - Windows bring-up harness: Win32 WGL + native OpenGL 3.2
 *  - iOS 16+ ARM64 (Zero JIT): UIKit + hardware OpenGLES.framework (ES 3.0) +
 *    live #version 150 -> #version 300 es shader transpiler (MewAutoFix)
 */
#include "mew_vm.h"
#include "mew_host_ext.h"
#include "mew_recomp_runtime.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <GL/gl.h>
typedef ptrdiff_t GLsizeiptr;
typedef ptrdiff_t GLintptr;
typedef char GLchar;
#define GL_APIENTRY WINAPI
#elif defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_IPHONE
#define MEW_USE_GLES3 1
#define GLES_SILENCE_DEPRECATION 1
#include <OpenGLES/ES3/gl.h>
#include <OpenGLES/ES3/glext.h>
#else
#define MEW_HEADLESS_GL 1
#endif
#include <sys/time.h>
#include <unistd.h>
#define GL_APIENTRY
#else
#define MEW_HEADLESS_GL 1
#include <sys/time.h>
#include <unistd.h>
#define GL_APIENTRY
#endif

static inline uint64_t w64_arg(MewVm *vm, MewCpu *c, int idx) {
    if (idx == 0) return c->gpr[MEW_RCX];
    if (idx == 1) return c->gpr[MEW_RDX];
    if (idx == 2) return c->gpr[MEW_R8];
    if (idx == 3) return c->gpr[MEW_R9];
    uint64_t v = 0;
    mew_vm_read(vm, c->gpr[MEW_RSP] + 0x28ULL + (uint64_t)(idx - 4) * 8ULL, &v, 8);
    return v;
}
static inline float w64_farg(MewCpu *c, int idx) { return c->xmm[idx & 3].f32[0]; }
static inline void w64_ret(MewCpu *c, uint64_t v) { c->gpr[MEW_RAX] = v; }

#if !defined(_WIN32)
#include <time.h>
#endif

static uint64_t now_ns(void) {
#ifdef _WIN32
    LARGE_INTEGER f, t;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    uint64_t freq = (uint64_t)f.QuadPart;
    uint64_t ticks = (uint64_t)t.QuadPart;
    if (freq == 0) return 0;
    /* Overflow-safe conversion (prevents uint64 wrap on ticks * 1e9!) */
    return (ticks / freq) * 1000000000ULL + ((ticks % freq) * 1000000000ULL) / freq;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000000ULL + (uint64_t)tv.tv_usec * 1000ULL;
#endif
}

typedef struct {
    bool     enabled;
    bool     is_int;
    int32_t  size;
    uint32_t type;
    uint8_t  normalized;
    int32_t  stride;
    uint64_t offset;
    uint32_t vbo;
    uint32_t divisor;
} MewVaoAttrib;

typedef struct {
    MewVaoAttrib attr[16];
    int32_t      applied_bv;
} MewVaoState;

/* ---------- Subsystem State ---------- */
typedef struct {
    uint64_t display_mode_va;
    uint64_t base_path_va;
    uint64_t pref_path_va;
    uint64_t video_driver_va;
    uint64_t empty_str_va;
    uint64_t gl_vendor_va;
    uint64_t gl_renderer_va;
    uint64_t gl_version_va;
    uint64_t gl_glsl_va;
    uint64_t gl_exts_va;
    /* Track shader type (vertex vs fragment) for ES 3.0 transpiler */
    uint32_t shader_types[4096];
    /* Persistent reusable guest bounce buffers for glMapBufferRange (ZERO per-frame alloc/TLB flush!) */
    uint64_t map_va[4];
    int64_t  map_cap[4];
    int64_t  map_off[4];
    int64_t  map_len[4];
    uint32_t map_tgt[4];
    uint32_t map_access[4];
    bool     map_flushed[4];
    /* Track buffer sizes & usage for zero-stall GLES3 buffer orphaning */
    int64_t  buf_size[4096];
    uint32_t buf_usage[4096];
    /* Reusable host scratch buffer for GL uniform/buffer uploads (auto-trimmed after >1MB spikes!) */
    uint8_t *scratch;
    size_t   scratch_cap;
    /* Track VAO vertex attrib descriptors for exact ES 3.0 glDrawElementsBaseVertex! */
    MewVaoState vaos[64];
    uint32_t    bound_vao;
    uint32_t    bound_array_vbo;
    uint32_t    bound_elem_vbo;
    uint32_t    bound_program;
    uint32_t    bound_fbo;
    /* Track active texture unit + bound 2D textures & pixel store for zero-stall lazy TBO uploads */
    uint32_t active_tex_unit;
    uint32_t bound_tex2d[32];
    int32_t  unpack_row_len;
    /* iOS GLES 3.0 GL_TEXTURE_BUFFER -> 3-ring GL_TEXTURE_2D (1024xN GL_R32F) zero-stall shadow */
    uint32_t bound_tbo_buf;
    uint32_t bound_tbo_tex;
    uint32_t tbo_ring_tex[3];
    int      tbo_ring_rows[3];
    int      tbo_ring_idx;
    bool     tbo_used_by_draw;
    uint8_t *tbo_shadow_data;
    size_t   tbo_shadow_len;
    size_t   tbo_shadow_cap;
    uint32_t tbo_alloc_tex;
    int      tbo_alloc_rows;
    bool     tbo_needs_realloc;
    bool     tbo_dirty;
    size_t   tbo_dirty_lo;
    size_t   tbo_dirty_hi;
    bool     win_created;
    bool     gl_created;
    uint64_t audio_start_ns;
} SdlGlState;

/* Auto-trim temporary huge upload scratch (> 1 MB) back to 256 KB to keep iOS dirty RAM minimal! */
static inline void gl_scratch_trim(SdlGlState *st) {
    if (st && st->scratch_cap > (1u << 20)) {
        uint8_t *nb = (uint8_t *)realloc(st->scratch, 262144u);
        if (nb) { st->scratch = nb; st->scratch_cap = 262144u; }
    }
}

/* Zero-copy single-page fast path + reusable scratch buffer for guest -> GL uploads */
static const void *gl_guest_read_fast(MewVm *vm, SdlGlState *st, uint64_t va, size_t len) {
    if (!va || len == 0) return NULL;
    size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
    if (__builtin_expect(off + len <= MEW_VM_PAGE_SIZE, 1)) {
        uint8_t *pg = mew_vm_get_page(vm, va >> MEW_VM_PAGE_SHIFT);
        if (__builtin_expect(pg != NULL, 1)) return pg + off;
    }
    if (len > st->scratch_cap) {
        size_t ncap = (len + 4095u) & ~(size_t)4095u;
        if (ncap < 65536u) ncap = 65536u;
        uint8_t *nb = (uint8_t *)realloc(st->scratch, ncap);
        if (!nb) return NULL;
        st->scratch = nb;
        st->scratch_cap = ncap;
    }
    mew_vm_read(vm, va, st->scratch, len);
    return st->scratch;
}

/* ---------- SDL3 Event Queue Push API (called by Windows or iOS UIKit host) ---------- */
static void push_raw_event(MewVm *vm, const MewSdlEvent *ev) {
    mew_vm_lock(vm);
    uint32_t next = (vm->event_tail + 1u) % MEW_SDL_EVENT_QUEUE_CAP;
    if (next != vm->event_head) {
        vm->event_q[vm->event_tail] = *ev;
        vm->event_tail = next;
    }
    mew_vm_unlock(vm);
}

void mew_sdl_push_mouse_motion(MewVm *vm, float x, float y, float dx, float dy, uint32_t buttons) {
    if (!vm) return;
    vm->mouse_x = x; vm->mouse_y = y; vm->mouse_buttons = buttons;
    MewSdlEvent ev; memset(&ev, 0, sizeof(ev));
    uint32_t type = 0x400u, win = 1u, which = 1u;
    uint64_t ts = now_ns();
    memcpy(ev.raw + 0, &type, 4); memcpy(ev.raw + 8, &ts, 8);
    memcpy(ev.raw + 16, &win, 4); memcpy(ev.raw + 20, &which, 4);
    memcpy(ev.raw + 24, &buttons, 4);
    memcpy(ev.raw + 28, &x, 4); memcpy(ev.raw + 32, &y, 4);
    memcpy(ev.raw + 36, &dx, 4); memcpy(ev.raw + 40, &dy, 4);
    push_raw_event(vm, &ev);
}

void mew_sdl_push_mouse_button(MewVm *vm, uint8_t button, bool down, float x, float y) {
    if (!vm) return;
    vm->mouse_x = x; vm->mouse_y = y;
    uint32_t mask = (button >= 1 && button <= 5) ? (1u << (button - 1)) : 0;
    if (down) vm->mouse_buttons |= mask; else vm->mouse_buttons &= ~mask;
    MewSdlEvent ev; memset(&ev, 0, sizeof(ev));
    uint32_t type = down ? 0x401u : 0x402u, win = 1u, which = 1u;
    uint64_t ts = now_ns();
    uint8_t d = down ? 1u : 0u, clicks = 1u;
    memcpy(ev.raw + 0, &type, 4); memcpy(ev.raw + 8, &ts, 8);
    memcpy(ev.raw + 16, &win, 4); memcpy(ev.raw + 20, &which, 4);
    ev.raw[24] = button; ev.raw[25] = d; ev.raw[26] = clicks;
    memcpy(ev.raw + 28, &x, 4); memcpy(ev.raw + 32, &y, 4);
    push_raw_event(vm, &ev);
}

void mew_sdl_push_mouse_wheel(MewVm *vm, float dx, float dy) {
    if (!vm) return;
    MewSdlEvent ev; memset(&ev, 0, sizeof(ev));
    uint32_t type = 0x403u, win = 1u, which = 1u, dir = 0u;
    uint64_t ts = now_ns();
    memcpy(ev.raw + 0, &type, 4); memcpy(ev.raw + 8, &ts, 8);
    memcpy(ev.raw + 16, &win, 4); memcpy(ev.raw + 20, &which, 4);
    memcpy(ev.raw + 24, &dx, 4); memcpy(ev.raw + 28, &dy, 4);
    memcpy(ev.raw + 32, &dir, 4);
    memcpy(ev.raw + 36, &vm->mouse_x, 4); memcpy(ev.raw + 40, &vm->mouse_y, 4);
    push_raw_event(vm, &ev);
}

void mew_sdl_push_key(MewVm *vm, uint32_t scancode, uint32_t keycode, bool down) {
    if (!vm) return;
    MewSdlEvent ev; memset(&ev, 0, sizeof(ev));
    uint32_t type = down ? 0x300u : 0x301u, win = 1u, which = 1u;
    uint64_t ts = now_ns();
    memcpy(ev.raw + 0, &type, 4); memcpy(ev.raw + 8, &ts, 8);
    memcpy(ev.raw + 16, &win, 4); memcpy(ev.raw + 20, &which, 4);
    memcpy(ev.raw + 24, &scancode, 4); memcpy(ev.raw + 28, &keycode, 4);
    ev.raw[36] = down ? 1u : 0u;
    push_raw_event(vm, &ev);
}

void mew_sdl_push_quit(MewVm *vm) {
    if (!vm) return;
    MewSdlEvent ev; memset(&ev, 0, sizeof(ev));
    uint32_t type = 0x100u; uint64_t ts = now_ns();
    memcpy(ev.raw + 0, &type, 4); memcpy(ev.raw + 8, &ts, 8);
    push_raw_event(vm, &ev);
}

void mew_sdl_push_window_resized(MewVm *vm, int w, int h) {
    if (!vm) return;
    vm->win_w = w; vm->win_h = h;
    MewSdlEvent ev; memset(&ev, 0, sizeof(ev));
    uint32_t type = 0x206u, win = 1u;
    uint64_t ts = now_ns();
    int32_t d1 = w, d2 = h;
    memcpy(ev.raw + 0, &type, 4); memcpy(ev.raw + 8, &ts, 8);
    memcpy(ev.raw + 16, &win, 4); memcpy(ev.raw + 24, &d1, 4); memcpy(ev.raw + 28, &d2, 4);
    push_raw_event(vm, &ev);
}

/* ---------- SDL3 HLE Functions ---------- */
static void hle_sdl_true(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; w64_ret(c, 1); }
static void hle_sdl_zero(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; w64_ret(c, 0); }
static void hle_sdl_stub_log(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)ud;
    mew_vm_log(vm, "[sdl-stub] %s() -> 0", vm->hle[id].name);
    w64_ret(c, 0);
}

static void hle_SDL_RunApp(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t main_fn = w64_arg(vm, c, 2);

    /* Discover all enabled Data/Workshop/GPAK mods in mods_dir and wire native -modpaths! */
    char (*mod_paths)[512] = (char (*)[512])calloc(MEW_MAX_ACTIVE_MODS, 512);
    int nmods = mod_paths ? mew_vm_collect_data_mods(vm, mod_paths, MEW_MAX_ACTIVE_MODS) : 0;
    mew_vm_record_data_mods(vm, nmods, mod_paths);

    int argc = (nmods > 0) ? (3 + nmods) : 1;
    uint64_t argv = mew_vm_heap_alloc(vm, (uint64_t)(argc + 1) * 8ULL, true);
    uint64_t arg0 = mew_vm_alloc_cstr(vm, "Mewgenics.exe");
    mew_vm_write(vm, argv, &arg0, 8);
    if (nmods > 0) {
        char nbuf[32];
        snprintf(nbuf, sizeof(nbuf), "%d", nmods);
        uint64_t a1 = mew_vm_alloc_cstr(vm, "-modpaths");
        uint64_t a2 = mew_vm_alloc_cstr(vm, nbuf);
        mew_vm_write(vm, argv + 8,  &a1, 8);
        mew_vm_write(vm, argv + 16, &a2, 8);
        for (int i = 0; i < nmods; ++i) {
            uint64_t ap = mew_vm_alloc_cstr(vm, mod_paths[i]);
            mew_vm_write(vm, argv + (uint64_t)(3 + i) * 8ULL, &ap, 8);
            mew_vm_log(vm, "[mods] Native -modpaths[%d]: %s", i, mod_paths[i]);
        }
        mew_vm_log(vm, "[mods] Mounted %d data/workshop mod(s) via native -modpaths", nmods);
    }
    free(mod_paths);

    mew_vm_log(vm, "[sdl] SDL_RunApp -> calling SDL_main(argc=%d) at 0x%llx", argc, (unsigned long long)main_fn);
    mew_x64_call_guest(vm, c, main_fn, (uint64_t)argc, argv, 0, 0, 0);
    w64_ret(c, c->gpr[MEW_RAX]);
}

static void hle_SDL_Init(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    mew_vm_log(vm, "[sdl] SDL_Init(flags=0x%x) -> true", (unsigned)w64_arg(vm, c, 0));
    w64_ret(c, 1); /* SDL3: true = success */
}

static void hle_SDL_CreateWindow(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    char title[128] = "Mewgenics";
    mew_vm_read_cstr(vm, w64_arg(vm, c, 0), title, sizeof(title));
    int w = (int)w64_arg(vm, c, 1);
    int h = (int)w64_arg(vm, c, 2);
    if (w <= 0) w = 1280;
    if (h <= 0) h = 720;
    if (st->win_created) {
        mew_vm_log(vm, "[sdl] SDL_CreateWindow('%s', %dx%d) -> reusing existing window", title, w, h);
        w64_ret(c, 0x5D100001ULL);
        return;
    }
    int ow = w, oh = h;
    if (vm->host.create_window) {
        vm->host.create_window(vm->host.host_ctx, title, w, h, &ow, &oh);
    }
    st->win_created = true;
    vm->win_w = ow; vm->win_h = oh;
    mew_vm_log(vm, "[sdl] SDL_CreateWindow('%s', %dx%d) -> actual %dx%d", title, w, h, ow, oh);
    w64_ret(c, 0x5D100001ULL);
}

static void hle_SDL_ShowSimpleMessageBox(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char title[256] = {0}, msg[1024] = {0};
    mew_vm_read_cstr(vm, w64_arg(vm, c, 1), title, sizeof(title));
    mew_vm_read_cstr(vm, w64_arg(vm, c, 2), msg, sizeof(msg));
    mew_vm_log(vm, "[sdl-msgbox] '%s': %s", title, msg);
    w64_ret(c, 1);
}

static void hle_SDL_GL_CreateContext(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st->gl_created) { w64_ret(c, 0x5D100002ULL); return; }
    bool ok = true;
    if (vm->host.create_gl_context) ok = vm->host.create_gl_context(vm->host.host_ctx);
    st->gl_created = ok;
    mew_vm_log(vm, "[sdl] SDL_GL_CreateContext() -> %s", ok ? "OK" : "FAILED");
    w64_ret(c, ok ? 0x5D100002ULL : 0ULL);
}

static void hle_SDL_GL_SwapWindow(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st) st->tbo_used_by_draw = false;
    vm->frame_count++;
    if (vm->host.swap_buffers) vm->host.swap_buffers(vm->host.host_ctx);
    if (vm->frame_count <= 5 || (vm->frame_count % 300) == 0) {
        mew_vm_log(vm, "[sdl] Frame #%llu swapped (draws=%llu, aot=%llu/%llu, ram=%u MB)",
                   (unsigned long long)vm->frame_count, (unsigned long long)vm->draw_call_count,
                   (unsigned long long)c->aot_insn_count,
                   (unsigned long long)(c->insn_count + c->aot_insn_count),
                   mew_vm_get_ram_mb(vm));
    }
    w64_ret(c, 1);
}

static void hle_SDL_GL_GetSwapInterval(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t p = w64_arg(vm, c, 0);
    int32_t interval = 1;
    if (p) mew_vm_write(vm, p, &interval, 4);
    w64_ret(c, 1);
}

static void hle_SDL_PumpEvents(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)c; (void)id; (void)ud;
    if (vm->host.pump_events) vm->host.pump_events(vm->host.host_ctx, vm);
}

static void hle_SDL_PollEvent(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    if (vm->host.pump_events) vm->host.pump_events(vm->host.host_ctx, vm);
    /* Lock-free empty fast path: avoids vm->lock contention on 99% of frames! */
    if (__atomic_load_n(&vm->event_head, __ATOMIC_ACQUIRE) == __atomic_load_n(&vm->event_tail, __ATOMIC_ACQUIRE)) {
        w64_ret(c, 0);
        return;
    }
    uint64_t ev_va = w64_arg(vm, c, 0);
    mew_vm_lock(vm);
    if (vm->event_head == vm->event_tail) {
        mew_vm_unlock(vm);
        w64_ret(c, 0);
        return;
    }
    MewSdlEvent ev = vm->event_q[vm->event_head];
    __atomic_store_n(&vm->event_head, (vm->event_head + 1u) % MEW_SDL_EVENT_QUEUE_CAP, __ATOMIC_RELEASE);
    mew_vm_unlock(vm);
    if (ev_va) mew_vm_write(vm, ev_va, ev.raw, sizeof(ev.raw));
    w64_ret(c, 1);
}

static void hle_SDL_GetPerformanceFrequency(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud; w64_ret(c, 10000000ULL /* 10 MHz matching native Windows QPF; prevents dt*1e9 int64 overflow */);
}
static void hle_SDL_GetPerformanceCounter(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud; w64_ret(c, now_ns() / 100ULL);
}
static void hle_SDL_DelayPrecise(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint64_t ns = w64_arg(vm, c, 0);
    uint32_t us = (uint32_t)(ns / 1000ULL);
    if (us > 16000u) us = 16000u;
#ifdef _WIN32
    if (us >= 1000u) Sleep(us / 1000u);
#elif defined(MEW_USE_GLES3)
    /* On iOS, CADisplayLink paces ios_swap_buffers_cb cleanly to exact VBlank (60Hz/30Hz);
     * skipping usleep here eliminates double-sleeping and CoreAnimation beat jitter! */
    (void)us;
#else
    if (us > 0) usleep(us);
#endif
}

static void hle_SDL_GetWindowSize(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    if (vm->host.get_window_size) vm->host.get_window_size(vm->host.host_ctx, &vm->win_w, &vm->win_h);
    uint64_t pw = w64_arg(vm, c, 1), ph = w64_arg(vm, c, 2);
    int32_t w = vm->win_w, h = vm->win_h;
    if (pw) mew_vm_write(vm, pw, &w, 4);
    if (ph) mew_vm_write(vm, ph, &h, 4);
    w64_ret(c, 1);
}
static void hle_SDL_SetWindowSize(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int w = (int)w64_arg(vm, c, 1), h = (int)w64_arg(vm, c, 2);
    /* On fixed full-screen canvases (iOS CAEAGLLayer / borderless host), keep host backing size! */
    if (vm->host.get_window_size) {
        int hw = 0, hh = 0;
        vm->host.get_window_size(vm->host.host_ctx, &hw, &hh);
        if (hw > 0 && hh > 0) { vm->win_w = hw; vm->win_h = hh; }
    } else if (w > 0 && h > 0) {
        vm->win_w = w; vm->win_h = h;
    }
    mew_vm_log(vm, "[sdl] SDL_SetWindowSize(req=%dx%d -> actual=%dx%d)", w, h, vm->win_w, vm->win_h);
    w64_ret(c, 1);
}
static void hle_SDL_GetWindowPosition(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t px = w64_arg(vm, c, 1), py = w64_arg(vm, c, 2);
    int32_t z = 0;
    if (px) mew_vm_write(vm, px, &z, 4);
    if (py) mew_vm_write(vm, py, &z, 4);
    w64_ret(c, 1);
}
static void hle_SDL_GetWindowFlags(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    w64_ret(c, 0x00000002ULL /* OPENGL */ | 0x00000200ULL /* INPUT_FOCUS */ | 0x00000400ULL /* MOUSE_FOCUS */);
}
static void hle_SDL_GetDisplayMode(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    if (vm->host.get_window_size) vm->host.get_window_size(vm->host.host_ctx, &vm->win_w, &vm->win_h);
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (!st->display_mode_va) {
        st->display_mode_va = mew_vm_heap_alloc(vm, 64, true);
    }
    uint8_t dm[40] = {0};
    uint32_t did = 1, fmt = 0x16161804u;
    int32_t w = vm->win_w, h = vm->win_h, num = 60, den = 1;
    float dens = 1.0f, hz = 60.0f;
    memcpy(dm + 0, &did, 4); memcpy(dm + 4, &fmt, 4);
    memcpy(dm + 8, &w, 4); memcpy(dm + 12, &h, 4);
    memcpy(dm + 16, &dens, 4); memcpy(dm + 20, &hz, 4);
    memcpy(dm + 24, &num, 4); memcpy(dm + 28, &den, 4);
    mew_vm_write(vm, st->display_mode_va, dm, sizeof(dm));
    w64_ret(c, st->display_mode_va);
}
static void hle_SDL_GetMouseState(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t px = w64_arg(vm, c, 0), py = w64_arg(vm, c, 1);
    if (px) mew_vm_write(vm, px, &vm->mouse_x, 4);
    if (py) mew_vm_write(vm, py, &vm->mouse_y, 4);
    w64_ret(c, vm->mouse_buttons);
}
static void hle_SDL_GetBasePath(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (!st->base_path_va) {
        char buf[520];
        snprintf(buf, sizeof(buf), "%s/", vm->game_dir[0] ? vm->game_dir : ".");
        st->base_path_va = mew_vm_alloc_cstr(vm, buf);
    }
    w64_ret(c, st->base_path_va);
}
static void hle_SDL_GetPrefPath(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char buf[520];
    snprintf(buf, sizeof(buf), "%s/", vm->pref_dir[0] ? vm->pref_dir : (vm->game_dir[0] ? vm->game_dir : "."));
    w64_ret(c, mew_vm_alloc_cstr(vm, buf));
}
static void hle_SDL_malloc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud; w64_ret(c, mew_vm_heap_alloc(vm, w64_arg(vm, c, 0), false));
}
static void hle_SDL_free(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud; mew_vm_heap_free(vm, w64_arg(vm, c, 0));
}
static void hle_SDL_GetCurrentVideoDriver(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (!st->video_driver_va) st->video_driver_va = mew_vm_alloc_cstr(vm, "uikit");
    w64_ret(c, st->video_driver_va);
}
static void hle_SDL_GetEmptyStr(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (!st->empty_str_va) st->empty_str_va = mew_vm_alloc_cstr(vm, "");
    w64_ret(c, st->empty_str_va);
}
static void hle_SDL_GetScancodeFromKey(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t key = (uint32_t)w64_arg(vm, c, 0);
    if (key & (1u << 30)) { w64_ret(c, key & ~(1u << 30)); return; }
    if (key >= 'a' && key <= 'z') { w64_ret(c, 4u + (key - 'a')); return; }
    if (key >= '1' && key <= '9') { w64_ret(c, 30u + (key - '1')); return; }
    if (key == '0') { w64_ret(c, 39u); return; }
    if (key == '\r') { w64_ret(c, 40u); return; }
    if (key == 27) { w64_ret(c, 41u); return; }
    if (key == '\b') { w64_ret(c, 42u); return; }
    if (key == '\t') { w64_ret(c, 43u); return; }
    if (key == ' ') { w64_ret(c, 44u); return; }
    w64_ret(c, key & 0x1FFu);
}
static void hle_SDL_GetKeyFromScancode(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
    uint32_t sc = (uint32_t)w64_arg(vm, c, 0);
    if (sc >= 4 && sc <= 29) { w64_ret(c, 'a' + (sc - 4)); return; }
    if (sc >= 30 && sc <= 38) { w64_ret(c, '1' + (sc - 30)); return; }
    if (sc == 39) { w64_ret(c, '0'); return; }
    w64_ret(c, sc | (1u << 30));
}

/* ---------- FAudio HLE (Clean Audio State Machine) ---------- */
static void hle_FAudioCreate(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t out_pp = w64_arg(vm, c, 0);
    uint64_t obj = mew_vm_heap_alloc(vm, 64, true);
    if (out_pp) mew_vm_write(vm, out_pp, &obj, 8);
    w64_ret(c, 0 /* S_OK */);
}
static void hle_FAudio_CreateVoice(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t out_pp = w64_arg(vm, c, 1);
    uint64_t obj = mew_vm_heap_alloc(vm, 64, true);
    if (out_pp) mew_vm_write(vm, out_pp, &obj, 8);
    w64_ret(c, 0);
}
static void hle_FAudio_GetDeviceDetails(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint64_t det_va = w64_arg(vm, c, 2);
    if (det_va) {
        /* OutputFormat WAVEFORMATEXTENSIBLE sits at offset 1028 in FAudioDeviceDetails */
        uint16_t fmt = 1, ch = 2, bps = 16, blk = 4;
        uint32_t rate = 48000, avg = 192000;
        mew_vm_write(vm, det_va + 1028 + 0, &fmt, 2);
        mew_vm_write(vm, det_va + 1028 + 2, &ch, 2);
        mew_vm_write(vm, det_va + 1028 + 4, &rate, 4);
        mew_vm_write(vm, det_va + 1028 + 8, &avg, 4);
        mew_vm_write(vm, det_va + 1028 + 12, &blk, 2);
        mew_vm_write(vm, det_va + 1028 + 14, &bps, 2);
    }
    w64_ret(c, 0);
}
static void hle_FAudioSourceVoice_GetState(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st->audio_start_ns == 0) st->audio_start_ns = now_ns();
    uint64_t elapsed_ns = now_ns() - st->audio_start_ns;
    uint64_t samples = (elapsed_ns / 1000ULL) * 48ULL / 1000ULL; /* 48 kHz monotonic playback clock */
    uint64_t st_va = w64_arg(vm, c, 1);
    if (st_va) {
        uint8_t z[24] = {0};
        memcpy(z + 16, &samples, 8);
        mew_vm_write(vm, st_va, z, sizeof(z));
    }
}

/* ---------- OpenGL 3.2 <-> Native OpenGL (Windows) / Hardware OpenGLES 3.0 (iOS) ---------- */
#if defined(_WIN32)
#define GL_PROC_TYPED(ret, name, args) typedef ret (GL_APIENTRY *pfn_##name) args
#define GET_WIN_GL(name) ((pfn_##name)(vm->host.gl_get_proc ? vm->host.gl_get_proc(vm->host.host_ctx, #name) : NULL))
#endif

static uint32_t translate_gl_enum_for_es3(uint32_t e) {
#if defined(MEW_USE_GLES3)
    if (e == 0x80E1u /* GL_BGRA */) return GL_RGBA;
    if (e == 0x812Du /* GL_CLAMP_TO_BORDER */) return GL_CLAMP_TO_EDGE;
#endif
    return e;
}

static void hle_wglGetCurrentDC(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm; (void)id; (void)ud; w64_ret(c, 0xDC000001ULL); }
static void hle_wglGetProcAddress(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char name[128] = {0};
    mew_vm_read_cstr(vm, w64_arg(vm, c, 0), name, sizeof(name));
    w64_ret(c, mew_gl_resolve_proc(vm, name));
}

static void hle_glGetString(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t name = (uint32_t)w64_arg(vm, c, 0);
    if (!st->gl_version_va) {
        st->gl_vendor_va   = mew_vm_alloc_cstr(vm, "Apple / Mewgenics-Recomp");
        st->gl_renderer_va = mew_vm_alloc_cstr(vm, vm->host.is_gles3 ? "Apple GPU (OpenGL ES 3.0 Zero-JIT)" : "Mewgenics Zero-JIT OpenGL 3.2");
        st->gl_version_va  = mew_vm_alloc_cstr(vm, "3.2.0 MewRecomp");
        st->gl_glsl_va     = mew_vm_alloc_cstr(vm, "1.50 MewRecomp");
        /* Deliberately OMIT GL_ARB_shader_storage_buffer_object & GL_ARB_buffer_storage
           so Mewgenics cleanly uses #version 150 cursor_basic.shader instead of #version 430! */
        st->gl_exts_va     = mew_vm_alloc_cstr(vm, "GL_ARB_vertex_array_object GL_ARB_framebuffer_object GL_ARB_texture_float GL_ARB_instanced_arrays GL_EXT_texture_filter_anisotropic");
    }
    if (name == 0x1F00) w64_ret(c, st->gl_vendor_va);
    else if (name == 0x1F01) w64_ret(c, st->gl_renderer_va);
    else if (name == 0x1F02) w64_ret(c, st->gl_version_va);
    else if (name == 0x8B8C) w64_ret(c, st->gl_glsl_va);
    else if (name == 0x1F03) w64_ret(c, st->gl_exts_va);
    else w64_ret(c, st->gl_exts_va);
}

static void hle_glGetStringi(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (!st->empty_str_va) st->empty_str_va = mew_vm_alloc_cstr(vm, "");
    w64_ret(c, st->empty_str_va);
}

static void hle_glGetIntegerv(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t pname = (uint32_t)w64_arg(vm, c, 0);
    uint64_t dst = w64_arg(vm, c, 1);
    if (!dst) return;
    int32_t vals[4] = {0, 0, 0, 0};
    int cnt = 1;
    if (pname == 0x821B /* GL_MAJOR_VERSION */) vals[0] = 3;
    else if (pname == 0x821C /* GL_MINOR_VERSION */) vals[0] = 2;
    else if (pname == 0x821D /* GL_NUM_EXTENSIONS */) vals[0] = 0;
    else {
        if (pname == 0x0BA2 /* GL_VIEWPORT */ || pname == 0x0C10 /* GL_SCISSOR_BOX */) cnt = 4;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
        glGetIntegerv(pname, vals);
#else
        if (pname == 0x0BA2) { vals[2] = vm->win_w; vals[3] = vm->win_h; }
        else if (pname == 0x0D33 /* GL_MAX_TEXTURE_SIZE */) vals[0] = 4096;
        else if (pname == 0x8872 /* GL_MAX_TEXTURE_IMAGE_UNITS */) vals[0] = 16;
#endif
    }
    mew_vm_write(vm, dst, vals, (size_t)cnt * 4u);
}

static void hle_glGetError(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    /* Never call glGetError() in the hot render loop on iOS — it forces a full CPU<->GPU sync stall! */
    w64_ret(c, 0);
#elif defined(_WIN32)
    w64_ret(c, glGetError());
#else
    w64_ret(c, 0);
#endif
}

static void hle_glViewport(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glViewport((GLint)w64_arg(vm,c,0), (GLint)w64_arg(vm,c,1), (GLsizei)w64_arg(vm,c,2), (GLsizei)w64_arg(vm,c,3));
#endif
}
static void hle_glScissor(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glScissor((GLint)w64_arg(vm,c,0), (GLint)w64_arg(vm,c,1), (GLsizei)w64_arg(vm,c,2), (GLsizei)w64_arg(vm,c,3));
#endif
}
static void hle_glClearColor(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glClearColor(w64_farg(c,0), w64_farg(c,1), w64_farg(c,2), w64_farg(c,3));
#endif
}
static void hle_glClear(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glClear((GLbitfield)w64_arg(vm,c,0));
#endif
}
static void hle_glEnable(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t cap = (uint32_t)w64_arg(vm,c,0);
#if defined(MEW_USE_GLES3)
    if (cap == 0x8642 /* GL_PROGRAM_POINT_SIZE */ || cap == 0x0DE1 /* GL_TEXTURE_2D */ || cap == 0x809D /* GL_MULTISAMPLE */ || cap == 0x8DB9 /* GL_FRAMEBUFFER_SRGB */ || cap == 0x0B20 /* GL_LINE_SMOOTH */) return;
#endif
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glEnable(cap);
#endif
}
static void hle_glDisable(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t cap = (uint32_t)w64_arg(vm,c,0);
#if defined(MEW_USE_GLES3)
    if (cap == 0x8642 || cap == 0x0DE1 || cap == 0x809D || cap == 0x8DB9 || cap == 0x0B20) return;
#endif
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glDisable(cap);
#endif
}
static void hle_glBlendFunc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glBlendFunc((GLenum)w64_arg(vm,c,0), (GLenum)w64_arg(vm,c,1));
#endif
}
static void hle_glBlendFuncSeparate(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glBlendFuncSeparate((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(GLenum)w64_arg(vm,c,3));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBlendFuncSeparate, (GLenum,GLenum,GLenum,GLenum));
    pfn_glBlendFuncSeparate fn = GET_WIN_GL(glBlendFuncSeparate);
    if (fn) fn((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(GLenum)w64_arg(vm,c,3));
#endif
}
static void hle_glBlendEquation(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glBlendEquation((GLenum)w64_arg(vm,c,0));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBlendEquation, (GLenum));
    pfn_glBlendEquation fn = GET_WIN_GL(glBlendEquation);
    if (fn) fn((GLenum)w64_arg(vm,c,0));
#endif
}
static void hle_glColorMask(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glColorMask((GLboolean)w64_arg(vm,c,0),(GLboolean)w64_arg(vm,c,1),(GLboolean)w64_arg(vm,c,2),(GLboolean)w64_arg(vm,c,3));
#endif
}
static void hle_glDepthMask(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glDepthMask((GLboolean)w64_arg(vm,c,0));
#endif
}
static void hle_glDepthFunc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glDepthFunc((GLenum)w64_arg(vm,c,0));
#endif
}
static void hle_glStencilFunc(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glStencilFunc((GLenum)w64_arg(vm,c,0),(GLint)w64_arg(vm,c,1),(GLuint)w64_arg(vm,c,2));
#endif
}
static void hle_glStencilOp(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glStencilOp((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2));
#endif
}
static void hle_glStencilMask(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glStencilMask((GLuint)w64_arg(vm,c,0));
#endif
}
static void hle_glPixelStorei(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t pn = (uint32_t)w64_arg(vm,c,0);
    int32_t pv = (int32_t)w64_arg(vm,c,1);
    if (pn == 0x0CF2u /* GL_UNPACK_ROW_LENGTH */) {
        ((SdlGlState *)vm->gl_state)->unpack_row_len = pv;
    }
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glPixelStorei((GLenum)pn, (GLint)pv);
#endif
}
static void hle_glLineWidth(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)vm; (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glLineWidth(w64_farg(c, 0));
#endif
}

/* Textures */
static void hle_glGenTextures(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n = (int32_t)w64_arg(vm,c,0); uint64_t dst = w64_arg(vm,c,1);
    if (n <= 0 || !dst) return;
    uint32_t *ids = (uint32_t *)calloc((size_t)n, 4);
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glGenTextures(n, ids);
#else
    static uint32_t gid = 1; for (int i=0;i<n;i++) ids[i]=gid++;
#endif
    mew_vm_write(vm, dst, ids, (size_t)n * 4u);
    free(ids);
}
static void hle_glDeleteTextures(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n = (int32_t)w64_arg(vm,c,0); uint64_t src = w64_arg(vm,c,1);
    if (n <= 0 || !src) return;
    uint32_t *ids = (uint32_t *)malloc((size_t)n * 4u);
    mew_vm_read(vm, src, ids, (size_t)n * 4u);
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st) {
        for (int32_t i = 0; i < n; ++i) {
            uint32_t tid = ids[i];
            if (!tid) continue;
            for (uint32_t u = 0; u < 32u; ++u) {
                if (st->bound_tex2d[u] == tid) st->bound_tex2d[u] = 0;
            }
            if (st->tbo_alloc_tex == tid) {
                if (st->tbo_ring_tex[1]) glDeleteTextures(2, &st->tbo_ring_tex[1]);
                st->tbo_ring_tex[0] = st->tbo_ring_tex[1] = st->tbo_ring_tex[2] = 0;
                st->tbo_alloc_tex = 0;
            }
        }
    }
#endif
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glDeleteTextures(n, ids);
#endif
    free(ids);
}
static void hle_glBindTexture(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt = (uint32_t)w64_arg(vm,c,0), tex = (uint32_t)w64_arg(vm,c,1);
    SdlGlState *st = (SdlGlState *)vm->gl_state;
#if defined(MEW_USE_GLES3)
    uint32_t u = st->active_tex_unit & 31u;
    if (tgt == 0x8C2Au /* GL_TEXTURE_BUFFER */) {
        st->bound_tbo_tex = tex;
        uint32_t actual = (tex && st->tbo_ring_tex[0] && tex == st->tbo_alloc_tex)
                        ? st->tbo_ring_tex[st->tbo_ring_idx] : tex;
        st->bound_tex2d[u] = actual;
        glBindTexture(GL_TEXTURE_2D, actual);
        return;
    }
    if (tgt == GL_TEXTURE_2D) {
        if (st->bound_tex2d[u] == tex) return;
        st->bound_tex2d[u] = tex;
    }
#else
    (void)st;
#endif
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glBindTexture((GLenum)tgt, (GLuint)tex);
#endif
}
static void hle_glActiveTexture(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t unit = (uint32_t)w64_arg(vm,c,0);
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (unit >= 0x84C0u && unit < 0x84E0u) st->active_tex_unit = unit - 0x84C0u;
#if defined(MEW_USE_GLES3)
    glActiveTexture((GLenum)unit);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glActiveTexture, (GLenum));
    pfn_glActiveTexture fn = GET_WIN_GL(glActiveTexture);
    if (fn) fn((GLenum)unit);
#endif
}
static void hle_glTexParameteri(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glTexParameteri((GLenum)w64_arg(vm,c,0), (GLenum)w64_arg(vm,c,1), (GLint)translate_gl_enum_for_es3((uint32_t)w64_arg(vm,c,2)));
#endif
}
static void hle_glTexImage2D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt = (uint32_t)w64_arg(vm,c,0), lvl = (uint32_t)w64_arg(vm,c,1);
    int32_t ifmt = (int32_t)w64_arg(vm,c,2), w = (int32_t)w64_arg(vm,c,3), h = (int32_t)w64_arg(vm,c,4), brd = (int32_t)w64_arg(vm,c,5);
    uint32_t fmt = translate_gl_enum_for_es3((uint32_t)w64_arg(vm,c,6));
    uint32_t typ = (uint32_t)w64_arg(vm,c,7);
    uint64_t pix_va = w64_arg(vm,c,8);
#if defined(MEW_USE_GLES3)
    if (ifmt == GL_RGBA || ifmt == 4) ifmt = GL_RGBA8;
    else if (ifmt == GL_RGB || ifmt == 3) ifmt = GL_RGB8;
    else if (ifmt == 0x8227 /* GL_RG */ || ifmt == 2) ifmt = 0x822B /* GL_RG8 */;
    else if (ifmt == 0x1903 /* GL_RED */ || ifmt == 1) ifmt = GL_R8;
    else if (ifmt == 0x1902 /* GL_DEPTH_COMPONENT */) ifmt = 0x81A6 /* GL_DEPTH_COMPONENT24 */;
#endif
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const void *tmp = NULL;
    if (pix_va && w > 0 && h > 0) {
        size_t bpp = (fmt == 0x1903 /* RED */ || fmt == 0x1906 /* ALPHA */) ? 1 :
                     (fmt == 0x8227 /* RG */ ? 2 : (fmt == 0x1907 /* RGB */ ? 3 : 4));
        if (typ == 0x1406 /* FLOAT */) bpp *= 4;
        else if (typ == 0x140B /* HALF_FLOAT */ || typ == 0x1403 /* UNSIGNED_SHORT */) bpp *= 2;
        size_t sz = (size_t)w * (size_t)h * bpp;
        tmp = gl_guest_read_fast(vm, st, pix_va, sz);
    }
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glTexImage2D(tgt, (GLint)lvl, ifmt, w, h, brd, fmt, typ, tmp);
#endif
    gl_scratch_trim(st);
}
static void hle_glCopyTexSubImage2D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glCopyTexSubImage2D((GLenum)w64_arg(vm,c,0), (GLint)w64_arg(vm,c,1),
                        (GLint)w64_arg(vm,c,2), (GLint)w64_arg(vm,c,3),
                        (GLint)w64_arg(vm,c,4), (GLint)w64_arg(vm,c,5),
                        (GLsizei)w64_arg(vm,c,6), (GLsizei)w64_arg(vm,c,7));
#endif
}
static void hle_glCopyTexImage2D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t ifmt = (uint32_t)w64_arg(vm,c,2);
#if defined(MEW_USE_GLES3)
    if (ifmt == GL_RGBA || ifmt == 4) ifmt = GL_RGBA8;
    else if (ifmt == GL_RGB || ifmt == 3) ifmt = GL_RGB8;
#endif
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glCopyTexImage2D((GLenum)w64_arg(vm,c,0), (GLint)w64_arg(vm,c,1),
                     (GLenum)ifmt, (GLint)w64_arg(vm,c,3), (GLint)w64_arg(vm,c,4),
                     (GLsizei)w64_arg(vm,c,5), (GLsizei)w64_arg(vm,c,6), (GLint)w64_arg(vm,c,7));
#endif
}
static void hle_glTexSubImage2D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt = (uint32_t)w64_arg(vm,c,0), lvl = (uint32_t)w64_arg(vm,c,1);
    int32_t x = (int32_t)w64_arg(vm,c,2), y = (int32_t)w64_arg(vm,c,3), w = (int32_t)w64_arg(vm,c,4), h = (int32_t)w64_arg(vm,c,5);
    uint32_t fmt = translate_gl_enum_for_es3((uint32_t)w64_arg(vm,c,6)), typ = (uint32_t)w64_arg(vm,c,7);
    uint64_t pix_va = w64_arg(vm,c,8);
    if (!pix_va || w <= 0 || h <= 0) return;
    size_t bpp = (fmt == 0x1903 || fmt == 0x1906) ? 1 : (fmt == 0x1907 ? 3 : 4);
    if (typ == 0x1406) bpp *= 4;
    size_t sz = (size_t)w * (size_t)h * bpp;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const void *tmp = gl_guest_read_fast(vm, st, pix_va, sz);
    if (tmp) {
#if defined(_WIN32) || defined(MEW_USE_GLES3)
        glTexSubImage2D(tgt, (GLint)lvl, x, y, w, h, fmt, typ, tmp);
#endif
    }
}
#if defined(MEW_USE_GLES3)
static inline void es3_mark_tbo_dirty(SdlGlState *st, size_t lo, size_t hi) {
    if (hi <= lo) return;
    if (!st->tbo_dirty) {
        st->tbo_dirty = true;
        st->tbo_dirty_lo = lo;
        st->tbo_dirty_hi = hi;
    } else {
        if (lo < st->tbo_dirty_lo) st->tbo_dirty_lo = lo;
        if (hi > st->tbo_dirty_hi) st->tbo_dirty_hi = hi;
    }
}

static void es3_flush_tbo_if_dirty(SdlGlState *st) {
    if (!st || !st->tbo_dirty || !st->bound_tbo_tex || !st->tbo_shadow_data || st->tbo_shadow_len == 0) return;
    size_t nfloats = (st->tbo_shadow_len + 3u) / 4u;
    int rows = (int)((nfloats + 1023u) / 1024u);
    if (rows < 1) rows = 1;

    /* Lazily initialize 3-texture TBO ring (slot 0 = game's own tex ID, slots 1..2 = shadow ring)
     * so mid-frame TBO updates rotate to a fresh texture and NEVER stall Apple's Metal-backed GLES3! */
    if (st->tbo_alloc_tex != st->bound_tbo_tex) {
        if (st->tbo_ring_tex[1]) glDeleteTextures(2, &st->tbo_ring_tex[1]);
        st->tbo_ring_tex[0] = st->bound_tbo_tex;
        glGenTextures(2, &st->tbo_ring_tex[1]);
        st->tbo_ring_rows[0] = st->tbo_ring_rows[1] = st->tbo_ring_rows[2] = 0;
        st->tbo_ring_idx = 0;
        st->tbo_alloc_tex = st->bound_tbo_tex;
        st->tbo_needs_realloc = true;
    }

    uint32_t old_active_tex = st->tbo_ring_tex[st->tbo_ring_idx];
    bool rotated = false;
    if (st->tbo_used_by_draw && st->tbo_ring_tex[1] && st->tbo_ring_tex[2]) {
        st->tbo_ring_idx = (st->tbo_ring_idx + 1) % 3;
        rotated = true;
    }
    uint32_t dst_tex = st->tbo_ring_tex[st->tbo_ring_idx];
    int *dst_rows = &st->tbo_ring_rows[st->tbo_ring_idx];

    uint32_t unit = st->active_tex_unit & 31u;
    uint32_t prev_tex = st->bound_tex2d[unit];
    if (st->unpack_row_len != 0) glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);

    if (prev_tex != dst_tex) glBindTexture(GL_TEXTURE_2D, dst_tex);
    if (st->tbo_needs_realloc || *dst_rows != rows || rotated) {
        if (*dst_rows != rows) {
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
            glTexImage2D(GL_TEXTURE_2D, 0, GL_R32F, 1024, rows, 0, GL_RED, GL_FLOAT, st->tbo_shadow_data);
            *dst_rows = rows;
        } else {
            /* Full shadow upload into freshly rotated idle ring texture -> ZERO GPU wait! */
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 1024, rows, GL_RED, GL_FLOAT, st->tbo_shadow_data);
        }
        st->tbo_needs_realloc = false;
    } else if (st->tbo_dirty_hi > st->tbo_dirty_lo) {
        int row0 = (int)(st->tbo_dirty_lo / 4096u);
        int row1 = (int)((st->tbo_dirty_hi + 4095u) / 4096u);
        if (row0 < 0) row0 = 0;
        if (row1 > rows) row1 = rows;
        if (row1 > row0) {
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, row0, 1024, row1 - row0, GL_RED, GL_FLOAT,
                            st->tbo_shadow_data + (size_t)row0 * 4096u);
        }
    }

    if (st->unpack_row_len != 0) glPixelStorei(GL_UNPACK_ROW_LENGTH, st->unpack_row_len);

    /* If we rotated to a new ring texture, rebind every texture unit that had the old TBO texture! */
    if (rotated && old_active_tex != dst_tex) {
        for (uint32_t u = 0; u < 16u; ++u) {
            if (st->bound_tex2d[u] == old_active_tex) {
                if (u != unit) glActiveTexture(GL_TEXTURE0 + u);
                glBindTexture(GL_TEXTURE_2D, dst_tex);
                st->bound_tex2d[u] = dst_tex;
                if (u != unit) glActiveTexture(GL_TEXTURE0 + unit);
            }
        }
        if (st->bound_tex2d[unit] != dst_tex) {
            glBindTexture(GL_TEXTURE_2D, st->bound_tex2d[unit]);
        }
    } else if (prev_tex != dst_tex) {
        glBindTexture(GL_TEXTURE_2D, prev_tex);
    }

    st->tbo_dirty = false;
    st->tbo_dirty_lo = ~(size_t)0;
    st->tbo_dirty_hi = 0;
}

static inline void es3_apply_vao_bv(SdlGlState *st, int32_t bv) {
    if (!st || st->bound_vao >= 64) return;
    MewVaoState *vs = &st->vaos[st->bound_vao];
    if (__builtin_expect(vs->applied_bv == bv, 1)) return;
    uint32_t cur_vbo = st->bound_array_vbo;
    for (int i = 0; i < 16; ++i) {
        MewVaoAttrib *a = &vs->attr[i];
        if (!a->enabled || a->divisor != 0 || a->stride <= 0) continue;
        if (a->vbo != cur_vbo) {
            glBindBuffer(GL_ARRAY_BUFFER, a->vbo);
            cur_vbo = a->vbo;
        }
        uintptr_t shifted = (uintptr_t)(a->offset + (uint64_t)(int64_t)bv * (uint64_t)a->stride);
        if (a->is_int) glVertexAttribIPointer((GLuint)i, a->size, a->type, a->stride, (const void *)shifted);
        else           glVertexAttribPointer((GLuint)i, a->size, a->type, a->normalized, a->stride, (const void *)shifted);
    }
    if (cur_vbo != st->bound_array_vbo) {
        glBindBuffer(GL_ARRAY_BUFFER, st->bound_array_vbo);
    }
    vs->applied_bv = bv;
}
#endif

static void hle_glTexBuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    st->bound_tbo_buf = (uint32_t)w64_arg(vm,c,2);
    st->tbo_needs_realloc = true;
    es3_mark_tbo_dirty(st, 0, st->tbo_shadow_len);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glTexBuffer, (GLenum, GLenum, GLuint));
    pfn_glTexBuffer fn = GET_WIN_GL(glTexBuffer);
    if (fn) fn((GLenum)w64_arg(vm,c,0), (GLenum)w64_arg(vm,c,1), (GLuint)w64_arg(vm,c,2));
#endif
}
static void hle_glGenerateMipmap(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glGenerateMipmap((GLenum)w64_arg(vm,c,0));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGenerateMipmap, (GLenum));
    pfn_glGenerateMipmap fn = GET_WIN_GL(glGenerateMipmap);
    if (fn) fn((GLenum)w64_arg(vm,c,0));
#endif
}

/* Shaders & Programs (with LIVE GLSL 150 -> ES 3.00 transpilation on iOS!) */
static void hle_glCreateShader(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t stype = (uint32_t)w64_arg(vm,c,0);
    uint32_t sid = 0;
#if defined(MEW_USE_GLES3)
    sid = glCreateShader(stype);
#elif defined(_WIN32)
    GL_PROC_TYPED(GLuint, glCreateShader, (GLenum));
    pfn_glCreateShader fn = GET_WIN_GL(glCreateShader);
    if (fn) sid = fn(stype);
#else
    static uint32_t gid = 1; sid = gid++;
#endif
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (sid < 4096) st->shader_types[sid] = stype;
    w64_ret(c, sid);
}
static void hle_glShaderSource(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t sid = (uint32_t)w64_arg(vm,c,0);
    int32_t cnt = (int32_t)w64_arg(vm,c,1);
    uint64_t str_arr = w64_arg(vm,c,2);
    uint64_t len_arr = w64_arg(vm,c,3);
    if (cnt <= 0 || !str_arr) return;
    /* Concatenate guest shader sources */
    size_t cap = 65536, used = 0;
    char *full = (char *)calloc(1, cap);
    for (int32_t i = 0; i < cnt; ++i) {
        uint64_t sptr = 0; mew_vm_read(vm, str_arr + (uint64_t)i * 8ULL, &sptr, 8);
        int32_t slen = -1;
        if (len_arr) mew_vm_read(vm, len_arr + (uint64_t)i * 4ULL, &slen, 4);
        if (!sptr) continue;
        char chunk[16384];
        size_t take = 0;
        if (slen >= 0) {
            take = (size_t)slen < sizeof(chunk)-1 ? (size_t)slen : sizeof(chunk)-1;
            mew_vm_read(vm, sptr, chunk, take);
            chunk[take] = '\0';
        } else {
            mew_vm_read_cstr(vm, sptr, chunk, sizeof(chunk));
            take = strlen(chunk);
        }
        if (used + take + 2 >= cap) { cap = (used + take + 4096) * 2; full = (char *)realloc(full, cap); }
        memcpy(full + used, chunk, take); used += take; full[used] = '\0';
    }
    const char *final_src = full;
    char *transpiled = NULL;
    if (vm->host.is_gles3) {
        SdlGlState *st = (SdlGlState *)vm->gl_state;
        bool is_vs = (sid < 4096 && st->shader_types[sid] == 0x8B31 /* GL_VERTEX_SHADER */);
        size_t tcap = used + 4096;
        transpiled = (char *)calloc(1, tcap);
        bool ok = false;
        mew_autofix_transpile_shader_es300(full, "", is_vs, transpiled, tcap, &ok);
        if (ok && transpiled[0]) final_src = transpiled;
    }
#if defined(MEW_USE_GLES3)
    glShaderSource(sid, 1, &final_src, NULL);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glShaderSource, (GLuint, GLsizei, const GLchar *const*, const GLint *));
    pfn_glShaderSource fn = GET_WIN_GL(glShaderSource);
    if (fn) fn(sid, 1, &final_src, NULL);
#endif
    free(transpiled);
    free(full);
}
static void hle_glCompileShader(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t sid = (uint32_t)w64_arg(vm,c,0);
#if defined(MEW_USE_GLES3)
    glCompileShader((GLuint)sid);
    GLint ok = 0;
    glGetShaderiv((GLuint)sid, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[512] = {0}; GLsizei l = 0;
        glGetShaderInfoLog((GLuint)sid, sizeof(log) - 1, &l, log);
        mew_vm_log(vm, "[gles3-shader-err] shader #%u failed: %s", sid, log);
    }
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glCompileShader, (GLuint));
    GL_PROC_TYPED(void, glGetShaderiv, (GLuint, GLenum, GLint*));
    GL_PROC_TYPED(void, glGetShaderInfoLog, (GLuint, GLsizei, GLsizei*, GLchar*));
    pfn_glCompileShader fn = GET_WIN_GL(glCompileShader);
    if (fn) {
        fn((GLuint)sid);
        pfn_glGetShaderiv gi = GET_WIN_GL(glGetShaderiv);
        GLint ok = 1;
        if (gi) gi((GLuint)sid, 0x8B81 /* GL_COMPILE_STATUS */, &ok);
        if (!ok) {
            char log[512] = {0}; GLsizei l = 0;
            pfn_glGetShaderInfoLog glg = GET_WIN_GL(glGetShaderInfoLog);
            if (glg) glg((GLuint)sid, sizeof(log) - 1, &l, log);
            mew_vm_log(vm, "[gl-shader-err] shader #%u failed: %s", sid, log);
        }
    }
#endif
}
static void hle_glGetShaderiv(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t v = 1;
#if defined(MEW_USE_GLES3)
    glGetShaderiv((GLuint)w64_arg(vm,c,0), (GLenum)w64_arg(vm,c,1), &v);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGetShaderiv, (GLuint, GLenum, GLint*));
    pfn_glGetShaderiv fn = GET_WIN_GL(glGetShaderiv);
    if (fn) fn((GLuint)w64_arg(vm,c,0), (GLenum)w64_arg(vm,c,1), &v);
#endif
    uint64_t dst = w64_arg(vm,c,2);
    if (dst) mew_vm_write(vm, dst, &v, 4);
}
static void hle_glGetShaderInfoLog(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t cap = (int32_t)w64_arg(vm,c,1); uint64_t lva = w64_arg(vm,c,2), sva = w64_arg(vm,c,3);
    char buf[1024] = {0}; int32_t len = 0;
#if defined(MEW_USE_GLES3)
    glGetShaderInfoLog((GLuint)w64_arg(vm,c,0), cap < 1024 ? cap : 1023, &len, buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGetShaderInfoLog, (GLuint, GLsizei, GLsizei*, GLchar*));
    pfn_glGetShaderInfoLog fn = GET_WIN_GL(glGetShaderInfoLog);
    if (fn) fn((GLuint)w64_arg(vm,c,0), cap < 1024 ? cap : 1023, &len, buf);
#endif
    if (lva) mew_vm_write(vm, lva, &len, 4);
    if (sva && cap > 0) mew_vm_write(vm, sva, buf, (size_t)len + 1);
}
static void hle_glDeleteShader(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glDeleteShader((GLuint)w64_arg(vm,c,0));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDeleteShader, (GLuint));
    pfn_glDeleteShader fn = GET_WIN_GL(glDeleteShader);
    if (fn) fn((GLuint)w64_arg(vm,c,0));
#endif
}
static void hle_glCreateProgram(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t pid = 0;
#if defined(MEW_USE_GLES3)
    pid = glCreateProgram();
#elif defined(_WIN32)
    GL_PROC_TYPED(GLuint, glCreateProgram, (void));
    pfn_glCreateProgram fn = GET_WIN_GL(glCreateProgram);
    if (fn) pid = fn();
#else
    static uint32_t gid = 1; pid = gid++;
#endif
    w64_ret(c, pid);
}
static void hle_glAttachShader(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glAttachShader((GLuint)w64_arg(vm,c,0), (GLuint)w64_arg(vm,c,1));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glAttachShader, (GLuint, GLuint));
    pfn_glAttachShader fn = GET_WIN_GL(glAttachShader);
    if (fn) fn((GLuint)w64_arg(vm,c,0), (GLuint)w64_arg(vm,c,1));
#endif
}
static void hle_glDetachShader(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glDetachShader((GLuint)w64_arg(vm,c,0), (GLuint)w64_arg(vm,c,1));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDetachShader, (GLuint, GLuint));
    pfn_glDetachShader fn = GET_WIN_GL(glDetachShader);
    if (fn) fn((GLuint)w64_arg(vm,c,0), (GLuint)w64_arg(vm,c,1));
#endif
}
static void hle_glGetActiveUniform(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t prog = (uint32_t)w64_arg(vm,c,0), idx = (uint32_t)w64_arg(vm,c,1);
    int32_t buf_sz = (int32_t)w64_arg(vm,c,2);
    uint64_t len_va = w64_arg(vm,c,3), sz_va = w64_arg(vm,c,4), typ_va = w64_arg(vm,c,5), nm_va = w64_arg(vm,c,6);
    int32_t len = 0, usize = 0; uint32_t utype = 0;
    char name[256] = {0};
    int32_t cap = (buf_sz > 0 && buf_sz < 256) ? buf_sz : 255;
#if defined(MEW_USE_GLES3)
    glGetActiveUniform(prog, idx, cap, &len, &usize, &utype, name);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGetActiveUniform, (GLuint,GLuint,GLsizei,GLsizei*,GLint*,GLenum*,GLchar*));
    pfn_glGetActiveUniform fn = GET_WIN_GL(glGetActiveUniform);
    if (fn) fn(prog, idx, cap, &len, &usize, &utype, name);
#endif
    if (len_va) mew_vm_write(vm, len_va, &len, 4);
    if (sz_va) mew_vm_write(vm, sz_va, &usize, 4);
    if (typ_va) mew_vm_write(vm, typ_va, &utype, 4);
    if (nm_va && buf_sz > 0) mew_vm_write(vm, nm_va, name, (size_t)len + 1);
}
static void hle_glLinkProgram(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glLinkProgram((GLuint)w64_arg(vm,c,0));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glLinkProgram, (GLuint));
    pfn_glLinkProgram fn = GET_WIN_GL(glLinkProgram);
    if (fn) fn((GLuint)w64_arg(vm,c,0));
#endif
}
static void hle_glUseProgram(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t prog = (uint32_t)w64_arg(vm,c,0);
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st->bound_program == prog) return;
    st->bound_program = prog;
    glUseProgram((GLuint)prog);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUseProgram, (GLuint));
    pfn_glUseProgram fn = GET_WIN_GL(glUseProgram);
    if (fn) fn((GLuint)prog);
#endif
}
static void hle_glDeleteProgram(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t prog = (uint32_t)w64_arg(vm,c,0);
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st && st->bound_program == prog) st->bound_program = 0;
    glDeleteProgram((GLuint)prog);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDeleteProgram, (GLuint));
    pfn_glDeleteProgram fn = GET_WIN_GL(glDeleteProgram);
    if (fn) fn((GLuint)prog);
#else
    (void)prog;
#endif
}
static void hle_glGetProgramiv(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t v = 1;
#if defined(MEW_USE_GLES3)
    glGetProgramiv((GLuint)w64_arg(vm,c,0), (GLenum)w64_arg(vm,c,1), &v);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGetProgramiv, (GLuint, GLenum, GLint*));
    pfn_glGetProgramiv fn = GET_WIN_GL(glGetProgramiv);
    if (fn) fn((GLuint)w64_arg(vm,c,0), (GLenum)w64_arg(vm,c,1), &v);
#endif
    uint64_t dst = w64_arg(vm,c,2);
    if (dst) mew_vm_write(vm, dst, &v, 4);
}
static void hle_glGetProgramInfoLog(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t cap = (int32_t)w64_arg(vm,c,1); uint64_t lva = w64_arg(vm,c,2), sva = w64_arg(vm,c,3);
    char buf[1024] = {0}; int32_t len = 0;
#if defined(MEW_USE_GLES3)
    glGetProgramInfoLog((GLuint)w64_arg(vm,c,0), cap < 1024 ? cap : 1023, &len, buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGetProgramInfoLog, (GLuint, GLsizei, GLsizei*, GLchar*));
    pfn_glGetProgramInfoLog fn = GET_WIN_GL(glGetProgramInfoLog);
    if (fn) fn((GLuint)w64_arg(vm,c,0), cap < 1024 ? cap : 1023, &len, buf);
#endif
    if (lva) mew_vm_write(vm, lva, &len, 4);
    if (sva && cap > 0) mew_vm_write(vm, sva, buf, (size_t)len + 1);
}
static void hle_glGetUniformLocation(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char name[128] = {0}; mew_vm_read_cstr(vm, w64_arg(vm,c,1), name, sizeof(name));
    int32_t loc = -1;
#if defined(MEW_USE_GLES3)
    loc = glGetUniformLocation((GLuint)w64_arg(vm,c,0), name);
#elif defined(_WIN32)
    GL_PROC_TYPED(GLint, glGetUniformLocation, (GLuint, const GLchar*));
    pfn_glGetUniformLocation fn = GET_WIN_GL(glGetUniformLocation);
    if (fn) loc = fn((GLuint)w64_arg(vm,c,0), name);
#endif
    w64_ret(c, (uint64_t)(int64_t)loc);
}
static void hle_glGetAttribLocation(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char name[128] = {0}; mew_vm_read_cstr(vm, w64_arg(vm,c,1), name, sizeof(name));
    int32_t loc = -1;
#if defined(MEW_USE_GLES3)
    loc = glGetAttribLocation((GLuint)w64_arg(vm,c,0), name);
#elif defined(_WIN32)
    GL_PROC_TYPED(GLint, glGetAttribLocation, (GLuint, const GLchar*));
    pfn_glGetAttribLocation fn = GET_WIN_GL(glGetAttribLocation);
    if (fn) loc = fn((GLuint)w64_arg(vm,c,0), name);
#endif
    w64_ret(c, (uint64_t)(int64_t)loc);
}
static void hle_glBindAttribLocation(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    char name[128] = {0}; mew_vm_read_cstr(vm, w64_arg(vm,c,2), name, sizeof(name));
#if defined(MEW_USE_GLES3)
    glBindAttribLocation((GLuint)w64_arg(vm,c,0), (GLuint)w64_arg(vm,c,1), name);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBindAttribLocation, (GLuint, GLuint, const GLchar*));
    pfn_glBindAttribLocation fn = GET_WIN_GL(glBindAttribLocation);
    if (fn) fn((GLuint)w64_arg(vm,c,0), (GLuint)w64_arg(vm,c,1), name);
#endif
}

/* Uniforms */
static void hle_glUniform1i(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)id;(void)ud;
#if defined(MEW_USE_GLES3)
    glUniform1i((GLint)w64_arg(vm,c,0),(GLint)w64_arg(vm,c,1));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniform1i, (GLint,GLint)); pfn_glUniform1i fn=GET_WIN_GL(glUniform1i); if(fn) fn((GLint)w64_arg(vm,c,0),(GLint)w64_arg(vm,c,1));
#endif
}
static void hle_glUniform1f(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)id;(void)ud;
#if defined(MEW_USE_GLES3)
    glUniform1f((GLint)w64_arg(vm,c,0), w64_farg(c,1));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniform1f, (GLint,GLfloat)); pfn_glUniform1f fn=GET_WIN_GL(glUniform1f); if(fn) fn((GLint)w64_arg(vm,c,0), w64_farg(c,1));
#endif
}
static void hle_glUniform2f(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)id;(void)ud;
#if defined(MEW_USE_GLES3)
    glUniform2f((GLint)w64_arg(vm,c,0), w64_farg(c,1), w64_farg(c,2));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniform2f, (GLint,GLfloat,GLfloat)); pfn_glUniform2f fn=GET_WIN_GL(glUniform2f); if(fn) fn((GLint)w64_arg(vm,c,0), w64_farg(c,1), w64_farg(c,2));
#endif
}
static void hle_glUniform3f(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)id;(void)ud;
#if defined(MEW_USE_GLES3)
    glUniform3f((GLint)w64_arg(vm,c,0), w64_farg(c,1), w64_farg(c,2), w64_farg(c,3));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniform3f, (GLint,GLfloat,GLfloat,GLfloat)); pfn_glUniform3f fn=GET_WIN_GL(glUniform3f); if(fn) fn((GLint)w64_arg(vm,c,0), w64_farg(c,1), w64_farg(c,2), w64_farg(c,3));
#endif
}
static void hle_glUniform4f(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)id;(void)ud;
    uint32_t u4 = (uint32_t)w64_arg(vm,c,4); float f4; memcpy(&f4, &u4, 4);
#if defined(MEW_USE_GLES3)
    glUniform4f((GLint)w64_arg(vm,c,0), w64_farg(c,1), w64_farg(c,2), w64_farg(c,3), f4);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniform4f, (GLint,GLfloat,GLfloat,GLfloat,GLfloat)); pfn_glUniform4f fn=GET_WIN_GL(glUniform4f); if(fn) fn((GLint)w64_arg(vm,c,0), w64_farg(c,1), w64_farg(c,2), w64_farg(c,3), f4);
#endif
}
static void hle_glUniformVecF(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; int comps = (int)(uintptr_t)ud;
    int32_t loc = (int32_t)w64_arg(vm,c,0), cnt = (int32_t)w64_arg(vm,c,1); uint64_t p = w64_arg(vm,c,2);
    if (cnt <= 0 || !p) return;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const float *buf = (const float *)gl_guest_read_fast(vm, st, p, (size_t)cnt * (size_t)comps * 4u);
    if (!buf) return;
#if defined(MEW_USE_GLES3)
    if (comps==1) glUniform1fv(loc,cnt,buf); else if (comps==2) glUniform2fv(loc,cnt,buf);
    else if (comps==3) glUniform3fv(loc,cnt,buf); else glUniform4fv(loc,cnt,buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniformFv, (GLint,GLsizei,const GLfloat*));
    const char *nm = comps==1?"glUniform1fv":(comps==2?"glUniform2fv":(comps==3?"glUniform3fv":"glUniform4fv"));
    pfn_glUniformFv fn = (pfn_glUniformFv)(vm->host.gl_get_proc ? vm->host.gl_get_proc(vm->host.host_ctx, nm) : NULL);
    if (fn) fn(loc, cnt, buf);
#endif
}
static void hle_glUniformVecI(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; int comps = (int)(uintptr_t)ud;
    int32_t loc = (int32_t)w64_arg(vm,c,0), cnt = (int32_t)w64_arg(vm,c,1); uint64_t p = w64_arg(vm,c,2);
    if (cnt <= 0 || !p) return;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const int32_t *buf = (const int32_t *)gl_guest_read_fast(vm, st, p, (size_t)cnt * (size_t)comps * 4u);
    if (!buf) return;
#if defined(MEW_USE_GLES3)
    if (comps==1) glUniform1iv(loc,cnt,buf); else if (comps==2) glUniform2iv(loc,cnt,buf);
    else if (comps==3) glUniform3iv(loc,cnt,buf); else glUniform4iv(loc,cnt,buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniformIv, (GLint,GLsizei,const GLint*));
    const char *nm = comps==1?"glUniform1iv":(comps==2?"glUniform2iv":(comps==3?"glUniform3iv":"glUniform4iv"));
    pfn_glUniformIv fn = (pfn_glUniformIv)(vm->host.gl_get_proc ? vm->host.gl_get_proc(vm->host.host_ctx, nm) : NULL);
    if (fn) fn(loc, cnt, buf);
#endif
}
static void hle_glUniformVecUI(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; int comps = (int)(uintptr_t)ud;
    int32_t loc = (int32_t)w64_arg(vm,c,0), cnt = (int32_t)w64_arg(vm,c,1); uint64_t p = w64_arg(vm,c,2);
    if (cnt <= 0 || !p) return;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const uint32_t *buf = (const uint32_t *)gl_guest_read_fast(vm, st, p, (size_t)cnt * (size_t)comps * 4u);
    if (!buf) return;
#if defined(MEW_USE_GLES3)
    if (comps==1) glUniform1uiv(loc,cnt,buf); else if (comps==2) glUniform2uiv(loc,cnt,buf);
    else if (comps==3) glUniform3uiv(loc,cnt,buf); else glUniform4uiv(loc,cnt,buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniformUiv, (GLint,GLsizei,const GLuint*));
    const char *nm = comps==1?"glUniform1uiv":(comps==2?"glUniform2uiv":(comps==3?"glUniform3uiv":"glUniform4uiv"));
    pfn_glUniformUiv fn = (pfn_glUniformUiv)(vm->host.gl_get_proc ? vm->host.gl_get_proc(vm->host.host_ctx, nm) : NULL);
    if (fn) fn(loc, cnt, buf);
#endif
}
static void hle_glUniformMatrix2x4fv(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t loc=(int32_t)w64_arg(vm,c,0), cnt=(int32_t)w64_arg(vm,c,1); uint8_t tr=(uint8_t)w64_arg(vm,c,2); uint64_t p=w64_arg(vm,c,3);
    if (cnt <= 0 || !p) return;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const float *buf = (const float *)gl_guest_read_fast(vm, st, p, (size_t)cnt * 32u);
    if (!buf) return;
#if defined(MEW_USE_GLES3)
    glUniformMatrix2x4fv(loc, cnt, tr, buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniformMatrix2x4fv, (GLint,GLsizei,GLboolean,const GLfloat*));
    pfn_glUniformMatrix2x4fv fn = GET_WIN_GL(glUniformMatrix2x4fv);
    if (fn) fn(loc, cnt, tr, buf);
#endif
}
static void hle_glUniformMatrix4fv(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t loc=(int32_t)w64_arg(vm,c,0), cnt=(int32_t)w64_arg(vm,c,1); uint8_t tr=(uint8_t)w64_arg(vm,c,2); uint64_t p=w64_arg(vm,c,3);
    if (cnt <= 0 || !p) return;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const float *buf = (const float *)gl_guest_read_fast(vm, st, p, (size_t)cnt * 64u);
    if (!buf) return;
#if defined(MEW_USE_GLES3)
    glUniformMatrix4fv(loc, cnt, tr, buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glUniformMatrix4fv, (GLint,GLsizei,GLboolean,const GLfloat*));
    pfn_glUniformMatrix4fv fn = GET_WIN_GL(glUniformMatrix4fv);
    if (fn) fn(loc, cnt, tr, buf);
#endif
}

/* Buffers, VAOs, Framebuffers & Draw Calls */
static void hle_glGenBuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t dst=w64_arg(vm,c,1);
    if (n<=0||!dst) return;
    uint32_t *ids=(uint32_t*)calloc((size_t)n,4);
#if defined(MEW_USE_GLES3)
    glGenBuffers(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGenBuffers, (GLsizei,GLuint*)); pfn_glGenBuffers fn=GET_WIN_GL(glGenBuffers); if(fn) fn(n,ids);
#else
    static uint32_t g=1; for(int i=0;i<n;i++) ids[i]=g++;
#endif
    mew_vm_write(vm, dst, ids, (size_t)n*4u); free(ids);
}
static void hle_glDeleteBuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t src=w64_arg(vm,c,1);
    if (n<=0||!src) return;
    uint32_t *ids=(uint32_t*)malloc((size_t)n*4u); mew_vm_read(vm,src,ids,(size_t)n*4u);
#if defined(MEW_USE_GLES3)
    glDeleteBuffers(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDeleteBuffers, (GLsizei,const GLuint*)); pfn_glDeleteBuffers fn=GET_WIN_GL(glDeleteBuffers); if(fn) fn(n,ids);
#endif
    free(ids);
}
static void hle_glBindBuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t tgt = (uint32_t)w64_arg(vm,c,0), buf = (uint32_t)w64_arg(vm,c,1);
    if (tgt == 0x8892u /* GL_ARRAY_BUFFER */) st->bound_array_vbo = buf;
    else if (tgt == 0x8893u /* GL_ELEMENT_ARRAY_BUFFER */) st->bound_elem_vbo = buf;
#if defined(MEW_USE_GLES3)
    if (tgt == 0x8C2Au /* GL_TEXTURE_BUFFER */) {
        st->bound_tbo_buf = buf;
        return;
    }
    glBindBuffer((GLenum)tgt, (GLuint)buf);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBindBuffer, (GLenum,GLuint)); pfn_glBindBuffer fn=GET_WIN_GL(glBindBuffer); if(fn) fn((GLenum)tgt,(GLuint)buf);
#endif
}
static void hle_glBufferData(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0), usage=(uint32_t)w64_arg(vm,c,3);
    int64_t sz=(int64_t)w64_arg(vm,c,1); uint64_t p=w64_arg(vm,c,2);
    uint32_t bid = (tgt == 0x8892u) ? st->bound_array_vbo : ((tgt == 0x8893u) ? st->bound_elem_vbo : 0u);
    if (bid > 0 && bid < 4096u && sz >= 0) {
        st->buf_size[bid] = sz;
        st->buf_usage[bid] = usage;
    }
#if defined(MEW_USE_GLES3)
    if (tgt == 0x8C2Au) {
        if (sz > 0) {
            size_t nfloats = ((size_t)sz + 3u) / 4u;
            size_t rows = (nfloats + 1023u) / 1024u;
            if (rows < 1u) rows = 1u;
            size_t padded = rows * 4096u;
            if (padded > st->tbo_shadow_cap) {
                uint8_t *nb = (uint8_t *)realloc(st->tbo_shadow_data, padded);
                if (nb) { st->tbo_shadow_data = nb; st->tbo_shadow_cap = padded; }
            }
            st->tbo_shadow_len = st->tbo_shadow_data ? (size_t)sz : 0;
            if (st->tbo_shadow_data) {
                if (p) mew_vm_read(vm, p, st->tbo_shadow_data, (size_t)sz);
                if (padded > (size_t)sz) memset(st->tbo_shadow_data + sz, 0, padded - (size_t)sz);
                st->tbo_needs_realloc = true;
                es3_mark_tbo_dirty(st, 0, (size_t)sz);
            }
        } else {
            st->tbo_shadow_len = 0;
        }
        return;
    }
    const void *tmp = (p && sz > 0) ? gl_guest_read_fast(vm, st, p, (size_t)sz) : NULL;
    glBufferData(tgt, (GLsizeiptr)sz, tmp, usage);
    gl_scratch_trim(st);
#elif defined(_WIN32)
    const void *tmp = (p && sz > 0) ? gl_guest_read_fast(vm, st, p, (size_t)sz) : NULL;
    GL_PROC_TYPED(void, glBufferData, (GLenum,GLsizeiptr,const void*,GLenum)); pfn_glBufferData fn=GET_WIN_GL(glBufferData); if(fn) fn(tgt,(GLsizeiptr)sz,tmp,usage);
    gl_scratch_trim(st);
#endif
}
static void hle_glBufferSubData(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0); int64_t off=(int64_t)w64_arg(vm,c,1), sz=(int64_t)w64_arg(vm,c,2); uint64_t p=w64_arg(vm,c,3);
    if (!p || sz <= 0) return;
#if defined(MEW_USE_GLES3)
    if (tgt == 0x8C2Au) {
        if (st->tbo_shadow_data && off >= 0 && (size_t)(off + sz) <= st->tbo_shadow_len) {
            mew_vm_read(vm, p, st->tbo_shadow_data + off, (size_t)sz);
            es3_mark_tbo_dirty(st, (size_t)off, (size_t)(off + sz));
        }
        return;
    }
    const void *tmp = gl_guest_read_fast(vm, st, p, (size_t)sz);
    if (tmp) glBufferSubData(tgt, (GLintptr)off, (GLsizeiptr)sz, tmp);
#elif defined(_WIN32)
    const void *tmp = gl_guest_read_fast(vm, st, p, (size_t)sz);
    GL_PROC_TYPED(void, glBufferSubData, (GLenum,GLintptr,GLsizeiptr,const void*)); pfn_glBufferSubData fn=GET_WIN_GL(glBufferSubData); if(fn && tmp) fn(tgt,(GLintptr)off,(GLsizeiptr)sz,tmp);
#endif
}
static void hle_glGenVertexArrays(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t dst=w64_arg(vm,c,1);
    if (n<=0||!dst) return;
    uint32_t *ids=(uint32_t*)calloc((size_t)n,4);
#if defined(MEW_USE_GLES3)
    glGenVertexArrays(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGenVertexArrays, (GLsizei,GLuint*)); pfn_glGenVertexArrays fn=GET_WIN_GL(glGenVertexArrays); if(fn) fn(n,ids);
#else
    static uint32_t g=1; for(int i=0;i<n;i++) ids[i]=g++;
#endif
    mew_vm_write(vm, dst, ids, (size_t)n*4u); free(ids);
}
static void hle_glDeleteVertexArrays(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t src=w64_arg(vm,c,1);
    if (n<=0||!src) return;
    uint32_t *ids=(uint32_t*)malloc((size_t)n*4u); mew_vm_read(vm,src,ids,(size_t)n*4u);
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st) {
        for (int32_t i = 0; i < n; ++i) {
            if (ids[i] && st->bound_vao == ids[i]) st->bound_vao = 0;
        }
    }
    glDeleteVertexArrays(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDeleteVertexArrays, (GLsizei,const GLuint*)); pfn_glDeleteVertexArrays fn=GET_WIN_GL(glDeleteVertexArrays); if(fn) fn(n,ids);
#endif
    free(ids);
}
static void hle_glBindVertexArray(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t vao = (uint32_t)w64_arg(vm,c,0);
    SdlGlState *st = (SdlGlState *)vm->gl_state;
#if defined(MEW_USE_GLES3)
    if (st->bound_vao == vao) return;
    st->bound_vao = vao;
    glBindVertexArray((GLuint)vao);
#elif defined(_WIN32)
    st->bound_vao = vao;
    GL_PROC_TYPED(void, glBindVertexArray, (GLuint)); pfn_glBindVertexArray fn=GET_WIN_GL(glBindVertexArray); if(fn) fn((GLuint)vao);
#else
    st->bound_vao = vao;
#endif
}
static void hle_glEnableVertexAttribArray(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t idx = (uint32_t)w64_arg(vm,c,0);
#if defined(MEW_USE_GLES3)
    es3_apply_vao_bv(st, 0);
#endif
    if (st->bound_vao < 64 && idx < 16) st->vaos[st->bound_vao].attr[idx].enabled = true;
#if defined(MEW_USE_GLES3)
    glEnableVertexAttribArray((GLuint)idx);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glEnableVertexAttribArray, (GLuint)); pfn_glEnableVertexAttribArray fn=GET_WIN_GL(glEnableVertexAttribArray); if(fn) fn((GLuint)idx);
#endif
}
static void hle_glDisableVertexAttribArray(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t idx = (uint32_t)w64_arg(vm,c,0);
#if defined(MEW_USE_GLES3)
    es3_apply_vao_bv(st, 0);
#endif
    if (st->bound_vao < 64 && idx < 16) st->vaos[st->bound_vao].attr[idx].enabled = false;
#if defined(MEW_USE_GLES3)
    glDisableVertexAttribArray((GLuint)idx);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDisableVertexAttribArray, (GLuint)); pfn_glDisableVertexAttribArray fn=GET_WIN_GL(glDisableVertexAttribArray); if(fn) fn((GLuint)idx);
#endif
}
static void hle_glVertexAttribPointer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t idx=(uint32_t)w64_arg(vm,c,0); int32_t sz=(int32_t)w64_arg(vm,c,1);
    uint32_t typ=(uint32_t)w64_arg(vm,c,2); uint8_t norm=(uint8_t)w64_arg(vm,c,3);
    int32_t str=(int32_t)w64_arg(vm,c,4); uint64_t off=w64_arg(vm,c,5);
#if defined(MEW_USE_GLES3)
    es3_apply_vao_bv(st, 0);
#endif
    if (st->bound_vao < 64 && idx < 16) {
        MewVaoAttrib *a = &st->vaos[st->bound_vao].attr[idx];
        a->is_int = false; a->size = sz; a->type = typ; a->normalized = norm;
        a->stride = str; a->offset = off; a->vbo = st->bound_array_vbo;
    }
#if defined(MEW_USE_GLES3)
    glVertexAttribPointer((GLuint)idx,(GLint)sz,(GLenum)typ,(GLboolean)norm,(GLsizei)str,(const void*)(uintptr_t)off);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glVertexAttribPointer, (GLuint,GLint,GLenum,GLboolean,GLsizei,const void*));
    pfn_glVertexAttribPointer fn=GET_WIN_GL(glVertexAttribPointer);
    if(fn) fn((GLuint)idx,(GLint)sz,(GLenum)typ,(GLboolean)norm,(GLsizei)str,(const void*)(uintptr_t)off);
#endif
}
static void hle_glVertexAttribIPointer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t idx=(uint32_t)w64_arg(vm,c,0); int32_t sz=(int32_t)w64_arg(vm,c,1);
    uint32_t typ=(uint32_t)w64_arg(vm,c,2); int32_t str=(int32_t)w64_arg(vm,c,3); uint64_t off=w64_arg(vm,c,4);
#if defined(MEW_USE_GLES3)
    es3_apply_vao_bv(st, 0);
#endif
    if (st->bound_vao < 64 && idx < 16) {
        MewVaoAttrib *a = &st->vaos[st->bound_vao].attr[idx];
        a->is_int = true; a->size = sz; a->type = typ; a->normalized = 0;
        a->stride = str; a->offset = off; a->vbo = st->bound_array_vbo;
    }
#if defined(MEW_USE_GLES3)
    glVertexAttribIPointer((GLuint)idx,(GLint)sz,(GLenum)typ,(GLsizei)str,(const void*)(uintptr_t)off);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glVertexAttribIPointer, (GLuint,GLint,GLenum,GLsizei,const void*));
    pfn_glVertexAttribIPointer fn=GET_WIN_GL(glVertexAttribIPointer);
    if(fn) fn((GLuint)idx,(GLint)sz,(GLenum)typ,(GLsizei)str,(const void*)(uintptr_t)off);
#endif
}
static void hle_glVertexAttribDivisor(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t idx=(uint32_t)w64_arg(vm,c,0), div=(uint32_t)w64_arg(vm,c,1);
#if defined(MEW_USE_GLES3)
    es3_apply_vao_bv(st, 0);
#endif
    if (st->bound_vao < 64 && idx < 16) st->vaos[st->bound_vao].attr[idx].divisor = div;
#if defined(MEW_USE_GLES3)
    glVertexAttribDivisor((GLuint)idx,(GLuint)div);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glVertexAttribDivisor, (GLuint,GLuint));
    pfn_glVertexAttribDivisor fn=GET_WIN_GL(glVertexAttribDivisor);
    if(fn) fn((GLuint)idx,(GLuint)div);
#endif
}
static void hle_glGenFramebuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t dst=w64_arg(vm,c,1);
    if (n<=0||!dst) return;
    uint32_t *ids=(uint32_t*)calloc((size_t)n,4);
#if defined(MEW_USE_GLES3)
    glGenFramebuffers(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGenFramebuffers, (GLsizei,GLuint*)); pfn_glGenFramebuffers fn=GET_WIN_GL(glGenFramebuffers); if(fn) fn(n,ids);
#else
    static uint32_t g=1; for(int i=0;i<n;i++) ids[i]=g++;
#endif
    mew_vm_write(vm, dst, ids, (size_t)n*4u); free(ids);
}
static void hle_glDeleteFramebuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t src=w64_arg(vm,c,1);
    if (n<=0||!src) return;
    uint32_t *ids=(uint32_t*)malloc((size_t)n*4u); mew_vm_read(vm,src,ids,(size_t)n*4u);
#if defined(MEW_USE_GLES3)
    glDeleteFramebuffers(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDeleteFramebuffers, (GLsizei,const GLuint*)); pfn_glDeleteFramebuffers fn=GET_WIN_GL(glDeleteFramebuffers); if(fn) fn(n,ids);
#endif
    free(ids);
}
static void hle_glBindFramebuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt = (uint32_t)w64_arg(vm,c,0), fbo = (uint32_t)w64_arg(vm,c,1);
#if defined(MEW_USE_GLES3)
    if (fbo == 0 && vm->host.default_fbo != 0) fbo = vm->host.default_fbo;
    glBindFramebuffer((GLenum)tgt, (GLuint)fbo);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBindFramebuffer, (GLenum,GLuint)); pfn_glBindFramebuffer fn=GET_WIN_GL(glBindFramebuffer); if(fn) fn((GLenum)tgt,(GLuint)fbo);
#endif
}
static void hle_glFramebufferTexture2D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glFramebufferTexture2D((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(GLuint)w64_arg(vm,c,3),(GLint)w64_arg(vm,c,4));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glFramebufferTexture2D, (GLenum,GLenum,GLenum,GLuint,GLint));
    pfn_glFramebufferTexture2D fn=GET_WIN_GL(glFramebufferTexture2D);
    if(fn) fn((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(GLuint)w64_arg(vm,c,3),(GLint)w64_arg(vm,c,4));
#endif
}
static void hle_glCheckFramebufferStatus(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t r = 0x8CD5u; /* GL_FRAMEBUFFER_COMPLETE */
#if defined(MEW_USE_GLES3)
    r = glCheckFramebufferStatus((GLenum)w64_arg(vm,c,0));
#elif defined(_WIN32)
    GL_PROC_TYPED(GLenum, glCheckFramebufferStatus, (GLenum)); pfn_glCheckFramebufferStatus fn=GET_WIN_GL(glCheckFramebufferStatus); if(fn) r=fn((GLenum)w64_arg(vm,c,0));
#endif
    w64_ret(c, r);
}
static void hle_glDrawArrays(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    vm->draw_call_count++;
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    es3_flush_tbo_if_dirty(st);
    es3_apply_vao_bv(st, 0);
    glDrawArrays((GLenum)w64_arg(vm,c,0), (GLint)w64_arg(vm,c,1), (GLsizei)w64_arg(vm,c,2));
    st->tbo_used_by_draw = true;
#elif defined(_WIN32)
    glDrawArrays((GLenum)w64_arg(vm,c,0), (GLint)w64_arg(vm,c,1), (GLsizei)w64_arg(vm,c,2));
#endif
}
static void hle_glDrawElements(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    vm->draw_call_count++;
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    es3_flush_tbo_if_dirty(st);
    es3_apply_vao_bv(st, 0);
    glDrawElements((GLenum)w64_arg(vm,c,0), (GLsizei)w64_arg(vm,c,1), (GLenum)w64_arg(vm,c,2), (const void*)(uintptr_t)w64_arg(vm,c,3));
    st->tbo_used_by_draw = true;
#elif defined(_WIN32)
    glDrawElements((GLenum)w64_arg(vm,c,0), (GLsizei)w64_arg(vm,c,1), (GLenum)w64_arg(vm,c,2), (const void*)(uintptr_t)w64_arg(vm,c,3));
#endif
}
static void hle_glDrawArraysInstanced(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    vm->draw_call_count++;
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    es3_flush_tbo_if_dirty(st);
    es3_apply_vao_bv(st, 0);
    glDrawArraysInstanced((GLenum)w64_arg(vm,c,0),(GLint)w64_arg(vm,c,1),(GLsizei)w64_arg(vm,c,2),(GLsizei)w64_arg(vm,c,3));
    st->tbo_used_by_draw = true;
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDrawArraysInstanced, (GLenum,GLint,GLsizei,GLsizei));
    pfn_glDrawArraysInstanced fn=GET_WIN_GL(glDrawArraysInstanced);
    if(fn) fn((GLenum)w64_arg(vm,c,0),(GLint)w64_arg(vm,c,1),(GLsizei)w64_arg(vm,c,2),(GLsizei)w64_arg(vm,c,3));
#endif
}
static void hle_glBlendEquationSeparate(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glBlendEquationSeparate((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBlendEquationSeparate, (GLenum,GLenum));
    pfn_glBlendEquationSeparate fn = GET_WIN_GL(glBlendEquationSeparate);
    if (fn) fn((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1));
#endif
}
static void hle_glBlitFramebuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int sx0=(int)w64_arg(vm,c,0), sy0=(int)w64_arg(vm,c,1), sx1=(int)w64_arg(vm,c,2), sy1=(int)w64_arg(vm,c,3);
    int dx0=(int)w64_arg(vm,c,4), dy0=(int)w64_arg(vm,c,5), dx1=(int)w64_arg(vm,c,6), dy1=(int)w64_arg(vm,c,7);
    uint32_t mask=(uint32_t)w64_arg(vm,c,8), filt=(uint32_t)w64_arg(vm,c,9);
#if defined(MEW_USE_GLES3)
    glBlitFramebuffer(sx0,sy0,sx1,sy1,dx0,dy0,dx1,dy1,(GLbitfield)mask,(GLenum)filt);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBlitFramebuffer, (GLint,GLint,GLint,GLint,GLint,GLint,GLint,GLint,GLbitfield,GLenum));
    pfn_glBlitFramebuffer fn = GET_WIN_GL(glBlitFramebuffer);
    if (fn) fn(sx0,sy0,sx1,sy1,dx0,dy0,dx1,dy1,(GLbitfield)mask,(GLenum)filt);
#endif
}
static void hle_glGenRenderbuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t dst=w64_arg(vm,c,1);
    if (n<=0||!dst) return;
    uint32_t *ids=(uint32_t*)calloc((size_t)n,4);
#if defined(MEW_USE_GLES3)
    glGenRenderbuffers(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glGenRenderbuffers, (GLsizei,GLuint*)); pfn_glGenRenderbuffers fn=GET_WIN_GL(glGenRenderbuffers); if(fn) fn(n,ids);
#else
    static uint32_t g=1; for(int i=0;i<n;i++) ids[i]=g++;
#endif
    mew_vm_write(vm, dst, ids, (size_t)n*4u); free(ids);
}
static void hle_glDeleteRenderbuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n=(int32_t)w64_arg(vm,c,0); uint64_t src=w64_arg(vm,c,1);
    if (n<=0||!src) return;
    uint32_t *ids=(uint32_t*)malloc((size_t)n*4u); mew_vm_read(vm,src,ids,(size_t)n*4u);
#if defined(MEW_USE_GLES3)
    glDeleteRenderbuffers(n, ids);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDeleteRenderbuffers, (GLsizei,const GLuint*)); pfn_glDeleteRenderbuffers fn=GET_WIN_GL(glDeleteRenderbuffers); if(fn) fn(n,ids);
#endif
    free(ids);
}
static void hle_glBindRenderbuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glBindRenderbuffer((GLenum)w64_arg(vm,c,0),(GLuint)w64_arg(vm,c,1));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glBindRenderbuffer, (GLenum,GLuint)); pfn_glBindRenderbuffer fn=GET_WIN_GL(glBindRenderbuffer); if(fn) fn((GLenum)w64_arg(vm,c,0),(GLuint)w64_arg(vm,c,1));
#endif
}
static void hle_glRenderbufferStorage(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0), ifmt=(uint32_t)w64_arg(vm,c,1);
    int32_t w=(int32_t)w64_arg(vm,c,2), h=(int32_t)w64_arg(vm,c,3);
#if defined(MEW_USE_GLES3)
    if (ifmt == GL_RGBA || ifmt == 4) ifmt = GL_RGBA8;
    else if (ifmt == GL_RGB || ifmt == 3) ifmt = GL_RGB8;
    glRenderbufferStorage((GLenum)tgt,(GLenum)ifmt,(GLsizei)w,(GLsizei)h);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glRenderbufferStorage, (GLenum,GLenum,GLsizei,GLsizei)); pfn_glRenderbufferStorage fn=GET_WIN_GL(glRenderbufferStorage);
    if(fn) fn((GLenum)tgt,(GLenum)ifmt,(GLsizei)w,(GLsizei)h);
#endif
}
static void hle_glRenderbufferStorageMultisample(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0), ifmt=(uint32_t)w64_arg(vm,c,2);
    int32_t samp=(int32_t)w64_arg(vm,c,1), w=(int32_t)w64_arg(vm,c,3), h=(int32_t)w64_arg(vm,c,4);
#if defined(MEW_USE_GLES3)
    if (ifmt == GL_RGBA || ifmt == 4) ifmt = GL_RGBA8;
    else if (ifmt == GL_RGB || ifmt == 3) ifmt = GL_RGB8;
    glRenderbufferStorageMultisample((GLenum)tgt,(GLsizei)samp,(GLenum)ifmt,(GLsizei)w,(GLsizei)h);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glRenderbufferStorageMultisample, (GLenum,GLsizei,GLenum,GLsizei,GLsizei)); pfn_glRenderbufferStorageMultisample fn=GET_WIN_GL(glRenderbufferStorageMultisample);
    if(fn) fn((GLenum)tgt,(GLsizei)samp,(GLenum)ifmt,(GLsizei)w,(GLsizei)h);
#endif
}
static void hle_glFramebufferRenderbuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(MEW_USE_GLES3)
    glFramebufferRenderbuffer((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(GLuint)w64_arg(vm,c,3));
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glFramebufferRenderbuffer, (GLenum,GLenum,GLenum,GLuint)); pfn_glFramebufferRenderbuffer fn=GET_WIN_GL(glFramebufferRenderbuffer);
    if(fn) fn((GLenum)w64_arg(vm,c,0),(GLenum)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(GLuint)w64_arg(vm,c,3));
#endif
}
static void hle_glTexImage3D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0), lvl=(uint32_t)w64_arg(vm,c,1);
    int32_t ifmt=(int32_t)w64_arg(vm,c,2), w=(int32_t)w64_arg(vm,c,3), h=(int32_t)w64_arg(vm,c,4), d=(int32_t)w64_arg(vm,c,5), brd=(int32_t)w64_arg(vm,c,6);
    uint32_t fmt=translate_gl_enum_for_es3((uint32_t)w64_arg(vm,c,7)), typ=(uint32_t)w64_arg(vm,c,8);
    uint64_t p=w64_arg(vm,c,9);
#if defined(MEW_USE_GLES3)
    if (ifmt == GL_RGBA || ifmt == 4) ifmt = GL_RGBA8;
    else if (ifmt == GL_RGB || ifmt == 3) ifmt = GL_RGB8;
    else if (ifmt == 0x1903 || ifmt == 1) ifmt = GL_R8;
#endif
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const void *tmp = NULL;
    if (p && w>0 && h>0 && d>0) {
        size_t bpp = (fmt==0x1903||fmt==0x1906)?1:(fmt==0x1907?3:4);
        size_t sz = (size_t)w*(size_t)h*(size_t)d*bpp;
        tmp = gl_guest_read_fast(vm, st, p, sz);
    }
#if defined(MEW_USE_GLES3)
    glTexImage3D(tgt,(GLint)lvl,ifmt,w,h,d,brd,fmt,typ,tmp);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glTexImage3D, (GLenum,GLint,GLint,GLsizei,GLsizei,GLsizei,GLint,GLenum,GLenum,const void*));
    pfn_glTexImage3D fn=GET_WIN_GL(glTexImage3D); if(fn) fn(tgt,(GLint)lvl,ifmt,w,h,d,brd,fmt,typ,tmp);
#endif
    gl_scratch_trim(st);
}
static void hle_glTexSubImage3D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0), lvl=(uint32_t)w64_arg(vm,c,1);
    int32_t x=(int32_t)w64_arg(vm,c,2), y=(int32_t)w64_arg(vm,c,3), z=(int32_t)w64_arg(vm,c,4);
    int32_t w=(int32_t)w64_arg(vm,c,5), h=(int32_t)w64_arg(vm,c,6), d=(int32_t)w64_arg(vm,c,7);
    uint32_t fmt=translate_gl_enum_for_es3((uint32_t)w64_arg(vm,c,8)), typ=(uint32_t)w64_arg(vm,c,9);
    uint64_t p=w64_arg(vm,c,10);
    if (!p || w<=0 || h<=0 || d<=0) return;
    size_t bpp = (fmt==0x1903||fmt==0x1906)?1:(fmt==0x1907?3:4);
    size_t sz = (size_t)w*(size_t)h*(size_t)d*bpp;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const void *tmp = gl_guest_read_fast(vm, st, p, sz);
    if (tmp) {
#if defined(MEW_USE_GLES3)
        glTexSubImage3D(tgt,(GLint)lvl,x,y,z,w,h,d,fmt,typ,tmp);
#elif defined(_WIN32)
        GL_PROC_TYPED(void, glTexSubImage3D, (GLenum,GLint,GLint,GLint,GLint,GLsizei,GLsizei,GLsizei,GLenum,GLenum,const void*));
        pfn_glTexSubImage3D fn=GET_WIN_GL(glTexSubImage3D); if(fn) fn(tgt,(GLint)lvl,x,y,z,w,h,d,fmt,typ,tmp);
#endif
    }
    gl_scratch_trim(st);
}
static void hle_glCompressedTexSubImage3D(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0), lvl=(uint32_t)w64_arg(vm,c,1);
    int32_t x=(int32_t)w64_arg(vm,c,2), y=(int32_t)w64_arg(vm,c,3), z=(int32_t)w64_arg(vm,c,4);
    int32_t w=(int32_t)w64_arg(vm,c,5), h=(int32_t)w64_arg(vm,c,6), d=(int32_t)w64_arg(vm,c,7);
    uint32_t fmt=(uint32_t)w64_arg(vm,c,8); int32_t img_sz=(int32_t)w64_arg(vm,c,9); uint64_t p=w64_arg(vm,c,10);
    if (!p || img_sz<=0) return;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    const void *tmp = gl_guest_read_fast(vm, st, p, (size_t)img_sz);
    if (tmp) {
#if defined(MEW_USE_GLES3)
        glCompressedTexSubImage3D(tgt,(GLint)lvl,x,y,z,w,h,d,fmt,img_sz,tmp);
#elif defined(_WIN32)
        GL_PROC_TYPED(void, glCompressedTexSubImage3D, (GLenum,GLint,GLint,GLint,GLint,GLsizei,GLsizei,GLsizei,GLenum,GLsizei,const void*));
        pfn_glCompressedTexSubImage3D fn=GET_WIN_GL(glCompressedTexSubImage3D); if(fn) fn(tgt,(GLint)lvl,x,y,z,w,h,d,fmt,img_sz,tmp);
#endif
    }
    gl_scratch_trim(st);
}
static int map_slot_for_tgt(uint32_t tgt) {
    if (tgt == 0x8893u /* ELEMENT_ARRAY */) return 1;
    if (tgt == 0x8C2Au /* TEXTURE_BUFFER */) return 2;
    return 0;
}
#if defined(MEW_USE_GLES3)
static inline void es3_maybe_orphan_buffer(SdlGlState *st, uint32_t tgt, int64_t off, uint32_t access) {
    /* When guest invalidates buffer/range starting at 0, orphan with NULL to prevent Apple GPU sync stalls! */
    if (off != 0 || !(access & 0x0Cu /* GL_MAP_INVALIDATE_RANGE_BIT | GL_MAP_INVALIDATE_BUFFER_BIT */)) return;
    uint32_t bid = (tgt == 0x8892u) ? st->bound_array_vbo : ((tgt == 0x8893u) ? st->bound_elem_vbo : 0u);
    if (bid > 0 && bid < 4096u && st->buf_size[bid] > 0) {
        glBufferData((GLenum)tgt, (GLsizeiptr)st->buf_size[bid], NULL,
                     st->buf_usage[bid] ? (GLenum)st->buf_usage[bid] : GL_STREAM_DRAW);
    }
}
#endif
static void hle_glMapBufferRange(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0); int64_t off=(int64_t)w64_arg(vm,c,1), len=(int64_t)w64_arg(vm,c,2);
    uint32_t access = (uint32_t)w64_arg(vm,c,3);
    int slot = map_slot_for_tgt(tgt);
    int64_t need = len > 0 ? len : 16;
    if (!st->map_va[slot] || need > st->map_cap[slot]) {
        if (st->map_va[slot]) mew_vm_heap_free(vm, st->map_va[slot]);
        int64_t alloc_sz = need < 262144 ? 262144 : need;
        st->map_va[slot] = mew_vm_heap_alloc(vm, (uint64_t)alloc_sz, false);
        st->map_cap[slot] = st->map_va[slot] ? alloc_sz : 0;
    }
    st->map_off[slot] = off; st->map_len[slot] = len; st->map_tgt[slot] = tgt;
    st->map_access[slot] = access;
    st->map_flushed[slot] = false;
    w64_ret(c, st->map_va[slot]);
}
static void hle_glFlushMappedBufferRange(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0); int64_t off=(int64_t)w64_arg(vm,c,1), len=(int64_t)w64_arg(vm,c,2);
    int slot = map_slot_for_tgt(tgt);
    if (!st->map_va[slot] || len <= 0) return;
    st->map_flushed[slot] = true;
#if defined(MEW_USE_GLES3)
    if (tgt == 0x8C2Au) {
        int64_t dst_off = st->map_off[slot] + off;
        if (st->tbo_shadow_data && dst_off >= 0 && (size_t)(dst_off + len) <= st->tbo_shadow_len) {
            mew_vm_read(vm, st->map_va[slot] + (uint64_t)off, st->tbo_shadow_data + dst_off, (size_t)len);
            es3_mark_tbo_dirty(st, (size_t)dst_off, (size_t)(dst_off + len));
        }
        return;
    }
    es3_maybe_orphan_buffer(st, tgt, st->map_off[slot] + off, st->map_access[slot]);
    st->map_access[slot] = 0; /* Only orphan once per Map/Unmap cycle */
    const void *tmp = gl_guest_read_fast(vm, st, st->map_va[slot] + (uint64_t)off, (size_t)len);
    if (tmp) glBufferSubData(tgt, (GLintptr)(st->map_off[slot] + off), (GLsizeiptr)len, tmp);
    gl_scratch_trim(st);
#elif defined(_WIN32)
    const void *tmp = gl_guest_read_fast(vm, st, st->map_va[slot] + (uint64_t)off, (size_t)len);
    GL_PROC_TYPED(void, glBufferSubData, (GLenum,GLintptr,GLsizeiptr,const void*));
    pfn_glBufferSubData fn=GET_WIN_GL(glBufferSubData);
    if(fn && tmp) fn(tgt, (GLintptr)(st->map_off[slot] + off), (GLsizeiptr)len, tmp);
    gl_scratch_trim(st);
#endif
}
static void hle_glUnmapBuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    uint32_t tgt=(uint32_t)w64_arg(vm,c,0);
    int slot = map_slot_for_tgt(tgt);
    if (st->map_va[slot] && st->map_len[slot] > 0 && !st->map_flushed[slot]) {
#if defined(MEW_USE_GLES3)
        if (tgt == 0x8C2Au) {
            if (st->tbo_shadow_data && st->map_off[slot] >= 0 && (size_t)(st->map_off[slot] + st->map_len[slot]) <= st->tbo_shadow_len) {
                mew_vm_read(vm, st->map_va[slot], st->tbo_shadow_data + st->map_off[slot], (size_t)st->map_len[slot]);
                es3_mark_tbo_dirty(st, (size_t)st->map_off[slot], (size_t)(st->map_off[slot] + st->map_len[slot]));
            }
        } else {
            es3_maybe_orphan_buffer(st, tgt, st->map_off[slot], st->map_access[slot]);
            const void *tmp = gl_guest_read_fast(vm, st, st->map_va[slot], (size_t)st->map_len[slot]);
            if (tmp) glBufferSubData(tgt, (GLintptr)st->map_off[slot], (GLsizeiptr)st->map_len[slot], tmp);
            gl_scratch_trim(st);
        }
#elif defined(_WIN32)
        const void *tmp = gl_guest_read_fast(vm, st, st->map_va[slot], (size_t)st->map_len[slot]);
        GL_PROC_TYPED(void, glBufferSubData, (GLenum,GLintptr,GLsizeiptr,const void*));
        pfn_glBufferSubData fn=GET_WIN_GL(glBufferSubData);
        if(fn && tmp) fn(tgt, (GLintptr)st->map_off[slot], (GLsizeiptr)st->map_len[slot], tmp);
        gl_scratch_trim(st);
#endif
    }
    /* Keep <= 2 MB bounce buffers reused (zero per-frame alloc/TLB flush), release rare >2 MB spikes! */
    if (st->map_va[slot] && st->map_cap[slot] > (2 << 20)) {
        mew_vm_heap_free(vm, st->map_va[slot]);
        st->map_va[slot] = 0;
        st->map_cap[slot] = 0;
    }
    st->map_len[slot] = 0;
    st->map_access[slot] = 0;
    st->map_flushed[slot] = false;
    w64_ret(c, 1);
}
static void hle_glDrawElementsBaseVertex(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    vm->draw_call_count++;
    uint32_t mode=(uint32_t)w64_arg(vm,c,0), typ=(uint32_t)w64_arg(vm,c,2);
    int32_t cnt=(int32_t)w64_arg(vm,c,1), bv=(int32_t)w64_arg(vm,c,4);
    uint64_t idx=w64_arg(vm,c,3);
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    es3_flush_tbo_if_dirty(st);
    es3_apply_vao_bv(st, bv);
    glDrawElements((GLenum)mode,(GLsizei)cnt,(GLenum)typ,(const void*)(uintptr_t)idx);
    st->tbo_used_by_draw = true;
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDrawElementsBaseVertex, (GLenum,GLsizei,GLenum,const void*,GLint));
    pfn_glDrawElementsBaseVertex fn=GET_WIN_GL(glDrawElementsBaseVertex);
    if(fn) fn((GLenum)mode,(GLsizei)cnt,(GLenum)typ,(const void*)(uintptr_t)idx,(GLint)bv);
#endif
}
static void hle_glFenceSync(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm;(void)id;(void)ud; w64_ret(c, 0x511C0001ULL); }
static void hle_glClientWaitSync(MewVm *vm, MewCpu *c, uint32_t id, void *ud) { (void)vm;(void)id;(void)ud; w64_ret(c, 0x911Au /* GL_ALREADY_SIGNALED */); }

static void hle_glDrawBuffers(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    int32_t n = (int32_t)w64_arg(vm, c, 0);
    uint64_t p = w64_arg(vm, c, 1);
    if (n <= 0 || n > 16 || !p) return;
    uint32_t bufs[16];
    mew_vm_read(vm, p, bufs, (size_t)n * 4u);
#if defined(MEW_USE_GLES3)
    for (int32_t i = 0; i < n; ++i) {
        if (bufs[i] == 0x0405u /* GL_BACK */ || bufs[i] == 0x0402u /* GL_BACK_LEFT */ || bufs[i] == 0x0400u /* GL_FRONT_LEFT */)
            bufs[i] = GL_COLOR_ATTACHMENT0;
    }
    glDrawBuffers((GLsizei)n, (const GLenum *)bufs);
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDrawBuffers, (GLsizei, const GLenum *));
    pfn_glDrawBuffers fn = GET_WIN_GL(glDrawBuffers);
    if (fn) fn((GLsizei)n, (const GLenum *)bufs);
#endif
}
static void hle_glReadBuffer(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
#if defined(_WIN32) || defined(MEW_USE_GLES3)
    glReadBuffer((GLenum)w64_arg(vm, c, 0));
#endif
}
static void hle_glDrawElementsInstanced(MewVm *vm, MewCpu *c, uint32_t id, void *ud) {
    (void)id; (void)ud;
    vm->draw_call_count++;
#if defined(MEW_USE_GLES3)
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    es3_flush_tbo_if_dirty(st);
    es3_apply_vao_bv(st, 0);
    glDrawElementsInstanced((GLenum)w64_arg(vm,c,0),(GLsizei)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(const void*)(uintptr_t)w64_arg(vm,c,3),(GLsizei)w64_arg(vm,c,4));
    st->tbo_used_by_draw = true;
#elif defined(_WIN32)
    GL_PROC_TYPED(void, glDrawElementsInstanced, (GLenum,GLsizei,GLenum,const void*,GLsizei));
    pfn_glDrawElementsInstanced fn=GET_WIN_GL(glDrawElementsInstanced);
    if(fn) fn((GLenum)w64_arg(vm,c,0),(GLsizei)w64_arg(vm,c,1),(GLenum)w64_arg(vm,c,2),(const void*)(uintptr_t)w64_arg(vm,c,3),(GLsizei)w64_arg(vm,c,4));
#endif
}

/* ---------- Subsystem Init / Resolvers ---------- */
void mew_sdl_gl_init(MewVm *vm) {
    vm->gl_state = calloc(1, sizeof(SdlGlState));
}
void mew_sdl_gl_destroy(MewVm *vm) {
    SdlGlState *st = (SdlGlState *)vm->gl_state;
    if (st) {
        free(st->scratch);
        free(st->tbo_shadow_data);
        free(st);
    }
    vm->gl_state = NULL;
}

uint64_t mew_gl_resolve_proc(MewVm *vm, const char *fn) {
    if (!fn) return 0;
    if (strcmp(fn, "wglGetCurrentDC") == 0) return mew_vm_register_hle(vm, fn, hle_wglGetCurrentDC, NULL);
    if (strcmp(fn, "wglGetProcAddress") == 0) return mew_vm_register_hle(vm, fn, hle_wglGetProcAddress, NULL);
    if (strcmp(fn, "glGetString") == 0) return mew_vm_register_hle(vm, fn, hle_glGetString, NULL);
    if (strcmp(fn, "glGetStringi") == 0) return mew_vm_register_hle(vm, fn, hle_glGetStringi, NULL);
    if (strcmp(fn, "glGetIntegerv") == 0) return mew_vm_register_hle(vm, fn, hle_glGetIntegerv, NULL);
    if (strcmp(fn, "glGetError") == 0) return mew_vm_register_hle(vm, fn, hle_glGetError, NULL);
    if (strcmp(fn, "glViewport") == 0) return mew_vm_register_hle(vm, fn, hle_glViewport, NULL);
    if (strcmp(fn, "glScissor") == 0) return mew_vm_register_hle(vm, fn, hle_glScissor, NULL);
    if (strcmp(fn, "glClearColor") == 0) return mew_vm_register_hle(vm, fn, hle_glClearColor, NULL);
    if (strcmp(fn, "glClear") == 0) return mew_vm_register_hle(vm, fn, hle_glClear, NULL);
    if (strcmp(fn, "glEnable") == 0) return mew_vm_register_hle(vm, fn, hle_glEnable, NULL);
    if (strcmp(fn, "glDisable") == 0) return mew_vm_register_hle(vm, fn, hle_glDisable, NULL);
    if (strcmp(fn, "glBlendFunc") == 0) return mew_vm_register_hle(vm, fn, hle_glBlendFunc, NULL);
    if (strcmp(fn, "glBlendFuncSeparate") == 0) return mew_vm_register_hle(vm, fn, hle_glBlendFuncSeparate, NULL);
    if (strcmp(fn, "glBlendEquation") == 0) return mew_vm_register_hle(vm, fn, hle_glBlendEquation, NULL);
    if (strcmp(fn, "glColorMask") == 0) return mew_vm_register_hle(vm, fn, hle_glColorMask, NULL);
    if (strcmp(fn, "glDepthMask") == 0) return mew_vm_register_hle(vm, fn, hle_glDepthMask, NULL);
    if (strcmp(fn, "glDepthFunc") == 0) return mew_vm_register_hle(vm, fn, hle_glDepthFunc, NULL);
    if (strcmp(fn, "glStencilFunc") == 0) return mew_vm_register_hle(vm, fn, hle_glStencilFunc, NULL);
    if (strcmp(fn, "glStencilOp") == 0) return mew_vm_register_hle(vm, fn, hle_glStencilOp, NULL);
    if (strcmp(fn, "glStencilMask") == 0) return mew_vm_register_hle(vm, fn, hle_glStencilMask, NULL);
    if (strcmp(fn, "glPixelStorei") == 0) return mew_vm_register_hle(vm, fn, hle_glPixelStorei, NULL);
    if (strcmp(fn, "glLineWidth") == 0) return mew_vm_register_hle(vm, fn, hle_glLineWidth, NULL);
    if (strcmp(fn, "glGenTextures") == 0) return mew_vm_register_hle(vm, fn, hle_glGenTextures, NULL);
    if (strcmp(fn, "glDeleteTextures") == 0) return mew_vm_register_hle(vm, fn, hle_glDeleteTextures, NULL);
    if (strcmp(fn, "glBindTexture") == 0) return mew_vm_register_hle(vm, fn, hle_glBindTexture, NULL);
    if (strcmp(fn, "glActiveTexture") == 0 || strcmp(fn, "glActiveTextureARB") == 0) return mew_vm_register_hle(vm, fn, hle_glActiveTexture, NULL);
    if (strcmp(fn, "glTexParameteri") == 0) return mew_vm_register_hle(vm, fn, hle_glTexParameteri, NULL);
    if (strcmp(fn, "glTexImage2D") == 0) return mew_vm_register_hle(vm, fn, hle_glTexImage2D, NULL);
    if (strcmp(fn, "glTexSubImage2D") == 0) return mew_vm_register_hle(vm, fn, hle_glTexSubImage2D, NULL);
    if (strcmp(fn, "glCopyTexSubImage2D") == 0) return mew_vm_register_hle(vm, fn, hle_glCopyTexSubImage2D, NULL);
    if (strcmp(fn, "glCopyTexImage2D") == 0) return mew_vm_register_hle(vm, fn, hle_glCopyTexImage2D, NULL);
    if (strcmp(fn, "glTexBuffer") == 0 || strcmp(fn, "glTexBufferARB") == 0) return mew_vm_register_hle(vm, fn, hle_glTexBuffer, NULL);
    if (strcmp(fn, "glGenerateMipmap") == 0 || strcmp(fn, "glGenerateMipmapEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glGenerateMipmap, NULL);
    if (strcmp(fn, "glCreateShader") == 0) return mew_vm_register_hle(vm, fn, hle_glCreateShader, NULL);
    if (strcmp(fn, "glShaderSource") == 0) return mew_vm_register_hle(vm, fn, hle_glShaderSource, NULL);
    if (strcmp(fn, "glCompileShader") == 0) return mew_vm_register_hle(vm, fn, hle_glCompileShader, NULL);
    if (strcmp(fn, "glGetShaderiv") == 0) return mew_vm_register_hle(vm, fn, hle_glGetShaderiv, NULL);
    if (strcmp(fn, "glGetShaderInfoLog") == 0) return mew_vm_register_hle(vm, fn, hle_glGetShaderInfoLog, NULL);
    if (strcmp(fn, "glDeleteShader") == 0) return mew_vm_register_hle(vm, fn, hle_glDeleteShader, NULL);
    if (strcmp(fn, "glCreateProgram") == 0) return mew_vm_register_hle(vm, fn, hle_glCreateProgram, NULL);
    if (strcmp(fn, "glAttachShader") == 0) return mew_vm_register_hle(vm, fn, hle_glAttachShader, NULL);
    if (strcmp(fn, "glDetachShader") == 0) return mew_vm_register_hle(vm, fn, hle_glDetachShader, NULL);
    if (strcmp(fn, "glGetActiveUniform") == 0) return mew_vm_register_hle(vm, fn, hle_glGetActiveUniform, NULL);
    if (strcmp(fn, "glBlendEquationSeparate") == 0) return mew_vm_register_hle(vm, fn, hle_glBlendEquationSeparate, NULL);
    if (strcmp(fn, "glBlitFramebuffer") == 0 || strcmp(fn, "glBlitFramebufferEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glBlitFramebuffer, NULL);
    if (strcmp(fn, "glGenRenderbuffers") == 0 || strcmp(fn, "glGenRenderbuffersEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glGenRenderbuffers, NULL);
    if (strcmp(fn, "glDeleteRenderbuffers") == 0 || strcmp(fn, "glDeleteRenderbuffersEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glDeleteRenderbuffers, NULL);
    if (strcmp(fn, "glBindRenderbuffer") == 0 || strcmp(fn, "glBindRenderbufferEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glBindRenderbuffer, NULL);
    if (strcmp(fn, "glRenderbufferStorage") == 0 || strcmp(fn, "glRenderbufferStorageEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glRenderbufferStorage, NULL);
    if (strcmp(fn, "glRenderbufferStorageMultisample") == 0 || strcmp(fn, "glRenderbufferStorageMultisampleEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glRenderbufferStorageMultisample, NULL);
    if (strcmp(fn, "glFramebufferRenderbuffer") == 0 || strcmp(fn, "glFramebufferRenderbufferEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glFramebufferRenderbuffer, NULL);
    if (strcmp(fn, "glTexImage3D") == 0) return mew_vm_register_hle(vm, fn, hle_glTexImage3D, NULL);
    if (strcmp(fn, "glTexSubImage3D") == 0) return mew_vm_register_hle(vm, fn, hle_glTexSubImage3D, NULL);
    if (strcmp(fn, "glCompressedTexSubImage3D") == 0) return mew_vm_register_hle(vm, fn, hle_glCompressedTexSubImage3D, NULL);
    if (strcmp(fn, "glMapBufferRange") == 0) return mew_vm_register_hle(vm, fn, hle_glMapBufferRange, NULL);
    if (strcmp(fn, "glFlushMappedBufferRange") == 0) return mew_vm_register_hle(vm, fn, hle_glFlushMappedBufferRange, NULL);
    if (strcmp(fn, "glUnmapBuffer") == 0) return mew_vm_register_hle(vm, fn, hle_glUnmapBuffer, NULL);
    if (strcmp(fn, "glDrawElementsBaseVertex") == 0) return mew_vm_register_hle(vm, fn, hle_glDrawElementsBaseVertex, NULL);
    if (strcmp(fn, "glFenceSync") == 0) return mew_vm_register_hle(vm, fn, hle_glFenceSync, NULL);
    if (strcmp(fn, "glClientWaitSync") == 0) return mew_vm_register_hle(vm, fn, hle_glClientWaitSync, NULL);
    if (strcmp(fn, "glDeleteSync") == 0) return mew_vm_register_hle(vm, fn, hle_sdl_zero, NULL);
    if (strcmp(fn, "glUniform1iv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecI, (void*)1);
    if (strcmp(fn, "glUniform2iv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecI, (void*)2);
    if (strcmp(fn, "glUniform3iv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecI, (void*)3);
    if (strcmp(fn, "glUniform4iv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecI, (void*)4);
    if (strcmp(fn, "glUniform1uiv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecUI, (void*)1);
    if (strcmp(fn, "glUniform2uiv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecUI, (void*)2);
    if (strcmp(fn, "glUniform3uiv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecUI, (void*)3);
    if (strcmp(fn, "glUniform4uiv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecUI, (void*)4);
    if (strcmp(fn, "glUniformMatrix2x4fv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformMatrix2x4fv, NULL);
    if (strcmp(fn, "glLinkProgram") == 0) return mew_vm_register_hle(vm, fn, hle_glLinkProgram, NULL);
    if (strcmp(fn, "glUseProgram") == 0) return mew_vm_register_hle(vm, fn, hle_glUseProgram, NULL);
    if (strcmp(fn, "glDeleteProgram") == 0) return mew_vm_register_hle(vm, fn, hle_glDeleteProgram, NULL);
    if (strcmp(fn, "glGetProgramiv") == 0) return mew_vm_register_hle(vm, fn, hle_glGetProgramiv, NULL);
    if (strcmp(fn, "glGetProgramInfoLog") == 0) return mew_vm_register_hle(vm, fn, hle_glGetProgramInfoLog, NULL);
    if (strcmp(fn, "glGetUniformLocation") == 0) return mew_vm_register_hle(vm, fn, hle_glGetUniformLocation, NULL);
    if (strcmp(fn, "glGetAttribLocation") == 0) return mew_vm_register_hle(vm, fn, hle_glGetAttribLocation, NULL);
    if (strcmp(fn, "glBindAttribLocation") == 0) return mew_vm_register_hle(vm, fn, hle_glBindAttribLocation, NULL);
    if (strcmp(fn, "glUniform1i") == 0) return mew_vm_register_hle(vm, fn, hle_glUniform1i, NULL);
    if (strcmp(fn, "glUniform1f") == 0) return mew_vm_register_hle(vm, fn, hle_glUniform1f, NULL);
    if (strcmp(fn, "glUniform2f") == 0) return mew_vm_register_hle(vm, fn, hle_glUniform2f, NULL);
    if (strcmp(fn, "glUniform3f") == 0) return mew_vm_register_hle(vm, fn, hle_glUniform3f, NULL);
    if (strcmp(fn, "glUniform4f") == 0) return mew_vm_register_hle(vm, fn, hle_glUniform4f, NULL);
    if (strcmp(fn, "glUniform1fv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecF, (void*)1);
    if (strcmp(fn, "glUniform2fv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecF, (void*)2);
    if (strcmp(fn, "glUniform3fv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecF, (void*)3);
    if (strcmp(fn, "glUniform4fv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformVecF, (void*)4);
    if (strcmp(fn, "glUniformMatrix4fv") == 0) return mew_vm_register_hle(vm, fn, hle_glUniformMatrix4fv, NULL);
    if (strcmp(fn, "glGenBuffers") == 0 || strcmp(fn, "glGenBuffersARB") == 0) return mew_vm_register_hle(vm, fn, hle_glGenBuffers, NULL);
    if (strcmp(fn, "glDeleteBuffers") == 0 || strcmp(fn, "glDeleteBuffersARB") == 0) return mew_vm_register_hle(vm, fn, hle_glDeleteBuffers, NULL);
    if (strcmp(fn, "glBindBuffer") == 0 || strcmp(fn, "glBindBufferARB") == 0) return mew_vm_register_hle(vm, fn, hle_glBindBuffer, NULL);
    if (strcmp(fn, "glBufferData") == 0 || strcmp(fn, "glBufferDataARB") == 0) return mew_vm_register_hle(vm, fn, hle_glBufferData, NULL);
    if (strcmp(fn, "glBufferSubData") == 0 || strcmp(fn, "glBufferSubDataARB") == 0) return mew_vm_register_hle(vm, fn, hle_glBufferSubData, NULL);
    if (strcmp(fn, "glGenVertexArrays") == 0) return mew_vm_register_hle(vm, fn, hle_glGenVertexArrays, NULL);
    if (strcmp(fn, "glDeleteVertexArrays") == 0) return mew_vm_register_hle(vm, fn, hle_glDeleteVertexArrays, NULL);
    if (strcmp(fn, "glBindVertexArray") == 0) return mew_vm_register_hle(vm, fn, hle_glBindVertexArray, NULL);
    if (strcmp(fn, "glEnableVertexAttribArray") == 0) return mew_vm_register_hle(vm, fn, hle_glEnableVertexAttribArray, NULL);
    if (strcmp(fn, "glDisableVertexAttribArray") == 0) return mew_vm_register_hle(vm, fn, hle_glDisableVertexAttribArray, NULL);
    if (strcmp(fn, "glVertexAttribPointer") == 0) return mew_vm_register_hle(vm, fn, hle_glVertexAttribPointer, NULL);
    if (strcmp(fn, "glVertexAttribIPointer") == 0) return mew_vm_register_hle(vm, fn, hle_glVertexAttribIPointer, NULL);
    if (strcmp(fn, "glVertexAttribDivisor") == 0) return mew_vm_register_hle(vm, fn, hle_glVertexAttribDivisor, NULL);
    if (strcmp(fn, "glGenFramebuffers") == 0 || strcmp(fn, "glGenFramebuffersEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glGenFramebuffers, NULL);
    if (strcmp(fn, "glDeleteFramebuffers") == 0 || strcmp(fn, "glDeleteFramebuffersEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glDeleteFramebuffers, NULL);
    if (strcmp(fn, "glBindFramebuffer") == 0 || strcmp(fn, "glBindFramebufferEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glBindFramebuffer, NULL);
    if (strcmp(fn, "glFramebufferTexture2D") == 0 || strcmp(fn, "glFramebufferTexture2DEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glFramebufferTexture2D, NULL);
    if (strcmp(fn, "glCheckFramebufferStatus") == 0 || strcmp(fn, "glCheckFramebufferStatusEXT") == 0) return mew_vm_register_hle(vm, fn, hle_glCheckFramebufferStatus, NULL);
    if (strcmp(fn, "glDrawArrays") == 0) return mew_vm_register_hle(vm, fn, hle_glDrawArrays, NULL);
    if (strcmp(fn, "glDrawElements") == 0) return mew_vm_register_hle(vm, fn, hle_glDrawElements, NULL);
    if (strcmp(fn, "glDrawArraysInstanced") == 0) return mew_vm_register_hle(vm, fn, hle_glDrawArraysInstanced, NULL);
    if (strcmp(fn, "glDrawElementsInstanced") == 0) return mew_vm_register_hle(vm, fn, hle_glDrawElementsInstanced, NULL);
    if (strcmp(fn, "glDrawBuffers") == 0 || strcmp(fn, "glDrawBuffersARB") == 0) return mew_vm_register_hle(vm, fn, hle_glDrawBuffers, NULL);
    if (strcmp(fn, "glReadBuffer") == 0) return mew_vm_register_hle(vm, fn, hle_glReadBuffer, NULL);
    /* For unknown desktop GL procs, return a diagnostic stub or 0 for GL 4.3 SSBO/compute! */
    if (strstr(fn, "BufferStorage") || strstr(fn, "ShaderStorage") || strstr(fn, "DispatchCompute")) return 0;
    /* Safe no-op for benign desktop GL 1.x/3.x hints */
    if (strcmp(fn, "glPolygonMode") == 0 || strcmp(fn, "glPointSize") == 0 ||
        strcmp(fn, "glBindFragDataLocation") == 0 || strcmp(fn, "glDrawBuffer") == 0) {
        return mew_vm_register_hle(vm, fn, hle_sdl_zero, NULL);
    }
    return 0; /* Let GLEW treat exotic extensions as unavailable */
}

uint64_t mew_sdl_gl_resolve_export(MewVm *vm, const char *fn) {
    if (!fn) return 0;
    if (strncmp(fn, "SDL_", 4) == 0) {
        if (strcmp(fn, "SDL_RunApp") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_RunApp, NULL);
        if (strcmp(fn, "SDL_Init") == 0 || strcmp(fn, "SDL_InitSubSystem") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_Init, NULL);
        if (strcmp(fn, "SDL_CreateWindow") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_CreateWindow, NULL);
        if (strcmp(fn, "SDL_ShowSimpleMessageBox") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_ShowSimpleMessageBox, NULL);
        if (strcmp(fn, "SDL_GL_CreateContext") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GL_CreateContext, NULL);
        if (strcmp(fn, "SDL_GL_SwapWindow") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GL_SwapWindow, NULL);
        if (strcmp(fn, "SDL_GL_GetSwapInterval") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GL_GetSwapInterval, NULL);
        if (strcmp(fn, "SDL_PumpEvents") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_PumpEvents, NULL);
        if (strcmp(fn, "SDL_PollEvent") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_PollEvent, NULL);
        if (strcmp(fn, "SDL_GetPerformanceFrequency") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetPerformanceFrequency, NULL);
        if (strcmp(fn, "SDL_GetPerformanceCounter") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetPerformanceCounter, NULL);
        if (strcmp(fn, "SDL_DelayPrecise") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_DelayPrecise, NULL);
        if (strcmp(fn, "SDL_GetWindowSize") == 0 || strcmp(fn, "SDL_GetWindowSizeInPixels") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetWindowSize, NULL);
        if (strcmp(fn, "SDL_SetWindowSize") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_SetWindowSize, NULL);
        if (strcmp(fn, "SDL_GetWindowPosition") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetWindowPosition, NULL);
        if (strcmp(fn, "SDL_GetWindowFlags") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetWindowFlags, NULL);
        if (strcmp(fn, "SDL_GetDisplayForWindow") == 0) return mew_vm_register_hle(vm, fn, hle_sdl_true, NULL);
        if (strcmp(fn, "SDL_GetDesktopDisplayMode") == 0 || strcmp(fn, "SDL_GetCurrentDisplayMode") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetDisplayMode, NULL);
        if (strcmp(fn, "SDL_GetMouseState") == 0 || strcmp(fn, "SDL_GetGlobalMouseState") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetMouseState, NULL);
        if (strcmp(fn, "SDL_GetBasePath") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetBasePath, NULL);
        if (strcmp(fn, "SDL_GetPrefPath") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetPrefPath, NULL);
        if (strcmp(fn, "SDL_malloc") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_malloc, NULL);
        if (strcmp(fn, "SDL_free") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_free, NULL);
        if (strcmp(fn, "SDL_GetCurrentVideoDriver") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetCurrentVideoDriver, NULL);
        if (strcmp(fn, "SDL_GetError") == 0 || strcmp(fn, "SDL_GetClipboardText") == 0 || strcmp(fn, "SDL_GetKeyName") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetEmptyStr, NULL);
        if (strcmp(fn, "SDL_GetScancodeFromKey") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetScancodeFromKey, NULL);
        if (strcmp(fn, "SDL_GetKeyFromScancode") == 0) return mew_vm_register_hle(vm, fn, hle_SDL_GetKeyFromScancode, NULL);
        if (strcmp(fn, "SDL_GetKeyboardFocus") == 0) return mew_vm_register_hle(vm, fn, hle_sdl_true, NULL);
        if (strcmp(fn, "SDL_GL_SetAttribute") == 0 || strcmp(fn, "SDL_GL_SetSwapInterval") == 0 ||
            strcmp(fn, "SDL_GL_MakeCurrent") == 0 || strcmp(fn, "SDL_ShowCursor") == 0 ||
            strcmp(fn, "SDL_HideCursor") == 0 || strcmp(fn, "SDL_SetCursor") == 0 ||
            strcmp(fn, "SDL_SetWindowSize") == 0 || strcmp(fn, "SDL_SetWindowPosition") == 0 ||
            strcmp(fn, "SDL_SetWindowFullscreen") == 0 || strcmp(fn, "SDL_SetWindowResizable") == 0 ||
            strcmp(fn, "SDL_SetWindowBordered") == 0 || strcmp(fn, "SDL_SetWindowTitle") == 0 ||
            strcmp(fn, "SDL_RaiseWindow") == 0 || strcmp(fn, "SDL_SetHint") == 0 ||
            strcmp(fn, "SDL_CreateSystemCursor") == 0 || strcmp(fn, "SDL_CreateColorCursor") == 0 ||
            strcmp(fn, "SDL_CaptureMouse") == 0 || strcmp(fn, "SDL_StartTextInput") == 0 ||
            strcmp(fn, "SDL_StopTextInput") == 0 || strcmp(fn, "SDL_SetTextInputArea") == 0) {
            return mew_vm_register_hle(vm, fn, hle_sdl_true, NULL);
        }
        if (strcmp(fn, "SDL_GetGamepads") == 0 || strcmp(fn, "SDL_GetJoysticks") == 0 ||
            strcmp(fn, "SDL_OpenGamepad") == 0 || strcmp(fn, "SDL_CloseGamepad") == 0 ||
            strcmp(fn, "SDL_UpdateGamepads") == 0 || strcmp(fn, "SDL_GetGamepadButton") == 0 ||
            strcmp(fn, "SDL_GetGamepadAxis") == 0 || strcmp(fn, "SDL_DestroyCursor") == 0 ||
            strcmp(fn, "SDL_DestroySurface") == 0 || strcmp(fn, "SDL_DestroyWindow") == 0 ||
            strcmp(fn, "SDL_GL_DestroyContext") == 0 || strcmp(fn, "SDL_WarpMouseInWindow") == 0 ||
            strcmp(fn, "SDL_Quit") == 0) {
            return mew_vm_register_hle(vm, fn, hle_sdl_zero, NULL);
        }
        return mew_vm_register_hle(vm, fn, hle_sdl_stub_log, NULL);
    }

    if (strncmp(fn, "FAudio", 6) == 0 || strncmp(fn, "FAPO", 4) == 0 ||
        strncmp(fn, "CreateFAPO", 10) == 0 || strncmp(fn, "Reverb", 6) == 0) {
        if (strcmp(fn, "FAudioCreate") == 0 || strcmp(fn, "FAudioCreateReverb9") == 0) return mew_vm_register_hle(vm, fn, hle_FAudioCreate, NULL);
        if (strcmp(fn, "FAudio_CreateMasteringVoice") == 0 || strcmp(fn, "FAudio_CreateSourceVoice") == 0 || strcmp(fn, "FAudio_CreateSubmixVoice") == 0) return mew_vm_register_hle(vm, fn, hle_FAudio_CreateVoice, NULL);
        if (strcmp(fn, "FAudio_GetDeviceDetails") == 0) return mew_vm_register_hle(vm, fn, hle_FAudio_GetDeviceDetails, NULL);
        if (strcmp(fn, "FAudioSourceVoice_GetState") == 0) return mew_vm_register_hle(vm, fn, hle_FAudioSourceVoice_GetState, NULL);
        return mew_vm_register_hle(vm, fn, hle_sdl_zero, NULL);
    }
    return 0;
}
