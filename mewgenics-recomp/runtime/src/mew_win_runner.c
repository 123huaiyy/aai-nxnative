/*
 * Windows Live Bring-Up Harness for Mewgenics Zero-JIT Engine (mew_win_runner.c)
 *
 * Boots the real Mewgenics.exe through our pure-C11 Zero-JIT x86_64 VM + HLE layer
 * with a native Win32/WGL OpenGL 3.2 window to verify real boot, shader compilation,
 * GPAK mounting, and frame rendering before packaging for iOS 16+ ARM64.
 */
#include "mew_vm.h"
#include "mew_host_ext.h"

#ifdef MEW_WITH_AOT_LIB
extern void mew_aot_register_all(MewVm *vm);
#endif

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_start_ms = 0;

typedef struct {
    HWND hwnd;
    HDC hdc;
    HGLRC hglrc;
    HMODULE gl_dll;
    MewVm *vm;
    int w, h;
    bool headless;
} WinHost;

static LRESULT CALLBACK win_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    WinHost *wh = (WinHost *)GetWindowLongPtrA(hwnd, GWLP_USERDATA);
    if (wh && wh->vm) {
        if (msg == WM_CLOSE || msg == WM_DESTROY) {
            mew_sdl_push_quit(wh->vm);
            wh->vm->quit_requested = true;
            return 0;
        }
        if (msg == WM_MOUSEMOVE) {
            float x = (float)(short)LOWORD(lp), y = (float)(short)HIWORD(lp);
            mew_sdl_push_mouse_motion(wh->vm, x, y, 0, 0, wh->vm->mouse_buttons);
        } else if (msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP) {
            mew_sdl_push_mouse_button(wh->vm, 1, msg == WM_LBUTTONDOWN, (float)(short)LOWORD(lp), (float)(short)HIWORD(lp));
        } else if (msg == WM_RBUTTONDOWN || msg == WM_RBUTTONUP) {
            mew_sdl_push_mouse_button(wh->vm, 3, msg == WM_RBUTTONDOWN, (float)(short)LOWORD(lp), (float)(short)HIWORD(lp));
        }
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static bool host_create_window(void *ctx, const char *title, int w, int h, int *ow, int *oh) {
    (void)w; (void)h;
    WinHost *wh = (WinHost *)ctx;
    /* Use exact 1280x720 borderless client area (matches iOS full-screen canvas behavior!) */
    wh->w = 1280; wh->h = 720;
    if (ow) *ow = wh->w; if (oh) *oh = wh->h;
    WNDCLASSA wc; memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = win_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "MewZeroJitWin";
    wc.style = CS_OWNDC;
    RegisterClassA(&wc);
    DWORD style = WS_POPUP;
    if (!wh->headless) style |= WS_VISIBLE;
    wh->hwnd = CreateWindowA(wc.lpszClassName, title ? title : "Mewgenics Zero-JIT", style,
                             0, 0, wh->w, wh->h, NULL, NULL, wc.hInstance, NULL);
    SetWindowLongPtrA(wh->hwnd, GWLP_USERDATA, (LONG_PTR)wh);
    wh->hdc = GetDC(wh->hwnd);
    return wh->hwnd != NULL;
}

static bool host_create_gl_context(void *ctx) {
    WinHost *wh = (WinHost *)ctx;
    if (!wh->hdc) return false;
    PIXELFORMATDESCRIPTOR pfd; memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd); pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32; pfd.cDepthBits = 24; pfd.cStencilBits = 8;
    int pf = ChoosePixelFormat(wh->hdc, &pfd);
    SetPixelFormat(wh->hdc, pf, &pfd);
    wh->hglrc = wglCreateContext(wh->hdc);
    if (!wh->hglrc) return false;
    wglMakeCurrent(wh->hdc, wh->hglrc);
    wh->gl_dll = GetModuleHandleA("opengl32.dll");
    return true;
}

static void host_swap_buffers(void *ctx) {
    WinHost *wh = (WinHost *)ctx;
    static uint64_t post_load_frames = 0;
    if (wh->headless && wh->vm) {
        static uint64_t prev_draws = 0;
        uint64_t frame_draws = wh->vm->draw_call_count - prev_draws;
        prev_draws = wh->vm->draw_call_count;
        /* Detect transition from 6-7 draw loader screen to full Title Screen (100+ draws)! */
        if (frame_draws > 20) {
            post_load_frames++;
            if (post_load_frames == 1) mew_vm_trim_memory(wh->vm);
        }
        /* Send a gentle click/Space at post_load_frames == 180 & 300 in case of intro splash screen */
        if (post_load_frames == 180 || post_load_frames == 300) {
            mew_sdl_push_key(wh->vm, 44, ' ', true);
            mew_sdl_push_key(wh->vm, 44, ' ', false);
            mew_sdl_push_mouse_button(wh->vm, 1, true, 640.0f, 360.0f);
            mew_sdl_push_mouse_button(wh->vm, 1, false, 640.0f, 360.0f);
        }
        /* Auto-probe backbuffer every 15 post-load frames; capture immediately when Title Screen fades in! */
        static bool live_captured = false;
        static uint64_t live_capture_at = 0;
        bool probe = (post_load_frames >= 15 && (post_load_frames % 15) == 0);
        bool save = (wh->vm->frame_count == 30 || post_load_frames == 5 || post_load_frames == 45 || post_load_frames == 120 || post_load_frames == 250 || (live_captured && post_load_frames == live_capture_at + 45));
        if (save || (probe && !live_captured)) {
            /* ReadPixels BEFORE SwapBuffers so we capture the actual rendered backbuffer! */
            typedef void (APIENTRY *PFN_glBindFramebuffer)(GLenum, GLuint);
            PFN_glBindFramebuffer pBindFB = (PFN_glBindFramebuffer)wglGetProcAddress("glBindFramebuffer");
            GLint cur_fb = 0, vp[4] = {0};
            glGetIntegerv(0x8CA6 /* GL_DRAW_FRAMEBUFFER_BINDING */, &cur_fb);
            glGetIntegerv(GL_VIEWPORT, vp);
            if (pBindFB && cur_fb != 0) pBindFB(0x8CA8 /* GL_READ_FRAMEBUFFER */, 0);
            glReadBuffer(GL_BACK);
            int w = wh->w, h = wh->h;
            if (w > 0 && h > 0 && w <= 4096 && h <= 4096) {
                unsigned char *pix = (unsigned char *)malloc((size_t)w * (size_t)h * 3);
                if (pix) {
                    glPixelStorei(GL_PACK_ALIGNMENT, 1);
                    glReadPixels(0, 0, w, h, GL_RGB, GL_UNSIGNED_BYTE, pix);
                    unsigned maxv = 0;
                    for (size_t k = 0; k < (size_t)w * (size_t)h * 3; k += 17) if (pix[k] > maxv) maxv = pix[k];
                    if (!live_captured && post_load_frames >= 15 && maxv > 80) {
                        live_captured = true;
                        live_capture_at = post_load_frames;
                        save = true;
                    }
                    if (save) {
                        char fn[256];
                        snprintf(fn, sizeof(fn), "C:\\Windows\\Temp\\mew_recomp_title_%llu_%llu.ppm",
                                 (unsigned long long)wh->vm->frame_count, (unsigned long long)frame_draws);
                        FILE *f = fopen(fn, "wb");
                        if (f) {
                            fprintf(f, "P6\n%d %d\n255\n", w, h);
                            for (int y = h - 1; y >= 0; --y) fwrite(pix + (size_t)y * (size_t)w * 3, 1, (size_t)w * 3, f);
                            fclose(f);
                            double elapsed_s = g_start_ms ? (double)(GetTickCount64() - g_start_ms) / 1000.0 : 0.0;
                            printf("[runner] Saved frame #%llu (t=%.2fs, draws=%llu, post=%llu, fbo=%d, vp=%d,%d,%d,%d, maxRGB=%u, err=0x%x) to %s\n",
                                   (unsigned long long)wh->vm->frame_count, elapsed_s, (unsigned long long)frame_draws,
                                   (unsigned long long)post_load_frames, (int)cur_fb, vp[0], vp[1], vp[2], vp[3],
                                   maxv, (unsigned)glGetError(), fn);
                            fflush(stdout);
                        }
                    }
                    free(pix);
                }
            }
            if (pBindFB && cur_fb != 0) pBindFB(0x8CA8, (GLuint)cur_fb);
        }
        if (live_captured && post_load_frames >= live_capture_at + 80) {
            wh->vm->quit_requested = true;
        }
    }
    if (wh->hdc) SwapBuffers(wh->hdc);
    if (wh->headless && wh->vm) {
        static uint64_t bench_start_ms = 0;
        static uint64_t bench_start_frames = 0;
        static uint64_t last_f_ms = 0;
        static uint64_t f_min = 999999, f_max = 0, f_spikes = 0;
        if (post_load_frames == 0) {
            Sleep(16); /* Pace loader loop at 60Hz so worker threads get full CPU cores! */
        } else if (post_load_frames >= 20) {
            uint64_t now = GetTickCount64();
            if (bench_start_ms == 0) {
                bench_start_ms = now;
                last_f_ms = now;
                bench_start_frames = post_load_frames;
            } else {
                uint64_t fdt = now - last_f_ms;
                last_f_ms = now;
                if (fdt < f_min) f_min = fdt;
                if (fdt > f_max) f_max = fdt;
                if (fdt > 25) f_spikes++;
                if (post_load_frames == bench_start_frames + 60) {
                    uint64_t dt_ms = now - bench_start_ms;
                    double fps = dt_ms ? (60000.0 / (double)dt_ms) : 0.0;
                    printf("[bench] Live Title Screen 60 steady frames (post=%llu..%llu) in %llu ms = %.1f FPS (min=%llums max=%llums >25ms=%llu)\n",
                           (unsigned long long)bench_start_frames, (unsigned long long)post_load_frames,
                           (unsigned long long)dt_ms, fps, (unsigned long long)f_min, (unsigned long long)f_max, (unsigned long long)f_spikes);
                    fflush(stdout);
                }
            }
        }
        if (post_load_frames >= 600 || wh->vm->frame_count >= 14000) wh->vm->quit_requested = true;
    }
}

static void host_pump_events(void *ctx, MewVm *vm) {
    (void)ctx; (void)vm;
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
}

static void host_get_size(void *ctx, int *ow, int *oh) {
    WinHost *wh = (WinHost *)ctx;
    if (ow) *ow = wh->w; if (oh) *oh = wh->h;
}

static void *host_gl_get_proc(void *ctx, const char *name) {
    WinHost *wh = (WinHost *)ctx;
    void *p = (void *)wglGetProcAddress(name);
    if (!p && wh->gl_dll) p = (void *)GetProcAddress(wh->gl_dll, name);
    return p;
}

static void host_log(void *ctx, const char *line) {
    (void)ctx;
    fprintf(stdout, "%s\n", line);
    fflush(stdout);
}

typedef struct { MewVm *vm; MewCpu *cpu; } WatchdogCtx;
static DWORD WINAPI watchdog_thread(LPVOID arg) {
    WatchdogCtx *w = (WatchdogCtx *)arg;
    while (!w->vm->quit_requested) {
        Sleep(10000);
        if (w->vm->quit_requested) break;
        double elapsed_s = g_start_ms ? (double)(GetTickCount64() - g_start_ms) / 1000.0 : 0.0;
        uint64_t tot_insns = w->cpu->insn_count + w->cpu->aot_insn_count;
        double aot_pct = tot_insns ? (100.0 * (double)w->cpu->aot_insn_count / (double)tot_insns) : 0.0;
        printf("[watchdog t=%.1fs] main RIP=0x%llx insns=%llu (AOT=%.2f%%) frames=%llu draws=%llu ram=%llu/%llu MB\n",
               elapsed_s, (unsigned long long)w->cpu->rip, (unsigned long long)tot_insns, aot_pct,
               (unsigned long long)w->vm->frame_count, (unsigned long long)w->vm->draw_call_count,
               (unsigned long long)(w->vm->committed_pages * 64ULL / 1024ULL),
               (unsigned long long)(w->vm->peak_committed_pages * 64ULL / 1024ULL));
        fflush(stdout);
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *exe = "Mewgenics.exe";
    const char *gdir = ".";
    const char *mods_dir = NULL;
    const char *dll_mods_dir = NULL;
    uint64_t max_insns = 50000000ULL;
    bool trace_hle = false;
    bool headless = true;
    bool low_ram_settings = true;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--trace-hle") == 0) trace_hle = true;
        else if (strcmp(argv[i], "--visible") == 0) headless = false;
        else if (strcmp(argv[i], "--desktop-settings") == 0) low_ram_settings = false;
        else if (strcmp(argv[i], "--max-insns") == 0 && i + 1 < argc) max_insns = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--exe") == 0 && i + 1 < argc) exe = argv[++i];
        else if (strcmp(argv[i], "--gdir") == 0 && i + 1 < argc) gdir = argv[++i];
        else if (strcmp(argv[i], "--mods") == 0 && i + 1 < argc) mods_dir = argv[++i];
        else if (strcmp(argv[i], "--dll-mods") == 0 && i + 1 < argc) dll_mods_dir = argv[++i];
    }

    MewVm *vm = mew_vm_create();
    WinHost wh; memset(&wh, 0, sizeof(wh));
    wh.vm = vm; wh.headless = headless; wh.w = 1280; wh.h = 720;

    snprintf(vm->game_dir, sizeof(vm->game_dir), "%s", gdir);
    if (mods_dir && mods_dir[0]) snprintf(vm->mods_dir, sizeof(vm->mods_dir), "%s", mods_dir);
    if (dll_mods_dir && dll_mods_dir[0]) snprintf(vm->dll_mods_dir, sizeof(vm->dll_mods_dir), "%s", dll_mods_dir);
    char tpath[384] = {0};
    GetTempPathA(sizeof(tpath), tpath);
    snprintf(vm->pref_dir, sizeof(vm->pref_dir), "%smew_recomp_pref", tpath);
    CreateDirectoryA(vm->pref_dir, NULL);
    /* Pre-seed mobile-safe settings.txt matching iOS v0.3.2 ultra-low-RAM defaults! */
    {
        char udir[512], spath[560];
        snprintf(udir, sizeof(udir), "%s\\76561198000068606", vm->pref_dir);
        CreateDirectoryA(udir, NULL);
        snprintf(spath, sizeof(spath), "%s\\settings.txt", udir);
        FILE *sf = fopen(spath, "wb");
        if (sf) {
            if (low_ram_settings) {
                fprintf(sf,
                        "antialias 0\n"
                        "current_language zh-CN\n"
                        "curve_resolution 1.5\n"
                        "noise_and_grain off\n"
                        "screen_mode borderless\n"
                        "soundeffect_cache_size_mb 4\n"
                        "texture_atlas_size 2048\n"
                        "texture_compression false\n"
                        "texture_scale_big 1.0\n"
                        "texture_scale_small 1.0\n"
                        "vignette_flicker off\n"
                        "vsync true\n");
            } else {
                fprintf(sf, "antialias 0\ncurrent_language zh-CN\nscreen_mode borderless\ntexture_atlas_size 2048\ntexture_compression false\nvsync true\n");
            }
            fclose(sf);
        }
    }

    vm->host.create_window = host_create_window;
    vm->host.create_gl_context = host_create_gl_context;
    vm->host.swap_buffers = host_swap_buffers;
    vm->host.pump_events = host_pump_events;
    vm->host.get_window_size = host_get_size;
    vm->host.gl_get_proc = host_gl_get_proc;
    vm->host.log_line = host_log;
    vm->host.host_ctx = &wh;
    vm->host.is_gles3 = false;
    vm->trace_hle = trace_hle;

    if (!mew_vm_load_exe(vm, exe)) {
        fprintf(stderr, "Failed to load exe\n");
        return 1;
    }
#ifdef MEW_WITH_AOT_LIB
    mew_aot_register_all(vm);
#endif
    if (vm->dll_mods_dir[0]) {
        uint32_t dll_n = mew_vm_load_dll_mods(vm);
        printf("[runner] Live DLL mods loaded: %u (live hooks: %u)\n",
               dll_n, mew_vm_get_live_hook_count(vm));
        fflush(stdout);
    }

    MewCpu cpu;
    mew_cpu_init_thread(vm, &cpu, vm->exe_entry, 0);
    g_start_ms = GetTickCount64();
    WatchdogCtx wctx = { vm, &cpu };
    HANDLE hwd = CreateThread(NULL, 0, watchdog_thread, &wctx, 0, NULL);
    if (hwd) CloseHandle(hwd);
    printf("[runner] Starting Zero-JIT%s execution at RIP=0x%llx (aot_fns=%u, max_insns=%llu)...\n",
           vm->aot_fn_count ? " NATIVE-AOT" : "", (unsigned long long)cpu.rip,
           vm->aot_fn_count, (unsigned long long)max_insns);
    fflush(stdout);

    int rc = mew_x64_run(vm, &cpu, max_insns);
    double total_s = (double)(GetTickCount64() - g_start_ms) / 1000.0;
    uint64_t tot_insns = cpu.insn_count + cpu.aot_insn_count;
    double aot_pct = tot_insns ? (100.0 * (double)cpu.aot_insn_count / (double)tot_insns) : 0.0;
    printf("[runner] Stopped: rc=%d time=%.2fs insns=%llu aot_insns=%llu (%.2f%% native) RIP=0x%llx RSP=0x%llx frames=%llu draws=%llu ram=%llu/%llu MB\n",
           rc, total_s, (unsigned long long)tot_insns, (unsigned long long)cpu.aot_insn_count, aot_pct,
           (unsigned long long)cpu.rip,
           (unsigned long long)cpu.gpr[MEW_RSP], (unsigned long long)vm->frame_count,
           (unsigned long long)vm->draw_call_count,
           (unsigned long long)(vm->committed_pages * 64ULL / 1024ULL),
           (unsigned long long)(vm->peak_committed_pages * 64ULL / 1024ULL));
    if (cpu.fault_msg[0]) printf("[runner] Fault: %s\n", cpu.fault_msg);
    printf("[runner] Regs: RAX=0x%llx RBX=0x%llx RCX=0x%llx RDX=0x%llx RSI=0x%llx RDI=0x%llx RBP=0x%llx\n",
           (unsigned long long)cpu.gpr[MEW_RAX], (unsigned long long)cpu.gpr[MEW_RBX],
           (unsigned long long)cpu.gpr[MEW_RCX], (unsigned long long)cpu.gpr[MEW_RDX],
           (unsigned long long)cpu.gpr[MEW_RSI], (unsigned long long)cpu.gpr[MEW_RDI],
           (unsigned long long)cpu.gpr[MEW_RBP]);
    /* Dump top 8 stack return addresses */
    printf("[runner] Stack top:");
    for (int i = 0; i < 8; ++i) {
        uint64_t q = 0;
        mew_vm_read(vm, cpu.gpr[MEW_RSP] + (uint64_t)i * 8ULL, &q, 8);
        printf(" [%d]=0x%llx", i, (unsigned long long)q);
    }
    printf("\n");

    printf("[runner] Active Mods: data=%u dll=%u live_hooks=%u ram_mb=%u\n",
           mew_vm_get_loaded_data_mod_count(vm),
           mew_vm_get_loaded_dll_mod_count(vm),
           mew_vm_get_live_hook_count(vm),
           mew_vm_get_ram_mb(vm));
    mew_vm_dump_mem_profile(vm);
    mew_vm_destroy(vm);
    return (rc == MEW_RUN_OK || rc == MEW_RUN_STEP_LIMIT || rc == MEW_RUN_HALTED) ? 0 : 2;
}
