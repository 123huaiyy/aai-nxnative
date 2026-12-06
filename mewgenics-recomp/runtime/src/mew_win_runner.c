/*
 * Windows Live Bring-Up Harness for Mewgenics Zero-JIT Engine (mew_win_runner.c)
 *
 * Boots the real Mewgenics.exe through our pure-C11 Zero-JIT x86_64 VM + HLE layer
 * with a native Win32/WGL OpenGL 3.2 window to verify real boot, shader compilation,
 * GPAK mounting, and frame rendering before packaging for iOS 16+ ARM64.
 */
#include "mew_vm.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    WinHost *wh = (WinHost *)ctx;
    wh->w = w; wh->h = h;
    if (ow) *ow = w; if (oh) *oh = h;
    WNDCLASSA wc; memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = win_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "MewZeroJitWin";
    wc.style = CS_OWNDC;
    RegisterClassA(&wc);
    DWORD style = WS_OVERLAPPEDWINDOW;
    if (!wh->headless) style |= WS_VISIBLE;
    wh->hwnd = CreateWindowA(wc.lpszClassName, title ? title : "Mewgenics Zero-JIT", style,
                             CW_USEDEFAULT, CW_USEDEFAULT, w, h, NULL, NULL, wc.hInstance, NULL);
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
    if (wh->hdc) SwapBuffers(wh->hdc);
    if (wh->headless && wh->vm) {
        static uint64_t prev_draws = 0;
        static uint64_t post_load_frames = 0;
        uint64_t frame_draws = wh->vm->draw_call_count - prev_draws;
        prev_draws = wh->vm->draw_call_count;
        /* Detect transition from 6-draw loader screen to full Title Screen! */
        if (frame_draws > 15) post_load_frames++;
        bool save = (wh->vm->frame_count == 30 || post_load_frames == 2 || post_load_frames == 10 || post_load_frames == 25);
        if (save) {
            int w = wh->vm->win_w, h = wh->vm->win_h;
            if (w > 0 && h > 0 && w <= 4096 && h <= 4096) {
                unsigned char *pix = (unsigned char *)malloc((size_t)w * (size_t)h * 3);
                if (pix) {
                    glPixelStorei(GL_PACK_ALIGNMENT, 1);
                    glReadPixels(0, 0, w, h, GL_RGB, GL_UNSIGNED_BYTE, pix);
                    char fn[256];
                    snprintf(fn, sizeof(fn), "C:\\Windows\\Temp\\mew_recomp_title_%llu_%llu.ppm",
                             (unsigned long long)wh->vm->frame_count, (unsigned long long)frame_draws);
                    FILE *f = fopen(fn, "wb");
                    if (f) {
                        fprintf(f, "P6\n%d %d\n255\n", w, h);
                        for (int y = h - 1; y >= 0; --y) fwrite(pix + (size_t)y * (size_t)w * 3, 1, (size_t)w * 3, f);
                        fclose(f);
                        printf("[runner] Saved frame #%llu (draws=%llu) to %s (%dx%d)\n",
                               (unsigned long long)wh->vm->frame_count, (unsigned long long)frame_draws, fn, w, h);
                        fflush(stdout);
                    }
                    free(pix);
                }
            }
        }
        Sleep(16); /* Pace main loop at 60Hz so worker threads get full CPU cores! */
        if (post_load_frames >= 26 || wh->vm->frame_count >= 12000) wh->vm->quit_requested = true;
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
        printf("[watchdog] main RIP=0x%llx insns=%llu frames=%llu draws=%llu\n",
               (unsigned long long)w->cpu->rip, (unsigned long long)w->cpu->insn_count,
               (unsigned long long)w->vm->frame_count, (unsigned long long)w->vm->draw_call_count);
        fflush(stdout);
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *exe = "Mewgenics.exe";
    const char *gdir = ".";
    uint64_t max_insns = 50000000ULL;
    bool trace_hle = false;
    bool headless = true;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--trace-hle") == 0) trace_hle = true;
        else if (strcmp(argv[i], "--visible") == 0) headless = false;
        else if (strcmp(argv[i], "--max-insns") == 0 && i + 1 < argc) max_insns = strtoull(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--exe") == 0 && i + 1 < argc) exe = argv[++i];
        else if (strcmp(argv[i], "--gdir") == 0 && i + 1 < argc) gdir = argv[++i];
    }

    MewVm *vm = mew_vm_create();
    WinHost wh; memset(&wh, 0, sizeof(wh));
    wh.vm = vm; wh.headless = headless; wh.w = 1280; wh.h = 720;

    snprintf(vm->game_dir, sizeof(vm->game_dir), "%s", gdir);
    char tpath[384] = {0};
    GetTempPathA(sizeof(tpath), tpath);
    snprintf(vm->pref_dir, sizeof(vm->pref_dir), "%smew_recomp_pref", tpath);
    CreateDirectoryA(vm->pref_dir, NULL);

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

    MewCpu cpu;
    mew_cpu_init_thread(vm, &cpu, vm->exe_entry, 0);
    WatchdogCtx wctx = { vm, &cpu };
    HANDLE hwd = CreateThread(NULL, 0, watchdog_thread, &wctx, 0, NULL);
    if (hwd) CloseHandle(hwd);
    printf("[runner] Starting Zero-JIT execution at RIP=0x%llx (max_insns=%llu)...\n",
           (unsigned long long)cpu.rip, (unsigned long long)max_insns);
    fflush(stdout);

    int rc = mew_x64_run(vm, &cpu, max_insns);
    printf("[runner] Stopped: rc=%d insns=%llu RIP=0x%llx RSP=0x%llx frames=%llu draws=%llu\n",
           rc, (unsigned long long)cpu.insn_count, (unsigned long long)cpu.rip,
           (unsigned long long)cpu.gpr[MEW_RSP], (unsigned long long)vm->frame_count,
           (unsigned long long)vm->draw_call_count);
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

    mew_vm_destroy(vm);
    return (rc == MEW_RUN_OK || rc == MEW_RUN_STEP_LIMIT || rc == MEW_RUN_HALTED) ? 0 : 2;
}
