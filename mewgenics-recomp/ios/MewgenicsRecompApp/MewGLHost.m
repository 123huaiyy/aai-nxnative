/*
 * Native iOS 16+ OpenGL ES 3.0 Hardware Canvas, CADisplayLink VBlank Pacer & Touch Host (MewGLHost.m)
 * ZERO JIT — binds CAEAGLLayer + EAGLContext(ES3) to Mewgenics Zero-JIT C11 Engine.
 */
#import "MewGLHost.h"
#import <QuartzCore/QuartzCore.h>
#define GLES_SILENCE_DEPRECATION 1
#import <OpenGLES/EAGL.h>
#import <OpenGLES/ES3/gl.h>
#import <OpenGLES/ES3/glext.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <pthread.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
#include "mew_vm.h"
#include "mew_host_ext.h"
#ifdef MEW_WITH_AOT_LIB
extern void mew_aot_register_all(MewVm *vm);
#endif

static uint32_t ios_phys_footprint_mb(void) {
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (uint32_t)(info.phys_footprint >> 20);
    }
    return 0;
}

static NSString *mew_aot_dylib_path(void) {
    NSString *fw = [NSBundle mainBundle].privateFrameworksPath;
    if (!fw) return nil;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *fwBin = [fw stringByAppendingPathComponent:@"MewAotEngine.framework/MewAotEngine"];
    if ([fm fileExistsAtPath:fwBin]) return fwBin;
    NSString *rawLib = [fw stringByAppendingPathComponent:@"libmew_aot_arm64.dylib"];
    if ([fm fileExistsAtPath:rawLib]) return rawLib;
    return nil;
}

static uint32_t mew_try_load_aot_dylib(MewVm *vm, char *errBuf, size_t errCap) {
    static void *s_handle = NULL;
    static MewAotDylibInitFn s_init = NULL;
    if (!s_init) {
        NSString *p = mew_aot_dylib_path();
        if (!p) {
            if (errBuf && errCap) snprintf(errBuf, errCap, "AOT binary missing from Frameworks/");
            return 0;
        }
        s_handle = dlopen(p.UTF8String, RTLD_NOW | RTLD_LOCAL);
        if (!s_handle) {
            if (errBuf && errCap) snprintf(errBuf, errCap, "dlopen failed: %s", dlerror() ?: "unknown");
            return 0;
        }
        s_init = (MewAotDylibInitFn)dlsym(s_handle, "mew_aot_dylib_init");
        if (!s_init) {
            if (errBuf && errCap) snprintf(errBuf, errCap, "dlsym(mew_aot_dylib_init) failed: %s", dlerror() ?: "unknown");
            return 0;
        }
    }
    MewAotHostApi api;
    mew_aot_fill_host_api(&api);
    uint32_t n = s_init(vm, &api);
    if (n == 0 && errBuf && errCap) {
        snprintf(errBuf, errCap, "mew_aot_dylib_init ABI mismatch (host api_v=%u vm=%u cpu=%u)",
                 api.abi_version, api.vm_size, api.cpu_size);
    }
    return n;
}

typedef struct {
    __unsafe_unretained MewIOSCanvasView *view;
    __unsafe_unretained CAEAGLLayer *eaglLayer;
    __unsafe_unretained EAGLContext *glCtx;
    GLuint fbo;
    GLuint colorRB;
    GLuint depthStencilRB;
    GLint  rbWidth;
    GLint  rbHeight;
    volatile int needsResize;
    uint64_t prevDraws;
    uint64_t fpsPrevFrames;
    CFTimeInterval fpsPrevTime;
    MewCpu *mainCpu;
    MewVm *vm;
    /* CADisplayLink VBlank synchronization */
    pthread_mutex_t vsyncMtx;
    pthread_cond_t  vsyncCond;
    uint64_t        vsyncTick;
    uint64_t        lastConsumedTick;
    bool            vsyncActive;
    bool            postLoadTrimmed;
} IOSHostCtx;

/* Weak proxy avoids CADisplayLink -> MewIOSCanvasView retain cycle */
@interface MewDisplayLinkProxy : NSObject
@property (nonatomic, weak) MewIOSCanvasView *owner;
- (void)onDisplayLink:(CADisplayLink *)link;
@end

@interface MewIOSCanvasView () {
    MewVm *_vm;
    IOSHostCtx _host;
    EAGLContext *_strongGlCtx;
    CADisplayLink *_displayLink;
    pthread_t _gameThread;
    BOOL _threadStarted;
    NSLock *_logLock;
    NSMutableArray<NSString *> *_logRing;
    NSString *_gameDir;
    NSString *_prefDir;
    NSString *_modsDir;
    NSString *_dllModsDir;
    CGPoint _lastTouchPt;
    NSUInteger _activeTouchCount;
    NSInteger _resolutionPreset;
    NSInteger _targetFps;
}
@property (nonatomic, readwrite) NSInteger backingWidth;
@property (nonatomic, readwrite) NSInteger backingHeight;
@property (nonatomic, readwrite) BOOL isRunning;
@property (nonatomic, readwrite) uint64_t frameCount;
@property (nonatomic, readwrite) uint64_t drawCallCount;
@property (nonatomic, readwrite) uint64_t instructionCount;
@property (nonatomic, readwrite) double currentFps;
@property (nonatomic, readwrite) double aotPercent;
@property (nonatomic, readwrite) uint32_t aotLoadedCount;
@property (nonatomic, readwrite) uint32_t ramUsageMB;
@property (nonatomic, readwrite) uint32_t loadedDataMods;
@property (nonatomic, readwrite) uint32_t loadedDllMods;
@property (nonatomic, readwrite) uint32_t liveHookCount;
@property (nonatomic, readwrite, copy) NSString *aotErrorText;
@property (nonatomic, readwrite, copy) NSString *statusText;
@property (nonatomic, strong, nullable) EAGLContext *strongGlCtx;
- (void)appendLogLine:(NSString *)line;
- (void)applyResolutionScale;
- (void)handleDisplayLinkTick;
@end

@implementation MewDisplayLinkProxy
- (void)onDisplayLink:(CADisplayLink *)link {
    (void)link;
    [self.owner handleDisplayLinkTick];
}
@end

static void ios_log_cb(void *ctx, const char *line) {
    IOSHostCtx *hc = (IOSHostCtx *)ctx;
    if (!hc || !hc->view || !line) return;
    NSString *s = [NSString stringWithUTF8String:line];
    if (s) [hc->view appendLogLine:s];
}

static bool ios_create_window_cb(void *ctx, const char *title, int w, int h, int *ow, int *oh) {
    (void)title; (void)w; (void)h;
    IOSHostCtx *hc = (IOSHostCtx *)ctx;
    if (ow) *ow = hc->rbWidth > 0 ? hc->rbWidth : 1280;
    if (oh) *oh = hc->rbHeight > 0 ? hc->rbHeight : 720;
    return true;
}

static bool ios_create_gl_ctx_cb(void *ctx) {
    IOSHostCtx *hc = (IOSHostCtx *)ctx;
    EAGLContext *glc = [[EAGLContext alloc] initWithAPI:kEAGLRenderingAPIOpenGLES3];
    hc->view.strongGlCtx = glc;
    hc->glCtx = glc;
    if (!glc || ![EAGLContext setCurrentContext:glc]) {
        ios_log_cb(ctx, "[ios-gl] Failed to create EAGLContext (OpenGL ES 3.0)");
        return false;
    }

    glGenFramebuffers(1, &hc->fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, hc->fbo);

    glGenRenderbuffers(1, &hc->colorRB);
    glBindRenderbuffer(GL_RENDERBUFFER, hc->colorRB);

    __block BOOL storageOK = NO;
    CAEAGLLayer *layer = hc->eaglLayer;
    dispatch_sync(dispatch_get_main_queue(), ^{
        storageOK = [glc renderbufferStorage:GL_RENDERBUFFER fromDrawable:layer];
    });
    if (!storageOK) {
        ios_log_cb(ctx, "[ios-gl] renderbufferStorage from CAEAGLLayer failed");
        return false;
    }
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, hc->colorRB);

    glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_WIDTH, &hc->rbWidth);
    glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_HEIGHT, &hc->rbHeight);
    if (hc->rbWidth <= 0) hc->rbWidth = 1280;
    if (hc->rbHeight <= 0) hc->rbHeight = 720;

    glGenRenderbuffers(1, &hc->depthStencilRB);
    glBindRenderbuffer(GL_RENDERBUFFER, hc->depthStencilRB);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, hc->rbWidth, hc->rbHeight);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_RENDERBUFFER, hc->depthStencilRB);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_STENCIL_ATTACHMENT, GL_RENDERBUFFER, hc->depthStencilRB);

    GLenum st = glCheckFramebufferStatus(GL_FRAMEBUFFER);
    hc->vm->host.default_fbo = hc->fbo;
    hc->vm->win_w = hc->rbWidth;
    hc->vm->win_h = hc->rbHeight;
    hc->view.backingWidth = hc->rbWidth;
    hc->view.backingHeight = hc->rbHeight;

    glViewport(0, 0, hc->rbWidth, hc->rbHeight);
    glClearColor(0.06f, 0.05f, 0.05f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glBindRenderbuffer(GL_RENDERBUFFER, hc->colorRB);
    [hc->glCtx presentRenderbuffer:GL_RENDERBUFFER];

    char msg[160];
    snprintf(msg, sizeof(msg), "[ios-gl] EAGLContext ES 3.0 ready (%dx%d, FBO=%u, status=0x%x)",
             hc->rbWidth, hc->rbHeight, hc->fbo, st);
    ios_log_cb(ctx, msg);
    return (st == GL_FRAMEBUFFER_COMPLETE);
}

static void ios_rebuild_renderbuffers(IOSHostCtx *hc) {
    if (!hc || !hc->glCtx || !hc->eaglLayer) return;
    glBindFramebuffer(GL_FRAMEBUFFER, hc->fbo);
    glBindRenderbuffer(GL_RENDERBUFFER, hc->colorRB);
    CAEAGLLayer *layer = hc->eaglLayer;
    EAGLContext *glc = hc->glCtx;
    __block BOOL ok = NO;
    dispatch_sync(dispatch_get_main_queue(), ^{
        ok = [glc renderbufferStorage:GL_RENDERBUFFER fromDrawable:layer];
    });
    if (!ok) return;
    glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_WIDTH, &hc->rbWidth);
    glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_HEIGHT, &hc->rbHeight);
    if (hc->rbWidth <= 0) hc->rbWidth = 1280;
    if (hc->rbHeight <= 0) hc->rbHeight = 720;
    glBindRenderbuffer(GL_RENDERBUFFER, hc->depthStencilRB);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, hc->rbWidth, hc->rbHeight);
    hc->vm->win_w = hc->rbWidth;
    hc->vm->win_h = hc->rbHeight;
    hc->view.backingWidth = hc->rbWidth;
    hc->view.backingHeight = hc->rbHeight;
    glViewport(0, 0, hc->rbWidth, hc->rbHeight);
    mew_sdl_push_window_resized(hc->vm, hc->rbWidth, hc->rbHeight);
}

static void ios_wait_display_vsync(IOSHostCtx *hc) {
    pthread_mutex_lock(&hc->vsyncMtx);
    if (hc->vsyncActive && !hc->vm->quit_requested && hc->vsyncTick == hc->lastConsumedTick) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        uint64_t usec = (uint64_t)tv.tv_usec + 40000ULL; /* 40ms safety cap */
        struct timespec ts;
        ts.tv_sec  = tv.tv_sec + (time_t)(usec / 1000000ULL);
        ts.tv_nsec = (long)((usec % 1000000ULL) * 1000ULL);
        pthread_cond_timedwait(&hc->vsyncCond, &hc->vsyncMtx, &ts);
    }
    hc->lastConsumedTick = hc->vsyncTick;
    pthread_mutex_unlock(&hc->vsyncMtx);
}

static void ios_swap_buffers_cb(void *ctx) {
    IOSHostCtx *hc = (IOSHostCtx *)ctx;
    if (!hc || !hc->glCtx) return;
    if (hc->needsResize) {
        hc->needsResize = 0;
        ios_rebuild_renderbuffers(hc);
    }

    uint64_t fdraws = hc->vm->draw_call_count - hc->prevDraws;
    hc->prevDraws = hc->vm->draw_call_count;

    /* Discard Apple TBDR depth+stencil tiles so they are NEVER written back to DRAM! */
    static const GLenum kDiscard[2] = { GL_DEPTH_ATTACHMENT, GL_STENCIL_ATTACHMENT };
    glBindFramebuffer(GL_FRAMEBUFFER, hc->fbo);
    glInvalidateFramebuffer(GL_FRAMEBUFFER, 2, kDiscard);

    /* Pace gameplay frames cleanly on CADisplayLink VBlank (eliminates usleep beat jitter!) */
    if (fdraws > 6) {
        if (!hc->postLoadTrimmed && fdraws > 20) {
            hc->postLoadTrimmed = true;
            mew_vm_trim_memory(hc->vm);
        }
        ios_wait_display_vsync(hc);
    }

    glBindRenderbuffer(GL_RENDERBUFFER, hc->colorRB);
    [hc->glCtx presentRenderbuffer:GL_RENDERBUFFER];

    uint64_t fc = hc->vm->frame_count;
    hc->view.frameCount = fc;
    hc->view.drawCallCount = hc->vm->draw_call_count;

    /* Live rolling FPS + native AOT% + real iOS Jetsam RAM footprint every ~0.5s */
    CFTimeInterval now = CACurrentMediaTime();
    if (hc->fpsPrevTime == 0.0) {
        hc->fpsPrevTime = now;
        hc->fpsPrevFrames = fc;
    } else if (now - hc->fpsPrevTime >= 0.5) {
        double dt = now - hc->fpsPrevTime;
        double fps = (double)(fc - hc->fpsPrevFrames) / dt;
        hc->fpsPrevTime = now;
        hc->fpsPrevFrames = fc;
        hc->view.currentFps = fps;
        uint32_t phys = ios_phys_footprint_mb();
        hc->view.ramUsageMB = phys > 0 ? phys : mew_vm_get_ram_mb(hc->vm);
        hc->view.loadedDataMods = mew_vm_get_loaded_data_mod_count(hc->vm);
        hc->view.loadedDllMods  = mew_vm_get_loaded_dll_mod_count(hc->vm);
        hc->view.liveHookCount  = mew_vm_get_live_hook_count(hc->vm);
        MewCpu *mc = hc->mainCpu;
        if (mc) {
            uint64_t tot = mc->insn_count + mc->aot_insn_count;
            hc->view.aotPercent = tot ? (100.0 * (double)mc->aot_insn_count / (double)tot) : 0.0;
        }
    }

    /* Pace loader screen gently so worker threads get full Apple Silicon cores */
    if (fdraws <= 6) usleep(8000);
}

static void ios_get_size_cb(void *ctx, int *ow, int *oh) {
    IOSHostCtx *hc = (IOSHostCtx *)ctx;
    if (ow) *ow = hc->rbWidth > 0 ? hc->rbWidth : 1280;
    if (oh) *oh = hc->rbHeight > 0 ? hc->rbHeight : 720;
}

static void ios_pump_cb(void *ctx, MewVm *vm) {
    (void)ctx; (void)vm;
}

static void *ios_game_thread_main(void *arg) {
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    @autoreleasepool {
        IOSHostCtx *hc = (IOSHostCtx *)arg;
        MewVm *vm = hc->vm;
        MewIOSCanvasView *view = hc->view;

        /* Auto-seed or one-time upgrade settings.txt to ultra-low-RAM iOS defaults (preserves language & saves!) */
        NSString *prefStr = [NSString stringWithUTF8String:vm->pref_dir];
        if (prefStr) {
            [MewIOSCanvasView applyLowRamSettingsToPrefDir:prefStr forceOverwrite:NO];
        }

        char exePath[640];
        snprintf(exePath, sizeof(exePath), "%s/Mewgenics.exe", vm->game_dir);
        ios_log_cb(hc, "[ios-recomp] Loading Mewgenics.exe into Zero-JIT ARM64 runtime...");

        if (!mew_vm_load_exe(vm, exePath)) {
            dispatch_async(dispatch_get_main_queue(), ^{
                view.statusText = @"未找到 MewgenicsRecomp/game/Mewgenics.exe";
                view.isRunning = NO;
            });
            return NULL;
        }
#ifdef MEW_WITH_AOT_LIB
        mew_aot_register_all(vm);
        view.aotLoadedCount = vm->aot_fn_count;
        dispatch_async(dispatch_get_main_queue(), ^{
            view.statusText = @"原生 ARM64 静态重编译引擎运行中（零 JIT）...";
        });
#else
        char aotErr[384] = {0};
        uint32_t aotLoaded = mew_try_load_aot_dylib(vm, aotErr, sizeof(aotErr));
        if (aotLoaded > 0) {
            view.aotLoadedCount = aotLoaded;
            char msg[192];
            snprintf(msg, sizeof(msg), "[ios-aot] Loaded MewAotEngine: %u native ARM64 functions (ZERO JIT)!", aotLoaded);
            ios_log_cb(hc, msg);
            dispatch_async(dispatch_get_main_queue(), ^{
                view.aotErrorText = @"";
                view.statusText = [NSString stringWithFormat:@"真原生 ARM64 AOT 引擎运行中（%u 函数 · 零 JIT）...", aotLoaded];
            });
        } else {
            view.aotLoadedCount = 0;
            NSString *errStr = aotErr[0] ? [NSString stringWithUTF8String:aotErr] : @"AOT 模块未加载";
            if (aotErr[0]) ios_log_cb(hc, aotErr);
            dispatch_async(dispatch_get_main_queue(), ^{
                view.aotErrorText = errStr ?: @"AOT 模块未加载";
                view.statusText = [NSString stringWithFormat:@"⚠️ AOT未加载，已回退解释器：%@", errStr ?: @""];
            });
        }
#endif

        /* Mount ALL enabled Windows x86_64 .dll Mods directly into live MewVm (Zero-JIT + Crash Sentinel!) */
        int dllLoaded = mew_vm_load_dll_mods(vm);
        view.loadedDllMods = (uint32_t)(dllLoaded > 0 ? dllLoaded : 0);
        view.liveHookCount = mew_vm_get_live_hook_count(vm);
        if (dllLoaded > 0) {
            char msg[192];
            snprintf(msg, sizeof(msg), "[ios-mods] Loaded %d live x86_64 DLL mod(s) (%u hook(s) active, Crash Sentinel ON)",
                     dllLoaded, view.liveHookCount);
            ios_log_cb(hc, msg);
        }

        MewCpu cpu;
        mew_cpu_init_thread(vm, &cpu, vm->exe_entry, 0);
        hc->mainCpu = &cpu;
        int rc = mew_x64_run(vm, &cpu, 0);
        hc->mainCpu = NULL;
        mew_cpu_destroy_thread(vm, &cpu);

        uint64_t totalInsns = cpu.insn_count + cpu.aot_insn_count;
        view.instructionCount = totalInsns;
        double aotPct = totalInsns ? (100.0 * (double)cpu.aot_insn_count / (double)totalInsns) : 0.0;
        char doneMsg[320];
        snprintf(doneMsg, sizeof(doneMsg), "[ios-recomp] Session ended rc=%d frames=%llu insns=%llu (AOT=%.1f%%) ram=%uMB %s",
                 rc, (unsigned long long)vm->frame_count, (unsigned long long)totalInsns, aotPct,
                 ios_phys_footprint_mb(), cpu.fault_msg);
        ios_log_cb(hc, doneMsg);

        if (hc->glCtx) {
            [EAGLContext setCurrentContext:hc->glCtx];
            if (hc->depthStencilRB) glDeleteRenderbuffers(1, &hc->depthStencilRB);
            if (hc->colorRB) glDeleteRenderbuffers(1, &hc->colorRB);
            if (hc->fbo) glDeleteFramebuffers(1, &hc->fbo);
            [EAGLContext setCurrentContext:nil];
            hc->glCtx = nil;
            view.strongGlCtx = nil;
        }
        NSString *endStatus = cpu.fault_msg[0]
            ? [NSString stringWithFormat:@"已停止：%s", cpu.fault_msg]
            : @"已安全停止";
        dispatch_async(dispatch_get_main_queue(), ^{
            view.statusText = endStatus;
            view.isRunning = NO;
        });
    }
    return NULL;
}

@implementation MewIOSCanvasView

+ (BOOL)isNativeAotBuild {
#ifdef MEW_WITH_AOT_LIB
    return YES;
#else
    NSString *p = mew_aot_dylib_path();
    return p != nil && [[NSFileManager defaultManager] fileExistsAtPath:p];
#endif
}

+ (BOOL)applyLowRamSettingsToPrefDir:(NSString *)prefDir forceOverwrite:(BOOL)force {
    if (!prefDir.length) return NO;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *steamDir = [prefDir stringByAppendingPathComponent:@"76561198000068606"];
    NSString *settingsPath = [steamDir stringByAppendingPathComponent:@"settings.txt"];
    [fm createDirectoryAtPath:steamDir withIntermediateDirectories:YES attributes:nil error:nil];

    NSString *prefLang = [NSLocale preferredLanguages].firstObject ?: @"en";
    NSString *mewLang = @"en";
    if ([prefLang hasPrefix:@"zh-Hant"] || [prefLang hasPrefix:@"zh-TW"] || [prefLang hasPrefix:@"zh-HK"]) mewLang = @"zh-TW";
    else if ([prefLang hasPrefix:@"zh"]) mewLang = @"zh-CN";

    BOOL exists = [fm fileExistsAtPath:settingsPath];
    if (!exists || force) {
        /* Preserve existing current_language if force-overwriting */
        if (exists) {
            NSString *old = [NSString stringWithContentsOfFile:settingsPath encoding:NSUTF8StringEncoding error:nil];
            for (NSString *line in [old componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
                if ([line hasPrefix:@"current_language "]) {
                    NSString *val = [[line substringFromIndex:17] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                    if (val.length > 0) mewLang = val;
                }
            }
        }
        NSString *defaults = [NSString stringWithFormat:
            @"antialias 0\n"
             "current_language %@\n"
             "curve_resolution 1.5\n"
             "noise_and_grain off\n"
             "screen_mode borderless\n"
             "soundeffect_cache_size_mb 4\n"
             "texture_atlas_size 2048\n"
             "texture_compression false\n"
             "texture_scale_big 1.0\n"
             "texture_scale_small 1.0\n"
             "vignette_flicker off\n"
             "vsync true\n", mewLang];
        return [defaults writeToFile:settingsPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }

    /* Non-destructive upgrade for existing v0.3.0 / v0.3.1 users: inject missing low-RAM keys once! */
    NSString *existing = [NSString stringWithContentsOfFile:settingsPath encoding:NSUTF8StringEncoding error:nil];
    if (!existing) return NO;
    if ([existing containsString:@"curve_resolution"]) return YES;
    NSMutableString *updated = [existing mutableCopy];
    if (![updated hasSuffix:@"\n"]) [updated appendString:@"\n"];
    [updated appendString:@"curve_resolution 1.5\n"];
    if (![updated containsString:@"soundeffect_cache_size_mb"]) [updated appendString:@"soundeffect_cache_size_mb 4\n"];
    if (![updated containsString:@"noise_and_grain"]) [updated appendString:@"noise_and_grain off\n"];
    if (![updated containsString:@"vignette_flicker"]) [updated appendString:@"vignette_flicker off\n"];
    return [updated writeToFile:settingsPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

+ (Class)layerClass {
    return [CAEAGLLayer class];
}

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.opaque = YES;
        self.multipleTouchEnabled = YES;
        self.backgroundColor = [UIColor blackColor];
        _resolutionPreset = 0; /* Default: 720p (~1280px long edge) */
        _targetFps = 60;
        CAEAGLLayer *eagl = (CAEAGLLayer *)self.layer;
        eagl.opaque = YES;
        eagl.drawableProperties = @{
            kEAGLDrawablePropertyRetainedBacking: @NO,
            kEAGLDrawablePropertyColorFormat: kEAGLColorFormatRGBA8
        };
        [self applyResolutionScale];
        _logLock = [[NSLock alloc] init];
        _logRing = [[NSMutableArray alloc] init];
        _statusText = @"准备就绪";
        _aotErrorText = @"";
        pthread_mutex_init(&_host.vsyncMtx, NULL);
        pthread_cond_init(&_host.vsyncCond, NULL);
        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(handleMemoryWarning:)
                                                     name:UIApplicationDidReceiveMemoryWarningNotification
                                                   object:nil];
    }
    return self;
}

- (void)handleMemoryWarning:(NSNotification *)note {
    (void)note;
    if (_vm && _isRunning) {
        mew_vm_trim_memory(_vm);
    }
}

- (NSInteger)resolutionPreset {
    return _resolutionPreset;
}

- (void)setResolutionPreset:(NSInteger)preset {
    if (preset < 0) preset = 0;
    if (preset > 3) preset = 3;
    _resolutionPreset = preset;
    [self applyResolutionScale];
    [self setNeedsLayout];
    [self layoutIfNeeded];
}

- (NSInteger)targetFps {
    return _targetFps;
}

- (void)setTargetFps:(NSInteger)fps {
    _targetFps = (fps <= 30) ? 30 : 60;
    if (_displayLink) {
        float f = (float)_targetFps;
        _displayLink.preferredFrameRateRange = CAFrameRateRangeMake(f, f, f);
    }
}

- (void)handleDisplayLinkTick {
    pthread_mutex_lock(&_host.vsyncMtx);
    _host.vsyncTick++;
    pthread_cond_signal(&_host.vsyncCond);
    pthread_mutex_unlock(&_host.vsyncMtx);
}

- (void)applyResolutionScale {
    CGFloat screenScale = [UIScreen mainScreen].scale;
    if (screenScale > 2.0) screenScale = 2.0;
    CGFloat longPt = MAX(self.bounds.size.width, self.bounds.size.height);
    if (longPt < 320.0) {
        CGRect sb = [UIScreen mainScreen].bounds;
        longPt = MAX(sb.size.width, sb.size.height);
    }
    CGFloat scale = screenScale;
    if (_resolutionPreset == 0) {
        /* 720p balanced target: ~1280px long edge */
        scale = MIN(screenScale, 1280.0 / longPt);
    } else if (_resolutionPreset == 1) {
        /* 540p ultra-low-VRAM / ultra-smooth target: ~960px long edge */
        scale = MIN(screenScale, 960.0 / longPt);
    } else if (_resolutionPreset == 2) {
        /* 900p crisp target: ~1600px long edge */
        scale = MIN(screenScale, 1600.0 / longPt);
    }
    if (scale < 1.0) scale = 1.0;
    self.contentScaleFactor = scale;
    self.layer.contentsScale = scale;
}

- (void)appendLogLine:(NSString *)line {
    [_logLock lock];
    [_logRing addObject:line];
    if (_logRing.count > 80) [_logRing removeObjectAtIndex:0];
    [_logLock unlock];
}

- (NSString *)recentLogs {
    [_logLock lock];
    NSString *joined = [_logRing componentsJoinedByString:@"\n"];
    [_logLock unlock];
    return joined ?: @"";
}

- (void)layoutSubviews {
    [super layoutSubviews];
    [self applyResolutionScale];
    CGFloat sc = self.contentScaleFactor;
    NSInteger w = (NSInteger)(self.bounds.size.width * sc);
    NSInteger h = (NSInteger)(self.bounds.size.height * sc);
    if (w > 0 && h > 0 && (w != _backingWidth || h != _backingHeight)) {
        _backingWidth = w;
        _backingHeight = h;
        _host.rbWidth = (GLint)w;
        _host.rbHeight = (GLint)h;
        if (_vm && _isRunning) {
            _host.needsResize = 1;
        }
    }
}

- (void)startGameWithGameDir:(NSString *)gameDir
                     prefDir:(NSString *)prefDir
                     modsDir:(NSString *)modsDir
                  dllModsDir:(NSString *)dllModsDir {
    if (_isRunning) return;
    _gameDir = [gameDir copy];
    _prefDir = [prefDir copy];
    _modsDir = [modsDir copy];
    _dllModsDir = [dllModsDir copy];

    if (_vm) { mew_vm_destroy(_vm); _vm = NULL; }
    _vm = mew_vm_create();
    if (!_vm) return;

    snprintf(_vm->game_dir, sizeof(_vm->game_dir), "%s", gameDir.UTF8String ?: "");
    snprintf(_vm->pref_dir, sizeof(_vm->pref_dir), "%s", prefDir.UTF8String ?: "");
    snprintf(_vm->mods_dir, sizeof(_vm->mods_dir), "%s", modsDir.UTF8String ?: "");
    snprintf(_vm->dll_mods_dir, sizeof(_vm->dll_mods_dir), "%s", dllModsDir.UTF8String ?: "");

    /* Reset host fields while preserving initialized vsyncMtx/vsyncCond */
    _host.view = self;
    _host.eaglLayer = (CAEAGLLayer *)self.layer;
    _host.glCtx = nil;
    _host.fbo = 0;
    _host.colorRB = 0;
    _host.depthStencilRB = 0;
    _host.needsResize = 0;
    _host.prevDraws = 0;
    _host.postLoadTrimmed = false;
    _host.fpsPrevFrames = 0;
    _host.fpsPrevTime = 0.0;
    _host.mainCpu = NULL;
    _host.vm = _vm;
    _host.rbWidth = (GLint)(_backingWidth > 0 ? _backingWidth : 1280);
    _host.rbHeight = (GLint)(_backingHeight > 0 ? _backingHeight : 720);

    pthread_mutex_lock(&_host.vsyncMtx);
    _host.vsyncTick = 0;
    _host.lastConsumedTick = 0;
    _host.vsyncActive = true;
    pthread_mutex_unlock(&_host.vsyncMtx);

    /* Start CADisplayLink on main runloop for locked 60/30 Hz VBlank frame pacing */
    [_displayLink invalidate];
    MewDisplayLinkProxy *proxy = [[MewDisplayLinkProxy alloc] init];
    proxy.owner = self;
    _displayLink = [CADisplayLink displayLinkWithTarget:proxy selector:@selector(onDisplayLink:)];
    float fps = (float)(_targetFps <= 30 ? 30 : 60);
    _displayLink.preferredFrameRateRange = CAFrameRateRangeMake(fps, fps, fps);
    [_displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];

    _vm->host.create_window = ios_create_window_cb;
    _vm->host.create_gl_context = ios_create_gl_ctx_cb;
    _vm->host.swap_buffers = ios_swap_buffers_cb;
    _vm->host.pump_events = ios_pump_cb;
    _vm->host.get_window_size = ios_get_size_cb;
    _vm->host.log_line = ios_log_cb;
    _vm->host.host_ctx = &_host;
    _vm->host.is_gles3 = true;

    self.isRunning = YES;
    self.statusText = @"正在初始化无 JIT ARM64 引擎与全 Mod 运行时...";

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
    if (pthread_create(&_gameThread, &attr, ios_game_thread_main, &_host) == 0) {
        _threadStarted = YES;
    }
    pthread_attr_destroy(&attr);
}

- (void)stopGame {
    if (_displayLink) {
        [_displayLink invalidate];
        _displayLink = nil;
    }
    pthread_mutex_lock(&_host.vsyncMtx);
    _host.vsyncActive = false;
    pthread_cond_broadcast(&_host.vsyncCond);
    pthread_mutex_unlock(&_host.vsyncMtx);

    if (_vm) {
        _vm->quit_requested = true;
        mew_sdl_push_quit(_vm);
    }
    if (_threadStarted) {
        pthread_join(_gameThread, NULL);
        _threadStarted = NO;
    }
    if (_vm) {
        mew_vm_destroy(_vm);
        _vm = NULL;
    }
    self.isRunning = NO;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [self stopGame];
    pthread_cond_destroy(&_host.vsyncCond);
    pthread_mutex_destroy(&_host.vsyncMtx);
}

/* ---------- Touch -> SDL3 Mouse / Right-Click / Scroll ---------- */
- (CGPoint)scaledPoint:(UITouch *)touch {
    CGPoint pt = [touch locationInView:self];
    CGFloat sc = self.contentScaleFactor;
    return CGPointMake(pt.x * sc, pt.y * sc);
}

- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if (!_vm || !_isRunning) return;
    NSUInteger allCnt = event.allTouches.count;
    _activeTouchCount = allCnt;
    UITouch *t = [touches anyObject];
    if (!t) return;
    CGPoint p = [self scaledPoint:t];
    _lastTouchPt = p;
    if (allCnt >= 2) {
        mew_sdl_push_mouse_motion(_vm, (float)p.x, (float)p.y, 0, 0, _vm->mouse_buttons);
        mew_sdl_push_mouse_button(_vm, 3, true, (float)p.x, (float)p.y);
    } else {
        mew_sdl_push_mouse_motion(_vm, (float)p.x, (float)p.y, 0, 0, _vm->mouse_buttons);
        mew_sdl_push_mouse_button(_vm, 1, true, (float)p.x, (float)p.y);
    }
}

- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    if (!_vm || !_isRunning) return;
    UITouch *t = [touches anyObject];
    if (!t) return;
    CGPoint p = [self scaledPoint:t];
    float dx = (float)(p.x - _lastTouchPt.x);
    float dy = (float)(p.y - _lastTouchPt.y);
    _lastTouchPt = p;
    if (event.allTouches.count >= 2) {
        mew_sdl_push_mouse_wheel(_vm, 0.0f, dy * 0.05f);
    } else {
        mew_sdl_push_mouse_motion(_vm, (float)p.x, (float)p.y, dx, dy, _vm->mouse_buttons);
    }
}

- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    (void)event;
    if (!_vm || !_isRunning) return;
    UITouch *t = [touches anyObject];
    if (!t) return;
    CGPoint p = [self scaledPoint:t];
    if (_activeTouchCount >= 2) {
        mew_sdl_push_mouse_button(_vm, 3, false, (float)p.x, (float)p.y);
    } else {
        mew_sdl_push_mouse_button(_vm, 1, false, (float)p.x, (float)p.y);
    }
    _activeTouchCount = 0;
}

- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
    [self touchesEnded:touches withEvent:event];
}

- (void)sendKeyScancode:(uint32_t)scancode keycode:(uint32_t)keycode down:(BOOL)down {
    if (_vm && _isRunning) mew_sdl_push_key(_vm, scancode, keycode, down ? true : false);
}

- (void)sendVirtualRightClick {
    if (!_vm || !_isRunning) return;
    float x = _vm->mouse_x, y = _vm->mouse_y;
    mew_sdl_push_mouse_button(_vm, 3, true, x, y);
    mew_sdl_push_mouse_button(_vm, 3, false, x, y);
}

- (void)sendVirtualWheelDelta:(float)dy {
    if (_vm && _isRunning) mew_sdl_push_mouse_wheel(_vm, 0.0f, dy);
}

@end
