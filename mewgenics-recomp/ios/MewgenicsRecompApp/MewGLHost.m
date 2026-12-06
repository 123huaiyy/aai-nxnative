/*
 * Native iOS 16+ OpenGL ES 3.0 Hardware Canvas & Touch Host (MewGLHost.m)
 * ZERO JIT — binds CAEAGLLayer + EAGLContext(ES3) to Mewgenics Zero-JIT C11 Engine.
 */
#import "MewGLHost.h"
#import <QuartzCore/QuartzCore.h>
#define GLES_SILENCE_DEPRECATION 1
#import <OpenGLES/EAGL.h>
#import <OpenGLES/ES3/gl.h>
#import <OpenGLES/ES3/glext.h>
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include "mew_vm.h"
#ifdef MEW_WITH_AOT_LIB
extern void mew_aot_register_all(MewVm *vm);
#endif

static NSString *mew_aot_dylib_path(void) {
    NSString *fw = [NSBundle mainBundle].privateFrameworksPath;
    if (!fw) return nil;
    return [fw stringByAppendingPathComponent:@"libmew_aot_arm64.dylib"];
}

static uint32_t mew_try_load_aot_dylib(MewVm *vm, char *errBuf, size_t errCap) {
    static void *s_handle = NULL;
    static MewAotDylibInitFn s_init = NULL;
    if (!s_init) {
        NSString *p = mew_aot_dylib_path();
        if (!p || ![[NSFileManager defaultManager] fileExistsAtPath:p]) return 0;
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
    return s_init(vm, &api);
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
    MewVm *vm;
} IOSHostCtx;

@interface MewIOSCanvasView () {
    MewVm *_vm;
    IOSHostCtx _host;
    EAGLContext *_strongGlCtx;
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
}
@property (nonatomic, readwrite) NSInteger backingWidth;
@property (nonatomic, readwrite) NSInteger backingHeight;
@property (nonatomic, readwrite) BOOL isRunning;
@property (nonatomic, readwrite) uint64_t frameCount;
@property (nonatomic, readwrite) uint64_t drawCallCount;
@property (nonatomic, readwrite) uint64_t instructionCount;
@property (nonatomic, readwrite, copy) NSString *statusText;
@property (nonatomic, strong, nullable) EAGLContext *strongGlCtx;
- (void)appendLogLine:(NSString *)line;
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

static void ios_swap_buffers_cb(void *ctx) {
    IOSHostCtx *hc = (IOSHostCtx *)ctx;
    if (!hc || !hc->glCtx) return;
    if (hc->needsResize) {
        hc->needsResize = 0;
        ios_rebuild_renderbuffers(hc);
    }
    glBindRenderbuffer(GL_RENDERBUFFER, hc->colorRB);
    [hc->glCtx presentRenderbuffer:GL_RENDERBUFFER];
    hc->view.frameCount = hc->vm->frame_count;
    hc->view.drawCallCount = hc->vm->draw_call_count;
    /* Pace loader screen gently so worker threads get full Apple Silicon cores */
    uint64_t fdraws = hc->vm->draw_call_count - hc->prevDraws;
    hc->prevDraws = hc->vm->draw_call_count;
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
    @autoreleasepool {
        IOSHostCtx *hc = (IOSHostCtx *)arg;
        MewVm *vm = hc->vm;
        MewIOSCanvasView *view = hc->view;

        /* Pre-seed iOS-optimal settings.txt on first launch (disables desktop DXT S3TC & 4x MSAA, cuts boot time & VRAM!) */
        NSString *steamDir = [NSString stringWithFormat:@"%s/76561198000068606", vm->pref_dir];
        NSString *settingsPath = [steamDir stringByAppendingPathComponent:@"settings.txt"];
        if (![[NSFileManager defaultManager] fileExistsAtPath:settingsPath]) {
            [[NSFileManager defaultManager] createDirectoryAtPath:steamDir withIntermediateDirectories:YES attributes:nil error:nil];
            NSString *prefLang = [NSLocale preferredLanguages].firstObject ?: @"en";
            NSString *mewLang = @"en";
            if ([prefLang hasPrefix:@"zh-Hant"] || [prefLang hasPrefix:@"zh-TW"] || [prefLang hasPrefix:@"zh-HK"]) mewLang = @"zh-TW";
            else if ([prefLang hasPrefix:@"zh"]) mewLang = @"zh-CN";
            NSString *defaults = [NSString stringWithFormat:@"antialias 0\ncurrent_language %@\nscreen_mode borderless\ntexture_atlas_size 2048\ntexture_compression false\nvsync true\n", mewLang];
            [defaults writeToFile:settingsPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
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
        dispatch_async(dispatch_get_main_queue(), ^{
            view.statusText = @"原生 ARM64 静态重编译引擎运行中（零 JIT）...";
        });
#else
        char aotErr[256] = {0};
        uint32_t aotLoaded = mew_try_load_aot_dylib(vm, aotErr, sizeof(aotErr));
        if (aotLoaded > 0) {
            char msg[192];
            snprintf(msg, sizeof(msg), "[ios-aot] Loaded libmew_aot_arm64.dylib: %u native ARM64 functions (ZERO JIT)!", aotLoaded);
            ios_log_cb(hc, msg);
            dispatch_async(dispatch_get_main_queue(), ^{
                view.statusText = [NSString stringWithFormat:@"真原生 ARM64 AOT 引擎运行中（%u 函数 · 零 JIT）...", aotLoaded];
            });
        } else {
            if (aotErr[0]) ios_log_cb(hc, aotErr);
            dispatch_async(dispatch_get_main_queue(), ^{
                view.statusText = @"无 JIT 引擎运行中（首次加载 5GB 资源包约需 1-2 分钟）...";
            });
        }
#endif

        MewCpu cpu;
        mew_cpu_init_thread(vm, &cpu, vm->exe_entry, 0);
        int rc = mew_x64_run(vm, &cpu, 0);
        mew_cpu_destroy_thread(vm, &cpu);

        view.instructionCount = cpu.insn_count;
        double aotPct = cpu.insn_count ? (100.0 * (double)cpu.aot_insn_count / (double)cpu.insn_count) : 0.0;
        char doneMsg[320];
        snprintf(doneMsg, sizeof(doneMsg), "[ios-recomp] Session ended rc=%d frames=%llu insns=%llu (AOT=%.1f%%) %s",
                 rc, (unsigned long long)vm->frame_count, (unsigned long long)cpu.insn_count, aotPct, cpu.fault_msg);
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

+ (Class)layerClass {
    return [CAEAGLLayer class];
}

- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.opaque = YES;
        self.multipleTouchEnabled = YES;
        self.backgroundColor = [UIColor blackColor];
        CGFloat scale = [UIScreen mainScreen].scale;
        if (scale > 2.0) scale = 2.0; /* Keep crisp & fast on 3x ProMotion displays */
        self.contentScaleFactor = scale;
        CAEAGLLayer *eagl = (CAEAGLLayer *)self.layer;
        eagl.opaque = YES;
        eagl.drawableProperties = @{
            kEAGLDrawablePropertyRetainedBacking: @NO,
            kEAGLDrawablePropertyColorFormat: kEAGLColorFormatRGBA8
        };
        _logLock = [[NSLock alloc] init];
        _logRing = [[NSMutableArray alloc] init];
        _statusText = @"准备就绪";
    }
    return self;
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

    memset(&_host, 0, sizeof(_host));
    _host.view = self;
    _host.eaglLayer = (CAEAGLLayer *)self.layer;
    _host.vm = _vm;
    _host.rbWidth = (GLint)(_backingWidth > 0 ? _backingWidth : 1280);
    _host.rbHeight = (GLint)(_backingHeight > 0 ? _backingHeight : 720);

    _vm->host.create_window = ios_create_window_cb;
    _vm->host.create_gl_context = ios_create_gl_ctx_cb;
    _vm->host.swap_buffers = ios_swap_buffers_cb;
    _vm->host.pump_events = ios_pump_cb;
    _vm->host.get_window_size = ios_get_size_cb;
    _vm->host.log_line = ios_log_cb;
    _vm->host.host_ctx = &_host;
    _vm->host.is_gles3 = true;

    self.isRunning = YES;
    self.statusText = @"正在初始化无 JIT ARM64 引擎与 OpenGL ES 3.0...";

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
    if (pthread_create(&_gameThread, &attr, ios_game_thread_main, &_host) == 0) {
        _threadStarted = YES;
    }
    pthread_attr_destroy(&attr);
}

- (void)stopGame {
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
    [self stopGame];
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
        /* 2-finger tap = Right Click (inspect / cancel in tactical combat!) */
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
