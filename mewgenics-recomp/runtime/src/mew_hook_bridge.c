/*
 * mew_hook_bridge.c — Mewjector (`MJ_*`) + MinHook (`MH_*`) + Static-Recomp Hook Bridge
 */
#include "mew_recomp_runtime.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void mew_hooks_init(MewHookBridge *hb, MewLogCallback log_cb, void *log_user) {
    memset(hb, 0, sizeof(*hb));
    hb->log_cb = log_cb;
    hb->log_user = log_user;
}

void mew_hooks_log(MewHookBridge *hb, const char *fmt, ...) {
    if (!hb || !hb->log_cb) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    hb->log_cb(buf, hb->log_user);
}

void mew_hooks_register_lifted(MewHookBridge *hb, uint64_t va, MewLiftedFn fn, const char *name) {
    if (hb->lifted_count >= MEW_MAX_LIFTED_FNS) return;
    MewLiftedSlot *s = &hb->lifted[hb->lifted_count++];
    s->va = va;
    s->fn = fn;
    s->name = name ? name : "sub";
}

MewLiftedFn mew_hooks_find_lifted(MewHookBridge *hb, uint64_t va) {
    for (int i = 0; i < hb->lifted_count; i++) {
        if (hb->lifted[i].va == va) return hb->lifted[i].fn;
    }
    return NULL;
}

uint64_t mew_hooks_register_hle_thunk(MewHookBridge *hb, const char *dll, const char *name, MewHleThunkFn fn, void *ud) {
    if (hb->thunk_count >= MEW_MAX_HLE_THUNKS) return 0;
    int idx = hb->thunk_count++;
    MewHleSlot *s = &hb->thunks[idx];
    s->thunk_va = MEW_HLE_THUNK_BASE + (uint64_t)idx * 16ULL;
    s->dll_name = dll;
    s->func_name = name;
    s->fn = fn;
    s->user_data = ud;
    return s->thunk_va;
}

MewHleSlot *mew_hooks_find_hle_thunk(MewHookBridge *hb, uint64_t va) {
    if (va < MEW_HLE_THUNK_BASE) return NULL;
    uint64_t off = va - MEW_HLE_THUNK_BASE;
    if ((off & 15) != 0) return NULL;
    int idx = (int)(off / 16);
    if (idx < 0 || idx >= hb->thunk_count) return NULL;
    return &hb->thunks[idx];
}

int mew_hooks_install(MewHookBridge *hb, uint64_t target_va, uint64_t detour_va,
                      const char *mod_name, const char *symbol_hint, uint64_t *out_trampoline) {
    if (!hb || hb->hook_count >= MEW_MAX_HOOKS) return -1;
    int idx = hb->hook_count++;
    MewHookEntry *e = &hb->hooks[idx];
    e->target_va = target_va;
    e->detour_guest_va = detour_va;
    e->trampoline_va = MEW_TRAMPOLINE_BASE + (uint64_t)idx * 16ULL;
    e->original_fn = mew_hooks_find_lifted(hb, target_va);
    e->enabled = true;
    e->in_original_call = false;
    snprintf(e->mod_name, sizeof(e->mod_name), "%s", mod_name ? mod_name : "unknown.dll");
    snprintf(e->symbol_hint, sizeof(e->symbol_hint), "%s", symbol_hint ? symbol_hint : "");
    if (out_trampoline) *out_trampoline = e->trampoline_va;
    mew_hooks_log(hb, "[hook-bridge] Installed hook #%d (%s): target=0x%llx -> detour=0x%llx (trampoline=0x%llx)",
                  idx, e->mod_name, (unsigned long long)target_va,
                  (unsigned long long)detour_va, (unsigned long long)e->trampoline_va);
    return idx;
}

bool mew_hooks_set_enabled(MewHookBridge *hb, uint64_t target_va, bool enabled) {
    bool found = false;
    for (int i = 0; i < hb->hook_count; i++) {
        if (hb->hooks[i].target_va == target_va) {
            hb->hooks[i].enabled = enabled;
            found = true;
        }
    }
    return found;
}

bool mew_hooks_try_dispatch(MewX64Ctx *ctx, uint64_t target_va) {
    MewHookBridge *hb = ctx->hooks;
    if (!hb) return false;
    for (int i = hb->hook_count - 1; i >= 0; i--) {
        MewHookEntry *e = &hb->hooks[i];
        if (e->target_va == target_va && e->enabled && !e->in_original_call) {
            e->in_original_call = true;
            uint64_t saved_rip = ctx->rip;
            int rc = mew_x64_exec(ctx, e->detour_guest_va, 500000);
            ctx->rip = saved_rip;
            e->in_original_call = false;
            if (rc != 0) {
                /* Crash Sentinel: auto-quarantine the misbehaving mod and fall through to original! */
                e->enabled = false;
                if (hb->quarantined_count < 32) {
                    snprintf(hb->quarantined_mods[hb->quarantined_count++], 64, "%s", e->mod_name);
                }
                mew_hooks_log(hb, "[crash-sentinel] Quarantined mod '%s' after fault %d: %s",
                              e->mod_name, rc, ctx->fault_msg);
                ctx->fault_code = 0;
                return false; /* Safely continue into original lifted ARM64 function! */
            }
            return true;
        }
    }
    return false;
}

bool mew_hooks_call_trampoline(MewX64Ctx *ctx, uint64_t trampoline_va) {
    MewHookBridge *hb = ctx->hooks;
    if (!hb || trampoline_va < MEW_TRAMPOLINE_BASE) return false;
    uint64_t off = trampoline_va - MEW_TRAMPOLINE_BASE;
    if ((off & 15) != 0) return false;
    int idx = (int)(off / 16);
    if (idx < 0 || idx >= hb->hook_count) return false;
    MewHookEntry *e = &hb->hooks[idx];
    if (!e->original_fn) return false;
    /* Chain to any earlier hook on the same target, otherwise call lifted original */
    bool prev_guard = e->in_original_call;
    e->in_original_call = true;
    e->original_fn(ctx);
    e->in_original_call = prev_guard;
    return true;
}
