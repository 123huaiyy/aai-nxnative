#pragma once
#include "mew_recomp_runtime.h"
#include "mew_hle_manifest.h"
#include "mew_vm.h"
#include "mew_host_ext.h"
#import "MewGLHost.h"

extern const size_t g_mew_vtable_total_count;
extern const size_t g_mew_fh4_total_count;
extern void mew_register_generated_lifted_functions(MewHookBridge *hb);
