#pragma once
/*
 * Mewgenics Zero-JIT Host Extensions (mew_host_ext.h)
 *
 * Kept separate from mew_vm.h so MewVm/MewCpu/MewAotHostApi binary ABI with
 * MewAotEngine.framework stays 100% bit-exact without recompiling AOT shards.
 */
#include "mew_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MEW_DEC_BLK_SHIFT 9u
#define MEW_DEC_BLK_SIZE  (1u << MEW_DEC_BLK_SHIFT)                /* 512 bytes */
#define MEW_DEC_BLK_MASK  (MEW_DEC_BLK_SIZE - 1u)
#define MEW_DEC_BLK_COUNT (MEW_VM_PAGE_SIZE >> MEW_DEC_BLK_SHIFT)  /* 128 micro-blocks/page */

/* Memory diagnostics, safe live memory trim, and micro-block decode cache teardown */
uint32_t mew_vm_get_ram_mb(const MewVm *vm);
void     mew_vm_trim_memory(MewVm *vm);
void     mew_vm_dump_mem_profile(MewVm *vm);
void     mew_vm_free_dec_page(MewDecPage *dp);

/* All-Mods runtime integration (Native -modpaths Data/Workshop/GPAK Mods + Live x86_64 DLL Mods) */
#define MEW_MAX_ACTIVE_MODS 128
int      mew_vm_collect_data_mods(MewVm *vm, char out_paths[][512], int max_mods);
void     mew_vm_record_data_mods(MewVm *vm, int mod_count, char mod_paths[][512]);
int      mew_vm_load_dll_mods(MewVm *vm);
uint32_t mew_vm_get_loaded_data_mod_count(const MewVm *vm);
uint32_t mew_vm_get_loaded_dll_mod_count(const MewVm *vm);
uint32_t mew_vm_get_live_hook_count(const MewVm *vm);

/* AOT slot lookup/update helper used by live DLL Mod hook bridge */
MewAotFn mew_aot_replace_fn(MewVm *vm, uint64_t va, MewAotFn new_fn);

#ifdef __cplusplus
}
#endif
