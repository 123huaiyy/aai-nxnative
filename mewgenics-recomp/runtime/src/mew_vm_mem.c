/*
 * Mewgenics Zero-JIT VM Memory, Heap, TEB/TLS & PE64 Loader (mew_vm_mem.c)
 */
#include "mew_vm.h"
#include "mew_host_ext.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#include <sys/mman.h>
#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif
#endif

/* Direct OS zero-fill-on-demand page allocator:
 * - Untouched zero 4KB/16KB sub-pages cost 0 bytes of real iOS phys_footprint / Windows working set!
 * - munmap/VirtualFree returns freed slabs & large allocations to OS IMMEDIATELY (zero libmalloc hoarding!). */
static inline void *os_alloc_pages(size_t sz) {
#ifdef _WIN32
    return VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
#endif
}

static inline void os_free_pages(void *p, size_t sz) {
    if (!p) return;
#ifdef _WIN32
    (void)sz;
    VirtualFree(p, 0, MEM_RELEASE);
#else
    munmap(p, sz);
#endif
}

/* ---------- Platform Mutex ---------- */
typedef struct {
#ifdef _WIN32
    CRITICAL_SECTION cs;
#else
    pthread_mutex_t mtx;
#endif
} MewLock;

static MewLock *lock_create(void) {
    MewLock *l = (MewLock *)calloc(1, sizeof(MewLock));
    if (!l) return NULL;
#ifdef _WIN32
    InitializeCriticalSection(&l->cs);
#else
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&l->mtx, &attr);
    pthread_mutexattr_destroy(&attr);
#endif
    return l;
}

static void lock_destroy(MewLock *l) {
    if (!l) return;
#ifdef _WIN32
    DeleteCriticalSection(&l->cs);
#else
    pthread_mutex_destroy(&l->mtx);
#endif
    free(l);
}

void mew_vm_lock(MewVm *vm) {
    if (!vm || !vm->vm_lock) return;
    MewLock *l = (MewLock *)vm->vm_lock;
#ifdef _WIN32
    EnterCriticalSection(&l->cs);
#else
    pthread_mutex_lock(&l->mtx);
#endif
}

void mew_vm_unlock(MewVm *vm) {
    if (!vm || !vm->vm_lock) return;
    MewLock *l = (MewLock *)vm->vm_lock;
#ifdef _WIN32
    LeaveCriticalSection(&l->cs);
#else
    pthread_mutex_unlock(&l->mtx);
#endif
}

void mew_vm_log(MewVm *vm, const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (vm && vm->host.log_line) {
        vm->host.log_line(vm->host.host_ctx, buf);
    } else {
        fprintf(stderr, "%s\n", buf);
    }
}

static void *heap_state_create(void);
static void  heap_state_destroy(void *heap_state_ptr);

/* ---------- VM Create / Destroy ---------- */
MewVm *mew_vm_create(void) {
    MewVm *vm = (MewVm *)calloc(1, sizeof(MewVm));
    if (!vm) return NULL;
    vm->vm_lock = lock_create();
    vm->heap_state = heap_state_create();
    vm->heap_cursor  = MEW_VA_HEAP_BASE;
    vm->stack_cursor = MEW_VA_STACK_BASE;
    vm->dll_cursor   = MEW_VA_DLL_BASE;
    vm->teb_cursor   = MEW_VA_TEB_BASE;
    vm->win_w = 1280;
    vm->win_h = 720;

    /* Reserve HLE stub page region (up to 4096 stubs * 16 bytes = 64 KB = 1 page) */
    mew_vm_map_at(vm, MEW_VA_HLE_BASE, MEW_VM_PAGE_SIZE, 5 /* R|X */);

    /* Reserve PEB at MEW_VA_TEB_BASE (first 64 KB page) + ProcessParameters at +0x1000 */
    mew_vm_map_at(vm, MEW_VA_TEB_BASE, MEW_VM_PAGE_SIZE, 3 /* R|W */);
    {
        uint64_t proc_params = MEW_VA_TEB_BASE + 0x1000ULL;
        uint64_t proc_heap   = 0x10010ULL;
        mew_vm_write(vm, MEW_VA_TEB_BASE + 0x20, &proc_params, 8); /* PEB->ProcessParameters */
        mew_vm_write(vm, MEW_VA_TEB_BASE + 0x30, &proc_heap, 8);   /* PEB->ProcessHeap */
    }
    vm->teb_cursor = MEW_VA_TEB_BASE + MEW_VM_PAGE_SIZE;

    mew_win32_init(vm);
    mew_sdl_gl_init(vm);
    return vm;
}

typedef struct MewFreeVa {
    uint64_t va;
    uint64_t size;
    struct MewFreeVa *next;
} MewFreeVa;

void mew_vm_free_dec_page(MewDecPage *dp) {
    if (!dp) return;
    MewDecInsn **blks = (MewDecInsn **)(void *)dp->slots;
    if (blks) {
        for (uint32_t i = 0; i < MEW_DEC_BLK_COUNT; ++i) {
            if (blks[i]) {
                free(blks[i]);
                blks[i] = NULL;
            }
        }
        free(blks);
        dp->slots = NULL;
    }
    free(dp);
}

static void heap_state_destroy(void *heap_state_ptr);

void mew_vm_destroy(MewVm *vm) {
    if (!vm) return;
    vm->quit_requested = true;
    mew_sdl_gl_destroy(vm);
    mew_win32_destroy(vm);
    /* First release any remaining contiguous allocations (e.g. unfreed stacks) & exe_host cleanly */
    for (uint32_t b = 0; b < MEW_ALLOC_BUCKETS; ++b) {
        MewAllocRec *r = vm->alloc_buckets[b];
        while (r) {
            MewAllocRec *nx = r->next;
            if (r->contiguous_host) {
                uint64_t p0 = r->va >> MEW_VM_PAGE_SHIFT;
                uint64_t p1 = p0 + (uint64_t)r->pages;
                for (uint64_t p = p0; p < p1; ++p) {
                    MewPageL2 *pt = vm->l1_pages[p >> MEW_VM_L2_BITS];
                    if (pt) pt->pages[p & MEW_VM_L2_MASK] = NULL;
                }
                os_free_pages(r->contiguous_host, (size_t)r->size);
            }
            free(r);
            r = nx;
        }
        vm->alloc_buckets[b] = NULL;
    }
    if (vm->exe_host) {
        uint64_t p0 = vm->exe_base >> MEW_VM_PAGE_SHIFT;
        uint64_t p1 = p0 + (vm->exe_host_size >> MEW_VM_PAGE_SHIFT);
        for (uint64_t p = p0; p < p1; ++p) {
            MewPageL2 *pt = vm->l1_pages[p >> MEW_VM_L2_BITS];
            if (pt) pt->pages[p & MEW_VM_L2_MASK] = NULL;
        }
        os_free_pages(vm->exe_host, (size_t)vm->exe_host_size);
        vm->exe_host = NULL;
        vm->exe_host_size = 0;
    }
    for (uint32_t q = 0; q < 64u; ++q) {
        if (vm->page_quarantine[q]) {
            os_free_pages(vm->page_quarantine[q], MEW_VM_PAGE_SIZE);
            vm->page_quarantine[q] = NULL;
        }
    }
    for (uint32_t l1 = 0; l1 < MEW_VM_L1_COUNT; ++l1) {
        MewPageL2 *pt = vm->l1_pages[l1];
        if (pt) {
            for (uint32_t l2 = 0; l2 < MEW_VM_L2_COUNT; ++l2) {
                if (pt->pages[l2]) {
                    os_free_pages(pt->pages[l2], MEW_VM_PAGE_SIZE);
                    pt->pages[l2] = NULL;
                }
            }
            free(pt);
            vm->l1_pages[l1] = NULL;
        }
        MewDecL2 *dt = vm->l1_dec[l1];
        if (dt) {
            for (uint32_t l2 = 0; l2 < MEW_VM_L2_COUNT; ++l2) {
                if (dt->dec[l2]) {
                    mew_vm_free_dec_page(dt->dec[l2]);
                    dt->dec[l2] = NULL;
                }
            }
            free(dt);
            vm->l1_dec[l1] = NULL;
        }
    }
    if (vm->heap_state) {
        heap_state_destroy(vm->heap_state);
        vm->heap_state = NULL;
    }
    if (vm->free_vas) {
        MewFreeVa *fv = (MewFreeVa *)vm->free_vas;
        while (fv) { MewFreeVa *fn = fv->next; free(fv); fv = fn; }
        vm->free_vas = NULL;
    }
    MewAllocRec *r = vm->allocs;
    while (r) {
        MewAllocRec *nx = r->next;
        free(r);
        r = nx;
    }
    if (vm->aot_slots) {
        free(vm->aot_slots);
        vm->aot_slots = NULL;
    }
    lock_destroy((MewLock *)vm->vm_lock);
    free(vm);
}

void mew_aot_register_fn(MewVm *vm, uint64_t va, MewAotFn fn) {
    if (!vm || !va || !fn) return;
    if (!vm->aot_slots) {
        vm->aot_slots = (MewAotSlot *)calloc(MEW_AOT_HASH_SIZE, sizeof(MewAotSlot));
        if (!vm->aot_slots) return;
    }
    uint32_t idx = (uint32_t)(((va * 0x9E3779B97F4A7C15ULL) >> (64u - MEW_AOT_HASH_BITS)) & MEW_AOT_HASH_MASK);
    for (uint32_t probes = 0; probes < MEW_AOT_HASH_SIZE; ++probes) {
        if (vm->aot_slots[idx].va == 0 || vm->aot_slots[idx].va == va) {
            if (vm->aot_slots[idx].va == 0) vm->aot_fn_count++;
            vm->aot_slots[idx].va = va;
            vm->aot_slots[idx].fn = fn;
            return;
        }
        idx = (idx + 1u) & MEW_AOT_HASH_MASK;
    }
}

MewAotFn mew_aot_replace_fn(MewVm *vm, uint64_t va, MewAotFn new_fn) {
    if (!vm || !va) return NULL;
    mew_vm_lock(vm);
    if (!vm->aot_slots) {
        vm->aot_slots = (MewAotSlot *)calloc(MEW_AOT_HASH_SIZE, sizeof(MewAotSlot));
        if (!vm->aot_slots) { mew_vm_unlock(vm); return NULL; }
    }
    uint32_t idx = (uint32_t)(((va * 0x9E3779B97F4A7C15ULL) >> (64u - MEW_AOT_HASH_BITS)) & MEW_AOT_HASH_MASK);
    MewAotFn prev = NULL;
    for (uint32_t probes = 0; probes < MEW_AOT_HASH_SIZE; ++probes) {
        if (vm->aot_slots[idx].va == 0 || vm->aot_slots[idx].va == va) {
            prev = vm->aot_slots[idx].fn;
            if (vm->aot_slots[idx].va == 0) {
                vm->aot_slots[idx].va = va;
                vm->aot_fn_count++;
            }
            vm->aot_slots[idx].fn = new_fn;
            break;
        }
        idx = (idx + 1u) & MEW_AOT_HASH_MASK;
    }
    mew_vm_unlock(vm);
    return prev;
}

/* ---------- Page Mapping & Memory Access ---------- */
static uint64_t align_up_64k(uint64_t v) {
    return (v + MEW_VM_PAGE_MASK) & ~(uint64_t)MEW_VM_PAGE_MASK;
}

static uint64_t g_stat_map_at_calls = 0;
static uint64_t g_stat_map_at_req_bytes = 0;
static uint64_t g_stat_map_at_new_pages = 0;

uint64_t mew_vm_map_at(MewVm *vm, uint64_t va, uint64_t size, uint8_t prot) {
    (void)prot;
    if (!vm || size == 0) return 0;
    mew_vm_lock(vm);
    uint64_t start = va & ~(uint64_t)MEW_VM_PAGE_MASK;
    uint64_t end   = align_up_64k(va + size);
    if (end > MEW_VM_MAX_ADDR || end < start) {
        mew_vm_unlock(vm);
        return 0;
    }
    uint64_t p0 = start >> MEW_VM_PAGE_SHIFT;
    uint64_t p1 = end >> MEW_VM_PAGE_SHIFT;
    uint64_t newly = 0;
    for (uint64_t p = p0; p < p1; ++p) {
        uint64_t l1 = p >> MEW_VM_L2_BITS;
        uint64_t l2 = p & MEW_VM_L2_MASK;
        MewPageL2 *pt = vm->l1_pages[l1];
        if (!pt) {
            pt = (MewPageL2 *)calloc(1, sizeof(MewPageL2));
            if (!pt) { mew_vm_unlock(vm); return 0; }
            __atomic_store_n(&vm->l1_pages[l1], pt, __ATOMIC_RELEASE);
        }
        if (!pt->pages[l2]) {
            uint8_t *buf = (uint8_t *)os_alloc_pages(MEW_VM_PAGE_SIZE);
            if (!buf) { mew_vm_unlock(vm); return 0; }
            __atomic_store_n(&pt->pages[l2], buf, __ATOMIC_RELEASE);
            vm->committed_pages++;
            newly++;
            if (vm->committed_pages > vm->peak_committed_pages)
                vm->peak_committed_pages = vm->committed_pages;
        }
    }
    g_stat_map_at_calls++;
    g_stat_map_at_req_bytes += size;
    g_stat_map_at_new_pages += newly;
    mew_vm_unlock(vm);
    return start;
}

static inline uint32_t alloc_bucket_idx(uint64_t va) {
    uint64_t h = (va >> MEW_VM_PAGE_SHIFT);
    h ^= h >> 13;
    h *= 0x9E3779B97F4A7C15ULL;
    return (uint32_t)((h >> 32) & (MEW_ALLOC_BUCKETS - 1u));
}

static inline MewFreeVa **vm_free_vas(MewVm *vm) {
    return (MewFreeVa **)&vm->free_vas;
}

uint64_t mew_vm_reserve_va(MewVm *vm, uint64_t size) {
    if (!vm || size == 0) return 0;
    mew_vm_lock(vm);
    uint64_t aligned = align_up_64k(size);
    uint64_t va = 0;

    /* First-fit recycle from freed VA ranges (keeps VA space & iOS RAM tiny!) */
    MewFreeVa **fpp = vm_free_vas(vm);
    while (*fpp) {
        MewFreeVa *fv = *fpp;
        if (fv->size >= aligned) {
            va = fv->va;
            if (fv->size == aligned) {
                *fpp = fv->next;
                free(fv);
            } else {
                fv->va += aligned;
                fv->size -= aligned;
            }
            break;
        }
        fpp = &fv->next;
    }

    if (!va) {
        va = vm->heap_cursor;
        if (va + aligned > MEW_VM_MAX_ADDR || va + aligned < va) {
            mew_vm_unlock(vm);
            return 0;
        }
        vm->heap_cursor = va + aligned;
    }

    MewAllocRec *rec = (MewAllocRec *)calloc(1, sizeof(MewAllocRec));
    if (rec) {
        uint32_t b = alloc_bucket_idx(va);
        rec->va = va;
        rec->size = aligned;
        rec->pages = (uint32_t)(aligned >> MEW_VM_PAGE_SHIFT);
        rec->next = vm->alloc_buckets[b];
        vm->alloc_buckets[b] = rec;
    }
    mew_vm_unlock(vm);
    return va;
}

uint64_t mew_vm_alloc_pages(MewVm *vm, uint64_t size, uint8_t prot) {
    uint64_t va = mew_vm_reserve_va(vm, size);
    if (!va) return 0;
    uint64_t aligned = align_up_64k(size);
    if (!mew_vm_map_at(vm, va, aligned, prot)) {
        mew_vm_free_pages(vm, va);
        return 0;
    }
    return va;
}

static void quarantine_free_locked(MewVm *vm, void *ptr) {
    if (!ptr) return;
    /* Keep quarantine tight (16 x 64KB = 1 MB max) so iOS Jetsam sees freed RAM immediately! */
    uint32_t pos = vm->page_quarantine_pos & 15u;
    if (vm->page_quarantine[pos]) os_free_pages(vm->page_quarantine[pos], MEW_VM_PAGE_SIZE);
    vm->page_quarantine[pos] = ptr;
    vm->page_quarantine_pos = (pos + 1u) & 15u;
}

static uint64_t mew_vm_map_contiguous_at(MewVm *vm, uint64_t va, uint64_t size, uint8_t **out_host) {
    if (!vm || size == 0) return 0;
    mew_vm_lock(vm);
    uint64_t start = va & ~(uint64_t)MEW_VM_PAGE_MASK;
    uint64_t end   = align_up_64k(va + size);
    if (end > MEW_VM_MAX_ADDR || end < start) {
        mew_vm_unlock(vm);
        return 0;
    }
    uint64_t total = end - start;
    uint8_t *host = (uint8_t *)os_alloc_pages((size_t)total);
    if (!host) { mew_vm_unlock(vm); return 0; }
    uint64_t p0 = start >> MEW_VM_PAGE_SHIFT;
    uint64_t p1 = end >> MEW_VM_PAGE_SHIFT;
    for (uint64_t p = p0; p < p1; ++p) {
        uint64_t l1 = p >> MEW_VM_L2_BITS;
        uint64_t l2 = p & MEW_VM_L2_MASK;
        MewPageL2 *pt = vm->l1_pages[l1];
        if (!pt) {
            pt = (MewPageL2 *)calloc(1, sizeof(MewPageL2));
            if (!pt) { os_free_pages(host, (size_t)total); mew_vm_unlock(vm); return 0; }
            __atomic_store_n(&vm->l1_pages[l1], pt, __ATOMIC_RELEASE);
        }
        uint8_t *slice = host + ((p - p0) << MEW_VM_PAGE_SHIFT);
        __atomic_store_n(&pt->pages[l2], slice, __ATOMIC_RELEASE);
        vm->committed_pages++;
        if (vm->committed_pages > vm->peak_committed_pages)
            vm->peak_committed_pages = vm->committed_pages;
    }
    if (out_host) *out_host = host;
    mew_vm_unlock(vm);
    return start;
}

static uint64_t mew_vm_alloc_contiguous_pages(MewVm *vm, uint64_t size, uint8_t **out_host) {
    uint64_t va = mew_vm_reserve_va(vm, size);
    if (!va) return 0;
    uint64_t aligned = align_up_64k(size);
    uint8_t *host = NULL;
    if (!mew_vm_map_contiguous_at(vm, va, aligned, &host)) {
        mew_vm_free_pages(vm, va);
        return 0;
    }
    mew_vm_lock(vm);
    uint32_t b = alloc_bucket_idx(va);
    for (MewAllocRec *r = vm->alloc_buckets[b]; r; r = r->next) {
        if (r->va == va) { r->contiguous_host = host; break; }
    }
    mew_vm_unlock(vm);
    if (out_host) *out_host = host;
    return va;
}

static void unmap_page_range_locked(MewVm *vm, uint64_t p0, uint64_t p1, bool free_individual_pages) {
    if (p1 > MEW_VM_PAGE_COUNT) p1 = MEW_VM_PAGE_COUNT;
    uint64_t p = p0;
    while (p < p1) {
        uint64_t l1 = p >> MEW_VM_L2_BITS;
        uint64_t l2 = p & MEW_VM_L2_MASK;
        uint64_t l1_end = ((l1 + 1ULL) << MEW_VM_L2_BITS);
        if (l1_end > p1) l1_end = p1;
        MewPageL2 *pt = vm->l1_pages[l1];
        MewDecL2  *dt = vm->l1_dec[l1];
        if (!pt && !dt) {
            /* Entire 64 MB chunk is uncommitted — skip in O(1)! */
            p = l1_end;
            continue;
        }
        while (p < l1_end) {
            l2 = p & MEW_VM_L2_MASK;
            if (pt && pt->pages[l2]) {
                uint8_t *old = pt->pages[l2];
                __atomic_store_n(&pt->pages[l2], NULL, __ATOMIC_RELEASE);
                if (free_individual_pages) quarantine_free_locked(vm, old);
                if (vm->committed_pages > 0) vm->committed_pages--;
            }
            if (dt && dt->dec[l2]) {
                MewDecPage *old_dp = dt->dec[l2];
                __atomic_store_n(&dt->dec[l2], NULL, __ATOMIC_RELEASE);
                mew_vm_free_dec_page(old_dp);
            }
            p++;
        }
    }
    __atomic_fetch_add(&vm->tlb_epoch, 1ULL, __ATOMIC_RELEASE);
}

void mew_vm_decommit_pages(MewVm *vm, uint64_t va, uint64_t size) {
    if (!vm || !va || size == 0) return;
    /* Only unmap FULL 64 KB pages strictly inside [va, va+size) so sibling 4KB commits stay intact */
    uint64_t s = align_up_64k(va);
    uint64_t e = (va + size) & ~(uint64_t)MEW_VM_PAGE_MASK;
    if (e <= s) return;
    mew_vm_lock(vm);
    unmap_page_range_locked(vm, s >> MEW_VM_PAGE_SHIFT, e >> MEW_VM_PAGE_SHIFT, true);
    mew_vm_unlock(vm);
}

void mew_vm_free_pages(MewVm *vm, uint64_t va) {
    if (!vm || !va) return;
    mew_vm_lock(vm);
    uint32_t b = alloc_bucket_idx(va);
    MewAllocRec **pp = &vm->alloc_buckets[b];
    while (*pp) {
        if ((*pp)->va == va) {
            MewAllocRec *rec = *pp;
            *pp = rec->next;
            uint64_t p0 = rec->va >> MEW_VM_PAGE_SHIFT;
            unmap_page_range_locked(vm, p0, p0 + (uint64_t)rec->pages, rec->contiguous_host == NULL);
            if (rec->contiguous_host) {
                /* Contiguous allocations are thread stacks freed after thread exit — release immediately! */
                os_free_pages(rec->contiguous_host, (size_t)rec->size);
                rec->contiguous_host = NULL;
            }
            /* Insert into sorted free-VA list and coalesce adjacent ranges so VA never fragments! */
            MewFreeVa **head = vm_free_vas(vm);
            uint64_t r_start = rec->va;
            uint64_t r_end   = rec->va + rec->size;
            MewFreeVa **cur = head;
            while (*cur && (*cur)->va + (*cur)->size < r_start) {
                cur = &(*cur)->next;
            }
            if (*cur && (*cur)->va + (*cur)->size == r_start) {
                (*cur)->size += rec->size;
                MewFreeVa *nx = (*cur)->next;
                if (nx && (*cur)->va + (*cur)->size == nx->va) {
                    (*cur)->size += nx->size;
                    (*cur)->next = nx->next;
                    free(nx);
                }
            } else if (*cur && r_end == (*cur)->va) {
                (*cur)->va = r_start;
                (*cur)->size += rec->size;
            } else {
                MewFreeVa *fv = (MewFreeVa *)calloc(1, sizeof(MewFreeVa));
                if (fv) {
                    fv->va = r_start;
                    fv->size = rec->size;
                    fv->next = *cur;
                    *cur = fv;
                }
            }
            free(rec);
            break;
        }
        pp = &(*pp)->next;
    }
    mew_vm_unlock(vm);
}

void mew_vm_invalidate_code(MewVm *vm, uint64_t va, uint64_t size) {
    if (!vm || size == 0) return;
    mew_vm_lock(vm);
    uint64_t p0 = va >> MEW_VM_PAGE_SHIFT;
    uint64_t p1 = (va + size + MEW_VM_PAGE_MASK) >> MEW_VM_PAGE_SHIFT;
    if (p1 > MEW_VM_PAGE_COUNT) p1 = MEW_VM_PAGE_COUNT;
    for (uint64_t p = p0; p < p1; ++p) {
        MewDecPage *dp = mew_vm_get_dec_page(vm, p);
        if (dp && dp->slots) {
            MewDecInsn **blks = (MewDecInsn **)(void *)dp->slots;
            for (uint32_t bi = 0; bi < MEW_DEC_BLK_COUNT; ++bi) {
                if (blks[bi]) memset(blks[bi], 0, MEW_DEC_BLK_SIZE * sizeof(MewDecInsn));
            }
        }
    }
    /* Invalidate any AOT entries inside modified code range (e.g. DLL Mod inline hooks) */
    if (vm->aot_slots) {
        uint64_t end = va + size;
        for (uint32_t i = 0; i < MEW_AOT_HASH_SIZE; ++i) {
            uint64_t k = vm->aot_slots[i].va;
            if (k >= va && k < end) {
                vm->aot_slots[i].fn = NULL;
            }
        }
    }
    mew_vm_unlock(vm);
}

/* ---------- Ultra-Compact Zero-Header 41-Class Slab + Off-Band Large Guest Heap ----------
 * Cuts small-object RAM 2.5x-4x vs 32B-header power-of-2 bins, eliminates +32B 64KB-boundary
 * bloat on large vectors, reclaims empty 64KB slabs back to OS immediately (<=1MB idle cap),
 * and eliminates >95% of global TLB flushes via a tight <=2MB hot-scratch cache. */
#define MEW_SLAB_CLASSES      41
#define MEW_SLAB_BUCKETS      32768u
#define MEW_SLAB_BUCKETS_MASK (MEW_SLAB_BUCKETS - 1u)
#define MEW_LARGE_BUCKETS     8192u
#define MEW_LARGE_BUCKETS_MASK (MEW_LARGE_BUCKETS - 1u)
#define MEW_LARGE_CACHE_MAX   8
#define MEW_LARGE_CACHE_BYTES (2ULL << 20)
#define MEW_LARGE_CACHE_ITEM_MAX (256ULL << 10)
#define MEW_MAX_IDLE_SLABS    32u /* <= 2 MB total idle slabs across 41 classes (prevents mid-frame TLB churn; drained on trim) */

static const uint32_t kSlabSizes[MEW_SLAB_CLASSES] = {
    16, 32, 48, 64, 80, 96, 112, 128,
    144, 160, 176, 192, 208, 224, 240, 256,
    288, 320, 352, 384, 448, 512,
    640, 768, 896, 1024,
    1280, 1536, 1792, 2048,
    2560, 3072, 3584, 4096,
    5120, 6144, 8192, 10912, 16384, 21840, 32768
};

typedef struct MewSlabPage {
    uint64_t            page_idx;
    uint64_t            page_va;
    uint8_t            *host_pg;
    uint32_t            obj_size;
    uint16_t            sc;
    uint16_t            cap_objs;
    uint16_t            bump_idx;
    uint16_t            live_count;
    uint16_t            free_head; /* 0xFFFF = empty */
    uint8_t             in_avail;
    uint8_t             _pad;
    uint64_t            used_bits[64]; /* 4096 bits: exact double-free guard & O(1) validation */
    struct MewSlabPage *hash_next;
    struct MewSlabPage *avail_prev;
    struct MewSlabPage *avail_next;
} MewSlabPage;

typedef struct MewLargeRec {
    uint64_t            va;
    uint64_t            req_size;
    uint64_t            alloc_size;
    struct MewLargeRec *next;
} MewLargeRec;

typedef struct {
    uint64_t va;
    uint64_t alloc_size;
} MewLargeCacheItem;

typedef struct {
    MewLock           *heap_lock;
    MewSlabPage       *slab_buckets[MEW_SLAB_BUCKETS];
    MewSlabPage       *avail_head[MEW_SLAB_CLASSES];
    uint32_t           empty_count[MEW_SLAB_CLASSES];
    uint32_t           total_empty_slabs;
    MewLargeRec       *large_buckets[MEW_LARGE_BUCKETS];
    MewLargeCacheItem  large_cache[MEW_LARGE_CACHE_MAX];
    int                large_cache_count;
    uint64_t           large_cache_bytes;
    /* Stats */
    uint64_t           stat_slab_pages_live;
    uint64_t           stat_slab_pages_freed;
    uint64_t           stat_small_live_bytes;
    uint64_t           stat_large_live_bytes;
    uint64_t           stat_large_alloc_bytes;
    uint64_t           stat_large_free_count;
    uint64_t           stat_large_cache_hits;
} MewHeapState;

static inline void heap_lock(MewHeapState *hs) {
#ifdef _WIN32
    EnterCriticalSection(&hs->heap_lock->cs);
#else
    pthread_mutex_lock(&hs->heap_lock->mtx);
#endif
}
static inline void heap_unlock(MewHeapState *hs) {
#ifdef _WIN32
    LeaveCriticalSection(&hs->heap_lock->cs);
#else
    pthread_mutex_unlock(&hs->heap_lock->mtx);
#endif
}

static void *heap_state_create(void) {
    MewHeapState *hs = (MewHeapState *)calloc(1, sizeof(MewHeapState));
    if (!hs) return NULL;
    hs->heap_lock = lock_create();
    return hs;
}

static void heap_state_destroy(void *heap_state_ptr) {
    MewHeapState *hs = (MewHeapState *)heap_state_ptr;
    if (!hs) return;
    for (uint32_t b = 0; b < MEW_SLAB_BUCKETS; ++b) {
        MewSlabPage *s = hs->slab_buckets[b];
        while (s) { MewSlabPage *nx = s->hash_next; free(s); s = nx; }
    }
    for (uint32_t b = 0; b < MEW_LARGE_BUCKETS; ++b) {
        MewLargeRec *r = hs->large_buckets[b];
        while (r) { MewLargeRec *nx = r->next; free(r); r = nx; }
    }
    lock_destroy(hs->heap_lock);
    free(hs);
}

static inline MewHeapState *vm_heap(MewVm *vm) {
    return (MewHeapState *)vm->heap_state;
}

static inline int slab_class_for(uint64_t size) {
    if (size <= 256u) {
        return (int)((size <= 16u) ? 0u : ((size - 1u) >> 4));
    }
    if (size > 32768u) return -1;
    int lo = 16, hi = MEW_SLAB_CLASSES - 1;
    while (lo < hi) {
        int mid = (lo + hi) >> 1;
        if (kSlabSizes[mid] < size) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static inline uint32_t slab_bucket_idx(uint64_t page_idx) {
    uint64_t h = page_idx * 0x9E3779B97F4A7C15ULL;
    return (uint32_t)((h >> 32) & MEW_SLAB_BUCKETS_MASK);
}

static inline uint32_t large_bucket_idx(uint64_t va) {
    uint64_t h = (va >> MEW_VM_PAGE_SHIFT) * 0x9E3779B97F4A7C15ULL;
    return (uint32_t)((h >> 32) & MEW_LARGE_BUCKETS_MASK);
}

static inline MewSlabPage *find_slab_locked(MewHeapState *hs, uint64_t page_idx) {
    MewSlabPage *s = hs->slab_buckets[slab_bucket_idx(page_idx)];
    while (s) {
        if (s->page_idx == page_idx) return s;
        s = s->hash_next;
    }
    return NULL;
}

static inline void slab_avail_push(MewHeapState *hs, MewSlabPage *s) {
    if (s->in_avail) return;
    int sc = s->sc;
    s->avail_prev = NULL;
    s->avail_next = hs->avail_head[sc];
    if (hs->avail_head[sc]) hs->avail_head[sc]->avail_prev = s;
    hs->avail_head[sc] = s;
    s->in_avail = 1;
}

static inline void slab_avail_remove(MewHeapState *hs, MewSlabPage *s) {
    if (!s->in_avail) return;
    int sc = s->sc;
    if (s->avail_prev) s->avail_prev->avail_next = s->avail_next;
    else hs->avail_head[sc] = s->avail_next;
    if (s->avail_next) s->avail_next->avail_prev = s->avail_prev;
    s->avail_prev = s->avail_next = NULL;
    s->in_avail = 0;
}

static inline void zero_guest_range(MewVm *vm, uint64_t va, uint64_t len) {
    while (len > 0) {
        uint8_t *pg = mew_vm_get_page(vm, va >> MEW_VM_PAGE_SHIFT);
        if (!pg) return;
        size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
        size_t avail = MEW_VM_PAGE_SIZE - off;
        size_t take = len < avail ? (size_t)len : avail;
        memset(pg + off, 0, take);
        va += take;
        len -= take;
    }
}

uint64_t mew_vm_heap_alloc(MewVm *vm, uint64_t size, bool zero_init) {
    if (!vm) return 0;
    if (size == 0) size = 16;
    MewHeapState *hs = vm_heap(vm);
    if (!hs) return 0;

    int sc = slab_class_for(size);
    if (sc < 0) {
        /* Large allocation (> 32 KB): ZERO in-band header! Exact 64KB-rounded pages + 2MB hot cache */
        uint64_t aligned = align_up_64k(size);
        uint64_t va = 0;
        bool from_cache = false;

        heap_lock(hs);
        for (int i = 0; i < hs->large_cache_count; ++i) {
            if (hs->large_cache[i].alloc_size == aligned) {
                va = hs->large_cache[i].va;
                hs->large_cache_bytes -= aligned;
                hs->large_cache[i] = hs->large_cache[--hs->large_cache_count];
                hs->stat_large_cache_hits++;
                from_cache = true;
                break;
            }
        }
        heap_unlock(hs);

        if (!va) {
            va = mew_vm_alloc_pages(vm, aligned, 3);
            if (!va) return 0;
        } else if (zero_init) {
            zero_guest_range(vm, va, size);
        }

        MewLargeRec *lr = (MewLargeRec *)malloc(sizeof(MewLargeRec));
        if (!lr) { mew_vm_free_pages(vm, va); return 0; }
        lr->va = va;
        lr->req_size = size;
        lr->alloc_size = aligned;

        heap_lock(hs);
        uint32_t lb = large_bucket_idx(va);
        lr->next = hs->large_buckets[lb];
        hs->large_buckets[lb] = lr;
        if (!from_cache) hs->stat_large_alloc_bytes += aligned;
        hs->stat_large_live_bytes += aligned;
        heap_unlock(hs);
        return va;
    }

    uint32_t obj_sz = kSlabSizes[sc];
    heap_lock(hs);
    MewSlabPage *s = hs->avail_head[sc];
    if (s) {
        if (s->live_count == 0) {
            if (hs->empty_count[sc] > 0) hs->empty_count[sc]--;
            if (hs->total_empty_slabs > 0) hs->total_empty_slabs--;
        }
        uint16_t slot;
        bool reused = false;
        if (s->free_head != 0xFFFFu) {
            slot = s->free_head;
            uint16_t nxt = 0xFFFFu;
            memcpy(&nxt, s->host_pg + (size_t)slot * obj_sz, 2);
            s->free_head = nxt;
            reused = true;
        } else {
            slot = s->bump_idx++;
        }
        s->used_bits[slot >> 6] |= (1ULL << (slot & 63u));
        s->live_count++;
        hs->stat_small_live_bytes += obj_sz;
        if (s->free_head == 0xFFFFu && s->bump_idx >= s->cap_objs) {
            slab_avail_remove(hs, s);
        }
        uint64_t ret_va = s->page_va + (uint64_t)slot * obj_sz;
        uint8_t *dst = s->host_pg + (size_t)slot * obj_sz;
        heap_unlock(hs);
        if (zero_init && reused) memset(dst, 0, obj_sz);
        return ret_va;
    }
    heap_unlock(hs);

    /* Allocate a brand-new 64 KB guest slab page outside heap_lock (deadlock-free!) */
    uint64_t page_va = mew_vm_alloc_pages(vm, MEW_VM_PAGE_SIZE, 3);
    if (!page_va) return 0;
    uint8_t *host_pg = mew_vm_get_page(vm, page_va >> MEW_VM_PAGE_SHIFT);
    MewSlabPage *ns = (MewSlabPage *)calloc(1, sizeof(MewSlabPage));
    if (!ns || !host_pg) {
        free(ns);
        mew_vm_free_pages(vm, page_va);
        return 0;
    }
    ns->page_idx   = page_va >> MEW_VM_PAGE_SHIFT;
    ns->page_va    = page_va;
    ns->host_pg    = host_pg;
    ns->obj_size   = obj_sz;
    ns->sc         = (uint16_t)sc;
    ns->cap_objs   = (uint16_t)(MEW_VM_PAGE_SIZE / obj_sz);
    ns->bump_idx   = 1; /* Slot 0 goes straight to this caller! */
    ns->live_count = 1;
    ns->free_head  = 0xFFFFu;
    ns->used_bits[0] = 1ULL;

    heap_lock(hs);
    uint32_t sb = slab_bucket_idx(ns->page_idx);
    ns->hash_next = hs->slab_buckets[sb];
    hs->slab_buckets[sb] = ns;
    if (ns->bump_idx < ns->cap_objs) slab_avail_push(hs, ns);
    hs->stat_slab_pages_live++;
    hs->stat_small_live_bytes += obj_sz;
    heap_unlock(hs);
    /* Fresh 64 KB calloc page is already zeroed! */
    return page_va;
}

uint64_t mew_vm_heap_size(MewVm *vm, uint64_t va) {
    if (!vm || !va) return (uint64_t)-1;
    MewHeapState *hs = vm_heap(vm);
    if (!hs) return (uint64_t)-1;
    heap_lock(hs);
    MewSlabPage *s = find_slab_locked(hs, va >> MEW_VM_PAGE_SHIFT);
    if (s) {
        uint64_t off = va & MEW_VM_PAGE_MASK;
        uint32_t slot = (uint32_t)(off / s->obj_size);
        if ((off % s->obj_size) == 0 && slot < s->bump_idx &&
            (s->used_bits[slot >> 6] & (1ULL << (slot & 63u)))) {
            uint64_t sz = s->obj_size;
            heap_unlock(hs);
            return sz;
        }
    }
    uint32_t lb = large_bucket_idx(va);
    for (MewLargeRec *r = hs->large_buckets[lb]; r; r = r->next) {
        if (r->va == va) {
            uint64_t sz = r->req_size;
            heap_unlock(hs);
            return sz;
        }
    }
    heap_unlock(hs);
    return (uint64_t)-1;
}

bool mew_vm_heap_free(MewVm *vm, uint64_t va) {
    if (!vm || !va) return true;
    MewHeapState *hs = vm_heap(vm);
    if (!hs) return false;

    uint64_t page_to_unmap = 0;
    heap_lock(hs);
    uint64_t pidx = va >> MEW_VM_PAGE_SHIFT;
    MewSlabPage *s = find_slab_locked(hs, pidx);
    if (s) {
        uint64_t off = va & MEW_VM_PAGE_MASK;
        uint32_t slot = (uint32_t)(off / s->obj_size);
        if ((off % s->obj_size) != 0 || slot >= s->bump_idx ||
            !(s->used_bits[slot >> 6] & (1ULL << (slot & 63u)))) {
            heap_unlock(hs);
            return false;
        }
        s->used_bits[slot >> 6] &= ~(1ULL << (slot & 63u));
        memcpy(s->host_pg + (size_t)slot * s->obj_size, &s->free_head, 2);
        s->free_head = (uint16_t)slot;
        s->live_count--;
        if (hs->stat_small_live_bytes >= s->obj_size) hs->stat_small_live_bytes -= s->obj_size;

        if (s->live_count == 0) {
            if (hs->empty_count[s->sc] >= 1u || hs->total_empty_slabs >= MEW_MAX_IDLE_SLABS) {
                /* Immediately return empty 64 KB slab page to OS! */
                slab_avail_remove(hs, s);
                uint32_t sb = slab_bucket_idx(pidx);
                MewSlabPage **pp = &hs->slab_buckets[sb];
                while (*pp) {
                    if (*pp == s) { *pp = s->hash_next; break; }
                    pp = &(*pp)->hash_next;
                }
                page_to_unmap = s->page_va;
                if (hs->stat_slab_pages_live > 0) hs->stat_slab_pages_live--;
                hs->stat_slab_pages_freed++;
                free(s);
            } else {
                slab_avail_push(hs, s);
                hs->empty_count[s->sc]++;
                hs->total_empty_slabs++;
            }
        } else {
            slab_avail_push(hs, s);
        }
        heap_unlock(hs);
        if (page_to_unmap) mew_vm_free_pages(vm, page_to_unmap);
        return true;
    }

    /* Check large allocation hash table */
    uint32_t lb = large_bucket_idx(va);
    MewLargeRec **lpp = &hs->large_buckets[lb];
    while (*lpp) {
        if ((*lpp)->va == va) {
            MewLargeRec *lr = *lpp;
            *lpp = lr->next;
            if (hs->stat_large_live_bytes >= lr->alloc_size) hs->stat_large_live_bytes -= lr->alloc_size;
            hs->stat_large_free_count++;
            if (lr->alloc_size <= MEW_LARGE_CACHE_ITEM_MAX &&
                hs->large_cache_count < MEW_LARGE_CACHE_MAX &&
                hs->large_cache_bytes + lr->alloc_size <= MEW_LARGE_CACHE_BYTES) {
                hs->large_cache[hs->large_cache_count].va = lr->va;
                hs->large_cache[hs->large_cache_count].alloc_size = lr->alloc_size;
                hs->large_cache_count++;
                hs->large_cache_bytes += lr->alloc_size;
            } else {
                page_to_unmap = lr->va;
            }
            free(lr);
            heap_unlock(hs);
            if (page_to_unmap) mew_vm_free_pages(vm, page_to_unmap);
            return true;
        }
        lpp = &(*lpp)->next;
    }
    heap_unlock(hs);
    return false;
}

uint32_t mew_vm_get_ram_mb(const MewVm *vm) {
    if (!vm) return 0;
    return (uint32_t)((vm->committed_pages * 64ULL) >> 10);
}

/* Reclaim all idle slabs, large-alloc cache, quarantine pages, and cold decode micro-blocks
 * back to OS immediately (called post-load & on iOS UIApplicationDidReceiveMemoryWarningNotification). */
void mew_vm_trim_memory(MewVm *vm) {
    if (!vm) return;
    MewHeapState *hs = (MewHeapState *)vm->heap_state;
    uint64_t to_unmap[64];
    int unmap_n = 0;

    if (hs) {
        heap_lock(hs);
        /* 1. Drain large-alloc scratch cache */
        while (hs->large_cache_count > 0 && unmap_n < 64) {
            to_unmap[unmap_n++] = hs->large_cache[--hs->large_cache_count].va;
        }
        hs->large_cache_bytes = 0;
        /* 2. Drain all completely empty 64 KB slabs across all 41 size classes */
        for (int sc = 0; sc < MEW_SLAB_CLASSES && unmap_n < 64; ++sc) {
            MewSlabPage *s = hs->avail_head[sc];
            while (s && unmap_n < 64) {
                MewSlabPage *nx = s->avail_next;
                if (s->live_count == 0) {
                    slab_avail_remove(hs, s);
                    uint32_t sb = slab_bucket_idx(s->page_idx);
                    MewSlabPage **pp = &hs->slab_buckets[sb];
                    while (*pp) {
                        if (*pp == s) { *pp = s->hash_next; break; }
                        pp = &(*pp)->hash_next;
                    }
                    to_unmap[unmap_n++] = s->page_va;
                    if (hs->empty_count[sc] > 0) hs->empty_count[sc]--;
                    if (hs->total_empty_slabs > 0) hs->total_empty_slabs--;
                    if (hs->stat_slab_pages_live > 0) hs->stat_slab_pages_live--;
                    hs->stat_slab_pages_freed++;
                    free(s);
                }
                s = nx;
            }
        }
        heap_unlock(hs);
    }
    for (int i = 0; i < unmap_n; ++i) mew_vm_free_pages(vm, to_unmap[i]);
    if (unmap_n > 0) {
        mew_vm_log(vm, "[mem-trim] Reclaimed %d idle/cached page(s) safely back to OS", unmap_n);
    }
}

void mew_vm_dump_mem_profile(MewVm *vm) {
    if (!vm) return;
    MewHeapState *hs = (MewHeapState *)vm->heap_state;
    uint64_t dec_blks = 0, total_pages = 0, nonzero_4k = 0, total_4k = 0;
    for (uint32_t l1 = 0; l1 < MEW_VM_L1_COUNT; ++l1) {
        MewPageL2 *pt = vm->l1_pages[l1];
        if (pt) {
            for (uint32_t l2 = 0; l2 < MEW_VM_L2_COUNT; ++l2) {
                uint8_t *pg = pt->pages[l2];
                if (!pg) continue;
                total_pages++;
                for (int sub = 0; sub < 16; ++sub) {
                    total_4k++;
                    const uint64_t *q = (const uint64_t *)(pg + sub * 4096);
                    uint64_t acc = 0;
                    for (int k = 0; k < 512; ++k) acc |= q[k];
                    if (acc) nonzero_4k++;
                }
            }
        }
        MewDecL2 *dt = vm->l1_dec[l1];
        if (dt) {
            for (uint32_t l2 = 0; l2 < MEW_VM_L2_COUNT; ++l2) {
                MewDecPage *dp = dt->dec[l2];
                if (dp && dp->slots) {
                    MewDecInsn **blks = (MewDecInsn **)(void *)dp->slots;
                    for (uint32_t bi = 0; bi < MEW_DEC_BLK_COUNT; ++bi) {
                        if (blks[bi]) dec_blks++;
                    }
                }
            }
        }
    }
    mew_vm_log(vm, "[mem-prof] committed=%llu MB (peak=%llu MB) | nonzero_4k=%llu MB / %llu MB | dec_blks=%llu (%.2f MB) | tlb_epoch=%llu",
               (unsigned long long)(total_pages * 64ULL / 1024ULL),
               (unsigned long long)(vm->peak_committed_pages * 64ULL / 1024ULL),
               (unsigned long long)(nonzero_4k * 4ULL / 1024ULL),
               (unsigned long long)(total_4k * 4ULL / 1024ULL),
               (unsigned long long)dec_blks, (double)dec_blks * (512.0 * sizeof(MewDecInsn)) / 1048576.0,
               (unsigned long long)vm->tlb_epoch);
    if (hs) {
        mew_vm_log(vm, "[mem-prof] slab_small: pages=%llu (%llu MB, reclaimed=%llu, live_obj=%llu MB) | large: live=%llu MB (cache_hits=%llu, frees=%llu) | map_at=%llu calls (req=%llu MB -> new=%llu MB)",
                   (unsigned long long)hs->stat_slab_pages_live,
                   (unsigned long long)(hs->stat_slab_pages_live * 64ULL / 1024ULL),
                   (unsigned long long)hs->stat_slab_pages_freed,
                   (unsigned long long)(hs->stat_small_live_bytes >> 20),
                   (unsigned long long)(hs->stat_large_live_bytes >> 20),
                   (unsigned long long)hs->stat_large_cache_hits,
                   (unsigned long long)hs->stat_large_free_count,
                   (unsigned long long)g_stat_map_at_calls,
                   (unsigned long long)(g_stat_map_at_req_bytes >> 20),
                   (unsigned long long)(g_stat_map_at_new_pages * 64ULL / 1024ULL));
        /* Detailed per-class slab & large allocation breakdown for zero-guesswork RAM tuning */
        uint64_t sc_pages[MEW_SLAB_CLASSES] = {0}, sc_live[MEW_SLAB_CLASSES] = {0};
        heap_lock(hs);
        for (uint32_t b = 0; b < MEW_SLAB_BUCKETS; ++b) {
            for (MewSlabPage *s = hs->slab_buckets[b]; s; s = s->hash_next) {
                sc_pages[s->sc]++;
                sc_live[s->sc] += (uint64_t)s->live_count * (uint64_t)s->obj_size;
            }
        }
        uint64_t lg_bins[8] = {0}, lg_cnt[8] = {0}; /* 64K, 128K, 256K, 512K, 1M, 4M, 16M, >16M */
        for (uint32_t b = 0; b < MEW_LARGE_BUCKETS; ++b) {
            for (MewLargeRec *r = hs->large_buckets[b]; r; r = r->next) {
                int k = 7;
                if (r->alloc_size <= (64ULL<<10)) k = 0;
                else if (r->alloc_size <= (128ULL<<10)) k = 1;
                else if (r->alloc_size <= (256ULL<<10)) k = 2;
                else if (r->alloc_size <= (512ULL<<10)) k = 3;
                else if (r->alloc_size <= (1ULL<<20)) k = 4;
                else if (r->alloc_size <= (4ULL<<20)) k = 5;
                else if (r->alloc_size <= (16ULL<<20)) k = 6;
                lg_bins[k] += r->alloc_size;
                lg_cnt[k]++;
            }
        }
        heap_unlock(hs);
        char sbuf[512]; size_t sp = 0;
        for (int i = 0; i < MEW_SLAB_CLASSES; ++i) {
            uint64_t mb = (sc_pages[i] * 64ULL) >> 10;
            if (mb >= 16 && sp + 40 < sizeof(sbuf)) {
                sp += (size_t)snprintf(sbuf + sp, sizeof(sbuf) - sp, "%uB:%lluM(%lluM) ",
                                       kSlabSizes[i], (unsigned long long)mb,
                                       (unsigned long long)(sc_live[i] >> 20));
            }
        }
        mew_vm_log(vm, "[mem-prof] top_slabs: %s", sbuf);
        mew_vm_log(vm, "[mem-prof] large_bins: <=64K:%lluM(%llu) <=128K:%lluM(%llu) <=256K:%lluM(%llu) <=512K:%lluM(%llu) <=1M:%lluM(%llu) <=4M:%lluM(%llu) <=16M:%lluM(%llu) >16M:%lluM(%llu)",
                   (unsigned long long)(lg_bins[0]>>20), (unsigned long long)lg_cnt[0],
                   (unsigned long long)(lg_bins[1]>>20), (unsigned long long)lg_cnt[1],
                   (unsigned long long)(lg_bins[2]>>20), (unsigned long long)lg_cnt[2],
                   (unsigned long long)(lg_bins[3]>>20), (unsigned long long)lg_cnt[3],
                   (unsigned long long)(lg_bins[4]>>20), (unsigned long long)lg_cnt[4],
                   (unsigned long long)(lg_bins[5]>>20), (unsigned long long)lg_cnt[5],
                   (unsigned long long)(lg_bins[6]>>20), (unsigned long long)lg_cnt[6],
                   (unsigned long long)(lg_bins[7]>>20), (unsigned long long)lg_cnt[7]);
    }
}

uint64_t mew_vm_heap_realloc(MewVm *vm, uint64_t va, uint64_t new_size, bool zero_init) {
    if (!va) return mew_vm_heap_alloc(vm, new_size, zero_init);
    if (new_size == 0) { mew_vm_heap_free(vm, va); return 0; }
    MewHeapState *hs = vm_heap(vm);
    if (!hs) return 0;

    uint64_t old_size = 0;
    heap_lock(hs);
    MewSlabPage *s = find_slab_locked(hs, va >> MEW_VM_PAGE_SHIFT);
    if (s) {
        uint64_t off = va & MEW_VM_PAGE_MASK;
        uint32_t slot = (uint32_t)(off / s->obj_size);
        if ((off % s->obj_size) != 0 || slot >= s->bump_idx ||
            !(s->used_bits[slot >> 6] & (1ULL << (slot & 63u)))) {
            heap_unlock(hs);
            return 0;
        }
        old_size = s->obj_size;
        if (new_size <= old_size && !zero_init) {
            heap_unlock(hs);
            return va;
        }
        heap_unlock(hs);
    } else {
        uint32_t lb = large_bucket_idx(va);
        MewLargeRec *lr = hs->large_buckets[lb];
        while (lr && lr->va != va) lr = lr->next;
        if (!lr) { heap_unlock(hs); return 0; }
        old_size = lr->req_size;
        if (new_size <= lr->alloc_size) {
            lr->req_size = new_size;
            heap_unlock(hs);
            if (zero_init && new_size > old_size) {
                zero_guest_range(vm, va + old_size, new_size - old_size);
            }
            return va;
        }
        heap_unlock(hs);
    }

    uint64_t nva = mew_vm_heap_alloc(vm, new_size, zero_init);
    if (!nva) return 0;
    uint64_t to_copy = old_size < new_size ? old_size : new_size;
    uint8_t tmp[4096];
    uint64_t copied = 0;
    while (copied < to_copy) {
        size_t chunk = (to_copy - copied) > sizeof(tmp) ? sizeof(tmp) : (size_t)(to_copy - copied);
        mew_vm_read(vm, va + copied, tmp, chunk);
        mew_vm_write(vm, nva + copied, tmp, chunk);
        copied += chunk;
    }
    mew_vm_heap_free(vm, va);
    return nva;
}

/* ---------- Guest Memory Read/Write Helpers ---------- */
void *mew_vm_ptr(MewVm *vm, uint64_t va) {
    uint8_t *base = mew_vm_get_page(vm, va >> MEW_VM_PAGE_SHIFT);
    if (!base) return NULL;
    return base + (va & MEW_VM_PAGE_MASK);
}

bool mew_vm_read(MewVm *vm, uint64_t va, void *dst, size_t n) {
    uint8_t *out = (uint8_t *)dst;
    while (n > 0) {
        uint8_t *pg = mew_vm_get_page(vm, va >> MEW_VM_PAGE_SHIFT);
        if (!pg) return false;
        size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
        size_t avail = MEW_VM_PAGE_SIZE - off;
        size_t take = n < avail ? n : avail;
        memcpy(out, pg + off, take);
        va += take;
        out += take;
        n -= take;
    }
    return true;
}

bool mew_vm_write(MewVm *vm, uint64_t va, const void *src, size_t n) {
    const uint8_t *in = (const uint8_t *)src;
    while (n > 0) {
        uint8_t *pg = mew_vm_get_page(vm, va >> MEW_VM_PAGE_SHIFT);
        if (!pg) return false;
        size_t off = (size_t)(va & MEW_VM_PAGE_MASK);
        size_t avail = MEW_VM_PAGE_SIZE - off;
        size_t take = n < avail ? n : avail;
        memcpy(pg + off, in, take);
        va += take;
        in += take;
        n -= take;
    }
    return true;
}

bool mew_vm_read_cstr(MewVm *vm, uint64_t va, char *buf, size_t cap) {
    if (!buf || cap == 0) return false;
    buf[0] = '\0';
    if (!va) return false;
    size_t i = 0;
    while (i + 1 < cap) {
        uint8_t ch = 0;
        if (!mew_vm_read(vm, va + i, &ch, 1)) return false;
        buf[i] = (char)ch;
        if (ch == 0) return true;
        i++;
    }
    buf[cap - 1] = '\0';
    return true;
}

bool mew_vm_read_wstr_utf8(MewVm *vm, uint64_t va, char *buf, size_t cap) {
    if (!buf || cap == 0) return false;
    buf[0] = '\0';
    if (!va) return false;
    size_t out = 0;
    for (size_t i = 0; ; ++i) {
        uint16_t w = 0;
        if (!mew_vm_read(vm, va + i * 2, &w, 2)) return false;
        if (w == 0) break;
        if (w < 0x80) {
            if (out + 1 >= cap) break;
            buf[out++] = (char)w;
        } else if (w < 0x800) {
            if (out + 2 >= cap) break;
            buf[out++] = (char)(0xC0 | (w >> 6));
            buf[out++] = (char)(0x80 | (w & 0x3F));
        } else {
            if (out + 3 >= cap) break;
            buf[out++] = (char)(0xE0 | (w >> 12));
            buf[out++] = (char)(0x80 | ((w >> 6) & 0x3F));
            buf[out++] = (char)(0x80 | (w & 0x3F));
        }
    }
    buf[out] = '\0';
    return true;
}

uint64_t mew_vm_alloc_cstr(MewVm *vm, const char *s) {
    if (!s) return 0;
    size_t len = strlen(s) + 1;
    uint64_t va = mew_vm_heap_alloc(vm, len, false);
    if (va) mew_vm_write(vm, va, s, len);
    return va;
}

uint64_t mew_vm_alloc_wstr(MewVm *vm, const char *utf8) {
    if (!utf8) return 0;
    size_t n = strlen(utf8);
    uint16_t *tmp = (uint16_t *)calloc(n + 2, sizeof(uint16_t));
    if (!tmp) return 0;
    size_t o = 0;
    const uint8_t *p = (const uint8_t *)utf8;
    while (*p) {
        uint32_t cp = *p++;
        if (cp >= 0xE0 && p[0] && p[1]) {
            cp = ((cp & 0x0F) << 12) | ((p[0] & 0x3F) << 6) | (p[1] & 0x3F);
            p += 2;
        } else if (cp >= 0xC0 && p[0]) {
            cp = ((cp & 0x1F) << 6) | (p[0] & 0x3F);
            p += 1;
        }
        tmp[o++] = (uint16_t)cp;
    }
    tmp[o++] = 0;
    uint64_t va = mew_vm_heap_alloc(vm, o * 2, false);
    if (va) mew_vm_write(vm, va, tmp, o * 2);
    free(tmp);
    return va;
}

static char *mew_strdup_c11(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

/* ---------- HLE Stub Registration ---------- */
uint64_t mew_vm_register_hle(MewVm *vm, const char *name, MewHleFn fn, void *userdata) {
    if (!vm || !fn) return 0;
    mew_vm_lock(vm);
    /* Reuse existing entry if exact same name+fn+userdata already registered */
    for (uint32_t i = 0; i < vm->hle_count; ++i) {
        if (vm->hle[i].fn == fn && vm->hle[i].userdata == userdata &&
            name && vm->hle[i].name && strcmp(vm->hle[i].name, name) == 0) {
            uint64_t va = vm->hle[i].stub_va;
            mew_vm_unlock(vm);
            return va;
        }
    }
    if (vm->hle_count >= MEW_MAX_HLE_FUNCS) {
        mew_vm_unlock(vm);
        return 0;
    }
    uint32_t id = vm->hle_count++;
    uint64_t stub_va = MEW_VA_HLE_BASE + (uint64_t)id * 16ULL;
    vm->hle[id].fn = fn;
    vm->hle[id].userdata = userdata;
    vm->hle[id].name = mew_strdup_c11(name ? name : "hle_anon");
    vm->hle[id].stub_va = stub_va;

    /* Emit 5-byte HLE stub: 0F 0B <id16_lo> <id16_hi> C3 (UD2 + imm16 + RET) */
    uint8_t stub[16];
    memset(stub, 0xCC, sizeof(stub));
    stub[0] = 0x0F;
    stub[1] = 0x0B;
    stub[2] = (uint8_t)(id & 0xFF);
    stub[3] = (uint8_t)((id >> 8) & 0xFF);
    stub[4] = 0xC3; /* RET */
    mew_vm_write(vm, stub_va, stub, sizeof(stub));
    mew_vm_unlock(vm);
    return stub_va;
}

/* ---------- PE64 Loader for Mewgenics.exe ---------- */
static uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

bool mew_vm_load_exe(MewVm *vm, const char *exe_path) {
    if (!vm || !exe_path) return false;
    FILE *fp = fopen(exe_path, "rb");
    if (!fp) {
        mew_vm_log(vm, "[pe] Failed to open %s", exe_path);
        return false;
    }
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (fsz < 0x400) { fclose(fp); return false; }
    uint8_t *raw = (uint8_t *)malloc((size_t)fsz);
    if (!raw) { fclose(fp); return false; }
    if (fread(raw, 1, (size_t)fsz, fp) != (size_t)fsz) { free(raw); fclose(fp); return false; }
    fclose(fp);

    if (raw[0] != 'M' || raw[1] != 'Z') { free(raw); return false; }
    uint32_t lfanew = rd32(raw + 0x3C);
    if (lfanew + 0x108 > (uint32_t)fsz || memcmp(raw + lfanew, "PE\0\0", 4) != 0) {
        free(raw); return false;
    }
    uint16_t machine = rd16(raw + lfanew + 4);
    uint16_t nsec    = rd16(raw + lfanew + 6);
    uint16_t opt_sz  = rd16(raw + lfanew + 20);
    if (machine != 0x8664) {
        mew_vm_log(vm, "[pe] Not x86_64 PE (machine=0x%x)", machine);
        free(raw); return false;
    }

    const uint8_t *opt = raw + lfanew + 24;
    if (rd16(opt) != 0x020B) { free(raw); return false; } /* PE32+ */
    uint32_t entry_rva  = rd32(opt + 16);
    uint64_t image_base = rd64(opt + 24);
    uint32_t image_size = rd32(opt + 56);
    uint32_t hdr_size   = rd32(opt + 60);
    uint32_t num_dirs   = rd32(opt + 108);

    uint8_t *exe_host = NULL;
    if (!mew_vm_map_contiguous_at(vm, image_base, image_size, &exe_host)) {
        mew_vm_log(vm, "[pe] Failed to map image at 0x%llx (size=0x%x)",
                   (unsigned long long)image_base, image_size);
        free(raw); return false;
    }
    vm->exe_host = exe_host;
    vm->exe_host_size = align_up_64k(image_size);
    /* Copy PE headers */
    mew_vm_write(vm, image_base, raw, hdr_size < (uint32_t)fsz ? hdr_size : (uint32_t)fsz);

    /* Copy sections */
    const uint8_t *sec = opt + opt_sz;
    for (uint16_t i = 0; i < nsec; ++i) {
        const uint8_t *s = sec + i * 40;
        uint32_t va   = rd32(s + 12);
        uint32_t rsz  = rd32(s + 16);
        uint32_t roff = rd32(s + 20);
        if (rsz > 0 && roff + rsz <= (uint32_t)fsz) {
            mew_vm_write(vm, image_base + va, raw + roff, rsz);
        }
    }

    vm->exe_base  = image_base;
    vm->exe_size  = image_size;
    vm->exe_entry = image_base + entry_rva;
    snprintf(vm->exe_host_path, sizeof(vm->exe_host_path), "%s", exe_path);

    /* Store ImageBase in PEB+0x10 */
    mew_vm_write(vm, MEW_VA_TEB_BASE + 0x10, &image_base, 8);

    /* Data directories */
    const uint8_t *dirs = opt + 112;
    /* 0: Export Directory -> Hook SDL_* & FAudio*! */
    uint32_t exp_rva = (num_dirs > 0) ? rd32(dirs + 0 * 8) : 0;
    uint32_t imp_rva = (num_dirs > 1) ? rd32(dirs + 1 * 8) : 0;
    uint32_t exc_rva = (num_dirs > 3) ? rd32(dirs + 3 * 8) : 0;
    uint32_t exc_sz  = (num_dirs > 3) ? rd32(dirs + 3 * 8 + 4) : 0;
    uint32_t tls_rva = (num_dirs > 9) ? rd32(dirs + 9 * 8) : 0;

    vm->pdata_rva  = exc_rva;
    vm->pdata_size = exc_sz;

    /* Parse TLS directory */
    if (tls_rva) {
        uint64_t tls_va = image_base + tls_rva;
        mew_vm_read(vm, tls_va + 0,  &vm->tls_raw_start, 8);
        mew_vm_read(vm, tls_va + 8,  &vm->tls_raw_end, 8);
        mew_vm_read(vm, tls_va + 16, &vm->tls_index_va, 8);
        mew_vm_read(vm, tls_va + 24, &vm->tls_callbacks_va, 8);
        uint32_t idx0 = 0;
        if (vm->tls_index_va) mew_vm_write(vm, vm->tls_index_va, &idx0, 4);
    }

    /* Resolve Import Address Table (IAT) */
    uint32_t iat_total = 0;
    if (imp_rva) {
        uint64_t desc_va = image_base + imp_rva;
        for (;;) {
            uint32_t desc[5];
            if (!mew_vm_read(vm, desc_va, desc, sizeof(desc))) break;
            if (desc[0] == 0 && desc[3] == 0 && desc[4] == 0) break;
            char dll_name[128] = {0};
            mew_vm_read_cstr(vm, image_base + desc[3], dll_name, sizeof(dll_name));
            uint64_t ilt_va = image_base + (desc[0] ? desc[0] : desc[4]);
            uint64_t iat_va = image_base + desc[4];
            for (uint32_t k = 0; ; ++k) {
                uint64_t thunk = 0;
                if (!mew_vm_read(vm, ilt_va + k * 8ULL, &thunk, 8) || thunk == 0) break;
                char fn_name[192] = {0};
                if (thunk & (1ULL << 63)) {
                    snprintf(fn_name, sizeof(fn_name), "#%u", (unsigned)(thunk & 0xFFFF));
                } else {
                    mew_vm_read_cstr(vm, image_base + (thunk & 0x7FFFFFFFULL) + 2, fn_name, sizeof(fn_name));
                }
                uint64_t stub_va = mew_win32_resolve_import(vm, dll_name, fn_name);
                mew_vm_write(vm, iat_va + k * 8ULL, &stub_va, 8);
                iat_total++;
            }
            desc_va += 20;
        }
    }

    /* Hook Exported SDL_* (dynapi thunks) & FAudio* functions directly to native HLE! */
    uint32_t exp_hooked = 0;
    if (exp_rva) {
        uint32_t ed[10];
        if (mew_vm_read(vm, image_base + exp_rva, ed, sizeof(ed))) {
            uint32_t num_names = ed[6];
            uint64_t fn_tbl  = image_base + ed[7];
            uint64_t nm_tbl  = image_base + ed[8];
            uint64_t ord_tbl = image_base + ed[9];
            for (uint32_t i = 0; i < num_names; ++i) {
                uint32_t name_rva = 0, fn_rva = 0;
                uint16_t ord = 0;
                mew_vm_read(vm, nm_tbl + i * 4ULL, &name_rva, 4);
                mew_vm_read(vm, ord_tbl + i * 2ULL, &ord, 2);
                mew_vm_read(vm, fn_tbl + ord * 4ULL, &fn_rva, 4);
                char exp_name[192] = {0};
                mew_vm_read_cstr(vm, image_base + name_rva, exp_name, sizeof(exp_name));

                uint64_t hle_stub = mew_sdl_gl_resolve_export(vm, exp_name);
                if (hle_stub) {
                    uint64_t fn_va = image_base + fn_rva;
                    /* Check if it's an SDL3 dynapi thunk: FF 25 <disp32> (jmp [rip+disp]) */
                    uint8_t b[6] = {0};
                    mew_vm_read(vm, fn_va, b, 6);
                    if (b[0] == 0xFF && b[1] == 0x25) {
                        int32_t disp = (int32_t)rd32(b + 2);
                        uint64_t ptr_va = fn_va + 6 + (int64_t)disp;
                        /* Patch the .data pointer directly! Super clean! */
                        mew_vm_write(vm, ptr_va, &hle_stub, 8);
                    } else {
                        /* Direct function (e.g. FAudio*): patch first 5 bytes with UD2+id+RET! */
                        uint8_t stub5[5];
                        mew_vm_read(vm, hle_stub, stub5, 5);
                        mew_vm_write(vm, fn_va, stub5, 5);
                    }
                    exp_hooked++;
                }
            }
        }
    }

    mew_vm_log(vm, "[pe] Loaded %s at 0x%llx (size=0x%x, entry=0x%llx, IAT=%u, SDL/FAudio hooked=%u)",
               exe_path, (unsigned long long)image_base, image_size,
               (unsigned long long)vm->exe_entry, iat_total, exp_hooked);
    free(raw);
    return true;
}

/* ---------- Thread Initialization & Teardown (Stack + Win64 TEB + TLS) ---------- */
static bool cpu_init_common(MewVm *vm, MewCpu *cpu, uint64_t start_rip, uint64_t arg_rcx, uint64_t stack_sz) {
    if (!vm || !cpu) return false;
    memset(cpu, 0, sizeof(*cpu));

    /* Allocate contiguous stack & TEB from recyclable page allocator (zero TLB lookups on stack!) */
    uint8_t *stack_host = NULL;
    uint64_t stack_low = mew_vm_alloc_contiguous_pages(vm, stack_sz, &stack_host);
    uint64_t teb_va    = mew_vm_alloc_pages(vm, MEW_VM_PAGE_SIZE, 3);
    if (!stack_low || !stack_host || !teb_va) {
        if (stack_low) mew_vm_free_pages(vm, stack_low);
        if (teb_va) mew_vm_free_pages(vm, teb_va);
        return false;
    }

    mew_vm_lock(vm);
    static uint32_t g_next_tid = 1001;
    uint32_t tid = g_next_tid++;
    mew_vm_unlock(vm);

    uint64_t stack_top = stack_low + stack_sz - 0x100;
    /* Place return sentinel at [RSP] so returning from top-level thread halts cleanly */
    uint64_t ret_sentinel = 0x0000DEAD00000000ULL;
    mew_vm_write(vm, stack_top, &ret_sentinel, 8);

    /* Populate Win64 TEB fields */
    uint64_t peb_va = MEW_VA_TEB_BASE;
    uint64_t pid = 4242;
    uint64_t tid64 = tid;
    uint64_t seh_end = 0xFFFFFFFFFFFFFFFFULL;
    mew_vm_write(vm, teb_va + 0x00, &seh_end, 8);
    mew_vm_write(vm, teb_va + 0x08, &stack_top, 8);
    mew_vm_write(vm, teb_va + 0x10, &stack_low, 8);
    mew_vm_write(vm, teb_va + 0x30, &teb_va, 8);   /* Self = NtCurrentTeb() */
    mew_vm_write(vm, teb_va + 0x40, &pid, 8);
    mew_vm_write(vm, teb_va + 0x48, &tid64, 8);
    mew_vm_write(vm, teb_va + 0x60, &peb_va, 8);   /* PEB */

    /* Copy PE TLS template into TEB+0x4000 and point GS:[0x58] (TLS array) -> TEB+0x3F00 -> TEB+0x4000 */
    uint64_t tls_array_va = teb_va + 0x3F00;
    uint64_t tls_data_va  = teb_va + 0x4000;
    if (vm->tls_raw_start && vm->tls_raw_end > vm->tls_raw_start) {
        size_t tsz = (size_t)(vm->tls_raw_end - vm->tls_raw_start);
        if (tsz > 0xB000) tsz = 0xB000;
        uint8_t *tmp = (uint8_t *)malloc(tsz);
        if (tmp) {
            mew_vm_read(vm, vm->tls_raw_start, tmp, tsz);
            mew_vm_write(vm, tls_data_va, tmp, tsz);
            free(tmp);
        }
    }
    mew_vm_write(vm, tls_array_va, &tls_data_va, 8);
    mew_vm_write(vm, teb_va + 0x58, &tls_array_va, 8);

    cpu->gpr[MEW_RSP] = stack_top;
    cpu->gpr[MEW_RCX] = arg_rcx;
    cpu->rip          = start_rip;
    cpu->rflags       = 0x202;
    cpu->mxcsr        = 0x1F80;
    cpu->gs_base      = teb_va;
    cpu->stack_host   = stack_host;
    cpu->stack_low    = stack_low;
    cpu->stack_size   = stack_sz;
    cpu->thread_id    = tid;
    cpu->tlb_epoch    = __atomic_load_n(&vm->tlb_epoch, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < MEW_CPU_TLB_SIZE; ++i) {
        cpu->tlb[i].tag = ~0ULL;
        cpu->tlb[i].ptr = NULL;
    }
    return true;
}

bool mew_cpu_init_thread(MewVm *vm, MewCpu *cpu, uint64_t start_rip, uint64_t arg_rcx) {
    return cpu_init_common(vm, cpu, start_rip, arg_rcx, 4ULL << 20);
}

bool mew_cpu_init_worker(MewVm *vm, MewCpu *cpu, uint64_t start_rip, uint64_t arg_rcx) {
    return cpu_init_common(vm, cpu, start_rip, arg_rcx, 1ULL << 20);
}

void mew_cpu_destroy_thread(MewVm *vm, MewCpu *cpu) {
    if (!vm || !cpu) return;
    if (cpu->stack_low) {
        mew_vm_free_pages(vm, cpu->stack_low);
        cpu->stack_low = 0;
    }
    if (cpu->gs_base) {
        mew_vm_free_pages(vm, cpu->gs_base);
        cpu->gs_base = 0;
    }
}
