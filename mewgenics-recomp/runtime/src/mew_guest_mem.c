/*
 * mew_guest_mem.c — Preserved x86_64 Guest Virtual Memory & PE64 Image Mirror
 */
#include "mew_recomp_runtime.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

void mew_mem_init(MewGuestMem *mem) {
    memset(mem, 0, sizeof(*mem));
    mem->heap_cursor = MEW_GUEST_HEAP_BASE;
    mem->mod_base_cursor = MEW_GUEST_MOD_BASE;
    /* Map 8 MB guest heap + 1 MB guest stack by default */
    mew_mem_map(mem, MEW_GUEST_HEAP_BASE, 8 * 1024 * 1024, 3, "guest_heap");
    mew_mem_map(mem, MEW_GUEST_STACK_BASE, 1 * 1024 * 1024, 3, "guest_stack");
}

void mew_mem_destroy(MewGuestMem *mem) {
    for (int i = 0; i < mem->region_count; i++) {
        free(mem->regions[i].host_ptr);
        mem->regions[i].host_ptr = NULL;
    }
    mem->region_count = 0;
}

int mew_mem_map(MewGuestMem *mem, uint64_t guest_base, uint64_t size, uint32_t prot, const char *label) {
    if (mem->region_count >= MEW_MAX_REGIONS || size == 0) return -1;
    uint8_t *buf = (uint8_t *)calloc(1, (size_t)size);
    if (!buf) return -2;
    MewMemRegion *r = &mem->regions[mem->region_count++];
    r->guest_base = guest_base;
    r->size = size;
    r->host_ptr = buf;
    r->prot = prot;
    snprintf(r->label, sizeof(r->label), "%s", label ? label : "anon");
    return mem->region_count - 1;
}

uint8_t *mew_mem_translate(MewGuestMem *mem, uint64_t guest_addr, size_t len, bool write) {
    if (!mem || len == 0) return NULL;
    for (int i = 0; i < mem->region_count; i++) {
        MewMemRegion *r = &mem->regions[i];
        if (guest_addr >= r->guest_base && guest_addr + len <= r->guest_base + r->size) {
            if (write && !(r->prot & 2)) return NULL;
            return r->host_ptr + (guest_addr - r->guest_base);
        }
    }
    return NULL;
}

uint64_t mew_mem_alloc_heap(MewGuestMem *mem, size_t size, size_t align) {
    if (align < 8) align = 8;
    uint64_t aligned = (mem->heap_cursor + (align - 1)) & ~((uint64_t)align - 1);
    if (!mew_mem_translate(mem, aligned, size, true)) return 0;
    mem->heap_cursor = aligned + size;
    return aligned;
}

bool mew_mem_read(MewGuestMem *mem, uint64_t addr, void *out, size_t len) {
    uint8_t *p = mew_mem_translate(mem, addr, len, false);
    if (!p) return false;
    memcpy(out, p, len);
    return true;
}

bool mew_mem_write(MewGuestMem *mem, uint64_t addr, const void *in, size_t len) {
    uint8_t *p = mew_mem_translate(mem, addr, len, true);
    if (!p) return false;
    memcpy(p, in, len);
    return true;
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

bool mew_mem_load_game_pe_mirror(MewGuestMem *mem, const uint8_t *pe_bytes, size_t pe_len) {
    if (!pe_bytes || pe_len < 0x100 || pe_bytes[0] != 'M' || pe_bytes[1] != 'Z') return false;
    uint32_t pe_off = rd32(pe_bytes + 0x3C);
    if (pe_off + 0x108 > pe_len || memcmp(pe_bytes + pe_off, "PE\0\0", 4) != 0) return false;
    uint16_t nsec = rd16(pe_bytes + pe_off + 6);
    uint16_t opt_sz = rd16(pe_bytes + pe_off + 20);
    uint64_t img_base = rd64(pe_bytes + pe_off + 24 + 24);
    uint32_t img_size = rd32(pe_bytes + pe_off + 24 + 56);
    uint32_t hdr_size = rd32(pe_bytes + pe_off + 24 + 60);

    if (img_size == 0 || img_size > 256 * 1024 * 1024) return false;
    int idx = mew_mem_map(mem, img_base, img_size, 7, "Mewgenics.exe");
    if (idx < 0) return false;

    uint8_t *dst = mem->regions[idx].host_ptr;
    size_t copy_hdr = hdr_size < pe_len ? hdr_size : pe_len;
    if (copy_hdr > img_size) copy_hdr = img_size;
    memcpy(dst, pe_bytes, copy_hdr);

    uint32_t sec_off = pe_off + 24 + opt_sz;
    for (uint16_t i = 0; i < nsec; i++) {
        uint32_t s = sec_off + i * 40;
        if (s + 40 > pe_len) break;
        uint32_t vs = rd32(pe_bytes + s + 8);
        uint32_t va = rd32(pe_bytes + s + 12);
        uint32_t rs = rd32(pe_bytes + s + 16);
        uint32_t rp = rd32(pe_bytes + s + 20);
        if (memcmp(pe_bytes + s, ".text", 5) == 0) {
            mem->game_text_rva = va;
            mem->game_text_size = vs > rs ? vs : rs;
        }
        if (rp < pe_len && va < img_size) {
            size_t n = rs;
            if (rp + n > pe_len) n = pe_len - rp;
            if (va + n > img_size) n = img_size - va;
            memcpy(dst + va, pe_bytes + rp, n);
        }
    }
    mem->game_image_base = img_base;
    mem->game_image_size = img_size;
    return true;
}
