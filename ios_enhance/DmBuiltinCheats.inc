// Generic data-driven built-in iOS cheats (trampoline toggles + live heap pointer actions).
// Included inside dm/host/hle_cheats.c right after peek() / where_get().
// Reads <DM_APP_DM>/builtin_cheats.json (or <Bundle>/dm/builtin_cheats.json) at dm_cheats_init(),
// plus automatically supports legacy MHRise 16.0.2 signed combat trampolines.

#define BI_MAX_ITEMS 32
#define BI_MAX_OFFS  8

typedef struct {
    char name[96];
    char section[64];
    char note[128];
    int kind;              // 0 = trampoline bitmask toggle, 1 = one-shot heap pointer write
    uint32_t mask;         // for kind == 0
    uint64_t main_off;     // for kind == 1
    uint64_t offs[BI_MAX_OFFS];
    int noffs;
    int val_size;          // 1, 2, 4, or 8
    uint64_t val;          // value to write
} bi_cheat_t;

static bi_cheat_t g_bi[BI_MAX_ITEMS];
static int g_nbi = 0;
static _Atomic(_Atomic unsigned *) g_bi_word = NULL;
static uint32_t g_bi_allowed_mask = 0;

// Tiny self-contained JSON helpers (only parses our own simple builtin_cheats.json)
static const char *bi_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}
static const char *bi_parse_str(const char *p, char *out, size_t cap) {
    p = bi_skip_ws(p);
    if (*p != '"') return NULL;
    p++;
    size_t n = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) p++;
        if (n + 1 < cap) out[n++] = *p;
        p++;
    }
    if (cap) out[n] = 0;
    return *p == '"' ? p + 1 : NULL;
}
static const char *bi_parse_u64(const char *p, uint64_t *out) {
    p = bi_skip_ws(p);
    char buf[64];
    if (*p == '"') {
        p = bi_parse_str(p, buf, sizeof buf);
        if (!p) return NULL;
        *out = strtoull(buf, NULL, 0);
        return p;
    }
    char *end = NULL;
    *out = strtoull(p, &end, 0);
    return end && end != p ? end : NULL;
}
static const char *bi_find_key(const char *start, const char *end, const char *key) {
    char pat[80];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    size_t plen = strlen(pat);
    for (const char *p = start; p + plen < end; p++) {
        if (memcmp(p, pat, plen) == 0) {
            const char *q = bi_skip_ws(p + plen);
            if (*q == ':') return bi_skip_ws(q + 1);
        }
    }
    return NULL;
}

static void bi_load_json_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0 || sz > 262144) { fclose(f); return; }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = 0;

    const module_t *m = g_main_mod;
    const char *end = buf + rd;

    // Optional build_id guard
    char want_bid[64] = {0};
    const char *kb = bi_find_key(buf, end, "build_id");
    if (kb) bi_parse_str(kb, want_bid, sizeof want_bid);
    if (want_bid[0] && (!m || strncasecmp(m->build_id, want_bid, strlen(want_bid)) != 0)) {
        free(buf);
        return;
    }

    // Optional trampoline word_off + verify_off + verify_insn
    uint64_t word_off = 0, verify_off = 0, verify_insn = 0;
    const char *kw = bi_find_key(buf, end, "word_off");
    if (kw) bi_parse_u64(kw, &word_off);
    const char *kv = bi_find_key(buf, end, "verify_off");
    if (kv) bi_parse_u64(kv, &verify_off);
    const char *ki = bi_find_key(buf, end, "verify_insn");
    if (ki) bi_parse_u64(ki, &verify_insn);

    int tramp_ok = 0;
    if (m && m->base && word_off && word_off + sizeof(unsigned) <= m->size) {
        tramp_ok = 1;
        if (verify_off && verify_insn && verify_off + 4 <= m->size) {
            uint32_t actual = 0;
            memcpy(&actual, m->base + verify_off, sizeof actual);
            if (actual != (uint32_t)verify_insn) tramp_ok = 0;
        }
        if (tramp_ok) {
            _Atomic unsigned *bits = (_Atomic unsigned *)(m->base + word_off);
            atomic_store(bits, 0);
            atomic_store(&g_bi_word, bits);
        }
    }

    // Parse "items": [ { ... }, ... ]
    const char *items = bi_find_key(buf, end, "items");
    if (items && *items == '[') {
        const char *p = items + 1;
        while (p < end && g_nbi < BI_MAX_ITEMS) {
            p = bi_skip_ws(p);
            if (*p == ']' || !*p) break;
            if (*p != '{') { p++; continue; }
            const char *obj_s = p;
            int depth = 0, in_s = 0;
            while (p < end) {
                if (*p == '"' && (p == obj_s || p[-1] != '\\')) in_s = !in_s;
                else if (!in_s) {
                    if (*p == '{') depth++;
                    else if (*p == '}') { depth--; if (depth == 0) { p++; break; } }
                }
                p++;
            }
            const char *obj_e = p;
            bi_cheat_t it;
            memset(&it, 0, sizeof it);
            it.val_size = 4;
            const char *v;
            if ((v = bi_find_key(obj_s, obj_e, "name"))) bi_parse_str(v, it.name, sizeof it.name);
            if ((v = bi_find_key(obj_s, obj_e, "section"))) bi_parse_str(v, it.section, sizeof it.section);
            if ((v = bi_find_key(obj_s, obj_e, "note"))) bi_parse_str(v, it.note, sizeof it.note);
            char kind_s[32] = {0};
            if ((v = bi_find_key(obj_s, obj_e, "kind"))) bi_parse_str(v, kind_s, sizeof kind_s);
            if (!strcmp(kind_s, "action")) {
                it.kind = 1;
                if ((v = bi_find_key(obj_s, obj_e, "main_off"))) bi_parse_u64(v, &it.main_off);
                uint64_t vsz = 4;
                if ((v = bi_find_key(obj_s, obj_e, "size"))) bi_parse_u64(v, &vsz);
                it.val_size = (vsz == 1 || vsz == 2 || vsz == 4 || vsz == 8) ? (int)vsz : 4;
                if ((v = bi_find_key(obj_s, obj_e, "value"))) bi_parse_u64(v, &it.val);
                if ((v = bi_find_key(obj_s, obj_e, "offsets")) && *v == '[') {
                    const char *q = v + 1;
                    while (q < obj_e && it.noffs < BI_MAX_OFFS) {
                        q = bi_skip_ws(q);
                        if (*q == ']' || !*q) break;
                        if (*q == ',') { q++; continue; }
                        uint64_t off_v = 0;
                        const char *nq = bi_parse_u64(q, &off_v);
                        if (!nq) break;
                        it.offs[it.noffs++] = off_v;
                        q = nq;
                    }
                }
                if (it.name[0] && it.main_off) g_bi[g_nbi++] = it;
            } else {
                it.kind = 0;
                uint64_t msk = 0;
                if ((v = bi_find_key(obj_s, obj_e, "mask"))) bi_parse_u64(v, &msk);
                it.mask = (uint32_t)msk;
                if (tramp_ok && it.name[0] && it.mask) {
                    g_bi_allowed_mask |= it.mask;
                    g_bi[g_nbi++] = it;
                }
            }
        }
    }

    free(buf);
    if (g_nbi > 0) LOG("cheats: loaded %d built-in iOS cheat(s) from %s (tramp=%d)", g_nbi, path, tramp_ok);
}

static void bi_cheats_init(void) {
    g_nbi = 0;
    g_bi_allowed_mask = 0;
    atomic_store(&g_bi_word, NULL);
    const char *dm_dir = getenv("DM_APP_DM");
    char path[1200];
    if (dm_dir && dm_dir[0]) {
        snprintf(path, sizeof path, "%s/builtin_cheats.json", dm_dir);
        bi_load_json_file(path);
    }
    if (g_nbi == 0) {
        const char *res_bi = getenv("DM_BUILTIN_CHEATS_JSON");
        if (res_bi && res_bi[0]) bi_load_json_file(res_bi);
    }
}

static void bi_cheats_clear_all(void) {
    _Atomic unsigned *bits = atomic_load(&g_bi_word);
    if (bits) atomic_store(bits, 0);
}

int dm_builtin_cheats_count(void) { return g_nbi; }
const char *dm_builtin_cheat_name(int i) { return (i >= 0 && i < g_nbi) ? g_bi[i].name : ""; }
const char *dm_builtin_cheat_section(int i) { return (i >= 0 && i < g_nbi) ? g_bi[i].section : ""; }
const char *dm_builtin_cheat_note(int i) { return (i >= 0 && i < g_nbi) ? g_bi[i].note : ""; }
int dm_builtin_cheat_kind(int i) { return (i >= 0 && i < g_nbi) ? g_bi[i].kind : -1; }
int dm_builtin_cheat_on(int i) {
    if (i < 0 || i >= g_nbi || g_bi[i].kind != 0) return 0;
    _Atomic unsigned *bits = atomic_load(&g_bi_word);
    if (!bits || !atomic_load(&g_master)) return 0;
    return (atomic_load(bits) & g_bi[i].mask) != 0 ? 1 : 0;
}

int dm_builtin_cheat_trigger(int i) {
    if (i < 0 || i >= g_nbi) return -1;
    pthread_mutex_lock(&g_lock);
    int rc = -1;
    if (!atomic_load(&g_master)) { pthread_mutex_unlock(&g_lock); return -1; }
    if (g_bi[i].kind == 0) {
        _Atomic unsigned *bits = atomic_load(&g_bi_word);
        if (bits && (g_bi[i].mask & g_bi_allowed_mask)) {
            atomic_fetch_xor(bits, g_bi[i].mask);
            rc = 0;
        }
    } else if (g_bi[i].kind == 1 && g_main_mod && g_main_mod->base) {
        uint64_t ptr = 0;
        where_t region;
        if (!peek((uint64_t)(uintptr_t)g_main_mod->base + g_bi[i].main_off, 8, &ptr) && ptr) {
            int ok = 1;
            for (int k = 0; k + 1 < g_bi[i].noffs; k++) {
                uint64_t next = 0;
                if (ptr > UINT64_MAX - g_bi[i].offs[k] ||
                    where_get(ptr + g_bi[i].offs[k], 8, &region) ||
                    peek(ptr + g_bi[i].offs[k], 8, &next) || !next) { ok = 0; break; }
                ptr = next;
            }
            if (ok && g_bi[i].noffs > 0) {
                uint64_t final_off = g_bi[i].offs[g_bi[i].noffs - 1];
                if (ptr <= UINT64_MAX - final_off &&
                    !where_get(ptr + final_off, (size_t)g_bi[i].val_size, &region) &&
                    region.kind == WH_HEAP) {
                    uint64_t val = g_bi[i].val;
                    rc = dm_guest_heap_write(ptr + final_off, &val, (size_t)g_bi[i].val_size);
                }
            }
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}
