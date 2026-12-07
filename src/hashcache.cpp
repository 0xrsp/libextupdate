// Hash cache of install folder files (internal.h): "<root>\.extupdate\hashes.txt", after a header line one
// "<sha256 hex> <size> <write time> <change time> <path>" line per file. Untrusted: bad lines are skipped.
#include "internal.h"
#include "zc/fileio.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace extup_detail {

u64 g_hash_cache_settle = 2ull * 10000000;

namespace {

constexpr u32 CACHE_MAX_BYTES = 32u << 20;
constexpr char CACHE_HEADER[] = "# extupdate hash cache v1\n";

// "<root>\.extupdate\hashes.txt"; `create` makes the working folder first. False when it isn't safe to use.
bool cache_path(const char* root, char* out, u32 cap, bool create) {
    char work[PATH_CAP];
    if (!path_join(work, sizeof(work), root, EXTUP_DIR) || (create && !dir_make(work)) || !dir_is_safe_real(root, work) ||
        !path_join(out, cap, work, "hashes.txt"))
        return false;
    return !path_is_reparse(out);
}

bool parse_u64(const char** p, const char* end, u64* out) {
    const char* s = *p;
    u64 v = 0;
    if (s >= end || *s < '0' || *s > '9') return false;
    for (; s < end && *s >= '0' && *s <= '9'; ++s) {
        const u64 d = (u64)(*s - '0');
        if (v > (~0ull - d) / 10) return false;
        v = v * 10 + d;
    }
    *p = s;
    *out = v;
    return true;
}

bool parse_line(const char* s, const char* end, HashCache* c) {
    if (end - s < 64 + 1) return false;
    char hex[65];
    memcpy(hex, s, 64);
    hex[64] = 0;
    HashCacheEntry e = {};
    if (!hex_to_sha(hex, e.sha) || s[64] != ' ') return false;
    s += 65;
    if (!parse_u64(&s, end, &e.stamp.size) || s >= end || *s++ != ' ') return false;
    if (!parse_u64(&s, end, &e.stamp.write_time) || s >= end || *s++ != ' ') return false;
    if (!parse_u64(&s, end, &e.stamp.change_time) || s >= end || *s++ != ' ') return false;
    const size_t n = (size_t)(end - s);
    char path[EXTUP_PATH_MAX];
    if (!n || n >= sizeof(path)) return false;
    memcpy(path, s, n);
    path[n] = 0;
    if (!extup_rel_ok(path)) return false;
    e.path = c->strs.count;
    return vec_append(&c->strs, path, (u32)n + 1) && vec_push(&c->old, e);
}

int cmp_entry(void* ctx, const void* a, const void* b) {
    const char* strs = (const char*)ctx;
    return path_cmp_ci(strs + ((const HashCacheEntry*)a)->path, strs + ((const HashCacheEntry*)b)->path);
}

const HashCacheEntry* find(const HashCache* c, const char* rel) {
    u32 lo = 0, hi = c->old.count;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        const int r = path_cmp_ci(c->strs.data + c->old.data[mid].path, rel);
        if (r == 0) return &c->old.data[mid];
        if (r < 0) lo = mid + 1;
        else hi = mid;
    }
    return nullptr;
}

bool same_stamp(const FileStamp* a, const FileStamp* b) {
    return a->size == b->size && a->write_time == b->write_time && a->change_time == b->change_time;
}

// Not changed in the last g_hash_cache_settle ticks (a future time, e.g. after a clock change, isn't settled).
bool settled(const FileStamp* s) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    const u64 now = (u64)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    const u64 t = s->change_time > s->write_time ? s->change_time : s->write_time;
    return t <= now && now - t >= g_hash_cache_settle;
}

void record(HashCache* c, const char* rel, const FileStamp* s, const u8 sha[SHA_SIZE]) {
    if (c->cur.count >= EXTUP_MAX_FILES) return;
    HashCacheEntry e = {};
    e.path = c->strs.count;
    e.stamp = *s;
    memcpy(e.sha, sha, SHA_SIZE);
    if (vec_append(&c->strs, rel, (u32)strlen(rel) + 1)) vec_push(&c->cur, e);
}

}  // namespace

void hash_cache_load(const char* root, HashCache* c) {
    hash_cache_free(c);
    char path[PATH_CAP];
    if (!cache_path(root, path, sizeof(path), false)) return;
    u32 len = 0;
    char* text = file_read_all(path, CACHE_MAX_BYTES, &len);
    if (!text) return;
    const char* end = text + len;
    const u32 hlen = (u32)sizeof(CACHE_HEADER) - 1;
    if (len >= hlen && memcmp(text, CACHE_HEADER, hlen) == 0) {
        for (const char* s = text + hlen; s < end && c->old.count < EXTUP_MAX_FILES;) {
            const char* nl = (const char*)memchr(s, '\n', (size_t)(end - s));
            const char* line_end = nl ? nl : end;
            const char* e = line_end > s && line_end[-1] == '\r' ? line_end - 1 : line_end;
            parse_line(s, e, c);
            s = nl ? nl + 1 : end;
        }
    }
    free(text);
    if (c->old.count > 1) qsort_s(c->old.data, c->old.count, sizeof(HashCacheEntry), cmp_entry, c->strs.data);
}

u8 hash_cache_sha256(HashCache* c, const char* rel, const char* path, u8 sha[SHA_SIZE], const std::atomic<bool>* cancel) {
    void* h = nullptr;
    const u8 opened = file_open_regular(path, &h);
    if (opened != FH_OK) return opened;
    FileStamp before = {};
    const bool stamped = file_stamp(h, &before) && (before.write_time || before.change_time);
    const HashCacheEntry* hit = stamped ? find(c, rel) : nullptr;
    if (hit && same_stamp(&hit->stamp, &before)) {
        file_close(h);
        memcpy(sha, hit->sha, SHA_SIZE);
        record(c, rel, &before, sha);
        return FH_OK;
    }
    const u8 result = file_sha256_handle(h, sha, nullptr, cancel);
    FileStamp after = {};
    const bool stable = result == FH_OK && stamped && file_stamp(h, &after) && same_stamp(&before, &after) &&
                        settled(&before);
    file_close(h);
    c->dirty = true;
    if (stable) record(c, rel, &before, sha);
    return result;
}

void hash_cache_save(const char* root, const HashCache* c) {
    if (!c->dirty && c->cur.count == c->old.count) return;
    Vec<char> text = {};
    bool ok = vec_append(&text, CACHE_HEADER, (u32)sizeof(CACHE_HEADER) - 1);
    for (u32 i = 0; i < c->cur.count && ok; ++i) {
        const HashCacheEntry* e = &c->cur.data[i];
        char hex[65], line[64 + 3 * 21 + EXTUP_PATH_MAX + 2];
        sha_to_hex(e->sha, hex);
        const int n = snprintf(line, sizeof(line), "%s %llu %llu %llu %s\n", hex, (unsigned long long)e->stamp.size,
                               (unsigned long long)e->stamp.write_time, (unsigned long long)e->stamp.change_time,
                               c->strs.data + e->path);
        if (n > 0 && (size_t)n < sizeof(line)) ok = vec_append(&text, line, (u32)n);     // a path too long: not cached
    }
    char path[PATH_CAP];
    if (ok && cache_path(root, path, sizeof(path), true))
        file_write_atomic_ex(path, text.data, text.count, ATOMIC_CREATE_DIRS, nullptr, 0);
    vec_free(&text);
}

void hash_cache_free(HashCache* c) {
    vec_free(&c->old);
    vec_free(&c->cur);
    vec_free(&c->strs);
    *c = {};
}

}  // namespace extup_detail
