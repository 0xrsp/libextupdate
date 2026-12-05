// SHA256SUMS-style manifests: parsing and path checks.
#include "internal.h"
#include "zc/hashmap.h"
#include "zc/pathsafe.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

bool fail(char* err, u32 cap, const char* fmt, ...) PRINTF_FMT(3, 4);
bool fail(char* err, u32 cap, const char* fmt, ...) {
    if (err && cap) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, cap, fmt, ap);
        va_end(ap);
    }
    return false;
}

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c == '\\' ? '/' : c; }

u64 hash_ci(const char* s, u32 n) {
    char buf[EXTUP_PATH_MAX];
    if (n > sizeof(buf)) n = sizeof(buf);
    for (u32 i = 0; i < n; ++i) buf[i] = lower(s[i]);
    return hash64(buf, n);
}

}  // namespace

bool hex_to_sha(const char* hex, u8 out[SHA_SIZE]) {
    for (u32 i = 0; i < SHA_SIZE; ++i) {
        const int hi = hexval(hex[2 * i]);
        if (hi < 0) return false;
        const int lo = hexval(hex[2 * i + 1]);
        if (lo < 0) return false;
        out[i] = (u8)(hi << 4 | lo);
    }
    return hexval(hex[64]) < 0;
}

void sha_to_hex(const u8 sha[SHA_SIZE], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    for (u32 i = 0; i < SHA_SIZE; ++i) {
        out[2 * i] = digits[sha[i] >> 4];
        out[2 * i + 1] = digits[sha[i] & 15];
    }
    out[64] = 0;
}

bool path_ieq(const char* a, const char* b) {
    for (; *a && *b; ++a, ++b)
        if (lower(*a) != lower(*b)) return false;
    return *a == *b;
}

bool extup_rel_ok(const char* rel) {
    const size_t n = strlen(rel);
    if (!n || n >= EXTUP_PATH_MAX || rel[n - 1] == '/' || !path_rel_safe(rel)) return false;
    const char* c = rel;
    while (*c) {
        const char* e = c;
        while (*e && *e != '/') ++e;
        const size_t len = (size_t)(e - c);
        if (len == sizeof(EXTUP_DIR) - 1 && _strnicmp(c, EXTUP_DIR, len) == 0) return false;
        c = *e ? e + 1 : e;
    }
    return true;
}

void manifest_free(Manifest* m) {
    vec_free(&m->files);
    vec_free(&m->strs);
}

bool manifest_parse(const char* text, u32 len, Manifest* m, char* err, u32 cap) {
    *m = {};
    HashMap files = {}, dirs = {};      // case-insensitive path hashes (values: entry index; verified below)
    bool ok = true;
    u32 line_no = 0;
    char path[EXTUP_PATH_MAX];
    for (u32 pos = 0; pos < len && ok;) {
        u32 end = pos;
        while (end < len && text[end] != '\n') ++end;
        const char* line = text + pos;
        u32 n = end - pos;
        pos = end + 1;
        ++line_no;
        if (n && line[n - 1] == '\r') --n;
        if (line_no == 1 && n >= 3 && memcmp(line, "\xEF\xBB\xBF", 3) == 0) line += 3, n -= 3;     // BOM
        u32 lead = 0;
        while (lead < n && (line[lead] == ' ' || line[lead] == '\t')) ++lead;
        if (lead == n || line[lead] == '#') continue;
        if (lead || n < 67 || line[64] != ' ' || (line[65] != ' ' && line[65] != '*')) {
            ok = fail(err, cap, "manifest line %u: expected \"<sha256>  <path>\"", line_no);
            break;
        }
        char hex[65];
        memcpy(hex, line, 64);
        hex[64] = 0;
        ManifestEntry e = {};
        if (!hex_to_sha(hex, e.sha)) {
            ok = fail(err, cap, "manifest line %u: bad SHA-256", line_no);
            break;
        }
        const char* p = line + 66;
        u32 plen = n - 66;
        if (plen >= 2 && p[0] == '.' && (p[1] == '/' || p[1] == '\\')) p += 2, plen -= 2;
        if (plen == 0 || plen >= sizeof(path) || memchr(p, 0, plen)) {
            ok = fail(err, cap, "manifest line %u: bad path", line_no);
            break;
        }
        for (u32 i = 0; i < plen; ++i) path[i] = p[i] == '\\' ? '/' : p[i];
        path[plen] = 0;
        if (!extup_rel_ok(path)) {
            ok = fail(err, cap, "manifest line %u: unsafe path \"%.200s\"", line_no, path);
            break;
        }
        if (m->files.count >= EXTUP_MAX_FILES) {
            ok = fail(err, cap, "manifest: more than %u files", EXTUP_MAX_FILES);
            break;
        }
        // Duplicates (case-insensitive), and a file that is also another entry's folder.
        const u64 h = hash_ci(path, plen);
        u32 other;
        if (hm_get(&files, h, &other) && path_ieq(mf_path(m, &m->files.data[other]), path)) {
            ok = fail(err, cap, "manifest line %u: \"%.200s\" listed twice", line_no, path);
            break;
        }
        if (hm_get(&dirs, h, &other)) {
            ok = fail(err, cap, "manifest line %u: \"%.200s\" is also a folder", line_no, path);
            break;
        }
        for (u32 i = 0; i < plen; ++i) {
            if (path[i] != '/') continue;
            const u64 dh = hash_ci(path, i);
            if (hm_get(&files, dh, &other) && strlen(mf_path(m, &m->files.data[other])) == i &&
                _strnicmp(mf_path(m, &m->files.data[other]), path, i) == 0) {
                ok = fail(err, cap, "manifest line %u: \"%.200s\" is inside a file", line_no, path);
                break;
            }
            if (!hm_put(&dirs, dh, 0)) ok = fail(err, cap, "out of memory");
        }
        if (!ok) break;
        e.path = m->strs.count;
        if (!vec_append(&m->strs, path, plen + 1) || !hm_put(&files, h, m->files.count) || !vec_push(&m->files, e))
            ok = fail(err, cap, "out of memory");
    }
    hm_free(&files);
    hm_free(&dirs);
    if (ok && !m->files.count) ok = fail(err, cap, "manifest lists no files");
    if (!ok) manifest_free(m);
    return ok;
}
