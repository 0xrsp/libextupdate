// SHA256SUMS-style manifests: parsing, NTFS-aware path checks and O(N log N) collision-free disjointness verification.
#include "internal.h"
#include "zc/pathsafe.h"
#include "zc/text.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace extup_detail {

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

bool is_digit(char c) { return c >= '0' && c <= '9'; }

// Detects ".extupdate" and its NTFS 8.3 short-name aliases:
//   EXTUPD~1 .. EXTUPD~9999 (with optional ".ext")
//   EX<4 hex>~1 .. EX<4 hex>~9999 (NTFS collision-hashed 8.3 names, with optional ".ext")
bool is_extup_component(const char* c, size_t len) {
    if (len == sizeof(EXTUP_DIR) - 1 && ascii_inieq(c, EXTUP_DIR, len)) return true;
    // Strip any extension starting at '.' for 8.3 stem inspection (e.g. "EXTUPD~1" or "EXTUPD~1.TXT").
    size_t stem = len;
    for (size_t i = 0; i < len; ++i) {
        if (c[i] == '.') {
            stem = i;
            break;
        }
    }
    // Check "extupd~<digits>"
    if (stem >= 8 && ascii_inieq(c, "extupd~", 7)) {
        bool all_dig = true;
        for (size_t i = 7; i < stem; ++i) all_dig = all_dig && is_digit(c[i]);
        if (all_dig) return true;
    }
    // Check "ex<4 hex>~<digits>" (NTFS hash-based 8.3 alias when >4 collisions occur)
    if (stem >= 8 && ascii_inieq(c, "ex", 2) && c[6] == '~') {
        bool hex4 = true, all_dig = true;
        for (size_t i = 2; i < 6; ++i) hex4 = hex4 && hexval(c[i]) >= 0;
        for (size_t i = 7; i < stem; ++i) all_dig = all_dig && is_digit(c[i]);
        if (hex4 && all_dig) return true;
    }
    return false;
}

bool is_pure_ascii(const char* s) {
    for (; *s; ++s)
        if ((u8)*s >= 0x80) return false;
    return true;
}

// ASCII character weight for path_cmp_ci: NUL = 0, '/' and '\' = 1 (sorts before all valid path chars >= 0x20),
// A-Z folded to a-z.
u8 path_weight_ascii(char c) {
    if (c == 0) return 0;
    if (c == '/' || c == '\\') return 1;
    return (u8)ascii_lower(c);
}

// Converts a UTF-8 path segment into normalized wide chars (strict UTF-8; falls back to raw byte compare if invalid).
int wide_segment_cmp_ci(const char* a, u32 alen, const char* b, u32 blen) {
    wchar_t wa[EXTUP_PATH_MAX + 2], wb[EXTUP_PATH_MAX + 2];
    const int na = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, a, (int)alen, wa, ARRAY_COUNT(wa));
    const int nb = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, b, (int)blen, wb, ARRAY_COUNT(wb));
    if (na > 0 && nb > 0) {
        const int r = CompareStringOrdinal(wa, na, wb, nb, TRUE);
        if (r == CSTR_LESS_THAN) return -1;
        if (r == CSTR_GREATER_THAN) return 1;
        return 0;
    }
    const u32 n = alen < blen ? alen : blen;
    for (u32 i = 0; i < n; ++i) {
        const u8 ca = (u8)ascii_lower(a[i]), cb = (u8)ascii_lower(b[i]);
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    return alen < blen ? -1 : alen > blen ? 1 : 0;
}

struct SortCtx {
    const char* const* paths;
};

int cmp_path_idx(void* ctx, const void* a, const void* b) {
    const SortCtx* s = (const SortCtx*)ctx;
    return path_cmp_ci(s->paths[*(const u32*)a], s->paths[*(const u32*)b]);
}

// True if `longer` starts with `shorter` followed immediately by '/' (NTFS case-insensitive).
bool is_dir_prefix_ci(const char* shorter, const char* longer) {
    for (;;) {
        const char* se = shorter;
        while (*se && *se != '/' && *se != '\\') ++se;
        const char* le = longer;
        while (*le && *le != '/' && *le != '\\') ++le;
        const u32 slen = (u32)(se - shorter), llen = (u32)(le - longer);
        if (wide_segment_cmp_ci(shorter, slen, longer, llen) != 0) return false;
        if (!*se) return *le == '/' || *le == '\\';
        if (!*le) return false;
        shorter = se + 1;
        longer = le + 1;
    }
}

}  // namespace

bool hex_to_sha(const char* hex, u8 out[SHA_SIZE]) {
    if (!hex) return false;
    for (u32 i = 0; i < SHA_SIZE; ++i) {
        const int hi = hexval(hex[2 * i]);
        if (hi < 0) return false;
        const int lo = hexval(hex[2 * i + 1]);
        if (lo < 0) return false;
        out[i] = (u8)(hi << 4 | lo);
    }
    return hex[64] == '\0';
}

void sha_to_hex(const u8 sha[SHA_SIZE], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    for (u32 i = 0; i < SHA_SIZE; ++i) {
        out[2 * i] = digits[sha[i] >> 4];
        out[2 * i + 1] = digits[sha[i] & 15];
    }
    out[64] = 0;
}

int path_cmp_ci(const char* a, const char* b) {
    if (is_pure_ascii(a) && is_pure_ascii(b)) {
        for (; *a || *b; ++a, ++b) {
            const u8 wa = path_weight_ascii(*a), wb = path_weight_ascii(*b);
            if (wa != wb) return wa < wb ? -1 : 1;
        }
        return 0;
    }
    // Segment-by-segment NTFS ordinal case-insensitive comparison with '/' ordered before all segment characters.
    for (;;) {
        const char* ae = a;
        while (*ae && *ae != '/' && *ae != '\\') ++ae;
        const char* be = b;
        while (*be && *be != '/' && *be != '\\') ++be;
        const u32 alen = (u32)(ae - a), blen = (u32)(be - b);
        if (alen || blen) {
            const int c = wide_segment_cmp_ci(a, alen, b, blen);
            if (c) return c;
        }
        const bool a_sep = *ae == '/' || *ae == '\\';
        const bool b_sep = *be == '/' || *be == '\\';
        if (!a_sep && !b_sep) return 0;
        if (a_sep != b_sep) return a_sep ? 1 : -1;
        a = ae + 1;
        b = be + 1;
    }
}

bool path_ieq(const char* a, const char* b) { return path_cmp_ci(a, b) == 0; }

bool paths_check_disjoint(const char* const* paths, u32 count, u32* bad_a, u32* bad_b, bool* is_prefix) {
    if (count <= 1) return true;
    Vec<u32> idx = {};
    if (!vec_reserve(&idx, count)) return false;
    for (u32 i = 0; i < count; ++i) idx.data[i] = i;
    idx.count = count;
    SortCtx ctx = { paths };
    qsort_s(idx.data, idx.count, sizeof(u32), cmp_path_idx, &ctx);
    bool ok = true;
    for (u32 i = 0; i + 1 < idx.count; ++i) {
        const u32 ia = idx.data[i], ib = idx.data[i + 1];
        const char* pa = paths[ia];
        const char* pb = paths[ib];
        if (path_ieq(pa, pb)) {
            if (bad_a) *bad_a = ia;
            if (bad_b) *bad_b = ib;
            if (is_prefix) *is_prefix = false;
            ok = false;
            break;
        }
        if (is_dir_prefix_ci(pa, pb)) {
            if (bad_a) *bad_a = ia;
            if (bad_b) *bad_b = ib;
            if (is_prefix) *is_prefix = true;
            ok = false;
            break;
        }
    }
    vec_free(&idx);
    return ok;
}

bool tag_ok(const char* tag) {
    if (!tag || !tag[0]) return false;
    if (strcmp(tag, ".") == 0 || strcmp(tag, "..") == 0) return false;
    for (const char* c = tag; *c; ++c) {
        const u8 ch = (u8)*c;
        if (ch < 0x20 || ch == 0x7F || ch == '/' || ch == '\\') return false;
    }
    return true;
}

bool extup_rel_ok(const char* rel) {
    if (!rel) return false;
    const size_t n = strlen(rel);
    if (!n || n >= EXTUP_PATH_MAX || rel[n - 1] == '/' || !path_rel_safe(rel)) return false;
    // Strict UTF-8 and no C0/C1/DEL/bidi/invisible hidden controls.
    for (const char* p = rel; *p;) {
        u32 cp = 0;
        const u32 step = text_utf8_decode(p, &cp);
        if ((cp == 0xFFFD && step == 1) || text_is_hidden_control(cp)) return false;
        p += step;
    }
    const char* c = rel;
    while (*c) {
        const char* e = c;
        while (*e && *e != '/') ++e;
        const size_t len = (size_t)(e - c);
        if (is_extup_component(c, len)) return false;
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
    if (!text && len) return fail(err, cap, "manifest: null input");
    bool ok = true;
    u32 line_no = 0;
    char path[EXTUP_PATH_MAX];
    for (u32 pos = 0; pos < len && ok;) {
        u32 end = pos;
        while (end < len && text[end] != '\n') ++end;
        const char* line = text + pos;
        u32 n = end - pos;
        pos = end < len ? end + 1 : len;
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
        e.path = m->strs.count;
        if (!vec_append(&m->strs, path, plen + 1) || !vec_push(&m->files, e))
            ok = fail(err, cap, "out of memory");
    }
    if (ok && !m->files.count) ok = fail(err, cap, "manifest lists no files");
    if (ok && m->files.count > 1) {
        Vec<const char*> ptrs = {};
        if (!vec_reserve(&ptrs, m->files.count)) {
            ok = fail(err, cap, "out of memory");
        } else {
            for (u32 i = 0; i < m->files.count; ++i) ptrs.data[i] = mf_path(m, &m->files.data[i]);
            ptrs.count = m->files.count;
            u32 ba = 0, bb = 0;
            bool is_pref = false;
            if (!paths_check_disjoint(ptrs.data, ptrs.count, &ba, &bb, &is_pref)) {
                if (is_pref) ok = fail(err, cap, "manifest: \"%.200s\" is both a file and a folder", ptrs.data[ba]);
                else ok = fail(err, cap, "manifest: \"%.200s\" listed twice", ptrs.data[bb]);
            }
            vec_free(&ptrs);
        }
    }
    if (!ok) manifest_free(m);
    return ok;
}

}  // namespace extup_detail
