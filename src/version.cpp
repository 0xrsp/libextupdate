// Version strings: comparison, VERSIONINFO lookup, dev-build detection.
#include "internal.h"
#include "zc/str.h"
#include "zc/fileio.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <string.h>

namespace {

bool is_digit(char c) { return c >= '0' && c <= '9'; }

struct VerParts {
    u64 num[8];
    u32 count;
    const char* pre;        // after '-', up to '+' / end (null: none)
    u32 pre_len;
    bool ok;
};

// "v1.2.3-rc.1+build" -> {1,2,3}, pre "rc.1".
VerParts ver_split(const char* s) {
    VerParts v = {};
    if (!s) return v;
    if (*s == 'v' || *s == 'V') ++s;
    if (!is_digit(*s)) return v;
    for (;;) {
        if (!is_digit(*s)) return v;
        u64 n = 0;
        while (is_digit(*s)) {
            if (n > (~0ull - 9) / 10) return v;
            n = n * 10 + (u64)(*s++ - '0');
        }
        if (v.count < ARRAY_COUNT(v.num)) v.num[v.count++] = n;
        else return v;
        if (*s != '.') break;
        ++s;
    }
    if (*s == '-') {
        v.pre = ++s;
        while (*s && *s != '+') ++s;
        v.pre_len = (u32)(s - v.pre);
        if (!v.pre_len) return v;
    }
    if (*s == '+') {
        ++s;
        while (*s) ++s;
    }
    v.ok = *s == 0;
    return v;
}

int cmp_u64(u64 a, u64 b) { return a < b ? -1 : a > b ? 1 : 0; }

// semver §11: dot-separated identifiers; numeric ones compare as numbers and are lower than alphanumeric ones;
// a shorter list of equal identifiers is lower.
int cmp_pre(const char* a, u32 an, const char* b, u32 bn) {
    u32 i = 0, j = 0;
    for (;;) {
        const bool aend = i >= an, bend = j >= bn;
        if (aend || bend) return aend && bend ? 0 : aend ? -1 : 1;
        u32 ie = i, je = j;
        while (ie < an && a[ie] != '.') ++ie;
        while (je < bn && b[je] != '.') ++je;
        bool anum = ie > i, bnum = je > j;
        for (u32 k = i; k < ie; ++k) anum = anum && is_digit(a[k]);
        for (u32 k = j; k < je; ++k) bnum = bnum && is_digit(b[k]);
        int c = 0;
        if (anum && bnum) {
            u32 ia = i, jb = j;     // leading zeros don't count; then the longer number is bigger
            while (ia + 1 < ie && a[ia] == '0') ++ia;
            while (jb + 1 < je && b[jb] == '0') ++jb;
            c = cmp_u64(ie - ia, je - jb);
            if (!c) c = memcmp(a + ia, b + jb, ie - ia);
        } else if (anum != bnum) {
            c = anum ? -1 : 1;
        } else {
            const u32 la = ie - i, lb = je - j;
            c = memcmp(a + i, b + j, la < lb ? la : lb);
            if (!c) c = cmp_u64(la, lb);
        }
        if (c) return c < 0 ? -1 : 1;
        i = ie + 1;
        j = je + 1;
    }
}

}  // namespace

namespace extup_detail {

bool version_valid(const char* s) { return ver_split(s).ok; }

}  // namespace extup_detail

int extup_version_compare(const char* a, const char* b) {
    const VerParts va = ver_split(a), vb = ver_split(b);
    if (!va.ok || !vb.ok) {
        if (va.ok != vb.ok) return va.ok ? -1 : 1;
        const int c = strcmp(a ? a : "", b ? b : "");
        return c < 0 ? -1 : c > 0 ? 1 : 0;
    }
    const u32 n = va.count > vb.count ? va.count : vb.count;
    for (u32 i = 0; i < n; ++i) {
        const int c = cmp_u64(i < va.count ? va.num[i] : 0, i < vb.count ? vb.num[i] : 0);
        if (c) return c;
    }
    if (!va.pre || !vb.pre) return va.pre ? -1 : vb.pre ? 1 : 0;
    return cmp_pre(va.pre, va.pre_len, vb.pre, vb.pre_len);
}

bool extup_module_version(void* module, char* out, u32 cap) {
    if (!out || !cap) return false;
    out[0] = 0;
    constexpr u32 PATH_MAX_W = 32768;
    wchar_t* path = (wchar_t*)malloc(PATH_MAX_W * sizeof(wchar_t));
    if (!path) return false;
    const DWORD n = GetModuleFileNameW((HMODULE)module, path, PATH_MAX_W);
    if (!n || n >= PATH_MAX_W) {
        free(path);
        return false;
    }
    DWORD ignored = 0;
    const DWORD size = GetFileVersionInfoSizeW(path, &ignored);
    if (!size) {
        free(path);
        return false;
    }
    void* data = malloc(size);
    if (!data) {
        free(path);
        return false;
    }
    bool ok = false;
    if (GetFileVersionInfoW(path, 0, size, data)) {
        struct LangCp { WORD lang, cp; };
        LangCp* tr = nullptr;
        UINT tr_len = 0;
        LangCp first = { 0x0409, 0x04B0 };
        if (VerQueryValueW(data, L"\\VarFileInfo\\Translation", (void**)&tr, &tr_len) && tr && tr_len >= sizeof(LangCp))
            first = tr[0];
        const wchar_t* keys[] = { L"ProductVersion", L"FileVersion" };
        for (u32 k = 0; k < ARRAY_COUNT(keys) && !ok; ++k) {
            wchar_t q[96];
            _snwprintf(q, ARRAY_COUNT(q), L"\\StringFileInfo\\%04x%04x\\%s", first.lang, first.cp, keys[k]);
            q[ARRAY_COUNT(q) - 1] = 0;
            wchar_t* val = nullptr;
            UINT len = 0;
            if (VerQueryValueW(data, q, (void**)&val, &len) && val && len > 1 && val[0])
                ok = utf8_from_wide(out, cap, val) > 0;
        }
        if (!ok) {
            VS_FIXEDFILEINFO* fi = nullptr;
            UINT len = 0;
            if (VerQueryValueW(data, L"\\", (void**)&fi, &len) && fi && len >= sizeof(*fi)) {
                const int w = snprintf(out, cap, "%u.%u.%u", HIWORD(fi->dwProductVersionMS), LOWORD(fi->dwProductVersionMS),
                                       HIWORD(fi->dwProductVersionLS));
                ok = w > 0 && (u32)w < cap;
            }
        }
    }
    free(data);
    free(path);
    if (!ok) out[0] = 0;
    return ok;
}

bool extup_is_dev_build(const char* dir) {
    if (!dir || !*dir) return false;
    const char* markers[] = { ".sb_log", "CMakeCache.txt", "build.ninja" };
    for (u32 i = 0; i < ARRAY_COUNT(markers); ++i) {
        char p[PATH_CAP];
        if (path_join(p, sizeof(p), dir, markers[i]) && extup_detail::path_is_file_long(p)) return true;
    }
    return false;
}
