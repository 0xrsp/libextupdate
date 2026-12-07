// Local file operations on UTF-8 paths of any length: hashing, renames with retries, iterative folder tree deletion,
// and NTFS reparse-point / path-confinement checks.
#include "internal.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/str.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace extup_detail {

namespace {

constexpr u32 WPATH = 32768;

// Heap buffer for one long wide path (32K wchar_t is too big for several on the stack).
struct WPath {
    wchar_t* p;
    WPath() : p((wchar_t*)malloc(WPATH * sizeof(wchar_t))) {}
    ~WPath() { free(p); }
    WPath(const WPath&) = delete;
    WPath& operator=(const WPath&) = delete;
    bool set(const char* path8) { return p && path_wide_long(path8, p, WPATH); }
};

bool retryable(DWORD e) { return e == ERROR_SHARING_VIOLATION || e == ERROR_ACCESS_DENIED || e == ERROR_LOCK_VIOLATION; }

bool make_parents(const char* path8) {
    char dir[PATH_CAP];
    path_dir_of(dir, sizeof(dir), path8);
    return dir[0] && dir_make(dir);
}

DWORD path_attrs(const char* path) {
    WPath w;
    if (!w.set(path)) return INVALID_FILE_ATTRIBUTES;
    return GetFileAttributesW(w.p);
}

bool handle_final_path(HANDLE h, wchar_t* out, u32 cap) {
    const DWORD n = GetFinalPathNameByHandleW(h, out, cap, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    return n > 0 && n < cap;
}

bool wide_path_within(const wchar_t* parent, const wchar_t* child) {
    const size_t pn = wcslen(parent);
    const size_t cn = wcslen(child);
    if (cn < pn) return false;
    if (CompareStringOrdinal(parent, (int)pn, child, (int)pn, TRUE) != CSTR_EQUAL) return false;
    if (cn == pn) return true;
    if (pn > 0 && parent[pn - 1] == L'\\') return true;
    return child[pn] == L'\\';
}

bool handle_is_non_reparse_dir(HANDLE h) {
    FILE_ATTRIBUTE_TAG_INFO info = {};
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &info, sizeof(info))) return false;
    return (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

}  // namespace

bool path_is_file_long(const char* path) {
    const DWORD a = path_attrs(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool path_is_dir_long(const char* path) {
    const DWORD a = path_attrs(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool path_exists_long(const char* path) { return path_attrs(path) != INVALID_FILE_ATTRIBUTES; }

bool path_is_reparse(const char* path) {
    const DWORD a = path_attrs(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool canonical_dir(const char* in, char* out, u32 cap) {
    if (!in || !in[0] || !out || !cap) return false;
    WPath win, wfull;
    if (!win.p || !wfull.p) return false;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in, -1, win.p, WPATH) <= 0) return false;
    const DWORD n = GetFullPathNameW(win.p, WPATH, wfull.p, nullptr);
    if (!n || n >= WPATH) return false;
    wchar_t* src = wfull.p;
    // Strip leading \\?\ if caller passed an extended path; keep UNC as \\server\share.
    wchar_t* cleaned = src;
    if (wcsncmp(src, L"\\\\?\\UNC\\", 8) == 0) {
        src[6] = L'\\';
        cleaned = src + 6;
    } else if (wcsncmp(src, L"\\\\?\\", 4) == 0) {
        cleaned = src + 4;
    }
    size_t len = wcslen(cleaned);
    while (len > 1 && (cleaned[len - 1] == L'\\' || cleaned[len - 1] == L'/')) {
        if (len == 3 && cleaned[1] == L':') break;      // keep drive root "C:\"
        cleaned[--len] = 0;
    }
    return utf8_from_wide(out, cap, cleaned) > 0;
}

bool path_confined_under(const char* root, const char* rel) {
    if (!root || !root[0] || !rel || !rel[0]) return false;
    char cur[PATH_CAP];
    if (!copy_fit(cur, sizeof(cur), root)) return false;
    size_t clen = strlen(cur);
    while (clen > 1 && (cur[clen - 1] == '\\' || cur[clen - 1] == '/')) {
        if (clen == 3 && cur[1] == ':') break;
        cur[--clen] = 0;
    }
    const char* p = rel;
    while (*p) {
        while (*p == '/' || *p == '\\') ++p;
        if (!*p) break;
        const char* e = p;
        while (*e && *e != '/' && *e != '\\') ++e;
        const size_t seg = (size_t)(e - p);
        const bool need_sep = clen > 0 && cur[clen - 1] != '\\' && cur[clen - 1] != '/';
        if (clen + (need_sep ? 1 : 0) + seg + 1 > sizeof(cur)) return false;
        if (need_sep) cur[clen++] = '\\';
        memcpy(cur + clen, p, seg);
        clen += seg;
        cur[clen] = 0;
        const DWORD a = path_attrs(cur);
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        p = e;
    }
    return true;
}

bool dir_is_safe_real(const char* root, const char* dir) {
    WPath wr, wd, fr, fd;
    if (!wr.set(root) || !wd.set(dir) || !fr.p || !fd.p) return false;
    HANDLE hr = CreateFileW(wr.p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hr == INVALID_HANDLE_VALUE) return false;
    const bool got_root = handle_final_path(hr, fr.p, WPATH);
    CloseHandle(hr);
    if (!got_root) return false;

    HANDLE hd = CreateFileW(wd.p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hd == INVALID_HANDLE_VALUE) return false;
    const bool ok = handle_is_non_reparse_dir(hd) && handle_final_path(hd, fd.p, WPATH) && wide_path_within(fr.p, fd.p);
    CloseHandle(hd);
    return ok;
}

bool path_in_extup_dir(const char* root, const char* target) {
    char work[PATH_CAP];
    if (!path_under(work, sizeof(work), root, EXTUP_DIR)) return true;
    WPath ww, fw;
    if (!ww.set(work) || !fw.p) return true;
    HANDLE hw = CreateFileW(ww.p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hw == INVALID_HANDLE_VALUE) return false;       // .extupdate doesn't exist yet
    const bool got_w = handle_final_path(hw, fw.p, WPATH);
    CloseHandle(hw);
    if (!got_w) return true;

    // Walk target and its existing ancestors: if any existing prefix resolves into .extupdate, reject.
    char cur[PATH_CAP];
    if (!copy_fit(cur, sizeof(cur), target)) return true;
    WPath wt, ft;
    if (!wt.p || !ft.p) return true;
    for (;;) {
        if (wt.set(cur)) {
            HANDLE ht = CreateFileW(wt.p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (ht != INVALID_HANDLE_VALUE) {
                const bool inside = handle_final_path(ht, ft.p, WPATH) && wide_path_within(fw.p, ft.p);
                CloseHandle(ht);
                return inside;
            }
        }
        char parent[PATH_CAP];
        path_dir_of(parent, sizeof(parent), cur);
        if (!parent[0] || strcmp(parent, cur) == 0) break;
        copy_fit(cur, sizeof(cur), parent);
    }
    return false;
}

u8 file_open_regular(const char* path, void** out) {
    *out = nullptr;
    WPath w;
    if (!w.set(path)) return FH_ERROR;
    HANDLE h = CreateFileW(w.p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return FH_MISSING;
        const DWORD attrs = GetFileAttributesW(w.p);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) return FH_IS_DIR;
        return FH_ERROR;
    }
    FILE_ATTRIBUTE_TAG_INFO info = {};
    u8 result = FH_OK;
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &info, sizeof(info))) result = FH_ERROR;
    else if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) result = FH_IS_DIR;
    else if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) result = FH_ERROR;
    if (result != FH_OK) {
        CloseHandle(h);
        return result;
    }
    *out = h;
    return FH_OK;
}

void file_close(void* h) {
    if (h) CloseHandle((HANDLE)h);
}

bool file_stamp(void* h, FileStamp* s) {
    *s = {};
    FILE_BASIC_INFO basic = {};
    LARGE_INTEGER size = {};
    if (!GetFileInformationByHandleEx((HANDLE)h, FileBasicInfo, &basic, sizeof(basic)) || !GetFileSizeEx((HANDLE)h, &size))
        return false;
    s->size = (u64)size.QuadPart;
    s->write_time = (u64)basic.LastWriteTime.QuadPart;
    s->change_time = (u64)basic.ChangeTime.QuadPart;
    return true;
}

u8 file_sha256_handle(void* h, u8 sha[SHA_SIZE], u64* size, const std::atomic<bool>* cancel) {
    if (size) *size = 0;
    const u32 BUF = 1u << 20;
    u8* buf = (u8*)malloc(BUF);
    BcrHash hs = {};
    u8 result = buf && bcr_hash_begin(&hs, BCR_SHA256) ? FH_OK : FH_ERROR;
    u64 total = 0;
    while (result == FH_OK) {
        if (cancel && cancel->load()) {
            result = FH_CANCELLED;
            break;
        }
        DWORD got = 0;
        if (!ReadFile((HANDLE)h, buf, BUF, &got, nullptr)) result = FH_ERROR;
        else if (!got) break;
        else if (!bcr_hash_update(&hs, buf, got)) result = FH_ERROR;
        total += got;
    }
    if (result == FH_OK) {
        if (!bcr_hash_end(&hs, sha)) result = FH_ERROR;
    } else if (hs.handle) {
        bcr_hash_abort(&hs);
    }
    free(buf);
    if (size) *size = total;
    return result;
}

u8 file_sha256(const char* path, u8 sha[SHA_SIZE], u64* size, const std::atomic<bool>* cancel) {
    if (size) *size = 0;
    void* h = nullptr;
    const u8 opened = file_open_regular(path, &h);
    if (opened != FH_OK) return opened;
    const u8 result = file_sha256_handle(h, sha, size, cancel);
    file_close(h);
    return result;
}

bool file_size_of(const char* path, u64* size) {
    WPath w;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!w.set(path) || !GetFileAttributesExW(w.p, GetFileExInfoStandard, &fa)) return false;
    if (fa.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    *size = (u64)fa.nFileSizeHigh << 32 | fa.nFileSizeLow;
    return true;
}

bool path_under(char* out, u32 cap, const char* root, const char* rel) {
    if (!root || !root[0] || !rel || !rel[0]) {
        if (out && cap) out[0] = 0;
        return false;
    }
    if (!path_join(out, cap, root, rel)) return false;
    for (char* c = out; *c; ++c)
        if (*c == '/') *c = '\\';
    return true;
}

u32 file_move(const char* from, const char* to, bool replace, u32 retry_ms) {
    WPath wf, wt;
    if (!wf.set(from) || !wt.set(to)) return ERROR_FILENAME_EXCED_RANGE;
    const DWORD flags = MOVEFILE_WRITE_THROUGH | (replace ? MOVEFILE_REPLACE_EXISTING : 0);
    const ULONGLONG start = GetTickCount64();
    bool made_parents = false;
    for (;;) {
        if (MoveFileExW(wf.p, wt.p, flags)) return 0;
        const DWORD e = GetLastError();
        if (e == ERROR_PATH_NOT_FOUND && !made_parents) {
            made_parents = true;
            if (make_parents(to)) continue;
        }
        if (!retryable(e) || GetTickCount64() - start >= retry_ms) return e;
        Sleep(100);
    }
}

// Creates `dir` and any missing parent components, refusing any existing reparse point component.
bool dir_make(const char* dir) {
    if (!dir || !dir[0]) return false;
    char buf[PATH_CAP];
    if (!copy_fit(buf, sizeof(buf), dir)) return false;
    for (char* c = buf; *c; ++c)
        if (*c == '/') *c = '\\';
    size_t len = strlen(buf);
    while (len > 1 && buf[len - 1] == '\\') {
        if (len == 3 && buf[1] == ':') break;
        buf[--len] = 0;
    }
    // Skip drive root ("C:\") or UNC root ("\\server\share\").
    size_t i = 0;
    if (len >= 2 && buf[1] == ':') {
        i = len >= 3 && buf[2] == '\\' ? 3 : 2;
    } else if (len >= 2 && buf[0] == '\\' && buf[1] == '\\') {
        i = 2;
        u32 parts = 0;
        while (i < len && parts < 2) {
            while (i < len && buf[i] != '\\') ++i;
            ++parts;
            if (i < len) ++i;
        }
    }
    WPath w;
    if (!w.p) return false;
    for (; i <= len; ++i) {
        if (i < len && buf[i] != '\\') continue;
        const char saved = buf[i];
        buf[i] = 0;
        if (buf[0]) {
            if (!w.set(buf)) return false;
            const DWORD a = GetFileAttributesW(w.p);
            if (a != INVALID_FILE_ATTRIBUTES) {
                if (!(a & FILE_ATTRIBUTE_DIRECTORY) || (a & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
            } else if (!CreateDirectoryW(w.p, nullptr)) {
                const DWORD e = GetLastError();
                if (e != ERROR_ALREADY_EXISTS) return false;
                const DWORD a2 = GetFileAttributesW(w.p);
                if (a2 == INVALID_FILE_ATTRIBUTES || !(a2 & FILE_ATTRIBUTE_DIRECTORY) ||
                    (a2 & FILE_ATTRIBUTE_REPARSE_POINT))
                    return false;
            }
        }
        buf[i] = saved;
    }
    const char* name = buf + len;
    while (name > buf && name[-1] != '\\') --name;
    if (ascii_ieq(name, EXTUP_DIR)) {
        if (w.set(buf)) {
            const DWORD a = GetFileAttributesW(w.p);
            if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_REPARSE_POINT) && !(a & FILE_ATTRIBUTE_HIDDEN))
                SetFileAttributesW(w.p, a | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
        }
    }
    return true;
}

// Iterative post-order folder tree deletion: never follows reparse points and never modifies symlink targets.
bool dir_delete_tree(const char* dir) {
    if (!dir || !dir[0]) return false;
    WPath w, wp, wc;
    if (!w.p || !wp.p || !wc.p) return false;
    if (!w.set(dir)) return false;
    const DWORD top = GetFileAttributesW(w.p);
    if (top == INVALID_FILE_ATTRIBUTES) return true;
    if (!(top & FILE_ATTRIBUTE_DIRECTORY)) return false;
    if (top & FILE_ATTRIBUTE_REPARSE_POINT) return RemoveDirectoryW(w.p) != 0;

    struct Frame {
        u32 off;
        bool expanded;
    };
    Vec<Frame> stack = {};
    Vec<char> strs = {};
    auto push_dir = [&](const char* d) -> bool {
        const u32 off = strs.count;
        const Frame fr = { off, false };
        return vec_append(&strs, d, (u32)strlen(d) + 1) && vec_push(&stack, fr);
    };
    if (!push_dir(dir)) {
        vec_free(&stack);
        vec_free(&strs);
        return false;
    }

    while (stack.count) {
        Frame fr = stack.data[stack.count - 1];
        const char* cur = strs.data + fr.off;
        if (fr.expanded) {
            --stack.count;
            if (w.set(cur)) RemoveDirectoryW(w.p);
            continue;
        }
        stack.data[stack.count - 1].expanded = true;
        if (!w.set(cur)) continue;
        // Re-verify handle is a real non-reparse directory right before enumeration (mitigates TOCTOU).
        HANDLE hd = CreateFileW(w.p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (hd == INVALID_HANDLE_VALUE) continue;
        const bool real_dir = handle_is_non_reparse_dir(hd);
        CloseHandle(hd);
        if (!real_dir) continue;

        char pattern[PATH_CAP];
        if (!path_join(pattern, sizeof(pattern), cur, "*") || !wp.set(pattern)) continue;
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileExW(wp.p, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
        if (f == INVALID_HANDLE_VALUE) continue;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            char name[1024], child[PATH_CAP];
            // Copy cur first because push_dir may reallocate strs.data.
            char cur_copy[PATH_CAP];
            if (!copy_fit(cur_copy, sizeof(cur_copy), strs.data + fr.off)) continue;
            if (!utf8_from_wide(name, sizeof(name), fd.cFileName) || !path_join(child, sizeof(child), cur_copy, name))
                continue;
            const bool is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            const bool is_rp = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            if (is_dir && is_rp) {
                if (wc.set(child)) RemoveDirectoryW(wc.p);
            } else if (is_dir) {
                push_dir(child);
            } else {
                if (!wc.set(child)) continue;
                if (!is_rp && (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY))
                    SetFileAttributesW(wc.p, fd.dwFileAttributes & ~(DWORD)FILE_ATTRIBUTE_READONLY);
                DeleteFileW(wc.p);
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    vec_free(&stack);
    vec_free(&strs);
    return w.set(dir) && (RemoveDirectoryW(w.p) != 0 || GetFileAttributesW(w.p) == INVALID_FILE_ATTRIBUTES);
}

void dir_remove_empty_parents(const char* root, const char* rel) {
    if (!root || !root[0] || !rel || !rel[0]) return;
    char cur[EXTUP_PATH_MAX];
    if (!copy_fit(cur, sizeof(cur), rel)) return;
    WPath w;
    if (!w.p) return;
    for (;;) {
        char* slash = strrchr(cur, '/');
        if (!slash) break;
        *slash = 0;
        if (!cur[0]) break;
        char full[PATH_CAP];
        if (!path_under(full, sizeof(full), root, cur)) break;
        if (!dir_is_safe_real(root, full)) break;
        if (!w.set(full) || !RemoveDirectoryW(w.p)) break;
    }
}

bool file_create_unique_temp(const char* dir, const char* prefix, char* out_path, u32 cap, void** out_handle) {
    if (out_handle) *out_handle = nullptr;
    if (!dir || !dir[0] || !out_path || !cap || !out_handle) return false;
    if (!dir_make(dir)) return false;
    WPath w;
    if (!w.p) return false;
    for (u32 attempt = 0; attempt < 16; ++attempt) {
        u8 rnd[8] = {};
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            const u64 fb = GetTickCount64() ^ ((u64)GetCurrentProcessId() << 32) ^ ((u64)attempt << 16);
            memcpy(rnd, &fb, sizeof(rnd));
        }
        char name[96];
        snprintf(name, sizeof(name), "%s.%02x%02x%02x%02x%02x%02x%02x%02x.tmp", prefix ? prefix : "extup", rnd[0],
                 rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
        if (!path_join(out_path, cap, dir, name) || !w.set(out_path)) return false;
        HANDLE h = CreateFileW(w.p, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            *out_handle = h;
            return true;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) return false;
    }
    return false;
}

}  // namespace extup_detail
