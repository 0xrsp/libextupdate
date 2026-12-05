// Local file operations on UTF-8 paths of any length: hashing, renames with retries, folder trees.
#include "internal.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/str.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>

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

}  // namespace

u8 file_sha256(const char* path, u8 sha[SHA_SIZE], u64* size, const std::atomic<bool>* cancel) {
    if (size) *size = 0;
    WPath w;
    if (!w.set(path)) return FH_ERROR;
    const DWORD attrs = GetFileAttributesW(w.p);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        const DWORD e = GetLastError();
        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ? FH_MISSING : FH_ERROR;
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) return FH_IS_DIR;
    HANDLE h = CreateFileW(w.p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return FH_ERROR;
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
        if (!ReadFile(h, buf, BUF, &got, nullptr)) result = FH_ERROR;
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
    CloseHandle(h);
    if (size) *size = total;
    return result;
}

bool file_size_of(const char* path, u64* size) {
    WPath w;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!w.set(path) || !GetFileAttributesExW(w.p, GetFileExInfoStandard, &fa)) return false;
    if (fa.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return false;
    *size = (u64)fa.nFileSizeHigh << 32 | fa.nFileSizeLow;
    return true;
}

bool path_under(char* out, u32 cap, const char* root, const char* rel) {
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

bool dir_make(const char* dir) {
    if (!dir_create_all(dir)) return false;
    const char* name = dir + strlen(dir);
    while (name > dir && name[-1] != '\\' && name[-1] != '/') --name;
    if (strcmp(name, EXTUP_DIR) == 0) {
        WPath w;
        if (w.set(dir)) {
            const DWORD a = GetFileAttributesW(w.p);
            if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_HIDDEN))
                SetFileAttributesW(w.p, a | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
        }
    }
    return true;
}

bool dir_delete_tree(const char* dir) {
    WPath w;
    if (!w.set(dir)) return false;
    const DWORD attrs = GetFileAttributesW(w.p);
    if (attrs == INVALID_FILE_ATTRIBUTES) return true;
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return false;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return RemoveDirectoryW(w.p) != 0;     // a junction: never follow it
    char pattern[PATH_CAP];
    WPath wp;
    if (!path_join(pattern, sizeof(pattern), dir, "*") || !wp.set(pattern)) return false;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileExW(wp.p, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            char name[1024], child[PATH_CAP];
            if (!utf8_from_wide(name, sizeof(name), fd.cFileName) || !path_join(child, sizeof(child), dir, name)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                dir_delete_tree(child);
            } else {
                WPath wc;
                if (!wc.set(child)) continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY)
                    SetFileAttributesW(wc.p, fd.dwFileAttributes & ~(DWORD)FILE_ATTRIBUTE_READONLY);
                DeleteFileW(wc.p);
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    return RemoveDirectoryW(w.p) != 0 || GetFileAttributesW(w.p) == INVALID_FILE_ATTRIBUTES;
}
