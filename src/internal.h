#pragma once
// Private interfaces between the libextupdate modules.
// Everything internal lives in namespace extup_detail so no unprefixed global symbols leak to consumers.
#include "extup/extup.h"
#include "zc/vec.h"
#include "zip.h"
#include <atomic>
#include <string.h>

namespace extup_detail {

constexpr u32 SHA_SIZE = 32;
constexpr u32 EXTUP_PATH_MAX = 1024;            // longest relative path accepted from a manifest / plan
constexpr u32 EXTUP_MAX_FILES = 100000;         // manifest / plan / journal lines
constexpr u32 MANIFEST_MAX_BYTES = 16u << 20;
constexpr u32 API_MAX_BYTES = 16u << 20;
constexpr u64 EXTUP_MAX_ASSET_BYTES = 16ull << 30;      // 16 GiB cap on any release asset (strictly < ~0ull)
constexpr u64 EXTUP_MAX_EXTRACT_BYTES = 4ull << 30;     // 4 GiB cap on any single extracted zip entry
#define EXTUP_DIR ".extupdate"                  // working folder inside the install folder

// Copies s when it fits whole (out = "" and false otherwise).
inline bool copy_fit(char* out, u32 cap, const char* s) {
    if (!s) {
        if (cap) out[0] = 0;
        return false;
    }
    const size_t n = strlen(s);
    if (n >= cap) {
        if (cap) out[0] = 0;
        return false;
    }
    memcpy(out, s, n + 1);
    return true;
}

// Locale-independent ASCII case folding.
inline char ascii_lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

inline bool ascii_inieq(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
        if (!a[i]) return true;
    }
    return true;
}

inline bool ascii_ieq(const char* a, const char* b) {
    for (; *a && *b; ++a, ++b)
        if (ascii_lower(*a) != ascii_lower(*b)) return false;
    return *a == *b;
}

// ---- version (version.cpp) ----

bool version_valid(const char* s);

// ---- manifest & paths (manifest.cpp, pure + Windows ordinal case compare) ----

struct ManifestEntry {
    u32 path;                       // offset in Manifest.strs: '/'-separated, validated relative path
    u8 sha[SHA_SIZE];
};
struct Manifest {
    Vec<ManifestEntry> files;
    Vec<char> strs;
};
inline const char* mf_path(const Manifest* m, const ManifestEntry* e) { return m->strs.data + e->path; }

// `sha256sum` output: "<64 hex>  <path>" or "<64 hex> *<path>" per line; blank lines and '#' comments are skipped;
// CRLF accepted; '\' becomes '/'; a leading "./" is dropped. Every path must be a safe relative path (extup_rel_ok),
// unique (NTFS case-insensitive) and not also a folder of another entry. False with a message on the first bad line.
bool manifest_parse(const char* text, u32 len, Manifest* m, char* err, u32 cap);
void manifest_free(Manifest* m);
// A relative path from an untrusted source names a file inside the install folder: strict UTF-8, no hidden/bidi
// controls, zc path_rel_safe, no trailing '/', no component equal to ".extupdate" or its 8.3 short names, < EXTUP_PATH_MAX.
bool extup_rel_ok(const char* rel);
bool hex_to_sha(const char* hex, u8 out[SHA_SIZE]);    // exactly 64 hex digits followed by NUL
void sha_to_hex(const u8 sha[SHA_SIZE], char out[65]);
// NTFS ordinal case-insensitive comparison ('/' == '\').
bool path_ieq(const char* a, const char* b);
// Total order matching path_ieq with '/' ordered before all valid path chars (>= 0x20), so a file "a" sorts
// immediately before any descendant "a/...".
int path_cmp_ci(const char* a, const char* b);
// Checks that `count` paths have no case-insensitive duplicates and no file-vs-directory prefix conflicts (O(N log N)).
// On conflict sets *bad_a, *bad_b (indices in `paths`), *is_prefix (true if paths[*bad_a] is a dir prefix of paths[*bad_b]).
bool paths_check_disjoint(const char* const* paths, u32 count, u32* bad_a, u32* bad_b, bool* is_prefix);

// Valid release tag: non-empty, not "." or "..", no control chars (< 0x20, 0x7F), no '/' or '\'.
bool tag_ok(const char* tag);

// ---- GitHub release (release.cpp, pure) ----

struct ReleaseAsset {
    char name[256];
    char url[1024];                 // browser_download_url
    u64 size;
    u8 sha[SHA_SIZE];
    bool has_sha;                   // "digest": "sha256:..."
};
struct Release {
    char tag[64];
    char name[128];
    char html_url[256];
    char published[32];
    bool draft;
    bool prerelease;
    Vec<ReleaseAsset> assets;       // uploaded assets only
    Vec<char> body;                 // release notes, NUL-terminated (count includes no NUL)
};
// A /releases/latest (or /releases/tags/x) answer. Assets whose name or URL doesn't fit, or whose state isn't
// "uploaded", are left out.
bool release_parse(const char* json, u32 len, Release* r, char* err, u32 cap);
void release_free(Release* r);
const ReleaseAsset* release_asset(const Release* r, const char* name);     // case-insensitive name match

// ---- local files (files.cpp) ----

enum FileHashResult : u8 { FH_OK, FH_MISSING, FH_IS_DIR, FH_ERROR, FH_CANCELLED };
// Long-path aware attribute queries (uses \\?\ prefix via path_wide_long).
bool path_is_file_long(const char* path);
bool path_is_dir_long(const char* path);
bool path_exists_long(const char* path);
bool path_is_reparse(const char* path);
// Canonicalizes an existing or target folder path via GetFullPathNameW (strips trailing '\' except drive root).
bool canonical_dir(const char* in, char* out, u32 cap);
// Verifies no existing path component of `rel` under `root` is an NTFS reparse point (junction / symlink).
bool path_confined_under(const char* root, const char* rel);
// Verifies `dir` exists as a real non-reparse directory whose final path stays under canonical `root`.
bool dir_is_safe_real(const char* root, const char* dir);
// True if `target` resolves inside `<root>\.extupdate` (defense-in-depth against 8.3 short names).
bool path_in_extup_dir(const char* root, const char* target);
// SHA-256 of a regular non-reparse file (UTF-8 path, any length). size (may be null) gets its size.
u8 file_sha256(const char* path, u8 sha[SHA_SIZE], u64* size, const std::atomic<bool>* cancel);
// file_sha256 in steps: open a regular non-reparse file for reading (FH_OK with *h, a HANDLE for file_close; else
// FH_MISSING / FH_IS_DIR / FH_ERROR), read its stamp, hash it from the current position.
u8 file_open_regular(const char* path, void** h);
void file_close(void* h);
// What the hash cache keys a file's hash on: any write or attribute change moves change_time (FILETIME ticks).
struct FileStamp {
    u64 size;
    u64 write_time;
    u64 change_time;
};
bool file_stamp(void* h, FileStamp* s);
u8 file_sha256_handle(void* h, u8 sha[SHA_SIZE], u64* size, const std::atomic<bool>* cancel);
// Size of a regular non-reparse file; false when missing, directory, or reparse point.
bool file_size_of(const char* path, u64* size);
// `root` + '\' + rel with '/' turned into '\'. Rejects empty root; false when it doesn't fit.
bool path_under(char* out, u32 cap, const char* root, const char* rel);
// Renames a file (never replaces unless `replace`), creating the destination's parent folders without traversing
// reparse points. Sharing violations and access denied are retried for up to retry_ms. Returns Win32 error (0 = done).
u32 file_move(const char* from, const char* to, bool replace, u32 retry_ms);
// Deletes a folder tree iteratively (no recursion), never following reparse points and never altering symlink targets.
bool dir_delete_tree(const char* dir);
// Creates the folder and its parents, failing if any existing component is a reparse point; marks .extupdate hidden.
bool dir_make(const char* dir);
// Removes empty parent directories of `rel` inside `root` (never removing `root` itself or reparse points).
void dir_remove_empty_parents(const char* root, const char* rel);
// Creates a random-suffixed temp file in `dir` with CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT.
bool file_create_unique_temp(const char* dir, const char* prefix, char* out_path, u32 cap, void** out_handle);

// ---- hash cache (hashcache.cpp): "<root>\.extupdate\hashes.txt" ----

// SHA-256 of install folder files from the last check, keyed by path + FileStamp, so a check only rehashes files that
// changed since. Only a planning hint: downloads are verified when staged, and removals rehashed at apply.
struct HashCacheEntry {
    u32 path;                       // offset in HashCache.strs
    FileStamp stamp;
    u8 sha[SHA_SIZE];
};
struct HashCache {
    Vec<HashCacheEntry> old;        // loaded from hashes.txt, sorted by path
    Vec<HashCacheEntry> cur;        // the files this check looked at: what gets saved
    Vec<char> strs;
    bool dirty;                     // something was hashed: save
};
// Files changed less than this long ago (FILETIME ticks, default 2 s) aren't cached: a write within the file system's
// timestamp granularity could leave the stamp unchanged. Tests set 0.
extern u64 g_hash_cache_settle;
void hash_cache_load(const char* root, HashCache* c);
// file_sha256 of `path` (the install folder file `rel`), taken from the cache when its stamp is unchanged.
u8 hash_cache_sha256(HashCache* c, const char* rel, const char* path, u8 sha[SHA_SIZE], const std::atomic<bool>* cancel);
// Writes `cur` when anything changed (creating .extupdate if needed); failures are ignored.
void hash_cache_save(const char* root, const HashCache* c);
void hash_cache_free(HashCache* c);

// ---- HTTP (fetch.cpp) ----

struct FetchCtx {
    const char* user_agent;
    const std::atomic<bool>* cancel;
    std::atomic<u64>* progress;     // bytes received are added here (may be null)
    void (*on_progress)(void* user);
    void* user;
};
// Validates a base URL (https:// required unless loopback; rejects control chars, userinfo, query, fragment).
bool fetch_base_url_ok(const char* url, bool require_trailing_slash);
// Validates a user_agent string (printable ASCII, no CR/LF, <= 200 bytes).
bool fetch_user_agent_ok(const char* ua);
// GET into memory (at most max bytes), following at most 5 validated redirects (allowlisted GitHub/CDN hosts or same
// loopback test server). `extra_headers` "Name: v\r\n" lines or null. status gets HTTP status.
bool fetch_mem(const FetchCtx* f, const char* url, const char* extra_headers, u32 max, Vec<char>* body,
               Vec<char>* headers, u32* status, char* err, u32 cap);
// GET bytes [offset, offset + len) into memory; requires a 206 answer with a strict matching Content-Range.
// not_partial is set (and false returned) when the server answered 200 with the whole file instead.
bool fetch_range_mem(const FetchCtx* f, const char* url, u64 offset, u32 len, Vec<u8>* out, bool* not_partial, char* err,
                     u32 cap);
// GET (the whole file, or [offset, offset + len) when len != 0) into a unique temp file then atomically renamed to `path`.
// The bytes are SHA-256 hashed while written: sha (may be null) gets the digest. Exactly `expect_size` bytes are required
// when it isn't ~0ull.
bool fetch_file(const FetchCtx* f, const char* url, u64 offset, u64 len, u64 expect_size, const char* path,
                u8 sha[SHA_SIZE], char* err, u32 cap);
// GET without following redirects: the status and the Location header (UTF-8, cut to loc_cap).
bool fetch_redirect(const FetchCtx* f, const char* url, char* location, u32 loc_cap, u32* status, char* err, u32 cap);
// Size of a file on the server (a one-byte range request). missing = HTTP 404.
bool fetch_size(const FetchCtx* f, const char* url, u64* size, bool* missing, char* err, u32 cap);

// ---- install folder state (install.cpp) ----

struct PlanOp {
    u32 path;                       // offset in StagedPlan.strs
    u8 sha[SHA_SIZE];
    bool del;                       // remove (else: put the staged file in place)
};
struct StagedPlan {
    char tag[64];
    Vec<PlanOp> ops;
    Vec<char> strs;
};
inline const char* plan_path(const StagedPlan* p, const PlanOp* o) { return p->strs.data + o->path; }
bool plan_add(StagedPlan* p, const char* path, const u8 sha[SHA_SIZE], bool del);
void plan_free(StagedPlan* p);
bool plan_format(const StagedPlan* p, Vec<char>* out);
bool plan_parse(const char* text, u32 len, StagedPlan* p, char* err, u32 cap);

// Folder names under "<root>\.extupdate". Rejects Windows device names and trailing dots/spaces.
void tag_dir_name(const char* tag, char* out, u32 cap);

// Exclusive lock on the install folder's working directory (across processes and sessions).
void* lock_acquire(const char* root, u32 wait_ms);          // HANDLE or null
void lock_release(void* h);

// Swaps the staged files of stage\<tag_dir> into `root` (journaled; rolled back on failure). manifest.txt of the
// stage becomes the installed record. Waits up to retry_ms for files in use. Caller holds the lock.
bool install_apply(const char* root, const char* tag_dir, u32 retry_ms, char* err, u32 cap);
// Rolls back a journal left by a cut-off install_apply, removes old files of finished updates. Caller holds the lock.
void install_recover(const char* root);
// The installed record (the manifest the last update applied), if any.
bool install_record_load(const char* root, Manifest* m);

enum PendingWhen : u8 { PENDING_NONE, PENDING_NEXT_START, PENDING_AT_EXIT };
struct Pending {
    char tag_dir[80];
    u32 owner_pid;                  // AT_EXIT: the process that will apply it (another process leaves it alone)
    u64 owner_created;              // its creation time (FILETIME), against pid reuse
    u32 attempts;                   // failed tries at start: given up after 3
};
bool pending_write(const char* root, const Pending* p);
bool pending_read(const char* root, Pending* p);
void pending_clear(const char* root);
bool process_alive(u32 pid, u64 created);
u64 process_created_time(void* process);                    // HANDLE (GetCurrentProcess() for this one)

// Starts the exe again with `args` (null = this process's arguments) and a child-only EXTUPDATE_RELAUNCH env var.
bool relaunch_self(const char* args, const char* tag, char* err, u32 cap);
constexpr const wchar_t* RELAUNCH_ENV = L"EXTUPDATE_RELAUNCH";

// Shared by updater.cpp and tests.
const char* api_base_default();

}  // namespace extup_detail
