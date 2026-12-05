#pragma once
// Private interfaces between the libextupdate modules.
#include "extup/extup.h"
#include "zc/vec.h"
#include "zip.h"
#include <atomic>
#include <string.h>

constexpr u32 SHA_SIZE = 32;
constexpr u32 EXTUP_PATH_MAX = 1024;            // longest relative path accepted from a manifest / plan
constexpr u32 EXTUP_MAX_FILES = 100000;         // manifest / plan lines
constexpr u32 MANIFEST_MAX_BYTES = 16u << 20;
constexpr u32 API_MAX_BYTES = 16u << 20;
#define EXTUP_DIR ".extupdate"                  // working folder inside the install folder

// Copies s when it fits whole (out = "" and false otherwise).
inline bool copy_fit(char* out, u32 cap, const char* s) {
    const size_t n = strlen(s);
    if (n >= cap) {
        if (cap) out[0] = 0;
        return false;
    }
    memcpy(out, s, n + 1);
    return true;
}

// ---- manifest (manifest.cpp, pure) ----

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
// unique (case-insensitive) and not also a folder of another entry. False with a message on the first bad line.
bool manifest_parse(const char* text, u32 len, Manifest* m, char* err, u32 cap);
void manifest_free(Manifest* m);
// A relative path from an untrusted source names a file inside the install folder: zc path_rel_safe, no trailing
// '/', no component equal to ".extupdate", shorter than EXTUP_PATH_MAX.
bool extup_rel_ok(const char* rel);
bool hex_to_sha(const char* hex, u8 out[SHA_SIZE]);    // exactly 64 hex digits (any case)
void sha_to_hex(const u8 sha[SHA_SIZE], char out[65]);
bool path_ieq(const char* a, const char* b);           // ASCII case-insensitive, '/' == '\'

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
// SHA-256 of a file (UTF-8 path, any length). size (may be null) gets its size.
u8 file_sha256(const char* path, u8 sha[SHA_SIZE], u64* size, const std::atomic<bool>* cancel);
// Size of a file; false when it's missing or not a regular file.
bool file_size_of(const char* path, u64* size);
// `root` + '\' + rel with '/' turned into '\'. False when it doesn't fit.
bool path_under(char* out, u32 cap, const char* root, const char* rel);
// Renames a file (never replaces unless `replace`), creating the destination's parent folders. Sharing violations
// and access denied are retried for up to retry_ms. Returns the Win32 error (0 = done).
u32 file_move(const char* from, const char* to, bool replace, u32 retry_ms);
// Deletes a folder tree, best effort (files in use stay). True when the folder is gone.
bool dir_delete_tree(const char* dir);
// Creates the folder and its parents; the working folder is marked hidden.
bool dir_make(const char* dir);

// ---- HTTP (fetch.cpp) ----

struct FetchCtx {
    const char* user_agent;
    const std::atomic<bool>* cancel;
    std::atomic<u64>* progress;     // bytes received are added here (may be null)
    void (*on_progress)(void* user);
    void* user;
};
// GET into memory (at most max bytes). `extra_headers` "Name: v\r\n" lines or null. status gets the HTTP status;
// true when a complete response arrived (any status).
bool fetch_mem(const FetchCtx* f, const char* url, const char* extra_headers, u32 max, Vec<char>* body,
               Vec<char>* headers, u32* status, char* err, u32 cap);
// GET bytes [offset, offset + len) into memory; requires a 206 answer with a matching Content-Range. not_partial is
// set (and false returned) when the server answered 200 with the whole file instead.
bool fetch_range_mem(const FetchCtx* f, const char* url, u64 offset, u32 len, Vec<u8>* out, bool* not_partial, char* err,
                     u32 cap);
// GET (the whole file, or [offset, offset + len) when len != 0) into a new file at `path` (replaced). The bytes are
// SHA-256 hashed while written: sha (may be null) gets the digest. Exactly `expect_size` bytes are required when it
// isn't ~0ull.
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

// Folder names under "<root>\.extupdate".
void tag_dir_name(const char* tag, char* out, u32 cap);     // tag made safe for a folder name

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

// Starts the exe again with `args` (null = this process's arguments) and the relaunch handshake variable.
bool relaunch_self(const char* args, const char* tag, char* err, u32 cap);
constexpr const wchar_t* RELAUNCH_ENV = L"EXTUPDATE_RELAUNCH";

// Shared by updater.cpp and tests.
const char* api_base_default();
