// The process-wide updater: config, status, the worker thread (check, download) and the public API.
#include "internal.h"
#include "zc/appdirs.h"
#include "zc/crypto.h"
#include "zc/file.h"
#include "zc/fileio.h"
#include "zc/hashmap.h"
#include "zc/http.h"
#include "zc/jobs.h"
#include "zc/str.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char* api_base_default() { return "https://api.github.com"; }

namespace {

constexpr u32 RANGE_MAX_ENTRIES = 64;   // more changed zip entries than this: fetch the whole zip
constexpr u32 LOCAL_HEADER_SLACK = 512; // fetched past an entry's central-directory name + extra for its local header
constexpr u32 APPLY_RETRY_MS = 10000;

// A file to download.
struct Want {
    u32 path;                   // offset in Check.strs
    u8 sha[SHA_SIZE];
    u64 size;                   // expected size, ~0ull when unknown
    i32 asset;                  // release asset index, or -1: zip entry `entry`
    u32 entry;
    bool sha_known;             // false: an asset without a digest (API fallback); `sha` is set when it's downloaded
};
struct Remove {
    u32 path;
    u8 sha[SHA_SIZE];
};

// What a check found (owned by the worker while it runs, read by the next download).
struct Check {
    Release rel;
    Vec<Want> want;
    Vec<Remove> remove;
    Vec<char> strs;
    Vec<char> manifest_text;    // the release manifest (empty: digest mode)
    i32 archive;                // zip asset index or -1
    bool zip_loaded;            // `zip` holds its central directory
    bool zip_whole;             // fetch the whole zip (many entries changed, or no range support)
    ZipDir zip;
    u32 strip;                  // bytes of the zip's top-level folder prefix ("App-1.0/") skipped in names
    u64 download_bytes;
    bool no_api;                // the release came from the web fallback (no digests)
};

void check_free(Check* c) {
    release_free(&c->rel);
    vec_free(&c->want);
    vec_free(&c->remove);
    vec_free(&c->strs);
    vec_free(&c->manifest_text);
    zip_free(&c->zip);
    *c = {};
    c->archive = -1;
}

struct Updater {
    SRWLOCK lock;
    bool inited;
    ExtupConfig cfg;
    Vec<char> cfg_strs;         // copies of the config strings
    char root[PATH_CAP];
    ExtupStatus st;
    Vec<char> notes;
    Check chk;
    char tag_dir[80];           // staged update ready to apply ("" = none)
    void* thread;
    std::atomic<bool> busy;
    std::atomic<bool> cancel;
    std::atomic<u64> done_bytes;
    ULONGLONG last_notify;
};

Updater g = { SRWLOCK_INIT };

struct Lock {
    Lock() { AcquireSRWLockExclusive(&g.lock); }
    ~Lock() { ReleaseSRWLockExclusive(&g.lock); }
};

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

void notify() {
    if (g.cfg.notify) g.cfg.notify(g.cfg.notify_user);
}

void set_state(u8 state, const char* error = nullptr) {
    {
        Lock l;
        g.st.state = state;
        if (error) str_copy(g.st.error, sizeof(g.st.error), error);
        else if (state != EXTUP_ERROR && state != EXTUP_DISABLED) g.st.error[0] = 0;
    }
    notify();
}

void on_progress(void*) {
    const ULONGLONG now = GetTickCount64();
    if (now - g.last_notify < 100) return;      // racy by design: at most a few extra notifications
    g.last_notify = now;
    notify();
}

FetchCtx fetch_ctx() {
    FetchCtx f = {};
    f.user_agent = g.cfg.user_agent;
    f.cancel = &g.cancel;
    f.progress = &g.done_bytes;
    f.on_progress = on_progress;
    return f;
}

// "<path>.part", with the folder it goes in created.
bool part_path(char* out, u32 cap, const char* path) {
    const size_t n = strlen(path);
    if (n + 6 > cap) return false;
    memcpy(out, path, n);
    memcpy(out + n, ".part", 6);
    char dir[PATH_CAP];
    path_dir_of(dir, sizeof(dir), out);
    return dir[0] && dir_make(dir);
}

bool name_ok(const char* s) {
    if (!s || !*s || strlen(s) > 100) return false;
    for (const char* c = s; *c; ++c)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '-' || *c == '_' ||
              *c == '.'))
            return false;
    return strcmp(s, ".") != 0 && strcmp(s, "..") != 0;
}

// Only download from this repository's release files (printable ASCII URL under the download base).
bool asset_url_ok(const char* url) {
    char prefix[512];
    snprintf(prefix, sizeof(prefix), "%s%s/%s/releases/download/", g.cfg.download_base, g.cfg.owner, g.cfg.repo);
    const size_t n = strlen(prefix);
    if (_strnicmp(url, prefix, n) != 0 || !url[n]) return false;
    for (const char* c = url; *c; ++c)
        if ((u8)*c <= 0x20 || (u8)*c >= 0x7F || *c == '\\') return false;
    return true;
}

bool stage_dir(char* out, u32 cap, const char* tag_dir) {
    char rel[128];
    snprintf(rel, sizeof(rel), EXTUP_DIR "\\stage\\%s", tag_dir);
    return path_under(out, cap, g.root, rel);
}

// ---- check ----

void archive_name(const char* tag, char* out, u32 cap);
bool version_gated();
bool release_from_web(struct Check* c, u32 api_status, char* err, u32 cap);

bool load_zip_dir(Check* c, char* err, u32 cap) {
    const ReleaseAsset* a = &c->rel.assets.data[c->archive];
    FetchCtx f = fetch_ctx();
    f.progress = nullptr;
    const u64 size = a->size;
    if (size < ZIP_EOCD_SIZE) return fail(err, cap, "%s is not a zip", a->name);
    const u32 tail_len = (u32)(size < ZIP_TAIL_MAX ? size : ZIP_TAIL_MAX);
    Vec<u8> buf = {};
    bool not_partial = false;
    ZipEnd end = {};
    bool ok = fetch_range_mem(&f, a->url, size - tail_len, tail_len, &buf, &not_partial, err, cap) &&
              zip_find_end(buf.data, buf.count, size, &end, err, cap);
    if (ok && end.need_zip64)
        ok = fetch_range_mem(&f, a->url, end.zip64_offset, ZIP64_EOCD_SIZE, &buf, &not_partial, err, cap) &&
             zip_parse_zip64_end(buf.data, buf.count, size, &end, err, cap);
    if (ok && end.cd_size > ZIP_MAX_CD_SIZE) ok = fail(err, cap, "%s: central directory too big", a->name);
    if (ok && end.cd_size)
        ok = fetch_range_mem(&f, a->url, end.cd_offset, (u32)end.cd_size, &buf, &not_partial, err, cap);
    if (ok) ok = zip_parse_cd(buf.data, buf.count, end.entry_count, size, &c->zip, err, cap);
    vec_free(&buf);
    if (!ok && not_partial) {
        c->zip_whole = true;    // no byte ranges: the whole zip is fetched and read locally
        return true;
    }
    c->zip_loaded = ok;
    return ok;
}

// Length of the single top-level folder all file entries are in ("App-1.0/"), else 0.
u32 zip_common_prefix(const ZipDir* z) {
    const char* first = nullptr;
    u32 len = 0;
    for (u32 i = 0; i < z->entries.count; ++i) {
        const ZipEntry* e = &z->entries.data[i];
        const char* name = zip_name(z, e);
        if (e->is_dir) continue;
        const char* slash = strchr(name, '/');
        if (!slash) return 0;
        if (!first) {
            first = name;
            len = (u32)(slash - name) + 1;
        } else if ((u32)(slash - name) + 1 != len || memcmp(name, first, len) != 0) {
            return 0;
        }
    }
    return first ? len : 0;
}

u64 path_hash_ci(const char* s) {
    char buf[EXTUP_PATH_MAX];
    u32 n = 0;
    for (; s[n] && n < sizeof(buf); ++n) buf[n] = s[n] >= 'A' && s[n] <= 'Z' ? (char)(s[n] + 32) : s[n];
    return hash64(buf, n);
}

// Zip entry for a manifest path, or ~0u.
u32 zip_lookup(const Check* c, const HashMap* index, const char* path) {
    u32 i;
    if (!hm_get(index, path_hash_ci(path), &i)) return ~0u;
    const ZipEntry* e = &c->zip.entries.data[i];
    return path_ieq(zip_name(&c->zip, e) + c->strip, path) ? i : ~0u;
}

// Is the local file `rel` already what the release has? (changed: missing, other size, other hash)
bool local_changed(const char* rel, const u8 sha[SHA_SIZE], u64 size, bool* changed, char* err, u32 cap) {
    char path[PATH_CAP];
    if (!path_under(path, sizeof(path), g.root, rel)) return fail(err, cap, "path too long: %.300s", rel);
    u64 have = 0;
    if (size != ~0ull && file_size_of(path, &have) && have != size) {
        *changed = true;
        return true;
    }
    u8 local[SHA_SIZE];
    switch (file_sha256(path, local, nullptr, &g.cancel)) {
    case FH_OK: *changed = memcmp(local, sha, SHA_SIZE) != 0; return true;
    case FH_MISSING:
    case FH_ERROR: *changed = true; return true;
    case FH_IS_DIR: return fail(err, cap, "%.300s is a folder in the install folder, a file in the release", rel);
    default: return fail(err, cap, "cancelled");
    }
}

bool add_want(Check* c, const char* path, const u8 sha[SHA_SIZE], u64 size, i32 asset, u32 entry) {
    Want w = {};
    w.path = c->strs.count;
    w.size = size;
    w.asset = asset;
    w.entry = entry;
    w.sha_known = sha != nullptr;
    if (sha) memcpy(w.sha, sha, SHA_SIZE);
    return vec_append(&c->strs, path, (u32)strlen(path) + 1) && vec_push(&c->want, w);
}

bool plan_manifest(Check* c, const ReleaseAsset* ma, char* err, u32 cap) {
    if (!asset_url_ok(ma->url)) return fail(err, cap, "unexpected download URL for %s", ma->name);
    FetchCtx f = fetch_ctx();
    f.progress = nullptr;
    u32 status = 0;
    if (!fetch_mem(&f, ma->url, nullptr, MANIFEST_MAX_BYTES, &c->manifest_text, nullptr, &status, err, cap)) return false;
    if (status != 200) return fail(err, cap, "HTTP %u downloading %s", status, ma->name);
    if (ma->has_sha) {
        u8 sha[SHA_SIZE];
        if (!bcr_sha256(c->manifest_text.data ? c->manifest_text.data : "", c->manifest_text.count, sha) ||
            memcmp(sha, ma->sha, SHA_SIZE) != 0)
            return fail(err, cap, "%s doesn't match its SHA-256 digest", ma->name);
    }
    Manifest m = {};
    if (!manifest_parse(c->manifest_text.data, c->manifest_text.count, &m, err, cap)) return false;

    // Which files come from the zip (no asset of the same name)? Read its directory first: it gives sizes.
    bool need_zip = false;
    for (u32 i = 0; i < m.files.count; ++i) {
        const char* p = mf_path(&m, &m.files.data[i]);
        if (strchr(p, '/') || !release_asset(&c->rel, p)) need_zip = true;
    }
    bool ok = true;
    HashMap index = {};
    if (need_zip) {
        i32 zip = -1;
        char wanted[256] = "";
        if (g.cfg.archive_asset) archive_name(c->rel.tag, wanted, sizeof(wanted));
        for (u32 i = 0; i < c->rel.assets.count && ok; ++i) {
            const char* name = c->rel.assets.data[i].name;
            const size_t n = strlen(name);
            const bool match = g.cfg.archive_asset ? path_ieq(name, wanted)
                                                   : n > 4 && _stricmp(name + n - 4, ".zip") == 0;
            if (!match) continue;
            if (zip >= 0) ok = fail(err, cap, "the release has several zip assets: set archive_asset");
            zip = (i32)i;
        }
        if (ok && zip < 0) ok = fail(err, cap, "the release has no zip with the files its manifest lists");
        c->archive = zip;
        if (ok && !asset_url_ok(c->rel.assets.data[zip].url)) ok = fail(err, cap, "unexpected download URL for the zip");
        if (ok) ok = load_zip_dir(c, err, cap);
        if (ok && c->zip_loaded) {
            c->strip = zip_common_prefix(&c->zip);
            for (u32 i = 0; i < c->zip.entries.count && ok; ++i) {
                const ZipEntry* e = &c->zip.entries.data[i];
                if (!e->is_dir && !hm_put(&index, path_hash_ci(zip_name(&c->zip, e) + c->strip), i))
                    ok = fail(err, cap, "out of memory");
            }
        }
    }

    u32 zip_changed = 0;
    u64 zip_bytes = 0;
    for (u32 i = 0; i < m.files.count && ok; ++i) {
        const ManifestEntry* me = &m.files.data[i];
        const char* p = mf_path(&m, me);
        const ReleaseAsset* a = strchr(p, '/') ? nullptr : release_asset(&c->rel, p);
        i32 asset = a ? (i32)(a - c->rel.assets.data) : -1;
        u32 entry = ~0u;
        u64 size = ~0ull;
        if (a) {
            if (a->has_sha && memcmp(a->sha, me->sha, SHA_SIZE) != 0)
                ok = fail(err, cap, "release asset %s doesn't match the manifest", a->name);
            else if (!asset_url_ok(a->url))
                ok = fail(err, cap, "unexpected download URL for %s", a->name);
            size = a->size;
        } else if (c->zip_loaded) {
            entry = zip_lookup(c, &index, p);
            if (entry == ~0u) ok = fail(err, cap, "the release zip has no %.300s", p);
            else size = c->zip.entries.data[entry].usize;
        }
        bool changed = false;
        if (ok) ok = local_changed(p, me->sha, size, &changed, err, cap);
        if (!ok || !changed) continue;
        if (!add_want(c, p, me->sha, size, asset, entry)) ok = fail(err, cap, "out of memory");
        if (a) {
            c->download_bytes += a->size;
        } else {
            ++zip_changed;
            if (c->zip_loaded) zip_bytes += c->zip.entries.data[entry].csize;
        }
    }
    if (ok && zip_changed) {
        const u64 zip_size = c->rel.assets.data[c->archive].size;
        if (c->zip_whole || zip_changed > RANGE_MAX_ENTRIES || zip_bytes > zip_size / 2) c->zip_whole = true;
        c->download_bytes += c->zip_whole ? zip_size : zip_bytes;
    }

    // Files an earlier update installed that this release dropped (only if unmodified: checked again at apply).
    Manifest old = {};
    if (ok && !(g.cfg.flags & EXTUP_NO_PRUNE) && install_record_load(g.root, &old)) {
        HashMap now = {};
        for (u32 i = 0; i < m.files.count && ok; ++i)
            if (!hm_put(&now, path_hash_ci(mf_path(&m, &m.files.data[i])), i)) ok = fail(err, cap, "out of memory");
        for (u32 i = 0; i < old.files.count && ok; ++i) {
            const char* p = mf_path(&old, &old.files.data[i]);
            u32 j;
            if (hm_get(&now, path_hash_ci(p), &j) && path_ieq(mf_path(&m, &m.files.data[j]), p)) continue;
            bool changed = true;
            if (!local_changed(p, old.files.data[i].sha, ~0ull, &changed, err, cap)) {
                err[0] = 0;     // a folder now: leave it
                continue;
            }
            if (changed) continue;  // modified or gone: leave it
            Remove r = {};
            r.path = c->strs.count;
            memcpy(r.sha, old.files.data[i].sha, SHA_SIZE);
            if (!vec_append(&c->strs, p, (u32)strlen(p) + 1) || !vec_push(&c->remove, r)) ok = fail(err, cap, "out of memory");
        }
        hm_free(&now);
        manifest_free(&old);
    }
    hm_free(&index);
    manifest_free(&m);
    return ok;
}

// cfg.archive_asset with "{version}" (the tag without its 'v') / "{tag}" filled in: "Overseer-{version}-win-x64.zip".
void archive_name(const char* tag, char* out, u32 cap) {
    const char* version = tag[0] == 'v' || tag[0] == 'V' ? tag + 1 : tag;
    u32 o = 0;
    for (const char* s = g.cfg.archive_asset; *s && o + 1 < cap;) {
        const char* ins = strncmp(s, "{version}", 9) == 0 ? version : strncmp(s, "{tag}", 5) == 0 ? tag : nullptr;
        if (ins) {
            o += str_copy(out + o, cap - o, ins);
            s += ins == version ? 9 : 5;
        } else {
            out[o++] = *s++;
        }
    }
    out[o] = 0;
}

// Only releases newer than the running version are offered (so a newer tag means new files).
bool version_gated() { return g.cfg.current_version && !(g.cfg.flags & EXTUP_HASH_ONLY); }

void url_encode(const char* s, char* out, u32 cap) {
    static const char hex[] = "0123456789ABCDEF";
    u32 n = 0;
    for (; *s && n + 4 < cap; ++s) {
        const u8 ch = (u8)*s;
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' ||
            ch == '_' || ch == '~') {
            out[n++] = (char)ch;
        } else {
            out[n++] = '%';
            out[n++] = hex[ch >> 4];
            out[n++] = hex[ch & 15];
        }
    }
    out[n] = 0;
}

int hexdig(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

// Adds an asset of the web-fallback release if it exists (its size from a one-byte range request).
bool web_asset(Check* c, const char* name, bool* found, char* err, u32 cap) {
    *found = false;
    if (release_asset(&c->rel, name)) {
        *found = true;
        return true;
    }
    ReleaseAsset a = {};
    if (!copy_fit(a.name, sizeof(a.name), name)) return true;
    char tag[200], file[800];
    url_encode(c->rel.tag, tag, sizeof(tag));
    url_encode(name, file, sizeof(file));
    snprintf(a.url, sizeof(a.url), "%s%s/%s/releases/download/%s/%s", g.cfg.download_base, g.cfg.owner, g.cfg.repo, tag, file);
    FetchCtx f = fetch_ctx();
    f.progress = nullptr;
    bool missing = false;
    if (!fetch_size(&f, a.url, &a.size, &missing, err, cap)) {
        if (!missing) return false;
        err[0] = 0;
        return true;
    }
    *found = true;
    return vec_push(&c->rel.assets, a) || fail(err, cap, "out of memory");
}

// The GitHub API refused (rate limit): the latest release's tag from github.com's /releases/latest redirect, and the
// assets the update needs by their download URLs (no digests: the manifest, or TLS alone for a single exe).
bool release_from_web(Check* c, u32 api_status, char* err, u32 cap) {
    c->no_api = true;
    release_free(&c->rel);
    c->rel = {};
    char url[512], location[1024];
    snprintf(url, sizeof(url), "%s%s/%s/releases/latest", g.cfg.download_base, g.cfg.owner, g.cfg.repo);
    FetchCtx f = fetch_ctx();
    f.progress = nullptr;
    u32 status = 0;
    if (!fetch_redirect(&f, url, location, sizeof(location), &status, err, cap)) return false;
    const char* t = strstr(location, "/releases/tag/");
    if (status < 300 || status >= 400 || !t)
        return fail(err, cap, "GitHub's API answered HTTP %u (rate limit?) and %s has no latest release", api_status, url);
    t += 14;
    u32 n = 0;
    for (; *t && *t != '?' && *t != '#' && n + 1 < sizeof(c->rel.tag); ++t) {
        if (*t == '%' && hexdig(t[1]) >= 0 && hexdig(t[2]) >= 0) {
            c->rel.tag[n++] = (char)(hexdig(t[1]) << 4 | hexdig(t[2]));
            t += 2;
        } else {
            c->rel.tag[n++] = *t;
        }
    }
    c->rel.tag[n] = 0;
    for (u32 i = 0; i < n; ++i)
        if ((u8)c->rel.tag[i] < 0x20) return fail(err, cap, "bad release tag");
    if (!n) return fail(err, cap, "bad release tag");
    copy_fit(c->rel.name, sizeof(c->rel.name), c->rel.tag);
    if (strncmp(location, g.cfg.download_base, strlen(g.cfg.download_base)) == 0)
        copy_fit(c->rel.html_url, sizeof(c->rel.html_url), location);
    if (version_gated() && extup_version_compare(c->rel.tag, g.cfg.current_version) <= 0) return true;   // no need

    // The manifest, then every top-level file it lists (each may be its own asset).
    bool found = false;
    const char* manifest_name = g.cfg.manifest_asset ? g.cfg.manifest_asset : "SHA256SUMS.txt";
    if (!web_asset(c, manifest_name, &found, err, cap)) return false;
    bool need_zip = !found;
    if (found) {
        const ReleaseAsset* ma = release_asset(&c->rel, manifest_name);
        Vec<char> text = {};
        u32 st = 0;
        bool ok = fetch_mem(&f, ma->url, nullptr, MANIFEST_MAX_BYTES, &text, nullptr, &st, err, cap) &&
                  (st == 200 || fail(err, cap, "HTTP %u downloading %s", st, manifest_name));
        Manifest m = {};
        ok = ok && manifest_parse(text.data, text.count, &m, err, cap);
        vec_free(&text);
        u32 probes = 0;
        for (u32 i = 0; i < m.files.count && ok; ++i) {
            const char* p = mf_path(&m, &m.files.data[i]);
            if (strchr(p, '/')) {
                need_zip = true;
                continue;
            }
            if (++probes > 32) {
                need_zip = true;    // many loose files: they come from the zip
                break;
            }
            bool got = false;
            ok = web_asset(c, p, &got, err, cap);
            need_zip = need_zip || !got;
        }
        manifest_free(&m);
        if (!ok) return false;
    } else {
        char exe[PATH_CAP];     // no manifest: the running exe
        if (exe_path(exe, sizeof(exe))) {
            const char* name = exe + strlen(exe);
            while (name > exe && name[-1] != '\\' && name[-1] != '/') --name;
            if (!web_asset(c, name, &found, err, cap)) return false;
        }
    }
    if (need_zip && g.cfg.archive_asset) {
        char name[256];
        archive_name(c->rel.tag, name, sizeof(name));
        if (!web_asset(c, name, &found, err, cap)) return false;
    }
    return true;
}

// No manifest: the running exe and every asset that exists in the install folder, by GitHub's digests.
bool plan_digests(Check* c, char* err, u32 cap) {
    char exe[PATH_CAP], exe_rel[PATH_CAP] = "";
    if (exe_path(exe, sizeof(exe))) {
        const size_t n = strlen(g.root);
        if (_strnicmp(exe, g.root, n) == 0 && (exe[n] == '\\' || exe[n] == '/')) str_copy(exe_rel, sizeof(exe_rel), exe + n + 1);
    }
    bool exe_found = false;
    for (u32 i = 0; i < c->rel.assets.count; ++i) {
        const ReleaseAsset* a = &c->rel.assets.data[i];
        if (!extup_rel_ok(a->name)) continue;
        const bool is_exe = exe_rel[0] && path_ieq(a->name, exe_rel);
        char local[PATH_CAP];
        if (!is_exe && (!path_under(local, sizeof(local), g.root, a->name) || !path_is_file(local))) continue;
        if (!asset_url_ok(a->url)) return fail(err, cap, "unexpected download URL for %s", a->name);
        bool changed = false;
        if (a->has_sha) {
            if (!local_changed(a->name, a->sha, a->size, &changed, err, cap)) return false;
        } else if (!c->no_api) {
            if (is_exe) return fail(err, cap, "release asset %s has no SHA-256 digest (add a manifest)", a->name);
            continue;
        } else {
            // Web fallback, no digest: a newer version means a new file; without version gating, only a size change.
            u64 have = ~0ull;
            if (!path_under(local, sizeof(local), g.root, a->name)) return fail(err, cap, "path too long");
            changed = !file_size_of(local, &have) || have != a->size || version_gated();
        }
        exe_found = exe_found || is_exe;
        if (!changed) continue;
        if (!add_want(c, a->name, a->has_sha ? a->sha : nullptr, a->size, (i32)i, 0)) return fail(err, cap, "out of memory");
        c->download_bytes += a->size;
    }
    if (exe_rel[0] && !exe_found) return fail(err, cap, "the latest release has no asset named %s", exe_rel);
    return true;
}

bool do_check(u32 flags, char* err, u32 cap) {
    Check* c = &g.chk;
    check_free(c);
    char url[512];
    snprintf(url, sizeof(url), "%s/repos/%s/%s/releases/latest", g.cfg.api_base, g.cfg.owner, g.cfg.repo);
    FetchCtx f = fetch_ctx();
    f.progress = nullptr;
    Vec<char> body = {}, headers = {};
    u32 status = 0;
    bool ok = fetch_mem(&f, url, "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n",
                        API_MAX_BYTES, &body, &headers, &status, err, cap);
    bool use_web = false;
    if (ok && status != 200) {
        ok = false;
        if (status == 404) fail(err, cap, "%s/%s has no published release", g.cfg.owner, g.cfg.repo);
        else if (status == 403 || status == 429 || status >= 500) use_web = true;      // rate limit (60 / hour / IP)
        else fail(err, cap, "GitHub answered HTTP %u", status);
    }
    if (ok) ok = release_parse(body.data, body.count, &c->rel, err, cap);
    vec_free(&body);
    vec_free(&headers);
    if (use_web) ok = release_from_web(c, status, err, cap);
    if (!ok) return false;
    if (c->rel.draft || c->rel.prerelease) return fail(err, cap, "the latest release is a draft / prerelease");
    {
        Lock l;
        copy_fit(g.st.tag, sizeof(g.st.tag), c->rel.tag);
        str_copy(g.st.name, sizeof(g.st.name), c->rel.name[0] ? c->rel.name : c->rel.tag);
        str_copy(g.st.url, sizeof(g.st.url), c->rel.html_url);
        str_copy(g.st.published, sizeof(g.st.published), c->rel.published);
        g.notes.count = 0;
        vec_append(&g.notes, c->rel.body.data ? c->rel.body.data : "", c->rel.body.count);
        g.st.skipped = false;
        g.st.files_changed = g.st.files_removed = 0;
        g.st.download_bytes = g.st.done_bytes = 0;
    }
    if (!(flags & EXTUP_CHECK_IGNORE_SKIP) && g.cfg.skip_tag && strcmp(g.cfg.skip_tag, c->rel.tag) == 0) {
        Lock l;
        g.st.skipped = true;
        g.st.state = EXTUP_UP_TO_DATE;
        return true;
    }
    if (!(g.cfg.flags & EXTUP_HASH_ONLY) && g.cfg.current_version &&
        extup_version_compare(c->rel.tag, g.cfg.current_version) <= 0) {
        Lock l;
        g.st.state = EXTUP_UP_TO_DATE;
        return true;
    }
    const char* manifest_name = g.cfg.manifest_asset ? g.cfg.manifest_asset : "SHA256SUMS.txt";
    const ReleaseAsset* ma = release_asset(&c->rel, manifest_name);
    ok = ma ? plan_manifest(c, ma, err, cap) : plan_digests(c, err, cap);
    if (!ok) return false;
    Lock l;
    g.st.files_changed = c->want.count;
    g.st.files_removed = c->remove.count;
    g.st.download_bytes = c->download_bytes;
    g.st.state = c->want.count || c->remove.count ? EXTUP_AVAILABLE : EXTUP_UP_TO_DATE;
    return true;
}

// ---- download ----

struct OutFile {
    HANDLE h;
    BcrHash hash;
    bool failed;
};

bool out_sink(void* user, const u8* p, u32 n) {
    OutFile* o = (OutFile*)user;
    if (g.cancel.load() || !file_write_all(o->h, p, n) || !bcr_hash_update(&o->hash, p, n)) o->failed = true;
    return !o->failed;
}

// Decodes zip entry data into `path` and hashes it.
bool extract_to(const ZipEntry* e, const u8* data, u64 len, const char* path, u8 sha[SHA_SIZE], char* err, u32 cap) {
    wchar_t w[PATH_CAP];
    if (!path_wide_long(path, w, ARRAY_COUNT(w))) return fail(err, cap, "path too long: %.300s", path);
    OutFile o = {};
    o.h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (o.h == INVALID_HANDLE_VALUE) return fail(err, cap, "can't write %.300s (%lu)", path, GetLastError());
    if (!bcr_hash_begin(&o.hash, BCR_SHA256)) {
        CloseHandle(o.h);
        return fail(err, cap, "SHA-256 failed");
    }
    bool ok = zip_extract(e, data, len, out_sink, &o, err, cap);
    if (o.failed) ok = g.cancel.load() ? fail(err, cap, "cancelled") : fail(err, cap, "%.300s: write failed (disk full?)", path);
    if (!FlushFileBuffers(o.h) && ok) ok = fail(err, cap, "%.300s: write failed", path);
    CloseHandle(o.h);
    if (!bcr_hash_end(&o.hash, sha) && ok) ok = fail(err, cap, "SHA-256 failed");
    return ok;
}

bool staged_ok(const char* path, const u8 sha[SHA_SIZE]) {
    u8 have[SHA_SIZE];
    return file_sha256(path, have, nullptr, &g.cancel) == FH_OK && memcmp(have, sha, SHA_SIZE) == 0;
}

// Verifies the .part file's digest and renames it into place.
bool finish_part(const char* part, const char* path, const u8 got[SHA_SIZE], const u8 want[SHA_SIZE], const char* rel,
                 char* err, u32 cap) {
    if (want && memcmp(got, want, SHA_SIZE) != 0) {
        file_delete(part);
        return fail(err, cap, "%.300s: downloaded file doesn't match its SHA-256", rel);
    }
    const u32 e = file_move(part, path, true, 2000);
    return e ? fail(err, cap, "can't stage %.300s (%u)", rel, e) : true;
}

bool map_file(const char* path, MappedFile* m, char* err, u32 cap) {
    wchar_t w[PATH_CAP];
    if (!path_wide_long(path, w, ARRAY_COUNT(w)) || !file_map(m, w)) return fail(err, cap, "can't read %.300s", path);
    return true;
}

// Every zip entry the update needs, from a local copy of the whole zip.
bool extract_from_local_zip(Check* c, const char* files, const char* zip_path, char* err, u32 cap) {
    MappedFile mf = {};
    if (!map_file(zip_path, &mf, err, cap)) return false;
    bool ok = true;
    if (!c->zip_loaded) {       // the directory couldn't be read with ranges at check time
        ZipEnd end = {};
        const u32 tail = (u32)(mf.size < ZIP_TAIL_MAX ? mf.size : ZIP_TAIL_MAX);
        ok = zip_find_end(mf.data + mf.size - tail, tail, mf.size, &end, err, cap);
        if (ok && end.need_zip64)
            ok = end.zip64_offset + ZIP64_EOCD_SIZE <= mf.size &&
                 zip_parse_zip64_end(mf.data + end.zip64_offset, ZIP64_EOCD_SIZE, mf.size, &end, err, cap);
        if (ok && (end.cd_offset > mf.size || end.cd_size > mf.size - end.cd_offset)) ok = fail(err, cap, "bad zip");
        if (ok) ok = zip_parse_cd(mf.data + end.cd_offset, end.cd_size, end.entry_count, mf.size, &c->zip, err, cap);
        if (ok) {
            c->zip_loaded = true;
            c->strip = zip_common_prefix(&c->zip);
        }
    }
    HashMap index = {};
    for (u32 i = 0; i < c->zip.entries.count && ok; ++i)
        if (!c->zip.entries.data[i].is_dir && !hm_put(&index, path_hash_ci(zip_name(&c->zip, &c->zip.entries.data[i]) + c->strip), i))
            ok = fail(err, cap, "out of memory");
    for (u32 i = 0; i < c->want.count && ok; ++i) {
        Want* w = &c->want.data[i];
        if (w->asset >= 0) continue;
        const char* rel = c->strs.data + w->path;
        w->entry = zip_lookup(c, &index, rel);
        if (w->entry == ~0u) {
            ok = fail(err, cap, "the release zip has no %.300s", rel);
            break;
        }
        char path[PATH_CAP], part[PATH_CAP];
        if (!path_under(path, sizeof(path), files, rel) || !part_path(part, sizeof(part), path)) {
            ok = fail(err, cap, "path too long: %.300s", rel);
            break;
        }
        if (staged_ok(path, w->sha)) continue;
        const ZipEntry* e = &c->zip.entries.data[w->entry];
        u64 data_off = 0;
        u8 sha[SHA_SIZE];
        ok = e->local_offset < mf.size &&
             zip_local_data_offset(mf.data + e->local_offset, (u32)(mf.size - e->local_offset < 65536 + 30 ? mf.size - e->local_offset : 65536 + 30),
                                   e, mf.size, &data_off, err, cap);
        if (ok && (data_off > mf.size || e->csize > mf.size - data_off)) ok = fail(err, cap, "bad zip entry %.300s", rel);
        if (ok) ok = extract_to(e, mf.data + data_off, e->csize, part, sha, err, cap) &&
                     finish_part(part, path, sha, w->sha, rel, err, cap);
    }
    hm_free(&index);
    file_unmap(&mf);
    return ok;
}

// One zip entry fetched with a range request: its local header (+ slack for the header's extra field) and data.
bool extract_by_range(Check* c, const Want* w, const char* path, const char* tmp, char* err, u32 cap) {
    const ReleaseAsset* a = &c->rel.assets.data[c->archive];
    const ZipEntry* e = &c->zip.entries.data[w->entry];
    const char* rel = c->strs.data + w->path;
    FetchCtx f = fetch_ctx();
    const u64 head = ZIP_LOCAL_HEADER_SIZE + (u64)e->name_len + LOCAL_HEADER_SLACK;
    u64 len = head + e->csize;
    if (e->local_offset >= a->size) return fail(err, cap, "bad zip entry %.300s", rel);
    if (len > a->size - e->local_offset) len = a->size - e->local_offset;
    if (!fetch_file(&f, a->url, e->local_offset, len, ~0ull, tmp, nullptr, err, cap)) return false;
    MappedFile mf = {};
    if (!map_file(tmp, &mf, err, cap)) return false;
    u64 data_off = 0;
    bool ok = zip_local_data_offset(mf.data, (u32)(mf.size < 65536 + 30 ? mf.size : 65536 + 30), e, a->size, &data_off, err, cap);
    const u64 skip = data_off - e->local_offset;
    if (ok && skip + e->csize > mf.size) {
        // The local extra field was longer than the slack: fetch exactly the data.
        file_unmap(&mf);
        ok = fetch_file(&f, a->url, data_off, e->csize, ~0ull, tmp, nullptr, err, cap) && map_file(tmp, &mf, err, cap);
        if (ok) ok = mf.size == e->csize ? true : fail(err, cap, "bad zip entry %.300s", rel);
        u8 sha[SHA_SIZE];
        char part[PATH_CAP];
        if (ok) ok = part_path(part, sizeof(part), path) && extract_to(e, mf.data, mf.size, part, sha, err, cap) &&
                     finish_part(part, path, sha, w->sha, rel, err, cap);
    } else if (ok) {
        u8 sha[SHA_SIZE];
        char part[PATH_CAP];
        ok = part_path(part, sizeof(part), path) && extract_to(e, mf.data + skip, e->csize, part, sha, err, cap) &&
             finish_part(part, path, sha, w->sha, rel, err, cap);
    }
    file_unmap(&mf);
    file_delete(tmp);
    return ok;
}

// Removes stage\* folders other than `keep`.
void remove_other_stages(const char* keep) {
    char stage_root[PATH_CAP], pattern[PATH_CAP];
    if (!path_under(stage_root, sizeof(stage_root), g.root, EXTUP_DIR "/stage") ||
        !path_join(pattern, sizeof(pattern), stage_root, "*"))
        return;
    wchar_t w[PATH_CAP];
    if (!path_wide_long(pattern, w, ARRAY_COUNT(w))) return;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileExW(w, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        char name[256], dir[PATH_CAP];
        if (fd.cFileName[0] == L'.' || !utf8_from_wide(name, sizeof(name), fd.cFileName) || strcmp(name, keep) == 0) continue;
        if (path_join(dir, sizeof(dir), stage_root, name)) dir_delete_tree(dir);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}

bool do_download(char* err, u32 cap) {
    Check* c = &g.chk;
    void* lock = lock_acquire(g.root, 2000);
    if (!lock) return fail(err, cap, "can't write to the install folder (or another copy of the app is updating it)");
    char tag_dir[80], stage[PATH_CAP], files[PATH_CAP];
    tag_dir_name(c->rel.tag, tag_dir, sizeof(tag_dir));
    bool ok = stage_dir(stage, sizeof(stage), tag_dir) && path_join(files, sizeof(files), stage, "files");
    if (!ok) fail(err, cap, "install path too long");
    if (ok) {
        remove_other_stages(tag_dir);
        char plan_file[PATH_CAP];
        if (path_join(plan_file, sizeof(plan_file), stage, "plan.txt")) file_delete(plan_file);    // not ready until rewritten
        ok = dir_make(files) || fail(err, cap, "can't create %.300s", files);
    }
    g.done_bytes = 0;

    // Single files (release assets).
    for (u32 i = 0; i < c->want.count && ok; ++i) {
        Want* w = &c->want.data[i];
        if (w->asset < 0) continue;
        const char* rel = c->strs.data + w->path;
        char path[PATH_CAP], part[PATH_CAP];
        if (!path_under(path, sizeof(path), files, rel) || !part_path(part, sizeof(part), path)) {
            ok = fail(err, cap, "path too long: %.300s", rel);
            break;
        }
        if (w->sha_known && staged_ok(path, w->sha)) {
            g.done_bytes += w->size;
            continue;
        }
        u8 sha[SHA_SIZE];
        const FetchCtx f = fetch_ctx();
        ok = fetch_file(&f, c->rel.assets.data[w->asset].url, 0, 0, w->size, part, sha, err, cap) &&
             finish_part(part, path, sha, w->sha_known ? w->sha : nullptr, rel, err, cap);
        if (ok && !w->sha_known) {
            memcpy(w->sha, sha, SHA_SIZE);
            w->sha_known = true;
        }
    }

    // Zip entries: each by a range request, or all from a local copy of the zip.
    bool any_zip = false;
    for (u32 i = 0; i < c->want.count; ++i) any_zip = any_zip || c->want.data[i].asset < 0;
    if (ok && any_zip && !c->zip_whole) {
        char tmp[PATH_CAP];
        ok = path_join(tmp, sizeof(tmp), stage, "entry.tmp") || fail(err, cap, "install path too long");
        for (u32 i = 0; i < c->want.count && ok; ++i) {
            const Want* w = &c->want.data[i];
            if (w->asset >= 0) continue;
            char path[PATH_CAP];
            if (!path_under(path, sizeof(path), files, c->strs.data + w->path)) {
                ok = fail(err, cap, "path too long");
                break;
            }
            if (staged_ok(path, w->sha)) {
                g.done_bytes += c->zip.entries.data[w->entry].csize;
                continue;
            }
            ok = extract_by_range(c, w, path, tmp, err, cap);
        }
    } else if (ok && any_zip) {
        const ReleaseAsset* a = &c->rel.assets.data[c->archive];
        char zip_path[PATH_CAP], part[PATH_CAP];
        ok = path_join(zip_path, sizeof(zip_path), stage, "archive.zip") && part_path(part, sizeof(part), zip_path);
        if (!ok) fail(err, cap, "install path too long");
        u64 have = 0;
        u8 sha[SHA_SIZE];
        const bool reuse = ok && file_size_of(zip_path, &have) && have == a->size &&
                           (!a->has_sha || (file_sha256(zip_path, sha, nullptr, &g.cancel) == FH_OK && memcmp(sha, a->sha, SHA_SIZE) == 0));
        if (ok && reuse) {
            g.done_bytes += a->size;
        } else if (ok) {
            const FetchCtx f = fetch_ctx();
            ok = fetch_file(&f, a->url, 0, 0, a->size, part, sha, err, cap);
            if (ok && a->has_sha && memcmp(sha, a->sha, SHA_SIZE) != 0) {
                file_delete(part);
                ok = fail(err, cap, "%s doesn't match its SHA-256 digest", a->name);
            }
            if (ok && file_move(part, zip_path, true, 2000)) ok = fail(err, cap, "can't stage %s", a->name);
        }
        if (ok) ok = extract_from_local_zip(c, files, zip_path, err, cap);
        if (ok) file_delete(zip_path);
    }

    // Ready: the manifest to record, then the plan (its presence marks the stage complete).
    if (ok) {
        StagedPlan plan = {};
        copy_fit(plan.tag, sizeof(plan.tag), c->rel.tag);
        for (u32 i = 0; i < c->want.count && ok; ++i)
            ok = plan_add(&plan, c->strs.data + c->want.data[i].path, c->want.data[i].sha, false);
        for (u32 i = 0; i < c->remove.count && ok; ++i)
            ok = plan_add(&plan, c->strs.data + c->remove.data[i].path, c->remove.data[i].sha, true);
        Vec<char> text = {};
        char path[PATH_CAP];
        if (ok && c->manifest_text.count)
            ok = path_join(path, sizeof(path), stage, "manifest.txt") &&
                 file_write_atomic_ex(path, c->manifest_text.data, c->manifest_text.count, ATOMIC_DEFAULT, err, cap);
        if (ok) ok = plan_format(&plan, &text) && path_join(path, sizeof(path), stage, "plan.txt") &&
                     file_write_atomic_ex(path, text.data, text.count, ATOMIC_DEFAULT, err, cap);
        if (!ok && !err[0]) fail(err, cap, "can't write the update plan");
        vec_free(&text);
        plan_free(&plan);
    }
    lock_release(lock);
    if (ok) {
        Lock l;
        copy_fit(g.tag_dir, sizeof(g.tag_dir), tag_dir);
        g.st.state = EXTUP_READY;
    }
    return ok;
}

// ---- worker ----

enum Job : u8 { JOB_CHECK, JOB_DOWNLOAD, JOB_CHECK_DOWNLOAD };
struct JobArg {
    u8 job;
    u32 flags;
};
JobArg g_job;

void worker(void*) {
    char err[512] = "";
    bool ok = true;
    if (g_job.job != JOB_DOWNLOAD) ok = do_check(g_job.flags, err, sizeof(err));
    u8 state;
    {
        Lock l;
        state = g.st.state;
    }
    if (ok && (g_job.job == JOB_DOWNLOAD || (g_job.job == JOB_CHECK_DOWNLOAD && state == EXTUP_AVAILABLE))) {
        set_state(EXTUP_DOWNLOADING);
        ok = do_download(err, sizeof(err));
    }
    {
        Lock l;
        if (!ok) {
            g.st.state = EXTUP_ERROR;
            str_copy(g.st.error, sizeof(g.st.error), g.cancel.load() ? "cancelled" : err[0] ? err : "failed");
        } else {
            g.st.error[0] = 0;
        }
        g.st.busy = false;
        g.busy = false;
    }
    notify();
}

bool start_job(u8 job, u32 flags, u8 need_state) {
    {
        Lock l;
        if (!g.inited || g.busy || g.st.state == EXTUP_DISABLED) return false;
        if (need_state != 0xFF && g.st.state != need_state) return false;
        if (g.thread) {
            thread_join(g.thread, ~0u);     // finished (busy is false): just reap it
            g.thread = nullptr;
        }
        g.busy = true;
        g.st.busy = true;
        g.cancel = false;
        g_job.job = job;
        g_job.flags = flags;
        g.st.state = job == JOB_DOWNLOAD ? EXTUP_DOWNLOADING : EXTUP_CHECKING;
        g.st.error[0] = 0;
        g.thread = thread_start(worker, nullptr, "extupdate", 0);
        if (!g.thread) {
            g.busy = false;
            g.st.busy = false;
            g.st.state = EXTUP_ERROR;
            str_copy(g.st.error, sizeof(g.st.error), "can't start a thread");
        }
    }
    notify();
    return g.thread != nullptr;
}

void stop_worker() {
    g.cancel = true;
    void* t;
    {
        Lock l;
        t = g.thread;
        g.thread = nullptr;
    }
    if (t) thread_join(t, ~0u);
}

const char* keep(Vec<char>* strs, const char* s, Vec<u32>* offsets) {
    vec_push(offsets, s ? strs->count : ~0u);
    if (s) vec_append(strs, s, (u32)strlen(s) + 1);
    return s;
}

// Applies the staged update (caller: worker idle). Keeps the pending marker on failure.
bool apply_staged(char* err, u32 cap) {
    char tag_dir[80];
    {
        Lock l;
        copy_fit(tag_dir, sizeof(tag_dir), g.tag_dir);
    }
    if (!tag_dir[0]) return fail(err, cap, "no downloaded update");
    void* lock = lock_acquire(g.root, APPLY_RETRY_MS);
    if (!lock) return fail(err, cap, "the install folder is locked by another copy of the app");
    const bool ok = install_apply(g.root, tag_dir, APPLY_RETRY_MS, err, cap);
    lock_release(lock);
    return ok;
}

// The staged plan's tag (for the next-start apply: never install a release older than the running version).
bool staged_tag(const char* tag_dir, char* out, u32 cap) {
    char stage[PATH_CAP], path[PATH_CAP];
    if (!stage_dir(stage, sizeof(stage), tag_dir) || !path_join(path, sizeof(path), stage, "plan.txt")) return false;
    char head[256];
    const u32 n = file_read_head(path, head, sizeof(head));
    if (n == ~0u) return false;
    const char* t = strstr(head, "\ntag ");
    if (!t) return false;
    t += 5;
    u32 len = 0;
    while (t[len] && t[len] != '\n') ++len;
    if (!len || len >= cap) return false;
    memcpy(out, t, len);
    out[len] = 0;
    return true;
}

}  // namespace

// ---- public API ----

u8 extup_init(const ExtupConfig* cfg) {
    stop_worker();
    {
        Lock l;     // copy the config and its strings
        vec_free(&g.cfg_strs);
        g.cfg = cfg ? *cfg : ExtupConfig{};
        const char** fields[] = { &g.cfg.owner, &g.cfg.repo, &g.cfg.current_version, &g.cfg.manifest_asset, &g.cfg.archive_asset,
                                  &g.cfg.install_dir, &g.cfg.user_agent, &g.cfg.skip_tag, &g.cfg.relaunch_args, &g.cfg.api_base,
                                  &g.cfg.download_base };
        Vec<u32> offsets = {};
        for (u32 i = 0; i < ARRAY_COUNT(fields); ++i) keep(&g.cfg_strs, *fields[i], &offsets);
        for (u32 i = 0; i < ARRAY_COUNT(fields); ++i)
            *fields[i] = offsets.count == ARRAY_COUNT(fields) && offsets.data[i] != ~0u ? g.cfg_strs.data + offsets.data[i] : nullptr;
        vec_free(&offsets);
        if (!g.cfg.api_base) g.cfg.api_base = api_base_default();
        if (!g.cfg.download_base) g.cfg.download_base = "https://github.com/";
        g.st = {};
        g.notes.count = 0;
        g.tag_dir[0] = 0;
        g.inited = true;
        g.root[0] = 0;
        if (g.cfg.install_dir) copy_fit(g.root, sizeof(g.root), g.cfg.install_dir);
        else exe_dir(g.root, sizeof(g.root));
    }

    // Started by an update: wait for the old process to be gone (it may hold a single-instance lock).
    if (!(g.cfg.flags & EXTUP_NO_RELAUNCH_ENV)) {
        wchar_t env[160];
        const DWORD n = GetEnvironmentVariableW(RELAUNCH_ENV, env, ARRAY_COUNT(env));
        if (n && n < ARRAY_COUNT(env)) {
            SetEnvironmentVariableW(RELAUNCH_ENV, nullptr);
            wchar_t* colon = wcschr(env, L':');
            if (colon) {
                *colon = 0;
                const u32 pid = (u32)wcstoul(env, nullptr, 10);
                HANDLE h = pid ? OpenProcess(SYNCHRONIZE, FALSE, pid) : nullptr;
                if (h) {
                    WaitForSingleObject(h, 15000);
                    CloseHandle(h);
                }
                utf8_from_wide_trunc(g.st.updated_to, sizeof(g.st.updated_to), colon + 1);
            }
        }
    }

    if (!g.cfg.owner || !g.cfg.repo || !name_ok(g.cfg.owner) || !name_ok(g.cfg.repo) || !g.root[0]) {
        set_state(EXTUP_DISABLED, "no valid GitHub repository configured");
        return EXTUP_INIT_FAILED;
    }
    if (!(g.cfg.flags & EXTUP_ALLOW_DEV_BUILD) && extup_is_dev_build(g.root)) {
        set_state(EXTUP_DISABLED, "a development build (CMake files next to the exe): updates are off");
        return EXTUP_INIT_OK;
    }
    char work[PATH_CAP];
    if (!path_join(work, sizeof(work), g.root, EXTUP_DIR) || !path_is_dir(work)) return EXTUP_INIT_OK;
    void* lock = lock_acquire(g.root, 2000);
    if (!lock) return EXTUP_INIT_OK;     // another copy is updating: leave it to that one
    install_recover(g.root);

    u8 result = EXTUP_INIT_OK;
    Pending p;
    if (pending_read(g.root, &p) && !(p.owner_pid && process_alive(p.owner_pid, p.owner_created))) {
        char tag[64] = "";
        const bool stale = !staged_tag(p.tag_dir, tag, sizeof(tag)) ||
                           (g.cfg.current_version && !(g.cfg.flags & EXTUP_HASH_ONLY) &&
                            extup_version_compare(tag, g.cfg.current_version) <= 0);
        if (stale || p.attempts >= 3) {
            pending_clear(g.root);
            char stage[PATH_CAP];
            if (stage_dir(stage, sizeof(stage), p.tag_dir)) dir_delete_tree(stage);
        } else {
            p.attempts++;
            p.owner_pid = 0;
            pending_write(g.root, &p);
            char err[512];
            if (install_apply(g.root, p.tag_dir, APPLY_RETRY_MS, err, sizeof(err))) {
                lock_release(lock);
                lock = nullptr;
                if (relaunch_self(g.cfg.relaunch_args, tag, err, sizeof(err))) return EXTUP_INIT_EXIT;
                Lock l2;
                copy_fit(g.st.updated_to, sizeof(g.st.updated_to), tag);
            } else {
                set_state(EXTUP_ERROR, err);
                result = EXTUP_INIT_FAILED;
            }
        }
    }
    lock_release(lock);
    return result;
}

bool extup_shutdown(char* err, u32 cap) {
    if (err && cap) err[0] = 0;
    stop_worker();
    u8 when;
    char tag[64];
    {
        Lock l;
        when = g.st.scheduled;
        copy_fit(tag, sizeof(tag), g.st.tag);
        g.inited = false;
    }
    if (when != EXTUP_APPLY_AT_EXIT && when != EXTUP_APPLY_AT_EXIT_RELAUNCH) return true;
    char buf[512];
    if (!apply_staged(buf, sizeof(buf))) {
        Pending p = {};
        copy_fit(p.tag_dir, sizeof(p.tag_dir), g.tag_dir);
        pending_write(g.root, &p);      // owner gone: the next start tries again
        return fail(err, cap, "%s", buf);
    }
    if (when == EXTUP_APPLY_AT_EXIT_RELAUNCH && !relaunch_self(g.cfg.relaunch_args, tag, buf, sizeof(buf)))
        return fail(err, cap, "%s", buf);
    return true;
}

bool extup_check(u32 flags) {
    return start_job(flags & EXTUP_CHECK_DOWNLOAD ? JOB_CHECK_DOWNLOAD : JOB_CHECK, flags, 0xFF);
}

bool extup_download() { return start_job(JOB_DOWNLOAD, 0, EXTUP_AVAILABLE); }

void extup_cancel() { g.cancel = true; }

bool extup_wait(u32 ms) {
    const ULONGLONG start = GetTickCount64();
    while (g.busy.load()) {
        if (ms != ~0u && GetTickCount64() - start >= ms) return false;
        Sleep(10);
    }
    return true;
}

bool extup_schedule(u8 apply) {
    Lock l;
    if (!g.inited || g.busy || !g.tag_dir[0] || g.st.state != EXTUP_READY || apply > EXTUP_APPLY_AT_NEXT_START) return false;
    if (apply == EXTUP_APPLY_NONE) {
        pending_clear(g.root);
    } else {
        Pending p = {};
        copy_fit(p.tag_dir, sizeof(p.tag_dir), g.tag_dir);
        if (apply != EXTUP_APPLY_AT_NEXT_START) {
            p.owner_pid = GetCurrentProcessId();
            p.owner_created = process_created_time(GetCurrentProcess());
        }
        if (!pending_write(g.root, &p)) return false;
    }
    g.st.scheduled = apply;
    return true;
}

bool extup_apply_now(char* err, u32 cap) {
    {
        Lock l;
        if (!g.inited || g.busy || g.st.state != EXTUP_READY) return fail(err, cap, "no downloaded update");
    }
    if (!apply_staged(err, cap)) return false;
    {
        Lock l;
        g.st.state = EXTUP_UP_TO_DATE;
        g.st.scheduled = EXTUP_APPLY_NONE;
        copy_fit(g.st.updated_to, sizeof(g.st.updated_to), g.st.tag);
        g.tag_dir[0] = 0;
    }
    notify();
    return true;
}

void extup_status(ExtupStatus* out) {
    Lock l;
    *out = g.st;
    out->busy = g.busy.load();
    if (out->state == EXTUP_DOWNLOADING) {
        const u64 done = g.done_bytes.load();
        out->done_bytes = done < out->download_bytes ? done : out->download_bytes;
    } else if (out->state == EXTUP_READY) {
        out->done_bytes = out->download_bytes;
    }
}

u32 extup_release_notes(char* out, u32 cap) {
    if (!out || !cap) return 0;
    Lock l;
    return str_copy_n(out, cap, g.notes.data ? g.notes.data : "", g.notes.count);
}
