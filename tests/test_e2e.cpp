// The whole flow against a fake GitHub (fake_github.h): check, download, apply now / at exit / at the next start.
// Zips are made with Windows' tar.exe (bsdtar), like a release zip made by `cmake -E tar --format=zip`.
#include "internal.h"
#include "fake_github.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/json.h"
#include "zc/str.h"
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

using namespace extup_detail;

namespace {

struct Asset {
    const char* name;
    const void* data;
    u32 len;
    bool digest;            // publish its SHA-256 digest
    const char* digest_of;  // publish the digest of this text instead (a mismatch)
    const char* url;        // override the download URL
};

struct Fake {
    FakeGithub* srv;
    char api[64];           // http://127.0.0.1:port
    char dl[64];            // http://127.0.0.1:port/
    char root[PATH_CAP];
};

void fake_start(Fake* f, const char* name) {
    f->srv = fg_start();
    snprintf(f->api, sizeof(f->api), "http://127.0.0.1:%u", fg_port(f->srv));
    snprintf(f->dl, sizeof(f->dl), "%s/", f->api);
    tf_fresh_dir(name, f->root, sizeof(f->root));
}

void fake_release(Fake* f, const char* tag, const Asset* assets, u32 n) {
    Vec<char> json = {};
    JsonWriter w;
    jw_init(&w, &json);
    jw_obj_begin(&w);
    jw_key(&w, "tag_name"), jw_str(&w, tag);
    jw_key(&w, "name"), jw_str(&w, "Test release");
    jw_key(&w, "html_url"), jw_str(&w, "https://github.com/o/r/releases/tag/x");
    jw_key(&w, "published_at"), jw_str(&w, "2026-12-05T00:00:00Z");
    jw_key(&w, "body"), jw_str(&w, "Release notes here");
    jw_key(&w, "draft"), jw_bool(&w, false);
    jw_key(&w, "prerelease"), jw_bool(&w, false);
    jw_key(&w, "assets");
    jw_arr_begin(&w);
    for (u32 i = 0; i < n; ++i) {
        const Asset* a = &assets[i];
        char path[512], url[600];
        snprintf(path, sizeof(path), "/o/r/releases/download/%s/%s", tag, a->name);
        snprintf(url, sizeof(url), "%s%s", f->api, path);
        fg_route(f->srv, path, a->data, a->len);
        jw_obj_begin(&w);
        jw_key(&w, "name"), jw_str(&w, a->name);
        jw_key(&w, "state"), jw_str(&w, "uploaded");
        jw_key(&w, "size"), jw_u64(&w, a->len);
        jw_key(&w, "browser_download_url"), jw_str(&w, a->url ? a->url : url);
        if (a->digest || a->digest_of) {
            char hex[65], d[80];
            if (a->digest_of) tf_sha_hex(a->digest_of, (u32)strlen(a->digest_of), hex);
            else tf_sha_hex(a->data, a->len, hex);
            snprintf(d, sizeof(d), "sha256:%s", hex);
            jw_key(&w, "digest"), jw_str(&w, d);
        }
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
    jw_obj_end(&w);
    fg_route(f->srv, "/repos/o/r/releases/latest", json.data, json.count);
    vec_free(&json);
}

ExtupConfig fake_config(const Fake* f, const char* version) {
    ExtupConfig c = {};
    c.owner = "o";
    c.repo = "r";
    c.current_version = version;
    c.install_dir = f->root;
    c.api_base = f->api;
    c.download_base = f->dl;
    c.relaunch_args = "--extup-noop";
    c.user_agent = "extupdate-tests";
    return c;
}

void fake_stop(Fake* f) {
    extup_shutdown();
    fg_stop(f->srv);
}

ExtupStatus run_check(u32 flags) {
    ExtupStatus st;
    CHECK(extup_check(flags));
    CHECK(extup_wait(60000));
    extup_status(&st);
    return st;
}

ExtupStatus run_download() {
    ExtupStatus st;
    CHECK(extup_download());
    CHECK(extup_wait(60000));
    extup_status(&st);
    return st;
}

void file_at(char* out, const Fake* f, const char* rel) { path_under(out, PATH_CAP, f->root, rel); }

bool root_has(const Fake* f, const char* rel, const char* text) {
    char p[PATH_CAP];
    file_at(p, f, rel);
    return text ? tf_equals(p, text) : !tf_exists(p);
}

void put(const Fake* f, const char* rel, const char* text) {
    char p[PATH_CAP];
    file_at(p, f, rel);
    tf_write_str(p, text);
}

// Makes a zip of `files` (path, content) inside a top folder `top` with tar.exe. False when tar.exe is missing.
bool make_zip(const char* name, const char* top, const char* const (*files)[2], u32 n, Vec<char>* out) {
    char dir[PATH_CAP], src[PATH_CAP], zip[PATH_CAP];
    char sub[128];
    snprintf(sub, sizeof(sub), "zipsrc-%s", name);
    tf_fresh_dir(sub, dir, sizeof(dir));
    for (u32 i = 0; i < n; ++i) {
        char rel[512];
        snprintf(rel, sizeof(rel), "%s/%s", top, files[i][0]);
        path_under(src, sizeof(src), dir, rel);
        tf_write_str(src, files[i][1]);
    }
    path_join(zip, sizeof(zip), dir, "out.zip");
    wchar_t tar[MAX_PATH];
    GetSystemDirectoryW(tar, MAX_PATH);
    wcscat(tar, L"\\tar.exe");
    if (GetFileAttributesW(tar) == INVALID_FILE_ATTRIBUTES) return false;
    wchar_t wzip[PATH_CAP], wdir[PATH_CAP], wtop[128], cmd[PATH_CAP * 3];
    wide_from_utf8(wzip, PATH_CAP, zip);
    wide_from_utf8(wdir, PATH_CAP, dir);
    wide_from_utf8(wtop, 128, top);
    _snwprintf(cmd, ARRAY_COUNT(cmd), L"\"%s\" -a -c -f \"%s\" -C \"%s\" \"%s\"", tar, wzip, wdir, wtop);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(tar, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return code == 0 && tf_read(zip, out);
}

void manifest_line(Vec<char>* m, const char* path, const char* text) {
    char hex[65];
    tf_sha_hex(text, (u32)strlen(text), hex);
    buf_printf(m, "%s  %s\n", hex, path);
}

// A compressible, non-trivial payload.
void big_text(Vec<char>* out, u32 n, u32 seed) {
    out->count = 0;
    u32 x = seed;
    while (out->count < n) {
        x = x * 1664525u + 1013904223u;
        char line[64];
        snprintf(line, sizeof(line), "line %u value %08x\n", out->count, x >> (x & 7));
        buf_append(out, line, (u32)strlen(line));
    }
    vec_push(out, '\0');
    --out->count;
}

}  // namespace

TEST(test_e2e_digest_mode, "e2e: single files by GitHub digests, applied now") {
    Fake f;
    fake_start(&f, "e2e-digest");
    put(&f, "tool.dat", "old tool");
    put(&f, "app.ini", "user settings");
    const char* fresh = "new tool";
    const Asset assets[] = { { "tool.dat", fresh, 8, true }, { "other.dat", "x", 1, true }, { "nodigest.txt", "y", 1, false } };
    fake_release(&f, "v2.0.0", assets, 3);
    ExtupConfig cfg = fake_config(&f, "1.0.0");
    CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
    ExtupStatus st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE, "state %u: %s", st.state, st.error);
    CHECK(strcmp(st.tag, "v2.0.0") == 0 && st.files_changed == 1 && st.download_bytes == 8);
    char notes[64];
    CHECK(extup_release_notes(notes, sizeof(notes)) > 0 && strcmp(notes, "Release notes here") == 0);
    CHECK(!extup_schedule(EXTUP_APPLY_AT_EXIT));        // nothing downloaded yet
    st = run_download();
    CHECKF(st.state == EXTUP_READY, "state %u: %s", st.state, st.error);
    CHECK(st.done_bytes == st.download_bytes);
    char err[512] = "";
    CHECKF(extup_apply_now(err, sizeof(err)), "%s", err);
    CHECK(root_has(&f, "tool.dat", "new tool"));
    CHECK(root_has(&f, "other.dat", nullptr));          // not part of this install
    CHECK(root_has(&f, "app.ini", "user settings"));
    extup_status(&st);
    CHECK(strcmp(st.updated_to, "v2.0.0") == 0);
    // Up to date now.
    st = run_check(0);
    CHECKF(st.state == EXTUP_UP_TO_DATE, "state %u: %s", st.state, st.error);
    fake_stop(&f);
}

TEST(test_e2e_hash_cache, "e2e: local hashes are cached by size + times; a changed file is hashed again") {
    const u64 settle = g_hash_cache_settle;
    g_hash_cache_settle = 0;        // the files were just written
    Fake f;
    fake_start(&f, "e2e-hashcache");
    put(&f, "tool.dat", "old tool");
    put(&f, "lib.dat", "same lib");
    const Asset assets[] = { { "tool.dat", "new tool", 8, true }, { "lib.dat", "same lib", 8, true } };
    fake_release(&f, "v2.0.0", assets, 2);
    ExtupConfig cfg = fake_config(&f, "1.0.0");
    CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
    ExtupStatus st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE && st.files_changed == 1, "state %u changed %u: %s", st.state, st.files_changed,
           st.error);

    char cache[PATH_CAP];
    file_at(cache, &f, ".extupdate/hashes.txt");
    Vec<char> text = {};
    CHECK(tf_read(cache, &text) && vec_push(&text, '\0'));
    char old_hex[65], new_hex[65];
    tf_sha_hex("old tool", 8, old_hex);
    tf_sha_hex("new tool", 8, new_hex);
    char* at = text.data ? strstr(text.data, old_hex) : nullptr;
    CHECK(at && strstr(text.data, " tool.dat\n") && strstr(text.data, " lib.dat\n"));

    // The check trusts the cache while the stamp holds: claim tool.dat already has the new content. Bad lines are
    // skipped.
    if (at) memcpy(at, new_hex, 64);
    text.count--;
    buf_printf(&text, "not a line\n%s 1 2 3 ../escape.dat\n", new_hex);
    CHECK(tf_write(cache, text.data, text.count));
    st = run_check(0);
    CHECKF(st.state == EXTUP_UP_TO_DATE, "state %u changed %u: %s", st.state, st.files_changed, st.error);

    // Another write time (and change time): hashed again.
    char tool[PATH_CAP];
    file_at(tool, &f, "tool.dat");
    u64 ms = 0;
    CHECK(file_mtime_ms(tool, &ms) && file_set_mtime_ms(tool, ms - 10000));
    st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE && st.files_changed == 1, "state %u changed %u: %s", st.state, st.files_changed,
           st.error);
    vec_free(&text);
    CHECK(tf_read(cache, &text) && vec_push(&text, '\0'));
    CHECK(text.data && strstr(text.data, old_hex) && !strstr(text.data, "escape"));
    vec_free(&text);
    g_hash_cache_settle = settle;
    fake_stop(&f);
}

TEST(test_e2e_gating, "e2e: version gating, skipped release, dev build, errors") {
    Fake f;
    fake_start(&f, "e2e-gating");
    put(&f, "tool.dat", "old tool");
    const Asset assets[] = { { "tool.dat", "new tool", 8, true } };
    fake_release(&f, "v2.0.0", assets, 1);
    ExtupConfig cfg = fake_config(&f, "2.0.0");
    extup_init(&cfg);
    ExtupStatus st = run_check(0);
    CHECKF(st.state == EXTUP_UP_TO_DATE && !st.skipped, "state %u: %s", st.state, st.error);
    CHECK(fg_requests(f.srv, "/o/r/releases/download/v2.0.0/tool.dat") == 0);

    cfg.current_version = "1.9";
    cfg.skip_tag = "v2.0.0";
    extup_init(&cfg);
    st = run_check(0);
    CHECK(st.state == EXTUP_UP_TO_DATE && st.skipped);
    st = run_check(EXTUP_CHECK_IGNORE_SKIP);
    CHECKF(st.state == EXTUP_AVAILABLE, "state %u: %s", st.state, st.error);

    // Hash-only: same version, different files → offered.
    cfg.skip_tag = nullptr;
    cfg.current_version = "2.0.0";
    cfg.flags = EXTUP_HASH_ONLY;
    extup_init(&cfg);
    st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE, "state %u: %s", st.state, st.error);
    cfg.flags = 0;

    // A download URL outside the repository's releases is refused.
    cfg.current_version = "1.0";
    const Asset evil[] = { { "tool.dat", "new tool", 8, true, nullptr, "https://evil.example/o/r/releases/download/v2/tool.dat" } };
    fake_release(&f, "v2.0.0", evil, 1);
    extup_init(&cfg);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR && strstr(st.error, "URL"), "state %u: %s", st.state, st.error);

    // A file that doesn't match its digest is refused at download.
    const Asset bad[] = { { "tool.dat", "new tool", 8, false, "something else" } };
    fake_release(&f, "v2.0.0", bad, 1);
    extup_init(&cfg);
    st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE, "state %u: %s", st.state, st.error);
    st = run_download();
    CHECKF(st.state == EXTUP_ERROR && strstr(st.error, "SHA-256"), "state %u: %s", st.state, st.error);
    CHECK(root_has(&f, "tool.dat", "old tool"));

    // No release.
    fg_route(f.srv, "/repos/o/r/releases/latest", "{}", 2, 404);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR && strstr(st.error, "no published release"), "%s", st.error);

    // A CMake build folder: disabled.
    put(&f, "CMakeCache.txt", "x");
    CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
    extup_status(&st);
    CHECK(st.state == EXTUP_DISABLED);
    CHECK(!extup_check(0));

    // A simpbuild build folder (.sb_log): also disabled.
    char sb_dir[PATH_CAP], sb_log[PATH_CAP];
    tf_fresh_dir("e2e-gating-sb", sb_dir, sizeof(sb_dir));
    path_under(sb_log, sizeof(sb_log), sb_dir, ".sb_log");
    tf_write_str(sb_log, "x");
    CHECK(extup_is_dev_build(sb_dir));
    ExtupConfig sb_cfg = cfg;
    sb_cfg.install_dir = sb_dir;
    CHECK(extup_init(&sb_cfg) == EXTUP_INIT_OK);
    extup_status(&st);
    CHECK(st.state == EXTUP_DISABLED);
    CHECK(!extup_check(0));

    cfg.owner = "bad/owner";
    CHECK(extup_init(&cfg) == EXTUP_INIT_FAILED);
    fake_stop(&f);
}

// A multi-file release: manifest + zip (+ one file also as its own asset), installed earlier by an update.
static void manifest_release(Fake* f, Vec<char>* zip, Vec<char>* big, bool* have_zip, const char* b_text = "B2") {
    big_text(big, 200000, 7);
    const char* const files[][2] = { { "a.txt", "A2" }, { "sub/b.txt", "B2" }, { "sub/deep/c.txt", big->data }, { "same.txt", "same" },
                                     { "sub/deep/d.txt", "D2" } };
    *have_zip = make_zip("manifest", "App-2.0", files, 5, zip);
    Vec<char> m = {};
    buf_printf(&m, "# test manifest\n");
    manifest_line(&m, "a.txt", "A2");
    manifest_line(&m, "sub/b.txt", b_text);
    manifest_line(&m, "sub/deep/c.txt", big->data);
    manifest_line(&m, "same.txt", "same");
    manifest_line(&m, "sub/deep/d.txt", "D2");
    const Asset assets[] = { { "App-2.0-win-x64.zip", zip->data, zip->count, true }, { "a.txt", "A2", 2, true },
                             { "SHA256SUMS.txt", m.data, m.count, true } };
    fake_release(f, "v2.0", assets, 3);
    vec_free(&m);

    put(f, "a.txt", "A1");
    put(f, "sub/b.txt", "B1");
    put(f, "same.txt", "same");
    put(f, "sub/deep/c.txt", big->data);       // most of the zip, unchanged: the rest is fetched by ranges
    put(f, "gone.txt", "dropped file");
    put(f, "kept-edit.txt", "edited by user");
    put(f, "user.ini", "settings");
    Vec<char> installed = {};
    manifest_line(&installed, "same.txt", "same");
    manifest_line(&installed, "gone.txt", "dropped file");
    manifest_line(&installed, "kept-edit.txt", "original");
    char p[PATH_CAP];
    file_at(p, f, ".extupdate/installed.txt");
    tf_write(p, installed.data, installed.count);
    vec_free(&installed);
}

static void check_applied(const Fake* f, const Vec<char>* big) {
    CHECK(root_has(f, "a.txt", "A2"));
    CHECK(root_has(f, "sub/b.txt", "B2"));
    CHECK(root_has(f, "sub/deep/c.txt", big->data));
    CHECK(root_has(f, "same.txt", "same"));
    CHECK(root_has(f, "sub/deep/d.txt", "D2"));
    CHECK(root_has(f, "gone.txt", nullptr));
    CHECK(root_has(f, "kept-edit.txt", "edited by user"));
    CHECK(root_has(f, "user.ini", "settings"));
    char p[PATH_CAP];
    file_at(p, f, ".extupdate/installed.txt");
    Vec<char> rec = {};
    CHECK(tf_read(p, &rec) && vec_push(&rec, '\0'));
    CHECK(rec.data && strstr(rec.data, "  sub/deep/c.txt\n") && !strstr(rec.data, "gone.txt"));
    vec_free(&rec);
}

TEST(test_e2e_manifest_ranges, "e2e: manifest + zip entries by range requests, applied at the next start") {
    Fake f;
    fake_start(&f, "e2e-ranges");
    Vec<char> zip = {}, big = {};
    bool have_zip = false;
    manifest_release(&f, &zip, &big, &have_zip);
    if (!have_zip) {
        printf("  (skipped: no tar.exe)\n");
        fake_stop(&f);
        return;
    }
    ExtupConfig cfg = fake_config(&f, "1.0");
    CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
    ExtupStatus st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE, "state %u: %s", st.state, st.error);
    CHECKF(st.files_changed == 3 && st.files_removed == 1, "changed %u removed %u", st.files_changed, st.files_removed);
    const u32 ranges_after_check = fg_range_requests(f.srv);
    CHECK(ranges_after_check >= 2);     // tail + central directory
    st = run_download();
    CHECKF(st.state == EXTUP_READY, "state %u: %s", st.state, st.error);
    CHECKF(fg_range_requests(f.srv) == ranges_after_check + 2, "%u range requests after the check", fg_range_requests(f.srv) - ranges_after_check);      // sub/b.txt, sub/deep/d.txt
    CHECK(fg_requests(f.srv, "/o/r/releases/download/v2.0/a.txt") == 1);
    CHECK(root_has(&f, "a.txt", "A1"));     // nothing applied yet
    CHECK(extup_schedule(EXTUP_APPLY_AT_NEXT_START));
    char err[256];
    CHECKF(extup_shutdown(err, sizeof(err)), "%s", err);
    CHECK(root_has(&f, "a.txt", "A1"));
    // Next start: applied, the new version started (this exe with --extup-noop), and this one must exit.
    CHECK(extup_init(&cfg) == EXTUP_INIT_EXIT);
    check_applied(&f, &big);
    char p[PATH_CAP];
    file_at(p, &f, ".extupdate/pending");
    CHECK(!tf_exists(p));
    vec_free(&zip);
    vec_free(&big);
    fake_stop(&f);
}

TEST(test_e2e_whole_zip, "e2e: no range support: the whole zip is fetched; applied at exit with a relaunch") {
    Fake f;
    fake_start(&f, "e2e-whole");
    Vec<char> zip = {}, big = {};
    bool have_zip = false;
    manifest_release(&f, &zip, &big, &have_zip);
    if (!have_zip) {
        fake_stop(&f);
        return;
    }
    fg_ranges(f.srv, false);
    ExtupConfig cfg = fake_config(&f, "1.0");
    extup_init(&cfg);
    ExtupStatus st = run_check(EXTUP_CHECK_DOWNLOAD);
    CHECKF(st.state == EXTUP_READY, "state %u: %s", st.state, st.error);
    CHECK(st.download_bytes >= zip.count);
    CHECK(fg_requests(f.srv, "/o/r/releases/download/v2.0/App-2.0-win-x64.zip") >= 2);   // a refused range + the whole
    CHECK(extup_schedule(EXTUP_APPLY_AT_EXIT_RELAUNCH));
    // Another process starting now leaves the update to this one (it's alive).
    char err[256] = "";
    CHECKF(extup_shutdown(err, sizeof(err)), "%s", err);
    check_applied(&f, &big);
    vec_free(&zip);
    vec_free(&big);
    fake_stop(&f);
}

TEST(test_e2e_bad_manifest_hash, "e2e: a zip entry that doesn't match the manifest is refused") {
    Fake f;
    fake_start(&f, "e2e-badhash");
    Vec<char> zip = {}, big = {};
    bool have_zip = false;
    manifest_release(&f, &zip, &big, &have_zip, "B-other");
    if (!have_zip) {
        fake_stop(&f);
        return;
    }
    ExtupConfig cfg = fake_config(&f, "1.0");
    extup_init(&cfg);
    ExtupStatus st = run_check(EXTUP_CHECK_DOWNLOAD);
    CHECKF(st.state == EXTUP_ERROR && strstr(st.error, "sub/b.txt"), "state %u: %s", st.state, st.error);
    CHECK(root_has(&f, "sub/b.txt", "B1"));
    vec_free(&zip);
    vec_free(&big);
    fake_stop(&f);
}

// GitHub's API rate limit (403): the release is read from github.com's /releases/latest redirect instead.
static void rate_limit_api(Fake* f, const char* tag) {
    const char* body = "{\"message\":\"API rate limit exceeded\"}";
    fg_route(f->srv, "/repos/o/r/releases/latest", body, (u32)strlen(body), 403);
    char loc[256];
    snprintf(loc, sizeof(loc), "%so/r/releases/tag/%s", f->dl, tag);
    fg_redirect(f->srv, "/o/r/releases/latest", loc);
}

TEST(test_e2e_rate_limited_manifest, "e2e: API rate limited: manifest + zip found by name") {
    Fake f;
    fake_start(&f, "e2e-ratelimit");
    Vec<char> zip = {}, big = {};
    bool have_zip = false;
    manifest_release(&f, &zip, &big, &have_zip);
    if (!have_zip) {
        fake_stop(&f);
        return;
    }
    rate_limit_api(&f, "v2.0");
    ExtupConfig cfg = fake_config(&f, "1.0");
    cfg.archive_asset = "App-{version}-win-x64.zip";
    extup_init(&cfg);
    ExtupStatus st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE, "state %u: %s", st.state, st.error);
    CHECK(strcmp(st.tag, "v2.0") == 0);
    CHECKF(st.files_changed == 3 && st.files_removed == 1, "changed %u removed %u", st.files_changed, st.files_removed);
    st = run_download();
    CHECKF(st.state == EXTUP_READY, "state %u: %s", st.state, st.error);
    char err[512] = "";
    CHECKF(extup_apply_now(err, sizeof(err)), "%s", err);
    check_applied(&f, &big);

    // Not newer: up to date without probing anything.
    cfg.current_version = "2.0";
    extup_init(&cfg);
    const u32 before = fg_requests(f.srv, nullptr);
    st = run_check(0);
    CHECKF(st.state == EXTUP_UP_TO_DATE, "state %u: %s", st.state, st.error);
    CHECK(fg_requests(f.srv, nullptr) == before + 2);       // the API + the redirect
    vec_free(&zip);
    vec_free(&big);
    fake_stop(&f);
}

TEST(test_e2e_rate_limited_exe, "e2e: API rate limited, no manifest: the running exe's asset by name") {
    Fake f;
    fake_start(&f, "e2e-ratelimit-exe");
    char exe[PATH_CAP];
    utf8_from_wide(exe, sizeof(exe), test_self_exe());
    const char* name = strrchr(exe, '\\') + 1;
    put(&f, name, "old exe");
    const Asset assets[] = { { name, "new exe", 7, true } };
    fake_release(&f, "v3", assets, 1);
    rate_limit_api(&f, "v3");
    ExtupConfig cfg = fake_config(&f, "2");
    extup_init(&cfg);
    ExtupStatus st = run_check(EXTUP_CHECK_DOWNLOAD);
    CHECKF(st.state == EXTUP_READY && st.files_changed == 1, "state %u: %s", st.state, st.error);
    char err[512] = "";
    CHECKF(extup_apply_now(err, sizeof(err)), "%s", err);
    CHECK(root_has(&f, name, "new exe"));
    // Hash-only (no version): same size → nothing to do, no endless re-updating.
    cfg.current_version = nullptr;
    extup_init(&cfg);
    st = run_check(0);
    CHECKF(st.state == EXTUP_UP_TO_DATE, "state %u: %s", st.state, st.error);
    // No release at all.
    fg_route(f.srv, "/o/r/releases/latest", "", 0, 404);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR, "state %u: %s", st.state, st.error);
    fake_stop(&f);
}

TEST(test_e2e_security_and_skip_tag, "e2e: skip_tag setter, {tag} without 'v', non-version gating, URL traversal, bad redirects") {
    Fake f;
    fake_start(&f, "e2e-sec");
    put(&f, "a.txt", "A1");
    const Asset a1[] = { { "a.txt", "A2", 2, true } };
    fake_release(&f, "v2.0", a1, 1);

    // 1. extup_status(nullptr) does not crash; extup_set_skip_tag transitions AVAILABLE -> UP_TO_DATE (skipped).
    extup_status(nullptr);
    ExtupConfig cfg = fake_config(&f, "1.0");
    CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
    ExtupStatus st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE && strcmp(st.tag, "v2.0") == 0, "state %u: %s", st.state, st.error);
    extup_set_skip_tag("v2.0");
    extup_status(&st);
    CHECK(st.state == EXTUP_UP_TO_DATE && st.skipped);
    // Subsequent background check respects the updated skip_tag; clearing it offers the release again.
    st = run_check(0);
    CHECK(st.state == EXTUP_UP_TO_DATE && st.skipped);
    extup_set_skip_tag("");
    st = run_check(0);
    CHECKF(st.state == EXTUP_AVAILABLE, "state %u: %s", st.state, st.error);

    // 2. Non-version release tag must NOT bypass version gating (prevents downgrade attacks).
    fake_release(&f, "legacy", a1, 1);
    st = run_check(0);
    CHECKF(st.state == EXTUP_UP_TO_DATE, "non-version tag bypassed gate: state %u", st.state);
    fake_release(&f, "v0.1.0-", a1, 1);
    st = run_check(0);
    CHECKF(st.state == EXTUP_UP_TO_DATE, "malformed tag bypassed gate: state %u", st.state);

    // 3. URL path-traversal in browser_download_url must be rejected.
    char trav_url[256];
    snprintf(trav_url, sizeof(trav_url), "%so/r/releases/download/../../../../evil/repo/releases/download/v2.0/a.txt", f.dl);
    const Asset a_trav[] = { { "a.txt", "A2", 2, true, nullptr, trav_url } };
    fake_release(&f, "v3.0", a_trav, 1);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR, "traversal URL was accepted: state %u", st.state);

    // 4. Rate-limit web fallback with cross-repo / traversal redirect Location must be rejected.
    const char* rl_body = "{\"message\":\"API rate limit exceeded\"}";
    fg_route(f.srv, "/repos/o/r/releases/latest", rl_body, (u32)strlen(rl_body), 403);
    char bad_loc[256];
    snprintf(bad_loc, sizeof(bad_loc), "%sevil/repo/releases/tag/v9.0", f.dl);
    fg_redirect(f.srv, "/o/r/releases/latest", bad_loc);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR, "cross-repo redirect accepted: state %u", st.state);
    snprintf(bad_loc, sizeof(bad_loc), "%so/r/releases/tag/..", f.dl);
    fg_redirect(f.srv, "/o/r/releases/latest", bad_loc);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR, "dotdot tag redirect accepted: state %u", st.state);

    // 5. Rate-limit web fallback for manifest app (archive_asset set) must fail closed when SHA256SUMS.txt is 404.
    snprintf(bad_loc, sizeof(bad_loc), "%so/r/releases/tag/v4.0", f.dl);
    fg_redirect(f.srv, "/o/r/releases/latest", bad_loc);
    cfg.archive_asset = "App-{tag}.zip";
    CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR, "manifest app downgraded on 404: state %u", st.state);

    // 6. {tag} template substitution with a non-'v' tag ("2.0") must not over-read or drop ".zip".
    Vec<char> zip = {}, big = {};
    bool have_zip = false;
    manifest_release(&f, &zip, &big, &have_zip);
    if (have_zip) {
        // Publish release under tag "2.0" (no leading 'v') with archive "App-2.0.zip".
        const char* mf_txt = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.txt\n";
        const Asset assets2[] = {
            { "SHA256SUMS.txt", mf_txt, (u32)strlen(mf_txt), true },
            { "empty.txt", "", 0, true },
            { "App-2.0.zip", zip.data, zip.count, true },
        };
        fake_release(&f, "2.0", assets2, 3);
        cfg.archive_asset = "App-{tag}.zip";
        CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
        st = run_check(0);
        CHECKF(st.state == EXTUP_AVAILABLE && strcmp(st.tag, "2.0") == 0, "state %u: %s", st.state, st.error);
    }
    vec_free(&zip);
    vec_free(&big);

    // 7. Cross-origin redirect from local server to an external/different host must be blocked by fetch.cpp.
    fg_redirect(f.srv, "/repos/o/r/releases/latest", "https://example.com/evil");
    cfg.archive_asset = nullptr;
    CHECK(extup_init(&cfg) == EXTUP_INIT_OK);
    st = run_check(0);
    CHECKF(st.state == EXTUP_ERROR && strstr(st.error, "unsafe redirect"), "state %u: %s", st.state, st.error);

    fake_stop(&f);
}
