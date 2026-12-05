// Against the real GitHub (opt-in: set EXTUPDATE_NET_TESTS=1). Checks what the fake server can't: api.github.com's
// answer, the 302 to the release-asset CDN, and byte ranges surviving that redirect.
#include "internal.h"
#include "fake_github.h"
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

using namespace extup_detail;

static bool net_tests_on() {
    char v[8];
    const DWORD n = GetEnvironmentVariableA("EXTUPDATE_NET_TESTS", v, sizeof(v));
    if (n && n < sizeof(v) && strcmp(v, "1") == 0) return true;
    if (g_verbose) printf("  (skipped: set EXTUPDATE_NET_TESTS=1)\n");
    return false;
}

static bool fetch_release(const char* repo, Release* r) {
    char url[256], err[512];
    snprintf(url, sizeof(url), "https://api.github.com/repos/0xrsp/%s/releases/latest", repo);
    FetchCtx f = {};
    f.user_agent = "extupdate-tests";
    Vec<char> body = {};
    u32 status = 0;
    bool ok = fetch_mem(&f, url, "Accept: application/vnd.github+json\r\n", API_MAX_BYTES, &body, nullptr, &status, err, sizeof(err));
    CHECKF(ok && status == 200, "%s: HTTP %u %s", repo, status, err);
    ok = ok && status == 200 && release_parse(body.data, body.count, r, err, sizeof(err));
    vec_free(&body);
    return ok;
}

TEST(test_net_zip_ranges, "net: real release zip, central directory and one entry by ranges") {
    if (!net_tests_on()) return;
    // A fixed release (no API call: this test also runs when the API is rate limited).
    ReleaseAsset za = {};
    ReleaseAsset* zip = &za;
    copy_fit(za.url, sizeof(za.url), "https://github.com/0xrsp/Overseer/releases/download/v0.4.0/Overseer-0.4.0-win-x64.zip");
    {
        FetchCtx f = {};
        f.user_agent = "extupdate-tests";
        bool missing = false;
        char err[512] = "";
        CHECKF(fetch_size(&f, za.url, &za.size, &missing, err, sizeof(err)) && za.size > 1000000, "%s", err);
        if (!za.size) return;
    }
    FetchCtx f = {};
    f.user_agent = "extupdate-tests";
    char err[512] = "";
    bool not_partial = false;
    Vec<u8> buf = {};
    const u32 tail = (u32)(zip->size < ZIP_TAIL_MAX ? zip->size : ZIP_TAIL_MAX);
    ZipEnd end = {};
    ZipDir dir = {};
    bool ok = fetch_range_mem(&f, zip->url, zip->size - tail, tail, &buf, &not_partial, err, sizeof(err)) &&
              zip_find_end(buf.data, buf.count, zip->size, &end, err, sizeof(err)) && !end.need_zip64 &&
              fetch_range_mem(&f, zip->url, end.cd_offset, (u32)end.cd_size, &buf, &not_partial, err, sizeof(err)) &&
              zip_parse_cd(buf.data, buf.count, end.entry_count, zip->size, &dir, err, sizeof(err));
    CHECKF(ok, "%s (not_partial %d)", err, not_partial);
    if (ok) {
        CHECK(dir.entries.count > 10);
        // The smallest deflated file: fetch header + data by one range, decode, check its CRC (zip_extract does).
        const ZipEntry* pick = nullptr;
        for (u32 i = 0; i < dir.entries.count; ++i) {
            const ZipEntry* e = &dir.entries.data[i];
            if (!e->is_dir && e->method == 8 && e->csize > 200 && (!pick || e->csize < pick->csize)) pick = e;
        }
        CHECK(pick != nullptr);
        if (pick) {
            const u32 len = (u32)(ZIP_LOCAL_HEADER_SIZE + pick->name_len + 512 + pick->csize);
            u64 data_off = 0;
            ok = fetch_range_mem(&f, zip->url, pick->local_offset, len, &buf, &not_partial, err, sizeof(err)) &&
                 zip_local_data_offset(buf.data, buf.count, pick, zip->size, &data_off, err, sizeof(err),
                                       zip_name(&dir, pick));
            CHECKF(ok, "%s", err);
            const u64 skip = data_off - pick->local_offset;
            if (ok && skip + pick->csize <= buf.count) {
                struct Count { u64 n; };
                Count c = {};
                CHECKF(zip_extract(pick, buf.data + skip, pick->csize, EXTUP_MAX_EXTRACT_BYTES,
                                   [](void* u, const u8*, u32 n) { ((Count*)u)->n += n; return true; },
                                   &c, err, sizeof(err)), "%s: %s", zip_name(&dir, pick), err);
                CHECK(c.n == pick->usize);
            }
        }
    }
    zip_free(&dir);
    vec_free(&buf);
}

TEST(test_net_manifest_release, "net: real release with SHA256SUMS.txt (peregrine-decomp)") {
    if (!net_tests_on()) return;
    Release r;
    if (!fetch_release("peregrine-decomp", &r)) return;
    const ReleaseAsset* m = release_asset(&r, "SHA256SUMS.txt");
    CHECK(m != nullptr);
    if (m) {
        FetchCtx f = {};
        f.user_agent = "extupdate-tests";
        Vec<char> body = {};
        u32 status = 0;
        char err[512] = "";
        CHECKF(fetch_mem(&f, m->url, nullptr, MANIFEST_MAX_BYTES, &body, nullptr, &status, err, sizeof(err)) && status == 200,
               "HTTP %u %s", status, err);
        Manifest man;
        CHECKF(manifest_parse(body.data, body.count, &man, err, sizeof(err)), "%s", err);
        for (u32 i = 0; i < man.files.count; ++i) {
            const ReleaseAsset* a = release_asset(&r, mf_path(&man, &man.files.data[i]));
            CHECK(a && (!a->has_sha || memcmp(a->sha, man.files.data[i].sha, SHA_SIZE) == 0));
        }
        manifest_free(&man);
        vec_free(&body);
    }
    release_free(&r);
}
