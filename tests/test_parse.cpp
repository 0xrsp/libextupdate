// Versions, manifests, release JSON, plans: the pure parsers (with fuzzing of the untrusted ones).
#include "internal.h"
#include "fuzz.h"
#include "zc/test.h"
#include <string.h>

using namespace extup_detail;

TEST(test_version_compare, "version: compare") {
    struct Case { const char* a; const char* b; int want; };
    const Case cases[] = {
        { "1.0.0", "1.0.0", 0 }, { "v1.0.0", "1.0.0", 0 }, { "V1.2", "1.2.0", 0 }, { "1.0.1", "1.0.0", 1 },
        { "1.10.0", "1.9.9", 1 }, { "0.4.0", "v0.5.0", -1 }, { "2", "1.99.99", 1 }, { "1.0.0-rc.1", "1.0.0", -1 },
        { "1.0.0-alpha", "1.0.0-alpha.1", -1 }, { "1.0.0-alpha.1", "1.0.0-alpha.beta", -1 },
        { "1.0.0-beta.2", "1.0.0-beta.11", -1 }, { "1.0.0-rc.1", "1.0.0-beta.11", 1 }, { "1.0.0+build.5", "1.0.0", 0 },
        { "1.0.0-01", "1.0.0-1", 0 }, { "garbage", "1.0.0", 1 }, { "1.0.0", "", -1 }, { "a", "b", -1 },
        { "1..0", "1.0", 1 }, { "1.0.0-", "1.0.0", 1 }, { "99999999999999999999", "1", 1 },
    };
    for (const Case& c : cases) {
        CHECKF(extup_version_compare(c.a, c.b) == c.want, "%s vs %s: got %d", c.a, c.b, extup_version_compare(c.a, c.b));
        CHECKF(extup_version_compare(c.b, c.a) == -c.want, "%s vs %s (reversed)", c.b, c.a);
    }
    CHECK(extup_version_compare(nullptr, nullptr) == 0);
}

TEST(test_rel_ok, "manifest: path checks") {
    const char* good[] = { "a.exe", "sub/b.dll", "locales/en-US.pak", "bin/python/Lib/x.py", ".hidden", "a.extupdate" };
    const char* bad[] = { "", "/abs", "C:/x", "a/../b", "..", "./a", "a//b", "a\\b", "a:b", "nul", "dir/con.txt", "a.",
                          "a ", "x/", ".extupdate/lock", "x/.EXTUPDATE/y", ".git/config", "a\x01",
                          "EXTUPD~1/installed.txt", "extupd~2/pending", "EX12AB~1/x", "sub/EXTUPD~1.TXT/y",
                          "bad\xFFutf8.txt", "bidi\xE2\x80\xAE.exe" };
    for (const char* p : good) CHECKF(extup_rel_ok(p), "%s", p);
    for (const char* p : bad) CHECKF(!extup_rel_ok(p), "%s", p);
    CHECK(!extup_rel_ok(nullptr));
    // hex_to_sha strict trailing NUL and null guard
    u8 sha[SHA_SIZE];
    CHECK(!hex_to_sha(nullptr, sha));
    CHECK(!hex_to_sha("ec1fd53996d51002e5479ba562cae7b48cfe883bb2c8bf29aaf39c2a24dc11edz", sha));
    CHECK(!hex_to_sha("ec1fd53996d51002e5479ba562cae7b48cfe883bb2c8bf29aaf39c2a24dc11ed ", sha));
    CHECK(hex_to_sha("ec1fd53996d51002e5479ba562cae7b48cfe883bb2c8bf29aaf39c2a24dc11ed", sha));
}

static const char* H1 = "ec1fd53996d51002e5479ba562cae7b48cfe883bb2c8bf29aaf39c2a24dc11ed";
static const char* H2 = "A0F538AE2CB4F20427DB895016D62CA3AD091D002A8B407DCC81F642E3006398";

TEST(test_manifest_parse, "manifest: parse") {
    char text[1024];
    snprintf(text, sizeof(text), "\xEF\xBB\xBF# comment\r\n%s  peregrine.exe\r\n\r\n%s *sub\\dir/cli.exe\n   \n%s  ./x.txt",
             H1, H2, H1);
    Manifest m;
    char err[256];
    CHECKF(manifest_parse(text, (u32)strlen(text), &m, err, sizeof(err)), "%s", err);
    CHECK(m.files.count == 3);
    if (m.files.count == 3) {
        CHECK(strcmp(mf_path(&m, &m.files.data[0]), "peregrine.exe") == 0);
        CHECK(strcmp(mf_path(&m, &m.files.data[1]), "sub/dir/cli.exe") == 0);
        CHECK(strcmp(mf_path(&m, &m.files.data[2]), "x.txt") == 0);
        char hex[65];
        sha_to_hex(m.files.data[1].sha, hex);
        CHECK(_stricmp(hex, H2) == 0);
    }
    manifest_free(&m);

    const char* bad_lines[] = { "%s  ../evil.exe", "%s  C:\\Windows\\x.dll", "%s  .extupdate/plan.txt", "%s peregrine.exe",
                                "%s\tpe.exe", "%s  ", "%s  a/", "zz%s  a", "%s  con", " %s  a" };
    for (const char* fmt : bad_lines) {
        snprintf(text, sizeof(text), fmt, H1);
        CHECKF(!manifest_parse(text, (u32)strlen(text), &m, err, sizeof(err)), "accepted: %s", text);
        CHECK(m.files.count == 0 && m.files.data == nullptr);
    }
    // Duplicates (case-insensitive) and file / folder clashes, in both orders.
    const char* clashes[][2] = { { "a.txt", "A.TXT" }, { "dir", "dir/x" }, { "Dir/x", "dir" }, { "a/b/c", "A/B" } };
    for (auto& c : clashes) {
        snprintf(text, sizeof(text), "%s  %s\n%s  %s\n", H1, c[0], H1, c[1]);
        CHECKF(!manifest_parse(text, (u32)strlen(text), &m, err, sizeof(err)), "accepted %s + %s", c[0], c[1]);
    }
    CHECK(!manifest_parse("", 0, &m, err, sizeof(err)));
    CHECK(!manifest_parse("# only a comment\n", 17, &m, err, sizeof(err)));
}

static const char* RELEASE_JSON = R"({
  "url": "https://api.github.com/repos/0xrsp/peregrine-decomp/releases/1",
  "html_url": "https://github.com/0xrsp/peregrine-decomp/releases/tag/v0.4.0",
  "tag_name": "v0.4.0", "name": "Peregrine 0.4.0", "draft": false, "prerelease": false,
  "published_at": "2026-12-05T16:15:39Z", "body": "## Changes\n- fixes \u00e9",
  "assets": [
    { "name": "peregrine.exe", "state": "uploaded", "size": 13931520,
      "digest": "sha256:ec1fd53996d51002e5479ba562cae7b48cfe883bb2c8bf29aaf39c2a24dc11ed",
      "browser_download_url": "https://github.com/0xrsp/peregrine-decomp/releases/download/v0.4.0/peregrine.exe" },
    { "name": "half.exe", "state": "starter", "size": 5, "browser_download_url": "https://x/y" },
    { "name": "SHA256SUMS.txt", "size": 164, "digest": null,
      "browser_download_url": "https://github.com/0xrsp/peregrine-decomp/releases/download/v0.4.0/SHA256SUMS.txt" },
    { "name": "nosize.exe", "browser_download_url": "https://x/y" },
    "not an object"
  ]
})";

TEST(test_release_parse, "release: parse") {
    Release r;
    char err[256];
    CHECKF(release_parse(RELEASE_JSON, (u32)strlen(RELEASE_JSON), &r, err, sizeof(err)), "%s", err);
    CHECK(strcmp(r.tag, "v0.4.0") == 0);
    CHECK(strcmp(r.name, "Peregrine 0.4.0") == 0);
    CHECK(strcmp(r.published, "2026-12-05T16:15:39Z") == 0);
    CHECK(strcmp(r.body.data, "## Changes\n- fixes \xC3\xA9") == 0);
    CHECK(r.assets.count == 2);
    const ReleaseAsset* a = release_asset(&r, "PEREGRINE.EXE");
    CHECK(a && a->has_sha && a->size == 13931520);
    const ReleaseAsset* m = release_asset(&r, "SHA256SUMS.txt");
    CHECK(m && !m->has_sha && m->size == 164);
    CHECK(!release_asset(&r, "half.exe"));
    release_free(&r);

    CHECK(!release_parse("[]", 2, &r, err, sizeof(err)));
    CHECK(!release_parse("{\"name\":\"x\"}", 12, &r, err, sizeof(err)));
    CHECK(!release_parse("{\"tag_name\":", 12, &r, err, sizeof(err)));
}

TEST(test_plan_roundtrip, "plan: format / parse") {
    StagedPlan p = {};
    copy_fit(p.tag, sizeof(p.tag), "v1.2.3");
    u8 sha[SHA_SIZE];
    hex_to_sha(H1, sha);
    CHECK(plan_add(&p, "a.exe", sha, false));
    CHECK(plan_add(&p, "sub/b.dll", sha, false));
    CHECK(plan_add(&p, "gone.txt", sha, true));
    Vec<char> text = {};
    CHECK(plan_format(&p, &text));
    StagedPlan q;
    char err[256];
    CHECKF(plan_parse(text.data, text.count, &q, err, sizeof(err)), "%s", err);
    CHECK(strcmp(q.tag, "v1.2.3") == 0 && q.ops.count == 3);
    if (q.ops.count == 3) {
        CHECK(strcmp(plan_path(&q, &q.ops.data[1]), "sub/b.dll") == 0 && !q.ops.data[1].del);
        CHECK(q.ops.data[2].del && memcmp(q.ops.data[2].sha, sha, SHA_SIZE) == 0);
    }
    plan_free(&q);
    const char* bad = "extupdate-plan 1\ntag v1\nput ec1fd53996d51002e5479ba562cae7b48cfe883bb2c8bf29aaf39c2a24dc11ed ../x\n";
    CHECK(!plan_parse(bad, (u32)strlen(bad), &q, err, sizeof(err)));
    CHECK(!plan_parse("tag v1\n", 7, &q, err, sizeof(err)));
    plan_free(&p);
    vec_free(&text);
}

TEST(test_tag_dir_name, "plan: tag folder names") {
    char out[80];
    tag_dir_name("v1.2.3", out, sizeof(out));
    CHECK(strcmp(out, "v1.2.3") == 0);
    tag_dir_name("../../evil", out, sizeof(out));
    CHECK(strcmp(out, ".._.._evil") == 0);
    tag_dir_name("release 1/2:x.", out, sizeof(out));
    CHECK(strcmp(out, "release_1_2_x") == 0);
    tag_dir_name("", out, sizeof(out));
    CHECK(strcmp(out, "_") == 0);
    tag_dir_name("..", out, sizeof(out));
    CHECK(strcmp(out, "_") == 0);
    tag_dir_name("CON", out, sizeof(out));
    CHECK(strcmp(out, "_CON") == 0);
    tag_dir_name("NUL.1", out, sizeof(out));
    CHECK(strcmp(out, "_NUL.1") == 0);
}

TEST(test_parse_security_hardening, "parse: Unicode duplicates, prefix sorting, release sanitization, plan duplicates") {
    char err[256];
    Manifest m;
    // Unicode case-insensitive duplicate ("café.txt" vs "CAFÉ.txt")
    char udup[512];
    snprintf(udup, sizeof(udup), "%s  caf\xC3\xA9.txt\n%s  CAF\xC3\x89.txt\n", H1, H2);
    CHECK(!manifest_parse(udup, (u32)strlen(udup), &m, err, sizeof(err)));
    // File-vs-dir conflict with an intervening entry ("a", "a-mid", "a/b")
    char pref[512];
    snprintf(pref, sizeof(pref), "%s  a\n%s  a-mid\n%s  a/b\n", H1, H2, H1);
    CHECK(!manifest_parse(pref, (u32)strlen(pref), &m, err, sizeof(err)));

    // Release parser: reject control chars / slash in tag_name; strip unsafe html_url; reject non-string state.
    Release r;
    const char* bad_tags[] = {
        "{\"tag_name\":\"v1\\ntag v0\"}",
        "{\"tag_name\":\"\"}",
        "{\"tag_name\":\"..\"}",
        "{\"tag_name\":\"a/b\"}",
    };
    for (const char* js : bad_tags) CHECK(!release_parse(js, (u32)strlen(js), &r, err, sizeof(err)));
    const char* bad_html =
        "{\"tag_name\":\"v1.0\",\"html_url\":\"javascript:alert(1)\","
        "\"assets\":[{\"name\":\"a.exe\",\"browser_download_url\":\"https://github.com/o/r/releases/download/v1.0/a.exe\","
        "\"size\":10,\"state\":123}]}";
    CHECKF(release_parse(bad_html, (u32)strlen(bad_html), &r, err, sizeof(err)), "%s", err);
    CHECK(r.html_url[0] == 0);
    CHECK(r.assets.count == 0);
    release_free(&r);

    // Plan parser: reject duplicate paths and duplicate tag lines.
    StagedPlan q;
    char dup_plan[512];
    snprintf(dup_plan, sizeof(dup_plan), "extupdate-plan 1\ntag v1\nput %s a.exe\nput %s A.EXE\n", H1, H2);
    CHECK(!plan_parse(dup_plan, (u32)strlen(dup_plan), &q, err, sizeof(err)));
    char dup_tag[256];
    snprintf(dup_tag, sizeof(dup_tag), "extupdate-plan 1\ntag v1\ntag v2\nput %s a.exe\n", H1);
    CHECK(!plan_parse(dup_tag, (u32)strlen(dup_tag), &q, err, sizeof(err)));
}

TEST(test_fuzz_manifest, "fuzz: manifest / release / plan parsers") {
    FuzzRng r = fuzz_rng("fuzz: manifest / release / plan parsers");
    static char buf[8192];
    char seed[1024];
    snprintf(seed, sizeof(seed), "%s  a.exe\n%s *sub/b.dll\r\n# c\n", H1, H2);
    const char* dict[] = { "\n", "/", "\\", "..", "*", " ", "\r\n", ".extupdate", "con", ":", "\"", "{", "}", "[", "]" };
    for (u32 it = 0, n = fuzz_iters(3000); it < n; ++it) {
        const char* base = it % 3 == 0 ? seed : it % 3 == 1 ? RELEASE_JSON : "extupdate-plan 1\ntag v1\nput ";
        u32 len = (u32)strlen(base);
        if (len > sizeof(buf)) len = sizeof(buf);
        memcpy(buf, base, len);
        len = fuzz_mutate(&r, (u8*)buf, len, sizeof(buf), dict, ARRAY_COUNT(dict));
        char err[256];
        Manifest m;
        if (manifest_parse(buf, len, &m, err, sizeof(err))) {
            for (u32 i = 0; i < m.files.count; ++i) CHECK(extup_rel_ok(mf_path(&m, &m.files.data[i])));
            manifest_free(&m);
        }
        Release rel;
        if (release_parse(buf, len, &rel, err, sizeof(err))) release_free(&rel);
        StagedPlan p;
        if (plan_parse(buf, len, &p, err, sizeof(err))) {
            for (u32 i = 0; i < p.ops.count; ++i) CHECK(extup_rel_ok(plan_path(&p, &p.ops.data[i])));
            plan_free(&p);
        }
    }
}
