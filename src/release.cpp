// GitHub REST "release" objects (GET /repos/{owner}/{repo}/releases/latest).
#include "internal.h"
#include "zc/json.h"
#include "zc/str.h"
#include <stdio.h>
#include <string.h>

namespace extup_detail {

namespace {

// Copies a string member; false when it is missing, not a string or doesn't fit.
bool get_str(const JsonDoc* d, u32 obj, const char* key, char* out, u32 cap) {
    out[0] = 0;
    const u32 n = json_get(d, obj, key);
    if (json_kind(d, n) != JSON_STRING) return false;
    const JsonNode* node = json_node(d, n);
    if (node->len >= cap || memchr(json_str(d, n), 0, node->len)) return false;
    memcpy(out, json_str(d, n), node->len);
    out[node->len] = 0;
    return true;
}

bool get_bool(const JsonDoc* d, u32 obj, const char* key) {
    bool v = false;
    return json_bool(d, json_get(d, obj, key), &v) && v;
}

// Release page URL shown to the host UI: must be https:// (or loopback http:// for tests), printable ASCII only.
bool html_url_ok(const char* url) {
    if (!url || !url[0]) return false;
    const bool https = ascii_inieq(url, "https://", 8);
    const bool local = ascii_inieq(url, "http://127.0.0.1:", 17) || ascii_inieq(url, "http://127.0.0.1/", 17) ||
                       ascii_inieq(url, "http://localhost:", 17) || ascii_inieq(url, "http://localhost/", 17);
    if (!https && !local) return false;
    for (const char* c = url; *c; ++c)
        if ((u8)*c <= 0x20 || (u8)*c >= 0x7F || *c == '\\') return false;
    return true;
}

}  // namespace

void release_free(Release* r) {
    vec_free(&r->assets);
    vec_free(&r->body);
}

bool release_parse(const char* json, u32 len, Release* r, char* err, u32 cap) {
    *r = {};
    JsonDoc d = {};
    if (!json_parse(&d, json, len)) {
        snprintf(err, cap, "release: bad JSON (%s)", d.err);
        json_free(&d);
        return false;
    }
    bool ok = json_kind(&d, 0) == JSON_OBJECT;
    if (ok && (!get_str(&d, 0, "tag_name", r->tag, sizeof(r->tag)) || !tag_ok(r->tag))) ok = false;
    if (!ok) {
        snprintf(err, cap, "release: bad or missing tag_name");
        json_free(&d);
        return false;
    }
    get_str(&d, 0, "name", r->name, sizeof(r->name));
    get_str(&d, 0, "html_url", r->html_url, sizeof(r->html_url));
    if (!html_url_ok(r->html_url)) r->html_url[0] = 0;
    get_str(&d, 0, "published_at", r->published, sizeof(r->published));
    r->draft = get_bool(&d, 0, "draft");
    r->prerelease = get_bool(&d, 0, "prerelease");
    const u32 body = json_get(&d, 0, "body");
    if (json_kind(&d, body) == JSON_STRING) vec_append(&r->body, json_str(&d, body), json_node(&d, body)->len);
    if (vec_push(&r->body, '\0')) --r->body.count;

    const u32 assets = json_get(&d, 0, "assets");
    if (json_kind(&d, assets) == JSON_ARRAY) {
        for (u32 a = json_node(&d, assets)->first; a != JSON_NONE; a = json_node(&d, a)->next) {
            if (json_kind(&d, a) != JSON_OBJECT) continue;
            ReleaseAsset as = {};
            if (json_get(&d, a, "state") != JSON_NONE) {
                char state[32];
                if (!get_str(&d, a, "state", state, sizeof(state)) || strcmp(state, "uploaded") != 0) continue;
            }
            if (!get_str(&d, a, "name", as.name, sizeof(as.name)) || !as.name[0]) continue;
            if (!get_str(&d, a, "browser_download_url", as.url, sizeof(as.url))) continue;
            if (!json_u64(&d, json_get(&d, a, "size"), &as.size) || as.size > EXTUP_MAX_ASSET_BYTES) continue;
            char digest[80];
            if (get_str(&d, a, "digest", digest, sizeof(digest)) && strncmp(digest, "sha256:", 7) == 0)
                as.has_sha = hex_to_sha(digest + 7, as.sha);
            if (!vec_push(&r->assets, as)) {
                snprintf(err, cap, "out of memory");
                json_free(&d);
                release_free(r);
                return false;
            }
        }
    }
    json_free(&d);
    return true;
}

const ReleaseAsset* release_asset(const Release* r, const char* name) {
    for (u32 i = 0; i < r->assets.count; ++i)
        if (path_ieq(r->assets.data[i].name, name)) return &r->assets.data[i];
    return nullptr;
}

}  // namespace extup_detail
