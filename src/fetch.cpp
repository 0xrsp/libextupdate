// HTTP GETs over zc/http.h: small bodies into memory, byte ranges, whole files streamed to disk while hashed.
#include "internal.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/http.h"
#include "zc/str.h"
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

void build_headers(const FetchCtx* f, const char* extra, char* out, u32 cap) {
    snprintf(out, cap, "User-Agent: %s\r\n%s", f->user_agent && *f->user_agent ? f->user_agent : "libextupdate",
             extra ? extra : "");
}

bool cancelled(const FetchCtx* f) { return f->cancel && f->cancel->load(); }

void win32_error(const char* path, char* err, u32 cap) {
    char reason[256] = "";
    const DWORD e = GetLastError();
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, reason, sizeof(reason),
                   nullptr);
    for (char* c = reason; *c; ++c)
        if (*c == '\r' || *c == '\n') *c = 0;
    snprintf(err, cap, "%.300s: %s (%lu)", path, reason, e);
}

void result_error(const HttpResult* r, const char* url, char* err, u32 cap) {
    if (r->cancelled) snprintf(err, cap, "cancelled");
    else if (r->timed_out) snprintf(err, cap, "timed out downloading %.300s", url);
    else snprintf(err, cap, "%s", r->error[0] ? r->error : "download failed");
}

// Content-Range: bytes <first>-<last>/<total>
bool content_range_ok(const char* headers, u64 first, u64 last) {
    char v[128];
    if (!http_header_get(headers, "Content-Range", v, sizeof(v))) return false;
    unsigned long long a = 0, b = 0;
    return sscanf(v, "bytes %llu-%llu/", &a, &b) == 2 && a == first && b == last;
}

struct FileSink {
    const FetchCtx* f;
    HANDLE file;
    HANDLE done;
    BcrHash hash;
    u32 status;
    u64 written;
    u64 limit;                      // more bytes than this: fail
    bool write_failed;
    bool too_big;
    bool bad_range;
    u64 range_first, range_last;    // range_last != 0: a range request
    std::atomic<bool> abort;        // set by the handlers: the waiting thread cancels the call
    HttpResult result;
};

void sink_response(void* user, u32 status, const char* headers) {
    FileSink* s = (FileSink*)user;
    s->status = status;
    if (s->range_last && (status != 206 || !content_range_ok(headers, s->range_first, s->range_last))) {
        s->bad_range = true;
        s->abort = true;
    }
}

void sink_data(void* user, const char* bytes, u32 len) {
    FileSink* s = (FileSink*)user;
    if (s->write_failed || s->too_big || s->bad_range || s->status < 200 || s->status >= 300) return;
    if (len > s->limit - s->written) {
        s->too_big = true;
        s->abort = true;
        return;
    }
    if (!file_write_all(s->file, bytes, len) || !bcr_hash_update(&s->hash, bytes, len)) {
        s->write_failed = true;
        s->abort = true;
        return;
    }
    s->written += len;
    if (s->f->progress) {
        s->f->progress->fetch_add(len);
        if (s->f->on_progress) s->f->on_progress(s->f->user);
    }
}

void sink_done(void* user, const HttpResult* r) {
    FileSink* s = (FileSink*)user;
    s->result = *r;
    SetEvent(s->done);
}

}  // namespace

bool fetch_mem(const FetchCtx* f, const char* url, const char* extra_headers, u32 max, Vec<char>* body,
               Vec<char>* headers, u32* status, char* err, u32 cap) {
    char hdr[1024];
    build_headers(f, extra_headers, hdr, sizeof(hdr));
    HttpRequest req = {};
    req.url = url;
    req.headers = hdr;
    req.idle_timeout_ms = 60000;
    req.max_response_bytes = max;
    HttpResult r;
    body->count = 0;
    const bool ok = http_request_sync(&req, body, &r, (const volatile bool*)nullptr, headers);
    *status = r.status;
    if (!ok || r.win32_error) {
        result_error(&r, url, err, cap);
        return false;
    }
    return true;
}

bool fetch_range_mem(const FetchCtx* f, const char* url, u64 offset, u32 len, Vec<u8>* out, bool* not_partial, char* err,
                     u32 cap) {
    *not_partial = false;
    if (!len) {
        snprintf(err, cap, "empty range");
        return false;
    }
    if (cancelled(f)) {
        snprintf(err, cap, "cancelled");
        return false;
    }
    char range[96];
    snprintf(range, sizeof(range), "Range: bytes=%llu-%llu\r\n", (unsigned long long)offset,
             (unsigned long long)(offset + len - 1));
    Vec<char> body = {}, headers = {};
    u32 status = 0;
    bool ok = fetch_mem(f, url, range, len + 1, &body, &headers, &status, err, cap);
    if (status == 200) {    // the whole file instead (the body may have gone over the limit: not an error here)
        *not_partial = true;
        ok = false;
        snprintf(err, cap, "the server doesn't support byte ranges");
    } else if (ok && status != 206) {
        ok = false;
        snprintf(err, cap, "HTTP %u fetching %.300s", status, url);
    } else if (ok && (body.count != len || !content_range_ok(headers.data ? headers.data : "", offset, offset + len - 1))) {
        ok = false;
        snprintf(err, cap, "wrong byte range from the server");
    }
    if (ok) {
        out->count = 0;
        ok = vec_append(out, (const u8*)body.data, body.count);
        if (!ok) snprintf(err, cap, "out of memory");
        else if (f->progress) {
            f->progress->fetch_add(len);
            if (f->on_progress) f->on_progress(f->user);
        }
    }
    vec_free(&body);
    vec_free(&headers);
    return ok;
}

bool fetch_file(const FetchCtx* f, const char* url, u64 offset, u64 len, u64 expect_size, const char* path,
                u8 sha[SHA_SIZE], char* err, u32 cap) {
    if (cancelled(f)) {
        snprintf(err, cap, "cancelled");
        return false;
    }
    wchar_t* wpath = (wchar_t*)malloc(32768 * sizeof(wchar_t));
    if (!wpath || !path_wide_long(path, wpath, 32768)) {
        free(wpath);
        snprintf(err, cap, "path too long: %.300s", path);
        return false;
    }
    FileSink s = {};
    s.f = f;
    s.limit = len ? len : expect_size != ~0ull ? expect_size : ~0ull;
    if (len) {
        s.range_first = offset;
        s.range_last = offset + len - 1;
    }
    s.file = CreateFileW(wpath, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    free(wpath);
    if (s.file == INVALID_HANDLE_VALUE) {
        win32_error(path, err, cap);
        return false;
    }
    s.done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!s.done || !bcr_hash_begin(&s.hash, BCR_SHA256)) {
        win32_error(path, err, cap);
        if (s.done) CloseHandle(s.done);
        CloseHandle(s.file);
        return false;
    }
    char range[96] = "";
    if (len)
        snprintf(range, sizeof(range), "Range: bytes=%llu-%llu\r\n", (unsigned long long)s.range_first,
                 (unsigned long long)s.range_last);
    char hdr[1024];
    build_headers(f, range, hdr, sizeof(hdr));
    HttpRequest req = {};
    req.url = url;
    req.headers = hdr;
    req.idle_timeout_ms = 60000;
    const HttpHandlers h = { &s, sink_response, sink_data, sink_done };
    HttpCall* call = http_start(&req, &h);
    bool ok = call != nullptr;
    if (ok) {
        bool cancel_sent = false;
        while (WaitForSingleObject(s.done, 50) == WAIT_TIMEOUT) {
            if (!cancel_sent && (cancelled(f) || s.abort.load())) {
                http_cancel(call);
                cancel_sent = true;
            }
        }
        http_release(call);
    }
    CloseHandle(s.done);
    u8 digest[SHA_SIZE];
    const bool hashed = bcr_hash_end(&s.hash, digest);
    const bool flushed = FlushFileBuffers(s.file) != 0;
    CloseHandle(s.file);
    if (!ok) snprintf(err, cap, "out of memory");
    else if (s.write_failed || !flushed) ok = false, snprintf(err, cap, "%.300s: write failed (disk full?)", path);
    else if (s.too_big) ok = false, snprintf(err, cap, "%.300s: more data than expected", url);
    else if (s.bad_range) ok = false, snprintf(err, cap, "wrong byte range from the server (HTTP %u)", s.status);
    else if (s.result.win32_error || s.result.cancelled) ok = false, result_error(&s.result, url, err, cap);
    else if (s.status != (len ? 206u : 200u)) ok = false, snprintf(err, cap, "HTTP %u downloading %.300s", s.status, url);
    else if ((len && s.written != len) || (!len && expect_size != ~0ull && s.written != expect_size))
        ok = false, snprintf(err, cap, "%.300s: incomplete download", url);
    else if (!hashed) ok = false, snprintf(err, cap, "SHA-256 failed");
    if (ok && sha) memcpy(sha, digest, SHA_SIZE);
    return ok;
}

// One synchronous WinHTTP GET that doesn't follow redirects (zc/http.h always does): only the status and the
// Location header are needed, never the body.
bool fetch_redirect(const FetchCtx* f, const char* url, char* location, u32 loc_cap, u32* status, char* err, u32 cap) {
    *status = 0;
    location[0] = 0;
    wchar_t wurl[2048], host[256], path[2048];
    if (!wide_from_utf8(wurl, ARRAY_COUNT(wurl), url)) {
        snprintf(err, cap, "bad URL");
        return false;
    }
    URL_COMPONENTS uc = { sizeof(uc) };
    uc.lpszHostName = host;
    uc.dwHostNameLength = ARRAY_COUNT(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = ARRAY_COUNT(path);
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) {
        snprintf(err, cap, "bad URL %.300s", url);
        return false;
    }
    wchar_t ua[128];
    if (!wide_from_utf8(ua, ARRAY_COUNT(ua), f->user_agent && *f->user_agent ? f->user_agent : "libextupdate"))
        wcscpy(ua, L"libextupdate");
    HINTERNET s = WinHttpOpen(ua, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) s = WinHttpOpen(ua, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    HINTERNET c = s ? WinHttpConnect(s, host, uc.nPort, 0) : nullptr;
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", path, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                         uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0)
                    : nullptr;
    bool ok = r != nullptr;
    if (ok) {
        DWORD v = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &v, sizeof(v));
        WinHttpSetTimeouts(r, 30000, 30000, 30000, 30000);
        ok = WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
             WinHttpReceiveResponse(r, nullptr);
    }
    if (ok) {
        DWORD st = 0, size = sizeof(st);
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &st,
                            &size, WINHTTP_NO_HEADER_INDEX);
        *status = st;
        wchar_t loc[2048];
        size = sizeof(loc);
        if (WinHttpQueryHeaders(r, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, loc, &size, WINHTTP_NO_HEADER_INDEX))
            utf8_from_wide(location, loc_cap, loc);
    } else {
        char why[256];
        http_error_text(GetLastError(), why, sizeof(why));
        snprintf(err, cap, "%.300s: %s", url, why);
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);
    return ok;
}

bool fetch_size(const FetchCtx* f, const char* url, u64* size, bool* missing, char* err, u32 cap) {
    *size = 0;
    *missing = false;
    Vec<char> body = {}, headers = {};
    u32 status = 0;
    bool ok = fetch_mem(f, url, "Range: bytes=0-0\r\n", 1u << 20, &body, &headers, &status, err, cap);
    if (ok && status == 404) {
        *missing = true;
        ok = false;
        snprintf(err, cap, "not found: %.300s", url);
    } else if (ok && status == 200) {
        *size = body.count;     // no range support: it sent the whole (small) file
    } else if (ok && status == 206) {
        char v[128];
        unsigned long long a = 0, b = 0, total = 0;
        ok = headers.data && http_header_get(headers.data, "Content-Range", v, sizeof(v)) &&
             sscanf(v, "bytes %llu-%llu/%llu", &a, &b, &total) == 3;
        if (ok) *size = total;
        else snprintf(err, cap, "no size for %.300s", url);
    } else if (ok) {
        ok = false;
        snprintf(err, cap, "HTTP %u for %.300s", status, url);
    }
    vec_free(&body);
    vec_free(&headers);
    return ok;
}
