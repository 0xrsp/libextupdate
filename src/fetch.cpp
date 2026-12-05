// HTTP GETs over WinHTTP with explicit validated redirects, strict Content-Range parsing,
// instant cancellation across all phases, and atomic unique temp-file downloads.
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

namespace extup_detail {

namespace {

constexpr u32 MAX_REDIRECTS = 5;
constexpr u32 READ_BUF = 32 * 1024;
constexpr u32 MAX_RAW_HEADERS = 256 * 1024;

bool cancelled(const FetchCtx* f) { return f && f->cancel && f->cancel->load(); }

void win32_error(const char* path, char* err, u32 cap) {
    char reason[256] = "";
    const DWORD e = GetLastError();
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, reason, sizeof(reason),
                   nullptr);
    for (char* c = reason; *c; ++c)
        if (*c == '\r' || *c == '\n') *c = 0;
    snprintf(err, cap, "%.300s: %s (%lu)", path, reason, e);
}

bool is_loopback_host(const wchar_t* host) {
    if (!host || !host[0]) return false;
    return CompareStringOrdinal(host, -1, L"127.0.0.1", -1, TRUE) == CSTR_EQUAL ||
           CompareStringOrdinal(host, -1, L"localhost", -1, TRUE) == CSTR_EQUAL ||
           CompareStringOrdinal(host, -1, L"::1", -1, TRUE) == CSTR_EQUAL ||
           CompareStringOrdinal(host, -1, L"[::1]", -1, TRUE) == CSTR_EQUAL;
}

bool is_allowed_github_host(const wchar_t* host) {
    static const wchar_t* const ALLOWED[] = {
        L"api.github.com",
        L"github.com",
        L"objects.githubusercontent.com",
        L"release-assets.githubusercontent.com",
        L"github-releases.githubusercontent.com",
    };
    for (u32 i = 0; i < ARRAY_COUNT(ALLOWED); ++i)
        if (CompareStringOrdinal(host, -1, ALLOWED[i], -1, TRUE) == CSTR_EQUAL) return true;
    return false;
}

struct ParsedUrl {
    INTERNET_SCHEME scheme;
    INTERNET_PORT port;
    wchar_t host[256];
    wchar_t path[2048];
    bool loopback;
};

bool crack_url(const char* url, ParsedUrl* out) {
    *out = {};
    if (!url || !url[0]) return false;
    for (const char* c = url; *c; ++c)
        if ((u8)*c <= 0x20 || (u8)*c >= 0x7F || *c == '\\') return false;
    wchar_t wurl[2048];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, url, -1, wurl, ARRAY_COUNT(wurl)) <= 0) return false;
    wchar_t user[64] = L"", pass[64] = L"";
    URL_COMPONENTS uc = { sizeof(uc) };
    uc.lpszUserName = user;
    uc.dwUserNameLength = ARRAY_COUNT(user);
    uc.lpszPassword = pass;
    uc.dwPasswordLength = ARRAY_COUNT(pass);
    uc.lpszHostName = out->host;
    uc.dwHostNameLength = ARRAY_COUNT(out->host);
    uc.lpszUrlPath = out->path;
    uc.dwUrlPathLength = ARRAY_COUNT(out->path);
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) return false;
    if (uc.dwUserNameLength || uc.dwPasswordLength || !uc.dwHostNameLength) return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTPS && uc.nScheme != INTERNET_SCHEME_HTTP) return false;
    out->scheme = uc.nScheme;
    out->port = uc.nPort;
    out->loopback = is_loopback_host(out->host);
    // Require HTTPS for any non-loopback host.
    if (!out->loopback && out->scheme != INTERNET_SCHEME_HTTPS) return false;
    return true;
}

// Resolves a Location header against `cur` and checks it against the origin / redirect allowlist.
bool resolve_and_check_redirect(const ParsedUrl* origin, const ParsedUrl* cur, const char* loc, char* next_url,
                                u32 next_cap, ParsedUrl* next) {
    if (!loc || !loc[0]) return false;
    for (const char* c = loc; *c; ++c)
        if ((u8)*c <= 0x20 || (u8)*c >= 0x7F || *c == '\\') return false;
    if (loc[0] == '/' && loc[1] != '/') {
        // Origin-relative redirect (e.g. "/owner/repo/releases/tag/v1.0").
        char host8[256];
        if (utf8_from_wide(host8, sizeof(host8), cur->host) <= 0) return false;
        const bool def_port = (cur->scheme == INTERNET_SCHEME_HTTPS && cur->port == INTERNET_DEFAULT_HTTPS_PORT) ||
                              (cur->scheme == INTERNET_SCHEME_HTTP && cur->port == INTERNET_DEFAULT_HTTP_PORT);
        const int n = def_port
                          ? snprintf(next_url, next_cap, "%s://%s%s", cur->scheme == INTERNET_SCHEME_HTTPS ? "https" : "http",
                                     host8, loc)
                          : snprintf(next_url, next_cap, "%s://%s:%u%s",
                                     cur->scheme == INTERNET_SCHEME_HTTPS ? "https" : "http", host8, cur->port, loc);
        if (n <= 0 || (u32)n >= next_cap) return false;
    } else {
        if (!copy_fit(next_url, next_cap, loc)) return false;
    }
    if (!crack_url(next_url, next)) return false;
    if (origin->loopback) {
        // Test loopback server: redirects must stay on the exact same loopback host and port.
        return next->loopback && next->port == origin->port &&
               CompareStringOrdinal(next->host, -1, origin->host, -1, TRUE) == CSTR_EQUAL;
    }
    // Production: never redirect to loopback/non-HTTPS/non-443/unlisted host.
    return !next->loopback && next->scheme == INTERNET_SCHEME_HTTPS && next->port == INTERNET_DEFAULT_HTTPS_PORT &&
           is_allowed_github_host(next->host);
}

// Parses decimal unsigned integer with overflow check. Advances *p past digits.
bool parse_u64_strict(const char** p, u64* out) {
    const char* s = *p;
    if (*s < '0' || *s > '9') return false;
    u64 v = 0;
    while (*s >= '0' && *s <= '9') {
        const u64 d = (u64)(*s - '0');
        if (v > (~0ull - d) / 10) return false;
        v = v * 10 + d;
        ++s;
    }
    *p = s;
    *out = v;
    return true;
}

// Strict Content-Range parser:
//   "bytes <first>-<last>/<total>"  or  "bytes <first>-<last>/*"
//   "bytes */<total>" (sets *unsatisfied = true, first = last = 0)
bool parse_content_range(const char* v, u64* first, u64* last, u64* total, bool* has_total, bool* unsatisfied) {
    *first = *last = *total = 0;
    *has_total = *unsatisfied = false;
    if (!v || strncmp(v, "bytes ", 6) != 0) return false;
    const char* p = v + 6;
    if (*p == '*' && p[1] == '/') {
        p += 2;
        if (!parse_u64_strict(&p, total) || *p != 0 || *total > EXTUP_MAX_ASSET_BYTES) return false;
        *has_total = true;
        *unsatisfied = true;
        return true;
    }
    if (!parse_u64_strict(&p, first) || *p != '-') return false;
    ++p;
    if (!parse_u64_strict(&p, last) || *p != '/' || *first > *last) return false;
    ++p;
    if (*p == '*') {
        if (p[1] != 0) return false;
        return true;
    }
    if (!parse_u64_strict(&p, total) || *p != 0 || *total <= *last || *total > EXTUP_MAX_ASSET_BYTES) return false;
    *has_total = true;
    return true;
}

bool content_range_ok(const char* headers, u64 first, u64 last) {
    char v[128];
    if (!http_header_get(headers, "Content-Range", v, sizeof(v))) return false;
    u64 a = 0, b = 0, total = 0;
    bool has_total = false, unsat = false;
    return parse_content_range(v, &a, &b, &total, &has_total, &unsat) && !unsat && a == first && b == last;
}

// ---- Async WinHTTP single-request engine (with explicit redirect loop & instant cancellation) ----

struct AsyncState {
    HANDLE ev;
    HANDLE closed_ev;
    DWORD status_code;
    DWORD err_code;
    DWORD read_bytes;
};

void CALLBACK winhttp_cb(HINTERNET, DWORD_PTR ctx, DWORD status, void* info, DWORD info_len) {
    AsyncState* st = (AsyncState*)ctx;
    if (!st) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        st->status_code = status;
        st->err_code = 0;
        SetEvent(st->ev);
        break;
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        st->status_code = status;
        st->err_code = 0;
        st->read_bytes = info_len;
        SetEvent(st->ev);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        st->status_code = status;
        st->err_code = info ? ((WINHTTP_ASYNC_RESULT*)info)->dwError : ERROR_WINHTTP_OPERATION_CANCELLED;
        SetEvent(st->ev);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        SetEvent(st->closed_ev);
        break;
    default:
        break;
    }
}

bool wait_async(AsyncState* st, HINTERNET req, const FetchCtx* f, u32 timeout_ms, bool* was_cancelled,
                bool* was_timeout) {
    *was_cancelled = false;
    *was_timeout = false;
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        const DWORD w = WaitForSingleObject(st->ev, 50);
        if (w == WAIT_OBJECT_0) return true;
        if (cancelled(f)) {
            *was_cancelled = true;
            WinHttpCloseHandle(req);
            return false;
        }
        if (GetTickCount64() - start >= timeout_ms) {
            *was_timeout = true;
            WinHttpCloseHandle(req);
            return false;
        }
    }
}

bool query_raw_headers(HINTERNET req, Vec<char>* out) {
    out->count = 0;
    DWORD bytes = 0;
    WinHttpQueryHeaders(req, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &bytes,
                        WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !bytes || bytes > MAX_RAW_HEADERS) return false;
    wchar_t* w = (wchar_t*)malloc(bytes);
    if (!w) return false;
    bool ok = WinHttpQueryHeaders(req, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, w, &bytes,
                                  WINHTTP_NO_HEADER_INDEX) != 0;
    if (ok) {
        const int need = WideCharToMultiByte(CP_UTF8, 0, w, (int)(bytes / sizeof(wchar_t)), nullptr, 0, nullptr, nullptr);
        if (need > 0 && vec_reserve(out, (u32)need + 1)) {
            const int got = WideCharToMultiByte(CP_UTF8, 0, w, (int)(bytes / sizeof(wchar_t)), out->data, need, nullptr,
                                                nullptr);
            if (got > 0) {
                out->count = (u32)got;
                out->data[out->count] = 0;
            } else {
                ok = false;
            }
        } else {
            ok = false;
        }
    }
    free(w);
    return ok;
}

struct GetCallbacks {
    void* user;
    // Return false to abort reading the body (sets *aborted = true; caller inspects its own error flags).
    bool (*on_response)(void* user, u32 status, const char* headers);
    bool (*on_data)(void* user, const u8* bytes, u32 len);
};

// Executes an HTTP(S) GET with explicit redirect validation and cancellation.
bool winhttp_get(const FetchCtx* f, const char* initial_url, const char* extra_headers, bool follow_redirects,
                 bool allow_decompress, const GetCallbacks* cb, u32* out_status, char* out_location, u32 loc_cap,
                 bool* aborted_by_cb, char* err, u32 cap) {
    *out_status = 0;
    if (out_location && loc_cap) out_location[0] = 0;
    if (aborted_by_cb) *aborted_by_cb = false;

    if (cancelled(f)) {
        snprintf(err, cap, "cancelled");
        return false;
    }
    const char* ua_s = f && f->user_agent && *f->user_agent ? f->user_agent : "libextupdate";
    if (!fetch_user_agent_ok(ua_s)) {
        snprintf(err, cap, "invalid user agent");
        return false;
    }
    wchar_t wua[256];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, ua_s, -1, wua, ARRAY_COUNT(wua)) <= 0) {
        snprintf(err, cap, "invalid user agent");
        return false;
    }

    ParsedUrl origin = {}, cur = {};
    if (!crack_url(initial_url, &origin)) {
        snprintf(err, cap, "invalid or unsafe URL: %.300s", initial_url ? initial_url : "");
        return false;
    }
    cur = origin;
    char cur_url[2048];
    if (!copy_fit(cur_url, sizeof(cur_url), initial_url)) {
        snprintf(err, cap, "URL too long");
        return false;
    }

    // Build optional wide request headers once (never include untrusted CR/LF).
    wchar_t wextra[1024] = L"";
    if (extra_headers && *extra_headers) {
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, extra_headers, -1, wextra, ARRAY_COUNT(wextra)) <= 0) {
            snprintf(err, cap, "bad request headers");
            return false;
        }
    }

    const DWORD access = origin.loopback ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    HINTERNET sess = WinHttpOpen(wua, access, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
    if (!sess && !origin.loopback)
        sess = WinHttpOpen(wua, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS,
                           WINHTTP_FLAG_ASYNC);
    if (!sess) {
        char why[256];
        http_error_text(GetLastError(), why, sizeof(why));
        snprintf(err, cap, "WinHttpOpen failed: %s", why);
        return false;
    }
    DWORD opt = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(sess, WINHTTP_OPTION_SECURE_PROTOCOLS, &opt, sizeof(opt))) {
        opt = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        WinHttpSetOption(sess, WINHTTP_OPTION_SECURE_PROTOCOLS, &opt, sizeof(opt));
    }
    if (allow_decompress) {
        opt = WINHTTP_DECOMPRESSION_FLAG_ALL;
        WinHttpSetOption(sess, WINHTTP_OPTION_DECOMPRESSION, &opt, sizeof(opt));
    }
    opt = WINHTTP_PROTOCOL_FLAG_HTTP2;
    WinHttpSetOption(sess, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &opt, sizeof(opt));

    u8* rbuf = (u8*)malloc(READ_BUF);
    AsyncState st = {};
    st.ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    st.closed_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!rbuf || !st.ev || !st.closed_ev) {
        free(rbuf);
        if (st.ev) CloseHandle(st.ev);
        if (st.closed_ev) CloseHandle(st.closed_ev);
        WinHttpCloseHandle(sess);
        snprintf(err, cap, "out of memory");
        return false;
    }

    bool ok = false;
    for (u32 hop = 0; hop <= MAX_REDIRECTS; ++hop) {
        if (cancelled(f)) {
            snprintf(err, cap, "cancelled");
            break;
        }
        ResetEvent(st.ev);
        ResetEvent(st.closed_ev);
        HINTERNET conn = WinHttpConnect(sess, cur.host, cur.port, 0);
        HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", cur.path, nullptr, WINHTTP_NO_REFERER,
                                                  WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                  cur.scheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0)
                             : nullptr;
        if (!req) {
            char why[256];
            http_error_text(GetLastError(), why, sizeof(why));
            snprintf(err, cap, "%.300s: %s", cur_url, why);
            if (conn) WinHttpCloseHandle(conn);
            break;
        }
        DWORD dis = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &dis, sizeof(dis));
        WinHttpSetTimeouts(req, 30000, 30000, 30000, 60000);
        if (WinHttpSetStatusCallback(req, winhttp_cb,
                                     WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0) ==
            WINHTTP_INVALID_STATUS_CALLBACK) {
            snprintf(err, cap, "WinHttpSetStatusCallback failed");
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            break;
        }

        bool req_closed = false;
        auto close_req = [&]() {
            if (!req_closed) {
                req_closed = true;
                WinHttpCloseHandle(req);
            }
            WaitForSingleObject(st.closed_ev, INFINITE);
            WinHttpCloseHandle(conn);
        };

        bool was_cancel = false, was_to = false;
        const wchar_t* hdrs = wextra[0] ? wextra : WINHTTP_NO_ADDITIONAL_HEADERS;
        const DWORD hdrs_len = wextra[0] ? (DWORD)-1L : 0;
        if (!WinHttpSendRequest(req, hdrs, hdrs_len, WINHTTP_NO_REQUEST_DATA, 0, 0, (DWORD_PTR)&st)) {
            char why[256];
            http_error_text(GetLastError(), why, sizeof(why));
            snprintf(err, cap, "%.300s: %s", cur_url, why);
            close_req();
            break;
        }
        if (!wait_async(&st, req, f, 30000, &was_cancel, &was_to)) {
            req_closed = true;
            close_req();
            snprintf(err, cap, was_cancel ? "cancelled" : "timed out connecting to %.300s", cur_url);
            break;
        }
        if (st.status_code == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
            char why[256];
            http_error_text(st.err_code, why, sizeof(why));
            snprintf(err, cap, "%.300s: %s", cur_url, why);
            close_req();
            break;
        }
        if (!WinHttpReceiveResponse(req, nullptr)) {
            char why[256];
            http_error_text(GetLastError(), why, sizeof(why));
            snprintf(err, cap, "%.300s: %s", cur_url, why);
            close_req();
            break;
        }
        if (!wait_async(&st, req, f, 60000, &was_cancel, &was_to)) {
            req_closed = true;
            close_req();
            snprintf(err, cap, was_cancel ? "cancelled" : "timed out waiting for %.300s", cur_url);
            break;
        }
        if (st.status_code == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
            char why[256];
            http_error_text(st.err_code, why, sizeof(why));
            snprintf(err, cap, "%.300s: %s", cur_url, why);
            close_req();
            break;
        }

        DWORD code = 0, code_sz = sizeof(code);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                            &code, &code_sz, WINHTTP_NO_HEADER_INDEX);
        *out_status = code;

        Vec<char> raw_hdrs = {};
        query_raw_headers(req, &raw_hdrs);
        const char* hdr_str = raw_hdrs.data ? raw_hdrs.data : "";

        const bool is_redir = code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
        if (is_redir && !follow_redirects) {
            if (out_location && loc_cap) http_header_get(hdr_str, "Location", out_location, loc_cap);
            vec_free(&raw_hdrs);
            close_req();
            ok = true;
            break;
        }
        if (is_redir && follow_redirects) {
            char loc[2048] = "";
            const bool got_loc = http_header_get(hdr_str, "Location", loc, sizeof(loc));
            vec_free(&raw_hdrs);
            close_req();
            if (hop == MAX_REDIRECTS) {
                snprintf(err, cap, "too many redirects downloading %.300s", initial_url);
                break;
            }
            char next_url[2048];
            ParsedUrl next = {};
            if (!got_loc || !resolve_and_check_redirect(&origin, &cur, loc, next_url, sizeof(next_url), &next)) {
                snprintf(err, cap, "blocked unsafe redirect from %.300s", cur_url);
                break;
            }
            copy_fit(cur_url, sizeof(cur_url), next_url);
            cur = next;
            continue;
        }

        if (!follow_redirects) {
            // Caller only wanted status + optional Location (no body).
            vec_free(&raw_hdrs);
            close_req();
            ok = true;
            break;
        }

        if (cb && cb->on_response && !cb->on_response(cb->user, code, hdr_str)) {
            if (aborted_by_cb) *aborted_by_cb = true;
            vec_free(&raw_hdrs);
            close_req();
            ok = false;
            break;
        }
        vec_free(&raw_hdrs);

        // Stream response body.
        bool read_ok = true;
        for (;;) {
            if (cancelled(f)) {
                snprintf(err, cap, "cancelled");
                read_ok = false;
                break;
            }
            if (!WinHttpReadData(req, rbuf, READ_BUF, nullptr)) {
                char why[256];
                http_error_text(GetLastError(), why, sizeof(why));
                snprintf(err, cap, "%.300s: %s", cur_url, why);
                read_ok = false;
                break;
            }
            if (!wait_async(&st, req, f, 60000, &was_cancel, &was_to)) {
                req_closed = true;
                snprintf(err, cap, was_cancel ? "cancelled" : "timed out downloading %.300s", cur_url);
                read_ok = false;
                break;
            }
            if (st.status_code == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
                char why[256];
                http_error_text(st.err_code, why, sizeof(why));
                snprintf(err, cap, "%.300s: %s", cur_url, why);
                read_ok = false;
                break;
            }
            if (st.read_bytes == 0) break;
            if (cb && cb->on_data && !cb->on_data(cb->user, rbuf, st.read_bytes)) {
                if (aborted_by_cb) *aborted_by_cb = true;
                read_ok = false;
                break;
            }
        }
        close_req();
        ok = read_ok;
        break;
    }

    free(rbuf);
    CloseHandle(st.ev);
    CloseHandle(st.closed_ev);
    WinHttpCloseHandle(sess);
    return ok;
}

struct MemSink {
    Vec<char>* body;
    Vec<char>* headers;
    u32 max_bytes;
    bool too_big;
    bool oom;
};

bool mem_on_resp(void* user, u32, const char* headers) {
    MemSink* m = (MemSink*)user;
    if (m->headers) {
        m->headers->count = 0;
        const u32 n = (u32)strlen(headers);
        if (!vec_append(m->headers, headers, n) || !vec_push(m->headers, '\0')) {
            m->oom = true;
            return false;
        }
        --m->headers->count;
    }
    return true;
}

bool mem_on_data(void* user, const u8* bytes, u32 len) {
    MemSink* m = (MemSink*)user;
    if (m->max_bytes && len > m->max_bytes - m->body->count) {
        m->too_big = true;
        return false;
    }
    if (!vec_append(m->body, (const char*)bytes, len)) {
        m->oom = true;
        return false;
    }
    return true;
}

struct FileSink {
    const FetchCtx* f;
    HANDLE file;
    BcrHash hash;
    u32 status;
    u64 written;
    u64 limit;
    bool is_range;
    u64 range_first, range_last;
    bool write_failed;
    bool too_big;
    bool bad_range;
    bool bad_status;
};

bool file_on_resp(void* user, u32 status, const char* headers) {
    FileSink* s = (FileSink*)user;
    s->status = status;
    if (s->is_range) {
        if (status != 206 || !content_range_ok(headers, s->range_first, s->range_last)) {
            s->bad_range = true;
            return false;
        }
    } else if (status != 200) {
        s->bad_status = true;
        return false;
    }
    return true;
}

bool file_on_data(void* user, const u8* bytes, u32 len) {
    FileSink* s = (FileSink*)user;
    if (len > s->limit - s->written) {
        s->too_big = true;
        return false;
    }
    if (!file_write_all(s->file, bytes, len) || !bcr_hash_update(&s->hash, bytes, len)) {
        s->write_failed = true;
        return false;
    }
    s->written += len;
    if (s->f && s->f->progress) {
        s->f->progress->fetch_add(len);
        if (s->f->on_progress) s->f->on_progress(s->f->user);
    }
    return true;
}

}  // namespace

bool fetch_user_agent_ok(const char* ua) {
    if (!ua || !ua[0]) return false;
    const size_t n = strlen(ua);
    if (n > 200) return false;
    for (size_t i = 0; i < n; ++i)
        if ((u8)ua[i] < 0x20 || (u8)ua[i] >= 0x7F) return false;
    return true;
}

bool fetch_base_url_ok(const char* url, bool require_trailing_slash) {
    if (!url || !url[0] || strlen(url) > 256) return false;
    if (strchr(url, '?') || strchr(url, '#') || strchr(url, '@')) return false;
    if (require_trailing_slash && url[strlen(url) - 1] != '/') return false;
    ParsedUrl u = {};
    return crack_url(url, &u);
}

bool fetch_mem(const FetchCtx* f, const char* url, const char* extra_headers, u32 max, Vec<char>* body,
               Vec<char>* headers, u32* status, char* err, u32 cap) {
    body->count = 0;
    if (headers) headers->count = 0;
    MemSink m = { body, headers, max, false, false };
    const GetCallbacks cb = { &m, mem_on_resp, mem_on_data };
    const bool allow_decomp = !extra_headers || !strstr(extra_headers, "Range:");
    bool aborted = false;
    const bool ok = winhttp_get(f, url, extra_headers, true, allow_decomp, &cb, status, nullptr, 0, &aborted, err, cap);
    if (ok) {
        if (!vec_push(body, '\0')) {
            snprintf(err, cap, "out of memory");
            return false;
        }
        --body->count;
        return true;
    }
    if (aborted) {
        if (m.too_big) snprintf(err, cap, "response from %.300s exceeds limit", url);
        else if (m.oom) snprintf(err, cap, "out of memory");
    }
    return false;
}

bool fetch_range_mem(const FetchCtx* f, const char* url, u64 offset, u32 len, Vec<u8>* out, bool* not_partial,
                     char* err, u32 cap) {
    *not_partial = false;
    if (!len || len > (1u << 28) || offset > ~0ull - len) {
        snprintf(err, cap, "invalid byte range");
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
    if (cancelled(f)) {
        ok = false;
        snprintf(err, cap, "cancelled");
    } else if (status == 200) {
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
        else if (f && f->progress) {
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
    if (len && (offset > ~0ull - len || len > EXTUP_MAX_ASSET_BYTES)) {
        snprintf(err, cap, "invalid byte range");
        return false;
    }
    if (!len && expect_size != ~0ull && expect_size > EXTUP_MAX_ASSET_BYTES) {
        snprintf(err, cap, "file size exceeds limit");
        return false;
    }

    char dir[PATH_CAP], tmp[PATH_CAP];
    path_dir_of(dir, sizeof(dir), path);
    void* fh = nullptr;
    if (!dir[0] || !file_create_unique_temp(dir, "dl", tmp, sizeof(tmp), &fh)) {
        win32_error(path, err, cap);
        return false;
    }

    FileSink s = {};
    s.f = f;
    s.file = (HANDLE)fh;
    s.is_range = len != 0;
    s.limit = len ? len : (expect_size != ~0ull ? expect_size : EXTUP_MAX_ASSET_BYTES);
    if (len) {
        s.range_first = offset;
        s.range_last = offset + len - 1;
    }
    if (!bcr_hash_begin(&s.hash, BCR_SHA256)) {
        win32_error(path, err, cap);
        CloseHandle(s.file);
        file_delete(tmp);
        return false;
    }

    char range[96] = "";
    if (len)
        snprintf(range, sizeof(range), "Range: bytes=%llu-%llu\r\n", (unsigned long long)s.range_first,
                 (unsigned long long)s.range_last);
    const GetCallbacks cb = { &s, file_on_resp, file_on_data };
    u32 status = 0;
    bool aborted = false;
    bool ok = winhttp_get(f, url, range[0] ? range : nullptr, true, false, &cb, &status, nullptr, 0, &aborted, err, cap);

    u8 digest[SHA_SIZE];
    const bool hashed = bcr_hash_end(&s.hash, digest);
    const bool flushed = FlushFileBuffers(s.file) != 0;
    CloseHandle(s.file);

    if (s.write_failed || (ok && !flushed)) ok = false, snprintf(err, cap, "%.300s: write failed (disk full?)", path);
    else if (s.too_big) ok = false, snprintf(err, cap, "%.300s: more data than expected", url);
    else if (s.bad_range) ok = false, snprintf(err, cap, "wrong byte range from the server (HTTP %u)", s.status);
    else if (s.bad_status) ok = false, snprintf(err, cap, "HTTP %u downloading %.300s", s.status, url);
    else if (ok && ((len && s.written != len) || (!len && expect_size != ~0ull && s.written != expect_size)))
        ok = false, snprintf(err, cap, "%.300s: incomplete download", url);
    else if (ok && !hashed) ok = false, snprintf(err, cap, "SHA-256 failed");

    if (ok) {
        const u32 mv = file_move(tmp, path, true, 2000);
        if (mv) {
            ok = false;
            snprintf(err, cap, "can't stage %.300s (%u)", path, mv);
        }
    }
    if (!ok) {
        file_delete(tmp);
        return false;
    }
    if (sha) memcpy(sha, digest, SHA_SIZE);
    return true;
}

bool fetch_redirect(const FetchCtx* f, const char* url, char* location, u32 loc_cap, u32* status, char* err, u32 cap) {
    return winhttp_get(f, url, nullptr, false, false, nullptr, status, location, loc_cap, nullptr, err, cap);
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
        *size = body.count;
    } else if (!ok && status == 200 && headers.data) {
        // Server ignored Range and sent a >1 MiB body (aborted by max_bytes): read Content-Length if present.
        char cl[64];
        const char* p = cl;
        u64 total = 0;
        if (http_header_get(headers.data, "Content-Length", cl, sizeof(cl)) && parse_u64_strict(&p, &total) && *p == 0 &&
            total <= EXTUP_MAX_ASSET_BYTES) {
            *size = total;
            ok = true;
            err[0] = 0;
        }
    } else if (ok && status == 206) {
        char v[128];
        u64 a = 0, b = 0, total = 0;
        bool has_total = false, unsat = false;
        ok = headers.data && http_header_get(headers.data, "Content-Range", v, sizeof(v)) &&
             parse_content_range(v, &a, &b, &total, &has_total, &unsat) && !unsat && a == 0 && b == 0 && has_total &&
             total > 0 && total <= EXTUP_MAX_ASSET_BYTES;
        if (ok) *size = total;
        else snprintf(err, cap, "no size for %.300s", url);
    } else if (ok && status == 416) {
        char v[128];
        u64 a = 0, b = 0, total = 0;
        bool has_total = false, unsat = false;
        if (headers.data && http_header_get(headers.data, "Content-Range", v, sizeof(v)) &&
            parse_content_range(v, &a, &b, &total, &has_total, &unsat) && unsat && has_total && total == 0) {
            *size = 0;
            ok = true;
        } else {
            ok = false;
            snprintf(err, cap, "HTTP 416 for %.300s", url);
        }
    } else if (ok) {
        ok = false;
        snprintf(err, cap, "HTTP %u for %.300s", status, url);
    }
    vec_free(&body);
    vec_free(&headers);
    return ok;
}

}  // namespace extup_detail
