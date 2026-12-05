// Fake GitHub server and file helpers for the tests (see fake_github.h).
#include "fake_github.h"
#include "internal.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/str.h"
#include "zc/test.h"
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

using namespace extup_detail;

namespace {

struct Route {
    char path[512];
    Vec<char> body;
    u32 status;
    u32 hits;
    char location[512];
};

struct Conn {
    FakeGithub* srv;
    SOCKET s;
};

}  // namespace

struct FakeGithub {
    SOCKET listen_sock;
    u16 port;
    HANDLE thread;
    volatile bool stop;
    bool ranges;
    CRITICAL_SECTION cs;
    Vec<Route> routes;
    u32 requests;
    u32 range_requests;
    Vec<HANDLE> conns;
};

namespace {

bool send_all(SOCKET s, const char* p, u32 n) {
    while (n) {
        const int k = send(s, p, (int)(n > 65536 ? 65536 : n), 0);
        if (k <= 0) return false;
        p += k;
        n -= (u32)k;
    }
    return true;
}

void respond(SOCKET s, const char* status, const char* extra, const char* body, u32 len) {
    char head[512];
    snprintf(head, sizeof(head), "HTTP/1.1 %s\r\nContent-Length: %u\r\nConnection: close\r\n%s\r\n", status, len,
             extra ? extra : "");
    if (send_all(s, head, (u32)strlen(head)) && len) send_all(s, body, len);
}

DWORD WINAPI conn_main(void* arg) {
    Conn* c = (Conn*)arg;
    FakeGithub* srv = c->srv;
    char req[16384];
    u32 n = 0;
    while (n + 1 < sizeof(req)) {
        const int k = recv(c->s, req + n, (int)(sizeof(req) - 1 - n), 0);
        if (k <= 0) break;
        n += (u32)k;
        req[n] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    req[n] = 0;
    char method[16] = "", target[1024] = "";
    sscanf(req, "%15s %1023s", method, target);
    unsigned long long first = 0, last = 0;
    bool range = false;
    for (const char* h = strstr(req, "\r\n"); h; h = strstr(h + 2, "\r\n"))
        if (_strnicmp(h + 2, "Range: bytes=", 13) == 0) range = sscanf(h + 15, "%llu-%llu", &first, &last) == 2;

    EnterCriticalSection(&srv->cs);
    ++srv->requests;
    Route* r = nullptr;
    for (u32 i = 0; i < srv->routes.count; ++i)
        if (strcmp(srv->routes.data[i].path, target) == 0) r = &srv->routes.data[i];
    Vec<char> body = {};
    u32 status = 404;
    char location[600] = "";
    if (r) {
        ++r->hits;
        status = r->status;
        if (r->location[0]) snprintf(location, sizeof(location), "Location: %s\r\n", r->location);
        vec_append(&body, r->body.data, r->body.count);
    }
    const bool ranges = srv->ranges;
    if (range && ranges && r) ++srv->range_requests;
    LeaveCriticalSection(&srv->cs);

    if (!r) {
        respond(c->s, "404 Not Found", nullptr, "{\"message\":\"Not Found\"}", 23);
    } else if (location[0]) {
        respond(c->s, "302 Found", location, "", 0);
    } else if (status != 200) {
        char st[32];
        snprintf(st, sizeof(st), "%u Error", status);
        respond(c->s, st, nullptr, body.data, body.count);
    } else if (range && ranges) {
        if (first > last || last >= body.count) {
            respond(c->s, "416 Range Not Satisfiable", nullptr, "", 0);
        } else {
            char extra[128];
            snprintf(extra, sizeof(extra), "Content-Range: bytes %llu-%llu/%u\r\n", first, last, body.count);
            respond(c->s, "206 Partial Content", extra, body.data + first, (u32)(last - first + 1));
        }
    } else {
        respond(c->s, "200 OK", nullptr, body.data, body.count);
    }
    vec_free(&body);
    shutdown(c->s, SD_SEND);
    closesocket(c->s);
    free(c);
    return 0;
}

DWORD WINAPI accept_main(void* arg) {
    FakeGithub* srv = (FakeGithub*)arg;
    while (!srv->stop) {
        SOCKET s = accept(srv->listen_sock, nullptr, nullptr);
        if (s == INVALID_SOCKET) break;
        Conn* c = (Conn*)malloc(sizeof(Conn));
        c->srv = srv;
        c->s = s;
        HANDLE t = CreateThread(nullptr, 0, conn_main, c, 0, nullptr);
        if (!t) {
            closesocket(s);
            free(c);
            continue;
        }
        EnterCriticalSection(&srv->cs);
        vec_push(&srv->conns, t);
        LeaveCriticalSection(&srv->cs);
    }
    return 0;
}

}  // namespace

FakeGithub* fg_start() {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    FakeGithub* srv = (FakeGithub*)calloc(1, sizeof(FakeGithub));
    InitializeCriticalSection(&srv->cs);
    srv->ranges = true;
    srv->listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(srv->listen_sock, (sockaddr*)&a, sizeof(a));
    listen(srv->listen_sock, 64);
    int len = sizeof(a);
    getsockname(srv->listen_sock, (sockaddr*)&a, &len);
    srv->port = ntohs(a.sin_port);
    srv->thread = CreateThread(nullptr, 0, accept_main, srv, 0, nullptr);
    return srv;
}

void fg_stop(FakeGithub* srv) {
    srv->stop = true;
    closesocket(srv->listen_sock);
    WaitForSingleObject(srv->thread, INFINITE);
    CloseHandle(srv->thread);
    for (u32 i = 0; i < srv->conns.count; ++i) {
        WaitForSingleObject(srv->conns.data[i], INFINITE);
        CloseHandle(srv->conns.data[i]);
    }
    vec_free(&srv->conns);
    for (u32 i = 0; i < srv->routes.count; ++i) vec_free(&srv->routes.data[i].body);
    vec_free(&srv->routes);
    DeleteCriticalSection(&srv->cs);
    free(srv);
}

u16 fg_port(const FakeGithub* s) { return s->port; }

void fg_route(FakeGithub* s, const char* path, const void* body, u32 len, u32 status) {
    EnterCriticalSection(&s->cs);
    Route* r = nullptr;
    for (u32 i = 0; i < s->routes.count; ++i)
        if (strcmp(s->routes.data[i].path, path) == 0) r = &s->routes.data[i];
    if (!r) {
        r = vec_push(&s->routes);
        str_copy(r->path, sizeof(r->path), path);
    }
    r->body.count = 0;
    vec_append(&r->body, (const char*)body, len);
    r->status = status;
    r->location[0] = 0;
    LeaveCriticalSection(&s->cs);
}

void fg_redirect(FakeGithub* s, const char* path, const char* location) {
    fg_route(s, path, "", 0, 302);
    EnterCriticalSection(&s->cs);
    for (u32 i = 0; i < s->routes.count; ++i)
        if (strcmp(s->routes.data[i].path, path) == 0) str_copy(s->routes.data[i].location, sizeof(s->routes.data[i].location), location);
    LeaveCriticalSection(&s->cs);
}

void fg_ranges(FakeGithub* s, bool supported) {
    EnterCriticalSection(&s->cs);
    s->ranges = supported;
    LeaveCriticalSection(&s->cs);
}

u32 fg_requests(FakeGithub* s, const char* path) {
    EnterCriticalSection(&s->cs);
    u32 n = path ? 0 : s->requests;
    if (path)
        for (u32 i = 0; i < s->routes.count; ++i)
            if (strcmp(s->routes.data[i].path, path) == 0) n = s->routes.data[i].hits;
    LeaveCriticalSection(&s->cs);
    return n;
}

u32 fg_range_requests(FakeGithub* s) {
    EnterCriticalSection(&s->cs);
    const u32 n = s->range_requests;
    LeaveCriticalSection(&s->cs);
    return n;
}

// ---- files ----

bool tf_write(const char* path, const void* data, u32 len) {
    char dir[PATH_CAP];
    path_dir_of(dir, sizeof(dir), path);
    if (dir[0]) dir_create_all(dir);
    return file_write_atomic_ex(path, data, len, ATOMIC_CREATE_DIRS, nullptr, 0);
}

bool tf_write_str(const char* path, const char* text) { return tf_write(path, text, (u32)strlen(text)); }

bool tf_read(const char* path, Vec<char>* out) {
    u32 len = 0;
    char* p = file_read_all(path, 256u << 20, &len);
    if (!p) return false;
    out->count = 0;
    vec_append(out, p, len);
    free(p);
    return true;
}

bool tf_equals(const char* path, const char* text) {
    Vec<char> b = {};
    const bool ok = tf_read(path, &b) && b.count == strlen(text) && memcmp(b.data, text, b.count) == 0;
    vec_free(&b);
    return ok;
}

bool tf_exists(const char* path) { return path_is_file(path) || path_is_dir(path); }

void tf_sha_hex(const void* data, u32 len, char out[65]) { bcr_sha256_hex(data, len, out); }

void tf_fresh_dir(const char* name, char* out, u32 cap) {
    test_temp_path8(name, out, cap);
    dir_delete_tree(out);
    dir_create_all(out);
}
