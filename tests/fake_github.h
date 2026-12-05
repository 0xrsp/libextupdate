#pragma once
// A scripted HTTP/1.1 server on 127.0.0.1 standing in for api.github.com and the release downloads (one thread per
// connection, Connection: close). Routes are exact paths with a body; GETs with "Range: bytes=a-b" get 206 answers
// unless ranges are turned off. Test files only.
#include "zc/types.h"
#include "zc/vec.h"

struct FakeGithub;
FakeGithub* fg_start();
void fg_stop(FakeGithub* s);
u16 fg_port(const FakeGithub* s);
// Adds / replaces a route ("/repos/o/r/releases/latest"). The body is copied.
void fg_route(FakeGithub* s, const char* path, const void* body, u32 len, u32 status = 200);
// A 302 to `location`.
void fg_redirect(FakeGithub* s, const char* path, const char* location);
void fg_ranges(FakeGithub* s, bool supported);
u32 fg_requests(FakeGithub* s, const char* path);      // GETs of a path so far (null: all)
u32 fg_range_requests(FakeGithub* s);

// ---- test file helpers ----
bool tf_write(const char* path, const void* data, u32 len);     // creates parent folders
bool tf_write_str(const char* path, const char* text);
bool tf_equals(const char* path, const char* text);            // file holds exactly `text`
bool tf_exists(const char* path);
bool tf_read(const char* path, Vec<char>* out);
void tf_sha_hex(const void* data, u32 len, char out[65]);
// Fresh empty folder under the test temp folder.
void tf_fresh_dir(const char* name, char* out, u32 cap);
