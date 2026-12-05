// The install folder's working directory "<root>\.extupdate":
//   lock                      held while downloading / applying (exclusive open: across processes and sessions)
//   stage\<tag>\files\...     downloaded, verified files;  stage\<tag>\plan.txt  what to put / remove (= ready)
//   stage\<tag>\manifest.txt  the release's manifest: becomes installed.txt once applied
//   pending                   an update to apply at the next start (or by the process that scheduled it at exit)
//   journal.txt               written before a swap starts, removed when it's done or rolled back
//   old\<id>\...              files the swap replaced or removed; deleted on a later start (running exes can't be)
//   installed.txt             the manifest of the last applied update (what pruning may remove)
#include "internal.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/json.h"
#include "zc/str.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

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

bool work_path(char* out, u32 cap, const char* root, const char* rel) {
    char dir[PATH_CAP];
    return path_join(dir, sizeof(dir), root, EXTUP_DIR) && (!rel || !*rel ? str_copy(out, cap, dir) < cap
                                                                           : path_under(out, cap, dir, rel));
}

void error_text(u32 code, char* out, u32 cap) {
    char reason[256] = "";
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, reason, sizeof(reason),
                   nullptr);
    for (char* c = reason; *c; ++c)
        if (*c == '\r' || *c == '\n') *c = 0;
    snprintf(out, cap, "%s (%u)", reason[0] ? reason : "error", code);
}

bool path_exists(const char* p) { return path_is_file(p) || path_is_dir(p); }

// Journal: "extupdate-journal 1", "stage <tag_dir>", "old <id>", then "put <path>" / "del <path>" per op, in order.
struct Journal {
    char stage[80];
    char old[64];
    StagedPlan ops;     // sha unused
};

bool journal_parse(const char* text, u32 len, Journal* j) {
    *j = {};
    u32 line_no = 0;
    for (u32 pos = 0; pos < len;) {
        u32 end = pos;
        while (end < len && text[end] != '\n') ++end;
        char line[EXTUP_PATH_MAX + 16];
        const u32 n = end - pos;
        if (n >= sizeof(line)) return false;
        memcpy(line, text + pos, n);
        line[n] = 0;
        pos = end + 1;
        if (line_no++ == 0) {
            if (strcmp(line, "extupdate-journal 1") != 0) return false;
            continue;
        }
        static const u8 zero[SHA_SIZE] = {};
        if (strncmp(line, "stage ", 6) == 0) {
            if (!copy_fit(j->stage, sizeof(j->stage), line + 6)) return false;
        } else if (strncmp(line, "old ", 4) == 0) {
            if (!copy_fit(j->old, sizeof(j->old), line + 4)) return false;
        } else if (strncmp(line, "put ", 4) == 0 || strncmp(line, "del ", 4) == 0) {
            if (!extup_rel_ok(line + 4) || !plan_add(&j->ops, line + 4, zero, line[0] == 'd')) return false;
        } else if (n) {
            return false;
        }
    }
    char tmp[80];
    tag_dir_name(j->stage, tmp, sizeof(tmp));
    return j->stage[0] && j->old[0] && strcmp(tmp, j->stage) == 0 && strspn(j->old, "0123456789abcdef-") == strlen(j->old);
}

// Undoes ops [0, count) of a journal in reverse order (see install_apply for the states an op can be in).
void rollback(const char* root, const Journal* j, u32 count) {
    char work[PATH_CAP], stage_files[PATH_CAP], old_dir[PATH_CAP];
    if (!work_path(work, sizeof(work), root, nullptr)) return;
    char rel[160];
    snprintf(rel, sizeof(rel), "stage\\%s\\files", j->stage);
    if (!path_under(stage_files, sizeof(stage_files), work, rel)) return;
    snprintf(rel, sizeof(rel), "old\\%s", j->old);
    if (!path_under(old_dir, sizeof(old_dir), work, rel)) return;
    for (u32 i = count; i-- > 0;) {
        const PlanOp* op = &j->ops.ops.data[i];
        const char* p = plan_path(&j->ops, op);
        char target[PATH_CAP], staged[PATH_CAP], old[PATH_CAP];
        if (!path_under(target, sizeof(target), root, p) || !path_under(staged, sizeof(staged), stage_files, p) ||
            !path_under(old, sizeof(old), old_dir, p))
            continue;
        if (path_is_file(old)) {
            if (!op->del && path_is_file(target)) file_move(target, staged, true, 5000);
            file_move(old, target, false, 5000);
        } else if (!op->del && !path_exists(staged) && path_is_file(target)) {
            file_move(target, staged, false, 5000);      // a new file that was put in place
        }
    }
}

bool write_text(const char* path, const Vec<char>* text, char* err, u32 cap) {
    return file_write_atomic_ex(path, text->data ? text->data : "", text->count, ATOMIC_DEFAULT, err, cap);
}

}  // namespace

// ---- plan ----

bool plan_add(StagedPlan* p, const char* path, const u8 sha[SHA_SIZE], bool del) {
    PlanOp op = {};
    op.path = p->strs.count;
    memcpy(op.sha, sha, SHA_SIZE);
    op.del = del;
    return vec_append(&p->strs, path, (u32)strlen(path) + 1) && vec_push(&p->ops, op);
}

void plan_free(StagedPlan* p) {
    vec_free(&p->ops);
    vec_free(&p->strs);
}

bool plan_format(const StagedPlan* p, Vec<char>* out) {
    out->count = 0;
    buf_printf(out, "extupdate-plan 1\ntag %s\n", p->tag);
    for (u32 i = 0; i < p->ops.count; ++i) {
        char hex[65];
        sha_to_hex(p->ops.data[i].sha, hex);
        buf_printf(out, "%s %s %s\n", p->ops.data[i].del ? "del" : "put", hex, plan_path(p, &p->ops.data[i]));
    }
    return true;
}

bool plan_parse(const char* text, u32 len, StagedPlan* p, char* err, u32 cap) {
    *p = {};
    u32 line_no = 0;
    bool ok = true;
    for (u32 pos = 0; pos < len && ok;) {
        u32 end = pos;
        while (end < len && text[end] != '\n') ++end;
        char line[EXTUP_PATH_MAX + 80];
        const u32 n = end - pos;
        pos = end + 1;
        ++line_no;
        if (n >= sizeof(line)) {
            ok = fail(err, cap, "plan line %u too long", line_no);
            break;
        }
        memcpy(line, text + pos - n - 1, n);
        line[n] = 0;
        if (line_no == 1) {
            if (strcmp(line, "extupdate-plan 1") != 0) ok = fail(err, cap, "not an update plan");
        } else if (strncmp(line, "tag ", 4) == 0) {
            if (!copy_fit(p->tag, sizeof(p->tag), line + 4)) ok = fail(err, cap, "plan: bad tag");
        } else if ((strncmp(line, "put ", 4) == 0 || strncmp(line, "del ", 4) == 0) && n > 4 + 65 && line[68] == ' ') {
            u8 sha[SHA_SIZE];
            line[68] = 0;
            if (!hex_to_sha(line + 4, sha) || !extup_rel_ok(line + 69) || p->ops.count >= EXTUP_MAX_FILES)
                ok = fail(err, cap, "plan line %u is invalid", line_no);
            else if (!plan_add(p, line + 69, sha, line[0] == 'd'))
                ok = fail(err, cap, "out of memory");
        } else if (n) {
            ok = fail(err, cap, "plan line %u is invalid", line_no);
        }
    }
    if (ok && !p->tag[0]) ok = fail(err, cap, "plan has no tag");
    if (!ok) plan_free(p);
    return ok;
}

void tag_dir_name(const char* tag, char* out, u32 cap) {
    u32 n = 0;
    for (const char* c = tag; *c && n + 1 < cap && n < 48; ++c) {
        const char ch = *c;
        const bool keep = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' ||
                          ch == '-' || ch == '_';
        out[n++] = keep ? ch : '_';
    }
    while (n && (out[n - 1] == '.' || out[n - 1] == ' ')) --n;    // Windows drops trailing dots
    if (!n && cap > 1) out[n++] = '_';
    if (cap) out[n] = 0;
}

// ---- lock ----

void* lock_acquire(const char* root, u32 wait_ms) {
    char dir[PATH_CAP], path[PATH_CAP];
    if (!work_path(dir, sizeof(dir), root, nullptr) || !dir_make(dir) || !path_join(path, sizeof(path), dir, "lock"))
        return nullptr;
    wchar_t w[PATH_CAP];
    if (!path_wide_long(path, w, ARRAY_COUNT(w))) return nullptr;
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        HANDLE h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) return h;
        const DWORD e = GetLastError();
        if ((e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED) || GetTickCount64() - start >= wait_ms)
            return nullptr;
        Sleep(50);
    }
}

void lock_release(void* h) {
    if (h) CloseHandle((HANDLE)h);
}

// ---- apply ----

// Each op moves the current file (if any) to old\<id>\<path>, then the staged file to <path> ("del": only the
// first move). The journal is written before the first move, so a cut-off swap is rolled back by install_recover.
bool install_apply(const char* root, const char* tag_dir, u32 retry_ms, char* err, u32 cap) {
    char work[PATH_CAP], stage[PATH_CAP], path[PATH_CAP];
    char rel[160];
    snprintf(rel, sizeof(rel), "stage\\%s", tag_dir);
    if (!work_path(work, sizeof(work), root, nullptr) || !path_under(stage, sizeof(stage), work, rel))
        return fail(err, cap, "install path too long");
    if (!path_join(path, sizeof(path), stage, "plan.txt")) return fail(err, cap, "install path too long");
    u32 len = 0;
    char* text = file_read_all(path, 64u << 20, &len);
    if (!text) return fail(err, cap, "no downloaded update to apply");
    Journal j = {};
    char perr[256];
    const bool parsed = plan_parse(text, len, &j.ops, perr, sizeof(perr));
    free(text);
    if (!parsed) return fail(err, cap, "%s", perr);
    str_copy(j.stage, sizeof(j.stage), tag_dir);
    u8 rnd[6];
    BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    SYSTEMTIME t;
    GetSystemTime(&t);
    snprintf(j.old, sizeof(j.old), "%04u%02u%02u-%02u%02u%02u-%02x%02x%02x%02x%02x%02x", t.wYear, t.wMonth, t.wDay, t.wHour,
             t.wMinute, t.wSecond, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]);

    // Verify every staged file again (it sat on disk), and keep removals only of files nobody changed.
    StagedPlan* plan = &j.ops;
    bool ok = true;
    u32 kept = 0;
    for (u32 i = 0; i < plan->ops.count && ok; ++i) {
        PlanOp op = plan->ops.data[i];
        const char* p = plan_path(plan, &op);
        char file[PATH_CAP];
        u8 sha[SHA_SIZE];
        if (!op.del) {
            char staged_rel[EXTUP_PATH_MAX + 8];
            snprintf(staged_rel, sizeof(staged_rel), "files/%s", p);
            if (!path_under(file, sizeof(file), stage, staged_rel) || file_sha256(file, sha, nullptr, nullptr) != FH_OK ||
                memcmp(sha, op.sha, SHA_SIZE) != 0)
                ok = fail(err, cap, "downloaded file %.300s is missing or damaged", p);
        } else if (!path_under(file, sizeof(file), root, p) || file_sha256(file, sha, nullptr, nullptr) != FH_OK ||
                   memcmp(sha, op.sha, SHA_SIZE) != 0) {
            continue;       // gone already, or changed by the user: leave it
        }
        plan->ops.data[kept++] = op;
    }
    plan->ops.count = kept;
    if (!ok) {
        plan_free(plan);
        return false;
    }

    Vec<char> jt = {};
    buf_printf(&jt, "extupdate-journal 1\nstage %s\nold %s\n", j.stage, j.old);
    for (u32 i = 0; i < plan->ops.count; ++i)
        buf_printf(&jt, "%s %s\n", plan->ops.data[i].del ? "del" : "put", plan_path(plan, &plan->ops.data[i]));
    char journal[PATH_CAP];
    ok = work_path(journal, sizeof(journal), root, "journal.txt") && write_text(journal, &jt, err, cap);
    vec_free(&jt);
    if (!ok) {
        plan_free(plan);
        return false;
    }

    char old_dir[PATH_CAP];
    snprintf(rel, sizeof(rel), "old\\%s", j.old);
    path_under(old_dir, sizeof(old_dir), work, rel);
    u32 done = 0;
    for (; done < plan->ops.count && ok; ++done) {
        const PlanOp* op = &plan->ops.data[done];
        const char* p = plan_path(plan, op);
        char target[PATH_CAP], staged[PATH_CAP], old[PATH_CAP], staged_rel[EXTUP_PATH_MAX + 8];
        snprintf(staged_rel, sizeof(staged_rel), "files/%s", p);
        if (!path_under(target, sizeof(target), root, p) || !path_under(staged, sizeof(staged), stage, staged_rel) ||
            !path_under(old, sizeof(old), old_dir, p)) {
            ok = fail(err, cap, "path too long: %.300s", p);
            break;
        }
        if (path_is_dir(target)) {
            ok = fail(err, cap, "%.300s is a folder", p);
            break;
        }
        if (path_is_file(target)) {
            const u32 e = file_move(target, old, false, retry_ms);
            if (e) {
                char why[300];
                error_text(e, why, sizeof(why));
                ok = fail(err, cap, "can't replace %.300s: %s", p, why);
                break;
            }
        }
        if (!op->del) {
            const u32 e = file_move(staged, target, false, retry_ms);
            if (e) {
                char why[300];
                error_text(e, why, sizeof(why));
                ok = fail(err, cap, "can't put %.300s in place: %s", p, why);
                ++done;     // the first move happened: roll this op back too
                break;
            }
        }
    }
    if (!ok) {
        rollback(root, &j, done);
        char jpath[PATH_CAP];
        if (work_path(jpath, sizeof(jpath), root, "journal.txt")) file_delete(jpath);
        dir_delete_tree(old_dir);
        plan_free(plan);
        return false;
    }

    // Done: record the installed manifest, drop the journal, the stage and (if not in use) the old files.
    char manifest[PATH_CAP], record[PATH_CAP];
    if (path_join(manifest, sizeof(manifest), stage, "manifest.txt") && work_path(record, sizeof(record), root, "installed.txt")) {
        u32 mlen = 0;
        char* m = file_read_all(manifest, MANIFEST_MAX_BYTES, &mlen);
        if (m) file_write_atomic_ex(record, m, mlen, ATOMIC_DEFAULT, nullptr, 0);
        free(m);
    }
    file_delete(journal);
    pending_clear(root);
    dir_delete_tree(stage);
    char old_root[PATH_CAP];
    if (work_path(old_root, sizeof(old_root), root, "old")) dir_delete_tree(old_root);    // files in use stay
    plan_free(plan);
    return true;
}

void install_recover(const char* root) {
    char journal[PATH_CAP];
    if (work_path(journal, sizeof(journal), root, "journal.txt") && path_is_file(journal)) {
        u32 len = 0;
        char* text = file_read_all(journal, 64u << 20, &len);
        Journal j = {};
        if (text && journal_parse(text, len, &j)) rollback(root, &j, j.ops.ops.count);
        plan_free(&j.ops);
        free(text);
        file_delete(journal);
    }
    // Old files of earlier updates (those still in use by a running copy stay until a later start).
    char old_root[PATH_CAP], pattern[PATH_CAP];
    if (!work_path(old_root, sizeof(old_root), root, "old") || !path_join(pattern, sizeof(pattern), old_root, "*")) return;
    wchar_t w[PATH_CAP];
    if (!path_wide_long(pattern, w, ARRAY_COUNT(w))) return;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileExW(w, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == L'.') continue;
        char name[256], dir[PATH_CAP];
        if (utf8_from_wide(name, sizeof(name), fd.cFileName) && path_join(dir, sizeof(dir), old_root, name))
            dir_delete_tree(dir);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    dir_delete_tree(old_root);      // only goes when empty
}

bool install_record_load(const char* root, Manifest* m) {
    char path[PATH_CAP];
    if (!work_path(path, sizeof(path), root, "installed.txt")) return false;
    u32 len = 0;
    char* text = file_read_all(path, MANIFEST_MAX_BYTES, &len);
    if (!text) return false;
    char err[128];
    const bool ok = manifest_parse(text, len, m, err, sizeof(err));
    free(text);
    return ok;
}

// ---- pending marker: "tag_dir\npid created attempts\n" ----

bool pending_write(const char* root, const Pending* p) {
    char path[PATH_CAP];
    if (!work_path(path, sizeof(path), root, "pending")) return false;
    char text[200];
    const int n = snprintf(text, sizeof(text), "%s\n%u %llu %u\n", p->tag_dir, p->owner_pid,
                           (unsigned long long)p->owner_created, p->attempts);
    return n > 0 && file_write_atomic_ex(path, text, (u64)n, ATOMIC_DEFAULT, nullptr, 0);
}

bool pending_read(const char* root, Pending* p) {
    *p = {};
    char path[PATH_CAP], text[256];
    if (!work_path(path, sizeof(path), root, "pending")) return false;
    const u32 n = file_read_head(path, text, sizeof(text));
    if (n == ~0u || !n) return false;
    char* nl = strchr(text, '\n');
    if (!nl) return false;
    *nl = 0;
    unsigned long long created = 0;
    unsigned pid = 0, attempts = 0;
    if (sscanf(nl + 1, "%u %llu %u", &pid, &created, &attempts) != 3) return false;
    char safe[80];
    tag_dir_name(text, safe, sizeof(safe));
    if (!text[0] || strcmp(safe, text) != 0) return false;
    str_copy(p->tag_dir, sizeof(p->tag_dir), text);
    p->owner_pid = pid;
    p->owner_created = created;
    p->attempts = attempts;
    return true;
}

void pending_clear(const char* root) {
    char path[PATH_CAP];
    if (work_path(path, sizeof(path), root, "pending")) file_delete(path);
}

u64 process_created_time(void* process) {
    FILETIME c, e, k, u;
    if (!GetProcessTimes((HANDLE)process, &c, &e, &k, &u)) return 0;
    return (u64)c.dwHighDateTime << 32 | c.dwLowDateTime;
}

bool process_alive(u32 pid, u64 created) {
    if (!pid) return false;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!h) return GetLastError() == ERROR_ACCESS_DENIED;       // exists but we may not look (elevated): assume alive
    const bool alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT && (!created || process_created_time(h) == created);
    CloseHandle(h);
    return alive;
}

// ---- relaunch ----

namespace {

// The arguments part of this process's command line (after argv[0], CommandLineToArgvW's rules for it).
const wchar_t* own_args() {
    const wchar_t* c = GetCommandLineW();
    if (*c == L'"') {
        ++c;
        while (*c && *c != L'"') ++c;
        if (*c) ++c;
    } else {
        while (*c && *c != L' ' && *c != L'\t') ++c;
    }
    while (*c == L' ' || *c == L'\t') ++c;
    return c;
}

}  // namespace

bool relaunch_self(const char* args, const char* tag, char* err, u32 cap) {
    wchar_t exe[32768];
    const DWORD n = GetModuleFileNameW(nullptr, exe, ARRAY_COUNT(exe));
    if (!n || n >= ARRAY_COUNT(exe)) return fail(err, cap, "can't find the exe");
    Vec<wchar_t> cmd = {};
    vec_push(&cmd, L'"');
    vec_append(&cmd, exe, (u32)wcslen(exe));
    vec_push(&cmd, L'"');
    const wchar_t* rest = nullptr;
    wchar_t* wargs = nullptr;
    if (args) {
        const u32 need = (u32)strlen(args) + 1;     // UTF-16 units <= UTF-8 bytes
        wargs = (wchar_t*)malloc(need * sizeof(wchar_t));
        if (wargs && !*args) wargs[0] = 0;
        if (!wargs || (*args && !wide_from_utf8(wargs, need, args))) {
            free(wargs);
            vec_free(&cmd);
            return fail(err, cap, "bad relaunch arguments");
        }
        rest = wargs;
    } else {
        rest = own_args();
    }
    if (*rest) {
        vec_push(&cmd, L' ');
        vec_append(&cmd, rest, (u32)wcslen(rest));
    }
    vec_push(&cmd, L'\0');
    free(wargs);

    wchar_t env[160];
    wchar_t wtag[64];
    if (!wide_from_utf8(wtag, ARRAY_COUNT(wtag), tag ? tag : "")) wtag[0] = 0;
    _snwprintf(env, ARRAY_COUNT(env), L"%lu:%s", GetCurrentProcessId(), wtag);
    env[ARRAY_COUNT(env) - 1] = 0;
    SetEnvironmentVariableW(RELAUNCH_ENV, env);
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    const bool ok = CreateProcessW(exe, cmd.data, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi) != 0;
    const DWORD e = GetLastError();
    SetEnvironmentVariableW(RELAUNCH_ENV, nullptr);
    vec_free(&cmd);
    if (!ok) {
        char why[300];
        error_text(e, why, sizeof(why));
        return fail(err, cap, "can't start the new version: %s", why);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}
