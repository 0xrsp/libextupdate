// The install folder's working directory "<root>\.extupdate":
//   lock                      held while downloading / applying (exclusive open: across processes and sessions)
//   stage\<tag>\files\...     downloaded, verified files;  stage\<tag>\plan.txt  what to put / remove (= ready)
//   stage\<tag>\manifest.txt  the release's manifest: becomes installed.txt once applied
//   pending                   an update to apply at the next start (or by the process that scheduled it at exit)
//   journal.txt               written before a swap starts, removed when it's done or rolled back
//   old\<id>\...              files the swap replaced or removed; deleted on a later start (running exes can't be)
//   installed.txt             the manifest of the last applied update (what pruning may remove)
//   hashes.txt                hashes of install folder files from the last check, by size + times (hashcache.cpp)
#include "internal.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/pathsafe.h"
#include "zc/str.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace extup_detail {

namespace {

constexpr u32 WPATH = 32768;

struct WBuf {
    wchar_t* p;
    WBuf() : p((wchar_t*)malloc(WPATH * sizeof(wchar_t))) {}
    ~WBuf() { free(p); }
    WBuf(const WBuf&) = delete;
    WBuf& operator=(const WBuf&) = delete;
    bool set_path(const char* path8) { return p && path_wide_long(path8, p, WPATH); }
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

bool append_str(Vec<char>* out, const char* s) { return vec_append(out, s, (u32)strlen(s)); }

bool work_path(char* out, u32 cap, const char* root, const char* rel) {
    char dir[PATH_CAP];
    return path_join(dir, sizeof(dir), root, EXTUP_DIR) &&
           (!rel || !*rel ? copy_fit(out, cap, dir) : path_under(out, cap, dir, rel));
}

void error_text(u32 code, char* out, u32 cap) {
    char reason[256] = "";
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, reason, sizeof(reason),
                   nullptr);
    for (char* c = reason; *c; ++c)
        if (*c == '\r' || *c == '\n') *c = 0;
    snprintf(out, cap, "%s (%u)", reason[0] ? reason : "error", code);
}

bool tag_dir_valid(const char* tag_dir) {
    if (!tag_dir || !tag_dir[0]) return false;
    char safe[80];
    tag_dir_name(tag_dir, safe, sizeof(safe));
    return strcmp(safe, tag_dir) == 0;
}

bool check_plan_disjoint(const StagedPlan* p, char* err, u32 cap) {
    if (p->ops.count <= 1) return true;
    Vec<const char*> ptrs = {};
    if (!vec_reserve(&ptrs, p->ops.count)) return fail(err, cap, "out of memory");
    for (u32 i = 0; i < p->ops.count; ++i) ptrs.data[i] = plan_path(p, &p->ops.data[i]);
    ptrs.count = p->ops.count;
    u32 ba = 0, bb = 0;
    bool is_pref = false;
    const bool ok = paths_check_disjoint(ptrs.data, ptrs.count, &ba, &bb, &is_pref);
    if (!ok) {
        if (is_pref) fail(err, cap, "conflicting file and folder \"%.200s\"", ptrs.data[ba]);
        else fail(err, cap, "duplicate path \"%.200s\"", ptrs.data[bb]);
    }
    vec_free(&ptrs);
    return ok;
}

// Journal v2: "extupdate-journal 2", "stage <tag_dir>", "old <id>", then "put <sha256> <path>" / "del <path>".
// Also parses legacy "extupdate-journal 1" ("put <path>" / "del <path>") for recovery across upgrades.
struct Journal {
    char stage[80];
    char old[64];
    u32 version;
    StagedPlan ops;
};

bool journal_parse(const char* text, u32 len, Journal* j) {
    *j = {};
    if (!text && len) return false;
    u32 line_no = 0;
    for (u32 pos = 0; pos < len;) {
        u32 end = pos;
        while (end < len && text[end] != '\n') ++end;
        char line[EXTUP_PATH_MAX + 80];
        const u32 n = end - pos;
        if (n >= sizeof(line)) return false;
        memcpy(line, text + pos, n);
        line[n] = 0;
        pos = end < len ? end + 1 : len;
        if (line_no++ == 0) {
            if (strcmp(line, "extupdate-journal 2") == 0) j->version = 2;
            else if (strcmp(line, "extupdate-journal 1") == 0) j->version = 1;
            else return false;
            continue;
        }
        static const u8 zero[SHA_SIZE] = {};
        if (strncmp(line, "stage ", 6) == 0) {
            if (!copy_fit(j->stage, sizeof(j->stage), line + 6)) return false;
        } else if (strncmp(line, "old ", 4) == 0) {
            if (!copy_fit(j->old, sizeof(j->old), line + 4)) return false;
        } else if (j->version == 2 && strncmp(line, "put ", 4) == 0 && n > 4 + 65 && line[68] == ' ') {
            u8 sha[SHA_SIZE];
            line[68] = 0;
            if (j->ops.ops.count >= EXTUP_MAX_FILES || !hex_to_sha(line + 4, sha) || !extup_rel_ok(line + 69) ||
                !plan_add(&j->ops, line + 69, sha, false))
                return false;
        } else if (j->version == 1 && strncmp(line, "put ", 4) == 0) {
            if (j->ops.ops.count >= EXTUP_MAX_FILES || !extup_rel_ok(line + 4) ||
                !plan_add(&j->ops, line + 4, zero, false))
                return false;
        } else if (strncmp(line, "del ", 4) == 0) {
            if (j->ops.ops.count >= EXTUP_MAX_FILES || !extup_rel_ok(line + 4) ||
                !plan_add(&j->ops, line + 4, zero, true))
                return false;
        } else if (n) {
            return false;
        }
    }
    if (!tag_dir_valid(j->stage) || !j->old[0] || strspn(j->old, "0123456789abcdef-") != strlen(j->old)) return false;
    return check_plan_disjoint(&j->ops, nullptr, 0);
}

// Undoes ops [0, count) of a journal in reverse order. Returns true only when every required move succeeded.
bool rollback(const char* root, const Journal* j, u32 count) {
    char work[PATH_CAP], stage_files[PATH_CAP], old_dir[PATH_CAP];
    if (!work_path(work, sizeof(work), root, nullptr) || !dir_is_safe_real(root, work)) return false;
    char rel[160];
    snprintf(rel, sizeof(rel), "stage\\%s\\files", j->stage);
    if (!path_under(stage_files, sizeof(stage_files), work, rel)) return false;
    snprintf(rel, sizeof(rel), "old\\%s", j->old);
    if (!path_under(old_dir, sizeof(old_dir), work, rel)) return false;
    if (path_exists_long(old_dir) && !dir_is_safe_real(root, old_dir)) return false;
    if (path_exists_long(stage_files) && !dir_is_safe_real(root, stage_files)) return false;

    bool all_ok = true;
    for (u32 i = count; i-- > 0;) {
        const PlanOp* op = &j->ops.ops.data[i];
        const char* p = plan_path(&j->ops, op);
        char target[PATH_CAP], staged[PATH_CAP], old[PATH_CAP];
        if (!path_confined_under(root, p) || !path_under(target, sizeof(target), root, p) ||
            path_in_extup_dir(root, target) || !path_under(staged, sizeof(staged), stage_files, p) ||
            !path_under(old, sizeof(old), old_dir, p)) {
            all_ok = false;
            continue;
        }
        if (path_is_file_long(old)) {
            if (!op->del && path_is_file_long(target)) {
                if (file_move(target, staged, true, 5000) != 0) {
                    all_ok = false;
                    continue;
                }
            }
            if (file_move(old, target, false, 5000) != 0) all_ok = false;
        } else if (!op->del && !path_exists_long(staged) && path_is_file_long(target)) {
            // A newly added file put in place: only move it back if its hash matches the staged file's SHA-256
            // (v2 journal), preventing a crafted journal from evicting arbitrary user files.
            bool matches = j->version == 1 && dir_is_safe_real(root, stage_files);
            if (j->version >= 2) {
                u8 sha[SHA_SIZE];
                matches = file_sha256(target, sha, nullptr, nullptr) == FH_OK && memcmp(sha, op->sha, SHA_SIZE) == 0;
            }
            if (matches) {
                if (file_move(target, staged, false, 5000) != 0) all_ok = false;
                else dir_remove_empty_parents(root, p);
            }
        }
    }
    return all_ok;
}

bool write_text(const char* path, const Vec<char>* text, char* err, u32 cap) {
    return file_write_atomic_ex(path, text->data ? text->data : "", text->count, ATOMIC_DEFAULT, err, cap);
}

// Builds a child environment block copying the current environment and setting `name=value` without mutating
// the parent process's environment block.
bool build_child_env(const wchar_t* name, const wchar_t* value, Vec<wchar_t>* out) {
    *out = {};
    const size_t nlen = wcslen(name);
    wchar_t* block = GetEnvironmentStringsW();
    if (!block) return false;
    bool ok = true;
    for (const wchar_t* p = block; *p && ok;) {
        const size_t len = wcslen(p);
        const bool same = len > nlen && p[nlen] == L'=' &&
                          CompareStringOrdinal(p, (int)nlen, name, (int)nlen, TRUE) == CSTR_EQUAL;
        if (!same) ok = vec_append(out, p, (u32)(len + 1));
        p += len + 1;
    }
    FreeEnvironmentStringsW(block);
    if (ok) ok = vec_append(out, name, (u32)nlen) && vec_push(out, L'=') &&
                 vec_append(out, value, (u32)(wcslen(value) + 1)) && vec_push(out, L'\0');
    if (!ok) vec_free(out);
    return ok;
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
    if (!tag_ok(p->tag)) return false;
    bool ok = append_str(out, "extupdate-plan 1\ntag ") && append_str(out, p->tag) && vec_push(out, '\n');
    for (u32 i = 0; i < p->ops.count && ok; ++i) {
        char hex[65];
        sha_to_hex(p->ops.data[i].sha, hex);
        ok = append_str(out, p->ops.data[i].del ? "del " : "put ") && append_str(out, hex) && vec_push(out, ' ') &&
             append_str(out, plan_path(p, &p->ops.data[i])) && vec_push(out, '\n');
    }
    return ok;
}

bool plan_parse(const char* text, u32 len, StagedPlan* p, char* err, u32 cap) {
    *p = {};
    if (!text && len) return fail(err, cap, "empty plan");
    u32 line_no = 0;
    bool ok = true;
    for (u32 pos = 0; pos < len && ok;) {
        u32 end = pos;
        while (end < len && text[end] != '\n') ++end;
        char line[EXTUP_PATH_MAX + 80];
        const u32 n = end - pos;
        const u32 start = pos;
        pos = end < len ? end + 1 : len;
        ++line_no;
        if (n >= sizeof(line)) {
            ok = fail(err, cap, "plan line %u too long", line_no);
            break;
        }
        memcpy(line, text + start, n);
        line[n] = 0;
        if (line_no == 1) {
            if (strcmp(line, "extupdate-plan 1") != 0) ok = fail(err, cap, "not an update plan");
        } else if (strncmp(line, "tag ", 4) == 0) {
            if (p->tag[0] || !tag_ok(line + 4) || !copy_fit(p->tag, sizeof(p->tag), line + 4))
                ok = fail(err, cap, "plan: bad tag");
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
    if (ok) ok = check_plan_disjoint(p, err, cap);
    if (!ok) plan_free(p);
    return ok;
}

void tag_dir_name(const char* tag, char* out, u32 cap) {
    if (!cap) return;
    u32 n = 0;
    for (const char* c = tag ? tag : ""; *c && n + 1 < cap && n < 48; ++c) {
        const char ch = *c;
        const bool keep = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                          ch == '.' || ch == '-' || ch == '_';
        out[n++] = keep ? ch : '_';
    }
    while (n && (out[n - 1] == '.' || out[n - 1] == ' ')) --n;    // Windows drops trailing dots
    if (!n && cap > 1) out[n++] = '_';
    out[n] = 0;
    if (path_is_device_name(out, n)) {
        if (n + 1 >= cap) n = cap - 2;
        if (n >= 48) n = 47;
        memmove(out + 1, out, n);
        out[0] = '_';
        out[n + 1] = 0;
    }
}

// ---- lock ----

void* lock_acquire(const char* root, u32 wait_ms) {
    char dir[PATH_CAP], path[PATH_CAP];
    if (!work_path(dir, sizeof(dir), root, nullptr) || !dir_make(dir) || !dir_is_safe_real(root, dir) ||
        !path_join(path, sizeof(path), dir, "lock"))
        return nullptr;
    WBuf w;
    if (!w.set_path(path)) return nullptr;
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        HANDLE h = CreateFileW(w.p, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            FILE_ATTRIBUTE_TAG_INFO tag = {};
            BY_HANDLE_FILE_INFORMATION fi = {};
            const bool safe = GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) &&
                              !(tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
                              GetFileInformationByHandle(h, &fi) && fi.nNumberOfLinks == 1;
            if (safe) return h;
            CloseHandle(h);
            return nullptr;
        }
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
    if (!tag_dir_valid(tag_dir)) return fail(err, cap, "invalid stage name");
    char work[PATH_CAP], stage[PATH_CAP], path[PATH_CAP];
    char rel[160];
    snprintf(rel, sizeof(rel), "stage\\%s", tag_dir);
    if (!work_path(work, sizeof(work), root, nullptr) || !path_under(stage, sizeof(stage), work, rel))
        return fail(err, cap, "install path too long");
    if (!dir_is_safe_real(root, work) || !dir_is_safe_real(root, stage))
        return fail(err, cap, "unsafe staging folder");
    if (!path_join(path, sizeof(path), stage, "plan.txt")) return fail(err, cap, "install path too long");
    u32 len = 0;
    char* text = file_read_all(path, 64u << 20, &len);
    if (!text) return fail(err, cap, "no downloaded update to apply");
    Journal j = {};
    j.version = 2;
    char perr[256];
    const bool parsed = plan_parse(text, len, &j.ops, perr, sizeof(perr));
    free(text);
    if (!parsed) return fail(err, cap, "%s", perr);
    if (!copy_fit(j.stage, sizeof(j.stage), tag_dir)) {
        plan_free(&j.ops);
        return fail(err, cap, "invalid stage name");
    }
    u8 rnd[6] = {};
    if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        const u64 fb = GetTickCount64() ^ ((u64)GetCurrentProcessId() << 32);
        memcpy(rnd, &fb, sizeof(rnd));
    }
    SYSTEMTIME t;
    GetSystemTime(&t);
    snprintf(j.old, sizeof(j.old), "%04u%02u%02u-%02u%02u%02u-%02x%02x%02x%02x%02x%02x", t.wYear, t.wMonth, t.wDay,
             t.wHour, t.wMinute, t.wSecond, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]);

    // Verify every staged file again (it sat on disk), check path confinement, and keep removals only of unmodified files.
    StagedPlan* plan = &j.ops;
    bool ok = true;
    u32 kept = 0;
    for (u32 i = 0; i < plan->ops.count && ok; ++i) {
        PlanOp op = plan->ops.data[i];
        const char* p = plan_path(plan, &op);
        char file[PATH_CAP];
        u8 sha[SHA_SIZE];
        if (!path_confined_under(root, p) || !path_under(file, sizeof(file), root, p) || path_in_extup_dir(root, file)) {
            ok = fail(err, cap, "unsafe target path %.300s", p);
            break;
        }
        if (!op.del) {
            char staged_rel[EXTUP_PATH_MAX + 8];
            snprintf(staged_rel, sizeof(staged_rel), "files/%s", p);
            if (!path_confined_under(stage, staged_rel) || !path_under(file, sizeof(file), stage, staged_rel) ||
                file_sha256(file, sha, nullptr, nullptr) != FH_OK || memcmp(sha, op.sha, SHA_SIZE) != 0)
                ok = fail(err, cap, "downloaded file %.300s is missing or damaged", p);
        } else if (file_sha256(file, sha, nullptr, nullptr) != FH_OK || memcmp(sha, op.sha, SHA_SIZE) != 0) {
            continue;       // gone already, or changed by the user: leave it
        }
        plan->ops.data[kept++] = op;
    }
    plan->ops.count = kept;
    if (!ok) {
        plan_free(plan);
        return false;
    }

    char old_dir[PATH_CAP];
    snprintf(rel, sizeof(rel), "old\\%s", j.old);
    if (!path_under(old_dir, sizeof(old_dir), work, rel)) {
        plan_free(plan);
        return fail(err, cap, "install path too long");
    }

    Vec<char> jt = {};
    ok = append_str(&jt, "extupdate-journal 2\nstage ") && append_str(&jt, j.stage) &&
         append_str(&jt, "\nold ") && append_str(&jt, j.old) && vec_push(&jt, '\n');
    for (u32 i = 0; i < plan->ops.count && ok; ++i) {
        const PlanOp* op = &plan->ops.data[i];
        if (op->del) {
            ok = append_str(&jt, "del ") && append_str(&jt, plan_path(plan, op)) && vec_push(&jt, '\n');
        } else {
            char hex[65];
            sha_to_hex(op->sha, hex);
            ok = append_str(&jt, "put ") && append_str(&jt, hex) && vec_push(&jt, ' ') &&
                 append_str(&jt, plan_path(plan, op)) && vec_push(&jt, '\n');
        }
    }
    char journal[PATH_CAP];
    if (!ok) fail(err, cap, "out of memory");
    else ok = work_path(journal, sizeof(journal), root, "journal.txt") && write_text(journal, &jt, err, cap);
    vec_free(&jt);
    if (!ok) {
        plan_free(plan);
        return false;
    }

    u32 done = 0;
    for (; done < plan->ops.count && ok; ++done) {
        const PlanOp* op = &plan->ops.data[done];
        const char* p = plan_path(plan, op);
        char target[PATH_CAP], staged[PATH_CAP], old[PATH_CAP], staged_rel[EXTUP_PATH_MAX + 8];
        snprintf(staged_rel, sizeof(staged_rel), "files/%s", p);
        if (!path_confined_under(root, p) || !path_under(target, sizeof(target), root, p) ||
            path_in_extup_dir(root, target) || !path_under(staged, sizeof(staged), stage, staged_rel) ||
            !path_under(old, sizeof(old), old_dir, p)) {
            ok = fail(err, cap, "unsafe or too long path: %.300s", p);
            break;
        }
        if (path_is_reparse(target)) {
            ok = fail(err, cap, "%.300s is a symbolic link or junction", p);
            break;
        }
        if (path_is_dir_long(target)) {
            ok = fail(err, cap, "%.300s is a folder", p);
            break;
        }
        if (path_is_file_long(target)) {
            const u32 e = file_move(target, old, false, retry_ms);
            if (e) {
                char why[300];
                error_text(e, why, sizeof(why));
                ok = fail(err, cap, "can't replace %.300s: %s", p, why);
                break;
            }
            // Pruning TOCTOU guard: re-hash the moved-aside file; if the user modified it after pre-check, restore it.
            if (op->del) {
                u8 sha[SHA_SIZE];
                if (file_sha256(old, sha, nullptr, nullptr) != FH_OK || memcmp(sha, op->sha, SHA_SIZE) != 0) {
                    file_move(old, target, false, retry_ms);
                    continue;
                }
                dir_remove_empty_parents(root, p);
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
        if (rollback(root, &j, done)) {
            file_delete(journal);
            dir_delete_tree(old_dir);
        }
        plan_free(plan);
        return false;
    }

    // Commit point: delete journal.txt first so a crash after this never rolls back the finished update.
    file_delete(journal);
    char manifest[PATH_CAP], record[PATH_CAP];
    if (work_path(record, sizeof(record), root, "installed.txt")) {
        if (path_join(manifest, sizeof(manifest), stage, "manifest.txt") && path_is_file_long(manifest)) {
            u32 mlen = 0;
            char* m = file_read_all(manifest, MANIFEST_MAX_BYTES, &mlen);
            if (m) file_write_atomic_ex(record, m, mlen, ATOMIC_DEFAULT, nullptr, 0);
            free(m);
        } else {
            file_delete(record);    // switched to digest mode: don't keep a stale manifest record
        }
    }
    char plan_file[PATH_CAP];
    if (path_join(plan_file, sizeof(plan_file), stage, "plan.txt")) file_delete(plan_file);
    pending_clear(root);
    dir_delete_tree(stage);
    char old_root[PATH_CAP];
    if (work_path(old_root, sizeof(old_root), root, "old") && dir_is_safe_real(root, old_root))
        dir_delete_tree(old_root);      // files in use stay
    plan_free(plan);
    return true;
}

void install_recover(const char* root) {
    char work[PATH_CAP];
    if (!work_path(work, sizeof(work), root, nullptr) || !dir_is_safe_real(root, work)) return;
    char journal[PATH_CAP];
    if (work_path(journal, sizeof(journal), root, "journal.txt") && path_is_file_long(journal)) {
        u32 len = 0;
        char* text = file_read_all(journal, 64u << 20, &len);
        Journal j = {};
        const bool parsed = text && journal_parse(text, len, &j);
        const bool rolled = parsed && rollback(root, &j, j.ops.ops.count);
        plan_free(&j.ops);
        free(text);
        if (parsed && !rolled) return;    // keep valid journal.txt and old\* intact so a future start retries rollback
        file_delete(journal);
        if (!parsed) return;              // corrupted journal: removed, leave old\* untouched just in case
    }
    // Old files of earlier updates (those still in use by a running copy stay until a later start).
    char old_root[PATH_CAP], pattern[PATH_CAP];
    if (!work_path(old_root, sizeof(old_root), root, "old") || !dir_is_safe_real(root, old_root) ||
        !path_join(pattern, sizeof(pattern), old_root, "*"))
        return;
    WBuf w;
    if (!w.set_path(pattern)) return;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileExW(w.p, FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, 0);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        char name[1024], dir[PATH_CAP];
        if (utf8_from_wide(name, sizeof(name), fd.cFileName) && path_join(dir, sizeof(dir), old_root, name))
            dir_delete_tree(dir);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    dir_delete_tree(old_root);      // only goes when empty
}

bool install_record_load(const char* root, Manifest* m) {
    char work[PATH_CAP], path[PATH_CAP];
    if (!work_path(work, sizeof(work), root, nullptr) || !dir_is_safe_real(root, work) ||
        !work_path(path, sizeof(path), root, "installed.txt") || path_is_reparse(path))
        return false;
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
    char work[PATH_CAP], path[PATH_CAP];
    if (!tag_dir_valid(p->tag_dir) || !work_path(work, sizeof(work), root, nullptr) || !dir_make(work) ||
        !dir_is_safe_real(root, work) || !work_path(path, sizeof(path), root, "pending"))
        return false;
    char text[200];
    const int n = snprintf(text, sizeof(text), "%s\n%u %llu %u\n", p->tag_dir, p->owner_pid,
                           (unsigned long long)p->owner_created, p->attempts);
    return n > 0 && (size_t)n < sizeof(text) && file_write_atomic_ex(path, text, (u64)n, ATOMIC_DEFAULT, nullptr, 0);
}

bool pending_read(const char* root, Pending* p) {
    *p = {};
    char work[PATH_CAP], path[PATH_CAP], text[256];
    if (!work_path(work, sizeof(work), root, nullptr) || !dir_is_safe_real(root, work) ||
        !work_path(path, sizeof(path), root, "pending") || path_is_reparse(path))
        return false;
    const u32 n = file_read_head(path, text, sizeof(text));
    if (n == ~0u || !n) return false;
    char* nl = strchr(text, '\n');
    if (!nl) return false;
    *nl = 0;
    unsigned long long created = 0;
    unsigned pid = 0, attempts = 0;
    if (sscanf(nl + 1, "%u %llu %u", &pid, &created, &attempts) != 3) return false;
    if (!tag_dir_valid(text) || !copy_fit(p->tag_dir, sizeof(p->tag_dir), text)) return false;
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
    if (h) {
        const bool alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT && (!created || process_created_time(h) == created);
        CloseHandle(h);
        return alive;
    }
    if (GetLastError() != ERROR_ACCESS_DENIED) return false;
    // Elevated / protected processes often deny SYNCHRONIZE while allowing PROCESS_QUERY_LIMITED_INFORMATION.
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return true;
    bool alive = true;
    if (created) {
        const u64 actual = process_created_time(h);
        if (actual && actual != created) alive = false;
    }
    if (alive) {
        DWORD code = 0;
        if (GetExitCodeProcess(h, &code) && code != STILL_ACTIVE) alive = false;
    }
    CloseHandle(h);
    return alive;
}

// ---- relaunch ----

namespace {

// The arguments part of this process's command line (after argv[0], CommandLineToArgvW's rules for it).
const wchar_t* own_args() {
    const wchar_t* c = GetCommandLineW();
    while (*c == L' ' || *c == L'\t') ++c;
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
    WBuf exe;
    if (!exe.p) return fail(err, cap, "out of memory");
    const DWORD n = GetModuleFileNameW(nullptr, exe.p, WPATH);
    if (!n || n >= WPATH) return fail(err, cap, "can't find the exe");
    Vec<wchar_t> cmd = {};
    bool ok = vec_push(&cmd, L'"') && vec_append(&cmd, exe.p, (u32)wcslen(exe.p)) && vec_push(&cmd, L'"');
    const wchar_t* rest = nullptr;
    wchar_t* wargs = nullptr;
    if (ok && args) {
        if (!*args) {
            rest = L"";
        } else {
            const int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, args, -1, nullptr, 0);
            if (need <= 0) {
                vec_free(&cmd);
                return fail(err, cap, "bad relaunch arguments");
            }
            wargs = (wchar_t*)malloc((size_t)need * sizeof(wchar_t));
            if (!wargs || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, args, -1, wargs, need) <= 0) {
                free(wargs);
                vec_free(&cmd);
                return fail(err, cap, "bad relaunch arguments");
            }
            rest = wargs;
        }
    } else if (ok) {
        rest = own_args();
    }
    if (ok && rest && *rest) ok = vec_push(&cmd, L' ') && vec_append(&cmd, rest, (u32)wcslen(rest));
    if (ok) ok = vec_push(&cmd, L'\0');
    free(wargs);
    if (!ok || cmd.count > 32767) {
        vec_free(&cmd);
        return fail(err, cap, "relaunch command line too long");
    }

    // Format "<pid>:<created_filetime>:<tag>" into a child-only environment block (never mutating our own env).
    wchar_t env_val[192];
    wchar_t wtag[64] = L"";
    if (tag && tag_ok(tag)) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, tag, -1, wtag, ARRAY_COUNT(wtag));
    wtag[ARRAY_COUNT(wtag) - 1] = 0;
    const u64 created = process_created_time(GetCurrentProcess());
    _snwprintf(env_val, ARRAY_COUNT(env_val), L"%lu:%llu:%s", GetCurrentProcessId(), (unsigned long long)created, wtag);
    env_val[ARRAY_COUNT(env_val) - 1] = 0;

    Vec<wchar_t> child_env = {};
    if (!build_child_env(RELAUNCH_ENV, env_val, &child_env)) {
        vec_free(&cmd);
        return fail(err, cap, "out of memory");
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    ok = CreateProcessW(exe.p, cmd.data, nullptr, nullptr, FALSE, CREATE_UNICODE_ENVIRONMENT, child_env.data, nullptr,
                        &si, &pi) != 0;
    const DWORD e = GetLastError();
    vec_free(&child_env);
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

}  // namespace extup_detail
