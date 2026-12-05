// Swapping staged files into an install folder: apply, rollback when a file can't be moved, recovery of a cut-off
// swap, the pending marker, the lock.
#include "internal.h"
#include "fake_github.h"
#include "zc/crypto.h"
#include "zc/fileio.h"
#include "zc/str.h"
#include "zc/test.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

using namespace extup_detail;

// Helper modes of this exe: a process to replace while it runs, and a relaunch target that exits at once.
TEST_EARLY(extup_helper_modes) {
    if (argc >= 2 && wcscmp(argv[1], L"--extup-sleep") == 0) {
        Sleep(30000);
        return 0;
    }
    if (argc >= 2 && wcscmp(argv[1], L"--extup-noop") == 0) return 0;
    return -1;
}

namespace {

void join(char* out, const char* root, const char* rel) { path_under(out, PATH_CAP, root, rel); }

void sha_of(const char* text, u8 sha[SHA_SIZE]) { bcr_sha256(text, strlen(text), sha); }

// Stages `files` (path, new content) + removals into <root>\.extupdate\stage\<tag> and writes the plan.
void stage(const char* root, const char* tag, const char* const (*puts)[2], u32 nput, const char* const (*dels)[2], u32 ndel,
           const char* manifest) {
    char dir[PATH_CAP], rel[256];
    snprintf(rel, sizeof(rel), ".extupdate/stage/%s", tag);
    join(dir, root, rel);
    StagedPlan p = {};
    copy_fit(p.tag, sizeof(p.tag), tag);
    for (u32 i = 0; i < nput; ++i) {
        char f[PATH_CAP], r2[512];
        snprintf(r2, sizeof(r2), "files/%s", puts[i][0]);
        join(f, dir, r2);
        tf_write_str(f, puts[i][1]);
        u8 sha[SHA_SIZE];
        sha_of(puts[i][1], sha);
        plan_add(&p, puts[i][0], sha, false);
    }
    for (u32 i = 0; i < ndel; ++i) {
        u8 sha[SHA_SIZE];
        sha_of(dels[i][1], sha);
        plan_add(&p, dels[i][0], sha, true);
    }
    Vec<char> text = {};
    plan_format(&p, &text);
    char f[PATH_CAP];
    join(f, dir, "plan.txt");
    tf_write(f, text.data, text.count);
    if (manifest) {
        join(f, dir, "manifest.txt");
        tf_write_str(f, manifest);
    }
    vec_free(&text);
    plan_free(&p);
}

void make_install(const char* root) {
    char f[PATH_CAP];
    join(f, root, "app.exe"), tf_write_str(f, "old exe");
    join(f, root, "lib/core.dll"), tf_write_str(f, "old dll");
    join(f, root, "gone.txt"), tf_write_str(f, "obsolete");
    join(f, root, "edited.txt"), tf_write_str(f, "user changed this");
    join(f, root, "user.ini"), tf_write_str(f, "settings");
}

const char* const PUTS[][2] = { { "app.exe", "new exe" }, { "lib/core.dll", "new dll" }, { "lib/sub/new.dat", "brand new" } };
const char* const DELS[][2] = { { "gone.txt", "obsolete" }, { "edited.txt", "original text" } };

}  // namespace

TEST(test_install_apply, "install: apply swaps files, removes dropped ones, records the manifest") {
    char root[PATH_CAP], f[PATH_CAP];
    tf_fresh_dir("apply", root, sizeof(root));
    make_install(root);
    stage(root, "v2", PUTS, 3, DELS, 2, "manifest text");
    char err[512] = "";
    void* lock = lock_acquire(root, 0);
    CHECK(lock != nullptr);
    CHECK(lock_acquire(root, 0) == nullptr);        // exclusive
    CHECKF(install_apply(root, "v2", 1000, err, sizeof(err)), "%s", err);
    lock_release(lock);
    join(f, root, "app.exe"); CHECK(tf_equals(f, "new exe"));
    join(f, root, "lib/core.dll"); CHECK(tf_equals(f, "new dll"));
    join(f, root, "lib/sub/new.dat"); CHECK(tf_equals(f, "brand new"));
    join(f, root, "gone.txt"); CHECK(!tf_exists(f));
    join(f, root, "edited.txt"); CHECK(tf_equals(f, "user changed this"));   // modified: kept
    join(f, root, "user.ini"); CHECK(tf_equals(f, "settings"));
    join(f, root, ".extupdate/installed.txt"); CHECK(tf_equals(f, "manifest text"));
    join(f, root, ".extupdate/stage/v2"); CHECK(!tf_exists(f));
    join(f, root, ".extupdate/journal.txt"); CHECK(!tf_exists(f));
    join(f, root, ".extupdate/old"); CHECK(!tf_exists(f));
}

TEST(test_install_rollback, "install: a file that can't be moved rolls everything back") {
    char root[PATH_CAP], f[PATH_CAP];
    tf_fresh_dir("rollback", root, sizeof(root));
    make_install(root);
    stage(root, "v2", PUTS, 3, DELS, 2, nullptr);
    // lib/core.dll open without FILE_SHARE_DELETE: it can't be renamed.
    join(f, root, "lib/core.dll");
    wchar_t w[PATH_CAP];
    wide_from_utf8(w, PATH_CAP, f);
    HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE);
    char err[512] = "";
    CHECK(!install_apply(root, "v2", 300, err, sizeof(err)));
    CHECKF(strstr(err, "core.dll") != nullptr, "%s", err);
    CloseHandle(h);
    join(f, root, "app.exe"); CHECK(tf_equals(f, "old exe"));
    join(f, root, "lib/core.dll"); CHECK(tf_equals(f, "old dll"));
    join(f, root, "lib/sub/new.dat"); CHECK(!tf_exists(f));
    join(f, root, "gone.txt"); CHECK(tf_equals(f, "obsolete"));
    join(f, root, ".extupdate/journal.txt"); CHECK(!tf_exists(f));
    // The stage is intact: a second try (file released) succeeds.
    CHECKF(install_apply(root, "v2", 300, err, sizeof(err)), "%s", err);
    join(f, root, "lib/core.dll"); CHECK(tf_equals(f, "new dll"));
    join(f, root, "gone.txt"); CHECK(!tf_exists(f));
}

TEST(test_install_running_exe, "install: a running exe is replaced (renamed aside)") {
    char root[PATH_CAP], f[PATH_CAP], err[512] = "";
    tf_fresh_dir("running", root, sizeof(root));
    // Copy this test exe in and run it (--extup-sleep), then replace it while it runs.
    join(f, root, "waiter.exe");
    wchar_t dst[PATH_CAP];
    wide_from_utf8(dst, PATH_CAP, f);
    CHECK(CopyFileW(test_self_exe(), dst, FALSE));
    wchar_t cmd[PATH_CAP + 32];
    _snwprintf(cmd, ARRAY_COUNT(cmd), L"\"%s\" --extup-sleep", dst);
    STARTUPINFOW si = { sizeof(si) };
    si.dwFlags = STARTF_USESHOWWINDOW;
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessW(dst, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
    Sleep(200);
    const char* const puts[][2] = { { "waiter.exe", "not really an exe" } };
    stage(root, "v3", puts, 1, nullptr, 0, nullptr);
    CHECKF(install_apply(root, "v3", 1000, err, sizeof(err)), "%s", err);
    CHECK(tf_equals(f, "not really an exe"));
    // The old image is still in old\ (in use); recovery after the process is gone deletes it.
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    Sleep(100);
    install_recover(root);
    join(f, root, ".extupdate/old"); CHECK(!tf_exists(f));
}

TEST(test_install_recover, "install: a cut-off swap is rolled back from the journal") {
    char root[PATH_CAP], f[PATH_CAP], g2[PATH_CAP];
    tf_fresh_dir("recover", root, sizeof(root));
    make_install(root);
    stage(root, "v2", PUTS, 3, DELS, 1, nullptr);
    // Simulate a process that died after: app.exe fully swapped, lib/core.dll moved to old only.
    const char* journal = "extupdate-journal 1\nstage v2\nold 20260101-000000-abcdef\nput app.exe\nput lib/core.dll\n"
                          "put lib/sub/new.dat\ndel gone.txt\n";
    join(f, root, ".extupdate/journal.txt"), tf_write_str(f, journal);
    join(f, root, "app.exe"), join(g2, root, ".extupdate/old/20260101-000000-abcdef/app.exe");
    CHECK(file_move(f, g2, false, 0) == 0);
    join(f, root, ".extupdate/stage/v2/files/app.exe"), join(g2, root, "app.exe");
    CHECK(file_move(f, g2, false, 0) == 0);
    join(f, root, "lib/core.dll"), join(g2, root, ".extupdate/old/20260101-000000-abcdef/lib/core.dll");
    CHECK(file_move(f, g2, false, 0) == 0);
    install_recover(root);
    join(f, root, "app.exe"); CHECK(tf_equals(f, "old exe"));
    join(f, root, "lib/core.dll"); CHECK(tf_equals(f, "old dll"));
    join(f, root, "lib/sub/new.dat"); CHECK(!tf_exists(f));
    join(f, root, "gone.txt"); CHECK(tf_equals(f, "obsolete"));
    join(f, root, ".extupdate/stage/v2/files/app.exe"); CHECK(tf_equals(f, "new exe"));    // back in the stage
    join(f, root, ".extupdate/journal.txt"); CHECK(!tf_exists(f));
    join(f, root, ".extupdate/old"); CHECK(!tf_exists(f));
    // A journal pointing outside is ignored (and removed).
    join(f, root, ".extupdate/journal.txt"), tf_write_str(f, "extupdate-journal 1\nstage ../..\nold x\nput ../evil\n");
    install_recover(root);
    CHECK(!tf_exists(f));
}

TEST(test_install_damaged_stage, "install: a damaged staged file is refused before anything moves") {
    char root[PATH_CAP], f[PATH_CAP], err[512] = "";
    tf_fresh_dir("damaged", root, sizeof(root));
    make_install(root);
    stage(root, "v2", PUTS, 3, nullptr, 0, nullptr);
    join(f, root, ".extupdate/stage/v2/files/lib/core.dll"), tf_write_str(f, "tampered");
    CHECK(!install_apply(root, "v2", 100, err, sizeof(err)));
    CHECKF(strstr(err, "core.dll"), "%s", err);
    join(f, root, "app.exe"); CHECK(tf_equals(f, "old exe"));
    CHECK(!install_apply(root, "nope", 100, err, sizeof(err)));
}

TEST(test_pending_marker, "install: pending marker") {
    char root[PATH_CAP];
    tf_fresh_dir("pending", root, sizeof(root));
    Pending p = {}, q;
    CHECK(!pending_read(root, &q));
    copy_fit(p.tag_dir, sizeof(p.tag_dir), "v1.0.1");
    p.owner_pid = GetCurrentProcessId();
    p.owner_created = process_created_time(GetCurrentProcess());
    p.attempts = 2;
    char dir[PATH_CAP];
    join(dir, root, ".extupdate");
    dir_make(dir);
    CHECK(pending_write(root, &p));
    CHECK(pending_read(root, &q));
    CHECK(strcmp(q.tag_dir, "v1.0.1") == 0 && q.owner_pid == p.owner_pid && q.attempts == 2);
    CHECK(process_alive(q.owner_pid, q.owner_created));
    CHECK(!process_alive(q.owner_pid, q.owner_created + 1));
    pending_clear(root);
    CHECK(!pending_read(root, &q));
    char f[PATH_CAP];
    join(f, root, ".extupdate/pending"), tf_write_str(f, "../x\n1 2 3\n");
    CHECK(!pending_read(root, &q));
}

TEST(test_install_security_junction_and_journal, "install: NTFS junction blocked, crafted journal can't evict user files, long-path rollback") {
    char root[PATH_CAP], victim[PATH_CAP], f[PATH_CAP], err[512] = "";
    tf_fresh_dir("sec-junc", root, sizeof(root));
    tf_fresh_dir("sec-victim", victim, sizeof(victim));
    join(f, victim, "precious.txt"), tf_write_str(f, "do not delete");
    // Create a junction <root>\.extupdate\old -> <victim> (no admin required for mklink /J).
    char work[PATH_CAP], old_junc[PATH_CAP];
    join(work, root, ".extupdate");
    dir_make(work);
    join(old_junc, root, ".extupdate/old");
    char cmd[PATH_CAP * 2];
    snprintf(cmd, sizeof(cmd), "cmd /c mklink /J \"%s\" \"%s\" >nul 2>&1", old_junc, victim);
    if (system(cmd) == 0) {
        install_recover(root);
        // Victim directory and its file must survive untouched.
        join(f, victim, "precious.txt");
        CHECK(tf_equals(f, "do not delete"));
        // Remove the junction cleanly (without deleting victim contents).
        dir_delete_tree(old_junc);
        CHECK(tf_equals(f, "do not delete"));
    }

    // Junction inside install_dir: install_apply must refuse writing through it.
    char sub_junc[PATH_CAP];
    join(sub_junc, root, "plugins");
    snprintf(cmd, sizeof(cmd), "cmd /c mklink /J \"%s\" \"%s\" >nul 2>&1", sub_junc, victim);
    if (system(cmd) == 0) {
        const char* puts1[][2] = { { "plugins/evil.dll", "payload" } };
        stage(root, "v2", puts1, 1, nullptr, 0, nullptr);
        CHECK(!install_apply(root, "v2", 100, err, sizeof(err)));
        join(f, victim, "evil.dll");
        CHECK(!tf_exists(f));
        dir_delete_tree(sub_junc);
    }

    // Crafted v2 journal with a mismatching SHA must NOT evict an unrelated user file.
    tf_fresh_dir("sec-journal", root, sizeof(root));
    join(f, root, "user.ini"), tf_write_str(f, "my settings");
    join(f, root, ".extupdate/journal.txt");
    tf_write_str(f, "extupdate-journal 2\nstage v9\nold 20260101-000000-000000000000\n"
                    "put 0000000000000000000000000000000000000000000000000000000000000000 user.ini\n");
    install_recover(root);
    join(f, root, "user.ini");
    CHECK(tf_equals(f, "my settings"));

    // Long path (>= 260 chars): apply and rollback must preserve original files without data loss.
    tf_fresh_dir("sec-long", root, sizeof(root));
    const char* deep = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
                       "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"
                       "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc/"
                       "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd/file.dat";
    join(f, root, deep), tf_write_str(f, "orig-long");
    join(f, root, "blocker"), dir_make(f);      // directory forces rollback after moving `deep`
    const char* puts_long[][2] = { { deep, "new-long" }, { "blocker", "now-a-file" } };
    stage(root, "v2", puts_long, 2, nullptr, 0, nullptr);
    CHECK(!install_apply(root, "v2", 100, err, sizeof(err)));
    join(f, root, deep);
    CHECK(tf_equals(f, "orig-long"));
    dir_delete_tree(root);
}
