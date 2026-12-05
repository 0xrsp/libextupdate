// extupdate-check: drives the updater from a console, for trying a repository's releases against a folder.
//     extupdate-check <owner> <repo> <current version|-> <install dir> [--download] [--apply] [--archive <name>]
//                     [--manifest <name>] [--ignore-dev]
// Without --download it only checks. --apply swaps the downloaded files into <install dir> (no restart).
#include "extup/extup.h"
#include "zc/str.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* state_name(u8 s) {
    static const char* names[] = { "idle", "disabled", "checking", "up to date", "available", "downloading", "ready", "error" };
    return s < ARRAY_COUNT(names) ? names[s] : "?";
}

static void print_status() {
    ExtupStatus st;
    extup_status(&st);
    printf("state: %s%s\n", state_name(st.state), st.skipped ? " (skipped)" : "");
    if (st.tag[0]) printf("latest: %s (%s) %s %s\n", st.tag, st.name, st.published, st.url);
    if (st.files_changed || st.files_removed)
        printf("changes: %u file(s) to download, %u to remove, %.1f MB\n", st.files_changed, st.files_removed,
               st.download_bytes / 1048576.0);
    if (st.error[0]) printf("error: %s\n", st.error);
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    static char args[16][1024];
    const int n = argc < 16 ? argc : 16;
    for (int i = 0; i < n; ++i) utf8_from_wide(args[i], sizeof(args[i]), argv[i]);
    if (n < 5) {
        printf("usage: extupdate-check <owner> <repo> <current version|-> <install dir> [--download] [--apply]\n"
               "                       [--archive <name>] [--manifest <name>] [--ignore-dev]\n");
        return 2;
    }
    ExtupConfig cfg = {};
    cfg.owner = args[1];
    cfg.repo = args[2];
    cfg.current_version = strcmp(args[3], "-") == 0 ? nullptr : args[3];
    cfg.install_dir = args[4];
    cfg.user_agent = "extupdate-check";
    cfg.flags = EXTUP_NO_RELAUNCH_ENV;
    bool download = false, apply = false;
    for (int i = 5; i < n; ++i) {
        if (strcmp(args[i], "--download") == 0) download = true;
        else if (strcmp(args[i], "--apply") == 0) download = apply = true;
        else if (strcmp(args[i], "--ignore-dev") == 0) cfg.flags |= EXTUP_ALLOW_DEV_BUILD;
        else if (strcmp(args[i], "--archive") == 0 && i + 1 < n) cfg.archive_asset = args[++i];
        else if (strcmp(args[i], "--manifest") == 0 && i + 1 < n) cfg.manifest_asset = args[++i];
        else {
            printf("unknown option %s\n", args[i]);
            return 2;
        }
    }
    if (extup_init(&cfg) != EXTUP_INIT_OK) {
        print_status();
        return 1;
    }
    extup_check(download ? EXTUP_CHECK_DOWNLOAD : 0);
    ExtupStatus st;
    for (;;) {
        const bool idle = extup_wait(500);
        extup_status(&st);
        if (st.state == EXTUP_DOWNLOADING)
            printf("\rdownloading %.1f / %.1f MB   ", st.done_bytes / 1048576.0, st.download_bytes / 1048576.0);
        if (idle) break;
    }
    printf("\n");
    print_status();
    int rc = st.state == EXTUP_ERROR ? 1 : 0;
    if (apply && st.state == EXTUP_READY) {
        char err[512];
        if (extup_apply_now(err, sizeof(err))) {
            printf("applied %s\n", st.tag);
        } else {
            printf("apply failed: %s\n", err);
            rc = 1;
        }
    }
    extup_shutdown();
    return rc;
}
