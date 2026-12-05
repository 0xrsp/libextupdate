#pragma once
// libextupdate: keeps an app's install folder in sync with its latest GitHub release.
//
// What's compared: the files of the release, by SHA-256, against the files in the install folder.
// - Release with a manifest asset (default name SHA256SUMS.txt, `sha256sum` format, '/' for sub-folders):
//   the manifest lists every file the app consists of. Each file comes from the release asset with the same name
//   (top-level files) or, failing that, from the release's zip asset (one top-level folder in the zip is skipped).
//   Only the zip entries that changed are fetched (HTTP range requests), unless most of the zip changed.
// - Release without a manifest: every release asset that exists in the install folder (and the running exe, which
//   must be an asset) is compared with the asset's GitHub SHA-256 digest.
// Files that an earlier update installed and the new manifest no longer lists are removed (only those, and only
// when unmodified: nothing else in the folder is ever touched — portable ini files, user data, logs stay).
//
// How it's applied: the changed files are downloaded and verified into "<install>\.extupdate\stage\", then swapped
// in by renames (a running exe / dll can be renamed; the old files go to ".extupdate\old\" and are deleted on a later
// start). The swap is journaled: if it fails or the process dies during it, everything is put back. Then the app is
// started again with the same command line.
//
// Flow in an app (the prompt is the app's own UI):
//     int main() {
//         ExtupConfig cfg = {};  cfg.owner = "0xrsp";  cfg.repo = "Overseer";  cfg.current_version = APP_VERSION;
//         cfg.notify = [](void*) { app_wake(); };
//         if (extup_init(&cfg) == EXTUP_INIT_EXIT) return 0;   // first thing: finishes / applies an earlier update
//         ... create the window ...
//         extup_check(0);                                     // background; notify() when the state changes
//         loop {
//             ExtupStatus st; extup_status(&st);
//             EXTUP_AVAILABLE → "Version X is out. Update and restart?"  [Update] → extup_download()
//             EXTUP_READY     → extup_schedule(EXTUP_APPLY_AT_EXIT_RELAUNCH) and quit the app normally
//         }
//         ... shut down (windows, child processes, browser) ...
//         extup_shutdown();                                  // last: applies a scheduled update, starts the new one
//     }
// One updater per process; all functions are thread-safe. Work runs on one background thread.
#include "zc/types.h"

enum ExtupState : u8 {
    EXTUP_IDLE,             // nothing checked yet
    EXTUP_DISABLED,         // not checking: see ExtupStatus.error (dev build next to build files, no config, ...)
    EXTUP_CHECKING,
    EXTUP_UP_TO_DATE,       // also when the latest release is the skipped one (ExtupStatus.skipped)
    EXTUP_AVAILABLE,        // a newer release with changed files: ExtupStatus has the details
    EXTUP_DOWNLOADING,      // ExtupStatus.done_bytes / download_bytes
    EXTUP_READY,            // downloaded and verified: extup_schedule
    EXTUP_ERROR,            // ExtupStatus.error; extup_check can be tried again
};

enum ExtupConfigFlags : u32 {
    EXTUP_HASH_ONLY       = 1u << 0,    // offer any release whose files differ, even when its version isn't newer
    EXTUP_ALLOW_DEV_BUILD = 1u << 1,    // check even when the install folder holds .sb_log / CMakeCache.txt / build.ninja
    EXTUP_NO_PRUNE        = 1u << 2,    // never remove files an earlier update installed and the release dropped
    EXTUP_NO_RELAUNCH_ENV = 1u << 3,    // extup_init doesn't read / clear the relaunch handshake variable
};

struct ExtupConfig {
    const char* owner;              // GitHub owner, e.g. "0xrsp"
    const char* repo;               // repository, e.g. "Overseer"
    // The running app's version ("0.4.0" / "v0.4.0"; see extup_version_compare). Only releases whose tag is newer
    // are offered (null: EXTUP_HASH_ONLY). Get it from a define or extup_module_version.
    const char* current_version;
    const char* manifest_asset;     // null = "SHA256SUMS.txt"
    // The zip holding the files the manifest lists (null = the only ".zip" asset). "{version}" (the tag without 'v')
    // and "{tag}" are filled in: "Overseer-{version}-win-x64.zip". Set it for zip releases: when GitHub's API is
    // rate limited (60 requests / hour / IP) the release is read without it, and then the zip is found by this name.
    const char* archive_asset;
    const char* install_dir;        // root the release's paths are relative to (null = the running exe's folder)
    const char* user_agent;         // null = "libextupdate"
    const char* skip_tag;           // the release the user chose to skip ("v0.5.0"): reported as up to date
    // Command line arguments for the relaunched app (UTF-8, already quoted). null = the current process's arguments.
    const char* relaunch_args;
    u32 flags;                      // ExtupConfigFlags
    // Called on a background thread after every state / progress change (wake the UI thread here; don't block, don't
    // call extup_* functions that wait).
    void (*notify)(void* user);
    void* notify_user;
    // Tests only: replace "https://api.github.com" and the accepted download URL prefix "https://github.com/".
    const char* api_base;
    const char* download_base;
};

enum ExtupInitResult : u8 {
    EXTUP_INIT_OK,          // carry on (ExtupStatus.updated_to is set when this run is the new version)
    EXTUP_INIT_EXIT,        // an update was applied and the new version started: return from main now
    EXTUP_INIT_FAILED,      // bad config, or an update couldn't be finished (ExtupStatus.error); carry on
};

// First thing in main (before single-instance checks, in the main process only: not in browser / helper child
// processes of the same exe). Copies the config, then finishes earlier updates: rolls back a swap that was cut off,
// removes old files of an applied update, applies an update scheduled for the next start (then starts the new
// version: EXTUP_INIT_EXIT). When this process was started by an update it waits (up to 15 s) for the old process to
// exit first.
u8 extup_init(const ExtupConfig* cfg);
// Last thing in main, after the app's own shutdown (windows closed, child processes and browser gone): stops the
// worker; applies an update scheduled for exit and, if asked, starts the new version. False with `err` when the
// scheduled update couldn't be applied (it's kept for the next start).
bool extup_shutdown(char* err = nullptr, u32 cap = 0);

enum ExtupCheckFlags : u32 {
    EXTUP_CHECK_IGNORE_SKIP = 1u << 0,  // a "Check for updates" button: offer the skipped release too
    EXTUP_CHECK_DOWNLOAD    = 1u << 1,  // download right away when an update is found (EXTUP_READY instead of AVAILABLE)
};
// Starts a check on the worker thread. False when the worker is busy (checking / downloading) or disabled.
bool extup_check(u32 flags);
// Starts downloading the update found by the last check (state EXTUP_AVAILABLE). False otherwise.
bool extup_download();
// Stops a running check / download (state becomes EXTUP_ERROR "cancelled"; partial downloads are kept and resumed).
void extup_cancel();
// Waits up to `ms` for the worker to be idle. True when it is.
bool extup_wait(u32 ms);
// Updates cfg.skip_tag at runtime (null or "" clears it). If the current state is EXTUP_AVAILABLE for that tag,
// transitions immediately to EXTUP_UP_TO_DATE (with skipped = true).
void extup_set_skip_tag(const char* tag);

enum ExtupApply : u8 {
    EXTUP_APPLY_NONE,               // unschedule
    EXTUP_APPLY_AT_EXIT,            // in extup_shutdown, without starting the app again
    EXTUP_APPLY_AT_EXIT_RELAUNCH,   // in extup_shutdown, then start the new version ("Restart now": quit the app)
    EXTUP_APPLY_AT_NEXT_START,      // in the next extup_init
};
// Schedules the downloaded update (state EXTUP_READY). Every schedule also leaves a marker so the next extup_init
// applies it if this process never reaches extup_shutdown (killed, crashed). False when nothing is ready.
bool extup_schedule(u8 apply);
// Applies the downloaded update now, without restarting (for a CLI's "self-update"; a GUI should use
// extup_schedule so the swap happens after its own shutdown). The running exe keeps running the old code.
bool extup_apply_now(char* err, u32 cap);

struct ExtupStatus {
    u8 state;                       // ExtupState
    u8 scheduled;                   // ExtupApply
    bool skipped;                   // UP_TO_DATE because the latest release is cfg.skip_tag
    bool busy;                      // the worker is running
    char tag[64];                   // latest release (after a check): tag, title, page, publish time (ISO 8601)
    char name[128];
    char url[256];
    char published[32];
    u32 files_changed;              // files to download (changed or missing)
    u32 files_removed;              // files the update removes
    u64 download_bytes;             // bytes to fetch (compressed sizes for zip entries; the whole zip when fetched)
    u64 done_bytes;
    char updated_to[64];            // this run was started by an update to this tag ("" otherwise)
    char error[512];
};
void extup_status(ExtupStatus* out);
// Release notes (Markdown body of the release) of the last check, NUL-terminated and cut to cap. Returns the length.
u32 extup_release_notes(char* out, u32 cap);

// ---- helpers ----

// Compares two version strings: an optional leading 'v' / 'V', dot-separated numbers (missing parts are 0), then an
// optional "-prerelease" (lower than the release: 1.0.0-rc.1 < 1.0.0, compared per dot-separated identifier as
// semver does) and "+build" (ignored). Returns -1, 0 or 1. Text that isn't a version compares by bytes after the
// versions that are.
int extup_version_compare(const char* a, const char* b);
// ProductVersion (else FileVersion) string of a module's VERSIONINFO resource (module = HMODULE, null = the exe).
bool extup_module_version(void* module, char* out, u32 cap);
// The folder holds a build tree (.sb_log, CMakeCache.txt or build.ninja): a developer's build, not an install.
bool extup_is_dev_build(const char* dir);
