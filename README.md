# libextupdate

Self-update for Windows apps released on GitHub. On startup the app asks for the latest release of its repository,
compares the release's files (SHA-256) with the files in its install folder, and, when the user agrees, downloads the
changed files, swaps them in and restarts. The prompt is the app's own UI: this library only does the work and
reports its state.

Static library, C-style C++ (clang-cl, static CRT), built on [libzcomms](https://github.com/0xrsp/libzcomms)
(WinHTTP client, SHA-256, JSON). No other dependencies.

## What a release needs

| App shape | Release assets | How files are compared |
|---|---|---|
| One exe (Sandcat, sane-term) | `app.exe` (+ any other files) | GitHub's SHA-256 digest of each asset that exists in the install folder |
| A few loose files (Peregrine) | the files + `SHA256SUMS.txt` | the manifest; each file is downloaded as its own asset |
| A folder tree (Overseer) | `App-x.y.z-win-x64.zip` + `SHA256SUMS.txt` | the manifest; files come from the zip |

`SHA256SUMS.txt` is `sha256sum` output: one `<sha256>  <path>` line per file, paths relative to the install folder
with `/` for sub-folders (`locales/en-US.pak`). It lists **every** file the app consists of. Generate it from the
staged release folder:

```cmake
# in the app's packaging script (EXTUPDATE_MANIFEST_SCRIPT is set by add_subdirectory(third_party/libextupdate))
execute_process(COMMAND ${CMAKE_COMMAND} -DDIR=${stage} -DOUT=${dist}/SHA256SUMS.txt -P ${EXTUPDATE_MANIFEST_SCRIPT})
```

For each manifest path, a top-level file with a release asset of the same name is downloaded directly; everything
else comes from the release's zip (a single top-level folder inside the zip, `App-1.0/`, is skipped). Only the zip
entries that changed are fetched, with HTTP range requests against the zip's central directory, unless more than
64 entries or half the zip changed (then the whole zip is downloaded once). So uploading `Overseer.exe` /
`Overseer.dll` as separate assets is optional: a release that only changes them costs a few MB either way.

GitHub's API allows 60 unauthenticated requests per hour per IP (shared office / VPN addresses run out). When it
refuses, the latest tag is read from the `github.com/<owner>/<repo>/releases/latest` redirect and assets are fetched
by their download URLs: the manifest, its top-level files, the zip by `archive_asset` (set it, with `{version}`:
`"Overseer-{version}-win-x64.zip"`) and, without a manifest, the running exe's asset (verified by TLS only, as
GitHub's digests come from the API).

Tags are versions: `v1.2.3` (an optional `v`, dot-separated numbers, optional `-prerelease`). By default only a tag
newer than the running app's version is offered; the hashes then decide which files to fetch.

## Using it

```cmake
add_subdirectory(third_party/libextupdate EXCLUDE_FROM_ALL)    # after libzcomms, which it then reuses
target_link_libraries(app PRIVATE extupdate)
```

```cpp
#include "extup/extup.h"

int app_main() {
    ExtupConfig cfg = {};
    cfg.owner = "0xrsp";
    cfg.repo = "Overseer";
    cfg.current_version = APP_VERSION;            // or extup_module_version(nullptr, buf, cap)
    cfg.skip_tag = settings.skipped_update;       // the user's "Skip this version"
    cfg.notify = [](void*) { app_wake(); };        // wakes the UI thread (called on a background thread)
    if (extup_init(&cfg) == EXTUP_INIT_EXIT) return 0;    // first: finishes / applies an earlier update
    ...                                                    // window, single-instance checks, ...
    if (settings.check_for_updates) extup_check(0);
    while (running) {
        ExtupStatus st;
        extup_status(&st);
        // EXTUP_AVAILABLE: "Sandcat v0.2.0 is available (3 files, 2.4 MB). Update and restart?"
        //     [Update]          extup_download()
        //     [Skip version]    settings.skipped_update = st.tag
        // EXTUP_DOWNLOADING: progress st.done_bytes / st.download_bytes
        // EXTUP_READY:
        //     [Restart now]     extup_schedule(EXTUP_APPLY_AT_EXIT_RELAUNCH); quit the app normally
        //     [On next start]   extup_schedule(EXTUP_APPLY_AT_NEXT_START)
        // EXTUP_ERROR: st.error
        // st.updated_to[0]: "Updated to <tag>" (this run was started by an update)
    }
    ... shut down: windows, child processes, browser ...
    extup_shutdown();                              // last: applies a scheduled update, starts the new version
}
```

`extup_check(EXTUP_CHECK_DOWNLOAD)` downloads in the background right away, so the prompt can say "ready, restart
now?". A "Check for updates" button passes `EXTUP_CHECK_IGNORE_SKIP`. `extup_release_notes` returns the release's
Markdown body. A CLI can do `extup_check` → `extup_wait` → `extup_download` → `extup_wait` → `extup_apply_now`.

Call `extup_init` only in the main process: not in browser / renderer / helper child processes started from the
same exe (CEF subprocesses, `--mcp-bridge`, brokers).

## How it applies an update

1. Files are downloaded to `<install>\.extupdate\stage\<tag>\files\` (hidden folder, same volume as the install, so
   the swap is renames), each verified against its SHA-256. An interrupted download resumes per file.
2. When the update is applied (at exit, at the next start, or `extup_apply_now`), the staged files are verified
   again, a journal is written, and each file is swapped: the current file is renamed into `.extupdate\old\<id>\`
   (Windows allows renaming a running exe or a loaded dll, so other running copies, brokers and helpers keep
   working), then the new one is renamed into place. Files in use without delete sharing are retried for 10 s.
3. If any step fails, everything is put back. If the process dies mid-swap, the next `extup_init` rolls it back from
   the journal.
4. The new version is started with the same command line and an `EXTUPDATE_RELAUNCH` variable; its `extup_init`
   waits for the old process to exit (single-instance locks) and reports `updated_to`. Old files are deleted on a
   later start, once nothing runs them.

Files in the install folder that the release doesn't list are never touched (portable ini files, user skills, logs).
A file the previous update installed and the new release dropped is removed, unless it was modified.

Updates are skipped when the install folder holds `CMakeCache.txt` or `build.ninja` (a developer's build folder);
`EXTUP_ALLOW_DEV_BUILD` turns that off. The install folder must be writable by the user (portable installs); an
install under Program Files reports an error instead of updating.

Trust: release metadata and downloads come over HTTPS from api.github.com / github.com only (download URLs must be
this repository's release URLs); integrity comes from the manifest and GitHub's asset digests. Anyone who can
publish a release on the repository can ship code to its users.

## Build and test

```
cmake --preset release
cmake --build --preset release -- -j 6
build\release\extupdate-tests.exe
```

The tests run a fake GitHub on 127.0.0.1 and drive the whole flow (single files, manifest + zip by ranges, whole-zip
fallback, version gating, tampered downloads, rollback with a locked file, a running exe being replaced, recovery from
a cut-off swap).
