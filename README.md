# libextupdate

Self-update static library for Windows apps released on GitHub. On startup the app checks its repository's latest
release, compares SHA-256 digests against its install folder, and when the user agrees, downloads only the changed
files, swaps them in and restarts. The prompt is the app's own UI; this library handles the check, download,
verification and swap.

Written in C-style C++ (`clang-cl`, static CRT) on top of [libzcomms](https://github.com/0xrsp/libzcomms) (WinHTTP,
SHA-256, JSON), with no other dependencies.

## Release layout

| App shape | Release assets | How files are compared |
|---|---|---|
| Single exe | `app.exe` (+ optional loose files) | GitHub's SHA-256 digest for each asset present in the install folder |
| Loose files | the files + `SHA256SUMS.txt` | manifest; each changed file is downloaded as its own asset |
| Folder tree / archive | `App-x.y.z-win-x64.zip` + `SHA256SUMS.txt` | manifest; changed files are fetched from the zip |

### Manifest (`SHA256SUMS.txt`)

Standard `sha256sum` format: one `<sha256>  <path>` line per file, with `/` relative to the install folder
(`locales/en-US.pak`). List every file that belongs to the app. Generate it from a staged release folder with the
bundled PowerShell script (`tools/make_manifest.ps1`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File third_party/libextupdate/tools/make_manifest.ps1 -Dir $stage -Out "$dist\SHA256SUMS.txt"
```

- **Direct vs. zip downloads:** Top-level manifest paths with a matching release asset are downloaded directly; all
  other paths come from the release's zip (a single top-level folder inside the zip, such as `App-1.0/`, is stripped).
  Only changed zip entries are fetched via HTTP range requests against the central directory, falling back to a full
  zip download when more than 64 entries or half the zip changed.
- **Versions:** Tags follow `[v]major.minor.patch[-prerelease]`. By default only tags newer than `current_version`
  are offered; hashes then decide which files need fetching.
- **API rate-limit fallback:** GitHub allows 60 unauthenticated API requests/hour per IP. When rate-limited, the
  latest tag is read from `github.com/<owner>/<repo>/releases/latest` and assets are fetched directly by URL. Set
  `archive_asset` (e.g. `"MyApp-{version}-win-x64.zip"`) for zip releases so the fallback knows the archive name.
  Without a manifest, the running exe's asset is verified by TLS only (GitHub digests come from the API).

## Usage

Add as a git submodule (alongside `libzcomms`, which must be imported first):

```sh
git submodule add https://github.com/0xrsp/libextupdate third_party/libextupdate
```

Import `libextupdate.sb` from your `simpbuild.sb` after `libzcomms.sb` (the `extupdate` target is marked `manual`, so
it is built only when a target `use`s it):

```
import third_party/libzcomms/libzcomms.sb
import third_party/libextupdate/libextupdate.sb

exe app windows
    src src/*.cpp
    use extupdate
```

```cpp
#include "extup/extup.h"

int app_main() {
    ExtupConfig cfg = {};
    cfg.owner = "0xrsp";
    cfg.repo = "MyApp";
    cfg.current_version = APP_VERSION;             // or extup_module_version(nullptr, buf, cap)
    cfg.skip_tag = settings.skipped_update;        // user's "Skip this version"
    cfg.notify = [](void*) { app_wake(); };        // wakes the UI thread (called from worker thread)
    if (extup_init(&cfg) == EXTUP_INIT_EXIT) return 0;     // first: finishes / applies an earlier update

    // ... create window, single-instance checks ...
    if (settings.check_for_updates) extup_check(0);

    while (running) {
        ExtupStatus st;
        extup_status(&st);
        // EXTUP_AVAILABLE: "MyApp v0.2.0 is available (3 files, 2.4 MB). Update and restart?"
        //     [Update]          extup_download()
        //     [Skip version]    extup_set_skip_tag(st.tag); settings.skipped_update = st.tag
        // EXTUP_DOWNLOADING: progress st.done_bytes / st.download_bytes
        // EXTUP_READY:
        //     [Restart now]     extup_schedule(EXTUP_APPLY_AT_EXIT_RELAUNCH); quit normally
        //     [On next start]   extup_schedule(EXTUP_APPLY_AT_NEXT_START)
        // EXTUP_ERROR: st.error
        // st.updated_to[0]: "Updated to <tag>" (this run was started by an update)
    }

    // ... shut down windows, child processes, etc. ...
    extup_shutdown();                              // last: applies scheduled update and relaunches
}
```

- Pass `EXTUP_CHECK_DOWNLOAD` to download in the background immediately; pass `EXTUP_CHECK_IGNORE_SKIP` for a manual
  "Check for updates" button.
- `extup_release_notes` returns the release's Markdown body.
- CLI tools can run synchronously: `extup_check` -> `extup_wait` -> `extup_download` -> `extup_wait` -> `extup_apply_now`.
- Call `extup_init` only in the main process, not in helper/renderer/broker subprocesses launched from the same exe.

## How updates are applied

1. Changed files download into `<install>\.extupdate\stage\<tag>\files\` (hidden folder on the same volume so the swap
   is an atomic rename) and are verified by SHA-256. Interrupted downloads resume per file.
2. On apply (at exit, next start, or `extup_apply_now`), staged files are re-verified, a journal is written, and each
   target is swapped: the existing file is renamed into `.extupdate\old\<id>\` (Windows permits renaming a running exe
   or loaded DLL), then the new file is renamed into place. Locked files without delete sharing are retried for 10 s.
3. On any failure everything is rolled back. If the process terminates mid-swap, the next `extup_init` recovers from
   the journal.
4. The new version launches with the same command line and `EXTUPDATE_RELAUNCH` set; its `extup_init` waits for the old
   process to exit (preserving single-instance locks) and sets `st.updated_to`. Old files are removed on a later start.

**Safety and scope:**

- Unlisted files in the install folder (portable `.ini` files, user data, logs) are never touched. Files installed by a
  previous update and removed from the new release are pruned only if unmodified.
- Updates are skipped in build directories containing `.sb_log`, `CMakeCache.txt` or `build.ninja` unless
  `EXTUP_ALLOW_DEV_BUILD` is set. The install folder must be user-writable (portable installs); read-only locations
  such as Program Files report an error.
- Metadata and downloads are restricted to HTTPS on `api.github.com` / `github.com` and scoped to the configured
  repository's release URLs. Integrity is checked via the manifest and GitHub asset digests.

## Build and test

Requires Windows x64, [LLVM](https://github.com/llvm/llvm-project/releases) (`clang-cl`, `lld-link` on `PATH`),
`simpbuild` on `PATH`, and MSVC headers/libraries + Windows SDK. Clone with `--recursive` (or run
`git submodule update --init`) to fetch `third_party/libzcomms`.

```
simpbuild build -c release          # or `simpbuild build` for debug
build\sb-release\extupdate-tests.exe
```

The test suite runs a local fake GitHub server on `127.0.0.1` covering single-file releases, manifest + HTTP range zip
downloads, whole-zip fallback, version gating, tampered downloads, rollback on locked files, live exe replacement, and
crash recovery.

## License

MIT. See [LICENSE](LICENSE).
