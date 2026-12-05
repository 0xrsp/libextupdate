# Integrating libextupdate into the apps

Common steps for every app:

1. `git submodule add https://github.com/0xrsp/libextupdate third_party/libextupdate` (once the repository exists).
2. CMake, after libzcomms: `add_subdirectory(third_party/libextupdate EXCLUDE_FROM_ALL)`, then link `extupdate` to the
   GUI target only (not to shared core libraries or CLIs that don't update).
3. A version the app knows at run time (`current_version`). Without one every release whose files differ is offered
   (hash-only mode), which also offers a *downgrade* when someone runs a newer build.
4. `extup_init` first thing in the GUI's main, `extup_check` once the window exists, a prompt drawn from
   `extup_status`, `extup_shutdown` as the very last call (after the app's own shutdown, before any
   `TerminateProcess` / `ExitProcess` fast exit).
5. A settings toggle "Check for updates on startup" (default on), the skipped tag (also updatable at runtime via
   `extup_set_skip_tag`), a "Check now" button (`EXTUP_CHECK_IGNORE_SKIP`) and the version on the About page.
6. Release side: tag `vX.Y.Z`; upload `SHA256SUMS.txt` made with `cmake/extupdate_manifest.cmake` for multi-file apps.

The worker calls `cfg.notify` from a background thread: point it at the app's wake (`app_wake()` from `zc/wake.h`, or
`PostMessageW(hwnd, WM_NULL, 0, 0)` for loops that sleep in `MsgWaitForMultipleObjectsEx`).

## Peregrine (`0xrsp/peregrine-decomp`)

- Release today: `peregrine.exe`, `peregrine-cli.exe`, `SHA256SUMS.txt` (flat). Works as is: both exes are fetched
  as their own assets; a user who only kept `peregrine.exe` gets `peregrine-cli.exe` added (the manifest lists it).
- Version: only `SERVER_VERSION` in `src/mcp/mcp.cpp`. Move it to a shared define (CMake `project(VERSION)` →
  generated header + VERSIONINFO) and pass it as `current_version`.
- `wWinMain` (`src/app/main_gui.cpp`): `extup_init` at the top; `extup_check` after `session_init` /
  `host_ui_start`, not for scripted runs (`--keys`). `notify` → `session_notify()`.
- Exit goes through `TerminateProcess` after flushing: call `extup_shutdown()` right before it.
- Long-running `peregrine-cli mcp` processes keep their exe mapped: the rename swap replaces it anyway; they keep the
  old code until restarted, and their old image is deleted on a later start.
- Peregrine makes no network requests today: make the startup check a visible, opt-out setting (and say so in the
  README's privacy notes).
- Prompt: a `BeginPopupModal` next to About in `views_draw`; "Check for updates" in the Help menu.

## Overseer (`0xrsp/Overseer`, repo folder multi-acc-ade)

- Release today: only `Overseer-<ver>-win-x64.zip` (top folder `Overseer-<ver>-win-x64/`). Needed: a manifest.
  In `tools/package.cmake`, after staging and before zipping:
  `execute_process(COMMAND ${CMAKE_COMMAND} -DDIR=${stage} -DOUT=${OUT_DIR}/SHA256SUMS.txt -P <libextupdate>/cmake/extupdate_manifest.cmake)`
  (pass the script path in from cmake/package.cmake via `EXTUPDATE_MANIFEST_SCRIPT`), and upload `SHA256SUMS.txt`
  with the zip. Also fix the packager picking up `bin/python/__pycache__/` (the manifest script skips it anyway).
- Config: `archive_asset = "Overseer-{version}-win-x64.zip"` (needed when the API is rate limited),
  `current_version` = "0.4.0" from the VERSIONINFO (`extup_module_version(dll_module, ...)` or a CMake define).
- Overseer.exe, Overseer.dll and chrome_elf.dll must be replaced together (signing); they are: one swap.
- Add `version` to `ADE_DLL_DELAYLOAD` in `cmake/cef.cmake` (`extupdate` links `version.lib` for `extup_module_version`)
  so `Overseer.dll` continues to pass `tools/dll_imports.cmake`.
- `extup_init` only in the browser process path of `app_main`, before `instance_claim` (the relaunched process waits
  there for the old one to exit, then claims the instance). Never in CEF subprocesses (`--type=...`) or
  `--mcp-bridge` helpers.
- `extup_check` on the first HOOK_FRAME after the first-run wizard; prompt in a HOOK_FRAME modal like `quit.cpp`.
  "Restart now" → `extup_schedule(EXTUP_APPLY_AT_EXIT_RELAUNCH)` + `quit_request()` (which asks about running agents).
  `extup_shutdown()` after HOOK_SHUTDOWN (CEF and agents gone).
- Portable mode keeps the user's ini files and skills next to the exe: never in the manifest, so never touched.
- An elevated `sane-term-broker.exe` (admin tab) can still be renamed by the non-elevated updater; the user gets the
  new broker with the next admin tab.

## sane-win-term (`0xrsp/sane-win-term`)

- Release today: `sane-term.exe` + `THIRD_PARTY_NOTICES.txt`, no manifest. Works as is through the assets' digests
  (both are compared when present next to the exe).
- No version anywhere: add one (VERSIONINFO + header) before turning updates on.
- Only in the standalone app (`src/app`, the `SANE_TERM_BUILD_APP` block), never in `sane_term` / `sane_core`: when
  Overseer embeds sane-win-term, Overseer's own updater covers it.
- `gui_main`: `extup_init` after the `--pty-broker` dispatch to `broker_main` (the elevated broker copy of the exe
  must not run the updater), before the window. `extup_check` after `open_start_tabs`; `notify` → `app_wake()`.
- The elevated broker copy of sane-term.exe exits with the GUI, so the swap at exit finds the exe free; if not, the
  rename works anyway.

## Sandcat (`0xrsp/sandcat-vcs-gui`, folder lw-github-gui)

- Release today: `sandcat.exe`, no manifest. Works as is (asset digest).
- Version: `LW_VERSION_STR` in `src/app/version.h`.
- `extup_check` at the end of `ui_init`; use its own thread rather than the task system (a running task makes the
  loop poll every 100 ms). `notify` → `PostMessageW(hwnd, WM_NULL, 0, 0)`; read the status in `ui_poll`.
- Prompt with `ui_modal`; settings toggle in `page_advanced()` next to "Background fetch".
- The app talks to GitHub only through `gh`; the updater makes its own unauthenticated HTTPS requests (no token).
