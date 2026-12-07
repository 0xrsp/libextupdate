# libextupdate

Self-update library for the Win32 / Dear ImGui apps (`K:\source\peregrine-decomp`, `K:\source\multi-acc-ade`
(Overseer), `K:\source\sane-win-term`, `K:\source\lw-github-gui` (Sandcat)). Each app adds it as a git submodule
(`third_party/libextupdate`), `require`s `libextupdate` (`libextupdate.sb`) and `use`s `extupdate`. Not part of
libzcomms, but built on it: `libextupdate.sb` does `require libzcomms third_party/libzcomms`, which a host's own
`require libzcomms` overrides; standalone builds use `third_party/libzcomms`.
The library has no UI: each app draws its own prompt from `extup_status`. Public API: `include/extup/extup.h`.

## Git

- All work happens on `dev`; never commit to `main` unless the user asks.
- Do NOT add yourself as co-author: no `Co-Authored-By` trailer, no "Generated with Claude" lines.
- Commit messages: short one-line subject.

## Layout

| File | Contents |
|---|---|
| `include/extup/extup.h` | public API (`extup_*`) |
| `src/internal.h` | private interfaces between the modules |
| `src/updater.cpp` | process-wide state, worker thread, check / download, public API |
| `src/install.cpp` | `.extupdate` folder: plan, lock, journaled swap + rollback, pending marker, relaunch |
| `src/fetch.cpp` | HTTP over `zc/http.h`: small GETs, byte ranges, streamed + hashed file downloads |
| `src/files.cpp` | hashing, renames with retries, folder trees (long paths) |
| `src/hashcache.cpp` | `.extupdate\hashes.txt`: local file hashes by size + times, so a check rehashes only changed files |
| `src/manifest.cpp`, `src/release.cpp`, `src/version.cpp` | manifest / GitHub JSON parsing, version compare |
| `src/inflate.cpp`, `src/zip.cpp` (`src/zip.h`) | raw DEFLATE decoder and zip structures (pure) |
| `libextupdate.sb`, `simpbuild.sb` | package manifest (`require`) and standalone build manifest |
| `tools/make_manifest.ps1` | release side: writes SHA256SUMS.txt for a staged folder |
| `examples/extup_check.cpp` | `extupdate-check.exe`: check / download / apply a real repository's release into a folder |
| `tools/zip-vectors/` | Python generator of the zip / inflate test vectors |
| `tests/*.cpp` | `extupdate-tests.exe` (zc/test.h harness; `tests/fake_github.*` = local fake GitHub server) |

## Rules

- Same conventions as libzcomms (`..\libzcomms\CLAUDE.md`): C-style C++, no exceptions / RTTI / STL containers,
  `Vec<T>`, fixed-width types, `(char* err, u32 cap)` errors, UTF-8 inside, UTF-16 only at Win32 calls.
- Everything from the network and from files in the install folder is untrusted: manifest / plan / journal paths go
  through `extup_rel_ok`; download URLs must be the repository's release URLs; every downloaded file is verified by
  SHA-256 before it's staged and again before it's swapped in.
- Never touch a file in the install folder the release doesn't list (user files live there in portable mode);
  removals only of files a previous update installed and nobody modified.
- Nothing app-specific: no app names, paths, env vars beyond `EXTUPDATE_RELAUNCH` (the relaunch handshake).

## Build

- `simpbuild` + `clang-cl` + `lld-link` (no vcvars): `simpbuild build -c release` (or `simpbuild build` for debug).
  Static CRT (`/MT` / `/MTd`). Keep both debug and release builds warning-free.
- Tests: `build\sb-release\extupdate-tests.exe [filter...] [-v] [-k]` (or `build\sb-debug\extupdate-tests.exe`). Must
  pass before committing. They run a local HTTP server on 127.0.0.1, write only under their temp folder and use
  `tar.exe` (System32) to make zips. `EXTUPDATE_NET_TESTS=1` adds tests against the real GitHub (api.github.com is
  limited to 60 requests / hour / IP).
