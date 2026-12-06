# vendor/cmake-matrix

Sources copied verbatim from `D:\dev\CMake\cmake-matrix\cmake` (the reference cross-platform
matrix). **Nothing here is included by our CMakeLists yet** - these are reference material for the
adaptation work in `docs/refactor/71-plan-build-pipeline.md`.

## Why vendored instead of wired

Each file needs adaptation before it can be used here, and an unused file wired into the build is just
dead code plus risk. The zig channel is the proof: it needed three fixes before it produced anything:

1. the target triple has to travel in `CFLAGS` (`-target`), not `set(ENV{...})` - environment does not
   survive into `cmake --build`;
2. the wrapper must be **generated into the build tree** with zig's absolute path baked in - a generic
   wrapper that looks up zig through the environment fails with `'zig' is not recognized`;
3. zig's cache and temp must be redirected into the build tree - the default `%LOCALAPPDATA%` location
   is denied to child processes on the affected host (`unable to create compilation: AccessDenied`, and
   at link time `unable to make temporary file: Permission denied`).

Additional pitfall recorded while doing this: `try_compile` runs in a child project with its own
cache, so `-D` values are invisible there unless listed in `CMAKE_TRY_COMPILE_PLATFORM_VARIABLES`.
Without that the toolchain aborts with "zig not found" on the second pass even though the path was
supplied on the command line.

## Inventory

| File | Purpose | Adaptation needed |
|---|---|---|
| `DetectTarget.cmake` | unified `TGT_OS/ARCH/ABI/SLUG/TRIPLE/IS_CROSS` | rename `CM_*` -> `SLIVER_*` where it collides with our options |
| `CompilerFlags.cmake` | per-compiler/ABI flags | depends on `CM_CRT_MODE`; we build with the system CRT |
| `CompilerPreflight.cmake` | tool existence checks with readable errors | none, ready to wire |
| `ArtifactMetadata.cmake` | VERSIONINFO / manifest / timestamps | needs `res/version.rc.in` + `res/app.manifest` |
| `toolchains/*.cmake` (7) | aarch64, mingw-w64, clang-cl-xwin, msvc-wine, clang-cl, mingw, msvc-ninja | verify each against our source layout |
| `scripts/zig-*.cmd` | reference wrappers | superseded by the generated wrappers in `windows-zig-linux.cmake` |

## Verified so far

`cmake/toolchains/windows-zig-linux.cmake` (not this directory) builds
`ELF 64-bit LSB executable, x86-64, dynamically linked, stripped` from a Windows host, and the
existing Windows suite still passes (ctest 15/15).
