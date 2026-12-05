# wasm3 (vendored)

- Upstream: https://github.com/wasm3/wasm3
- Version: v0.5.0 (tag), cloned 2026-12-05
- License: MIT (see LICENSE)

Only source/ is vendored, and only the **core interpreter**: the API bindings are
deliberately left out.

| excluded | why |
|---|---|
| m3_api_wasi.c / m3_api_uvwasi.c | pull in POSIX headers (sys/types.h, cntl.h) and write to real file descriptors; the implant needs stdout to land in the RPC reply buffer, so it ships its own WASI shim (src/ext/wasi_shim.c) |
| m3_api_libc.c, m3_api_tracer.c, m3_api_meta_wasi.c | debug/CLI conveniences, not used by the implant |

Compiled only when SLIVER_ENABLE_WASM_EXT=ON (see CMakeLists.txt).
