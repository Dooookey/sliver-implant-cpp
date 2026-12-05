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

## Local patches

1. `source/m3_exec.h` - **op budget hook** (v0.25). With `d_m3EnableOpTracing=1` every dispatched
   op goes through `debugOp`, which calls the host's `sliver_ext_budget_tick()`. Returning 0 from
   the hook aborts the call. The hook is only declared when `SLIVER_ENABLE_WASM_EXT=1`, so a plain
   build of this tree behaves exactly like upstream. `debugOp` is defined in the header because
   `d_m3RetSig` is `static inline` (same as the ops) - each including TU needs its own copy.

   Why not metering: this wasm3 has no instruction-limit API and no `d_m3EnableOpMetering`.
   Why not a thread + terminate: wasm3 is not thread-safe and the runtime would leak.
