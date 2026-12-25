add_executable(test_config unit/test_config.c)
target_link_libraries(test_config PRIVATE sliver_core)
sliver_apply_warnings(test_config)
add_test(NAME config_self_check COMMAND test_config)

# These do not need the crypto build: keep them outside the IMPLANT_CRYPTO gate so a
# no-crypto configuration still runs them.

add_executable(test_grep unit/test_grep.c)
target_link_libraries(test_grep PRIVATE sliver_core)
sliver_apply_warnings(test_grep)
add_test(NAME grep_rpc COMMAND test_grep)

add_executable(test_wg unit/test_wg.c)
target_link_libraries(test_wg PRIVATE sliver_core)
sliver_apply_warnings(test_wg)
add_test(NAME wg_bootstrap COMMAND test_wg)

add_executable(test_wire unit/test_wire.c)
target_link_libraries(test_wire PRIVATE sliver_core)
if(MSVC)
  target_compile_definitions(test_wire PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
sliver_apply_warnings(test_wire)
add_test(NAME wire_vectors COMMAND test_wire)

add_executable(test_platform unit/test_platform.c)
target_link_libraries(test_platform PRIVATE sliver_core)
sliver_apply_warnings(test_platform)
add_test(NAME platform_units COMMAND test_platform)

# The PTY carrier (ConPTY / /dev/ptmx) is exercised end to end by this, so a
# terminal that spawns but never echoes - or ignores a resize - fails here
# instead of only showing up as a broken `shell --pty` on the operator's side.
add_executable(test_pty unit/test_pty.c)
target_link_libraries(test_pty PRIVATE sliver_core)
sliver_apply_warnings(test_pty)
add_test(NAME pty_units COMMAND test_pty)

# The shell command's PTY wiring: ShellReq{EnablePTY} -> terminal -> TunnelData ->
# ShellResizeReq -> MsgTunnelClose, driven through the real handlers. A console
# cannot prove this on its own (the Windows client never asks for a PTY, and a Linux
# console without a terminal aborts before forwarding a keystroke).
add_executable(test_shell_pty unit/test_shell_pty.c)
target_link_libraries(test_shell_pty PRIVATE sliver_core)
sliver_apply_warnings(test_shell_pty)
add_test(NAME shell_pty_wiring COMMAND test_shell_pty)

if(IMPLANT_CRYPTO)
  add_executable(test_crypto unit/test_crypto.c)
  target_link_libraries(test_crypto PRIVATE sliver_core)
  # sscanf in the hex helper is fine here; keep MSVC quiet.
  if(MSVC)
    target_compile_definitions(test_crypto PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  sliver_apply_warnings(test_crypto)
  add_test(NAME crypto_kat COMMAND test_crypto)

  # WireGuard Noise_IK initiator (stage B): BLAKE2s + handshake + transport vectors from Go.
  add_executable(test_wg_noise unit/test_wg_noise.c)
  target_link_libraries(test_wg_noise PRIVATE sliver_core)
  sliver_apply_warnings(test_wg_noise)
  add_test(NAME wg_noise COMMAND test_wg_noise)
  # WireGuard device over UDP (stage C part 1); ctest runs the SKIP path, the live
  # round trip uses tests/wgstub/run_wg_device_test.sh with the Go responder stub.
  add_executable(test_wg_device unit/test_wg_device.c)
  target_link_libraries(test_wg_device PRIVATE sliver_core)
  sliver_apply_warnings(test_wg_device)
  add_test(NAME wg_device COMMAND test_wg_device)
  # Manual diagnostics harness for the wg:// bootstrap (needs a running server wg listener).
  add_executable(test_wg_bootstrap unit/test_wg_bootstrap.c)
  target_link_libraries(test_wg_bootstrap PRIVATE sliver_core)
  sliver_apply_warnings(test_wg_bootstrap)

  add_executable(test_tar unit/test_tar.c)
target_link_libraries(test_tar PRIVATE sliver_core)
sliver_apply_warnings(test_tar)

add_executable(test_gzip unit/test_gzip.c)
  target_link_libraries(test_gzip PRIVATE sliver_core)
  target_compile_definitions(test_gzip PRIVATE
    SLIVER_GZIP_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/../build")
  sliver_apply_warnings(test_gzip)
  add_test(NAME gzip_roundtrip COMMAND test_gzip)

  add_executable(test_cipher unit/test_cipher.c)
  target_link_libraries(test_cipher PRIVATE sliver_core)
  target_compile_definitions(test_cipher PRIVATE
    SLIVER_CIPHER_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/../build")
  sliver_apply_warnings(test_cipher)
  add_test(NAME cipher_frame COMMAND test_cipher)

  add_executable(test_age_keyex unit/test_age_keyex.c)
  target_link_libraries(test_age_keyex PRIVATE sliver_core)
  target_compile_definitions(test_age_keyex PRIVATE
    SLIVER_KEYEX_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/../build")
  sliver_apply_warnings(test_age_keyex)
  add_test(NAME age_keyex COMMAND test_age_keyex)

  add_executable(test_encoders unit/test_encoders.c)
  target_link_libraries(test_encoders PRIVATE sliver_crypto sliver_core)
  target_compile_definitions(test_encoders PRIVATE
    SLIVER_ENCODER_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/../build")
  sliver_apply_warnings(test_encoders)
  add_test(NAME encoders COMMAND test_encoders)

  # (platform units)
  # Platform layer pure helpers: path normalisation, environment block, resolver list.  # The beacon result queue's backpressure contract lives in the artifact itself
  # (it needs the real queue, the real platform condition variable and the real
  # thread wrapper), so run the implant binary in selftest mode.
  if(TARGET implant)
    add_test(NAME beacon_queue COMMAND implant --beacon-queue-selftest)
  endif()
endif()
add_executable(test_refcount unit/test_refcount.c)
target_link_libraries(test_refcount PRIVATE sliver_core)
add_test(NAME refcount_units COMMAND test_refcount)
add_executable(test_rpc_table unit/test_rpc_table.c)
target_link_libraries(test_rpc_table PRIVATE sliver_core)
add_test(NAME rpc_table COMMAND test_rpc_table)
add_executable(test_proto_reject unit/test_proto_reject.c)
target_link_libraries(test_proto_reject PRIVATE sliver_core)
add_test(NAME proto_reject COMMAND test_proto_reject)
add_executable(test_reconnect unit/test_reconnect.c)
target_link_libraries(test_reconnect PRIVATE sliver_core)
add_test(NAME reconnect_backoff COMMAND test_reconnect)
# Keep every test binary in <build>/bin regardless of generator or build type: on a
# single-config POSIX build with no CMAKE_BUILD_TYPE the $<CONFIG> in the global output
# directory resolves to "Development", and ctest then cannot find the executable
# ("Not Run") even though it was built.
foreach(_test_target test_config test_crypto test_wire test_gzip test_tar test_cipher
                     test_age_keyex test_encoders test_platform test_pty test_shell_pty
                     test_beacon_queue test_refcount test_rpc_table test_proto_reject
                     test_reconnect test_yamux)
  if(TARGET ${_test_target})
    set_target_properties(${_test_target} PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
      RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/bin"
      RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin"
      RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_BINARY_DIR}/bin"
      RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${CMAKE_BINARY_DIR}/bin")
  endif()
endforeach()
# yamux had no tests because everything went through TLS; it now runs over an in-memory
# transport (tests/unit/fake_transport.c) so a full open/data/ack/FIN conversation and the
# failure modes (-2 "nothing yet", partial writes, peer close) are reproducible.
add_executable(test_yamux unit/test_yamux.c unit/fake_transport.c)
target_link_libraries(test_yamux PRIVATE sliver_core)
sliver_apply_warnings(test_yamux)
add_test(NAME yamux_units COMMAND test_yamux)
# v0.23 A3: the extension runner is only meaningful with the wasm gate on.
if(SLIVER_ENABLE_WASM_EXT)
  add_executable(test_ext unit/test_ext.c)
  target_link_libraries(test_ext PRIVATE sliver_core wasm3_vendor)
  sliver_apply_warnings(test_ext)
  # Run from the repository root so the default fixture path resolves.
  add_test(NAME ext_runner COMMAND test_ext
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fixtures/wasi-hello.wasm"
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fixtures/wasi-cat.wasm"
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fixtures/wasi-write.wasm"
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fixtures/wasi-spin.wasm"
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fixtures/wasi-ls.wasm"
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fixtures/wasi-memfs.wasm")

  # The `wasm` RPC family (register/list/exec/deregister) driven through the real handlers.
  add_executable(test_wasm_rpc unit/test_wasm_rpc.c)
  target_link_libraries(test_wasm_rpc PRIVATE sliver_core wasm3_vendor)
  sliver_apply_warnings(test_wasm_rpc)
  add_test(NAME wasm_rpc COMMAND test_wasm_rpc
    "${CMAKE_CURRENT_LIST_DIR}/../tests/fixtures/wasi-hello.wasm")
endif()

# TaskReq Pid==0 -> LocalTask (execute-shellcode / msf): run a 1-byte `ret` shellcode and, on
# POSIX, a `ud2` shellcode that must be reported as a failure (signal/non-zero exit).
add_executable(test_local_shellcode unit/test_local_shellcode.c)
target_link_libraries(test_local_shellcode PRIVATE sliver_core)
sliver_apply_warnings(test_local_shellcode)
add_test(NAME local_shellcode COMMAND test_local_shellcode)
