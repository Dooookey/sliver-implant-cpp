cmake_minimum_required(VERSION 3.25)

project(sliver_implant
  VERSION 0.1.0
  DESCRIPTION "C/C++ re-implementation of the Sliver implant runtime"
  LANGUAGES C)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")
include(SliverOptions)
# Describe host/target/ABI once; toolchains record SLIVER_TGT_LIBC before this runs.
include(SliverTargetDetect)
include(SliverCompilerPreflight)
include(SliverArtifactMetadata)

include(SliverWarnings)

# --- HTTP session encoder pin ---------------------------------------------
# SLIVER_HTTP_ENCODER pins http_session.c's codec (see cmake/SliverOptions.cmake).
# The C side compares against the sliver_encoder_kind_t ordinal from
# include/sliver/crypto.h, so translate the name here and keep the numbers in one
# place.
string(TOUPPER "${SLIVER_HTTP_ENCODER}" _sliver_http_encoder)
if(_sliver_http_encoder STREQUAL "AUTO")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF -1)
elseif(_sliver_http_encoder STREQUAL "NOP")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 0)
elseif(_sliver_http_encoder STREQUAL "BASE64")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 1)
elseif(_sliver_http_encoder STREQUAL "BASE58")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 2)
elseif(_sliver_http_encoder STREQUAL "BASE32")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 3)
elseif(_sliver_http_encoder STREQUAL "HEX")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 4)
elseif(_sliver_http_encoder STREQUAL "ENGLISH")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 5)
elseif(_sliver_http_encoder STREQUAL "GZIP")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 6)
elseif(_sliver_http_encoder STREQUAL "PNG")
  set(SLIVER_HTTP_SESSION_ENCODER_DEF 7)
else()
  message(FATAL_ERROR
    "SLIVER_HTTP_ENCODER='${SLIVER_HTTP_ENCODER}' is not one of "
    "AUTO|NOP|BASE64|BASE58|BASE32|HEX|ENGLISH|GZIP|PNG")
endif()
message(STATUS "sliver http session encoder: ${_sliver_http_encoder} (${SLIVER_HTTP_SESSION_ENCODER_DEF})")

# --- build mode (session vs beacon) ---------------------------------------
# The mode is baked into the injected configuration (SLIVER_IS_BEACON), and the
# C side already selects the scheduler at compile time. Pruning the unused
# scheduler here is what actually removes its code from the artifact: a static
# library keeps every object the linker is handed. Read the same flag from the
# config JSON so both halves agree.
file(READ "${SLIVER_CONFIG_JSON}" _sliver_cfg_json)
string(JSON _sliver_cfg_beacon ERROR_VARIABLE _sliver_beacon_err GET "${_sliver_cfg_json}" beacon)
if(_sliver_beacon_err OR _sliver_cfg_beacon STREQUAL "")
  set(_sliver_cfg_beacon "false")
endif()
if(_sliver_cfg_beacon)
  set(SLIVER_BUILD_MODE_BEACON 1)
  message(STATUS "sliver build mode: beacon (session scheduler pruned)")
else()
  set(SLIVER_BUILD_MODE_BEACON 0)
  message(STATUS "sliver build mode: session")
endif()

# --- transports actually built into the artifact --------------------------
# Pruning the scheduler barely moves the needle (the linker already drops
# unreferenced code with /OPT:REF), but pruning a whole transport does: the HTTP
# session layer alone is ~1100 lines. The feature flags come from the same
# injected configuration the runtime consults.
foreach(_feat mtls http dns wg pivot)
  string(JSON _feat_${_feat} ERROR_VARIABLE _feat_err GET "${_sliver_cfg_json}" features ${_feat})
  if(_feat_err OR _feat_${_feat} STREQUAL "")
    set(_feat_${_feat} "false")
  endif()
endforeach()
message(STATUS "sliver transports: mtls=${_feat_mtls} http=${_feat_http} dns=${_feat_dns}")


option(IMPLANT_CRYPTO "Build the crypto layer (mbedTLS + monocypher)" ON)

# ---------------------------------------------------------------------------
# Crypto backend: mbedTLS 3.6 (TLS 1.3, SHA-256, HKDF, ChaCha20-Poly1305,
# X25519) with a trimmed configuration, plus monocypher for Ed25519/BLAKE2b.
# ---------------------------------------------------------------------------

if(IMPLANT_CRYPTO)
  set(MBEDTLS_DIR "${CMAKE_CURRENT_LIST_DIR}/third_party/mbedtls")
  if(NOT EXISTS "${MBEDTLS_DIR}/library/ssl_debug_helpers_generated.c")
    message(FATAL_ERROR
      "third_party/mbedtls is missing or incomplete. It must be the official "
      "mbedTLS 3.6.8 release tree (include/ + library/, which ships the "
      "generated sources) so no Python/Perl code generation is required.")
  endif()
  # Compile the vendored mbedTLS directly: its own CMake would run config.py
  # (Python + jsonschema) and driver-wrapper generation (Perl), which a payload
  # build machine should not need. The release tree already contains the
  # generated sources.
  file(GLOB MBEDTLS_SOURCES CONFIGURE_DEPENDS "${MBEDTLS_DIR}/library/*.c")
  # wasm3 (v0.23 A2): the extension runtime, compiled only when the capability gate is on.
# Only the core interpreter is vendored - the WASI bindings that ship with wasm3 write to real
# file descriptors and need POSIX headers, while the implant has to capture stdout into the
# RPC reply. The shim lives in src/ext/wasi_shim.c instead (see third_party/wasm3/VENDOR.md).
if(SLIVER_ENABLE_WASM_EXT)
  set(WASM3_DIR "${CMAKE_CURRENT_LIST_DIR}/third_party/wasm3")
  file(GLOB WASM3_SOURCES CONFIGURE_DEPENDS "${WASM3_DIR}/source/*.c")
  add_library(wasm3_vendor STATIC ${WASM3_SOURCES})
  # The op-budget hook (third_party/wasm3/VENDOR.md) needs the tracing pathway compiled in. It is
  # a property of the vendored library, so it is set here rather than on our targets.
  target_compile_definitions(wasm3_vendor PUBLIC d_m3EnableOpTracing=1 SLIVER_ENABLE_WASM_EXT=1)
  target_include_directories(wasm3_vendor PUBLIC "${WASM3_DIR}/source")
  # third-party code: no project warning policy, same treatment as mbedtls_vendor.
  if(MSVC)
    target_compile_options(wasm3_vendor PRIVATE /W0)
  else()
    target_compile_options(wasm3_vendor PRIVATE -w)
  endif()
  # m3_compile / m3_exec call libm (sqrt/trunc/floor/ceil and the f32 variants). Windows resolves
  # them from the CRT, Unix needs -lm explicitly.
  if(NOT WIN32)
    target_link_libraries(wasm3_vendor PUBLIC m)
  endif()
  message(STATUS "wasm3 vendored from ${WASM3_DIR}/source (${WASM3_SOURCES})")
endif()

add_library(mbedtls_vendor STATIC ${MBEDTLS_SOURCES})
  target_include_directories(mbedtls_vendor
    PUBLIC  "${MBEDTLS_DIR}/include"
    PRIVATE "${MBEDTLS_DIR}/library")
  target_compile_definitions(mbedtls_vendor PRIVATE
    MBEDTLS_CONFIG_FILE="${CMAKE_CURRENT_LIST_DIR}/cmake/sliver_mbedtls_config.h")
  # third-party code: no project warning policy
  if(MSVC)
    target_compile_options(mbedtls_vendor PRIVATE /W0)
  else()
    target_compile_options(mbedtls_vendor PRIVATE -w)
  endif()
  set_target_properties(mbedtls_vendor PROPERTIES POSITION_INDEPENDENT_CODE ON)
  if(WIN32)
    # entropy_poll uses BCryptGenRandom
    target_link_libraries(mbedtls_vendor PUBLIC bcrypt)
  endif()

  add_library(sliver_crypto STATIC
    src/crypto/crypto_mbedtls.c
    src/crypto/blake2s.c
    src/crypto/ed25519_blake2b.c
    src/crypto/bech32.c
    src/crypto/age.c
    src/crypto/minisign.c
    src/crypto/gzip.c
    src/crypto/cipher.c
    src/crypto/age_keyex.c
    src/crypto/encoders.c
    third_party/monocypher/monocypher.c
    third_party/ed25519/add_scalar.c
    third_party/ed25519/fe.c
    third_party/ed25519/ge.c
    third_party/ed25519/key_exchange.c
    third_party/ed25519/keypair.c
    third_party/ed25519/sc.c
    third_party/ed25519/seed.c
    third_party/ed25519/sha512.c
    third_party/ed25519/sign.c
    third_party/ed25519/verify.c
  )
  target_include_directories(sliver_crypto
    PUBLIC "${CMAKE_CURRENT_LIST_DIR}/include"
    PRIVATE "${CMAKE_CURRENT_LIST_DIR}/third_party/monocypher"
            "${CMAKE_CURRENT_LIST_DIR}/third_party/ed25519")
  target_link_libraries(sliver_crypto PUBLIC mbedtls_vendor)
  set_target_properties(sliver_crypto PROPERTIES POSITION_INDEPENDENT_CODE ON)
  sliver_apply_warnings(sliver_crypto)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
foreach(cfg IN ITEMS DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${cfg} "${CMAKE_BINARY_DIR}/bin")
  set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${cfg} "${CMAKE_BINARY_DIR}/bin")
endforeach()

find_package(Threads REQUIRED)

# ---------------------------------------------------------------------------
# 1) Build-time configuration injection (replaces Go's text/template stage)
# ---------------------------------------------------------------------------
set(SLIVER_GEN_DIR "${CMAKE_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${SLIVER_GEN_DIR}")

# The seed can be supplied by the build driver (which derives it from the injected configuration), so the
# value is known and recordable instead of being a random number that only exists inside this configure run.
# Left unset, behaviour is unchanged: a random seed is generated.
set(SLIVER_BUILD_SEED "" CACHE STRING "build seed; derived from the config digest when driven by cppbuild")
if(SLIVER_BUILD_SEED STREQUAL "")
  string(RANDOM LENGTH 16 ALPHABET 0123456789abcdef SLIVER_BUILD_SEED)
endif()

execute_process(
  COMMAND "${CMAKE_COMMAND}"
          "-DCFG_JSON=${SLIVER_CONFIG_JSON}"
          "-DOUT_DIR=${SLIVER_GEN_DIR}"
          "-DBUILD_SEED=${SLIVER_BUILD_SEED}"
          "-DDEBUG_LOG=${IMPLANT_DEBUG_LOG}"
          -P "${CMAKE_CURRENT_LIST_DIR}/cmake/SliverConfigGen.cmake"
  RESULT_VARIABLE _cfg_result
  OUTPUT_VARIABLE _cfg_out
  ERROR_VARIABLE _cfg_err)
if(NOT _cfg_result EQUAL 0)
  message(FATAL_ERROR "config generation failed:\n${_cfg_out}\n${_cfg_err}")
endif()
message(STATUS "sliver build seed: ${SLIVER_BUILD_SEED}")

# ---------------------------------------------------------------------------
# 2) Core library (protocol/crypto/transport/platform land here in M1+)
# ---------------------------------------------------------------------------
set(SLIVER_CORE_SOURCES
  src/core/config.c
  src/core/runtime.c
  src/core/log.c
  src/core/fileio.c
  src/core/regex.c
  src/core/tar.c
  src/proto/proto.c
  src/proto/dns_proto.c
  src/proto/domain_enc.c
  src/platform/${SLIVER_PLATFORM_DIR}/thread.c
  src/platform/${SLIVER_PLATFORM_DIR}/net.c
  src/platform/${SLIVER_PLATFORM_DIR}/dns.c
  src/platform/${SLIVER_PLATFORM_DIR}/atomic.c
  src/platform/${SLIVER_PLATFORM_DIR}/fs.c
  src/platform/${SLIVER_PLATFORM_DIR}/memfiles.c
  src/platform/${SLIVER_PLATFORM_DIR}/proc.c
  src/platform/${SLIVER_PLATFORM_DIR}/exec.c
  src/platform/${SLIVER_PLATFORM_DIR}/registry.c
  src/platform/${SLIVER_PLATFORM_DIR}/screenshot.c
  src/platform/${SLIVER_PLATFORM_DIR}/privs.c
  src/platform/${SLIVER_PLATFORM_DIR}/services.c
  src/platform/${SLIVER_PLATFORM_DIR}/token.c
  src/platform/${SLIVER_PLATFORM_DIR}/inject.c
  src/platform/${SLIVER_PLATFORM_DIR}/runas.c
  src/platform/${SLIVER_PLATFORM_DIR}/extfiles.c
  src/platform/${SLIVER_PLATFORM_DIR}/extwatch.c
  src/platform/${SLIVER_PLATFORM_DIR}/tempfile.c
  src/platform/${SLIVER_PLATFORM_DIR}/ssh.c
  src/platform/${SLIVER_PLATFORM_DIR}/unsupported.c
  src/platform/${SLIVER_PLATFORM_DIR}/sideload.c
  src/platform/${SLIVER_PLATFORM_DIR}/execasm.c
  src/platform/${SLIVER_PLATFORM_DIR}/migrate.c
  src/platform/${SLIVER_PLATFORM_DIR}/shellhost.c
  src/platform/${SLIVER_PLATFORM_DIR}/pty.c
  src/platform/${SLIVER_PLATFORM_DIR}/osname.c
  src/platform/${SLIVER_PLATFORM_DIR}/dllload.c
)
if(IMPLANT_CRYPTO)
  list(APPEND SLIVER_CORE_SOURCES
    src/transport/refcount.c
  src/transport/tls_client.c
    src/transport/transport.c
    src/transport/channel_mtls.c
    src/transport/channel_http.c
    src/transport/channel.c
    src/transport/channel_dns.c
    src/transport/dns_resolvers.c
    src/transport/channel_wg.c
  src/transport/wg_noise.c
  src/transport/wg_device.c
  src/transport/wg_tcp.c
  src/transport/wg_fwd.c
    src/transport/http_session.c
    src/wire/frame.c
    src/wire/yamux.c
    src/modes/session.c
    src/modes/implant.c
    src/modes/beacon.c
    src/rpc/dispatch.c
    src/modes/shell.c
  src/modes/socks.c
    src/modes/portfwd.c
    src/modes/rportfwd.c)
  # A beacon artifact never runs the session scheduler, so drop it (and vice
  # versa is blocked today: the ctest beacon_queue selftest needs beacon.c in
  # every build). See docs/refactor/25-handoff.md 闂? F2.
  if(SLIVER_BUILD_MODE_BEACON)
    list(REMOVE_ITEM SLIVER_CORE_SOURCES src/modes/session.c)
  endif()
  # Unused transports: their channel and session layers are dead weight in an
  # artifact that can never dial them (the injected config has no such C2).
  if(NOT _feat_http)
    list(REMOVE_ITEM SLIVER_CORE_SOURCES
      src/transport/channel_http.c src/transport/http_session.c)
  endif()
  if(NOT _feat_dns)
    list(REMOVE_ITEM SLIVER_CORE_SOURCES
      src/proto/dns_proto.c src/transport/channel_dns.c)
  endif()
endif()

# v0.23 A3: the extension runner is only compiled when the capability gate is on, so the
# default artifact never pays for the wasm runtime it cannot use. (The matching define comes
# from the capability-gates block further down, which needs the target to exist first.)
if(SLIVER_ENABLE_WASM_EXT)
  list(APPEND SLIVER_CORE_SOURCES src/ext/ext_run.c)
endif()
# v0.28 W1: handlers live next to each other by domain instead of inside dispatch.c.
list(APPEND SLIVER_CORE_SOURCES src/rpc/handlers/ext.c)
list(APPEND SLIVER_CORE_SOURCES src/rpc/handlers/token.c)
list(APPEND SLIVER_CORE_SOURCES src/rpc/registry_rpc.c)
list(APPEND SLIVER_CORE_SOURCES src/rpc/services_rpc.c)
list(APPEND SLIVER_CORE_SOURCES src/rpc/exec_rpc.c)
list(APPEND SLIVER_CORE_SOURCES src/rpc/misc_rpc.c)

add_library(sliver_core STATIC ${SLIVER_CORE_SOURCES} "${SLIVER_GEN_DIR}/implant_secrets.c"
    "${SLIVER_GEN_DIR}/implant_http_c2.c")
target_include_directories(sliver_core
  PUBLIC  "${CMAKE_CURRENT_LIST_DIR}/include"
  PRIVATE "${SLIVER_GEN_DIR}")
target_link_libraries(sliver_core PUBLIC
  $<$<BOOL:${SLIVER_ENABLE_WASM_EXT}>:wasm3_vendor> Threads::Threads)
if(IMPLANT_CRYPTO)
  target_link_libraries(sliver_core PUBLIC sliver_crypto)
endif()
# PIC is required when the SHARED artifact links this static library.
set_target_properties(sliver_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(WIN32)
  target_link_libraries(sliver_core PUBLIC ws2_32 iphlpapi windowscodecs ole32 oleaut32 advapi32 dbghelp)
endif()
sliver_apply_warnings(sliver_core)
sliver_apply_werror(sliver_core)
# v0.22 capability gates: always defined (0/1) so code can use #if uniformly and so the
# built artifact states which features it carries.
# v0.26 W4: the in-process CLR gate is retired. It was carried from v0.22 as a switch that was
# never implemented (no mscoree.h in the SDK; hand-written COM vtables are crash-prone and output
# capture needs process-wide std redirection). Rather than leave an option that changes nothing,
# the define stays a constant 0 so #if users remain valid and the artifact still states the truth.
set(_sliver_clr_def 0)
if(SLIVER_ENABLE_WASM_EXT)
  set(_sliver_wasm_def 1)
else()
  set(_sliver_wasm_def 0)
endif()
target_compile_definitions(sliver_core PUBLIC
  SLIVER_ENABLE_INPROC_CLR=${_sliver_clr_def}
  SLIVER_ENABLE_WASM_EXT=${_sliver_wasm_def})
message(STATUS "capability gates: INPROC_CLR=0 (not implemented, retired in v0.26) WASM_EXT=${_sliver_wasm_def}")
target_compile_definitions(sliver_core PRIVATE _CRT_SECURE_NO_WARNINGS
  SLIVER_BUILD_SEED="${SLIVER_BUILD_SEED}"
  SLIVER_HTTP_SESSION_ENCODER=${SLIVER_HTTP_SESSION_ENCODER_DEF}
  $<$<BOOL:${WIN32}>:_WIN32_WINNT=0x0601;WIN32_LEAN_AND_MEAN;NOMINMAX>)

# ---------------------------------------------------------------------------
# 3) Artifact(s)
# ---------------------------------------------------------------------------
if(IMPLANT_FORMAT STREQUAL "exe")
  # tls/frame/yamux/session/beacon are gated on IMPLANT_CRYPTO. Building an exe
  # without them yields a binary that starts, does nothing and never connects,
  # which cannot be diagnosed from the artifact itself: fail at configure time.
  if(NOT IMPLANT_CRYPTO)
    message(FATAL_ERROR
      "IMPLANT_CRYPTO=OFF cannot produce a runnable exe implant (the TLS/yamux/"
      "session/beacon sources are gated on it). Use -DIMPLANT_CRYPTO=ON (default).")
  endif()
  add_executable(implant src/entry/main.c)
if(MSVC)
  # MSVC 17.10+ may also add CFG at link time; a Donut-mapped image (migrate) must be CFG-free
  # (its pages are not in the process CFG bitmap -> __guard_dispatch_icall fast-fails).
  target_link_options(implant PRIVATE /GUARD:NO)
endif()
  # main.c needs the generated build config (SLIVER_IS_BEACON) to compile the
  # session-only development entry points out of beacon artifacts.
  target_include_directories(implant PRIVATE "${SLIVER_GEN_DIR}")
  if(IMPLANT_CRYPTO)
    target_compile_definitions(implant PRIVATE IMPLANT_CRYPTO_ENABLED=1 _CRT_SECURE_NO_WARNINGS)
  endif()
  target_link_libraries(implant PRIVATE sliver_core)
  sliver_apply_warnings(implant)
  if(WIN32 AND IMPLANT_GUI)
    set_target_properties(implant PROPERTIES WIN32_EXECUTABLE TRUE)
    # GUI subsystem needs WinMain; main.c provides it under this definition.
    target_compile_definitions(implant PRIVATE IMPLANT_GUI_BUILD=1)
  endif()
elseif(IMPLANT_FORMAT STREQUAL "shared")
  add_library(implant SHARED src/entry/dllmain.c)
  target_include_directories(implant PRIVATE "${SLIVER_GEN_DIR}")
  target_link_libraries(implant PRIVATE sliver_core)
  target_compile_definitions(implant PRIVATE IMPLANT_BUILD_DLL=1 _CRT_SECURE_NO_WARNINGS)
  if(IMPLANT_CRYPTO)
    target_compile_definitions(implant PRIVATE IMPLANT_CRYPTO_ENABLED=1)
  endif()
  sliver_apply_warnings(implant)
  set_target_properties(implant PROPERTIES PREFIX "" OUTPUT_NAME "implant")
else()
  message(FATAL_ERROR "unknown IMPLANT_FORMAT='${IMPLANT_FORMAT}'")
endif()

# Metadata is opt-in and applies to whichever implant target the format picked.
sliver_attach_windows_metadata(implant)

# ---------------------------------------------------------------------------
# 4) Tests
# ---------------------------------------------------------------------------
include(CTest)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()

message(STATUS "sliver_implant: format=${IMPLANT_FORMAT} platform=${SLIVER_PLATFORM_DIR} compiler=${CMAKE_C_COMPILER_ID}")



























