# SliverOptions.cmake - all cache options and derived defaults.

set(IMPLANT_FORMAT "exe" CACHE STRING "Artifact format: exe | shared")
set_property(CACHE IMPLANT_FORMAT PROPERTY STRINGS exe shared)

set(SLIVER_CONFIG_JSON "${CMAKE_CURRENT_LIST_DIR}/../config/dev.json"
    CACHE FILEPATH "Path to the implant configuration JSON produced by the server")

option(IMPLANT_DEBUG_LOG   "Compile in debug logging (replaces {{if .Config.Debug}})" OFF)
option(IMPLANT_GUI         "Windows GUI subsystem (equivalent of -H=windowsgui)"    OFF)
option(IMPLANT_WERROR      "Treat warnings as errors"                               OFF)
# LTO stays OFF by default: whole-program optimisation (/GL + /LTCG) on a C
# implant that links the vendored mbedTLS has produced artifacts that link but
# never connect (no transport symbols). Size is not worth that failure mode;
# enable it explicitly only after re-running the full harness.
option(IMPLANT_LTO         "Enable link time optimisation (size)"                   OFF)
# Capability gates (v0.22). These do not change behaviour on their own: they exist so the
# heavy features scheduled in docs/refactor/48-plan-capabilities.md can be compiled in
# without pushing the default artifact over its size budget.
#
#   SLIVER_ENABLE_WASM_EXT    WASM runtime for Sliver extensions
#
# Both default OFF: the default build must keep fitting 700,000 bytes (size gate), while a
# build with either enabled is measured and budgeted separately by tests/scripts/size-report.ps1.
option(SLIVER_ENABLE_WASM_EXT   "WASM runtime for Sliver extensions"          OFF)
option(IMPLANT_STRIP       "Strip symbols and section garbage (size)"               ON)
option(IMPLANT_STATIC_CRT  "Link the C runtime statically (/MT, -static-libgcc)"    ON)
option(IMPLANT_STATIC_LINK "Fully static ELF link (-static); exe only"              ON)

# HTTP C2 session encoder. AUTO resolves at run time (base64 -> hex -> base32 ->
# nop, i.e. the first codec the injected configuration carries an id for); any
# other value pins that codec, which is how the offline encoder regression drives
# base64/hex/base32/gzip against the listener stub one codec at a time.
set(SLIVER_HTTP_ENCODER "AUTO" CACHE STRING "HTTP session encoder: AUTO|NOP|BASE64|HEX|BASE32|GZIP")
set_property(CACHE SLIVER_HTTP_ENCODER PROPERTY STRINGS AUTO NOP BASE64 HEX BASE32 GZIP)

# Platform implementation directory (platform/<dir>/thread.c).
# A cache variable so a build can be pointed at a different implementation, with a value
# check: a typo used to silently produce an implant with no platform sources at all.
if(WIN32)
  set(SLIVER_PLATFORM_DIR_DEFAULT "win32")
else()
  set(SLIVER_PLATFORM_DIR_DEFAULT "posix")
endif()
set(SLIVER_PLATFORM_DIR "${SLIVER_PLATFORM_DIR_DEFAULT}" CACHE STRING
    "Platform implementation directory: win32 or posix")
set_property(CACHE SLIVER_PLATFORM_DIR PROPERTY STRINGS win32 posix)
if(NOT SLIVER_PLATFORM_DIR STREQUAL "win32" AND NOT SLIVER_PLATFORM_DIR STREQUAL "posix")
  message(FATAL_ERROR
    "SLIVER_PLATFORM_DIR='${SLIVER_PLATFORM_DIR}' is not a platform implementation "
    "(expected 'win32' or 'posix')")
endif()
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/${SLIVER_PLATFORM_DIR}/thread.c")
  message(FATAL_ERROR
    "SLIVER_PLATFORM_DIR='${SLIVER_PLATFORM_DIR}' has no src/platform/<dir>/thread.c")
endif()

# --- static runtime -------------------------------------------------------
if(IMPLANT_STATIC_CRT)
  if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded" CACHE STRING "" FORCE)
  endif()
  if(MINGW)
    add_link_options("-static-libgcc" "-static-libstdc++")
  endif()
endif()

# --- size first -----------------------------------------------------------
if(MSVC)
  # clang-cl also sets MSVC=1, so this branch is entered by two different compilers. They accept
  # mostly the same flags but not all of them: /pathmap:from=to is rejected by clang-cl (it treats it
  # as an input file, "no such file or directory: '/pathmap:...'"), and /GL is LTO only under MSVC.
  set(_sliver_is_real_msvc FALSE)
  if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
    set(_sliver_is_real_msvc TRUE)
  endif()

  add_compile_options("/Gy" "/Gw")
  # MSVC 17.10+ enables CFG by default; Donut-mapped images (migrate) must not be CFG-instrumented.
  add_compile_options("/guard:cf-")
  add_link_options("/OPT:REF" "/OPT:ICF")

  # Reproducibility: /Brepro replaces the PE header timestamp with a hash of the inputs, which is the
  # single largest source of "same source, different bytes".
  #
  # Link side: unconditional. It only affects the image header.
  # Compile side: only when symbols are dropped. On a /Zi (debug) build the compiler-side switch
  # collides with the shared PDB and the build dies with
  #   error C1090: PDB API call failed, error code 3
  # reproduced on mbedtls with IMPLANT_DEBUG_LOG=1. Release builds still get it, so the reproducible
  # guarantee is unaffected - debug builds are not the artifacts anyone compares byte for byte.
  add_link_options("/Brepro")

  if(IMPLANT_LTO)
    if(_sliver_is_real_msvc)
      add_compile_options("/GL")
      add_link_options("/LTCG")
    else()
      add_compile_options("-flto")
      add_link_options("-flto")
    endif()
  endif()

  if(IMPLANT_STRIP)
    # /DEBUG:NONE strips the debug directory; in a Debug configuration that would delete the reason the
    # configuration exists. Guarded by config rather than by the option alone, for the same reason the pathmap
    # flags are: --build-type=debug must produce a debuggable artifact even though IMPLANT_STRIP defaults ON.
    add_link_options("$<$<NOT:$<CONFIG:Debug>>:/DEBUG:NONE>")
    # Path scrubbing and compile-side determinism rewrite the PDB path, which is fatal for a build that
    # still produces PDBs: "error C1090: PDB API call failed, error code 3: src\build\...pdb".
    #
    # The config has to decide, not the option alone: with a multi-config generator (Visual Studio)
    # CMAKE_BUILD_TYPE is empty at configure time, so a plain if() cannot tell a debug build from a
    # release one - and `generate-cpp --debug` produces exactly that case. Generator expressions see the
    # configuration being built, so the flags land only where symbols are actually dropped.
    set(_sliver_repro "$<$<NOT:$<CONFIG:Debug>>:")
    if(_sliver_is_real_msvc)
      add_compile_options(
        "$<$<NOT:$<CONFIG:Debug>>:/experimental:deterministic>"
        "$<$<NOT:$<CONFIG:Debug>>:/pathmap:${CMAKE_SOURCE_DIR}=/src>"
        "$<$<NOT:$<CONFIG:Debug>>:/Brepro>")
    else()
      add_compile_options("$<$<NOT:$<CONFIG:Debug>>:-ffile-prefix-map=${CMAKE_SOURCE_DIR}=/src>")
    endif()
    unset(_sliver_repro)
  endif()
else()
  add_compile_options("-ffunction-sections" "-fdata-sections")
  add_link_options("-Wl,--gc-sections")

  # MinGW writes a timestamp into the PE header; --no-insert-timestamp is the documented way to make
  # two identical builds produce identical bytes. It has no effect on ELF, so it is guarded by the
  # target OS rather than by the compiler.
  # WIN32, not SLIVER_TGT_OS: SliverOptions is included before SliverTargetDetect, so the latter is
  # still empty here. WIN32 comes from CMAKE_SYSTEM_NAME, which the toolchain file has already set -
  # including for cross builds, which is exactly the case that needs this flag.
  if(WIN32)
    add_link_options("-Wl,--no-insert-timestamp")
  endif()

  # Absolute paths end up in the artifact through __FILE__ and assertion strings; mapping them to a
  # fixed prefix keeps two builds on different checkouts comparable. Debug is excluded for the same
  # reason as the MSVC pathmap above: it rewrites paths the debug info still needs.
  add_compile_options("$<$<NOT:$<CONFIG:Debug>>:-ffile-prefix-map=${CMAKE_SOURCE_DIR}=/src>")
  # A shared library must stay dynamic; a standalone implant must not depend on
  # the target's glibc version, so link it statically.
  if(IMPLANT_STATIC_LINK AND IMPLANT_FORMAT STREQUAL "exe")
    add_link_options("-static")
  endif()
  if(IMPLANT_LTO)
    add_compile_options("-flto")
    add_link_options("-flto")
  endif()
  if(IMPLANT_STRIP)
    add_link_options("-s")
  endif()
  add_compile_options("-ffile-prefix-map=${CMAKE_SOURCE_DIR}=/src")
endif()

if(IMPLANT_DEBUG_LOG)
  add_compile_definitions(SLIVER_DEBUG_LOG=1)
else()
  add_compile_definitions(SLIVER_RELEASE=1)
endif()
