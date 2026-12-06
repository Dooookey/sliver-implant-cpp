# ===========================================================================
# SliverTargetDetect.cmake
#
# Describes the build in one place: host, target, ABI, whether it is a cross
# build, and a slug that is safe to use in directory names. Everything else in
# the build (toolchain choice, artifact naming, the server's target table) reads
# these instead of re-deriving them with its own if-chain.
#
# Derived from cmake-matrix/cmake/DetectTarget.cmake; the classification rules
# are the same, the comments say why each rule exists.
#
# Outputs (all in the caller's scope, called from the top-level CMakeLists):
#   SLIVER_HOST_OS      Windows | Linux | Darwin
#   SLIVER_HOST_ARCH    x64 | arm64 | x86
#   SLIVER_TGT_OS       windows | linux | other
#   SLIVER_TGT_ARCH     x64 | arm64 | x86
#   SLIVER_TGT_ABI      msvc | clangcl | mingw | gnu | musl | unknown
#   SLIVER_TGT_SLUG     <os>-<arch>-<abi>-<compiler>   (unique per channel)
#   SLIVER_IS_CROSS     ON | OFF
# ===========================================================================

# ---- host ------------------------------------------------------------------
# WIN32 describes the target, not the host: in a cross build it is false even when we run on
# Windows. The host has to come from CMAKE_HOST_SYSTEM_NAME or the log claims the wrong machine.
string(TOLOWER "${CMAKE_HOST_SYSTEM_NAME}" _sliver_host_os_lc)
if(_sliver_host_os_lc STREQUAL "windows")
  set(SLIVER_HOST_OS "Windows")
elseif(_sliver_host_os_lc STREQUAL "darwin")
  set(SLIVER_HOST_OS "Darwin")
else()
  set(SLIVER_HOST_OS "Linux")
endif()

if(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64)$")
  set(SLIVER_HOST_ARCH "x64")
elseif(CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
  set(SLIVER_HOST_ARCH "arm64")
else()
  set(SLIVER_HOST_ARCH "x86")
endif()

# ---- target OS -------------------------------------------------------------
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  set(SLIVER_TGT_OS "windows")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(SLIVER_TGT_OS "linux")
else()
  string(TOLOWER "${CMAKE_SYSTEM_NAME}" SLIVER_TGT_OS)
endif()

# ---- target architecture ---------------------------------------------------
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$")
    set(SLIVER_TGT_ARCH "arm64")
  else()
    set(SLIVER_TGT_ARCH "x64")
  endif()
else()
  set(SLIVER_TGT_ARCH "x86")
endif()

# ---- target ABI ------------------------------------------------------------
# clang-cl sets MSVC=1 and CMAKE_C_SIMULATE_ID=MSVC, so MSVC alone cannot tell
# cl.exe from clang-cl - the compiler id has to be consulted as well. Getting
# this wrong makes two different toolchains produce artifacts of the same name.
if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
  set(SLIVER_TGT_ABI "msvc")
elseif(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
  set(SLIVER_TGT_ABI "clangcl")
elseif(MINGW)
  set(SLIVER_TGT_ABI "mingw")
elseif(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  # musl and glibc both look like "GNU/Clang"; the toolchain file is the only
  # reliable signal, so it records itself here.
  if(SLIVER_TGT_LIBC STREQUAL "musl")
    set(SLIVER_TGT_ABI "musl")
  else()
    set(SLIVER_TGT_ABI "gnu")
  endif()
else()
  set(SLIVER_TGT_ABI "unknown")
endif()

# ---- cross? ----------------------------------------------------------------
if(CMAKE_CROSSCOMPILING)
  set(SLIVER_IS_CROSS ON)
else()
  set(SLIVER_IS_CROSS OFF)
endif()

# ---- slug ------------------------------------------------------------------
# The compiler is part of the slug on purpose: msvc and clang-cl share an ABI but
# are different channels, and artifacts with the same name would overwrite each
# other (a trap the reference tree hit before it added the compiler to TGT_SLUG).
string(TOLOWER "${CMAKE_C_COMPILER_ID}" _sliver_cc_id)
# msvc/clangcl already name their compiler; only the generic ABIs need the suffix,
# otherwise the slug reads windows-x64-msvc-msvc.
if(SLIVER_TGT_ABI STREQUAL "msvc" OR SLIVER_TGT_ABI STREQUAL "clangcl")
  set(SLIVER_TGT_SLUG "${SLIVER_TGT_OS}-${SLIVER_TGT_ARCH}-${SLIVER_TGT_ABI}")
else()
  set(SLIVER_TGT_SLUG "${SLIVER_TGT_OS}-${SLIVER_TGT_ARCH}-${SLIVER_TGT_ABI}-${_sliver_cc_id}")
endif()

message(STATUS "sliver target: ${SLIVER_TGT_OS}/${SLIVER_TGT_ARCH} abi=${SLIVER_TGT_ABI} "
               "cross=${SLIVER_IS_CROSS} slug=${SLIVER_TGT_SLUG} (host ${SLIVER_HOST_OS}/${SLIVER_HOST_ARCH})")
