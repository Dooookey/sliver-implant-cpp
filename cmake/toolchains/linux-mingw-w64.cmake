# ===========================================================================
# linux-mingw-w64.cmake
# 主机: Linux      目标: Windows (x64 / x86 / arm64)       ABI: MinGW
#
# 用发行版的 mingw-w64 交叉工具链产出 Windows PE。这是"Linux 主机出 Windows 包"
# 最轻的一条路（一个 apt 包），代价是 ABI 为 MinGW 而不是 MSVC——
# MinGW 与 MSVC 的 .obj 不能混链，选之前要想清楚。
#
# 前置：sudo apt install mingw-w64
# 用法：cmake -S . -B <build> -G Ninja \
#             -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-mingw-w64.cmake \
#             -DSLIVER_TARGET_ARCH=amd64|x86|arm64
#
# 改编自 cmake-matrix/cmake/toolchains/linux-mingw-w64.cmake；改动是
# SLIVER_* 变量名、工具存在性预检（缺工具时给出安装命令而不是让 CMake 崩），
# 以及把 SLIVER_TGT_LIBC 记下来供 SliverTargetDetect 区分 ABI。
# ===========================================================================

if(NOT UNIX OR APPLE)
  message(FATAL_ERROR
    "linux-mingw-w64.cmake is for a Linux host producing Windows binaries. "
    "On Windows use the MSVC or clang-cl generator; on macOS there is no tested channel.")
endif()

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0)
set(SLIVER_TGT_LIBC "mingw")

set(SLIVER_TARGET_ARCH "amd64" CACHE STRING "amd64 | x86 | arm64")
set_property(CACHE SLIVER_TARGET_ARCH PROPERTY STRINGS amd64 x86 arm64)

if(SLIVER_TARGET_ARCH STREQUAL "arm64")
  set(_sliver_mingw_prefix aarch64-w64-mingw32)
  set(CMAKE_SYSTEM_PROCESSOR ARM64)
elseif(SLIVER_TARGET_ARCH STREQUAL "x86")
  set(_sliver_mingw_prefix i686-w64-mingw32)
  set(CMAKE_SYSTEM_PROCESSOR x86)
elseif(SLIVER_TARGET_ARCH STREQUAL "amd64")
  set(_sliver_mingw_prefix x86_64-w64-mingw32)
  set(CMAKE_SYSTEM_PROCESSOR AMD64)
else()
  message(FATAL_ERROR "SLIVER_TARGET_ARCH='${SLIVER_TARGET_ARCH}' is not supported (amd64 | x86 | arm64)")
endif()

# Fail here with an install hint instead of letting CMake discover the missing
# compiler in the middle of a try_compile.
find_program(_sliver_mingw_cc NAMES "${_sliver_mingw_prefix}-gcc")
if(NOT _sliver_mingw_cc)
  message(FATAL_ERROR
    "mingw-w64 toolchain for ${SLIVER_TARGET_ARCH} not found (${_sliver_mingw_prefix}-gcc).\n"
    "  install: sudo apt install mingw-w64\n"
    "  note:    aarch64-w64-mingw32 packages are separate on some distributions.")
endif()

set(CMAKE_C_COMPILER   "${_sliver_mingw_prefix}-gcc")
set(CMAKE_CXX_COMPILER "${_sliver_mingw_prefix}-g++")
set(CMAKE_RC_COMPILER  "${_sliver_mingw_prefix}-windres")
set(CMAKE_AR           "${_sliver_mingw_prefix}-ar")
set(CMAKE_RANLIB       "${_sliver_mingw_prefix}-ranlib")
set(CMAKE_STRIP        "${_sliver_mingw_prefix}-strip")

set(CMAKE_FIND_ROOT_PATH "/usr/${_sliver_mingw_prefix}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# A cross build cannot run its own binaries; keep the compiler check compile-only.
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

# Running ctest needs wine, which is optional: the build itself never needs it.
option(SLIVER_USE_WINE_EMULATOR "Run cross-built Windows tests through wine" OFF)
if(SLIVER_USE_WINE_EMULATOR)
  set(CMAKE_CROSSCOMPILING_EMULATOR wine)
endif()

message(STATUS "sliver toolchain: linux -> windows (${_sliver_mingw_prefix}) via MinGW")
