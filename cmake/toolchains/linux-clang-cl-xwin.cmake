# ===========================================================================
# linux-clang-cl-xwin.cmake
# 主机: Linux      目标: Windows (x64 / arm64)        ABI: MSVC
#
# 用 LLVM 的原生交叉能力产出 **MSVC ABI** 的 PE：不需要 Wine，也不需要一台 Windows。
# 微软的 SDK/CRT 头文件与 lib 由 xwin 从微软 CDN 拉取并解包。
# 与 linux-mingw-w64.cmake 的区别只有 ABI：这条路的 .obj/.lib 能与 MSVC 互操作。
#
# 前置：
#   sudo apt install clang lld llvm          # 需要 clang-cl / lld-link / llvm-lib / llvm-rc
#   xwin --accept-license --sdk-version 10.0.26100.0 splat --output ~/xwin
#
# 用法：
#   cmake -S . -B <build> -G Ninja \
#         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-clang-cl-xwin.cmake \
#         -DSLIVER_TARGET_ARCH=amd64|arm64 \
#         -DSLIVER_XWIN_ROOT=$HOME/xwin
#
# 改编自 cmake-matrix/cmake/toolchains/linux-clang-cl-xwin.cmake；改动是 SLIVER_* 变量、
# 默认从 $HOME/xwin 取值（xwin 的默认 splat 位置）、以及三条预检。
# ===========================================================================

if(NOT UNIX OR APPLE)
  message(FATAL_ERROR "linux-clang-cl-xwin.cmake requires a Linux host.")
endif()

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0)
set(SLIVER_TGT_LIBC "msvc")

set(SLIVER_TARGET_ARCH "amd64" CACHE STRING "amd64 | arm64")
set_property(CACHE SLIVER_TARGET_ARCH PROPERTY STRINGS amd64 arm64)

if(SLIVER_TARGET_ARCH STREQUAL "arm64")
  set(CMAKE_SYSTEM_PROCESSOR ARM64)
  set(_sliver_triple aarch64-pc-windows-msvc)
  set(_sliver_arch_dir arm64)
elseif(SLIVER_TARGET_ARCH STREQUAL "amd64")
  set(CMAKE_SYSTEM_PROCESSOR AMD64)
  set(_sliver_triple x86_64-pc-windows-msvc)
  set(_sliver_arch_dir x86_64)
else()
  message(FATAL_ERROR "SLIVER_TARGET_ARCH='${SLIVER_TARGET_ARCH}' is not supported (amd64 | arm64)")
endif()

# Default to where `xwin splat` puts things when no --output is given.
if(NOT DEFINED SLIVER_XWIN_ROOT OR SLIVER_XWIN_ROOT STREQUAL "")
  if(DEFINED ENV{XWIN_ROOT} AND NOT "$ENV{XWIN_ROOT}" STREQUAL "")
    set(SLIVER_XWIN_ROOT "$ENV{XWIN_ROOT}")
  else()
    set(SLIVER_XWIN_ROOT "$ENV{HOME}/xwin")
  endif()
endif()
set(SLIVER_XWIN_ROOT "${SLIVER_XWIN_ROOT}" CACHE PATH "xwin splat output directory")

# try_compile starts a child project with its own cache, so -D values from the outer configure are
# invisible there. Without this the toolchain aborts with "xwin data missing" right after the compiler
# was identified successfully - the exact trap the reference tree records.
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES SLIVER_XWIN_ROOT SLIVER_TARGET_ARCH)

if(NOT EXISTS "${SLIVER_XWIN_ROOT}/crt/include")
  message(FATAL_ERROR
    "xwin data missing: ${SLIVER_XWIN_ROOT}/crt/include\n"
    "  install: cargo install xwin (or use the musl prebuilt)\n"
    "  splat:   xwin --accept-license --sdk-version 10.0.26100.0 splat --output ${SLIVER_XWIN_ROOT}\n"
    "  note:    stdio.h lives under sdk/include/ucrt, not crt/include")
endif()

foreach(_tool clang-cl lld-link llvm-lib llvm-rc)
  find_program(_sliver_${_tool} NAMES ${_tool})
  if(NOT _sliver_${_tool})
    message(FATAL_ERROR
      "${_tool} not found - this channel needs the LLVM tools.\n"
      "  install: sudo apt install clang lld llvm\n"
      "  note:    Ubuntu's clang package ships clang but not always a clang-cl executable;\n"
      "           ln -sf \"$(command -v clang)\" ~/bin/clang-cl")
  endif()
endforeach()

set(CMAKE_C_COMPILER   "${_sliver_clang-cl}")
set(CMAKE_CXX_COMPILER "${_sliver_clang-cl}")
set(CMAKE_LINKER       "${_sliver_lld-link}")
set(CMAKE_AR           "${_sliver_llvm-lib}")
set(CMAKE_RC_COMPILER  "${_sliver_llvm-rc}")

set(CMAKE_C_COMPILER_TARGET   ${_sliver_triple})
set(CMAKE_CXX_COMPILER_TARGET ${_sliver_triple})

set(_sliver_includes
  -imsvc "${SLIVER_XWIN_ROOT}/crt/include"
  -imsvc "${SLIVER_XWIN_ROOT}/sdk/include/ucrt"
  -imsvc "${SLIVER_XWIN_ROOT}/sdk/include/um"
  -imsvc "${SLIVER_XWIN_ROOT}/sdk/include/shared"
  -imsvc "${SLIVER_XWIN_ROOT}/sdk/include/winrt")
string(JOIN " " _sliver_inc_str ${_sliver_includes})

set(CMAKE_C_FLAGS_INIT   "--target=${_sliver_triple} ${_sliver_inc_str}")
set(CMAKE_CXX_FLAGS_INIT "--target=${_sliver_triple} ${_sliver_inc_str}")

set(_sliver_libs
  "/libpath:${SLIVER_XWIN_ROOT}/crt/lib/${_sliver_arch_dir}"
  "/libpath:${SLIVER_XWIN_ROOT}/sdk/lib/ucrt/${_sliver_arch_dir}"
  "/libpath:${SLIVER_XWIN_ROOT}/sdk/lib/um/${_sliver_arch_dir}")
string(JOIN " " _sliver_lib_str ${_sliver_libs})

set(CMAKE_EXE_LINKER_FLAGS_INIT    "${_sliver_lib_str}")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "${_sliver_lib_str}")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "${_sliver_lib_str}")

# llvm-rc needs the include paths spelled out to handle #include <winver.h>.
set(CMAKE_RC_FLAGS "${CMAKE_RC_FLAGS} -I ${SLIVER_XWIN_ROOT}/sdk/include/um -I ${SLIVER_XWIN_ROOT}/sdk/include/shared")

# xwin ships Release CRT only, so a Debug try_compile would look for msvcrtd.lib and fail.
set(CMAKE_TRY_COMPILE_CONFIGURATION Release)

set(CMAKE_FIND_ROOT_PATH "${SLIVER_XWIN_ROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

message(STATUS "sliver toolchain: linux -> windows (${_sliver_triple}) via clang-cl + xwin (${SLIVER_XWIN_ROOT})")
