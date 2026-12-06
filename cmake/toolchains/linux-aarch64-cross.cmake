# ===========================================================================
# linux-aarch64-cross.cmake
# 主机: Linux x64      目标: Linux arm64         ABI: gnu (glibc)
#
# Linux 主机上产出 aarch64 ELF。产物不能在本机直接运行——冒烟要靠
# qemu-aarch64-static，或者放到目标机上跑；构建本身不需要模拟器。
#
# 前置：sudo apt install gcc-aarch64-linux-gnu
#       （想在 x64 上跑测试再加 qemu-user-static）
#
# 改编自 cmake-matrix/cmake/toolchains/linux-aarch64-cross.cmake；改动是
# SLIVER_* 变量名、工具预检与更明确的提示。
# ===========================================================================

if(NOT UNIX OR APPLE)
  message(FATAL_ERROR "linux-aarch64-cross.cmake requires a Linux host.")
endif()

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(SLIVER_TGT_LIBC "gnu")

set(SLIVER_AARCH64_PREFIX "aarch64-linux-gnu" CACHE STRING "Cross toolchain prefix")

find_program(_sliver_aarch64_cc NAMES "${SLIVER_AARCH64_PREFIX}-gcc")
if(NOT _sliver_aarch64_cc)
  message(FATAL_ERROR
    "aarch64 cross compiler not found (${SLIVER_AARCH64_PREFIX}-gcc).\n"
    "  install: sudo apt install gcc-aarch64-linux-gnu\n"
    "  note:    to run the resulting binary here you also need qemu-user-static.")
endif()

set(CMAKE_C_COMPILER   "${SLIVER_AARCH64_PREFIX}-gcc")
set(CMAKE_CXX_COMPILER "${SLIVER_AARCH64_PREFIX}-g++")
set(CMAKE_AR           "${SLIVER_AARCH64_PREFIX}-ar")
set(CMAKE_RANLIB       "${SLIVER_AARCH64_PREFIX}-ranlib")
set(CMAKE_STRIP        "${SLIVER_AARCH64_PREFIX}-strip")

set(CMAKE_FIND_ROOT_PATH "/usr/${SLIVER_AARCH64_PREFIX}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

# Optional: run tests through qemu when it is installed. Missing qemu is not an
# error - the artifact is still valid, it just cannot be executed here.
find_program(_sliver_qemu NAMES qemu-aarch64-static qemu-aarch64)
if(_sliver_qemu)
  set(CMAKE_CROSSCOMPILING_EMULATOR "${_sliver_qemu};-L;/usr/${SLIVER_AARCH64_PREFIX}")
  message(STATUS "sliver toolchain: linux -> linux/arm64 via ${SLIVER_AARCH64_PREFIX} (tests run under ${_sliver_qemu})")
else()
  message(STATUS "sliver toolchain: linux -> linux/arm64 via ${SLIVER_AARCH64_PREFIX} (no qemu: build-only)")
endif()
