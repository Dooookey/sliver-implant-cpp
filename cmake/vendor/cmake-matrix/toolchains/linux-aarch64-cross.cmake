# ===========================================================================
# linux-aarch64-cross.cmake
# 主机: Linux x64          目标: Linux arm64          ABI: gnu
#
# 交叉到 Linux ARM64，用于产出 aarch64 ELF。
# 前置：sudo apt install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
#       sudo apt install qemu-user-static   （需要跑 ctest 时）
# ===========================================================================

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(_cm_prefix aarch64-linux-gnu)

set(CMAKE_C_COMPILER   "${_cm_prefix}-gcc")
set(CMAKE_CXX_COMPILER "${_cm_prefix}-g++")
set(CMAKE_AR           "${_cm_prefix}-ar")
set(CMAKE_RANLIB       "${_cm_prefix}-ranlib")
set(CMAKE_STRIP        "${_cm_prefix}-strip")
set(CMAKE_OBJCOPY      "${_cm_prefix}-objcopy")

set(CMAKE_FIND_ROOT_PATH "/usr/${_cm_prefix}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

if(CM_USE_QEMU_EMULATOR)
  find_program(_cm_qemu NAMES qemu-aarch64-static qemu-aarch64)
  if(_cm_qemu)
    set(CMAKE_CROSSCOMPILING_EMULATOR "${_cm_qemu}" "-L" "/usr/${_cm_prefix}")
  endif()
endif()
