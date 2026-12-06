# ===========================================================================
# linux-mingw-w64.cmake
# 主机: Linux              目标: Windows x64          ABI: MinGW
#
# 用 Linux 发行版的 mingw-w64 交叉工具链产出 Windows PE。
# 最轻量、最快的「Linux 出 Windows 包」路径，代价是 ABI 为 MinGW 而非 MSVC。
#
# 前置：sudo apt install mingw-w64
# ===========================================================================

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0)

if(CM_TARGET_ARCH STREQUAL "arm64")
  set(_cm_prefix aarch64-w64-mingw32)
  set(CMAKE_SYSTEM_PROCESSOR ARM64)
elseif(CM_TARGET_ARCH STREQUAL "x86")
  set(_cm_prefix i686-w64-mingw32)
  set(CMAKE_SYSTEM_PROCESSOR x86)
else()
  set(_cm_prefix x86_64-w64-mingw32)
  set(CMAKE_SYSTEM_PROCESSOR AMD64)
endif()

set(CMAKE_C_COMPILER   "${_cm_prefix}-gcc")
set(CMAKE_CXX_COMPILER "${_cm_prefix}-g++")
set(CMAKE_RC_COMPILER  "${_cm_prefix}-windres")
set(CMAKE_AR           "${_cm_prefix}-ar")
set(CMAKE_RANLIB       "${_cm_prefix}-ranlib")
set(CMAKE_STRIP        "${_cm_prefix}-strip")

set(CMAKE_FIND_ROOT_PATH "/usr/${_cm_prefix}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# 想用 wine 跑 ctest 才打开
if(CM_USE_WINE_EMULATOR)
  set(CMAKE_CROSSCOMPILING_EMULATOR wine)
endif()
