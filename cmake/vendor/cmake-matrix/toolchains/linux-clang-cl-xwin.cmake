# ===========================================================================
# linux-clang-cl-xwin.cmake
# 主机: Linux              目标: Windows x64          ABI: MSVC
#
# 用 LLVM 原生交叉能力产出 MSVC ABI 的 PE，不需要 Wine、不需要 Windows。
# 微软的 SDK/CRT 头文件与 lib 由 xwin 从微软 CDN 拉取解包。
#
# 前置：
#   bash scripts/bootstrap-linux.sh        （会装 clang/lld + xwin）
#   xwin --accept-license splat --output /opt/xwin
# ===========================================================================

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0)

if(CM_TARGET_ARCH STREQUAL "arm64")
  set(CMAKE_SYSTEM_PROCESSOR ARM64)
  set(_cm_triple aarch64-pc-windows-msvc)
  set(_cm_arch_dir arm64)
else()
  set(CMAKE_SYSTEM_PROCESSOR AMD64)
  set(_cm_triple x86_64-pc-windows-msvc)
  set(_cm_arch_dir x86_64)
endif()

set(XWIN_ROOT "/opt/xwin" CACHE PATH "xwin splat 输出目录")

# try_compile 会为编译器 ABI 探测起一个子项目，那个子项目有**独立的 cache**，
# 拿不到父项目的 -DXWIN_ROOT，于是下面的 EXISTS 检查会在子项目里失败并
# 直接 FATAL_ERROR —— 表现为「编译器识别成功之后又报 xwin 数据缺失」。
# 必须用 CMAKE_TRY_COMPILE_PLATFORM_VARIABLES 把它显式传下去。
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES XWIN_ROOT)
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES CM_TARGET_ARCH)

if(NOT EXISTS "${XWIN_ROOT}/crt/include")
  message(FATAL_ERROR
    "xwin 数据缺失: ${XWIN_ROOT}/crt/include\n"
    "请运行: xwin --accept-license splat --output ${XWIN_ROOT}")
endif()

set(CMAKE_C_COMPILER   clang-cl)
set(CMAKE_CXX_COMPILER clang-cl)
set(CMAKE_LINKER       lld-link)
set(CMAKE_AR           llvm-lib)
set(CMAKE_RC_COMPILER  llvm-rc)
set(CMAKE_MT           llvm-mt)

set(CMAKE_C_COMPILER_TARGET   ${_cm_triple})
set(CMAKE_CXX_COMPILER_TARGET ${_cm_triple})

set(_cm_includes
  -imsvc "${XWIN_ROOT}/crt/include"
  -imsvc "${XWIN_ROOT}/sdk/include/ucrt"
  -imsvc "${XWIN_ROOT}/sdk/include/um"
  -imsvc "${XWIN_ROOT}/sdk/include/shared"
  -imsvc "${XWIN_ROOT}/sdk/include/winrt")

string(JOIN " " _cm_inc_str ${_cm_includes})

set(CMAKE_C_FLAGS_INIT   "--target=${_cm_triple} ${_cm_inc_str}")
set(CMAKE_CXX_FLAGS_INIT "--target=${_cm_triple} ${_cm_inc_str}")

set(_cm_libs
  "/libpath:${XWIN_ROOT}/crt/lib/${_cm_arch_dir}"
  "/libpath:${XWIN_ROOT}/sdk/lib/ucrt/${_cm_arch_dir}"
  "/libpath:${XWIN_ROOT}/sdk/lib/um/${_cm_arch_dir}")

string(JOIN " " _cm_lib_str ${_cm_libs})

set(CMAKE_EXE_LINKER_FLAGS_INIT    "${_cm_lib_str}")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "${_cm_lib_str}")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "${_cm_lib_str}")

# llvm-rc 需要显式 include 路径才能处理 #include <winver.h>
set(CMAKE_RC_FLAGS "${CMAKE_RC_FLAGS} -I ${XWIN_ROOT}/sdk/include/um -I ${XWIN_ROOT}/sdk/include/shared")

# 便于 ctest 执行产物（可选，装 wine 才有意义）
if(CM_USE_WINE_EMULATOR)
  set(CMAKE_CROSSCOMPILING_EMULATOR wine)
endif()

set(CMAKE_FIND_ROOT_PATH "${XWIN_ROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

