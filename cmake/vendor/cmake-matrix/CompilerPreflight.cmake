# ===========================================================================
# CompilerPreflight.cmake
#
# 在 configure 阶段就把「工具链没装好」这件事报出来，而不是等到链接期才炸。
# 给出可执行的修复建议，避免在 6 条通道之间反复试错。
# ===========================================================================

set(_cm_missing "")

# ---- 编译器本体 ----------------------------------------------------------
if(NOT CMAKE_C_COMPILER)
  set(_cm_missing "${_cm_missing}CMAKE_C_COMPILER 未设置\n")
elseif(NOT EXISTS "${CMAKE_C_COMPILER}")
  find_program(_cm_cc NAMES "${CMAKE_C_COMPILER}")
  if(NOT _cm_cc)
    set(_cm_missing "${_cm_missing}C 编译器不存在: ${CMAKE_C_COMPILER}\n")
  endif()
endif()

# ---- 按 ABI 检查对应工具 ------------------------------------------------
if(TGT_OS STREQUAL "windows")
  if(NOT CMAKE_RC_COMPILER)
    set(_cm_missing "${_cm_missing}资源编译器 (rc / llvm-rc / windres) 未找到\n")
  else()
    message(STATUS "resource compiler: ${CMAKE_RC_COMPILER}")
  endif()

  if(TGT_ABI STREQUAL "msvc" AND NOT CMAKE_LINKER)
    set(_cm_missing "${_cm_missing}MSVC 链接器 link.exe 未找到\n")
  endif()
endif()

# ---- 架构一致性检查 ------------------------------------------------------
if(TGT_ARCH STREQUAL "x64")
  if(CMAKE_SIZEOF_VOID_P AND NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(_cm_missing "${_cm_missing}目标架构为 x64，但编译器按 ${CMAKE_SIZEOF_VOID_P}x4 位构建\n  hint: 使用 vcvars64 / x86_64 工具链\n")
  endif()
elseif(TGT_ARCH STREQUAL "x86")
  if(CMAKE_SIZEOF_VOID_P AND NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(_cm_missing "${_cm_missing}目标架构为 x86，但编译器按 64 位构建\n")
  endif()
endif()

# ---- 交叉编译时的仿真器 --------------------------------------------------
if(TGT_IS_CROSS AND TGT_OS STREQUAL "windows")
  if(NOT CMAKE_CROSSCOMPILING_EMULATOR)
    message(STATUS
      "note: 目标为 Windows 且处于交叉编译，未设置 CMAKE_CROSSCOMPILING_EMULATOR，"
      "ctest 将只做编译不执行。设置 wine 可开启执行型测试。")
  else()
    message(STATUS "cross emulator: ${CMAKE_CROSSCOMPILING_EMULATOR}")
  endif()
endif()

# ---- 汇总报错 ------------------------------------------------------------
if(_cm_missing)
  message(FATAL_ERROR
    "\n"
    "================ 工具链预检失败 ================\n"
    "目标: ${TGT_OS}-${TGT_ARCH}-${TGT_ABI}  (${TGT_TRIPLE})\n"
    "主机: ${TGT_HOST_OS}\n"
    "\n"
    "${_cm_missing}"
    "===============================================\n"
    "Windows 主机请先跑:  pwsh scripts/bootstrap-windows.ps1\n"
    "Linux 主机请先跑:    bash scripts/bootstrap-linux.sh\n"
    "===============================================\n")
endif()

message(STATUS "preflight: ok (${TGT_SLUG})")
