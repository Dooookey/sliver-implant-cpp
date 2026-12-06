# ===========================================================================
# windows-mingw.cmake
# 主机: Windows            目标: Windows x64            ABI: MinGW
#
# 两种可选 MinGW：
#   A) LLVM-MinGW (MartinStorsjo.LLVM-MinGW)  —— 自带 clang，下载即用
#   B) MSYS2 mingw64 / ucrt64                 —— GNU gcc
#
# 用 -DCM_MINGW_ROOT=... 指定根目录。
#
# ⚠ 重要教训（2026-12-01 实测）：
#   不要在 toolchain 里硬设 CMAKE_LINKER / CMAKE_AR / CMAKE_RANLIB 指向可能
#   不存在的文件。LLVM-MinGW 的 bin 目录里没有顶层 lld.exe / ld.exe，
#   指向这类路径会让 CMake 3.31 直接崩溃退出（0xC0000409），而不是给出错误
#   提示，极难排查。正确做法是只设编译器，让 CMake 从 clang driver 自动推断
#   （实测它会找到 ld.lld.exe / x86_64-w64-mingw32-llvm-ar.exe）。
# ===========================================================================

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0)
set(CMAKE_SYSTEM_PROCESSOR AMD64)

set(CM_MINGW_ROOT "" CACHE PATH "MinGW 根目录（含 bin/clang.exe 或 bin/gcc.exe）")
set(CM_MINGW_KIND "gnu" CACHE STRING "gnu | llvm")

if(NOT CM_MINGW_ROOT)
  # 自动探测常见位置
  foreach(_candidate
      "$ENV{CM_MINGW_ROOT}"
      "$ENV{LOCALAPPDATA}/Microsoft/WinGet/Packages/MartinStorsjo.LLVM-MinGW.MSVCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/llvm-mingw-20250930-msvcrt-x86_64"
      "D:/dev/CMake/mingw"
      "D:/dev/CMake/llvm-mingw"
      "D:/CMake/mingw"
      "D:/CMake/llvm-mingw"
      "$ENV{ProgramFiles}/LLVM-MinGW"
      "C:/msys64/ucrt64"
      "C:/msys64/mingw64"
      "C:/mingw64")
    if(EXISTS "${_candidate}/bin")
      set(CM_MINGW_ROOT "${_candidate}")
      break()
    endif()
  endforeach()
endif()

if(NOT CM_MINGW_ROOT)
  message(FATAL_ERROR
    "未找到 MinGW。请在 configure 时传 -DCM_MINGW_ROOT=C:/path/to/mingw64\n"
    "或先运行 scripts/bootstrap-windows.ps1 安装 LLVM-MinGW。")
endif()

# 统一成正斜杠：$ENV{CM_MINGW_ROOT} 之类来源可能是 D:\dev\CMake\mingw 这种
# 反斜杠写法，拼成 "${root}/bin/xxx.exe" 后写进 CMakeRCCompiler.cmake 会因
# "\d" 之类被当成非法转义而解析失败。
file(TO_CMAKE_PATH "${CM_MINGW_ROOT}" CM_MINGW_ROOT)

# ---- 工具存在性检查（失败要明确报错，不能让 CMake 静默崩溃）-------------
function(_cm_require_tool path label)
  if(NOT EXISTS "${path}")
    message(FATAL_ERROR
      "MinGW 工具缺失: ${label}\n  期望路径: ${path}\n"
      "请确认 -DCM_MINGW_ROOT 指向的目录是完整的 MinGW 安装。")
  endif()
endfunction()

# ---- 选择工具 ------------------------------------------------------------
if(CM_MINGW_KIND STREQUAL "llvm")
  if(EXISTS "${CM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang.exe")
    set(_cm_cc   "${CM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang.exe")
    set(_cm_cxx  "${CM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang++.exe")
  else()
    set(_cm_cc   "${CM_MINGW_ROOT}/bin/clang.exe")
    set(_cm_cxx  "${CM_MINGW_ROOT}/bin/clang++.exe")
    # 只有 Clang 认 --target；GNU gcc 靠可执行文件名前缀区分目标，不能传 target
    set(CMAKE_C_COMPILER_TARGET   x86_64-w64-mingw32)
    set(CMAKE_CXX_COMPILER_TARGET x86_64-w64-mingw32)
  endif()
else()
  set(_cm_cc   "${CM_MINGW_ROOT}/bin/gcc.exe")
  set(_cm_cxx  "${CM_MINGW_ROOT}/bin/g++.exe")
endif()

_cm_require_tool("${_cm_cc}" C 编译器)

set(CMAKE_C_COMPILER   "${_cm_cc}")
set(CMAKE_CXX_COMPILER "${_cm_cxx}")

# 资源编译器：优先带 target 前缀的，其次无前缀的
foreach(_windres
    "${CM_MINGW_ROOT}/bin/x86_64-w64-mingw32-windres.exe"
    "${CM_MINGW_ROOT}/bin/windres.exe")
  if(EXISTS "${_windres}")
    set(CMAKE_RC_COMPILER "${_windres}")
    break()
  endif()
endforeach()

# 刻意不设 CMAKE_LINKER / CMAKE_AR / CMAKE_RANLIB —— 见文件头说明。
# CMake 会从 clang/gcc driver 自动推断出可用的 linker 与 archiver。

set(CMAKE_FIND_ROOT_PATH "${CM_MINGW_ROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)

message(STATUS "MinGW root   : ${CM_MINGW_ROOT}")
message(STATUS "MinGW kind   : ${CM_MINGW_KIND}")
message(STATUS "MinGW CC     : ${CMAKE_C_COMPILER}")
if(CMAKE_RC_COMPILER)
  message(STATUS "MinGW RC     : ${CMAKE_RC_COMPILER}")
endif()
