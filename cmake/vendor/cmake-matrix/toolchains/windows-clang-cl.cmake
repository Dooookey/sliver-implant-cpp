# ===========================================================================
# windows-clang-cl.cmake
# 主机: Windows            目标: Windows x64/arm64      ABI: MSVC
#
# 用 LLVM 官方的 clang-cl + lld-link，复用本机已装的 MSVC CRT 与 Windows SDK。
#
# 前提：LLVM 已加入 PATH（C:\Program Files\LLVM\bin），且已装 VS Build Tools 的
#       VC.Tools 组件（提供 MSVC 头文件与 lib）。
#
# 推荐在 Developer PowerShell 里 configure，让 INCLUDE/LIB 由 vcvars64.bat 提供；
# 否则 clang-cl 需要自行通过注册表定位 SDK，部分场景会缺 ucrt 头文件。
# ===========================================================================

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0)

if(CM_TARGET_ARCH STREQUAL "arm64")
  set(CMAKE_SYSTEM_PROCESSOR ARM64)
  set(_cm_triple aarch64-pc-windows-msvc)
else()
  set(CMAKE_SYSTEM_PROCESSOR AMD64)
  set(_cm_triple x86_64-pc-windows-msvc)
endif()

# 允许用 -DCM_LLVM_BIN=... 指定非默认安装位置
set(CM_LLVM_BIN "" CACHE PATH "LLVM bin 目录（含 clang-cl.exe）")

if(CM_LLVM_BIN)
  set(CMAKE_C_COMPILER   "${CM_LLVM_BIN}/clang-cl.exe")
  set(CMAKE_CXX_COMPILER "${CM_LLVM_BIN}/clang-cl.exe")
  set(CMAKE_LINKER       "${CM_LLVM_BIN}/lld-link.exe")
  set(CMAKE_AR           "${CM_LLVM_BIN}/llvm-lib.exe")
  set(CMAKE_RC_COMPILER  "${CM_LLVM_BIN}/llvm-rc.exe")
else()
  set(CMAKE_C_COMPILER   clang-cl)
  set(CMAKE_CXX_COMPILER clang-cl)
  set(CMAKE_LINKER       lld-link)
  set(CMAKE_AR           llvm-lib)
  set(CMAKE_RC_COMPILER  llvm-rc)
endif()

set(CMAKE_C_COMPILER_TARGET   ${_cm_triple})
set(CMAKE_CXX_COMPILER_TARGET ${_cm_triple})

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
