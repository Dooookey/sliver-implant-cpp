# ===========================================================================
# windows-msvc-ninja.cmake
# 主机: Windows            目标: Windows            ABI: MSVC (cl.exe)
#
# 用 Ninja + cl.exe 代替 VS 生成器，构建速度快 2~4 倍。
#
# 前提：必须在已运行 vcvars64.bat 的环境里 configure/build。
#       脚本 scripts/win-dev-shell.ps1 会自动完成这件事。
#       VS 生成器不需要这个文件（CMake 自己调 MSBuild）。
# ===========================================================================

# 不设 CMAKE_SYSTEM_NAME —— 本机目标，保持原生
set(CMAKE_C_COMPILER   cl)
set(CMAKE_CXX_COMPILER cl)
set(CMAKE_LINKER       link)
set(CMAKE_AR           lib)

# 检查 vcvars 是否已生效
if(NOT DEFINED ENV{VCToolsInstallDir} AND NOT DEFINED ENV{VCINSTALLDIR})
  message(WARNING
    "INCLUDE/LIB 环境变量看起来没有设置。请先运行:\n"
    "  scripts\\win-dev-shell.ps1\n"
    "或在 Developer PowerShell for VS 2022 里执行 cmake。\n"
    "否则 cl.exe 会因为找不到标准头文件而失败。")
endif()

message(STATUS "MSVC env: VCINSTALLDIR=$ENV{VCINSTALLDIR}")
message(STATUS "MSVC env: VCToolsInstallDir=$ENV{VCToolsInstallDir}")
