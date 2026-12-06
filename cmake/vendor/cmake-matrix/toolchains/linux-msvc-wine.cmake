# ===========================================================================
# linux-msvc-wine.cmake
# 主机: Linux              目标: Windows x64          ABI: MSVC (真 cl.exe)
#
# 用 msvc-wine 提供的 cl.exe 包装器（内部走 Wine）编出真正的 MSVC 产物。
# 构建慢 3~5 倍，但对 /GL /LTCG、/analyze 等 MS 特有行为的验证是唯一途径。
#
# 前置：
#   git clone https://github.com/mstorsjo/msvc-wine
#   python3 vsdownload.py --accept-license --dest /opt/msvc
#   sudo ./install.sh /opt/msvc
# ===========================================================================

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0)
set(CMAKE_SYSTEM_PROCESSOR AMD64)

set(MSVC_WINE_ROOT "/opt/msvc" CACHE PATH "msvc-wine 安装根目录")

if(NOT EXISTS "${MSVC_WINE_ROOT}/bin/x64/cl")
  message(FATAL_ERROR
    "msvc-wine 未安装到 ${MSVC_WINE_ROOT}。\n"
    "运行: bash scripts/bootstrap-linux.sh --with-msvc-wine")
endif()

set(CMAKE_C_COMPILER   "${MSVC_WINE_ROOT}/bin/x64/cl")
set(CMAKE_CXX_COMPILER "${MSVC_WINE_ROOT}/bin/x64/cl")
set(CMAKE_LINKER       "${MSVC_WINE_ROOT}/bin/x64/link")
set(CMAKE_AR           "${MSVC_WINE_ROOT}/bin/x64/lib")
set(CMAKE_RC_COMPILER  "${MSVC_WINE_ROOT}/bin/x64/rc")

# 允许 ctest 通过 wine 执行 Windows 产物
set(CMAKE_CROSSCOMPILING_EMULATOR wine)

set(CMAKE_FIND_ROOT_PATH "${MSVC_WINE_ROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# Wine 的启动开销需要更宽松的进程限制之外，还需要关掉调试噪音
set(ENV{WINEDEBUG} "-all")
