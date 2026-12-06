# ===========================================================================
# windows-msvc-ninja.cmake
# 主机: Windows      目标: Windows       ABI: MSVC (cl.exe)
#
# Ninja + cl.exe instead of the Visual Studio generator. Same compiler, same ABI,
# but configure+build is noticeably faster and the build tree is portable.
#
# Requires an environment where vcvars64.bat has run: cl.exe is not on PATH by
# itself, and INCLUDE/LIB carry the SDK paths. That cannot be discovered later -
# without it cl.exe fails on every #include <stdio.h> - so this file refuses to
# configure instead of producing a wall of missing-header errors.
#
# Usage:
#   cmd /c ""D:\...\VC\Auxiliary\Build\vcvars64.bat" && cmake -S . -B build/x -G Ninja \
#            -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/windows-msvc-ninja.cmake"
# ===========================================================================

if(NOT WIN32 OR CMAKE_HOST_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "windows-msvc-ninja.cmake requires a Windows host.")
endif()

# vcvars sets both of these; checking one is enough but the message names both
# so the fix is obvious.
if(NOT DEFINED ENV{INCLUDE} OR NOT DEFINED ENV{LIB})
  message(FATAL_ERROR
    "The MSVC environment is not active (INCLUDE/LIB are unset).\n"
    "  run: cmd /c \"<VS>\\VC\\Auxiliary\\Build\\vcvars64.bat\" before cmake, or use the\n"
    "       Visual Studio generator preset (msvc-x64), which does not need vcvars.")
endif()

find_program(_sliver_cl NAMES cl)
if(NOT _sliver_cl)
  message(FATAL_ERROR
    "cl.exe not found on PATH. vcvars usually adds it; if it still is missing,\n"
    "  install the MSVC build tools component: Microsoft.VisualStudio.Component.VC.Tools.x86.x64")
endif()

set(CMAKE_C_COMPILER   "${_sliver_cl}")
set(CMAKE_CXX_COMPILER "${_sliver_cl}")
set(CMAKE_LINKER       link)
set(CMAKE_AR           lib)

message(STATUS "sliver toolchain: windows -> windows (MSVC + Ninja, ${_sliver_cl})")
