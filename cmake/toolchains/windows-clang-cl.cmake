# windows-clang-cl.cmake - clang-cl + lld-link against the MSVC toolchain.
#
# Requirements:
#   * LLVM installed (clang-cl, lld-link on PATH)
#   * run from a "x64 Native Tools" prompt, or provide INCLUDE/LIB via the
#     environment; clang-cl consumes the same MSVC headers/libraries.
# Setting CMAKE_SYSTEM_NAME on a native build makes CMake report CMAKE_CROSSCOMPILING=ON, which then
# leaks into the target summary ("cross=ON" for a same-host build) and into anything that keys off it.
# Only declare it when the host is not already Windows.
if(NOT CMAKE_HOST_SYSTEM_NAME STREQUAL "Windows")
  set(CMAKE_SYSTEM_NAME Windows)
endif()
set(CMAKE_SYSTEM_PROCESSOR AMD64)

set(CMAKE_C_COMPILER   clang-cl)
set(CMAKE_CXX_COMPILER clang-cl)
set(CMAKE_LINKER       lld-link)
set(CMAKE_AR           llvm-lib)
set(CMAKE_RC_COMPILER  llvm-rc)

# Keep ABI identical to the MSVC preset so `dumpbin /exports` diffs stay empty.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
