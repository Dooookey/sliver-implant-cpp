# ===========================================================================
# DetectTarget.cmake
#
# 在 project() 之后 include，输出统一的「目标描述变量」，供整个工程使用：
#
#   TGT_OS         windows | linux | macos | <小写系统名>
#   TGT_ARCH       x64 | arm64 | x86 | <小写处理器名>
#   TGT_ABI        msvc | mingw | gnu | musl | unknown
#   TGT_SLUG       <os>-<arch>-<abi>      例：windows-x64-msvc
#   TGT_TRIPLE     编译器三元组（GCC/Clang 直接问编译器；MSVC 由 os/arch 拼）
#   TGT_IS_CROSS   ON | OFF
#   TGT_HOST_OS    Windows | Linux | Darwin（主机，不是目标）
#
# 关键坑：clang-cl 下 CMake 会同时设置 MSVC=1 与 CMAKE_C_SIMULATE_ID=MSVC，
# 所以不能用 MSVC 变量区分 cl.exe 与 clang-cl，必须看 CMAKE_C_COMPILER_ID。
# ===========================================================================

# ---- 主机 ----------------------------------------------------------------
if(WIN32)
  set(TGT_HOST_OS "Windows")
elseif(APPLE)
  set(TGT_HOST_OS "Darwin")
elseif(UNIX)
  set(TGT_HOST_OS "Linux")
  if(EXISTS "/proc/version")
    file(READ "/proc/version" _proc_version)
    if(_proc_version MATCHES "Microsoft|WSL")
      set(TGT_HOST_OS "Linux")
      set(TGT_HOST_IS_WSL ON)
    endif()
  endif()
else()
  set(TGT_HOST_OS "${CMAKE_HOST_SYSTEM_NAME}")
endif()

# ---- 目标 OS -------------------------------------------------------------
if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
  set(TGT_OS "windows")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(TGT_OS "linux")
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  set(TGT_OS "macos")
else()
  string(TOLOWER "${CMAKE_SYSTEM_NAME}" TGT_OS)
endif()

# ---- 目标架构 ------------------------------------------------------------
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|x64)$")
  set(TGT_ARCH "x64")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64|aarch64)$")
  set(TGT_ARCH "arm64")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|i[3-6]86|X86)$")
  set(TGT_ARCH "x86")
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM|armv7.*)$")
  set(TGT_ARCH "arm")
else()
  string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" TGT_ARCH)
endif()

# ---- 目标 ABI ------------------------------------------------------------
# 顺序重要：MinGW 的 gcc 同时有 __GNUC__ 与 MINGW=1，必须先判 MINGW。
if(MINGW OR CMAKE_C_COMPILER MATCHES "mingw")
  set(TGT_ABI "mingw")

elseif(CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
  # clang-cl：MSVC ABI，但编译器是 Clang
  set(TGT_ABI "msvc")

elseif(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
  set(TGT_ABI "msvc")

elseif(TGT_OS STREQUAL "linux")
  # musl vs glibc：先看编译器名，再用编译测试兜底
  if(CMAKE_C_COMPILER MATCHES "musl")
    set(TGT_ABI "musl")
  elseif(CMAKE_CROSSCOMPILING)
    # 交叉编译下 try_compile 跑不起来；musl 交叉工具链名字里一定带 musl，
    # 已被上面的分支拦下，这里剩下的统一按 glibc 处理
    set(TGT_ABI "gnu")
  else()
    set(_cm_probe_musl "
      #include <stdio.h>
      int main(void){
      #if defined(__MUSL__)
        return 0;
      #else
        #error not musl
      #endif
      }")
    include(CheckCSourceCompiles)
    check_c_source_compiles("${_cm_probe_musl}" CM_HAVE_MUSL)
    if(CM_HAVE_MUSL)
      set(TGT_ABI "musl")
    else()
      set(TGT_ABI "gnu")
    endif()
  endif()

else()
  set(TGT_ABI "unknown")
endif()

# 允许预设强制覆盖（例如同一套 clang 编 musl 时）
if(CM_ABI_OVERRIDE)
  set(TGT_ABI "${CM_ABI_OVERRIDE}")
endif()

# ---- 三元组 --------------------------------------------------------------
set(TGT_TRIPLE "")
if(CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_ID MATCHES "Clang")
  execute_process(
    COMMAND "${CMAKE_C_COMPILER}" -dumpmachine
    OUTPUT_VARIABLE _tgt_dump
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
    RESULT_VARIABLE _tgt_rc)
  if(_tgt_rc EQUAL 0)
    set(TGT_TRIPLE "${_tgt_dump}")
  endif()
endif()
if(NOT TGT_TRIPLE)
  if(TGT_OS STREQUAL "windows")
    if(TGT_ARCH STREQUAL "arm64")
      set(TGT_TRIPLE "aarch64-pc-windows-msvc")
    else()
      set(TGT_TRIPLE "x86_64-pc-windows-msvc")
    endif()
  elseif(TGT_OS STREQUAL "linux")
    if(TGT_ARCH STREQUAL "arm64")
      set(TGT_TRIPLE "aarch64-linux-gnu")
    else()
      set(TGT_TRIPLE "x86_64-linux-gnu")
    endif()
  endif()
endif()

# ---- 交叉编译标记 --------------------------------------------------------
if(CMAKE_CROSSCOMPILING)
  set(TGT_IS_CROSS ON)
else()
  set(TGT_IS_CROSS OFF)
endif()

# ---- 产物目录标识 --------------------------------------------------------
# 同一 ABI 下不同编译器（cl.exe / clang-cl）产出的 slug 必须区分，
# 否则 out/windows-x64-msvc/ 会被两条通道互相覆盖。
set(TGT_SLUG "${TGT_OS}-${TGT_ARCH}-${TGT_ABI}")

if(TGT_ABI STREQUAL "msvc")
  if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set(TGT_SLUG "${TGT_OS}-${TGT_ARCH}-msvc-clangcl")
  else()
    set(TGT_SLUG "${TGT_OS}-${TGT_ARCH}-msvc-cl")
  endif()
elseif(TGT_ABI STREQUAL "mingw")
  if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set(TGT_SLUG "${TGT_OS}-${TGT_ARCH}-mingw-clang")
  else()
    set(TGT_SLUG "${TGT_OS}-${TGT_ARCH}-mingw-gcc")
  endif()
elseif(TGT_ABI STREQUAL "gnu" OR TGT_ABI STREQUAL "musl")
  if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set(TGT_SLUG "${TGT_OS}-${TGT_ARCH}-${TGT_ABI}-clang")
  else()
    set(TGT_SLUG "${TGT_OS}-${TGT_ARCH}-${TGT_ABI}-gcc")
  endif()
endif()

# ---- 便捷布尔量 ----------------------------------------------------------
if(TGT_OS STREQUAL "windows")
  set(TGT_IS_WINDOWS ON)
else()
  set(TGT_IS_WINDOWS OFF)
endif()
if(TGT_OS STREQUAL "linux")
  set(TGT_IS_LINUX ON)
else()
  set(TGT_IS_LINUX OFF)
endif()
if(TGT_ABI STREQUAL "msvc")
  set(TGT_IS_MSVC_ABI ON)
else()
  set(TGT_IS_MSVC_ABI OFF)
endif()

# 缓存起来，供 CMakePresets 的 displayName 或外部脚本读取
set(TGT_OS       "${TGT_OS}"       CACHE STRING "detected target os"       FORCE)
set(TGT_ARCH     "${TGT_ARCH}"     CACHE STRING "detected target arch"     FORCE)
set(TGT_ABI      "${TGT_ABI}"      CACHE STRING "detected target abi"      FORCE)
set(TGT_TRIPLE   "${TGT_TRIPLE}"   CACHE STRING "detected target triple"   FORCE)
set(TGT_SLUG     "${TGT_SLUG}"     CACHE STRING "detected target slug"     FORCE)

