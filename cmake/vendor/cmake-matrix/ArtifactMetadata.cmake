# ===========================================================================
# ArtifactMetadata.cmake
#
# Windows 产物元数据：VERSIONINFO + 应用程序清单 + 图标。
# 目的：消除「无版本信息 / 无 manifest / 无图标」的裸 PE 特征。
#
#   cm_attach_windows_metadata(<target>)
#
# 三种资源编译器都支持：
#   rc.exe       (MSVC)        —— /I 与 /fo
#   llvm-rc      (clang-cl)    —— -I，需要显式给 SDK include
#   windres      (MinGW-w64)   —— CMake 内置规则，自动处理
# ===========================================================================

set(CM_META_COMPANY   "Crossmatrix Ltd."              CACHE STRING "VERSIONINFO CompanyName")
set(CM_META_PRODUCT   "Crossmatrix"                   CACHE STRING "VERSIONINFO ProductName")
set(CM_META_FILEDESC  "Crossmatrix Multi-Target Demo" CACHE STRING "VERSIONINFO FileDescription")
set(CM_META_INTERNAL  "crossmatrix"                   CACHE STRING "VERSIONINFO InternalName")
set(CM_META_COPYRIGHT "Copyright (C) 2026 Crossmatrix Ltd." CACHE STRING "")
set(CM_META_FILEVER   "1.0.0.0"                       CACHE STRING "VERSIONINFO FileVersion")
set(CM_META_ICON      ""                              CACHE FILEPATH "可选 .ico 路径")

function(cm_attach_windows_metadata tgt)
  if(NOT TGT_OS STREQUAL "windows")
    return()
  endif()

  string(REPLACE "." "," _ver_csv "${CM_META_FILEVER}")

  set(_rc "${CMAKE_CURRENT_BINARY_DIR}/generated/${tgt}_version.rc")
  get_filename_component(_rc_dir "${_rc}" DIRECTORY)
  file(MAKE_DIRECTORY "${_rc_dir}")

  # configure_file 不做 genex 展开，OriginalFilename 一律用 target 名 + .exe
  get_target_property(_outname ${tgt} OUTPUT_NAME)
  if(NOT _outname)
    set(_outname "${tgt}")
  endif()

  set(CM_VER_CSV    "${_ver_csv}")
  set(CM_VER_DOTTED "${CM_META_FILEVER}")
  set(CM_ORIG_NAME  "${_outname}.exe")

  configure_file(
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../res/version.rc.in"
    "${_rc}"
    @ONLY)

  if(CM_META_ICON AND EXISTS "${CM_META_ICON}")
    file(TO_CMAKE_PATH "${CM_META_ICON}" _icon_fwd)
    file(APPEND "${_rc}" "\n1 ICON DISCARDABLE \"${_icon_fwd}\"\n")
  endif()

  target_sources(${tgt} PRIVATE "${_rc}")

  # ---- 资源编译器 include 路径 ------------------------------------------
  if(CMAKE_RC_COMPILER MATCHES "llvm-rc")
    # llvm-rc 不会自动找 Windows SDK，必须显式指出
    set(_sdk_inc "")
    foreach(_p
        "$ENV{WindowsSdkDir}Include/$ENV{WindowsSDKVersion}um"
        "$ENV{WindowsSdkDir}Include/$ENV{WindowsSDKVersion}shared"
        "C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/um"
        "C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/shared")
      if(EXISTS "${_p}")
        file(TO_CMAKE_PATH "${_p}" _p_fwd)
        list(APPEND _sdk_inc "-I${_p_fwd}")
      endif()
    endforeach()
    if(_sdk_inc)
      # 每个元素是 -I<path>，放进 genex 不会因为分号被拆坏
      target_compile_options(${tgt} PRIVATE
        "$<$<COMPILE_LANGUAGE:RC>:${_sdk_inc}>")
    endif()
  elseif(CMAKE_RC_COMPILER MATCHES "windres")
    # CMake 对 windres 已有内置规则，通常无需额外处理；
    # 若 .rc 里 include 了 winver.h，windres 自带 MinGW 头文件路径。
  endif()

  # ---- 清单嵌入（仅 link.exe / lld-link） --------------------------------
  if(TGT_ABI STREQUAL "msvc")
    set(_manifest "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../res/app.manifest")
    target_link_options(${tgt} PRIVATE
      "/MANIFEST:EMBED"
      "/MANIFESTINPUT:${_manifest}"
      "/MANIFESTUAC:NO")
  endif()

  message(STATUS "metadata attached: ${tgt}  (ver=${CM_META_FILEVER}, rc=${CMAKE_RC_COMPILER})")
endfunction()

