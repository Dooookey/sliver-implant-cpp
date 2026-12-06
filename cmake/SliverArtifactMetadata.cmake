# ===========================================================================
# SliverArtifactMetadata.cmake
#
# Windows artifact metadata: VERSIONINFO + application manifest. Off by default:
# adding a resource changes the artifact bytes, so it has to be an explicit
# choice rather than something that silently starts happening.
#
# Adapted from cmake-matrix/cmake/ArtifactMetadata.cmake. The reference derives
# four version numbers from a project() version; here the implant has no version
# of its own, so SLIVER_META_FILEVER is the single source and the rest are
# derived from it.
#
# Usage:
#   sliver_attach_windows_metadata(<target>)
#
# Nothing is attached unless both are true:
#   * the target OS is Windows (VERSIONINFO is a Windows concept), and
#   * SLIVER_EMBED_METADATA is ON.
# ===========================================================================

option(SLIVER_EMBED_METADATA "Attach VERSIONINFO + manifest to Windows artifacts" OFF)

set(SLIVER_META_COMPANY   ""                                CACHE STRING "VERSIONINFO CompanyName (empty = leave out)")
set(SLIVER_META_PRODUCT   "Sliver"                          CACHE STRING "VERSIONINFO ProductName")
set(SLIVER_META_FILEDESC  "Sliver implant"                  CACHE STRING "VERSIONINFO FileDescription")
set(SLIVER_META_INTERNAL  "sliver"                          CACHE STRING "VERSIONINFO InternalName")
set(SLIVER_META_COPYRIGHT ""                                CACHE STRING "VERSIONINFO LegalCopyright (empty = leave out)")
set(SLIVER_META_FILEVER   "1.0.0.0"                         CACHE STRING "VERSIONINFO FileVersion, four parts")

function(sliver_attach_windows_metadata tgt)
  if(NOT SLIVER_EMBED_METADATA)
    return()
  endif()
  if(NOT SLIVER_TGT_OS STREQUAL "windows")
    return()
  endif()

  # VERSIONINFO wants four comma-separated numbers; accept a dotted string and
  # refuse anything else rather than emitting a resource the linker rejects.
  set(_ver "${SLIVER_META_FILEVER}")
  if(NOT _ver MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR
      "SLIVER_META_FILEVER='${_ver}' must be four dot-separated numbers (e.g. 1.0.0.0)")
  endif()
  string(REPLACE "." "," _ver_csv "${_ver}")

  set(_gen "${CMAKE_CURRENT_BINARY_DIR}/generated")
  file(MAKE_DIRECTORY "${_gen}")
  set(_rc "${_gen}/${tgt}_version.rc")

  set(SLIVER_VER_CSV    "${_ver_csv}")
  set(SLIVER_VER_DOTTED "${_ver}")
  set(SLIVER_ORIG_NAME  "${tgt}.exe")

  configure_file("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../res/version.rc.in" "${_rc}" @ONLY)

  # The manifest is what makes the artifact look like an ordinary application
  # instead of "unknown publisher"; the reference tree keeps it next to the rc.
  set(_manifest "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../res/app.manifest")

  if(MSVC)
    target_sources(${tgt} PRIVATE "${_rc}")
    if(EXISTS "${_manifest}")
      target_sources(${tgt} PRIVATE "${_manifest}")
    endif()
  else()
    # MinGW/clang-cl want the resource compiled and the manifest embedded via the
    # linker, not as a plain source.
    enable_language(RC OPTIONAL)
    if(COMMAND enable_language AND CMAKE_RC_COMPILER)
      target_sources(${tgt} PRIVATE "${_rc}")
    endif()
    if(EXISTS "${_manifest}")
      target_link_options(${tgt} PRIVATE "-Wl,--manifest=${_manifest}")
    endif()
  endif()

  message(STATUS "artifact metadata: ${tgt} -> version ${_ver}")
endfunction()
