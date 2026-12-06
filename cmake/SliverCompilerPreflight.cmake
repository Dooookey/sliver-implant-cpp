# ===========================================================================
# SliverCompilerPreflight.cmake
#
# Toolchain checks that fail with an actionable message, at configure time,
# instead of surfacing as a compiler error two hundred files later.
#
# Adapted from cmake-matrix/cmake/CompilerPreflight.cmake. It only defines
# functions, so including it changes no behaviour - the call sites decide.
#
# The point is the message. "cmake -S: exit status 1" costs an afternoon; the
# same failure saying which binary is missing and how to get it costs a minute.
# ===========================================================================

# sliver_require_tool(<out-var> <hint> NAMES <name>...)
#
# Locates a tool and aborts with `hint` when it cannot be found. The resolved
# path is returned in <out-var> in the caller's scope.
function(sliver_require_tool out_var hint)
  cmake_parse_arguments(_req "" "" "NAMES" ${ARGN})
  if(NOT _req_NAMES)
    message(FATAL_ERROR "sliver_require_tool: NAMES is required")
  endif()

  find_program(_sliver_tool NAMES ${_req_NAMES})
  if(NOT _sliver_tool)
    message(FATAL_ERROR
      "Required tool not found: ${_req_NAMES}.\n"
      "${hint}\n"
      "Searched PATH (${CMAKE_VERSION}); pass the directory explicitly if the tool lives elsewhere.")
  endif()
  set(${out_var} "${_sliver_tool}" PARENT_SCOPE)
endfunction()

# sliver_assert_arch(<expected> <actual-sizeof-void-p>)
#
# A 64-bit target built by a 32-bit toolchain produces an artifact that links fine
# and then fails on the target, so the mismatch is caught here instead.
function(sliver_assert_arch expected sizeof_void_p)
  if(NOT sizeof_void_p)
    return()
  endif()
  if(expected STREQUAL "x64" AND NOT sizeof_void_p EQUAL 8)
    message(FATAL_ERROR
      "Target architecture is x64 but the compiler builds ${sizeof_void_p}-byte pointers.\n"
      "hint: use a 64-bit toolchain (vcvars64.bat, or the x86_64 cross toolchain).")
  elseif(expected STREQUAL "x86" AND NOT sizeof_void_p EQUAL 4)
    message(FATAL_ERROR
      "Target architecture is x86 but the compiler builds ${sizeof_void_p}-byte pointers.\n"
      "hint: use a 32-bit toolchain (vcvars32.bat, or the i686 cross toolchain).")
  endif()
endfunction()

# sliver_target_summary()
#
# One line describing the build, printed by the top-level CMakeLists. Kept here
# so every channel reports the same fields in the same order.
function(sliver_target_summary)
  message(STATUS "sliver build: host=${SLIVER_HOST_OS}/${SLIVER_HOST_ARCH} "
                 "target=${SLIVER_TGT_OS}/${SLIVER_TGT_ARCH} abi=${SLIVER_TGT_ABI} "
                 "cross=${SLIVER_IS_CROSS}")
endfunction()
