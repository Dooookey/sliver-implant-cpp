# ===========================================================================
# CompilerFlags.cmake
#
# 把「编译器差异」收敛成四个函数，工程里只调用函数，不再写 if(MSVC) 分支。
#
#   cm_apply_warnings(target)
#   cm_apply_hardening(target)
#   cm_apply_lto(target <ON|OFF>)
#   cm_apply_runtime(target)
#
# 每个函数都自动判断 target 是 INTERFACE 库还是普通 target，选择正确的 scope。
# ===========================================================================

# 内部：决定编译选项挂在哪一层
function(_cm_flag_scope tgt out)
  get_target_property(_type ${tgt} TYPE)
  if(_type STREQUAL "INTERFACE_LIBRARY")
    set(${out} INTERFACE PARENT_SCOPE)
  else()
    set(${out} PRIVATE PARENT_SCOPE)
  endif()
endfunction()

# 内部：把若干 link 选项挂到正确 scope
function(_cm_link_scope tgt out)
  get_target_property(_type ${tgt} TYPE)
  if(_type STREQUAL "INTERFACE_LIBRARY")
    set(${out} INTERFACE PARENT_SCOPE)
  else()
    set(${out} PRIVATE PARENT_SCOPE)
  endif()
endfunction()

# ---------------------------------------------------------------------------
# 警告
# ---------------------------------------------------------------------------
function(cm_apply_warnings tgt)
  _cm_flag_scope(${tgt} _scope)

  if(CMAKE_C_COMPILER_ID STREQUAL "MSVC" OR CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
    set(_warn /W4)
    if(CM_STRICT_WARNINGS)
      list(APPEND _warn /WX)
    endif()
    # MSVC 自带的 /Wall 过于吵，用 /W4 就够
    target_compile_options(${tgt} ${_scope} ${_warn})
  else()
    set(_warn
      -Wall
      -Wextra
      -Wshadow
      -Wconversion
      -Wno-unused-parameter)
    if(CM_STRICT_WARNINGS)
      list(APPEND _warn -Werror)
    endif()
    target_compile_options(${tgt} ${_scope} ${_warn})
  endif()
endfunction()

# ---------------------------------------------------------------------------
# 加固（CET/CFG、ASLR、DEP、栈保护、RELRO）
# ---------------------------------------------------------------------------
function(cm_apply_hardening tgt)
  _cm_flag_scope(${tgt} _cscope)
  _cm_link_scope(${tgt} _lscope)

  # 无 CRT 时不能加 /GS、-fstack-protector、FORTIFY、CFG 保护 ——
  # 它们会引入 __security_cookie / __stack_chk_guard / __guard_check_icall_fptr
  # 这类符号，而这些符号只存在于 CRT 或编译器运行时库里。
  # 只保留不依赖运行时的 ASLR / DEP / RELRO。
  if(CM_CRT_MODE STREQUAL "full")
    if(TGT_OS STREQUAL "windows")
      if(TGT_ABI STREQUAL "msvc")
        target_link_options(${tgt} ${_lscope}
          /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
      else()
        target_link_options(${tgt} ${_lscope}
          -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va)
      endif()
    elseif(TGT_OS STREQUAL "linux")
      target_link_options(${tgt} ${_lscope}
        -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
    endif()
    return()
  endif()

  if(TGT_OS STREQUAL "windows")
    if(TGT_ABI STREQUAL "msvc")
      # /GS 始终保留（mini 模式由 minicrt 提供 __security_*）
      target_compile_options(${tgt} ${_cscope} /GS)
      # MSVC 17.10+ (VS 2022) enables Control Flow Guard by default. A CFG-instrumented image
      # cannot run when mapped manually (Donut -> migrate, reflective loaders) because its pages
      # are not in the process CFG bitmap -> fast-fail. Turn it off explicitly.
      target_compile_options(${tgt} ${_cscope} /guard:cf-)
      if(CM_CRT_MODE STREQUAL "off")
        # No /guard:cf: a CFG-instrumented image mapped manually (Donut -> migrate, reflective
        # loaders) fast-fails on the first guarded indirect call because its pages are missing
        # from the process CFG bitmap (migrate killed notepad). Keep ASLR/DEP.
        target_link_options(${tgt} ${_lscope}
          /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
      else()
        target_link_options(${tgt} ${_lscope}
          /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
      endif()
    else()
      # MinGW-w64
      target_compile_options(${tgt} ${_cscope}
        -fstack-protector-strong
        -fno-strict-overflow)
      target_link_options(${tgt} ${_lscope}
        -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va)
    endif()

  elseif(TGT_OS STREQUAL "linux")
    set(_sp_flags -fstack-protector-strong -fno-strict-overflow)

    if(NOT CM_CRT_MODE STREQUAL "off")
      # 无 CRT 时没有 libc 的 TLS 初始化，编译器默认从 %fs:0x28 读 canary，
      # 而静止链接的自定义入口下 %fs 基址为 0 -> 访问 0x28 直接 SIGSEGV。
      # 改成从全局符号读，由 minicrt 提供 __stack_chk_guard。
      # 这两个是 x86 专用选项；aarch64 的 GCC 本来就默认从全局
      # __stack_chk_guard 读 canary，不需要也不接受它们。
      if(TGT_ARCH STREQUAL "x64")
        list(APPEND _sp_flags
          -mstack-protector-guard=global
          -mstack-protector-guard-symbol=__stack_chk_guard)
      endif()
    else()
      # 完整 CRT 下才开启 FORTIFY（它依赖 libc 的 __chk_* 符号）
      list(APPEND _sp_flags -fPIE -D_FORTIFY_SOURCE=2)
    endif()

    target_compile_options(${tgt} ${_cscope} ${_sp_flags})

    if(CM_CRT_MODE STREQUAL "off")
      target_link_options(${tgt} ${_lscope}
        -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
    else()
      target_link_options(${tgt} ${_lscope}
        -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
    endif()
  endif()
endfunction()

# ---------------------------------------------------------------------------
# LTO
# ---------------------------------------------------------------------------
function(cm_apply_lto tgt enabled)
  _cm_flag_scope(${tgt} _cscope)
  _cm_link_scope(${tgt} _lscope)

  if(NOT enabled)
    return()
  endif()

  if(TGT_ABI STREQUAL "msvc")
    if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
      target_compile_options(${tgt} ${_cscope} /GL)
      target_link_options(${tgt} ${_lscope} /LTCG /OPT:REF /OPT:ICF)
    else()
      # clang-cl 不支持 /GL，用 LTO
      target_compile_options(${tgt} ${_cscope} -flto)
      target_link_options(${tgt} ${_lscope} -flto /OPT:REF /OPT:ICF)
    endif()
  elseif(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    target_compile_options(${tgt} ${_cscope} -flto=auto -ffat-lto-objects)
    target_link_options(${tgt} ${_lscope} -flto=auto)
  else()
    target_compile_options(${tgt} ${_cscope} -flto)
    target_link_options(${tgt} ${_lscope} -flto)
  endif()
endfunction()

# ---------------------------------------------------------------------------
# 运行库
# ---------------------------------------------------------------------------
function(cm_apply_runtime tgt)
  _cm_link_scope(${tgt} _lscope)

  if(TGT_ABI STREQUAL "msvc")
    # 默认动态 CRT (/MD)；CM_STATIC_CRT=ON 时静态 (/MT)
    if(CM_STATIC_CRT)
      set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
          CACHE STRING "" FORCE)
    else()
      set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL"
          CACHE STRING "" FORCE)
    endif()
    message(STATUS "MSVC runtime: ${CMAKE_MSVC_RUNTIME_LIBRARY}")
    return()
  endif()

  if(TGT_ABI STREQUAL "mingw")
    # 无 CRT 构建里 -nostdlib 已经排除所有默认库，-static-libgcc 无意义
    if(NOT CM_CRT_MODE STREQUAL "off")
      return()
    endif()
    # MinGW：静态 gcc 运行时，避免依赖 libgcc_s 与 libwinpthread
    if(CM_STATIC_CRT)
      target_link_options(${tgt} ${_lscope} -static -static-libgcc)
    else()
      target_link_options(${tgt} ${_lscope} -static-libgcc)
    endif()
  elseif(TGT_ABI STREQUAL "musl")
    # musl 默认就是全静态，确保没有动态解释器
    target_link_options(${tgt} ${_lscope} -static)
  endif()
endfunction()

# ---------------------------------------------------------------------------
# 无 CRT 构建
#
#   Windows MSVC / clang-cl : /NODEFAULTLIB + /ENTRY:entry，只链 kernel32
#   Windows MinGW           : -nostdlib + -Wl,-e,entry，只链 kernel32
#   Linux                   : -nostdlib -static + 自定义 _start，纯 syscall
#
# 调用前源码必须自带入口点：
#   Windows -> void entry(void)
#   Linux   -> void _start(void)
# ---------------------------------------------------------------------------
function(cm_apply_crt_mode tgt)
  # CM_CRT_MODE:
  #   off  —— 正常链接 CRT
  #   mini —— 极小 CRT：不链 CRT，但保留 /GS、栈 canary，由 minicrt 提供符号
  #   full —— 完全无 CRT：禁用 /GS 与栈保护，所有符号自己承担
  if(CM_CRT_MODE STREQUAL "off")
    return()
  endif()

  target_compile_definitions(${tgt} PRIVATE CM_NO_CRT=1)
  if(CM_CRT_MODE STREQUAL "mini")
    target_compile_definitions(${tgt} PRIVATE CM_MINI_CRT=1)
  endif()

  if(TGT_OS STREQUAL "windows")
    if(TGT_ABI STREQUAL "msvc")
      if(CM_CRT_MODE STREQUAL "full")
        target_compile_options(${tgt} PRIVATE /GS- /Oi-)
      endif()
      target_link_options(${tgt} PRIVATE
        /NODEFAULTLIB /ENTRY:entry /SUBSYSTEM:CONSOLE /INCREMENTAL:NO)
      target_link_libraries(${tgt} PRIVATE kernel32)
    else()
      if(CM_CRT_MODE STREQUAL "full")
        target_compile_options(${tgt} PRIVATE
          -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables)
      endif()
      target_link_options(${tgt} PRIVATE
        -nostdlib -Wl,-e,entry -Wl,--subsystem,console)
      target_link_libraries(${tgt} PRIVATE kernel32)
    endif()
  else()
    if(CM_CRT_MODE STREQUAL "full")
      target_compile_options(${tgt} PRIVATE -fno-stack-protector -fno-builtin)
    endif()
    target_link_options(${tgt} PRIVATE -nostdlib -static -Wl,-e,_start)
  endif()
endfunction()







