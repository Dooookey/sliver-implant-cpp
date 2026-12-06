@echo off
REM ==========================================================================
REM  zig-cc.cmd -- expose "zig cc" as a single C compiler for CMake
REM
REM  CMake's CMAKE_C_COMPILER must be a single executable, but zig needs a
REM  subcommand. This wrapper reads:
REM    CM_ZIG_BIN      directory containing zig.exe   (optional)
REM    CM_ZIG_TARGET   target triple, e.g. x86_64-linux-gnu  (optional)
REM
REM  NOTE: keep this file pure ASCII. cmd.exe decodes .cmd files with the
REM  OEM code page (936/GBK on Chinese Windows), so UTF-8 Chinese comments
REM  turn into garbage that gets executed as commands.
REM ==========================================================================
setlocal

if defined CM_ZIG_BIN (
    set "ZIG=%CM_ZIG_BIN%\zig.exe"
) else (
    set "ZIG=zig"
)

if defined CM_ZIG_TARGET (
    "%ZIG%" cc -target %CM_ZIG_TARGET% %*
) else (
    "%ZIG%" cc %*
)

exit /b %ERRORLEVEL%
