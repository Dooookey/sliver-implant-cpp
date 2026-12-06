@echo off
REM ==========================================================================
REM  zig-ar.cmd -- expose "zig ar" as an archiver for CMake
REM
REM  Keep this file pure ASCII (see zig-cc.cmd for the reason).
REM ==========================================================================
setlocal

if defined CM_ZIG_BIN (
    set "ZIG=%CM_ZIG_BIN%\zig.exe"
) else (
    set "ZIG=zig"
)

"%ZIG%" ar %*
exit /b %ERRORLEVEL%
