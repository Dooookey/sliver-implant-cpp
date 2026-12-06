@echo off
REM ---------------------------------------------------------------------------
REM  verify-windows-channels.cmd
REM
REM  Runs the Windows-host channels that need the MSVC environment (INCLUDE/LIB),
REM  which only vcvars provides. Called via cmd so the environment is real:
REM
REM      cmd /c implant-cpp\tests\scripts\verify-windows-channels.cmd
REM
REM  Channels:
REM    msvc-ninja   cl.exe + Ninja            (Ninja instead of the VS generator)
REM    clang-cl     clang-cl + Ninja          (MSVC ABI, different front end)
REM
REM  TEMP is redirected into the build tree: on this class of host, child
REM  processes are denied writes under the user profile, and MSBuild/link fail
REM  there with MSB6003 / MSB3191 before producing anything.
REM ---------------------------------------------------------------------------
setlocal
set "SRC=%~dp0..\.."
cd /d "%SRC%" || exit /b 1

set "VCVARS=D:\dev\CMake\buildtools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" (
    echo vcvars64.bat not found: %VCVARS%
    exit /b 1
)

set "OUT=%SRC%\build\verify-windows-channels"
if exist "%OUT%" rmdir /s /q "%OUT%"
mkdir "%OUT%" 2>nul

call "%VCVARS%" >nul 2>&1
if errorlevel 1 (
    echo vcvars64 failed
    exit /b 1
)

set "TEMP=%OUT%\tmp"
set "TMP=%TEMP%"
mkdir "%TEMP%" 2>nul

call :channel msvc-ninja
call :channel clang-cl

echo.
echo === summary ===
for %%d in ("%OUT%\msvc-ninja" "%OUT%\clang-cl") do (
    if exist "%%~d\bin\implant.exe" (
        for %%f in ("%%~d\bin\implant.exe") do echo %%~nxd %%~zf bytes
    )
)
exit /b 0

:channel
set "NAME=%~1"
echo.
echo === %NAME% ===
set "DIR=%OUT%\%NAME%"
if /i "%NAME%"=="clang-cl" (
    cmake -S "%SRC%" -B "%DIR%" -G Ninja -DBUILD_TESTING=OFF ^
          -DCMAKE_TOOLCHAIN_FILE="%SRC%\cmake\toolchains\windows-clang-cl.cmake" >"%OUT%\%NAME%.cfg.log" 2>&1
) else (
    cmake -S "%SRC%" -B "%DIR%" -G Ninja -DBUILD_TESTING=OFF ^
          -DCMAKE_TOOLCHAIN_FILE="%SRC%\cmake\toolchains\windows-msvc-ninja.cmake" >"%OUT%\%NAME%.cfg.log" 2>&1
)
if errorlevel 1 (
    echo configure FAILED - last lines:
    powershell -NoProfile -Command "Get-Content '%OUT%\%NAME%.cfg.log' -Tail 12"
    goto :eof
)
findstr /b /c:"-- sliver" "%OUT%\%NAME%.cfg.log"

cmake --build "%DIR%" >>"%OUT%\%NAME%.build.log" 2>&1
if errorlevel 1 (
    echo build FAILED - last lines:
    powershell -NoProfile -Command "Get-Content '%OUT%\%NAME%.build.log' -Tail 12"
    goto :eof
)
if exist "%DIR%\bin\implant.exe" (
    for %%f in ("%DIR%\bin\implant.exe") do echo    artifact: %%~zf bytes
) else (
    echo    artifact missing
)
goto :eof
