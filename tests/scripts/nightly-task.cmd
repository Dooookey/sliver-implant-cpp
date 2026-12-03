@echo off
rem nightly-task.cmd - scheduled-task entry point for tests\scripts\nightly.ps1
rem
rem Two things this file deliberately does NOT do:
rem   1. no absolute paths - %~dp0 resolves the checkout, so the task keeps working when the
rem      repo moves or is cloned elsewhere;
rem   2. no cmd-level redirection - an earlier version used ">> build\scheduled-nightly.out"
rem      and every scheduled run after the first died instantly with "the process cannot
rem      access the file because it is being used by another process", leaving a 0-byte log
rem      and no trace in nightly.log. nightly.ps1 already writes build\nightly.log and
rem      build\nightly-soak.log itself, which is enough to tell pass from fail.
rem
rem Register with:
rem   schtasks /Create /SC DAILY /ST 03:00 /TN "SliverNightly" /TR "<repo>\implant-cpp\tests\scripts\nightly-task.cmd" /F
rem Remove with:
rem   schtasks /Delete /TN "SliverNightly" /F

setlocal
set HERE=%~dp0
powershell -NoProfile -ExecutionPolicy Bypass -File "%HERE%nightly.ps1" -WithSoak -Minutes 1 -BasePort 16400
exit /b %ERRORLEVEL%
