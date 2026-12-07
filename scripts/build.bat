@echo off
setlocal
cd /d "%~dp0\.."

call mvnw.cmd -q -DskipTests package %*
exit /b %ERRORLEVEL%
