@echo off
setlocal
set "CFG=%~1"
if "%CFG%"=="" set "CFG=config\client.properties"

cd /d "%~dp0\.."
call "%~dp0\build.bat"
if errorlevel 1 exit /b %ERRORLEVEL%

java -cp target\securechat-all.jar securechat.tools.OidcLoginCheck "%CFG%"
exit /b %ERRORLEVEL%
