@echo off
setlocal
cd /d "%~dp0\.."

call "%~dp0\build.bat"
if errorlevel 1 exit /b %ERRORLEVEL%

java -cp target\securechat-all.jar securechat.tools.DemoScenarioRunner e2e
exit /b %ERRORLEVEL%
