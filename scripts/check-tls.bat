@echo off
setlocal

if "%~1"=="" (
    echo Uso: %~nx0 ^<host-dns^> [porta] [truststore.p12] [senha]
    echo Exemplos:
    echo   .\scripts\check-tls.bat chat.seu-dominio.exemplo 8443                ^(truststore padrao do JDK / Let's Encrypt^)
    echo   .\scripts\check-tls.bat localhost 8443 certs\dev-truststore.p12      ^(apenas teste/dev local^)
    exit /b 1
)

set "HOST=%~1"
if "%~2"=="" (
    set "PORT=8443"
) else (
    set "PORT=%~2"
)
set "TRUSTSTORE=%~3"
set "PASS=%~4"

cd /d "%~dp0\.."

call "%~dp0\build.bat"
if errorlevel 1 exit /b %ERRORLEVEL%

if not "%TRUSTSTORE%"=="" (
    if not "%PASS%"=="" (
        java -cp target\securechat-all.jar securechat.tools.TlsInspector "%HOST%" "%PORT%" "%TRUSTSTORE%" "%PASS%"
    ) else (
        java -cp target\securechat-all.jar securechat.tools.TlsInspector "%HOST%" "%PORT%" "%TRUSTSTORE%"
    )
) else (
    java -cp target\securechat-all.jar securechat.tools.TlsInspector "%HOST%" "%PORT%"
)
exit /b %ERRORLEVEL%
