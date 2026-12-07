@echo off
setlocal
cd /d "%~dp0\.."

if not exist certs mkdir certs

if defined TLS_KEYSTORE_PASS (
    set "PASS=%TLS_KEYSTORE_PASS%"
) else (
    set "PASS=changeit"
)

set "KEYSTORE=certs\dev-tls.p12"
set "CRT=certs\dev-tls.crt"
set "TRUSTSTORE=certs\dev-truststore.p12"

if exist "%KEYSTORE%" del /q "%KEYSTORE%"
if exist "%CRT%" del /q "%CRT%"
if exist "%TRUSTSTORE%" del /q "%TRUSTSTORE%"

keytool -genkeypair -alias tls -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -validity 365 -dname "CN=localhost" -ext "SAN=dns:localhost" -keystore "%KEYSTORE%" -storetype PKCS12 -storepass "%PASS%"
if errorlevel 1 exit /b %ERRORLEVEL%

keytool -exportcert -alias tls -keystore "%KEYSTORE%" -storepass "%PASS%" -file "%CRT%"
if errorlevel 1 exit /b %ERRORLEVEL%

keytool -importcert -alias dev-tls -file "%CRT%" -keystore "%TRUSTSTORE%" -storetype PKCS12 -storepass "%PASS%" -noprompt
if errorlevel 1 exit /b %ERRORLEVEL%

echo Certificado TLS de teste gerado em %KEYSTORE% (SAN=dns:localhost) e truststore em %TRUSTSTORE%.
exit /b 0
