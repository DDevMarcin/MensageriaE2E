@echo off
setlocal

set "ROOT_DIR=%~dp0.."

if "%~2"=="" (
    echo Uso: %~nx0 ^<caminho\fullchain.pem^> ^<caminho\privkey.pem^> [saida.p12]
    echo Exemplo ^(PowerShell^):
    echo   $env:TLS_KEYSTORE_PASS = "sua-senha-forte"
    echo   .\scripts\tls-pack-letsencrypt.bat C:\certs\fullchain.pem C:\certs\privkey.pem
    exit /b 1
)

set "FULLCHAIN=%~1"
set "PRIVKEY=%~2"
if "%~3"=="" (
    set "OUT=%ROOT_DIR%\certs\server-tls.p12"
) else (
    set "OUT=%~3"
)

where openssl >nul 2>&1
if errorlevel 1 (
    echo Erro: 'openssl' nao encontrado no PATH. Instale OpenSSL ou use o OpenSSL do Git Bash.
    exit /b 1
)

if not exist "%FULLCHAIN%" (
    echo Erro: arquivo fullchain nao encontrado: %FULLCHAIN%
    exit /b 1
)

if not exist "%PRIVKEY%" (
    echo Erro: arquivo privkey nao encontrado: %PRIVKEY%
    exit /b 1
)

if not defined TLS_KEYSTORE_PASS (
    echo Erro: defina a variavel de ambiente TLS_KEYSTORE_PASS antes de executar.
    echo Exemplo ^(CMD^):        set TLS_KEYSTORE_PASS=sua-senha-forte
    echo Exemplo ^(PowerShell^): $env:TLS_KEYSTORE_PASS = "sua-senha-forte"
    exit /b 1
)

for %%F in ("%OUT%") do (
    if not exist "%%~dpF" mkdir "%%~dpF"
)

set "CERT_COUNT=0"
for /f %%C in ('findstr /c:"BEGIN CERTIFICATE" "%FULLCHAIN%" ^| find /c /v ""') do set "CERT_COUNT=%%C"
if %CERT_COUNT% LSS 2 (
    echo [AVISO] "%FULLCHAIN%" contem apenas %CERT_COUNT% certificado^(s^).
    echo         Para o truststore padrao do JDK validar Let's Encrypt, use fullchain.pem ^(folha + intermediaria^), nao cert.pem.
)

openssl pkcs12 -export -in "%FULLCHAIN%" -inkey "%PRIVKEY%" -name tls -out "%OUT%" -passout env:TLS_KEYSTORE_PASS
if errorlevel 1 exit /b %ERRORLEVEL%

echo Keystore PKCS#12 gerado com sucesso em: %OUT% ^(alias=tls, certificados na cadeia=%CERT_COUNT%^)
echo --- Resumo do certificado folha ---
openssl x509 -in "%FULLCHAIN%" -noout -subject -issuer -dates -ext subjectAltName 2>nul
if errorlevel 1 (
    openssl x509 -in "%FULLCHAIN%" -noout -subject -issuer -dates
)
echo Lembrete: NAO versionar arquivos .p12/.pem nem gravar TLS_KEYSTORE_PASS em server.properties.
exit /b 0
