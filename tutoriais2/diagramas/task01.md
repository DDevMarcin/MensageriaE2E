# Diagrama de Sequência — Task 01 (Configuração Segura e Logs Tipados)

> Explicação da task: [../task01.txt](../task01.txt)

```mermaid
sequenceDiagram
    autonumber
    participant Boot as Servidor / Cliente (Boot)
    participant AC as AuthConfig
    participant FS as config/*.properties + Env do SO
    participant Cfg as ServerConfig / ClientConfig (records)
    participant Log as SecureLog
    participant UA as UserAudit + Enums (common.log)

    Note over Boot,Cfg: Parte A — Carregamento e Validação de Configuração
    Boot->>AC: loadServerConfig(path) ou loadClientConfig(path)
    AC->>FS: Lê arquivo UTF-8 e aplica override por env
    alt Arquivo contém senha/segredo ou falta chave obrigatória
        AC-->>Boot: IllegalArgumentException (sem imprimir segredos)
    else Tudo válido
        AC-->>Cfg: Cria ServerConfig / ClientConfig (char[] mascarado)
        Cfg-->>Boot: Configuração pronta (wipeSecrets() após uso)
    end

    Note over Boot,UA: Parte B — Registro de Eventos Seguros no TP4
    Boot->>Log: tlsEstablished(SSLSession)
    Log-->>Boot: Imprime protocolo e cipher negociados
    Boot->>UA: UserAudit.of(sub, email [, includeEmail])
    alt Valor inválido ou token disfarçado
        UA-->>Boot: IllegalArgumentException (bloqueado antes de logar)
    else Dados validados
        Boot->>Log: authSuccess(...) / authFailure(enum) / policyDenied(...)
        Log-->>Boot: Imprime linha segura (sub_fp, domínio, motivo)
    end
```
