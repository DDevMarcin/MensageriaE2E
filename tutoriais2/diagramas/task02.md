# Diagrama de Sequência — Task 02 (TLS 1.3 e Verificação de Hostname)

> Explicação da task: [../task02.txt](../task02.txt)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant TF as TransportFactory
    participant TC as TlsContexts
    participant S as Server / ClientConnection
    participant Log as SecureLog

    Note over C,S: Inicialização (TLS 1.3 obrigatório; dev.mode só em loopback)
    S->>TC: createServerContext(server-tls.p12, TLS_KEYSTORE_PASS)
    S->>TF: createServerSocket(port) [TLSv1.3 + AES-GCM]
    C->>TC: createClientContext(cacerts padrão ou truststore dev)

    Note over C,S: Conexão e Handshake TLS 1.3
    C->>TF: connect("localhost", port, timeout)
    TF->>TC: applyClientParameters(ssl) [TLSv1.3 + endpointId="HTTPS"]
    TF->>S: TCP + TLS 1.3 ClientHello (com SNI = hostname)
    S->>TF: accept() -> completeServerHandshake(socket)
    S-->>TF: ServerHello + Certificado X.509 + Finished

    alt Cliente TLS 1.2 OU Cert não confiável OU Hostname != SAN
        TF-->>C: Fecha socket + SSLHandshakeException
        S->>Log: warn("Handshake TLS recusado")
    else Cadeia válida + Hostname bate + TLSv1.3 confirmado
        TF->>Log: tlsEstablished(SSLSession) [protocolo + cipher]
        S->>Log: tlsEstablished(SSLSession) [protocolo + cipher]
        Note over C,S: Túnel TLS 1.3 ativo -> segue handshake TP3 e E2E cifrados dentro do túnel
    end
```
