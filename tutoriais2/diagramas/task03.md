# Diagrama de Sequência — Task 03 (Certificado Real Let's Encrypt)

> Explicação da task: [../task03.txt](../task03.txt)

```mermaid
sequenceDiagram
    autonumber
    actor Aluno as Aluno / Operador
    participant ACME as Certbot + DuckDNS + Let's Encrypt
    participant Pack as scripts/tls-pack-letsencrypt
    participant S as Server (TLS 1.3)
    participant C as check-tls / Client (cacerts JDK)

    Note over Aluno,Pack: Preparação única (validade 90 dias)
    Aluno->>ACME: Desafio DNS-01 (_acme-challenge TXT)
    ACME-->>Aluno: fullchain.pem (cadeia completa) + privkey.pem
    Aluno->>Pack: TLS_KEYSTORE_PASS (env) + PEMs
    Pack-->>Aluno: certs/server-tls.p12 (PKCS#12, alias=tls, fora do Git)
    Aluno->>S: config/server.properties + /etc/hosts (dominio -> 127.0.0.1)

    Note over S,C: Validação real com truststore padrão do JDK (cacerts)
    C->>S: TLS 1.3 ClientHello (SNI = marciosegjunior.duckdns.org)
    S-->>C: ServerHello + Cadeia X.509 (4 certs: folha -> YE2 -> Root YE -> ISRG Root X2)
    C->>C: Valida cadeia até ISRG Root X1 no cacerts + SAN == hostname (HTTPS)
    C-->>Aluno: OK: TLSv1.3 + TLS_AES_128_GCM_SHA256 + cadeia Let's Encrypt

    Note over S,C: Teste negativo — conexão por IP (127.0.0.1)
    C->>S: TLS 1.3 ClientHello para 127.0.0.1
    S-->>C: Cadeia X.509 (SAN = DNS:marciosegjunior.duckdns.org)
    C->>C: Verificação HTTPS falha (127.0.0.1 != SAN)
    C-->>S: Fatal alert: certificate_unknown
    C-->>Aluno: Conexão recusada (proteção anti-MITM confirmada)
```
