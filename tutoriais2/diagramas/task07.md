# Diagrama de Sequência — Task 07 (Fluxo Integrado Completo TP4 + TP3 + AuthPolicy)

> Explicação da task: [../task07.txt](../task07.txt)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (AuthState + OidcLogin)
    participant S as Server / ClientConnection
    participant AH as AuthHandler + GoogleIdTokenVerifier
    participant P as AuthPolicy (sub -> count)
    participant REG as SessionRegistry / Session

    Note over C,S: 1. Túnel TLS 1.3 (Let's Encrypt + HTTPS hostname)
    C->>S: Handshake TLS 1.3 (SNI + cacerts)
    S-->>C: TLSv1.3 estabelecido (AES-GCM)

    Note over C,P: 2. Autenticação OIDC + Política de Autorização
    S->>AH: authenticate() [estado CHALLENGED]
    AH->>C: 0x10 AUTH_CHALLENGE (nonce_srv 32B)
    C->>C: OidcLogin (PKCE S256 + 127.0.0.1/callback) -> id_token
    C->>AH: 0x11 AUTH_TOKEN (id_token)
    AH->>AH: GoogleIdTokenVerifier (RS256/JWKS + 10 claims)
    AH->>P: checkAndAcquire(user) [domínio, bloqueios, max.connections.per.user]

    alt Política negou (domínio/bloqueio/limite)
        P-->>AH: PolicyDenyReason (SecureLog.policyDenied)
        AH->>C: 0x13 AUTH_FAIL (0x03 ou 0x05) + fecha [CLOSED]
    else Autorizado (slot de sub reservado)
        AH->>C: 0x12 AUTH_OK (client_id gerado no servidor, displayName)
        C->>C: Salva AuthState + adota selfId = client_id do AUTH_OK

        Note over C,REG: 3. Handshake TP3 + E2E intacto dentro do túnel TLS 1.3
        C->>S: 0x01 HELLO (client_id do AUTH_OK, pk_C) [estado AUTHENTICATED]
        S->>S: Valida HELLO.client_id == assignedClientId
        S-->>C: 0x02 HELLO_REPLY (RSA-PSS + cert pinado)
        S->>REG: register(Session com googleSub, email, authenticatedAt — ZERO chaves E2E)
        S-->>C: 0x03 CONTROL (REGISTER_OK + PEER_LIST inalterado) [estado REGISTERED]
        C->>S: 0x04 E2E (relay cego — servidor não decifra)

        Note over S,P: 4. Encerramento ou erro (sempre em finally)
        S->>P: releaseUserSlot(googleSub) (decrementa contador atômico)
        S->>REG: removeIfSame + closeAndWipe(keyCtrl) + PEER_LEFT
    end
```
