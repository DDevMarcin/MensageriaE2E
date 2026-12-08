# Diagrama de Sequência — Task 04 (Mensagens de Autenticação e Máquina de Estados)

> Explicação da task: [../task04.txt](../task04.txt)

```mermaid
sequenceDiagram
    autonumber
    participant C as Cliente
    participant CC as ClientConnection (ConnectionState)
    participant AH as AuthHandler
    participant V as IdTokenVerifier
    participant SH as ServerHandshake (TP3)

    Note over CC: Estado inicial: TLS_UP
    CC->>CC: advanceTo(CHALLENGED)
    CC->>AH: authenticate(socket, in, out)
    AH->>C: 0x10 AUTH_CHALLENGE (nonce_srv 32B)

    alt Cliente envia HELLO ou frame != AUTH_TOKEN
        C->>AH: 0x01 HELLO (prematuro)
        AH-->>CC: AuthException(UNEXPECTED_MESSAGE)
        CC->>CC: advanceTo(CLOSED) + fecha socket
    else Timeout pré-autenticação
        AH->>C: 0x13 AUTH_FAIL (0x04 TIMEOUT)
        AH-->>CC: AuthException(TIMEOUT)
        CC->>CC: advanceTo(CLOSED) + fecha socket
    else Cliente envia 0x11 AUTH_TOKEN (<= 4608 B)
        C->>AH: 0x11 AUTH_TOKEN (id_token)
        AH->>V: verify(idToken, base64url(nonce_srv))
        alt Token inválido ou replay de nonce
            V-->>AH: AuthException(TOKEN_INVALID)
            AH->>C: 0x13 AUTH_FAIL (0x01)
            CC->>CC: advanceTo(CLOSED) + fecha socket
        else Token válido
            V-->>AH: AuthenticatedUser(sub, email, name, domain)
            AH->>C: 0x12 AUTH_OK (client_id gerado no servidor, displayName)
            AH-->>CC: AuthResult(user, assignedClientId)
            CC->>CC: advanceTo(AUTHENTICATED)
            C->>SH: 0x01 HELLO (client_id, pk_C)
            alt HELLO.client_id != assignedClientId
                SH-->>CC: ProtocolException (CLIENT_ID_MISMATCH)
                CC->>CC: advanceTo(CLOSED) + fecha socket
            else HELLO.client_id == assignedClientId
                SH->>C: 0x02 HELLO_REPLY
                CC->>CC: advanceTo(REGISTERED) -> fluxo E2E TP3
            end
        end
    end
```
