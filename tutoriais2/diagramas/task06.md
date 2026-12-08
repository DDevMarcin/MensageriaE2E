# Diagrama de Sequência — Task 06 (Login OIDC no Cliente — Authorization Code + PKCE)

> Explicação da task: [../task06.txt](../task06.txt)

```mermaid
sequenceDiagram
    autonumber
    participant C as OidcLogin (Cliente)
    participant D as OidcDiscovery / Pkce
    participant L as LoopbackReceiver (127.0.0.1:0)
    participant B as Navegador (Usuário)
    participant G as Google OIDC (/authorize e /token)

    C->>D: fetch(openid-configuration) + Pkce.generate() + randomState()
    D-->>C: authorization_endpoint, token_endpoint, code_verifier, code_challenge (S256), state
    C->>L: Inicia HttpServer somente em 127.0.0.1 (porta aleatória)
    C->>B: Desktop.browse(/authorize?scope=openid+email+profile&state&nonce&code_challenge=S256)
    B->>G: Usuário autentica direto no Google (app nunca vê a senha)
    G-->>B: Redirect 302 -> http://127.0.0.1:<porta>/callback?code=...&state=...
    B->>L: GET /callback?code=...&state=...

    alt error= presente OU state divergente
        L-->>B: HTTP 400 (HTML de erro)
        L-->>C: IOException + encerra HttpServer
    else state válido (tempo constante) e code presente
        L-->>B: HTTP 200 ("Login concluído, pode fechar esta aba")
        L-->>C: code + encerra HttpServer
        C->>G: POST /token (grant_type, code, code_verifier, client_id, client_secret, redirect_uri)
        G->>G: Confere SHA-256(code_verifier) == code_challenge
        G-->>C: JSON com id_token (JWT RS256 com nonce)
        C->>C: Validação parcial no cliente (iss, aud, exp, nonce)
        Note over C: id_token pronto para envio ao servidor em 0x11 AUTH_TOKEN
    end
```
