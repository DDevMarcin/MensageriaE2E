# Diagrama de Sequência — Task 05 (Validação Real do ID Token — Nimbus + JWKS)

> Explicação da task: [../task05.txt](../task05.txt)

```mermaid
sequenceDiagram
    autonumber
    participant AH as AuthHandler
    participant G as GoogleIdTokenVerifier
    participant V as IdTokenValidator
    participant OIDC as Google Discovery / JWKS (HTTPS)

    AH->>G: verify(idToken, expectedNonce)
    G->>V: verify(idToken, expectedNonce)
    V->>V: 1. Tamanho <= 4096 B + JWTParser.parse (rejeita PlainJWT)
    V->>V: 2. Exige alg == RS256 e kid presente (bloqueia HS256 / alg:none)
    V->>G: findKey(kid)

    alt Cache vazio ou expirado (TTL 1 h)
        G->>OIDC: GET /.well-known/openid-configuration
        OIDC-->>G: jwks_uri
        G->>OIDC: GET jwks_uri
        OIDC-->>G: JWKSet (chaves RSA públicas)
    else kid não está no cache e cooldown (30 s) já passou
        G->>OIDC: GET jwks_uri (rotação de chaves)
        OIDC-->>G: JWKSet atualizado
    end

    G-->>V: RSAPublicKey (ou null -> UNKNOWN_KID)
    V->>V: 3. Verifica assinatura RS256 (Nimbus RSASSAVerifier)
    V->>V: 4-7. Valida iss, aud/azp, exp, iat + MAX_TOKEN_AGE + clockSkew
    V->>V: 8-10. Valida nonce (tempo constante), sub, email e email_verified==true

    alt Alguma regra falhou
        V-->>AH: AuthException(failCode grosseiro, AuthFailureReason)
    else Todas as 10 regras válidas
        V-->>AH: AuthenticatedUser(sub, email, name, emailDomain)
    end
```
