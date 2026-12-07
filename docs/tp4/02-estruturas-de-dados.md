# 02 — Estruturas de Dados e Mudanças no Código (TP4)

> Complementa `docs/tp3/02-estruturas-de-dados.md` do TP3 (que continua valendo). Aqui só o que o TP4 **acrescenta ou altera**.

## 1. Mudanças no código existente do TP3
| Classe / área | Mudança |
|---|---|
| Build | Layout Maven; testes migram para JUnit 5 (manter ≥ 43 testes passando) |
| `Server` | Aceita via `TransportFactory` (TLS por padrão); `ConnectionState`; delega auth ao `AuthHandler` antes de qualquer fluxo TP3 |
| `ClientConnection` | Só entra no loop TP3 após `AUTHENTICATED`; `HELLO.client_id` deve ser o atribuído |
| `Session` | Novos campos `googleSub`, `email`, `authenticatedAt` |
| `SessionRegistry` | Contagem de conexões por `sub` (para `max.connections.per.user`), decrementada no `finally` |
| `Client` / `ClientHandshake` | Conecta via `TransportFactory`; faz login OIDC; **recebe** `client_id` do `AUTH_OK` (não gera mais) |
| `Messages` / `Constants` | Tipos `0x10..0x13`, `MAX_PREAUTH_FRAME`, códigos `AUTH_FAIL` |
| `SecureLog` | Métodos tipados novos (§4); nada que aceite token/segredo |
| `TamperProxy` | Continua operando sobre bytes TCP: com TLS só enxerga registros cifrados (é a demo de "TLS esconde metadados"); modos `bitflip/replay/badframe` do E2E rodam em **modo dev** |
| `X25519Util`, `Hkdf`, `AesGcm`, `RsaPss`, `PeerState`, `PeerTable` | **Sem mudança** |

## 2. Estruturas de dados
```java
record AuthenticatedUser(String sub, String email, String name, String emailDomain) {}

interface IdTokenVerifier {            // implementações: GoogleIdTokenVerifier, DevIdTokenVerifier
    AuthenticatedUser verify(String idToken, String expectedNonce) throws AuthException;
}

enum ConnectionState { TLS_UP, CHALLENGED, AUTHENTICATED, REGISTERED, CLOSED }

// Session (servidor) — campos novos (os do TP3 permanecem)
    final String googleSub;  final String email;  final Instant authenticatedAt;

// Cliente
final class AuthState { ClientId assignedClientId; String email; String sub; String displayName; /* só memória */ }
```
- Contagem por usuário: `ConcurrentHashMap<String /*sub*/, AtomicInteger>`; incrementa em `AUTHENTICATED` e **sempre** decrementa no `finally` da conexão.
- `nonce_srv` fica só na variável local da conexão (não é guardado em `Session`).
- `AuthException` carrega um código grosseiro (para `AUTH_FAIL`) e um motivo detalhado (só para log interno).

## 3. Regras de concorrência e consistência
- Continuam as do TP3 (`ReentrantLock` em escritas de socket, uma thread de leitura por conexão, `ConcurrentHashMap`).
- O contador de conexões por `sub` é incrementado ao chegar em `AUTHENTICATED` e **sempre** decrementado no `finally` da conexão (inclusive em erro/timeout).
- O estado da conexão (`ConnectionState`) é local à thread da conexão; transições só avançam (nunca voltam para um estado anterior).
- Registrar a sessão em `SessionRegistry` só em `REGISTERED` (após `HELLO` válido); antes disso a conexão **não** aparece para outros clientes.
- A autenticação nunca bloqueia o servidor inteiro: cada conexão espera o login na sua própria virtual thread, com timeout.

## 4. Configuração (`config/*.properties`, com override por variável de ambiente)
**server.properties**
| Chave | Padrão | Observação |
|---|---|---|
| `server.port` | `8443` | |
| `tls.keystore` / env `TLS_KEYSTORE_PASS` | `certs/server-tls.p12` | senha **só** por env |
| `tp3.signing.keystore` / env `SERVER_KEYSTORE_PASS` | `certs/server.p12` | par RSA do TP3 |
| `google.client.id` | — | obrigatório (audiência `aud`) |
| `auth.timeout.seconds` | `120` | tempo para concluir o login |
| `auth.max.token.age.seconds` | `600` | D5 |
| `auth.clock.skew.seconds` | `60` | |
| `auth.allowed.domains` / `auth.blocked.emails` | vazio | |
| `auth.max.connections.per.user` | `2` | |
| `dev.mode` | `false` | só loopback |
**client.properties**
| Chave | Padrão | Observação |
|---|---|---|
| `server.host` / `server.port` | — / `8443` | **nome DNS** do certificado |
| `google.client.id` / env `GOOGLE_CLIENT_SECRET` | — | app tipo "Desktop" |
| `tls.truststore` | vazio | **apenas dev/teste**; vazio = truststore padrão do JDK |
| `oidc.login.timeout.seconds` | `120` | |
