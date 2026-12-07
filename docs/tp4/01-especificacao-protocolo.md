# 01 — Especificação do Protocolo do TP4 (normalizada)

## 1. Objetivo
Adicionar ao sistema do TP3 duas camadas **sem mudar o E2E**:
- **TLS 1.3** protege o transporte: confidencialidade, integridade e autenticação do servidor; esconde metadados (`client_id`, `pk_C`, framing, tamanhos).
- **OAuth 2.0 / OIDC (Google)** autentica usuários reais: só quem tem ID Token válido usa o sistema (nada de conexões anônimas), permitindo auditoria e controle de acesso.

## 2. O que muda e o que NÃO muda
| Muda | Não muda |
|---|---|
| Canal TCP vira TLS 1.3 (cert. Let's Encrypt, hostname verificado) | Modelo E2E (X25519 + HKDF-SHA256 + AES-128-GCM) |
| Nova fase de autenticação (OIDC) antes do handshake TP3 | `seq_no`, nonce `IV_base \|\| seq_no`, anti-replay |
| Sessão do servidor passa a guardar `google_sub` e `email` | Handshake TP3 (HELLO / HELLO_REPLY com RSA-PSS) — continua, agora **dentro** do túnel (defesa em profundidade) |
| `client_id` é gerado pelo servidor no `AUTH_OK` (D3) | Servidor continua relay e incapaz de decifrar E2E |

## 3. TLS 1.3
- Versão: **somente TLS 1.3** (cliente e servidor). TLS 1.2 ou inferior → handshake falha.
- Cipher suites: `TLS_AES_128_GCM_SHA256` (obrigatória/recomendada); `TLS_AES_256_GCM_SHA384` pode ser aceita.
- Servidor: certificado X.509 **emitido pelo Let's Encrypt** (cadeia completa: folha + intermediária).
- Cliente: valida a cadeia com o **truststore padrão do JDK** e **verifica o hostname** (conecta usando o nome DNS, não o IP; assim SNI e verificação usam o hostname).
- Autenticação de usuário **não** é por certificado de cliente (mTLS não é usado); é via OIDC.
- A assinatura RSA-PSS do handshake TP3 e o `server.crt` pinado **continuam**, com par RSA **separado** do certificado TLS (D1).

## 4. Fluxo completo
```
 1. C → S : conexão TCP + handshake TLS 1.3 (cliente verifica cadeia + hostname)
 2. S → C : AUTH_CHALLENGE (nonce_srv, 32 B aleatórios)
 3. C     : abre o navegador (Authorization Code + PKCE, scope "openid email profile",
            nonce = base64url(nonce_srv)); recebe o code no loopback; troca por ID Token
 4. C → S : AUTH_TOKEN (id_token)
 5. S     : valida ID Token (§6) + política (§8); gera client_id (UUIDv4)
 6. S → C : AUTH_OK (client_id, nome de exibição)            | AUTH_FAIL (código) + fecha
 7. C → S : HELLO (client_id + pk_C)                         [TP3, dentro do TLS]
 8. S → C : HELLO_REPLY (pk_S + assinatura RSA-PSS + cert + salt_srv)   [TP3]
 9. S     : registra sessão (client_id, pk_C, salt, google_sub, email); REGISTER_OK + PEER_LIST;
            PEER_JOINED aos demais                                       [TP3]
10. Clientes derivam chaves E2E (ECDH + HKDF) e trocam frames E2E        [TP3]
```
O enunciado lista: Conexão TLS → ID Token → OK → handshake TP3. Os passos 2–3 (desafio do servidor) são o único acréscimo e servem para ligar o token à conexão (D2).

## 5. Mensagens novas (dentro do framing TP3: `[len 4B][type 1B][payload]`)
| type | Sentido | Payload |
|---|---|---|
| `0x10 AUTH_CHALLENGE` | S→C | `nonce_srv (32B)` |
| `0x11 AUTH_TOKEN` | C→S | `token_len (2B big-endian) \|\| id_token (UTF-8, JWT compacto)`; máx. 4096 B |
| `0x12 AUTH_OK` | S→C | `client_id (16B) \|\| name_len (1B) \|\| name (UTF-8, ≤ 255B)` |
| `0x13 AUTH_FAIL` | S→C | `code (1B)`: `0x01 TOKEN_INVALID`, `0x02 TOKEN_EXPIRED`, `0x03 NOT_AUTHORIZED`, `0x04 TIMEOUT`, `0x05 TOO_MANY_CONNECTIONS` |
- Tipos do TP3 (`0x01..0x04`) e seus formatos **não mudam**.
- `AUTH_FAIL` usa códigos **grosseiros** de propósito: o motivo detalhado (ex.: "aud errado") vai só para o log do servidor, não para o cliente.
- Antes do `AUTH_OK`: limite de frame **menor** (`MAX_PREAUTH_FRAME` = 4608 B) e timeouts curtos.

## 6. Validação do ID Token no servidor (checklist obrigatório)
Implementar em `IdTokenValidator` (escrito por nós). Qualquer falha → `AUTH_FAIL` + log do motivo + fechar.
1. Formato JWT compacto (3 partes), tamanho ≤ 4096 B.
2. Cabeçalho: `alg == RS256` (rejeitar `none`, HS*, ES* etc.); `kid` presente e existente no JWKS do Google.
3. **Assinatura** verificada com a chave pública do JWKS (`jwks_uri` do documento de descoberta do Google; cache + recarga ao ver `kid` novo, com limite de frequência).
4. `iss` ∈ { `https://accounts.google.com`, `accounts.google.com` }.
5. `aud` contém o **client_id do app Google** configurado (se `aud` for lista com mais de um valor, exigir `azp` == client_id).
6. `exp`: agora ≤ `exp` + tolerância de relógio (60 s).
7. `iat`: não pode estar no futuro (além da tolerância) e **idade máxima** `MAX_TOKEN_AGE` (padrão 600 s) (D5).
8. `nonce` == `base64url(nonce_srv)` **desta conexão** (comparação em tempo constante). Token sem `nonce` → rejeitar.
9. `sub` presente e não vazio.
10. `email` presente e `email_verified == true` (booleano) antes de confiar no e-mail.
Resultado: `AuthenticatedUser(sub, email, name, emailDomain)`.
Cliente (RP do OIDC): após trocar o `code`, confere `iss`, `aud`, `exp` e `nonce` do token recebido antes de enviá-lo (a assinatura já vem protegida por TLS do endpoint de token).

## 7. Fluxo OIDC no cliente (Authorization Code + PKCE)
1. Ler documento de descoberta `https://accounts.google.com/.well-known/openid-configuration` (endpoints de autorização/token e `jwks_uri`).
2. Gerar `code_verifier` (32 bytes aleatórios em base64url, sem padding), `code_challenge = BASE64URL(SHA256(code_verifier))`, método `S256`, `state` aleatório.
3. Subir um receptor HTTP **em 127.0.0.1**, porta livre aleatória (`http://127.0.0.1:<porta>/callback` é o `redirect_uri`).
4. Abrir o navegador na URL de autorização (`response_type=code`, `scope=openid email profile`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`).
5. Receber `code` + `state` no callback; **conferir `state`**; tratar `error=`; responder uma página "pode fechar esta aba"; encerrar o receptor; timeout (padrão 120 s).
6. `POST` ao endpoint de token (`grant_type=authorization_code`, `code`, `client_id`, `client_secret`, `code_verifier`, `redirect_uri`).
7. Extrair `id_token` da resposta JSON; validar (§6, parte do cliente); enviar em `AUTH_TOKEN`.
O `client_secret` de um app "Desktop" do Google não é confidencial (cliente público), mas fica fora do Git por higiene.

## 8. Autorização (política do servidor, configurável)
- `auth.allowed.domains`: lista de domínios de e-mail aceitos (vazio = qualquer).
- `auth.blocked.emails` / `auth.blocked.subs`: lista de bloqueio.
- `auth.max.connections.per.user`: máximo de conexões simultâneas por `sub` (padrão 2).
Violação → `AUTH_FAIL(NOT_AUTHORIZED | TOO_MANY_CONNECTIONS)`.

## 9. Máquina de estados da conexão (servidor)
```
TLS_UP --(envia AUTH_CHALLENGE)--> CHALLENGED --(AUTH_TOKEN válido + política ok)--> AUTHENTICATED
AUTHENTICATED --(HELLO com client_id atribuído)--> REGISTERED  (fluxo TP3 normal)
Qualquer estado --(msg inesperada | timeout | erro de framing)--> CLOSED
```
`HELLO` só é aceito em `AUTHENTICATED`, com `client_id` **igual** ao atribuído no `AUTH_OK`; `AUTH_TOKEN` só em `CHALLENGED`; mensagens E2E só em `REGISTERED`.

## 10. Decisões de projeto (resolvem ambiguidades do enunciado)
- **D1 — Duas identidades do servidor:** certificado TLS (Let's Encrypt, para o canal) e par RSA autoassinado pinado do TP3 (assina o `H` do handshake). Mantém a defesa em profundidade pedida e evita misturar cadeias de confiança.
- **D2 — Nonce emitido pelo servidor:** o `nonce` do OIDC é o desafio da conexão. Assim um ID Token roubado não serve em outra conexão (nonce diferente). O enunciado diz "nonce se for usado"; usamos.
- **D3 — `client_id` gerado pelo servidor** (UUIDv4) no `AUTH_OK`, e o `HELLO` precisa trazê-lo. Atende "o servidor cria client_id" e "cliente envia client_id + pk_C" e impede que um usuário autenticado escolha o `client_id` de outro.
- **D4 — Ordem:** TLS → `AUTH_CHALLENGE` → login → `AUTH_TOKEN` → `AUTH_OK` → handshake TP3.
- **D5 — `MAX_TOKEN_AGE` = 600 s e tolerância de relógio = 60 s** (configuráveis). O token é usado logo após o login; idade curta reduz a janela de roubo.
- **D6 — Modo dev:** `dev.mode=true` habilita TCP puro e `DevIdTokenVerifier`; só com bind em loopback; aviso no console. Nunca é o padrão.
- **D7 — Política padrão:** `auth.max.connections.per.user=2` (permite demo com 2 clientes na mesma conta; com 2+ contas Google também funciona).
- **D8 — Tokens não são guardados:** o servidor guarda `sub`/`email` na sessão, **não** o ID Token. O cliente mantém o token só em memória durante a autenticação (limitação: `String` imutável não é zerável — citar no `.txt`).
- **D9 — `PEER_LIST`/`PEER_JOINED` não mudam** (sem e-mail). Mostrar nome/e-mail do peer é extra opcional (T10).
- **Limitação a documentar:** o servidor conhece e-mail/`sub` de cada sessão (metadados de identidade), embora nunca o conteúdo das mensagens.
