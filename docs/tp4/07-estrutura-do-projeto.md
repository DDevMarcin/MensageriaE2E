# 07 — Estrutura do Projeto (base de referência — TP4)

> **Isto é um ponto de partida, não uma regra absoluta.** Estende `docs/tp3/07-estrutura-do-projeto.md` do TP3. Se algo ficar mais claro de outra forma (mais ou menos classes, outro nome, outro pacote), **adapte** — desde que siga os "Princípios que valem mesmo ao adaptar" (seção 4) e registre a mudança (seção 5).

## 1. Árvore base (layout Maven)
```
trabalho-pratico/
├── AGENTS.md                        # regras do TP4 (substitui o do TP3)
├── tutoriais1/                      # documentação explicativa e tutoriais do TP3 (congelada)
├── tutoriais2/                      # documentação EXCLUSIVA do TP4 (sem repetir TP3)
│   ├── EXPLICACAO_SISTEMA.txt       # estudo enxuto do TP4, atualizado a cada task
│   ├── ROTEIRO_APRESENTACAO.txt     # roteiro de 10 min do TP4, atualizado a cada task
│   ├── task00.txt, task01.txt, ...  # um .txt individual por task (explicação simples + técnica)
│   └── diagramas/                   # task00.md, task01.md, ... (diagrama de sequência Mermaid por task)
├── README.md  pom.xml  mvnw  mvnw.cmd
├── .gitignore                       # target/, certs/*.p12, certs/*.pem, config/*.properties
├── config/
│   ├── server.properties.example    # copiar para server.properties (não versionado)
│   └── client.properties.example
├── certs/
│   ├── server.crt  server.p12       # TP3: par RSA do handshake (crt público, p12 privado)
│   └── server-tls.p12               # TP4: certificado Let's Encrypt (cadeia + chave) — fora do Git
├── docs/
│   ├── tp3/                         # documentos do TP3 (referência + AGENTS-tp3.md)
│   └── tp4/                         # documentos do TP4 (valem em caso de conflito)
├── scripts/                         # build, test, run-server, run-client, gen-cert (TP3),
│                                    # gen-dev-tls-cert, tls-pack-letsencrypt, check-tls, demo-* (.sh e .bat)
├── src/main/java/securechat/
│   ├── common/                      # TP3 + Messages (0x10..0x13), Constants e SecureLog
│   │   └── log/                     # enums e tipo compacto do SecureLog (AuthFailureReason, PolicyDenyReason, UserAudit)
│   ├── tls/                         # TlsContexts (política TLS 1.3 + HTTPS hostname), TransportFactory (TLS / plainDev)
│   ├── auth/                        # núcleo da autenticação (IdTokenValidator, IdTokenVerifier, AuthenticatedUser, AuthException)
│   │   ├── config/                  # AuthConfig, ServerConfig (record), ClientConfig (record)
│   │   ├── server/                  # GoogleIdTokenVerifier, DevIdTokenVerifier, AuthPolicy, AuthHandler
│   │   └── client/                  # OidcDiscovery, Pkce, LoopbackReceiver, TokenExchange, OidcLogin
│   ├── server/                      # TP3 + ConnectionState e uso de TransportFactory/AuthHandler
│   ├── client/                      # TP3 + AuthState e uso de TransportFactory/OidcLogin
│   └── tools/                       # TamperProxy (TP3) + TlsInspector
├── src/test/java/securechat/        # espelha os pacotes de src/main (JUnit 5)
└── target/                          # saída do Maven (gerada, fora do Git)
```
Em Java, **pacote = pasta**: `src/main/java/securechat/auth/IdTokenValidator.java` começa com `package securechat.auth;`. Arquivos `.md`/`.txt` não pertencem a pacotes.

## 2. Pacotes e classes sugeridas (novos/alterados no TP4)
| Pacote | Responsabilidade | Classes sugeridas | Task |
|---|---|---|---|
| `securechat.tls` | Transporte: política/contextos TLS 1.3 e fábrica de sockets (TLS; texto puro só em dev loopback) | `TlsContexts`, `TransportFactory` | T02 |
| `securechat.auth` | Núcleo da autenticação, **independente de rede** e compartilhado | `IdTokenValidator`, `IdTokenVerifier`, `AuthenticatedUser`, `AuthException`, `AuthConfig` | T01, T05 |
| `securechat.auth.server` | Lado servidor: JWKS/Google, política, tratamento do fluxo `AUTH_*` | `GoogleIdTokenVerifier`, `DevIdTokenVerifier`, `AuthPolicy`, `AuthHandler` | T04, T05, T07 |
| `securechat.auth.client` | Lado cliente: descoberta, PKCE, navegador/loopback, troca do code | `OidcDiscovery`, `Pkce`, `LoopbackReceiver`, `TokenExchange`, `OidcLogin` | T06 |
| `securechat.server` / `client` | Como no TP3, agora usando transporte TLS e autenticação | `ConnectionState`, `AuthState` + alterações em `Server`, `ClientConnection`, `Session`, `SessionRegistry`, `Client`, `ClientHandshake` | T02, T07 |
| `securechat.tools` | Demonstração/teste | `TamperProxy`, `TlsInspector` | T02, T08 |
| `securechat.common` | Mensagens novas e constantes | `Messages`, `Constants`, `SecureLog` (métodos novos) | T01, T04 |

## 3. Direção das dependências (quem pode usar quem)
```
tools ──► common ◄── tls ◄── server ──► auth + auth.server
              ▲        ▲
              └── auth ◄┴────── client ──► auth.client
```
- `common` não importa nenhum outro pacote do projeto. `server` e `client` **nunca** se importam.
- `auth` é compartilhado (validador, interface, `AuthenticatedUser`); `auth.server` só o servidor usa; `auth.client` só o cliente.
- **Criptografia E2E e derivação de chaves ficam só em `common`/`client`** (como no TP3).

## 4. Princípios que valem mesmo ao adaptar
1. **E2E e derivação de chaves fora de `tls`, `auth` e `server`.**
2. **Dependências sempre em um sentido**, sem ciclos.
3. **`IdTokenValidator` independente de rede** (recebe as chaves por interface; `Clock` injetável) para testar com JWKS falso.
4. **Nada de `SSLContext`/`SSLSocket` espalhado:** tudo passa por `TlsContexts`/`TransportFactory` (e a verificação de hostname fica num só lugar).
5. **Toda saída de log por `SecureLog`.**
6. **Simplicidade máxima sem god classes (alvo 30–180 linhas, teto ~250 linhas):** mantenha coesão e baixo acoplamento com o **mínimo de classes e linhas necessárias**. Proibido *over-engineering* (micro-wrappers, getters manuais no lugar de `record`, reimplementação manual do que 1 função de biblioteca externa ou do JDK já resolve).
7. **Testes espelham os pacotes** de `src/main`.
8. Segredos e configuração real fora do Git (`config/*.properties`, `certs/*.p12|pem`).

## 5. Quando adaptar — e como registrar
Adapte sem cerimônia quando fizer sentido, por exemplo: dividir `Messages`; juntar `AuthHandler` em `ClientConnection` se ficar curto; renomear classes para termos que o grupo explique melhor; criar um pacote extra para o CLI.
Ao mudar, o agente deve, **na mesma task**:
1. Registrar no `tutoriais2/taskXX.txt` da task e atualizar o **MAPA DO CÓDIGO** de `tutoriais2/EXPLICACAO_SISTEMA.txt`.
2. Se for mudança estrutural (novo pacote, dependência diferente), registrar no CHANGELOG do `.txt` e ajustar este documento.
3. Conferir que os princípios da seção 4 continuam valendo.
Mudanças pequenas não precisam de permissão; as que quebrem um princípio da seção 4 devem ser **avisadas e justificadas** antes.

## 6. Onde ficam os `.md` (Antigravity)
- `AGENTS.md` na **raiz**: lido automaticamente.
- `docs/tp3/` e `docs/tp4/`: especificação e tasks, **lidos sob demanda** porque o `AGENTS.md` manda o agente lê-los.
- Mantenha regras automáticas curtas; conteúdo longo fica em `docs/`.

## 7. Convenções de nomes
- Classes em `PascalCase`, métodos/variáveis em `camelCase`, constantes em `UPPER_SNAKE_CASE`.
- Nomes de código em inglês; **comentários e Javadoc em português** explicando o "porquê" criptográfico.
- Testes: `<Classe>Test` no mesmo pacote espelhado em `src/test/java`.
- Scripts em `kebab-case` com `.sh` e `.bat`; configuração em `config/*.properties`.
