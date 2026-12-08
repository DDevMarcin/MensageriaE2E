# 04 — Tasks do TP4

> Execute **em ordem, uma por vez**. Ao final de cada uma: `./mvnw -q test` verde (incluindo a regressão do TP3) → criar `tutoriais2/taskXX.txt` (com explicação simples sem termos técnicos + detalhes das classes) e `tutoriais2/diagramas/taskXX.md` (diagrama de sequência da task) + atualizar em sequência `tutoriais2/EXPLICACAO_SISTEMA.txt` e `tutoriais2/ROTEIRO_APRESENTACAO.txt` (exclusivos do TP4) → marcar `[x]` → sugerir commit.
> Tasks marcadas **[AÇÃO DO ALUNO]** dependem de coisas que o agente não pode fazer (domínio, Let's Encrypt, Google Cloud): o agente prepara scripts/checklist, **para e entrega o passo-a-passo**.
> Sugestão de divisão para apresentar: T02–T03 (TLS), T04–T06 (OIDC), T07–T08 (integração e demo).

- [x] **T00 — Baseline e migração para Maven**
  - Sugerir ao aluno uma tag Git do estado atual (`tp3-final`). Criar `pom.xml` (Java 21), Maven Wrapper, mover fontes para `src/main/java` e testes para `src/test/java` (mesmos pacotes), portar o runner de testes próprio para JUnit 5 mantendo a **mesma cobertura**, ajustar `scripts/` (`.sh` e `.bat`) para `mvnw`.
  - `.gitignore` (`target/`, `certs/*.p12`, `certs/*.pem`, `config/*.properties`) e `config/*.example`.
  - *Aceite:* `./mvnw test` com **≥ 43 testes verdes**; `demo-all` do TP3 continua rodando; nenhum arquivo de lógica alterado além de mover/ajustar imports.

- [x] **T01 — Configuração e logs seguros**
  - Carregador de configuração (`properties` + override por variável de ambiente) conforme `docs/tp4/02` §4, com validação (chaves obrigatórias, tipos, faixas). Senhas/segredos só por env.
  - Novos métodos tipados de `SecureLog` (`tlsEstablished`, `authSuccess`, `authFailure`, `policyDenied`); sem API que aceite token/segredo.
  - *Aceite:* testes de configuração (faltando chave obrigatória → erro claro sem imprimir segredos); teste garantindo que `SecureLog` não expõe `String` livre de token.

- [x] **T02 — TLS 1.3 (com certificado de teste)**
  - Pacote `securechat.tls`: `TlsPolicy` (TLSv1.3, suites), `TlsContexts` (servidor com keystore; cliente com truststore padrão ou `tls.truststore` só dev), `TransportFactory` + `TlsTransport` (+ `PlainTransport` só `dev.mode`, só loopback, com aviso). Integrar em `Server` (aceitar) e `Client` (conectar). **`endpointIdentificationAlgorithm = "HTTPS"` obrigatório.**
  - `scripts/gen-dev-tls-cert` (keytool, `SAN=dns:localhost`) + truststore de teste. `TlsInspector`.
  - *Aceite:* testes 1–4 de `docs/tp4/03` §3 (TLS 1.3 ok; TLS 1.2 falha; hostname errado falha; cert não confiável falha); regressão TP3 verde.

- [x] **T03 — Certificado Let's Encrypt real [AÇÃO DO ALUNO]**
  - Agente: criar `scripts/tls-pack-letsencrypt`, `scripts/check-tls`, seção do `README.md` com o passo-a-passo (domínio, desafio DNS-01/HTTP-01, `hosts` para demo local, conversão para `.p12`, variáveis de ambiente) conforme `docs/tp4/06` §3. **Parar e pedir ao aluno** para emitir o certificado e configurar `server.properties`/`client.properties` (o agente não preenche nem imprime segredos).
  - Depois que o aluno confirmar: rodar o servidor com o cert real, cliente conectando pelo **nome DNS** com truststore padrão, e registrar a saída de `check-tls` (versão TLS, suite, emissor, validade) no `README.md`/`.txt`.
  - *Aceite:* cliente conecta sem truststore customizado; `check-tls` mostra TLSv1.3 + cadeia Let's Encrypt; conexão com nome errado falha.

- [x] **T04 — Mensagens de autenticação e máquina de estados**
  - `Messages`/`Constants`: `AUTH_CHALLENGE/TOKEN/OK/FAIL` (formatos em `docs/tp4/01` §5), `MAX_PREAUTH_FRAME`, códigos de falha. `ConnectionState`, `AuthHandler` (servidor) com timeouts pré-autenticação. Interface `IdTokenVerifier` + `DevIdTokenVerifier` (só dev). Servidor rejeita qualquer mensagem TP3 antes do `AUTH_OK`.
  - *Aceite:* testes 11–13 parciais (estado/timeout/mensagem fora de hora; `HELLO` antes de autenticar → fecha), pack/unpack com entradas malformadas → erro tratado.

- [x] **T05 — Validação do ID Token (servidor)**
  - `IdTokenValidator` (checklist de `docs/tp4/01` §6), `GoogleIdTokenVerifier` com Nimbus (JWKS via `jwks_uri` da descoberta, cache/rotação), `Clock` injetável, `AuthException` com código grosseiro + motivo interno.
  - *Aceite:* testes 5–10 de `docs/tp4/03` (todos os casos válidos/inválidos com JWKS falso, sem rede), incluindo `alg none`, confusão HS256 e `kid` desconhecido.

- [x] **T06 — Login OIDC no cliente [AÇÃO DO ALUNO para testar com Google real]**
  - `auth.client`: `OidcDiscovery`, `Pkce`, `LoopbackReceiver` (127.0.0.1, porta aleatória, `state`, timeout), `TokenExchange`, `OidcLogin` (usa `nonce_srv` do desafio). Validação parcial no cliente (`iss`, `aud`, `exp`, `nonce`).
  - Guia para o aluno criar o projeto/credencial no Google Cloud (`docs/tp4/06` §4) e preencher `client.properties` + `GOOGLE_CLIENT_SECRET`. **Parar e pedir** isso antes do teste real.
  - *Aceite:* testes 14 (vetor RFC 7636, `state` divergente, `error=`, bind só em loopback); login real funciona e o cliente obtém `id_token` válido (aluno confirma).

- [x] **T07 — Integração com o handshake do TP3**
  - Fluxo completo de `docs/tp4/01` §4: `AUTH_OK` entrega `client_id` gerado pelo servidor; `HELLO` precisa trazê-lo; `Session` ganha `googleSub/email/authenticatedAt`; `AuthPolicy` (domínios, bloqueios, `max.connections.per.user`) com contador e `finally`; cliente armazena `AuthState`. `PEER_LIST` e E2E **inalterados**.
  - *Aceite:* testes 11, 12, 13, 15 e 16 (integração ponta a ponta com IdP falso; **regressão TP3 ≥ 43 verdes**); servidor sem nenhuma chave E2E (revisão do código).

- [ ] **T08 — Testes de segurança e demos do TP4**
  - Scripts `demo-tp4-*`: (a) login + TLS + E2E; (b) usuário sem token / token inválido / expirado rejeitado; (c) `sniff` do `TamperProxy` **com TLS** (ilegível) × **modo dev sem TLS** (client_id/pk_C visíveis); (d) TLS 1.2 recusado; (e) host errado recusado. Demos de ataque do TP3 mantidas em modo dev.
  - *Aceite:* todos os testes de `docs/tp4/03` §3 verdes; cada demo tem comando documentado no `README.md`.

- [ ] **T09 — Robustez, segredos e auditoria**
  - Auditar logs e repositório: `grep` por `id_token`, `client_secret`, `code_verifier`, `Authorization`, `printStackTrace`, `System.out` fora de `SecureLog`/`Cli`; `git ls-files` sem `.p12/.pem/*.properties` reais; `-Djavax.net.debug` desligado. Tratar queda de rede durante o login, JWKS indisponível, `RuntimeException` em threads. `./mvnw dependency:tree` e lista de libs/versões no `README.md`.
  - *Aceite:* auditoria limpa; servidor sobrevive a cliente malicioso (bytes aleatórios após TLS e antes de autenticar).

- [ ] **T10 — (OPCIONAL) Extras**
  - Exibir nome/e-mail do peer no `/peers` (novo formato em `PEER_LIST`/`PEER_JOINED`, registrar como decisão); cache de hash de token para rejeitar reuso; checagem de `hd`; mensagem amigável quando o Google bloqueia o login.
  - *Aceite:* só se não quebrar nada do TP3/TP4 e for documentado.

- [ ] **T11 — Fechamento da documentação e roteiro**
  - Revisão completa de `tutoriais2/EXPLICACAO_SISTEMA.txt` (exclusivo do TP4), `tutoriais2/ROTEIRO_APRESENTACAO.txt` (versão de **10 minutos, linguagem simples**) e dos arquivos `tutoriais2/taskXX.txt`, conforme `docs/tp4/05`. Conferir se nomes de classes/métodos batem com o código real e se o MAPA DO CÓDIGO reflete a estrutura final.
  - *Aceite:* roteiro cabe em 10 min (≈ 1.200 palavras de fala + demo), perguntas prováveis respondidas, decisões D1–D9 explicadas.
