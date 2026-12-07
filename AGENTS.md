# AGENTS.md — TP4: TLS 1.3 + OAuth 2.0 / OIDC (Google) sobre o sistema do TP3

> Ponto de entrada para o agente. **Este arquivo substitui o `AGENTS.md` do TP3.** Leia-o inteiro e depois os arquivos de `docs/tp4/` na ordem indicada, antes de escrever qualquer código.

## 1. Contexto
- Disciplina: Segurança da Informação — Professor: Michel Sales.
- O **TP3 já está implementado** (Java 21, mensageria E2E com X25519 + HKDF + AES-128-GCM, handshake com RSA-PSS, 43 testes, demos com `TamperProxy`). O **TP4 estende** esse sistema com duas camadas, **sem alterar o modelo E2E**:
  1. **TLS 1.3** no canal cliente ↔ servidor (certificado X.509 do **Let's Encrypt**, hostname verificado).
  2. **Autenticação de usuários via OAuth 2.0 / OIDC (Google)**: Authorization Code + PKCE; o servidor só aceita conexões com ID Token válido.
- O aluno precisará **explicar** o sistema ao professor em ~10 minutos. Código claro e documentação explicativa (seção 6) fazem parte da entrega.

## 2. Precedência de documentos
1. `docs/tp4/*` (TP4) — **vale sobre qualquer coisa em conflito**.
2. `docs/tp3/01..07` (TP3) e `docs/tp3/AGENTS-tp3.md` (o `AGENTS.md` antigo do TP3, com suas 12 regras de ouro) — continuam válidos como base (protocolo E2E, estruturas, testes, guia Java, estrutura de pacotes), exceto onde `docs/tp4` os sobrescreve (ex.: "Java puro / zero bibliotecas" foi **revogado**, ver §3).

## 3. Stack
- Java 21 + **Maven** (com Maven Wrapper `mvnw`, para não exigir instalação global).
- **Bibliotecas externas LIBERADAS** neste trabalho, com disciplina:
  - Use-as para as partes **novas** do TP4 (JWT/JWKS, JSON, testes, build). Sugestões: `nimbus-jose-jwt` (assinatura JWT + JWKS), `jackson-databind` (JSON), JUnit 5 (testes). Detalhes em `docs/tp4/06-guia-tls-oidc-java.md`.
  - **Não substitua** a criptografia E2E do TP3 (`X25519Util`, `Hkdf`, `AesGcm`, `RsaPss`, `PeerState`): ela continua só com o JDK, porque o aluno a explica linha a linha.
  - **A validação das claims do ID Token é escrita por nós** (classe `IdTokenValidator`); a biblioteca só verifica assinatura/JWKS. Não usar verificadores "tudo-em-um" que escondam a validação que o professor avalia.
  - Cada dependência: versão **exata** fixada no `pom.xml`, estável (nada de SNAPSHOT/beta/RC), do Maven Central, justificada em `tutoriais2/EXPLICACAO_SISTEMA.txt` (por que existe, o que faz). Mínimo de dependências.
- Concorrência, framing e demais decisões do TP3 permanecem.

## 4. Ordem de leitura
1. `docs/tp4/01-especificacao-protocolo.md` — protocolo novo, mensagens, validação do ID Token, decisões.
2. `docs/tp4/02-estruturas-de-dados.md` — mudanças no código do TP3, estruturas novas, concorrência e configuração.
3. `docs/tp4/03-seguranca-testes-avaliacao.md` — testes obrigatórios, logs, rubrica.
4. `docs/tp4/06-guia-tls-oidc-java.md` — **TLS no JDK, Let's Encrypt, Google Cloud, bibliotecas e armadilhas.**
5. `docs/tp4/07-estrutura-do-projeto.md` — pacotes e pastas **como base flexível**, dependências e princípios a manter.
6. `docs/tp4/04-tasks.md` — lista de tasks. **Execute uma por vez, em ordem.**
7. `docs/tp4/05-documentacao-explicativa.md` — como manter `tutoriais2/EXPLICACAO_SISTEMA.txt` e `tutoriais2/ROTEIRO_APRESENTACAO.txt`.
8. Referência TP3 (consulte quando a task tocar nessas partes): `docs/tp3/AGENTS-tp3.md` (regras de ouro do TP3), `docs/tp3/01-especificacao-protocolo.md`, `docs/tp3/02-estruturas-de-dados.md`, `docs/tp3/03-seguranca-testes-avaliacao.md`, `docs/tp3/06-guia-java-21.md`, `docs/tp3/07-estrutura-do-projeto.md`.

## 5. Regras de ouro do TP4 (além das 12 do TP3 em `docs/tp3/AGENTS-tp3.md`, que continuam valendo, exceto as que mandam usar "só o JDK"/"zero bibliotecas", ver §3)
1. **E2E intocado.** Nada do TP4 pode ver, derivar ou armazenar chaves E2E. O servidor continua cego.
2. **TLS 1.3 obrigatório e hostname verificado.** Em `SSLSocket` a verificação de hostname **não é automática**: configurar `endpointIdentificationAlgorithm = "HTTPS"`. Proibido `TrustManager` que aceita tudo e `HostnameVerifier` que retorna `true`. Em produção/demo o cliente usa o truststore padrão do JDK.
3. **Nada de TP3 antes de autenticar.** Antes do `AUTH_OK` o servidor só aceita `AUTH_TOKEN`; qualquer outra coisa → fecha a conexão. Timeouts e limite de frame menores na fase pré-autenticação.
4. **Validação completa do ID Token** conforme checklist de `docs/tp4/01` §6 (assinatura RS256 via JWKS, `iss`, `aud`, `exp`, `iat`, `nonce`, `email_verified`). `alg: none` e qualquer algoritmo ≠ RS256 → rejeitar.
5. **Identidade = `sub`** (estável). O e-mail serve para exibição e política de domínio, nunca como chave.
6. **Segredos:** nunca logar nem versionar `id_token`, `code`, `code_verifier`, `client_secret`, nonce, chaves privadas. `config/*.properties` reais no `.gitignore`; só `*.example` vão para o Git. O agente **não pede nem imprime** valores secretos: o aluno preenche os arquivos de configuração.
7. **Modo dev** (TCP puro + verificador fake) só existe com flag explícita, **só em loopback**, com aviso destacado no console, nunca como padrão. Usado para regressão do TP3 e demos de contraste.
8. **Tasks que dependem de ação humana** (domínio, certificado Let's Encrypt, Google Cloud Console): o agente prepara scripts, checklist e documentação, **para e entrega o passo-a-passo ao aluno**; nunca inventa client_id, domínio ou credenciais.
9. **Regressão:** os 43 testes do TP3 (ou mais) continuam passando ao fim de cada task.
10. Ambiguidade nova → registrar a decisão em `docs/tp4/01` §10 **e** em `tutoriais2/EXPLICACAO_SISTEMA.txt` (não decidir em silêncio).

## 6. Documentação obrigatória
- Em `tutoriais2/` devem existir e ser mantidos (mantendo `tutoriais1/` separado para o TP3): **`tutoriais2/EXPLICACAO_SISTEMA.txt`** (estudo completo, herdado do TP3: atualizar, não recriar) e **`tutoriais2/ROTEIRO_APRESENTACAO.txt`** (roteiro de ~10 minutos, linguagem simples).
- **Ao concluir CADA task**, antes de marcá-la como feita, atualize os dois (seções afetadas + changelog).
- Estrutura e regras em `docs/tp4/05-documentacao-explicativa.md`.

## 7. Fluxo de trabalho por task
1. Leia a task em `docs/tp4/04-tasks.md` e os critérios de aceite.
2. Implemente apenas o escopo da task.
3. Rode `./mvnw -q test` (e `-Xlint` ligado no compilador). Tudo verde, incluindo a regressão do TP3.
4. Atualize `tutoriais2/EXPLICACAO_SISTEMA.txt` e `tutoriais2/ROTEIRO_APRESENTACAO.txt` (ver `docs/tp4/05`).
5. Marque `[x]` na task e resuma em 3–5 linhas o que foi feito e **como o aluno demonstra**.
6. Sugira ao aluno o commit (ex.: `T05 concluída`) e só então avance.

## 8. Estrutura de pastas e pacotes
Está em `docs/tp4/07-estrutura-do-projeto.md` e é uma **base de referência, não uma regra absoluta**: pode ser adaptada quando fizer sentido, respeitando os princípios da seção 4 daquele documento (principalmente: E2E e derivação de chaves fora de `tls`/`auth`/`server`, dependências em um único sentido, `IdTokenValidator` independente de rede, TLS centralizado em `TlsContexts`, logs via `SecureLog`). Toda mudança estrutural deve ser refletida no MAPA DO CÓDIGO de `tutoriais2/EXPLICACAO_SISTEMA.txt` na mesma task.

Resumo mínimo: layout Maven (`src/main/java/securechat/{common,tls,auth,server,client,tools}`, `src/test/java/securechat`), `config/`, `certs/`, `scripts/`, `tutoriais1/`, `tutoriais2/`, `docs/tp3/` e `docs/tp4/`.
