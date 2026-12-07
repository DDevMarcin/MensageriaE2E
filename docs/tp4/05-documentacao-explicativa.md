# 05 — Documentação Explicativa (TP4)

O aluno apresenta o sistema em **~10 minutos** e precisa explicá-lo, não só mostrá-lo. **Tudo em `tutoriais2/` é exclusivo do TP4** (nunca repetir o conteúdo extenso do TP3, que já está em `tutoriais1/`). Ao final de **cada task** (antes de marcá-la como concluída), o agente:
1. Cria **`tutoriais2/taskXX.txt`** (um arquivo individual por task: `task00.txt`, `task01.txt`, ...) contendo também um tópico de **explicação simples, sem termos extremamente técnicos**, de cada classe da task.
2. Cria **`tutoriais2/diagramas/taskXX.md`** com o **diagrama de sequência (Mermaid)** da funcionalidade daquela task.
3. Atualiza em sequência **`tutoriais2/EXPLICACAO_SISTEMA.txt`** e **`tutoriais2/ROTEIRO_APRESENTACAO.txt`**.

## 1. `tutoriais2/EXPLICACAO_SISTEMA.txt` (estudo enxuto, exclusivo do TP4)
**Focado apenas no TP4** (não duplicar o texto do TP3 de `tutoriais1/`). Manter enxuto com estas seções:
```
A. VISÃO GERAL TP3 + TP4        — o que cada camada protege (TLS = transporte; OIDC = quem é o usuário; E2E = conteúdo)
B. GLOSSÁRIO (acrescentar)      — TLS 1.3, certificado X.509, cadeia/AC, Let's Encrypt, SNI, hostname verification,
                                  OAuth 2.0, OIDC, ID Token, JWT, JWKS, PKCE, nonce, state, claims (iss/aud/exp/iat/sub/
                                  email_verified), loopback, cliente público
C. TLS NO SISTEMA               — parâmetros, onde está no código, por que hostname verification, como emitimos o certificado
D. LOGIN COM GOOGLE PASSO A PASSO — fluxo PKCE completo, o que cada parâmetro faz, o que o servidor valida (checklist) e por quê
E. NOVO FLUXO INTEGRADO         — diagrama ASCII (TLS → AUTH_CHALLENGE → login → AUTH_TOKEN → AUTH_OK → HELLO TP3 → E2E),
                                  máquina de estados do servidor
F. ESTRUTURAS DE DADOS          — Session (novos campos), AuthState, contador por usuário
G. MAPA DO CÓDIGO (atualizar)   — classe → métodos → parte do protocolo → sugestão de quem apresenta
H. BIBLIOTECAS USADAS           — cada dependência, versão, por que existe, o que NÃO delegamos a ela
I. GARANTIAS (atualizar)        — transporte, identidade, token preso à conexão, E2E intacto; como demonstrar cada uma
J. TESTES E DEMOS               — cada teste/demo: comando, resultado esperado, o que dizer
K. DECISÕES E LIMITAÇÕES        — D1–D9 do TP4 com justificativa; limitações honestas (servidor conhece sub/email;
                                  String do token não é zerável; confiança no Google e na AC)
L. PERGUNTAS PROVÁVEIS          — mínimo de 12 novas (ver §3)
M. CHANGELOG                    — uma linha por atualização
```
Regras: português simples, "porquê" antes do "como", citar **classe e método reais**, nunca colocar segredos/tokens reais (exemplos fictícios truncados), linhas ≤ 100 colunas.

## 2. `tutoriais2/ROTEIRO_APRESENTACAO.txt` (para falar, **10 minutos**)
**Reescrever para o TP4** (substitui o do TP3; TP3 vira "o que já existia" em 1–2 frases).
- Linguagem **informal e curta**, com analogias; no máximo **~1.200 palavras de fala** + demo (≈ 7 min fala / 3 min demo). Sem jargão sem explicação.
- Estrutura sugerida (com tempo): 
  1. Visão geral e por que 3 camadas (≈ 1 min)
  2. TLS e Let's Encrypt: o que protege e o que o cliente confere (≈ 1,5 min)
  3. Login com Google: PKCE, ID Token e nonce em linguagem simples (≈ 2 min)
  4. O que o servidor confere no token — só os 5 pontos principais (≈ 1 min)
  5. Como isso se encaixa no E2E do TP3 e o que continua cego (≈ 1,5 min)
  6. Demo (≈ 3 min): login → conversa E2E → usuário rejeitado → sniff com/sem TLS
  7. Fechamento (≈ 30 s)
- Sugerir divisão da fala entre integrantes e **quais arquivos mostrar na tela** (poucos).
- Incluir "cola" de **6 respostas rápidas** para perguntas clássicas.
- Se o roteiro passar de 10 min, **cortar código na tela primeiro, nunca a demo**.

## 3. Perguntas prováveis (cobrir ao menos estas, com resposta curta)
1. Se já temos E2E, por que TLS? → metadados (quem, quando, tamanhos, chaves públicas).
2. O servidor consegue ler as mensagens? → não; TLS termina no servidor, mas o conteúdo ainda está cifrado ponta a ponta.
3. Por que Let's Encrypt e não autoassinado? → o cliente valida a cadeia padrão e o hostname sem pinning manual.
4. O que acontece se o cliente não verificar o hostname? → aceitaria certificado válido de outro site (MITM).
5. Por que PKCE se é app desktop? → o cliente é público (não guarda segredo); PKCE impede que um `code` interceptado seja trocado por outro.
6. Para que serve o `nonce` e por que gerado pelo servidor? → liga o token àquela conexão; token roubado não serve em outra.
7. Por que validar `aud`? → garante que o token foi emitido para o NOSSO app, não para outro.
8. Por que `sub` e não e-mail como identidade? → `sub` é estável e único; e-mail pode mudar.
9. Por que exigir `email_verified`? → evita confiar em e-mail não confirmado.
10. O que acontece se o ID Token vazar? → vale só até expirar (`exp`/`MAX_TOKEN_AGE`) e só com o nonce da conexão original.
11. Por que manter a assinatura RSA do TP3 dentro do TLS? → defesa em profundidade, conforme o enunciado.
12. Por que o servidor define o `client_id`? → impede que um usuário autenticado assuma o `client_id` de outro.
13. Por que rejeitar `alg: none`/HS256? → ataques de confusão de algoritmo.
14. O que o Google sabe da nossa conversa? → nada do conteúdo; só que o usuário fez login no app.

## 4. `tutoriais2/taskXX.txt` e `tutoriais2/diagramas/taskXX.md` (obrigatórios ao concluir cada task)
Ao finalizar cada task (`T00` → `task00.txt` + `diagramas/task00.md`, `T01` → `task01.txt` + `diagramas/task01.md`...), criar dois arquivos curtos e dedicados **exclusivamente àquela task do TP4**:
- **`tutoriais2/taskXX.txt`**:
  1. **Objetivo** da task.
  2. **Explicação simples de cada classe (sem termos técnicos)** — 1–3 frases em linguagem do dia a dia explicando o papel de cada classe criada/alterada.
  3. **Onde entra na sequência do sistema TP4** (com link para `diagramas/taskXX.md`).
  4. **Detalhamento técnico resumido** (pacote, arquivo, linhas, métodos principais).
  5. **Testes criados** e **como mostrar/demonstrar ao professor**.
- **`tutoriais2/diagramas/taskXX.md`**:
  - Diagrama de sequência em Mermaid (`sequenceDiagram`) mostrando passo a passo como a funcionalidade daquela task executa entre as classes/atores envolvidos.
