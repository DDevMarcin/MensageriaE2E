# 03 — Segurança, Testes, Logs e Avaliação (TP4)

## 1. Rubrica (priorize nesta ordem)
| Critério | Peso |
|---|---|
| Implementação correta do OAuth 2.0 / OIDC | **35%** |
| TLS 1.3 correto | 25% |
| Integração com o protocolo do TP3 | 25% |
| Demonstração prática | 15% |

## 2. Garantias a demonstrar
| Garantia | Mecanismo | Como demonstrar |
|---|---|---|
| Transporte protegido | TLS 1.3 (AES-GCM) | `TlsInspector`/`check-tls` mostra protocolo, cipher e cadeia Let's Encrypt |
| Metadados escondidos | TLS | `TamperProxy` em modo `sniff`: **com TLS** só aparecem registros cifrados; **em modo dev (sem TLS)** o `client_id`/`pk_C` aparecem em claro (contraste) |
| Servidor autêntico | Cadeia Let's Encrypt + hostname | Cliente recusa host errado / cert não confiável |
| Usuário autêntico | OIDC (Google) | Login real no navegador; usuário sem token válido é rejeitado |
| Token preso à conexão | `nonce` do servidor | Token de outra conexão é rejeitado |
| E2E intacto | TP3 | Servidor continua sem chaves E2E; mensagens só decifram no destinatário |

## 3. Testes automatizados obrigatórios (JUnit 5, sem rede externa)
**TLS** (certificado de teste gerado por `scripts/gen-dev-tls-cert` com `SAN=dns:localhost` + truststore de teste):
1. Conexão negocia **TLSv1.3** e suite AES-GCM (`getSession().getProtocol()` / `getCipherSuite()`).
2. Cliente limitado a TLS 1.2 → handshake **falha**.
3. **Hostname errado** (cert para `localhost`, cliente conecta a outro nome) → cliente rejeita.
4. Certificado **não confiável** (truststore sem a CA) → cliente rejeita.

**Validador de ID Token** (`IdTokenValidator` + JWKS falso gerado no teste; cada caso gera `AuthException`):
5. Token válido → passa e devolve `sub/email/name`.
6. Assinatura adulterada; `alg: none`; `alg: HS256` assinado com a chave pública como segredo (confusão de algoritmo); `kid` desconhecido.
7. `exp` vencido; `iat` no futuro; `iat` mais velho que `MAX_TOKEN_AGE`; tolerância de relógio respeitada.
8. `iss` errado; `aud` errado; `aud` lista com `azp` incorreto.
9. `nonce` ausente / diferente do desafio da conexão.
10. `email_verified` falso/ausente; `sub` ausente; token malformado ou acima de 4096 B.

**Política e estado:**
11. Domínio não permitido; e-mail bloqueado; `max.connections.per.user` excedido → `AUTH_FAIL` correto e contador decrementa ao desconectar.
12. **Máquina de estados:** `HELLO` antes do `AUTH_OK` → conexão fechada; `AUTH_TOKEN` fora de hora → fechada; timeout de autenticação → `AUTH_FAIL(TIMEOUT)`; `HELLO` com `client_id` diferente do atribuído → rejeitado.
13. **Replay do token:** o mesmo ID Token usado em outra conexão (nonce diferente) → rejeitado.
14. **PKCE/OIDC cliente:** vetor do **RFC 7636 (Apêndice B)** para o `code_challenge`; `state` divergente → aborta; callback com `error=` → aborta; `LoopbackReceiver` só em `127.0.0.1`.
15. **Integração ponta a ponta** em-processo (TLS de teste + IdP falso/JWKS falso): login → AUTH_OK → HELLO → E2E entre 2 clientes.
16. **Regressão TP3:** todos os testes anteriores (≥ 43) continuam verdes.

## 4. Demonstrações ao vivo (scripts `demo-*`)
- **Login Google** real no cliente + conexão TLS ao domínio com certificado Let's Encrypt.
- Handshake TP3 dentro do túnel e troca de mensagens E2E.
- **TLS protege metadados:** `sniff` com TLS (ilegível) × modo dev sem TLS (legível).
- **Usuário não autenticado é rejeitado:** cliente que pula o login ou envia token inválido/expirado recebe `AUTH_FAIL`.
- **Servidor não decifra E2E:** mostrar `Session` (só `keyCtrl`, `googleSub`, `email`; nenhuma chave E2E).
- Demos de ataque do TP3 (`bitflip`, `replay`, `badframe`) continuam disponíveis em modo dev.
- Para demo com 2 clientes: duas contas Google de teste **ou** a mesma conta (padrão `max.connections.per.user=2`).

## 5. Política de logs
- **Proibido registrar:** `id_token`, `code`, `code_verifier`, `client_secret`, access token, nonce, chaves, `Z`, `salt`, conteúdo de mensagens, senhas de keystore.
- **Permitido:** conexão/desconexão, `client_id`, tamanhos, **versão TLS e cipher negociados**, resultado da autenticação (sucesso/falha + **motivo técnico**), fingerprint SHA-256 truncado do `sub`, **domínio** do e-mail, fingerprints de chaves.
- E-mail completo apenas se `audit.log.email=true` (padrão `false`).
- Novos métodos tipados em `SecureLog` (`tlsEstablished`, `authSuccess`, `authFailure`, `policyDenied`); nenhum aceita `String` livre vinda do token.
- Auditoria: `grep` por `id_token`, `client_secret`, `Authorization`, `System.out`, `printStackTrace`; **nunca** ligar `-Djavax.net.debug` em demo.

## 6. Checklist da apresentação (10 min)
- [ ] Por que TLS se já existe E2E? (metadados)
- [ ] Mostrar o certificado Let's Encrypt e a verificação de hostname.
- [ ] Explicar o login Google em 3 frases (PKCE, ID Token, nonce).
- [ ] O que o servidor valida no token (checklist curto).
- [ ] Demo: login, conversa E2E, usuário rejeitado, sniff com/sem TLS.
- [ ] Reforçar: servidor continua cego às mensagens.
