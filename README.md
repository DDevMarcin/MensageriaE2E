# SecureChat — Mensageria Multi-Cliente E2E

Implementação de um sistema de mensageria instantânea multi-cliente com criptografia ponta-a-ponta (*End-to-End Encryption*) em **Java 21 puro**, desenvolvido para a disciplina de Segurança da Informação (Prof. Michel Sales).

O servidor atua exclusivamente como *relay/rendezvous* e gerenciamento de presença, sem acesso às chaves de sessão E2E ou ao texto claro das mensagens trocadas entre os clientes.

---

## Especificações Técnicas

- **Linguagem e Runtime:** Java 21 (`java.base`, `java.security`, `javax.crypto`, `java.net`, `java.nio`), zero dependências externas.
- **Concorrência:** Sockets TCP bloqueantes com *Virtual Threads* (Project Loom) e sincronização via `ReentrantLock`.
- **Primitivas Criptográficas (JCA):**
  - **Acordo de Chaves (Forward Secrecy):** `X25519` (RFC 7748) com chaves efêmeras de 32 bytes *raw*.
  - **Derivação de Chaves:** `HKDF-SHA256` (RFC 5869) com chaves simétricas segregadas por direção (`Key_A2B`, `Key_B2A`, `Key_S2C`).
  - **Cifragem Autenticada (AEAD):** `AES-128-GCM` com nonce de 12 bytes (`IV_base || seq_no`), tag de 128 bits e metadados de cabeçalho autenticados via `AAD`.
  - **Autenticidade do Servidor:** `RSASSA-PSS` (`SHA-256`, `MGF1-SHA-256`, salt de 32 B) validado contra certificado X.509 (`DER`) fixado via *Certificate Pinning*.

---

## Estrutura do Repositório

```text
├── certs/                  # Certificado público pinado (server.crt) e keystore privado (server.p12)
├── docs/                   # Especificação do protocolo, estruturas de dados e guia de arquitetura
├── scripts/                # Scripts de automação (.sh e .bat) para build, execução, testes e demos
├── src/securechat/
│   ├── common/             # Framing TCP, empacotamento binário, wrappers criptográficos e SecureLog
│   ├── server/             # Servidor relay, handshake e registro concorrente de sessões
│   ├── client/             # Cliente E2E, tabela de peers, derivação de chaves e interface CLI
│   └── tools/              # Proxy de inspeção/adulteração (TamperProxy) e runner de demonstrações
├── test/securechat/        # Suíte de 43 testes automatizados e runner próprio (sem JUnit)
├── EXPLICACAO_SISTEMA.txt  # Documentação técnica detalhada e roteiro de apresentação
└── TUTORIAL_TESTES_MANUAIS.md # Guia passo a passo para execução manual dos cenários de teste
```

---

## Pré-requisitos

- **JDK 21** configurado no `PATH` (`java`, `javac` e `keytool`).

---

## Build, Testes e Execução

| Ação | Linux / macOS | Windows |
|---|---|---|
| **Gerar certificado do servidor (TP3)** | `./scripts/gen-cert.sh` | `.\scripts\gen-cert.bat` |
| **Gerar cert TLS de teste (dev)** | `./scripts/gen-dev-tls-cert.sh` | `.\scripts\gen-dev-tls-cert.bat` |
| **Empacotar cert Let's Encrypt (`.p12`)** | `./scripts/tls-pack-letsencrypt.sh <fullchain.pem> <privkey.pem>` | `.\scripts\tls-pack-letsencrypt.bat <fullchain.pem> <privkey.pem>` |
| **Inspecionar túnel TLS 1.3** | `./scripts/check-tls.sh <host-dns> [porta]` | `.\scripts\check-tls.bat <host-dns> [porta]` |
| **Compilar projeto** | `./scripts/build.sh` | `.\scripts\build.bat` |
| **Executar suíte de testes** | `./scripts/test.sh` | `.\scripts\test.bat` |
| **Iniciar servidor** | `./scripts/run-server.sh --config config/server.properties` | `.\scripts\run-server.bat --config config\server.properties` |
| **Iniciar cliente (CLI)** | `./scripts/run-client.sh --config config/client.properties` | `.\scripts\run-client.bat --config config\client.properties` |

### Scripts de Demonstração Automatizada

| Cenário | Linux / macOS | Windows |
|---|---|---|
| **Executar todos os cenários** | `./scripts/demo-all.sh` | `.\scripts\demo-all.bat` |
| **Mensageria E2E + Sniff** | `./scripts/demo-e2e.sh` | `.\scripts\demo-e2e.bat` |
| **Adulteração de Ciphertext (Bitflip)** | `./scripts/demo-bitflip.sh` | `.\scripts\demo-bitflip.bat` |
| **Ataque de Repetição (Replay)** | `./scripts/demo-replay.sh` | `.\scripts\demo-replay.bat` |
| **Framing TCP Inválido (Badframe)** | `./scripts/demo-badframe.sh` | `.\scripts\demo-badframe.bat` |

---

## TP4 — Certificado TLS 1.3 Real (Let's Encrypt)

O TP4 envolve o canal cliente ↔ servidor em um túnel **TLS 1.3 obrigatório** (`TLS_AES_128_GCM_SHA256` / `TLS_AES_256_GCM_SHA384`) com verificação de hostname (`endpointIdentificationAlgorithm = "HTTPS"`) e validação da cadeia contra o truststore padrão do JDK (`cacerts`), sem alterar o E2E do TP3.

> **Regra de segurança:** nunca versionar `certs/*.p12`, `certs/*.pem` nem `config/*.properties`, e nunca colocar senhas ou segredos dentro de arquivos `.properties` (use apenas variáveis de ambiente).

### 1. Obter um domínio
Você precisa controlar um nome DNS (domínio próprio ou subdomínio gratuito em um provedor de DNS dinâmico que permita criar registros `TXT`, como DuckDNS, desec.io, Cloudflare, etc.).

### 2. Emitir o certificado no Let's Encrypt
Os certificados Let's Encrypt têm validade de **~90 dias** (emita perto da apresentação). Para testar o processo sem gastar o *rate limit* de produção, use primeiro o ambiente *staging* (ex.: `--staging` no Certbot) — lembrando que o certificado final da demo precisa ser o de **produção**, pois o `cacerts` do JDK só confia na raiz ISRG de produção.

* **Desafio DNS-01 (recomendado — não exige IP público nem porta 80 aberta):**
  Prove controle do domínio criando o registro `TXT` `_acme-challenge.<seu-dominio>` solicitado pela ferramenta ACME (`certbot`, `acme.sh` ou `lego`). Exemplo manual com Certbot:
  ```bash
  certbot certonly --manual --preferred-challenges dns -d chat.seu-dominio.exemplo
  ```
  *(Ou use o plugin automático do seu provedor de DNS; confirme os comandos exatos na documentação da ferramenta/provedor.)*

* **Desafio HTTP-01 (alternativa se possuir servidor/VPS com porta 80 acessível):**
  ```bash
  certbot certonly --standalone -d chat.seu-dominio.exemplo
  ```

Ao final, localize os dois arquivos gerados: `fullchain.pem` (**cadeia completa: folha + intermediária**) e `privkey.pem` (chave privada).

### 3. Mapeamento local para demo (`hosts`)
O domínio só precisa ser público no momento da emissão. Para rodar servidor e cliente na mesma máquina durante a apresentação mantendo a verificação real de hostname, aponte o domínio para `127.0.0.1`:
* **Linux / macOS:** `/etc/hosts`
* **Windows (como Administrador):** `C:\Windows\System32\drivers\etc\hosts`

Adicione a linha:
```text
127.0.0.1   chat.seu-dominio.exemplo
```

### 4. Empacotar `fullchain.pem` + `privkey.pem` em PKCS#12 (`certs/server-tls.p12`)
Defina a senha do keystore via variável de ambiente `TLS_KEYSTORE_PASS` e execute `tls-pack-letsencrypt` (usa `openssl pkcs12 -export` com alias `tls` e não imprime a senha):

* **Linux / macOS:**
  ```bash
  export TLS_KEYSTORE_PASS='sua-senha-forte'
  ./scripts/tls-pack-letsencrypt.sh /caminho/para/fullchain.pem /caminho/para/privkey.pem
  ```
* **Windows (PowerShell):**
  ```powershell
  $env:TLS_KEYSTORE_PASS = "sua-senha-forte"
  .\scripts\tls-pack-letsencrypt.bat C:\caminho\para\fullchain.pem C:\caminho\para\privkey.pem
  ```

> **Atenção:** informe sempre `fullchain.pem` (não `cert.pem`). Se faltar o certificado intermediário, o cliente Java falhará com `PKIX path building failed`.

### 5. Configurar `config/server.properties`, `config/client.properties` e variáveis de ambiente
1. Copie os arquivos de exemplo (os `.properties` reais estão no `.gitignore`):
   ```bash
   cp config/server.properties.example config/server.properties
   cp config/client.properties.example config/client.properties
   ```
2. Em `config/server.properties`:
   * `server.port=8443`
   * `tls.keystore=certs/server-tls.p12`
   * `tp3.signing.keystore=certs/server.p12` (gere antes com `./scripts/gen-cert.sh` se ainda não existir)
   * `google.client.id=<seu-client-id>` (pode usar um valor provisório até a Task 06, pois o login Google ainda não é exigido na Task 03)
   * `dev.mode=false`
3. Em `config/client.properties`:
   * `server.host=chat.seu-dominio.exemplo` (**nome DNS exato do certificado — nunca IP**)
   * `server.port=8443`
   * `tp3.pinned.cert=certs/server.crt`
   * `tls.truststore=` (**deixe vazio** para usar o truststore padrão `cacerts` do JDK)
   * `dev.mode=false`
4. Defina as variáveis de ambiente no terminal antes de subir o servidor/cliente:
   * **Servidor:** `TLS_KEYSTORE_PASS` (obrigatória) e `SERVER_KEYSTORE_PASS` (se alterou a senha padrão do `certs/server.p12` do TP3).
   * **Cliente:** `GOOGLE_CLIENT_SECRET` (obrigatória quando `dev.mode=false`, usada no fluxo OIDC na Task 06; na Task 03 pode ser um placeholder local temporário apenas para validar a conexão TLS, sem nunca versionar).

### 6. Validar o túnel TLS 1.3 com `check-tls`
Com o servidor rodando (`./scripts/run-server.sh --config config/server.properties`):

1. **Conexão válida pelo nome DNS (truststore padrão do JDK):**
   ```bash
   ./scripts/check-tls.sh chat.seu-dominio.exemplo 8443
   ```
   Deve exibir `Protocolo : TLSv1.3`, cifra `TLS_AES_*_GCM_*` e a cadeia X.509 emitida pelo Let's Encrypt.

2. **Teste negativo — hostname/IP errado (deve falhar):**
   ```bash
   ./scripts/check-tls.sh 127.0.0.1 8443
   ```
   Deve ser rejeitado pela verificação de hostname (`HTTPS`), confirmando proteção contra MITM.

### 7. Validação registrada (Task 03 — certificado real Let's Encrypt)
Saída obtida com `./scripts/check-tls.sh marciosegjunior.duckdns.org 8443` usando **apenas o truststore padrão do JDK (`cacerts`)**:

```text
Destino   : marciosegjunior.duckdns.org:8443
Protocolo : TLSv1.3
Cipher    : TLS_AES_128_GCM_SHA256
Cadeia    : 4 certificado(s)
  [0] Subject : CN=marciosegjunior.duckdns.org
      Emissor : CN=YE2, O=Let's Encrypt, C=US
      Validade: Mon Dec 07 22:33:33 BRT 2026 -> Sun Mar 07 22:33:32 BRT 2027
  [1] Subject : CN=YE2, O=Let's Encrypt, C=US
      Emissor : CN=Root YE, O=ISRG, C=US
      Validade: Tue Sep 02 21:00:00 BRT 2025 -> Sat Sep 02 20:59:59 BRT 2028
  [2] Subject : CN=Root YE, O=ISRG, C=US
      Emissor : CN=ISRG Root X2, O=Internet Security Research Group, C=US
      Validade: Tue May 12 21:00:00 BRT 2026 -> Thu Sep 02 20:59:59 BRT 2032
  [3] Subject : CN=ISRG Root X2, O=Internet Security Research Group, C=US
      Emissor : CN=ISRG Root X1, O=Internet Security Research Group, C=US
      Validade: Tue May 12 21:00:00 BRT 2026 -> Thu Sep 02 20:59:59 BRT 2032
```

Teste negativo com `./scripts/check-tls.sh 127.0.0.1 8443`: rejeitado pelo cliente e registrado no servidor como `Handshake TLS recusado pelo servidor: (certificate_unknown) Received fatal alert: certificate_unknown`.

---

## TP4 — Login OAuth 2.0 / OIDC com Google (Task 06)

O cliente utiliza o fluxo **Authorization Code + PKCE (`S256`)** com receptor HTTP efêmero exclusivo em loopback (`http://127.0.0.1:<porta>/callback`), obtendo um **ID Token** vinculado ao `nonce_srv` da conexão.

### 1. Criar credencial no Google Cloud Console (gratuito, feito 1 vez)
1. Acesse https://console.cloud.google.com e crie um projeto novo (ex.: `SecureChat-TP4`).
2. Abra **Google Auth Platform** (ou **APIs & Services → OAuth consent screen**) → **Get Started**:
   * **App name:** `SecureChat TP4` e informe seu e-mail de suporte/contato.
   * **Audience:** selecione **External** (permanece em modo **Testing**, sem exigir verificação).
   * Na aba **Audience → Test users**, clique em **Add users** e adicione as contas Google que serão usadas na demonstração.
3. Abra **Clients** (ou **Credentials → Create Credentials → OAuth client ID**):
   * **Application type:** **Desktop app** (já permite `http://127.0.0.1:<porta>` automaticamente).
   * Copie o **Client ID** e o **Client Secret** gerados.

### 2. Configurar localmente (sem versionar segredos)
* Coloque o mesmo `google.client.id=<SEU_CLIENT_ID>` em `config/server.properties` e `config/client.properties`.
* Exporte o segredo do cliente **apenas via variável de ambiente** (`GOOGLE_CLIENT_SECRET`):
  ```bash
  export GOOGLE_CLIENT_SECRET='<seu-client-secret>'
  ```

### 3. Validar o login real no navegador
```bash
./scripts/test-oidc-login.sh
```
O comando abre o login Google no navegador, captura o `code` em `127.0.0.1`, troca pelo `id_token` via PKCE e já valida o token no `GoogleIdTokenVerifier` (RS256/JWKS), exibindo apenas `displayName`, `sub_fp` e `dominio` (sem jamais imprimir o token).

---

## Documentação Complementar

- [EXPLICACAO_SISTEMA.txt](EXPLICACAO_SISTEMA.txt) — Detalhamento do protocolo binário, derivação de chaves, decisões de projeto (D1–D7), mapa do código e perguntas frequentes.
- [TUTORIAL_TESTES_MANUAIS.md](TUTORIAL_TESTES_MANUAIS.md) — Instruções passo a passo para testar manualmente cada cenário em terminais separados e utilizar o `TamperProxy`.
- [docs/01-especificacao-protocolo.md](docs/01-especificacao-protocolo.md) — Especificação formal do protocolo e formatos de mensagens.
