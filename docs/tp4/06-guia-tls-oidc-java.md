# 06 — Guia Técnico: TLS no JDK, Let's Encrypt, Google OIDC e Bibliotecas

> **Bibliotecas externas totalmente liberadas** no TP4 (não precisa reimplementar manualmente funções nativas para JWT, JWKS, JSON, etc.; ver regras em `AGENTS.md` §3). Antes de usar qualquer API de biblioteca, **consulte a documentação da versão escolhida** (nomes de classes mudam entre versões).

## 1. Maven e dependências
- `pom.xml`: `maven.compiler.release=21`, Maven Wrapper (`mvn wrapper:wrapper`), `maven-surefire-plugin` (JUnit 5).
- Dependências sugeridas (versão **exata**, estável, a mais recente que não seja nova demais; registrar em `EXPLICACAO_SISTEMA.txt`):
  | Biblioteca | Para quê |
  |---|---|
  | `com.nimbusds:nimbus-jose-jwt` | parse de JWT, verificação de assinatura RS256, JWKS remoto com cache |
  | `com.fasterxml.jackson.core:jackson-databind` | JSON do token endpoint / discovery / JWKS |
  | `org.junit.jupiter:junit-jupiter` (escopo `test`) | testes |
- Empacotar: `maven-shade-plugin` (jar único `target/securechat-all.jar`) e rodar com `java -cp target/securechat-all.jar securechat.server.Server`; ou `copy-dependencies`. Escolher o mais simples e deixar nos `scripts/`.
- Auditar: `./mvnw dependency:tree` e listar libs/versões no `README.md`.
- **Não** usar verificadores "tudo-em-um" (ex.: `GoogleIdTokenVerifier` da biblioteca do Google): a validação de claims deve estar visível no nosso `IdTokenValidator`. O JDK (`java.net.http.HttpClient`, `com.sun.net.httpserver.HttpServer`) já cobre HTTP cliente e o receptor de loopback.

## 2. TLS 1.3 no JDK 21
- **Servidor:** `KeyStore.getInstance("PKCS12")` carrega `certs/server-tls.p12` → `KeyManagerFactory` → `SSLContext.getInstance("TLSv1.3")` → `SSLServerSocketFactory` → `SSLServerSocket`. Sem `needClientAuth`.
- **Parâmetros:** `SSLParameters.setProtocols(new String[]{"TLSv1.3"})` e `setCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256","TLS_AES_256_GCM_SHA384"})` (em ambos os lados).
- **Cliente:** `SSLContext` com `TrustManagerFactory` inicializado com `null` (truststore padrão do JDK, `cacerts`). Criar o socket com `factory.createSocket(host, port)` usando o **nome DNS** (habilita SNI e a checagem de nome).
- **ARMADILHA CRÍTICA:** `SSLSocket` **não verifica hostname por padrão**. Setar `params.setEndpointIdentificationAlgorithm("HTTPS")` e aplicar com `socket.setSSLParameters(params)` **antes** do handshake.
- Chame `socket.startHandshake()` explicitamente, com `setSoTimeout` ativo, e depois confirme `socket.getSession().getProtocol().equals("TLSv1.3")`.
- Depois do handshake, o resto do TP3 usa `getInputStream()/getOutputStream()` normalmente (framing, `DataInputStream`, etc. não mudam).
- Truststore customizado (`tls.truststore`): **apenas dev/teste**. Nunca `TrustManager` "aceita tudo".
- Depuração: `-Djavax.net.debug=ssl:handshake` só em desenvolvimento (vaza detalhes; nunca em demo/gravação com segredos).
- `TlsInspector`: conecta e imprime protocolo, cipher e cadeia (subject/issuer/validade) para a demo.

## 3. Certificado Let's Encrypt (parte com ação do aluno — T03)
Requisitos: um **nome de domínio** que você controle (ex.: subdomínio gratuito de um provedor de DNS dinâmico, ou domínio próprio).
- **Desafio DNS-01** (recomendado): não exige abrir portas nem IP público; você prova controle criando um registro TXT. Ferramentas comuns: `certbot` (plugin do seu provedor de DNS), `acme.sh` ou `lego`. **Confirme os comandos exatos na documentação da ferramenta e do provedor.**
- **Desafio HTTP-01:** exige que a porta 80 do domínio alcance a máquina (ex.: um VPS).
- **Truque para demo local:** o domínio só precisa existir para a **emissão**; na máquina da apresentação mapeie o nome para `127.0.0.1` no arquivo `hosts` (Windows: `C:\Windows\System32\drivers\etc\hosts`). O cliente conecta pelo nome e valida normalmente.
- Certificados do Let's Encrypt têm validade curta (≈90 dias): emita **perto da apresentação** e confira a validade com `check-tls`. Evite estourar limites de emissão (existe ambiente *staging* para treinar, mas seus certificados **não** são confiáveis no truststore padrão).
- **Empacotar para o Java** (`scripts/tls-pack-letsencrypt`): converter `fullchain.pem` + `privkey.pem` em PKCS12:
  `openssl pkcs12 -export -in fullchain.pem -inkey privkey.pem -name tls -out certs/server-tls.p12`
  (a senha vai em `TLS_KEYSTORE_PASS`; **não** versionar `.p12`/`.pem`).
- O JDK 21 já confia na raiz ISRG do Let's Encrypt no `cacerts` padrão. Se a conexão falhar por "PKIX path building", verifique se o servidor enviou a **cadeia completa** (folha + intermediária), não só a folha.

## 4. Google Cloud Console (parte com ação do aluno — T03/T06)
1. Criar um projeto no Google Cloud Console.
2. Configurar a **tela de consentimento OAuth** (tipo externo). Manter em modo de **teste** e cadastrar como **usuários de teste** as contas Google que serão usadas na demo (um aviso de "app não verificado" é esperado).
3. Criar credencial **OAuth client ID** do tipo **Desktop app**; anotar `client_id` e `client_secret`.
4. Colocar `google.client.id` no `server.properties` e no `client.properties`; `GOOGLE_CLIENT_SECRET` por variável de ambiente no cliente. (O servidor **só** precisa do `client_id`, para validar `aud`.)
5. Redirecionamento: aplicativos Desktop usam **loopback** `http://127.0.0.1:<porta>`; não é preciso cadastrar a porta.
6. Escopos: `openid email profile`. **Sempre PKCE (S256).**

## 5. OIDC — detalhes de implementação
- **Descoberta:** `GET https://accounts.google.com/.well-known/openid-configuration` → use `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `issuer`; não deixe URLs "mágicas" espalhadas.
- **PKCE:** `code_verifier` = 32 bytes aleatórios em base64url sem padding; `code_challenge` = base64url(SHA-256(verifier)). Testar com o vetor do RFC 7636 Apêndice B.
- **Receptor de loopback:** `com.sun.net.httpserver.HttpServer` ligado a `InetAddress.getLoopbackAddress()`/`127.0.0.1` (**nunca** `0.0.0.0`), porta 0 (aleatória), atende **uma** requisição `/callback`, valida `state`, devolve página simples e para. Abrir o navegador com `java.awt.Desktop.browse(...)`; se indisponível, imprimir a URL para o aluno abrir.
- **Troca do code:** `java.net.http.HttpClient` com timeouts, `POST application/x-www-form-urlencoded`. Nunca logar corpo/URL com `code` ou `client_secret`.
- **JWKS (servidor):** usar a biblioteca para cache e rotação de chaves; selecionar a chave por `kid`; fixar o algoritmo esperado em RS256 (não confiar no `alg` do cabeçalho para escolher o verificador). Rejeitar `none`.
- **Validador testável:** `IdTokenValidator` recebe uma "fonte de chaves" por interface; nos testes, injete um JWKS gerado localmente (par RSA de teste) e assine tokens de teste com Nimbus.
- **Relógio:** injetar `java.time.Clock` no validador para testar `exp`/`iat`.
- `email_verified` é booleano no ID Token; aceitar apenas `true`.
- Nunca confiar no e-mail como identificador; política por `sub`; domínio via e-mail verificado (para contas Workspace a claim `hd` também existe — opcional).

## 6. Armadilhas comuns
- Esquecer `endpointIdentificationAlgorithm` (cliente aceitaria cert de outro domínio!).
- Conectar por IP em vez de nome (a verificação falha ou, se desligada, fica insegura).
- Servidor com keystore sem a cadeia intermediária.
- Aceitar `HELLO` antes de autenticar (quebra a máquina de estados).
- Comparar `nonce`/`state` com `equals` (use comparação em tempo constante).
- Logar a URL de callback ou o ID Token "só para debug".
- Reusar o `Clock.systemUTC()` direto no validador (impede testar expiração).
- Contador de conexões por usuário que não decrementa em erro (usar `finally`).
