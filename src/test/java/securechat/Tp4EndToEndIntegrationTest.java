package securechat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import securechat.auth.AuthenticatedUser;
import securechat.auth.client.OidcLogin;
import securechat.auth.client.Pkce;
import securechat.auth.server.AuthHandler;
import securechat.auth.server.AuthPolicy;
import securechat.auth.server.DevIdTokenVerifier;
import securechat.auth.server.GoogleIdTokenVerifier;
import securechat.client.Client;
import securechat.common.CertUtil;
import securechat.common.Constants;
import securechat.common.ProtocolException;
import securechat.common.SecureLog;
import securechat.common.log.PolicyDenyReason;
import securechat.server.Server;
import securechat.server.Session;
import securechat.tls.TlsContexts;
import securechat.tls.TransportFactory;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Testes obrigatórios 11, 13 e 15 de {@code docs/tp4/03} §3 (Task 07):
 * política de autorização ({@link AuthPolicy}), contador concorrente por {@code sub}
 * liberado em {@code finally}, integração ponta a ponta (TLS 1.3 + IdP OIDC falso +
 * handshake TP3 + E2E entre 2 clientes) e auditoria de isolamento E2E em {@link Session}.
 */
public final class Tp4EndToEndIntegrationTest {

    private static final char[] TLS_PASS = "testpass".toCharArray();
    private static final String OIDC_CLIENT_ID = "tp4-integ.apps.googleusercontent.com";
    private static final char[] OIDC_SECRET = "tp4-secret".toCharArray();
    private static final Instant FIXED_NOW = Instant.parse("2026-12-08T17:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);

    @TempDir
    static Path tempDir;

    private static Path tlsKeystore;
    private static Path tlsTruststore;
    private static CertUtil.ServerIdentity tp3Identity;
    private static X509Certificate tp3Pinned;
    private static RSAKey idpKey;

    @BeforeAll
    static void setup() throws Exception {
        SecureLog.setSilent(true);
        tp3Identity = CertUtil.loadServerIdentity(
                Path.of(Constants.DEFAULT_KEYSTORE_PATH), CertUtil.resolveKeystorePassword());
        tp3Pinned = CertUtil.loadPinnedCertificate(Path.of(Constants.DEFAULT_CERT_PATH));
        idpKey = new RSAKeyGenerator(2048).keyID("integ-kid-1").generate();

        tlsKeystore = tempDir.resolve("srv-tls.p12");
        tlsTruststore = tempDir.resolve("cli-trust.p12");
        generateDevTls(tlsKeystore, tlsTruststore);
    }

    @Test
    void testAuthPolicyDomainBlockedEmailBlockedSubAndMaxConnectionsDecrement() {
        AuthPolicy policy = new AuthPolicy(
                Set.of("ufc.br"),
                Set.of("banido@ufc.br"),
                Set.of("sub-banido"),
                2);

        AuthenticatedUser wrongDomain = new AuthenticatedUser("sub-1", "x@gmail.com", "X", "gmail.com");
        Assert.assertEquals(PolicyDenyReason.DOMAIN_NOT_ALLOWED, policy.checkAndAcquire(wrongDomain, false),
                "dominio nao permitido");
        Assert.assertEquals(Constants.AUTH_FAIL_NOT_AUTHORIZED,
                AuthPolicy.toAuthFailCode(PolicyDenyReason.DOMAIN_NOT_ALLOWED), "codigo 0x03");

        AuthenticatedUser blockedEmail = new AuthenticatedUser("sub-2", "banido@ufc.br", "B", "ufc.br");
        Assert.assertEquals(PolicyDenyReason.EMAIL_BLOCKED, policy.checkAndAcquire(blockedEmail, false),
                "email bloqueado");

        AuthenticatedUser blockedSub = new AuthenticatedUser("sub-banido", "ok@ufc.br", "S", "ufc.br");
        Assert.assertEquals(PolicyDenyReason.SUB_BLOCKED, policy.checkAndAcquire(blockedSub, false),
                "sub bloqueado");

        AuthenticatedUser okUser = new AuthenticatedUser("sub-ok", "alice@ufc.br", "Alice", "ufc.br");
        Assert.assertTrue(policy.checkAndAcquire(okUser, false) == null, "1a conexao permitida");
        Assert.assertTrue(policy.checkAndAcquire(okUser, false) == null, "2a conexao permitida");
        Assert.assertEquals(2, policy.activeConnections("sub-ok"), "2 conexoes ativas");
        Assert.assertEquals(PolicyDenyReason.TOO_MANY_CONNECTIONS, policy.checkAndAcquire(okUser, false),
                "3a conexao negada");
        Assert.assertEquals(Constants.AUTH_FAIL_TOO_MANY_CONNECTIONS,
                AuthPolicy.toAuthFailCode(PolicyDenyReason.TOO_MANY_CONNECTIONS), "codigo 0x05");

        policy.release("sub-ok");
        Assert.assertEquals(1, policy.activeConnections("sub-ok"), "decrementou para 1");
        Assert.assertTrue(policy.checkAndAcquire(okUser, false) == null, "nova conexao permitida apos release");
        policy.release("sub-ok");
        policy.release("sub-ok");
        Assert.assertEquals(0, policy.activeConnections("sub-ok"), "zerou ao liberar todas");
    }

    @Test
    void testFullTp4FlowTls13PlusFakeOidcIdpPlusTp3HandshakePlusE2eMessaging() throws Exception {
        SSLContext srvTls = TlsContexts.createServerContext(tlsKeystore, TLS_PASS);
        SSLContext cliTls = TlsContexts.createClientContext(tlsTruststore, TLS_PASS);

        try (FakeOidcIdp idp = new FakeOidcIdp()) {
            GoogleIdTokenVerifier verifier = GoogleIdTokenVerifier.forDiscoveryUri(
                    idp.discoveryUri(), OIDC_CLIENT_ID, FIXED_CLOCK, 600, 60, 3600, 30);
            AuthPolicy policy = new AuthPolicy(Set.of("ufc.br"), Set.of(), Set.of(), 2);
            AuthHandler authHandler = new AuthHandler(verifier, policy, 5000, false);

            BlockingQueue<String> inboxB = new LinkedBlockingQueue<>();
            BlockingQueue<String> inboxA = new LinkedBlockingQueue<>();

            try (Server server = new Server(0, tp3Identity, TransportFactory.tls(srvTls), authHandler);
                 Client alice = new Client(tp3Pinned, TransportFactory.tls(cliTls),
                         idp.oidcProvider("sub-alice", "alice@ufc.br", "Alice")::authenticate);
                 Client bob = new Client(tp3Pinned, TransportFactory.tls(cliTls),
                         idp.oidcProvider("sub-bob", "bob@ufc.br", "Bob")::authenticate)) {

                server.start();
                int port = server.getPort();
                alice.setMessageListener((from, text) -> inboxA.add(text));
                bob.setMessageListener((from, text) -> inboxB.add(text));

                alice.connect("localhost", port);
                Assert.assertTrue(alice.awaitInitialSync(5000), "Alice sincronizou");
                bob.connect("localhost", port);
                Assert.assertTrue(bob.awaitInitialSync(5000), "Bob sincronizou");

                // Confirma TLS 1.3 + AuthState atribuído pelo servidor + metadados em Session
                Assert.assertEquals("TLSv1.3", alice.tlsSession().getProtocol(), "Alice em TLS 1.3");
                Assert.assertEquals("Alice", alice.authState().displayName(), "AuthState Alice");
                Assert.assertEquals(alice.selfId(), alice.authState().assignedClientId(), "client_id do AUTH_OK");
                Assert.assertEquals("Bob", bob.authState().displayName(), "AuthState Bob");

                Session sAlice = server.registry().get(alice.selfId());
                Assert.assertTrue(sAlice != null, "sessao de Alice registrada");
                Assert.assertEquals("sub-alice", sAlice.googleSub(), "googleSub gravado na Session");
                Assert.assertEquals("alice@ufc.br", sAlice.email(), "email gravado na Session");
                Assert.assertTrue(sAlice.authenticatedAt() != null, "authenticatedAt preenchido");

                // Aguarda Alice descobrir Bob via PEER_JOINED e troca mensagens E2E bidirecionais
                long deadline = System.currentTimeMillis() + 3000;
                while (alice.peerTable().get(bob.selfId()) == null && System.currentTimeMillis() < deadline) {
                    Thread.sleep(20);
                }
                Assert.assertTrue(alice.peerTable().get(bob.selfId()) != null, "Alice recebeu PEER_JOINED de Bob");

                alice.sendMessage(bob.selfId(), "Ola Bob dentro do TP4 completo!");
                Assert.assertEquals("Ola Bob dentro do TP4 completo!", inboxB.poll(3, TimeUnit.SECONDS),
                        "Bob decifrou mensagem E2E de Alice");

                bob.sendMessage(alice.selfId(), "Recebido Alice com TLS 1.3 + OIDC + E2E!");
                Assert.assertEquals("Recebido Alice com TLS 1.3 + OIDC + E2E!", inboxA.poll(3, TimeUnit.SECONDS),
                        "Alice decifrou resposta E2E de Bob");
            }

            // Aguarda encerramento das virtual threads e confirma liberação dos contadores em finally
            waitForCount(policy, "sub-alice", 0);
            waitForCount(policy, "sub-bob", 0);
            Assert.assertEquals(0, policy.activeConnections("sub-alice"), "contador de Alice zerado no finally");
            Assert.assertEquals(0, policy.activeConnections("sub-bob"), "contador de Bob zerado no finally");
        }
    }

    @Test
    void testSameUserMaxConnectionsEnforcedAndFreedInFinally() throws Exception {
        AuthPolicy policy = new AuthPolicy(Set.of(), Set.of(), Set.of(), 2);
        AuthHandler authHandler = new AuthHandler(new DevIdTokenVerifier(), policy, 3000, false);
        Client.IdTokenProvider sameUser = nonce ->
                DevIdTokenVerifier.formatToken("sub-mesmo", "user@exemplo.com", "User", nonce);

        try (Server server = new Server(0, tp3Identity, TransportFactory.plainDev(), authHandler)) {
            server.start();
            int port = server.getPort();

            Client c1 = new Client(tp3Pinned, TransportFactory.plainDev(), sameUser);
            try (Client c2 = new Client(tp3Pinned, TransportFactory.plainDev(), sameUser)) {
                c1.connect("127.0.0.1", port);
                Assert.assertTrue(c1.awaitInitialSync(3000), "c1 conectou");
                c2.connect("127.0.0.1", port);
                Assert.assertTrue(c2.awaitInitialSync(3000), "c2 conectou (limite=2)");
                Assert.assertTrue(!c1.selfId().equals(c2.selfId()), "client_ids distintos gerados pelo servidor");
                Assert.assertEquals(2, policy.activeConnections("sub-mesmo"), "2 conexoes ativas para sub-mesmo");

                // 3ª conexão simultânea do mesmo usuário é rejeitada com AUTH_FAIL (0x05)
                try (Client c3Blocked = new Client(tp3Pinned, TransportFactory.plainDev(), sameUser)) {
                    ProtocolException ex = Assert.assertThrows(ProtocolException.class,
                            () -> c3Blocked.connect("127.0.0.1", port));
                    Assert.assertTrue(ex.getMessage().contains("0x05"), "deve retornar AUTH_FAIL 0x05");
                }

                // Ao fechar c1, o finally decrementa o contador e c3 consegue entrar
                c1.close();
                waitForCount(policy, "sub-mesmo", 1);

                try (Client c3Ok = new Client(tp3Pinned, TransportFactory.plainDev(), sameUser)) {
                    c3Ok.connect("127.0.0.1", port);
                    Assert.assertTrue(c3Ok.awaitInitialSync(3000), "c3 conectou apos liberacao de c1");
                }
            } finally {
                c1.close();
            }
            waitForCount(policy, "sub-mesmo", 0);
            Assert.assertEquals(0, policy.activeConnections("sub-mesmo"), "contador final zerado");
        }
    }

    @Test
    void testStolenTokenReplayRejectedAcrossConnectionsInFullFlow() throws Exception {
        AtomicReference<String> stolenToken = new AtomicReference<>();
        AuthHandler authHandler = new AuthHandler(new DevIdTokenVerifier(), AuthPolicy.defaultPolicy(), 3000, false);

        try (Server server = new Server(0, tp3Identity, TransportFactory.plainDev(), authHandler)) {
            server.start();
            int port = server.getPort();

            try (Client legit = new Client(tp3Pinned, TransportFactory.plainDev(), nonce -> {
                String tok = DevIdTokenVerifier.formatToken("sub-legit", "legit@exemplo.com", "Legit", nonce);
                stolenToken.set(tok);
                return tok;
            })) {
                legit.connect("127.0.0.1", port);
                Assert.assertTrue(legit.awaitInitialSync(3000), "cliente legitimo conectou");
            }

            // Atacante tenta reutilizar exatamente o mesmo token em outra conexão (outro nonce_srv)
            try (Client attacker = new Client(tp3Pinned, TransportFactory.plainDev(), nonce -> stolenToken.get())) {
                ProtocolException ex = Assert.assertThrows(ProtocolException.class,
                        () -> attacker.connect("127.0.0.1", port));
                Assert.assertTrue(ex.getMessage().contains("0x01"), "replay deve retornar AUTH_FAIL 0x01");
            }
        }
    }

    @Test
    void testServerSessionHasNoE2eKeysAndDoesNotStoreIdToken() {
        for (Field f : Session.class.getDeclaredFields()) {
            String name = f.getName().toLowerCase();
            Assert.assertTrue(!name.contains("e2e") && !name.contains("a2b") && !name.contains("b2a")
                    && !name.contains("zab") && !name.contains("idtoken") && !name.contains("peertable"),
                    "Session nao pode armazenar chave E2E nem id_token: encontrado campo " + f.getName());
        }
    }

    private static void waitForCount(AuthPolicy policy, String sub, int expected) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 3000;
        while (policy.activeConnections(sub) != expected && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
    }

    private static void generateDevTls(Path keystore, Path truststore) throws Exception {
        Path crt = keystore.resolveSibling("srv-tls.crt");
        String pass = new String(TLS_PASS);
        runKeytool(List.of("keytool", "-genkeypair", "-alias", "tls", "-keyalg", "RSA", "-keysize", "2048",
                "-sigalg", "SHA256withRSA", "-validity", "30", "-dname", "CN=localhost",
                "-ext", "SAN=dns:localhost", "-keystore", keystore.toString(),
                "-storetype", "PKCS12", "-storepass", pass));
        runKeytool(List.of("keytool", "-exportcert", "-alias", "tls", "-keystore", keystore.toString(),
                "-storepass", pass, "-file", crt.toString()));
        runKeytool(List.of("keytool", "-importcert", "-alias", "tls", "-file", crt.toString(),
                "-keystore", truststore.toString(), "-storetype", "PKCS12", "-storepass", pass, "-noprompt"));
    }

    private static void runKeytool(List<String> cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IllegalStateException("keytool falhou: " + out);
        }
    }

    /** IdP OIDC HTTP em loopback (100% offline) para testes ponta a ponta. */
    private static final class FakeOidcIdp implements AutoCloseable {
        private record PendingAuth(String sub, String email, String name, String challenge, String nonce, String redirect) {}

        private final HttpServer http;
        private final String baseUrl;
        private final Map<String, PendingAuth> pendingByCode = new ConcurrentHashMap<>();

        FakeOidcIdp() throws IOException {
            this.http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            int port = http.getAddress().getPort();
            this.baseUrl = "http://127.0.0.1:" + port;

            http.createContext("/.well-known/openid-configuration", ex -> sendJson(ex, 200,
                    "{\"issuer\":\"https://accounts.google.com\","
                            + "\"authorization_endpoint\":\"" + baseUrl + "/authorize\","
                            + "\"token_endpoint\":\"" + baseUrl + "/token\","
                            + "\"jwks_uri\":\"" + baseUrl + "/jwks\"}"));
            http.createContext("/jwks", ex -> sendJson(ex, 200, new JWKSet(idpKey.toPublicJWK()).toString()));
            http.createContext("/token", ex -> {
                Map<String, String> form = parseForm(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                PendingAuth p = pendingByCode.remove(form.get("code"));
                if (p == null || !Pkce.challengeFor(form.get("code_verifier")).equals(p.challenge())) {
                    sendJson(ex, 400, "{\"error\":\"invalid_grant\"}");
                    return;
                }
                try {
                    JWTClaimsSet claims = new JWTClaimsSet.Builder()
                            .issuer("https://accounts.google.com")
                            .audience(OIDC_CLIENT_ID)
                            .subject(p.sub())
                            .issueTime(Date.from(FIXED_NOW.minusSeconds(5)))
                            .expirationTime(Date.from(FIXED_NOW.plusSeconds(300)))
                            .claim("nonce", p.nonce())
                            .claim("email", p.email())
                            .claim("email_verified", Boolean.TRUE)
                            .claim("name", p.name())
                            .build();
                    SignedJWT jwt = new SignedJWT(
                            new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("integ-kid-1").build(), claims);
                    jwt.sign(new RSASSASigner(idpKey));
                    sendJson(ex, 200, "{\"id_token\":\"" + jwt.serialize() + "\"}");
                } catch (Exception e) {
                    sendJson(ex, 500, "{\"error\":\"server_error\"}");
                }
            });
            http.start();
        }

        URI discoveryUri() {
            return URI.create(baseUrl + "/.well-known/openid-configuration");
        }

        OidcLogin oidcProvider(String sub, String email, String name) {
            return new OidcLogin(discoveryUri(), OIDC_CLIENT_ID, OIDC_SECRET, 5, FIXED_CLOCK, authUri ->
                    CompletableFuture.runAsync(() -> {
                        Map<String, String> q = parseForm(authUri.getRawQuery());
                        String code = "code-" + sub + "-" + System.nanoTime();
                        pendingByCode.put(code, new PendingAuth(
                                sub, email, name, q.get("code_challenge"), q.get("nonce"), q.get("redirect_uri")));
                        try {
                            HttpClient.newHttpClient().send(
                                    HttpRequest.newBuilder(URI.create(
                                            q.get("redirect_uri") + "?code=" + code + "&state=" + q.get("state")))
                                            .GET().build(),
                                    HttpResponse.BodyHandlers.discarding());
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    }));
        }

        private static void sendJson(com.sun.net.httpserver.HttpExchange ex, int status, String json) throws IOException {
            byte[] b = json.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(status, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        }

        private static Map<String, String> parseForm(String raw) {
            Map<String, String> out = new ConcurrentHashMap<>();
            if (raw == null || raw.isEmpty()) {
                return out;
            }
            for (String p : raw.split("&")) {
                int eq = p.indexOf('=');
                if (eq > 0) {
                    out.put(URLDecoder.decode(p.substring(0, eq), StandardCharsets.UTF_8),
                            URLDecoder.decode(p.substring(eq + 1), StandardCharsets.UTF_8));
                }
            }
            return out;
        }

        @Override
        public void close() {
            http.stop(0);
        }
    }
}
