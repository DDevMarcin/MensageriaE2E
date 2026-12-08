package securechat.auth.client;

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
import securechat.Assert;
import securechat.auth.AuthenticatedUser;
import securechat.auth.server.GoogleIdTokenVerifier;
import securechat.common.SecureLog;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Testes obrigatórios 14 de {@code docs/tp4/03} §3 para a camada OIDC cliente:
 * vetor RFC 7636 Apêndice B (PKCE), {@code LoopbackReceiver} exclusivo em {@code 127.0.0.1},
 * rejeição de {@code state} divergente e {@code error=}, validação parcial no cliente e
 * fluxo completo contra um IdP HTTP falso em loopback (100% offline).
 */
public final class OidcClientTest {

    private static final String CLIENT_ID = "client-desktop-teste.apps.googleusercontent.com";
    private static final char[] CLIENT_SECRET = "segredo-desktop-teste".toCharArray();
    private static final Instant FIXED_NOW = Instant.parse("2026-12-08T16:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);

    private static RSAKey idpRsaKey;

    @BeforeAll
    static void setup() throws Exception {
        SecureLog.setSilent(true);
        idpRsaKey = new RSAKeyGenerator(2048).keyID("idp-kid-1").generate();
    }

    @Test
    void testPkceRfc7636AppendixBTestVectorAndGeneration() {
        // Vetor oficial do RFC 7636 Apêndice B
        String rfcVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        String expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        Assert.assertEquals(expectedChallenge, Pkce.challengeFor(rfcVerifier),
                "code_challenge S256 deve bater exatamente com o vetor RFC 7636 Apendice B");

        Pkce.Pair pair = Pkce.generate();
        Assert.assertEquals(43, pair.codeVerifier().length(), "32 bytes em base64url sem padding = 43 chars");
        Assert.assertTrue(!pair.codeVerifier().contains("="), "verifier sem padding");
        Assert.assertEquals(Pkce.challengeFor(pair.codeVerifier()), pair.codeChallenge(), "challenge consistente");
        Assert.assertTrue(!pair.toString().contains(pair.codeVerifier()), "toString nao pode vazar code_verifier");
    }

    @Test
    void testLoopbackReceiverBindsOnlyLoopbackAndReceivesValidCode() throws Exception {
        try (LoopbackReceiver receiver = new LoopbackReceiver()) {
            Assert.assertTrue(receiver.boundAddress().isLoopbackAddress(),
                    "LoopbackReceiver deve fazer bind exclusivamente em loopback");
            Assert.assertTrue(receiver.redirectUri().toString().startsWith("http://127.0.0.1:"),
                    "redirect_uri deve usar 127.0.0.1");

            String expectedState = Pkce.randomState();
            CompletableFuture<HttpResponse<String>> browserCall = CompletableFuture.supplyAsync(() ->
                    sendGet(URI.create(receiver.redirectUri() + "?code=auth-code-ok&state=" + expectedState)));

            String code = receiver.awaitCode(expectedState, 5);
            Assert.assertEquals("auth-code-ok", code, "codigo capturado corretamente");
            Assert.assertEquals(200, browserCall.join().statusCode(), "callback valido retorna HTTP 200");
        }
    }

    @Test
    void testLoopbackReceiverRejectsMismatchedStateAndProviderError() throws Exception {
        // Caso 1: state divergente (proteção CSRF)
        try (LoopbackReceiver r1 = new LoopbackReceiver()) {
            CompletableFuture<HttpResponse<String>> call1 = CompletableFuture.supplyAsync(() ->
                    sendGet(URI.create(r1.redirectUri() + "?code=abc&state=state-errado")));
            IOException ex1 = Assert.assertThrows(IOException.class, () -> r1.awaitCode("state-esperado", 5));
            Assert.assertTrue(ex1.getMessage().toLowerCase().contains("state"), "erro deve mencionar state");
            Assert.assertEquals(400, call1.join().statusCode(), "state divergente retorna HTTP 400");
        }

        // Caso 2: callback com error=access_denied
        try (LoopbackReceiver r2 = new LoopbackReceiver()) {
            CompletableFuture<HttpResponse<String>> call2 = CompletableFuture.supplyAsync(() ->
                    sendGet(URI.create(r2.redirectUri() + "?error=access_denied&state=qualquer")));
            IOException ex2 = Assert.assertThrows(IOException.class, () -> r2.awaitCode("qualquer", 5));
            Assert.assertTrue(ex2.getMessage().contains("access_denied"), "erro deve informar access_denied");
            Assert.assertEquals(400, call2.join().statusCode(), "error= retorna HTTP 400");
        }
    }

    @Test
    void testOidcLoginEndToEndAgainstFakeLoopbackIdpVerifiesPkceAndNonce() throws Exception {
        String expectedNonce = "nonce-do-servidor-base64url-123";
        AtomicReference<String> capturedChallenge = new AtomicReference<>();
        AtomicReference<String> capturedNonce = new AtomicReference<>();
        AtomicReference<String> capturedRedirect = new AtomicReference<>();

        HttpServer fakeIdp = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        try {
            int port = fakeIdp.getAddress().getPort();
            String base = "http://127.0.0.1:" + port;

            fakeIdp.createContext("/.well-known/openid-configuration", ex -> {
                String json = "{\"issuer\":\"https://accounts.google.com\","
                        + "\"authorization_endpoint\":\"" + base + "/authorize\","
                        + "\"token_endpoint\":\"" + base + "/token\","
                        + "\"jwks_uri\":\"" + base + "/jwks\"}";
                sendJson(ex, 200, json);
            });
            fakeIdp.createContext("/jwks", ex ->
                    sendJson(ex, 200, new JWKSet(idpRsaKey.toPublicJWK()).toString()));

            fakeIdp.createContext("/token", ex -> {
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                Map<String, String> form = parseForm(body);
                if (!"authorization_code".equals(form.get("grant_type"))
                        || !CLIENT_ID.equals(form.get("client_id"))
                        || !new String(CLIENT_SECRET).equals(form.get("client_secret"))
                        || !"code-emitido-idp".equals(form.get("code"))
                        || !capturedRedirect.get().equals(form.get("redirect_uri"))) {
                    sendJson(ex, 400, "{\"error\":\"invalid_request\"}");
                    return;
                }
                // Valida PKCE S256 no IdP falso: SHA256(code_verifier) == code_challenge recebido em /authorize
                String verifier = form.get("code_verifier");
                if (verifier == null || !Pkce.challengeFor(verifier).equals(capturedChallenge.get())) {
                    sendJson(ex, 400, "{\"error\":\"invalid_grant\"}");
                    return;
                }
                try {
                    String idToken = signToken("https://accounts.google.com", CLIENT_ID,
                            capturedNonce.get(), FIXED_NOW.plusSeconds(300));
                    sendJson(ex, 200, "{\"id_token\":\"" + idToken + "\",\"token_type\":\"Bearer\"}");
                } catch (Exception e) {
                    sendJson(ex, 500, "{\"error\":\"server_error\"}");
                }
            });
            fakeIdp.start();

            URI discoveryUri = URI.create(base + "/.well-known/openid-configuration");
            OidcLogin login = new OidcLogin(
                    discoveryUri, CLIENT_ID, CLIENT_SECRET, 5, FIXED_CLOCK,
                    authUri -> CompletableFuture.runAsync(() -> {
                        Map<String, String> q = parseForm(authUri.getRawQuery());
                        capturedChallenge.set(q.get("code_challenge"));
                        capturedNonce.set(q.get("nonce"));
                        capturedRedirect.set(q.get("redirect_uri"));
                        URI callback = URI.create(q.get("redirect_uri")
                                + "?code=code-emitido-idp&state=" + q.get("state"));
                        sendGet(callback);
                    }));

            String idToken = login.authenticate(expectedNonce);
            login.wipeSecret();

            // Confirma que o GoogleIdTokenVerifier da T05 aprova exatamente o token devolvido pelo OidcLogin
            GoogleIdTokenVerifier serverVerifier = GoogleIdTokenVerifier.forDiscoveryUri(
                    discoveryUri, CLIENT_ID, FIXED_CLOCK, 600, 60, 3600, 30);
            AuthenticatedUser user = serverVerifier.verify(idToken, expectedNonce);
            Assert.assertEquals("sub-alice-01", user.sub(), "sub verificado pelo servidor");
            Assert.assertEquals("alice@ufc.br", user.email(), "email verificado pelo servidor");
            Assert.assertEquals("Alice", user.name(), "nome verificado pelo servidor");
        } finally {
            fakeIdp.stop(0);
        }
    }

    @Test
    void testClientSideValidationRejectsWrongIssAudNonceOrExpired() throws Exception {
        OidcLogin login = new OidcLogin(
                OidcDiscovery.GOOGLE_DISCOVERY_URI, CLIENT_ID, CLIENT_SECRET, 5, FIXED_CLOCK, uri -> {});

        String badIss = signToken("https://evil.exemplo", CLIENT_ID, "n1", FIXED_NOW.plusSeconds(300));
        Assert.assertThrows(IOException.class, () -> login.validateClientSide(badIss, "https://accounts.google.com", "n1"));

        String badAud = signToken("https://accounts.google.com", "outro-client", "n1", FIXED_NOW.plusSeconds(300));
        Assert.assertThrows(IOException.class, () -> login.validateClientSide(badAud, "https://accounts.google.com", "n1"));

        String badNonce = signToken("https://accounts.google.com", CLIENT_ID, "n-errado", FIXED_NOW.plusSeconds(300));
        Assert.assertThrows(IOException.class, () -> login.validateClientSide(badNonce, "https://accounts.google.com", "n1"));

        String expired = signToken("https://accounts.google.com", CLIENT_ID, "n1", FIXED_NOW.minusSeconds(120));
        Assert.assertThrows(IOException.class, () -> login.validateClientSide(expired, "https://accounts.google.com", "n1"));
    }

    private static String signToken(String iss, String aud, String nonce, Instant exp) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(iss)
                .audience(aud)
                .subject("sub-alice-01")
                .issueTime(Date.from(FIXED_NOW.minusSeconds(5)))
                .expirationTime(Date.from(exp))
                .claim("nonce", nonce)
                .claim("email", "alice@ufc.br")
                .claim("email_verified", Boolean.TRUE)
                .claim("name", "Alice")
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("idp-kid-1").build(), claims);
        jwt.sign(new RSASSASigner(idpRsaKey));
        return jwt.serialize();
    }

    private static HttpResponse<String> sendGet(URI uri) {
        try {
            HttpClient c = HttpClient.newHttpClient();
            return c.send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.ofString());
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static void sendJson(com.sun.net.httpserver.HttpExchange ex, int status, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    private static Map<String, String> parseForm(String raw) {
        Map<String, String> out = new HashMap<>();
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
}
