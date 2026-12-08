package securechat.auth;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import securechat.Assert;
import securechat.auth.server.GoogleIdTokenVerifier;
import securechat.common.Constants;
import securechat.common.SecureLog;
import securechat.common.log.AuthFailureReason;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Testes obrigatórios 5–10 de {@code docs/tp4/03} §3 para {@link IdTokenValidator}
 * e {@link GoogleIdTokenVerifier} (100% offline, usando JWKS RSA local e relógio injetável).
 */
public final class IdTokenValidatorTest {

    private static final String CLIENT_ID = "123456-app.apps.googleusercontent.com";
    private static final String NONCE = "nonce-conexao-teste-base64url";
    private static final Instant FIXED_NOW = Instant.parse("2026-12-08T15:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
    private static final long MAX_AGE = 600;
    private static final long CLOCK_SKEW = 60;

    private static RSAKey rsaKey1;
    private static RSAKey rsaKey2;
    private static IdTokenValidator validator;

    @BeforeAll
    static void setupKeys() throws Exception {
        SecureLog.setSilent(true);
        rsaKey1 = new RSAKeyGenerator(2048).keyID("kid-1").generate();
        rsaKey2 = new RSAKeyGenerator(2048).keyID("kid-2").generate();
        Map<String, RSAKey> keys = Map.of("kid-1", rsaKey1);
        IdTokenValidator.JwkSource source = kid -> {
            RSAKey k = keys.get(kid);
            try {
                return k == null ? null : k.toRSAPublicKey();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        validator = new IdTokenValidator(CLIENT_ID, source, FIXED_CLOCK, MAX_AGE, CLOCK_SKEW);
    }

    private static JWTClaimsSet.Builder baseClaims() {
        return new JWTClaimsSet.Builder()
                .issuer("https://accounts.google.com")
                .audience(CLIENT_ID)
                .subject("109876543210")
                .issueTime(Date.from(FIXED_NOW.minusSeconds(10)))
                .expirationTime(Date.from(FIXED_NOW.plusSeconds(300)))
                .claim("nonce", NONCE)
                .claim("email", "Alice@UFC.br")
                .claim("email_verified", Boolean.TRUE)
                .claim("name", "Alice Silva");
    }

    private static String signRs256(RSAKey key, String kid, JWTClaimsSet claims) throws Exception {
        JWSHeader.Builder hb = new JWSHeader.Builder(JWSAlgorithm.RS256);
        if (kid != null) {
            hb.keyID(kid);
        }
        SignedJWT jwt = new SignedJWT(hb.build(), claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private static AuthException expectAuthFailure(
            IdTokenVerifier v, String token, String expectedNonce, byte expectedFailCode, AuthFailureReason expectedReason) {
        AuthException ex = Assert.assertThrows(AuthException.class, () -> v.verify(token, expectedNonce));
        Assert.assertEquals(expectedFailCode, ex.failCode(), "failCode esperado para " + expectedReason);
        Assert.assertEquals(expectedReason, ex.reason(), "AuthFailureReason esperado");
        return ex;
    }

    @Test
    void testValidTokenAcceptedWithBothGoogleIssuersAndMultiAudWithAzp() throws Exception {
        String tok1 = signRs256(rsaKey1, "kid-1", baseClaims().build());
        AuthenticatedUser u1 = validator.verify(tok1, NONCE);
        Assert.assertEquals("109876543210", u1.sub(), "sub");
        Assert.assertEquals("alice@ufc.br", u1.email(), "email normalizado");
        Assert.assertEquals("Alice Silva", u1.name(), "name");
        Assert.assertEquals("ufc.br", u1.emailDomain(), "emailDomain");

        // Emissor alternativo aceito pelo Google ("accounts.google.com")
        String tok2 = signRs256(rsaKey1, "kid-1", baseClaims().issuer("accounts.google.com").build());
        Assert.assertEquals("109876543210", validator.verify(tok2, NONCE).sub(), "issuer sem https aceito");

        // aud lista múltipla com azp == client_id
        String tok3 = signRs256(rsaKey1, "kid-1", baseClaims()
                .audience(List.of("outro-app.apps.googleusercontent.com", CLIENT_ID))
                .claim("azp", CLIENT_ID)
                .build());
        Assert.assertEquals("109876543210", validator.verify(tok3, NONCE).sub(), "aud multiplo com azp valido");
    }

    @Test
    void testTamperedSignatureAlgNoneHs256ConfusionMissingAndUnknownKidRejected() throws Exception {
        // Assinatura adulterada (altera caractere no meio da assinatura, evitando bits de padding do base64url)
        String valid = signRs256(rsaKey1, "kid-1", baseClaims().build());
        int idx = valid.length() - 10;
        char c = valid.charAt(idx);
        String tampered = valid.substring(0, idx) + (c == 'A' ? 'B' : 'A') + valid.substring(idx + 1);
        expectAuthFailure(validator, tampered, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_SIGNATURE);

        // alg: none (PlainJWT)
        String plain = new PlainJWT(baseClaims().build()).serialize();
        expectAuthFailure(validator, plain, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_ALG);

        // Confusão de algoritmo: HS256 assinado com os bytes da chave pública RSA como segredo HMAC
        SignedJWT hs256 = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("kid-1").build(),
                baseClaims().build());
        hs256.sign(new MACSigner(rsaKey1.toRSAPublicKey().getEncoded()));
        expectAuthFailure(validator, hs256.serialize(), NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_ALG);

        // kid ausente
        String noKid = signRs256(rsaKey1, null, baseClaims().build());
        expectAuthFailure(validator, noKid, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.MISSING_KID);

        // kid desconhecido
        String unknownKid = signRs256(rsaKey2, "kid-desconhecido", baseClaims().build());
        expectAuthFailure(validator, unknownKid, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.UNKNOWN_KID);
    }

    @Test
    void testExpirationIatFutureMaxTokenAgeAndClockSkewRespected() throws Exception {
        // exp vencido além da tolerância (61s atrás)
        String expired = signRs256(rsaKey1, "kid-1", baseClaims()
                .expirationTime(Date.from(FIXED_NOW.minusSeconds(CLOCK_SKEW + 1)))
                .build());
        expectAuthFailure(validator, expired, NONCE, Constants.AUTH_FAIL_TOKEN_EXPIRED, AuthFailureReason.TOKEN_EXPIRED);

        // exp vencido DENTRO da tolerância de relógio (30s atrás) -> aceito
        String withinExpSkew = signRs256(rsaKey1, "kid-1", baseClaims()
                .expirationTime(Date.from(FIXED_NOW.minusSeconds(30)))
                .build());
        Assert.assertEquals("109876543210", validator.verify(withinExpSkew, NONCE).sub(), "exp dentro do skew");

        // iat no futuro além da tolerância (+61s)
        String futureIat = signRs256(rsaKey1, "kid-1", baseClaims()
                .issueTime(Date.from(FIXED_NOW.plusSeconds(CLOCK_SKEW + 1)))
                .build());
        expectAuthFailure(validator, futureIat, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.IAT_IN_FUTURE);

        // iat mais velho que MAX_TOKEN_AGE + clockSkew (661s atrás)
        String tooOld = signRs256(rsaKey1, "kid-1", baseClaims()
                .issueTime(Date.from(FIXED_NOW.minusSeconds(MAX_AGE + CLOCK_SKEW + 1)))
                .build());
        expectAuthFailure(validator, tooOld, NONCE, Constants.AUTH_FAIL_TOKEN_EXPIRED, AuthFailureReason.TOKEN_TOO_OLD);

        // iat no limite exato da tolerância (660s atrás) -> aceito
        String boundaryOld = signRs256(rsaKey1, "kid-1", baseClaims()
                .issueTime(Date.from(FIXED_NOW.minusSeconds(MAX_AGE + CLOCK_SKEW)))
                .build());
        Assert.assertEquals("109876543210", validator.verify(boundaryOld, NONCE).sub(), "iat no limite aceito");
    }

    @Test
    void testInvalidIssuerInvalidAudienceAndMultiAudWrongAzpRejected() throws Exception {
        String badIss = signRs256(rsaKey1, "kid-1", baseClaims().issuer("https://evil.exemplo").build());
        expectAuthFailure(validator, badIss, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_ISSUER);

        String badAud = signRs256(rsaKey1, "kid-1", baseClaims().audience("outro-client-id").build());
        expectAuthFailure(validator, badAud, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_AUDIENCE);

        String badAzp = signRs256(rsaKey1, "kid-1", baseClaims()
                .audience(List.of(CLIENT_ID, "outro-client-id"))
                .claim("azp", "outro-client-id")
                .build());
        expectAuthFailure(validator, badAzp, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_AZP);
    }

    @Test
    void testMissingAndMismatchedNonceRejected() throws Exception {
        String missingNonce = signRs256(rsaKey1, "kid-1", baseClaims().claim("nonce", null).build());
        expectAuthFailure(validator, missingNonce, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.NONCE_MISMATCH);

        String wrongNonce = signRs256(rsaKey1, "kid-1", baseClaims().claim("nonce", "outro-nonce").build());
        expectAuthFailure(validator, wrongNonce, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.NONCE_MISMATCH);
    }

    @Test
    void testEmailVerifiedSubMalformedAndOversizedTokenRejected() throws Exception {
        String emailFalse = signRs256(rsaKey1, "kid-1", baseClaims().claim("email_verified", Boolean.FALSE).build());
        expectAuthFailure(validator, emailFalse, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.EMAIL_NOT_VERIFIED);

        String emailMissing = signRs256(rsaKey1, "kid-1", baseClaims().claim("email_verified", null).build());
        expectAuthFailure(validator, emailMissing, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.EMAIL_NOT_VERIFIED);

        // String "true" não é booleano true -> rejeitar
        String emailStringTrue = signRs256(rsaKey1, "kid-1", baseClaims().claim("email_verified", "true").build());
        expectAuthFailure(validator, emailStringTrue, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.EMAIL_NOT_VERIFIED);

        String emptySub = signRs256(rsaKey1, "kid-1", baseClaims().subject("").build());
        expectAuthFailure(validator, emptySub, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.MISSING_SUB);

        expectAuthFailure(validator, "nao-eh-um-jwt", NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED);

        String huge = "a".repeat(Constants.MAX_ID_TOKEN_BYTES + 1);
        expectAuthFailure(validator, huge, NONCE, Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_TOO_LARGE);
    }

    @Test
    void testGoogleIdTokenVerifierDiscoveryCacheAndKeyRotationOnLoopback() throws Exception {
        AtomicInteger jwksHits = new AtomicInteger(0);
        AtomicReference<JWKSet> currentJwks = new AtomicReference<>(new JWKSet(rsaKey1.toPublicJWK()));
        AtomicReference<Instant> nowRef = new AtomicReference<>(FIXED_NOW);
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return nowRef.get();
            }
        };

        HttpServer http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        try {
            int port = http.getAddress().getPort();
            String discoveryBody = "{\"issuer\":\"https://accounts.google.com\","
                    + "\"jwks_uri\":\"http://127.0.0.1:" + port + "/jwks\"}";

            http.createContext("/.well-known/openid-configuration", exchange -> {
                byte[] body = discoveryBody.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            http.createContext("/jwks", exchange -> {
                jwksHits.incrementAndGet();
                byte[] body = currentJwks.get().toString().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            http.start();

            URI discoveryUri = URI.create("http://127.0.0.1:" + port + "/.well-known/openid-configuration");
            GoogleIdTokenVerifier googleVerifier = GoogleIdTokenVerifier.forDiscoveryUri(
                    discoveryUri, CLIENT_ID, mutableClock, MAX_AGE, CLOCK_SKEW, 3600, 30);

            String tokKid1 = signRs256(rsaKey1, "kid-1", baseClaims().build());
            // Duas verificações seguidas devem usar o cache (1 único hit no endpoint /jwks)
            Assert.assertEquals("109876543210", googleVerifier.verify(tokKid1, NONCE).sub(), "1a verificacao kid-1");
            Assert.assertEquals("109876543210", googleVerifier.verify(tokKid1, NONCE).sub(), "2a verificacao em cache");
            Assert.assertEquals(1, jwksHits.get(), "cache deve evitar 2o fetch de /jwks");

            // Rotação para kid-2 após o cooldown de 30 s -> recarrega automaticamente
            currentJwks.set(new JWKSet(List.of(rsaKey1.toPublicJWK(), rsaKey2.toPublicJWK())));
            nowRef.set(FIXED_NOW.plusSeconds(31));
            String tokKid2 = signRs256(rsaKey2, "kid-2", baseClaims()
                    .issueTime(Date.from(FIXED_NOW.plusSeconds(25)))
                    .expirationTime(Date.from(FIXED_NOW.plusSeconds(300)))
                    .build());
            Assert.assertEquals("109876543210", googleVerifier.verify(tokKid2, NONCE).sub(),
                    "rotacao para kid-2 deve recarregar JWKS automaticamente");
            Assert.assertEquals(2, jwksHits.get(), "deve ter feito 2o fetch apos rotacao de kid");
        } finally {
            http.stop(0);
        }
    }
}
