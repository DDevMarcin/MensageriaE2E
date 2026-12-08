package securechat.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import securechat.common.Bytes;
import securechat.common.Constants;
import securechat.common.log.AuthFailureReason;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Validador de ID Token OIDC independente de rede ({@code docs/tp4/01} §6).
 *
 * <p>Delega ao Nimbus apenas o parse JWT e a verificação criptográfica RS256, mantendo
 * explicitamente legíveis todos os 10 passos de validação de cabeçalho e claims.
 * Recebe {@link JwkSource} e {@link Clock} por injeção para ser 100% testável offline.</p>
 */
public final class IdTokenValidator implements IdTokenVerifier {

    private static final Set<String> GOOGLE_ISSUERS = Set.of(
            "https://accounts.google.com",
            "accounts.google.com");

    /** Fonte abstrata de chaves públicas RSA indexadas por {@code kid} (JWKS real ou fake em teste). */
    @FunctionalInterface
    public interface JwkSource {
        RSAPublicKey findKey(String kid) throws AuthException;
    }

    private final String expectedClientId;
    private final JwkSource jwkSource;
    private final Clock clock;
    private final long maxTokenAgeSeconds;
    private final long clockSkewSeconds;

    public IdTokenValidator(
            String expectedClientId,
            JwkSource jwkSource,
            Clock clock,
            long maxTokenAgeSeconds,
            long clockSkewSeconds) {
        if (expectedClientId == null || expectedClientId.isBlank()) {
            throw new IllegalArgumentException("expectedClientId nao pode ser vazio");
        }
        this.expectedClientId = expectedClientId.trim();
        this.jwkSource = Objects.requireNonNull(jwkSource, "jwkSource nao pode ser nulo");
        this.clock = Objects.requireNonNull(clock, "clock nao pode ser nulo");
        if (maxTokenAgeSeconds <= 0) {
            throw new IllegalArgumentException("maxTokenAgeSeconds deve ser > 0");
        }
        if (clockSkewSeconds < 0) {
            throw new IllegalArgumentException("clockSkewSeconds deve ser >= 0");
        }
        this.maxTokenAgeSeconds = maxTokenAgeSeconds;
        this.clockSkewSeconds = clockSkewSeconds;
    }

    public IdTokenValidator(
            String expectedClientId,
            JwkSource jwkSource,
            long maxTokenAgeSeconds,
            long clockSkewSeconds) {
        this(expectedClientId, jwkSource, Clock.systemUTC(), maxTokenAgeSeconds, clockSkewSeconds);
    }

    @Override
    public AuthenticatedUser verify(String idToken, String expectedNonce) throws AuthException {
        // 1. Tamanho máximo (<= 4096 B) e formato JWT compacto (rejeita alg:none / malformado)
        if (idToken == null || idToken.isBlank()) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED);
        }
        if (idToken.getBytes(StandardCharsets.UTF_8).length > Constants.MAX_ID_TOKEN_BYTES) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_TOO_LARGE);
        }

        JWT parsed;
        try {
            parsed = JWTParser.parse(idToken);
        } catch (ParseException e) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED, e);
        }
        if (parsed instanceof PlainJWT) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_ALG);
        }
        if (!(parsed instanceof SignedJWT signedJwt)) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED);
        }

        // 2. Cabeçalho: fixar RS256 (bloqueia HS256 / ES256 / confusão de algoritmo) e exigir kid
        JWSHeader header = signedJwt.getHeader();
        if (!JWSAlgorithm.RS256.equals(header.getAlgorithm())) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_ALG);
        }
        String kid = header.getKeyID();
        if (kid == null || kid.isBlank()) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.MISSING_KID);
        }

        // 3. Buscar chave pública RSA por kid no JWKS e verificar assinatura RS256
        RSAPublicKey publicKey = jwkSource.findKey(kid);
        if (publicKey == null) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.UNKNOWN_KID);
        }
        try {
            if (!signedJwt.verify(new RSASSAVerifier(publicKey))) {
                throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_SIGNATURE);
            }
        } catch (JOSEException e) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_SIGNATURE, e);
        }

        JWTClaimsSet claims;
        try {
            claims = signedJwt.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED, e);
        }

        // 4. Emissor (iss) do Google
        String issuer = claims.getIssuer();
        if (issuer == null || !GOOGLE_ISSUERS.contains(issuer)) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_ISSUER);
        }

        // 5. Audiência (aud) contém nosso client_id; se aud tiver vários valores, exigir azp == client_id
        List<String> audience = claims.getAudience();
        if (audience == null || !audience.contains(expectedClientId)) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_AUDIENCE);
        }
        if (audience.size() > 1) {
            Object azpObj = claims.getClaim("azp");
            if (!(azpObj instanceof String azp) || !expectedClientId.equals(azp)) {
                throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.INVALID_AZP);
            }
        }

        // 6. Expiração (exp): agora <= exp + clockSkew
        Instant now = clock.instant();
        Date expDate = claims.getExpirationTime();
        if (expDate == null || now.isAfter(expDate.toInstant().plusSeconds(clockSkewSeconds))) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_EXPIRED, AuthFailureReason.TOKEN_EXPIRED);
        }

        // 7. Emissão (iat): não no futuro (+clockSkew) e dentro de MAX_TOKEN_AGE (D5)
        Date iatDate = claims.getIssueTime();
        if (iatDate == null) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED);
        }
        Instant iat = iatDate.toInstant();
        if (iat.isAfter(now.plusSeconds(clockSkewSeconds))) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.IAT_IN_FUTURE);
        }
        if (now.isAfter(iat.plusSeconds(maxTokenAgeSeconds + clockSkewSeconds))) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_EXPIRED, AuthFailureReason.TOKEN_TOO_OLD);
        }

        // 8. Nonce vinculado ao desafio desta conexão (comparação em tempo constante, D2)
        Object nonceObj = claims.getClaim("nonce");
        if (!(nonceObj instanceof String nonce) || nonce.isEmpty()
                || expectedNonce == null || expectedNonce.isEmpty()
                || !Bytes.constantTimeEquals(
                        nonce.getBytes(StandardCharsets.UTF_8),
                        expectedNonce.getBytes(StandardCharsets.UTF_8))) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.NONCE_MISMATCH);
        }

        // 9. Identificador estável (sub) presente e não vazio
        String sub = claims.getSubject();
        if (sub == null || sub.isBlank()) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.MISSING_SUB);
        }

        // 10. E-mail presente e email_verified estritamente booleano true
        Object emailVerifiedObj = claims.getClaim("email_verified");
        if (!(emailVerifiedObj instanceof Boolean emailVerified) || !emailVerified) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.EMAIL_NOT_VERIFIED);
        }
        Object emailObj = claims.getClaim("email");
        if (!(emailObj instanceof String rawEmail)) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.EMAIL_NOT_VERIFIED);
        }
        String email = rawEmail.trim().toLowerCase(Locale.ROOT);
        int at = email.indexOf('@');
        if (at <= 0 || at != email.lastIndexOf('@') || at == email.length() - 1) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.EMAIL_NOT_VERIFIED);
        }
        String emailDomain = email.substring(at + 1);
        Object nameObj = claims.getClaim("name");
        String name = (nameObj instanceof String s) ? s.trim() : "";

        return new AuthenticatedUser(sub.trim(), email, name, emailDomain);
    }
}
