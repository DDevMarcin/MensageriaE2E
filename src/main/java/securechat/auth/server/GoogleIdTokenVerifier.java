package securechat.auth.server;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import securechat.auth.AuthException;
import securechat.auth.AuthenticatedUser;
import securechat.auth.IdTokenValidator;
import securechat.auth.IdTokenVerifier;
import securechat.common.Constants;
import securechat.common.log.AuthFailureReason;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Verificador de ID Token OIDC para o Google com descoberta de {@code jwks_uri},
 * cache em memória (TTL de 1 h) e recarga controlada sob rotação de chaves (cooldown de 30 s).
 *
 * <p>Delega integralmente a validação das 10 regras de claims e assinatura RS256 para
 * {@link IdTokenValidator}.</p>
 */
public final class GoogleIdTokenVerifier implements IdTokenVerifier {

    public static final URI GOOGLE_DISCOVERY_URI =
            URI.create("https://accounts.google.com/.well-known/openid-configuration");
    public static final long DEFAULT_CACHE_TTL_SECONDS = 3600;
    public static final long DEFAULT_REFRESH_COOLDOWN_SECONDS = 30;
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(10);

    private static final ObjectMapper JSON = new ObjectMapper();

    private final URI discoveryUri;
    private final HttpClient httpClient;
    private final Clock clock;
    private final long cacheTtlSeconds;
    private final long refreshCooldownSeconds;
    private final IdTokenValidator validator;

    private URI jwksUri;
    private Map<String, RSAPublicKey> cachedKeys = Map.of();
    private Instant cacheExpiresAt = Instant.EPOCH;
    private Instant lastRefreshAt = Instant.EPOCH;

    private GoogleIdTokenVerifier(
            URI discoveryUri,
            String expectedClientId,
            Clock clock,
            long maxTokenAgeSeconds,
            long clockSkewSeconds,
            long cacheTtlSeconds,
            long refreshCooldownSeconds) {
        this.discoveryUri = Objects.requireNonNull(discoveryUri, "discoveryUri nao pode ser nulo");
        this.clock = Objects.requireNonNull(clock, "clock nao pode ser nulo");
        this.cacheTtlSeconds = cacheTtlSeconds;
        this.refreshCooldownSeconds = refreshCooldownSeconds;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(HTTP_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        this.validator = new IdTokenValidator(
                expectedClientId, this::resolvePublicKey, clock, maxTokenAgeSeconds, clockSkewSeconds);
    }

    /** Cria o verificador apontando para o documento oficial de descoberta OIDC do Google. */
    public static GoogleIdTokenVerifier forGoogle(
            String expectedClientId, long maxTokenAgeSeconds, long clockSkewSeconds) {
        return new GoogleIdTokenVerifier(
                GOOGLE_DISCOVERY_URI,
                expectedClientId,
                Clock.systemUTC(),
                maxTokenAgeSeconds,
                clockSkewSeconds,
                DEFAULT_CACHE_TTL_SECONDS,
                DEFAULT_REFRESH_COOLDOWN_SECONDS);
    }

    /** Fábrica configurável (útil para testes locais com servidor HTTP loopback sem rede externa). */
    public static GoogleIdTokenVerifier forDiscoveryUri(
            URI discoveryUri,
            String expectedClientId,
            Clock clock,
            long maxTokenAgeSeconds,
            long clockSkewSeconds,
            long cacheTtlSeconds,
            long refreshCooldownSeconds) {
        return new GoogleIdTokenVerifier(
                discoveryUri,
                expectedClientId,
                clock,
                maxTokenAgeSeconds,
                clockSkewSeconds,
                cacheTtlSeconds,
                refreshCooldownSeconds);
    }

    @Override
    public AuthenticatedUser verify(String idToken, String expectedNonce) throws AuthException {
        return validator.verify(idToken, expectedNonce);
    }

    private synchronized RSAPublicKey resolvePublicKey(String kid) throws AuthException {
        Instant now = clock.instant();
        if (cachedKeys.isEmpty() || !now.isBefore(cacheExpiresAt)) {
            refreshJwks(now);
        }
        RSAPublicKey key = cachedKeys.get(kid);
        if (key != null) {
            return key;
        }
        // Possível rotação de chaves no Google: recarrega respeitando o cooldown mínimo
        if (!now.isBefore(lastRefreshAt.plusSeconds(refreshCooldownSeconds))) {
            refreshJwks(now);
            key = cachedKeys.get(kid);
        }
        return key;
    }

    private void refreshJwks(Instant now) throws AuthException {
        try {
            if (jwksUri == null) {
                String discoveryJson = httpGet(discoveryUri);
                JsonNode node = JSON.readTree(discoveryJson);
                String uriText = node.path("jwks_uri").asText("");
                if (uriText.isBlank()) {
                    throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.JWKS_UNAVAILABLE);
                }
                jwksUri = URI.create(uriText.trim());
            }

            String jwksJson = httpGet(jwksUri);
            JWKSet jwkSet = JWKSet.parse(jwksJson);
            Map<String, RSAPublicKey> loaded = new HashMap<>();
            for (JWK jwk : jwkSet.getKeys()) {
                if (jwk instanceof RSAKey rsa && rsa.getKeyID() != null && !rsa.getKeyID().isBlank()) {
                    loaded.put(rsa.getKeyID(), rsa.toRSAPublicKey());
                }
            }
            this.cachedKeys = Map.copyOf(loaded);
            this.lastRefreshAt = now;
            this.cacheExpiresAt = now.plusSeconds(cacheTtlSeconds);
        } catch (AuthException e) {
            throw e;
        } catch (IOException | ParseException | JOSEException | IllegalArgumentException e) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.JWKS_UNAVAILABLE, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.JWKS_UNAVAILABLE, e);
        }
    }

    private String httpGet(URI uri) throws IOException, InterruptedException, AuthException {
        HttpRequest req = HttpRequest.newBuilder(uri)
                .GET()
                .timeout(HTTP_TIMEOUT)
                .header("Accept", "application/json")
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200 || resp.body() == null || resp.body().isBlank()) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.JWKS_UNAVAILABLE);
        }
        return resp.body();
    }
}
