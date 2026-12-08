package securechat.auth.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Objects;

/**
 * Leitor do documento de descoberta OpenID Connect
 * ({@code /.well-known/openid-configuration}, {@code docs/tp4/01} §7).
 * Evita espalhar URLs fixas de autorização, token e JWKS pelo código.
 */
public final class OidcDiscovery {

    public static final URI GOOGLE_DISCOVERY_URI =
            URI.create("https://accounts.google.com/.well-known/openid-configuration");
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(10);
    private static final ObjectMapper JSON = new ObjectMapper();

    /** Endpoints e emissor descobertos do provedor OIDC. */
    public record Metadata(
            String issuer,
            URI authorizationEndpoint,
            URI tokenEndpoint,
            URI jwksUri) {
        public Metadata {
            if (issuer == null || issuer.isBlank()) {
                throw new IllegalArgumentException("issuer ausente na descoberta OIDC");
            }
            Objects.requireNonNull(authorizationEndpoint, "authorizationEndpoint nao pode ser nulo");
            Objects.requireNonNull(tokenEndpoint, "tokenEndpoint nao pode ser nulo");
            Objects.requireNonNull(jwksUri, "jwksUri nao pode ser nulo");
        }
    }

    private OidcDiscovery() {
    }

    /** Consulta a descoberta OIDC oficial do Google. */
    public static Metadata fetchGoogle() throws IOException {
        return fetch(GOOGLE_DISCOVERY_URI);
    }

    /** Consulta o documento JSON de descoberta OIDC na URI informada. */
    public static Metadata fetch(URI discoveryUri) throws IOException {
        Objects.requireNonNull(discoveryUri, "discoveryUri nao pode ser nulo");
        HttpClient http = HttpClient.newBuilder()
                .connectTimeout(HTTP_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        HttpRequest req = HttpRequest.newBuilder(discoveryUri)
                .GET()
                .timeout(HTTP_TIMEOUT)
                .header("Accept", "application/json")
                .build();
        try {
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200 || resp.body() == null || resp.body().isBlank()) {
                throw new IOException("Falha na descoberta OIDC: HTTP " + resp.statusCode());
            }
            JsonNode root = JSON.readTree(resp.body());
            return new Metadata(
                    requireField(root, "issuer"),
                    URI.create(requireField(root, "authorization_endpoint")),
                    URI.create(requireField(root, "token_endpoint")),
                    URI.create(requireField(root, "jwks_uri")));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Descoberta OIDC interrompida", e);
        } catch (IllegalArgumentException e) {
            throw new IOException("URI invalida no documento de descoberta OIDC", e);
        }
    }

    private static String requireField(JsonNode root, String field) throws IOException {
        String value = root.path(field).asText("").trim();
        if (value.isEmpty()) {
            throw new IOException("Campo obrigatorio ausente na descoberta OIDC: " + field);
        }
        return value;
    }
}
