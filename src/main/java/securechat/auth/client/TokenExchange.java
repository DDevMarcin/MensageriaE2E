package securechat.auth.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;

/**
 * Executa a troca do {@code authorization_code} por {@code id_token} via HTTP POST
 * ({@code application/x-www-form-urlencoded}) no {@code token_endpoint} OIDC ({@code docs/tp4/01} §7).
 *
 * <p>Nunca registra nem inclui {@code code}, {@code code_verifier}, {@code client_secret}
 * ou o {@code id_token} em mensagens de erro ou logs.</p>
 */
public final class TokenExchange {

    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(15);
    private static final ObjectMapper JSON = new ObjectMapper();

    private TokenExchange() {
    }

    /**
     * Troca o {@code code} recebido no loopback + {@code codeVerifier} PKCE pelo {@code id_token} JWT.
     */
    public static String exchangeForIdToken(
            URI tokenEndpoint,
            String clientId,
            char[] clientSecret,
            String code,
            String codeVerifier,
            URI redirectUri) throws IOException {
        Objects.requireNonNull(tokenEndpoint, "tokenEndpoint nao pode ser nulo");
        if (clientId == null || clientId.isBlank()) {
            throw new IllegalArgumentException("clientId nao pode ser vazio");
        }
        Objects.requireNonNull(clientSecret, "clientSecret nao pode ser nulo");
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("code nao pode ser vazio");
        }
        if (codeVerifier == null || codeVerifier.isBlank()) {
            throw new IllegalArgumentException("codeVerifier nao pode ser vazio");
        }
        Objects.requireNonNull(redirectUri, "redirectUri nao pode ser nulo");

        String form = "grant_type=authorization_code"
                + "&code=" + enc(code)
                + "&client_id=" + enc(clientId)
                + "&client_secret=" + enc(new String(clientSecret))
                + "&code_verifier=" + enc(codeVerifier)
                + "&redirect_uri=" + enc(redirectUri.toString());

        HttpClient http = HttpClient.newBuilder()
                .connectTimeout(HTTP_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        HttpRequest req = HttpRequest.newBuilder(tokenEndpoint)
                .POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
                .timeout(HTTP_TIMEOUT)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .build();

        try {
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200 || resp.body() == null || resp.body().isBlank()) {
                String oauthError = extractErrorCode(resp.body());
                throw new IOException("Falha ao trocar authorization_code no token_endpoint: HTTP "
                        + resp.statusCode() + (oauthError.isEmpty() ? "" : " (" + oauthError + ")"));
            }
            JsonNode root = JSON.readTree(resp.body());
            String idToken = root.path("id_token").asText("").trim();
            if (idToken.isEmpty()) {
                throw new IOException("Resposta do token_endpoint nao contem id_token");
            }
            return idToken;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Troca de codigo OIDC interrompida", e);
        }
    }

    private static String extractErrorCode(String body) {
        if (body == null || body.isBlank()) {
            return "";
        }
        try {
            String err = JSON.readTree(body).path("error").asText("");
            return err.replaceAll("[^a-zA-Z0-9_.-]", "");
        } catch (IOException e) {
            return "";
        }
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
