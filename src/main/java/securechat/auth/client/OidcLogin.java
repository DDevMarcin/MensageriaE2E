package securechat.auth.client;

import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import securechat.common.Bytes;
import securechat.common.SecureLog;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Orquestrador do login OAuth 2.0 / OIDC (Authorization Code + PKCE S256) no cliente
 * ({@code docs/tp4/01} §7).
 *
 * <p>Usa o {@code nonce} recebido no {@code AUTH_CHALLENGE} do servidor, abre o navegador
 * para login do usuário, captura o {@code code} via {@link LoopbackReceiver}, troca por
 * {@code id_token} em {@link TokenExchange} e aplica a validação parcial de cliente
 * ({@code iss}, {@code aud}, {@code exp}, {@code nonce}) antes de enviá-lo ao servidor.</p>
 */
public final class OidcLogin {

    private static final String SCOPE = "openid email profile";
    private static final long CLIENT_CLOCK_SKEW_SECONDS = 60;
    private static final Set<String> GOOGLE_ISSUERS = Set.of(
            "https://accounts.google.com",
            "accounts.google.com");

    private final URI discoveryUri;
    private final String clientId;
    private final char[] clientSecret;
    private final int loginTimeoutSeconds;
    private final Clock clock;
    private final Consumer<URI> browserOpener;

    public OidcLogin(
            URI discoveryUri,
            String clientId,
            char[] clientSecret,
            int loginTimeoutSeconds,
            Clock clock,
            Consumer<URI> browserOpener) {
        this.discoveryUri = Objects.requireNonNull(discoveryUri, "discoveryUri nao pode ser nulo");
        if (clientId == null || clientId.isBlank()) {
            throw new IllegalArgumentException("clientId nao pode ser vazio");
        }
        Objects.requireNonNull(clientSecret, "clientSecret nao pode ser nulo");
        if (loginTimeoutSeconds <= 0) {
            throw new IllegalArgumentException("loginTimeoutSeconds deve ser > 0");
        }
        this.clientId = clientId.trim();
        this.clientSecret = clientSecret.clone();
        this.loginTimeoutSeconds = loginTimeoutSeconds;
        this.clock = Objects.requireNonNull(clock, "clock nao pode ser nulo");
        this.browserOpener = Objects.requireNonNull(browserOpener, "browserOpener nao pode ser nulo");
    }

    /** Cria instância padrão apontando para a descoberta oficial do Google e abertura de navegador. */
    public static OidcLogin forGoogle(String clientId, char[] clientSecret, int loginTimeoutSeconds) {
        return new OidcLogin(
                OidcDiscovery.GOOGLE_DISCOVERY_URI,
                clientId,
                clientSecret,
                loginTimeoutSeconds,
                Clock.systemUTC(),
                OidcLogin::openBrowserOrPrintUrl);
    }

    /**
     * Executa o fluxo completo de login OIDC vinculado ao {@code expectedNonce} (base64url
     * de {@code nonce_srv}) e devolve o {@code id_token} pré-validado para envio em {@code AUTH_TOKEN}.
     */
    public String authenticate(String expectedNonce) throws IOException {
        if (expectedNonce == null || expectedNonce.isBlank()) {
            throw new IllegalArgumentException("expectedNonce nao pode ser vazio");
        }
        OidcDiscovery.Metadata meta = OidcDiscovery.fetch(discoveryUri);
        Pkce.Pair pkce = Pkce.generate();
        String state = Pkce.randomState();

        try (LoopbackReceiver receiver = new LoopbackReceiver()) {
            URI authUri = buildAuthorizationUri(
                    meta.authorizationEndpoint(), clientId, receiver.redirectUri(),
                    state, expectedNonce, pkce.codeChallenge());
            browserOpener.accept(authUri);

            String code = receiver.awaitCode(state, loginTimeoutSeconds);
            String idToken = TokenExchange.exchangeForIdToken(
                    meta.tokenEndpoint(), clientId, clientSecret, code,
                    pkce.codeVerifier(), receiver.redirectUri());

            validateClientSide(idToken, meta.issuer(), expectedNonce);
            return idToken;
        }
    }

    /** Zera a cópia interna de {@code clientSecret} na memória. */
    public void wipeSecret() {
        java.util.Arrays.fill(clientSecret, '\0');
    }

    static URI buildAuthorizationUri(
            URI authEndpoint,
            String clientId,
            URI redirectUri,
            String state,
            String nonce,
            String codeChallenge) {
        String sep = authEndpoint.getQuery() == null ? "?" : "&";
        String query = "response_type=code"
                + "&client_id=" + enc(clientId)
                + "&redirect_uri=" + enc(redirectUri.toString())
                + "&scope=" + enc(SCOPE)
                + "&state=" + enc(state)
                + "&nonce=" + enc(nonce)
                + "&code_challenge=" + enc(codeChallenge)
                + "&code_challenge_method=" + Pkce.METHOD_S256
                + "&prompt=select_account";
        return URI.create(authEndpoint.toString() + sep + query);
    }

    /**
     * Validação parcial no cliente (RP do OIDC, {@code docs/tp4/01} §6):
     * confere {@code iss}, {@code aud}, {@code exp} e {@code nonce} antes de enviar o token ao servidor.
     */
    void validateClientSide(String idToken, String expectedIssuer, String expectedNonce) throws IOException {
        try {
            JWT parsed = JWTParser.parse(idToken);
            if (!(parsed instanceof SignedJWT signed)) {
                throw new IOException("ID Token recebido do provedor nao esta assinado");
            }
            JWTClaimsSet claims = signed.getJWTClaimsSet();

            String iss = claims.getIssuer();
            boolean issOk = iss != null
                    && (iss.equals(expectedIssuer) || GOOGLE_ISSUERS.contains(iss));
            if (!issOk) {
                throw new IOException("Validacao cliente falhou: claim iss divergente");
            }

            List<String> aud = claims.getAudience();
            if (aud == null || !aud.contains(clientId)) {
                throw new IOException("Validacao cliente falhou: claim aud nao contem client_id");
            }

            Date exp = claims.getExpirationTime();
            Instant now = clock.instant();
            if (exp == null || now.isAfter(exp.toInstant().plusSeconds(CLIENT_CLOCK_SKEW_SECONDS))) {
                throw new IOException("Validacao cliente falhou: ID Token expirado");
            }

            Object nonceObj = claims.getClaim("nonce");
            if (!(nonceObj instanceof String nonce) || nonce.isEmpty()
                    || !Bytes.constantTimeEquals(
                            nonce.getBytes(StandardCharsets.UTF_8),
                            expectedNonce.getBytes(StandardCharsets.UTF_8))) {
                throw new IOException("Validacao cliente falhou: claim nonce divergente");
            }
        } catch (ParseException e) {
            throw new IOException("Validacao cliente falhou: ID Token malformado", e);
        }
    }

    private static void openBrowserOrPrintUrl(URI authUri) {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(authUri);
                SecureLog.info("Navegador aberto para login Google OIDC. Aguardando retorno em 127.0.0.1...");
                return;
            }
        } catch (IOException | UnsupportedOperationException | SecurityException ignored) {
            // Cai no fallback de exibir a URL no console
        }
        SecureLog.info("Abra esta URL no navegador para concluir o login Google:");
        SecureLog.info(authUri.toString());
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
