package securechat.tools;

import securechat.auth.AuthenticatedUser;
import securechat.auth.client.OidcLogin;
import securechat.auth.config.AuthConfig;
import securechat.auth.config.ClientConfig;
import securechat.auth.server.GoogleIdTokenVerifier;
import securechat.common.AuthMessages;
import securechat.common.Bytes;
import securechat.common.Constants;
import securechat.common.SecureLog;
import securechat.common.log.UserAudit;

import java.nio.file.Path;

/**
 * Ferramenta de validação prática da Task 06: executa o login real OIDC (Google + PKCE)
 * usando {@code config/client.properties} + {@code GOOGLE_CLIENT_SECRET} e valida o
 * {@code id_token} obtido no {@link GoogleIdTokenVerifier} da Task 05, sem jamais imprimir o token.
 */
public final class OidcLoginCheck {

    private OidcLoginCheck() {
    }

    public static void main(String[] args) {
        Path cfgPath = args.length >= 1 ? Path.of(args[0]) : Path.of("config/client.properties");
        ClientConfig cfg = null;
        OidcLogin login = null;
        byte[] nonceSrv = Bytes.randomBytes(Constants.AUTH_NONCE_BYTES);
        try {
            cfg = AuthConfig.loadClientConfig(cfgPath);
            if (cfg.devMode()) {
                SecureLog.error("OidcLoginCheck", "Defina dev.mode=false em " + cfgPath + " para testar o login Google real.");
                System.exit(1);
            }
            String expectedNonce = AuthMessages.encodeNonceBase64Url(nonceSrv);
            login = OidcLogin.forGoogle(cfg.googleClientId(), cfg.googleClientSecret(), cfg.oidcLoginTimeoutSeconds());

            SecureLog.info("Iniciando login Google OIDC (Authorization Code + PKCE S256)...");
            String idToken = login.authenticate(expectedNonce);

            GoogleIdTokenVerifier verifier = GoogleIdTokenVerifier.forGoogle(cfg.googleClientId(), 600, 60);
            AuthenticatedUser user = verifier.verify(idToken, expectedNonce);
            UserAudit audit = user.toAudit(false);

            SecureLog.info("Login OIDC e validacao RS256/JWKS concluidos com sucesso!");
            SecureLog.info("Usuario : " + user.displayName()
                    + " | sub_fp=" + audit.subHash()
                    + " | dominio=" + audit.emailDomain());
        } catch (Exception e) {
            SecureLog.error("Falha no teste de login OIDC", e.getMessage());
            System.exit(1);
        } finally {
            Bytes.wipe(nonceSrv);
            if (login != null) {
                login.wipeSecret();
            }
            if (cfg != null) {
                cfg.wipeSecrets();
            }
        }
    }
}
