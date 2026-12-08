package securechat.auth.server;

import securechat.auth.AuthException;
import securechat.auth.AuthenticatedUser;
import securechat.auth.IdTokenVerifier;
import securechat.common.Bytes;
import securechat.common.Constants;
import securechat.common.log.AuthFailureReason;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Verificador simplificado exclusivo para modo dev e testes automatizados (Decisão D6).
 *
 * <p>Aceita o formato {@code dev:<sub_id>:<email>:<nome>:<nonce>} e valida o {@code nonce}
 * em tempo constante contra o desafio gerado para a conexão, permitindo testar anti-replay
 * e máquina de estados sem depender de rede externa.</p>
 */
public final class DevIdTokenVerifier implements IdTokenVerifier {

    public static final String PREFIX = "dev";

    /** Utilitário para construir tokens de teste no formato esperado. */
    public static String formatToken(String sub, String email, String name, String nonce) {
        return PREFIX + ":" + sub + ":" + email + ":" + name + ":" + nonce;
    }

    @Override
    public AuthenticatedUser verify(String idToken, String expectedNonce) throws AuthException {
        if (idToken == null || idToken.isBlank()) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED);
        }
        if (idToken.getBytes(StandardCharsets.UTF_8).length > Constants.MAX_ID_TOKEN_BYTES) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_TOO_LARGE);
        }

        String[] parts = idToken.split(":", -1);
        if (parts.length != 5 || !PREFIX.equals(parts[0])) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED);
        }

        String sub = parts[1].trim();
        String email = parts[2].trim().toLowerCase(Locale.ROOT);
        String name = parts[3].trim();
        String nonce = parts[4];

        if (sub.isEmpty()) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.MISSING_SUB);
        }
        int at = email.indexOf('@');
        if (at <= 0 || at != email.lastIndexOf('@') || at == email.length() - 1) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.EMAIL_NOT_VERIFIED);
        }
        if (expectedNonce == null || expectedNonce.isEmpty() || nonce.isEmpty()
                || !Bytes.constantTimeEquals(
                        nonce.getBytes(StandardCharsets.UTF_8),
                        expectedNonce.getBytes(StandardCharsets.UTF_8))) {
            throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.NONCE_MISMATCH);
        }

        String domain = email.substring(at + 1);
        return new AuthenticatedUser(sub, email, name, domain);
    }
}
