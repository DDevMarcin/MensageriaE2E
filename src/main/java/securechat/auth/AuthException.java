package securechat.auth;

import securechat.common.AuthMessages;
import securechat.common.log.AuthFailureReason;

import java.util.Objects;

/**
 * Exceção da fase de autenticação OIDC que separa rigorosamente:
 * <ul>
 *   <li>{@link #failCode()} — código grosseiro ({@code 0x01..0x05}) devolvido ao cliente em {@code AUTH_FAIL};</li>
 *   <li>{@link #reason()} — motivo técnico fechado ({@link AuthFailureReason}) registrado apenas no log interno.</li>
 * </ul>
 */
public final class AuthException extends Exception {

    private static final long serialVersionUID = 1L;

    private final byte failCode;
    private final AuthFailureReason reason;

    public AuthException(byte failCode, AuthFailureReason reason) {
        this(failCode, reason, null);
    }

    public AuthException(byte failCode, AuthFailureReason reason, Throwable cause) {
        super(Objects.requireNonNull(reason, "reason nao pode ser nulo").description(), cause);
        if (!AuthMessages.isValidFailCode(failCode)) {
            throw new IllegalArgumentException("Codigo AUTH_FAIL invalido: " + failCode);
        }
        this.failCode = failCode;
        this.reason = reason;
    }

    public byte failCode() {
        return failCode;
    }

    public AuthFailureReason reason() {
        return reason;
    }
}
