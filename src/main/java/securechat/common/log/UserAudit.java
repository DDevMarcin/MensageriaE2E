package securechat.common.log;

import securechat.common.Bytes;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Dados seguros de um usuário autenticado para registro em {@code SecureLog}.
 * Guarda apenas o hash SHA-256 truncado do {@code sub}, o domínio do e-mail e
 * (somente quando explicitamente habilitado) o e-mail validado — nunca o {@code sub} bruto nem tokens.
 */
public record UserAudit(String subHash, String emailDomain, String auditEmail) {

    private static final Pattern HEX_16 = Pattern.compile("^[0-9a-f]{16}$");
    private static final Pattern DOMAIN = Pattern.compile("^[a-z0-9-]+(\\.[a-z0-9-]+)+$");
    private static final Pattern EMAIL = Pattern.compile("^[^\\s@]{1,64}@[a-z0-9-]+(\\.[a-z0-9-]+)+$");

    public UserAudit {
        if (subHash == null || !HEX_16.matcher(subHash).matches()) {
            throw new IllegalArgumentException("subHash inválido (use UserAudit.of)");
        }
        if (emailDomain == null || !DOMAIN.matcher(emailDomain).matches()) {
            throw new IllegalArgumentException("Domínio de e-mail inválido para log");
        }
        if (auditEmail != null && !EMAIL.matcher(auditEmail).matches()) {
            throw new IllegalArgumentException("E-mail inválido para auditoria");
        }
    }

    /** Cria registro de auditoria padrão (sem expor e-mail completo). */
    public static UserAudit of(String rawSub, String email) {
        return of(rawSub, email, false);
    }

    /** Cria registro de auditoria; inclui e-mail completo somente se {@code includeEmail == true}. */
    public static UserAudit of(String rawSub, String email, boolean includeEmail) {
        if (rawSub == null || rawSub.isBlank()) {
            throw new IllegalArgumentException("sub ausente");
        }
        if (email == null) {
            throw new IllegalArgumentException("e-mail ausente");
        }
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        int at = normalizedEmail.indexOf('@');
        if (at <= 0 || at != normalizedEmail.lastIndexOf('@')) {
            throw new IllegalArgumentException("e-mail inválido");
        }
        String domain = normalizedEmail.substring(at + 1);
        String hash = Bytes.shortHex(Bytes.sha256(rawSub.getBytes(StandardCharsets.UTF_8)), 8);
        return new UserAudit(hash, domain, includeEmail ? normalizedEmail : null);
    }
}
