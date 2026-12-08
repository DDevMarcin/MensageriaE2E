package securechat.auth;

import securechat.common.Constants;
import securechat.common.log.UserAudit;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Identidade verificada de um usuário após validação completa do ID Token OIDC.
 * Nunca armazena o token JWT bruto (Decisão D8).
 */
public record AuthenticatedUser(String sub, String email, String name, String emailDomain) {

    public AuthenticatedUser {
        if (sub == null || sub.isBlank()) {
            throw new IllegalArgumentException("sub nao pode ser vazio");
        }
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("email nao pode ser vazio");
        }
        if (emailDomain == null || emailDomain.isBlank()) {
            throw new IllegalArgumentException("emailDomain nao pode ser vazio");
        }
        sub = sub.trim();
        email = email.trim().toLowerCase(Locale.ROOT);
        name = name == null ? "" : name.trim();
        emailDomain = emailDomain.trim().toLowerCase(Locale.ROOT);
    }

    /** Nome amigável limitado a {@link Constants#MAX_DISPLAY_NAME_BYTES} bytes UTF-8 para envio em {@code AUTH_OK}. */
    public String displayName() {
        String candidate = name.isBlank() ? email : name;
        byte[] bytes = candidate.getBytes(StandardCharsets.UTF_8);
        if (bytes.length <= Constants.MAX_DISPLAY_NAME_BYTES) {
            return candidate;
        }
        StringBuilder sb = new StringBuilder();
        int used = 0;
        for (int i = 0; i < candidate.length(); ) {
            int cp = candidate.codePointAt(i);
            String ch = new String(Character.toChars(cp));
            int len = ch.getBytes(StandardCharsets.UTF_8).length;
            if (used + len > Constants.MAX_DISPLAY_NAME_BYTES) {
                break;
            }
            sb.append(ch);
            used += len;
            i += Character.charCount(cp);
        }
        return sb.toString();
    }

    /** Projeta para {@link UserAudit} (sem expor e-mail completo por padrão). */
    public UserAudit toAudit() {
        return UserAudit.of(sub, email, false);
    }

    /** Projeta para {@link UserAudit}, incluindo e-mail somente quando {@code auditLogEmail} estiver ativo. */
    public UserAudit toAudit(boolean auditLogEmail) {
        return UserAudit.of(sub, email, auditLogEmail);
    }
}
