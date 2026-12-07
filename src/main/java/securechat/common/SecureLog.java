package securechat.common;

import securechat.common.log.AuthFailureReason;
import securechat.common.log.PolicyDenyReason;
import securechat.common.log.UserAudit;

import javax.net.ssl.SSLSession;
import java.io.PrintStream;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Objects;

/**
 * Logger seguro centralizado do sistema ({@code SecureLog}).
 * Nenhum método público aceita {@code byte[]}, e nenhum método do TP4 aceita {@code String} livre,
 * impedindo por construção o registro acidental de tokens, segredos, nonces ou chaves.
 */
public final class SecureLog {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");
    private static PrintStream out = System.out;
    private static volatile boolean silent = false;

    private SecureLog() {
    }

    public static void setSilent(boolean silentMode) {
        silent = silentMode;
    }

    static synchronized void setOutput(PrintStream stream) {
        out = (stream == null) ? System.out : stream;
    }

    // =========================================================================
    // Métodos tipados do TP4 (TLS 1.3 + Autenticação OIDC + Política)
    // =========================================================================

    /** Registra o estabelecimento do túnel TLS usando diretamente a {@link SSLSession} do JDK. */
    public static void tlsEstablished(SSLSession session) {
        Objects.requireNonNull(session, "session nao pode ser nula");
        log("INFO", "TLS estabelecido: protocolo=" + safeText(session.getProtocol())
                + " cipher=" + safeText(session.getCipherSuite()));
    }

    /** Registra autenticação OIDC bem-sucedida (e-mail só aparece se {@link UserAudit#auditEmail()} foi habilitado). */
    public static void authSuccess(ClientId clientId, UserAudit user) {
        Objects.requireNonNull(user, "user nao pode ser nulo");
        String extra = user.auditEmail() != null ? " email=" + user.auditEmail() : "";
        log("INFO", "Autenticacao OK: id=" + safeId(clientId)
                + " sub_fp=" + user.subHash()
                + " dominio=" + user.emailDomain() + extra);
    }

    /** Registra falha na fase de autenticação OIDC com motivo técnico fechado (enum). */
    public static void authFailure(AuthFailureReason reason) {
        Objects.requireNonNull(reason, "reason nao pode ser nulo");
        log("WARN", "Autenticacao falhou: motivo=" + reason.name()
                + " (\"" + reason.description() + "\")");
    }

    /** Registra falha na fase de autenticação OIDC informando o tamanho do frame envolvido. */
    public static void authFailure(AuthFailureReason reason, int byteLength) {
        Objects.requireNonNull(reason, "reason nao pode ser nulo");
        log("WARN", "Autenticacao falhou: motivo=" + reason.name()
                + " (\"" + reason.description() + "\") tam=" + byteLength + "B");
    }

    /** Registra negação por política de autorização do servidor. */
    public static void policyDenied(UserAudit user, PolicyDenyReason reason) {
        Objects.requireNonNull(user, "user nao pode ser nulo");
        Objects.requireNonNull(reason, "reason nao pode ser nulo");
        log("WARN", "Politica negou acesso: sub_fp=" + user.subHash()
                + " dominio=" + user.emailDomain()
                + " motivo=" + reason.name()
                + " (\"" + reason.description() + "\")");
    }

    // =========================================================================
    // Métodos do TP3 (mantidos intactos para regressão)
    // =========================================================================

    public static void connected(ClientId clientId) {
        log("INFO", "Cliente conectado: id=" + safeId(clientId));
    }

    public static void connected(ClientId clientId, String pkFingerprint) {
        log("INFO", "Cliente conectado: id=" + safeId(clientId) + " pk_fp=" + safeText(pkFingerprint));
    }

    public static void disconnected(ClientId clientId) {
        log("INFO", "Cliente desconectado: id=" + safeId(clientId));
    }

    public static void disconnected(ClientId clientId, String reason) {
        log("INFO", "Cliente desconectado: id=" + safeId(clientId) + " motivo=\"" + safeText(reason) + "\"");
    }

    public static void rejected(ClientId clientId, String reason, int byteLength) {
        log("WARN", "Rejeitado: id=" + safeId(clientId)
                + " motivo=\"" + safeText(reason) + "\" tam=" + byteLength + "B");
    }

    public static void rejected(ClientId clientId, String reason) {
        log("WARN", "Rejeitado: id=" + safeId(clientId) + " motivo=\"" + safeText(reason) + "\"");
    }

    public static void routed(ClientId senderId, ClientId recipientId, int frameBytes) {
        log("INFO", "Relay E2E: de=" + safeId(senderId)
                + " para=" + safeId(recipientId) + " tam=" + frameBytes + "B");
    }

    public static void info(String message) {
        log("INFO", safeText(message));
    }

    public static void warn(String message) {
        log("WARN", safeText(message));
    }

    public static void error(String context, String reason) {
        log("ERROR", safeText(context) + ": " + safeText(reason));
    }

    private static String safeId(ClientId id) {
        return id == null ? "desconhecido" : id.shortHex();
    }

    private static String safeText(String s) {
        return s == null ? "" : s;
    }

    private static synchronized void log(String level, String body) {
        if (silent) {
            return;
        }
        String ts = LocalTime.now().format(TIME_FMT);
        out.println("[" + ts + "] [" + level + "] " + body);
    }
}
