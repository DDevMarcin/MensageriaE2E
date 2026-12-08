package securechat.auth.server;

import securechat.auth.AuthenticatedUser;
import securechat.auth.config.ServerConfig;
import securechat.common.Constants;
import securechat.common.SecureLog;
import securechat.common.log.PolicyDenyReason;

import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

/**
 * Política configurável de autorização do servidor ({@code docs/tp4/01} §8):
 * domínios permitidos, e-mails bloqueados, {@code sub} bloqueados e limite concorrente
 * de conexões simultâneas por {@code sub} ({@code max.connections.per.user}, D7).
 *
 * <p>A contagem por {@code sub} é atualizada atomicamente via {@link ConcurrentHashMap#compute}
 * e <b>sempre</b> decrementada no bloco {@code finally} da conexão ({@link #release(String)}).</p>
 */
public final class AuthPolicy {

    private final Set<String> allowedDomains;
    private final Set<String> blockedEmails;
    private final Set<String> blockedSubs;
    private final int maxConnectionsPerUser;
    private final ConcurrentHashMap<String, AtomicInteger> activeBySub = new ConcurrentHashMap<>();

    public AuthPolicy(
            Set<String> allowedDomains,
            Set<String> blockedEmails,
            Set<String> blockedSubs,
            int maxConnectionsPerUser) {
        if (maxConnectionsPerUser <= 0) {
            throw new IllegalArgumentException("maxConnectionsPerUser deve ser > 0");
        }
        this.allowedDomains = normalizeLower(allowedDomains);
        this.blockedEmails = normalizeLower(blockedEmails);
        this.blockedSubs = blockedSubs == null ? Set.of()
                : blockedSubs.stream().map(String::trim).filter(s -> !s.isEmpty()).collect(Collectors.toUnmodifiableSet());
        this.maxConnectionsPerUser = maxConnectionsPerUser;
    }

    /** Constrói a política diretamente a partir do {@link ServerConfig}. */
    public static AuthPolicy fromConfig(ServerConfig cfg) {
        Objects.requireNonNull(cfg, "cfg nao pode ser nulo");
        return new AuthPolicy(
                cfg.allowedDomains(),
                cfg.blockedEmails(),
                cfg.blockedSubs(),
                cfg.maxConnectionsPerUser());
    }

    /** Política padrão permissiva (qualquer domínio, sem bloqueios, limite padrão D7 = 2). */
    public static AuthPolicy defaultPolicy() {
        return new AuthPolicy(Set.of(), Set.of(), Set.of(), 2);
    }

    /**
     * Avalia a política para {@code user} e, se aprovado, reserva atomicamente 1 slot de conexão
     * para {@code user.sub()}. Em caso de negação, registra {@link SecureLog#policyDenied} e devolve o motivo.
     *
     * @return {@code null} se autorizado (slot adquirido); ou {@link PolicyDenyReason} se negado.
     */
    public PolicyDenyReason checkAndAcquire(AuthenticatedUser user, boolean auditLogEmail) {
        Objects.requireNonNull(user, "user nao pode ser nulo");

        if (blockedSubs.contains(user.sub())) {
            SecureLog.policyDenied(user.toAudit(auditLogEmail), PolicyDenyReason.SUB_BLOCKED);
            return PolicyDenyReason.SUB_BLOCKED;
        }
        if (blockedEmails.contains(user.email())) {
            SecureLog.policyDenied(user.toAudit(auditLogEmail), PolicyDenyReason.EMAIL_BLOCKED);
            return PolicyDenyReason.EMAIL_BLOCKED;
        }
        if (!allowedDomains.isEmpty() && !allowedDomains.contains(user.emailDomain())) {
            SecureLog.policyDenied(user.toAudit(auditLogEmail), PolicyDenyReason.DOMAIN_NOT_ALLOWED);
            return PolicyDenyReason.DOMAIN_NOT_ALLOWED;
        }

        AtomicBoolean acquired = new AtomicBoolean(false);
        activeBySub.compute(user.sub(), (sub, counter) -> {
            if (counter == null) {
                acquired.set(true);
                return new AtomicInteger(1);
            }
            if (counter.get() < maxConnectionsPerUser) {
                counter.incrementAndGet();
                acquired.set(true);
            }
            return counter;
        });

        if (!acquired.get()) {
            SecureLog.policyDenied(user.toAudit(auditLogEmail), PolicyDenyReason.TOO_MANY_CONNECTIONS);
            return PolicyDenyReason.TOO_MANY_CONNECTIONS;
        }
        return null;
    }

    /** Libera 1 slot de conexão para {@code sub} (chamar sempre em {@code finally}). */
    public void release(String sub) {
        if (sub == null || sub.isBlank()) {
            return;
        }
        activeBySub.computeIfPresent(sub, (k, counter) -> counter.decrementAndGet() <= 0 ? null : counter);
    }

    /** Retorna o número atual de conexões ativas para {@code sub} (útil para testes e auditoria). */
    public int activeConnections(String sub) {
        if (sub == null) {
            return 0;
        }
        AtomicInteger c = activeBySub.get(sub);
        return c == null ? 0 : c.get();
    }

    /** Mapeia o motivo de negação da política para o código grosseiro de {@code AUTH_FAIL}. */
    public static byte toAuthFailCode(PolicyDenyReason reason) {
        return reason == PolicyDenyReason.TOO_MANY_CONNECTIONS
                ? Constants.AUTH_FAIL_TOO_MANY_CONNECTIONS
                : Constants.AUTH_FAIL_NOT_AUTHORIZED;
    }

    private static Set<String> normalizeLower(Set<String> items) {
        if (items == null || items.isEmpty()) {
            return Set.of();
        }
        return items.stream()
                .map(s -> s.trim().toLowerCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }
}
