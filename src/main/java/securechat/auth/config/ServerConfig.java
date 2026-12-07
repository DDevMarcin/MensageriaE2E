package securechat.auth.config;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;
import java.util.Set;

/**
 * Configuração validada do servidor (TP3 + TP4).
 * Senhas ficam em {@code char[]}, ocultas no {@code toString()} e zeráveis via {@link #wipeSecrets()}.
 */
public record ServerConfig(
        int port,
        Path tlsKeystore,
        char[] tlsKeystorePass,
        Path tp3SigningKeystore,
        char[] tp3KeystorePass,
        String googleClientId,
        int authTimeoutSeconds,
        int maxTokenAgeSeconds,
        int clockSkewSeconds,
        Set<String> allowedDomains,
        Set<String> blockedEmails,
        Set<String> blockedSubs,
        int maxConnectionsPerUser,
        boolean auditLogEmail,
        boolean devMode) {

    public ServerConfig {
        Objects.requireNonNull(tlsKeystore, "tlsKeystore não pode ser nulo");
        Objects.requireNonNull(tp3SigningKeystore, "tp3SigningKeystore não pode ser nulo");
        tlsKeystorePass = tlsKeystorePass == null ? new char[0] : tlsKeystorePass.clone();
        tp3KeystorePass = tp3KeystorePass == null ? new char[0] : tp3KeystorePass.clone();
        googleClientId = googleClientId == null ? "" : googleClientId;
        allowedDomains = Set.copyOf(allowedDomains);
        blockedEmails = Set.copyOf(blockedEmails);
        blockedSubs = Set.copyOf(blockedSubs);
    }

    @Override
    public char[] tlsKeystorePass() {
        return tlsKeystorePass.clone();
    }

    @Override
    public char[] tp3KeystorePass() {
        return tp3KeystorePass.clone();
    }

    /** Limpa as senhas de keystore da memória após o uso. */
    public void wipeSecrets() {
        Arrays.fill(tlsKeystorePass, '\0');
        Arrays.fill(tp3KeystorePass, '\0');
    }

    @Override
    public String toString() {
        return "ServerConfig[port=" + port
                + ", tlsKeystore=" + tlsKeystore
                + ", tlsKeystorePass=[REDACTED]"
                + ", tp3KeystorePass=[REDACTED]"
                + ", googleClientIdSet=" + !googleClientId.isEmpty()
                + ", allowedDomains=" + allowedDomains
                + ", devMode=" + devMode + "]";
    }
}
