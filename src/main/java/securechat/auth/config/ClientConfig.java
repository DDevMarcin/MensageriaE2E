package securechat.auth.config;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.Objects;

/**
 * Configuração validada do cliente (TP3 + TP4).
 * O {@code googleClientSecret} fica em {@code char[]}, oculto no {@code toString()} e zerável via {@link #wipeSecrets()}.
 */
public record ClientConfig(
        String serverHost,
        int serverPort,
        Path tp3PinnedCert,
        String googleClientId,
        char[] googleClientSecret,
        Path tlsTruststore,
        int oidcLoginTimeoutSeconds,
        boolean devMode) {

    public ClientConfig {
        Objects.requireNonNull(serverHost, "serverHost não pode ser nulo");
        Objects.requireNonNull(tp3PinnedCert, "tp3PinnedCert não pode ser nulo");
        googleClientId = googleClientId == null ? "" : googleClientId;
        googleClientSecret = googleClientSecret == null ? new char[0] : googleClientSecret.clone();
    }

    @Override
    public char[] googleClientSecret() {
        return googleClientSecret.clone();
    }

    /** Limpa o {@code client_secret} da memória após uso. */
    public void wipeSecrets() {
        Arrays.fill(googleClientSecret, '\0');
    }

    @Override
    public String toString() {
        return "ClientConfig[serverHost=" + serverHost
                + ", serverPort=" + serverPort
                + ", googleClientIdSet=" + !googleClientId.isEmpty()
                + ", googleClientSecret=[REDACTED]"
                + ", tlsTruststore=" + (tlsTruststore == null ? "<jdk-default>" : tlsTruststore)
                + ", devMode=" + devMode + "]";
    }
}
