package securechat.auth.config;

import securechat.common.Constants;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Carregador e validador de {@link ServerConfig} e {@link ClientConfig} a partir de
 * {@code config/*.properties} com override por variáveis de ambiente ({@code docs/tp4/02} §4).
 * Senhas/segredos são proibidos dentro dos arquivos {@code .properties} (Regra de Ouro 6).
 */
public final class AuthConfig {

    public static final String ENV_TLS_KEYSTORE_PASS = "TLS_KEYSTORE_PASS";
    public static final String ENV_SERVER_KEYSTORE_PASS = Constants.ENV_KEYSTORE_PASS;
    public static final String ENV_GOOGLE_CLIENT_SECRET = "GOOGLE_CLIENT_SECRET";

    private static final Set<String> FORBIDDEN_FILE_KEYS = Set.of(
            "tls.keystore.pass", "tls.keystore.password",
            "server.keystore.pass", "server.keystore.password",
            "tp3.signing.keystore.pass", "tp3.signing.keystore.password",
            "google.client.secret", "client.secret", "client_secret");

    private AuthConfig() {
    }

    public static ServerConfig loadServerConfig(Path path) {
        return loadServerConfig(path, System.getenv());
    }

    public static ServerConfig loadServerConfig(Path path, Map<String, String> env) {
        return parseServerConfig(readProperties(path), env);
    }

    public static ServerConfig parseServerConfig(Properties props, Map<String, String> env) {
        rejectSecretsInFile(props);
        boolean devMode = parseBool(props, env, "dev.mode", false);
        int port = parseInt(props, env, "server.port", Constants.DEFAULT_PORT, 1, 65535);
        String tlsKeystore = getOrDefault(props, env, "tls.keystore", "certs/server-tls.p12");
        String tp3Keystore = getOrDefault(props, env, "tp3.signing.keystore", Constants.DEFAULT_KEYSTORE_PATH);
        String googleClientId = getTrimmed(props, env, "google.client.id");
        String tlsPass = env.get(ENV_TLS_KEYSTORE_PASS);

        if (!devMode) {
            requireFilled("tls.keystore", tlsKeystore);
            requireFilled("google.client.id", googleClientId);
            if (tlsPass == null || tlsPass.isEmpty()) {
                throw new IllegalArgumentException("Variável de ambiente obrigatória ausente: " + ENV_TLS_KEYSTORE_PASS);
            }
        }

        String tp3Pass = env.get(ENV_SERVER_KEYSTORE_PASS);
        return new ServerConfig(
                port,
                Path.of(tlsKeystore),
                tlsPass == null ? new char[0] : tlsPass.toCharArray(),
                Path.of(tp3Keystore),
                (tp3Pass != null && !tp3Pass.isEmpty() ? tp3Pass : Constants.DEFAULT_KEYSTORE_PASS).toCharArray(),
                googleClientId,
                parseInt(props, env, "auth.timeout.seconds", 120, 1, 3600),
                parseInt(props, env, "auth.max.token.age.seconds", 600, 1, 86400),
                parseInt(props, env, "auth.clock.skew.seconds", 60, 0, 600),
                parseCsv(props, env, "auth.allowed.domains", true),
                parseCsv(props, env, "auth.blocked.emails", true),
                parseCsv(props, env, "auth.blocked.subs", false),
                parseInt(props, env, "auth.max.connections.per.user", 2, 1, Constants.MAX_CLIENTS),
                parseBool(props, env, "audit.log.email", false),
                devMode);
    }

    public static ClientConfig loadClientConfig(Path path) {
        return loadClientConfig(path, System.getenv());
    }

    public static ClientConfig loadClientConfig(Path path, Map<String, String> env) {
        return parseClientConfig(readProperties(path), env);
    }

    public static ClientConfig parseClientConfig(Properties props, Map<String, String> env) {
        rejectSecretsInFile(props);
        boolean devMode = parseBool(props, env, "dev.mode", false);
        String host = getTrimmed(props, env, "server.host");
        requireFilled("server.host", host);
        if (devMode && !isLoopbackHost(host)) {
            throw new IllegalArgumentException("Modo dev só é permitido em loopback; recebido server.host=" + host);
        }

        int port = parseInt(props, env, "server.port", Constants.DEFAULT_PORT, 1, 65535);
        String tp3Cert = getOrDefault(props, env, "tp3.pinned.cert", Constants.DEFAULT_CERT_PATH);
        String googleClientId = getTrimmed(props, env, "google.client.id");
        String clientSecret = env.get(ENV_GOOGLE_CLIENT_SECRET);

        if (!devMode) {
            requireFilled("google.client.id", googleClientId);
            if (clientSecret == null || clientSecret.isEmpty()) {
                throw new IllegalArgumentException("Variável de ambiente obrigatória ausente: " + ENV_GOOGLE_CLIENT_SECRET);
            }
        }

        String truststore = getTrimmed(props, env, "tls.truststore");
        return new ClientConfig(
                host,
                port,
                Path.of(tp3Cert),
                googleClientId,
                clientSecret == null ? new char[0] : clientSecret.toCharArray(),
                truststore.isEmpty() ? null : Path.of(truststore),
                parseInt(props, env, "oidc.login.timeout.seconds", 120, 1, 3600),
                devMode);
    }

    public static boolean isLoopbackHost(String host) {
        if (host == null) {
            return false;
        }
        String h = host.trim().toLowerCase(Locale.ROOT);
        return h.equals("127.0.0.1") || h.equals("localhost") || h.equals("::1") || h.equals("[::1]");
    }

    private static Properties readProperties(Path path) {
        Properties props = new Properties();
        try (Reader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            props.load(reader);
            return props;
        } catch (IOException e) {
            throw new IllegalArgumentException("Falha ao ler configuração: " + path, e);
        }
    }

    private static void rejectSecretsInFile(Properties props) {
        for (String key : props.stringPropertyNames()) {
            if (FORBIDDEN_FILE_KEYS.contains(key.trim().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException(
                        "Chave secreta '" + key + "' não pode ficar em .properties; use variável de ambiente");
            }
        }
    }

    private static String getTrimmed(Properties props, Map<String, String> env, String key) {
        String envKey = key.toUpperCase(Locale.ROOT).replace('.', '_');
        String val = env.containsKey(envKey) ? env.get(envKey) : props.getProperty(key);
        return val == null ? "" : val.trim();
    }

    private static String getOrDefault(Properties props, Map<String, String> env, String key, String def) {
        String val = getTrimmed(props, env, key);
        return val.isEmpty() ? def : val;
    }

    private static void requireFilled(String key, String value) {
        String upper = value.toUpperCase(Locale.ROOT);
        if (value.isEmpty() || upper.contains("SEU_GOOGLE_CLIENT_ID") || upper.contains("SEU-DOMINIO.EXEMPLO")) {
            throw new IllegalArgumentException("Chave obrigatória ausente ou com placeholder: " + key);
        }
    }

    private static int parseInt(Properties props, Map<String, String> env, String key, int def, int min, int max) {
        String raw = getTrimmed(props, env, key);
        if (raw.isEmpty()) {
            return def;
        }
        int val;
        try {
            val = Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Valor inválido para '" + key + "': esperado inteiro");
        }
        if (val < min || val > max) {
            throw new IllegalArgumentException("Valor fora da faixa para '" + key + "': " + min + ".." + max);
        }
        return val;
    }

    private static boolean parseBool(Properties props, Map<String, String> env, String key, boolean def) {
        String raw = getTrimmed(props, env, key).toLowerCase(Locale.ROOT);
        if (raw.isEmpty()) {
            return def;
        }
        if (raw.equals("true") || raw.equals("false")) {
            return Boolean.parseBoolean(raw);
        }
        throw new IllegalArgumentException("Valor booleano inválido para '" + key + "'");
    }

    private static Set<String> parseCsv(Properties props, Map<String, String> env, String key, boolean lower) {
        String raw = getTrimmed(props, env, key);
        if (raw.isEmpty()) {
            return Set.of();
        }
        return Arrays.stream(raw.split(","))
                .map(s -> lower ? s.trim().toLowerCase(Locale.ROOT) : s.trim())
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }
}
