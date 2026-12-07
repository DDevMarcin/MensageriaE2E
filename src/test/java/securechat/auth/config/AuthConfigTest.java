package securechat.auth.config;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import securechat.Assert;
import securechat.common.SecureLog;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * Testes unitários da T01 para {@link AuthConfig}, {@link ServerConfig} e {@link ClientConfig}.
 */
public final class AuthConfigTest {

    private static final String FAKE_SECRET = "SUPER_SECRETO_NAO_PODE_APARECER_EM_LOG_12345";
    private static final String FAKE_TLS_PASS = "SENHA_TLS_SECRETA_98765";

    @BeforeAll
    static void silenceLogs() {
        SecureLog.setSilent(true);
    }

    @Test
    void testValidServerConfigAndEnvOverride(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("server.properties");
        Files.writeString(file, """
                server.port=8443
                tls.keystore=certs/server-tls.p12
                tp3.signing.keystore=certs/server.p12
                google.client.id=123456-abc.apps.googleusercontent.com
                auth.timeout.seconds=90
                auth.max.token.age.seconds=300
                auth.clock.skew.seconds=30
                auth.allowed.domains=Example.COM, ufmg.br
                auth.blocked.emails=Bad@Example.com
                auth.blocked.subs=sub-blocked-1
                auth.max.connections.per.user=3
                audit.log.email=false
                dev.mode=false
                """, StandardCharsets.UTF_8);

        Map<String, String> env = Map.of(
                AuthConfig.ENV_TLS_KEYSTORE_PASS, FAKE_TLS_PASS,
                AuthConfig.ENV_SERVER_KEYSTORE_PASS, "tp3pass",
                "SERVER_PORT", "9443");

        ServerConfig cfg = AuthConfig.loadServerConfig(file, env);
        Assert.assertEquals(9443, cfg.port(), "SERVER_PORT via env deve sobrescrever server.port");
        Assert.assertEquals("123456-abc.apps.googleusercontent.com", cfg.googleClientId());
        Assert.assertEquals(90, cfg.authTimeoutSeconds());
        Assert.assertEquals(300, cfg.maxTokenAgeSeconds());
        Assert.assertEquals(30, cfg.clockSkewSeconds());
        Assert.assertEquals(3, cfg.maxConnectionsPerUser());
        Assert.assertEquals(Set.of("example.com", "ufmg.br"), cfg.allowedDomains());
        Assert.assertEquals(Set.of("bad@example.com"), cfg.blockedEmails());
        Assert.assertEquals(Set.of("sub-blocked-1"), cfg.blockedSubs());
        Assert.assertFalse(cfg.auditLogEmail());
        Assert.assertFalse(cfg.devMode());
        Assert.assertEquals(FAKE_TLS_PASS, new String(cfg.tlsKeystorePass()));
        Assert.assertEquals("tp3pass", new String(cfg.tp3KeystorePass()));

        String repr = cfg.toString();
        Assert.assertFalse(repr.contains(FAKE_TLS_PASS), "toString não pode conter senha TLS");
        Assert.assertFalse(repr.contains("tp3pass"), "toString não pode conter senha TP3");

        cfg.wipeSecrets();
        for (char c : cfg.tlsKeystorePass()) {
            Assert.assertEquals('\0', c, "tlsKeystorePass deve ser zerado");
        }
        for (char c : cfg.tp3KeystorePass()) {
            Assert.assertEquals('\0', c, "tp3KeystorePass deve ser zerado");
        }
    }

    @Test
    void testMissingRequiredServerKeysFailClearlyWithoutLeakingSecrets() {
        Properties props = new Properties();
        props.setProperty("server.port", "8443");

        IllegalArgumentException e1 = Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AuthConfig.parseServerConfig(props, Map.of(AuthConfig.ENV_TLS_KEYSTORE_PASS, FAKE_TLS_PASS)));
        Assert.assertTrue(e1.getMessage().contains("google.client.id"));
        Assert.assertFalse(e1.getMessage().contains(FAKE_TLS_PASS));

        props.setProperty("google.client.id", "123456-abc.apps.googleusercontent.com");
        IllegalArgumentException e2 = Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AuthConfig.parseServerConfig(props, Map.of()));
        Assert.assertTrue(e2.getMessage().contains(AuthConfig.ENV_TLS_KEYSTORE_PASS));
    }

    @Test
    void testSecretsInsidePropertiesFileAreRejectedWithoutPrintingSecretValue() {
        Properties serverProps = new Properties();
        serverProps.setProperty("google.client.id", "123456-abc.apps.googleusercontent.com");
        serverProps.setProperty("tls.keystore.pass", FAKE_TLS_PASS);

        IllegalArgumentException e1 = Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AuthConfig.parseServerConfig(serverProps, Map.of(AuthConfig.ENV_TLS_KEYSTORE_PASS, FAKE_TLS_PASS)));
        Assert.assertFalse(e1.getMessage().contains(FAKE_TLS_PASS));

        Properties clientProps = new Properties();
        clientProps.setProperty("server.host", "chat.exemplo.org");
        clientProps.setProperty("google.client.id", "123456-abc.apps.googleusercontent.com");
        clientProps.setProperty("google.client.secret", FAKE_SECRET);

        IllegalArgumentException e2 = Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AuthConfig.parseClientConfig(clientProps, Map.of(AuthConfig.ENV_GOOGLE_CLIENT_SECRET, FAKE_SECRET)));
        Assert.assertFalse(e2.getMessage().contains(FAKE_SECRET));
    }

    @Test
    void testInvalidTypesAndRangesRejected() {
        Map<String, String> env = Map.of(AuthConfig.ENV_TLS_KEYSTORE_PASS, FAKE_TLS_PASS);

        Properties badPort = validServerProps();
        badPort.setProperty("server.port", "70000");
        Assert.assertThrows(IllegalArgumentException.class, () -> AuthConfig.parseServerConfig(badPort, env));

        Properties nonIntPort = validServerProps();
        nonIntPort.setProperty("server.port", "oitomil");
        Assert.assertThrows(IllegalArgumentException.class, () -> AuthConfig.parseServerConfig(nonIntPort, env));

        Properties badTokenAge = validServerProps();
        badTokenAge.setProperty("auth.max.token.age.seconds", "0");
        Assert.assertThrows(IllegalArgumentException.class, () -> AuthConfig.parseServerConfig(badTokenAge, env));

        Properties badBool = validServerProps();
        badBool.setProperty("dev.mode", "talvez");
        Assert.assertThrows(IllegalArgumentException.class, () -> AuthConfig.parseServerConfig(badBool, env));
    }

    @Test
    void testValidClientConfigAndMissingRequiredFields(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("client.properties");
        Files.writeString(file, """
                server.host=chat.exemplo.org
                server.port=8443
                google.client.id=123456-desktop.apps.googleusercontent.com
                oidc.login.timeout.seconds=150
                """, StandardCharsets.UTF_8);

        IllegalArgumentException missingSecret = Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AuthConfig.loadClientConfig(file, Map.of()));
        Assert.assertTrue(missingSecret.getMessage().contains(AuthConfig.ENV_GOOGLE_CLIENT_SECRET));

        ClientConfig cfg = AuthConfig.loadClientConfig(
                file, Map.of(AuthConfig.ENV_GOOGLE_CLIENT_SECRET, FAKE_SECRET));
        Assert.assertEquals("chat.exemplo.org", cfg.serverHost());
        Assert.assertEquals(8443, cfg.serverPort());
        Assert.assertEquals(150, cfg.oidcLoginTimeoutSeconds());
        Assert.assertEquals(null, cfg.tlsTruststore());
        Assert.assertFalse(cfg.devMode());
        Assert.assertFalse(cfg.toString().contains(FAKE_SECRET));

        cfg.wipeSecrets();
        for (char c : cfg.googleClientSecret()) {
            Assert.assertEquals('\0', c);
        }
    }

    @Test
    void testDevModeAllowsLoopbackOnly() {
        Properties devOk = new Properties();
        devOk.setProperty("dev.mode", "true");
        devOk.setProperty("server.host", "127.0.0.1");
        ClientConfig okCfg = AuthConfig.parseClientConfig(devOk, Map.of());
        Assert.assertTrue(okCfg.devMode());
        Assert.assertEquals("127.0.0.1", okCfg.serverHost());

        Properties devNonLoopback = new Properties();
        devNonLoopback.setProperty("dev.mode", "true");
        devNonLoopback.setProperty("server.host", "chat.remoto.exemplo.org");
        Assert.assertThrows(IllegalArgumentException.class, () -> AuthConfig.parseClientConfig(devNonLoopback, Map.of()));
    }

    @Test
    void testPlaceholdersAndMissingFileRejected(@TempDir Path tempDir) {
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AuthConfig.loadServerConfig(tempDir.resolve("nao-existe.properties"), Map.of()));

        Properties exampleServer = new Properties();
        exampleServer.setProperty("google.client.id", "SEU_GOOGLE_CLIENT_ID.apps.googleusercontent.com");
        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> AuthConfig.parseServerConfig(exampleServer, Map.of(AuthConfig.ENV_TLS_KEYSTORE_PASS, FAKE_TLS_PASS)));
    }

    private static Properties validServerProps() {
        Properties props = new Properties();
        props.setProperty("google.client.id", "123456-abc.apps.googleusercontent.com");
        return props;
    }
}
