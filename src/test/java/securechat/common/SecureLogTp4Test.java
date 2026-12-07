package securechat.common;

import org.junit.jupiter.api.Test;
import securechat.Assert;
import securechat.common.log.AuthFailureReason;
import securechat.common.log.PolicyDenyReason;
import securechat.common.log.UserAudit;

import javax.net.ssl.SSLSession;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * Testes unitários da T01 para os novos métodos tipados de {@link SecureLog}
 * e para {@link UserAudit}.
 */
public final class SecureLogTp4Test {

    private static final String FAKE_JWT =
            "eyJhbGciOiJSUzI1NiIsImtpZCI6ImExIn0.eyJzdWIiOiIxMDkwODc2NTQzMjEifQ.signaturebytes123456";

    @Test
    void testTp4LogMethodsDoNotAcceptFreeStringOrByteArray() {
        Set<String> tp4Methods = Set.of("tlsEstablished", "authSuccess", "authFailure", "policyDenied");
        int found = 0;

        for (Method m : SecureLog.class.getDeclaredMethods()) {
            if (!Modifier.isPublic(m.getModifiers())) {
                continue;
            }
            for (Class<?> param : m.getParameterTypes()) {
                Assert.assertFalse(param.equals(byte[].class),
                        "SecureLog não pode expor método público com byte[]: " + m.getName());
            }
            if (tp4Methods.contains(m.getName())) {
                found++;
                for (Class<?> param : m.getParameterTypes()) {
                    Assert.assertFalse(param.equals(String.class),
                            "Método TP4 não pode aceitar String livre: " + m.getName());
                    Assert.assertFalse(param.equals(CharSequence.class),
                            "Método TP4 não pode aceitar CharSequence livre: " + m.getName());
                }
            }
        }
        Assert.assertTrue(found >= 4, "Os 4 métodos TP4 de SecureLog devem existir como públicos");
    }

    @Test
    void testUserAuditRejectsTokensAndInvalidEmails() {
        Assert.assertThrows(IllegalArgumentException.class, () -> new UserAudit(FAKE_JWT, "ufmg.br", null));
        Assert.assertThrows(IllegalArgumentException.class, () -> new UserAudit("0123456789abcdef", FAKE_JWT, null));
        Assert.assertThrows(IllegalArgumentException.class, () -> new UserAudit("0123456789abcdef", "ufmg.br", FAKE_JWT));
        Assert.assertThrows(IllegalArgumentException.class, () -> UserAudit.of("sub-1", "sem-arroba"));
        Assert.assertThrows(IllegalArgumentException.class, () -> UserAudit.of("", "alice@ufmg.br"));
    }

    @Test
    void testTp4LogOutputsContainSafeAuditFieldsAndNeverExposeRawSubOrEmailByDefault() {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        PrintStream capture = new PrintStream(buffer, true, StandardCharsets.UTF_8);

        String rawSub = "google-sub-109876543210987654321";
        String email = "alice.silva@ufmg.br";
        ClientId clientId = ClientId.random();
        UserAudit user = UserAudit.of(rawSub, email);

        SecureLog.setOutput(capture);
        SecureLog.setSilent(false);
        try {
            SecureLog.tlsEstablished(fakeTlsSession("TLSv1.3", "TLS_AES_128_GCM_SHA256"));
            SecureLog.authSuccess(clientId, user);
            SecureLog.authFailure(AuthFailureReason.INVALID_AUDIENCE, 1024);
            SecureLog.policyDenied(user, PolicyDenyReason.DOMAIN_NOT_ALLOWED);
        } finally {
            SecureLog.setSilent(true);
            SecureLog.setOutput(null);
        }

        String logged = buffer.toString(StandardCharsets.UTF_8);
        Assert.assertTrue(logged.contains("TLSv1.3"));
        Assert.assertTrue(logged.contains("TLS_AES_128_GCM_SHA256"));
        Assert.assertTrue(logged.contains(clientId.shortHex()));
        Assert.assertTrue(logged.contains(user.subHash()));
        Assert.assertTrue(logged.contains("ufmg.br"));
        Assert.assertTrue(logged.contains("INVALID_AUDIENCE"));
        Assert.assertTrue(logged.contains("DOMAIN_NOT_ALLOWED"));

        Assert.assertFalse(logged.contains(rawSub), "Log padrão nunca pode conter o sub bruto");
        Assert.assertFalse(logged.contains(email), "Log padrão não pode conter e-mail completo");
    }

    @Test
    void testAuditEmailLoggedOnlyWhenExplicitlyEnabled() {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        PrintStream capture = new PrintStream(buffer, true, StandardCharsets.UTF_8);

        ClientId clientId = ClientId.random();
        UserAudit user = UserAudit.of("sub-audit-test", "bob@example.org", true);

        SecureLog.setOutput(capture);
        SecureLog.setSilent(false);
        try {
            SecureLog.authSuccess(clientId, user);
        } finally {
            SecureLog.setSilent(true);
            SecureLog.setOutput(null);
        }

        String logged = buffer.toString(StandardCharsets.UTF_8);
        Assert.assertTrue(logged.contains("email=bob@example.org"));
    }

    private static SSLSession fakeTlsSession(String protocol, String cipher) {
        return (SSLSession) Proxy.newProxyInstance(
                SSLSession.class.getClassLoader(),
                new Class<?>[]{SSLSession.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getProtocol" -> protocol;
                    case "getCipherSuite" -> cipher;
                    default -> null;
                });
    }
}
