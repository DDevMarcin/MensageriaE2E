package securechat.common;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import securechat.Assert;

/**
 * Teste inicial da T00 (portado de {@code TestRunner} para JUnit 5): confere invariantes
 * básicos das constantes de protocolo (tamanhos de chave, nonce, tag GCM, limite de
 * plaintext e frame máximo).
 */
public final class ConstantsTest {

    @BeforeAll
    static void silenceLogs() {
        SecureLog.setSilent(true);
    }

    @Test
    void testConstantsSanity() {
        Assert.assertEquals(16, Constants.CLIENT_ID_BYTES, "client_id deve ter 16 bytes");
        Assert.assertEquals(32, Constants.X25519_KEY_BYTES, "pk X25519 raw deve ter 32 bytes");
        Assert.assertEquals(16, Constants.SALT_BYTES, "salt_srv deve ter 16 bytes");
        Assert.assertEquals(16, Constants.AES_KEY_BYTES, "chave AES-128 deve ter 16 bytes");
        Assert.assertEquals(12, Constants.NONCE_BYTES, "nonce GCM deve ter 12 bytes");
        Assert.assertEquals(Constants.IV_BASE_BYTES + Constants.SEQ_NO_BYTES, Constants.NONCE_BYTES,
                "nonce deve ser IV_base (4B) + seq_no (8B)");
        Assert.assertEquals(4096, Constants.MAX_PLAINTEXT, "MAX_PLAINTEXT deve ser 4096 bytes");
        Assert.assertTrue(Constants.MAX_FRAME >= Constants.MAX_E2E_FRAME,
                "MAX_FRAME deve comportar um frame E2E de tamanho máximo");
    }
}
