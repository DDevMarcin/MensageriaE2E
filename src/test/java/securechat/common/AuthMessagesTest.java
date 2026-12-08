package securechat.common;

import org.junit.jupiter.api.Test;
import securechat.Assert;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Testes da Task 04 para empacotamento/desempacotamento das mensagens {@code 0x10..0x13}
 * e para o teto reduzido {@link Constants#MAX_PREAUTH_FRAME} (4608 B) no {@link Framing}.
 */
public final class AuthMessagesTest {

    @Test
    void testRoundtripAllAuthMessages() throws Exception {
        byte[] nonce = Bytes.randomBytes(Constants.AUTH_NONCE_BYTES);
        AuthMessages.AuthChallenge ch = new AuthMessages.AuthChallenge(nonce);
        byte[] chBytes = AuthMessages.packAuthChallenge(ch);
        AuthMessages.AuthChallenge chUnpacked = AuthMessages.unpackAuthChallenge(chBytes);
        Assert.assertArrayEquals(nonce, chUnpacked.nonceSrv(), "AUTH_CHALLENGE roundtrip");
        Assert.assertEquals(AuthMessages.encodeNonceBase64Url(nonce), chUnpacked.nonceBase64Url(), "base64url nonce");

        String fakeJwt = "header.payload.signature";
        byte[] tokBytes = AuthMessages.packAuthToken(new AuthMessages.AuthToken(fakeJwt));
        AuthMessages.AuthToken tokUnpacked = AuthMessages.unpackAuthToken(tokBytes);
        Assert.assertEquals(fakeJwt, tokUnpacked.idToken(), "AUTH_TOKEN roundtrip");
        Assert.assertTrue(!tokUnpacked.toString().contains(fakeJwt), "toString nao deve vazar id_token");

        ClientId assigned = ClientId.random();
        byte[] okBytes = AuthMessages.packAuthOk(new AuthMessages.AuthOk(assigned, "Márcio Júnior"));
        AuthMessages.AuthOk okUnpacked = AuthMessages.unpackAuthOk(okBytes);
        Assert.assertEquals(assigned, okUnpacked.clientId(), "AUTH_OK clientId");
        Assert.assertEquals("Márcio Júnior", okUnpacked.displayName(), "AUTH_OK displayName UTF-8");

        for (byte code = Constants.AUTH_FAIL_TOKEN_INVALID;
             code <= Constants.AUTH_FAIL_TOO_MANY_CONNECTIONS; code++) {
            byte[] failBytes = AuthMessages.packAuthFail(new AuthMessages.AuthFail(code));
            AuthMessages.AuthFail failUnpacked = AuthMessages.unpackAuthFail(failBytes);
            Assert.assertEquals(code, failUnpacked.code(), "AUTH_FAIL code " + code);
        }
    }

    @Test
    void testMalformedTruncatedOversizedAndTrailingBytesRejected() {
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthChallenge(new byte[31]));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthChallenge(new byte[33]));

        String tooBigToken = "a".repeat(Constants.MAX_ID_TOKEN_BYTES + 1);
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.packAuthToken(new AuthMessages.AuthToken(tooBigToken)));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.packAuthToken(new AuthMessages.AuthToken("")));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthToken(new byte[]{0, 3, 'a', 'b'}));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthToken(new byte[]{0, 2, 'a', 'b', 'c'}));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthToken(new byte[]{0, 0}));

        String tooLongName = "x".repeat(Constants.MAX_DISPLAY_NAME_BYTES + 1);
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.packAuthOk(new AuthMessages.AuthOk(ClientId.random(), tooLongName)));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthOk(new byte[Constants.CLIENT_ID_BYTES]));
        byte[] okWithTrailing = Bytes.concat(ClientId.random().toBytes(), new byte[]{1, 'A', 'B'});
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthOk(okWithTrailing));

        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthFail(new byte[0]));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthFail(new byte[]{0x01, 0x02}));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthFail(new byte[]{0x00}));
        Assert.assertThrows(ProtocolException.class,
                () -> AuthMessages.unpackAuthFail(new byte[]{0x06}));
    }

    @Test
    void testPreAuthFrameLimitRejectsOversizedFrameBeforeAllocation() throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        // Declara 1 byte acima de MAX_PREAUTH_FRAME (4608), mesmo sem enviar o corpo todo
        dos.writeInt(Constants.MAX_PREAUTH_FRAME + 1);
        dos.writeByte(Constants.TYPE_AUTH_TOKEN);
        dos.flush();

        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(baos.toByteArray()));
        Assert.assertThrows(FramingException.class,
                () -> Framing.readFrame(dis, Constants.MAX_PREAUTH_FRAME));

        // Frame válido dentro de MAX_PREAUTH_FRAME passa normalmente
        ByteArrayOutputStream okOut = new ByteArrayOutputStream();
        String maxTok = "t".repeat(Constants.MAX_ID_TOKEN_BYTES);
        byte[] payload = AuthMessages.packAuthToken(new AuthMessages.AuthToken(maxTok));
        Framing.writeFrame(new DataOutputStream(okOut), Constants.TYPE_AUTH_TOKEN, payload);
        Framing.Frame f = Framing.readFrame(
                new DataInputStream(new ByteArrayInputStream(okOut.toByteArray())),
                Constants.MAX_PREAUTH_FRAME);
        Assert.assertEquals(Constants.TYPE_AUTH_TOKEN, f.type(), "tipo AUTH_TOKEN preservado");
        Assert.assertEquals(maxTok, AuthMessages.unpackAuthToken(f.payload()).idToken(),
                "token de 4096B cabe em MAX_PREAUTH_FRAME");
        Assert.assertTrue(maxTok.getBytes(StandardCharsets.UTF_8).length == Constants.MAX_ID_TOKEN_BYTES,
                "tamanho exato 4096B");
    }
}
