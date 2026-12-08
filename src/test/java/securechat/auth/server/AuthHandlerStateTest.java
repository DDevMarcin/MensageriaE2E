package securechat.auth.server;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import securechat.Assert;
import securechat.common.AuthMessages;
import securechat.common.CertUtil;
import securechat.common.ClientId;
import securechat.common.Constants;
import securechat.common.Framing;
import securechat.common.FramingException;
import securechat.common.Messages;
import securechat.common.SecureLog;
import securechat.common.X25519Util;
import securechat.server.ConnectionState;
import securechat.server.Server;
import securechat.tls.TransportFactory;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.Socket;
import java.nio.file.Path;
import java.security.KeyPair;

/**
 * Testes da Task 04 para máquina de estados ({@link ConnectionState}), {@link AuthHandler}
 * e integração pré-autenticação no {@link Server} (testes 11–13 parciais de {@code docs/tp4/03} §3).
 */
public final class AuthHandlerStateTest {

    private static CertUtil.ServerIdentity serverIdentity;

    @BeforeAll
    static void setup() throws Exception {
        SecureLog.setSilent(true);
        serverIdentity = CertUtil.loadServerIdentity(
                Path.of(Constants.DEFAULT_KEYSTORE_PATH), CertUtil.resolveKeystorePassword());
    }

    @Test
    void testConnectionStateMonotonicTransitions() {
        ConnectionState s = ConnectionState.TLS_UP;
        s = s.advanceTo(ConnectionState.CHALLENGED);
        s = s.advanceTo(ConnectionState.AUTHENTICATED);
        s = s.advanceTo(ConnectionState.REGISTERED);
        s = s.advanceTo(ConnectionState.CLOSED);
        Assert.assertEquals(ConnectionState.CLOSED, s, "fluxo completo chega em CLOSED");

        // Bloqueia saltos de etapa
        Assert.assertThrows(IllegalStateException.class,
                () -> ConnectionState.TLS_UP.advanceTo(ConnectionState.AUTHENTICATED));
        Assert.assertThrows(IllegalStateException.class,
                () -> ConnectionState.TLS_UP.advanceTo(ConnectionState.REGISTERED));
        Assert.assertThrows(IllegalStateException.class,
                () -> ConnectionState.CHALLENGED.advanceTo(ConnectionState.REGISTERED));

        // Bloqueia retrocessos e saída de CLOSED
        Assert.assertThrows(IllegalStateException.class,
                () -> ConnectionState.AUTHENTICATED.advanceTo(ConnectionState.CHALLENGED));
        Assert.assertThrows(IllegalStateException.class,
                () -> ConnectionState.REGISTERED.advanceTo(ConnectionState.AUTHENTICATED));
        Assert.assertThrows(IllegalStateException.class,
                () -> ConnectionState.CLOSED.advanceTo(ConnectionState.TLS_UP));
        Assert.assertEquals(ConnectionState.CLOSED, ConnectionState.CLOSED.advanceTo(ConnectionState.CLOSED),
                "CLOSED -> CLOSED e idempotente");
    }

    @Test
    void testHelloBeforeAuthOkClosesConnectionAndDoesNotRegister() throws Exception {
        AuthHandler authHandler = new AuthHandler(new DevIdTokenVerifier(), 2000);
        try (Server server = new Server(0, serverIdentity, TransportFactory.plainDev(), authHandler)) {
            server.start();
            try (Socket sock = new Socket("127.0.0.1", server.getPort())) {
                sock.setSoTimeout(3000);
                DataInputStream in = new DataInputStream(sock.getInputStream());
                DataOutputStream out = new DataOutputStream(sock.getOutputStream());

                Framing.Frame chFrame = Framing.readFrame(in);
                Assert.assertEquals(Constants.TYPE_AUTH_CHALLENGE, chFrame.type(), "deve receber AUTH_CHALLENGE");

                // Cliente tenta pular autenticação enviando HELLO diretamente
                KeyPair kp = X25519Util.generateKeyPair();
                byte[] hello = Messages.packHello(new Messages.HelloMsg(
                        ClientId.random(), X25519Util.toRawPublicKey(kp.getPublic())));
                Framing.writeFrame(out, Constants.TYPE_HELLO, hello);

                // Servidor fecha a conexão sem responder HELLO_REPLY nem registrar sessão
                Assert.assertThrows(FramingException.class, () -> Framing.readFrame(in));
                Assert.assertEquals(0, server.registry().size(), "nenhuma sessao deve ser registrada");
            }
        }
    }

    @Test
    void testPreAuthTimeoutReturnsAuthFailTimeoutAndCloses() throws Exception {
        AuthHandler authHandler = new AuthHandler(new DevIdTokenVerifier(), 300);
        try (Server server = new Server(0, serverIdentity, TransportFactory.plainDev(), authHandler)) {
            server.start();
            try (Socket sock = new Socket("127.0.0.1", server.getPort())) {
                sock.setSoTimeout(3000);
                DataInputStream in = new DataInputStream(sock.getInputStream());

                Framing.Frame chFrame = Framing.readFrame(in);
                Assert.assertEquals(Constants.TYPE_AUTH_CHALLENGE, chFrame.type(), "deve receber AUTH_CHALLENGE");

                // Cliente não envia AUTH_TOKEN e espera estourar timeout pré-auth
                Framing.Frame failFrame = Framing.readFrame(in);
                Assert.assertEquals(Constants.TYPE_AUTH_FAIL, failFrame.type(), "deve receber AUTH_FAIL");
                AuthMessages.AuthFail fail = AuthMessages.unpackAuthFail(failFrame.payload());
                Assert.assertEquals(Constants.AUTH_FAIL_TIMEOUT, fail.code(), "codigo deve ser 0x04 TIMEOUT");

                Assert.assertThrows(FramingException.class, () -> Framing.readFrame(in));
            }
        }
    }

    @Test
    void testReplayTokenWithWrongNonceRejectedWithTokenInvalid() throws Exception {
        AuthHandler authHandler = new AuthHandler(new DevIdTokenVerifier(), 2000);
        try (Server server = new Server(0, serverIdentity, TransportFactory.plainDev(), authHandler)) {
            server.start();

            // Conexão 1 apenas captura seu nonce_srv para montar um token válido para a conexão 1
            String tokenFromConn1;
            try (Socket s1 = new Socket("127.0.0.1", server.getPort())) {
                s1.setSoTimeout(3000);
                DataInputStream in1 = new DataInputStream(s1.getInputStream());
                AuthMessages.AuthChallenge ch1 = AuthMessages.unpackAuthChallenge(Framing.readFrame(in1).payload());
                tokenFromConn1 = DevIdTokenVerifier.formatToken(
                        "sub-123", "alice@exemplo.com", "Alice", ch1.nonceBase64Url());
            }

            // Conexão 2 recebe OUTRO nonce_srv, mas tenta reusar o token da conexão 1
            try (Socket s2 = new Socket("127.0.0.1", server.getPort())) {
                s2.setSoTimeout(3000);
                DataInputStream in2 = new DataInputStream(s2.getInputStream());
                DataOutputStream out2 = new DataOutputStream(s2.getOutputStream());

                Framing.Frame ch2 = Framing.readFrame(in2);
                Assert.assertEquals(Constants.TYPE_AUTH_CHALLENGE, ch2.type(), "conn 2 recebe desafio");

                Framing.writeFrame(out2, Constants.TYPE_AUTH_TOKEN,
                        AuthMessages.packAuthToken(new AuthMessages.AuthToken(tokenFromConn1)));

                Framing.Frame failFrame = Framing.readFrame(in2);
                Assert.assertEquals(Constants.TYPE_AUTH_FAIL, failFrame.type(), "replay deve retornar AUTH_FAIL");
                Assert.assertEquals(Constants.AUTH_FAIL_TOKEN_INVALID,
                        AuthMessages.unpackAuthFail(failFrame.payload()).code(),
                        "replay de nonce deve retornar 0x01 TOKEN_INVALID");
                Assert.assertEquals(0, server.registry().size(), "replay nao registra sessao");
            }
        }
    }

    @Test
    void testClientIdMismatchRejectedAndValidAuthRegistersThenRejectsLateAuthToken() throws Exception {
        AuthHandler authHandler = new AuthHandler(new DevIdTokenVerifier(), 2000);
        try (Server server = new Server(0, serverIdentity, TransportFactory.plainDev(), authHandler)) {
            server.start();

            // Parte 1: autentica com sucesso mas envia HELLO com client_id forjado -> rejeitado
            try (Socket sBad = new Socket("127.0.0.1", server.getPort())) {
                sBad.setSoTimeout(3000);
                DataInputStream in = new DataInputStream(sBad.getInputStream());
                DataOutputStream out = new DataOutputStream(sBad.getOutputStream());

                AuthMessages.AuthChallenge ch = AuthMessages.unpackAuthChallenge(Framing.readFrame(in).payload());
                String tok = DevIdTokenVerifier.formatToken(
                        "sub-bad", "bob@exemplo.com", "Bob", ch.nonceBase64Url());
                Framing.writeFrame(out, Constants.TYPE_AUTH_TOKEN,
                        AuthMessages.packAuthToken(new AuthMessages.AuthToken(tok)));

                Framing.Frame okFrame = Framing.readFrame(in);
                Assert.assertEquals(Constants.TYPE_AUTH_OK, okFrame.type(), "deve receber AUTH_OK");
                AuthMessages.AuthOk ok = AuthMessages.unpackAuthOk(okFrame.payload());

                ClientId forgedId = ClientId.random();
                Assert.assertTrue(!forgedId.equals(ok.clientId()), "id forjado diferente do atribuido");
                KeyPair kp = X25519Util.generateKeyPair();
                Framing.writeFrame(out, Constants.TYPE_HELLO,
                        Messages.packHello(new Messages.HelloMsg(forgedId, X25519Util.toRawPublicKey(kp.getPublic()))));

                Assert.assertThrows(FramingException.class, () -> Framing.readFrame(in));
                Assert.assertEquals(0, server.registry().size(), "client_id forjado nao registra sessao");
            }

            // Parte 2: autentica, envia HELLO com client_id atribuído -> registra; AUTH_TOKEN tardio fecha
            try (Socket sOk = new Socket("127.0.0.1", server.getPort())) {
                sOk.setSoTimeout(3000);
                DataInputStream in = new DataInputStream(sOk.getInputStream());
                DataOutputStream out = new DataOutputStream(sOk.getOutputStream());

                AuthMessages.AuthChallenge ch = AuthMessages.unpackAuthChallenge(Framing.readFrame(in).payload());
                String tok = DevIdTokenVerifier.formatToken(
                        "sub-ok", "carol@exemplo.com", "Carol", ch.nonceBase64Url());
                Framing.writeFrame(out, Constants.TYPE_AUTH_TOKEN,
                        AuthMessages.packAuthToken(new AuthMessages.AuthToken(tok)));

                AuthMessages.AuthOk ok = AuthMessages.unpackAuthOk(Framing.readFrame(in).payload());
                Assert.assertEquals("Carol", ok.displayName(), "displayName no AUTH_OK");

                KeyPair kp = X25519Util.generateKeyPair();
                Framing.writeFrame(out, Constants.TYPE_HELLO,
                        Messages.packHello(new Messages.HelloMsg(
                                ok.clientId(), X25519Util.toRawPublicKey(kp.getPublic()))));

                // Recebe HELLO_REPLY + 2 frames CONTROL (REGISTER_OK + PEER_LIST)
                Assert.assertEquals(Constants.TYPE_HELLO_REPLY, Framing.readFrame(in).type(), "HELLO_REPLY");
                Assert.assertEquals(Constants.TYPE_CONTROL, Framing.readFrame(in).type(), "REGISTER_OK");
                Assert.assertEquals(Constants.TYPE_CONTROL, Framing.readFrame(in).type(), "PEER_LIST");
                Assert.assertEquals(1, server.registry().size(), "sessao registrada com sucesso");

                // Envia AUTH_TOKEN fora de hora no estado REGISTERED -> servidor deve encerrar conexão
                Framing.writeFrame(out, Constants.TYPE_AUTH_TOKEN,
                        AuthMessages.packAuthToken(new AuthMessages.AuthToken(tok)));
                Assert.assertThrows(FramingException.class, () -> Framing.readFrame(in));
            }
        }
    }
}
