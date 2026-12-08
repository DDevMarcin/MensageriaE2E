package securechat.auth.server;

import securechat.auth.AuthException;
import securechat.auth.AuthenticatedUser;
import securechat.auth.IdTokenVerifier;
import securechat.common.AuthMessages;
import securechat.common.Bytes;
import securechat.common.ClientId;
import securechat.common.Constants;
import securechat.common.Framing;
import securechat.common.FramingException;
import securechat.common.ProtocolException;
import securechat.common.SecureLog;
import securechat.common.log.AuthFailureReason;
import securechat.common.log.PolicyDenyReason;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Objects;

/**
 * Conduz a fase pré-autenticação OIDC no lado do servidor ({@code docs/tp4/01} §4–§5, §9):
 * <ol>
 *   <li>Gera {@code nonce_srv} (32B aleatórios, apenas em variável local) e envia {@code 0x10 AUTH_CHALLENGE}.</li>
 *   <li>Aplica timeout pré-auth e limite {@link Constants#MAX_PREAUTH_FRAME} (4608B) aguardando {@code 0x11 AUTH_TOKEN}.</li>
 *   <li>Qualquer frame diferente de {@code AUTH_TOKEN} (ex.: {@code HELLO} prematuro) falha e fecha a conexão.</li>
 *   <li>Valida o token via {@link IdTokenVerifier}; em erro envia {@code 0x13 AUTH_FAIL} e loga motivo fechado.</li>
 *   <li>Em sucesso, gera {@code client_id} (UUIDv4, Decisão D3), envia {@code 0x12 AUTH_OK} e devolve o resultado.</li>
 * </ol>
 */
public final class AuthHandler {

    /** Resultado da autenticação bem-sucedida que libera a entrada no handshake do TP3. */
    public record AuthResult(AuthenticatedUser user, ClientId assignedClientId) {
        public AuthResult {
            Objects.requireNonNull(user, "user nao pode ser nulo");
            Objects.requireNonNull(assignedClientId, "assignedClientId nao pode ser nulo");
        }
    }

    private final IdTokenVerifier verifier;
    private final AuthPolicy policy; // opcional: nulo quando política não foi configurada
    private final int authTimeoutMs;
    private final boolean auditLogEmail;

    public AuthHandler(IdTokenVerifier verifier, AuthPolicy policy, int authTimeoutMs, boolean auditLogEmail) {
        this.verifier = Objects.requireNonNull(verifier, "verifier nao pode ser nulo");
        this.policy = policy;
        if (authTimeoutMs <= 0) {
            throw new IllegalArgumentException("authTimeoutMs deve ser > 0");
        }
        this.authTimeoutMs = authTimeoutMs;
        this.auditLogEmail = auditLogEmail;
    }

    public AuthHandler(IdTokenVerifier verifier, int authTimeoutMs, boolean auditLogEmail) {
        this(verifier, null, authTimeoutMs, auditLogEmail);
    }

    public AuthHandler(IdTokenVerifier verifier, int authTimeoutMs) {
        this(verifier, null, authTimeoutMs, false);
    }

    public AuthHandler(IdTokenVerifier verifier) {
        this(verifier, null, Constants.DEFAULT_AUTH_TIMEOUT_MS, false);
    }

    /** Libera o slot de conexão do usuário na política (sempre chamar em {@code finally}). */
    public void releaseUserSlot(String googleSub) {
        if (policy != null && googleSub != null) {
            policy.release(googleSub);
        }
    }

    /**
     * Executa o desafio e a autenticação OIDC na conexão fornecida antes de qualquer frame do TP3.
     */
    public AuthResult authenticate(Socket socket, DataInputStream in, DataOutputStream out)
            throws AuthException, ProtocolException, IOException {
        Objects.requireNonNull(socket, "socket nao pode ser nulo");
        Objects.requireNonNull(in, "in nao pode ser nulo");
        Objects.requireNonNull(out, "out nao pode ser nulo");

        byte[] nonceSrv = Bytes.randomBytes(Constants.AUTH_NONCE_BYTES);
        try {
            String expectedNonce = AuthMessages.encodeNonceBase64Url(nonceSrv);

            // 1. Envia 0x10 AUTH_CHALLENGE(nonce_srv)
            Framing.writeFrame(out, Constants.TYPE_AUTH_CHALLENGE,
                    AuthMessages.packAuthChallenge(new AuthMessages.AuthChallenge(nonceSrv)));

            // 2. Aguarda exclusivamente 0x11 AUTH_TOKEN sob timeout e MAX_PREAUTH_FRAME (4608B)
            socket.setSoTimeout(authTimeoutMs);
            Framing.Frame frame;
            try {
                frame = Framing.readFrame(in, Constants.MAX_PREAUTH_FRAME);
            } catch (SocketTimeoutException e) {
                SecureLog.authFailure(AuthFailureReason.TIMEOUT);
                sendFailQuietly(out, Constants.AUTH_FAIL_TIMEOUT);
                throw new AuthException(Constants.AUTH_FAIL_TIMEOUT, AuthFailureReason.TIMEOUT, e);
            } catch (FramingException e) {
                SecureLog.authFailure(AuthFailureReason.TOKEN_MALFORMED);
                throw e;
            }

            if (frame.type() != Constants.TYPE_AUTH_TOKEN) {
                SecureLog.authFailure(AuthFailureReason.UNEXPECTED_MESSAGE, frame.payload().length);
                throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.UNEXPECTED_MESSAGE);
            }

            // 3. Desempacota e valida o ID Token contra o nonce desta conexão
            AuthMessages.AuthToken tokenMsg;
            try {
                tokenMsg = AuthMessages.unpackAuthToken(frame.payload());
            } catch (ProtocolException e) {
                SecureLog.authFailure(AuthFailureReason.TOKEN_MALFORMED, frame.payload().length);
                sendFailQuietly(out, Constants.AUTH_FAIL_TOKEN_INVALID);
                throw new AuthException(Constants.AUTH_FAIL_TOKEN_INVALID, AuthFailureReason.TOKEN_MALFORMED, e);
            }

            AuthenticatedUser user;
            try {
                user = verifier.verify(tokenMsg.idToken(), expectedNonce);
            } catch (AuthException e) {
                SecureLog.authFailure(e.reason());
                sendFailQuietly(out, e.failCode());
                throw e;
            }

            // 4. Avalia política de autorização (domínio, bloqueios e limite por sub)
            boolean slotAcquired = false;
            if (policy != null) {
                PolicyDenyReason denied = policy.checkAndAcquire(user, auditLogEmail);
                if (denied != null) {
                    byte failCode = AuthPolicy.toAuthFailCode(denied);
                    sendFailQuietly(out, failCode);
                    throw new AuthException(failCode, AuthFailureReason.INTERNAL_ERROR);
                }
                slotAcquired = true;
            }

            // 5. Gera client_id no servidor (D3), envia 0x12 AUTH_OK e registra auditoria segura
            try {
                ClientId assignedId = ClientId.random();
                AuthMessages.AuthOk okMsg = new AuthMessages.AuthOk(assignedId, user.displayName());
                Framing.writeFrame(out, Constants.TYPE_AUTH_OK, AuthMessages.packAuthOk(okMsg));
                SecureLog.authSuccess(assignedId, user.toAudit(auditLogEmail));

                socket.setSoTimeout(0);
                return new AuthResult(user, assignedId);
            } catch (ProtocolException | IOException | RuntimeException e) {
                if (slotAcquired) {
                    policy.release(user.sub());
                }
                throw e;
            }
        } finally {
            Bytes.wipe(nonceSrv);
        }
    }

    private static void sendFailQuietly(DataOutputStream out, byte failCode) {
        try {
            Framing.writeFrame(out, Constants.TYPE_AUTH_FAIL,
                    AuthMessages.packAuthFail(new AuthMessages.AuthFail(failCode)));
        } catch (ProtocolException | IOException ignored) {
        }
    }
}
