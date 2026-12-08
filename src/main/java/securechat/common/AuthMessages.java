package securechat.common;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;

/**
 * Empacotamento e desempacotamento binário das mensagens da fase de autenticação OIDC
 * ({@code 0x10..0x13}, {@code docs/tp4/01} §5), todas transportadas dentro do framing TCP do TP3.
 */
public final class AuthMessages {

    private AuthMessages() {
    }

    /** 0x10 AUTH_CHALLENGE (S->C): {@code nonce_srv (32B)}. */
    public record AuthChallenge(byte[] nonceSrv) {
        public AuthChallenge {
            Objects.requireNonNull(nonceSrv, "nonceSrv nao pode ser nulo");
            if (nonceSrv.length != Constants.AUTH_NONCE_BYTES) {
                throw new IllegalArgumentException(
                        "nonceSrv deve ter " + Constants.AUTH_NONCE_BYTES + " bytes");
            }
            nonceSrv = nonceSrv.clone();
        }

        @Override
        public byte[] nonceSrv() {
            return nonceSrv.clone();
        }

        /** Codifica o nonce em base64url sem padding, pronto para o parâmetro OIDC {@code nonce}. */
        public String nonceBase64Url() {
            return encodeNonceBase64Url(nonceSrv);
        }

        @Override
        public String toString() {
            return "AuthChallenge[32B REDACTED]";
        }
    }

    /** 0x11 AUTH_TOKEN (C->S): {@code token_len (2B BE) || id_token UTF-8 (1..4096B)}. */
    public record AuthToken(String idToken) {
        public AuthToken {
            Objects.requireNonNull(idToken, "idToken nao pode ser nulo");
        }

        @Override
        public String toString() {
            return "AuthToken[REDACTED]";
        }
    }

    /** 0x12 AUTH_OK (S->C): {@code client_id (16B) || name_len (1B) || name UTF-8 (<= 255B)}. */
    public record AuthOk(ClientId clientId, String displayName) {
        public AuthOk {
            Objects.requireNonNull(clientId, "clientId nao pode ser nulo");
            displayName = displayName == null ? "" : displayName;
        }
    }

    /** 0x13 AUTH_FAIL (S->C): {@code code (1B)} em {@code 0x01..0x05}. */
    public record AuthFail(byte code) {
        public AuthFail {
            if (!isValidFailCode(code)) {
                throw new IllegalArgumentException("Codigo AUTH_FAIL invalido: " + code);
            }
        }
    }

    public static String encodeNonceBase64Url(byte[] nonceSrv) {
        Objects.requireNonNull(nonceSrv, "nonceSrv nao pode ser nulo");
        if (nonceSrv.length != Constants.AUTH_NONCE_BYTES) {
            throw new IllegalArgumentException(
                    "nonceSrv deve ter " + Constants.AUTH_NONCE_BYTES + " bytes");
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(nonceSrv);
    }

    public static boolean isValidFailCode(byte code) {
        return code >= Constants.AUTH_FAIL_TOKEN_INVALID
                && code <= Constants.AUTH_FAIL_TOO_MANY_CONNECTIONS;
    }

    public static byte[] packAuthChallenge(AuthChallenge msg) {
        Objects.requireNonNull(msg, "msg nao pode ser nulo");
        return msg.nonceSrv();
    }

    public static AuthChallenge unpackAuthChallenge(byte[] payload) throws ProtocolException {
        if (payload == null || payload.length != Constants.AUTH_NONCE_BYTES) {
            throw new ProtocolException("Payload AUTH_CHALLENGE invalido: esperado "
                    + Constants.AUTH_NONCE_BYTES + " bytes");
        }
        return new AuthChallenge(payload);
    }

    public static byte[] packAuthToken(AuthToken msg) throws ProtocolException {
        Objects.requireNonNull(msg, "msg nao pode ser nulo");
        byte[] tokenBytes = msg.idToken().getBytes(StandardCharsets.UTF_8);
        if (tokenBytes.length == 0 || tokenBytes.length > Constants.MAX_ID_TOKEN_BYTES) {
            throw new ProtocolException("id_token fora do limite [1.."
                    + Constants.MAX_ID_TOKEN_BYTES + "] bytes: " + tokenBytes.length);
        }
        ByteBuffer buf = ByteBuffer.allocate(2 + tokenBytes.length);
        buf.putShort((short) tokenBytes.length);
        buf.put(tokenBytes);
        return buf.array();
    }

    public static AuthToken unpackAuthToken(byte[] payload) throws ProtocolException {
        if (payload == null || payload.length < 3) {
            throw new ProtocolException("Payload AUTH_TOKEN truncado");
        }
        int tokenLen = ((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF);
        if (tokenLen <= 0 || tokenLen > Constants.MAX_ID_TOKEN_BYTES) {
            throw new ProtocolException("token_len fora do limite permitido: " + tokenLen);
        }
        if (payload.length != 2 + tokenLen) {
            throw new ProtocolException("Tamanho de AUTH_TOKEN inconsistente com token_len");
        }
        String token = new String(payload, 2, tokenLen, StandardCharsets.UTF_8);
        return new AuthToken(token);
    }

    public static byte[] packAuthOk(AuthOk msg) throws ProtocolException {
        Objects.requireNonNull(msg, "msg nao pode ser nulo");
        byte[] nameBytes = msg.displayName().getBytes(StandardCharsets.UTF_8);
        if (nameBytes.length > Constants.MAX_DISPLAY_NAME_BYTES) {
            throw new ProtocolException("Nome de exibicao excede "
                    + Constants.MAX_DISPLAY_NAME_BYTES + " bytes UTF-8");
        }
        ByteBuffer buf = ByteBuffer.allocate(Constants.CLIENT_ID_BYTES + 1 + nameBytes.length);
        buf.put(msg.clientId().toBytes());
        buf.put((byte) nameBytes.length);
        buf.put(nameBytes);
        return buf.array();
    }

    public static AuthOk unpackAuthOk(byte[] payload) throws ProtocolException {
        int minLen = Constants.CLIENT_ID_BYTES + 1;
        if (payload == null || payload.length < minLen) {
            throw new ProtocolException("Payload AUTH_OK truncado");
        }
        byte[] idBytes = new byte[Constants.CLIENT_ID_BYTES];
        System.arraycopy(payload, 0, idBytes, 0, Constants.CLIENT_ID_BYTES);
        int nameLen = payload[Constants.CLIENT_ID_BYTES] & 0xFF;
        if (payload.length != minLen + nameLen) {
            throw new ProtocolException("Tamanho de AUTH_OK inconsistente com name_len");
        }
        String name = new String(payload, minLen, nameLen, StandardCharsets.UTF_8);
        return new AuthOk(ClientId.fromBytes(idBytes), name);
    }

    public static byte[] packAuthFail(AuthFail msg) {
        Objects.requireNonNull(msg, "msg nao pode ser nulo");
        return new byte[]{msg.code()};
    }

    public static AuthFail unpackAuthFail(byte[] payload) throws ProtocolException {
        if (payload == null || payload.length != 1) {
            throw new ProtocolException("Payload AUTH_FAIL invalido: esperado 1 byte");
        }
        if (!isValidFailCode(payload[0])) {
            throw new ProtocolException("Codigo AUTH_FAIL desconhecido: " + payload[0]);
        }
        return new AuthFail(payload[0]);
    }
}
