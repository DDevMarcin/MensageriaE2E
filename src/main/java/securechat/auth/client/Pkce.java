package securechat.auth.client;

import securechat.common.Bytes;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;

/**
 * Implementação de PKCE S256 (RFC 7636) e geração de {@code state} aleatório
 * para o fluxo Authorization Code em aplicativos Desktop (cliente público).
 */
public final class Pkce {

    public static final String METHOD_S256 = "S256";
    private static final int VERIFIER_RANDOM_BYTES = 32;
    private static final int STATE_RANDOM_BYTES = 24;
    private static final Base64.Encoder B64_URL = Base64.getUrlEncoder().withoutPadding();

    /** Par ({@code code_verifier}, {@code code_challenge}) com {@code toString()} redigido. */
    public record Pair(String codeVerifier, String codeChallenge) {
        public Pair {
            Objects.requireNonNull(codeVerifier, "codeVerifier nao pode ser nulo");
            Objects.requireNonNull(codeChallenge, "codeChallenge nao pode ser nulo");
        }

        @Override
        public String toString() {
            return "Pkce.Pair[REDACTED]";
        }
    }

    private Pkce() {
    }

    /** Gera {@code code_verifier} (32 bytes aleatórios em base64url sem padding) e seu {@code code_challenge} S256. */
    public static Pair generate() {
        byte[] raw = Bytes.randomBytes(VERIFIER_RANDOM_BYTES);
        try {
            String verifier = B64_URL.encodeToString(raw);
            return new Pair(verifier, challengeFor(verifier));
        } finally {
            Bytes.wipe(raw);
        }
    }

    /**
     * Calcula {@code BASE64URL(SHA-256(ASCII(code_verifier)))} conforme RFC 7636 §4.2.
     */
    public static String challengeFor(String codeVerifier) {
        Objects.requireNonNull(codeVerifier, "codeVerifier nao pode ser nulo");
        if (codeVerifier.length() < 43 || codeVerifier.length() > 128) {
            throw new IllegalArgumentException("code_verifier deve ter entre 43 e 128 caracteres");
        }
        byte[] digest = Bytes.sha256(codeVerifier.getBytes(StandardCharsets.US_ASCII));
        return B64_URL.encodeToString(digest);
    }

    /** Gera {@code state} aleatório em base64url sem padding para proteção contra CSRF no callback. */
    public static String randomState() {
        byte[] raw = Bytes.randomBytes(STATE_RANDOM_BYTES);
        try {
            return B64_URL.encodeToString(raw);
        } finally {
            Bytes.wipe(raw);
        }
    }
}
