package securechat.common.log;

/**
 * Motivos técnicos fechados para falhas na fase de autenticação OIDC e pré-autenticação.
 * Usar um enum fechado impede registrar tokens ou strings arbitrárias no {@code SecureLog}.
 */
public enum AuthFailureReason {
    TOKEN_MALFORMED("token JWT malformado"),
    TOKEN_TOO_LARGE("token excede 4096 bytes"),
    INVALID_ALG("algoritmo JWT rejeitado (exigido RS256)"),
    MISSING_KID("cabecalho JWT sem kid"),
    UNKNOWN_KID("kid desconhecido no JWKS"),
    INVALID_SIGNATURE("assinatura JWT invalida"),
    INVALID_ISSUER("claim iss invalida"),
    INVALID_AUDIENCE("claim aud invalida"),
    INVALID_AZP("claim azp invalida para aud multiplo"),
    TOKEN_EXPIRED("token expirado (exp)"),
    IAT_IN_FUTURE("claim iat no futuro"),
    TOKEN_TOO_OLD("token excede MAX_TOKEN_AGE"),
    NONCE_MISMATCH("nonce ausente ou divergente do desafio"),
    MISSING_SUB("claim sub ausente"),
    EMAIL_NOT_VERIFIED("email ausente ou nao verificado"),
    CLIENT_ID_MISMATCH("HELLO com client_id diferente do atribuido no AUTH_OK"),
    TIMEOUT("timeout na fase de autenticacao"),
    UNEXPECTED_MESSAGE("mensagem inesperada antes do AUTH_OK"),
    JWKS_UNAVAILABLE("JWKS indisponivel"),
    INTERNAL_ERROR("erro interno de autenticacao");

    private final String description;

    AuthFailureReason(String description) {
        this.description = description;
    }

    public String description() {
        return description;
    }
}
