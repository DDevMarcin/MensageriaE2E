package securechat.auth;

/**
 * Contrato de verificação de ID Token OIDC no servidor.
 * Permite trocar {@code DevIdTokenVerifier} (testes/dev) por {@code GoogleIdTokenVerifier} (produção)
 * sem alterar o fluxo de {@code AuthHandler}.
 */
@FunctionalInterface
public interface IdTokenVerifier {

    /**
     * Valida {@code idToken} contra o desafio {@code expectedNonce} (base64url de {@code nonce_srv})
     * vinculado a esta conexão.
     *
     * @throws AuthException se o token for inválido, expirado, adulterado ou tiver nonce divergente.
     */
    AuthenticatedUser verify(String idToken, String expectedNonce) throws AuthException;
}
