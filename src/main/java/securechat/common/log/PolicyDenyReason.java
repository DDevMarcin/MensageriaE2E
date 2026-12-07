package securechat.common.log;

/**
 * Motivos técnicos fechados para negação por política de autorização do servidor ({@code docs/tp4/01} §8).
 */
public enum PolicyDenyReason {
    DOMAIN_NOT_ALLOWED("dominio de e-mail nao permitido"),
    EMAIL_BLOCKED("e-mail bloqueado pela politica"),
    SUB_BLOCKED("identificador sub bloqueado pela politica"),
    TOO_MANY_CONNECTIONS("limite de conexoes simultaneas por usuario atingido");

    private final String description;

    PolicyDenyReason(String description) {
        this.description = description;
    }

    public String description() {
        return description;
    }
}
