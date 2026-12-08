package securechat.server;

import java.util.Objects;

/**
 * Máquina de estados monotônica de uma conexão no servidor ({@code docs/tp4/01} §9):
 * <pre>
 *   TLS_UP -> CHALLENGED -> AUTHENTICATED -> REGISTERED
 *   Qualquer estado -> CLOSED
 * </pre>
 * Transições nunca pulam etapas nem retrocedem; após {@code CLOSED} não há retorno.
 */
public enum ConnectionState {
    TLS_UP,
    CHALLENGED,
    AUTHENTICATED,
    REGISTERED,
    CLOSED;

    /**
     * Valida e devolve o próximo estado permitido.
     *
     * @throws IllegalStateException se a transição pular etapa, retroceder ou sair de {@link #CLOSED}.
     */
    public ConnectionState advanceTo(ConnectionState next) {
        Objects.requireNonNull(next, "next nao pode ser nulo");
        if (next == CLOSED) {
            return CLOSED;
        }
        boolean allowed = switch (this) {
            case TLS_UP -> next == CHALLENGED;
            case CHALLENGED -> next == AUTHENTICATED;
            case AUTHENTICATED -> next == REGISTERED;
            case REGISTERED, CLOSED -> false;
        };
        if (!allowed) {
            throw new IllegalStateException("Transicao de estado ilegal: " + this + " -> " + next);
        }
        return next;
    }
}
