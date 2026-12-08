package securechat.client;

import securechat.common.ClientId;

import java.util.Objects;

/**
 * Estado autenticado do cliente mantido apenas em memória após receber {@code 0x12 AUTH_OK}
 * ({@code docs/tp4/02} §2). Nunca armazena o ID Token bruto (Decisão D8).
 */
public record AuthState(ClientId assignedClientId, String displayName) {

    public AuthState {
        Objects.requireNonNull(assignedClientId, "assignedClientId nao pode ser nulo");
        displayName = displayName == null ? "" : displayName;
    }
}
