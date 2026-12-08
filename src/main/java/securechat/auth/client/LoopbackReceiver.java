package securechat.auth.client;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import securechat.common.Bytes;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Receptor HTTP efêmero exclusivo em loopback ({@code 127.0.0.1}, porta aleatória)
 * para capturar o callback {@code /callback} do fluxo OIDC Authorization Code.
 *
 * <p>Garantias de segurança: nunca escuta em {@code 0.0.0.0}, valida {@code state}
 * em tempo constante, trata {@code error=}, atende uma única requisição e encerra o socket.</p>
 */
public final class LoopbackReceiver implements AutoCloseable {

    private static final String CALLBACK_PATH = "/callback";
    private static final String HTML_OK = "<!doctype html><html><meta charset='utf-8'><body>"
            + "<h2>Login concluido</h2><p>Voce pode fechar esta aba e voltar ao terminal do SecureChat.</p>"
            + "</body></html>";
    private static final String HTML_ERR = "<!doctype html><html><meta charset='utf-8'><body>"
            + "<h2>Login nao concluido</h2><p>Feche esta aba e verifique o terminal do SecureChat.</p>"
            + "</body></html>";

    private final HttpServer server;
    private final InetAddress boundAddress;
    private final URI redirectUri;
    private final CompletableFuture<String> codeFuture = new CompletableFuture<>();
    private volatile String expectedState;
    private volatile boolean closed;

    public LoopbackReceiver() throws IOException {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        this.server = HttpServer.create(new InetSocketAddress(loopback, 0), 0);
        this.boundAddress = server.getAddress().getAddress();
        if (!boundAddress.isLoopbackAddress()) {
            server.stop(0);
            throw new IOException("LoopbackReceiver recusou bind fora de loopback: " + boundAddress);
        }
        int port = server.getAddress().getPort();
        this.redirectUri = URI.create("http://127.0.0.1:" + port + CALLBACK_PATH);
        this.server.createContext(CALLBACK_PATH, this::handleCallback);
        this.server.start();
    }

    public URI redirectUri() {
        return redirectUri;
    }

    public InetAddress boundAddress() {
        return boundAddress;
    }

    /**
     * Aguarda o redirecionamento do navegador em {@code /callback}, validando {@code state}
     * em tempo constante e devolvendo o {@code code} de autorização.
     */
    public String awaitCode(String expectedState, int timeoutSeconds) throws IOException {
        if (expectedState == null || expectedState.isBlank()) {
            throw new IllegalArgumentException("expectedState nao pode ser vazio");
        }
        if (timeoutSeconds <= 0) {
            throw new IllegalArgumentException("timeoutSeconds deve ser > 0");
        }
        this.expectedState = expectedState;
        try {
            return codeFuture.get(timeoutSeconds, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            throw new IOException("Timeout aguardando callback de login OIDC (" + timeoutSeconds + "s)", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Espera pelo callback OIDC interrompida", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException io) {
                throw io;
            }
            throw new IOException("Falha no callback OIDC", cause);
        } finally {
            close();
        }
    }

    private void handleCallback(HttpExchange exchange) throws IOException {
        if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
            respondHtml(exchange, 405, HTML_ERR);
            return;
        }
        if (codeFuture.isDone()) {
            respondHtml(exchange, 410, HTML_ERR);
            return;
        }

        Map<String, String> params = parseQuery(exchange.getRequestURI().getRawQuery());
        String error = params.get("error");
        if (error != null && !error.isBlank()) {
            respondHtml(exchange, 400, HTML_ERR);
            codeFuture.completeExceptionally(
                    new IOException("Login OIDC recusado pelo provedor: error=" + sanitizeShort(error)));
            return;
        }

        String state = params.get("state");
        String expected = this.expectedState;
        if (state == null || expected == null
                || !Bytes.constantTimeEquals(
                        state.getBytes(StandardCharsets.UTF_8),
                        expected.getBytes(StandardCharsets.UTF_8))) {
            respondHtml(exchange, 400, HTML_ERR);
            codeFuture.completeExceptionally(new IOException("Parametro state divergente ou ausente no callback OIDC"));
            return;
        }

        String code = params.get("code");
        if (code == null || code.isBlank()) {
            respondHtml(exchange, 400, HTML_ERR);
            codeFuture.completeExceptionally(new IOException("Codigo de autorizacao ausente no callback OIDC"));
            return;
        }

        respondHtml(exchange, 200, HTML_OK);
        codeFuture.complete(code);
    }

    private static void respondHtml(HttpExchange exchange, int status, String html) throws IOException {
        byte[] body = html.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> out = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return out;
        }
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String k = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, StandardCharsets.UTF_8);
            String v = eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
            out.putIfAbsent(k, v);
        }
        return out;
    }

    private static String sanitizeShort(String s) {
        String clean = Objects.requireNonNullElse(s, "").replaceAll("[^a-zA-Z0-9_.-]", "");
        return clean.length() > 64 ? clean.substring(0, 64) : clean;
    }

    @Override
    public void close() {
        if (!closed) {
            closed = true;
            server.stop(0);
        }
    }
}
