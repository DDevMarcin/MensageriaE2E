package securechat.tls;

import securechat.common.SecureLog;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Locale;
import java.util.Objects;

/**
 * Fábrica de transporte de rede do sistema: TLS 1.3 por padrão ou TCP puro somente em modo dev
 * (restrito a loopback com aviso explícito — Decisão D6).
 */
public final class TransportFactory {

    private final SSLContext sslContext; // null somente em modo dev (TCP puro)

    private TransportFactory(SSLContext sslContext) {
        this.sslContext = sslContext;
    }

    /** Cria fábrica de transporte protegida por TLS 1.3 (modo padrão). */
    public static TransportFactory tls(SSLContext sslContext) {
        return new TransportFactory(Objects.requireNonNull(sslContext, "sslContext não pode ser nulo"));
    }

    /**
     * Cria fábrica de transporte TCP puro para desenvolvimento/regressão do TP3.
     * Só aceita bind e conexão em loopback ({@code 127.0.0.1}, {@code localhost}, {@code ::1}).
     */
    public static TransportFactory plainDev() {
        return new TransportFactory(null);
    }

    public boolean isTls() {
        return sslContext != null;
    }

    /** Abre o {@link ServerSocket} (TLS 1.3 ou loopback puro em modo dev). */
    public ServerSocket createServerSocket(int port) throws IOException {
        if (sslContext == null) {
            SecureLog.warn("[DEV MODE] Servidor SEM TLS (TCP puro) — restrito a loopback 127.0.0.1");
            return new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
        }
        SSLServerSocket ss = (SSLServerSocket) sslContext.getServerSocketFactory().createServerSocket(port);
        TlsContexts.applyServerParameters(ss);
        return ss;
    }

    /**
     * Conclui e valida o handshake TLS 1.3 no lado do servidor logo após {@code accept()}.
     * Em modo dev (TCP puro), não faz nada.
     */
    public void completeServerHandshake(Socket socket, int timeoutMs) throws IOException {
        if (!(socket instanceof SSLSocket ssl)) {
            return;
        }
        ssl.setSoTimeout(timeoutMs);
        ssl.startHandshake();
        String protocol = ssl.getSession().getProtocol();
        if (!TlsContexts.PROTOCOL.equals(protocol)) {
            throw new SSLHandshakeException("Protocolo TLS rejeitado pelo servidor: " + protocol);
        }
        SecureLog.tlsEstablished(ssl.getSession());
        ssl.setSoTimeout(0);
    }

    /**
     * Abre conexão no cliente para {@code host:port} usando o nome DNS (habilita SNI e
     * verificação de hostname HTTPS) e conclui o handshake TLS 1.3 antes de retornar.
     */
    public Socket connect(String host, int port, int timeoutMs) throws IOException {
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("host não pode ser vazio");
        }
        if (sslContext == null) {
            if (!isLoopback(host)) {
                throw new IllegalArgumentException(
                        "Modo dev (TCP puro) só é permitido em loopback; recebido host=" + host);
            }
            SecureLog.warn("[DEV MODE] Cliente conectando SEM TLS (TCP puro) em " + host + ":" + port);
            return new Socket(host, port);
        }

        SSLSocket ssl = (SSLSocket) sslContext.getSocketFactory().createSocket(host, port);
        try {
            TlsContexts.applyClientParameters(ssl);
            ssl.setSoTimeout(timeoutMs);
            ssl.startHandshake();
            String protocol = ssl.getSession().getProtocol();
            if (!TlsContexts.PROTOCOL.equals(protocol)) {
                throw new SSLHandshakeException("Protocolo TLS rejeitado pelo cliente: " + protocol);
            }
            SecureLog.tlsEstablished(ssl.getSession());
            ssl.setSoTimeout(0);
            return ssl;
        } catch (IOException | RuntimeException e) {
            try {
                ssl.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    private static boolean isLoopback(String host) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        return h.equals("127.0.0.1") || h.equals("localhost") || h.equals("::1") || h.equals("[::1]");
    }
}
