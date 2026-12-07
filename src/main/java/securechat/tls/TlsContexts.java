package securechat.tls;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Objects;

/**
 * Política e criação centralizada de {@link SSLContext} para TLS 1.3 exclusivo ({@code docs/tp4/06} §2).
 *
 * <p>Concentra num único lugar a exigência de {@code TLSv1.3}, as cipher suites AES-GCM
 * e a verificação obrigatória de hostname ({@code endpointIdentificationAlgorithm = "HTTPS"})
 * nos sockets do cliente — nunca usa {@code TrustManager} permissivo.</p>
 */
public final class TlsContexts {

    public static final String PROTOCOL = "TLSv1.3";
    public static final String[] CIPHER_SUITES = {
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384"
    };

    private TlsContexts() {
    }

    /** Cria o {@link SSLContext} do servidor carregando o keystore PKCS#12 (cadeia + chave privada). */
    public static SSLContext createServerContext(Path keystorePath, char[] password) throws IOException {
        Objects.requireNonNull(keystorePath, "keystorePath não pode ser nulo");
        Objects.requireNonNull(password, "password não pode ser nula");

        char[] passCopy = password.clone();
        try (InputStream in = Files.newInputStream(keystorePath)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, passCopy);

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, passCopy);

            SSLContext ctx = SSLContext.getInstance(PROTOCOL);
            ctx.init(kmf.getKeyManagers(), null, null);
            return ctx;
        } catch (GeneralSecurityException e) {
            throw new IOException("Falha ao inicializar SSLContext TLS do servidor: " + keystorePath, e);
        } finally {
            Arrays.fill(passCopy, '\0');
        }
    }

    /**
     * Cria o {@link SSLContext} do cliente usando o truststore padrão do JDK ({@code cacerts}),
     * apropriado para certificados Let's Encrypt em produção/demo.
     */
    public static SSLContext createClientContext() throws IOException {
        return createClientContext(null, null);
    }

    /**
     * Cria o {@link SSLContext} do cliente. Se {@code customTruststore == null}, usa o truststore
     * padrão do JDK ({@code cacerts}); caso contrário, carrega o truststore PKCS#12 de dev/teste.
     */
    public static SSLContext createClientContext(Path customTruststore, char[] truststorePass) throws IOException {
        char[] passCopy = truststorePass == null ? null : truststorePass.clone();
        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            if (customTruststore == null) {
                tmf.init((KeyStore) null);
            } else {
                KeyStore ts = KeyStore.getInstance("PKCS12");
                try (InputStream in = Files.newInputStream(customTruststore)) {
                    ts.load(in, passCopy);
                }
                tmf.init(ts);
            }
            SSLContext ctx = SSLContext.getInstance(PROTOCOL);
            ctx.init(null, tmf.getTrustManagers(), null);
            return ctx;
        } catch (GeneralSecurityException e) {
            throw new IOException("Falha ao inicializar SSLContext TLS do cliente", e);
        } finally {
            if (passCopy != null) {
                Arrays.fill(passCopy, '\0');
            }
        }
    }

    /** Aplica TLS 1.3 e suites AES-GCM no servidor (sem mTLS / autenticação de cliente por cert). */
    public static void applyServerParameters(SSLServerSocket serverSocket) {
        SSLParameters params = serverSocket.getSSLParameters();
        params.setProtocols(new String[]{PROTOCOL});
        params.setCipherSuites(CIPHER_SUITES.clone());
        params.setNeedClientAuth(false);
        params.setWantClientAuth(false);
        serverSocket.setSSLParameters(params);
    }

    /**
     * Aplica TLS 1.3, suites AES-GCM e <b>verificação obrigatória de hostname ("HTTPS")</b> no cliente.
     * Sem {@code setEndpointIdentificationAlgorithm("HTTPS")}, o {@link SSLSocket} aceitaria
     * qualquer certificado válido emitido para outro domínio (MITM).
     */
    public static void applyClientParameters(SSLSocket socket) {
        SSLParameters params = socket.getSSLParameters();
        params.setProtocols(new String[]{PROTOCOL});
        params.setCipherSuites(CIPHER_SUITES.clone());
        params.setEndpointIdentificationAlgorithm("HTTPS");
        socket.setSSLParameters(params);
    }
}
