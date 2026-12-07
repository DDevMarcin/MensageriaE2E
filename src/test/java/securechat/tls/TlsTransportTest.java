package securechat.tls;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import securechat.Assert;
import securechat.client.Client;
import securechat.common.CertUtil;
import securechat.common.Constants;
import securechat.common.SecureLog;
import securechat.server.Server;
import securechat.tools.TlsInspector;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Testes obrigatórios 1–4 da T02 ({@code docs/tp4/03} §3):
 * TLS 1.3 OK (+ E2E dentro do túnel), TLS 1.2 recusado, hostname errado recusado,
 * certificado não confiável recusado, {@link TlsInspector} e restrição de loopback em modo dev.
 */
public final class TlsTransportTest {

    private static final char[] PASS = "testpass".toCharArray();

    @TempDir
    static Path tempDir;

    private static Path localhostKeystore;
    private static Path localhostTruststore;
    private static Path wrongHostKeystore;
    private static Path wrongHostTruststore;
    private static CertUtil.ServerIdentity tp3ServerId;
    private static X509Certificate tp3PinnedCert;

    @BeforeAll
    static void generateTestCerts() throws Exception {
        SecureLog.setSilent(true);
        tp3ServerId = CertUtil.loadServerIdentity(
                Path.of(Constants.DEFAULT_KEYSTORE_PATH), CertUtil.resolveKeystorePassword());
        tp3PinnedCert = CertUtil.loadPinnedCertificate(Path.of(Constants.DEFAULT_CERT_PATH));

        localhostKeystore = tempDir.resolve("localhost.p12");
        localhostTruststore = tempDir.resolve("localhost-trust.p12");
        generateKeystoreAndTruststore(localhostKeystore, localhostTruststore, "CN=localhost", "SAN=dns:localhost");

        wrongHostKeystore = tempDir.resolve("wronghost.p12");
        wrongHostTruststore = tempDir.resolve("wronghost-trust.p12");
        generateKeystoreAndTruststore(
                wrongHostKeystore, wrongHostTruststore, "CN=outro.exemplo.local", "SAN=dns:outro.exemplo.local");
    }

    /** Teste 1: Conexão negocia TLSv1.3 + AES-GCM e trafega handshake TP3 + mensagem E2E dentro do túnel. */
    @Test
    void testTls13NegotiatedAndE2eWorksInsideTunnel() throws Exception {
        SSLContext srvCtx = TlsContexts.createServerContext(localhostKeystore, PASS);
        SSLContext cliCtx = TlsContexts.createClientContext(localhostTruststore, PASS);

        BlockingQueue<String> inboxB = new LinkedBlockingQueue<>();
        try (Server server = new Server(0, tp3ServerId, TransportFactory.tls(srvCtx));
             Client clientA = new Client(tp3PinnedCert, TransportFactory.tls(cliCtx));
             Client clientB = new Client(tp3PinnedCert, TransportFactory.tls(cliCtx))) {

            server.start();
            int port = server.getPort();
            clientB.setMessageListener((from, text) -> inboxB.add(text));

            clientA.connect("localhost", port);
            Assert.assertTrue(clientA.awaitInitialSync(5000), "Cliente A deve sincronizar sobre TLS 1.3");
            clientB.connect("localhost", port);
            Assert.assertTrue(clientB.awaitInitialSync(5000), "Cliente B deve sincronizar sobre TLS 1.3");

            Assert.assertEquals("TLSv1.3", clientA.tlsSession().getProtocol(), "Deve negociar TLSv1.3");
            String cipher = clientA.tlsSession().getCipherSuite();
            Assert.assertTrue(
                    cipher.equals("TLS_AES_128_GCM_SHA256") || cipher.equals("TLS_AES_256_GCM_SHA384"),
                    "Cipher negociada deve ser AES-GCM TLS 1.3, obtido: " + cipher);

            // Aguarda A receber PEER_JOINED de B e envia mensagem E2E dentro do túnel TLS 1.3
            long deadline = System.currentTimeMillis() + 3000;
            while (clientA.peerTable().get(clientB.selfId()) == null && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            clientA.sendMessage(clientB.selfId(), "Mensagem E2E protegida por TLS 1.3!");
            Assert.assertEquals("Mensagem E2E protegida por TLS 1.3!", inboxB.poll(5, TimeUnit.SECONDS));
        }
    }

    /** Teste 2: Cliente limitado a TLS 1.2 falha ao conectar no servidor TLS 1.3 (e vice-versa). */
    @Test
    void testTls12ClientRejectedByTls13Server() throws Exception {
        SSLContext srvCtx = TlsContexts.createServerContext(localhostKeystore, PASS);
        SSLContext cliCtx = TlsContexts.createClientContext(localhostTruststore, PASS);

        try (Server server = new Server(0, tp3ServerId, TransportFactory.tls(srvCtx))) {
            server.start();
            try (SSLSocket tls12Client = (SSLSocket) cliCtx.getSocketFactory().createSocket("localhost", server.getPort())) {
                SSLParameters params = tls12Client.getSSLParameters();
                params.setProtocols(new String[]{"TLSv1.2"});
                tls12Client.setSSLParameters(params);
                tls12Client.setSoTimeout(3000);
                Assert.assertThrows(SSLException.class, tls12Client::startHandshake);
            }
        }
    }

    /** Teste 3: Hostname divergente do SAN do certificado é rejeitado pelo cliente (HTTPS endpoint ID). */
    @Test
    void testWrongHostnameRejectedByClient() throws Exception {
        // Caso A: certificado confiável para outro.exemplo.local, cliente conecta em "localhost"
        SSLContext wrongSrvCtx = TlsContexts.createServerContext(wrongHostKeystore, PASS);
        SSLContext trustingWrongCaCtx = TlsContexts.createClientContext(wrongHostTruststore, PASS);

        try (Server server = new Server(0, tp3ServerId, TransportFactory.tls(wrongSrvCtx));
             Client client = new Client(tp3PinnedCert, TransportFactory.tls(trustingWrongCaCtx))) {
            server.start();
            Assert.assertThrows(SSLHandshakeException.class, () -> client.connect("localhost", server.getPort()));
        }

        // Caso B: certificado SAN=dns:localhost, cliente conecta por IP "127.0.0.1"
        SSLContext localhostSrvCtx = TlsContexts.createServerContext(localhostKeystore, PASS);
        SSLContext localhostCliCtx = TlsContexts.createClientContext(localhostTruststore, PASS);

        try (Server server = new Server(0, tp3ServerId, TransportFactory.tls(localhostSrvCtx));
             Client client = new Client(tp3PinnedCert, TransportFactory.tls(localhostCliCtx))) {
            server.start();
            Assert.assertThrows(SSLHandshakeException.class, () -> client.connect("127.0.0.1", server.getPort()));
        }
    }

    /** Teste 4: Certificado não confiável (ausente no truststore do cliente) é rejeitado. */
    @Test
    void testUntrustedCertificateRejectedByClient() throws Exception {
        SSLContext srvCtx = TlsContexts.createServerContext(localhostKeystore, PASS);
        // Truststore que só confia em wrongHostKeystore (não confia em localhostKeystore)
        SSLContext untrustingCliCtx = TlsContexts.createClientContext(wrongHostTruststore, PASS);

        try (Server server = new Server(0, tp3ServerId, TransportFactory.tls(srvCtx));
             Client client = new Client(tp3PinnedCert, TransportFactory.tls(untrustingCliCtx))) {
            server.start();
            Assert.assertThrows(SSLHandshakeException.class, () -> client.connect("localhost", server.getPort()));
        }

        // Truststore padrão do JDK (cacerts) também deve rejeitar certificado autoassinado de teste
        SSLContext jdkDefaultCliCtx = TlsContexts.createClientContext();
        try (Server server = new Server(0, tp3ServerId, TransportFactory.tls(srvCtx));
             Client client = new Client(tp3PinnedCert, TransportFactory.tls(jdkDefaultCliCtx))) {
            server.start();
            Assert.assertThrows(SSLHandshakeException.class, () -> client.connect("localhost", server.getPort()));
        }
    }

    /** Verifica TlsInspector (protocolo, cipher e cadeia) e restrição de loopback do modo dev. */
    @Test
    void testTlsInspectorAndPlainDevLoopbackRestriction() throws Exception {
        SSLContext srvCtx = TlsContexts.createServerContext(localhostKeystore, PASS);
        SSLContext cliCtx = TlsContexts.createClientContext(localhostTruststore, PASS);

        try (SSLServerSocket ss = (SSLServerSocket) TransportFactory.tls(srvCtx).createServerSocket(0)) {
            int port = ss.getLocalPort();
            Thread accept = Thread.ofVirtual().start(() -> {
                try (SSLSocket s = (SSLSocket) ss.accept()) {
                    s.startHandshake();
                } catch (IOException ignored) {
                }
            });

            TlsInspector.Report report = TlsInspector.inspect("localhost", port, cliCtx, 5000);
            accept.join(3000);

            Assert.assertEquals("TLSv1.3", report.protocol());
            Assert.assertTrue(report.cipherSuite().contains("AES_"), "Cipher deve ser AES-GCM");
            Assert.assertEquals(1, report.chain().size());
            Assert.assertTrue(report.format().contains("CN=localhost"), "Relatório deve exibir Subject CN=localhost");
        }

        Assert.assertThrows(
                IllegalArgumentException.class,
                () -> TransportFactory.plainDev().connect("chat.remoto.exemplo.org", 8443, 1000));
    }

    private static void generateKeystoreAndTruststore(Path keystore, Path truststore, String dname, String sanExt)
            throws Exception {
        Path crt = keystore.resolveSibling(keystore.getFileName() + ".crt");
        String passStr = new String(PASS);
        runKeytool(List.of(
                "keytool", "-genkeypair", "-alias", "tls", "-keyalg", "RSA", "-keysize", "2048",
                "-sigalg", "SHA256withRSA", "-validity", "30", "-dname", dname, "-ext", sanExt,
                "-keystore", keystore.toString(), "-storetype", "PKCS12", "-storepass", passStr));
        runKeytool(List.of(
                "keytool", "-exportcert", "-alias", "tls",
                "-keystore", keystore.toString(), "-storepass", passStr, "-file", crt.toString()));
        runKeytool(List.of(
                "keytool", "-importcert", "-alias", "tls", "-file", crt.toString(),
                "-keystore", truststore.toString(), "-storetype", "PKCS12", "-storepass", passStr, "-noprompt"));
    }

    private static void runKeytool(List<String> cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String output = new String(p.getInputStream().readAllBytes());
        if (p.waitFor() != 0) {
            throw new IllegalStateException("keytool falhou: " + output);
        }
    }
}
