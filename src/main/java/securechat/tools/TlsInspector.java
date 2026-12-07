package securechat.tools;

import securechat.common.SecureLog;
import securechat.tls.TlsContexts;
import securechat.tls.TransportFactory;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

/**
 * Ferramenta de linha de comando para inspecionar uma conexão TLS 1.3:
 * imprime protocolo negociado, cipher suite e cadeia X.509 (subject, emissor e validade).
 *
 * <p>Uso: {@code java -cp target/securechat-all.jar securechat.tools.TlsInspector <host> <porta> [truststore.p12] [senha]}</p>
 */
public final class TlsInspector {

    public record Report(String host, int port, String protocol, String cipherSuite, List<X509Certificate> chain) {
        public String format() {
            StringBuilder sb = new StringBuilder();
            sb.append("Destino   : ").append(host).append(':').append(port).append('\n');
            sb.append("Protocolo : ").append(protocol).append('\n');
            sb.append("Cipher    : ").append(cipherSuite).append('\n');
            sb.append("Cadeia    : ").append(chain.size()).append(" certificado(s)\n");
            for (int i = 0; i < chain.size(); i++) {
                X509Certificate cert = chain.get(i);
                sb.append("  [").append(i).append("] Subject : ").append(cert.getSubjectX500Principal()).append('\n');
                sb.append("      Emissor : ").append(cert.getIssuerX500Principal()).append('\n');
                sb.append("      Validade: ").append(cert.getNotBefore()).append(" -> ").append(cert.getNotAfter()).append('\n');
            }
            return sb.toString();
        }
    }

    private TlsInspector() {
    }

    /** Conecta com TLS 1.3 + verificação de hostname e devolve o relatório da sessão e cadeia. */
    public static Report inspect(String host, int port, SSLContext clientContext, int timeoutMs) throws IOException {
        TransportFactory transport = TransportFactory.tls(clientContext);
        try (SSLSocket ssl = (SSLSocket) transport.connect(host, port, timeoutMs)) {
            SSLSession session = ssl.getSession();
            List<X509Certificate> chain = new ArrayList<>();
            for (Certificate c : session.getPeerCertificates()) {
                if (c instanceof X509Certificate x509) {
                    chain.add(x509);
                }
            }
            return new Report(host, port, session.getProtocol(), session.getCipherSuite(), List.copyOf(chain));
        }
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            SecureLog.error("TlsInspector", "Uso: TlsInspector <host> <porta> [truststore.p12] [senha]");
            System.exit(1);
        }
        try {
            String host = args[0];
            int port = Integer.parseInt(args[1]);
            Path truststore = args.length >= 3 && !args[2].isBlank() ? Path.of(args[2]) : null;
            char[] pass = args.length >= 4 ? args[3].toCharArray() : (truststore != null ? "changeit".toCharArray() : null);

            SSLContext ctx = TlsContexts.createClientContext(truststore, pass);
            Report report = inspect(host, port, ctx, 10_000);
            for (String line : report.format().split("\n")) {
                SecureLog.info(line);
            }
        } catch (Exception e) {
            SecureLog.error("Falha ao inspecionar TLS", e.getMessage());
            System.exit(1);
        }
    }
}
